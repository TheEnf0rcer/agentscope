// Package approval implements the human approval queue and blocking waiters.
package approval

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/TheEnf0rcer/agentscope/internal/domain"
	"github.com/TheEnf0rcer/agentscope/internal/events"
	"github.com/TheEnf0rcer/agentscope/internal/store"
)

// DecisionInput is the reviewer's choice.
type DecisionInput struct {
	Decision  string `json:"decision"`
	DecidedBy string `json:"decided_by"`
	Note      string `json:"note"`
}

// Gate coordinates the store, WebSocket notifications, and waiting requests.
type Gate struct {
	st    store.Store
	hub   *events.Hub
	mu    sync.Mutex
	wait  map[string]chan string
	nowFn func() time.Time
}

// NewGate creates an approval gate.
func NewGate(st store.Store, hub *events.Hub) *Gate {
	return &Gate{st: st, hub: hub, wait: map[string]chan string{}, nowFn: func() time.Time { return time.Now().UTC() }}
}

// Request persists a pending approval and blocks until it is decided, expires, or the context ends.
// Returned status is one of approved, rejected, expired, cancelled.
func (g *Gate) Request(ctx context.Context, a *domain.Approval) (string, error) {
	if a == nil || a.ID == "" {
		return "", errors.New("approval is required")
	}
	now := g.nowFn()
	if a.RequestedAt.IsZero() {
		a.RequestedAt = now
	}
	if a.ExpiresAt.IsZero() {
		a.ExpiresAt = now.Add(60 * time.Second)
	}
	a.Status = domain.ApprovalPending

	ch := make(chan string, 1)
	g.mu.Lock()
	g.wait[a.ID] = ch
	if err := g.st.CreateApproval(ctx, a); err != nil {
		delete(g.wait, a.ID)
		g.mu.Unlock()
		return "", err
	}
	g.mu.Unlock()
	g.hub.Publish("approval.created", a)
	g.hub.Publish("metrics.updated", map[string]any{"reason": "approval.created"})

	waitDur := time.Until(a.ExpiresAt)
	if waitDur < 0 {
		waitDur = 0
	}
	timer := time.NewTimer(waitDur)
	defer timer.Stop()
	select {
	case status := <-ch:
		return status, nil
	case <-timer.C:
		return g.finish(a.ID, domain.ApprovalExpired, "expired", "approval window expired"), nil
	case <-ctx.Done():
		// The caller disconnected or was cancelled. Use a fresh context so the final
		// state is recorded even though ctx is done.
		status := g.finish(a.ID, domain.ApprovalCancelled, "system", "client request cancelled")
		return status, nil
	}
}

// Decide records a reviewer decision and wakes the waiting call. Only pending, unexpired
// approvals can be decided.
func (g *Gate) Decide(ctx context.Context, id string, in DecisionInput) (*domain.Approval, error) {
	decision := strings.ToLower(strings.TrimSpace(in.Decision))
	if decision != domain.ApprovalApproved && decision != domain.ApprovalRejected {
		return nil, fmt.Errorf("decision must be approved or rejected")
	}
	decidedBy := strings.TrimSpace(in.DecidedBy)
	if decidedBy == "" {
		decidedBy = "operator"
	}
	if len(decidedBy) > 120 {
		decidedBy = decidedBy[:120]
	}
	note := strings.TrimSpace(in.Note)
	if len(note) > 1000 {
		note = note[:1000]
	}
	g.mu.Lock()
	a, err := g.st.GetApproval(ctx, id)
	if err != nil {
		g.mu.Unlock()
		return nil, err
	}
	now := g.nowFn()
	if a.Status != domain.ApprovalPending {
		g.mu.Unlock()
		return a, fmt.Errorf("%w: approval is already %s", store.ErrConflict, a.Status)
	}
	if !now.Before(a.ExpiresAt) {
		a.Status = domain.ApprovalExpired
		a.DecidedAt = &now
		a.Note = "expired"
		_ = g.st.UpdateApproval(ctx, a)
		ch := g.wait[id]
		delete(g.wait, id)
		g.mu.Unlock()
		if ch != nil {
			select {
			case ch <- domain.ApprovalExpired:
			default:
			}
		}
		g.hub.Publish("approval.updated", a)
		return a, fmt.Errorf("%w: approval expired", store.ErrConflict)
	}
	a.Status = decision
	a.DecidedAt = &now
	a.DecidedBy = decidedBy
	a.Note = note
	if err := g.st.UpdateApproval(ctx, a); err != nil {
		g.mu.Unlock()
		return nil, err
	}
	ch := g.wait[id]
	delete(g.wait, id)
	g.mu.Unlock()
	if ch != nil {
		select {
		case ch <- decision:
		default:
		}
	}
	g.hub.Publish("approval.updated", a)
	return a, nil
}

// finish applies an expiry/cancellation only if the approval is still pending.
func (g *Gate) finish(id, desired, decidedBy, note string) string {
	g.mu.Lock()
	defer g.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	a, err := g.st.GetApproval(ctx, id)
	if err != nil {
		return desired
	}
	if a.Status != domain.ApprovalPending {
		delete(g.wait, id)
		return a.Status
	}
	now := g.nowFn()
	a.Status = desired
	a.DecidedAt = &now
	a.DecidedBy = decidedBy
	a.Note = note
	_ = g.st.UpdateApproval(ctx, a)
	delete(g.wait, id)
	g.hub.Publish("approval.updated", a)
	return desired
}

// InvalidateAgent rejects pending approvals for one agent and wakes any waiting callers.
// It is used when the agent is disabled, its role changes, or its credential is revoked
// while an approval is pending. The note starts with "invalidated:" so callers can tell
// this apart from a reviewer rejection.
func (g *Gate) InvalidateAgent(ctx context.Context, agentID, reason string) (int, error) {
	if strings.TrimSpace(agentID) == "" {
		return 0, nil
	}
	if strings.TrimSpace(reason) == "" {
		reason = "agent authorisation changed"
	}
	rows, err := g.st.ListApprovals(ctx, domain.ApprovalFilter{Status: domain.ApprovalPending, AgentID: agentID, Limit: 500})
	if err != nil {
		return 0, err
	}
	count := 0
	g.mu.Lock()
	var wake []chan string
	for i := range rows {
		a, err := g.st.GetApproval(ctx, rows[i].ID)
		if err != nil || a.Status != domain.ApprovalPending {
			continue
		}
		now := g.nowFn()
		a.Status = domain.ApprovalRejected
		a.DecidedAt = &now
		a.DecidedBy = "system"
		a.Note = "invalidated: " + reason
		if err := g.st.UpdateApproval(ctx, a); err != nil {
			continue
		}
		if ch := g.wait[a.ID]; ch != nil {
			delete(g.wait, a.ID)
			wake = append(wake, ch)
		}
		g.hub.Publish("approval.updated", a)
		count++
	}
	g.mu.Unlock()
	for _, ch := range wake {
		select {
		case ch <- domain.ApprovalRejected:
		default:
		}
	}
	if count > 0 {
		g.hub.Publish("metrics.updated", map[string]any{"reason": "approvals.invalidated"})
	}
	return count, nil
}

// Pending returns pending, unexpired approvals. Expired rows are updated first.
func (g *Gate) Pending(ctx context.Context) ([]domain.Approval, error) {
	now := g.nowFn()
	if err := g.st.ExpireApprovals(ctx, now); err != nil {
		return nil, err
	}
	return g.st.ListApprovals(ctx, domain.ApprovalFilter{Status: domain.ApprovalPending, Limit: 100})
}

// Expire marks pending approvals past their deadline as expired. Safe to call periodically.
func (g *Gate) Expire(ctx context.Context) error {
	now := g.nowFn()
	expired := 0
	// Count approvals that expire in this pass so subscribers can refresh metrics.
	// Waiting requests also own timers, so they notice expiry even without this pass.
	rows, err := g.st.ListApprovals(ctx, domain.ApprovalFilter{Status: domain.ApprovalPending, Limit: 500})
	if err != nil {
		return err
	}
	for _, a := range rows {
		if !now.Before(a.ExpiresAt) {
			expired++
		}
	}
	if err := g.st.ExpireApprovals(ctx, now); err != nil {
		return err
	}
	if expired > 0 {
		g.hub.Publish("metrics.updated", map[string]any{"reason": "approvals.expired"})
	}
	return nil
}
