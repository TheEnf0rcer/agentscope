// Package permission computes the permission matrix from the active policy and the
// registered agent registry, and stores versioned snapshots with permission drift.
// Computation is pure: no upstream tool is ever called.
package permission

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/TheEnf0rcer/agentscope/internal/auditlog"
	"github.com/TheEnf0rcer/agentscope/internal/domain"
	"github.com/TheEnf0rcer/agentscope/internal/events"
	"github.com/TheEnf0rcer/agentscope/internal/ids"
	"github.com/TheEnf0rcer/agentscope/internal/policy"
	"github.com/TheEnf0rcer/agentscope/internal/store"
)

// Service computes matrices and records snapshots.
type Service struct {
	st  store.Store
	pol *policy.Engine
	hub *events.Hub
	log *slog.Logger
	now func() time.Time
	mu  sync.Mutex
}

// NewService creates a permission service. A nil nowFn uses time.Now.
func NewService(st store.Store, pol *policy.Engine, hub *events.Hub, log *slog.Logger, nowFn func() time.Time) *Service {
	if nowFn == nil {
		nowFn = time.Now
	}
	if log == nil {
		log = slog.Default()
	}
	return &Service{st: st, pol: pol, hub: hub, log: log, now: nowFn}
}

// ComputeMatrix builds the matrix for the given snapshot, tools, and registered agents.
func ComputeMatrix(snap *policy.Snapshot, tools []domain.Tool, agents []domain.RegisteredAgent, now time.Time) domain.PermissionMatrix {
	matrix := domain.PermissionMatrix{
		GeneratedAt: now.UTC(), Tools: []domain.PermissionTool{}, Agents: []domain.PermissionAgent{},
		Cells: []domain.PermissionCell{}, Summary: map[string]int{
			domain.PermissionAllowed: 0, domain.PermissionDenied: 0, domain.PermissionApprovalRequired: 0,
			domain.PermissionConditional: 0, domain.PermissionUnknown: 0,
		},
	}
	if snap != nil {
		matrix.PolicyVersion = snap.Hash
		matrix.PolicyMode = snap.Policy.Mode
	}
	sortedTools := append([]domain.Tool(nil), tools...)
	sort.SliceStable(sortedTools, func(i, j int) bool {
		if sortedTools[i].Name != sortedTools[j].Name {
			return sortedTools[i].Name < sortedTools[j].Name
		}
		return sortedTools[i].ServerID < sortedTools[j].ServerID
	})
	for _, t := range sortedTools {
		matrix.Tools = append(matrix.Tools, domain.PermissionTool{
			ServerID: t.ServerID, ServerName: t.ServerName, Name: t.Name, Description: t.Description,
			ReadOnly: t.ReadOnly, OwnerRisk: t.OwnerRisk, Destination: t.Destination,
		})
	}
	sortedAgents := append([]domain.RegisteredAgent(nil), agents...)
	sort.SliceStable(sortedAgents, func(i, j int) bool {
		if !strings.EqualFold(sortedAgents[i].Name, sortedAgents[j].Name) {
			return strings.ToLower(sortedAgents[i].Name) < strings.ToLower(sortedAgents[j].Name)
		}
		return sortedAgents[i].ID < sortedAgents[j].ID
	})
	for _, a := range sortedAgents {
		a.RefreshStatus(now)
		matrix.Agents = append(matrix.Agents, domain.PermissionAgent{ID: a.ID, Name: a.Name, Role: a.Role, Enabled: a.Enabled, Status: a.Status})
		for _, t := range sortedTools {
			exp := policy.Explain(snap, policy.ToolMeta{
				ServerID: t.ServerID, Name: t.Name, Destination: t.Destination, OwnerRisk: t.OwnerRisk,
				ReadOnly: t.ReadOnly, InputSchema: t.InputSchema,
			}, a.Role)
			cell := domain.PermissionCell{
				AgentID: a.ID, AgentName: a.Name, AgentEnabled: a.Enabled, Role: a.Role,
				Tool: t.Name, ServerID: t.ServerID, State: exp.State, Decision: exp.Decision, PolicyEffect: exp.PolicyEffect,
				Rule: exp.Rule, Explanation: exp.Explanation, Conditions: exp.Conditions,
				PolicyVersion: exp.PolicyVersion, PolicyMode: exp.PolicyMode,
			}
			if cell.Conditions == nil {
				cell.Conditions = []domain.PermissionCondition{}
			}
			matrix.Cells = append(matrix.Cells, cell)
			matrix.Summary[cell.State]++
		}
	}
	return matrix
}

// Matrix computes the live matrix from the active policy and registered agents.
func (s *Service) Matrix(ctx context.Context) (domain.PermissionMatrix, error) {
	snap := s.pol.Snapshot()
	tools, err := s.st.ListTools(ctx)
	if err != nil {
		return domain.PermissionMatrix{}, err
	}
	agents, err := s.st.ListRegisteredAgents(ctx)
	if err != nil {
		return domain.PermissionMatrix{}, err
	}
	return ComputeMatrix(snap, tools, agents, s.now()), nil
}

// RecordSnapshot computes the current matrix, diffs it against the latest stored
// snapshot, stores the result, broadcasts an update, and writes an audit entry.
func (s *Service) RecordSnapshot(ctx context.Context, trigger, actorID, actorName, agentID string) (*domain.PermissionSnapshot, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.recordLocked(ctx, trigger, actorID, actorName, agentID)
}

func (s *Service) recordLocked(ctx context.Context, trigger, actorID, actorName, agentID string) (*domain.PermissionSnapshot, error) {
	matrix, err := s.Matrix(ctx)
	if err != nil {
		return nil, err
	}
	matrixRaw, err := json.Marshal(matrix)
	if err != nil {
		return nil, err
	}
	changes := []domain.PermissionChange{}
	previousVersion := ""
	prev, err := s.st.LatestPermissionSnapshot(ctx)
	if err == nil {
		previousVersion = prev.PolicyVersion
		var prevMatrix domain.PermissionMatrix
		if len(prev.Matrix) > 0 && json.Unmarshal(prev.Matrix, &prevMatrix) == nil {
			changes = DiffMatrices(prevMatrix, matrix)
		}
	} else if !errors.Is(err, store.ErrNotFound) {
		return nil, err
	}
	now := s.now().UTC()
	snap := &domain.PermissionSnapshot{
		ID: ids.New("psn"), CreatedAt: now, PolicyVersion: matrix.PolicyVersion, PolicyMode: matrix.PolicyMode,
		PreviousPolicyVersion: previousVersion, Trigger: trigger, ActorID: actorID, ActorName: actorName, AgentID: agentID,
		Counts: store.SummarizeChanges(changes), Changes: changes, Matrix: matrixRaw,
	}
	if err := s.st.CreatePermissionSnapshot(ctx, snap); err != nil {
		return nil, err
	}
	if s.hub != nil {
		s.hub.Publish("permission.updated", map[string]any{
			"snapshot_id": snap.ID, "trigger": trigger, "policy_version": snap.PolicyVersion, "changes_total": len(changes),
		})
	}
	details := map[string]any{
		"snapshot_id": snap.ID, "trigger": trigger, "policy_version": matrix.PolicyVersion,
		"previous_policy_version": previousVersion, "policy_mode": matrix.PolicyMode,
		"changes_total": len(changes), "counts": snap.Counts,
	}
	if agentID != "" {
		details["agent_id"] = agentID
	}
	auditlog.Write(ctx, s.st, s.hub, s.log, now, auditlog.Record{
		Actor: actorFromTrigger(actorID, actorName), Action: domain.AuditPermissionSnapshotCreate,
		TargetType: "permission_snapshot", TargetID: snap.ID,
		Summary: fmt.Sprintf("Permission snapshot %s created (%s)", snap.ID, trigger), Details: details,
	})
	return snap, nil
}

// EnsureBaseline records a startup snapshot when none exists, the active policy hash
// changed, or the computed matrix differs from the latest stored snapshot (for example
// after configured or observed tool metadata changed between restarts).
func (s *Service) EnsureBaseline(ctx context.Context) (*domain.PermissionSnapshot, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	snap := s.pol.Snapshot()
	latest, err := s.st.LatestPermissionSnapshot(ctx)
	if err == nil && latest.PolicyVersion == snap.Hash {
		if len(latest.Matrix) > 0 {
			current, merr := s.Matrix(ctx)
			if merr != nil {
				return nil, merr
			}
			var previous domain.PermissionMatrix
			if json.Unmarshal(latest.Matrix, &previous) == nil && samePermissionMatrix(previous, current) {
				return nil, nil
			}
			return s.recordLocked(ctx, "inventory.changed", "system", "system", "")
		}
		return nil, nil
	}
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return nil, err
	}
	return s.recordLocked(ctx, "startup", "system", "system", "")
}

// samePermissionMatrix compares the parts of two matrices that permission drift depends
// on. GeneratedAt and summary counters are ignored.
func samePermissionMatrix(a, b domain.PermissionMatrix) bool {
	if a.PolicyVersion != b.PolicyVersion || a.PolicyMode != b.PolicyMode || len(a.Tools) != len(b.Tools) || len(a.Agents) != len(b.Agents) || len(a.Cells) != len(b.Cells) {
		return false
	}
	for i := range a.Tools {
		if a.Tools[i] != b.Tools[i] {
			return false
		}
	}
	for i := range a.Agents {
		if a.Agents[i] != b.Agents[i] {
			return false
		}
	}
	for i := range a.Cells {
		ac, bc := a.Cells[i], b.Cells[i]
		if ac.AgentID != bc.AgentID || ac.AgentName != bc.AgentName || ac.AgentEnabled != bc.AgentEnabled || ac.Role != bc.Role ||
			ac.Tool != bc.Tool || ac.ServerID != bc.ServerID || ac.State != bc.State || ac.Decision != bc.Decision ||
			ac.PolicyEffect != bc.PolicyEffect || ac.Rule != bc.Rule || ac.Explanation != bc.Explanation ||
			ac.PolicyVersion != bc.PolicyVersion || ac.PolicyMode != bc.PolicyMode || len(ac.Conditions) != len(bc.Conditions) {
			return false
		}
		for j := range ac.Conditions {
			if ac.Conditions[j] != bc.Conditions[j] {
				return false
			}
		}
	}
	return true
}

// Drift returns stored snapshots newest first, each with its drift entries and counts.
func (s *Service) Drift(ctx context.Context, limit int) ([]domain.PermissionSnapshot, error) {
	return s.st.ListPermissionSnapshots(ctx, limit)
}

func actorFromTrigger(id, name string) auditlog.Actor {
	if id == "" {
		id, name = "system", "system"
	}
	if name == "" {
		name = id
	}
	a := auditlog.Actor{ID: id, Name: name, Verified: true, Source: domain.ActorSourceSystem}
	if id != "system" {
		a.Source = domain.ActorSourceOperatorSess
		if id == "operator" {
			a.Source = domain.ActorSourceOperatorToken
		}
	}
	return a
}

func conditionKey(conds []domain.PermissionCondition) string {
	parts := make([]string, 0, len(conds))
	for _, c := range conds {
		parts = append(parts, c.Code+":"+c.EffectIfUnmet)
	}
	sort.Strings(parts)
	return strings.Join(parts, ",")
}

// DiffMatrices calculates permission drift from one matrix to the next. It never calls
// upstream tools. Added or removed agents and tools become unresolved (unknown) changes.
func DiffMatrices(prev, next domain.PermissionMatrix) []domain.PermissionChange {
	changes := []domain.PermissionChange{}
	prevAgents := map[string]domain.PermissionAgent{}
	for _, a := range prev.Agents {
		prevAgents[a.ID] = a
	}
	nextAgents := map[string]domain.PermissionAgent{}
	for _, a := range next.Agents {
		nextAgents[a.ID] = a
	}
	prevTools := map[string]domain.PermissionTool{}
	for _, t := range prev.Tools {
		prevTools[t.ServerID+"\x00"+t.Name] = t
	}
	nextTools := map[string]domain.PermissionTool{}
	for _, t := range next.Tools {
		nextTools[t.ServerID+"\x00"+t.Name] = t
	}

	agentIDs := make([]string, 0, len(prevAgents)+len(nextAgents))
	seenAgent := map[string]bool{}
	for id := range prevAgents {
		seenAgent[id] = true
		agentIDs = append(agentIDs, id)
	}
	for id := range nextAgents {
		if !seenAgent[id] {
			agentIDs = append(agentIDs, id)
		}
	}
	sort.Strings(agentIDs)
	for _, id := range agentIDs {
		p, inPrev := prevAgents[id]
		n, inNext := nextAgents[id]
		switch {
		case inPrev && !inNext:
			changes = append(changes, domain.PermissionChange{
				Kind: domain.DriftUnknown, Change: "agent_removed", AgentID: id, AgentName: p.Name, Role: p.Role,
				Explanation:   fmt.Sprintf("Agent %q was removed from the permission matrix; its previous permissions are unresolved.", p.Name),
				PolicyVersion: next.PolicyVersion,
			})
		case !inPrev && inNext:
			changes = append(changes, domain.PermissionChange{
				Kind: domain.DriftUnknown, Change: "agent_added", AgentID: id, AgentName: n.Name, Role: n.Role,
				Explanation:   fmt.Sprintf("Agent %q was added; there is no previous snapshot for this agent to compare.", n.Name),
				PolicyVersion: next.PolicyVersion,
			})
		}
	}

	toolKeys := make([]string, 0, len(prevTools)+len(nextTools))
	seenTool := map[string]bool{}
	for k := range prevTools {
		seenTool[k] = true
		toolKeys = append(toolKeys, k)
	}
	for k := range nextTools {
		if !seenTool[k] {
			toolKeys = append(toolKeys, k)
		}
	}
	sort.Strings(toolKeys)
	for _, k := range toolKeys {
		p, inPrev := prevTools[k]
		n, inNext := nextTools[k]
		switch {
		case inPrev && !inNext:
			changes = append(changes, domain.PermissionChange{
				Kind: domain.DriftUnknown, Change: "tool_removed", Tool: p.Name, ServerID: p.ServerID,
				Explanation:   fmt.Sprintf("Tool %q on server %q was removed from the inventory; its previous permissions are unresolved.", p.Name, p.ServerID),
				PolicyVersion: next.PolicyVersion,
			})
		case !inPrev && inNext:
			changes = append(changes, domain.PermissionChange{
				Kind: domain.DriftUnknown, Change: "tool_added", Tool: n.Name, ServerID: n.ServerID,
				Explanation:   fmt.Sprintf("Tool %q on server %q was added; there is no previous snapshot for this tool to compare.", n.Name, n.ServerID),
				PolicyVersion: next.PolicyVersion,
			})
		}
	}

	prevCells := map[string]domain.PermissionCell{}
	for _, c := range prev.Cells {
		prevCells[c.AgentID+"\x00"+c.ServerID+"\x00"+c.Tool] = c
	}
	nextCells := map[string]domain.PermissionCell{}
	for _, c := range next.Cells {
		nextCells[c.AgentID+"\x00"+c.ServerID+"\x00"+c.Tool] = c
	}
	cellKeys := make([]string, 0, len(prevCells)+len(nextCells))
	seenCell := map[string]bool{}
	for k := range prevCells {
		seenCell[k] = true
		cellKeys = append(cellKeys, k)
	}
	for k := range nextCells {
		if !seenCell[k] {
			cellKeys = append(cellKeys, k)
		}
	}
	sort.Strings(cellKeys)
	for _, k := range cellKeys {
		p, inPrev := prevCells[k]
		n, inNext := nextCells[k]
		if !inPrev || !inNext {
			// Cells for added or removed agents/tools are represented by the
			// unresolved agent_added/removed and tool_added/removed changes above.
			continue
		}
		if p.State == n.State && p.Decision == n.Decision && conditionKey(p.Conditions) == conditionKey(n.Conditions) {
			continue
		}
		kind := classifyDrift(p, n)
		explanation := fmt.Sprintf("Tool %q for agent %q changed from %s to %s (decision %s to %s). %s",
			n.Tool, n.AgentName, p.State, n.State, p.Decision, n.Decision, n.Explanation)
		changes = append(changes, domain.PermissionChange{
			Kind: kind, Change: "cell_changed", Tool: n.Tool, ServerID: n.ServerID, AgentID: n.AgentID, AgentName: n.AgentName,
			Role: n.Role, PreviousState: p.State, NewState: n.State, PreviousDecision: p.Decision, NewDecision: n.Decision,
			Rule: n.Rule, Explanation: explanation, PolicyVersion: n.PolicyVersion,
		})
	}
	return changes
}

func classifyDrift(prev, next domain.PermissionCell) string {
	ps, ns := prev.State, next.State
	switch {
	case ps == domain.PermissionApprovalRequired && ns == domain.PermissionAllowed:
		return domain.DriftApprovalRemoved
	case ns == domain.PermissionAllowed && ps != domain.PermissionAllowed && ps != domain.PermissionConditional:
		return domain.DriftNewlyAllowed
	case ns == domain.PermissionDenied && ps != domain.PermissionDenied && ps != domain.PermissionConditional:
		return domain.DriftNewlyDenied
	case ns == domain.PermissionApprovalRequired && ps != domain.PermissionApprovalRequired && ps != domain.PermissionConditional:
		return domain.DriftNewlyRequireApproval
	case ps == domain.PermissionConditional || ns == domain.PermissionConditional:
		return domain.DriftConditionalChanged
	case ns == domain.PermissionUnknown || ps == domain.PermissionUnknown:
		return domain.DriftUnknown
	default:
		return domain.DriftUnknown
	}
}
