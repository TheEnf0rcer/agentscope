package approval

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/TheEnf0rcer/agentscope/internal/domain"
	"github.com/TheEnf0rcer/agentscope/internal/events"
	"github.com/TheEnf0rcer/agentscope/internal/store"
)

func TestInvalidateAgentFindsPendingApprovalsBeyondGlobalLimit(t *testing.T) {
	ctx := context.Background()
	st, err := store.OpenSQLite(":memory:")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	now := time.Now().UTC()
	// Fill more than one page of pending approvals for other agents first, so the target
	// agent's approval is not in the first 500 rows returned by a global listing.
	for i := 0; i < 505; i++ {
		a := &domain.Approval{
			ID: fmt.Sprintf("app_other_%03d", i), AgentID: "other-agent", SessionID: "sess-other",
			ServerID: "srv", ToolName: "email.send_email", Risk: domain.RiskMedium, Reason: "synthetic",
			Status: domain.ApprovalPending, RequestedAt: now, ExpiresAt: now.Add(time.Hour),
		}
		if err := st.CreateApproval(ctx, a); err != nil {
			t.Fatalf("create other approval %d: %v", i, err)
		}
	}
	target := &domain.Approval{
		ID: "app_target", AgentID: "target-agent", SessionID: "sess-target",
		ServerID: "srv", ToolName: "email.send_email", Risk: domain.RiskMedium, Reason: "synthetic",
		Status: domain.ApprovalPending, RequestedAt: now, ExpiresAt: now.Add(time.Hour),
	}
	if err := st.CreateApproval(ctx, target); err != nil {
		t.Fatalf("create target approval: %v", err)
	}
	gate := NewGate(st, events.NewHub())
	count, err := gate.InvalidateAgent(ctx, "target-agent", "credential revoked")
	if err != nil {
		t.Fatalf("invalidate: %v", err)
	}
	if count != 1 {
		t.Fatalf("invalidated %d approvals, want 1", count)
	}
	got, err := st.GetApproval(ctx, target.ID)
	if err != nil {
		t.Fatalf("get target approval: %v", err)
	}
	if got.Status != domain.ApprovalRejected || len(got.Note) < len("invalidated:") || got.Note[:len("invalidated:")] != "invalidated:" {
		t.Fatalf("target approval = %+v", got)
	}
	others, err := st.ListApprovals(ctx, domain.ApprovalFilter{Status: domain.ApprovalPending, AgentID: "other-agent", Limit: 1})
	if err != nil {
		t.Fatalf("list other approvals: %v", err)
	}
	if len(others) != 1 || others[0].Status != domain.ApprovalPending {
		t.Fatalf("other agent approval changed: %+v", others)
	}
}
