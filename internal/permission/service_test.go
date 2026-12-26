package permission

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/TheEnf0rcer/agentscope/internal/domain"
	"github.com/TheEnf0rcer/agentscope/internal/policy"
	"github.com/TheEnf0rcer/agentscope/internal/store"
)

func cell(agent, tool, state, decision string) domain.PermissionCell {
	return domain.PermissionCell{
		AgentID: agent, AgentName: "Agent " + agent, Role: "analyst", Tool: tool, ServerID: "srv",
		State: state, Decision: decision, PolicyVersion: "v1",
	}
}

func matrixOf(agents []domain.PermissionAgent, cells ...domain.PermissionCell) domain.PermissionMatrix {
	tools := []domain.PermissionTool{}
	seen := map[string]bool{}
	for _, c := range cells {
		if !seen[c.ServerID+"\x00"+c.Tool] {
			seen[c.ServerID+"\x00"+c.Tool] = true
			tools = append(tools, domain.PermissionTool{ServerID: c.ServerID, Name: c.Tool})
		}
	}
	return domain.PermissionMatrix{PolicyVersion: "v1", Agents: agents, Tools: tools, Cells: cells}
}

func TestDiffMatricesClassifiesEveryChangeKind(t *testing.T) {
	agent := domain.PermissionAgent{ID: "a1", Name: "Agent a1", Role: "analyst", Enabled: true}
	prev := matrixOf([]domain.PermissionAgent{agent},
		cell("a1", "t.approval_removed", domain.PermissionApprovalRequired, domain.PermissionDecisionRequireApproval),
		cell("a1", "t.newly_allowed", domain.PermissionDenied, domain.PermissionDecisionDeny),
		cell("a1", "t.newly_denied", domain.PermissionAllowed, domain.PermissionDecisionAllow),
		cell("a1", "t.newly_approval", domain.PermissionAllowed, domain.PermissionDecisionAllow),
		cell("a1", "t.cond_changed", domain.PermissionConditional, domain.PermissionDecisionAllow),
		cell("a1", "t.unknown", domain.PermissionAllowed, domain.PermissionDecisionAllow),
		cell("a1", "t.same", domain.PermissionAllowed, domain.PermissionDecisionAllow),
		cell("a1", "t.cond_same_state", domain.PermissionConditional, domain.PermissionDecisionAllow),
	)
	next := matrixOf([]domain.PermissionAgent{agent},
		cell("a1", "t.approval_removed", domain.PermissionAllowed, domain.PermissionDecisionAllow),
		cell("a1", "t.newly_allowed", domain.PermissionAllowed, domain.PermissionDecisionAllow),
		cell("a1", "t.newly_denied", domain.PermissionDenied, domain.PermissionDecisionDeny),
		cell("a1", "t.newly_approval", domain.PermissionApprovalRequired, domain.PermissionDecisionRequireApproval),
		cell("a1", "t.cond_changed", domain.PermissionDenied, domain.PermissionDecisionDeny),
		cell("a1", "t.unknown", domain.PermissionUnknown, domain.PermissionDecisionUnknown),
		cell("a1", "t.same", domain.PermissionAllowed, domain.PermissionDecisionAllow),
		func() domain.PermissionCell {
			c := cell("a1", "t.cond_same_state", domain.PermissionConditional, domain.PermissionDecisionAllow)
			c.Conditions = []domain.PermissionCondition{{Code: "untrusted_content", Description: "x", EffectIfUnmet: domain.EffectDeny}}
			return c
		}(),
	)
	changes := DiffMatrices(prev, next)
	byTool := map[string]domain.PermissionChange{}
	for _, c := range changes {
		byTool[c.Tool] = c
	}
	want := map[string]string{
		"t.approval_removed": domain.DriftApprovalRemoved,
		"t.newly_allowed":    domain.DriftNewlyAllowed,
		"t.newly_denied":     domain.DriftNewlyDenied,
		"t.newly_approval":   domain.DriftNewlyRequireApproval,
		"t.cond_changed":     domain.DriftConditionalChanged,
		"t.unknown":          domain.DriftUnknown,
		"t.cond_same_state":  domain.DriftConditionalChanged,
	}
	if _, ok := byTool["t.same"]; ok {
		t.Fatal("unchanged cell reported as drift")
	}
	if len(changes) != len(want) {
		t.Fatalf("changes = %d, want %d: %+v", len(changes), len(want), changes)
	}
	for tool, kind := range want {
		ch, ok := byTool[tool]
		if !ok {
			t.Fatalf("missing drift for %s", tool)
		}
		if ch.Kind != kind {
			t.Fatalf("%s kind = %s, want %s", tool, ch.Kind, kind)
		}
		if ch.Explanation == "" || ch.PolicyVersion == "" {
			t.Fatalf("%s missing explanation or version: %+v", tool, ch)
		}
	}
	if byTool["t.cond_changed"].PreviousState != domain.PermissionConditional || byTool["t.cond_changed"].NewState != domain.PermissionDenied {
		t.Fatalf("state transition not preserved: %+v", byTool["t.cond_changed"])
	}
}

func TestDiffMatricesAddedAndRemovedObjectsAreUnknown(t *testing.T) {
	a1 := domain.PermissionAgent{ID: "a1", Name: "One", Role: "analyst"}
	a2 := domain.PermissionAgent{ID: "a2", Name: "Two", Role: "intern"}
	prev := matrixOf([]domain.PermissionAgent{a1},
		cell("a1", "t.keep", domain.PermissionDenied, domain.PermissionDecisionDeny),
		cell("a1", "t.removed", domain.PermissionDenied, domain.PermissionDecisionDeny),
	)
	next := matrixOf([]domain.PermissionAgent{a1, a2},
		cell("a1", "t.keep", domain.PermissionDenied, domain.PermissionDecisionDeny),
		cell("a1", "t.added", domain.PermissionAllowed, domain.PermissionDecisionAllow),
		cell("a2", "t.keep", domain.PermissionDenied, domain.PermissionDecisionDeny),
		cell("a2", "t.added", domain.PermissionAllowed, domain.PermissionDecisionAllow),
	)
	changes := DiffMatrices(prev, next)
	kinds := map[string]int{}
	for _, c := range changes {
		kinds[c.Kind]++
		if c.Kind != domain.DriftUnknown {
			t.Fatalf("added/removed object change should be unknown: %+v", c)
		}
	}
	if kinds[domain.DriftUnknown] != 3 {
		t.Fatalf("expected 3 unknown structural changes (agent_added, tool_added, tool_removed), got %+v", changes)
	}
	changeNames := map[string]bool{}
	for _, c := range changes {
		changeNames[c.Change] = true
	}
	for _, want := range []string{"agent_added", "tool_added", "tool_removed"} {
		if !changeNames[want] {
			t.Fatalf("missing structural change %s: %+v", want, changes)
		}
	}
	prev2 := matrixOf([]domain.PermissionAgent{a1, a2}, cell("a2", "t.keep", domain.PermissionDenied, domain.PermissionDecisionDeny))
	next2 := matrixOf([]domain.PermissionAgent{a1}, cell("a1", "t.keep", domain.PermissionDenied, domain.PermissionDecisionDeny))
	removedAgent := DiffMatrices(prev2, next2)
	found := false
	for _, c := range removedAgent {
		if c.Change == "agent_removed" && c.AgentID == "a2" {
			found = true
		}
	}
	if !found {
		t.Fatalf("agent_removed change missing: %+v", removedAgent)
	}
}

func TestSnapshotVersioningAndDriftWithoutUpstreamCalls(t *testing.T) {
	st, err := store.OpenSQLite(":memory:")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	pol, err := policy.NewEngine("../../config/policy.yaml", nil)
	if err != nil {
		t.Fatalf("policy: %v", err)
	}
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	svc := NewService(st, pol, nil, slog.New(slog.NewTextHandler(io.Discard, nil)), func() time.Time { return now })
	ctx := context.Background()
	for _, name := range []string{"docs.read", "email.send_email"} {
		if err := st.UpsertTool(ctx, &domain.Tool{
			ServerID: "srv", Name: name, Description: name, InputSchema: json.RawMessage(`{}`),
			ReadOnly: name == "docs.read", Destination: "mock-docs.local", OwnerRisk: domain.RiskLow,
		}); err != nil {
			t.Fatalf("upsert tool: %v", err)
		}
	}
	agent := &domain.RegisteredAgent{ID: "agt_1", Name: "Agent One", Enabled: true, Registered: true, Role: "analyst"}
	if err := st.CreateRegisteredAgent(ctx, agent); err != nil {
		t.Fatalf("create agent: %v", err)
	}
	if snap, err := svc.EnsureBaseline(ctx); err != nil || snap == nil {
		t.Fatalf("baseline: snap=%v err=%v", snap, err)
	}
	if snap, err := svc.EnsureBaseline(ctx); err != nil || snap != nil {
		t.Fatalf("second baseline should be skipped: snap=%v err=%v", snap, err)
	}
	matrix, err := svc.Matrix(ctx)
	if err != nil {
		t.Fatalf("matrix: %v", err)
	}
	if matrix.PolicyVersion != pol.Snapshot().Hash || len(matrix.Tools) != 2 || len(matrix.Agents) != 1 {
		t.Fatalf("matrix shape: %+v", matrix)
	}
	if len(matrix.Cells) != 2 {
		t.Fatalf("cells = %d, want 2", len(matrix.Cells))
	}
	if matrix.Summary[domain.PermissionConditional] != 2 {
		t.Fatalf("summary = %+v", matrix.Summary)
	}

	// Change the agent role; the next snapshot must carry drift against the previous one.
	agent.Role = "intern"
	if err := st.UpdateRegisteredAgent(ctx, agent); err != nil {
		t.Fatalf("update role: %v", err)
	}
	now = now.Add(time.Minute)
	snap, err := svc.RecordSnapshot(ctx, "agent.updated", "operator", "Operator", "agt_1")
	if err != nil {
		t.Fatalf("record snapshot: %v", err)
	}
	if snap.PreviousPolicyVersion != pol.Snapshot().Hash || snap.Trigger != "agent.updated" || snap.ActorID != "operator" || snap.AgentID != "agt_1" {
		t.Fatalf("snapshot metadata = %+v", snap)
	}
	if len(snap.Changes) == 0 {
		t.Fatal("expected drift changes after role change")
	}
	for _, ch := range snap.Changes {
		if ch.Tool != "email.send_email" || ch.Kind != domain.DriftConditionalChanged {
			t.Fatalf("unexpected drift after role change: %+v", snap.Changes)
		}
	}
	if snap.Counts[domain.DriftConditionalChanged] != 1 || snap.Counts["total"] != 1 {
		t.Fatalf("snapshot counts = %+v", snap.Counts)
	}
	drift, err := svc.Drift(ctx, 10)
	if err != nil {
		t.Fatalf("drift: %v", err)
	}
	if len(drift) != 2 || drift[0].ID != snap.ID {
		t.Fatalf("drift list = %+v", drift)
	}
	if drift[0].Matrix != nil {
		t.Fatal("drift list should not include stored matrix blobs")
	}
	fetched, err := st.GetPermissionSnapshot(ctx, snap.ID)
	if err != nil || len(fetched.Matrix) == 0 {
		t.Fatalf("snapshot fetch: err=%v matrix=%d", err, len(fetched.Matrix))
	}
	// Audit entries must exist for both snapshot creations.
	entries, err := st.ListAuditEntries(ctx, domain.AuditFilter{Action: domain.AuditPermissionSnapshotCreate, Limit: 10})
	if err != nil || len(entries) != 2 {
		t.Fatalf("snapshot audit entries = %d err=%v", len(entries), err)
	}
}
