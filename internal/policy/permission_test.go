package policy

import (
	"testing"

	"github.com/TheEnf0rcer/agentscope/internal/domain"
)

func TestExplainUsesPolicyNotToolNames(t *testing.T) {
	eng, err := NewEngine("../../config/policy.yaml", nil)
	if err != nil {
		t.Fatalf("load policy: %v", err)
	}
	snap := eng.Snapshot()
	hash := snap.Hash

	read := Explain(snap, ToolMeta{ServerID: "s", Name: "docs.read", Destination: "mock-docs.local", OwnerRisk: "low", ReadOnly: true}, "intern")
	if read.State != domain.PermissionConditional || read.Decision != domain.PermissionDecisionAllow {
		t.Fatalf("docs.read for intern = %s/%s, want conditional/allow", read.State, read.Decision)
	}
	if read.PolicyVersion != hash || read.Role != "intern" || len(read.Conditions) == 0 || read.Rule != "role: intern" {
		t.Fatalf("docs.read explanation incomplete: %+v", read)
	}
	foundRateCondition := false
	for _, c := range read.Conditions {
		if c.Code == "rate_limit_default" && c.EffectIfUnmet == domain.EffectDeny {
			foundRateCondition = true
		}
	}
	if !foundRateCondition {
		t.Fatalf("missing session state condition: %+v", read.Conditions)
	}

	denied := Explain(snap, ToolMeta{ServerID: "s", Name: "email.send_email", Destination: "mock-email.local", OwnerRisk: "high"}, "intern")
	if denied.State != domain.PermissionDenied || denied.Decision != domain.PermissionDecisionDeny {
		t.Fatalf("email.send_email for intern = %s/%s", denied.State, denied.Decision)
	}

	admin := Explain(snap, ToolMeta{ServerID: "s", Name: "crm.export_customers", Destination: "mock-crm.local", OwnerRisk: "critical"}, "admin")
	if admin.State != domain.PermissionDenied || admin.Rule != "tools.deny: crm.export_*" {
		t.Fatalf("explicit deny = %+v", admin)
	}

	approval := Explain(snap, ToolMeta{ServerID: "s", Name: "email.send_email", Destination: "mock-email.local", OwnerRisk: "high"}, "analyst")
	if approval.Decision != domain.PermissionDecisionRequireApproval || approval.State != domain.PermissionConditional {
		t.Fatalf("approval decision = %s/%s", approval.State, approval.Decision)
	}
	if approval.PolicyEffect != domain.EffectRequireApproval || approval.Rule != "tool_rules.email.send_email.require_approval" {
		t.Fatalf("approval rule = %q effect=%q", approval.Rule, approval.PolicyEffect)
	}
	foundArgSchema := false
	for _, c := range approval.Conditions {
		if c.Code == "arguments_schema" && c.EffectIfUnmet == domain.EffectDeny {
			foundArgSchema = true
		}
	}
	if !foundArgSchema {
		t.Fatalf("email.send_email missing argument schema condition: %+v", approval.Conditions)
	}
	withSchema := Explain(snap, ToolMeta{ServerID: "s", Name: "docs.read", InputSchema: []byte(`{"type":"object","properties":{"query":{"type":"string"}}}`)}, "analyst")
	foundAdvertised := false
	for _, c := range withSchema.Conditions {
		if c.Code == "advertised_input_schema" {
			foundAdvertised = true
		}
	}
	if !foundAdvertised {
		t.Fatalf("advertised input schema condition missing: %+v", withSchema.Conditions)
	}

	// A harmless-sounding tool name must not be inferred as allowed.
	unknownTool := Explain(snap, ToolMeta{ServerID: "s", Name: "safe.read_only", OwnerRisk: "low", ReadOnly: true}, "analyst")
	if unknownTool.State != domain.PermissionDenied || unknownTool.Rule != "tools.allow" {
		t.Fatalf("unknown tool should be denied by the global allowlist: %+v", unknownTool)
	}
	// Globally allowlisted but not granted to the role; low-risk metadata must not lift the role allowlist.
	notForRole := Explain(snap, ToolMeta{ServerID: "s", Name: "infra.restart_service", OwnerRisk: "low", ReadOnly: true}, "analyst")
	if notForRole.State != domain.PermissionDenied || notForRole.Rule != "roles.analyst.allow" {
		t.Fatalf("role allowlist should deny infra.restart_service for analyst: %+v", notForRole)
	}

	noRole := Explain(snap, ToolMeta{ServerID: "s", Name: "docs.read"}, "ghost")
	if noRole.State != domain.PermissionUnknown || noRole.Decision != domain.PermissionDecisionUnknown || noRole.Rule != "roles" {
		t.Fatalf("unknown role = %+v", noRole)
	}
	emptyRole := Explain(snap, ToolMeta{ServerID: "s", Name: "docs.read"}, "")
	if emptyRole.State != domain.PermissionUnknown {
		t.Fatalf("empty role = %+v", emptyRole)
	}

	mem := Explain(snap, ToolMeta{ServerID: "s", Name: "memory.read", Destination: "mock-memory.local", OwnerRisk: "low", ReadOnly: true}, "analyst")
	codes := map[string]bool{}
	for _, c := range mem.Conditions {
		codes[c.Code] = true
	}
	if !codes["session_binding"] || mem.State != domain.PermissionConditional {
		t.Fatalf("memory.read should report session binding condition: %+v", mem)
	}
}

func minimalSnapshot(mode string) *Snapshot {
	return &Snapshot{
		Hash: "policy-v-test",
		Policy: Policy{
			Mode:  mode,
			Roles: map[string]RolePolicy{"reader": {Allow: []string{"safe.read", "safe.write"}}},
			Tools: ToolsPolicy{Deny: []string{"banned.*"}},
			Approval: ApprovalPolicy{
				Tools: []string{"safe.write"},
			},
			Sessions: SessionsPolicy{AllowedRoles: []string{"reader"}},
		},
	}
}

func TestExplainUnconditionalStatesAndModes(t *testing.T) {
	readMeta := ToolMeta{ServerID: "s", Name: "safe.read", ReadOnly: true}
	writeMeta := ToolMeta{ServerID: "s", Name: "safe.write", ReadOnly: true}

	enforce := minimalSnapshot(domain.ModeEnforce)
	allowed := Explain(enforce, readMeta, "reader")
	if allowed.State != domain.PermissionAllowed || allowed.Decision != domain.PermissionDecisionAllow || len(allowed.Conditions) != 0 {
		t.Fatalf("allowed cell = %+v", allowed)
	}
	if allowed.Rule != "role: reader" || allowed.PolicyVersion != "policy-v-test" || allowed.PolicyMode != domain.ModeEnforce {
		t.Fatalf("allowed cell fields = %+v", allowed)
	}
	approval := Explain(enforce, writeMeta, "reader")
	if approval.State != domain.PermissionApprovalRequired || approval.Decision != domain.PermissionDecisionRequireApproval {
		t.Fatalf("approval cell = %+v", approval)
	}
	denied := Explain(enforce, ToolMeta{ServerID: "s", Name: "banned.thing", ReadOnly: true}, "reader")
	if denied.State != domain.PermissionDenied || denied.Rule != "tools.deny: banned.*" {
		t.Fatalf("denied cell = %+v", denied)
	}

	observe := minimalSnapshot(domain.ModeObserve)
	observeDenied := Explain(observe, ToolMeta{ServerID: "s", Name: "banned.thing", ReadOnly: true}, "reader")
	if observeDenied.State != domain.PermissionAllowed || observeDenied.Decision != domain.PermissionDecisionAllow || observeDenied.PolicyEffect != domain.EffectDeny {
		t.Fatalf("observe mode denied cell = %+v", observeDenied)
	}
	if observeDenied.PolicyMode != domain.ModeObserve || observeDenied.Rule == "" {
		t.Fatalf("observe mode metadata = %+v", observeDenied)
	}

	requireMode := minimalSnapshot(domain.ModeRequireApprove)
	modeCell := Explain(requireMode, readMeta, "reader")
	if modeCell.State != domain.PermissionApprovalRequired || modeCell.Decision != domain.PermissionDecisionRequireApproval || modeCell.Rule != "mode: require_approval" {
		t.Fatalf("require_approval mode cell = %+v", modeCell)
	}

	condSnap := minimalSnapshot(domain.ModeEnforce)
	condSnap.Policy.UntrustedContent = UntrustedContentPolicy{Action: domain.EffectDeny, AppliesTo: "all_tools"}
	cond := Explain(condSnap, ToolMeta{ServerID: "s", Name: "safe.read", ReadOnly: true}, "reader")
	if cond.State != domain.PermissionConditional || cond.Decision != domain.PermissionDecisionAllow {
		t.Fatalf("conditional cell = %+v", cond)
	}
	if len(cond.Conditions) != 1 || cond.Conditions[0].Code != "untrusted_content" {
		t.Fatalf("conditional conditions = %+v", cond.Conditions)
	}
}
