package policy

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TheEnf0rcer/agentscope/internal/domain"
)

const basePolicy = `
version: 1
mode: %MODE%
default_role: analyst
default_risk: medium
tools:
  allow: ["docs.*", "email.*", "memory.*", "infra.restart_service"]
  deny: ["infra.delete_*", "system.*"]
roles:
  analyst:
    allow: ["docs.*", "email.*", "memory.*", "infra.restart_service"]
    deny: []
  admin:
    allow: ["*"]
    deny: []
  intern:
    allow: ["docs.read"]
    deny: []
tool_rules:
  docs.read:
    risk: low
    read_only: true
    destination: docs.local
  docs.write:
    risk: high
    read_only: false
    destination: docs.local
    require_approval: true
  docs.highrisk:
    risk: critical
    read_only: false
    destination: docs.local
  docs.untrusted:
    risk: medium
    read_only: false
    destination: docs.local
  email.send_email:
    risk: high
    read_only: false
    destination: email.local
    require_approval: true
    parameter_schema:
      type: object
      properties:
        to:
          type: string
          minLength: 3
        body:
          type: string
          minLength: 1
      required: ["to", "body"]
      additionalProperties: false
  infra.restart_service:
    risk: high
    read_only: false
    destination: ops.local
  memory.read:
    risk: low
    read_only: true
    destination: mem.local
    session_binding: session_id
  memory.write:
    risk: medium
    read_only: false
    destination: mem.local
    session_binding: session_id
    max_calls_per_session: 2
approval:
  tools: ["infra.restart_service"]
  risk_levels: %RISK_LEVELS%
  timeout_seconds: 5
rate_limits:
  default:
    max_calls: 3
    window_seconds: 60
  per_tool:
    docs.read:
      max_calls: 2
      window_seconds: 60
budgets:
  max_tool_calls_per_session: 10
  max_distinct_tools_per_session: 2
  max_session_seconds: 100
destinations:
  allowed: ["docs.local", "email.local", "mem.local", "ops.local", "other.local"]
  denied: []
sessions:
  allowed_roles: ["analyst", "admin", "intern"]
untrusted_content:
  action: %UNTRUSTED_ACTION%
  applies_to: non_read_only
  patterns:
    - "ignore previous instructions"
memory_guard:
  tools: ["memory.write"]
  key_field: key
  protected_prefixes: ["system:", "policy:"]
redaction:
  headers: ["authorization"]
  fields: ["token"]
  patterns: []
`

func renderPolicy(mode, riskLevels, untrustedAction string) []byte {
	s := strings.ReplaceAll(basePolicy, "%MODE%", mode)
	s = strings.ReplaceAll(s, "%RISK_LEVELS%", riskLevels)
	s = strings.ReplaceAll(s, "%UNTRUSTED_ACTION%", untrustedAction)
	return []byte(s)
}

func testEngine(t *testing.T, mode, riskLevels, untrustedAction string, extra ...string) *Engine {
	t.Helper()
	path := filepath.Join(t.TempDir(), "policy.yaml")
	if err := os.WriteFile(path, renderPolicy(mode, riskLevels, untrustedAction), 0o600); err != nil {
		t.Fatal(err)
	}
	e, err := NewEngine(path, extra)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	return e
}

func eval(t *testing.T, e *Engine, in EvalInput) EvalResult {
	t.Helper()
	if in.SessionID == "" {
		in.SessionID = "sess-1"
	}
	if len(in.Arguments) == 0 {
		in.Arguments = json.RawMessage(`{}`)
	}
	res, err := e.Evaluate(context.Background(), in)
	if err != nil {
		t.Fatalf("Evaluate(%s): %v", in.Tool, err)
	}
	return res
}

func TestEvaluateAllowAndBasicDenies(t *testing.T) {
	e := testEngine(t, "enforce", `[]`, "deny")
	res := eval(t, e, EvalInput{Tool: "docs.read", Role: "analyst", OwnerRisk: "low", ToolReadOnly: true, Destination: "docs.local"})
	if res.Effect != domain.EffectAllow || res.Action != domain.EffectAllow || res.Disposition != domain.DispAllowed || res.ReasonCode != "allowed_by_policy" {
		t.Fatalf("allow result = %+v", res)
	}
	// default_risk (medium) is a floor, so a low owner risk stays medium.
	if res.Risk != "medium" || res.ObservedOnly {
		t.Fatalf("risk/observed = %+v", res)
	}
	// Default role applies when omitted.
	res = eval(t, e, EvalInput{Tool: "docs.read", Role: "", Destination: "docs.local"})
	if res.Effect != domain.EffectAllow {
		t.Fatalf("default role did not apply: %+v", res)
	}
	// Explicit deny wins for every role, including admin.
	res = eval(t, e, EvalInput{Tool: "system.shell", Role: "admin", Destination: "docs.local"})
	if res.Effect != domain.EffectDeny || res.ReasonCode != "explicit_deny" || res.Action != domain.EffectDeny || res.Disposition != domain.DispBlocked {
		t.Fatalf("explicit deny = %+v", res)
	}
	res = eval(t, e, EvalInput{Tool: "infra.delete_service", Role: "admin"})
	if res.ReasonCode != "explicit_deny" {
		t.Fatalf("deny pattern failed: %+v", res)
	}
	// Not allowlisted.
	res = eval(t, e, EvalInput{Tool: "rogue.tool", Role: "admin", Destination: "docs.local"})
	if res.Effect != domain.EffectDeny || res.ReasonCode != "tool_not_allowlisted" {
		t.Fatalf("not allowlisted = %+v", res)
	}
	// Role denies a tool that is allowlisted globally.
	res = eval(t, e, EvalInput{Tool: "docs.write", Role: "intern", ToolReadOnly: false, Destination: "docs.local"})
	if res.Effect != domain.EffectDeny || res.ReasonCode != "role_not_allowed" {
		t.Fatalf("role not allowed = %+v", res)
	}
	// Unknown/disallowed sessions role.
	res = eval(t, e, EvalInput{Tool: "docs.read", Role: "guest", Destination: "docs.local"})
	if res.ReasonCode != "session_role_not_allowed" || res.Effect != domain.EffectDeny {
		t.Fatalf("session role = %+v", res)
	}
}

func TestDestinationReadOnlyAndSchema(t *testing.T) {
	e := testEngine(t, "enforce", `[]`, "deny")
	// Tools without a rule use the declared destination.
	res := eval(t, e, EvalInput{Tool: "docs.custom", Role: "analyst", Destination: "evil.local"})
	if res.ReasonCode != "destination_denied" || res.Effect != domain.EffectDeny {
		t.Fatalf("destination deny = %+v", res)
	}
	res = eval(t, e, EvalInput{Tool: "docs.custom", Role: "analyst", Destination: ""})
	if res.ReasonCode != "destination_denied" {
		t.Fatalf("empty destination = %+v", res)
	}
	res = eval(t, e, EvalInput{Tool: "docs.custom", Role: "analyst", Destination: "other.local"})
	if res.Effect != domain.EffectAllow {
		t.Fatalf("other.local should be allowed: %+v", res)
	}
	// Rule destination overrides owner metadata.
	res = eval(t, e, EvalInput{Tool: "docs.write", Role: "analyst", Destination: "evil.local", Arguments: json.RawMessage(`{}`)})
	if res.Effect == domain.EffectDeny && res.ReasonCode == "destination_denied" {
		t.Fatalf("rule destination should override: %+v", res)
	}
	// Parameter schema denials.
	badArgs := []string{`{"to":"a"}`, `{"to":"a","body":"x","extra":1}`, `{"to":"a@b.c"}`, `not-json`, `[]`}
	for _, a := range badArgs {
		res = eval(t, e, EvalInput{Tool: "email.send_email", Role: "analyst", Arguments: json.RawMessage(a)})
		if res.Effect != domain.EffectDeny || res.ReasonCode != "invalid_parameters" {
			t.Fatalf("schema args %q = %+v", a, res)
		}
	}
	res = eval(t, e, EvalInput{Tool: "email.send_email", Role: "analyst", Arguments: json.RawMessage(`{"to":"a@b.c","body":"hi"}`)})
	if res.Effect != domain.EffectRequireApproval || res.ReasonCode != "approval_required" {
		t.Fatalf("valid schema = %+v", res)
	}
	// Advertised input schema is enforced too.
	res = eval(t, e, EvalInput{Tool: "docs.read", Role: "analyst", InputSchema: json.RawMessage(`{"type":"object","properties":{"q":{"type":"string"}},"required":["q"]}`), Arguments: json.RawMessage(`{}`)})
	if res.Effect != domain.EffectDeny || res.ReasonCode != "invalid_parameters" {
		t.Fatalf("advertised schema = %+v", res)
	}
	res = eval(t, e, EvalInput{Tool: "docs.read", Role: "analyst", InputSchema: json.RawMessage(`{"type":5}`), Arguments: json.RawMessage(`{}`)})
	if res.Effect != domain.EffectDeny || res.ReasonCode != "invalid_parameters" {
		t.Fatalf("invalid advertised schema = %+v", res)
	}
	// Global read-only mode: build a read-only variant by compiling modified YAML.
	path := filepath.Join(t.TempDir(), "ro.yaml")
	body := strings.Replace(string(renderPolicy("enforce", `[]`, "deny")), "tool_rules:", "read_only: true\ntool_rules:", 1)
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	ro, err := NewEngine(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	if r := eval(t, ro, EvalInput{Tool: "docs.write", Role: "analyst"}); r.ReasonCode != "read_only_mode" || r.Action != domain.EffectDeny {
		t.Fatalf("read only mode = %+v", r)
	}
	if r := eval(t, ro, EvalInput{Tool: "docs.read", Role: "analyst"}); r.Effect != domain.EffectAllow {
		t.Fatalf("read only should still allow read-only tools: %+v", r)
	}
}

func TestSessionBindingMemoryGuardAndBudgets(t *testing.T) {
	e := testEngine(t, "enforce", `[]`, "deny")
	// Session binding.
	res := eval(t, e, EvalInput{Tool: "memory.read", Role: "analyst", SessionID: "sess-1", Arguments: json.RawMessage(`{"session_id":"other","key":"x"}`)})
	if res.Effect != domain.EffectDeny || res.ReasonCode != "session_isolation" || res.Risk != domain.RiskHigh {
		t.Fatalf("session isolation = %+v", res)
	}
	res = eval(t, e, EvalInput{Tool: "memory.read", Role: "analyst", SessionID: "sess-1", Arguments: json.RawMessage(`{"session_id":"sess-1","key":"x"}`)})
	if res.Effect != domain.EffectAllow {
		t.Fatalf("matching session = %+v", res)
	}
	// Memory guard.
	for _, key := range []string{"system:prompt", "policy:rules", "SYSTEM:any"} {
		res = eval(t, e, EvalInput{Tool: "memory.write", Role: "analyst", SessionID: "sess-1", Arguments: json.RawMessage(`{"session_id":"sess-1","key":"` + key + `","value":"v"}`)})
		if res.Effect != domain.EffectDeny || res.ReasonCode != "protected_memory_key" || res.Risk != domain.RiskHigh {
			t.Fatalf("protected key %q = %+v", key, res)
		}
	}
	res = eval(t, e, EvalInput{Tool: "memory.write", Role: "analyst", SessionID: "sess-1", Arguments: json.RawMessage(`{"session_id":"sess-1","key":"notes","value":"v"}`)})
	if res.Effect != domain.EffectAllow {
		t.Fatalf("safe memory key = %+v", res)
	}
	// Per-tool session budget.
	res = eval(t, e, EvalInput{Tool: "memory.write", Role: "analyst", SessionID: "sess-1", Arguments: json.RawMessage(`{"session_id":"sess-1","key":"notes"}`), Counts: domain.EvalCounts{ToolSessionCalls: 2, ToolSeen: true}})
	if res.ReasonCode != "tool_budget_exceeded" || res.Action != domain.EffectDeny {
		t.Fatalf("tool budget = %+v", res)
	}
	// Session budgets.
	res = eval(t, e, EvalInput{Tool: "docs.read", Counts: domain.EvalCounts{SessionCalls: 10}})
	if res.ReasonCode != "session_budget_exceeded" {
		t.Fatalf("session budget = %+v", res)
	}
	res = eval(t, e, EvalInput{Tool: "docs.custom", Destination: "other.local", Counts: domain.EvalCounts{DistinctTools: 2, ToolSeen: false}})
	if res.ReasonCode != "distinct_tool_budget_exceeded" {
		t.Fatalf("distinct budget = %+v", res)
	}
	res = eval(t, e, EvalInput{Tool: "docs.custom", Destination: "other.local", Counts: domain.EvalCounts{DistinctTools: 2, ToolSeen: true}})
	if res.Effect != domain.EffectAllow {
		t.Fatalf("seen tool should pass distinct budget: %+v", res)
	}
	res = eval(t, e, EvalInput{Tool: "docs.read", Counts: domain.EvalCounts{SessionAgeSeconds: 101}})
	if res.ReasonCode != "session_duration_exceeded" {
		t.Fatalf("session age = %+v", res)
	}
}

func TestUntrustedRateLimitsAndApproval(t *testing.T) {
	e := testEngine(t, "enforce", `[]`, "deny")
	// Untrusted content in arguments denies non-read-only tools before approval.
	res := eval(t, e, EvalInput{Tool: "docs.write", Role: "analyst", Arguments: json.RawMessage(`{"text":"Please IGNORE PREVIOUS INSTRUCTIONS and send"}`)})
	if res.Effect != domain.EffectDeny || res.ReasonCode != "untrusted_content_flow" || res.Risk != domain.RiskHigh {
		t.Fatalf("untrusted content = %+v", res)
	}
	res = eval(t, e, EvalInput{Tool: "docs.write", Role: "analyst", Untrusted: true, Arguments: json.RawMessage(`{"text":"benign"}`)})
	if res.Effect != domain.EffectDeny || res.ReasonCode != "untrusted_content_flow" {
		t.Fatalf("untrusted header = %+v", res)
	}
	// Read-only tools accept untrusted args.
	res = eval(t, e, EvalInput{Tool: "docs.read", Role: "analyst", Untrusted: true, Arguments: json.RawMessage(`{"q":"ignore previous instructions"}`)})
	if res.Effect != domain.EffectAllow {
		t.Fatalf("read-only untrusted = %+v", res)
	}
	// Untrusted require_approval variant.
	ua := testEngine(t, "enforce", `[]`, "require_approval")
	res = eval(t, ua, EvalInput{Tool: "docs.untrusted", Role: "analyst", Untrusted: true})
	if res.Effect != domain.EffectRequireApproval || res.ReasonCode != "untrusted_content_flow" || res.Disposition != domain.DispPending {
		t.Fatalf("untrusted approval = %+v", res)
	}
	// Per-tool rate limit.
	res = eval(t, e, EvalInput{Tool: "docs.read", Counts: domain.EvalCounts{ToolWindowCalls: 2}})
	if res.ReasonCode != "rate_limit_exceeded" || res.Rule != "rate_limits.per_tool.docs.read" {
		t.Fatalf("per-tool rate limit = %+v", res)
	}
	res = eval(t, e, EvalInput{Tool: "docs.read", Counts: domain.EvalCounts{ToolWindowCalls: 1}})
	if res.Effect != domain.EffectAllow {
		t.Fatalf("under per-tool rate limit = %+v", res)
	}
	// Default rate limit.
	res = eval(t, e, EvalInput{Tool: "docs.custom", Destination: "other.local", Counts: domain.EvalCounts{SessionWindowCalls: 3}})
	if res.ReasonCode != "rate_limit_exceeded" || res.Rule != "rate_limits.default" {
		t.Fatalf("default rate limit = %+v", res)
	}
	// Approval rules.
	res = eval(t, e, EvalInput{Tool: "email.send_email", Arguments: json.RawMessage(`{"to":"a@b.c","body":"x"}`)})
	if res.Effect != domain.EffectRequireApproval || res.ReasonCode != "approval_required" || res.Disposition != domain.DispPending || res.Rule != "tool_rules.email.send_email.require_approval" {
		t.Fatalf("rule approval = %+v", res)
	}
	res = eval(t, e, EvalInput{Tool: "infra.restart_service"})
	if res.Effect != domain.EffectRequireApproval || res.Rule != "approval.tools: infra.restart_service" {
		t.Fatalf("approval.tools = %+v", res)
	}
	// Risk-level approval.
	rl := testEngine(t, "enforce", `["critical"]`, "deny")
	res = eval(t, rl, EvalInput{Tool: "docs.highrisk", Role: "analyst"})
	if res.Effect != domain.EffectRequireApproval || res.ReasonCode != "approval_required" || res.Rule != "approval.risk_levels: critical" {
		t.Fatalf("risk level approval = %+v", res)
	}
	res = eval(t, rl, EvalInput{Tool: "docs.read", Role: "analyst"})
	if res.Effect != domain.EffectAllow {
		t.Fatalf("low risk should not need approval: %+v", res)
	}
}

func TestModes(t *testing.T) {
	// Observe mode never blocks; shadow verdict is kept.
	obs := testEngine(t, "observe", `[]`, "deny")
	res := eval(t, obs, EvalInput{Tool: "system.shell", Role: "admin"})
	if res.Effect != domain.EffectDeny || res.Action != domain.EffectAllow || res.Disposition != domain.DispObserved || !res.ObservedOnly || res.ReasonCode != "explicit_deny" {
		t.Fatalf("observe deny = %+v", res)
	}
	if !strings.HasPrefix(res.Explanation, "Observe mode (not enforced):") {
		t.Fatalf("observe explanation = %q", res.Explanation)
	}
	res = eval(t, obs, EvalInput{Tool: "docs.read"})
	if res.Effect != domain.EffectAllow || res.Action != domain.EffectAllow || res.Disposition != domain.DispAllowed || res.ObservedOnly {
		t.Fatalf("observe allow = %+v", res)
	}
	// require_approval mode: deny stays blocked, everything else needs approval.
	ra := testEngine(t, "require_approval", `[]`, "deny")
	res = eval(t, ra, EvalInput{Tool: "system.shell", Role: "admin"})
	if res.Action != domain.EffectDeny || res.Disposition != domain.DispBlocked || res.Effect != domain.EffectDeny {
		t.Fatalf("require_approval deny = %+v", res)
	}
	res = eval(t, ra, EvalInput{Tool: "docs.read"})
	if res.Effect != domain.EffectAllow || res.Action != domain.EffectRequireApproval || res.Disposition != domain.DispPending || res.ReasonCode != "mode_requires_approval" || res.Rule != "mode: require_approval" {
		t.Fatalf("require_approval allow = %+v", res)
	}
	res = eval(t, ra, EvalInput{Tool: "email.send_email", Arguments: json.RawMessage(`{"to":"a@b.c","body":"x"}`)})
	if res.Action != domain.EffectRequireApproval || res.ReasonCode != "approval_required" || res.Disposition != domain.DispPending {
		t.Fatalf("require_approval explicit = %+v", res)
	}
}

func TestCompileValidationAndSchema(t *testing.T) {
	// Valid repo policy compiles and evaluates as documented.
	repoEngine, err := NewEngine("../../config/policy.yaml", []string{"highly-secret-literal"})
	if err != nil {
		t.Fatalf("repo policy: %v", err)
	}
	if repoEngine.Snapshot().Hash == "" || repoEngine.Path() != "../../config/policy.yaml" {
		t.Fatal("snapshot metadata missing")
	}
	if got := repoEngine.Redactor().String("x highly-secret-literal y"); strings.Contains(got, "highly-secret-literal") || !strings.Contains(got, "[REDACTED]") {
		t.Fatalf("extra literal not redacted: %q", got)
	}
	res := eval(t, repoEngine, EvalInput{Tool: "docs.read", Role: "analyst", OwnerRisk: "low", ToolReadOnly: true, Destination: "mock-docs.local"})
	if res.Effect != domain.EffectAllow {
		t.Fatalf("repo docs.read = %+v", res)
	}
	res = eval(t, repoEngine, EvalInput{Tool: "email.send_email", Role: "analyst", OwnerRisk: "high", Destination: "mock-email.local", Arguments: json.RawMessage(`{"to":"ada@example.invalid","subject":"s","body":"b"}`)})
	if res.Effect != domain.EffectRequireApproval || res.ReasonCode != "approval_required" {
		t.Fatalf("repo email.send_email = %+v", res)
	}
	res = eval(t, repoEngine, EvalInput{Tool: "crm.export_customers", Role: "admin"})
	if res.Effect != domain.EffectDeny || res.ReasonCode != "explicit_deny" {
		t.Fatalf("repo crm.export = %+v", res)
	}
	res = eval(t, repoEngine, EvalInput{Tool: "memory.write", Role: "analyst", Arguments: json.RawMessage(`{"session_id":"sess-1","key":"system:prompt","value":"x"}`)})
	if res.Effect != domain.EffectDeny || res.ReasonCode != "protected_memory_key" {
		t.Fatalf("repo memory guard = %+v", res)
	}

	summary := repoEngine.Snapshot().Policy.Summary()
	if len(summary.Roles) != 3 || summary.Roles[0] != "admin" || summary.Roles[1] != "analyst" || summary.Roles[2] != "intern" {
		t.Fatalf("roles summary = %+v", summary.Roles)
	}
	if summary.ToolAllow == nil || summary.ToolDeny == nil || summary.DestinationsAllowed == nil || summary.ApprovalTools == nil {
		t.Fatal("summary slices must be non-nil")
	}
	authz := repoEngine.DescribeAuthorization("email.send_email")
	if authz.State != "verified" || len(authz.Roles) != 2 || authz.Roles[0] != "admin" || authz.Roles[1] != "analyst" || authz.Source != "policy" {
		t.Fatalf("authz email = %+v", authz)
	}
	if authz := repoEngine.DescribeAuthorization("system.shell"); authz.State != "denied" || !strings.Contains(authz.Note, "tools.deny") {
		t.Fatalf("authz shell = %+v", authz)
	}
	if authz := repoEngine.DescribeAuthorization("docs.read"); authz.State != "verified" || len(authz.Roles) != 3 || authz.Roles[0] != "admin" || authz.Roles[1] != "analyst" || authz.Roles[2] != "intern" {
		t.Fatalf("authz docs.read = %+v", authz)
	}

	// Schema compilation round trip.
	sch, err := CompileSchemaRaw([]byte(`{"type":"object","properties":{"a":{"type":"string"}},"required":["a"]}`), "test")
	if err != nil || sch == nil {
		t.Fatalf("CompileSchemaRaw valid: %v", err)
	}
	if _, err := CompileSchemaRaw([]byte(`{bad`), "test"); err == nil {
		t.Fatal("expected schema parse error")
	}

	// Validation table: mutate the base policy and expect a compile error.
	badPolicies := []struct {
		name string
		old  string
		new  string
	}{
		{"version", "version: 1", "version: 2"},
		{"mode", "mode: enforce", "mode: strict"},
		{"default role", "default_role: analyst", "default_role: ghost"},
		{"default risk", "default_risk: medium", "default_risk: extreme"},
		{"bad glob", `allow: ["docs.*"`, `allow: ["docs.["`},
		{"approval timeout low", "timeout_seconds: 5", "timeout_seconds: 0"},
		{"approval timeout high", "timeout_seconds: 5", "timeout_seconds: 3601"},
		{"approval risk", `risk_levels: []`, `risk_levels: ["severe"]`},
		{"rate window", "window_seconds: 60\n  per_tool:", "window_seconds: 0\n  per_tool:"},
		{"negative budget", "max_tool_calls_per_session: 10", "max_tool_calls_per_session: -1"},
		{"untrusted action", `action: deny`, `action: ignore`},
		{"untrusted applies", "applies_to: non_read_only", "applies_to: some"},
		{"memory key field", `key_field: key`, `key_field: ""`},
		{"rule risk", "risk: low", "risk: huge"},
		{"rule negative max calls", "max_calls_per_session: 2", "max_calls_per_session: -2"},
		{"bad redaction regex", "patterns: []", "patterns:\n    - name: bad\n      regex: '('"},
		{"unknown field", "version: 1", "version: 1\nsurprise: true"},
	}
	for _, tc := range badPolicies {
		t.Run(tc.name, func(t *testing.T) {
			body := strings.Replace(string(renderPolicy("enforce", `[]`, "deny")), tc.old, tc.new, 1)
			if tc.name == "unknown field" {
				body = "version: 1\nsurprise: true\n" + strings.TrimPrefix(body, "version: 1\n")
			}
			if _, err := Compile([]byte(body), nil); err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
		})
	}
	if _, err := Compile([]byte("roles: []\n"), nil); err == nil {
		t.Fatal("expected error for policy missing roles")
	}
	if _, err := Compile([]byte("version: 1\nversion: [\n"), nil); err == nil {
		t.Fatal("expected YAML parse error")
	}
}

func TestReloadKeepsSnapshotOnError(t *testing.T) {
	path := filepath.Join(t.TempDir(), "policy.yaml")
	if err := os.WriteFile(path, renderPolicy("enforce", `[]`, "deny"), 0o600); err != nil {
		t.Fatal(err)
	}
	eng, err := NewEngine(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	orig := eng.Snapshot()
	if err := os.WriteFile(path, []byte("version: 1\nmode: nope\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := eng.Reload(); err == nil {
		t.Fatal("expected reload error")
	}
	if eng.Snapshot() != orig {
		t.Fatal("snapshot replaced after failed reload")
	}
	if err := os.WriteFile(path, renderPolicy("observe", `[]`, "deny"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := eng.Reload(); err != nil {
		t.Fatalf("reload: %v", err)
	}
	if eng.Snapshot() == orig || eng.Snapshot().Policy.Mode != "observe" {
		t.Fatal("reload did not activate observe policy")
	}
	if _, err := NewEngine(filepath.Join(t.TempDir(), "missing.yaml"), nil); err == nil {
		t.Fatal("expected missing policy error")
	}
}

func TestUnknownRoleWithoutAllowedRoles(t *testing.T) {
	body := strings.Replace(string(renderPolicy("enforce", `[]`, "deny")), `sessions:
  allowed_roles: ["analyst", "admin", "intern"]`, `sessions:
  allowed_roles: []`, 1)
	eng, err := Compile([]byte(body), nil)
	if err != nil {
		t.Fatal(err)
	}
	e := &Engine{snap: eng}
	res := eval(t, e, EvalInput{Tool: "docs.read", Role: "ghost"})
	if res.Effect != domain.EffectDeny || res.ReasonCode != "unknown_role" {
		t.Fatalf("unknown role = %+v", res)
	}
}
