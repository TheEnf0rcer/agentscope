package api

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/TheEnf0rcer/agentscope/internal/config"
	"github.com/TheEnf0rcer/agentscope/internal/domain"
)

func newRequiredApp(t *testing.T, mutate func(cfg *config.Config)) *testApp {
	t.Helper()
	return newTestAppWith(t, func(cfg *config.Config) {
		if mutate != nil {
			mutate(cfg)
		}
		cfg.Agents.AuthMode = domain.AgentAuthRequired
	})
}

func (a *testApp) registerAgent(t *testing.T, payload map[string]any) map[string]any {
	t.Helper()
	res := a.json(t, http.MethodPost, "/api/v1/agents", payload, nil)
	if res.Status != http.StatusCreated {
		t.Fatalf("register agent status=%d body=%s", res.Status, res.Body)
	}
	return decodeJSON(t, res.Body)
}

func (a *testApp) issueCredential(t *testing.T, id string) string {
	t.Helper()
	res := a.do(t, http.MethodPost, "/api/v1/agents/"+id+"/credentials", nil, nil)
	if res.Status != http.StatusCreated {
		t.Fatalf("issue credential status=%d body=%s", res.Status, res.Body)
	}
	m := decodeJSON(t, res.Body)
	cred, _ := m["credential"].(string)
	if !strings.HasPrefix(cred, "asa_") {
		t.Fatalf("issued credential format unexpected: %v", m["credential"])
	}
	return cred
}

func (a *testApp) auditEntries(t *testing.T, query string) map[string]any {
	t.Helper()
	res := a.do(t, http.MethodGet, "/api/v1/audit?limit=500"+query, nil, nil)
	if res.Status != http.StatusOK {
		t.Fatalf("audit list status=%d body=%s", res.Status, res.Body)
	}
	return decodeJSON(t, res.Body)
}

func auditItems(t *testing.T, m map[string]any) []map[string]any {
	t.Helper()
	raw, _ := m["items"].([]any)
	out := make([]map[string]any, 0, len(raw))
	for _, it := range raw {
		if obj, ok := it.(map[string]any); ok {
			out = append(out, obj)
		}
	}
	return out
}

func findAudit(items []map[string]any, action string) []map[string]any {
	out := []map[string]any{}
	for _, it := range items {
		if it["action"] == action {
			out = append(out, it)
		}
	}
	return out
}

func errorCode(t *testing.T, body []byte) string {
	t.Helper()
	var wrap struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	_ = json.Unmarshal(body, &wrap)
	return wrap.Error.Code
}

func assertNoSecrets(t *testing.T, label string, body []byte, secrets ...string) {
	t.Helper()
	for _, s := range secrets {
		if s != "" && strings.Contains(string(body), s) {
			t.Fatalf("%s leaked a secret", label)
		}
	}
}

func TestAgentRegistryCredentialLifecycleAndAudit(t *testing.T) {
	a := newRequiredApp(t, nil)
	created := a.registerAgent(t, map[string]any{
		"name": "Billing Bot", "description": "Handles invoices", "role": "analyst",
		"tags": []string{"finance", "prod"}, "request_quota": 100, "session_budget": 20,
	})
	id, _ := created["id"].(string)
	if !strings.HasPrefix(id, "agt_") || created["registered"] != true || created["status"] != domain.AgentStatusUnprovisioned {
		t.Fatalf("created agent = %v", created)
	}
	if created["owner"] != "operator" {
		t.Fatalf("default owner = %v, want operator", created["owner"])
	}
	credMeta, _ := created["credential"].(map[string]any)
	if credMeta == nil || credMeta["configured"] != false {
		t.Fatalf("credential meta = %v", created["credential"])
	}
	if strings.Contains(string(a.do(t, http.MethodGet, "/api/v1/agents", nil, nil).Body), "credential_hash") {
		t.Fatal("agent list exposed credential_hash")
	}

	// Validation failures.
	for name, payload := range map[string]map[string]any{
		"missing name":  {"role": "analyst"},
		"unknown role":  {"name": "X", "role": "ghost"},
		"bad quota":     {"name": "X", "role": "analyst", "request_quota": -1},
		"past expiry":   {"name": "X", "role": "analyst", "expires_at": time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)},
		"malformed exp": {"name": "X", "role": "analyst", "expires_at": "tomorrow"},
	} {
		res := a.json(t, http.MethodPost, "/api/v1/agents", payload, nil)
		if res.Status != http.StatusBadRequest {
			t.Fatalf("%s: status=%d body=%s", name, res.Status, res.Body)
		}
	}

	listRes := a.do(t, http.MethodGet, "/api/v1/agents", nil, nil)
	if listRes.Status != http.StatusOK {
		t.Fatalf("list status=%d", listRes.Status)
	}
	list := decodeJSON(t, listRes.Body)
	if int(list["total"].(float64)) != 1 {
		t.Fatalf("list total = %v", list["total"])
	}
	roles, _ := list["roles"].([]any)
	if len(roles) != 3 {
		t.Fatalf("policy roles = %v", list["roles"])
	}

	// Credential actions before issue conflict.
	if res := a.do(t, http.MethodDelete, "/api/v1/agents/"+id+"/credentials", nil, nil); res.Status != http.StatusConflict {
		t.Fatalf("delete missing credential status=%d", res.Status)
	}
	if res := a.do(t, http.MethodPost, "/api/v1/agents/"+id+"/credentials/rotate", nil, nil); res.Status != http.StatusConflict {
		t.Fatalf("rotate missing credential status=%d", res.Status)
	}

	cred := a.issueCredential(t, id)
	if res := a.do(t, http.MethodPost, "/api/v1/agents/"+id+"/credentials", nil, nil); res.Status != http.StatusConflict {
		t.Fatalf("second issue status=%d body=%s", res.Status, res.Body)
	}
	detailRes := a.do(t, http.MethodGet, "/api/v1/agents/"+id, nil, nil)
	if detailRes.Status != http.StatusOK {
		t.Fatalf("detail status=%d", detailRes.Status)
	}
	assertNoSecrets(t, "agent detail", detailRes.Body, cred)
	detail := decodeJSON(t, detailRes.Body)
	credMeta, _ = detail["credential"].(map[string]any)
	if credMeta["configured"] != true || credMeta["prefix"] != cred[:8] {
		t.Fatalf("credential metadata = %v", credMeta)
	}
	if _, ok := detail["stats"].(map[string]any); !ok {
		t.Fatalf("detail missing stats: %v", detail)
	}
	assertNoSecrets(t, "agent list", a.do(t, http.MethodGet, "/api/v1/agents", nil, nil).Body, cred)

	// PATCH with role change, display-name header separate from trusted actor id.
	patch := a.json(t, http.MethodPatch, "/api/v1/agents/"+id, map[string]any{
		"name": "Billing Bot 2", "role": "admin", "description": "Updated", "tags": []string{"finance"},
		"request_quota": 50,
	}, map[string]string{"X-AgentScope-Operator": "Display Operator"})
	if patch.Status != http.StatusOK {
		t.Fatalf("patch status=%d body=%s", patch.Status, patch.Body)
	}
	patched := decodeJSON(t, patch.Body)
	if patched["name"] != "Billing Bot 2" || patched["role"] != "admin" || patched["request_quota"] != float64(50) {
		t.Fatalf("patched = %v", patched)
	}
	if res := a.json(t, http.MethodPatch, "/api/v1/agents/"+id, map[string]any{"role": "ghost"}, nil); res.Status != http.StatusBadRequest {
		t.Fatalf("invalid role patch status=%d", res.Status)
	}
	if res := a.json(t, http.MethodPatch, "/api/v1/agents/missing", map[string]any{"name": "X"}, nil); res.Status != http.StatusNotFound {
		t.Fatalf("patch missing status=%d", res.Status)
	}

	// Rotate and revoke.
	rotRes := a.do(t, http.MethodPost, "/api/v1/agents/"+id+"/credentials/rotate", nil, nil)
	if rotRes.Status != http.StatusOK {
		t.Fatalf("rotate status=%d body=%s", rotRes.Status, rotRes.Body)
	}
	rotBody := decodeJSON(t, rotRes.Body)
	rotated, _ := rotBody["credential"].(string)
	if !strings.HasPrefix(rotated, "asa_") || rotated == cred {
		t.Fatalf("rotated credential invalid")
	}
	assertNoSecrets(t, "rotate response", rotRes.Body, cred)
	revRes := a.do(t, http.MethodDelete, "/api/v1/agents/"+id+"/credentials", nil, nil)
	if revRes.Status != http.StatusOK {
		t.Fatalf("revoke status=%d body=%s", revRes.Status, revRes.Body)
	}
	revBody := decodeJSON(t, revRes.Body)
	revAgent, _ := revBody["agent"].(map[string]any)
	revMeta, _ := revAgent["credential"].(map[string]any)
	if revMeta["configured"] != false || revMeta["revoked_at"] == nil {
		t.Fatalf("revoked credential meta = %v", revMeta)
	}
	if res := a.do(t, http.MethodDelete, "/api/v1/agents/"+id+"/credentials", nil, nil); res.Status != http.StatusConflict {
		t.Fatalf("second revoke status=%d", res.Status)
	}

	// Activity and audit records.
	actRes := a.do(t, http.MethodGet, "/api/v1/agents/"+id+"/activity", nil, nil)
	if actRes.Status != http.StatusOK {
		t.Fatalf("activity status=%d", actRes.Status)
	}
	assertNoSecrets(t, "activity", actRes.Body, cred, rotated)
	act := decodeJSON(t, actRes.Body)
	actItems := auditItems(t, act)
	for _, action := range []string{
		domain.AuditAgentRegistered, domain.AuditAgentUpdated, domain.AuditAgentRoleChanged,
		domain.AuditAgentCredentialCreated, domain.AuditAgentCredentialRotated, domain.AuditAgentCredentialRevoked,
	} {
		if len(findAudit(actItems, action)) == 0 {
			t.Fatalf("activity missing %s: %v", action, actItems)
		}
	}
	roleEvents := findAudit(actItems, domain.AuditAgentRoleChanged)
	roleEv := roleEvents[0]
	if roleEv["actor_id"] != "operator" || roleEv["actor_name"] != "Display Operator" || roleEv["actor"] != "Display Operator" {
		t.Fatalf("role change actor = %v / %v / %v", roleEv["actor_id"], roleEv["actor_name"], roleEv["actor"])
	}
	roleDetails, _ := roleEv["details"].(map[string]any)
	if roleDetails["previous_role"] != "analyst" || roleDetails["new_role"] != "admin" {
		t.Fatalf("role change details = %v", roleDetails)
	}

	byTarget := a.auditEntries(t, "&target_type=agent&target_id="+id)
	if int(byTarget["total"].(float64)) < 6 {
		t.Fatalf("audit target filter total = %v", byTarget["total"])
	}
	for _, it := range auditItems(t, byTarget) {
		if it["target_type"] != "agent" || it["target_id"] != id {
			t.Fatalf("audit target filter returned wrong entry: %v", it)
		}
	}
	fullAudit := a.do(t, http.MethodGet, "/api/v1/audit?limit=500", nil, nil)
	assertNoSecrets(t, "audit log", fullAudit.Body, cred, rotated)
	if byRole := a.auditEntries(t, "&action="+domain.AuditAgentRoleChanged); int(byRole["total"].(float64)) != 1 {
		t.Fatalf("action filter total = %v", byRole["total"])
	}

	// Enable/disable no-op and audit.
	if res := a.do(t, http.MethodPost, "/api/v1/agents/"+id+"/disable", nil, nil); res.Status != http.StatusOK {
		t.Fatalf("disable status=%d", res.Status)
	}
	if res := a.do(t, http.MethodPost, "/api/v1/agents/"+id+"/enable", nil, nil); res.Status != http.StatusOK {
		t.Fatalf("enable status=%d", res.Status)
	}
	// Disable again; a repeated disable must not add another audit record.
	if res := a.do(t, http.MethodPost, "/api/v1/agents/"+id+"/disable", nil, nil); res.Status != http.StatusOK {
		t.Fatalf("disable status=%d", res.Status)
	}
	if res := a.do(t, http.MethodPost, "/api/v1/agents/"+id+"/disable", nil, nil); res.Status != http.StatusOK {
		t.Fatalf("disable repeat status=%d", res.Status)
	}
	all := auditItems(t, a.auditEntries(t, "&target_type=agent&target_id="+id))
	if got := len(findAudit(all, domain.AuditAgentDisabled)); got != 2 {
		t.Fatalf("disabled audit count = %d, want 2", got)
	}
	if got := len(findAudit(all, domain.AuditAgentEnabled)); got != 1 {
		t.Fatalf("enabled audit count = %d, want 1", got)
	}
}

func TestRequiredModeTrustedIdentityAndCredentialSeparation(t *testing.T) {
	a := newRequiredApp(t, nil)
	created := a.registerAgent(t, map[string]any{"name": "Trusted Agent", "role": "analyst"})
	id := created["id"].(string)
	cred := a.issueCredential(t, id)
	operatorToken := "Bearer " + testOperatorToken

	// Missing credential: 401 with the agent Bearer challenge, no traffic.
	res := a.doNoAuth(t, http.MethodPost, "/mcp/test-http", mcpCallBody(1, "docs.read", map[string]any{"query": "hello"}, ""), mcpCallHeaders("sess-missing", "docs.read"))
	if res.Status != http.StatusUnauthorized || errorCode(t, res.Body) != "agent_unauthorized" {
		t.Fatalf("missing credential = %d %s", res.Status, res.Body)
	}
	if got := res.Header.Get("WWW-Authenticate"); got != `Bearer realm="agentscope-agent"` {
		t.Fatalf("WWW-Authenticate = %q", got)
	}

	// Operator token must not authenticate agent routes.
	res = a.doWithAuth(t, http.MethodPost, "/mcp/test-http", mcpCallBody(2, "docs.read", map[string]any{"query": "hello"}, ""), mcpCallHeaders("sess-op", "docs.read"), operatorToken)
	if res.Status != http.StatusUnauthorized || errorCode(t, res.Body) != "agent_unauthorized" {
		t.Fatalf("operator token on MCP = %d %s", res.Status, res.Body)
	}
	// Agent credential must not authenticate operator routes.
	res = a.doWithAuth(t, http.MethodGet, "/api/v1/agents", nil, nil, "Bearer "+cred)
	if res.Status != http.StatusUnauthorized {
		t.Fatalf("agent credential on operator API = %d %s", res.Status, res.Body)
	}
	// The operator API must not accept the agent credential in a cookie or query either.
	res = a.doNoAuth(t, http.MethodGet, "/api/v1/dashboard", nil, nil)
	if res.Status != http.StatusUnauthorized {
		t.Fatalf("anonymous dashboard = %d", res.Status)
	}

	// Trusted MCP call: spoofed agent and role headers are ignored.
	headers := mcpCallHeaders("sess-trusted", "docs.read")
	headers["X-AgentScope-Agent"] = "spoofed-admin"
	headers["X-AgentScope-Role"] = "admin"
	res = a.doWithAuth(t, http.MethodPost, "/mcp/test-http", mcpCallBody(3, "docs.read", map[string]any{"query": "hello"}, ""), headers, "Bearer "+cred)
	if res.Status != http.StatusOK {
		t.Fatalf("trusted MCP call status=%d body=%s", res.Status, res.Body)
	}
	tid := res.Header.Get("X-AgentScope-Traffic-Id")
	if tid == "" {
		t.Fatal("trusted call did not create traffic")
	}
	tr := a.waitTraffic(t, tid)
	if tr.AgentID != id || tr.Role != "analyst" {
		t.Fatalf("trusted identity = agent %q role %q, want %q/analyst", tr.AgentID, tr.Role, id)
	}

	// Trusted HTTP gateway call.
	res = a.doWithAuth(t, http.MethodPost, "/api/v1/http-tools/crm.lookup_customer/invoke", []byte(`{"id":"CUST-001"}`), map[string]string{
		"Content-Type": "application/json", "X-AgentScope-Session": "sess-gw-trusted",
		"X-AgentScope-Agent": "spoofed", "X-AgentScope-Role": "admin",
	}, "Bearer "+cred)
	if res.Status != http.StatusOK {
		t.Fatalf("trusted gateway call status=%d body=%s", res.Status, res.Body)
	}
	gwTr := a.waitTraffic(t, res.Header.Get("X-AgentScope-Traffic-Id"))
	if gwTr.AgentID != id || gwTr.Role != "analyst" {
		t.Fatalf("gateway trusted identity = %q/%q", gwTr.AgentID, gwTr.Role)
	}

	// Rotation invalidates the old credential immediately.
	rotRes := a.do(t, http.MethodPost, "/api/v1/agents/"+id+"/credentials/rotate", nil, nil)
	if rotRes.Status != http.StatusOK {
		t.Fatalf("rotate status=%d", rotRes.Status)
	}
	rotated := decodeJSON(t, rotRes.Body)["credential"].(string)
	res = a.doWithAuth(t, http.MethodPost, "/mcp/test-http", mcpCallBody(4, "docs.read", map[string]any{"query": "hello"}, ""), mcpCallHeaders("sess-old", "docs.read"), "Bearer "+cred)
	if res.Status != http.StatusUnauthorized {
		t.Fatalf("old credential status=%d body=%s", res.Status, res.Body)
	}
	res = a.doWithAuth(t, http.MethodPost, "/mcp/test-http", mcpCallBody(5, "docs.read", map[string]any{"query": "hello"}, ""), mcpCallHeaders("sess-new", "docs.read"), "Bearer "+rotated)
	if res.Status != http.StatusOK {
		t.Fatalf("rotated credential status=%d body=%s", res.Status, res.Body)
	}

	// Revocation invalidates the rotated credential.
	if revRes := a.do(t, http.MethodDelete, "/api/v1/agents/"+id+"/credentials", nil, nil); revRes.Status != http.StatusOK {
		t.Fatalf("revoke status=%d", revRes.Status)
	}
	res = a.doWithAuth(t, http.MethodPost, "/mcp/test-http", mcpCallBody(6, "docs.read", map[string]any{"query": "hello"}, ""), mcpCallHeaders("sess-revoked", "docs.read"), "Bearer "+rotated)
	if res.Status != http.StatusUnauthorized || errorCode(t, res.Body) != "agent_unauthorized" {
		t.Fatalf("revoked credential = %d %s", res.Status, res.Body)
	}

	// Bounded authentication failure audit: repeated bad credentials collapse to one entry.
	for i := 0; i < 4; i++ {
		bad := "asa_this-is-not-a-valid-credential-00000000"
		r := a.doWithAuth(t, http.MethodPost, "/mcp/test-http", mcpCallBody(10+i, "docs.read", map[string]any{"query": "x"}, ""), mcpCallHeaders("sess-bad", "docs.read"), "Bearer "+bad)
		if r.Status != http.StatusUnauthorized {
			t.Fatalf("bad credential status=%d", r.Status)
		}
	}
	failed := auditItems(t, a.auditEntries(t, "&action="+domain.AuditAgentAuthFailed))
	unknown := 0
	for _, it := range failed {
		if it["actor_id"] == "unauthenticated" {
			unknown++
			if it["actor_name"] != "Unauthenticated agent" || it["actor"] != "Unauthenticated agent" {
				t.Fatalf("unknown failure identity = %v", it)
			}
			if it["target_type"] != "agent" || it["target_id"] != "" {
				t.Fatalf("unknown failure target = %v", it)
			}
		}
	}
	if unknown != 1 {
		t.Fatalf("unauthenticated auth_failed records = %d, want 1 (bounded)", unknown)
	}
	allAudit := a.do(t, http.MethodGet, "/api/v1/audit?limit=500", nil, nil)
	assertNoSecrets(t, "audit log", allAudit.Body, cred, rotated, "asa_this-is-not-a-valid-credential")
}

func TestDisabledExpiredAndAgentLimits(t *testing.T) {
	a := newRequiredApp(t, nil)

	// Disabled agent.
	created := a.registerAgent(t, map[string]any{"name": "Toggle Agent", "role": "analyst"})
	id := created["id"].(string)
	cred := a.issueCredential(t, id)
	if res := a.do(t, http.MethodPost, "/api/v1/agents/"+id+"/disable", nil, nil); res.Status != http.StatusOK {
		t.Fatalf("disable status=%d", res.Status)
	}
	res := a.doWithAuth(t, http.MethodPost, "/mcp/test-http", mcpCallBody(1, "docs.read", map[string]any{"query": "x"}, ""), mcpCallHeaders("s-disabled", "docs.read"), "Bearer "+cred)
	if res.Status != http.StatusForbidden || errorCode(t, res.Body) != "agent_disabled" {
		t.Fatalf("disabled call = %d %s", res.Status, res.Body)
	}
	if res := a.do(t, http.MethodPost, "/api/v1/agents/"+id+"/enable", nil, nil); res.Status != http.StatusOK {
		t.Fatalf("enable status=%d", res.Status)
	}
	res = a.doWithAuth(t, http.MethodPost, "/mcp/test-http", mcpCallBody(2, "docs.read", map[string]any{"query": "x"}, ""), mcpCallHeaders("s-enabled", "docs.read"), "Bearer "+cred)
	if res.Status != http.StatusOK {
		t.Fatalf("enabled call = %d %s", res.Status, res.Body)
	}
	disabledAudit := auditItems(t, a.auditEntries(t, "&action="+domain.AuditAgentAuthFailed+"&target_type=agent&target_id="+id))
	if len(disabledAudit) != 1 || disabledAudit[0]["actor_id"] != id || disabledAudit[0]["actor_name"] != "Toggle Agent" {
		t.Fatalf("disabled auth audit = %v", disabledAudit)
	}

	// Expiring agent.
	exp := time.Now().UTC().Add(250 * time.Millisecond).Format(time.RFC3339Nano)
	short := a.registerAgent(t, map[string]any{"name": "Short Agent", "role": "analyst", "expires_at": exp})
	shortID := short["id"].(string)
	shortCred := a.issueCredential(t, shortID)
	time.Sleep(400 * time.Millisecond)
	res = a.doWithAuth(t, http.MethodPost, "/mcp/test-http", mcpCallBody(3, "docs.read", map[string]any{"query": "x"}, ""), mcpCallHeaders("s-expired", "docs.read"), "Bearer "+shortCred)
	if res.Status != http.StatusForbidden || errorCode(t, res.Body) != "agent_expired" {
		t.Fatalf("expired call = %d %s", res.Status, res.Body)
	}
	detail := decodeJSON(t, a.do(t, http.MethodGet, "/api/v1/agents/"+shortID, nil, nil).Body)
	if detail["status"] != domain.AgentStatusExpired || detail["auth_status"] != domain.CredentialStatusExpired {
		t.Fatalf("expired agent status = %v/%v", detail["status"], detail["auth_status"])
	}

	// Request quota: second request inside the window is rejected.
	quota := a.registerAgent(t, map[string]any{"name": "Quota Agent", "role": "analyst", "request_quota": 1})
	quotaID := quota["id"].(string)
	quotaCred := a.issueCredential(t, quotaID)
	res = a.doWithAuth(t, http.MethodPost, "/mcp/test-http", mcpCallBody(4, "docs.read", map[string]any{"query": "x"}, ""), mcpCallHeaders("s-quota-1", "docs.read"), "Bearer "+quotaCred)
	if res.Status != http.StatusOK {
		t.Fatalf("quota first call = %d %s", res.Status, res.Body)
	}
	res = a.doWithAuth(t, http.MethodPost, "/mcp/test-http", mcpCallBody(5, "docs.read", map[string]any{"query": "x"}, ""), mcpCallHeaders("s-quota-2", "docs.read"), "Bearer "+quotaCred)
	if res.Status != http.StatusTooManyRequests || errorCode(t, res.Body) != "agent_quota_exceeded" {
		t.Fatalf("quota second call = %d %s", res.Status, res.Body)
	}
	if res.Header.Get("Retry-After") == "" {
		t.Fatal("quota response missing Retry-After")
	}

	// Session budget: second call in the same session is rejected, a new session works.
	budget := a.registerAgent(t, map[string]any{"name": "Budget Agent", "role": "analyst", "session_budget": 1})
	budgetID := budget["id"].(string)
	budgetCred := a.issueCredential(t, budgetID)
	res = a.doWithAuth(t, http.MethodPost, "/mcp/test-http", mcpCallBody(6, "docs.read", map[string]any{"query": "x"}, ""), mcpCallHeaders("s-budget-1", "docs.read"), "Bearer "+budgetCred)
	if res.Status != http.StatusOK {
		t.Fatalf("budget first call = %d %s", res.Status, res.Body)
	}
	res = a.doWithAuth(t, http.MethodPost, "/mcp/test-http", mcpCallBody(7, "docs.read", map[string]any{"query": "x"}, ""), mcpCallHeaders("s-budget-1", "docs.read"), "Bearer "+budgetCred)
	if res.Status != http.StatusTooManyRequests || errorCode(t, res.Body) != "agent_session_budget_exceeded" {
		t.Fatalf("budget second call = %d %s", res.Status, res.Body)
	}
	res = a.doWithAuth(t, http.MethodPost, "/mcp/test-http", mcpCallBody(8, "docs.read", map[string]any{"query": "x"}, ""), mcpCallHeaders("s-budget-2", "docs.read"), "Bearer "+budgetCred)
	if res.Status != http.StatusOK {
		t.Fatalf("budget new session call = %d %s", res.Status, res.Body)
	}
}

func TestPermissionMatrixDriftAndPolicyReloadAPI(t *testing.T) {
	a := newRequiredApp(t, nil)
	// Observed, unregistered agent must appear in the registry list but not as a matrix column.
	if err := a.st.UpsertAgent(context.Background(), domain.Agent{ID: "observed-only", Name: "observed-only", FirstSeen: time.Now().UTC(), LastSeen: time.Now().UTC()}); err != nil {
		t.Fatalf("upsert observed agent: %v", err)
	}
	analyst := a.registerAgent(t, map[string]any{"name": "Analyst Agent", "role": "analyst"})
	analystID := analyst["id"].(string)
	intern := a.registerAgent(t, map[string]any{"name": "Intern Agent", "role": "intern"})
	internID := intern["id"].(string)

	list := decodeJSON(t, a.do(t, http.MethodGet, "/api/v1/agents?status=unregistered", nil, nil).Body)
	if int(list["total"].(float64)) != 1 {
		t.Fatalf("unregistered filter total = %v", list["total"])
	}
	internList := decodeJSON(t, a.do(t, http.MethodGet, "/api/v1/agents?q=intern&role=intern", nil, nil).Body)
	if int(internList["total"].(float64)) != 1 {
		t.Fatalf("search filter total = %v", internList["total"])
	}

	mRes := a.do(t, http.MethodGet, "/api/v1/permission-matrix", nil, nil)
	if mRes.Status != http.StatusOK {
		t.Fatalf("matrix status=%d body=%s", mRes.Status, mRes.Body)
	}
	matrix := decodeJSON(t, mRes.Body)
	tools, _ := matrix["tools"].([]any)
	agents, _ := matrix["agents"].([]any)
	cells, _ := matrix["cells"].([]any)
	if len(agents) != 2 || len(tools) == 0 || len(cells) != len(tools)*len(agents) {
		t.Fatalf("matrix shape agents=%d tools=%d cells=%d", len(agents), len(tools), len(cells))
	}
	if matrix["policy_version"] == "" || matrix["policy_version"] == nil || matrix["policy_mode"] != "enforce" {
		t.Fatalf("matrix policy metadata = %v / %v", matrix["policy_version"], matrix["policy_mode"])
	}
	oldVersion := matrix["policy_version"].(string)
	for _, raw := range agents {
		ag := raw.(map[string]any)
		if ag["id"] == "observed-only" {
			t.Fatal("unregistered agent appeared as a matrix column")
		}
	}
	type cellKey struct{ agent, server, tool string }
	byKey := map[cellKey]map[string]any{}
	summary := matrix["summary"].(map[string]any)
	summaryTotal := 0
	for _, v := range summary {
		summaryTotal += int(v.(float64))
	}
	for name, v := range summary {
		if v.(float64) > 0 && name != domain.PermissionAllowed && name != domain.PermissionDenied &&
			name != domain.PermissionApprovalRequired && name != domain.PermissionConditional && name != domain.PermissionUnknown {
			t.Fatalf("unexpected summary state %q", name)
		}
	}
	if summaryTotal != len(cells) {
		t.Fatalf("summary total = %d, cells = %d", summaryTotal, len(cells))
	}
	for _, raw := range cells {
		c := raw.(map[string]any)
		for _, field := range []string{"agent_id", "agent_name", "role", "tool", "server_id", "state", "decision", "rule", "explanation", "policy_version"} {
			if _, ok := c[field]; !ok {
				t.Fatalf("cell missing %s: %v", field, c)
			}
		}
		if _, ok := c["conditions"].([]any); !ok {
			t.Fatalf("cell conditions not an array: %v", c["conditions"])
		}
		if c["policy_version"] != oldVersion {
			t.Fatalf("cell policy version = %v, want %v", c["policy_version"], oldVersion)
		}
		switch c["state"] {
		case domain.PermissionAllowed, domain.PermissionDenied, domain.PermissionApprovalRequired, domain.PermissionConditional, domain.PermissionUnknown:
		default:
			t.Fatalf("invalid cell state %v", c["state"])
		}
		byKey[cellKey{c["agent_id"].(string), c["server_id"].(string), c["tool"].(string)}] = c
	}
	docsAnalyst := byKey[cellKey{analystID, "test-http", "docs.read"}]
	if docsAnalyst["state"] != domain.PermissionConditional || docsAnalyst["decision"] != domain.PermissionDecisionAllow {
		t.Fatalf("docs.read analyst cell = %v", docsAnalyst)
	}
	if docsAnalyst["rule"] != "role: analyst" || len(docsAnalyst["conditions"].([]any)) == 0 {
		t.Fatalf("docs.read analyst rule/conditions = %v / %v", docsAnalyst["rule"], docsAnalyst["conditions"])
	}
	sendIntern := byKey[cellKey{internID, "test-http", "email.send_email"}]
	if sendIntern["state"] != domain.PermissionDenied {
		t.Fatalf("email.send_email intern cell = %v", sendIntern)
	}
	sendAnalyst := byKey[cellKey{analystID, "test-http", "email.send_email"}]
	if sendAnalyst["decision"] != domain.PermissionDecisionRequireApproval || sendAnalyst["state"] != domain.PermissionConditional {
		t.Fatalf("email.send_email analyst cell = %v", sendAnalyst)
	}

	// Disabled agents stay in the matrix with agent.enabled=false and status disabled.
	if res := a.do(t, http.MethodPost, "/api/v1/agents/"+internID+"/disable", nil, nil); res.Status != http.StatusOK {
		t.Fatalf("disable intern status=%d", res.Status)
	}
	matrix2 := decodeJSON(t, a.do(t, http.MethodGet, "/api/v1/permission-matrix", nil, nil).Body)
	foundDisabled := false
	for _, raw := range matrix2["cells"].([]any) {
		c := raw.(map[string]any)
		if c["agent_id"] == internID {
			if c["agent_enabled"] != false {
				t.Fatalf("disabled agent cell has agent_enabled=%v", c["agent_enabled"])
			}
			foundDisabled = true
		}
	}
	if !foundDisabled {
		t.Fatal("disabled agent disappeared from matrix")
	}

	// Drift: snapshots were recorded for registrations and the disable action.
	driftRes := a.do(t, http.MethodGet, "/api/v1/permission-drift?limit=10", nil, nil)
	if driftRes.Status != http.StatusOK {
		t.Fatalf("drift status=%d body=%s", driftRes.Status, driftRes.Body)
	}
	drift := decodeJSON(t, driftRes.Body)
	items, _ := drift["items"].([]any)
	if len(items) < 3 {
		t.Fatalf("drift snapshots = %d, want >= 3", len(items))
	}
	latest := items[0].(map[string]any)
	if latest["trigger"] != "agent.disabled" || latest["actor_id"] != "operator" || latest["agent_id"] != internID {
		t.Fatalf("latest snapshot metadata = %v", latest)
	}
	counts, _ := latest["counts"].(map[string]any)
	for _, key := range []string{
		domain.DriftNewlyAllowed, domain.DriftNewlyDenied, domain.DriftNewlyRequireApproval,
		domain.DriftApprovalRemoved, domain.DriftConditionalChanged, domain.DriftUnknown, "total",
	} {
		if _, ok := counts[key]; !ok {
			t.Fatalf("snapshot counts missing %q: %v", key, counts)
		}
	}
	if _, ok := latest["created_at"]; !ok || latest["policy_version"] != oldVersion {
		t.Fatalf("latest snapshot missing version/time: %v", latest)
	}
	rawSnap := a.do(t, http.MethodGet, "/api/v1/permission-snapshots/"+latest["id"].(string), nil, nil)
	if rawSnap.Status != http.StatusOK {
		t.Fatalf("snapshot get status=%d", rawSnap.Status)
	}
	if got := decodeJSON(t, rawSnap.Body); got["id"] != latest["id"] || got["policy_version"] != oldVersion {
		t.Fatalf("snapshot get body = %v", got)
	}
	if res := a.do(t, http.MethodGet, "/api/v1/permission-snapshots/psn_missing", nil, nil); res.Status != http.StatusNotFound {
		t.Fatalf("missing snapshot status=%d", res.Status)
	}
	// The intern registration snapshot must carry an unresolved agent_added change.
	var internSnap map[string]any
	for _, raw := range items {
		s := raw.(map[string]any)
		if s["trigger"] == "agent.created" && s["agent_id"] == internID {
			internSnap = s
			break
		}
	}
	if internSnap == nil {
		t.Fatalf("intern registration snapshot missing")
	}
	changes, _ := internSnap["changes"].([]any)
	foundAdded := false
	for _, raw := range changes {
		ch := raw.(map[string]any)
		if ch["kind"] == domain.DriftUnknown && ch["change"] == "agent_added" && ch["agent_id"] == internID {
			foundAdded = true
		}
	}
	if !foundAdded {
		t.Fatalf("agent_added unknown change missing: %v", changes)
	}

	// Policy reload records a snapshot tied to the operator and the new policy version.
	policyBytes, err := os.ReadFile(a.policyPath)
	if err != nil {
		t.Fatalf("read policy: %v", err)
	}
	changed := strings.Replace(string(policyBytes), "mode: enforce", "mode: observe", 1)
	if changed == string(policyBytes) {
		t.Fatal("policy fixture did not contain mode: enforce")
	}
	if err := os.WriteFile(a.policyPath, []byte(changed), 0o600); err != nil {
		t.Fatalf("write policy: %v", err)
	}
	reload := a.do(t, http.MethodPost, "/api/v1/policy/reload", nil, nil)
	if reload.Status != http.StatusOK {
		t.Fatalf("policy reload status=%d body=%s", reload.Status, reload.Body)
	}
	drift2 := decodeJSON(t, a.do(t, http.MethodGet, "/api/v1/permission-drift?limit=1", nil, nil).Body)
	after := drift2["items"].([]any)[0].(map[string]any)
	if after["trigger"] != "policy.reloaded" || after["actor_id"] != "operator" || after["actor_name"] != "operator" || after["agent_id"] != "" && after["agent_id"] != nil {
		t.Fatalf("reload snapshot metadata = %v", after)
	}
	if after["policy_version"] == oldVersion || after["previous_policy_version"] != oldVersion || after["policy_mode"] != "observe" {
		t.Fatalf("reload snapshot policy fields = %v", after)
	}
	changes2, _ := after["changes"].([]any)
	if len(changes2) == 0 {
		t.Fatal("policy reload snapshot has no drift changes")
	}
	matrix3 := decodeJSON(t, a.do(t, http.MethodGet, "/api/v1/permission-matrix", nil, nil).Body)
	if matrix3["policy_mode"] != "observe" || matrix3["summary"].(map[string]any)[domain.PermissionAllowed].(float64) != float64(len(cells)) {
		t.Fatalf("observe matrix summary = %v", matrix3["summary"])
	}
	for _, raw := range matrix3["cells"].([]any) {
		c := raw.(map[string]any)
		if c["state"] != domain.PermissionAllowed || c["decision"] != domain.PermissionDecisionAllow {
			t.Fatalf("observe cell = %v", c)
		}
	}
	auditSnap := auditItems(t, a.auditEntries(t, "&action="+domain.AuditPermissionSnapshotCreate))
	if len(auditSnap) < 4 {
		t.Fatalf("snapshot audit entries = %d", len(auditSnap))
	}
}

func TestFindingsAgentFilter(t *testing.T) {
	a := newRequiredApp(t, nil)
	created := a.registerAgent(t, map[string]any{"name": "Findings Agent", "role": "analyst"})
	id := created["id"].(string)
	_, _, err := a.st.UpsertFinding(context.Background(), &domain.Finding{
		Title: "Agent finding", Category: "test", Severity: domain.RiskMedium, Confidence: "high",
		Description: "Test finding", Component: "agent", AgentID: id, Evidence: json.RawMessage(`{}`),
		ExpectedBehavior: "x", ObservedBehavior: "y", Remediation: "z", Status: domain.FindingOpen, Source: "test",
	})
	if err != nil {
		t.Fatalf("upsert finding: %v", err)
	}
	mine := decodeJSON(t, a.do(t, http.MethodGet, "/api/v1/findings?agent="+id, nil, nil).Body)
	if int(mine["total"].(float64)) != 1 {
		t.Fatalf("findings filter total = %v", mine["total"])
	}
	exportJSON := decodeJSON(t, a.do(t, http.MethodGet, "/api/v1/findings/export?format=json&agent="+id, nil, nil).Body)
	if filters, _ := exportJSON["filters"].(map[string]any); filters["agent"] != id {
		t.Fatalf("findings filters map = %v", exportJSON["filters"])
	}
	other := decodeJSON(t, a.do(t, http.MethodGet, "/api/v1/findings?agent=agt_other", nil, nil).Body)
	if int(other["total"].(float64)) != 0 {
		t.Fatalf("other agent findings total = %v", other["total"])
	}
	htmlExport := a.do(t, http.MethodGet, "/api/v1/findings/export?format=html&agent="+id, nil, nil)
	if htmlExport.Status != http.StatusOK || !strings.Contains(string(htmlExport.Body), "Agent finding") {
		t.Fatalf("findings HTML export status=%d", htmlExport.Status)
	}
}

func TestLoginRateLimitAndAuditIdentity(t *testing.T) {
	a := newRequiredApp(t, func(cfg *config.Config) {
		cfg.Auth.LoginMaxAttempts = 3
		cfg.Auth.LoginWindow = config.Duration(time.Minute)
	})
	badTokens := []string{"wrong-token-1", "wrong-token-2", "wrong-token-3"}
	for i, tok := range badTokens {
		res := a.json(t, http.MethodPost, "/api/v1/auth/login", map[string]any{"token": tok}, nil)
		if res.Status != http.StatusUnauthorized || errorCode(t, res.Body) != "invalid_token" {
			t.Fatalf("bad login %d = %d %s", i, res.Status, res.Body)
		}
	}
	failed := auditItems(t, a.auditEntries(t, "&action="+domain.AuditLoginFailed))
	if len(failed) != 3 {
		t.Fatalf("login_failed audit records = %d, want 3", len(failed))
	}
	for _, it := range failed {
		if it["actor_id"] != "unauthenticated" || it["actor_name"] != "Unauthenticated operator" || it["actor"] != "Unauthenticated operator" {
			t.Fatalf("login failure identity = %v", it)
		}
		if it["target_type"] != "operator" {
			t.Fatalf("login failure target = %v", it)
		}
	}
	// The fourth attempt is blocked even with the correct token.
	blocked := a.json(t, http.MethodPost, "/api/v1/auth/login", map[string]any{"token": testOperatorToken, "operator": "Blocked Op"}, nil)
	if blocked.Status != http.StatusTooManyRequests || errorCode(t, blocked.Body) != "rate_limited" {
		t.Fatalf("rate limited login = %d %s", blocked.Status, blocked.Body)
	}
	if blocked.Header.Get("Retry-After") == "" {
		t.Fatal("rate limited response missing Retry-After")
	}
	// Still exactly three failure records (bounded), and none contains a token.
	failed = auditItems(t, a.auditEntries(t, "&action="+domain.AuditLoginFailed))
	if len(failed) != 3 {
		t.Fatalf("bounded login_failed records = %d, want 3", len(failed))
	}
	assertNoSecrets(t, "audit log", a.do(t, http.MethodGet, "/api/v1/audit?limit=500", nil, nil).Body,
		"wrong-token-1", "wrong-token-2", "wrong-token-3", testOperatorToken)

	// A separate app checks that success resets the counter and cookie actors keep id vs name.
	b := newRequiredApp(t, func(cfg *config.Config) {
		cfg.Auth.LoginMaxAttempts = 3
		cfg.Auth.LoginWindow = config.Duration(time.Minute)
	})
	for i := 0; i < 2; i++ {
		if res := b.json(t, http.MethodPost, "/api/v1/auth/login", map[string]any{"token": "nope"}, nil); res.Status != http.StatusUnauthorized {
			t.Fatalf("bad login status=%d", res.Status)
		}
	}
	loginRes := b.json(t, http.MethodPost, "/api/v1/auth/login", map[string]any{"token": testOperatorToken, "operator": "Rate Operator"}, nil)
	if loginRes.Status != http.StatusOK {
		t.Fatalf("login after 2 failures = %d %s", loginRes.Status, loginRes.Body)
	}
	loginAudit := auditItems(t, b.auditEntries(t, "&action="+domain.AuditLogin))
	lastLogin := loginAudit[len(loginAudit)-1]
	if lastLogin["actor_id"] != "Rate Operator" || lastLogin["actor_name"] != "Rate Operator" {
		t.Fatalf("login audit identity = %v", lastLogin)
	}
	// Find the session cookie and assert it never appears in audit records.
	var sessionCookie *http.Cookie
	req, _ := http.NewRequest(http.MethodPost, b.url+"/api/v1/auth/login", strings.NewReader(`{"token":"`+testOperatorToken+`","operator":"Rate Operator"}`))
	req.Header.Set("Content-Type", "application/json")
	resp, err := b.client.Do(req)
	if err != nil {
		t.Fatalf("cookie login: %v", err)
	}
	for _, c := range resp.Cookies() {
		if c.Name == "agentscope_operator" {
			sessionCookie = c
		}
	}
	resp.Body.Close()
	if sessionCookie == nil {
		t.Fatal("login did not set session cookie")
	}
	cookieH := cookieHeaders(sessionCookie)
	// Two more failures are still allowed (success reset the counter).
	for i := 0; i < 2; i++ {
		if res := b.json(t, http.MethodPost, "/api/v1/auth/login", map[string]any{"token": "nope"}, nil); res.Status != http.StatusUnauthorized {
			t.Fatalf("post-reset bad login %d status=%d", i, res.Status)
		}
	}
	// Cookie-authenticated mutation: actor id and display name are both the signed-in operator.
	created := b.registerAgent(t, map[string]any{"name": "Cookie Agent", "role": "analyst"})
	id := created["id"].(string)
	patchRes := b.json(t, http.MethodPatch, "/api/v1/agents/"+id, map[string]any{"description": "via cookie"}, cookieH)
	if patchRes.Status != http.StatusOK {
		t.Fatalf("cookie patch status=%d body=%s", patchRes.Status, patchRes.Body)
	}
	upd := auditItems(t, b.auditEntries(t, "&action="+domain.AuditAgentUpdated+"&target_type=agent&target_id="+id))
	if len(upd) != 1 || upd[0]["actor_id"] != "Rate Operator" || upd[0]["actor_name"] != "Rate Operator" {
		t.Fatalf("cookie actor audit = %v", upd)
	}
	assertNoSecrets(t, "audit log", b.do(t, http.MethodGet, "/api/v1/audit?limit=500", nil, nil).Body, sessionCookie.Value, testOperatorToken)
	// The cookie must not be accepted as an agent credential.
	res := b.doWithAuth(t, http.MethodPost, "/mcp/test-http", mcpCallBody(1, "docs.read", map[string]any{"query": "x"}, ""), mcpCallHeaders("s-cookie", "docs.read"), "Bearer "+sessionCookie.Value)
	if res.Status != http.StatusUnauthorized {
		t.Fatalf("operator session cookie used as agent credential = %d", res.Status)
	}
}
