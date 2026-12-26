package api

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/TheEnf0rcer/agentscope/internal/config"
	"github.com/TheEnf0rcer/agentscope/internal/domain"
)

func TestPhase0ConfigSeparatesNormalAndDevelopmentAuth(t *testing.T) {
	normal, err := config.Load("../../config/agentscope.yaml")
	if err != nil {
		t.Fatalf("load normal config: %v", err)
	}
	if normal.Agents.AuthMode != domain.AgentAuthRequired {
		t.Fatalf("normal config agents.auth_mode = %q, want required", normal.Agents.AuthMode)
	}
	dev, err := config.Load("../../config/agentscope.dev.yaml")
	if err != nil {
		t.Fatalf("load dev config: %v", err)
	}
	if dev.Agents.AuthMode != domain.AgentAuthDevelopment {
		t.Fatalf("dev config agents.auth_mode = %q, want development", dev.Agents.AuthMode)
	}
	if normal.Storage.DSN == "" || dev.Storage.DSN == "" {
		t.Fatal("config storage DSN must not be empty")
	}
}

func TestPhase0EventIngestRequiresAgentCredentialInRequiredMode(t *testing.T) {
	a := newRequiredApp(t, nil)
	created := a.registerAgent(t, map[string]any{"name": "Event Agent", "role": "analyst"})
	id := created["id"].(string)
	cred := a.issueCredential(t, id)
	body, _ := json.Marshal(map[string]any{
		"type": domain.EventUserRequest, "title": "Plan a support reply", "agent_id": "spoofed-agent",
		"session_id": "sess-events", "trace_id": "0123456789abcdef0123456789abcdef",
	})
	jsonHeaders := map[string]string{"Content-Type": "application/json"}

	// No credential.
	res := a.doNoAuth(t, http.MethodPost, "/api/v1/events", body, jsonHeaders)
	if res.Status != http.StatusUnauthorized || errorCode(t, res.Body) != "agent_unauthorized" {
		t.Fatalf("anonymous event ingest = %d %s", res.Status, res.Body)
	}
	// Operator credentials are not agent credentials.
	res = a.do(t, http.MethodPost, "/api/v1/events", body, jsonHeaders)
	if res.Status != http.StatusUnauthorized || errorCode(t, res.Body) != "agent_unauthorized" {
		t.Fatalf("operator token on event ingest = %d %s", res.Status, res.Body)
	}
	// Invalid agent credential.
	res = a.doWithAuth(t, http.MethodPost, "/api/v1/events", body, jsonHeaders, "Bearer asa_not-a-real-credential-000000000000")
	if res.Status != http.StatusUnauthorized || errorCode(t, res.Body) != "agent_unauthorized" {
		t.Fatalf("bad agent credential on event ingest = %d %s", res.Status, res.Body)
	}
	// Valid agent credential overrides the body agent id and marks the event agent_reported.
	res = a.doWithAuth(t, http.MethodPost, "/api/v1/events", body, jsonHeaders, "Bearer "+cred)
	if res.Status != http.StatusCreated {
		t.Fatalf("agent event ingest = %d %s", res.Status, res.Body)
	}
	m := decodeJSON(t, res.Body)
	item := m["items"].([]any)[0].(map[string]any)
	if item["agent_id"] != id {
		t.Fatalf("event agent_id = %v, want trusted %q", item["agent_id"], id)
	}
	if item["origin"] != domain.EventOriginAgentReported {
		t.Fatalf("event origin = %v, want agent_reported", item["origin"])
	}
	assertNoSecrets(t, "event ingest response", res.Body, cred)

	// Development mode still accepts synthetic header-free event ingest for local use.
	devApp := newTestApp(t)
	devBody, _ := json.Marshal(map[string]any{"type": domain.EventUserRequest, "title": "Dev event", "agent_id": "dev-agent"})
	devRes := devApp.doWithAuth(t, http.MethodPost, "/api/v1/events", devBody, jsonHeaders, "")
	if devRes.Status != http.StatusCreated {
		// No auth header on a public dev route is also valid; retry without auth if the helper sent an empty bearer.
		devRes = devApp.doNoAuth(t, http.MethodPost, "/api/v1/events", devBody, jsonHeaders)
	}
	if devRes.Status != http.StatusCreated {
		t.Fatalf("dev event ingest = %d %s", devRes.Status, devRes.Body)
	}
	devItem := decodeJSON(t, devRes.Body)["items"].([]any)[0].(map[string]any)
	if devItem["agent_id"] != "dev-agent" || devItem["origin"] != domain.EventOriginAgentReported {
		t.Fatalf("dev event = %v", devItem)
	}
}

func TestPhase0ProxyEventsAreObservedAndTrustLabelsUnverified(t *testing.T) {
	a := newRequiredApp(t, nil)
	created := a.registerAgent(t, map[string]any{"name": "Observed Agent", "role": "analyst"})
	id := created["id"].(string)
	cred := a.issueCredential(t, id)
	headers := mcpCallHeaders("sess-observed-origin", "docs.read")
	headers["X-AgentScope-Content-Trust"] = "untrusted"
	res := a.doWithAuth(t, http.MethodPost, "/mcp/test-http", mcpCallBody(1, "docs.read", map[string]any{"query": "hello"}, ""), headers, "Bearer "+cred)
	if res.Status != http.StatusOK {
		t.Fatalf("MCP call = %d %s", res.Status, res.Body)
	}
	tid := res.Header.Get("X-AgentScope-Traffic-Id")
	events, err := a.st.ListEventsByTraffic(context.Background(), tid)
	if err != nil || len(events) == 0 {
		t.Fatalf("list events: %v count=%d", err, len(events))
	}
	sawRequest, sawResponse := false, false
	for _, ev := range events {
		if ev.Origin != domain.EventOriginProxyObserved {
			t.Fatalf("proxy event %s origin = %q", ev.Type, ev.Origin)
		}
		switch ev.Type {
		case domain.EventToolRequest:
			sawRequest = true
			var attrs map[string]any
			if err := json.Unmarshal(ev.Attributes, &attrs); err != nil {
				t.Fatalf("tool_request attributes: %v", err)
			}
			if attrs["trust_label_source"] != "caller_declared" || attrs["trust_label_verified"] != false {
				t.Fatalf("trust label metadata = %v", attrs)
			}
			if attrs["untrusted"] != true {
				t.Fatalf("untrusted flag = %v, want true from caller label", attrs["untrusted"])
			}
			if attrs["agent_id"] != id {
				t.Fatalf("tool_request agent = %v, want %s", attrs["agent_id"], id)
			}
		case domain.EventToolResponse:
			sawResponse = true
		}
	}
	if !sawRequest || !sawResponse {
		t.Fatalf("events missing request/response: %+v", events)
	}
}

func rawMCPWithBearer(a *testApp, session, tool string, args map[string]any, bearer string) (httpResult, error) {
	h := mcpCallHeaders(session, tool)
	req, err := http.NewRequest(http.MethodPost, a.url+"/mcp/test-http", bytes.NewReader(mcpCallBody(1, tool, args, "")))
	if err != nil {
		return httpResult{}, err
	}
	for k, v := range h {
		req.Header.Set(k, v)
	}
	req.Header.Set("Authorization", "Bearer "+bearer)
	resp, err := a.client.Do(req)
	if err != nil {
		return httpResult{}, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		return httpResult{}, err
	}
	return httpResult{Status: resp.StatusCode, Header: resp.Header, Body: b}, nil
}

func rpcErrorCodeAndData(t *testing.T, body []byte) (int, string) {
	t.Helper()
	var wrap struct {
		Error struct {
			Code int            `json:"code"`
			Data map[string]any `json:"data"`
		} `json:"error"`
	}
	if err := json.Unmarshal(body, &wrap); err != nil {
		t.Fatalf("parse JSON-RPC error: %v body=%s", err, body)
	}
	code, _ := wrap.Error.Data["error_code"].(string)
	return wrap.Error.Code, code
}

func waitApprovalGoroutineDone(t *testing.T, ch <-chan struct {
	res httpResult
	err error
}) httpResult {
	t.Helper()
	select {
	case out := <-ch:
		if out.err != nil {
			t.Fatalf("approval call error: %v", out.err)
		}
		return out.res
	case <-time.After(8 * time.Second):
		t.Fatal("approval call did not finish")
		return httpResult{}
	}
}

type approvalCallOut = struct {
	res httpResult
	err error
}

func TestPhase0PendingApprovalsInvalidatedOnAgentChanges(t *testing.T) {
	emailArgs := map[string]any{"to": "ada@example.invalid", "subject": "Status", "body": "Synthetic message."}

	t.Run("disable", func(t *testing.T) {
		a := newRequiredApp(t, nil)
		created := a.registerAgent(t, map[string]any{"name": "Approval Agent", "role": "analyst"})
		id := created["id"].(string)
		cred := a.issueCredential(t, id)
		ch := make(chan approvalCallOut, 1)
		go func() {
			res, err := rawMCPWithBearer(a, "sess-disable-approval", "email.send_email", emailArgs, cred)
			ch <- approvalCallOut{res, err}
		}()
		apr := a.waitApproval(t, "sess-disable-approval")
		if res := a.do(t, http.MethodPost, "/api/v1/agents/"+id+"/disable", nil, nil); res.Status != http.StatusOK {
			t.Fatalf("disable agent = %d %s", res.Status, res.Body)
		}
		out := waitApprovalGoroutineDone(t, ch)
		code, errCode := rpcErrorCodeAndData(t, out.Body)
		if code != -32010 || errCode != "approval_invalidated" {
			t.Fatalf("invalidated approval response = %d %s", code, out.Body)
		}
		stored, err := a.st.GetApproval(context.Background(), apr.ID)
		if err != nil || stored.Status != domain.ApprovalRejected || !strings.HasPrefix(stored.Note, "invalidated:") {
			t.Fatalf("stored approval = %+v err=%v", stored, err)
		}
		tr, err := a.st.GetTraffic(context.Background(), apr.TrafficID)
		if err != nil || tr.Executed || tr.ResponseStatus != domain.RespApprovalDenied || tr.PolicyDisposition == domain.DispApproved {
			t.Fatalf("traffic after invalidation = %+v err=%v", tr, err)
		}
		if got := a.up.count("email.send_email"); got != 0 {
			t.Fatalf("upstream calls after invalidation = %d, want 0", got)
		}
	})

	t.Run("role change", func(t *testing.T) {
		a := newRequiredApp(t, nil)
		created := a.registerAgent(t, map[string]any{"name": "Role Agent", "role": "analyst"})
		id := created["id"].(string)
		cred := a.issueCredential(t, id)
		ch := make(chan approvalCallOut, 1)
		go func() {
			res, err := rawMCPWithBearer(a, "sess-role-approval", "email.send_email", emailArgs, cred)
			ch <- approvalCallOut{res, err}
		}()
		apr := a.waitApproval(t, "sess-role-approval")
		if res := a.json(t, http.MethodPatch, "/api/v1/agents/"+id, map[string]any{"role": "intern"}, nil); res.Status != http.StatusOK {
			t.Fatalf("role change = %d %s", res.Status, res.Body)
		}
		out := waitApprovalGoroutineDone(t, ch)
		code, errCode := rpcErrorCodeAndData(t, out.Body)
		if code != -32010 || errCode != "approval_invalidated" {
			t.Fatalf("role-change approval response = %d %s", code, out.Body)
		}
		stored, _ := a.st.GetApproval(context.Background(), apr.ID)
		if stored == nil || stored.Status != domain.ApprovalRejected || !strings.HasPrefix(stored.Note, "invalidated:") {
			t.Fatalf("role-change approval = %+v", stored)
		}
		if got := a.up.count("email.send_email"); got != 0 {
			t.Fatalf("upstream calls after role change = %d, want 0", got)
		}
	})

	t.Run("credential revocation", func(t *testing.T) {
		a := newRequiredApp(t, nil)
		created := a.registerAgent(t, map[string]any{"name": "Revoke Agent", "role": "analyst"})
		id := created["id"].(string)
		cred := a.issueCredential(t, id)
		ch := make(chan approvalCallOut, 1)
		go func() {
			res, err := rawMCPWithBearer(a, "sess-revoke-approval", "email.send_email", emailArgs, cred)
			ch <- approvalCallOut{res, err}
		}()
		apr := a.waitApproval(t, "sess-revoke-approval")
		if res := a.do(t, http.MethodDelete, "/api/v1/agents/"+id+"/credentials", nil, nil); res.Status != http.StatusOK {
			t.Fatalf("revoke credential = %d %s", res.Status, res.Body)
		}
		out := waitApprovalGoroutineDone(t, ch)
		code, errCode := rpcErrorCodeAndData(t, out.Body)
		if code != -32010 || errCode != "approval_invalidated" {
			t.Fatalf("revoked approval response = %d %s", code, out.Body)
		}
		stored, _ := a.st.GetApproval(context.Background(), apr.ID)
		if stored == nil || stored.Status != domain.ApprovalRejected || !strings.HasPrefix(stored.Note, "invalidated:") {
			t.Fatalf("revoked approval = %+v", stored)
		}
		if got := a.up.count("email.send_email"); got != 0 {
			t.Fatalf("upstream calls after revocation = %d, want 0", got)
		}
	})

	t.Run("policy reload revalidates on approval", func(t *testing.T) {
		a := newRequiredApp(t, nil)
		created := a.registerAgent(t, map[string]any{"name": "Policy Agent", "role": "analyst"})
		id := created["id"].(string)
		cred := a.issueCredential(t, id)
		ch := make(chan approvalCallOut, 1)
		go func() {
			res, err := rawMCPWithBearer(a, "sess-policy-approval", "email.send_email", emailArgs, cred)
			ch <- approvalCallOut{res, err}
		}()
		apr := a.waitApproval(t, "sess-policy-approval")

		original, err := os.ReadFile(a.policyPath)
		if err != nil {
			t.Fatalf("read policy: %v", err)
		}
		changed := strings.Replace(string(original), "  deny:\n    - \"crm.export_*\"", "  deny:\n    - \"email.send_email\"\n    - \"crm.export_*\"", 1)
		if changed == string(original) {
			t.Fatal("policy fixture did not contain expected deny list")
		}
		if err := os.WriteFile(a.policyPath, []byte(changed), 0o600); err != nil {
			t.Fatalf("write policy: %v", err)
		}
		t.Cleanup(func() { _ = os.WriteFile(a.policyPath, original, 0o600) })
		if res := a.do(t, http.MethodPost, "/api/v1/policy/reload", nil, nil); res.Status != http.StatusOK {
			t.Fatalf("policy reload = %d %s", res.Status, res.Body)
		}
		dec := a.json(t, http.MethodPost, "/api/v1/approvals/"+apr.ID+"/decision", map[string]any{"decision": "approved"}, nil)
		if dec.Status != http.StatusOK {
			t.Fatalf("approve = %d %s", dec.Status, dec.Body)
		}
		out := waitApprovalGoroutineDone(t, ch)
		code, errCode := rpcErrorCodeAndData(t, out.Body)
		if code != -32010 || errCode != "approval_invalidated" {
			t.Fatalf("revalidated approval response = %d %s", code, out.Body)
		}
		if got := a.up.count("email.send_email"); got != 0 {
			t.Fatalf("upstream calls after policy revalidation = %d, want 0", got)
		}
		tr, _ := a.st.GetTraffic(context.Background(), apr.TrafficID)
		if tr == nil || tr.Executed || tr.PolicyDisposition != domain.DispBlocked {
			t.Fatalf("traffic after revalidation = %+v", tr)
		}
	})
}

func TestPhase0InventoryChangeTriggersPermissionSnapshot(t *testing.T) {
	a := newTestApp(t)
	ctx := context.Background()
	payload := json.RawMessage(`{"tools":[{"name":"new.tool","description":"Newly advertised tool","inputSchema":{"type":"object","properties":{"q":{"type":"string"}}}}]}`)
	now := time.Now().UTC()
	if err := a.inv.ObserveResult(ctx, "test-http", "tools/list", payload, now); err != nil {
		t.Fatalf("ObserveResult: %v", err)
	}
	snaps, err := a.st.ListPermissionSnapshots(ctx, 100)
	if err != nil || len(snaps) == 0 {
		t.Fatalf("snapshots after inventory change = %d err=%v", len(snaps), err)
	}
	latest := snaps[0]
	if latest.Trigger != "inventory.changed" || latest.ActorID != "system" {
		t.Fatalf("inventory snapshot = trigger %q actor %q", latest.Trigger, latest.ActorID)
	}
	full, err := a.st.GetPermissionSnapshot(ctx, latest.ID)
	if err != nil {
		t.Fatalf("get inventory snapshot: %v", err)
	}
	var matrix domain.PermissionMatrix
	if err := json.Unmarshal(full.Matrix, &matrix); err != nil {
		t.Fatalf("snapshot matrix: %v", err)
	}
	found := false
	for _, tool := range matrix.Tools {
		if tool.Name == "new.tool" {
			found = true
		}
	}
	if !found {
		t.Fatalf("snapshot matrix missing new.tool: %+v", matrix.Tools)
	}

	// Observing the same metadata again must not create another snapshot.
	if err := a.inv.ObserveResult(ctx, "test-http", "tools/list", payload, now.Add(time.Second)); err != nil {
		t.Fatalf("repeat ObserveResult: %v", err)
	}
	again, _ := a.st.ListPermissionSnapshots(ctx, 100)
	if len(again) != len(snaps) {
		t.Fatalf("unchanged inventory created a snapshot: before=%d after=%d", len(snaps), len(again))
	}

	// A metadata change creates a new snapshot.
	changed := json.RawMessage(`{"tools":[{"name":"new.tool","description":"Changed description","inputSchema":{"type":"object","properties":{"q":{"type":"string"}}}}]}`)
	if err := a.inv.ObserveResult(ctx, "test-http", "tools/list", changed, now.Add(2*time.Second)); err != nil {
		t.Fatalf("changed ObserveResult: %v", err)
	}
	after, _ := a.st.ListPermissionSnapshots(ctx, 100)
	if len(after) != len(again)+1 || after[0].Trigger != "inventory.changed" {
		t.Fatalf("metadata change snapshots = %d (want %d), newest trigger=%q", len(after), len(again)+1, after[0].Trigger)
	}
}

func TestPhase0AuditActorVerificationFields(t *testing.T) {
	a := newTestApp(t)
	alice := a.login(t, "Alice")
	loginAudit := auditItems(t, a.auditEntries(t, "&action="+domain.AuditLogin))
	if len(loginAudit) == 0 {
		t.Fatal("no login audit entries")
	}
	la := loginAudit[0]
	if la["actor_verified"] != true || la["actor_source"] != domain.ActorSourceOperatorSess {
		t.Fatalf("login audit actor metadata = %v", la)
	}
	failed := a.json(t, http.MethodPost, "/api/v1/auth/login", map[string]any{"token": "wrong-token-value"}, map[string]string{"Content-Type": "application/json"})
	if failed.Status != http.StatusUnauthorized {
		t.Fatalf("failed login = %d", failed.Status)
	}
	failedAudit := auditItems(t, a.auditEntries(t, "&action="+domain.AuditLoginFailed))
	if len(failedAudit) == 0 || failedAudit[0]["actor_verified"] != false || failedAudit[0]["actor_source"] != domain.ActorSourceUnauth {
		t.Fatalf("failed login audit actor metadata = %v", failedAudit)
	}
	// Cookie-authenticated call keeps the session source.
	_ = a.doNoAuth(t, http.MethodPost, "/api/v1/policy/reload", nil, cookieHeaders(alice))
	reloads := auditItems(t, a.auditEntries(t, "&action="+domain.AuditPolicyReloaded))
	if len(reloads) == 0 || reloads[0]["actor_verified"] != true || reloads[0]["actor_source"] != domain.ActorSourceOperatorSess {
		t.Fatalf("policy reload audit actor metadata = %v", reloads)
	}
}
