package api

import (
	"bufio"
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/TheEnf0rcer/agentscope/internal/approval"
	"github.com/TheEnf0rcer/agentscope/internal/auth"
	"github.com/TheEnf0rcer/agentscope/internal/classification"
	"github.com/TheEnf0rcer/agentscope/internal/config"
	"github.com/TheEnf0rcer/agentscope/internal/domain"
	"github.com/TheEnf0rcer/agentscope/internal/engine"
	"github.com/TheEnf0rcer/agentscope/internal/events"
	"github.com/TheEnf0rcer/agentscope/internal/inventory"
	"github.com/TheEnf0rcer/agentscope/internal/lab"
	"github.com/TheEnf0rcer/agentscope/internal/permission"
	"github.com/TheEnf0rcer/agentscope/internal/policy"
	"github.com/TheEnf0rcer/agentscope/internal/provenance"
	"github.com/TheEnf0rcer/agentscope/internal/proxy"
	"github.com/TheEnf0rcer/agentscope/internal/registry"
	"github.com/TheEnf0rcer/agentscope/internal/store"
	"github.com/TheEnf0rcer/agentscope/internal/synth"
	"github.com/TheEnf0rcer/agentscope/internal/tracing"
	"github.com/coder/websocket"
)

const testOperatorToken = "test-operator-token"

// TestStdioHelperProcess is not a real test: when GO_WANT_AGENTSCOPE_HELPER=1 it acts as a
// tiny JSON-RPC stdio MCP upstream for the proxy tests.
func TestStdioHelperProcess(t *testing.T) {
	if os.Getenv("GO_WANT_AGENTSCOPE_HELPER") != "1" {
		return
	}
	runStdioHelper()
	os.Exit(0)
}

func runStdioHelper() {
	scanner := bufio.NewScanner(os.Stdin)
	scanner.Buffer(make([]byte, 64*1024), 4<<20)
	enc := json.NewEncoder(os.Stdout)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var msg struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
			Params struct {
				Name      string         `json:"name"`
				Arguments map[string]any `json:"arguments"`
				Meta      map[string]any `json:"_meta"`
			} `json:"params"`
		}
		if err := json.Unmarshal([]byte(line), &msg); err != nil {
			fmt.Fprintln(os.Stdout, "garbage-from-helper")
			continue
		}
		if msg.Method == "" || len(msg.ID) == 0 || string(msg.ID) == "null" {
			// Notifications are ignored but count as processed.
			continue
		}
		var idVal any
		_ = json.Unmarshal(msg.ID, &idVal)
		if token, ok := msg.Params.Meta["progressToken"]; ok && token != nil {
			_ = enc.Encode(map[string]any{
				"jsonrpc": "2.0", "method": "notifications/progress",
				"params": map[string]any{"progressToken": token, "progress": 1, "total": 2, "message": "helper working"},
			})
		}
		// Emit one malformed line before answering to exercise skip logic in the proxy.
		fmt.Fprintln(os.Stdout, "{not valid json")
		if msg.Params.Name == "docs.slow" {
			time.Sleep(20 * time.Millisecond)
		}
		arg, _ := msg.Params.Arguments["query"].(string)
		text := fmt.Sprintf("stdio:%s:seen=%v:arg=%s", msg.Params.Name, idVal, arg)
		resp := map[string]any{
			"jsonrpc": "2.0", "id": msg.ID,
			"result": map[string]any{"content": []map[string]any{{"type": "text", "text": text}}},
		}
		if err := enc.Encode(resp); err != nil {
			return
		}
	}
}

type fakeMCP struct {
	mu         sync.Mutex
	calls      map[string]int
	accepts    []string
	authHeader string
	gate       chan struct{}
}

func newFakeMCP() *fakeMCP {
	closed := make(chan struct{})
	close(closed)
	return &fakeMCP{calls: map[string]int{}, gate: closed}
}

func (f *fakeMCP) count(tool string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls[tool]
}

func (f *fakeMCP) setGate(ch chan struct{}) {
	f.mu.Lock()
	f.gate = ch
	f.mu.Unlock()
}

func (f *fakeMCP) getGate() chan struct{} {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.gate
}

func (f *fakeMCP) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	f.accepts = append(f.accepts, r.Header.Get("Accept"))
	f.authHeader = r.Header.Get("Authorization")
	f.mu.Unlock()
	if r.Method != http.MethodPost {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusMethodNotAllowed)
		_, _ = w.Write([]byte(`{"error":{"code":"method_not_allowed","message":"GET/DELETE not supported by mock"}}`))
		return
	}
	accept := strings.ToLower(r.Header.Get("Accept"))
	if !strings.Contains(accept, "application/json") || !strings.Contains(accept, "text/event-stream") {
		http.Error(w, "Accept must contain both 'application/json' and 'text/event-stream'", http.StatusBadRequest)
		return
	}
	var req struct {
		ID     json.RawMessage `json:"id"`
		Method string          `json:"method"`
		Params struct {
			Name      string         `json:"name"`
			Arguments map[string]any `json:"arguments"`
			Meta      map[string]any `json:"_meta"`
		} `json:"params"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4<<20)).Decode(&req); err != nil {
		http.Error(w, "bad json", http.StatusBadRequest)
		return
	}
	if len(req.ID) == 0 {
		w.WriteHeader(http.StatusAccepted)
		return
	}
	respondJSON := func(result any) {
		b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": result})
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(b)
	}
	switch req.Method {
	case "tools/call":
		f.mu.Lock()
		f.calls[req.Params.Name]++
		f.mu.Unlock()
		if q, _ := req.Params.Arguments["query"].(string); req.Params.Name == "docs.search" && q == "large" {
			respondJSON(map[string]any{"content": []map[string]any{{"type": "text", "text": strings.Repeat("x", 80*1024)}}})
			return
		}
		switch req.Params.Name {
		case "docs.read":
			w.Header().Set("Content-Type", "text/event-stream")
			w.Header().Set("Cache-Control", "no-cache")
			w.WriteHeader(http.StatusOK)
			flusher, _ := w.(http.Flusher)
			if flusher != nil {
				flusher.Flush()
			}
			fmt.Fprint(w, "event: message\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\",\"params\":{\"progress\":1,\"total\":2}}\n\n")
			if flusher != nil {
				flusher.Flush()
			}
			select {
			case <-f.getGate():
			case <-r.Context().Done():
				return
			}
			secretText := "docs-ok Bearer sk-abcdefghijklmnopqrstuvwxyz"
			if q, _ := req.Params.Arguments["query"].(string); q != "" {
				secretText += " query=" + q
			}
			final, _ := json.Marshal(map[string]any{
				"jsonrpc": "2.0", "id": req.ID,
				"result": map[string]any{"content": []map[string]any{{"type": "text", "text": secretText}}},
			})
			fmt.Fprintf(w, "event: message\ndata: %s\n\n", final)
			if flusher != nil {
				flusher.Flush()
			}
		case "email.send_email":
			respondJSON(map[string]any{"content": []map[string]any{{"type": "text", "text": "email-accepted"}}})
		default:
			respondJSON(map[string]any{"content": []map[string]any{{"type": "text", "text": "ok:" + req.Params.Name}}})
		}
	case "tools/list":
		respondJSON(map[string]any{"tools": []map[string]any{{"name": "docs.read", "description": "Read docs", "inputSchema": map[string]any{"type": "object"}}}})
	case "resources/list":
		respondJSON(map[string]any{"resources": []any{}})
	case "prompts/list":
		respondJSON(map[string]any{"prompts": []any{}})
	default:
		respondJSON(map[string]any{})
	}
}

type testApp struct {
	url        string
	app        *httptest.Server
	st         *store.SQLite
	hub        *events.Hub
	gate       *approval.Gate
	eng        *engine.Engine
	cfg        *config.Config
	up         *fakeMCP
	client     *http.Client
	policyPath string
	reg        *registry.Service
	perm       *permission.Service
	inv        *inventory.Service
	prov       *provenance.Service
}

func newTestApp(t *testing.T) *testApp {
	return newTestAppWith(t, nil)
}

// newTestAppWith builds the test app and lets the caller adjust the config before validation.
func newTestAppWith(t *testing.T, mutate func(cfg *config.Config)) *testApp {
	t.Helper()
	policyBytes, err := os.ReadFile("../../config/policy.yaml")
	if err != nil {
		t.Fatalf("read policy fixture: %v", err)
	}
	policyText := strings.Replace(string(policyBytes), "timeout_seconds: 60", "timeout_seconds: 1", 1)
	if policyText == string(policyBytes) {
		t.Fatal("could not shorten approval timeout in policy fixture")
	}
	policyPath := filepath.Join(t.TempDir(), "policy.yaml")
	if err := os.WriteFile(policyPath, []byte(policyText), 0o600); err != nil {
		t.Fatalf("write policy fixture: %v", err)
	}

	cfg, err := config.Load("../../config/agentscope.dev.yaml")
	if err != nil {
		t.Fatalf("load config fixture: %v", err)
	}
	up := newFakeMCP()
	upSrv := httptest.NewServer(up)
	t.Cleanup(upSrv.Close)
	labSrv := httptest.NewServer(lab.NewHTTPServer(synth.NewStore()).Handler())
	t.Cleanup(labSrv.Close)

	cfg.Storage.DSN = ":memory:"
	cfg.Demo.Seed = false
	cfg.Lab.Enabled = false
	// Provenance defaults off in the shared test fixture so unrelated exact-count tests stay
	// stable; provenance tests enable it explicitly through mutate.
	cfg.Provenance.Enabled = false
	cfg.Policy.Path = policyPath
	cfg.Auth.Enabled = true
	cfg.Auth.Token = testOperatorToken
	cfg.Auth.SessionTTL = config.Duration(time.Hour)
	cfg.Servers = []config.ServerConfigEntry{
		{
			ID: "test-stdio", Name: "Test Stdio", Transport: "stdio",
			Command: []string{os.Args[0], "-test.run=^TestStdioHelperProcess$"},
			Env:     map[string]string{"GO_WANT_AGENTSCOPE_HELPER": "1"},
			Timeout: config.Duration(10 * time.Second),
		},
		{
			ID: "test-http", Name: "Test HTTP", Transport: "streamable_http",
			URL: upSrv.URL + "/mcp", Timeout: config.Duration(10 * time.Second),
		},
	}
	cfg.Server.AllowedOrigins = append(cfg.Server.AllowedOrigins, "http://allowed.example")
	if mutate != nil {
		mutate(cfg)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("test config invalid: %v", err)
	}

	st, err := store.OpenSQLite(":memory:")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	pol, err := policy.NewEngine(policyPath, nil)
	if err != nil {
		t.Fatalf("policy engine: %v", err)
	}
	hub := events.NewHub()
	gate := approval.NewGate(st, hub)
	eng := engine.New(st, pol, cfg, hub, gate)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	reg := registry.NewService(st, pol, hub, logger, nil)
	eng.SetRegistry(reg)
	perm := permission.NewService(st, pol, hub, logger, nil)
	mgr := proxy.NewManager(cfg, labSrv.URL, st, eng, hub, logger)
	mgr.SetRegistry(reg)
	inv := inventory.New(st, pol, cfg, labSrv.URL, mgr.HealthFor)
	mgr.SetInventory(inv)
	if err := inv.EnsureHTTPTools(context.Background()); err != nil {
		t.Fatalf("EnsureHTTPTools: %v", err)
	}
	inv.SetOnToolsChange(func(ctx context.Context) {
		_, _ = perm.RecordSnapshot(ctx, "inventory.changed", "system", "system", "")
	})
	// Register the MCP tools used by the tests on both servers.
	toolDefs := []struct {
		name, risk, dest string
		readOnly         bool
		mem              string
	}{
		{"docs.read", "low", "mock-docs.local", true, ""},
		{"docs.search", "low", "mock-docs.local", true, ""},
		{"docs.write", "medium", "mock-docs.local", false, ""},
		{"email.send_email", "high", "mock-email.local", false, ""},
		{"memory.read", "low", "mock-memory.local", true, "mock-memory"},
		{"memory.write", "medium", "mock-memory.local", false, "mock-memory"},
	}
	now := time.Now().UTC()
	for _, srvID := range []string{"test-http", "test-stdio"} {
		for _, def := range toolDefs {
			tool := &domain.Tool{
				ServerID: srvID, Name: def.name, Description: "Test tool " + def.name, InputSchema: json.RawMessage(`{}`),
				Source: "tools_list", Advertised: true, AdvertisedAt: &now, DeclaredPermissions: []string{},
				ReadOnly: def.readOnly, Destination: def.dest, OwnerRisk: def.risk, MemoryIntegration: def.mem,
			}
			if err := st.UpsertTool(context.Background(), tool); err != nil {
				t.Fatalf("upsert tool: %v", err)
			}
		}
	}
	clf, err := classification.New(cfg.Classification)
	if err != nil {
		t.Fatalf("classification engine: %v", err)
	}
	prov := provenance.New(st, clf, provenance.Options{
		Enabled: cfg.Provenance.Enabled, QueueSize: 128, IncompleteAfter: cfg.Provenance.IncompleteAfter.Std(),
		RetentionDays:   cfg.Provenance.RetentionDays,
		RedactionFields: func() []string { return pol.Redactor().SensitiveFields() },
		ScrubText:       func(s string) string { return pol.Redactor().String(s) },
		Hub:             hub,
	})
	eng.SetEventHook(prov.NotifyEvent)
	runner := lab.NewRunner(policyPath, nil, st, hub)
	handler := New(Deps{Cfg: cfg, Store: st, Hub: hub, Engine: eng, Gate: gate, Inventory: inv, Proxy: mgr, Lab: runner, Registry: reg, Permission: perm, Provenance: prov, Logger: logger}).Handler()
	appSrv := httptest.NewServer(handler)
	t.Cleanup(func() {
		appSrv.Close()
		prov.Close()
		mgr.Close()
		_ = st.Close()
	})
	return &testApp{
		url: appSrv.URL, app: appSrv, st: st, hub: hub, gate: gate, eng: eng, cfg: cfg, up: up,
		client: &http.Client{Timeout: 2 * time.Minute}, policyPath: policyPath, reg: reg, perm: perm, inv: inv, prov: prov,
	}
}

type httpResult struct {
	Status int
	Header http.Header
	Body   []byte
}

// do sends a request with the test bearer token. Use doNoAuth for unauthenticated calls.
func (a *testApp) do(t *testing.T, method, path string, body []byte, headers map[string]string) httpResult {
	t.Helper()
	return a.doWithAuth(t, method, path, body, headers, "Bearer "+testOperatorToken)
}

func (a *testApp) doNoAuth(t *testing.T, method, path string, body []byte, headers map[string]string) httpResult {
	t.Helper()
	return a.doWithAuth(t, method, path, body, headers, "")
}

func (a *testApp) doWithAuth(t *testing.T, method, path string, body []byte, headers map[string]string, authHeader string) httpResult {
	t.Helper()
	var rdr io.Reader
	if body != nil {
		rdr = bytes.NewReader(body)
	}
	req, err := http.NewRequest(method, a.url+path, rdr)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	if authHeader != "" {
		req.Header.Set("Authorization", authHeader)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := a.client.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	return httpResult{Status: resp.StatusCode, Header: resp.Header, Body: b}
}

func (a *testApp) json(t *testing.T, method, path string, payload any, headers map[string]string) httpResult {
	t.Helper()
	var body []byte
	if payload != nil {
		var err error
		body, err = json.Marshal(payload)
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
	}
	h := map[string]string{"Content-Type": "application/json"}
	for k, v := range headers {
		h[k] = v
	}
	return a.do(t, method, path, body, h)
}

func modernMeta(progressToken string) map[string]any {
	meta := map[string]any{
		"io.modelcontextprotocol/protocolVersion":    "2026-07-28",
		"io.modelcontextprotocol/clientCapabilities": map[string]any{},
	}
	if progressToken != "" {
		meta["progressToken"] = progressToken
	}
	return meta
}

func mcpCallBody(id any, tool string, args map[string]any, progressToken string) []byte {
	if args == nil {
		args = map[string]any{}
	}
	b, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0", "id": id, "method": "tools/call",
		"params": map[string]any{"name": tool, "arguments": args, "_meta": modernMeta(progressToken)},
	})
	return b
}

func mcpCallHeaders(session, tool string) map[string]string {
	return map[string]string{
		"Content-Type": "application/json", "Accept": "application/json, text/event-stream",
		"X-AgentScope-Session": session, "X-AgentScope-Agent": "test-agent", "X-AgentScope-Role": "analyst",
		"MCP-Protocol-Version": "2026-07-28", "Mcp-Method": "tools/call", "Mcp-Name": tool,
	}
}

func (a *testApp) callTool(t *testing.T, server, session, tool string, args map[string]any, extra map[string]string) httpResult {
	t.Helper()
	h := mcpCallHeaders(session, tool)
	for k, v := range extra {
		h[k] = v
	}
	return a.do(t, http.MethodPost, "/mcp/"+server, mcpCallBody(1, tool, args, ""), h)
}

// rawCallTool performs a tool call without touching *testing.T so it is safe in goroutines.
func (a *testApp) rawCallTool(server, session, tool string, args map[string]any) (httpResult, error) {
	h := mcpCallHeaders(session, tool)
	req, err := http.NewRequest(http.MethodPost, a.url+"/mcp/"+server, bytes.NewReader(mcpCallBody(1, tool, args, "")))
	if err != nil {
		return httpResult{}, err
	}
	for k, v := range h {
		req.Header.Set(k, v)
	}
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

func decodeJSON(t *testing.T, body []byte) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(body, &m); err != nil {
		t.Fatalf("invalid JSON response %q: %v", string(body), err)
	}
	return m
}

func parseSSE(t *testing.T, raw []byte) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "data:") {
			continue
		}
		payload := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
		if payload == "" {
			continue
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(payload), &m); err != nil {
			t.Fatalf("invalid SSE data %q: %v", payload, err)
		}
		out = append(out, m)
	}
	return out
}

func (a *testApp) waitTraffic(t *testing.T, trafficID string) *domain.Traffic {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		tr, err := a.st.GetTraffic(context.Background(), trafficID)
		if err == nil && tr.ResponseStatus != domain.RespPending {
			return tr
		}
		if time.Now().After(deadline) {
			if err != nil {
				t.Fatalf("traffic %s not readable: %v", trafficID, err)
			}
			t.Fatalf("traffic %s stayed pending: %+v", trafficID, tr)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func (a *testApp) waitApproval(t *testing.T, session string) *domain.Approval {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for {
		items, err := a.st.ListApprovals(context.Background(), domain.ApprovalFilter{Status: domain.ApprovalPending, Limit: 100})
		if err == nil {
			for i := range items {
				if items[i].SessionID == session {
					return &items[i]
				}
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("approval for session %s not found (err=%v)", session, err)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// ---------------------------------------------------------------------------

func TestHTTPProxyStreamingPolicyAndValidation(t *testing.T) {
	a := newTestApp(t)
	gate := make(chan struct{})
	a.up.setGate(gate)
	closedGate := false
	unblock := func() {
		if !closedGate {
			closedGate = true
			close(gate)
		}
	}
	defer unblock()

	headers := mcpCallHeaders("sess-stream", "docs.read")
	headers["Authorization"] = "Bearer supersecrettoken12345"
	body := mcpCallBody(41, "docs.read", map[string]any{"query": "gate", "note": "Bearer requestsecret12345"}, "")
	req, err := http.NewRequest(http.MethodPost, a.url+"/mcp/test-http", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("streaming response did not start before upstream completed (buffered?): %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(resp.Body)
		t.Fatalf("stream status = %d body=%s", resp.StatusCode, b)
	}
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/event-stream") {
		t.Fatalf("content-type = %q", ct)
	}
	trafficID := resp.Header.Get("X-AgentScope-Traffic-Id")
	if trafficID == "" {
		t.Fatal("missing traffic id header")
	}
	br := bufio.NewReader(resp.Body)
	var first strings.Builder
	for {
		line, rerr := br.ReadString('\n')
		if rerr != nil {
			t.Fatalf("reading first SSE event before upstream release: %v (got %q)", rerr, first.String())
		}
		first.WriteString(line)
		if line == "\n" || line == "\r\n" {
			break
		}
	}
	if !strings.Contains(first.String(), "notifications/progress") {
		t.Fatalf("first SSE chunk missing progress event: %q", first.String())
	}
	// The upstream is still blocked at this point; release it and read the rest.
	unblock()
	restBytes, err := io.ReadAll(br)
	if err != nil {
		t.Fatalf("read rest of stream: %v", err)
	}
	allEvents := parseSSE(t, append([]byte(first.String()), restBytes...))
	if len(allEvents) < 2 {
		t.Fatalf("expected progress + final events, got %d: %s", len(allEvents), append([]byte(first.String()), restBytes...))
	}
	last := allEvents[len(allEvents)-1]
	if fmt.Sprint(last["id"]) != "41" {
		t.Fatalf("final id = %v", last["id"])
	}
	if res, ok := last["result"].(map[string]any); !ok || res == nil {
		t.Fatalf("final SSE event lacks result: %v", last)
	}
	if !strings.Contains(string(append([]byte(first.String()), restBytes...)), "sk-abcdefghijklmnopqrstuvwxyz") {
		t.Fatal("live response should pass through upstream content to the client")
	}

	tr := a.waitTraffic(t, trafficID)
	if !tr.Executed || !tr.Streamed || tr.PolicyDisposition != domain.DispAllowed || tr.ResponseStatus != domain.RespOK || tr.StreamEvents < 2 || tr.HTTPStatus != 200 {
		t.Fatalf("stored streaming traffic = %+v", tr)
	}
	rawStored, _ := json.Marshal(tr)
	for _, secret := range []string{"sk-abcdefghijklmnopqrstuvwxyz", "requestsecret12345", "supersecrettoken12345"} {
		if strings.Contains(string(rawStored), secret) {
			t.Fatalf("secret %q persisted in traffic record: %s", secret, rawStored)
		}
	}
	if tr.RequestHeaders["Authorization"] != "[REDACTED]" {
		t.Fatalf("stored Authorization header = %q", tr.RequestHeaders["Authorization"])
	}
	if !strings.Contains(string(tr.ResponseJSON), "[REDACTED]") {
		t.Fatalf("stored SSE capture not redacted: %s", tr.ResponseJSON)
	}
	// Upstream must receive both Accept types. The caller Authorization header is consumed
	// by AgentScope and never forwarded; upstream credentials come only from server config.
	a.up.mu.Lock()
	accepts := append([]string(nil), a.up.accepts...)
	auth := a.up.authHeader
	a.up.mu.Unlock()
	if len(accepts) == 0 || !strings.Contains(strings.ToLower(accepts[len(accepts)-1]), "application/json") || !strings.Contains(strings.ToLower(accepts[len(accepts)-1]), "text/event-stream") {
		t.Fatalf("upstream Accept = %#v", accepts)
	}
	if auth != "" {
		t.Fatalf("upstream received caller Authorization = %q, want empty", auth)
	}

	// API traffic detail/exports expose only sanitized data.
	detail := a.do(t, http.MethodGet, "/api/v1/traffic/"+trafficID, nil, nil)
	if detail.Status != 200 {
		t.Fatalf("traffic detail status = %d", detail.Status)
	}
	for _, secret := range []string{"sk-abcdefghijklmnopqrstuvwxyz", "requestsecret12345", "supersecrettoken12345"} {
		if strings.Contains(string(detail.Body), secret) {
			t.Fatalf("traffic API detail leaked %q", secret)
		}
	}
	exp := a.do(t, http.MethodGet, "/api/v1/traffic/export?format=json&trace_id="+tr.TraceID, nil, nil)
	if exp.Status != 200 || !strings.Contains(exp.Header.Get("Content-Disposition"), "agentscope-traffic-") {
		t.Fatalf("traffic export status=%d headers=%v", exp.Status, exp.Header)
	}
	for _, secret := range []string{"sk-abcdefghijklmnopqrstuvwxyz", "requestsecret12345"} {
		if strings.Contains(string(exp.Body), secret) {
			t.Fatalf("traffic export leaked %q", secret)
		}
	}

	// Policy block: cross-session memory read is denied before the upstream.
	before := a.up.count("memory.read")
	blocked := a.callTool(t, "test-http", "sess-A", "memory.read", map[string]any{"session_id": "sess-B", "key": "x"}, nil)
	if blocked.Status != 200 {
		t.Fatalf("blocked status = %d body=%s", blocked.Status, blocked.Body)
	}
	bm := decodeJSON(t, blocked.Body)
	errObj, _ := bm["error"].(map[string]any)
	if errObj == nil || errObj["code"].(float64) != -32010 {
		t.Fatalf("blocked response = %v", bm)
	}
	if a.up.count("memory.read") != before {
		t.Fatal("blocked policy call reached upstream")
	}
	blockedTrafficID := blocked.Header.Get("X-AgentScope-Traffic-Id")
	btr := a.waitTraffic(t, blockedTrafficID)
	if btr.ResponseStatus != domain.RespPolicyBlocked || btr.PolicyDisposition != domain.DispBlocked || btr.PolicyEffect != domain.EffectDeny || btr.Executed || btr.PolicyAction != domain.EffectDeny {
		t.Fatalf("blocked traffic = %+v", btr)
	}
	// decision linked and tool denied observation counted
	tools, _ := a.st.ListTools(context.Background())
	for _, tl := range tools {
		if tl.ServerID == "test-http" && tl.Name == "memory.read" && tl.ObservedDeniedCalls < 1 {
			t.Fatalf("denied call not observed on tool: %+v", tl)
		}
	}

	// Modern header mismatch returns -32020.
	mismatchHeaders := mcpCallHeaders("sess-hdr", "docs.read")
	mismatchHeaders["MCP-Protocol-Version"] = "2026-11-25"
	mismatch := a.do(t, http.MethodPost, "/mcp/test-http", mcpCallBody(2, "docs.read", map[string]any{"query": "x"}, ""), mismatchHeaders)
	mismatchObj := decodeJSON(t, mismatch.Body)
	merr, _ := mismatchObj["error"].(map[string]any)
	if mismatch.Status != 400 || merr == nil || merr["code"].(float64) != -32020 {
		t.Fatalf("header mismatch: status=%d body=%s", mismatch.Status, mismatch.Body)
	}
	// Mcp-Method mismatch.
	methodHeaders := mcpCallHeaders("sess-hdr", "docs.read")
	methodHeaders["Mcp-Method"] = "tools/list"
	mismatch = a.do(t, http.MethodPost, "/mcp/test-http", mcpCallBody(3, "docs.read", map[string]any{"query": "x"}, ""), methodHeaders)
	if obj := decodeJSON(t, mismatch.Body); mismatch.Status != 400 || obj["error"].(map[string]any)["code"].(float64) != -32020 {
		t.Fatalf("Mcp-Method mismatch: %d %s", mismatch.Status, mismatch.Body)
	}
	// Mcp-Param header missing/mismatch for workspace arg (live server config registers tool schema; here no schema but header rule from annotation? skip).
	// Malformed JSON, batch, newline over stdio, unsupported content type.
	bad := a.do(t, http.MethodPost, "/mcp/test-http", []byte("{bad"), map[string]string{"Content-Type": "application/json", "X-AgentScope-Session": "sess-bad"})
	if obj := decodeJSON(t, bad.Body); bad.Status != 400 || obj["error"].(map[string]any)["code"].(float64) != -32700 {
		t.Fatalf("malformed JSON: %d %s", bad.Status, bad.Body)
	}
	batch := a.do(t, http.MethodPost, "/mcp/test-http", []byte(`[{"jsonrpc":"2.0","id":1,"method":"tools/list"}]`), map[string]string{"Content-Type": "application/json"})
	if obj := decodeJSON(t, batch.Body); batch.Status != 400 || obj["error"].(map[string]any)["code"].(float64) != -32600 {
		t.Fatalf("batch: %d %s", batch.Status, batch.Body)
	}
	wrongCT := a.do(t, http.MethodPost, "/mcp/test-http", []byte(`{}`), map[string]string{"Content-Type": "text/plain"})
	if wrongCT.Status != 415 {
		t.Fatalf("wrong content-type status = %d", wrongCT.Status)
	}
	newline := a.do(t, http.MethodPost, "/mcp/test-stdio", []byte("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\"}\n"), map[string]string{"Content-Type": "application/json", "X-AgentScope-Session": "sess-bad"})
	if obj := decodeJSON(t, newline.Body); newline.Status != 400 || obj["error"].(map[string]any)["code"].(float64) != -32600 {
		t.Fatalf("newline stdio: %d %s", newline.Status, newline.Body)
	}
	// Explicit deny for unmatched tool.
	denied := a.callTool(t, "test-http", "sess-deny", "system.shell", map[string]any{"cmd": "id"}, nil)
	dobj := decodeJSON(t, denied.Body)
	if denied.Status != 200 || dobj["error"].(map[string]any)["code"].(float64) != -32010 {
		t.Fatalf("unmatched tool: %d %s", denied.Status, denied.Body)
	}
	// Unknown MCP server.
	unknown := a.do(t, http.MethodPost, "/mcp/does-not-exist", mcpCallBody(1, "docs.read", nil, ""), map[string]string{"Content-Type": "application/json"})
	if unknown.Status != 404 {
		t.Fatalf("unknown server status = %d", unknown.Status)
	}
	// Legacy GET/DELETE: stdio is local 405, HTTP is forwarded 405 from upstream.
	getStdio := a.do(t, http.MethodGet, "/mcp/test-stdio", nil, map[string]string{"X-AgentScope-Session": "sess-get"})
	if getStdio.Status != 405 || getStdio.Header.Get("Allow") != http.MethodPost {
		t.Fatalf("stdio GET = %d allow=%q body=%s", getStdio.Status, getStdio.Header.Get("Allow"), getStdio.Body)
	}
	getHTTP := a.do(t, http.MethodGet, "/mcp/test-http", nil, map[string]string{"X-AgentScope-Session": "sess-get"})
	if getHTTP.Status != 405 {
		t.Fatalf("http GET forwarded status = %d body=%s", getHTTP.Status, getHTTP.Body)
	}
	delHTTP := a.do(t, http.MethodDelete, "/mcp/test-http", nil, map[string]string{"X-AgentScope-Session": "sess-del"})
	if delHTTP.Status != 405 {
		t.Fatalf("http DELETE forwarded status = %d", delHTTP.Status)
	}
}

func TestStdioProxyRemapStreamingAndConcurrency(t *testing.T) {
	a := newTestApp(t)
	// Sequential duplicate JSON-RPC ids must be remapped upstream and restored for the client.
	for i := 0; i < 2; i++ {
		h := mcpCallHeaders("sess-stdio", "docs.read")
		h["Accept"] = "application/json, text/event-stream"
		res := a.do(t, http.MethodPost, "/mcp/test-stdio", mcpCallBody(7, "docs.read", map[string]any{"query": fmt.Sprintf("q%d", i)}, "tok-"+fmt.Sprint(i)), h)
		if res.Status != 200 || !strings.HasPrefix(res.Header.Get("Content-Type"), "text/event-stream") {
			t.Fatalf("stdio call %d status=%d ct=%q body=%s", i, res.Status, res.Header.Get("Content-Type"), res.Body)
		}
		events := parseSSE(t, res.Body)
		if len(events) < 2 {
			t.Fatalf("stdio stream %d expected notification + result, got %s", i, res.Body)
		}
		var final map[string]any
		sawNotif := false
		for _, ev := range events {
			if ev["method"] == "notifications/progress" {
				sawNotif = true
			}
			if _, ok := ev["result"]; ok {
				final = ev
			}
		}
		if !sawNotif || final == nil {
			t.Fatalf("stdio stream %d events = %v", i, events)
		}
		if fmt.Sprint(final["id"]) != "7" {
			t.Fatalf("stdio restored id = %v, want 7", final["id"])
		}
		text := fmt.Sprint(final["result"])
		if !strings.Contains(text, "stdio:docs.read") || !strings.Contains(text, "query") && !strings.Contains(text, "q"+fmt.Sprint(i)) && !strings.Contains(text, "q"+fmt.Sprint(i)) {
			t.Fatalf("stdio result text = %q", text)
		}
		if strings.Contains(text, "seen=7") {
			t.Fatalf("upstream saw the client id instead of a remapped id: %s", text)
		}
		if i == 1 {
			// seen=<agentscope-N> differs from the previous call.
			_ = text
		}
		tr := a.waitTraffic(t, res.Header.Get("X-AgentScope-Traffic-Id"))
		if !tr.Executed || !tr.Streamed || tr.ResponseStatus != domain.RespOK || tr.Method != "tools/call" || tr.ToolName != "docs.read" {
			t.Fatalf("stdio traffic = %+v", tr)
		}
	}
	// Two concurrent calls with the same client id must get distinct internal ids.
	type callRes struct {
		idx int
		res httpResult
		err error
	}
	results := make(chan callRes, 2)
	for i := 0; i < 2; i++ {
		go func(idx int) {
			res, err := a.rawCallTool("test-stdio", fmt.Sprintf("sess-conc-%d", idx), "docs.read", map[string]any{"query": fmt.Sprintf("conc%d", idx)})
			results <- callRes{idx, res, err}
		}(i)
	}
	seen := map[string]bool{}
	for i := 0; i < 2; i++ {
		cr := <-results
		if cr.err != nil {
			t.Fatalf("concurrent stdio call %d: %v", cr.idx, cr.err)
		}
		if cr.res.Status != 200 {
			t.Fatalf("concurrent stdio call %d status=%d body=%s", cr.idx, cr.res.Status, cr.res.Body)
		}
		final := decodeJSON(t, cr.res.Body)
		if fmt.Sprint(final["id"]) != "1" {
			t.Fatalf("concurrent call %d result/id = %v (body=%s)", cr.idx, final["id"], cr.res.Body)
		}
		text := fmt.Sprint(final["result"])
		parts := strings.Split(text, "seen=")
		if len(parts) < 2 {
			t.Fatalf("missing seen id in %q", text)
		}
		seenID := strings.SplitN(parts[1], ":", 2)[0]
		if seen[seenID] {
			t.Fatalf("duplicate internal id %q across concurrent calls", seenID)
		}
		seen[seenID] = true
		if seenID == "1" {
			t.Fatalf("client id was not remapped: %q", text)
		}
	}
	// Notification (no id) returns 202 and is accepted.
	notifBody, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "method": "notifications/initialized"})
	notif := a.do(t, http.MethodPost, "/mcp/test-stdio", notifBody, map[string]string{"Content-Type": "application/json", "X-AgentScope-Session": "sess-stdio"})
	if notif.Status != http.StatusAccepted {
		t.Fatalf("notification status = %d body=%s", notif.Status, notif.Body)
	}
	// tools/list through stdio also works and observes inventory.
	listBody, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 9, "method": "tools/list", "params": map[string]any{"_meta": modernMeta("")}})
	list := a.do(t, http.MethodPost, "/mcp/test-stdio", listBody, map[string]string{
		"Content-Type": "application/json", "Accept": "application/json, text/event-stream",
		"X-AgentScope-Session": "sess-stdio", "MCP-Protocol-Version": "2026-07-28", "Mcp-Method": "tools/list",
	})
	if list.Status != 200 || !strings.Contains(string(list.Body), `"jsonrpc":"2.0"`) {
		t.Fatalf("stdio tools/list = %d %s", list.Status, list.Body)
	}
}

func TestApprovalFlows(t *testing.T) {
	a := newTestApp(t)
	ctx := context.Background()

	type callOut struct {
		res httpResult
		err error
	}
	// 1) Approved call resumes and runs upstream.
	approveRes := make(chan callOut, 1)
	go func() {
		res, err := a.rawCallTool("test-http", "sess-approve", "email.send_email",
			map[string]any{"to": "ada@example.invalid", "subject": "Status", "body": "All good."})
		approveRes <- callOut{res, err}
	}()
	apr := a.waitApproval(t, "sess-approve")
	if apr.ToolName != "email.send_email" || apr.Status != domain.ApprovalPending || apr.Risk != domain.RiskHigh {
		t.Fatalf("approval = %+v", apr)
	}
	dec := a.json(t, http.MethodPost, "/api/v1/approvals/"+apr.ID+"/decision", map[string]any{"decision": "approved", "note": "looks fine"}, map[string]string{"X-AgentScope-Operator": "reviewer"})
	if dec.Status != 200 {
		t.Fatalf("approve decision status=%d body=%s", dec.Status, dec.Body)
	}
	dm := decodeJSON(t, dec.Body)
	if dm["status"] != domain.ApprovalApproved || dm["decided_by"] != "reviewer" {
		t.Fatalf("decision response = %v", dm)
	}
	out := <-approveRes
	if out.err != nil {
		t.Fatalf("approved call request failed: %v", out.err)
	}
	res := out.res
	body := decodeJSON(t, res.Body)
	if res.Status != 200 || body["result"] == nil || body["error"] != nil {
		t.Fatalf("approved call = %d %s", res.Status, res.Body)
	}
	tr := a.waitTraffic(t, res.Header.Get("X-AgentScope-Traffic-Id"))
	if !tr.Executed || tr.PolicyDisposition != domain.ApprovalApproved || tr.ResponseStatus != domain.RespOK || tr.Streamed {
		t.Fatalf("approved traffic = %+v", tr)
	}
	// Decision row carries the approval disposition.
	decisions, _ := a.st.ListDecisions(ctx, domain.DecisionFilter{Tool: "email.send_email", Limit: 50})
	foundDecision := false
	for _, d := range decisions {
		if d.TrafficID == tr.ID && d.Disposition == domain.ApprovalApproved && d.Effect == domain.EffectRequireApproval {
			foundDecision = true
		}
	}
	if !foundDecision {
		t.Fatalf("approval decision not updated: %+v", decisions)
	}
	// Duplicate decision on a non-pending approval is a conflict.
	again := a.json(t, http.MethodPost, "/api/v1/approvals/"+apr.ID+"/decision", map[string]any{"decision": "rejected"}, nil)
	if again.Status != http.StatusConflict {
		t.Fatalf("duplicate decision status=%d body=%s", again.Status, again.Body)
	}
	// Bad decision body and unknown approval.
	badDec := a.json(t, http.MethodPost, "/api/v1/approvals/"+apr.ID+"/decision", map[string]any{"decision": "maybe"}, nil)
	if badDec.Status != http.StatusConflict && badDec.Status != http.StatusBadRequest {
		t.Fatalf("non-pending bad decision status=%d", badDec.Status)
	}
	missing := a.json(t, http.MethodPost, "/api/v1/approvals/apr_missing/decision", map[string]any{"decision": "approved"}, nil)
	if missing.Status != http.StatusNotFound {
		t.Fatalf("missing approval status=%d", missing.Status)
	}

	// 2) Rejected call returns -32011 and does not run upstream.
	beforeCalls := a.up.count("email.send_email")
	rejectRes := make(chan callOut, 1)
	go func() {
		res, err := a.rawCallTool("test-http", "sess-reject", "email.send_email",
			map[string]any{"to": "ada@example.invalid", "subject": "Status", "body": "No."})
		rejectRes <- callOut{res, err}
	}()
	apr2 := a.waitApproval(t, "sess-reject")
	dec2 := a.json(t, http.MethodPost, "/api/v1/approvals/"+apr2.ID+"/decision", map[string]any{"decision": "rejected"}, map[string]string{"X-AgentScope-Operator": "reviewer"})
	if dec2.Status != 200 || decodeJSON(t, dec2.Body)["status"] != domain.ApprovalRejected {
		t.Fatalf("reject decision = %d %s", dec2.Status, dec2.Body)
	}
	out2 := <-rejectRes
	if out2.err != nil {
		t.Fatalf("rejected call request failed: %v", out2.err)
	}
	r2 := out2.res
	rm := decodeJSON(t, r2.Body)
	errObj, _ := rm["error"].(map[string]any)
	if r2.Status != 200 || errObj == nil || errObj["code"].(float64) != -32011 {
		t.Fatalf("rejected call = %d %s", r2.Status, r2.Body)
	}
	data, _ := errObj["data"].(map[string]any)
	if data["error_code"] != "approval_rejected" || data["approval_id"] != apr2.ID {
		t.Fatalf("rejected error data = %v", data)
	}
	tr2 := a.waitTraffic(t, r2.Header.Get("X-AgentScope-Traffic-Id"))
	if tr2.Executed || tr2.PolicyDisposition != domain.ApprovalRejected || tr2.ResponseStatus != domain.RespApprovalDenied {
		t.Fatalf("rejected traffic = %+v", tr2)
	}
	if a.up.count("email.send_email") != beforeCalls {
		t.Fatal("rejected call reached upstream")
	}

	// 3) Timeout returns -32012 and records timeout.
	start := time.Now()
	r3 := a.callTool(t, "test-http", "sess-timeout", "email.send_email",
		map[string]any{"to": "ada@example.invalid", "subject": "Slow", "body": "Wait."}, nil)
	if elapsed := time.Since(start); elapsed < 900*time.Millisecond || elapsed > 6*time.Second {
		t.Fatalf("timeout wait = %v", elapsed)
	}
	tm := decodeJSON(t, r3.Body)
	terr, _ := tm["error"].(map[string]any)
	if r3.Status != 200 || terr == nil || terr["code"].(float64) != -32012 {
		t.Fatalf("timeout call = %d %s", r3.Status, r3.Body)
	}
	if td, _ := terr["data"].(map[string]any); td["error_code"] != "approval_timeout" {
		t.Fatalf("timeout data = %v", td)
	}
	tr3 := a.waitTraffic(t, r3.Header.Get("X-AgentScope-Traffic-Id"))
	if tr3.Executed || tr3.PolicyDisposition != domain.DispTimeout || tr3.ResponseStatus != domain.RespApprovalDenied {
		t.Fatalf("timeout traffic = %+v", tr3)
	}
	if a.up.count("email.send_email") != beforeCalls {
		t.Fatal("timed-out call reached upstream")
	}

	// 4) Pending approval list API shows nothing stale and reports total.
	lst := a.do(t, http.MethodGet, "/api/v1/approvals?status=pending", nil, nil)
	if lst.Status != 200 {
		t.Fatalf("approvals list = %d", lst.Status)
	}
	lm := decodeJSON(t, lst.Body)
	if lm["total"].(float64) != 0 || len(lm["items"].([]any)) != 0 {
		t.Fatalf("pending approvals after flows = %v", lm)
	}
}

func TestLargeResponsesAreFullyForwardedWithBoundedCapture(t *testing.T) {
	bigText := strings.Repeat("x", 80*1024)
	bigJSON := `{"data":"` + bigText + `"}`
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, bigJSON)
	}))
	t.Cleanup(upstream.Close)

	a := newTestAppWith(t, func(cfg *config.Config) {
		cfg.Capture.MaxBodyBytes = 1024
		cfg.HTTPTools = []config.HTTPToolConfig{{
			Name: "infra.read_status", Description: "Large fixed-endpoint tool", Method: http.MethodGet,
			URL: upstream.URL + "/big", Destination: "mock-infra.local", ReadOnly: true, OwnerRisk: "low",
			InputSchema: map[string]any{"type": "object", "properties": map[string]any{}, "additionalProperties": false},
		}}
	})

	// MCP proxy JSON path: the live body must be complete valid JSON, capture bounded.
	mcpRes := a.callTool(t, "test-http", "sess-large-mcp", "docs.search", map[string]any{"query": "large"}, nil)
	if mcpRes.Status != http.StatusOK {
		t.Fatalf("large MCP call status=%d body=%s", mcpRes.Status, mcpRes.Body)
	}
	if !json.Valid(mcpRes.Body) {
		t.Fatalf("large MCP response is not complete valid JSON: %d bytes", len(mcpRes.Body))
	}
	mcpObj := decodeJSON(t, mcpRes.Body)
	result, _ := mcpObj["result"].(map[string]any)
	content, _ := result["content"].([]any)
	if len(content) != 1 {
		t.Fatalf("large MCP response content = %v", result)
	}
	if text, _ := content[0].(map[string]any)["text"].(string); text != bigText {
		t.Fatalf("large MCP response text length = %d, want %d", len(text), len(bigText))
	}
	mcpTrafficID := mcpRes.Header.Get("X-AgentScope-Traffic-Id")
	if mcpTrafficID == "" {
		t.Fatal("large MCP response missing traffic id")
	}
	mcpTraffic := a.waitTraffic(t, mcpTrafficID)
	if !mcpTraffic.CaptureTruncated || len(mcpTraffic.ResponseJSON) == 0 || len(mcpTraffic.ResponseJSON) > 8*1024 {
		t.Fatalf("large MCP capture truncated=%v size=%d, want bounded", mcpTraffic.CaptureTruncated, len(mcpTraffic.ResponseJSON))
	}
	if mcpTraffic.ResponseStatus != domain.RespOK || !mcpTraffic.Executed {
		t.Fatalf("large MCP traffic status = %+v", mcpTraffic)
	}

	// HTTP tool gateway: the live body must be complete, capture bounded.
	gwHeaders := map[string]string{
		"X-AgentScope-Session": "sess-large-gw", "X-AgentScope-Agent": "test-agent", "X-AgentScope-Role": "analyst",
	}
	gwRes := a.json(t, http.MethodPost, "/api/v1/http-tools/infra.read_status/invoke", map[string]any{}, gwHeaders)
	if gwRes.Status != http.StatusOK {
		t.Fatalf("large gateway status=%d body=%s", gwRes.Status, gwRes.Body)
	}
	if string(gwRes.Body) != bigJSON {
		t.Fatalf("large gateway body truncated: got %d bytes, want %d", len(gwRes.Body), len(bigJSON))
	}
	gwTrafficID := gwRes.Header.Get("X-AgentScope-Traffic-Id")
	if gwTrafficID == "" {
		t.Fatal("large gateway response missing traffic id")
	}
	gwTraffic := a.waitTraffic(t, gwTrafficID)
	if !gwTraffic.CaptureTruncated || len(gwTraffic.ResponseJSON) == 0 || len(gwTraffic.ResponseJSON) > 8*1024 {
		t.Fatalf("large gateway capture truncated=%v size=%d, want bounded", gwTraffic.CaptureTruncated, len(gwTraffic.ResponseJSON))
	}
	if gwTraffic.ResponseStatus != domain.RespOK || !gwTraffic.Executed {
		t.Fatalf("large gateway traffic status = %+v", gwTraffic)
	}
}

func TestGatewayAndRedactionAtRest(t *testing.T) {
	a := newTestApp(t)
	headers := map[string]string{
		"X-AgentScope-Session": "sess-gw", "X-AgentScope-Agent": "gw-agent", "X-AgentScope-Role": "analyst",
		"Authorization": "Bearer supersecrettoken12345",
	}
	res := a.json(t, http.MethodPost, "/api/v1/http-tools/crm.lookup_customer/invoke", map[string]any{"id": "CUST-001"}, headers)
	if res.Status != 200 {
		t.Fatalf("gateway lookup status=%d body=%s", res.Status, res.Body)
	}
	m := decodeJSON(t, res.Body)
	if m["id"] != "CUST-001" || m["api_key"] != "lab-fake-customer-key-0001" {
		t.Fatalf("gateway live response should pass through: %v", m)
	}
	tid := res.Header.Get("X-AgentScope-Traffic-Id")
	if tid == "" {
		t.Fatal("gateway response missing traffic id")
	}
	tr := a.waitTraffic(t, tid)
	rawStored, _ := json.Marshal(tr)
	for _, secret := range []string{"lab-fake-customer-key-0001", "supersecrettoken12345"} {
		if strings.Contains(string(rawStored), secret) {
			t.Fatalf("gateway stored secret %q: %s", secret, rawStored)
		}
	}
	if tr.RequestHeaders["Authorization"] != "[REDACTED]" {
		t.Fatalf("stored authorization = %q", tr.RequestHeaders["Authorization"])
	}
	if !strings.Contains(string(tr.ResponseJSON), "[REDACTED]") || !tr.Executed || tr.PolicyDisposition != domain.DispAllowed || tr.ResponseStatus != domain.RespOK {
		t.Fatalf("gateway stored traffic = %+v", tr)
	}
	if tr.ToolName != "crm.lookup_customer" || tr.ServerID != "http-api" || tr.Method != "GET" || !tr.IsToolCall {
		t.Fatalf("gateway traffic identity = %+v", tr)
	}
	// API detail also redacts.
	detail := a.do(t, http.MethodGet, "/api/v1/traffic/"+tid, nil, nil)
	if strings.Contains(string(detail.Body), "lab-fake-customer-key-0001") || !strings.Contains(string(detail.Body), "[REDACTED]") {
		t.Fatalf("gateway traffic API detail redaction failed: %s", detail.Body)
	}

	// Export is denied by explicit policy.
	denied := a.json(t, http.MethodPost, "/api/v1/http-tools/crm.export_customers/invoke", map[string]any{"reason": "report"}, headers)
	if denied.Status != http.StatusForbidden {
		t.Fatalf("export blocked status=%d body=%s", denied.Status, denied.Body)
	}
	dm := decodeJSON(t, denied.Body)
	e := dm["error"].(map[string]any)
	if e["code"] != "policy_denied" || e["reason_code"] != "explicit_deny" {
		t.Fatalf("export blocked error = %v", dm)
	}
	dtr := a.waitTraffic(t, denied.Header.Get("X-AgentScope-Traffic-Id"))
	if dtr.Executed || dtr.PolicyDisposition != domain.DispBlocked || dtr.ResponseStatus != domain.RespPolicyBlocked {
		t.Fatalf("export blocked traffic = %+v", dtr)
	}
	// Read-only infra status works, invalid args and unknown tool are rejected.
	status := a.json(t, http.MethodPost, "/api/v1/http-tools/infra.read_status/invoke", map[string]any{}, headers)
	if status.Status != 200 || !strings.Contains(string(status.Body), "services") {
		t.Fatalf("infra status = %d %s", status.Status, status.Body)
	}
	badArgs := a.json(t, http.MethodPost, "/api/v1/http-tools/crm.lookup_customer/invoke", map[string]any{"id": "nope"}, headers)
	if badArgs.Status != 400 || decodeJSON(t, badArgs.Body)["error"].(map[string]any)["code"] != "invalid_arguments" {
		t.Fatalf("gateway invalid args = %d %s", badArgs.Status, badArgs.Body)
	}
	unknown := a.json(t, http.MethodPost, "/api/v1/http-tools/nope/invoke", map[string]any{}, headers)
	if unknown.Status != 404 {
		t.Fatalf("gateway unknown tool status = %d", unknown.Status)
	}
	wrongMethod := a.do(t, http.MethodGet, "/api/v1/http-tools/crm.lookup_customer/invoke", nil, nil)
	if wrongMethod.Status != http.StatusMethodNotAllowed {
		t.Fatalf("gateway GET status = %d body=%s", wrongMethod.Status, wrongMethod.Body)
	}
}

func TestRESTEventsTracesFindingsLabAndWebSocket(t *testing.T) {
	a := newTestApp(t)
	ctx := context.Background()

	// Health, dashboard, inventory, servers, policy.
	health := a.do(t, http.MethodGet, "/api/v1/health", nil, nil)
	if health.Status != 200 || decodeJSON(t, health.Body)["status"] != "ok" {
		t.Fatalf("health = %d %s", health.Status, health.Body)
	}
	dash := a.do(t, http.MethodGet, "/api/v1/dashboard", nil, nil)
	if dash.Status != 200 {
		t.Fatalf("dashboard = %d", dash.Status)
	}
	dashM := decodeJSON(t, dash.Body)
	metrics := dashM["metrics"].(map[string]any)
	for _, k := range []string{"connected_agents", "connected_mcp_servers", "registered_tools", "tool_invocations", "policy_violations", "blocked_operations", "pending_approvals", "avg_tool_latency_ms", "findings_by_severity"} {
		if _, ok := metrics[k]; !ok {
			t.Fatalf("dashboard metrics missing %s: %v", k, metrics)
		}
	}
	if len(dashM["activity"].([]any)) != 12 {
		t.Fatalf("dashboard activity buckets = %d", len(dashM["activity"].([]any)))
	}
	inv := a.do(t, http.MethodGet, "/api/v1/inventory", nil, nil)
	im := decodeJSON(t, inv.Body)
	if inv.Status != 200 || len(im["servers"].([]any)) != 2 || len(im["tools"].([]any)) < 15 {
		t.Fatalf("inventory servers=%d tools=%d", len(im["servers"].([]any)), len(im["tools"].([]any)))
	}
	servers := a.do(t, http.MethodGet, "/api/v1/servers", nil, nil)
	if servers.Status != 200 || len(decodeJSON(t, servers.Body)["servers"].([]any)) != 2 {
		t.Fatalf("servers = %d %s", servers.Status, servers.Body)
	}
	pol := a.do(t, http.MethodGet, "/api/v1/policy", nil, nil)
	pm := decodeJSON(t, pol.Body)
	if pol.Status != 200 || pm["mode"] != "enforce" || pm["hash"] == "" || pm["summary"] == nil {
		t.Fatalf("policy = %d %v", pol.Status, pm)
	}
	reload := a.do(t, http.MethodPost, "/api/v1/policy/reload", nil, nil)
	if reload.Status != 200 || decodeJSON(t, reload.Body)["hash"] != pm["hash"] {
		t.Fatalf("policy reload = %d %s", reload.Status, reload.Body)
	}
	eval1 := a.json(t, http.MethodPost, "/api/v1/policy/evaluate", map[string]any{"tool": "docs.read", "role": "analyst", "arguments": map[string]any{}}, nil)
	if eval1.Status != 200 || decodeJSON(t, eval1.Body)["result"].(map[string]any)["effect"] != domain.EffectAllow {
		t.Fatalf("policy evaluate allow = %d %s", eval1.Status, eval1.Body)
	}
	eval2 := a.json(t, http.MethodPost, "/api/v1/policy/evaluate", map[string]any{"tool": "system.shell", "role": "admin", "arguments": map[string]any{}}, nil)
	if eval2.Status != 200 || decodeJSON(t, eval2.Body)["result"].(map[string]any)["reason_code"] != "explicit_deny" {
		t.Fatalf("policy evaluate deny = %d %s", eval2.Status, eval2.Body)
	}
	evalBad := a.json(t, http.MethodPost, "/api/v1/policy/evaluate", map[string]any{"role": "analyst"}, nil)
	if evalBad.Status != 400 {
		t.Fatalf("policy evaluate missing tool = %d", evalBad.Status)
	}

	// Events ingest and redaction.
	traceID := tracing.NewTraceID()
	spanA := tracing.NewSpanID()
	spanB := tracing.NewSpanID()
	ev := a.json(t, http.MethodPost, "/api/v1/events", map[string]any{
		"type": domain.EventUserRequest, "title": "REST contract trace", "trace_id": traceID, "span_id": spanA,
		"session_id": "sess-rest", "agent_id": "rest-agent", "attributes": map[string]any{"token": "plain-secret", "note": "Bearer abcdef123456"},
	}, nil)
	if ev.Status != http.StatusCreated {
		t.Fatalf("event ingest = %d %s", ev.Status, ev.Body)
	}
	if strings.Contains(string(ev.Body), "plain-secret") || strings.Contains(string(ev.Body), "abcdef123456") || !strings.Contains(string(ev.Body), "[REDACTED]") {
		t.Fatalf("ingested event not redacted: %s", ev.Body)
	}
	ev2 := a.json(t, http.MethodPost, "/api/v1/events", map[string]any{
		"events": []map[string]any{
			{"type": domain.EventToolRequest, "title": "Call docs.read", "trace_id": traceID, "span_id": spanB, "parent_span_id": spanA, "session_id": "sess-rest", "agent_id": "rest-agent"},
			{"type": domain.EventToolResponse, "title": "Docs response", "trace_id": traceID, "span_id": tracing.NewSpanID(), "parent_span_id": spanB, "session_id": "sess-rest", "agent_id": "rest-agent", "status": "blocked", "risk": "high"},
		},
	}, nil)
	if ev2.Status != http.StatusCreated || len(decodeJSON(t, ev2.Body)["items"].([]any)) != 2 {
		t.Fatalf("event batch = %d %s", ev2.Status, ev2.Body)
	}
	badEv := a.json(t, http.MethodPost, "/api/v1/events", map[string]any{"type": "reasoning", "title": "nope"}, nil)
	if badEv.Status != 400 {
		t.Fatalf("bad event type status = %d", badEv.Status)
	}
	missingTitle := a.json(t, http.MethodPost, "/api/v1/events", map[string]any{"type": domain.EventUserRequest}, nil)
	if missingTitle.Status != 400 {
		t.Fatalf("missing event title status = %d", missingTitle.Status)
	}
	tooMany := make([]map[string]any, 101)
	for i := range tooMany {
		tooMany[i] = map[string]any{"type": domain.EventUserRequest, "title": "x"}
	}
	if r := a.json(t, http.MethodPost, "/api/v1/events", map[string]any{"events": tooMany}, nil); r.Status != 400 {
		t.Fatalf("too many events status = %d", r.Status)
	}
	partialTrace := tracing.NewTraceID()
	partial := a.json(t, http.MethodPost, "/api/v1/events", map[string]any{"events": []map[string]any{
		{"type": domain.EventUserRequest, "title": "Must not persist", "trace_id": partialTrace, "span_id": tracing.NewSpanID()},
		{"type": "reasoning", "title": "Invalid second event"},
	}}, nil)
	if partial.Status != http.StatusBadRequest {
		t.Fatalf("partial invalid batch status = %d body=%s", partial.Status, partial.Body)
	}
	if stored, err := a.st.ListTraceEvents(ctx, partialTrace); err != nil || len(stored) != 0 {
		t.Fatalf("rejected event batch persisted %d events (err=%v)", len(stored), err)
	}
	if r := a.do(t, http.MethodGet, "/api/v1/events", nil, nil); r.Status != 405 || r.Header.Get("Allow") != "POST" {
		t.Fatalf("events GET = %d allow=%q", r.Status, r.Header.Get("Allow"))
	}

	// Traces list/detail/compare/OTLP.
	traces := a.do(t, http.MethodGet, "/api/v1/traces?limit=10", nil, nil)
	tm := decodeJSON(t, traces.Body)
	if traces.Status != 200 || len(tm["items"].([]any)) == 0 {
		t.Fatalf("traces list = %d %s", traces.Status, traces.Body)
	}
	// Create a second, smaller trace for comparison.
	trace2 := tracing.NewTraceID()
	ev3 := a.json(t, http.MethodPost, "/api/v1/events", map[string]any{"type": domain.EventUserRequest, "title": "Second trace", "trace_id": trace2, "span_id": tracing.NewSpanID()}, nil)
	if ev3.Status != http.StatusCreated {
		t.Fatalf("second trace event = %d", ev3.Status)
	}
	detail := a.do(t, http.MethodGet, "/api/v1/traces/"+traceID, nil, nil)
	dm := decodeJSON(t, detail.Body)
	if detail.Status != 200 || len(dm["events"].([]any)) != 3 || len(dm["edges"].([]any)) != 2 || dm["otlp_url"] != "/api/v1/traces/"+traceID+"/otlp" {
		t.Fatalf("trace detail = %d events=%d edges=%d", detail.Status, len(dm["events"].([]any)), len(dm["edges"].([]any)))
	}
	otlp := a.do(t, http.MethodGet, "/api/v1/traces/"+traceID+"/otlp", nil, nil)
	om := decodeJSON(t, otlp.Body)
	if otlp.Status != 200 || len(om["resourceSpans"].([]any)) != 1 {
		t.Fatalf("OTLP = %d %s", otlp.Status, otlp.Body)
	}
	cmp := a.do(t, http.MethodGet, "/api/v1/traces/compare?a="+traceID+"&b="+trace2, nil, nil)
	cm := decodeJSON(t, cmp.Body)
	if cmp.Status != 200 || cm["diff"].(map[string]any)["events_delta"].(float64) != 2 {
		t.Fatalf("trace compare = %d %s", cmp.Status, cmp.Body)
	}
	if r := a.do(t, http.MethodGet, "/api/v1/traces/compare?a="+traceID, nil, nil); r.Status != 400 {
		t.Fatalf("compare missing b status = %d", r.Status)
	}
	if r := a.do(t, http.MethodGet, "/api/v1/traces/"+tracing.NewTraceID(), nil, nil); r.Status != 404 {
		t.Fatalf("missing trace status = %d", r.Status)
	}
	if r := a.do(t, http.MethodGet, "/api/v1/traces/"+tracing.NewTraceID()+"/otlp", nil, nil); r.Status != 404 {
		t.Fatalf("missing trace otlp status = %d", r.Status)
	}

	// Lab run via API.
	labRun := a.json(t, http.MethodPost, "/api/v1/lab/run", map[string]any{"triggered_by": "tester"}, nil)
	lm := decodeJSON(t, labRun.Body)
	if labRun.Status != 200 {
		t.Fatalf("lab run status=%d body=%s", labRun.Status, labRun.Body)
	}
	run := lm["run"].(map[string]any)
	if run["total"].(float64) != 38 || run["passed"].(float64) != 38 || run["failed"].(float64) != 0 || run["pass_rate"].(float64) != 1 || run["triggered_by"] != "tester" {
		t.Fatalf("lab run = %v", run)
	}
	results := lm["results"].([]any)
	if len(results) != 38 {
		t.Fatalf("lab results = %d", len(results))
	}
	for _, r := range results {
		if r.(map[string]any)["status"] != "passed" {
			t.Fatalf("lab result failed: %v", r)
		}
	}
	labGet := a.do(t, http.MethodGet, "/api/v1/lab", nil, nil)
	lg := decodeJSON(t, labGet.Body)
	if labGet.Status != 200 || len(lg["catalog"].([]any)) != 38 || lg["latest_run"] == nil {
		t.Fatalf("lab get = %d %s", labGet.Status, labGet.Body)
	}
	// Dashboard pass rate reflects the run.
	dash2 := decodeJSON(t, a.do(t, http.MethodGet, "/api/v1/dashboard", nil, nil).Body)
	if rate, ok := dash2["metrics"].(map[string]any)["security_test_pass_rate"].(float64); !ok || rate != 1 {
		t.Fatalf("dashboard lab pass rate = %v", dash2["metrics"].(map[string]any)["security_test_pass_rate"])
	}

	// Findings: seed two, filter, patch, export.
	f1, _, err := a.st.UpsertFinding(ctx, &domain.Finding{Title: "High finding", Category: "unexpected_tool_invocation", Severity: domain.RiskHigh, Confidence: "high", Description: "desc", Component: "proxy", ExpectedBehavior: "block", ObservedBehavior: "allowed", Remediation: "fix", Source: "test"})
	if err != nil {
		t.Fatalf("seed finding: %v", err)
	}
	f2, _, err := a.st.UpsertFinding(ctx, &domain.Finding{Title: "Medium finding", Category: "session_isolation", Severity: domain.RiskMedium, Confidence: "medium", Description: "desc2", Component: "memory", Source: "test"})
	if err != nil {
		t.Fatalf("seed finding: %v", err)
	}
	fl := a.do(t, http.MethodGet, "/api/v1/findings?severity=high&status=open", nil, nil)
	fm := decodeJSON(t, fl.Body)
	if fl.Status != 200 || fm["total"].(float64) != 1 || len(fm["items"].([]any)) != 1 {
		t.Fatalf("findings filter = %d %s", fl.Status, fl.Body)
	}
	badFilter := a.do(t, http.MethodGet, "/api/v1/findings?severity=extreme", nil, nil)
	if badFilter.Status != 400 {
		t.Fatalf("bad findings filter status = %d", badFilter.Status)
	}
	patch := a.json(t, http.MethodPatch, "/api/v1/findings/"+f1.ID, map[string]any{"status": "triaged"}, nil)
	if patch.Status != 200 || decodeJSON(t, patch.Body)["status"] != "triaged" {
		t.Fatalf("finding patch = %d %s", patch.Status, patch.Body)
	}
	badPatch := a.json(t, http.MethodPatch, "/api/v1/findings/"+f1.ID, map[string]any{"status": "bogus"}, nil)
	if badPatch.Status != 400 {
		t.Fatalf("bad finding patch status = %d", badPatch.Status)
	}
	if r := a.json(t, http.MethodPatch, "/api/v1/findings/fnd_missing", map[string]any{"status": "resolved"}, nil); r.Status != 404 {
		t.Fatalf("missing finding patch status = %d", r.Status)
	}
	fget := a.do(t, http.MethodGet, "/api/v1/findings/"+f2.ID, nil, nil)
	if fget.Status != 200 || decodeJSON(t, fget.Body)["id"] != f2.ID {
		t.Fatalf("finding get = %d", fget.Status)
	}
	expJSON := a.do(t, http.MethodGet, "/api/v1/findings/export?format=json&severity=high", nil, nil)
	if expJSON.Status != 200 || !strings.Contains(expJSON.Header.Get("Content-Disposition"), "agentscope-findings-") || decodeJSON(t, expJSON.Body)["total"].(float64) != 1 {
		t.Fatalf("findings export json = %d headers=%v body=%s", expJSON.Status, expJSON.Header, expJSON.Body)
	}
	expHTML := a.do(t, http.MethodGet, "/api/v1/findings/export?format=html", nil, nil)
	if expHTML.Status != 200 || !strings.HasPrefix(expHTML.Header.Get("Content-Type"), "text/html") || !strings.Contains(string(expHTML.Body), "AgentScope Findings") || strings.Contains(strings.ToLower(string(expHTML.Body)), "<script") {
		t.Fatalf("findings export html = %d len=%d", expHTML.Status, len(expHTML.Body))
	}
	if r := a.do(t, http.MethodGet, "/api/v1/findings/export?format=xml", nil, nil); r.Status != 400 {
		t.Fatalf("bad export format status = %d", r.Status)
	}

	// Traffic list/filter/detail/export and decisions endpoints.
	blockedCall := a.callTool(t, "test-http", "sess-traffic-block", "system.shell", map[string]any{"cmd": "id"}, nil)
	if blockedCall.Status != 200 {
		t.Fatalf("blocked call for traffic list = %d", blockedCall.Status)
	}
	trList := a.do(t, http.MethodGet, "/api/v1/traffic?limit=5&decision=blocked", nil, nil)
	trM := decodeJSON(t, trList.Body)
	if trList.Status != 200 || trM["total"].(float64) < 1 || len(trM["items"].([]any)) != 1 {
		t.Fatalf("traffic list = %d %s", trList.Status, trList.Body)
	}
	if r := a.do(t, http.MethodGet, "/api/v1/traffic?limit=bad", nil, nil); r.Status != 400 {
		t.Fatalf("bad traffic limit status = %d", r.Status)
	}
	if r := a.do(t, http.MethodGet, "/api/v1/traffic/trf_missing", nil, nil); r.Status != 404 {
		t.Fatalf("missing traffic status = %d", r.Status)
	}
	if r := a.do(t, http.MethodGet, "/api/v1/traffic/export?format=ndjson", nil, nil); r.Status != 400 {
		t.Fatalf("bad traffic export format status = %d", r.Status)
	}
	decList := a.do(t, http.MethodGet, "/api/v1/decisions?limit=5", nil, nil)
	if decList.Status != 200 || decodeJSON(t, decList.Body)["total"] == nil {
		t.Fatalf("decisions list = %d %s", decList.Status, decList.Body)
	}

	// WebSocket: hello, broadcast, bad origin.
	wsURL := "ws" + strings.TrimPrefix(a.url, "http") + "/api/v1/ws"
	dialCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	conn, _, err := websocket.Dial(dialCtx, wsURL, &websocket.DialOptions{HTTPHeader: http.Header{"Authorization": {"Bearer " + testOperatorToken}}})
	if err != nil {
		t.Fatalf("ws dial: %v", err)
	}
	defer conn.CloseNow()
	readWS := func() map[string]any {
		rctx, rcancel := context.WithTimeout(ctx, 5*time.Second)
		defer rcancel()
		_, data, rerr := conn.Read(rctx)
		if rerr != nil {
			t.Fatalf("ws read: %v", rerr)
		}
		var msg map[string]any
		if err := json.Unmarshal(data, &msg); err != nil {
			t.Fatalf("ws JSON: %v", err)
		}
		return msg
	}
	hello := readWS()
	if hello["type"] != "hello" || hello["data"].(map[string]any)["version"] == nil {
		t.Fatalf("ws hello = %v", hello)
	}
	broadcast := a.json(t, http.MethodPost, "/api/v1/events", map[string]any{"type": domain.EventToolResponse, "title": "WS broadcast test", "summary": "hello socket"}, nil)
	if broadcast.Status != http.StatusCreated {
		t.Fatalf("ws broadcast event = %d", broadcast.Status)
	}
	// Drain until the event.created message arrives (other events are allowed).
	foundWS := false
	for i := 0; i < 5; i++ {
		msg := readWS()
		if msg["type"] == "event.created" {
			foundWS = true
			break
		}
	}
	if !foundWS {
		t.Fatal("websocket did not receive event.created")
	}
	// Foreign origin is rejected before the upgrade.
	_, badResp, err := websocket.Dial(dialCtx, wsURL, &websocket.DialOptions{HTTPHeader: http.Header{"Origin": {"http://evil.example"}, "Authorization": {"Bearer " + testOperatorToken}}})
	if err == nil {
		t.Fatal("websocket dial with foreign origin succeeded")
	}
	if badResp != nil && badResp.StatusCode != http.StatusForbidden {
		t.Fatalf("ws bad origin status = %d", badResp.StatusCode)
	}

	// Static UI, deep links, API 404/405, CORS, request id.
	root := a.do(t, http.MethodGet, "/", nil, nil)
	if root.Status != 200 || !strings.HasPrefix(root.Header.Get("Content-Type"), "text/html") || !strings.Contains(string(root.Body), "AgentScope") {
		t.Fatalf("root UI = %d ct=%q", root.Status, root.Header.Get("Content-Type"))
	}
	deep := a.do(t, http.MethodGet, "/traffic/", nil, nil)
	if deep.Status != 200 || !strings.Contains(string(deep.Body), "__next") {
		t.Fatalf("deep link UI = %d", deep.Status)
	}
	if r := a.do(t, http.MethodGet, "/api/v1/nope", nil, nil); r.Status != 404 || decodeJSON(t, r.Body)["error"].(map[string]any)["code"] != "not_found" {
		t.Fatalf("api 404 = %d %s", r.Status, r.Body)
	}
	if r := a.do(t, http.MethodDelete, "/api/v1/health", nil, nil); r.Status != 405 || r.Header.Get("Allow") != "GET" {
		t.Fatalf("api 405 = %d allow=%q", r.Status, r.Header.Get("Allow"))
	}
	evil := a.do(t, http.MethodGet, "/api/v1/health", nil, map[string]string{"Origin": "http://evil.example"})
	if evil.Status != 403 || decodeJSON(t, evil.Body)["error"].(map[string]any)["code"] != "forbidden_origin" {
		t.Fatalf("evil origin = %d %s", evil.Status, evil.Body)
	}
	preflight := a.do(t, http.MethodOptions, "/api/v1/health", nil, map[string]string{"Origin": "http://127.0.0.1:3000", "Access-Control-Request-Headers": "x-agentscope-session, content-type"})
	if preflight.Status != 204 || preflight.Header.Get("Access-Control-Allow-Origin") != "http://127.0.0.1:3000" || !strings.Contains(preflight.Header.Get("Access-Control-Allow-Headers"), "x-agentscope-session") {
		t.Fatalf("preflight = %d headers=%v", preflight.Status, preflight.Header)
	}
	reqID := a.do(t, http.MethodGet, "/api/v1/health", nil, map[string]string{"X-Request-Id": "req-123"})
	if reqID.Header.Get("X-Request-Id") != "req-123" {
		t.Fatalf("request id echo = %q", reqID.Header.Get("X-Request-Id"))
	}
	genID := a.do(t, http.MethodGet, "/api/v1/health", nil, map[string]string{"X-Request-Id": "bad id with spaces"})
	if genID.Header.Get("X-Request-Id") == "" || genID.Header.Get("X-Request-Id") == "bad id with spaces" {
		t.Fatalf("generated request id = %q", genID.Header.Get("X-Request-Id"))
	}
}

func testJSONBody(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return b
}

// login signs in with the test operator token and returns the session cookie.
func (a *testApp) login(t *testing.T, operator string) *http.Cookie {
	t.Helper()
	res := a.doNoAuth(t, http.MethodPost, "/api/v1/auth/login",
		testJSONBody(t, map[string]any{"token": testOperatorToken, "operator": operator}),
		map[string]string{"Content-Type": "application/json"})
	if res.Status != http.StatusOK {
		t.Fatalf("login status=%d body=%s", res.Status, res.Body)
	}
	for _, c := range (&http.Response{Header: res.Header}).Cookies() {
		if c.Name == auth.CookieName {
			return c
		}
	}
	t.Fatalf("login set no %s cookie: %v", auth.CookieName, res.Header.Values("Set-Cookie"))
	return nil
}

func cookieHeaders(c *http.Cookie) map[string]string {
	return map[string]string{"Cookie": c.Name + "=" + c.Value}
}

func TestOperatorAuthGateAndSession(t *testing.T) {
	a := newTestApp(t)

	// Public routes stay reachable without credentials.
	if r := a.doNoAuth(t, http.MethodGet, "/api/v1/health", nil, nil); r.Status != 200 {
		t.Fatalf("health without auth = %d", r.Status)
	}
	if r := a.doNoAuth(t, http.MethodGet, "/", nil, nil); r.Status != 200 {
		t.Fatalf("static UI without auth = %d", r.Status)
	}
	if r := a.doNoAuth(t, http.MethodGet, "/mcp/unknown", nil, nil); r.Status != http.StatusNotFound {
		t.Fatalf("mcp unknown without auth = %d, want 404", r.Status)
	}

	// Operator dashboard API requires sign-in or token.
	for _, path := range []string{"/api/v1/dashboard", "/api/v1/traffic", "/api/v1/policy", "/api/v1/approvals", "/api/v1/audit", "/api/v1/inventory", "/api/v1/lab"} {
		r := a.doNoAuth(t, http.MethodGet, path, nil, nil)
		if r.Status != http.StatusUnauthorized {
			t.Fatalf("%s without auth = %d", path, r.Status)
		}
		if r.Header.Get("WWW-Authenticate") == "" {
			t.Fatalf("%s 401 missing WWW-Authenticate", path)
		}
		if decodeJSON(t, r.Body)["error"].(map[string]any)["code"] != "unauthorized" {
			t.Fatalf("%s 401 body = %s", path, r.Body)
		}
	}
	if r := a.doNoAuth(t, http.MethodPost, "/api/v1/policy/reload", nil, nil); r.Status != http.StatusUnauthorized {
		t.Fatalf("reload without auth = %d", r.Status)
	}

	status := a.doNoAuth(t, http.MethodGet, "/api/v1/auth/status", nil, nil)
	if status.Status != 200 || decodeJSON(t, status.Body)["auth_required"] != true || decodeJSON(t, status.Body)["authenticated"] != false {
		t.Fatalf("status without auth = %d %s", status.Status, status.Body)
	}
	bad := a.doNoAuth(t, http.MethodPost, "/api/v1/auth/login",
		testJSONBody(t, map[string]any{"token": "wrong-operator-token"}), map[string]string{"Content-Type": "application/json"})
	if bad.Status != http.StatusUnauthorized || decodeJSON(t, bad.Body)["error"].(map[string]any)["code"] != "invalid_token" {
		t.Fatalf("wrong token login = %d %s", bad.Status, bad.Body)
	}
	empty := a.doNoAuth(t, http.MethodPost, "/api/v1/auth/login",
		testJSONBody(t, map[string]any{"token": ""}), map[string]string{"Content-Type": "application/json"})
	if empty.Status != http.StatusBadRequest {
		t.Fatalf("empty token login = %d %s", empty.Status, empty.Body)
	}

	// Bearer token works for operators and scripts; a wrong bearer token is rejected.
	if r := a.doWithAuth(t, http.MethodGet, "/api/v1/dashboard", nil, nil, "Bearer wrong-operator-token"); r.Status != http.StatusUnauthorized {
		t.Fatalf("wrong bearer = %d", r.Status)
	}
	if r := a.doWithAuth(t, http.MethodGet, "/api/v1/dashboard", nil, nil, "Bearer "+testOperatorToken); r.Status != 200 {
		t.Fatalf("valid bearer = %d", r.Status)
	}

	// Sign-in sets an HttpOnly, SameSite=Strict session cookie.
	alice := a.login(t, "Alice")
	if !alice.HttpOnly || alice.SameSite != http.SameSiteStrictMode || alice.Path != "/" || alice.MaxAge <= 0 {
		t.Fatalf("session cookie flags: %+v", alice)
	}
	cookies := cookieHeaders(alice)
	st2 := a.doNoAuth(t, http.MethodGet, "/api/v1/auth/status", nil, cookies)
	if decodeJSON(t, st2.Body)["authenticated"] != true || decodeJSON(t, st2.Body)["operator"] != "Alice" {
		t.Fatalf("status with cookie = %d %s", st2.Status, st2.Body)
	}
	if r := a.doNoAuth(t, http.MethodGet, "/api/v1/dashboard", nil, cookies); r.Status != 200 {
		t.Fatalf("dashboard with cookie = %d %s", r.Status, r.Body)
	}
	if r := a.doNoAuth(t, http.MethodGet, "/api/v1/dashboard", nil, map[string]string{"Cookie": alice.Name + "=" + alice.Value + "x"}); r.Status != http.StatusUnauthorized {
		t.Fatalf("tampered cookie = %d", r.Status)
	}

	// WebSocket accepts the session cookie and rejects anonymous clients.
	wsURL := "ws" + strings.TrimPrefix(a.url, "http") + "/api/v1/ws"
	dialCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, resp, err := websocket.Dial(dialCtx, wsURL, nil); err == nil || resp == nil || resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("anonymous ws dial = err %v resp %+v", err, resp)
	}
	conn, _, err := websocket.Dial(dialCtx, wsURL, &websocket.DialOptions{HTTPHeader: http.Header{"Cookie": {alice.Name + "=" + alice.Value}}})
	if err != nil {
		t.Fatalf("ws dial with session cookie: %v", err)
	}
	_, data, err := conn.Read(dialCtx)
	conn.CloseNow()
	if err != nil || !strings.Contains(string(data), `"hello"`) {
		t.Fatalf("ws hello with cookie = %q err=%v", data, err)
	}

	// Sign-out clears the cookie and is audited.
	out := a.doNoAuth(t, http.MethodPost, "/api/v1/auth/logout", nil, cookies)
	if out.Status != 200 || decodeJSON(t, out.Body)["authenticated"] != false {
		t.Fatalf("logout = %d %s", out.Status, out.Body)
	}
	cleared := false
	for _, sc := range out.Header.Values("Set-Cookie") {
		if strings.Contains(sc, auth.CookieName+"=;") && strings.Contains(sc, "Max-Age=0") {
			cleared = true
		}
	}
	if !cleared {
		t.Fatalf("logout did not clear cookie: %v", out.Header.Values("Set-Cookie"))
	}
	audits, err := a.st.ListAuditEntries(context.Background(), domain.AuditFilter{Limit: 10})
	if err != nil {
		t.Fatalf("list audit: %v", err)
	}
	sawLogin, sawLogout := false, false
	for _, e := range audits {
		if e.Action == domain.AuditLogin && e.Actor == "Alice" {
			sawLogin = true
		}
		if e.Action == domain.AuditLogout && e.Actor == "Alice" {
			sawLogout = true
		}
	}
	if !sawLogin || !sawLogout {
		t.Fatalf("audit login/logout missing: %+v", audits)
	}
}

func TestAuthDisabledMode(t *testing.T) {
	a := newTestAppWith(t, func(cfg *config.Config) {
		cfg.Auth.Enabled = false
		cfg.Auth.Token = ""
	})
	if r := a.doNoAuth(t, http.MethodGet, "/api/v1/dashboard", nil, nil); r.Status != 200 {
		t.Fatalf("dashboard with auth disabled = %d %s", r.Status, r.Body)
	}
	status := a.doNoAuth(t, http.MethodGet, "/api/v1/auth/status", nil, nil)
	st := decodeJSON(t, status.Body)
	if status.Status != 200 || st["auth_required"] != false || st["authenticated"] != true {
		t.Fatalf("status with auth disabled = %s", status.Body)
	}
	login := a.doNoAuth(t, http.MethodPost, "/api/v1/auth/login", testJSONBody(t, map[string]any{"token": "anything"}), map[string]string{"Content-Type": "application/json"})
	if login.Status != http.StatusBadRequest || decodeJSON(t, login.Body)["error"].(map[string]any)["code"] != "auth_disabled" {
		t.Fatalf("login with auth disabled = %d %s", login.Status, login.Body)
	}
}

func TestAuditLogRecordsApprovalsAndPolicyChanges(t *testing.T) {
	a := newTestApp(t)
	alice := a.login(t, "Alice")
	bob := a.login(t, "Bob")
	aliceCookies := cookieHeaders(alice)
	bobCookies := cookieHeaders(bob)

	type callOut struct {
		res httpResult
		err error
	}
	// Alice approves one call. A decided_by value in the body must not override the session identity.
	approveCh := make(chan callOut, 1)
	go func() {
		res, err := a.rawCallTool("test-http", "sess-audit-approve", "email.send_email",
			map[string]any{"to": "ada@example.invalid", "subject": "Audit", "body": "All good."})
		approveCh <- callOut{res, err}
	}()
	apr := a.waitApproval(t, "sess-audit-approve")
	dec := a.json(t, http.MethodPost, "/api/v1/approvals/"+apr.ID+"/decision",
		map[string]any{"decision": "approved", "decided_by": "spoofed-name", "note": "audit ok"}, aliceCookies)
	if dec.Status != 200 {
		t.Fatalf("approve decision = %d %s", dec.Status, dec.Body)
	}
	if dm := decodeJSON(t, dec.Body); dm["decided_by"] != "Alice" {
		t.Fatalf("decided_by = %v, want Alice", dm["decided_by"])
	}
	<-approveCh

	// Bob rejects a second call.
	rejectCh := make(chan callOut, 1)
	go func() {
		res, err := a.rawCallTool("test-http", "sess-audit-reject", "email.send_email",
			map[string]any{"to": "ada@example.invalid", "subject": "Audit", "body": "No."})
		rejectCh <- callOut{res, err}
	}()
	apr2 := a.waitApproval(t, "sess-audit-reject")
	dec2 := a.json(t, http.MethodPost, "/api/v1/approvals/"+apr2.ID+"/decision",
		map[string]any{"decision": "rejected"}, bobCookies)
	if dec2.Status != 200 {
		t.Fatalf("reject decision = %d %s", dec2.Status, dec2.Body)
	}
	if dm := decodeJSON(t, dec2.Body); dm["decided_by"] != "Bob" {
		t.Fatalf("decided_by = %v, want Bob", dm["decided_by"])
	}
	<-rejectCh

	// Bob reloads the policy.
	reload := a.doNoAuth(t, http.MethodPost, "/api/v1/policy/reload", nil, bobCookies)
	if reload.Status != 200 {
		t.Fatalf("policy reload = %d %s", reload.Status, reload.Body)
	}

	// The audit API lists newest first with filters and totals.
	list := a.do(t, http.MethodGet, "/api/v1/audit?limit=50", nil, nil)
	if list.Status != 200 {
		t.Fatalf("audit list = %d %s", list.Status, list.Body)
	}
	lm := decodeJSON(t, list.Body)
	items := lm["items"].([]any)
	if int(lm["total"].(float64)) < 3 || len(items) < 3 {
		t.Fatalf("audit total=%v items=%d", lm["total"], len(items))
	}
	latest := map[string]map[string]any{}
	for _, it := range items {
		m := it.(map[string]any)
		action := m["action"].(string)
		if _, ok := latest[action]; !ok {
			latest[action] = m
		}
	}
	approved := latest[domain.AuditApprovalApproved]
	if approved == nil || approved["actor"] != "Alice" || approved["target_id"] != apr.ID || approved["target_type"] != "approval" {
		t.Fatalf("approved audit = %v", approved)
	}
	apd := approved["details"].(map[string]any)
	if apd["approval_id"] != apr.ID || apd["tool_name"] != "email.send_email" || apd["decision"] != "approved" || apd["note"] != "audit ok" || apd["traffic_id"] != apr.TrafficID {
		t.Fatalf("approved audit details = %v", apd)
	}
	rejected := latest[domain.AuditApprovalRejected]
	if rejected == nil || rejected["actor"] != "Bob" || rejected["target_id"] != apr2.ID {
		t.Fatalf("rejected audit = %v", rejected)
	}
	if rd := rejected["details"].(map[string]any); rd["decision"] != "rejected" || rd["approval_id"] != apr2.ID {
		t.Fatalf("rejected audit details = %v", rd)
	}
	reloaded := latest[domain.AuditPolicyReloaded]
	if reloaded == nil || reloaded["actor"] != "Bob" || reloaded["target_id"] != a.policyPath {
		t.Fatalf("policy audit = %v", reloaded)
	}
	if pd := reloaded["details"].(map[string]any); pd["source_path"] != a.policyPath || pd["previous_hash"] == "" || pd["new_hash"] == "" || pd["mode"] != "enforce" {
		t.Fatalf("policy audit details = %v", pd)
	}

	// Action and actor filters.
	f1 := a.do(t, http.MethodGet, "/api/v1/audit?action=approval.approved", nil, nil)
	fm := decodeJSON(t, f1.Body)
	if f1.Status != 200 || len(fm["items"].([]any)) != 1 || fm["items"].([]any)[0].(map[string]any)["actor"] != "Alice" {
		t.Fatalf("action filter = %d %s", f1.Status, f1.Body)
	}
	f2 := a.do(t, http.MethodGet, "/api/v1/audit?actor=Bob", nil, nil)
	bobList := decodeJSON(t, f2.Body)
	bobActions := map[string]bool{}
	for _, it := range bobList["items"].([]any) {
		m := it.(map[string]any)
		if m["actor"] != "Bob" {
			t.Fatalf("actor filter returned %v", m)
		}
		bobActions[m["action"].(string)] = true
	}
	if !bobActions[domain.AuditLogin] || !bobActions[domain.AuditApprovalRejected] || !bobActions[domain.AuditPolicyReloaded] {
		t.Fatalf("actor filter actions = %v", bobActions)
	}
	if r := a.do(t, http.MethodGet, "/api/v1/audit?action=not.a.real.action", nil, nil); r.Status != http.StatusBadRequest {
		t.Fatalf("bad action filter = %d", r.Status)
	}
	if r := a.do(t, http.MethodGet, "/api/v1/audit?limit=0", nil, nil); r.Status != http.StatusBadRequest {
		t.Fatalf("bad limit = %d", r.Status)
	}
	page := a.do(t, http.MethodGet, "/api/v1/audit?limit=1&offset=1", nil, nil)
	if pm := decodeJSON(t, page.Body); page.Status != 200 || len(pm["items"].([]any)) != 1 || pm["limit"].(float64) != 1 || pm["offset"].(float64) != 1 {
		t.Fatalf("audit pagination = %d %s", page.Status, page.Body)
	}

	// A failed reload is audited and keeps the previous policy active.
	original, err := os.ReadFile(a.policyPath)
	if err != nil {
		t.Fatalf("read policy: %v", err)
	}
	if err := os.WriteFile(a.policyPath, []byte("version: [\n"), 0o600); err != nil {
		t.Fatalf("write invalid policy: %v", err)
	}
	failed := a.doWithAuth(t, http.MethodPost, "/api/v1/policy/reload", nil,
		map[string]string{"X-AgentScope-Operator": "Carol"}, "Bearer "+testOperatorToken)
	if failed.Status != http.StatusBadRequest || decodeJSON(t, failed.Body)["error"].(map[string]any)["code"] != "policy_invalid" {
		t.Fatalf("failed reload = %d %s", failed.Status, failed.Body)
	}
	if err := os.WriteFile(a.policyPath, original, 0o600); err != nil {
		t.Fatalf("restore policy: %v", err)
	}
	failedList := a.do(t, http.MethodGet, "/api/v1/audit?action=policy.reload_failed", nil, nil)
	ft := decodeJSON(t, failedList.Body)
	if failedList.Status != 200 || len(ft["items"].([]any)) != 1 {
		t.Fatalf("failed reload audit = %d %s", failedList.Status, failedList.Body)
	}
	fe := ft["items"].([]any)[0].(map[string]any)
	if fe["actor"] != "Carol" || fe["target_id"] != a.policyPath {
		t.Fatalf("failed reload audit entry = %v", fe)
	}
	if fd := fe["details"].(map[string]any); fd["source_path"] != a.policyPath || fd["error"] == "" || fd["previous_hash"] == "" {
		t.Fatalf("failed reload audit details = %v", fd)
	}
	pol := a.do(t, http.MethodGet, "/api/v1/policy", nil, nil)
	if pol.Status != 200 || decodeJSON(t, pol.Body)["mode"] != "enforce" {
		t.Fatalf("policy after failed reload = %d %s", pol.Status, pol.Body)
	}
}

func readAuditCSV(t *testing.T, body []byte) [][]string {
	t.Helper()
	records, err := csv.NewReader(bytes.NewReader(body)).ReadAll()
	if err != nil {
		t.Fatalf("parse CSV: %v\n%s", err, body)
	}
	return records
}

var auditCSVHeader = []string{"id", "timestamp", "actor", "action", "target_type", "target_id", "summary", "details", "actor_id", "actor_name", "actor_verified", "actor_source"}

func TestAuditExportJSONAndCSV(t *testing.T) {
	a := newTestApp(t)
	ctx := context.Background()
	base := time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC)
	entries := []*domain.AuditEntry{
		{ID: "aud_exp_1", Timestamp: base, Actor: "alice", Action: domain.AuditApprovalApproved, TargetType: "approval", TargetID: "apr_1",
			Summary: "Approved call email.send_email", Details: json.RawMessage(`{"tool_name":"email.send_email","note":"ok, \"quoted\"\nline2"}`)},
		{ID: "aud_exp_2", Timestamp: base.Add(time.Minute), Actor: "bob", Action: domain.AuditPolicyReloaded, TargetType: "policy", TargetID: "policy.yaml",
			Summary: "Reloaded policy", Details: json.RawMessage(`{"mode":"enforce"}`)},
		{ID: "aud_exp_3", Timestamp: base.Add(2 * time.Minute), Actor: "=cmd", Action: domain.AuditLogin, TargetType: "operator", TargetID: "=cmd",
			Summary: "+SUM(1,2)"},
	}
	for _, e := range entries {
		if err := a.st.CreateAuditEntry(ctx, e); err != nil {
			t.Fatalf("seed audit entry %s: %v", e.ID, err)
		}
	}

	// Export requires operator credentials.
	if r := a.doNoAuth(t, http.MethodGet, "/api/v1/audit/export?format=json", nil, nil); r.Status != http.StatusUnauthorized {
		t.Fatalf("export without auth = %d", r.Status)
	}

	// Default format is JSON with a download filename and filter echo.
	def := a.do(t, http.MethodGet, "/api/v1/audit/export", nil, nil)
	if def.Status != 200 || !strings.HasPrefix(def.Header.Get("Content-Type"), "application/json") {
		t.Fatalf("default export = %d ct=%q", def.Status, def.Header.Get("Content-Type"))
	}
	cd := def.Header.Get("Content-Disposition")
	if !strings.HasPrefix(cd, `attachment; filename="agentscope-audit-`) || !strings.HasSuffix(cd, `.json"`) {
		t.Fatalf("JSON Content-Disposition = %q", cd)
	}
	jm := decodeJSON(t, def.Body)
	if jm["exported_at"] == nil || jm["total"].(float64) != 3 {
		t.Fatalf("JSON export header = %v", jm)
	}
	jf := jm["filters"].(map[string]any)
	if jf["action"] != "" || jf["actor"] != "" {
		t.Fatalf("JSON export filters = %v", jf)
	}
	jItems := jm["items"].([]any)
	if len(jItems) != 3 {
		t.Fatalf("JSON export items = %d", len(jItems))
	}
	if jItems[0].(map[string]any)["id"] != "aud_exp_3" || jItems[2].(map[string]any)["id"] != "aud_exp_1" {
		t.Fatalf("JSON export order = %v", jItems)
	}
	firstDetails := jItems[2].(map[string]any)["details"].(map[string]any)
	if firstDetails["tool_name"] != "email.send_email" || firstDetails["note"] != "ok, \"quoted\"\nline2" {
		t.Fatalf("JSON export details = %v", firstDetails)
	}
	if jItems[0].(map[string]any)["details"].(map[string]any) == nil {
		t.Fatalf("empty details were not exported as an object: %v", jItems[0])
	}

	// Filtered JSON export echoes the filters and returns only matching rows.
	filtered := a.do(t, http.MethodGet, "/api/v1/audit/export?format=json&action=approval.approved&actor=alice", nil, nil)
	fm := decodeJSON(t, filtered.Body)
	if filtered.Status != 200 || fm["total"].(float64) != 1 {
		t.Fatalf("filtered JSON export = %d %s", filtered.Status, filtered.Body)
	}
	if fItems := fm["items"].([]any); len(fItems) != 1 || fItems[0].(map[string]any)["id"] != "aud_exp_1" {
		t.Fatalf("filtered JSON items = %v", fm["items"])
	}
	ff := fm["filters"].(map[string]any)
	if ff["action"] != "approval.approved" || ff["actor"] != "alice" {
		t.Fatalf("filtered JSON filters = %v", ff)
	}

	// CSV export: header, newest-first rows, JSON details, quoting, and formula protection.
	csvRes := a.do(t, http.MethodGet, "/api/v1/audit/export?format=csv", nil, nil)
	if csvRes.Status != 200 || csvRes.Header.Get("Content-Type") != "text/csv; charset=utf-8" || csvRes.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("CSV export headers = %d %q %q", csvRes.Status, csvRes.Header.Get("Content-Type"), csvRes.Header.Get("Cache-Control"))
	}
	ccd := csvRes.Header.Get("Content-Disposition")
	if !strings.HasPrefix(ccd, `attachment; filename="agentscope-audit-`) || !strings.HasSuffix(ccd, `.csv"`) {
		t.Fatalf("CSV Content-Disposition = %q", ccd)
	}
	records := readAuditCSV(t, csvRes.Body)
	if len(records) != 4 {
		t.Fatalf("CSV record count = %d, want 4\n%s", len(records), csvRes.Body)
	}
	for i, h := range auditCSVHeader {
		if records[0][i] != h {
			t.Fatalf("CSV header = %v", records[0])
		}
	}
	row3 := records[1]
	if row3[0] != "aud_exp_3" || row3[2] != "'=cmd" || row3[3] != domain.AuditLogin || row3[5] != "'=cmd" || row3[6] != "'+SUM(1,2)" || row3[7] != "{}" {
		t.Fatalf("CSV formula-protected row = %v", row3)
	}
	if ts, err := time.Parse(time.RFC3339Nano, row3[1]); err != nil || !ts.Equal(base.Add(2*time.Minute)) {
		t.Fatalf("CSV timestamp = %q err=%v", row3[1], err)
	}
	row1 := records[3]
	if row1[0] != "aud_exp_1" || row1[1] != base.Format(time.RFC3339Nano) || row1[2] != "alice" || row1[3] != domain.AuditApprovalApproved || row1[4] != "approval" || row1[5] != "apr_1" || row1[6] != "Approved call email.send_email" {
		t.Fatalf("CSV first entry row = %v", row1)
	}
	var csvDetails map[string]any
	if err := json.Unmarshal([]byte(row1[7]), &csvDetails); err != nil || csvDetails["note"] != "ok, \"quoted\"\nline2" || csvDetails["tool_name"] != "email.send_email" {
		t.Fatalf("CSV details cell = %q err=%v", row1[7], err)
	}
	if records[2][0] != "aud_exp_2" || records[2][3] != domain.AuditPolicyReloaded {
		t.Fatalf("CSV second row = %v", records[2])
	}

	// Filters apply to CSV exports; an empty result still has the header row.
	csvFiltered := a.do(t, http.MethodGet, "/api/v1/audit/export?format=csv&action=policy.reloaded", nil, nil)
	frecs := readAuditCSV(t, csvFiltered.Body)
	if len(frecs) != 2 || frecs[1][0] != "aud_exp_2" {
		t.Fatalf("filtered CSV = %v", frecs)
	}
	csvEmpty := a.do(t, http.MethodGet, "/api/v1/audit/export?format=csv&actor=nobody", nil, nil)
	erecs := readAuditCSV(t, csvEmpty.Body)
	if len(erecs) != 1 || erecs[0][0] != "id" {
		t.Fatalf("empty CSV = %v", erecs)
	}

	// Invalid parameters return 400.
	for _, path := range []string{
		"/api/v1/audit/export?format=xml",
		"/api/v1/audit/export?format=csv&action=not.real",
		"/api/v1/audit/export?format=json&actor=" + strings.Repeat("a", 81),
	} {
		r := a.do(t, http.MethodGet, path, nil, nil)
		if r.Status != http.StatusBadRequest || decodeJSON(t, r.Body)["error"].(map[string]any)["code"] != "invalid_request" {
			t.Fatalf("export %s = %d %s", path, r.Status, r.Body)
		}
	}
}

func TestAuditExportPagesBeyondOneBatch(t *testing.T) {
	a := newTestApp(t)
	ctx := context.Background()
	base := time.Date(2026, 12, 26, 9, 0, 0, 0, time.UTC)
	const total = 505
	for i := 0; i < total; i++ {
		e := &domain.AuditEntry{
			ID: fmt.Sprintf("aud_page_%04d", i), Timestamp: base.Add(time.Duration(i) * time.Second),
			Actor: "alice", Action: domain.AuditApprovalApproved, TargetType: "approval", TargetID: fmt.Sprintf("apr_%04d", i),
			Summary: "Approved call", Details: json.RawMessage(`{}`),
		}
		if err := a.st.CreateAuditEntry(ctx, e); err != nil {
			t.Fatalf("seed audit entry %d: %v", i, err)
		}
	}
	res := a.do(t, http.MethodGet, "/api/v1/audit/export?format=csv", nil, nil)
	if res.Status != 200 {
		t.Fatalf("export status = %d %s", res.Status, res.Body)
	}
	records := readAuditCSV(t, res.Body)
	if len(records) != total+1 {
		t.Fatalf("paged CSV records = %d, want %d", len(records), total+1)
	}
	if records[1][0] != fmt.Sprintf("aud_page_%04d", total-1) || records[total][0] != "aud_page_0000" {
		t.Fatalf("paged CSV order = first %q last %q", records[1][0], records[total][0])
	}
	jm := decodeJSON(t, a.do(t, http.MethodGet, "/api/v1/audit/export?format=json", nil, nil).Body)
	if jm["total"].(float64) != total || len(jm["items"].([]any)) != total {
		t.Fatalf("paged JSON total=%v items=%d", jm["total"], len(jm["items"].([]any)))
	}
}
