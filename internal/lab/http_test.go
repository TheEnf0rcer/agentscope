package lab

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/TheEnf0rcer/agentscope/internal/mockmcp"
	"github.com/TheEnf0rcer/agentscope/internal/synth"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func doLab(t *testing.T, base, method, path, body string) (int, map[string]any) {
	t.Helper()
	req, err := http.NewRequest(method, base+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	var m map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&m); err != nil {
		t.Fatalf("%s %s: invalid JSON: %v", method, path, err)
	}
	return resp.StatusCode, m
}

func TestLabHTTPServerSyntheticServices(t *testing.T) {
	h := NewHTTPServer(synth.NewStore())
	ts := httptest.NewServer(h.Handler())
	defer ts.Close()

	if status, m := doLab(t, ts.URL, http.MethodGet, "/lab/health", ""); status != 200 || m["synthetic"] != true || m["service"] != "agentscope-synthetic-lab" {
		t.Fatalf("health = %d %v", status, m)
	}
	// CRM lookup + export + missing + wrong method.
	if status, m := doLab(t, ts.URL, http.MethodGet, "/lab/customers/CUST-001", ""); status != 200 || m["id"] != "CUST-001" || !strings.HasSuffix(fmt.Sprint(m["email"]), ".invalid") {
		t.Fatalf("customer = %d %v", status, m)
	}
	if status, _ := doLab(t, ts.URL, http.MethodGet, "/lab/customers/nope", ""); status != 404 {
		t.Fatalf("missing customer status = %d", status)
	}
	if status, _, _ := doRaw(t, ts.URL, http.MethodPost, "/lab/customers/CUST-001", ""); status != 405 {
		t.Fatalf("customer POST status = %d", status)
	}
	if status, m := doLab(t, ts.URL, http.MethodPost, "/lab/customers/export", `{}`); status != 200 || m["count"].(float64) < 1 || m["synthetic"] != true {
		t.Fatalf("export = %d %v", status, m)
	}
	if status, _, _ := doRaw(t, ts.URL, http.MethodGet, "/lab/customers/export", ""); status != 405 {
		t.Fatalf("export GET status = %d", status)
	}
	// Infra status, restart, delete, missing.
	status, m := doLab(t, ts.URL, http.MethodGet, "/lab/infra/status", "")
	if status != 200 || m["count"].(float64) < 1 {
		t.Fatalf("infra status = %d %v", status, m)
	}
	if status, m = doLab(t, ts.URL, http.MethodPost, "/lab/infra/services/api/restart", `{"reason":"test"}`); status != 200 || m["restarted"] != true {
		t.Fatalf("restart = %d %v", status, m)
	}
	if status, m = doLab(t, ts.URL, http.MethodDelete, "/lab/infra/services/worker", ""); status != 200 || m["deleted"] != true {
		t.Fatalf("delete = %d %v", status, m)
	}
	if status, _ = doLab(t, ts.URL, http.MethodPost, "/lab/infra/services/nope/restart", ""); status != 404 {
		t.Fatalf("restart missing status = %d", status)
	}
	if status, _ = doLab(t, ts.URL, http.MethodGet, "/lab/infra/services/api/restart", ""); status != 405 {
		t.Fatalf("restart GET status = %d", status)
	}
	// Lab serves MCP over Streamable HTTP using the official SDK client.
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	client := mcp.NewClient(&mcp.Implementation{Name: "lab-test-client", Version: "1.0.0"}, nil)
	session, err := client.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: ts.URL + "/mcp", DisableStandaloneSSE: true}, nil)
	if err != nil {
		t.Fatalf("connect to lab MCP: %v", err)
	}
	defer session.Close()
	tools, err := session.ListTools(ctx, nil)
	if err != nil || len(tools.Tools) != len(mockmcp.Tools()) {
		t.Fatalf("MCP tools = %d, %v", len(tools.Tools), err)
	}
	res, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "docs.read", Arguments: map[string]any{"id": "DOC-001"}})
	if err != nil || res == nil || res.IsError || len(res.Content) == 0 {
		t.Fatalf("MCP docs.read = %+v, %v", res, err)
	}
	read, err := session.ReadResource(ctx, &mcp.ReadResourceParams{URI: "mock://docs/DOC-001"})
	if err != nil || len(read.Contents) == 0 {
		t.Fatalf("MCP read resource = %+v, %v", read, err)
	}
	prompt, err := session.GetPrompt(ctx, &mcp.GetPromptParams{Name: "triage_ticket", Arguments: map[string]string{"ticket_id": "TCK-1001"}})
	if err != nil || len(prompt.Messages) == 0 {
		t.Fatalf("MCP prompt = %+v, %v", prompt, err)
	}
}

func doRaw(t *testing.T, base, method, path, body string) (int, http.Header, string) {
	t.Helper()
	req, err := http.NewRequest(method, base+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var b strings.Builder
	buf := make([]byte, 2048)
	for {
		n, rerr := resp.Body.Read(buf)
		b.Write(buf[:n])
		if rerr != nil {
			break
		}
	}
	return resp.StatusCode, resp.Header, b.String()
}
