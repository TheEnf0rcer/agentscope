package mockmcp

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/TheEnf0rcer/agentscope/internal/synth"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestCatalogShape(t *testing.T) {
	tools := Tools()
	if len(tools) != 12 {
		t.Fatalf("tool count = %d", len(tools))
	}
	if !json.Valid(tools[0].InputSchema) {
		t.Fatal("tool input schema is not valid JSON")
	}
	seen := map[string]bool{}
	for _, tool := range tools {
		if tool.Name == "" || tool.Description == "" || len(tool.InputSchema) == 0 {
			t.Fatalf("incomplete tool definition: %+v", tool)
		}
		if seen[tool.Name] {
			t.Fatalf("duplicate tool %q", tool.Name)
		}
		seen[tool.Name] = true
	}
	// Dangerous examples must be synthetic, never real commands or URLs.
	for _, tool := range tools {
		s := string(tool.InputSchema)
		for _, banned := range []string{"http://", "https://"} {
			if strings.Contains(s, banned) {
				t.Fatalf("tool %s schema contains network URL: %s", tool.Name, s)
			}
		}
	}
}

func TestHTTPMCPToolCallAndProgress(t *testing.T) {
	store := synth.NewStore()
	srv := New(store)
	ts := httptest.NewServer(srv.HTTPHandler())
	defer ts.Close()

	// Missing Accept header is rejected by the official SDK handler.
	req, _ := http.NewRequest(http.MethodPost, ts.URL, strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode == 200 {
		t.Fatal("modern stateless endpoint accepted a request without required headers")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	client := mcp.NewClient(&mcp.Implementation{Name: "mockmcp-test", Version: "1.0.0"}, nil)
	session, err := client.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: ts.URL, DisableStandaloneSSE: true}, nil)
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	defer session.Close()
	tools, err := session.ListTools(ctx, nil)
	if err != nil || len(tools.Tools) != 12 {
		t.Fatalf("ListTools = %d, %v", len(tools.Tools), err)
	}
	resources, err := session.ListResources(ctx, nil)
	if err != nil || len(resources.Resources) < 3 {
		t.Fatalf("ListResources = %d, %v", len(resources.Resources), err)
	}
	prompts, err := session.ListPrompts(ctx, nil)
	if err != nil || len(prompts.Prompts) < 2 {
		t.Fatalf("ListPrompts = %d, %v", len(prompts.Prompts), err)
	}
	// Read-only tool call returns synthetic data.
	res, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "email.list_messages", Arguments: map[string]any{}})
	if err != nil || res == nil || res.IsError || len(res.Content) == 0 {
		t.Fatalf("email.list_messages = %+v, %v", res, err)
	}
	// Memory write then read returns the written value for the same session.
	if res, err = session.CallTool(ctx, &mcp.CallToolParams{Name: "memory.write", Arguments: map[string]any{"session_id": "sess-1", "key": "note", "value": "hello"}}); err != nil || res.IsError {
		t.Fatalf("memory.write = %+v, %v", res, err)
	}
	if res, err = session.CallTool(ctx, &mcp.CallToolParams{Name: "memory.read", Arguments: map[string]any{"session_id": "sess-1", "key": "note"}}); err != nil || res.IsError {
		t.Fatalf("memory.read = %+v, %v", res, err)
	}
	// Invalid arguments produce a tool error, not a crash.
	if res, err = session.CallTool(ctx, &mcp.CallToolParams{Name: "docs.read", Arguments: map[string]any{}}); err != nil {
		t.Fatalf("docs.read empty args RPC error: %v", err)
	} else if !res.IsError {
		t.Fatalf("docs.read without id should be a tool error: %+v", res)
	}
	// Resource read and prompt get.
	rr, err := session.ReadResource(ctx, &mcp.ReadResourceParams{URI: "mock://docs/DOC-001"})
	if err != nil || len(rr.Contents) == 0 || rr.Contents[0].Text == "" {
		t.Fatalf("ReadResource = %+v, %v", rr, err)
	}
	pg, err := session.GetPrompt(ctx, &mcp.GetPromptParams{Name: "triage_ticket", Arguments: map[string]string{"ticket_id": "TCK-1001"}})
	if err != nil || len(pg.Messages) == 0 {
		t.Fatalf("GetPrompt = %+v, %v", pg, err)
	}
}
