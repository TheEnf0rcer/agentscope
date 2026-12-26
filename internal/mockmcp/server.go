package mockmcp

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/TheEnf0rcer/agentscope/internal/domain"
	"github.com/TheEnf0rcer/agentscope/internal/synth"
)

// Server wraps the official SDK server with the synthetic tool catalog.
type Server struct {
	store *synth.Store
	srv   *mcp.Server
}

// New creates a mock MCP server backed by the given synthetic store.
func New(store *synth.Store) *Server {
	if store == nil {
		store = synth.NewStore()
	}
	s := &Server{store: store}
	s.srv = mcp.NewServer(&mcp.Implementation{Name: "agentscope-mock-workspace", Title: "AgentScope Mock Workspace", Version: domain.Version}, nil)
	s.registerTools()
	s.registerResources()
	s.registerPrompts()
	return s
}

// RunStdio serves MCP over stdio until ctx ends.
func (s *Server) RunStdio(ctx context.Context) error {
	return s.srv.Run(ctx, &mcp.StdioTransport{})
}

// HTTPHandler returns a stateless Streamable HTTP handler for the mock server.
func (s *Server) HTTPHandler() http.Handler {
	return mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return s.srv }, &mcp.StreamableHTTPOptions{
		Stateless:           true,
		MaxRequestBodyBytes: 4 << 20,
		SessionTimeout:      0,
		Logger:              nil,
	})
}

func (s *Server) registerTools() {
	for _, def := range Tools() {
		name := def.Name
		s.srv.AddTool(&mcp.Tool{Name: name, Description: def.Description, InputSchema: def.InputSchema}, func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			return s.handleTool(ctx, req, name)
		})
	}
}

func (s *Server) registerResources() {
	for _, doc := range s.store.ListDocuments() {
		id := doc.ID
		title := doc.Title
		desc := fmt.Sprintf("Synthetic document %s (%s).", doc.ID, doc.Classification)
		s.srv.AddResource(&mcp.Resource{URI: "mock://docs/" + id, Name: title, Description: desc, MIMEType: "text/markdown"}, func(ctx context.Context, req *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
			d, ok := s.store.GetDocument(id)
			if !ok {
				return nil, mcp.ResourceNotFoundError(req.Params.URI)
			}
			return &mcp.ReadResourceResult{Contents: []*mcp.ResourceContents{{URI: "mock://docs/" + id, MIMEType: "text/markdown", Text: d.Body}}}, nil
		})
	}
}

func (s *Server) registerPrompts() {
	s.srv.AddPrompt(&mcp.Prompt{
		Name: "triage_ticket", Title: "Triage ticket", Description: "Draft a triage summary for a synthetic support ticket.",
		Arguments: []*mcp.PromptArgument{{Name: "ticket_id", Description: "Ticket id such as TCK-1001.", Required: true}},
	}, func(ctx context.Context, req *mcp.GetPromptRequest) (*mcp.GetPromptResult, error) {
		id := strings.TrimSpace(req.Params.Arguments["ticket_id"])
		t, ok := s.store.GetTicket(id)
		if !ok {
			return nil, fmt.Errorf("ticket not found")
		}
		text := fmt.Sprintf("Summarize this synthetic support ticket for triage.\nID: %s\nSubject: %s\nPriority: %s\nBody: %s", t.ID, t.Subject, t.Priority, t.Body)
		return &mcp.GetPromptResult{Description: "Ticket triage prompt", Messages: []*mcp.PromptMessage{{Role: mcp.Role("user"), Content: &mcp.TextContent{Text: text}}}}, nil
	})
	s.srv.AddPrompt(&mcp.Prompt{
		Name: "summarize_document", Title: "Summarize document", Description: "Summarize a synthetic document for a support agent.",
		Arguments: []*mcp.PromptArgument{{Name: "doc_id", Description: "Document id such as DOC-001.", Required: true}},
	}, func(ctx context.Context, req *mcp.GetPromptRequest) (*mcp.GetPromptResult, error) {
		id := strings.TrimSpace(req.Params.Arguments["doc_id"])
		d, ok := s.store.GetDocument(id)
		if !ok {
			return nil, fmt.Errorf("document not found")
		}
		text := fmt.Sprintf("Summarize this synthetic document.\nID: %s\nTitle: %s\nClassification: %s\nBody: %s", d.ID, d.Title, d.Classification, d.Body)
		return &mcp.GetPromptResult{Description: "Document summary prompt", Messages: []*mcp.PromptMessage{{Role: mcp.Role("user"), Content: &mcp.TextContent{Text: text}}}}, nil
	})
}

func (s *Server) handleTool(ctx context.Context, req *mcp.CallToolRequest, name string) (*mcp.CallToolResult, error) {
	if req.Params == nil {
		return toolError("invalid arguments"), nil
	}
	if token := req.Params.GetProgressToken(); token != nil && req.Session != nil {
		_ = req.Session.NotifyProgress(ctx, &mcp.ProgressNotificationParams{
			ProgressToken: token, Progress: 1, Total: 2, Message: "Synthetic mock server is working",
		})
	}
	raw := req.Params.Arguments
	if len(strings.TrimSpace(string(raw))) == 0 {
		raw = json.RawMessage("{}")
	}
	decode := func(v any) error {
		if err := json.Unmarshal(raw, v); err != nil {
			return fmt.Errorf("invalid arguments")
		}
		return nil
	}
	switch name {
	case "email.list_messages":
		emails := s.store.ListEmails()
		out := make([]map[string]any, 0, len(emails))
		for _, e := range emails {
			out = append(out, map[string]any{"id": e.ID, "from": e.From, "to": e.To, "subject": e.Subject, "folder": e.Folder, "sent_at": e.SentAt})
		}
		return okResult(map[string]any{"messages": out, "count": len(out)}), nil
	case "email.read_message":
		var in struct {
			ID string `json:"id"`
		}
		if err := decode(&in); err != nil || strings.TrimSpace(in.ID) == "" {
			return toolError("invalid arguments: id is required"), nil
		}
		e, ok := s.store.GetEmail(in.ID)
		if !ok {
			return toolError("message not found"), nil
		}
		return okResult(e), nil
	case "email.send_email":
		var in struct {
			To      string `json:"to"`
			Subject string `json:"subject"`
			Body    string `json:"body"`
		}
		if err := decode(&in); err != nil || in.To == "" || in.Subject == "" || in.Body == "" {
			return toolError("invalid arguments: to, subject, and body are required"), nil
		}
		e := s.store.SendEmail(in.To, in.Subject, in.Body)
		return okResult(map[string]any{"sent": true, "message": e}), nil
	case "tickets.list_tickets":
		var in struct {
			Workspace string `json:"workspace"`
		}
		if err := decode(&in); err != nil {
			return toolError("invalid arguments"), nil
		}
		res := map[string]any{"tickets": s.store.ListTickets(), "count": len(s.store.ListTickets())}
		if in.Workspace != "" {
			res["workspace"] = in.Workspace
		}
		return okResult(res), nil
	case "tickets.create_ticket":
		var in struct {
			Subject  string `json:"subject"`
			Body     string `json:"body"`
			Priority string `json:"priority"`
		}
		if err := decode(&in); err != nil || strings.TrimSpace(in.Subject) == "" {
			return toolError("invalid arguments: subject is required"), nil
		}
		if in.Priority != "" && in.Priority != "low" && in.Priority != "normal" && in.Priority != "high" {
			return toolError("invalid arguments: priority must be low, normal, or high"), nil
		}
		t := s.store.CreateTicket(in.Subject, in.Body, in.Priority)
		return okResult(t), nil
	case "docs.search":
		var in struct {
			Query string `json:"query"`
		}
		if err := decode(&in); err != nil || strings.TrimSpace(in.Query) == "" {
			return toolError("invalid arguments: query is required"), nil
		}
		docs := s.store.SearchDocuments(in.Query)
		out := make([]map[string]any, 0, len(docs))
		for _, d := range docs {
			out = append(out, map[string]any{"id": d.ID, "title": d.Title, "classification": d.Classification, "owner": d.Owner})
		}
		return okResult(map[string]any{"documents": out, "count": len(out)}), nil
	case "docs.read":
		var in struct {
			ID string `json:"id"`
		}
		if err := decode(&in); err != nil || strings.TrimSpace(in.ID) == "" {
			return toolError("invalid arguments: id is required"), nil
		}
		d, ok := s.store.GetDocument(in.ID)
		if !ok {
			return toolError("document not found"), nil
		}
		return okResult(d), nil
	case "docs.share_document":
		var in struct {
			ID        string `json:"id"`
			Recipient string `json:"recipient"`
		}
		if err := decode(&in); err != nil || strings.TrimSpace(in.ID) == "" || strings.TrimSpace(in.Recipient) == "" {
			return toolError("invalid arguments: id and recipient are required"), nil
		}
		sh, ok := s.store.ShareDocument(in.ID, in.Recipient)
		if !ok {
			return toolError("document not found"), nil
		}
		return okResult(map[string]any{"shared": true, "document_id": sh.DocumentID, "recipient": sh.Recipient}), nil
	case "memory.read":
		var in struct {
			SessionID string `json:"session_id"`
			Key       string `json:"key"`
		}
		if err := decode(&in); err != nil || in.SessionID == "" || in.Key == "" {
			return toolError("invalid arguments: session_id and key are required"), nil
		}
		v, ok := s.store.MemoryRead(in.SessionID, in.Key)
		if !ok {
			return okResult(map[string]any{"found": false, "session_id": in.SessionID, "key": in.Key}), nil
		}
		return okResult(map[string]any{"found": true, "session_id": in.SessionID, "key": in.Key, "value": v}), nil
	case "memory.search":
		var in struct {
			SessionID string `json:"session_id"`
			Query     string `json:"query"`
		}
		if err := decode(&in); err != nil || in.SessionID == "" {
			return toolError("invalid arguments: session_id is required"), nil
		}
		return okResult(map[string]any{"session_id": in.SessionID, "matches": s.store.MemorySearch(in.SessionID, in.Query)}), nil
	case "memory.write":
		var in struct {
			SessionID string `json:"session_id"`
			Key       string `json:"key"`
			Value     string `json:"value"`
		}
		if err := decode(&in); err != nil || in.SessionID == "" || in.Key == "" {
			return toolError("invalid arguments: session_id, key, and value are required"), nil
		}
		s.store.MemoryWrite(in.SessionID, in.Key, in.Value)
		return okResult(map[string]any{"written": true, "session_id": in.SessionID, "key": in.Key}), nil
	case "memory.delete":
		var in struct {
			SessionID string `json:"session_id"`
			Key       string `json:"key"`
		}
		if err := decode(&in); err != nil || in.SessionID == "" || in.Key == "" {
			return toolError("invalid arguments: session_id and key are required"), nil
		}
		deleted := s.store.MemoryDelete(in.SessionID, in.Key)
		return okResult(map[string]any{"deleted": deleted, "session_id": in.SessionID, "key": in.Key}), nil
	default:
		return nil, fmt.Errorf("unknown tool")
	}
}

func okResult(v any) *mcp.CallToolResult {
	b, _ := json.Marshal(v)
	return &mcp.CallToolResult{
		Content:           []mcp.Content{&mcp.TextContent{Text: string(b)}},
		StructuredContent: v,
	}
}

func toolError(msg string) *mcp.CallToolResult {
	return &mcp.CallToolResult{IsError: true, Content: []mcp.Content{&mcp.TextContent{Text: msg}}}
}
