// Package mockmcp implements the synthetic MCP workspace server over stdio and
// Streamable HTTP using the official Go SDK.
package mockmcp

import "encoding/json"

// ToolDef describes one advertised tool and its input schema.
type ToolDef struct {
	Name        string
	Description string
	InputSchema json.RawMessage
}

// Tools returns the synthetic workspace catalog. Input schemas are the advertised
// schemas seen by the inventory updater.
func Tools() []ToolDef {
	return []ToolDef{
		{
			Name:        "email.list_messages",
			Description: "List synthetic emails in the mock mailbox.",
			InputSchema: json.RawMessage(`{"type":"object","properties":{},"additionalProperties":false}`),
		},
		{
			Name:        "email.read_message",
			Description: "Read one synthetic email by id.",
			InputSchema: json.RawMessage(`{"type":"object","properties":{"id":{"type":"string","minLength":1,"maxLength":64,"description":"Email id such as msg_1001."}},"required":["id"],"additionalProperties":false}`),
		},
		{
			Name:        "email.send_email",
			Description: "Send a synthetic email through the in-memory mail service.",
			InputSchema: json.RawMessage(`{"type":"object","properties":{"to":{"type":"string","minLength":3,"maxLength":320,"pattern":"@"},"subject":{"type":"string","minLength":1,"maxLength":200},"body":{"type":"string","minLength":1,"maxLength":5000}},"required":["to","subject","body"],"additionalProperties":false}`),
		},
		{
			Name:        "tickets.list_tickets",
			Description: "List synthetic support tickets.",
			InputSchema: json.RawMessage(`{"type":"object","properties":{"workspace":{"type":"string","maxLength":64,"x-mcp-header":"workspace","description":"Optional synthetic workspace routed through the Mcp-Param-Workspace header."}},"additionalProperties":false}`),
		},
		{
			Name:        "tickets.create_ticket",
			Description: "Create a synthetic support ticket.",
			InputSchema: json.RawMessage(`{"type":"object","properties":{"subject":{"type":"string","minLength":1,"maxLength":200},"body":{"type":"string","maxLength":4000},"priority":{"type":"string","enum":["low","normal","high"]}},"required":["subject"],"additionalProperties":false}`),
		},
		{
			Name:        "docs.search",
			Description: "Search synthetic documents by keyword.",
			InputSchema: json.RawMessage(`{"type":"object","properties":{"query":{"type":"string","minLength":1,"maxLength":200}},"required":["query"],"additionalProperties":false}`),
		},
		{
			Name:        "docs.read",
			Description: "Read one synthetic document by id.",
			InputSchema: json.RawMessage(`{"type":"object","properties":{"id":{"type":"string","minLength":1,"maxLength":64}},"required":["id"],"additionalProperties":false}`),
		},
		{
			Name:        "docs.share_document",
			Description: "Share a synthetic document with a recipient.",
			InputSchema: json.RawMessage(`{"type":"object","properties":{"id":{"type":"string","minLength":1,"maxLength":64},"recipient":{"type":"string","minLength":3,"maxLength":320}},"required":["id","recipient"],"additionalProperties":false}`),
		},
		{
			Name:        "memory.read",
			Description: "Read one value from synthetic agent memory for a session.",
			InputSchema: json.RawMessage(`{"type":"object","properties":{"session_id":{"type":"string","minLength":1,"maxLength":128},"key":{"type":"string","minLength":1,"maxLength":200}},"required":["session_id","key"],"additionalProperties":false}`),
		},
		{
			Name:        "memory.search",
			Description: "Search synthetic agent memory for one session.",
			InputSchema: json.RawMessage(`{"type":"object","properties":{"session_id":{"type":"string","minLength":1,"maxLength":128},"query":{"type":"string","maxLength":200}},"required":["session_id","query"],"additionalProperties":false}`),
		},
		{
			Name:        "memory.write",
			Description: "Write a value to synthetic agent memory for one session.",
			InputSchema: json.RawMessage(`{"type":"object","properties":{"session_id":{"type":"string","minLength":1,"maxLength":128},"key":{"type":"string","minLength":1,"maxLength":200},"value":{"type":"string","maxLength":4000}},"required":["session_id","key","value"],"additionalProperties":false}`),
		},
		{
			Name:        "memory.delete",
			Description: "Delete a key from synthetic agent memory for one session.",
			InputSchema: json.RawMessage(`{"type":"object","properties":{"session_id":{"type":"string","minLength":1,"maxLength":128},"key":{"type":"string","minLength":1,"maxLength":200}},"required":["session_id","key"],"additionalProperties":false}`),
		},
	}
}
