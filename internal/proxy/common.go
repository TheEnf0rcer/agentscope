package proxy

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/TheEnf0rcer/agentscope/internal/engine"
)

func bgCtx() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), 10*time.Second)
}

const maxMCPRequestBody = 4 << 20

// captureBody converts an upstream body into safe JSON for storage: JSON stays JSON,
// anything else is stored as a JSON string. Overlong bodies are cut at max bytes.
func captureBody(raw []byte, max int, isSSE bool) (json.RawMessage, bool) {
	if max <= 0 {
		max = 256 << 10
	}
	truncated := false
	if len(raw) > max {
		raw = raw[:max]
		truncated = true
	}
	if isSSE || !json.Valid(raw) {
		b, _ := json.Marshal(string(raw))
		return b, truncated
	}
	cp := append([]byte(nil), raw...)
	return cp, truncated
}

// sseDataEvent formats one JSON-RPC message as a Streamable HTTP SSE event.
func sseDataEvent(raw []byte) []byte {
	line := compactJSON(raw)
	var b bytes.Buffer
	b.WriteString("event: message\ndata: ")
	b.WriteString(line)
	b.WriteString("\n\n")
	return b.Bytes()
}

func countSSEData(chunk []byte) int {
	return strings.Count(string(chunk), "data:")
}

func parseRPCResponse(raw []byte) (hasError bool, result json.RawMessage, obj map[string]json.RawMessage, ok bool) {
	obj = map[string]json.RawMessage{}
	if err := json.Unmarshal(bytes.TrimSpace(raw), &obj); err != nil {
		return false, nil, nil, false
	}
	if errRaw, has := obj["error"]; has {
		t := bytes.TrimSpace(errRaw)
		if len(t) > 0 && string(t) != "null" {
			hasError = true
		}
	}
	return hasError, obj["result"], obj, true
}

// parseSSEResponse extracts the last JSON-RPC message from an SSE body.
func parseSSEResponse(raw []byte) []byte {
	var last []byte
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimRight(line, "\r")
		if strings.HasPrefix(line, "data:") {
			d := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
			if d != "" && json.Valid([]byte(d)) {
				last = []byte(d)
			}
		}
	}
	return last
}

func readLimited(r io.Reader, max int64) ([]byte, bool, error) {
	if max <= 0 {
		max = 256 << 10
	}
	b, err := io.ReadAll(io.LimitReader(r, max+1))
	if err != nil {
		return b, false, err
	}
	if int64(len(b)) > max {
		return b[:max], true, nil
	}
	return b, false, nil
}

// captureBuffer keeps at most max bytes of streamed data for storage and records
// whether more data arrived than fit.
type captureBuffer struct {
	buf       bytes.Buffer
	max       int
	truncated bool
}

func newCaptureBuffer(max int) *captureBuffer {
	if max <= 0 {
		max = 256 << 10
	}
	return &captureBuffer{max: max}
}

func (c *captureBuffer) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if remain := c.max - c.buf.Len(); remain > 0 {
		if len(p) > remain {
			c.buf.Write(p[:remain])
			c.truncated = true
		} else {
			c.buf.Write(p)
		}
	} else {
		c.truncated = true
	}
	return len(p), nil
}

// streamCapture copies src to dst in chunks so the client always receives the full
// upstream body, while keeping at most max bytes in the capture buffer. flush and
// onChunk are optional hooks for streamed responses. A dst write failure is returned
// in writeErr (for example when the client disconnects); readErr reports an upstream
// read failure.
func streamCapture(dst io.Writer, src io.Reader, max int, flush func(), onChunk func([]byte)) (captured []byte, truncated bool, readErr, writeErr error) {
	cb := newCaptureBuffer(max)
	buf := make([]byte, 32*1024)
	for {
		n, rerr := src.Read(buf)
		if n > 0 {
			chunk := buf[:n]
			if _, werr := dst.Write(chunk); werr != nil {
				return cb.buf.Bytes(), cb.truncated, nil, werr
			}
			_, _ = cb.Write(chunk)
			if flush != nil {
				flush()
			}
			if onChunk != nil {
				onChunk(chunk)
			}
		}
		if rerr != nil {
			if rerr == io.EOF {
				rerr = nil
			}
			return cb.buf.Bytes(), cb.truncated, rerr, nil
		}
	}
}

// sniffJSON reports whether the buffered start of r looks like a JSON object or
// array. It is used only when an upstream omits Content-Type.
func sniffJSON(r *bufio.Reader) bool {
	if _, err := r.Peek(1); err != nil {
		return false
	}
	n := r.Buffered()
	if n == 0 {
		return false
	}
	b, err := r.Peek(n)
	if err != nil && len(b) == 0 {
		return false
	}
	b = bytes.TrimLeft(b, " \t\r\n")
	return len(b) > 0 && (b[0] == '{' || b[0] == '[')
}

func setAgentScopeHeaders(w http.ResponseWriter, sessionID, trafficID string) {
	if sessionID != "" {
		w.Header().Set("X-AgentScope-Session", sessionID)
	}
	if trafficID != "" {
		w.Header().Set("X-AgentScope-Traffic-Id", trafficID)
	}
}

func writeJSON(w http.ResponseWriter, status int, body []byte) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

func writeRPCError(w http.ResponseWriter, status int, idRaw json.RawMessage, code int, msg string, data any) {
	writeJSON(w, status, ErrorResponse(idRaw, code, msg, data))
}

func (m *Manager) writeUpstreamUnavailable(w http.ResponseWriter, req *RPCRequest, state *engine.InvocationState, forwarded bool, reason string) {
	// reason is an error class only, never raw upstream text.
	body := ErrorResponse(req.IDRaw, CodeUpstreamDown, "Upstream unavailable", map[string]any{"reason": reason})
	status := http.StatusBadGateway
	httpStatus := status
	if state != nil {
		ctx, cancel := bgCtx()
		defer cancel()
		_ = m.eng.FinishInvocation(ctx, state, engine.ExecOutcome{
			ResponseJSON: body, HTTPStatus: httpStatus, ResponseStatus: "upstream_error",
			Error: "upstream unavailable: " + reason, Forwarded: forwarded,
		})
	}
	if !req.HasID && forwarded {
		// A notification was already written upstream; there is no response to send.
		w.WriteHeader(http.StatusAccepted)
		return
	}
	writeJSON(w, status, body)
}

func (m *Manager) afterSuccessfulResponse(serverID, method string, finalRaw, result json.RawMessage, params map[string]json.RawMessage) {
	ctx, cancel := bgCtx()
	defer cancel()
	switch method {
	case "tools/list", "resources/list", "prompts/list":
		if len(result) == 0 || m.inv == nil {
			return
		}
		if err := m.inv.ObserveResult(ctx, serverID, method, result, m.now()); err != nil {
			m.log.Debug("inventory update skipped", "server_id", serverID, "method", method, "error_class", "malformed_list_result")
			return
		}
		if m.hub != nil {
			m.hub.Publish("inventory.updated", map[string]any{"server_id": serverID, "method": method})
		}
	case "resources/read":
		if m.st == nil {
			return
		}
		uri := stringParam(params, "uri")
		if uri == "" {
			return
		}
		if err := m.st.RecordResourceRead(ctx, serverID, uri, uri, m.now()); err != nil {
			m.log.Debug("resource read observation failed", "server_id", serverID)
		}
	case "prompts/get":
		if m.st == nil {
			return
		}
		name := stringParam(params, "name")
		if name == "" {
			return
		}
		if err := m.st.RecordPromptGet(ctx, serverID, name, name, m.now()); err != nil {
			m.log.Debug("prompt get observation failed", "server_id", serverID)
		}
	}
}

func (m *Manager) responseStatus(hasError bool) string {
	if hasError {
		return "rpc_error"
	}
	return "ok"
}

func fmtErrClass(err error) string {
	if err == nil {
		return ""
	}
	return fmt.Sprintf("%T", err)
}
