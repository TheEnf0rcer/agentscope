package proxy

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/TheEnf0rcer/agentscope/internal/config"
	"github.com/TheEnf0rcer/agentscope/internal/engine"
	"github.com/TheEnf0rcer/agentscope/internal/policy"
)

func writeAPIError(w http.ResponseWriter, status int, code, message string) {
	b, _ := json.Marshal(map[string]any{"error": map[string]any{"code": code, "message": message}})
	writeJSON(w, status, b)
}

// InvokeHTTPTool implements POST /api/v1/http-tools/{tool_name}/invoke. The upstream
// URL, method, and destination are fixed by configuration; agents never supply a URL.
func (m *Manager) InvokeHTTPTool(w http.ResponseWriter, r *http.Request, toolName string) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeAPIError(w, http.StatusMethodNotAllowed, "method_not_allowed", "Use POST")
		return
	}
	if !OriginAllowed(r, m.cfg) {
		writeAPIError(w, http.StatusForbidden, "forbidden_origin", "Origin is not allowed")
		return
	}
	ident, ok := m.authenticateAgent(w, r, true)
	if !ok {
		return
	}
	setAgentScopeHeaders(w, ident.SessionID, "")

	tool, ok := m.cfg.HTTPToolByName(toolName)
	if !ok {
		writeAPIError(w, http.StatusNotFound, "not_found", "Unknown HTTP tool")
		return
	}
	body, tooLarge, err := readLimited(r.Body, maxMCPRequestBody)
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", "Could not read request body")
		return
	}
	if tooLarge {
		writeAPIError(w, http.StatusRequestEntityTooLarge, "request_too_large", "Request body is too large")
		return
	}
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		writeAPIError(w, http.StatusBadRequest, "invalid_arguments", "Request body must be a JSON object")
		return
	}
	var argsObj map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &argsObj); err != nil || argsObj == nil {
		writeAPIError(w, http.StatusBadRequest, "invalid_arguments", "Request body must be a JSON object")
		return
	}
	// Validate against the owner-configured schema before any policy/approval work.
	schemaRaw, err := json.Marshal(tool.InputSchema)
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "internal_error", "Tool schema is invalid")
		return
	}
	schema, err := policy.CompileSchemaRaw(schemaRaw, tool.Name)
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "internal_error", "Tool schema is invalid")
		return
	}
	var validationValue any
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	if err := dec.Decode(&validationValue); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid_arguments", "Request body must be valid JSON")
		return
	}
	if err := schema.Validate(validationValue); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid_arguments", "Arguments do not match the tool input schema")
		return
	}
	targetURL, requestBody, err := buildGatewayRequest(tool, m.labURL, argsObj)
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid_arguments", err.Error())
		return
	}

	start := time.Now()
	state, err := m.eng.BeginInvocation(r.Context(), engine.InvocationInput{
		Transport: "http_api", ServerID: "http-api", ServerName: "HTTP API", Method: tool.Method, ToolName: tool.Name,
		Role: ident.Role, AgentID: ident.AgentID, AgentName: ident.AgentName, SessionID: ident.SessionID, TraceID: ident.TraceID,
		ParentSpanID: ident.ParentSpanID, IsToolCall: true, Arguments: trimmed,
		RequestForCapture: trimmed, RequestHeaders: r.Header, Untrusted: ident.Untrusted,
		IdentityTrusted: ident.Trusted, AuthMethod: ident.AuthMethod,
	})
	if err != nil {
		if r.Context().Err() != nil {
			return
		}
		m.log.Error("http gateway invocation failed", "tool", tool.Name, "error_class", fmtErrClass(err))
		writeAPIError(w, http.StatusInternalServerError, "internal_error", "Internal error")
		return
	}
	setAgentScopeHeaders(w, ident.SessionID, state.Traffic.ID)
	if !state.Allowed {
		status := state.BlockedHTTPStatus
		if status == 0 {
			status = http.StatusForbidden
		}
		if len(state.BlockedResponse) == 0 {
			writeAPIError(w, status, state.BlockedErrorCode, state.BlockedErrorMessage)
			return
		}
		writeJSON(w, status, state.BlockedResponse)
		return
	}

	timeout := tool.Timeout.Std()
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	ctx, cancel := context.WithTimeout(r.Context(), timeout)
	defer cancel()
	var bodyReader io.Reader
	if len(requestBody) > 0 {
		bodyReader = bytes.NewReader(requestBody)
	}
	upReq, err := http.NewRequestWithContext(ctx, tool.Method, targetURL, bodyReader)
	if err != nil {
		m.finishGatewayError(w, r, state, "request_build_failed")
		return
	}
	if len(requestBody) > 0 {
		upReq.Header.Set("Content-Type", "application/json")
	}
	upReq.Header.Set("Accept", "application/json")
	resp, err := m.client.Do(upReq)
	if err != nil {
		if r.Context().Err() != nil {
			m.finishCancelled(state, start)
			return
		}
		m.finishGatewayError(w, r, state, "upstream_unavailable")
		return
	}
	defer resp.Body.Close()
	maxCap := m.maxCaptureBytes()
	reader := bufio.NewReaderSize(resp.Body, 32*1024)
	upCT := resp.Header.Get("Content-Type")
	if upCT == "" && sniffJSON(reader) {
		upCT = "application/json"
	}
	if upCT != "" {
		w.Header().Set("Content-Type", upCT)
	}
	if cc := resp.Header.Get("Cache-Control"); cc != "" {
		w.Header().Set("Cache-Control", cc)
	}
	w.WriteHeader(resp.StatusCode)
	respBody, truncated, readErr, writeErr := streamCapture(w, reader, maxCap, nil, nil)
	respStatus := "ok"
	errText := ""
	switch {
	case writeErr != nil || (readErr != nil && r.Context().Err() != nil):
		respStatus, errText = "cancelled", "client disconnected"
	case readErr != nil:
		respStatus, errText = "upstream_error", "upstream stream interrupted"
	case resp.StatusCode >= 500:
		respStatus = "upstream_error"
		errText = fmt.Sprintf("upstream returned HTTP %d", resp.StatusCode)
	}
	capJSON, _ := captureBody(respBody, maxCap, false)
	_ = m.eng.FinishInvocation(r.Context(), state, engine.ExecOutcome{
		ResponseJSON: capJSON, ResponseHeaders: resp.Header, HTTPStatus: resp.StatusCode, UpstreamStatus: resp.StatusCode,
		ResponseStatus: respStatus, Error: errText, Forwarded: true, CaptureTruncated: truncated,
		DurationMS: time.Since(start).Milliseconds(),
	})
}

func (m *Manager) finishGatewayError(w http.ResponseWriter, r *http.Request, state *engine.InvocationState, reason string) {
	body, _ := json.Marshal(map[string]any{"error": map[string]any{
		"code": "upstream_unavailable", "message": "Upstream request failed", "traffic_id": state.Traffic.ID,
	}})
	_ = m.eng.FinishInvocation(r.Context(), state, engine.ExecOutcome{
		ResponseJSON: body, ResponseHeaders: map[string][]string{"Content-Type": {"application/json"}},
		HTTPStatus: http.StatusBadGateway, ResponseStatus: "upstream_error", Error: "upstream unavailable: " + reason,
		Forwarded: false,
	})
	writeJSON(w, http.StatusBadGateway, body)
}

// buildGatewayRequest applies path placeholders, then query parameters (GET/DELETE) or
// a JSON body (other methods) from the remaining arguments.
func buildGatewayRequest(tool config.HTTPToolConfig, labURL string, args map[string]json.RawMessage) (string, []byte, error) {
	expanded := config.Expand(tool.URL, labURL)
	u, err := url.Parse(expanded)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return "", nil, fmt.Errorf("tool destination is not configured correctly")
	}
	remaining := make(map[string]json.RawMessage, len(args))
	for k, v := range args {
		remaining[k] = v
	}
	// Replace {name} placeholders in path segments. Every placeholder must be present
	// and scalar. Substitution happens on the decoded path with temporary tokens so
	// that argument values are escaped exactly once and cannot inject extra segments.
	type pathSub struct{ token, escaped string }
	var subs []pathSub
	decodedPath := u.Path
	for strings.Contains(decodedPath, "{") {
		start := strings.Index(decodedPath, "{")
		end := strings.Index(decodedPath[start:], "}")
		if end < 0 {
			return "", nil, fmt.Errorf("tool URL path has an invalid placeholder")
		}
		end += start
		name := decodedPath[start+1 : end]
		raw, ok := remaining[name]
		if !ok || name == "" {
			return "", nil, fmt.Errorf("missing required path argument %q", name)
		}
		val, err := scalarString(raw)
		if err != nil {
			return "", nil, fmt.Errorf("path argument %q must be a scalar value", name)
		}
		delete(remaining, name)
		token := fmt.Sprintf("agentscopepatharg%dplaceholder", len(subs))
		subs = append(subs, pathSub{token: token, escaped: url.PathEscape(val)})
		decodedPath = decodedPath[:start] + token + decodedPath[end+1:]
	}
	if len(subs) > 0 {
		escapedPath := (&url.URL{Path: decodedPath}).EscapedPath()
		for _, sub := range subs {
			escapedPath = strings.ReplaceAll(escapedPath, sub.token, sub.escaped)
		}
		decoded, err := url.PathUnescape(escapedPath)
		if err != nil {
			return "", nil, fmt.Errorf("could not encode path arguments")
		}
		u.Path = decoded
		u.RawPath = escapedPath
	}
	method := strings.ToUpper(tool.Method)
	if method == http.MethodGet || method == http.MethodDelete {
		q := u.Query()
		for k, raw := range remaining {
			val, err := scalarString(raw)
			if err != nil {
				return "", nil, fmt.Errorf("query argument %q must be a scalar value", k)
			}
			q.Set(k, val)
		}
		u.RawQuery = q.Encode()
		return u.String(), nil, nil
	}
	bodyMap := make(map[string]any, len(remaining))
	for k, raw := range remaining {
		var v any
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.UseNumber()
		if err := dec.Decode(&v); err != nil {
			return "", nil, fmt.Errorf("argument %q is not valid JSON", k)
		}
		bodyMap[k] = v
	}
	body, err := json.Marshal(bodyMap)
	if err != nil {
		return "", nil, fmt.Errorf("could not encode request body")
	}
	return u.String(), body, nil
}

func scalarString(raw json.RawMessage) (string, error) {
	t := bytes.TrimSpace(raw)
	if len(t) == 0 {
		return "", fmt.Errorf("empty value")
	}
	switch t[0] {
	case '"':
		var s string
		if err := json.Unmarshal(t, &s); err != nil {
			return "", err
		}
		return s, nil
	case '{', '[':
		return "", fmt.Errorf("not a scalar")
	case 'n':
		if string(t) == "null" {
			return "", fmt.Errorf("null is not a scalar argument")
		}
		return "", fmt.Errorf("not a scalar")
	case 't', 'f':
		if string(t) == "true" || string(t) == "false" {
			return string(t), nil
		}
		return "", fmt.Errorf("invalid value")
	default:
		var n json.Number
		dec := json.NewDecoder(bytes.NewReader(t))
		dec.UseNumber()
		if err := dec.Decode(&n); err != nil {
			return "", err
		}
		return n.String(), nil
	}
}
