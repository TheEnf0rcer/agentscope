package proxy

import (
	"bytes"
	"encoding/json"
	"errors"
	"mime"
	"net/http"
	"strings"
	"time"

	"github.com/TheEnf0rcer/agentscope/internal/domain"
	"github.com/TheEnf0rcer/agentscope/internal/engine"
	"github.com/TheEnf0rcer/agentscope/internal/store"
)

// ServeMCP handles /mcp/{server_id} for POST, GET, and DELETE.
func (m *Manager) ServeMCP(w http.ResponseWriter, r *http.Request, serverID string) {
	srv, ok := m.cfg.ServerByID(serverID)
	if !ok {
		writeJSON(w, http.StatusNotFound, []byte(`{"error":{"code":"not_found","message":"Unknown MCP server"}}`))
		return
	}
	if !OriginAllowed(r, m.cfg) {
		writeJSON(w, http.StatusForbidden, []byte(`{"error":{"code":"forbidden_origin","message":"Origin is not allowed"}}`))
		return
	}
	ident, ok := m.authenticateAgent(w, r, r.Method == http.MethodPost)
	if !ok {
		return
	}
	setAgentScopeHeaders(w, ident.SessionID, "")

	switch r.Method {
	case http.MethodGet, http.MethodDelete:
		if srv.Transport == "stdio" {
			w.Header().Set("Allow", http.MethodPost)
			writeRPCError(w, http.StatusMethodNotAllowed, nil, CodeInvalidRequest, "Method not allowed for stdio upstream", nil)
			return
		}
		if srv.Transport != "streamable_http" {
			w.Header().Set("Allow", http.MethodPost)
			writeRPCError(w, http.StatusMethodNotAllowed, nil, CodeInvalidRequest, "Method not allowed for this upstream", nil)
			return
		}
		start := time.Now()
		preview, _ := json.Marshal(map[string]string{"method": r.Method, "path": "/mcp/" + serverID})
		state, err := m.eng.BeginInvocation(r.Context(), engine.InvocationInput{
			Transport: srv.Transport, ServerID: srv.ID, ServerName: srv.Name, Method: r.Method,
			Role: ident.Role, AgentID: ident.AgentID, AgentName: ident.AgentName, SessionID: ident.SessionID, TraceID: ident.TraceID,
			ParentSpanID: ident.ParentSpanID, ProtocolVersion: strings.TrimSpace(r.Header.Get("MCP-Protocol-Version")),
			IsToolCall: false, RequestForCapture: preview, RequestHeaders: r.Header,
			IdentityTrusted: ident.Trusted, AuthMethod: ident.AuthMethod,
		})
		if err != nil {
			m.log.Error("legacy proxy request failed", "server_id", serverID, "method", r.Method, "error_class", fmtErrClass(err))
			writeRPCError(w, http.StatusInternalServerError, nil, CodeInternalError, "Internal error", nil)
			return
		}
		setAgentScopeHeaders(w, ident.SessionID, state.Traffic.ID)
		m.forwardLegacyGET(w, r, srv, ident, state, start)
		return
	case http.MethodPost:
		// handled below
	default:
		w.Header().Set("Allow", "POST, GET, DELETE")
		writeRPCError(w, http.StatusMethodNotAllowed, nil, CodeInvalidRequest, "Method not allowed", nil)
		return
	}

	if ct := strings.TrimSpace(r.Header.Get("Content-Type")); ct != "" {
		mt, _, err := mime.ParseMediaType(ct)
		if err != nil || !strings.EqualFold(mt, "application/json") {
			writeRPCError(w, http.StatusUnsupportedMediaType, nil, CodeInvalidRequest, "Content-Type must be application/json", nil)
			return
		}
	}
	if r.ContentLength > maxMCPRequestBody {
		writeRPCError(w, http.StatusRequestEntityTooLarge, nil, CodeInvalidRequest, "Request body too large", nil)
		return
	}
	body, tooLarge, err := readLimited(r.Body, maxMCPRequestBody)
	if err != nil {
		writeRPCError(w, http.StatusBadRequest, nil, CodeParseError, "Parse error: could not read body", nil)
		return
	}
	if tooLarge {
		writeRPCError(w, http.StatusRequestEntityTooLarge, nil, CodeInvalidRequest, "Request body too large", nil)
		return
	}
	req, rpcErr := ParseRequest(body)
	if rpcErr != nil {
		writeRPCError(w, rpcErr.HTTPStatus, rpcErr.IDRaw, rpcErr.Code, rpcErr.Message, nil)
		return
	}
	if srv.Transport == "stdio" && bytes.ContainsAny(body, "\r\n") {
		writeRPCError(w, http.StatusBadRequest, req.IDRaw, CodeInvalidRequest, "Invalid Request: embedded newlines are not allowed for stdio-forwarded messages", nil)
		return
	}
	var tool *domain.Tool
	if req.Method == "tools/call" {
		if t, err := m.st.GetTool(r.Context(), serverID, req.ToolName); err == nil {
			tool = t
		} else if !errors.Is(err, store.ErrNotFound) {
			m.log.Debug("tool lookup for header validation failed", "server_id", serverID, "error_class", fmtErrClass(err))
		}
	}
	if herr := ValidateRequestHeaders(r, req, tool); herr != nil {
		writeRPCError(w, herr.HTTPStatus, req.IDRaw, herr.Code, herr.Message, nil)
		return
	}

	isToolCall := req.Method == "tools/call"
	var idRaw json.RawMessage
	if req.HasID {
		idRaw = req.IDRaw
	}
	start := time.Now()
	state, err := m.eng.BeginInvocation(r.Context(), engine.InvocationInput{
		Transport: srv.Transport, ServerID: srv.ID, ServerName: srv.Name, Method: req.Method, ToolName: req.ToolName,
		Role: ident.Role, AgentID: ident.AgentID, AgentName: ident.AgentName, SessionID: ident.SessionID, TraceID: ident.TraceID,
		ParentSpanID: ident.ParentSpanID, JSONRPCID: req.IDString, JSONRPCIDRaw: idRaw,
		ProtocolVersion: protocolVersionFor(r, req), IsToolCall: isToolCall, Arguments: req.Arguments,
		RequestForCapture: req.Raw, RequestHeaders: r.Header, Untrusted: ident.Untrusted || req.Untrusted,
		IdentityTrusted: ident.Trusted, AuthMethod: ident.AuthMethod,
	})
	if err != nil {
		if r.Context().Err() != nil {
			return
		}
		m.log.Error("proxy invocation failed", "server_id", serverID, "method", req.Method, "error_class", fmtErrClass(err))
		writeRPCError(w, http.StatusInternalServerError, req.IDRaw, CodeInternalError, "Internal error", nil)
		return
	}
	setAgentScopeHeaders(w, ident.SessionID, state.Traffic.ID)

	if !state.Allowed {
		if !req.HasID {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		if len(state.BlockedResponse) == 0 {
			writeRPCError(w, http.StatusOK, req.IDRaw, CodePolicyDenied, "Policy denied", nil)
			return
		}
		writeJSON(w, http.StatusOK, state.BlockedResponse)
		return
	}
	switch srv.Transport {
	case "stdio":
		m.forwardStdio(w, r, srv, req, ident, state, start)
	case "streamable_http":
		m.forwardHTTP(w, r, srv, req, ident, state, start)
	default:
		m.writeUpstreamUnavailable(w, req, state, false, "unsupported_transport")
	}
}
