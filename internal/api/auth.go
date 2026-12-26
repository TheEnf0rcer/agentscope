package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/TheEnf0rcer/agentscope/internal/auth"
	"github.com/TheEnf0rcer/agentscope/internal/domain"
	"github.com/TheEnf0rcer/agentscope/internal/ids"
)

type actorCtxKey struct{}

// actor returns the authenticated operator for this request. Agent-facing routes and
// disabled-auth mode fall back to "operator" or the optional X-AgentScope-Operator header.
func (s *Server) actor(r *http.Request) string {
	if v, ok := r.Context().Value(actorCtxKey{}).(string); ok && v != "" {
		return v
	}
	return auth.OperatorName(r.Header.Get("X-AgentScope-Operator"))
}

// requiresOperatorAuth reports whether path belongs to the operator dashboard API.
// Health, auth endpoints, agent-facing routes, and static UI files stay public.
func requiresOperatorAuth(path string) bool {
	if !strings.HasPrefix(path, "/api/") {
		return false
	}
	if strings.HasPrefix(path, "/api/v1/http-tools/") {
		return false
	}
	switch path {
	case "/api/v1/health", "/api/v1/auth/login", "/api/v1/auth/logout", "/api/v1/auth/status":
		return false
	}
	return true
}

// authenticate resolves the operator identity from the signed session cookie or a
// bearer token. When auth is disabled every request is treated as a local operator.
func (s *Server) authenticate(r *http.Request) (string, bool) {
	if !s.operatorAuth.Enabled() {
		return auth.OperatorName(r.Header.Get("X-AgentScope-Operator")), true
	}
	if c, err := r.Cookie(auth.CookieName); err == nil {
		if operator, _, ok := s.operatorAuth.ParseSession(c.Value, s.now()); ok {
			return operator, true
		}
	}
	header := strings.TrimSpace(r.Header.Get("Authorization"))
	if len(header) > 7 && strings.EqualFold(header[:7], "Bearer ") {
		if s.operatorAuth.VerifyToken(header[7:]) {
			return auth.OperatorName(r.Header.Get("X-AgentScope-Operator")), true
		}
	}
	return "", false
}

// authGate protects operator API routes with local operator sign-in.
func (s *Server) authGate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		actor, ok := s.authenticate(r)
		if !ok && requiresOperatorAuth(r.URL.Path) {
			w.Header().Set("WWW-Authenticate", `Bearer realm="agentscope"`)
			apiError(w, http.StatusUnauthorized, "unauthorized", "Operator sign-in is required")
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), actorCtxKey{}, actor)))
	})
}

func remoteHost(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return ""
	}
	return host
}

// ---------- auth handlers ----------

func (s *Server) handleAuthStatus(w http.ResponseWriter, r *http.Request) {
	if !s.operatorAuth.Enabled() {
		writeJSON(w, http.StatusOK, map[string]any{"auth_required": false, "authenticated": true, "operator": "operator"})
		return
	}
	operator, ok := s.authenticate(r)
	if !ok {
		writeJSON(w, http.StatusOK, map[string]any{"auth_required": true, "authenticated": false, "operator": ""})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"auth_required": true, "authenticated": true, "operator": operator})
}

func (s *Server) handleAuthLogin(w http.ResponseWriter, r *http.Request) {
	if !s.operatorAuth.Enabled() {
		apiError(w, http.StatusBadRequest, "auth_disabled", "Operator sign-in is disabled")
		return
	}
	body, ok := readBody(w, r, 4<<10)
	if !ok {
		return
	}
	var req struct {
		Token    string `json:"token"`
		Operator string `json:"operator"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		apiError(w, http.StatusBadRequest, "invalid_request", "Request body must be valid JSON")
		return
	}
	if strings.TrimSpace(req.Token) == "" {
		apiError(w, http.StatusBadRequest, "invalid_request", "token is required")
		return
	}
	if !s.operatorAuth.VerifyToken(req.Token) {
		s.log.Warn("operator sign-in failed", "remote", remoteHost(r))
		apiError(w, http.StatusUnauthorized, "invalid_token", "Operator token is not valid")
		return
	}
	operator := auth.OperatorName(req.Operator)
	value, expires := s.operatorAuth.NewSession(operator, s.now())
	http.SetCookie(w, &http.Cookie{
		Name: auth.CookieName, Value: value, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode,
		Expires: expires, MaxAge: int(s.operatorAuth.TTL().Seconds()), Secure: r.TLS != nil,
	})
	s.recordAudit(r.Context(), operator, domain.AuditLogin, "operator", operator, "Operator signed in", map[string]any{
		"operator": operator, "session_expires_at": expires,
	})
	writeJSON(w, http.StatusOK, map[string]any{"authenticated": true, "operator": operator, "expires_at": expires})
}

func (s *Server) handleAuthLogout(w http.ResponseWriter, r *http.Request) {
	actor, ok := s.authenticate(r)
	http.SetCookie(w, &http.Cookie{
		Name: auth.CookieName, Value: "", Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode,
		Expires: time.Unix(0, 0).UTC(), MaxAge: -1, Secure: r.TLS != nil,
	})
	if ok && s.operatorAuth.Enabled() {
		s.recordAudit(r.Context(), actor, domain.AuditLogout, "operator", actor, "Operator signed out", map[string]any{"operator": actor})
	}
	writeJSON(w, http.StatusOK, map[string]any{"authenticated": false})
}

// ---------- audit log ----------

var validAuditActions = map[string]bool{
	domain.AuditLogin: true, domain.AuditLogout: true,
	domain.AuditApprovalApproved: true, domain.AuditApprovalRejected: true,
	domain.AuditPolicyReloaded: true, domain.AuditPolicyReloadFailed: true,
}

func clipText(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max] + "..."
}

// recordAudit stores one audit record and broadcasts a lightweight invalidation event.
// A storage failure is logged and never changes the response of the primary action.
func (s *Server) recordAudit(ctx context.Context, actor, action, targetType, targetID, summary string, details map[string]any) {
	raw := json.RawMessage("{}")
	if details != nil {
		if b, err := json.Marshal(details); err == nil {
			raw = b
		}
	}
	entry := &domain.AuditEntry{
		ID: ids.New("aud"), Timestamp: s.now(), Actor: auth.OperatorName(actor), Action: action,
		TargetType: targetType, TargetID: targetID, Summary: clipText(summary, 300), Details: raw,
	}
	if err := s.st.CreateAuditEntry(ctx, entry); err != nil {
		s.log.Error("audit write failed", "action", action, "error_class", fmt.Sprintf("%T", err))
		return
	}
	s.hub.Publish("audit.created", map[string]any{
		"id": entry.ID, "action": entry.Action, "actor": entry.Actor, "target_id": entry.TargetID, "timestamp": entry.Timestamp,
	})
}

func (s *Server) handleAuditList(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	action := strings.TrimSpace(q.Get("action"))
	actor := strings.TrimSpace(q.Get("actor"))
	if action != "" && !validAuditActions[action] {
		apiError(w, http.StatusBadRequest, "invalid_request", "unknown action filter")
		return
	}
	if len(actor) > 80 {
		apiError(w, http.StatusBadRequest, "invalid_request", "actor filter is too long")
		return
	}
	limit, err := parseLimit(r, 100, 500)
	if err != nil {
		apiError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	offset, err := parseOffset(r)
	if err != nil {
		apiError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	f := domain.AuditFilter{Action: action, Actor: actor, Limit: limit, Offset: offset}
	total, err := s.st.CountAuditEntries(r.Context(), f)
	if err != nil {
		apiError(w, http.StatusInternalServerError, "internal_error", "Could not load audit log")
		return
	}
	items, err := s.st.ListAuditEntries(r.Context(), f)
	if err != nil {
		apiError(w, http.StatusInternalServerError, "internal_error", "Could not load audit log")
		return
	}
	if items == nil {
		items = []domain.AuditEntry{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "total": total, "limit": limit, "offset": offset})
}
