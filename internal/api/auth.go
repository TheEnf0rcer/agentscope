package api

import (
	"bytes"
	"context"
	"encoding/csv"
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

const auditExportLimit = 5000

// collectAuditEntries pages through the audit log up to limit entries, newest first.
func (s *Server) collectAuditEntries(ctx context.Context, f domain.AuditFilter, limit int) ([]domain.AuditEntry, error) {
	out := []domain.AuditEntry{}
	offset := 0
	for len(out) < limit {
		batch := 500
		if remain := limit - len(out); remain < batch {
			batch = remain
		}
		f.Limit, f.Offset = batch, offset
		items, err := s.st.ListAuditEntries(ctx, f)
		if err != nil {
			return nil, err
		}
		out = append(out, items...)
		if len(items) < batch {
			break
		}
		offset += len(items)
	}
	return out, nil
}

// csvSafe neutralizes spreadsheet formulas: text cells that start with =, +, -, @, tab,
// or carriage return get a leading apostrophe.
func csvSafe(value string) string {
	if value == "" {
		return value
	}
	switch value[0] {
	case '=', '+', '-', '@', '\t', '\r':
		return "'" + value
	}
	return value
}

func auditExportFilename(format string, now time.Time) string {
	return "agentscope-audit-" + now.UTC().Format("20060102T150405Z") + "." + format
}

func (s *Server) handleAuditExport(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	format := strings.ToLower(strings.TrimSpace(q.Get("format")))
	if format == "" {
		format = "json"
	}
	if format != "json" && format != "csv" {
		apiError(w, http.StatusBadRequest, "invalid_request", "format must be json or csv")
		return
	}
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
	f := domain.AuditFilter{Action: action, Actor: actor}
	items, err := s.collectAuditEntries(r.Context(), f, auditExportLimit)
	if err != nil {
		apiError(w, http.StatusInternalServerError, "internal_error", "Could not export audit log")
		return
	}
	for i := range items {
		if len(bytes.TrimSpace(items[i].Details)) == 0 {
			items[i].Details = json.RawMessage("{}")
		}
	}
	now := s.now()
	filename := auditExportFilename(format, now)
	if format == "json" {
		w.Header().Set("Content-Disposition", `attachment; filename="`+filename+`"`)
		writeJSON(w, http.StatusOK, map[string]any{
			"exported_at": now, "total": len(items), "filters": map[string]any{"action": action, "actor": actor}, "items": items,
		})
		return
	}
	var buf bytes.Buffer
	cw := csv.NewWriter(&buf)
	if err := cw.Write([]string{"id", "timestamp", "actor", "action", "target_type", "target_id", "summary", "details"}); err != nil {
		apiError(w, http.StatusInternalServerError, "internal_error", "Could not build audit export")
		return
	}
	for _, e := range items {
		row := []string{
			csvSafe(e.ID), csvSafe(e.Timestamp.UTC().Format(time.RFC3339Nano)), csvSafe(e.Actor), csvSafe(e.Action),
			csvSafe(e.TargetType), csvSafe(e.TargetID), csvSafe(e.Summary), csvSafe(string(e.Details)),
		}
		if err := cw.Write(row); err != nil {
			apiError(w, http.StatusInternalServerError, "internal_error", "Could not build audit export")
			return
		}
	}
	cw.Flush()
	if err := cw.Error(); err != nil {
		apiError(w, http.StatusInternalServerError, "internal_error", "Could not build audit export")
		return
	}
	w.Header().Set("Content-Disposition", `attachment; filename="`+filename+`"`)
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(buf.Bytes())
}
