// Package api serves the REST API, WebSocket stream, MCP proxy mount, HTTP tool
// gateway, and embedded web UI from one origin.
package api

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/TheEnf0rcer/agentscope/internal/approval"
	"github.com/TheEnf0rcer/agentscope/internal/auth"
	"github.com/TheEnf0rcer/agentscope/internal/classification"
	"github.com/TheEnf0rcer/agentscope/internal/config"
	"github.com/TheEnf0rcer/agentscope/internal/engine"
	"github.com/TheEnf0rcer/agentscope/internal/events"
	"github.com/TheEnf0rcer/agentscope/internal/ids"
	"github.com/TheEnf0rcer/agentscope/internal/inventory"
	"github.com/TheEnf0rcer/agentscope/internal/lab"
	"github.com/TheEnf0rcer/agentscope/internal/permission"
	"github.com/TheEnf0rcer/agentscope/internal/policy"
	"github.com/TheEnf0rcer/agentscope/internal/provenance"
	"github.com/TheEnf0rcer/agentscope/internal/proxy"
	"github.com/TheEnf0rcer/agentscope/internal/registry"
	"github.com/TheEnf0rcer/agentscope/internal/store"
	"github.com/TheEnf0rcer/agentscope/internal/webui"
)

// Deps are the collaborators used by the API server.
type Deps struct {
	Cfg        *config.Config
	Store      store.Store
	Hub        *events.Hub
	Engine     *engine.Engine
	Gate       *approval.Gate
	Inventory  *inventory.Service
	Proxy      *proxy.Manager
	Lab        *lab.Runner
	Registry   *registry.Service
	Permission *permission.Service
	Provenance *provenance.Service
	Logger     *slog.Logger
	Now        func() time.Time
}

// Server holds API dependencies and route handlers.
type Server struct {
	cfg          *config.Config
	st           store.Store
	hub          *events.Hub
	eng          *engine.Engine
	gate         *approval.Gate
	inv          *inventory.Service
	proxy        *proxy.Manager
	lab          *lab.Runner
	log          *slog.Logger
	nowFn        func() time.Time
	static       http.Handler
	operatorAuth *auth.Service
	reg          *registry.Service
	perm         *permission.Service
	prov         *provenance.Service
	loginLimiter *loginLimiter
}

// New creates an API server.
func New(d Deps) *Server {
	log := d.Logger
	if log == nil {
		log = slog.Default()
	}
	nowFn := d.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	sessionTTL := 12 * time.Hour
	var authEnabled bool
	var operatorToken string
	if d.Cfg != nil {
		if d.Cfg.Auth.SessionTTL.Std() > 0 {
			sessionTTL = d.Cfg.Auth.SessionTTL.Std()
		}
		authEnabled = d.Cfg.Auth.Enabled
		operatorToken = d.Cfg.Auth.Token
	}
	var pol *policy.Engine
	if d.Engine != nil {
		pol = d.Engine.Policy()
	}
	reg := d.Registry
	if reg == nil {
		reg = registry.NewService(d.Store, pol, d.Hub, log, nowFn)
	}
	perm := d.Permission
	if perm == nil {
		perm = permission.NewService(d.Store, pol, d.Hub, log, nowFn)
	}
	loginMax, loginWindow := 10, 5*time.Minute
	if d.Cfg != nil {
		if d.Cfg.Auth.LoginMaxAttempts > 0 {
			loginMax = d.Cfg.Auth.LoginMaxAttempts
		}
		if d.Cfg.Auth.LoginWindow.Std() > 0 {
			loginWindow = d.Cfg.Auth.LoginWindow.Std()
		}
	}
	prov := d.Provenance
	if prov == nil && d.Store != nil {
		ccfg := classification.Config{}
		opts := provenance.Options{Enabled: false, QueueSize: 1024, IncompleteAfter: 30 * time.Second, RetentionDays: 30}
		if d.Cfg != nil {
			ccfg = d.Cfg.Classification
			opts.Enabled = d.Cfg.Provenance.Enabled
			if d.Cfg.Provenance.QueueSize > 0 {
				opts.QueueSize = d.Cfg.Provenance.QueueSize
			}
			if d.Cfg.Provenance.IncompleteAfter.Std() > 0 {
				opts.IncompleteAfter = d.Cfg.Provenance.IncompleteAfter.Std()
			}
			opts.RetentionDays = d.Cfg.Provenance.RetentionDays
		}
		clf, cerr := classification.New(ccfg)
		if cerr != nil {
			clf, _ = classification.New(classification.LabConfig())
		}
		opts.RedactionFields = func() []string {
			if pol != nil {
				return pol.Redactor().SensitiveFields()
			}
			return nil
		}
		opts.ScrubText = func(s string) string {
			if pol != nil {
				return pol.Redactor().String(s)
			}
			return s
		}
		opts.Hub = d.Hub
		prov = provenance.New(d.Store, clf, opts)
	}
	return &Server{
		cfg: d.Cfg, st: d.Store, hub: d.Hub, eng: d.Engine, gate: d.Gate, inv: d.Inventory, proxy: d.Proxy,
		lab: d.Lab, log: log, nowFn: nowFn, static: webui.Handler(),
		operatorAuth: auth.NewService(operatorToken, sessionTTL, authEnabled, nowFn),
		reg:          reg, perm: perm, prov: prov, loginLimiter: newLoginLimiter(loginMax, loginWindow),
	}
}

func (s *Server) now() time.Time { return s.nowFn().UTC() }

// Handler returns the fully wired HTTP handler including middleware.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/health", only("GET", s.handleHealth))
	mux.HandleFunc("/api/v1/auth/status", only("GET", s.handleAuthStatus))
	mux.HandleFunc("/api/v1/auth/login", only("POST", s.handleAuthLogin))
	mux.HandleFunc("/api/v1/auth/logout", only("POST", s.handleAuthLogout))
	mux.HandleFunc("/api/v1/audit", only("GET", s.handleAuditList))
	mux.HandleFunc("/api/v1/audit/export", only("GET", s.handleAuditExport))
	mux.HandleFunc("/api/v1/agents", s.handleAgentsCollection)
	mux.HandleFunc("/api/v1/agents/", s.handleAgentSubroute)
	mux.HandleFunc("/api/v1/permission-matrix", only("GET", s.handlePermissionMatrix))
	mux.HandleFunc("/api/v1/permission-drift", only("GET", s.handlePermissionDrift))
	mux.HandleFunc("/api/v1/permission-snapshots/", only("GET", s.handlePermissionSnapshotRoute))
	mux.HandleFunc("/api/v1/dashboard", only("GET", s.handleDashboard))
	mux.HandleFunc("/api/v1/provenance/graph", only("GET", s.handleProvenanceGraph))
	mux.HandleFunc("/api/v1/provenance/nodes/", only("GET", s.handleProvenanceNode))
	mux.HandleFunc("/api/v1/provenance/analysis/", only("GET", s.handleProvenanceAnalysisGet))
	mux.HandleFunc("/api/v1/provenance/reanalyze/", only("POST", s.handleProvenanceReanalyze))
	mux.HandleFunc("/api/v1/traffic", only("GET", s.handleTrafficList))
	mux.HandleFunc("/api/v1/traffic/export", only("GET", s.handleTrafficExport))
	mux.HandleFunc("/api/v1/traffic/", only("GET", s.handleTrafficDetailRoute))
	mux.HandleFunc("/api/v1/inventory", only("GET", s.handleInventory))
	mux.HandleFunc("/api/v1/servers", only("GET", s.handleServers))
	mux.HandleFunc("/api/v1/traces", only("GET", s.handleTraceList))
	mux.HandleFunc("/api/v1/traces/compare", only("GET", s.handleTraceCompare))
	mux.HandleFunc("/api/v1/traces/", s.handleTraceSubroute)
	mux.HandleFunc("/api/v1/events", only("POST", s.handleEventsIngest))
	mux.HandleFunc("/api/v1/policy", only("GET", s.handlePolicyGet))
	mux.HandleFunc("/api/v1/policy/reload", only("POST", s.handlePolicyReload))
	mux.HandleFunc("/api/v1/policy/evaluate", only("POST", s.handlePolicyEvaluate))
	mux.HandleFunc("/api/v1/decisions", only("GET", s.handleDecisions))
	mux.HandleFunc("/api/v1/approvals", only("GET", s.handleApprovalsList))
	mux.HandleFunc("/api/v1/approvals/", only("POST", s.handleApprovalDecisionRoute))
	mux.HandleFunc("/api/v1/findings", only("GET", s.handleFindingsList))
	mux.HandleFunc("/api/v1/findings/export", only("GET", s.handleFindingsExport))
	mux.HandleFunc("/api/v1/findings/", s.handleFindingSubroute)
	mux.HandleFunc("/api/v1/lab", only("GET", s.handleLabGet))
	mux.HandleFunc("/api/v1/lab/run", only("POST", s.handleLabRun))
	mux.HandleFunc("/api/v1/http-tools/", s.handleHTTPToolRoute)
	mux.HandleFunc("/api/v1/ws", s.handleWS)
	mux.HandleFunc("/api/", func(w http.ResponseWriter, r *http.Request) {
		apiError(w, http.StatusNotFound, "not_found", "Unknown API endpoint")
	})
	mux.HandleFunc("/mcp/", s.handleMCPRoute)
	mux.Handle("/", s.static)
	return s.wrap(s.authGate(mux))
}

// only restricts a handler to one HTTP method.
func only(method string, h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != method {
			w.Header().Set("Allow", method)
			apiError(w, http.StatusMethodNotAllowed, "method_not_allowed", "Method not allowed")
			return
		}
		h(w, r)
	}
}

func (s *Server) handleMCPRoute(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/mcp/")
	serverID := strings.Trim(rest, "/")
	if serverID == "" || strings.Contains(serverID, "/") {
		apiError(w, http.StatusNotFound, "not_found", "Unknown MCP server")
		return
	}
	s.proxy.ServeMCP(w, r, serverID)
}

func (s *Server) handleHTTPToolRoute(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/api/v1/http-tools/")
	if !strings.HasSuffix(rest, "/invoke") {
		apiError(w, http.StatusNotFound, "not_found", "Unknown API endpoint")
		return
	}
	toolName := strings.TrimSuffix(rest, "/invoke")
	if toolName == "" || strings.Contains(toolName, "/") {
		apiError(w, http.StatusNotFound, "not_found", "Unknown HTTP tool")
		return
	}
	s.proxy.InvokeHTTPTool(w, r, toolName)
}

// ---------- middleware ----------

type statusWriter struct {
	http.ResponseWriter
	status int
	wrote  bool
}

func (w *statusWriter) WriteHeader(code int) {
	if !w.wrote {
		w.status = code
		w.wrote = true
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusWriter) Write(b []byte) (int, error) {
	if !w.wrote {
		w.wrote = true
		w.status = http.StatusOK
	}
	return w.ResponseWriter.Write(b)
}

func (w *statusWriter) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (w *statusWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	if h, ok := w.ResponseWriter.(http.Hijacker); ok {
		if !w.wrote {
			w.wrote = true
			w.status = http.StatusSwitchingProtocols
		}
		return h.Hijack()
	}
	return nil, nil, errors.New("hijacking is not supported")
}

func (w *statusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (s *Server) wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		reqID := strings.TrimSpace(r.Header.Get("X-Request-Id"))
		if !validRequestID(reqID) {
			reqID = ids.Hex(8)
		}
		sw := &statusWriter{ResponseWriter: w, status: http.StatusOK}
		sw.Header().Set("X-Request-Id", reqID)
		sw.Header().Set("X-Content-Type-Options", "nosniff")
		defer func() {
			if rec := recover(); rec != nil {
				s.log.Error("panic recovered", "request_id", reqID, "path", r.URL.Path, "panic_class", fmt.Sprintf("%T", rec))
				if !sw.wrote {
					apiError(sw, http.StatusInternalServerError, "internal_error", "Internal error")
				}
			}
			s.log.Info("http request", "request_id", reqID, "method", r.Method, "path", r.URL.Path, "status", sw.status, "duration_ms", time.Since(start).Milliseconds())
		}()
		if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" {
			if !originAllowed(s.cfg, r.Host, origin) {
				apiError(sw, http.StatusForbidden, "forbidden_origin", "Origin is not allowed")
				return
			}
			sw.Header().Set("Access-Control-Allow-Origin", origin)
			sw.Header().Add("Vary", "Origin")
			sw.Header().Set("Access-Control-Allow-Methods", "GET, POST, PATCH, DELETE, OPTIONS")
			if reqHeaders := strings.TrimSpace(r.Header.Get("Access-Control-Request-Headers")); reqHeaders != "" {
				sw.Header().Set("Access-Control-Allow-Headers", reqHeaders)
			} else {
				sw.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization, X-Request-Id, X-AgentScope-Operator, X-AgentScope-Session, X-AgentScope-Agent, X-AgentScope-Role, X-AgentScope-Trace-Id, X-AgentScope-Parent-Span-Id, X-AgentScope-Content-Trust, Mcp-Session-Id, MCP-Protocol-Version, Mcp-Method, Mcp-Name, Traceparent")
			}
			sw.Header().Set("Access-Control-Max-Age", "600")
			if r.Method == http.MethodOptions {
				sw.WriteHeader(http.StatusNoContent)
				return
			}
		}
		next.ServeHTTP(sw, r)
	})
}

func validRequestID(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_' || r == '.') {
			return false
		}
	}
	return true
}

func originAllowed(cfg *config.Config, host, origin string) bool {
	origin = strings.TrimRight(strings.TrimSpace(origin), "/")
	if origin == "" {
		return true
	}
	if u, err := parseOriginHost(origin); err == nil && host != "" && strings.EqualFold(u, host) {
		return true
	}
	if cfg != nil {
		for _, allowed := range cfg.Server.AllowedOrigins {
			if strings.EqualFold(strings.TrimRight(strings.TrimSpace(allowed), "/"), origin) {
				return true
			}
		}
	}
	return false
}

func parseOriginHost(origin string) (string, error) {
	idx := strings.Index(origin, "://")
	if idx < 0 {
		return "", errors.New("missing scheme")
	}
	rest := origin[idx+3:]
	if slash := strings.Index(rest, "/"); slash >= 0 {
		rest = rest[:slash]
	}
	if rest == "" {
		return "", errors.New("missing host")
	}
	return rest, nil
}

// ---------- response helpers ----------

func writeJSON(w http.ResponseWriter, status int, v any) {
	b, err := json.Marshal(v)
	if err != nil {
		b = []byte(`{"error":{"code":"internal_error","message":"Could not encode response"}}`)
		status = http.StatusInternalServerError
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write(b)
}

func apiError(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, map[string]any{"error": map[string]any{"code": code, "message": message}})
}

func readBody(w http.ResponseWriter, r *http.Request, max int64) ([]byte, bool) {
	if r.ContentLength > max {
		apiError(w, http.StatusRequestEntityTooLarge, "request_too_large", "Request body is too large")
		return nil, false
	}
	b, err := io.ReadAll(io.LimitReader(r.Body, max+1))
	if err != nil {
		apiError(w, http.StatusBadRequest, "invalid_request", "Could not read request body")
		return nil, false
	}
	if int64(len(b)) > max {
		apiError(w, http.StatusRequestEntityTooLarge, "request_too_large", "Request body is too large")
		return nil, false
	}
	return b, true
}

func parseLimit(r *http.Request, def, max int) (int, error) {
	raw := strings.TrimSpace(r.URL.Query().Get("limit"))
	if raw == "" {
		return def, nil
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 1 {
		return 0, errors.New("limit must be a positive integer")
	}
	if n > max {
		n = max
	}
	return n, nil
}

func parseOffset(r *http.Request) (int, error) {
	raw := strings.TrimSpace(r.URL.Query().Get("offset"))
	if raw == "" {
		return 0, nil
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 0 {
		return 0, errors.New("offset must be a non-negative integer")
	}
	return n, nil
}
