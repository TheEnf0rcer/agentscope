package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/TheEnf0rcer/agentscope/internal/domain"
	"github.com/TheEnf0rcer/agentscope/internal/registry"
)

type syntheticIdentityKey struct{}

// syntheticIdentity is trusted in-process identity for synthetic fixtures (the demo
// seeder). HTTP callers cannot set it because it travels only in the request context.
type syntheticIdentity struct {
	AgentID string
	Role    string
}

// WithSyntheticIdentity marks an in-process request context as a synthetic lab/seed
// caller so the demo seeder can run through the real proxy even when agents.auth_mode is
// required. Never use this for HTTP requests from agents.
func WithSyntheticIdentity(ctx context.Context, agentID, role string) context.Context {
	return context.WithValue(ctx, syntheticIdentityKey{}, syntheticIdentity{AgentID: agentID, Role: role})
}

// authenticateAgent resolves the calling agent identity for an MCP or HTTP gateway
// request. In required mode the Authorization bearer credential is the only source of
// agent id and role; X-AgentScope-Agent and X-AgentScope-Role are ignored. In the
// explicitly configured development mode, self-declared headers are accepted.
func (m *Manager) authenticateAgent(w http.ResponseWriter, r *http.Request, isToolRequest bool) (Identity, bool) {
	ident := IdentityFromRequest(r)
	if syn, ok := r.Context().Value(syntheticIdentityKey{}).(syntheticIdentity); ok {
		if syn.AgentID != "" {
			ident.AgentID = syn.AgentID
			ident.AgentName = syn.AgentID
		}
		if syn.Role != "" {
			ident.Role = syn.Role
		}
		ident.Trusted = true
		ident.AuthMethod = "synthetic_fixture"
		return ident, true
	}
	mode := domain.AgentAuthRequired
	if m.cfg != nil && strings.TrimSpace(m.cfg.Agents.AuthMode) != "" {
		mode = m.cfg.Agents.AuthMode
	}
	if mode == domain.AgentAuthDevelopment {
		ident.Trusted = false
		ident.AuthMethod = "development_headers"
		ident.AgentName = ident.AgentID
		return ident, true
	}
	// Required mode: only a registered agent credential grants identity.
	ident.AgentID, ident.AgentName, ident.Role = "", "", ""
	ident.Trusted = true
	ident.AuthMethod = "agent_credential"
	credential := bearerCredential(r)
	if credential == "" {
		m.failAgentAuth(w, r, nil, registry.ReasonMissingCredential, http.StatusUnauthorized, "agent_unauthorized", "Agent credential is required")
		return ident, false
	}
	if m.agents == nil {
		m.failAgentAuth(w, r, nil, registry.ReasonInvalidCredential, http.StatusUnauthorized, "agent_unauthorized", "Agent credential is not valid")
		return ident, false
	}
	agent, err := m.agents.Authenticate(r.Context(), credential)
	if err != nil {
		var authErr *registry.AuthError
		if errors.As(err, &authErr) {
			switch authErr.Reason {
			case registry.ReasonAgentDisabled:
				m.failAgentAuth(w, r, authErr.Agent, authErr.Reason, http.StatusForbidden, "agent_disabled", "Agent is disabled")
			case registry.ReasonAgentExpired:
				m.failAgentAuth(w, r, authErr.Agent, authErr.Reason, http.StatusForbidden, "agent_expired", "Agent credential or registration has expired")
			default:
				m.failAgentAuth(w, r, authErr.Agent, authErr.Reason, http.StatusUnauthorized, "agent_unauthorized", "Agent credential is not valid")
			}
			return ident, false
		}
		m.log.Error("agent authentication failed", "error_class", fmtErrClass(err))
		writeAgentAPIError(w, http.StatusInternalServerError, "internal_error", "Could not verify agent credential")
		return ident, false
	}
	reason, lerr := m.agents.CheckLimits(r.Context(), agent, ident.SessionID)
	if lerr != nil {
		m.log.Error("agent limit check failed", "agent_id", agent.ID, "error_class", fmtErrClass(lerr))
		writeAgentAPIError(w, http.StatusInternalServerError, "internal_error", "Could not check agent limits")
		return ident, false
	}
	if reason != "" {
		code, msg := "agent_quota_exceeded", "Agent request quota exceeded"
		if reason == registry.ReasonSessionBudgetExceeded {
			code, msg = "agent_session_budget_exceeded", "Agent session budget exceeded"
		}
		_ = isToolRequest
		m.failAgentAuth(w, r, agent, reason, http.StatusTooManyRequests, code, msg)
		return ident, false
	}
	ident.AgentID = agent.ID
	ident.AgentName = agent.Name
	ident.Role = agent.Role
	return ident, true
}

func bearerCredential(r *http.Request) string {
	header := strings.TrimSpace(r.Header.Get("Authorization"))
	if len(header) > 7 && strings.EqualFold(header[:7], "Bearer ") {
		return strings.TrimSpace(header[7:])
	}
	return ""
}

// failAgentAuth records a bounded audit entry, then writes a 401/403/429 response.
func (m *Manager) failAgentAuth(w http.ResponseWriter, r *http.Request, agent *domain.RegisteredAgent, reason string, status int, code, message string) {
	if m.agents != nil {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 5*time.Second)
		remote := ""
		if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
			remote = host
		}
		m.agents.RecordAuthFailure(ctx, agent, reason, remote)
		cancel()
	}
	if status == http.StatusUnauthorized {
		w.Header().Set("WWW-Authenticate", `Bearer realm="agentscope-agent"`)
	}
	if status == http.StatusTooManyRequests {
		w.Header().Set("Retry-After", "60")
	}
	writeAgentAPIError(w, status, code, message)
}

func writeAgentAPIError(w http.ResponseWriter, status int, code, message string) {
	b, _ := json.Marshal(map[string]any{"error": map[string]any{"code": code, "message": message}})
	writeJSON(w, status, b)
}
