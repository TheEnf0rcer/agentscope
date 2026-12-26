package api

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/TheEnf0rcer/agentscope/internal/domain"
	"github.com/TheEnf0rcer/agentscope/internal/registry"
)

// agentAuthRequired reports whether agent-facing routes must authenticate with a
// registered agent credential. Development mode is only active when configured explicitly.
func (s *Server) agentAuthRequired() bool {
	return s.cfg == nil || strings.TrimSpace(s.cfg.Agents.AuthMode) != domain.AgentAuthDevelopment
}

func bearerHeader(r *http.Request) string {
	header := strings.TrimSpace(r.Header.Get("Authorization"))
	if len(header) > 7 && strings.EqualFold(header[:7], "Bearer ") {
		return strings.TrimSpace(header[7:])
	}
	return ""
}

// authenticateEventAgent enforces agent authentication for event ingestion in required
// mode. It writes the error response itself and returns false when authentication fails.
// In development mode it returns (nil, true) without checking credentials.
func (s *Server) authenticateEventAgent(w http.ResponseWriter, r *http.Request) (*domain.RegisteredAgent, bool) {
	if !s.agentAuthRequired() {
		return nil, true
	}
	if s.reg == nil {
		writeEventAgentError(w, http.StatusUnauthorized, "agent_unauthorized", "Agent credential is required")
		return nil, false
	}
	cred := bearerHeader(r)
	if cred == "" {
		s.recordEventAuthFailure(r, nil, registry.ReasonMissingCredential)
		w.Header().Set("WWW-Authenticate", `Bearer realm="agentscope-agent"`)
		writeEventAgentError(w, http.StatusUnauthorized, "agent_unauthorized", "Agent credential is required")
		return nil, false
	}
	agent, err := s.reg.Authenticate(r.Context(), cred)
	if err != nil {
		var authErr *registry.AuthError
		if errors.As(err, &authErr) {
			s.recordEventAuthFailure(r, authErr.Agent, authErr.Reason)
			switch authErr.Reason {
			case registry.ReasonAgentDisabled:
				writeEventAgentError(w, http.StatusForbidden, "agent_disabled", "Agent is disabled")
			case registry.ReasonAgentExpired:
				writeEventAgentError(w, http.StatusForbidden, "agent_expired", "Agent credential or registration has expired")
			default:
				w.Header().Set("WWW-Authenticate", `Bearer realm="agentscope-agent"`)
				writeEventAgentError(w, http.StatusUnauthorized, "agent_unauthorized", "Agent credential is not valid")
			}
			return nil, false
		}
		s.log.Error("event agent authentication failed", "error_class", "internal")
		writeEventAgentError(w, http.StatusInternalServerError, "internal_error", "Could not verify agent credential")
		return nil, false
	}
	return agent, true
}

func (s *Server) recordEventAuthFailure(r *http.Request, agent *domain.RegisteredAgent, reason string) {
	if s.reg == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 5*time.Second)
	defer cancel()
	s.reg.RecordAuthFailure(ctx, agent, reason, remoteHost(r))
}

func writeEventAgentError(w http.ResponseWriter, status int, code, message string) {
	apiError(w, status, code, message)
}
