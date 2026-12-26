package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/TheEnf0rcer/agentscope/internal/domain"
	"github.com/TheEnf0rcer/agentscope/internal/registry"
	"github.com/TheEnf0rcer/agentscope/internal/store"
)

func (s *Server) writeRegistryError(w http.ResponseWriter, err error, notFoundMsg string) {
	var inputErr *registry.InputError
	switch {
	case errors.As(err, &inputErr):
		apiError(w, http.StatusBadRequest, "invalid_request", inputErr.Message)
	case errors.Is(err, store.ErrNotFound):
		apiError(w, http.StatusNotFound, "not_found", notFoundMsg)
	case errors.Is(err, store.ErrConflict):
		apiError(w, http.StatusConflict, "conflict", "The request conflicts with the current agent state")
	default:
		s.log.Error("agent registry operation failed", "error_class", fmt.Sprintf("%T", err))
		apiError(w, http.StatusInternalServerError, "internal_error", "Could not complete the agent operation")
	}
}

func (s *Server) recordPermissionSnapshot(r *http.Request, trigger, agentID string) {
	if s.perm == nil {
		return
	}
	actor := s.actorIdentity(r)
	if _, err := s.perm.RecordSnapshot(r.Context(), trigger, actor.ID, actor.Name, agentID); err != nil {
		s.log.Warn("permission snapshot failed", "trigger", trigger, "error_class", fmt.Sprintf("%T", err))
	}
}

// invalidateAgentApprovals rejects pending approvals after an agent's status, role, or
// credential changes. Waiting calls wake with an interrupted approval and the engine
// revalidates before execution.
func (s *Server) invalidateAgentApprovals(agentID, reason string) {
	if s.gate == nil || strings.TrimSpace(agentID) == "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	n, err := s.gate.InvalidateAgent(ctx, agentID, reason)
	if err != nil {
		s.log.Warn("invalidate pending approvals failed", "agent_id", agentID, "error_class", fmt.Sprintf("%T", err))
		return
	}
	if n > 0 {
		s.log.Info("pending approvals invalidated", "agent_id", agentID, "count", n, "reason", reason)
	}
}

func (s *Server) publishAgentEvent(agentID, action string) {
	if s.hub != nil {
		s.hub.Publish("agent.updated", map[string]any{"agent_id": agentID, "action": action})
	}
}

func agentMatchesQuery(a domain.RegisteredAgent, q string) bool {
	q = strings.ToLower(q)
	if strings.Contains(strings.ToLower(a.ID), q) || strings.Contains(strings.ToLower(a.Name), q) ||
		strings.Contains(strings.ToLower(a.Description), q) || strings.Contains(strings.ToLower(a.Owner), q) ||
		strings.Contains(strings.ToLower(a.Role), q) {
		return true
	}
	for _, t := range a.Tags {
		if strings.Contains(strings.ToLower(t), q) {
			return true
		}
	}
	return false
}

func (s *Server) handleAgentsCollection(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		items, err := s.st.ListAllAgents(r.Context())
		if err != nil {
			s.log.Error("list agents failed", "error_class", fmt.Sprintf("%T", err))
			apiError(w, http.StatusInternalServerError, "internal_error", "Could not load agents")
			return
		}
		q := strings.TrimSpace(r.URL.Query().Get("q"))
		status := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("status")))
		role := strings.TrimSpace(r.URL.Query().Get("role"))
		now := s.now()
		filtered := make([]domain.RegisteredAgent, 0, len(items))
		for i := range items {
			items[i].RefreshStatus(now)
			if status != "" && items[i].Status != status {
				continue
			}
			if role != "" && items[i].Role != role {
				continue
			}
			if q != "" && !agentMatchesQuery(items[i], q) {
				continue
			}
			filtered = append(filtered, items[i])
		}
		roles := s.reg.PolicyRoles()
		writeJSON(w, http.StatusOK, map[string]any{"items": filtered, "total": len(filtered), "roles": roles})
	case http.MethodPost:
		body, ok := readBody(w, r, 64<<10)
		if !ok {
			return
		}
		var req struct {
			Name          string   `json:"name"`
			Description   string   `json:"description"`
			Role          string   `json:"role"`
			Owner         string   `json:"owner"`
			Tags          []string `json:"tags"`
			ExpiresAt     string   `json:"expires_at"`
			RequestQuota  int      `json:"request_quota"`
			SessionBudget int      `json:"session_budget"`
		}
		if err := json.Unmarshal(body, &req); err != nil {
			apiError(w, http.StatusBadRequest, "invalid_request", "Request body must be valid JSON")
			return
		}
		var expiresAt *time.Time
		if strings.TrimSpace(req.ExpiresAt) != "" {
			t, perr := time.Parse(time.RFC3339, strings.TrimSpace(req.ExpiresAt))
			if perr != nil {
				apiError(w, http.StatusBadRequest, "invalid_request", "expires_at must be an RFC3339 timestamp")
				return
			}
			t = t.UTC()
			expiresAt = &t
		}
		owner := strings.TrimSpace(req.Owner)
		if owner == "" {
			owner = s.actor(r)
		}
		agent, err := s.reg.Create(r.Context(), registry.CreateInput{
			Name: req.Name, Description: req.Description, Role: req.Role, Owner: owner, Tags: req.Tags,
			ExpiresAt: expiresAt, RequestQuota: req.RequestQuota, SessionBudget: req.SessionBudget,
		})
		if err != nil {
			s.writeRegistryError(w, err, "Agent not found")
			return
		}
		s.recordAudit(r.Context(), s.actorIdentity(r), domain.AuditAgentRegistered, "agent", agent.ID, "Registered agent "+agent.Name, map[string]any{
			"agent_id": agent.ID, "agent_name": agent.Name, "role": agent.Role, "owner": agent.Owner,
			"tags": agent.Tags, "expires_at": agent.ExpiresAt, "request_quota": agent.RequestQuota, "session_budget": agent.SessionBudget,
		})
		s.recordPermissionSnapshot(r, "agent.created", agent.ID)
		s.publishAgentEvent(agent.ID, "registered")
		writeJSON(w, http.StatusCreated, agent)
	default:
		w.Header().Set("Allow", "GET, POST")
		apiError(w, http.StatusMethodNotAllowed, "method_not_allowed", "Method not allowed")
	}
}

func (s *Server) handleAgentSubroute(w http.ResponseWriter, r *http.Request) {
	rest := strings.Trim(strings.TrimPrefix(r.URL.Path, "/api/v1/agents/"), "/")
	if rest == "" {
		apiError(w, http.StatusNotFound, "not_found", "Agent not found")
		return
	}
	parts := strings.Split(rest, "/")
	id := parts[0]
	switch {
	case len(parts) == 1 && r.Method == http.MethodGet:
		s.handleAgentGet(w, r, id)
	case len(parts) == 1 && r.Method == http.MethodPatch:
		s.handleAgentUpdate(w, r, id)
	case len(parts) == 2 && parts[1] == "activity":
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", "GET")
			apiError(w, http.StatusMethodNotAllowed, "method_not_allowed", "Method not allowed")
			return
		}
		s.handleAgentActivity(w, r, id)
	case len(parts) == 2 && parts[1] == "enable":
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			apiError(w, http.StatusMethodNotAllowed, "method_not_allowed", "Method not allowed")
			return
		}
		s.handleAgentSetEnabled(w, r, id, true)
	case len(parts) == 2 && parts[1] == "disable":
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			apiError(w, http.StatusMethodNotAllowed, "method_not_allowed", "Method not allowed")
			return
		}
		s.handleAgentSetEnabled(w, r, id, false)
	case len(parts) == 2 && parts[1] == "credentials":
		switch r.Method {
		case http.MethodPost:
			s.handleAgentCredentialIssue(w, r, id)
		case http.MethodDelete:
			s.handleAgentCredentialRevoke(w, r, id)
		default:
			w.Header().Set("Allow", "POST, DELETE")
			apiError(w, http.StatusMethodNotAllowed, "method_not_allowed", "Method not allowed")
		}
	case len(parts) == 3 && parts[1] == "credentials" && parts[2] == "rotate":
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			apiError(w, http.StatusMethodNotAllowed, "method_not_allowed", "Method not allowed")
			return
		}
		s.handleAgentCredentialRotate(w, r, id)
	default:
		apiError(w, http.StatusNotFound, "not_found", "Unknown API endpoint")
	}
}

func (s *Server) handleAgentGet(w http.ResponseWriter, r *http.Request, id string) {
	agent, err := s.reg.Get(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		apiError(w, http.StatusNotFound, "not_found", "Agent not found")
		return
	}
	if err != nil {
		s.log.Error("load agent failed", "agent_id", id, "error_class", fmt.Sprintf("%T", err))
		apiError(w, http.StatusInternalServerError, "internal_error", "Could not load agent")
		return
	}
	stats, err := s.st.AgentStats(r.Context(), id)
	if err != nil {
		s.log.Error("agent stats failed", "agent_id", id, "error_class", fmt.Sprintf("%T", err))
		apiError(w, http.StatusInternalServerError, "internal_error", "Could not load agent stats")
		return
	}
	writeJSON(w, http.StatusOK, domain.AgentDetail{RegisteredAgent: *agent, Stats: stats})
}

func stringPtrEqual(a, b *string) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}

func timePtrEqual(a, b *time.Time) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.Equal(*b)
}

func tagsEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func (s *Server) handleAgentUpdate(w http.ResponseWriter, r *http.Request, id string) {
	body, ok := readBody(w, r, 64<<10)
	if !ok {
		return
	}
	var req struct {
		Name          *string   `json:"name"`
		Description   *string   `json:"description"`
		Role          *string   `json:"role"`
		Owner         *string   `json:"owner"`
		Tags          *[]string `json:"tags"`
		ExpiresAt     *string   `json:"expires_at"`
		RequestQuota  *int      `json:"request_quota"`
		SessionBudget *int      `json:"session_budget"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		apiError(w, http.StatusBadRequest, "invalid_request", "Request body must be valid JSON")
		return
	}
	before, err := s.st.GetRegisteredAgent(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		apiError(w, http.StatusNotFound, "not_found", "Agent not found")
		return
	}
	if err != nil {
		s.log.Error("load agent failed", "agent_id", id, "error_class", fmt.Sprintf("%T", err))
		apiError(w, http.StatusInternalServerError, "internal_error", "Could not load agent")
		return
	}
	updated, err := s.reg.Update(r.Context(), id, registry.UpdateInput{
		Name: req.Name, Description: req.Description, Role: req.Role, Owner: req.Owner, Tags: req.Tags,
		ExpiresAt: req.ExpiresAt, RequestQuota: req.RequestQuota, SessionBudget: req.SessionBudget,
	})
	if err != nil {
		s.writeRegistryError(w, err, "Agent not found")
		return
	}
	changed := []string{}
	if before.Name != updated.Name {
		changed = append(changed, "name")
	}
	if before.Description != updated.Description {
		changed = append(changed, "description")
	}
	if before.Role != updated.Role {
		changed = append(changed, "role")
	}
	if before.Owner != updated.Owner {
		changed = append(changed, "owner")
	}
	if !tagsEqual(before.Tags, updated.Tags) {
		changed = append(changed, "tags")
	}
	if !timePtrEqual(before.ExpiresAt, updated.ExpiresAt) {
		changed = append(changed, "expires_at")
	}
	if before.RequestQuota != updated.RequestQuota {
		changed = append(changed, "request_quota")
	}
	if before.SessionBudget != updated.SessionBudget {
		changed = append(changed, "session_budget")
	}
	if before.Role != updated.Role {
		s.invalidateAgentApprovals(updated.ID, "agent role changed")
	}
	if len(changed) > 0 {
		actor := s.actorIdentity(r)
		s.recordAudit(r.Context(), actor, domain.AuditAgentUpdated, "agent", updated.ID, "Updated agent "+updated.Name, map[string]any{
			"agent_id": updated.ID, "agent_name": updated.Name, "role": updated.Role, "owner": updated.Owner,
			"fields": changed, "tags": updated.Tags, "expires_at": updated.ExpiresAt,
			"request_quota": updated.RequestQuota, "session_budget": updated.SessionBudget,
		})
		if before.Role != updated.Role {
			s.recordAudit(r.Context(), actor, domain.AuditAgentRoleChanged, "agent", updated.ID,
				fmt.Sprintf("Changed role for agent %s from %s to %s", updated.Name, before.Role, updated.Role), map[string]any{
					"agent_id": updated.ID, "agent_name": updated.Name, "previous_role": before.Role, "new_role": updated.Role,
				})
		}
		s.recordPermissionSnapshot(r, "agent.updated", updated.ID)
		s.publishAgentEvent(updated.ID, "updated")
	}
	writeJSON(w, http.StatusOK, updated)
}

func (s *Server) handleAgentSetEnabled(w http.ResponseWriter, r *http.Request, id string, enabled bool) {
	agent, changed, err := s.reg.SetEnabled(r.Context(), id, enabled)
	if errors.Is(err, store.ErrNotFound) {
		apiError(w, http.StatusNotFound, "not_found", "Agent not found")
		return
	}
	if err != nil {
		s.log.Error("set agent enabled failed", "agent_id", id, "error_class", fmt.Sprintf("%T", err))
		apiError(w, http.StatusInternalServerError, "internal_error", "Could not update agent")
		return
	}
	if changed {
		if !enabled {
			s.invalidateAgentApprovals(agent.ID, "agent disabled")
		}
		action, verb, trigger := domain.AuditAgentDisabled, "Disabled", "agent.disabled"
		if enabled {
			action, verb, trigger = domain.AuditAgentEnabled, "Enabled", "agent.enabled"
		}
		s.recordAudit(r.Context(), s.actorIdentity(r), action, "agent", agent.ID, verb+" agent "+agent.Name, map[string]any{
			"agent_id": agent.ID, "agent_name": agent.Name, "role": agent.Role, "enabled": agent.Enabled,
		})
		s.recordPermissionSnapshot(r, trigger, agent.ID)
		s.publishAgentEvent(agent.ID, trigger)
	}
	writeJSON(w, http.StatusOK, agent)
}

func (s *Server) handleAgentCredentialIssue(w http.ResponseWriter, r *http.Request, id string) {
	credential, agent, err := s.reg.IssueCredential(r.Context(), id)
	if errors.Is(err, store.ErrConflict) {
		apiError(w, http.StatusConflict, "credential_exists", "Agent already has an active credential; rotate it instead")
		return
	}
	if err != nil {
		s.writeRegistryError(w, err, "Agent not found")
		return
	}
	s.recordAudit(r.Context(), s.actorIdentity(r), domain.AuditAgentCredentialCreated, "agent", agent.ID,
		"Issued credential for agent "+agent.Name, map[string]any{
			"agent_id": agent.ID, "agent_name": agent.Name, "credential_prefix": agent.Credential.Prefix,
		})
	s.publishAgentEvent(agent.ID, "credential_created")
	writeJSON(w, http.StatusCreated, map[string]any{
		"agent": agent, "credential": credential,
		"notice": "Store this credential now. It cannot be shown again.",
	})
}

func (s *Server) handleAgentCredentialRotate(w http.ResponseWriter, r *http.Request, id string) {
	credential, agent, err := s.reg.RotateCredential(r.Context(), id)
	if errors.Is(err, store.ErrConflict) {
		apiError(w, http.StatusConflict, "credential_missing", "Agent has no active credential to rotate; issue one first")
		return
	}
	if err != nil {
		s.writeRegistryError(w, err, "Agent not found")
		return
	}
	s.recordAudit(r.Context(), s.actorIdentity(r), domain.AuditAgentCredentialRotated, "agent", agent.ID,
		"Rotated credential for agent "+agent.Name, map[string]any{
			"agent_id": agent.ID, "agent_name": agent.Name, "credential_prefix": agent.Credential.Prefix,
		})
	s.publishAgentEvent(agent.ID, "credential_rotated")
	writeJSON(w, http.StatusOK, map[string]any{
		"agent": agent, "credential": credential,
		"notice": "The previous credential is invalid now. Store this credential; it cannot be shown again.",
	})
}

func (s *Server) handleAgentCredentialRevoke(w http.ResponseWriter, r *http.Request, id string) {
	before, _ := s.st.GetRegisteredAgent(r.Context(), id)
	agent, err := s.reg.RevokeCredential(r.Context(), id)
	if errors.Is(err, store.ErrConflict) {
		apiError(w, http.StatusConflict, "credential_missing", "Agent has no active credential to revoke")
		return
	}
	if err != nil {
		s.writeRegistryError(w, err, "Agent not found")
		return
	}
	s.invalidateAgentApprovals(agent.ID, "agent credential revoked")
	details := map[string]any{"agent_id": agent.ID, "agent_name": agent.Name}
	if before != nil && before.Credential.Prefix != "" {
		details["credential_prefix"] = before.Credential.Prefix
	}
	s.recordAudit(r.Context(), s.actorIdentity(r), domain.AuditAgentCredentialRevoked, "agent", agent.ID,
		"Revoked credential for agent "+agent.Name, details)
	s.publishAgentEvent(agent.ID, "credential_revoked")
	writeJSON(w, http.StatusOK, map[string]any{"agent": agent})
}

func (s *Server) handleAgentActivity(w http.ResponseWriter, r *http.Request, id string) {
	if _, err := s.st.GetAgentRecord(r.Context(), id); errors.Is(err, store.ErrNotFound) {
		apiError(w, http.StatusNotFound, "not_found", "Agent not found")
		return
	} else if err != nil {
		s.log.Error("load agent failed", "agent_id", id, "error_class", fmt.Sprintf("%T", err))
		apiError(w, http.StatusInternalServerError, "internal_error", "Could not load agent")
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
	f := domain.AuditFilter{TargetType: "agent", TargetID: id, Limit: limit, Offset: offset}
	total, err := s.st.CountAuditEntries(r.Context(), f)
	if err != nil {
		apiError(w, http.StatusInternalServerError, "internal_error", "Could not load agent activity")
		return
	}
	items, err := s.st.ListAuditEntries(r.Context(), f)
	if err != nil {
		apiError(w, http.StatusInternalServerError, "internal_error", "Could not load agent activity")
		return
	}
	if items == nil {
		items = []domain.AuditEntry{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "total": total, "limit": limit, "offset": offset})
}
