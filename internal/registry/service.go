// Package registry implements the persistent agent registry, credential lifecycle,
// and trusted agent authentication. Credentials are random secrets whose SHA-256
// verifiers are stored; plaintext credentials are returned only once at issue time.
package registry

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"time"
	"unicode"

	"github.com/TheEnf0rcer/agentscope/internal/auditlog"
	"github.com/TheEnf0rcer/agentscope/internal/domain"
	"github.com/TheEnf0rcer/agentscope/internal/events"
	"github.com/TheEnf0rcer/agentscope/internal/ids"
	"github.com/TheEnf0rcer/agentscope/internal/policy"
	"github.com/TheEnf0rcer/agentscope/internal/store"
)

const (
	// CredentialTokenPrefix marks AgentScope agent credentials for redaction and identification.
	CredentialTokenPrefix = "asa_"
	// CredentialPrefixLength is the number of leading characters kept as safe metadata.
	CredentialPrefixLength = 8

	ReasonMissingCredential     = "missing_credential"
	ReasonInvalidCredential     = "invalid_credential"
	ReasonAgentDisabled         = "agent_disabled"
	ReasonAgentExpired          = "agent_expired"
	ReasonQuotaExceeded         = "quota_exceeded"
	ReasonSessionBudgetExceeded = "session_budget_exceeded"

	maxNameLen        = 120
	maxDescriptionLen = 1000
	maxOwnerLen       = 120
	maxTags           = 20
	maxTagLen         = 40
	maxQuota          = 1_000_000
)

// InputError is a validation error safe to return to API callers with HTTP 400.
type InputError struct{ Message string }

func (e *InputError) Error() string { return e.Message }

func inputErr(format string, args ...any) error {
	return &InputError{Message: fmt.Sprintf(format, args...)}
}

// AuthError describes why an agent credential was rejected. It never contains the credential.
type AuthError struct {
	Reason string
	Agent  *domain.RegisteredAgent
}

func (e *AuthError) Error() string {
	if e.Agent != nil {
		return fmt.Sprintf("agent %s: %s", e.Agent.ID, e.Reason)
	}
	return "agent authentication failed: " + e.Reason
}

// Service manages the agent registry and authenticates agent credentials.
type Service struct {
	st          store.Store
	pol         *policy.Engine
	hub         *events.Hub
	log         *slog.Logger
	now         func() time.Time
	failLimiter *auditlog.Limiter
}

// NewService creates a registry service. A nil nowFn uses time.Now.
func NewService(st store.Store, pol *policy.Engine, hub *events.Hub, log *slog.Logger, nowFn func() time.Time) *Service {
	if nowFn == nil {
		nowFn = time.Now
	}
	if log == nil {
		log = slog.Default()
	}
	return &Service{st: st, pol: pol, hub: hub, log: log, now: nowFn, failLimiter: auditlog.NewLimiter(30 * time.Second)}
}

// GenerateCredential creates a new random agent credential and its stored verifier.
func GenerateCredential() (credential, hash, prefix string, err error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", "", "", errors.New("credential random source failed")
	}
	credential = CredentialTokenPrefix + base64.RawURLEncoding.EncodeToString(raw)
	hash = HashCredential(credential)
	prefix = credential[:CredentialPrefixLength]
	return credential, hash, prefix, nil
}

// HashCredential returns the hex SHA-256 verifier for a credential.
func HashCredential(credential string) string {
	sum := sha256.Sum256([]byte(credential))
	return hex.EncodeToString(sum[:])
}

// CredentialPrefix returns a short safe identifier for a generated credential.
func CredentialPrefix(credential string) string {
	if len(credential) <= CredentialPrefixLength {
		return ""
	}
	return credential[:CredentialPrefixLength]
}

// PolicyRoles returns the sorted roles defined in the active policy.
func (s *Service) PolicyRoles() []string {
	if s.pol == nil {
		return []string{}
	}
	roles := []string{}
	for r := range s.pol.Snapshot().Policy.Roles {
		roles = append(roles, r)
	}
	sort.Strings(roles)
	return roles
}

func (s *Service) roleAssignable(role string) bool {
	if s.pol == nil {
		return role != ""
	}
	p := s.pol.Snapshot().Policy
	if _, ok := p.Roles[role]; !ok {
		return false
	}
	if len(p.Sessions.AllowedRoles) > 0 && !contains(p.Sessions.AllowedRoles, role) {
		return false
	}
	return true
}

func contains(list []string, v string) bool {
	for _, item := range list {
		if item == v {
			return true
		}
	}
	return false
}

// CleanText removes control characters, trims space, and bounds the length.
func CleanText(s string, max int) string {
	s = strings.TrimSpace(s)
	var b strings.Builder
	count := 0
	for _, r := range s {
		if unicode.IsControl(r) {
			continue
		}
		if count >= max {
			break
		}
		b.WriteRune(r)
		count++
	}
	return strings.TrimSpace(b.String())
}

func normalizeTags(tags []string) ([]string, error) {
	out := []string{}
	seen := map[string]bool{}
	for _, raw := range tags {
		t := CleanText(raw, maxTagLen+1)
		if t == "" {
			continue
		}
		if len([]rune(t)) > maxTagLen {
			return nil, inputErr("each tag must be at most %d characters", maxTagLen)
		}
		key := strings.ToLower(t)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, t)
	}
	if len(out) > maxTags {
		return nil, inputErr("at most %d tags are allowed", maxTags)
	}
	return out, nil
}

func validQuota(name string, n int) error {
	if n < 0 || n > maxQuota {
		return inputErr("%s must be between 0 and %d", name, maxQuota)
	}
	return nil
}

// CreateInput is the input for agent registration.
type CreateInput struct {
	Name          string
	Description   string
	Role          string
	Owner         string
	Tags          []string
	ExpiresAt     *time.Time
	RequestQuota  int
	SessionBudget int
}

// Create registers a new agent with an immutable generated id. No credential is issued here.
func (s *Service) Create(ctx context.Context, in CreateInput) (*domain.RegisteredAgent, error) {
	name := CleanText(in.Name, maxNameLen+1)
	if name == "" {
		return nil, inputErr("name is required")
	}
	if len([]rune(name)) > maxNameLen {
		return nil, inputErr("name must be at most %d characters", maxNameLen)
	}
	desc := CleanText(in.Description, maxDescriptionLen)
	if len([]rune(desc)) > maxDescriptionLen {
		return nil, inputErr("description must be at most %d characters", maxDescriptionLen)
	}
	role := strings.TrimSpace(in.Role)
	if role == "" {
		return nil, inputErr("role is required")
	}
	if !s.roleAssignable(role) {
		return nil, inputErr("role %q is not defined in the active policy or is not allowed by sessions.allowed_roles", role)
	}
	owner := CleanText(in.Owner, maxOwnerLen)
	if len([]rune(owner)) > maxOwnerLen {
		return nil, inputErr("owner must be at most %d characters", maxOwnerLen)
	}
	tags, err := normalizeTags(in.Tags)
	if err != nil {
		return nil, err
	}
	now := s.now().UTC()
	if in.ExpiresAt != nil && !in.ExpiresAt.After(now) {
		return nil, inputErr("expires_at must be in the future")
	}
	if err := validQuota("request_quota", in.RequestQuota); err != nil {
		return nil, err
	}
	if err := validQuota("session_budget", in.SessionBudget); err != nil {
		return nil, err
	}
	a := &domain.RegisteredAgent{
		ID: ids.New("agt"), Name: name, Description: desc, Enabled: true, Registered: true, Role: role, Owner: owner,
		Tags: tags, ExpiresAt: in.ExpiresAt, RequestQuota: in.RequestQuota, SessionBudget: in.SessionBudget,
		CreatedAt: &now, FirstSeen: now, LastSeen: &now, Credential: domain.AgentCredentialMeta{},
	}
	if err := s.st.CreateRegisteredAgent(ctx, a); err != nil {
		return nil, err
	}
	a.RefreshStatus(now)
	return a, nil
}

// UpdateInput holds optional fields for an agent update. A nil field is unchanged.
// ExpiresAt "" clears the expiry; any other value must be an RFC3339 future time.
type UpdateInput struct {
	Name          *string
	Description   *string
	Role          *string
	Owner         *string
	Tags          *[]string
	ExpiresAt     *string
	RequestQuota  *int
	SessionBudget *int
}

// Update applies a partial update to a registered agent and returns the new record.
func (s *Service) Update(ctx context.Context, id string, in UpdateInput) (*domain.RegisteredAgent, error) {
	a, err := s.st.GetRegisteredAgent(ctx, id)
	if err != nil {
		return nil, err
	}
	now := s.now().UTC()
	if in.Name != nil {
		name := CleanText(*in.Name, maxNameLen+1)
		if name == "" {
			return nil, inputErr("name must not be empty")
		}
		if len([]rune(name)) > maxNameLen {
			return nil, inputErr("name must be at most %d characters", maxNameLen)
		}
		a.Name = name
	}
	if in.Description != nil {
		desc := CleanText(*in.Description, maxDescriptionLen)
		if len([]rune(desc)) > maxDescriptionLen {
			return nil, inputErr("description must be at most %d characters", maxDescriptionLen)
		}
		a.Description = desc
	}
	if in.Role != nil {
		role := strings.TrimSpace(*in.Role)
		if role == "" {
			return nil, inputErr("role must not be empty")
		}
		if !s.roleAssignable(role) {
			return nil, inputErr("role %q is not defined in the active policy or is not allowed by sessions.allowed_roles", role)
		}
		a.Role = role
	}
	if in.Owner != nil {
		owner := CleanText(*in.Owner, maxOwnerLen)
		if len([]rune(owner)) > maxOwnerLen {
			return nil, inputErr("owner must be at most %d characters", maxOwnerLen)
		}
		a.Owner = owner
	}
	if in.Tags != nil {
		tags, err := normalizeTags(*in.Tags)
		if err != nil {
			return nil, err
		}
		a.Tags = tags
	}
	if in.ExpiresAt != nil {
		raw := strings.TrimSpace(*in.ExpiresAt)
		if raw == "" {
			a.ExpiresAt = nil
		} else {
			t, perr := time.Parse(time.RFC3339, raw)
			if perr != nil {
				return nil, inputErr("expires_at must be an RFC3339 timestamp or empty to clear it")
			}
			t = t.UTC()
			if !t.After(now) {
				return nil, inputErr("expires_at must be in the future")
			}
			a.ExpiresAt = &t
		}
	}
	if in.RequestQuota != nil {
		if err := validQuota("request_quota", *in.RequestQuota); err != nil {
			return nil, err
		}
		a.RequestQuota = *in.RequestQuota
	}
	if in.SessionBudget != nil {
		if err := validQuota("session_budget", *in.SessionBudget); err != nil {
			return nil, err
		}
		a.SessionBudget = *in.SessionBudget
	}
	if err := s.st.UpdateRegisteredAgent(ctx, a); err != nil {
		return nil, err
	}
	a.RefreshStatus(now)
	return a, nil
}

// SetEnabled changes the enabled state of a registered agent. changed is false for a no-op.
func (s *Service) SetEnabled(ctx context.Context, id string, enabled bool) (*domain.RegisteredAgent, bool, error) {
	a, err := s.st.GetRegisteredAgent(ctx, id)
	if err != nil {
		return nil, false, err
	}
	if a.Enabled == enabled {
		a.RefreshStatus(s.now())
		return a, false, nil
	}
	a.Enabled = enabled
	if err := s.st.UpdateRegisteredAgent(ctx, a); err != nil {
		return nil, false, err
	}
	a.RefreshStatus(s.now())
	return a, true, nil
}

// Get returns a registered or observed agent record.
func (s *Service) Get(ctx context.Context, id string) (*domain.RegisteredAgent, error) {
	a, err := s.st.GetAgentRecord(ctx, id)
	if err != nil {
		return nil, err
	}
	a.RefreshStatus(s.now())
	return a, nil
}

// IssueCredential creates the first credential for a registered agent. The plaintext is
// returned once and never stored. If an active credential exists, ErrConflict is returned.
func (s *Service) IssueCredential(ctx context.Context, id string) (string, *domain.RegisteredAgent, error) {
	a, err := s.st.GetRegisteredAgent(ctx, id)
	if err != nil {
		return "", nil, err
	}
	if a.CredentialHash != "" {
		return "", nil, store.ErrConflict
	}
	credential, hash, prefix, err := GenerateCredential()
	if err != nil {
		return "", nil, err
	}
	now := s.now().UTC()
	if err := s.st.SetAgentCredential(ctx, id, hash, prefix, now); err != nil {
		return "", nil, err
	}
	a.CredentialHash = hash
	a.Credential.Configured = true
	a.Credential.Prefix = prefix
	a.Credential.CreatedAt = &now
	a.Credential.LastUsedAt = nil
	a.Credential.RevokedAt = nil
	a.RefreshStatus(now)
	return credential, a, nil
}

// RotateCredential replaces the active credential with a new one. The old credential is
// invalid immediately. Returns ErrConflict when no active credential exists.
func (s *Service) RotateCredential(ctx context.Context, id string) (string, *domain.RegisteredAgent, error) {
	a, err := s.st.GetRegisteredAgent(ctx, id)
	if err != nil {
		return "", nil, err
	}
	if a.CredentialHash == "" {
		return "", nil, store.ErrConflict
	}
	credential, hash, prefix, err := GenerateCredential()
	if err != nil {
		return "", nil, err
	}
	now := s.now().UTC()
	if err := s.st.SetAgentCredential(ctx, id, hash, prefix, now); err != nil {
		return "", nil, err
	}
	a.CredentialHash = hash
	a.Credential.Configured = true
	a.Credential.Prefix = prefix
	a.Credential.CreatedAt = &now
	a.Credential.LastUsedAt = nil
	a.Credential.RevokedAt = nil
	a.RefreshStatus(now)
	return credential, a, nil
}

// RevokeCredential invalidates the active credential. Returns ErrConflict when none exists.
func (s *Service) RevokeCredential(ctx context.Context, id string) (*domain.RegisteredAgent, error) {
	a, err := s.st.GetRegisteredAgent(ctx, id)
	if err != nil {
		return nil, err
	}
	if a.CredentialHash == "" {
		return nil, store.ErrConflict
	}
	now := s.now().UTC()
	if err := s.st.RevokeAgentCredential(ctx, id, now); err != nil {
		return nil, err
	}
	a.CredentialHash = ""
	a.Credential.Configured = false
	a.Credential.Prefix = ""
	a.Credential.RevokedAt = &now
	a.RefreshStatus(now)
	return a, nil
}

// Authenticate verifies a plaintext agent credential and returns the trusted registry record.
func (s *Service) Authenticate(ctx context.Context, credential string) (*domain.RegisteredAgent, error) {
	cred := strings.TrimSpace(credential)
	if cred == "" {
		return nil, &AuthError{Reason: ReasonMissingCredential}
	}
	a, err := s.st.GetAgentByCredentialHash(ctx, HashCredential(cred))
	if errors.Is(err, store.ErrNotFound) {
		return nil, &AuthError{Reason: ReasonInvalidCredential}
	}
	if err != nil {
		return nil, err
	}
	now := s.now().UTC()
	if !a.Enabled {
		return a, &AuthError{Reason: ReasonAgentDisabled, Agent: a}
	}
	if a.ExpiresAt != nil && !now.Before(*a.ExpiresAt) {
		return a, &AuthError{Reason: ReasonAgentExpired, Agent: a}
	}
	_ = s.st.TouchAgentCredential(ctx, a.ID, now)
	_ = s.st.TouchAgentSeen(ctx, a.ID, now)
	return a, nil
}

// CheckLimits enforces the optional per-agent request quota (60-second window) and the
// optional per-session tool-call budget.
func (s *Service) CheckLimits(ctx context.Context, a *domain.RegisteredAgent, sessionID string) (string, error) {
	if a == nil {
		return "", nil
	}
	now := s.now().UTC()
	if a.RequestQuota > 0 {
		n, err := s.st.CountAgentRequestsSince(ctx, a.ID, now.Add(-time.Minute))
		if err != nil {
			return "", err
		}
		if n >= a.RequestQuota {
			return ReasonQuotaExceeded, nil
		}
	}
	if a.SessionBudget > 0 && strings.TrimSpace(sessionID) != "" {
		n, err := s.st.CountAgentSessionToolCalls(ctx, a.ID, sessionID)
		if err != nil {
			return "", err
		}
		if n >= a.SessionBudget {
			return ReasonSessionBudgetExceeded, nil
		}
	}
	return "", nil
}

// RecordAuthFailure writes a bounded audit record for a failed agent authentication.
// Failures for the same agent (or unknown remote host) are suppressed for 30 seconds.
func (s *Service) RecordAuthFailure(ctx context.Context, agent *domain.RegisteredAgent, reason, remote string) {
	now := s.now().UTC()
	key := "unknown:" + remote
	actor := auditlog.Actor{ID: "unauthenticated", Name: "Unauthenticated agent", Verified: false, Source: domain.ActorSourceUnauth}
	targetID := ""
	targetName := ""
	details := map[string]any{"reason": reason}
	if remote != "" {
		details["remote"] = remote
	}
	if agent != nil && agent.ID != "" {
		key = "agent:" + agent.ID
		actor = auditlog.Actor{ID: agent.ID, Name: agent.Name, Verified: true, Source: domain.ActorSourceAgent}
		targetID = agent.ID
		targetName = agent.Name
		details["agent_id"] = agent.ID
		details["agent_name"] = agent.Name
		if agent.Credential.Prefix != "" {
			details["credential_prefix"] = agent.Credential.Prefix
		}
	}
	if !s.failLimiter.Allow(key, now) {
		return
	}
	summary := "Agent authentication failed: " + reason
	if targetName != "" {
		summary = "Agent authentication failed for " + targetName + ": " + reason
	}
	auditlog.Write(ctx, s.st, s.hub, s.log, now, auditlog.Record{
		Actor: actor, Action: domain.AuditAgentAuthFailed, TargetType: "agent", TargetID: targetID,
		Summary: summary, Details: details,
	})
	if s.log != nil {
		s.log.Warn("agent authentication failed", "reason", reason, "agent_id", targetID, "remote", remote)
	}
}
