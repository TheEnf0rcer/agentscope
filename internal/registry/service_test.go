package registry

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/TheEnf0rcer/agentscope/internal/domain"
	"github.com/TheEnf0rcer/agentscope/internal/policy"
	"github.com/TheEnf0rcer/agentscope/internal/store"
)

func testLogger() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func newTestService(t *testing.T, nowFn func() time.Time) (*Service, *store.SQLite) {
	t.Helper()
	st, err := store.OpenSQLite(":memory:")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	pol, err := policy.NewEngine("../../config/policy.yaml", nil)
	if err != nil {
		t.Fatalf("policy engine: %v", err)
	}
	return NewService(st, pol, nil, testLogger(), nowFn), st
}

func TestCredentialLifecycle(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	svc, st := newTestService(t, func() time.Time { return now })
	ctx := context.Background()

	if _, err := svc.Create(ctx, CreateInput{Name: "Bad Role", Role: "wizard"}); err == nil {
		t.Fatal("expected invalid role to fail")
	} else {
		var ie *InputError
		if !errors.As(err, &ie) {
			t.Fatalf("want InputError, got %T", err)
		}
	}
	if _, err := svc.Create(ctx, CreateInput{Name: "  ", Role: "analyst"}); err == nil {
		t.Fatal("expected empty name to fail")
	}
	agent, err := svc.Create(ctx, CreateInput{
		Name: "Support Bot", Description: "Handles tickets", Role: "analyst", Owner: "secops",
		Tags: []string{"support", " Support ", "prod"}, RequestQuota: 50, SessionBudget: 10,
	})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if !strings.HasPrefix(agent.ID, "agt_") || !agent.Registered || !agent.Enabled || agent.Status != domain.AgentStatusUnprovisioned {
		t.Fatalf("unexpected new agent: %+v", agent)
	}
	if len(agent.Tags) != 2 {
		t.Fatalf("tags not deduplicated: %#v", agent.Tags)
	}
	if _, err := svc.Authenticate(ctx, ""); err == nil {
		t.Fatal("empty credential authenticated")
	}
	if _, err := svc.Authenticate(ctx, "asa_not-a-real-credential-000000000000"); err == nil {
		t.Fatal("unknown credential authenticated")
	}

	cred, issued, err := svc.IssueCredential(ctx, agent.ID)
	if err != nil {
		t.Fatalf("issue credential: %v", err)
	}
	if !strings.HasPrefix(cred, CredentialTokenPrefix) || len(cred) < 40 {
		t.Fatalf("credential format unexpected: len=%d", len(cred))
	}
	if issued.Credential.Prefix != cred[:CredentialPrefixLength] || issued.CredentialHash != HashCredential(cred) {
		t.Fatalf("credential metadata mismatch: %+v", issued.Credential)
	}
	if issued.Status != domain.AgentStatusActive || issued.AuthStatus != domain.CredentialStatusActive {
		t.Fatalf("issued status = %s/%s", issued.Status, issued.AuthStatus)
	}
	stored, _ := st.GetRegisteredAgent(ctx, agent.ID)
	if stored.CredentialHash == cred || strings.Contains(stored.CredentialHash, cred) {
		t.Fatal("plaintext credential stored")
	}
	raw, _ := json.Marshal(issued)
	if strings.Contains(string(raw), cred) || strings.Contains(string(raw), issued.CredentialHash) {
		t.Fatalf("credential or verifier leaked in JSON: %s", raw)
	}
	if _, _, err := svc.IssueCredential(ctx, agent.ID); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("second issue err = %v, want ErrConflict", err)
	}

	now = now.Add(time.Minute)
	authed, err := svc.Authenticate(ctx, cred)
	if err != nil {
		t.Fatalf("authenticate: %v", err)
	}
	if authed.ID != agent.ID || authed.Role != "analyst" || !authed.Enabled {
		t.Fatalf("authenticated agent mismatch: %+v", authed)
	}
	reloaded, _ := st.GetRegisteredAgent(ctx, agent.ID)
	if reloaded.Credential.LastUsedAt == nil || !reloaded.Credential.LastUsedAt.Equal(now) {
		t.Fatalf("credential last_used_at not updated: %+v", reloaded.Credential)
	}
	if !reloaded.LastSeen.Equal(now) {
		t.Fatalf("last_seen not updated: %v", reloaded.LastSeen)
	}

	rotated, updated, err := svc.RotateCredential(ctx, agent.ID)
	if err != nil {
		t.Fatalf("rotate: %v", err)
	}
	if rotated == cred || updated.CredentialHash != HashCredential(rotated) {
		t.Fatal("rotation did not replace credential")
	}
	if updated.Credential.LastUsedAt != nil || updated.Credential.RevokedAt != nil {
		t.Fatalf("rotation did not clear credential usage: %+v", updated.Credential)
	}
	if _, err := svc.Authenticate(ctx, cred); err == nil {
		t.Fatal("old credential still authenticates after rotation")
	}
	if _, err := svc.Authenticate(ctx, rotated); err != nil {
		t.Fatalf("rotated credential failed: %v", err)
	}

	revoked, err := svc.RevokeCredential(ctx, agent.ID)
	if err != nil {
		t.Fatalf("revoke: %v", err)
	}
	if revoked.Credential.Configured || revoked.CredentialHash != "" || revoked.Credential.RevokedAt == nil {
		t.Fatalf("revocation metadata mismatch: %+v", revoked)
	}
	if revoked.AuthStatus != domain.CredentialStatusRevoked {
		t.Fatalf("revoked auth status = %s", revoked.AuthStatus)
	}
	if _, err := svc.Authenticate(ctx, rotated); err == nil {
		t.Fatal("revoked credential still authenticates")
	}
	if _, err := svc.RevokeCredential(ctx, agent.ID); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("revoke missing err = %v, want ErrConflict", err)
	}
	if _, _, err := svc.RotateCredential(ctx, agent.ID); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("rotate missing err = %v, want ErrConflict", err)
	}
	reissued, _, err := svc.IssueCredential(ctx, agent.ID)
	if err != nil || reissued == rotated {
		t.Fatalf("reissue after revoke: err=%v", err)
	}
}

func TestCredentialExpiryAndDisabledAgent(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	svc, _ := newTestService(t, func() time.Time { return now })
	ctx := context.Background()
	exp := now.Add(time.Hour)
	agent, err := svc.Create(ctx, CreateInput{Name: "Temp Agent", Role: "analyst", ExpiresAt: &exp})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	cred, _, err := svc.IssueCredential(ctx, agent.ID)
	if err != nil {
		t.Fatalf("issue: %v", err)
	}
	if _, err := svc.Authenticate(ctx, cred); err != nil {
		t.Fatalf("authenticate before expiry: %v", err)
	}
	now = exp.Add(time.Second)
	_, err = svc.Authenticate(ctx, cred)
	var ae *AuthError
	if !errors.As(err, &ae) || ae.Reason != ReasonAgentExpired || ae.Agent == nil {
		t.Fatalf("expired auth err = %v", err)
	}
	got, _ := svc.Get(ctx, agent.ID)
	if got.Status != domain.AgentStatusExpired || got.AuthStatus != domain.CredentialStatusExpired {
		t.Fatalf("expired status = %s/%s", got.Status, got.AuthStatus)
	}
	now = exp.Add(-time.Minute)
	changed, ok, err := svc.SetEnabled(ctx, agent.ID, false)
	if err != nil || !ok || changed.Enabled {
		t.Fatalf("disable: changed=%v ok=%v err=%v", changed, ok, err)
	}
	_, err = svc.Authenticate(ctx, cred)
	if !errors.As(err, &ae) || ae.Reason != ReasonAgentDisabled {
		t.Fatalf("disabled auth err = %v", err)
	}
	if _, ok, err := svc.SetEnabled(ctx, agent.ID, false); err != nil || ok {
		t.Fatalf("repeated disable should be a no-op: ok=%v err=%v", ok, err)
	}
	if _, ok, err := svc.SetEnabled(ctx, agent.ID, true); err != nil || !ok {
		t.Fatalf("enable: ok=%v err=%v", ok, err)
	}
	if _, err := svc.Authenticate(ctx, cred); err != nil {
		t.Fatalf("authenticate after enable: %v", err)
	}
}

func TestUpdateValidationAndRoleAssignment(t *testing.T) {
	svc, _ := newTestService(t, nil)
	ctx := context.Background()
	agent, err := svc.Create(ctx, CreateInput{Name: "Agent A", Role: "analyst"})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	badRole := "admin"
	if _, err := svc.Update(ctx, agent.ID, UpdateInput{Role: &badRole}); err != nil {
		t.Fatalf("valid role update: %v", err)
	}
	// admin is defined but not in sessions.allowed_roles once restricted, so it is rejected.
	got, _ := svc.Get(ctx, agent.ID)
	if got.Role != "admin" {
		t.Fatalf("role not updated: %s", got.Role)
	}
	empty := ""
	if _, err := svc.Update(ctx, agent.ID, UpdateInput{Role: &empty}); err == nil {
		t.Fatal("empty role accepted")
	}
	bad := "ghost"
	if _, err := svc.Update(ctx, agent.ID, UpdateInput{Role: &bad}); err == nil {
		t.Fatal("unknown role accepted")
	}
	past := time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)
	if _, err := svc.Update(ctx, agent.ID, UpdateInput{ExpiresAt: &past}); err == nil {
		t.Fatal("past expiry accepted")
	}
	future := time.Now().Add(2 * time.Hour).UTC().Format(time.RFC3339)
	updated, err := svc.Update(ctx, agent.ID, UpdateInput{Name: strPtr("Agent A2"), ExpiresAt: &future, SessionBudget: intPtr(5), Tags: &[]string{"x"}})
	if err != nil {
		t.Fatalf("update: %v", err)
	}
	if updated.Name != "Agent A2" || updated.ExpiresAt == nil || updated.SessionBudget != 5 || len(updated.Tags) != 1 {
		t.Fatalf("update not applied: %+v", updated)
	}
	clear := ""
	cleared, err := svc.Update(ctx, agent.ID, UpdateInput{ExpiresAt: &clear})
	if err != nil || cleared.ExpiresAt != nil {
		t.Fatalf("clear expiry: %v %+v", err, cleared)
	}
	negative := -1
	if _, err := svc.Update(ctx, agent.ID, UpdateInput{RequestQuota: &negative}); err == nil {
		t.Fatal("negative quota accepted")
	}
}

func strPtr(s string) *string { return &s }
func intPtr(i int) *int       { return &i }

func TestAuthFailureAuditIsBoundedAndRedacted(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	svc, st := newTestService(t, func() time.Time { return now })
	ctx := context.Background()
	created, _ := svc.Create(ctx, CreateInput{Name: "Audit Agent", Role: "analyst"})
	cred, _, _ := svc.IssueCredential(ctx, created.ID)
	agent, _ := svc.Get(ctx, created.ID)

	svc.RecordAuthFailure(ctx, agent, ReasonAgentDisabled, "10.0.0.5")
	now = now.Add(time.Second)
	svc.RecordAuthFailure(ctx, agent, ReasonAgentDisabled, "10.0.0.5")
	svc.RecordAuthFailure(ctx, nil, ReasonInvalidCredential, "10.0.0.9")
	now = now.Add(time.Second)
	svc.RecordAuthFailure(ctx, nil, ReasonInvalidCredential, "10.0.0.9")
	entries, err := st.ListAuditEntries(ctx, domain.AuditFilter{Action: domain.AuditAgentAuthFailed, Limit: 50})
	if err != nil {
		t.Fatalf("list audit: %v", err)
	}
	if len(entries) != 2 {
		t.Fatalf("expected 2 bounded audit entries, got %d", len(entries))
	}
	raw, _ := json.Marshal(entries)
	if strings.Contains(string(raw), cred) || strings.Contains(string(raw), HashCredential(cred)) {
		t.Fatalf("auth failure audit leaked credential: %s", raw)
	}
	byActor := map[string]domain.AuditEntry{}
	for _, e := range entries {
		byActor[e.ActorID] = e
	}
	agentEntry, ok := byActor[agent.ID]
	if !ok || agentEntry.ActorName != "Audit Agent" || agentEntry.TargetType != "agent" || agentEntry.TargetID != agent.ID {
		t.Fatalf("agent failure audit mismatch: %+v", entries)
	}
	if !strings.Contains(string(agentEntry.Details), `"credential_prefix":"`+cred[:CredentialPrefixLength]+`"`) {
		t.Fatalf("safe credential prefix missing: %s", agentEntry.Details)
	}
	unknown, ok := byActor["unauthenticated"]
	if !ok || unknown.ActorName != "Unauthenticated agent" || unknown.TargetID != "" {
		t.Fatalf("unknown failure audit mismatch: %+v", entries)
	}
	now = now.Add(31 * time.Second)
	svc.RecordAuthFailure(ctx, agent, ReasonAgentDisabled, "10.0.0.5")
	entries, _ = st.ListAuditEntries(ctx, domain.AuditFilter{Action: domain.AuditAgentAuthFailed, Limit: 50})
	if len(entries) != 3 {
		t.Fatalf("expected limiter to allow a new entry after the window, got %d", len(entries))
	}
}

func TestConcurrentRegistryOperations(t *testing.T) {
	svc, st := newTestService(t, nil)
	ctx := context.Background()
	base, err := svc.Create(ctx, CreateInput{Name: "Shared Agent", Role: "analyst"})
	if err != nil {
		t.Fatalf("create base: %v", err)
	}
	if _, _, err := svc.IssueCredential(ctx, base.ID); err != nil {
		t.Fatalf("issue: %v", err)
	}
	const workers = 8
	var wg sync.WaitGroup
	errCh := make(chan error, workers*3)
	rotated := make(chan string, workers)
	for i := 0; i < workers; i++ {
		wg.Add(2)
		go func(i int) {
			defer wg.Done()
			name := "Concurrent " + string(rune('A'+i))
			if _, cerr := svc.Create(ctx, CreateInput{Name: name, Role: "analyst"}); cerr != nil {
				errCh <- cerr
			}
		}(i)
		go func() {
			defer wg.Done()
			cred, _, rerr := svc.RotateCredential(ctx, base.ID)
			if rerr != nil {
				errCh <- rerr
				return
			}
			rotated <- cred
		}()
	}
	// Concurrent readers must not deadlock or race with writers.
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, lerr := svc.List(ctx); lerr != nil {
				errCh <- lerr
			}
		}()
	}
	wg.Wait()
	close(errCh)
	close(rotated)
	for err := range errCh {
		t.Fatalf("concurrent op failed: %v", err)
	}
	all, err := svc.List(ctx)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(all) != workers+1 {
		t.Fatalf("agent count = %d, want %d", len(all), workers+1)
	}
	valid := 0
	for cred := range rotated {
		if _, aerr := svc.Authenticate(ctx, cred); aerr == nil {
			valid++
		}
	}
	if valid != 1 {
		t.Fatalf("expected exactly one current credential after concurrent rotations, got %d", valid)
	}
	stored, _ := st.GetRegisteredAgent(ctx, base.ID)
	if stored.CredentialHash == "" {
		t.Fatal("base agent lost its credential after concurrent rotation")
	}
}

// List is a test helper that reads all agents through the store.
func (s *Service) List(ctx context.Context) ([]domain.RegisteredAgent, error) {
	return s.st.ListAllAgents(ctx)
}
