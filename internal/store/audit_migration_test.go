package store

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"
	"time"

	"github.com/TheEnf0rcer/agentscope/internal/domain"
)

// TestLegacyAuditRowsAreMarkedUnverified simulates a database created before the
// identity columns existed. After migration, historical actors must be visible but
// marked as legacy and unverified, while new trusted writes are verified.
func TestLegacyAuditRowsAreMarkedUnverified(t *testing.T) {
	path := filepath.Join(t.TempDir(), "legacy.db")
	raw, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatalf("open raw db: %v", err)
	}
	if _, err := raw.Exec(`CREATE TABLE audit_log (
		id TEXT PRIMARY KEY, timestamp TEXT NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL,
		target_type TEXT NOT NULL DEFAULT '', target_id TEXT NOT NULL DEFAULT '',
		summary TEXT NOT NULL DEFAULT '', details TEXT NOT NULL DEFAULT '{}'
	)`); err != nil {
		t.Fatalf("create legacy audit_log: %v", err)
	}
	if _, err := raw.Exec(`INSERT INTO audit_log (id, timestamp, actor, action, target_type, target_id, summary, details)
		VALUES ('aud_legacy_1', '2026-12-20T10:00:00Z', 'old-operator', 'auth.login', 'operator', 'old-operator', 'Legacy sign in', '{}')`); err != nil {
		t.Fatalf("insert legacy row: %v", err)
	}
	if err := raw.Close(); err != nil {
		t.Fatalf("close raw db: %v", err)
	}

	st, err := OpenSQLite(path)
	if err != nil {
		t.Fatalf("migrate legacy db: %v", err)
	}
	defer st.Close()
	ctx := context.Background()
	items, err := st.ListAuditEntries(ctx, domain.AuditFilter{Action: domain.AuditLogin, Limit: 10})
	if err != nil || len(items) != 1 {
		t.Fatalf("list legacy audit: len=%d err=%v", len(items), err)
	}
	legacy := items[0]
	if legacy.Actor != "old-operator" || legacy.ActorID != "old-operator" || legacy.ActorName != "old-operator" {
		t.Fatalf("legacy actor fields = %+v", legacy)
	}
	if legacy.ActorVerified || legacy.ActorSource != domain.ActorSourceLegacy {
		t.Fatalf("legacy identity verified=%v source=%q, want false/%q", legacy.ActorVerified, legacy.ActorSource, domain.ActorSourceLegacy)
	}

	now := time.Now().UTC()
	if err := st.CreateAuditEntry(ctx, &domain.AuditEntry{
		ID: "aud_new_1", Timestamp: now, Actor: "alice", ActorID: "alice", ActorName: "alice",
		ActorVerified: true, ActorSource: domain.ActorSourceOperatorSess, Action: domain.AuditLogin,
		TargetType: "operator", TargetID: "alice", Summary: "Signed in",
	}); err != nil {
		t.Fatalf("create new audit: %v", err)
	}
	newest, err := st.ListAuditEntries(ctx, domain.AuditFilter{Action: domain.AuditLogin, Limit: 10})
	if err != nil || len(newest) != 2 {
		t.Fatalf("list audit after write: len=%d err=%v", len(newest), err)
	}
	if newest[0].ID != "aud_new_1" || !newest[0].ActorVerified || newest[0].ActorSource != domain.ActorSourceOperatorSess {
		t.Fatalf("new audit identity = %+v", newest[0])
	}
}
