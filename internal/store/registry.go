package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/TheEnf0rcer/agentscope/internal/domain"
)

const agentCols = `id, name, description, registered, enabled, role, owner, expires_at, request_quota, session_budget, tags,
 credential_hash, credential_prefix, credential_created_at, credential_last_used_at, credential_revoked_at,
 created_at, first_seen, last_seen, session_count`

func optTime(s string) *time.Time {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	t := domain.ParseTime(s)
	if t.IsZero() {
		return nil
	}
	return &t
}

func scanAgent(sc rowScanner) (*domain.RegisteredAgent, error) {
	var a domain.RegisteredAgent
	var registered, enabled int
	var expires, credCreated, credUsed, credRevoked, created, first, last, tags string
	if err := sc.Scan(&a.ID, &a.Name, &a.Description, &registered, &enabled, &a.Role, &a.Owner, &expires,
		&a.RequestQuota, &a.SessionBudget, &tags, &a.CredentialHash, &a.Credential.Prefix, &credCreated, &credUsed,
		&credRevoked, &created, &first, &last, &a.SessionCount); err != nil {
		return nil, err
	}
	a.Registered = registered == 1
	a.Enabled = enabled == 1
	a.Tags = []string{}
	if strings.TrimSpace(tags) != "" {
		_ = json.Unmarshal([]byte(tags), &a.Tags)
		if a.Tags == nil {
			a.Tags = []string{}
		}
	}
	a.ExpiresAt = optTime(expires)
	a.CreatedAt = optTime(created)
	a.FirstSeen = domain.ParseTime(first)
	a.LastSeen = optTime(last)
	a.Credential = domain.AgentCredentialMeta{
		Configured: a.CredentialHash != "", Prefix: a.Credential.Prefix,
		CreatedAt: optTime(credCreated), LastUsedAt: optTime(credUsed), RevokedAt: optTime(credRevoked),
	}
	return &a, nil
}

func tagsJSON(tags []string) string {
	if tags == nil {
		tags = []string{}
	}
	b, err := json.Marshal(tags)
	if err != nil {
		return "[]"
	}
	return string(b)
}

func optTimeStr(t *time.Time) string {
	if t == nil || t.IsZero() {
		return ""
	}
	return domain.FormatTime(*t)
}

// CreateRegisteredAgent inserts a new registered agent. A duplicate id or credential hash returns ErrConflict.
func (s *SQLite) CreateRegisteredAgent(ctx context.Context, a *domain.RegisteredAgent) error {
	if a == nil || strings.TrimSpace(a.ID) == "" {
		return errors.New("agent id is required")
	}
	now := time.Now().UTC()
	if a.CreatedAt == nil || a.CreatedAt.IsZero() {
		a.CreatedAt = &now
	}
	if a.FirstSeen.IsZero() {
		a.FirstSeen = *a.CreatedAt
	}
	if a.LastSeen == nil || a.LastSeen.IsZero() {
		last := *a.CreatedAt
		if a.FirstSeen.After(last) {
			last = a.FirstSeen
		}
		a.LastSeen = &last
	}
	a.Registered = true
	_, err := s.db.ExecContext(ctx, `INSERT INTO agents (`+agentCols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		a.ID, a.Name, a.Description, 1, intBool(a.Enabled), a.Role, a.Owner, optTimeStr(a.ExpiresAt), a.RequestQuota, a.SessionBudget,
		tagsJSON(a.Tags), a.CredentialHash, a.Credential.Prefix, optTimeStr(a.Credential.CreatedAt), optTimeStr(a.Credential.LastUsedAt),
		optTimeStr(a.Credential.RevokedAt), optTimeStr(a.CreatedAt), domain.FormatTime(a.FirstSeen), domain.FormatTime(*a.LastSeen), a.SessionCount)
	if err != nil {
		lower := strings.ToLower(err.Error())
		if strings.Contains(lower, "unique") || strings.Contains(lower, "constraint") {
			return ErrConflict
		}
		return err
	}
	return nil
}

// UpdateRegisteredAgent updates editable registry fields for a registered agent.
func (s *SQLite) UpdateRegisteredAgent(ctx context.Context, a *domain.RegisteredAgent) error {
	if a == nil || strings.TrimSpace(a.ID) == "" {
		return errors.New("agent id is required")
	}
	res, err := s.db.ExecContext(ctx, `UPDATE agents SET name=?, description=?, enabled=?, role=?, owner=?, expires_at=?,
		request_quota=?, session_budget=?, tags=? WHERE id=? AND registered=1`,
		a.Name, a.Description, intBool(a.Enabled), a.Role, a.Owner, optTimeStr(a.ExpiresAt), a.RequestQuota, a.SessionBudget, tagsJSON(a.Tags), a.ID)
	if err != nil {
		return err
	}
	return requireRow(res)
}

// GetRegisteredAgent returns a registered agent by immutable id.
func (s *SQLite) GetRegisteredAgent(ctx context.Context, id string) (*domain.RegisteredAgent, error) {
	a, err := scanAgent(s.db.QueryRowContext(ctx, `SELECT `+agentCols+` FROM agents WHERE id = ? AND registered = 1`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return a, err
}

// GetAgentRecord returns a registered or observed agent row by id.
func (s *SQLite) GetAgentRecord(ctx context.Context, id string) (*domain.RegisteredAgent, error) {
	a, err := scanAgent(s.db.QueryRowContext(ctx, `SELECT `+agentCols+` FROM agents WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return a, err
}

// GetAgentByCredentialHash returns the registered agent that owns a credential verifier.
func (s *SQLite) GetAgentByCredentialHash(ctx context.Context, hash string) (*domain.RegisteredAgent, error) {
	if strings.TrimSpace(hash) == "" {
		return nil, ErrNotFound
	}
	a, err := scanAgent(s.db.QueryRowContext(ctx, `SELECT `+agentCols+` FROM agents WHERE credential_hash = ? AND registered = 1`, hash))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return a, err
}

// ListRegisteredAgents returns only configured registry agents, ordered by name.
func (s *SQLite) ListRegisteredAgents(ctx context.Context) ([]domain.RegisteredAgent, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+agentCols+` FROM agents WHERE registered = 1 ORDER BY LOWER(name) ASC, id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.RegisteredAgent{}
	for rows.Next() {
		a, err := scanAgent(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *a)
	}
	return out, rows.Err()
}

// ListAllAgents returns registered agents first, then observed unregistered agents.
func (s *SQLite) ListAllAgents(ctx context.Context) ([]domain.RegisteredAgent, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+agentCols+` FROM agents ORDER BY registered DESC, CASE WHEN registered = 1 THEN LOWER(name) END ASC, last_seen DESC, id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.RegisteredAgent{}
	for rows.Next() {
		a, err := scanAgent(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *a)
	}
	return out, rows.Err()
}

// SetAgentCredential stores a new credential verifier, replacing any prior verifier.
func (s *SQLite) SetAgentCredential(ctx context.Context, id, hash, prefix string, at time.Time) error {
	res, err := s.db.ExecContext(ctx, `UPDATE agents SET credential_hash=?, credential_prefix=?, credential_created_at=?,
		credential_last_used_at='', credential_revoked_at='' WHERE id=? AND registered=1`,
		hash, prefix, domain.FormatTime(at), id)
	if err != nil {
		return err
	}
	return requireRow(res)
}

// RevokeAgentCredential clears the credential verifier and records the revocation time.
func (s *SQLite) RevokeAgentCredential(ctx context.Context, id string, at time.Time) error {
	res, err := s.db.ExecContext(ctx, `UPDATE agents SET credential_hash='', credential_prefix='', credential_revoked_at=?
		WHERE id=? AND registered=1`, domain.FormatTime(at), id)
	if err != nil {
		return err
	}
	return requireRow(res)
}

// TouchAgentCredential updates the credential last-used time.
func (s *SQLite) TouchAgentCredential(ctx context.Context, id string, at time.Time) error {
	_, err := s.db.ExecContext(ctx, `UPDATE agents SET credential_last_used_at=? WHERE id=? AND credential_hash <> ''`, domain.FormatTime(at), id)
	return err
}

// TouchAgentSeen advances last_seen for a registered agent.
func (s *SQLite) TouchAgentSeen(ctx context.Context, id string, at time.Time) error {
	_, err := s.db.ExecContext(ctx, `UPDATE agents SET last_seen = CASE WHEN ? > last_seen THEN ? ELSE last_seen END WHERE id=? AND registered=1`,
		domain.FormatTime(at), domain.FormatTime(at), id)
	return err
}

// CountAgentRequestsSince counts traffic rows for an agent since a time.
func (s *SQLite) CountAgentRequestsSince(ctx context.Context, agentID string, since time.Time) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM traffic WHERE agent_id = ? AND timestamp >= ?`, agentID, domain.FormatTime(since)).Scan(&n)
	return n, err
}

// CountAgentSessionToolCalls counts tool-call traffic rows for an agent session.
func (s *SQLite) CountAgentSessionToolCalls(ctx context.Context, agentID, sessionID string) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM traffic WHERE agent_id = ? AND session_id = ? AND is_tool_call = 1`, agentID, sessionID).Scan(&n)
	return n, err
}

// AgentStats returns backend-computed counters for the detail view.
func (s *SQLite) AgentStats(ctx context.Context, agentID string) (domain.AgentStats, error) {
	var st domain.AgentStats
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*), COALESCE(SUM(CASE WHEN is_tool_call = 1 THEN 1 ELSE 0 END), 0),
		COALESCE(SUM(CASE WHEN policy_disposition = 'blocked' THEN 1 ELSE 0 END), 0) FROM traffic WHERE agent_id = ?`, agentID).
		Scan(&st.TrafficTotal, &st.ToolCalls, &st.BlockedCalls)
	if err != nil {
		return st, err
	}
	err = s.db.QueryRowContext(ctx, `SELECT COUNT(*), COALESCE(SUM(CASE WHEN status IN ('open','triaged') THEN 1 ELSE 0 END), 0)
		FROM findings WHERE agent_id = ?`, agentID).Scan(&st.FindingsTotal, &st.OpenFindings)
	return st, err
}

func requireRow(res sql.Result) error {
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// ---------- permission snapshots ----------

const permSnapshotCols = `id, created_at, policy_version, policy_mode, previous_policy_version, trigger, actor_id, actor_name, agent_id, changes`

const permSnapshotMatrixCols = `id, created_at, policy_version, policy_mode, previous_policy_version, trigger, actor_id, actor_name, agent_id, matrix, changes`

// CreatePermissionSnapshot stores a versioned permission matrix snapshot and its drift.
func (s *SQLite) CreatePermissionSnapshot(ctx context.Context, snap *domain.PermissionSnapshot) error {
	if snap == nil || strings.TrimSpace(snap.ID) == "" {
		return errors.New("snapshot id is required")
	}
	changes := snap.Changes
	if changes == nil {
		changes = []domain.PermissionChange{}
	}
	changesRaw, err := json.Marshal(changes)
	if err != nil {
		return err
	}
	matrix := "{}"
	if len(snap.Matrix) > 0 {
		matrix = string(snap.Matrix)
	}
	_, err = s.db.ExecContext(ctx, `INSERT INTO permission_snapshots
		(id, created_at, policy_version, policy_mode, previous_policy_version, trigger, actor_id, actor_name, agent_id, matrix, changes)
		VALUES (?,?,?,?,?,?,?,?,?,?,?)`,
		snap.ID, domain.FormatTime(nowOr(snap.CreatedAt)), snap.PolicyVersion, snap.PolicyMode, snap.PreviousPolicyVersion,
		snap.Trigger, snap.ActorID, snap.ActorName, snap.AgentID, matrix, string(changesRaw))
	return err
}

// LatestPermissionSnapshot returns the newest snapshot including its stored matrix.
func (s *SQLite) LatestPermissionSnapshot(ctx context.Context) (*domain.PermissionSnapshot, error) {
	row := s.db.QueryRowContext(ctx, `SELECT id, created_at, policy_version, policy_mode, previous_policy_version, trigger,
		actor_id, actor_name, agent_id, matrix, changes FROM permission_snapshots ORDER BY created_at DESC, id DESC LIMIT 1`)
	snap, err := scanSnapshotRow(row, true)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return snap, err
}

// GetPermissionSnapshot returns one snapshot including its drift changes.
func (s *SQLite) GetPermissionSnapshot(ctx context.Context, id string) (*domain.PermissionSnapshot, error) {
	row := s.db.QueryRowContext(ctx, `SELECT `+permSnapshotMatrixCols+` FROM permission_snapshots WHERE id = ?`, id)
	snap, err := scanSnapshotRow(row, true)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return snap, err
}

// ListPermissionSnapshots returns newest snapshots first with their drift changes.
func (s *SQLite) ListPermissionSnapshots(ctx context.Context, limit int) ([]domain.PermissionSnapshot, error) {
	if limit <= 0 {
		limit = 20
	}
	if limit > 100 {
		limit = 100
	}
	rows, err := s.db.QueryContext(ctx, `SELECT `+permSnapshotCols+` FROM permission_snapshots ORDER BY created_at DESC, id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.PermissionSnapshot{}
	for rows.Next() {
		snap, err := scanSnapshotRow(rows, false)
		if err != nil {
			return nil, err
		}
		out = append(out, *snap)
	}
	return out, rows.Err()
}

func scanSnapshotRow(sc rowScanner, withMatrix bool) (*domain.PermissionSnapshot, error) {
	var snap domain.PermissionSnapshot
	var created, changes, matrix string
	if withMatrix {
		if err := sc.Scan(&snap.ID, &created, &snap.PolicyVersion, &snap.PolicyMode, &snap.PreviousPolicyVersion, &snap.Trigger,
			&snap.ActorID, &snap.ActorName, &snap.AgentID, &matrix, &changes); err != nil {
			return nil, err
		}
		if strings.TrimSpace(matrix) != "" {
			snap.Matrix = json.RawMessage(matrix)
		}
	} else {
		if err := sc.Scan(&snap.ID, &created, &snap.PolicyVersion, &snap.PolicyMode, &snap.PreviousPolicyVersion, &snap.Trigger,
			&snap.ActorID, &snap.ActorName, &snap.AgentID, &changes); err != nil {
			return nil, err
		}
	}
	snap.CreatedAt = domain.ParseTime(created)
	snap.Changes = []domain.PermissionChange{}
	if strings.TrimSpace(changes) != "" {
		_ = json.Unmarshal([]byte(changes), &snap.Changes)
		if snap.Changes == nil {
			snap.Changes = []domain.PermissionChange{}
		}
	}
	snap.Counts = SummarizeChanges(snap.Changes)
	return &snap, nil
}

// SummarizeChanges counts drift entries by kind for API summaries.
func SummarizeChanges(changes []domain.PermissionChange) map[string]int {
	counts := map[string]int{
		domain.DriftNewlyAllowed: 0, domain.DriftNewlyDenied: 0, domain.DriftNewlyRequireApproval: 0,
		domain.DriftApprovalRemoved: 0, domain.DriftConditionalChanged: 0, domain.DriftUnknown: 0, "total": 0,
	}
	for _, c := range changes {
		counts[c.Kind]++
		counts["total"]++
	}
	return counts
}
