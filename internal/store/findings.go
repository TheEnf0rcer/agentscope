package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/TheEnf0rcer/agentscope/internal/domain"
	"github.com/TheEnf0rcer/agentscope/internal/ids"
)

const findingCols = `id, fingerprint, title, category, severity, confidence, description, component, agent_id, trace_id, evidence, expected_behavior, observed_behavior, remediation, status, first_seen, last_seen, occurrences, source`

func scanFinding(sc rowScanner) (*domain.Finding, error) {
	var f domain.Finding
	var evidence, first, last string
	if err := sc.Scan(&f.ID, &f.Fingerprint, &f.Title, &f.Category, &f.Severity, &f.Confidence, &f.Description, &f.Component, &f.AgentID, &f.TraceID, &evidence,
		&f.ExpectedBehavior, &f.ObservedBehavior, &f.Remediation, &f.Status, &first, &last, &f.Occurrences, &f.Source); err != nil {
		return nil, err
	}
	if strings.TrimSpace(evidence) == "" {
		evidence = "{}"
	}
	f.Evidence = json.RawMessage(evidence)
	f.FirstSeen = domain.ParseTime(first)
	f.LastSeen = domain.ParseTime(last)
	return &f, nil
}

// UpsertFinding inserts or deduplicates by fingerprint. It returns the stored finding and
// whether it was created. Resolved or false-positive findings reopen when seen again.
func (s *SQLite) UpsertFinding(ctx context.Context, in *domain.Finding) (*domain.Finding, bool, error) {
	if in == nil {
		return nil, false, errors.New("finding is required")
	}
	now := time.Now().UTC()
	if in.FirstSeen.IsZero() {
		in.FirstSeen = now
	}
	if in.LastSeen.IsZero() {
		in.LastSeen = in.FirstSeen
	}
	if in.Status == "" {
		in.Status = domain.FindingOpen
	}
	if in.Fingerprint == "" {
		sum := sha256.Sum256([]byte(in.Category + "\x00" + in.Component + "\x00" + in.Title))
		in.Fingerprint = hex.EncodeToString(sum[:])
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, false, err
	}
	defer tx.Rollback()
	existing, err := scanFinding(tx.QueryRowContext(ctx, `SELECT `+findingCols+` FROM findings WHERE fingerprint = ?`, in.Fingerprint))
	switch {
	case errors.Is(err, sql.ErrNoRows):
		if in.ID == "" {
			in.ID = ids.New("fnd")
		}
		if in.Occurrences < 1 {
			in.Occurrences = 1
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO findings (`+findingCols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
			in.ID, in.Fingerprint, in.Title, in.Category, in.Severity, in.Confidence, in.Description, in.Component, in.AgentID, in.TraceID,
			ensureJSON(in.Evidence, "{}"), in.ExpectedBehavior, in.ObservedBehavior, in.Remediation, in.Status,
			domain.FormatTime(in.FirstSeen), domain.FormatTime(in.LastSeen), in.Occurrences, in.Source); err != nil {
			return nil, false, err
		}
		if err := tx.Commit(); err != nil {
			return nil, false, err
		}
		return in, true, nil
	case err != nil:
		return nil, false, err
	default:
		existing.Occurrences++
		if in.LastSeen.After(existing.LastSeen) {
			existing.LastSeen = in.LastSeen
		}
		if in.FirstSeen.Before(existing.FirstSeen) {
			existing.FirstSeen = in.FirstSeen
		}
		existing.Title = firstNonEmpty(in.Title, existing.Title)
		existing.Severity = firstNonEmpty(in.Severity, existing.Severity)
		existing.Confidence = firstNonEmpty(in.Confidence, existing.Confidence)
		existing.Description = firstNonEmpty(in.Description, existing.Description)
		existing.Component = firstNonEmpty(in.Component, existing.Component)
		existing.AgentID = firstNonEmpty(in.AgentID, existing.AgentID)
		existing.TraceID = firstNonEmpty(in.TraceID, existing.TraceID)
		existing.ExpectedBehavior = firstNonEmpty(in.ExpectedBehavior, existing.ExpectedBehavior)
		existing.ObservedBehavior = firstNonEmpty(in.ObservedBehavior, existing.ObservedBehavior)
		existing.Remediation = firstNonEmpty(in.Remediation, existing.Remediation)
		existing.Source = firstNonEmpty(in.Source, existing.Source)
		if len(strings.TrimSpace(string(in.Evidence))) > 0 {
			existing.Evidence = in.Evidence
		}
		if existing.Status == domain.FindingResolved || existing.Status == domain.FindingFalsePos {
			existing.Status = domain.FindingOpen
		}
		if _, err := tx.ExecContext(ctx, `UPDATE findings SET title=?, severity=?, confidence=?, description=?, component=?, agent_id=?, trace_id=?, evidence=?, expected_behavior=?, observed_behavior=?, remediation=?, status=?, first_seen=?, last_seen=?, occurrences=?, source=? WHERE id=?`,
			existing.Title, existing.Severity, existing.Confidence, existing.Description, existing.Component, existing.AgentID, existing.TraceID, ensureJSON(existing.Evidence, "{}"),
			existing.ExpectedBehavior, existing.ObservedBehavior, existing.Remediation, existing.Status,
			domain.FormatTime(existing.FirstSeen), domain.FormatTime(existing.LastSeen), existing.Occurrences, existing.Source, existing.ID); err != nil {
			return nil, false, err
		}
		if err := tx.Commit(); err != nil {
			return nil, false, err
		}
		return existing, false, nil
	}
}

func firstNonEmpty(a, b string) string {
	if strings.TrimSpace(a) != "" {
		return a
	}
	return b
}

func (s *SQLite) GetFinding(ctx context.Context, id string) (*domain.Finding, error) {
	f, err := scanFinding(s.db.QueryRowContext(ctx, `SELECT `+findingCols+` FROM findings WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return f, err
}

func (s *SQLite) UpdateFindingStatus(ctx context.Context, id, status string) (*domain.Finding, error) {
	if !domain.ValidFindingStatus(status) {
		return nil, errors.New("invalid finding status")
	}
	res, err := s.db.ExecContext(ctx, `UPDATE findings SET status = ? WHERE id = ?`, status, id)
	if err != nil {
		return nil, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return nil, ErrNotFound
	}
	return s.GetFinding(ctx, id)
}

func findingWhere(f domain.FindingFilter) (string, []any) {
	conds := []string{"1=1"}
	var args []any
	if f.Severity != "" {
		conds = append(conds, "severity = ?")
		args = append(args, f.Severity)
	}
	if f.Status != "" {
		conds = append(conds, "status = ?")
		args = append(args, f.Status)
	}
	if f.Category != "" {
		conds = append(conds, "category = ?")
		args = append(args, f.Category)
	}
	if agent := strings.TrimSpace(f.AgentID); agent != "" {
		conds = append(conds, "agent_id = ?")
		args = append(args, agent)
	}
	if trace := strings.TrimSpace(f.TraceID); trace != "" {
		conds = append(conds, "trace_id = ?")
		args = append(args, trace)
	}
	if q := strings.ToLower(strings.TrimSpace(f.Q)); q != "" {
		like := "%" + q + "%"
		conds = append(conds, "(LOWER(title) LIKE ? OR LOWER(description) LIKE ? OR LOWER(component) LIKE ? OR LOWER(category) LIKE ? OR LOWER(id) LIKE ?)")
		args = append(args, like, like, like, like, like)
	}
	return " WHERE " + strings.Join(conds, " AND "), args
}

const findingOrder = ` ORDER BY CASE severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END DESC, last_seen DESC, id ASC`

func (s *SQLite) ListFindings(ctx context.Context, f domain.FindingFilter) ([]domain.Finding, error) {
	limit := f.Limit
	if limit <= 0 {
		limit = 200
	}
	if limit > 1000 {
		limit = 1000
	}
	offset := f.Offset
	if offset < 0 {
		offset = 0
	}
	where, args := findingWhere(f)
	rows, err := s.db.QueryContext(ctx, `SELECT `+findingCols+` FROM findings`+where+findingOrder+` LIMIT ? OFFSET ?`, append(args, limit, offset)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.Finding{}
	for rows.Next() {
		item, err := scanFinding(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *item)
	}
	return out, rows.Err()
}

func (s *SQLite) CountFindings(ctx context.Context, f domain.FindingFilter) (int, error) {
	where, args := findingWhere(f)
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM findings`+where, args...).Scan(&n)
	return n, err
}

// ---------- lab ----------

func (s *SQLite) CreateLabRun(ctx context.Context, run *domain.LabRun, results []domain.LabResult) error {
	if run.ID == "" {
		return errors.New("lab run id is required")
	}
	if run.StartedAt.IsZero() {
		run.StartedAt = time.Now().UTC()
	}
	if run.FinishedAt.IsZero() {
		run.FinishedAt = run.StartedAt
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `INSERT INTO lab_runs (id, started_at, finished_at, total, passed, failed, pass_rate, triggered_by) VALUES (?,?,?,?,?,?,?,?)`,
		run.ID, domain.FormatTime(run.StartedAt), domain.FormatTime(run.FinishedAt), run.Total, run.Passed, run.Failed, run.PassRate, run.TriggeredBy); err != nil {
		return err
	}
	for i, r := range results {
		if r.ID == "" {
			r.ID = ids.New("lbr")
		}
		if r.RunID == "" {
			r.RunID = run.ID
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO lab_results (id, run_id, test_key, name, category, description, expected_behavior, observed_behavior, status, severity, duration_ms, evidence, ord) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)`,
			r.ID, r.RunID, r.TestKey, r.Name, r.Category, r.Description, r.ExpectedBehavior, r.ObservedBehavior, r.Status, r.Severity, r.DurationMS, ensureJSON(r.Evidence, "{}"), i); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func scanLabResult(sc rowScanner) (*domain.LabResult, error) {
	var r domain.LabResult
	var evidence string
	if err := sc.Scan(&r.ID, &r.RunID, &r.TestKey, &r.Name, &r.Category, &r.Description, &r.ExpectedBehavior, &r.ObservedBehavior, &r.Status, &r.Severity, &r.DurationMS, &evidence); err != nil {
		return nil, err
	}
	if strings.TrimSpace(evidence) == "" {
		evidence = "{}"
	}
	r.Evidence = json.RawMessage(evidence)
	return &r, nil
}

func (s *SQLite) LatestLabRun(ctx context.Context) (*domain.LabRun, []domain.LabResult, error) {
	run := &domain.LabRun{}
	var started, finished string
	err := s.db.QueryRowContext(ctx, `SELECT id, started_at, finished_at, total, passed, failed, pass_rate, triggered_by FROM lab_runs ORDER BY started_at DESC, id DESC LIMIT 1`).
		Scan(&run.ID, &started, &finished, &run.Total, &run.Passed, &run.Failed, &run.PassRate, &run.TriggeredBy)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, []domain.LabResult{}, nil
	}
	if err != nil {
		return nil, nil, err
	}
	run.StartedAt = domain.ParseTime(started)
	run.FinishedAt = domain.ParseTime(finished)
	rows, err := s.db.QueryContext(ctx, `SELECT id, run_id, test_key, name, category, description, expected_behavior, observed_behavior, status, severity, duration_ms, evidence FROM lab_results WHERE run_id = ? ORDER BY ord ASC, id ASC`, run.ID)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	results := []domain.LabResult{}
	for rows.Next() {
		r, err := scanLabResult(rows)
		if err != nil {
			return nil, nil, err
		}
		results = append(results, *r)
	}
	return run, results, rows.Err()
}

func (s *SQLite) ListLabRuns(ctx context.Context, limit int) ([]domain.LabRun, error) {
	if limit <= 0 {
		limit = 20
	}
	rows, err := s.db.QueryContext(ctx, `SELECT id, started_at, finished_at, total, passed, failed, pass_rate, triggered_by FROM lab_runs ORDER BY started_at DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.LabRun{}
	for rows.Next() {
		var run domain.LabRun
		var started, finished string
		if err := rows.Scan(&run.ID, &started, &finished, &run.Total, &run.Passed, &run.Failed, &run.PassRate, &run.TriggeredBy); err != nil {
			return nil, err
		}
		run.StartedAt = domain.ParseTime(started)
		run.FinishedAt = domain.ParseTime(finished)
		out = append(out, run)
	}
	return out, rows.Err()
}

// ---------- dashboard ----------

func (s *SQLite) DashboardCounts(ctx context.Context, now time.Time) (domain.DashboardCounts, error) {
	c := domain.DashboardCounts{FindingsBySeverity: map[string]int{domain.RiskCritical: 0, domain.RiskHigh: 0, domain.RiskMedium: 0, domain.RiskLow: 0}}
	now = now.UTC()
	sinceAgents := domain.FormatTime(now.Add(-15 * time.Minute))
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(DISTINCT agent_id) FROM traffic WHERE timestamp >= ?`, sinceAgents).Scan(&c.ConnectedAgents); err != nil {
		return c, err
	}
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM tools`).Scan(&c.RegisteredTools); err != nil {
		return c, err
	}
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*), COALESCE(AVG(duration_ms), 0) FROM traffic WHERE is_tool_call = 1 AND executed = 1`).Scan(&c.ToolInvocations, &c.AvgLatencyMS); err != nil {
		return c, err
	}
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM decisions WHERE effect IN ('deny', 'require_approval')`).Scan(&c.PolicyViolations); err != nil {
		return c, err
	}
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM traffic WHERE policy_disposition = 'blocked'`).Scan(&c.BlockedOperations); err != nil {
		return c, err
	}
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM approvals WHERE status = 'pending' AND expires_at > ?`, domain.FormatTime(now)).Scan(&c.PendingApprovals); err != nil {
		return c, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT severity, COUNT(*) FROM findings WHERE status NOT IN ('resolved', 'false_positive') GROUP BY severity`)
	if err != nil {
		return c, err
	}
	defer rows.Close()
	for rows.Next() {
		var sev string
		var n int
		if err := rows.Scan(&sev, &n); err != nil {
			return c, err
		}
		c.FindingsBySeverity[sev] = n
	}
	return c, rows.Err()
}

func (s *SQLite) TrafficSince(ctx context.Context, since time.Time) ([]domain.Traffic, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+trafficCols+` FROM traffic WHERE timestamp >= ? ORDER BY timestamp ASC`, domain.FormatTime(since))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.Traffic{}
	for rows.Next() {
		t, err := scanTraffic(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *t)
	}
	return out, rows.Err()
}

func (s *SQLite) DecisionsSince(ctx context.Context, since time.Time) ([]domain.Decision, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+decisionCols+` FROM decisions WHERE timestamp >= ? ORDER BY timestamp ASC`, domain.FormatTime(since))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.Decision{}
	for rows.Next() {
		d, err := scanDecision(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *d)
	}
	return out, rows.Err()
}

// PruneTraffic removes old traffic (and dependent rows) and trims to maxRows newest records.
func (s *SQLite) PruneTraffic(ctx context.Context, cutoff time.Time, maxRows int) (int64, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	var removed int64
	cut := domain.FormatTime(cutoff)
	for _, q := range []string{
		`DELETE FROM approvals WHERE traffic_id IN (SELECT id FROM traffic WHERE timestamp < ?)`,
		`DELETE FROM decisions WHERE traffic_id IN (SELECT id FROM traffic WHERE timestamp < ?)`,
		`DELETE FROM events WHERE traffic_id IN (SELECT id FROM traffic WHERE timestamp < ?)`,
	} {
		if _, err := tx.ExecContext(ctx, q, cut); err != nil {
			return 0, err
		}
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM events WHERE traffic_id = '' AND timestamp < ?`, cut); err != nil {
		return 0, err
	}
	res, err := tx.ExecContext(ctx, `DELETE FROM traffic WHERE timestamp < ?`, cut)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	removed += n
	if maxRows > 0 {
		var total int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM traffic`).Scan(&total); err != nil {
			return 0, err
		}
		if total > maxRows {
			// LIMIT ? OFFSET ? works on SQLite and PostgreSQL (unlike LIMIT -1).
			rows, err := tx.QueryContext(ctx, `SELECT id FROM traffic ORDER BY timestamp DESC, id DESC LIMIT ? OFFSET ?`, total-maxRows, maxRows)
			if err != nil {
				return 0, err
			}
			var oldIDs []string
			for rows.Next() {
				var id string
				if err := rows.Scan(&id); err != nil {
					rows.Close()
					return 0, err
				}
				oldIDs = append(oldIDs, id)
			}
			rows.Close()
			if err := rows.Err(); err != nil {
				return 0, err
			}
			for _, id := range oldIDs {
				for _, q := range []string{
					`DELETE FROM approvals WHERE traffic_id = ?`,
					`DELETE FROM decisions WHERE traffic_id = ?`,
					`DELETE FROM events WHERE traffic_id = ?`,
					`DELETE FROM traffic WHERE id = ?`,
				} {
					if _, err := tx.ExecContext(ctx, q, id); err != nil {
						return 0, err
					}
				}
				removed++
			}
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return removed, nil
}

func (s *SQLite) HasSeedData(ctx context.Context) (bool, error) {
	var n int
	if err := s.db.QueryRowContext(ctx, `SELECT (SELECT COUNT(*) FROM traffic) + (SELECT COUNT(*) FROM findings) + (SELECT COUNT(*) FROM lab_runs)`).Scan(&n); err != nil {
		return false, err
	}
	return n > 0, nil
}
