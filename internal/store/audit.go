package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"

	"github.com/TheEnf0rcer/agentscope/internal/domain"
)

const auditCols = `id, timestamp, actor, actor_id, actor_name, actor_verified, actor_source, action, target_type, target_id, summary, details`

func auditWhere(f domain.AuditFilter) (string, []any) {
	var clauses []string
	var args []any
	if action := strings.TrimSpace(f.Action); action != "" {
		clauses = append(clauses, "action = ?")
		args = append(args, action)
	}
	if actor := strings.TrimSpace(f.Actor); actor != "" {
		clauses = append(clauses, "actor = ?")
		args = append(args, actor)
	}
	if targetType := strings.TrimSpace(f.TargetType); targetType != "" {
		clauses = append(clauses, "target_type = ?")
		args = append(args, targetType)
	}
	if targetID := strings.TrimSpace(f.TargetID); targetID != "" {
		clauses = append(clauses, "target_id = ?")
		args = append(args, targetID)
	}
	if len(clauses) == 0 {
		return "", args
	}
	return " WHERE " + strings.Join(clauses, " AND "), args
}

// CreateAuditEntry appends one operator audit record.
func (s *SQLite) CreateAuditEntry(ctx context.Context, e *domain.AuditEntry) error {
	if e == nil || strings.TrimSpace(e.ID) == "" {
		return errors.New("audit entry id is required")
	}
	if strings.TrimSpace(e.Action) == "" {
		return errors.New("audit action is required")
	}
	e.Timestamp = nowOr(e.Timestamp)
	if e.ActorID == "" {
		e.ActorID = e.Actor
	}
	if e.ActorName == "" {
		e.ActorName = e.Actor
	}
	if e.Actor == "" {
		e.Actor = firstNonEmpty(e.ActorName, e.ActorID)
	}
	if e.Actor == "" {
		e.Actor = "operator"
	}
	if e.ActorID == "" {
		e.ActorID = e.Actor
	}
	if e.ActorName == "" {
		e.ActorName = e.Actor
	}
	if e.ActorSource == "" {
		if e.ActorVerified {
			e.ActorSource = domain.ActorSourceSystem
		} else {
			e.ActorSource = domain.ActorSourceUnauth
		}
	}
	verified := 0
	if e.ActorVerified {
		verified = 1
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO audit_log (`+auditCols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)`,
		e.ID, domain.FormatTime(e.Timestamp), e.Actor, e.ActorID, e.ActorName, verified, e.ActorSource, e.Action, e.TargetType, e.TargetID, e.Summary, ensureJSON(e.Details, "{}"))
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "unique") {
			return ErrConflict
		}
		return err
	}
	return nil
}

// ListAuditEntries returns audit records, newest first.
func (s *SQLite) ListAuditEntries(ctx context.Context, f domain.AuditFilter) ([]domain.AuditEntry, error) {
	where, args := auditWhere(f)
	limit := f.Limit
	if limit <= 0 {
		limit = 100
	}
	if limit > 500 {
		limit = 500
	}
	offset := f.Offset
	if offset < 0 {
		offset = 0
	}
	q := `SELECT ` + auditCols + ` FROM audit_log` + where + ` ORDER BY timestamp DESC, id DESC LIMIT ? OFFSET ?`
	args = append(args, limit, offset)
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.AuditEntry{}
	for rows.Next() {
		var e domain.AuditEntry
		var ts, details string
		var verified int
		if err := rows.Scan(&e.ID, &ts, &e.Actor, &e.ActorID, &e.ActorName, &verified, &e.ActorSource, &e.Action, &e.TargetType, &e.TargetID, &e.Summary, &details); err != nil {
			return nil, err
		}
		e.ActorVerified = verified == 1
		e.Timestamp = domain.ParseTime(ts)
		if strings.TrimSpace(details) == "" {
			details = "{}"
		}
		e.Details = json.RawMessage(details)
		out = append(out, e)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

// CountAuditEntries counts audit records that match the filter.
func (s *SQLite) CountAuditEntries(ctx context.Context, f domain.AuditFilter) (int, error) {
	where, args := auditWhere(f)
	var total int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_log`+where, args...).Scan(&total)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return 0, err
	}
	return total, nil
}
