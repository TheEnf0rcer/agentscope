package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"

	"github.com/TheEnf0rcer/agentscope/internal/domain"
)

const eventCols = `id, trace_id, span_id, parent_span_id, session_id, agent_id, server_id, traffic_id, decision_id, type, title, summary, timestamp, duration_ms, status, risk, origin, attributes`

func scanEvent(sc rowScanner) (*domain.Event, error) {
	var e domain.Event
	var ts, attrs string
	if err := sc.Scan(&e.ID, &e.TraceID, &e.SpanID, &e.ParentSpanID, &e.SessionID, &e.AgentID, &e.ServerID, &e.TrafficID, &e.DecisionID,
		&e.Type, &e.Title, &e.Summary, &ts, &e.DurationMS, &e.Status, &e.Risk, &e.Origin, &attrs); err != nil {
		return nil, err
	}
	if strings.TrimSpace(e.Origin) == "" {
		e.Origin = domain.EventOriginUnknown
	}
	e.Timestamp = domain.ParseTime(ts)
	if strings.TrimSpace(attrs) == "" {
		attrs = "{}"
	}
	e.Attributes = json.RawMessage(attrs)
	return &e, nil
}

type sqlExecer interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

func insertEvent(ctx context.Context, ex sqlExecer, e *domain.Event) error {
	if e.ID == "" {
		return errors.New("event id is required")
	}
	if e.TraceID == "" || e.SpanID == "" {
		return errors.New("event trace_id and span_id are required")
	}
	e.Timestamp = nowOr(e.Timestamp)
	if e.Status == "" {
		e.Status = "ok"
	}
	if e.Title == "" {
		e.Title = e.Type
	}
	if strings.TrimSpace(e.Origin) == "" {
		e.Origin = domain.EventOriginUnknown
	}
	_, err := ex.ExecContext(ctx, `INSERT INTO events (`+eventCols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		e.ID, e.TraceID, e.SpanID, e.ParentSpanID, e.SessionID, e.AgentID, e.ServerID, e.TrafficID, e.DecisionID,
		e.Type, e.Title, e.Summary, domain.FormatTime(e.Timestamp), e.DurationMS, e.Status, e.Risk, e.Origin, ensureJSON(e.Attributes, "{}"))
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "unique") {
			return ErrConflict
		}
		return err
	}
	return nil
}

func (s *SQLite) CreateEvent(ctx context.Context, e *domain.Event) error {
	return insertEvent(ctx, s.db, e)
}

// CreateEvents inserts a batch of events in one transaction so a failure stores none.
func (s *SQLite) CreateEvents(ctx context.Context, events []*domain.Event) error {
	if len(events) == 0 {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	for _, e := range events {
		if err := insertEvent(ctx, tx, e); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *SQLite) UpdateEvent(ctx context.Context, e *domain.Event) error {
	if e.Status == "" {
		e.Status = "ok"
	}
	if strings.TrimSpace(e.Origin) == "" {
		e.Origin = domain.EventOriginUnknown
	}
	res, err := s.db.ExecContext(ctx, `UPDATE events SET parent_span_id=?, session_id=?, agent_id=?, server_id=?, traffic_id=?, decision_id=?, type=?, title=?, summary=?, timestamp=?, duration_ms=?, status=?, risk=?, origin=?, attributes=? WHERE id=?`,
		e.ParentSpanID, e.SessionID, e.AgentID, e.ServerID, e.TrafficID, e.DecisionID, e.Type, e.Title, e.Summary,
		domain.FormatTime(e.Timestamp), e.DurationMS, e.Status, e.Risk, e.Origin, ensureJSON(e.Attributes, "{}"), e.ID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *SQLite) ListTraceEvents(ctx context.Context, traceID string) ([]domain.Event, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+eventCols+` FROM events WHERE trace_id = ? ORDER BY timestamp ASC, span_id ASC`, traceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.Event{}
	for rows.Next() {
		e, err := scanEvent(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *e)
	}
	return out, rows.Err()
}

func (s *SQLite) ListTraceSummaries(ctx context.Context, limit int) ([]domain.TraceSummary, error) {
	if limit <= 0 {
		limit = 50
	}
	if limit > 200 {
		limit = 200
	}
	rows, err := s.db.QueryContext(ctx, `SELECT trace_id FROM events GROUP BY trace_id ORDER BY MAX(timestamp) DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	ids := []string{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return nil, err
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()
	out := make([]domain.TraceSummary, 0, len(ids))
	for _, id := range ids {
		events, err := s.ListTraceEvents(ctx, id)
		if err != nil {
			return nil, err
		}
		if len(events) > 0 {
			out = append(out, SummarizeTrace(events))
		}
	}
	return out, nil
}

func (s *SQLite) GetTraceSummary(ctx context.Context, traceID string) (*domain.TraceSummary, error) {
	events, err := s.ListTraceEvents(ctx, traceID)
	if err != nil {
		return nil, err
	}
	if len(events) == 0 {
		return nil, ErrNotFound
	}
	sum := SummarizeTrace(events)
	return &sum, nil
}

func (s *SQLite) ListEventsByTraffic(ctx context.Context, trafficID string) ([]domain.Event, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+eventCols+` FROM events WHERE traffic_id = ? ORDER BY timestamp ASC, span_id ASC`, trafficID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.Event{}
	for rows.Next() {
		e, err := scanEvent(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *e)
	}
	return out, rows.Err()
}

// ListDecisionsForTrace returns decisions linked to traffic in a trace.
func (s *SQLite) ListDecisionsForTrace(ctx context.Context, traceID string) ([]domain.Decision, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+decisionCols+` FROM decisions WHERE traffic_id IN (SELECT id FROM traffic WHERE trace_id = ?) ORDER BY timestamp ASC, id ASC`, traceID)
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

// ListTrafficForTrace returns all traffic rows for one trace ordered oldest first.
func (s *SQLite) ListTrafficForTrace(ctx context.Context, traceID string) ([]domain.Traffic, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+trafficCols+` FROM traffic WHERE trace_id = ? ORDER BY timestamp ASC, id ASC`, traceID)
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
