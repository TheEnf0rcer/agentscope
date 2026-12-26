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

const provNodeCols = `id, agent_id, trace_id, session_id, event_id, node_type, tool_id, source_id, destination_id, sensitivity, trust, confidence, timestamp, metadata`
const provRelCols = `id, trace_id, agent_id, session_id, source_node_id, destination_node_id, relationship_type, evidence_type, confidence, explanation, timestamp`

func scanProvNode(sc rowScanner) (*domain.ProvenanceNode, error) {
	var n domain.ProvenanceNode
	var ts, meta string
	if err := sc.Scan(&n.ID, &n.AgentID, &n.TraceID, &n.SessionID, &n.EventID, &n.NodeType, &n.ToolID, &n.SourceID, &n.DestinationID,
		&n.Sensitivity, &n.Trust, &n.Confidence, &ts, &meta); err != nil {
		return nil, err
	}
	n.Timestamp = domain.ParseTime(ts)
	if strings.TrimSpace(meta) == "" {
		meta = "{}"
	}
	n.Metadata = json.RawMessage(meta)
	return &n, nil
}

func scanProvRel(sc rowScanner) (*domain.ProvenanceRelationship, error) {
	var r domain.ProvenanceRelationship
	var ts string
	if err := sc.Scan(&r.ID, &r.TraceID, &r.AgentID, &r.SessionID, &r.SourceNodeID, &r.DestinationNodeID, &r.RelationshipType,
		&r.EvidenceType, &r.Confidence, &r.Explanation, &ts); err != nil {
		return nil, err
	}
	r.Timestamp = domain.ParseTime(ts)
	return &r, nil
}

// ReplaceTraceProvenance atomically replaces all derived provenance rows for one trace.
// Stable IDs plus trace replacement make reprocessing idempotent and remove stale edges.
func (s *SQLite) ReplaceTraceProvenance(ctx context.Context, traceID string, nodes []domain.ProvenanceNode, rels []domain.ProvenanceRelationship, classes []domain.ClassificationRecord, evidence []domain.ProvenanceEvidence, analysis *domain.ProvenanceAnalysis) error {
	if strings.TrimSpace(traceID) == "" {
		return errors.New("trace id is required")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, table := range []string{"provenance_nodes", "provenance_relationships", "classification_records", "provenance_evidence"} {
		if _, err := tx.ExecContext(ctx, `DELETE FROM `+table+` WHERE trace_id = ?`, traceID); err != nil {
			return err
		}
	}
	for _, n := range nodes {
		if _, err := tx.ExecContext(ctx, `INSERT INTO provenance_nodes (`+provNodeCols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
			n.ID, n.AgentID, n.TraceID, n.SessionID, n.EventID, n.NodeType, n.ToolID, n.SourceID, n.DestinationID,
			n.Sensitivity, n.Trust, n.Confidence, domain.FormatTime(n.Timestamp), ensureJSON(n.Metadata, "{}")); err != nil {
			return err
		}
	}
	for _, r := range rels {
		if _, err := tx.ExecContext(ctx, `INSERT INTO provenance_relationships (`+provRelCols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?)`,
			r.ID, r.TraceID, r.AgentID, r.SessionID, r.SourceNodeID, r.DestinationNodeID, r.RelationshipType, r.EvidenceType, r.Confidence, r.Explanation, domain.FormatTime(r.Timestamp)); err != nil {
			return err
		}
	}
	for _, c := range classes {
		if _, err := tx.ExecContext(ctx, `INSERT INTO classification_records (id, trace_id, agent_id, node_id, kind, value, confidence, rule_id, rule_version, evidence_source, timestamp) VALUES (?,?,?,?,?,?,?,?,?,?,?)`,
			c.ID, c.TraceID, c.AgentID, c.NodeID, c.Kind, c.Value, c.Confidence, c.RuleID, c.RuleVersion, c.EvidenceSource, domain.FormatTime(c.Timestamp)); err != nil {
			return err
		}
	}
	for _, e := range evidence {
		if _, err := tx.ExecContext(ctx, `INSERT INTO provenance_evidence (id, trace_id, node_id, relationship_id, ref_type, ref_id, explanation, timestamp) VALUES (?,?,?,?,?,?,?,?)`,
			e.ID, e.TraceID, e.NodeID, e.RelationshipID, e.RefType, e.RefID, e.Explanation, domain.FormatTime(e.Timestamp)); err != nil {
			return err
		}
	}
	if analysis != nil {
		reasons, _ := json.Marshal(analysis.IncompleteReasons)
		if analysis.IncompleteReasons == nil {
			reasons = []byte("[]")
		}
		fids, _ := json.Marshal(analysis.FindingIDs)
		if analysis.FindingIDs == nil {
			fids = []byte("[]")
		}
		at := domain.FormatTime(analysis.AnalyzedAt)
		if _, err := tx.ExecContext(ctx, `INSERT INTO provenance_analyses (id, trace_id, agent_id, session_id, status, signature, incomplete_reasons, finding_ids, node_count, relationship_count, analyzed_at, created_at)
			VALUES (?,?,?,?,?,?,?,?,?,?,?,?)
			ON CONFLICT(trace_id) DO UPDATE SET id=excluded.id, agent_id=excluded.agent_id, session_id=excluded.session_id, status=excluded.status, signature=excluded.signature,
			 incomplete_reasons=excluded.incomplete_reasons, finding_ids=excluded.finding_ids, node_count=excluded.node_count, relationship_count=excluded.relationship_count, analyzed_at=excluded.analyzed_at`,
			analysis.ID, analysis.TraceID, analysis.AgentID, analysis.SessionID, analysis.Status, analysis.Signature, string(reasons), string(fids), analysis.NodeCount, analysis.RelationshipCount, at, at); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func scanProvAnalysis(sc rowScanner) (*domain.ProvenanceAnalysis, error) {
	var a domain.ProvenanceAnalysis
	var status, sig, reasons, fids, analyzed, created string
	var agent, session sql.NullString
	if err := sc.Scan(&a.ID, &a.TraceID, &agent, &session, &status, &sig, &reasons, &fids, &a.NodeCount, &a.RelationshipCount, &analyzed, &created); err != nil {
		return nil, err
	}
	a.AgentID, a.SessionID = agent.String, session.String
	a.Status, a.Signature = status, sig
	a.AnalyzedAt = domain.ParseTime(analyzed)
	if strings.TrimSpace(reasons) != "" {
		_ = json.Unmarshal([]byte(reasons), &a.IncompleteReasons)
	}
	if strings.TrimSpace(fids) != "" {
		_ = json.Unmarshal([]byte(fids), &a.FindingIDs)
	}
	if a.IncompleteReasons == nil {
		a.IncompleteReasons = []string{}
	}
	if a.FindingIDs == nil {
		a.FindingIDs = []string{}
	}
	return &a, nil
}

const provAnalysisCols = `id, trace_id, agent_id, session_id, status, signature, incomplete_reasons, finding_ids, node_count, relationship_count, analyzed_at, created_at`

func (s *SQLite) GetProvenanceAnalysis(ctx context.Context, traceID string) (*domain.ProvenanceAnalysis, error) {
	a, err := scanProvAnalysis(s.db.QueryRowContext(ctx, `SELECT `+provAnalysisCols+` FROM provenance_analyses WHERE trace_id = ?`, traceID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return a, err
}

func (s *SQLite) ListAnalysesForTraces(ctx context.Context, traceIDs []string) ([]domain.ProvenanceAnalysis, error) {
	out := []domain.ProvenanceAnalysis{}
	if len(traceIDs) == 0 {
		return out, nil
	}
	for start := 0; start < len(traceIDs); start += 400 {
		end := start + 400
		if end > len(traceIDs) {
			end = len(traceIDs)
		}
		chunk := traceIDs[start:end]
		ph := strings.TrimSuffix(strings.Repeat("?,", len(chunk)), ",")
		args := make([]any, len(chunk))
		for i, id := range chunk {
			args[i] = id
		}
		rows, err := s.db.QueryContext(ctx, `SELECT `+provAnalysisCols+` FROM provenance_analyses WHERE trace_id IN (`+ph+`) ORDER BY analyzed_at DESC`, args...)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			a, err := scanProvAnalysis(rows)
			if err != nil {
				rows.Close()
				return nil, err
			}
			out = append(out, *a)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return nil, err
		}
		rows.Close()
	}
	return out, nil
}

// ProvenanceGraphQuery builds the node WHERE clause. It is shared by count, page, and relationships.
func provenanceNodeWhere(f domain.ProvenanceFilter) (string, []any) {
	conds := []string{"1=1"}
	var args []any
	addIn := func(column string, values []string) {
		if len(values) == 0 {
			return
		}
		ph := strings.TrimSuffix(strings.Repeat("?,", len(values)), ",")
		conds = append(conds, column+" IN ("+ph+")")
		for _, v := range values {
			args = append(args, v)
		}
	}
	if f.TraceID != "" {
		conds = append(conds, "trace_id = ?")
		args = append(args, f.TraceID)
	}
	if f.AgentID != "" {
		conds = append(conds, "agent_id = ?")
		args = append(args, f.AgentID)
	}
	if f.SessionID != "" {
		conds = append(conds, "session_id = ?")
		args = append(args, f.SessionID)
	}
	addIn("node_type", f.NodeTypes)
	addIn("sensitivity", f.Sensitivity)
	addIn("trust", f.Trust)
	addIn("confidence", f.Confidence)
	if f.FindingsOnly {
		conds = append(conds, "node_type = 'finding'")
	}
	if f.Since != nil {
		conds = append(conds, "timestamp >= ?")
		args = append(args, domain.FormatTime(*f.Since))
	}
	if f.Until != nil {
		conds = append(conds, "timestamp <= ?")
		args = append(args, domain.FormatTime(*f.Until))
	}
	if q := strings.ToLower(strings.TrimSpace(f.Q)); q != "" {
		like := "%" + q + "%"
		conds = append(conds, "(LOWER(id) LIKE ? OR LOWER(tool_id) LIKE ? OR LOWER(source_id) LIKE ? OR LOWER(destination_id) LIKE ? OR LOWER(node_type) LIKE ? OR LOWER(trace_id) LIKE ? OR LOWER(metadata) LIKE ? OR LOWER(agent_id) LIKE ?)")
		args = append(args, like, like, like, like, like, like, like, like)
	}
	return " WHERE " + strings.Join(conds, " AND "), args
}

// QueryProvenanceNodes returns one page of filtered nodes and the total match count.
func (s *SQLite) QueryProvenanceNodes(ctx context.Context, f domain.ProvenanceFilter) ([]domain.ProvenanceNode, int, error) {
	limit := f.Limit
	if limit <= 0 {
		limit = 300
	}
	if limit > 1000 {
		limit = 1000
	}
	offset := f.Offset
	if offset < 0 {
		offset = 0
	}
	where, args := provenanceNodeWhere(f)
	var total int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM provenance_nodes`+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT `+provNodeCols+` FROM provenance_nodes`+where+` ORDER BY timestamp DESC, id ASC LIMIT ? OFFSET ?`, append(args, limit, offset)...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []domain.ProvenanceNode{}
	for rows.Next() {
		n, err := scanProvNode(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, *n)
	}
	return out, total, rows.Err()
}

// ListRelationshipsForNodes returns relationships whose two endpoints are both in nodeIDs.
func (s *SQLite) ListRelationshipsForNodes(ctx context.Context, nodeIDs []string) ([]domain.ProvenanceRelationship, error) {
	out := []domain.ProvenanceRelationship{}
	if len(nodeIDs) == 0 {
		return out, nil
	}
	// Query per source chunk and filter destinations in memory, which keeps variable count low.
	for start := 0; start < len(nodeIDs); start += 400 {
		end := start + 400
		if end > len(nodeIDs) {
			end = len(nodeIDs)
		}
		chunk := nodeIDs[start:end]
		ph := strings.TrimSuffix(strings.Repeat("?,", len(chunk)), ",")
		args := make([]any, len(chunk))
		for i, id := range chunk {
			args[i] = id
		}
		rows, err := s.db.QueryContext(ctx, `SELECT `+provRelCols+` FROM provenance_relationships WHERE source_node_id IN (`+ph+`) ORDER BY timestamp ASC, id ASC`, args...)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			r, err := scanProvRel(rows)
			if err != nil {
				rows.Close()
				return nil, err
			}
			out = append(out, *r)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return nil, err
		}
		rows.Close()
	}
	// Filter to both endpoints present by looking up node ids in one query.
	idset := map[string]bool{}
	for _, id := range nodeIDs {
		idset[id] = true
	}
	filtered := out[:0]
	for _, r := range out {
		if idset[r.SourceNodeID] && idset[r.DestinationNodeID] {
			filtered = append(filtered, r)
		}
	}
	return filtered, nil
}

func (s *SQLite) ListProvenanceNodesByIDs(ctx context.Context, nodeIDs []string) ([]domain.ProvenanceNode, error) {
	out := []domain.ProvenanceNode{}
	if len(nodeIDs) == 0 {
		return out, nil
	}
	seen := map[string]bool{}
	for start := 0; start < len(nodeIDs); start += 400 {
		end := start + 400
		if end > len(nodeIDs) {
			end = len(nodeIDs)
		}
		chunk := nodeIDs[start:end]
		ph := strings.TrimSuffix(strings.Repeat("?,", len(chunk)), ",")
		args := make([]any, len(chunk))
		for i, id := range chunk {
			args[i] = id
		}
		rows, err := s.db.QueryContext(ctx, `SELECT `+provNodeCols+` FROM provenance_nodes WHERE id IN (`+ph+`)`, args...)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			n, err := scanProvNode(rows)
			if err != nil {
				rows.Close()
				return nil, err
			}
			if !seen[n.ID] {
				seen[n.ID] = true
				out = append(out, *n)
			}
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return nil, err
		}
		rows.Close()
	}
	return out, nil
}

func (s *SQLite) ListRelationshipsForTrace(ctx context.Context, traceID string) ([]domain.ProvenanceRelationship, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+provRelCols+` FROM provenance_relationships WHERE trace_id = ? ORDER BY timestamp ASC, id ASC`, traceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.ProvenanceRelationship{}
	for rows.Next() {
		r, err := scanProvRel(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *r)
	}
	return out, rows.Err()
}

func (s *SQLite) ListProvenanceNodesByTrace(ctx context.Context, traceID string) ([]domain.ProvenanceNode, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+provNodeCols+` FROM provenance_nodes WHERE trace_id = ? ORDER BY timestamp ASC, id ASC`, traceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.ProvenanceNode{}
	for rows.Next() {
		n, err := scanProvNode(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *n)
	}
	return out, rows.Err()
}

func (s *SQLite) GetProvenanceNode(ctx context.Context, id string) (*domain.ProvenanceNode, error) {
	n, err := scanProvNode(s.db.QueryRowContext(ctx, `SELECT `+provNodeCols+` FROM provenance_nodes WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return n, err
}

func (s *SQLite) ListClassificationRecordsForNode(ctx context.Context, nodeID string) ([]domain.ClassificationRecord, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, trace_id, agent_id, node_id, kind, value, confidence, rule_id, rule_version, evidence_source, timestamp FROM classification_records WHERE node_id = ? ORDER BY kind ASC, id ASC`, nodeID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.ClassificationRecord{}
	for rows.Next() {
		var c domain.ClassificationRecord
		var ts string
		if err := rows.Scan(&c.ID, &c.TraceID, &c.AgentID, &c.NodeID, &c.Kind, &c.Value, &c.Confidence, &c.RuleID, &c.RuleVersion, &c.EvidenceSource, &ts); err != nil {
			return nil, err
		}
		c.Timestamp = domain.ParseTime(ts)
		out = append(out, c)
	}
	return out, rows.Err()
}

func (s *SQLite) ListEvidenceForTrace(ctx context.Context, traceID string) ([]domain.ProvenanceEvidence, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, trace_id, node_id, relationship_id, ref_type, ref_id, explanation, timestamp FROM provenance_evidence WHERE trace_id = ? ORDER BY timestamp ASC, id ASC`, traceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.ProvenanceEvidence{}
	for rows.Next() {
		var e domain.ProvenanceEvidence
		var ts string
		if err := rows.Scan(&e.ID, &e.TraceID, &e.NodeID, &e.RelationshipID, &e.RefType, &e.RefID, &e.Explanation, &ts); err != nil {
			return nil, err
		}
		e.Timestamp = domain.ParseTime(ts)
		out = append(out, e)
	}
	return out, rows.Err()
}

// ListTraceIDsWithoutAnalysis returns recent trace IDs that have events or traffic but no analysis.
func (s *SQLite) ListTraceIDsWithoutAnalysis(ctx context.Context, limit int) ([]string, error) {
	if limit <= 0 {
		limit = 100
	}
	rows, err := s.db.QueryContext(ctx, `SELECT t.trace_id FROM (
		SELECT trace_id, MAX(ts) AS max_ts FROM (
			SELECT trace_id, timestamp AS ts FROM events WHERE trace_id <> ''
			UNION ALL SELECT trace_id, timestamp AS ts FROM traffic WHERE trace_id <> ''
		) GROUP BY trace_id
	) t LEFT JOIN provenance_analyses a ON a.trace_id = t.trace_id WHERE a.trace_id IS NULL ORDER BY t.max_ts DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// ListIncompleteTraceIDs returns traces whose last analysis is incomplete and old enough to retry.
func (s *SQLite) ListIncompleteTraceIDs(ctx context.Context, olderThan time.Time, limit int) ([]string, error) {
	if limit <= 0 {
		limit = 100
	}
	rows, err := s.db.QueryContext(ctx, `SELECT trace_id FROM provenance_analyses WHERE status = 'incomplete' AND analyzed_at <= ? ORDER BY analyzed_at ASC LIMIT ?`, domain.FormatTime(olderThan), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// PruneProvenance removes whole provenance traces whose analysis is older than cutoff,
// so retention never leaves a partial graph with missing nodes or stale counts. Findings
// are not deleted. Orphan rows left by older releases are removed as well.
func (s *SQLite) PruneProvenance(ctx context.Context, cutoff time.Time) (int64, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	ts := domain.FormatTime(cutoff)
	rows, err := tx.QueryContext(ctx, `SELECT trace_id FROM provenance_analyses WHERE analyzed_at < ?`, ts)
	if err != nil {
		return 0, err
	}
	traceIDs := []string{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return 0, err
		}
		traceIDs = append(traceIDs, id)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return 0, err
	}
	rows.Close()
	tables := []string{"provenance_nodes", "provenance_relationships", "classification_records", "provenance_evidence", "provenance_analyses"}
	var total int64
	for _, traceID := range traceIDs {
		for _, table := range tables {
			res, err := tx.ExecContext(ctx, `DELETE FROM `+table+` WHERE trace_id = ?`, traceID)
			if err != nil {
				return 0, err
			}
			n, _ := res.RowsAffected()
			total += n
		}
	}
	for _, table := range tables[:4] {
		res, err := tx.ExecContext(ctx, `DELETE FROM `+table+` WHERE trace_id NOT IN (SELECT trace_id FROM provenance_analyses)`)
		if err != nil {
			return 0, err
		}
		n, _ := res.RowsAffected()
		total += n
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return total, nil
}

// ProvenanceMetrics computes dashboard counters directly from stored provenance rows.
// Coverage pointers stay nil when no denominator exists; no value is fabricated.
func (s *SQLite) ProvenanceMetrics(ctx context.Context) (*domain.ProvenanceDashboardMetrics, error) {
	m := &domain.ProvenanceDashboardMetrics{}
	sensitive := `('confidential','restricted','credential')`
	var totalOps, classifiedOps int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*), COALESCE(SUM(CASE WHEN sensitivity <> 'unknown' THEN 1 ELSE 0 END),0) FROM provenance_nodes WHERE node_type IN ('tool','memory')`).Scan(&totalOps, &classifiedOps); err != nil {
		return nil, err
	}
	m.ClassifiedOperations = classifiedOps
	m.UnclassifiedOperations = totalOps - classifiedOps
	if totalOps > 0 {
		cov := float64(classifiedOps) / float64(totalOps)
		m.ClassificationCoverage = &cov
	}
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM provenance_nodes WHERE sensitivity IN `+sensitive).Scan(&m.SensitiveObservations); err != nil {
		return nil, err
	}
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM provenance_nodes WHERE trust IN ('untrusted','mixed')`).Scan(&m.UntrustedObservations); err != nil {
		return nil, err
	}
	for state, dst := range map[string]*int{
		"blocked": &m.BlockedSensitiveOperations, "proposed": &m.PendingSensitiveOperations,
		"approved": &m.ApprovedSensitiveOperations, "completed": &m.CompletedSensitiveOperations,
	} {
		if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM provenance_nodes WHERE node_type IN ('tool','memory') AND sensitivity IN `+sensitive+` AND metadata LIKE ?`, `%"action_state":"`+state+`"%`).Scan(dst); err != nil {
			return nil, err
		}
	}
	var totalTraces int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM (SELECT trace_id FROM events WHERE trace_id <> '' UNION SELECT trace_id FROM traffic WHERE trace_id <> '')`).Scan(&totalTraces); err != nil {
		return nil, err
	}
	m.TotalTraces = totalTraces
	var incomplete int
	var last sql.NullString
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*), COALESCE(SUM(CASE WHEN status = 'incomplete' THEN 1 ELSE 0 END),0), MAX(analyzed_at) FROM provenance_analyses`).Scan(&m.AnalyzedTraces, &incomplete, &last); err != nil {
		return nil, err
	}
	m.IncompleteTraces = incomplete
	if totalTraces > 0 {
		cov := float64(m.AnalyzedTraces) / float64(totalTraces)
		if cov > 1 {
			cov = 1
		}
		m.ProvenanceCoverage = &cov
	}
	if last.Valid && last.String != "" {
		t := domain.ParseTime(last.String)
		m.LastAnalysisAt = &t
	}
	return m, nil
}

// ProvenanceContains reports whether a literal marker occurs in any provenance row
// or generated finding for one trace. Tests and diagnostics use it to verify privacy.
func (s *SQLite) ProvenanceContains(ctx context.Context, traceID, needle string) (bool, error) {
	like := "%" + strings.ToLower(needle) + "%"
	checks := []struct {
		query string
		args  []any
	}{
		{`SELECT COUNT(*) FROM provenance_nodes WHERE trace_id = ? AND (LOWER(metadata) LIKE ? OR LOWER(tool_id) LIKE ? OR LOWER(source_id) LIKE ? OR LOWER(destination_id) LIKE ?)`, []any{traceID, like, like, like, like}},
		{`SELECT COUNT(*) FROM provenance_relationships WHERE trace_id = ? AND (LOWER(explanation) LIKE ? OR LOWER(evidence_type) LIKE ?)`, []any{traceID, like, like}},
		{`SELECT COUNT(*) FROM classification_records WHERE trace_id = ? AND (LOWER(rule_id) LIKE ? OR LOWER(evidence_source) LIKE ? OR LOWER(value) LIKE ?)`, []any{traceID, like, like, like}},
		{`SELECT COUNT(*) FROM provenance_evidence WHERE trace_id = ? AND (LOWER(explanation) LIKE ? OR LOWER(ref_id) LIKE ? OR LOWER(ref_type) LIKE ?)`, []any{traceID, like, like, like}},
		{`SELECT COUNT(*) FROM findings WHERE trace_id = ? AND (LOWER(title) LIKE ? OR LOWER(description) LIKE ? OR LOWER(evidence) LIKE ? OR LOWER(observed_behavior) LIKE ? OR LOWER(expected_behavior) LIKE ? OR LOWER(remediation) LIKE ?)`, []any{traceID, like, like, like, like, like, like}},
	}
	for _, c := range checks {
		var n int
		if err := s.db.QueryRowContext(ctx, c.query, c.args...).Scan(&n); err != nil {
			return false, err
		}
		if n > 0 {
			return true, nil
		}
	}
	return false, nil
}

// CountProvenanceRows returns row counts used by benchmarks and diagnostics.
func (s *SQLite) CountProvenanceRows(ctx context.Context) (nodes, rels, classes, evidence, analyses int, err error) {
	for _, q := range []struct {
		table string
		dst   *int
	}{
		{"provenance_nodes", &nodes}, {"provenance_relationships", &rels}, {"classification_records", &classes},
		{"provenance_evidence", &evidence}, {"provenance_analyses", &analyses},
	} {
		if err = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM `+q.table).Scan(q.dst); err != nil {
			return
		}
	}
	return
}
