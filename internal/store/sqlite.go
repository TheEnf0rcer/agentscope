package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	_ "modernc.org/sqlite"

	"github.com/TheEnf0rcer/agentscope/internal/domain"
)

// SQLite implements Store on top of modernc.org/sqlite (pure Go).
type SQLite struct {
	db *sql.DB
}

var _ Store = (*SQLite)(nil)

// OpenSQLite opens (and migrates) a SQLite database.
func OpenSQLite(dsn string) (*SQLite, error) {
	if strings.TrimSpace(dsn) == "" {
		return nil, errors.New("empty sqlite DSN")
	}
	if !strings.HasPrefix(dsn, "file:") && !strings.Contains(dsn, ":memory:") {
		dir := filepath.Dir(dsn)
		if dir != "." && dir != "" {
			if err := os.MkdirAll(dir, 0o755); err != nil {
				return nil, fmt.Errorf("create database directory: %w", err)
			}
		}
	}
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}
	// One connection serializes writes for a local workbench and makes in-memory DSNs reliable.
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	s := &SQLite{db: db}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	for _, pragma := range strings.Split(SQLiteDialect.Pragma, ";") {
		stmt := strings.TrimSpace(pragma)
		if stmt == "" {
			continue
		}
		if _, err := db.ExecContext(ctx, stmt); err != nil {
			// journal_mode WAL is not supported for every in-memory DSN; do not fail on it.
			if strings.EqualFold(stmt, "PRAGMA journal_mode=WAL") {
				continue
			}
			db.Close()
			return nil, fmt.Errorf("%s: %w", stmt, err)
		}
	}
	if err := s.migrate(ctx); err != nil {
		db.Close()
		return nil, err
	}
	return s, nil
}

// Close closes the database.
func (s *SQLite) Close() error { return s.db.Close() }

// Ping checks storage connectivity.
func (s *SQLite) Ping(ctx context.Context) error { return s.db.PingContext(ctx) }

// DB exposes the underlying handle for tests.
func (s *SQLite) DB() *sql.DB { return s.db }

const schemaSQL = `
CREATE TABLE IF NOT EXISTS agents (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL DEFAULT '',
  first_seen TEXT NOT NULL,
  last_seen TEXT NOT NULL,
  session_count INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS sessions (
  id TEXT PRIMARY KEY,
  agent_id TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT '',
  first_seen TEXT NOT NULL,
  last_seen TEXT NOT NULL,
  tool_calls INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL DEFAULT 'active'
);
CREATE INDEX IF NOT EXISTS idx_sessions_agent_seen ON sessions(agent_id, last_seen);
CREATE TABLE IF NOT EXISTS traffic (
  id TEXT PRIMARY KEY,
  timestamp TEXT NOT NULL,
  completed_at TEXT NOT NULL DEFAULT '',
  session_id TEXT NOT NULL,
  agent_id TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT '',
  server_id TEXT NOT NULL,
  transport TEXT NOT NULL,
  method TEXT NOT NULL,
  tool_name TEXT NOT NULL DEFAULT '',
  trace_id TEXT NOT NULL,
  span_id TEXT NOT NULL,
  parent_span_id TEXT NOT NULL DEFAULT '',
  jsonrpc_id TEXT NOT NULL DEFAULT '',
  protocol_version TEXT NOT NULL DEFAULT '',
  is_tool_call INTEGER NOT NULL DEFAULT 0,
  executed INTEGER NOT NULL DEFAULT 0,
  http_status INTEGER NOT NULL DEFAULT 0,
  upstream_status INTEGER NOT NULL DEFAULT 0,
  response_status TEXT NOT NULL DEFAULT 'pending',
  duration_ms INTEGER NOT NULL DEFAULT 0,
  streamed INTEGER NOT NULL DEFAULT 0,
  stream_events INTEGER NOT NULL DEFAULT 0,
  policy_effect TEXT NOT NULL DEFAULT '',
  policy_action TEXT NOT NULL DEFAULT '',
  policy_disposition TEXT NOT NULL DEFAULT '',
  policy_mode TEXT NOT NULL DEFAULT '',
  risk TEXT NOT NULL DEFAULT '',
  request_json TEXT NOT NULL DEFAULT '',
  response_json TEXT NOT NULL DEFAULT '',
  request_headers TEXT NOT NULL DEFAULT '{}',
  response_headers TEXT NOT NULL DEFAULT '{}',
  tool_metadata TEXT NOT NULL DEFAULT '{}',
  error TEXT NOT NULL DEFAULT '',
  capture_truncated INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_traffic_timestamp ON traffic(timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_traffic_session ON traffic(session_id, timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_traffic_tool ON traffic(tool_name, timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_traffic_trace ON traffic(trace_id);
CREATE INDEX IF NOT EXISTS idx_traffic_disp ON traffic(policy_disposition);
CREATE INDEX IF NOT EXISTS idx_traffic_agent ON traffic(agent_id);
CREATE TABLE IF NOT EXISTS decisions (
  id TEXT PRIMARY KEY,
  traffic_id TEXT NOT NULL,
  timestamp TEXT NOT NULL,
  session_id TEXT NOT NULL DEFAULT '',
  agent_id TEXT NOT NULL DEFAULT '',
  server_id TEXT NOT NULL DEFAULT '',
  tool_name TEXT NOT NULL DEFAULT '',
  mode TEXT NOT NULL,
  effect TEXT NOT NULL,
  action TEXT NOT NULL,
  disposition TEXT NOT NULL,
  reason_code TEXT NOT NULL,
  explanation TEXT NOT NULL,
  risk TEXT NOT NULL,
  rule TEXT NOT NULL DEFAULT '',
  observed_only INTEGER NOT NULL DEFAULT 0,
  latency_ms INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_decisions_traffic ON decisions(traffic_id);
CREATE INDEX IF NOT EXISTS idx_decisions_timestamp ON decisions(timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_decisions_effect ON decisions(effect);
CREATE INDEX IF NOT EXISTS idx_decisions_session ON decisions(session_id);
CREATE TABLE IF NOT EXISTS approvals (
  id TEXT PRIMARY KEY,
  decision_id TEXT NOT NULL,
  traffic_id TEXT NOT NULL,
  session_id TEXT NOT NULL DEFAULT '',
  agent_id TEXT NOT NULL DEFAULT '',
  server_id TEXT NOT NULL DEFAULT '',
  tool_name TEXT NOT NULL DEFAULT '',
  risk TEXT NOT NULL,
  reason TEXT NOT NULL,
  arguments TEXT NOT NULL DEFAULT '{}',
  status TEXT NOT NULL DEFAULT 'pending',
  requested_at TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  decided_at TEXT NOT NULL DEFAULT '',
  decided_by TEXT NOT NULL DEFAULT '',
  note TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_approvals_status ON approvals(status, expires_at);
CREATE INDEX IF NOT EXISTS idx_approvals_traffic ON approvals(traffic_id);
CREATE TABLE IF NOT EXISTS tools (
  server_id TEXT NOT NULL,
  name TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  input_schema TEXT NOT NULL DEFAULT '{}',
  output_schema TEXT NOT NULL DEFAULT '',
  source TEXT NOT NULL DEFAULT 'configured',
  advertised INTEGER NOT NULL DEFAULT 0,
  advertised_at TEXT NOT NULL DEFAULT '',
  declared_permissions TEXT NOT NULL DEFAULT '[]',
  read_only INTEGER NOT NULL DEFAULT 0,
  destination TEXT NOT NULL DEFAULT '',
  owner_risk TEXT NOT NULL DEFAULT 'medium',
  memory_integration TEXT NOT NULL DEFAULT '',
  observed_calls INTEGER NOT NULL DEFAULT 0,
  observed_denied_calls INTEGER NOT NULL DEFAULT 0,
  last_invoked_at TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  PRIMARY KEY (server_id, name)
);
CREATE TABLE IF NOT EXISTS resources (
  server_id TEXT NOT NULL,
  uri TEXT NOT NULL,
  name TEXT NOT NULL DEFAULT '',
  description TEXT NOT NULL DEFAULT '',
  mime_type TEXT NOT NULL DEFAULT '',
  advertised INTEGER NOT NULL DEFAULT 0,
  advertised_at TEXT NOT NULL DEFAULT '',
  observed_reads INTEGER NOT NULL DEFAULT 0,
  last_read_at TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL,
  PRIMARY KEY (server_id, uri)
);
CREATE TABLE IF NOT EXISTS prompts (
  server_id TEXT NOT NULL,
  name TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  arguments TEXT NOT NULL DEFAULT '[]',
  advertised INTEGER NOT NULL DEFAULT 0,
  advertised_at TEXT NOT NULL DEFAULT '',
  observed_gets INTEGER NOT NULL DEFAULT 0,
  last_get_at TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL,
  PRIMARY KEY (server_id, name)
);
CREATE TABLE IF NOT EXISTS events (
  id TEXT PRIMARY KEY,
  trace_id TEXT NOT NULL,
  span_id TEXT NOT NULL,
  parent_span_id TEXT NOT NULL DEFAULT '',
  session_id TEXT NOT NULL DEFAULT '',
  agent_id TEXT NOT NULL DEFAULT '',
  server_id TEXT NOT NULL DEFAULT '',
  traffic_id TEXT NOT NULL DEFAULT '',
  decision_id TEXT NOT NULL DEFAULT '',
  type TEXT NOT NULL,
  title TEXT NOT NULL,
  summary TEXT NOT NULL DEFAULT '',
  timestamp TEXT NOT NULL,
  duration_ms INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL DEFAULT 'ok',
  risk TEXT NOT NULL DEFAULT '',
  attributes TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_events_trace ON events(trace_id, timestamp);
CREATE UNIQUE INDEX IF NOT EXISTS idx_events_trace_span ON events(trace_id, span_id);
CREATE INDEX IF NOT EXISTS idx_events_traffic ON events(traffic_id);
CREATE INDEX IF NOT EXISTS idx_events_timestamp ON events(timestamp DESC);
CREATE TABLE IF NOT EXISTS findings (
  id TEXT PRIMARY KEY,
  fingerprint TEXT NOT NULL UNIQUE,
  title TEXT NOT NULL,
  category TEXT NOT NULL,
  severity TEXT NOT NULL,
  confidence TEXT NOT NULL,
  description TEXT NOT NULL,
  component TEXT NOT NULL,
  evidence TEXT NOT NULL DEFAULT '{}',
  expected_behavior TEXT NOT NULL,
  observed_behavior TEXT NOT NULL,
  remediation TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'open',
  first_seen TEXT NOT NULL,
  last_seen TEXT NOT NULL,
  occurrences INTEGER NOT NULL DEFAULT 1,
  source TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_findings_severity ON findings(severity);
CREATE INDEX IF NOT EXISTS idx_findings_status ON findings(status);
CREATE INDEX IF NOT EXISTS idx_findings_category ON findings(category);
CREATE INDEX IF NOT EXISTS idx_findings_last_seen ON findings(last_seen DESC);
CREATE TABLE IF NOT EXISTS lab_runs (
  id TEXT PRIMARY KEY,
  started_at TEXT NOT NULL,
  finished_at TEXT NOT NULL,
  total INTEGER NOT NULL,
  passed INTEGER NOT NULL,
  failed INTEGER NOT NULL,
  pass_rate REAL NOT NULL,
  triggered_by TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS lab_results (
  id TEXT PRIMARY KEY,
  run_id TEXT NOT NULL,
  test_key TEXT NOT NULL,
  name TEXT NOT NULL,
  category TEXT NOT NULL,
  description TEXT NOT NULL,
  expected_behavior TEXT NOT NULL,
  observed_behavior TEXT NOT NULL,
  status TEXT NOT NULL,
  severity TEXT NOT NULL,
  duration_ms INTEGER NOT NULL DEFAULT 0,
  evidence TEXT NOT NULL DEFAULT '{}',
  ord INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_lab_results_run ON lab_results(run_id);
CREATE TABLE IF NOT EXISTS audit_log (
  id TEXT PRIMARY KEY,
  timestamp TEXT NOT NULL,
  actor TEXT NOT NULL,
  action TEXT NOT NULL,
  target_type TEXT NOT NULL DEFAULT '',
  target_id TEXT NOT NULL DEFAULT '',
  summary TEXT NOT NULL DEFAULT '',
  details TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_audit_timestamp ON audit_log(timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_audit_action ON audit_log(action);
CREATE INDEX IF NOT EXISTS idx_audit_actor ON audit_log(actor);
CREATE TABLE IF NOT EXISTS permission_snapshots (
  id TEXT PRIMARY KEY,
  created_at TEXT NOT NULL,
  policy_version TEXT NOT NULL,
  policy_mode TEXT NOT NULL DEFAULT '',
  previous_policy_version TEXT NOT NULL DEFAULT '',
  trigger TEXT NOT NULL DEFAULT '',
  actor_id TEXT NOT NULL DEFAULT '',
  actor_name TEXT NOT NULL DEFAULT '',
  agent_id TEXT NOT NULL DEFAULT '',
  matrix TEXT NOT NULL DEFAULT '{}',
  changes TEXT NOT NULL DEFAULT '[]'
);
CREATE INDEX IF NOT EXISTS idx_perm_snap_created ON permission_snapshots(created_at DESC);
CREATE TABLE IF NOT EXISTS provenance_nodes (
  id TEXT PRIMARY KEY,
  agent_id TEXT NOT NULL DEFAULT '',
  trace_id TEXT NOT NULL,
  session_id TEXT NOT NULL DEFAULT '',
  event_id TEXT NOT NULL DEFAULT '',
  node_type TEXT NOT NULL,
  tool_id TEXT NOT NULL DEFAULT '',
  source_id TEXT NOT NULL DEFAULT '',
  destination_id TEXT NOT NULL DEFAULT '',
  sensitivity TEXT NOT NULL DEFAULT 'unknown',
  trust TEXT NOT NULL DEFAULT 'unknown',
  confidence TEXT NOT NULL DEFAULT 'low',
  timestamp TEXT NOT NULL,
  metadata TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_prov_nodes_trace ON provenance_nodes(trace_id, timestamp);
CREATE INDEX IF NOT EXISTS idx_prov_nodes_agent ON provenance_nodes(agent_id, timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_prov_nodes_session ON provenance_nodes(session_id, timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_prov_nodes_type ON provenance_nodes(node_type);
CREATE INDEX IF NOT EXISTS idx_prov_nodes_sensitivity ON provenance_nodes(sensitivity);
CREATE INDEX IF NOT EXISTS idx_prov_nodes_trust ON provenance_nodes(trust);
CREATE INDEX IF NOT EXISTS idx_prov_nodes_timestamp ON provenance_nodes(timestamp DESC);
CREATE TABLE IF NOT EXISTS provenance_relationships (
  id TEXT PRIMARY KEY,
  trace_id TEXT NOT NULL,
  agent_id TEXT NOT NULL DEFAULT '',
  session_id TEXT NOT NULL DEFAULT '',
  source_node_id TEXT NOT NULL,
  destination_node_id TEXT NOT NULL,
  relationship_type TEXT NOT NULL,
  evidence_type TEXT NOT NULL,
  confidence TEXT NOT NULL DEFAULT 'low',
  explanation TEXT NOT NULL DEFAULT '',
  timestamp TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_prov_rels_trace ON provenance_relationships(trace_id);
CREATE INDEX IF NOT EXISTS idx_prov_rels_source ON provenance_relationships(source_node_id);
CREATE INDEX IF NOT EXISTS idx_prov_rels_dest ON provenance_relationships(destination_node_id);
CREATE TABLE IF NOT EXISTS classification_records (
  id TEXT PRIMARY KEY,
  trace_id TEXT NOT NULL,
  agent_id TEXT NOT NULL DEFAULT '',
  node_id TEXT NOT NULL,
  kind TEXT NOT NULL,
  value TEXT NOT NULL,
  confidence TEXT NOT NULL DEFAULT 'low',
  rule_id TEXT NOT NULL DEFAULT '',
  rule_version TEXT NOT NULL DEFAULT '',
  evidence_source TEXT NOT NULL DEFAULT '',
  timestamp TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_class_records_node ON classification_records(node_id);
CREATE INDEX IF NOT EXISTS idx_class_records_trace ON classification_records(trace_id, kind, value);
CREATE TABLE IF NOT EXISTS provenance_evidence (
  id TEXT PRIMARY KEY,
  trace_id TEXT NOT NULL,
  node_id TEXT NOT NULL DEFAULT '',
  relationship_id TEXT NOT NULL DEFAULT '',
  ref_type TEXT NOT NULL,
  ref_id TEXT NOT NULL,
  explanation TEXT NOT NULL DEFAULT '',
  timestamp TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_prov_evidence_trace ON provenance_evidence(trace_id);
CREATE INDEX IF NOT EXISTS idx_prov_evidence_node ON provenance_evidence(node_id);
CREATE INDEX IF NOT EXISTS idx_prov_evidence_rel ON provenance_evidence(relationship_id);
CREATE TABLE IF NOT EXISTS provenance_analyses (
  id TEXT PRIMARY KEY,
  trace_id TEXT NOT NULL UNIQUE,
  agent_id TEXT NOT NULL DEFAULT '',
  session_id TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'incomplete',
  signature TEXT NOT NULL DEFAULT '',
  incomplete_reasons TEXT NOT NULL DEFAULT '[]',
  finding_ids TEXT NOT NULL DEFAULT '[]',
  node_count INTEGER NOT NULL DEFAULT 0,
  relationship_count INTEGER NOT NULL DEFAULT 0,
  analyzed_at TEXT NOT NULL,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_prov_analyses_agent ON provenance_analyses(agent_id, analyzed_at DESC);
CREATE INDEX IF NOT EXISTS idx_prov_analyses_status ON provenance_analyses(status, analyzed_at);
`

// columnMigrations add columns to tables created by older releases. Each entry is
// applied only when PRAGMA table_info shows the column is missing.
var columnMigrations = []struct{ table, column, ddl string }{
	{"agents", "description", "TEXT NOT NULL DEFAULT ''"},
	{"agents", "registered", "INTEGER NOT NULL DEFAULT 0"},
	{"agents", "enabled", "INTEGER NOT NULL DEFAULT 1"},
	{"agents", "role", "TEXT NOT NULL DEFAULT ''"},
	{"agents", "owner", "TEXT NOT NULL DEFAULT ''"},
	{"agents", "expires_at", "TEXT NOT NULL DEFAULT ''"},
	{"agents", "request_quota", "INTEGER NOT NULL DEFAULT 0"},
	{"agents", "session_budget", "INTEGER NOT NULL DEFAULT 0"},
	{"agents", "tags", "TEXT NOT NULL DEFAULT '[]'"},
	{"agents", "credential_hash", "TEXT NOT NULL DEFAULT ''"},
	{"agents", "credential_prefix", "TEXT NOT NULL DEFAULT ''"},
	{"agents", "credential_created_at", "TEXT NOT NULL DEFAULT ''"},
	{"agents", "credential_last_used_at", "TEXT NOT NULL DEFAULT ''"},
	{"agents", "credential_revoked_at", "TEXT NOT NULL DEFAULT ''"},
	{"agents", "created_at", "TEXT NOT NULL DEFAULT ''"},
	{"findings", "agent_id", "TEXT NOT NULL DEFAULT ''"},
	{"findings", "trace_id", "TEXT NOT NULL DEFAULT ''"},
	{"audit_log", "actor_id", "TEXT NOT NULL DEFAULT ''"},
	{"audit_log", "actor_name", "TEXT NOT NULL DEFAULT ''"},
	{"audit_log", "actor_verified", "INTEGER NOT NULL DEFAULT 0"},
	{"audit_log", "actor_source", "TEXT NOT NULL DEFAULT 'legacy_unverified'"},
	{"events", "origin", "TEXT NOT NULL DEFAULT 'unknown'"},
}

var postMigrationSQL = []string{
	`UPDATE audit_log SET actor_id = actor, actor_name = actor WHERE actor_id = ''`,
	`UPDATE findings SET agent_id = 'support-copilot' WHERE agent_id = '' AND component = 'demo-agent/support-copilot'`,
	`CREATE UNIQUE INDEX IF NOT EXISTS idx_agents_credential_hash ON agents(credential_hash) WHERE credential_hash <> ''`,
	`CREATE INDEX IF NOT EXISTS idx_agents_registered ON agents(registered)`,
	`CREATE INDEX IF NOT EXISTS idx_audit_target ON audit_log(target_type, target_id)`,
	`CREATE INDEX IF NOT EXISTS idx_findings_agent ON findings(agent_id)`,
	`CREATE INDEX IF NOT EXISTS idx_findings_trace ON findings(trace_id)`,
}

func (s *SQLite) migrate(ctx context.Context) error {
	for _, stmt := range strings.Split(schemaSQL, ";\n") {
		stmt = strings.TrimSpace(stmt)
		if stmt == "" {
			continue
		}
		if _, err := s.db.ExecContext(ctx, stmt); err != nil {
			return fmt.Errorf("migrate: %w", err)
		}
	}
	for _, m := range columnMigrations {
		exists, err := s.columnExists(ctx, m.table, m.column)
		if err != nil {
			return fmt.Errorf("migrate inspect %s.%s: %w", m.table, m.column, err)
		}
		if exists {
			continue
		}
		if _, err := s.db.ExecContext(ctx, `ALTER TABLE `+m.table+` ADD COLUMN `+m.column+` `+m.ddl); err != nil {
			return fmt.Errorf("migrate add %s.%s: %w", m.table, m.column, err)
		}
	}
	for _, stmt := range postMigrationSQL {
		if _, err := s.db.ExecContext(ctx, stmt); err != nil {
			return fmt.Errorf("migrate: %w", err)
		}
	}
	return nil
}

// columnExists reads PRAGMA table_info and closes the rows before the caller runs
// another statement on the single SQLite connection.
func (s *SQLite) columnExists(ctx context.Context, table, column string) (bool, error) {
	rows, err := s.db.QueryContext(ctx, `PRAGMA table_info(`+table+`)`)
	if err != nil {
		return false, err
	}
	defer rows.Close()
	for rows.Next() {
		var cid, notNull, pk int
		var name, ctype string
		var dflt sql.NullString
		if err := rows.Scan(&cid, &name, &ctype, &notNull, &dflt, &pk); err != nil {
			return false, err
		}
		if strings.EqualFold(name, column) {
			return true, nil
		}
	}
	return false, rows.Err()
}

func nowOr(t time.Time) time.Time {
	if t.IsZero() {
		return time.Now().UTC()
	}
	return t.UTC()
}

func intBool(b bool) int {
	if b {
		return 1
	}
	return 0
}

func ensureJSON(raw json.RawMessage, fallback string) string {
	if len(strings.TrimSpace(string(raw))) == 0 {
		return fallback
	}
	return string(raw)
}

func jsonStringMap(m map[string]string) string {
	if m == nil {
		return "{}"
	}
	b, err := json.Marshal(m)
	if err != nil {
		return "{}"
	}
	return string(b)
}

func parseJSONMap(s string) map[string]string {
	out := map[string]string{}
	if s == "" {
		return out
	}
	_ = json.Unmarshal([]byte(s), &out)
	return out
}

func rawOrNil(s string) json.RawMessage {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	return json.RawMessage(s)
}

// ---------- agents and sessions ----------

func (s *SQLite) UpsertAgent(ctx context.Context, a domain.Agent) error {
	if strings.TrimSpace(a.ID) == "" {
		return errors.New("agent id is required")
	}
	first := nowOr(a.FirstSeen)
	last := nowOr(a.LastSeen)
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO agents (id, name, first_seen, last_seen, session_count)
		VALUES (?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
		  name = CASE WHEN agents.registered = 1 THEN agents.name WHEN excluded.name <> '' THEN excluded.name ELSE agents.name END,
		  last_seen = CASE WHEN excluded.last_seen > agents.last_seen THEN excluded.last_seen ELSE agents.last_seen END`,
		a.ID, a.Name, domain.FormatTime(first), domain.FormatTime(last), a.SessionCount)
	return err
}

func (s *SQLite) UpsertSession(ctx context.Context, sess domain.Session) error {
	if strings.TrimSpace(sess.ID) == "" {
		return errors.New("session id is required")
	}
	first := nowOr(sess.FirstSeen)
	last := nowOr(sess.LastSeen)
	agentID := sess.AgentID
	if agentID == "" {
		agentID = "anonymous-agent"
	}
	role := sess.Role
	status := sess.Status
	if status == "" {
		status = "active"
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var exists int
	err = tx.QueryRowContext(ctx, `SELECT 1 FROM sessions WHERE id = ?`, sess.ID).Scan(&exists)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO agents (id, name, first_seen, last_seen, session_count)
			VALUES (?, ?, ?, ?, 0)
			ON CONFLICT(id) DO NOTHING`, agentID, agentID, domain.FormatTime(first), domain.FormatTime(last)); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO sessions (id, agent_id, role, first_seen, last_seen, tool_calls, status)
			VALUES (?, ?, ?, ?, ?, ?, ?)`, sess.ID, agentID, role, domain.FormatTime(first), domain.FormatTime(last), sess.ToolCalls, status); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE agents SET session_count = session_count + 1 WHERE id = ?`, agentID); err != nil {
			return err
		}
	case err != nil:
		return err
	default:
		if _, err := tx.ExecContext(ctx, `
			UPDATE sessions SET
			  last_seen = CASE WHEN ? > last_seen THEN ? ELSE last_seen END,
			  role = CASE WHEN ? <> '' THEN ? ELSE role END,
			  status = ?
			WHERE id = ?`,
			domain.FormatTime(last), domain.FormatTime(last), role, role, status, sess.ID); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *SQLite) ListAgents(ctx context.Context, since time.Time) ([]domain.AgentSummary, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, name, last_seen, session_count FROM agents WHERE last_seen >= ? ORDER BY last_seen DESC`, domain.FormatTime(since))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.AgentSummary{}
	for rows.Next() {
		var a domain.AgentSummary
		var last string
		if err := rows.Scan(&a.ID, &a.Name, &last, &a.SessionCount); err != nil {
			return nil, err
		}
		a.LastSeen = domain.ParseTime(last)
		out = append(out, a)
	}
	return out, rows.Err()
}

// ---------- traffic ----------

const trafficCols = `id, timestamp, completed_at, session_id, agent_id, role, server_id, transport, method, tool_name,
 trace_id, span_id, parent_span_id, jsonrpc_id, protocol_version, is_tool_call, executed, http_status, upstream_status,
 response_status, duration_ms, streamed, stream_events, policy_effect, policy_action, policy_disposition, policy_mode,
 risk, request_json, response_json, request_headers, response_headers, tool_metadata, error, capture_truncated`

type rowScanner interface {
	Scan(dest ...any) error
}

func scanTraffic(sc rowScanner) (*domain.Traffic, error) {
	var t domain.Traffic
	var ts, completed, reqJSON, respJSON, reqHeaders, respHeaders, toolMeta string
	var isTool, executed, streamed, capTrunc int
	if err := sc.Scan(
		&t.ID, &ts, &completed, &t.SessionID, &t.AgentID, &t.Role, &t.ServerID, &t.Transport, &t.Method, &t.ToolName,
		&t.TraceID, &t.SpanID, &t.ParentSpanID, &t.JSONRPCID, &t.ProtocolVersion, &isTool, &executed, &t.HTTPStatus, &t.UpstreamStatus,
		&t.ResponseStatus, &t.DurationMS, &streamed, &t.StreamEvents, &t.PolicyEffect, &t.PolicyAction, &t.PolicyDisposition, &t.PolicyMode,
		&t.Risk, &reqJSON, &respJSON, &reqHeaders, &respHeaders, &toolMeta, &t.Error, &capTrunc,
	); err != nil {
		return nil, err
	}
	t.Timestamp = domain.ParseTime(ts)
	if completed != "" {
		ct := domain.ParseTime(completed)
		t.CompletedAt = &ct
	}
	t.IsToolCall = isTool == 1
	t.Executed = executed == 1
	t.Streamed = streamed == 1
	t.CaptureTruncated = capTrunc == 1
	t.RequestJSON = rawOrNil(reqJSON)
	t.ResponseJSON = rawOrNil(respJSON)
	t.RequestHeaders = parseJSONMap(reqHeaders)
	t.ResponseHeaders = parseJSONMap(respHeaders)
	if strings.TrimSpace(toolMeta) == "" {
		toolMeta = "{}"
	}
	t.ToolMetadata = json.RawMessage(toolMeta)
	return &t, nil
}

func (s *SQLite) CreateTraffic(ctx context.Context, t *domain.Traffic) error {
	if t.ID == "" {
		return errors.New("traffic id is required")
	}
	t.Timestamp = nowOr(t.Timestamp)
	if t.ResponseStatus == "" {
		t.ResponseStatus = domain.RespPending
	}
	if t.PolicyEffect == "" {
		t.PolicyEffect = domain.EffectNotEvaluated
	}
	if t.PolicyAction == "" {
		t.PolicyAction = domain.EffectNotEvaluated
	}
	if t.PolicyDisposition == "" {
		t.PolicyDisposition = domain.DispNotEvaluated
	}
	completed := ""
	if t.CompletedAt != nil {
		completed = domain.FormatTime(*t.CompletedAt)
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO traffic (`+trafficCols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		t.ID, domain.FormatTime(t.Timestamp), completed, t.SessionID, t.AgentID, t.Role, t.ServerID, t.Transport, t.Method, t.ToolName,
		t.TraceID, t.SpanID, t.ParentSpanID, t.JSONRPCID, t.ProtocolVersion, intBool(t.IsToolCall), intBool(t.Executed), t.HTTPStatus, t.UpstreamStatus,
		t.ResponseStatus, t.DurationMS, intBool(t.Streamed), t.StreamEvents, t.PolicyEffect, t.PolicyAction, t.PolicyDisposition, t.PolicyMode,
		t.Risk, ensureJSON(t.RequestJSON, ""), ensureJSON(t.ResponseJSON, ""), jsonStringMap(t.RequestHeaders), jsonStringMap(t.ResponseHeaders),
		ensureJSON(t.ToolMetadata, "{}"), t.Error, intBool(t.CaptureTruncated))
	return err
}

func (s *SQLite) UpdateTraffic(ctx context.Context, t *domain.Traffic) error {
	completed := ""
	if t.CompletedAt != nil {
		completed = domain.FormatTime(*t.CompletedAt)
	}
	res, err := s.db.ExecContext(ctx, `UPDATE traffic SET
		completed_at=?, session_id=?, agent_id=?, role=?, server_id=?, transport=?, method=?, tool_name=?,
		trace_id=?, span_id=?, parent_span_id=?, jsonrpc_id=?, protocol_version=?, is_tool_call=?, executed=?, http_status=?, upstream_status=?,
		response_status=?, duration_ms=?, streamed=?, stream_events=?, policy_effect=?, policy_action=?, policy_disposition=?, policy_mode=?,
		risk=?, request_json=?, response_json=?, request_headers=?, response_headers=?, tool_metadata=?, error=?, capture_truncated=?
		WHERE id=?`,
		completed, t.SessionID, t.AgentID, t.Role, t.ServerID, t.Transport, t.Method, t.ToolName,
		t.TraceID, t.SpanID, t.ParentSpanID, t.JSONRPCID, t.ProtocolVersion, intBool(t.IsToolCall), intBool(t.Executed), t.HTTPStatus, t.UpstreamStatus,
		t.ResponseStatus, t.DurationMS, intBool(t.Streamed), t.StreamEvents, t.PolicyEffect, t.PolicyAction, t.PolicyDisposition, t.PolicyMode,
		t.Risk, ensureJSON(t.RequestJSON, ""), ensureJSON(t.ResponseJSON, ""), jsonStringMap(t.RequestHeaders), jsonStringMap(t.ResponseHeaders),
		ensureJSON(t.ToolMetadata, "{}"), t.Error, intBool(t.CaptureTruncated), t.ID)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *SQLite) GetTraffic(ctx context.Context, id string) (*domain.Traffic, error) {
	row := s.db.QueryRowContext(ctx, `SELECT `+trafficCols+` FROM traffic WHERE id = ?`, id)
	t, err := scanTraffic(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return t, err
}

func trafficWhere(f domain.TrafficFilter) (string, []any) {
	conds := []string{"1=1"}
	var args []any
	if q := strings.ToLower(strings.TrimSpace(f.Q)); q != "" {
		like := "%" + q + "%"
		conds = append(conds, `(LOWER(tool_name) LIKE ? OR LOWER(method) LIKE ? OR LOWER(session_id) LIKE ? OR LOWER(agent_id) LIKE ? OR LOWER(server_id) LIKE ? OR LOWER(trace_id) LIKE ?)`)
		args = append(args, like, like, like, like, like, like)
	}
	if f.Method != "" {
		conds = append(conds, "method = ?")
		args = append(args, f.Method)
	}
	if f.Agent != "" {
		conds = append(conds, "agent_id = ?")
		args = append(args, f.Agent)
	}
	if f.Session != "" {
		conds = append(conds, "session_id = ?")
		args = append(args, f.Session)
	}
	if f.Server != "" {
		conds = append(conds, "server_id = ?")
		args = append(args, f.Server)
	}
	if f.Decision != "" {
		conds = append(conds, "policy_disposition = ?")
		args = append(args, f.Decision)
	}
	if f.Action != "" {
		conds = append(conds, "policy_action = ?")
		args = append(args, f.Action)
	}
	if f.Risk != "" {
		conds = append(conds, "risk = ?")
		args = append(args, f.Risk)
	}
	if f.TraceID != "" {
		conds = append(conds, "trace_id = ?")
		args = append(args, f.TraceID)
	}
	return " WHERE " + strings.Join(conds, " AND "), args
}

func (s *SQLite) ListTraffic(ctx context.Context, f domain.TrafficFilter) ([]domain.Traffic, int, error) {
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
	where, args := trafficWhere(f)
	var total int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM traffic`+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	q := `SELECT ` + trafficCols + ` FROM traffic` + where + ` ORDER BY timestamp DESC, id DESC LIMIT ? OFFSET ?`
	rows, err := s.db.QueryContext(ctx, q, append(args, limit, offset)...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []domain.Traffic{}
	for rows.Next() {
		t, err := scanTraffic(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, *t)
	}
	return out, total, rows.Err()
}

func (s *SQLite) ExportTraffic(ctx context.Context, f domain.TrafficFilter) ([]domain.Traffic, error) {
	where, args := trafficWhere(f)
	rows, err := s.db.QueryContext(ctx, `SELECT `+trafficCols+` FROM traffic`+where+` ORDER BY timestamp DESC, id DESC LIMIT 5000`, args...)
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

// ---------- decisions ----------

func (s *SQLite) CreateDecision(ctx context.Context, d *domain.Decision) error {
	if d.ID == "" {
		return errors.New("decision id is required")
	}
	d.Timestamp = nowOr(d.Timestamp)
	_, err := s.db.ExecContext(ctx, `INSERT INTO decisions
		(id, traffic_id, timestamp, session_id, agent_id, server_id, tool_name, mode, effect, action, disposition, reason_code, explanation, risk, rule, observed_only, latency_ms)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		d.ID, d.TrafficID, domain.FormatTime(d.Timestamp), d.SessionID, d.AgentID, d.ServerID, d.ToolName, d.Mode, d.Effect, d.Action,
		d.Disposition, d.ReasonCode, d.Explanation, d.Risk, d.Rule, intBool(d.ObservedOnly), d.LatencyMS)
	return err
}

func (s *SQLite) UpdateDecision(ctx context.Context, d *domain.Decision) error {
	res, err := s.db.ExecContext(ctx, `UPDATE decisions SET
		session_id=?, agent_id=?, server_id=?, tool_name=?, mode=?, effect=?, action=?, disposition=?, reason_code=?, explanation=?, risk=?, rule=?, observed_only=?, latency_ms=?
		WHERE id=?`,
		d.SessionID, d.AgentID, d.ServerID, d.ToolName, d.Mode, d.Effect, d.Action, d.Disposition, d.ReasonCode, d.Explanation, d.Risk, d.Rule, intBool(d.ObservedOnly), d.LatencyMS, d.ID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func scanDecision(sc rowScanner) (*domain.Decision, error) {
	var d domain.Decision
	var ts string
	var observed int
	if err := sc.Scan(&d.ID, &d.TrafficID, &ts, &d.SessionID, &d.AgentID, &d.ServerID, &d.ToolName, &d.Mode, &d.Effect, &d.Action,
		&d.Disposition, &d.ReasonCode, &d.Explanation, &d.Risk, &d.Rule, &observed, &d.LatencyMS); err != nil {
		return nil, err
	}
	d.Timestamp = domain.ParseTime(ts)
	d.ObservedOnly = observed == 1
	return &d, nil
}

const decisionCols = `id, traffic_id, timestamp, session_id, agent_id, server_id, tool_name, mode, effect, action, disposition, reason_code, explanation, risk, rule, observed_only, latency_ms`

func (s *SQLite) ListDecisions(ctx context.Context, f domain.DecisionFilter) ([]domain.Decision, error) {
	limit := f.Limit
	if limit <= 0 {
		limit = 100
	}
	if limit > 500 {
		limit = 500
	}
	conds := []string{"1=1"}
	var args []any
	if f.SessionID != "" {
		conds = append(conds, "session_id = ?")
		args = append(args, f.SessionID)
	}
	if f.Tool != "" {
		conds = append(conds, "tool_name = ?")
		args = append(args, f.Tool)
	}
	if f.Effect != "" {
		conds = append(conds, "effect = ?")
		args = append(args, f.Effect)
	}
	args = append(args, limit, f.Offset)
	rows, err := s.db.QueryContext(ctx, `SELECT `+decisionCols+` FROM decisions WHERE `+strings.Join(conds, " AND ")+` ORDER BY timestamp DESC, id DESC LIMIT ? OFFSET ?`, args...)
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

func (s *SQLite) ListDecisionsByTraffic(ctx context.Context, trafficID string) ([]domain.Decision, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+decisionCols+` FROM decisions WHERE traffic_id = ? ORDER BY timestamp ASC, id ASC`, trafficID)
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

func (s *SQLite) EvalCounts(ctx context.Context, q domain.EvalCountQuery) (domain.EvalCounts, error) {
	var c domain.EvalCounts
	window := q.WindowSeconds
	if window <= 0 {
		window = 60
	}
	now := q.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	since := domain.FormatTime(now.Add(-time.Duration(window) * time.Second))
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*), COUNT(DISTINCT tool_name) FROM traffic WHERE session_id = ? AND is_tool_call = 1 AND executed = 1`, q.SessionID).Scan(&c.SessionCalls, &c.DistinctTools); err != nil {
		return c, err
	}
	if q.ToolName != "" {
		if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM traffic WHERE session_id = ? AND tool_name = ? AND is_tool_call = 1 AND executed = 1`, q.SessionID, q.ToolName).Scan(&c.ToolSessionCalls); err != nil {
			return c, err
		}
		c.ToolSeen = c.ToolSessionCalls > 0
		if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM traffic WHERE session_id = ? AND tool_name = ? AND is_tool_call = 1 AND executed = 1 AND timestamp >= ?`, q.SessionID, q.ToolName, since).Scan(&c.ToolWindowCalls); err != nil {
			return c, err
		}
	}
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM traffic WHERE session_id = ? AND is_tool_call = 1 AND executed = 1 AND timestamp >= ?`, q.SessionID, since).Scan(&c.SessionWindowCalls); err != nil {
		return c, err
	}
	started := q.SessionStartedAt
	if started.IsZero() {
		var first string
		err := s.db.QueryRowContext(ctx, `SELECT first_seen FROM sessions WHERE id = ?`, q.SessionID).Scan(&first)
		if err == nil {
			started = domain.ParseTime(first)
		} else if !errors.Is(err, sql.ErrNoRows) {
			return c, err
		}
	}
	if !started.IsZero() {
		if age := int(now.Sub(started).Seconds()); age > 0 {
			c.SessionAgeSeconds = age
		}
	}
	return c, nil
}

// ---------- approvals ----------

const approvalCols = `id, decision_id, traffic_id, session_id, agent_id, server_id, tool_name, risk, reason, arguments, status, requested_at, expires_at, decided_at, decided_by, note`

func scanApproval(sc rowScanner) (*domain.Approval, error) {
	var a domain.Approval
	var argsJSON, requested, expires, decided string
	if err := sc.Scan(&a.ID, &a.DecisionID, &a.TrafficID, &a.SessionID, &a.AgentID, &a.ServerID, &a.ToolName, &a.Risk, &a.Reason, &argsJSON, &a.Status, &requested, &expires, &decided, &a.DecidedBy, &a.Note); err != nil {
		return nil, err
	}
	a.RequestedAt = domain.ParseTime(requested)
	a.ExpiresAt = domain.ParseTime(expires)
	if decided != "" {
		t := domain.ParseTime(decided)
		a.DecidedAt = &t
	}
	if strings.TrimSpace(argsJSON) == "" {
		argsJSON = "{}"
	}
	a.Arguments = json.RawMessage(argsJSON)
	return &a, nil
}

func (s *SQLite) CreateApproval(ctx context.Context, a *domain.Approval) error {
	if a.ID == "" {
		return errors.New("approval id is required")
	}
	if a.Status == "" {
		a.Status = domain.ApprovalPending
	}
	a.RequestedAt = nowOr(a.RequestedAt)
	if a.ExpiresAt.IsZero() {
		a.ExpiresAt = a.RequestedAt.Add(60 * time.Second)
	}
	decided := ""
	if a.DecidedAt != nil {
		decided = domain.FormatTime(*a.DecidedAt)
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO approvals (`+approvalCols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		a.ID, a.DecisionID, a.TrafficID, a.SessionID, a.AgentID, a.ServerID, a.ToolName, a.Risk, a.Reason, ensureJSON(a.Arguments, "{}"), a.Status,
		domain.FormatTime(a.RequestedAt), domain.FormatTime(a.ExpiresAt), decided, a.DecidedBy, a.Note)
	return err
}

func (s *SQLite) GetApproval(ctx context.Context, id string) (*domain.Approval, error) {
	a, err := scanApproval(s.db.QueryRowContext(ctx, `SELECT `+approvalCols+` FROM approvals WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return a, err
}

func (s *SQLite) UpdateApproval(ctx context.Context, a *domain.Approval) error {
	decided := ""
	if a.DecidedAt != nil {
		decided = domain.FormatTime(*a.DecidedAt)
	}
	res, err := s.db.ExecContext(ctx, `UPDATE approvals SET status=?, expires_at=?, decided_at=?, decided_by=?, note=?, arguments=?, reason=?, risk=? WHERE id=?`,
		a.Status, domain.FormatTime(a.ExpiresAt), decided, a.DecidedBy, a.Note, ensureJSON(a.Arguments, "{}"), a.Reason, a.Risk, a.ID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *SQLite) ListApprovals(ctx context.Context, f domain.ApprovalFilter) ([]domain.Approval, error) {
	limit := f.Limit
	if limit <= 0 {
		limit = 100
	}
	if limit > 500 {
		limit = 500
	}
	conds := []string{"1=1"}
	var args []any
	if f.Status != "" {
		conds = append(conds, "status = ?")
		args = append(args, f.Status)
	}
	if f.TraceID != "" {
		conds = append(conds, "traffic_id IN (SELECT id FROM traffic WHERE trace_id = ?)")
		args = append(args, f.TraceID)
	}
	if f.AgentID != "" {
		conds = append(conds, "agent_id = ?")
		args = append(args, f.AgentID)
	}
	args = append(args, limit)
	rows, err := s.db.QueryContext(ctx, `SELECT `+approvalCols+` FROM approvals WHERE `+strings.Join(conds, " AND ")+` ORDER BY requested_at DESC, id DESC LIMIT ?`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.Approval{}
	for rows.Next() {
		a, err := scanApproval(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *a)
	}
	return out, rows.Err()
}

// CountDecisions returns the total number of decisions matching a filter.
func (s *SQLite) CountDecisions(ctx context.Context, f domain.DecisionFilter) (int, error) {
	conds := []string{"1=1"}
	var args []any
	if f.SessionID != "" {
		conds = append(conds, "session_id = ?")
		args = append(args, f.SessionID)
	}
	if f.Tool != "" {
		conds = append(conds, "tool_name = ?")
		args = append(args, f.Tool)
	}
	if f.Effect != "" {
		conds = append(conds, "effect = ?")
		args = append(args, f.Effect)
	}
	var total int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM decisions WHERE `+strings.Join(conds, " AND "), args...).Scan(&total)
	return total, err
}

// CountApprovals returns the total number of approvals matching a filter.
func (s *SQLite) CountApprovals(ctx context.Context, f domain.ApprovalFilter) (int, error) {
	var total int
	var err error
	if f.Status != "" {
		err = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM approvals WHERE status = ?`, f.Status).Scan(&total)
	} else {
		err = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM approvals`).Scan(&total)
	}
	return total, err
}

func (s *SQLite) ExpireApprovals(ctx context.Context, now time.Time) error {
	_, err := s.db.ExecContext(ctx, `UPDATE approvals SET status = ?, decided_at = ?, note = CASE WHEN note = '' THEN 'expired' ELSE note END WHERE status = ? AND expires_at <= ?`,
		domain.ApprovalExpired, domain.FormatTime(now), domain.ApprovalPending, domain.FormatTime(now))
	return err
}
