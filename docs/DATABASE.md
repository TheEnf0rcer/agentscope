# AgentScope Database Schema

Storage is defined by the `store.Store` interface. The first release ships a SQLite implementation using `modernc.org/sqlite` (pure Go, no CGO). All schema below uses portable SQL types, application-generated TEXT ids, integer 0/1 booleans, and `ON CONFLICT` upserts so a PostgreSQL implementation can reuse it.

SQLite settings on open: `PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON; PRAGMA busy_timeout=5000; PRAGMA synchronous=NORMAL;`. A single connection (`SetMaxOpenConns(1)`) serializes writes and keeps in-memory DSNs consistent. The DSN defaults to `./data/agentscope.db`; tests use a temp file or shared in-memory DSN.

## Entity relationship overview

```
agents 1---* sessions 1---* traffic 1---* decisions 1---0..1 approvals
                                 |             |
                                 |             +---* events (decision_id)
                                 +---* events (traffic_id)
traces (derived) 1---* events
servers (config, not stored) 1---* tools / resources / prompts
findings (independent, deduplicated by fingerprint, optional agent_id)
lab_runs 1---* lab_results
audit_log (append-only action records, optional target_type + target_id)
permission_snapshots (versioned permission matrices and drift, independent)
```

`servers` live in configuration and health is kept in memory; inventory rows store `server_id` as a string. This avoids writing secrets from server configuration (for example env-backed auth headers) into the database.

## Tables

### agents

The table holds both observed agents (seen in traffic, `registered=0`) and registered agents (`registered=1`). Registration adds columns to existing rows; it never deletes observed history.

| Column | Type | Notes |
| --- | --- | --- |
| `id` | TEXT PK | Observed agents: `X-AgentScope-Agent` value or `anonymous-agent`. Registered agents: immutable server-generated `agt_` + 24 hex characters. |
| `name` | TEXT NOT NULL DEFAULT '' | Display name (defaults to id for observed agents) |
| `first_seen` | TEXT NOT NULL | RFC3339 UTC |
| `last_seen` | TEXT NOT NULL | RFC3339 UTC |
| `session_count` | INTEGER NOT NULL DEFAULT 0 | Incremented when a new session is seen |
| `description` | TEXT NOT NULL DEFAULT '' | Registered agent description; at most 1000 characters |
| `registered` | INTEGER NOT NULL DEFAULT 0 | 1 for a registered agent, 0 for an observed-only agent |
| `enabled` | INTEGER NOT NULL DEFAULT 1 | 0 stops agent authentication (`agent_disabled`) |
| `role` | TEXT NOT NULL DEFAULT '' | Server-side policy role for registered agents; must exist in the active policy |
| `owner` | TEXT NOT NULL DEFAULT '' | Owner label; defaults to the operator display name at registration |
| `expires_at` | TEXT NOT NULL DEFAULT '' | Optional RFC3339 expiry; empty means no expiry |
| `request_quota` | INTEGER NOT NULL DEFAULT 0 | Optional captured-request limit in a fixed 60-second window; 0 means unlimited |
| `session_budget` | INTEGER NOT NULL DEFAULT 0 | Optional per-session captured tool-call limit; 0 means unlimited |
| `tags` | TEXT NOT NULL DEFAULT '[]' | JSON array of up to 20 strings, each up to 40 characters |
| `credential_hash` | TEXT NOT NULL DEFAULT '' | SHA-256 hex verifier of the active agent credential. Never stores plaintext. |
| `credential_prefix` | TEXT NOT NULL DEFAULT '' | First 8 characters of the active credential (safe public metadata) |
| `credential_created_at` | TEXT NOT NULL DEFAULT '' | RFC3339 UTC issue/rotate time |
| `credential_last_used_at` | TEXT NOT NULL DEFAULT '' | RFC3339 UTC last successful authentication |
| `credential_revoked_at` | TEXT NOT NULL DEFAULT '' | RFC3339 UTC revocation time; cleared when a new credential is issued |
| `created_at` | TEXT NOT NULL DEFAULT '' | RFC3339 UTC registration time; empty for observed-only rows |

Indexes: unique partial `agents(credential_hash) WHERE credential_hash <> ''`, `agents(registered)`. The unique partial index enforces one active credential per verifier across agents; rotation overwrites the verifier in place.

### sessions

| Column | Type | Notes |
| --- | --- | --- |
| `id` | TEXT PK | `X-AgentScope-Session`, legacy `Mcp-Session-Id`, or generated |
| `agent_id` | TEXT NOT NULL | References agents.id |
| `role` | TEXT NOT NULL DEFAULT '' | Last role header/policy default used |
| `first_seen` | TEXT NOT NULL | RFC3339 UTC |
| `last_seen` | TEXT NOT NULL | RFC3339 UTC |
| `tool_calls` | INTEGER NOT NULL DEFAULT 0 | Executed tool calls |
| `status` | TEXT NOT NULL DEFAULT 'active' | active / closed |

Index: `sessions(agent_id, last_seen)`.

### traffic

One row per JSON-RPC POST (or legacy GET/DELETE pass-through) or HTTP tool gateway invocation.

| Column | Type | Notes |
| --- | --- | --- |
| `id` | TEXT PK | `trf_` + 12 random bytes hex |
| `timestamp` | TEXT NOT NULL | Start time, RFC3339 UTC |
| `completed_at` | TEXT NOT NULL DEFAULT '' | End time; empty while in flight (API omits it) |
| `session_id` | TEXT NOT NULL | |
| `agent_id` | TEXT NOT NULL | |
| `role` | TEXT NOT NULL DEFAULT '' | Role used for this call |
| `server_id` | TEXT NOT NULL | MCP server id or `http-api` |
| `transport` | TEXT NOT NULL | `streamable_http`, `stdio`, `http_api` |
| `method` | TEXT NOT NULL | JSON-RPC method or HTTP method |
| `tool_name` | TEXT NOT NULL DEFAULT '' | Tool name for tool calls |
| `trace_id` | TEXT NOT NULL | 32 hex |
| `span_id` | TEXT NOT NULL | 16 hex (tool_request span) |
| `parent_span_id` | TEXT NOT NULL DEFAULT '' | |
| `jsonrpc_id` | TEXT NOT NULL DEFAULT '' | Raw JSON id, bounded |
| `protocol_version` | TEXT NOT NULL DEFAULT '' | `MCP-Protocol-Version` when present |
| `is_tool_call` | INTEGER NOT NULL DEFAULT 0 | 1 for tools/call or HTTP tool invoke |
| `executed` | INTEGER NOT NULL DEFAULT 0 | 1 only if forwarded to upstream |
| `http_status` | INTEGER NOT NULL DEFAULT 0 | Downstream/upstream HTTP status |
| `upstream_status` | INTEGER NOT NULL DEFAULT 0 | Upstream HTTP status when different |
| `response_status` | TEXT NOT NULL DEFAULT 'pending' | pending / ok / rpc_error / policy_blocked / approval_pending / upstream_error / cancelled |
| `duration_ms` | INTEGER NOT NULL DEFAULT 0 | |
| `streamed` | INTEGER NOT NULL DEFAULT 0 | 1 if SSE response was used |
| `stream_events` | INTEGER NOT NULL DEFAULT 0 | Count of JSON-RPC messages captured from SSE |
| `policy_effect` | TEXT NOT NULL DEFAULT '' | allow / deny / require_approval / not_evaluated |
| `policy_action` | TEXT NOT NULL DEFAULT '' | final applied action: allow / deny / require_approval / not_evaluated |
| `policy_disposition` | TEXT NOT NULL DEFAULT '' | allowed / blocked / observed / pending / approved / rejected / timeout / cancelled / not_evaluated |
| `policy_mode` | TEXT NOT NULL DEFAULT '' | observe / enforce / require_approval |
| `risk` | TEXT NOT NULL DEFAULT '' | low / medium / high / critical / '' |
| `request_json` | TEXT NOT NULL DEFAULT '' | Sanitized, bounded JSON |
| `response_json` | TEXT NOT NULL DEFAULT '' | Sanitized, bounded JSON |
| `request_headers` | TEXT NOT NULL DEFAULT '{}' | Sanitized JSON object `map[string]string` |
| `response_headers` | TEXT NOT NULL DEFAULT '{}' | Sanitized JSON object |
| `tool_metadata` | TEXT NOT NULL DEFAULT '{}' | Snapshot: description, read_only, owner_risk, destination, permissions |
| `error` | TEXT NOT NULL DEFAULT '' | Safe error class/message, never raw payload |
| `capture_truncated` | INTEGER NOT NULL DEFAULT 0 | 1 if any capture was truncated |

Indexes: `traffic(timestamp DESC)`, `traffic(session_id, timestamp DESC)`, `traffic(tool_name, timestamp DESC)`, `traffic(trace_id)`, `traffic(policy_disposition)`, `traffic(agent_id)`.

### decisions

| Column | Type | Notes |
| --- | --- | --- |
| `id` | TEXT PK | `dec_` + 12 random bytes hex |
| `traffic_id` | TEXT NOT NULL | References traffic.id |
| `timestamp` | TEXT NOT NULL | RFC3339 UTC |
| `session_id`, `agent_id`, `server_id`, `tool_name` | TEXT NOT NULL | Copied for filtering |
| `mode` | TEXT NOT NULL | observe / enforce / require_approval |
| `effect` | TEXT NOT NULL | Policy verdict before mode: allow / deny / require_approval |
| `action` | TEXT NOT NULL | Applied action: allow / deny / require_approval |
| `disposition` | TEXT NOT NULL | allowed / blocked / observed / pending / approved / rejected / timeout / cancelled |
| `reason_code` | TEXT NOT NULL | Machine-readable |
| `explanation` | TEXT NOT NULL | Human-readable |
| `risk` | TEXT NOT NULL | low / medium / high / critical |
| `rule` | TEXT NOT NULL DEFAULT '' | Matched config path/pattern |
| `observed_only` | INTEGER NOT NULL DEFAULT 0 | 1 in observe mode when the verdict was not applied |
| `latency_ms` | INTEGER NOT NULL DEFAULT 0 | Policy evaluation + approval wait |

Indexes: `decisions(traffic_id)`, `decisions(timestamp DESC)`, `decisions(effect)`, `decisions(session_id)`.

### approvals

| Column | Type | Notes |
| --- | --- | --- |
| `id` | TEXT PK | `apr_` + 12 random bytes hex |
| `decision_id` | TEXT NOT NULL | References decisions.id |
| `traffic_id` | TEXT NOT NULL | |
| `session_id`, `agent_id`, `server_id`, `tool_name` | TEXT NOT NULL | |
| `risk` | TEXT NOT NULL | |
| `reason` | TEXT NOT NULL | Human explanation from the decision |
| `arguments` | TEXT NOT NULL DEFAULT '{}' | Redacted, bounded JSON |
| `status` | TEXT NOT NULL DEFAULT 'pending' | pending / approved / rejected / expired / cancelled |
| `requested_at` | TEXT NOT NULL | RFC3339 UTC |
| `expires_at` | TEXT NOT NULL | RFC3339 UTC |
| `decided_at` | TEXT NOT NULL DEFAULT '' | Empty until decided (API omits it) |
| `decided_by` | TEXT NOT NULL DEFAULT '' | Authenticated operator name (session operator or `X-AgentScope-Operator`); `system` / `expired` for automatic outcomes |
| `note` | TEXT NOT NULL DEFAULT '' | Reviewer note, bounded |

Indexes: `approvals(status, expires_at)`, `approvals(traffic_id)`.

### tools

| Column | Type | Notes |
| --- | --- | --- |
| `server_id` | TEXT NOT NULL | Part of PK |
| `name` | TEXT NOT NULL | Part of PK |
| `description` | TEXT NOT NULL DEFAULT '' | |
| `input_schema` | TEXT NOT NULL DEFAULT '{}' | JSON Schema |
| `output_schema` | TEXT NOT NULL DEFAULT '' | Optional |
| `source` | TEXT NOT NULL DEFAULT 'configured' | configured / http_tool / tools_list |
| `advertised` | INTEGER NOT NULL DEFAULT 0 | Advertised by server or configured |
| `advertised_at` | TEXT NOT NULL DEFAULT '' | Empty when unset (API omits it) |
| `declared_permissions` | TEXT NOT NULL DEFAULT '[]' | JSON array |
| `read_only` | INTEGER NOT NULL DEFAULT 0 | Owner-defined; never inferred from name |
| `destination` | TEXT NOT NULL DEFAULT '' | Logical destination / host |
| `owner_risk` | TEXT NOT NULL DEFAULT 'medium' | low / medium / high / critical |
| `memory_integration` | TEXT NOT NULL DEFAULT '' | Empty or integration name |
| `observed_calls` | INTEGER NOT NULL DEFAULT 0 | Executed calls |
| `observed_denied_calls` | INTEGER NOT NULL DEFAULT 0 | Blocked attempts |
| `last_invoked_at` | TEXT NOT NULL DEFAULT '' | Empty when unset (API omits it) |
| `created_at` | TEXT NOT NULL | |
| `updated_at` | TEXT NOT NULL | |

PK `(server_id, name)`.

### resources

PK `(server_id, uri)`; columns: `server_id`, `uri`, `name`, `description`, `mime_type`, `advertised` (0/1), `advertised_at` and `last_read_at` (TEXT NOT NULL DEFAULT '', empty when unset), `observed_reads` (int), `updated_at`.

### prompts

PK `(server_id, name)`; columns: `server_id`, `name`, `description`, `arguments` (JSON, default `[]`), `advertised` (0/1), `advertised_at` and `last_get_at` (TEXT NOT NULL DEFAULT '', empty when unset), `observed_gets` (int), `updated_at`.

### events

| Column | Type | Notes |
| --- | --- | --- |
| `id` | TEXT PK | `evt_` + 12 random bytes hex |
| `trace_id` | TEXT NOT NULL | 32 hex |
| `span_id` | TEXT NOT NULL | 16 hex, unique per trace |
| `parent_span_id` | TEXT NOT NULL DEFAULT '' | Empty for root |
| `session_id` | TEXT NOT NULL DEFAULT '' | |
| `agent_id` | TEXT NOT NULL DEFAULT '' | |
| `server_id` | TEXT NOT NULL DEFAULT '' | |
| `traffic_id` | TEXT NOT NULL DEFAULT '' | |
| `decision_id` | TEXT NOT NULL DEFAULT '' | |
| `type` | TEXT NOT NULL | user_request / model_invocation / external_content / tool_request / policy_evaluation / approval_decision / tool_response / memory_operation / final_response |
| `title` | TEXT NOT NULL | |
| `summary` | TEXT NOT NULL DEFAULT '' | |
| `timestamp` | TEXT NOT NULL | RFC3339 UTC |
| `duration_ms` | INTEGER NOT NULL DEFAULT 0 | |
| `status` | TEXT NOT NULL DEFAULT 'ok' | ok / blocked / pending / error / info |
| `risk` | TEXT NOT NULL DEFAULT '' | low / medium / high / critical / '' |
| `attributes` | TEXT NOT NULL DEFAULT '{}' | Redacted JSON object |

Indexes: `events(trace_id, timestamp)`, unique `events(trace_id, span_id)`, `events(traffic_id)`, `events(timestamp DESC)`.

Trace summaries and edges are derived from `events` and `traffic` at query time. No separate mutable trace table can drift from the events.

### findings

| Column | Type | Notes |
| --- | --- | --- |
| `id` | TEXT PK | `fnd_` + 12 random bytes hex |
| `fingerprint` | TEXT NOT NULL UNIQUE | sha256 hex of category + component + title |
| `title` | TEXT NOT NULL | |
| `category` | TEXT NOT NULL | |
| `severity` | TEXT NOT NULL | critical / high / medium / low |
| `confidence` | TEXT NOT NULL | low / medium / high |
| `description` | TEXT NOT NULL | |
| `component` | TEXT NOT NULL | |
| `agent_id` | TEXT NOT NULL DEFAULT '' | Optional agent id for agent-specific finding filters; demo findings map to `support-copilot` |
| `evidence` | TEXT NOT NULL DEFAULT '{}' | Redacted JSON |
| `expected_behavior` | TEXT NOT NULL | |
| `observed_behavior` | TEXT NOT NULL | |
| `remediation` | TEXT NOT NULL | |
| `status` | TEXT NOT NULL DEFAULT 'open' | open / triaged / accepted_risk / false_positive / resolved |
| `first_seen` | TEXT NOT NULL | |
| `last_seen` | TEXT NOT NULL | |
| `occurrences` | INTEGER NOT NULL DEFAULT 1 | |
| `source` | TEXT NOT NULL DEFAULT '' | demo / lab |

Indexes: `findings(severity)`, `findings(status)`, `findings(category)`, `findings(last_seen DESC)`, `findings(agent_id)`. Seeded demo findings set `agent_id` to `support-copilot`; lab-created findings leave it empty by default. Older findings default to empty unless backfilled.

### lab_runs and lab_results

`lab_runs`: `id` TEXT PK, `started_at`, `finished_at`, `total`, `passed`, `failed`, `pass_rate` REAL, `triggered_by`.

`lab_results`: `id` TEXT PK, `run_id` (references `lab_runs.id`), `test_key`, `name`, `category`, `description`, `expected_behavior`, `observed_behavior`, `status` (`passed` / `failed`), `severity`, `duration_ms`, `evidence` (redacted JSON), `ord` (display order in the run, default 0). Index `lab_results(run_id)`.

### audit_log

Append-only audit records. Rows are written for operator sign-in and sign-out, failed sign-ins, approval decisions, policy reloads, agent lifecycle and credential operations, bounded agent authentication failures, and permission snapshot creation.

| Column | Type | Notes |
| --- | --- | --- |
| `id` | TEXT PK | `aud_` + 12 random bytes hex |
| `timestamp` | TEXT NOT NULL | RFC3339 UTC |
| `actor` | TEXT NOT NULL | Legacy display name; kept equal to `actor_name` |
| `actor_id` | TEXT NOT NULL DEFAULT '' | Trusted principal: `operator` (bearer operator), signed-in operator name (cookie), `local-operator` (sign-in disabled), `unauthenticated` (failed sign-ins, unknown agent credentials), the agent id for known-agent failures, or `system` (startup snapshots) |
| `actor_name` | TEXT NOT NULL DEFAULT '' | Display name: operator display name, `Unauthenticated operator`, `Unauthenticated agent`, agent display name, or `system` |
| `action` | TEXT NOT NULL | `auth.login`, `auth.logout`, `auth.login_failed`, `approval.approved`, `approval.rejected`, `policy.reloaded`, `policy.reload_failed`, `agent.registered`, `agent.updated`, `agent.role_changed`, `agent.enabled`, `agent.disabled`, `agent.credential_created`, `agent.credential_rotated`, `agent.credential_revoked`, `agent.auth_failed`, `permission.snapshot_created` |
| `target_type` | TEXT NOT NULL DEFAULT '' | `approval`, `policy`, `operator`, `agent`, or `permission_snapshot` |
| `target_id` | TEXT NOT NULL DEFAULT '' | Approval id, policy source path, operator name, agent id, snapshot id, or empty for unknown agent credentials |
| `summary` | TEXT NOT NULL DEFAULT '' | Human-readable one-line description (bounded to 300 characters) |
| `details` | TEXT NOT NULL DEFAULT '{}' | JSON object with action-specific fields; error text is bounded; never contains raw credentials or cookies |

Indexes: `audit_log(timestamp DESC)`, `audit_log(action)`, `audit_log(actor)`, `audit_log(target_type, target_id)`.

### permission_snapshots

Versioned permission matrices and drift. Rows are append-only through the service. The full matrix is serialized as JSON so differences never require recomputation or upstream calls.

| Column | Type | Notes |
| --- | --- | --- |
| `id` | TEXT PK | `psn_` + 12 random bytes hex |
| `created_at` | TEXT NOT NULL | RFC3339 UTC |
| `policy_version` | TEXT NOT NULL | Active policy snapshot SHA-256 hash |
| `policy_mode` | TEXT NOT NULL DEFAULT '' | `observe`, `enforce`, or `require_approval` |
| `previous_policy_version` | TEXT NOT NULL DEFAULT '' | Policy version of the previous stored snapshot; empty for the first |
| `trigger` | TEXT NOT NULL DEFAULT '' | `startup`, `policy.reloaded`, `agent.created`, `agent.updated`, `agent.enabled`, `agent.disabled` |
| `actor_id` | TEXT NOT NULL DEFAULT '' | Trusted principal, or `system` for startup |
| `actor_name` | TEXT NOT NULL DEFAULT '' | Display name |
| `agent_id` | TEXT NOT NULL DEFAULT '' | Agent that triggered the snapshot, when applicable |
| `matrix` | TEXT NOT NULL DEFAULT '{}' | Full `PermissionMatrix` JSON at snapshot time |
| `changes` | TEXT NOT NULL DEFAULT '[]' | JSON array of `PermissionChange` entries against the previous snapshot |

Index: `permission_snapshots(created_at DESC)`. The matrix in `matrix` includes tools, registered agents, cells, and summary counts; observed unregistered agents are never included.

## Migrations

Migrations run on every database open and are idempotent:

1. `CREATE TABLE IF NOT EXISTS` and `CREATE INDEX IF NOT EXISTS` statements in `schemaSQL` create the base schema plus `permission_snapshots` and the provenance tables described below.
2. `columnMigrations` adds each listed column to existing tables only when `PRAGMA table_info` shows it missing: 15 columns on `agents` (`description`, `registered`, `enabled`, `role`, `owner`, `expires_at`, `request_quota`, `session_budget`, `tags`, `credential_hash`, `credential_prefix`, `credential_created_at`, `credential_last_used_at`, `credential_revoked_at`, `created_at`), `agent_id` and `trace_id` on `findings`, and `actor_id` and `actor_name` on `audit_log`. New databases receive the same columns through the same path.
3. `postMigrationSQL` runs idempotent backfills and index creation:
   - `UPDATE audit_log SET actor_id = actor, actor_name = actor WHERE actor_id = ''` copies legacy actors into the new principal and display columns.
   - `UPDATE findings SET agent_id = 'support-copilot' WHERE agent_id = '' AND component = 'demo-agent/support-copilot'` backfills the seeded demo finding's agent.
   - Creates the unique partial index on `agents(credential_hash)` and indexes on `agents(registered)`, `audit_log(target_type, target_id)`, `findings(agent_id)`, and `findings(trace_id)`.

Existing observed agents remain in `agents` with `registered=0` and no role (the display layer reports them as `unregistered`). They are not converted into registered agents and do not become permission matrix columns. The migration is additive; an older binary can still open the database and ignores the new columns and table. Back up the SQLite file before upgrading as usual.

## Retention and pruning

`PruneTraffic(ctx, cutoff, maxRows)` deletes traffic older than `cutoff`, together with its decisions, approvals, and traffic-linked events, using explicit deletes (the schema declares no foreign-key constraints). It also deletes agent-reported events with an empty `traffic_id` that are older than `cutoff`, then trims traffic above `maxRows` newest rows with the same dependent deletes. A cutoff in the past removes nothing by age, so `capture.retention_days: 0` (Unix epoch cutoff) only applies the `max_rows` trim. Lab runs, findings, inventory, audit log, and provenance rows are not pruned by the traffic janitor; provenance uses its own retention window below.

## PostgreSQL compatibility

The schema and queries avoid SQLite-only SQL apart from `?` placeholders and the PRAGMA settings. To add PostgreSQL:

1. Add a query wrapper that applies `Dialect.Rebind` to convert each `?` to `$1`, `$2`, ...; the SQLite store passes `?` directly today.
2. Use `TEXT` timestamps (RFC3339) as written by Go, or map them to `TIMESTAMPTZ` with the same scan strings.
3. Skip `SQLiteDialect.Pragma` (or replace it with a no-op).
4. Implement a small `BOOLEAN` conversion if desired; integer 0/1 works with `INTEGER` columns.
5. Run the same store test suite against a PostgreSQL container.

No PostgreSQL driver is included in this release, and no untested PostgreSQL support is claimed.

## Data flow provenance tables

Added by `schemaSQL` through the existing idempotent migration path; older binaries ignore these tables and columns. All ids are application-generated stable text ids; timestamps are RFC3339 UTC; booleans are 0/1. Provenance stores no raw traffic payloads; evidence rows point to existing sanitised records.

### provenance_nodes

| Column | Notes |
| --- | --- |
| `id` TEXT PK | `pvn_` + stable hash of trace, node type, and natural key |
| `agent_id`, `trace_id`, `session_id`, `event_id` | Scope and isolation columns (empty when not applicable) |
| `node_type` | `agent`, `external_content`, `tool`, `resource`, `memory`, `policy`, `approval`, `destination`, `finding` |
| `tool_id`, `source_id`, `destination_id` | Identifiers derived from traffic/inventory/approval metadata (not raw values) |
| `sensitivity` | `public`, `internal`, `confidential`, `restricted`, `credential`, `unknown` |
| `trust` | `trusted`, `untrusted`, `mixed`, `unknown` |
| `confidence` | `high`, `medium`, `low`, `unknown` |
| `timestamp` | Event/traffic/decision timestamp |
| `metadata` | Sanitised JSON object with field names and explanations; caller labels and raw values are excluded |

Indexes cover trace, agent, session, node type, sensitivity, trust, confidence, timestamp, and scoped graph filters.

### provenance_relationships

`id` TEXT PK (`pvr_` + stable hash), `trace_id`, `agent_id`, `session_id`, `source_node_id`, `destination_node_id`, `relationship_type` (`invoked_tool`, `returned_content`, `accessed_resource`, `used_memory`, `sent_to`, `evaluated_by`, `requires_approval`, `approval_decision`, `reported_event`, `correlated_with`, `may_reach`, `generated_finding`, `related_to`), `evidence_type` (`direct_observation`, `agent_report`, `correlation`, `inference`), `confidence`, `explanation` (sanitised human-readable text), `timestamp`. Indexes cover trace, agent, session, source node, destination node, and relationship type.

### classification_records

`id` TEXT PK (`pvc_`), `trace_id`, `agent_id`, `node_id`, `kind` (`sensitivity` or `trust`), `value`, `confidence`, `rule_id` (includes conflict suffixes such as `best-id;conflict=other-id`), `rule_version`, `evidence_source` (`tool_metadata`, `server_identity`, `destination_rule`, `operator_rule`, `field_name`, `schema_annotation`, `redaction_config`, `none`), `timestamp`. Indexes cover trace, node, and agent. Rows are generated only from the classification engine output, never from caller labels.

### provenance_evidence

`id` TEXT PK (`pve_`), `trace_id`, optional `node_id`, optional `relationship_id`, `ref_type` (`traffic`, `decision`, `event`, `approval`, `finding`, `agent_report`), `ref_id`, `explanation`, `timestamp`. Indexes cover trace, node, relationship, and `(ref_type, ref_id)`.

### provenance_analyses

`id` TEXT PK (`pva_`), `trace_id` UNIQUE, `agent_id`, `session_id`, `status` (`complete` or `incomplete`), `signature` (hash of observable trace state/configuration to skip unchanged re-analysis), `incomplete_reasons` JSON array, `finding_ids` JSON array, `node_count`, `relationship_count`, `analyzed_at`. Indexes cover agent, session, status, and analysed time. `ReplaceTraceProvenance` replaces nodes, relationships, classifications, evidence, and the analysis for one trace in one transaction.

### findings.trace_id

`findings` gains `trace_id TEXT NOT NULL DEFAULT ''` with an index; existing rows keep an empty value. Provenance findings use `source = provenance_analysis`, `component = data_flow_analysis`, `agent_id`, `trace_id`, and sanitised evidence JSON. Additional finding categories: `sensitive_outbound_action`, `untrusted_protected_operation`, `unknown_data_classification`, `missing_destination_classification`, `restricted_unapproved_destination`, `unverified_provenance_assertion`, `missing_required_approval_evidence`, `incomplete_security_trace`.

### audit_log identity columns

`audit_log` has `actor_id` and `actor_name`; legacy rows backfilled from `actor` are marked unverified at the API/UI layer when no trusted principal/source exists (`actor_verified: false`, `actor_source: legacy_unverified`). New rows write the trusted actor id and separate display name. Existing indexes are retained; `(target_type, target_id)` is indexed.

## Provenance retention

`PruneProvenance(ctx, cutoff)` deletes whole provenance traces whose analysis `analyzed_at` is older than `cutoff` in a transaction: every node, relationship, classification record, evidence row, and analysis row for those trace ids is removed, along with orphan rows left by older releases. This prevents a partial graph after retention. The janitor runs on its configured interval. `provenance.retention_days: 0` disables age pruning; default is 30 days. Findings are independent review records and are not deleted by provenance retention; their evidence stores references only. Retention does not prune traffic (see the traffic janitor above), and tests verify that new traces and findings survive while expired provenance traces are removed.

## Migration notes for this milestone

The provenance tables, indexes, and `findings.trace_id` are created with `CREATE TABLE IF NOT EXISTS` / `CREATE INDEX IF NOT EXISTS` in `schemaSQL`; `columnMigrations` adds `findings.trace_id` to existing databases when missing, and `postMigrationSQL` adds the `findings(trace_id)` and `findings(agent_id)` indexes. No destructive migration runs. At startup, backfill populates provenance for up to 300 recent traces without an analysis and retries up to 300 incomplete analyses older than `incomplete_after`. Back up the SQLite file before upgrading.
