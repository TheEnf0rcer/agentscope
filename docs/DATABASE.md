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
findings (independent, deduplicated by fingerprint)
lab_runs 1---* lab_results
audit_log (independent operator action records)
```

`servers` live in configuration and health is kept in memory; inventory rows store `server_id` as a string. This avoids writing secrets from server configuration (for example env-backed auth headers) into the database.

## Tables

### agents

| Column | Type | Notes |
| --- | --- | --- |
| `id` | TEXT PK | Agent identifier from `X-AgentScope-Agent` or default |
| `name` | TEXT NOT NULL DEFAULT '' | Display name (defaults to id) |
| `first_seen` | TEXT NOT NULL | RFC3339 UTC |
| `last_seen` | TEXT NOT NULL | RFC3339 UTC |
| `session_count` | INTEGER NOT NULL DEFAULT 0 | Incremented when a new session is seen |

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
| `evidence` | TEXT NOT NULL DEFAULT '{}' | Redacted JSON |
| `expected_behavior` | TEXT NOT NULL | |
| `observed_behavior` | TEXT NOT NULL | |
| `remediation` | TEXT NOT NULL | |
| `status` | TEXT NOT NULL DEFAULT 'open' | open / triaged / accepted_risk / false_positive / resolved |
| `first_seen` | TEXT NOT NULL | |
| `last_seen` | TEXT NOT NULL | |
| `occurrences` | INTEGER NOT NULL DEFAULT 1 | |
| `source` | TEXT NOT NULL DEFAULT '' | demo / lab |

Indexes: `findings(severity)`, `findings(status)`, `findings(category)`, `findings(last_seen DESC)`.

### lab_runs and lab_results

`lab_runs`: `id` TEXT PK, `started_at`, `finished_at`, `total`, `passed`, `failed`, `pass_rate` REAL, `triggered_by`.

`lab_results`: `id` TEXT PK, `run_id` (references `lab_runs.id`), `test_key`, `name`, `category`, `description`, `expected_behavior`, `observed_behavior`, `status` (`passed` / `failed`), `severity`, `duration_ms`, `evidence` (redacted JSON), `ord` (display order in the run, default 0). Index `lab_results(run_id)`.

### audit_log

Append-only operator audit records. Rows are written for sign-in, sign-out, approval decisions, and policy reloads.

| Column | Type | Notes |
| --- | --- | --- |
| `id` | TEXT PK | `aud_` + 12 random bytes hex |
| `timestamp` | TEXT NOT NULL | RFC3339 UTC |
| `actor` | TEXT NOT NULL | Operator name from the session or `X-AgentScope-Operator` (default `operator`) |
| `action` | TEXT NOT NULL | auth.login / auth.logout / approval.approved / approval.rejected / policy.reloaded / policy.reload_failed |
| `target_type` | TEXT NOT NULL DEFAULT '' | approval / policy / operator |
| `target_id` | TEXT NOT NULL DEFAULT '' | Approval id, policy source path, or operator name |
| `summary` | TEXT NOT NULL DEFAULT '' | Human-readable one-line description (bounded to 300 characters) |
| `details` | TEXT NOT NULL DEFAULT '{}' | JSON object with action-specific fields; error text is bounded |

Indexes: `audit_log(timestamp DESC)`, `audit_log(action)`, `audit_log(actor)`.

## Retention and pruning

`PruneTraffic(ctx, cutoff, maxRows)` deletes traffic older than `cutoff`, together with its decisions, approvals, and traffic-linked events, using explicit deletes (the schema declares no foreign-key constraints). It also deletes agent-reported events with an empty `traffic_id` that are older than `cutoff`, then trims traffic above `maxRows` newest rows with the same dependent deletes. A cutoff in the past removes nothing by age, so `capture.retention_days: 0` (Unix epoch cutoff) only applies the `max_rows` trim. Lab runs, findings, inventory, and the audit log are not pruned by the traffic janitor.

## PostgreSQL compatibility

The schema and queries avoid SQLite-only SQL apart from `?` placeholders and the PRAGMA settings. To add PostgreSQL:

1. Add a query wrapper that applies `Dialect.Rebind` to convert each `?` to `$1`, `$2`, ...; the SQLite store passes `?` directly today.
2. Use `TEXT` timestamps (RFC3339) as written by Go, or map them to `TIMESTAMPTZ` with the same scan strings.
3. Skip `SQLiteDialect.Pragma` (or replace it with a no-op).
4. Implement a small `BOOLEAN` conversion if desired; integer 0/1 works with `INTEGER` columns.
5. Run the same store test suite against a PostgreSQL container.

No PostgreSQL driver is included in this release, and no untested PostgreSQL support is claimed.
