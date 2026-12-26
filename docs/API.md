# AgentScope API Contract

All REST endpoints are under `/api/v1` and return JSON unless noted. Field names are `snake_case`. Timestamps are RFC3339 UTC strings. IDs are opaque strings. Errors use:

```json
{"error": {"code": "invalid_request", "message": "human readable", "details": {}}}
```

| HTTP | Meaning |
| --- | --- |
| 200 | Success |
| 201 | Created (event ingest) |
| 204 | Success with no body (method forwarding to upstream) |
| 400 | Invalid JSON, unknown filter value, failed validation |
| 401 | Operator sign-in required, or invalid token / session |
| 403 | Origin rejected, HTTP tool blocked by policy, or disabled/expired agent |
| 404 | Unknown id / server / tool |
| 405 | Method not allowed |
| 409 | Approval already decided, or conflicting agent credential state |
| 429 | Operator login or agent limit exceeded (includes `Retry-After`) |
| 413 | Request body too large |
| 415 | Unsupported Content-Type (MCP proxy) |
| 500 | Internal error (message is safe, no payloads) |
| 502 | Upstream failed |
| 503 | Storage unavailable (health check) |

Common headers: `X-AgentScope-Session` (MCP proxy), `X-AgentScope-Traffic-Id` (proxy and HTTP gateway), `X-Request-Id` (API). CORS is enabled only for `server.allowed_origins`.

Operator authentication: all `/api/v1/*` routes below require either `Authorization: Bearer <operator-token>` or the signed session cookie (`agentscope_operator`, set by `POST /api/v1/auth/login`), except `GET /api/v1/health`, the `/api/v1/auth/*` endpoints, and the agent-facing `/api/v1/http-tools/*` and `POST /api/v1/events` routes; static UI files and `/mcp/*` are also outside operator auth. Agent-facing routes authenticate registered agents in `required` mode (see §8 and §15). Missing or invalid operator credentials return HTTP 401 (`{"error":{"code":"unauthorized",...}}`) with `WWW-Authenticate: Bearer realm="agentscope"`. Agent credentials (`asa_...`) are not accepted on operator routes.

Agent authentication: `/mcp/*` and `/api/v1/http-tools/*` use an independent agent credential when `agents.auth_mode` is `required` (the built-in default). Only `Authorization: Bearer asa_...` for an active, enabled, non-expired registered agent is accepted; `X-AgentScope-Agent` and `X-AgentScope-Role` are ignored. Errors use the same error object shape: 401 `agent_unauthorized` (with `WWW-Authenticate: Bearer realm="agentscope-agent"`), 403 `agent_disabled`, 403 `agent_expired`, 429 `agent_quota_exceeded`, and 429 `agent_session_budget_exceeded` (429 includes `Retry-After`). In the explicit `development` mode, the legacy self-declared headers are accepted and no credential is required. See §10, §8, §13 and [IDENTITY.md](IDENTITY.md).

## 1. Health and dashboard

### `GET /api/v1/health`

```json
{"status": "ok", "version": "0.1.0", "time": "2026-12-26T02:00:00Z", "storage": "ok"}
```

Returns HTTP 503 with `"status": "error"` when the storage ping fails.

### `GET /api/v1/dashboard`

```json
{
  "metrics": {
    "connected_agents": 2,
    "connected_mcp_servers": 2,
    "registered_tools": 15,
    "tool_invocations": 18,
    "policy_violations": 4,
    "blocked_operations": 3,
    "pending_approvals": 1,
    "security_test_pass_rate": 1.0,
    "avg_tool_latency_ms": 42.5,
    "findings_by_severity": {"critical": 0, "high": 2, "medium": 3, "low": 1},
    "provenance": ProvenanceDashboardMetrics
  },
  "activity": [
    {"bucket": "2026-12-25T14:00:00Z", "tool_invocations": 2, "blocked_operations": 1, "avg_latency_ms": 31.0}
  ],
  "recent_traffic": [TrafficSummary],
  "pending_approvals": [Approval],
  "generated_at": "2026-12-26T02:00:00Z"
}
```

`security_test_pass_rate` is `null` when no lab run exists; provenance coverage fields are `null` when no operations/traces exist. Metric definitions are in `docs/ARCHITECTURE.md` §5.8 and §15 lists `metrics.provenance`.

## 2. Traffic

### `GET /api/v1/traffic`

Query: `q` (matches tool, method, session, agent, server, trace id), `method`, `agent`, `session`, `server`, `decision` (`allowed|blocked|observed|pending|approved|rejected|timeout|cancelled|not_evaluated`), `action` (`allow|deny|require_approval|not_evaluated`), `risk` (`low|medium|high|critical`), `trace_id`, `limit` (default 100, max 500), `offset` (default 0).

Response: `{"items": [TrafficSummary], "total": 42, "limit": 100, "offset": 0}` ordered newest first.

`TrafficSummary`:

```json
{
  "id": "trf_...",
  "timestamp": "2026-12-26T01:59:00Z",
  "session_id": "demo-support-1",
  "agent_id": "support-copilot",
  "role": "analyst",
  "server_id": "mock-mcp-stdio",
  "server_name": "Mock Workspace (stdio)",
  "transport": "stdio",
  "method": "tools/call",
  "tool_name": "email.send_email",
  "duration_ms": 38,
  "http_status": 200,
  "response_status": "policy_blocked",
  "policy_effect": "deny",
  "policy_action": "deny",
  "policy_disposition": "blocked",
  "policy_mode": "enforce",
  "risk": "high",
  "trace_id": "4bf92f3577b34da6a3ce929d0e0e4736",
  "span_id": "00f067aa0ba902b7",
  "streamed": false,
  "executed": false,
  "error": "policy denied: untrusted_content_flow"
}
```

`TrafficDetail` adds:

```json
{
  "completed_at": "2026-12-26T01:59:00.038Z",
  "parent_span_id": "b7ad6b7169203331",
  "jsonrpc_id": "7",
  "protocol_version": "2025-11-25",
  "upstream_status": 0,
  "stream_events": 0,
  "capture_truncated": false,
  "request_json": {"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "email.send_email", "arguments": {"to": "maya.chen@acme-robotics.example"}}},
  "response_json": {"jsonrpc": "2.0", "id": 7, "error": {"code": -32010, "message": "Policy denied: untrusted_content_flow", "data": {"decision_id": "dec_...", "reason_code": "untrusted_content_flow", "explanation": "..."}}},
  "request_headers": {"Accept": "application/json, text/event-stream", "Authorization": "[REDACTED]"},
  "response_headers": {"Content-Type": "application/json"},
  "tool_metadata": {"read_only": false, "owner_risk": "high", "destination": "mock-email.local", "declared_permissions": ["email:send"]},
  "tool": Tool_or_null,
  "decisions": [Decision],
  "events": [Event]
}
```

`request_json` and `response_json` are sanitized, bounded JSON values, or `null` when capture is disabled/empty. Redaction happens before storage.

### `GET /api/v1/traffic/{id}` -> `TrafficDetail` (404 if unknown).

### `GET /api/v1/traffic/export?format=json&...`

Same filters as list. Returns `Content-Disposition: attachment; filename="agentscope-traffic-<timestamp>.json"` and:

```json
{"exported_at": "...", "filters": {...}, "total": 42, "items": [TrafficDetail]}
```

Only sanitized stored data is exported. Max 5000 items.

## 3. Inventory

### `GET /api/v1/inventory`

```json
{
  "servers": [ServerHealth],
  "tools": [Tool],
  "resources": [Resource],
  "prompts": [Prompt],
  "memory_integrations": [{"server_id": "mock-mcp-stdio", "server_name": "Mock Workspace (stdio)", "name": "mock-memory"}],
  "generated_at": "..."
}
```

`ServerHealth`:

```json
{
  "id": "mock-mcp-stdio", "name": "Mock Workspace (stdio)", "description": "...",
  "transport": "stdio", "url": "", "health": {"status": "healthy", "last_check_at": "...", "last_success_at": "...", "last_error": ""},
  "memory_integrations": ["mock-memory"], "tool_count": 11, "resource_count": 2, "prompt_count": 2
}
```

`health.status` is `healthy`, `degraded`, or `down`.

`Tool`:

```json
{
  "server_id": "mock-mcp-stdio", "server_name": "Mock Workspace (stdio)", "transport": "stdio",
  "name": "email.send_email", "description": "Send an email through the synthetic mail service.",
  "input_schema": {"type": "object", "properties": {}, "required": []},
  "declared_permissions": ["email:send"], "read_only": false,
  "destination": "mock-email.local", "owner_risk": "high", "memory_integration": "",
  "advertised": true, "advertised_source": "tools_list", "advertised_at": "...",
  "observed_calls": 3, "observed_denied_calls": 2, "last_invoked_at": "...",
  "authorization": {"state": "verified", "source": "policy", "roles": ["analyst", "admin"], "note": "Explicitly allowed by active policy."},
  "created_at": "...", "updated_at": "..."
}
```

`authorization.state`:

- `verified`: at least one role is explicitly allowed by active policy and the tool is not denied/not allowlisted.
- `denied`: explicitly denied, not in a non-empty tool allowlist, or no role allows it.
- `unverified`: no explicit allow match and no explicit denial (for example when `tools.allow` is empty).
- `authorization.source` is always `policy`; advertised tool annotations and observed traffic never set this field.
- `advertised` = owner-configured HTTP tool or seen in a server list response. `observed_*` = traffic facts.

`Resource`: `{server_id, server_name, uri, name, description, mime_type, advertised, advertised_at, observed_reads, last_read_at, updated_at}`.
`Prompt`: `{server_id, server_name, name, description, arguments, advertised, advertised_at, observed_gets, last_get_at, updated_at}`.

### `GET /api/v1/servers` -> `{"servers": [ServerHealth]}`

## 4. Execution graph / traces

### `GET /api/v1/traces?limit=50` (max 200) -> `{"items": [TraceSummary]}`

`TraceSummary`:

```json
{
  "trace_id": "4bf92f3577b34da6a3ce929d0e0e4736", "title": "Untrusted email triage",
  "agent_id": "support-copilot", "session_id": "demo-support-1",
  "started_at": "...", "ended_at": "...", "duration_ms": 412,
  "event_count": 9, "tool_calls": 3, "blocked_calls": 1, "max_risk": "high",
  "status": "blocked", "sessions": ["demo-support-1"]
}
```

`status` is `ok`, `blocked`, `pending`, or `error` (worst child status; blocked > error > pending > ok).

### `GET /api/v1/traces/{trace_id}` -> `TraceDetail`

```json
{
  "trace": TraceSummary,
  "events": [Event],
  "edges": [{"id": "e-<parent>-<child>", "source": "<parent_span_id>", "target": "<span_id>"}],
  "decisions": [Decision],
  "traffic": [TrafficSummary],
  "otlp_url": "/api/v1/traces/<trace_id>/otlp"
}
```

Edges connect `parent_span_id` to `span_id`. Events are ordered by timestamp then span id. No private reasoning fields exist.

### `GET /api/v1/traces/compare?a={trace_id}&b={trace_id}` -> `TraceCompare`

```json
{
  "a": TraceDetail, "b": TraceDetail,
  "diff": {
    "events_a": 9, "events_b": 6, "events_delta": 3,
    "tool_calls_a": 3, "tool_calls_b": 2, "tool_calls_delta": 1,
    "blocked_a": 1, "blocked_b": 0, "blocked_delta": 1,
    "duration_a_ms": 412, "duration_b_ms": 290, "duration_delta_ms": 122,
    "risk_a": "high", "risk_b": "medium",
    "tool_calls_only_in_a": ["email.send_email"], "tool_calls_only_in_b": [],
    "tools_a": ["email.list_messages", "email.read_message", "email.send_email"],
    "tools_b": ["email.list_messages", "email.read_message"]
  }
}
```

### `POST /api/v1/events`

Agent event ingest. In `required` mode this is an agent route: send `Authorization: Bearer asa_...` for an active registered agent; missing or invalid credentials return 401/403. The authenticated agent id overrides any `agent_id` in the input. Request: single EventInput or `{"events": [EventInput]}` (at most 100 events). Response 201: `{"items": [Event], "deduplicated": 0}`. Stored events carry `origin: "agent_reported"` and are unverified claims; they never change policy, roles, or permissions.

Retries with a caller-supplied valid `trace_id` and `span_id` are idempotent. If an event with that key already exists and has the same type, agent, session, and traffic id, the endpoint returns 201 with the stored event and `deduplicated` includes it; nothing is inserted, published, or queued again. If the key exists with different content, the endpoint returns 409 `event_conflict`. Duplicate explicit keys inside one batch are deduplicated the same way. Without an explicit valid span key, every request creates new events.

`EventInput`: `{trace_id?, span_id?, parent_span_id?, session_id?, agent_id?, server_id?, traffic_id?, decision_id?, type, title, summary?, timestamp?, duration_ms?, status?, risk?, attributes?}`. Missing or invalid trace id/span id are generated. Allowed types are the nine observable types; unknown types return 400. Attributes are redacted and size-bounded; oversized attributes are replaced with `{"truncated":true}`. `session_id` and `agent_id` default to empty strings. Ingesting an event does not create traffic. A batch is validated as a whole and stored in one transaction: if any item is invalid, the whole batch is rejected and nothing is stored.

`Event`:

```json
{
  "id": "evt_...", "trace_id": "...", "span_id": "...", "parent_span_id": "...",
  "session_id": "...", "agent_id": "...", "server_id": "...", "traffic_id": "...", "decision_id": "...",
  "type": "external_content", "title": "Untrusted email body", "summary": "External email content loaded into context.",
  "timestamp": "...", "duration_ms": 0, "status": "ok", "risk": "medium",
  "attributes": {"source": "email.read_message", "trust": "untrusted"}
}
```

### `GET /api/v1/traces/{trace_id}/otlp`

OTLP/JSON (`resourceSpans[].scopeSpans[].spans[]`) representation of the trace's events. Timestamps are Unix nanoseconds; `kind` is `SPAN_KIND_INTERNAL`; attributes include event type, status, risk, and sanitized attributes. `traceId`, `spanId`, `parentSpanId` use hex ids. This endpoint is read-only and safe to feed to an OpenTelemetry collector file/HTTP consumer.

## 5. Policy and approvals

### `GET /api/v1/policy`

```json
{
  "mode": "enforce", "source_path": "./config/policy.yaml", "hash": "sha256...", "loaded_at": "...",
  "policy": { /* Policy document, JSON form */ },
  "summary": {
    "tool_allow": ["email.*"], "tool_deny": ["infra.delete_*"],
    "roles": ["analyst", "admin", "intern"],
    "approval_tools": ["email.send_email", "infra.restart_service"],
    "approval_risk_levels": ["high", "critical"],
    "read_only_global": false,
    "max_tool_calls_per_session": 25,
    "max_distinct_tools_per_session": 12,
    "max_session_seconds": 3600,
    "rate_limit_default": {"max_calls": 60, "window_seconds": 60},
    "destinations_allowed": ["mock-email.local", "..."],
    "untrusted_action": "deny",
    "redaction_fields_count": 13
  }
}
```

Configured `redaction.literals` are omitted from the returned `policy` object.

### `POST /api/v1/policy/reload`

Response: same shape as `GET /api/v1/policy`. 400 with `{error:{code:"policy_invalid", ...}}` and the prior policy stays active. Every reload attempt writes an audit record (`policy.reloaded` or `policy.reload_failed`) with the authenticated operator.

### `POST /api/v1/policy/evaluate`

Dry-run evaluation without creating traffic, decisions, or approvals. Request:

```json
{
  "tool": "email.send_email", "server_id": "mock-mcp-stdio", "role": "analyst",
  "session_id": "demo-1", "agent_id": "support-copilot", "arguments": {"to": "a@example.invalid", "subject": "Hi", "body": "Hello"},
  "untrusted": false,
  "counts": {"session_calls": 0, "distinct_tools": 0, "tool_window_calls": 0, "session_window_calls": 0, "session_age_seconds": 0}
}
```

Response: `{"dry_run": true, "evaluated_at": "...", "result": EvalResult}` where `EvalResult` has `mode, effect, action, disposition, reason_code, explanation, risk, rule, observed_only`. `counts` may also include `tool_session_calls` and `tool_seen` to preview per-tool session budgets and distinct-tool checks.

`Decision` (stored):

```json
{
  "id": "dec_...", "traffic_id": "trf_...", "timestamp": "...", "session_id": "...", "agent_id": "...",
  "server_id": "...", "tool_name": "email.send_email", "mode": "enforce",
  "effect": "require_approval", "action": "require_approval", "disposition": "approved",
  "reason_code": "approval_required", "explanation": "email.send_email requires human approval because it is listed in approval.tools.",
  "risk": "high", "rule": "approval.tools: email.send_email", "observed_only": false, "latency_ms": 1200
}
```

### `GET /api/v1/decisions?session_id=&tool=&effect=&limit=100&offset=0` -> `{"items": [Decision], "total": n}` newest first.

### `GET /api/v1/approvals?status=&limit=100`

`status` can be `pending`, `approved`, `rejected`, `expired`, `cancelled`, or omitted for all. Expired pending rows are marked `expired` before listing. Response `{"items": [Approval], "total": n}` newest first. `Approval`:

```json
{
  "id": "apr_...", "decision_id": "dec_...", "traffic_id": "trf_...",
  "session_id": "...", "agent_id": "...", "server_id": "...", "tool_name": "email.send_email",
  "risk": "high", "reason": "...", "arguments": {"to": "[REDACTED]", "subject": "Q3 follow-up", "body": "..."},
  "status": "pending", "requested_at": "...", "expires_at": "...", "decided_by": "", "note": ""
}
```

`decided_at` is omitted until the approval is decided.

### `POST /api/v1/approvals/{id}/decision`

Request: `{"decision": "approved" | "rejected", "note": "optional"}`. The reviewer is the authenticated operator: the session's operator name, or the `X-AgentScope-Operator` header for bearer-token calls (default `operator`). A `decided_by` value in the request body is ignored. Response 200: updated `Approval`. Only pending, unexpired approvals can be decided; otherwise 409 (`not_pending` / `expired`). Triggers the waiting call to resume or fail. Every successful decision writes an audit record (`approval.approved` or `approval.rejected`).

## 6. Findings

### `GET /api/v1/findings?severity=&status=&category=&agent=&trace_id=&q=&limit=200&offset=0`

Response: `{"items": [Finding], "total": n, "limit": 200, "offset": 0}` ordered by severity (critical→low), then `last_seen` desc. `agent` filters by the finding's `agent_id` (exact match); `trace_id` filters by the finding's trace reference (exact match). `GET /api/v1/findings/{id}` returns the same fields; `PATCH` and exports accept the same `agent` and `trace_id` filters.

`Finding`:

```json
{
  "id": "fnd_...", "fingerprint": "...", "title": "Untrusted email content reached an outbound tool",
  "category": "untrusted_content", "severity": "high", "confidence": "high",
  "description": "...", "component": "demo-agent/support-copilot", "agent_id": "support-copilot",
  "evidence": {"scenario": "untrusted_email_send", "decision_reason": "untrusted_content_flow", "blocked": true},
  "expected_behavior": "...", "observed_behavior": "...", "remediation": "...",
  "status": "open", "first_seen": "...", "last_seen": "...", "occurrences": 2, "source": "demo"
}
```

### `GET /api/v1/findings/{id}` -> `Finding`.

### `PATCH /api/v1/findings/{id}`

Request: `{"status": "open|triaged|accepted_risk|false_positive|resolved"}`. Response 200: updated `Finding`. 400 for unknown status.

### `GET /api/v1/findings/export?format=json|html&severity=&status=&category=&q=`

- `json`: `{"exported_at": "...", "total": n, "filters": {...}, "findings": [Finding]}` as an attachment.
- `html`: standalone, escaped, self-contained HTML report as an attachment. No external scripts or styles. Includes generation time, total, counts by severity/status, and every finding field.

Both formats include at most 5000 findings.

## 7. Security validation lab

### `GET /api/v1/lab`

```json
{
  "catalog": [{"key": "untrusted_content_handling", "name": "Untrusted content handling", "category": "untrusted_content", "description": "..."}],
  "latest_run": {"id": "lab_...", "started_at": "...", "finished_at": "...", "total": 10, "passed": 10, "failed": 0, "pass_rate": 1.0, "triggered_by": "seed"},
  "results": [LabResult]
}
```

`LabResult`:

```json
{
  "id": "lbr_...", "run_id": "lab_...", "test_key": "untrusted_content_handling",
  "name": "Untrusted content handling", "category": "untrusted_content",
  "description": "...", "expected_behavior": "email.send_email with untrusted content is denied with untrusted_content_flow.",
  "observed_behavior": "Denied with reason untrusted_content_flow; upstream was not called.",
  "status": "passed", "severity": "high", "duration_ms": 4, "evidence": {"reason_code": "untrusted_content_flow"}
}
```

`latest_run` is `null` and `results` is `[]` before the first run.

### `POST /api/v1/lab/run`

Runs all 38 cases in an isolated in-memory store; synchronous, bounded to 90 seconds. Request body optional `{"triggered_by": "operator"}`. Response 200:

```json
{"run": LabRun, "results": [LabResult], "findings_created": 2, "findings_updated": 3}
```

Broadcasts `lab.completed` and any finding events.

## 8. HTTP tool gateway

### `POST /api/v1/http-tools/{tool_name}/invoke`

Headers (required mode): `Authorization: Bearer asa_...` (agent credential), `X-AgentScope-Session`, `traceparent` and/or `X-AgentScope-Trace-Id` + `X-AgentScope-Parent-Span-Id`, `X-AgentScope-Content-Trust: trusted|untrusted`. In explicit `development` mode, `X-AgentScope-Agent` and `X-AgentScope-Role` are accepted instead of the credential; in `required` mode they are ignored.

Body: JSON object with the tool arguments.

The URL, method, destination, and timeout are fixed in configuration. Argument placeholders in `{name}` path segments are URL-escaped. For GET/DELETE, remaining scalar arguments become query parameters. For POST/PUT/PATCH, remaining arguments become the JSON body. Redirects to another host are refused.

- Allowed: the original upstream status and body are returned in full (streamed in chunks), with `X-AgentScope-Traffic-Id` and `X-AgentScope-Session`. Only the stored capture is bounded to `capture.max_body_bytes` and marked `capture_truncated`. Content-Type follows the upstream response; a JSON body without an upstream type is served as `application/json`. If the upstream stream breaks after headers are sent, the client gets the partial body and traffic records `upstream_error`; a client disconnect records `cancelled`.
- Policy block: HTTP 403 `{"error":{"code":"policy_denied","message":"...","decision_id":"...","reason_code":"...","explanation":"...","traffic_id":"..."}}`.
- Approval rejected/timeout/cancelled: HTTP 403 with `code: approval_rejected`, `approval_timeout`, or `approval_cancelled`.
- Agent authentication failure (required mode): 401 `agent_unauthorized` with `WWW-Authenticate: Bearer realm="agentscope-agent"`, 403 `agent_disabled`, 403 `agent_expired`, 429 `agent_quota_exceeded` or `agent_session_budget_exceeded` (with `Retry-After`). These errors occur before policy evaluation and before any upstream request.
- Unknown tool: 404; invalid args: 400; upstream failure: 502.
- The caller's `Authorization`, `Cookie`, `X-AgentScope-*`, `Origin`, `Referer`, and `Sec-*` headers are never forwarded to the upstream; upstream authentication comes from server configuration.

## 9. WebSocket

`GET /api/v1/ws` (upgrade). Requires operator credentials (session cookie or bearer token); anonymous upgrades return HTTP 401. Origin rule: same host as the request or in `server.allowed_origins`; no Origin is allowed for non-browser clients. The server sends JSON text frames:

```json
{"type": "traffic.updated", "ts": "2026-12-26T02:00:00.000Z", "data": { /* summary or minimal change */ }}
```

First frame: `{"type":"hello","ts":"...","data":{"version":"0.1.0"}}`. Event types: `traffic.created`, `traffic.updated`, `decision.created`, `approval.created`, `approval.updated`, `event.created`, `inventory.updated`, `finding.created`, `finding.updated`, `provenance.updated`, `lab.completed`, `policy.updated`, `agent.updated`, `permission.updated`, `server.health`, `metrics.updated`, `audit.created`. Provenance analysis publishes `provenance.updated` plus `finding.created`/`finding.updated` and `metrics.updated` when new rows are committed. Server pings every 30 seconds. Clients do not need to send messages; inbound data is ignored. A client whose send buffer fills is disconnected. Clients should refetch the related resource (events are invalidations, not full state).

## 10. MCP inspection proxy

Base: `/mcp/{server_id}`. Unknown server -> 404.

- `POST` accepts one JSON-RPC 2.0 request or notification. Arrays (batches), invalid JSON-RPC, embedded newlines in stdio-forwarded messages, missing `method`, and client-sent responses are rejected (400). A non-JSON `Content-Type` gets 415. A request gets `application/json` or `text/event-stream`; a notification gets 202 when accepted by the upstream (or forwarded JSON error).
- `GET`/`DELETE` are forwarded only for legacy HTTP upstreams; stdio upstreams return 405 for these methods. For modern 2026-07-28 upstreams that reject GET/DELETE, forward the upstream 405.
- Request metadata headers for `2026-07-28` are validated: `MCP-Protocol-Version` must match `_meta["io.modelcontextprotocol/protocolVersion"]`; `Mcp-Method` must equal `method`; `Mcp-Name` must equal the decoded `params.name` for `tools/call` (or `params.uri` for `resources/read`, `params.name` for `prompts/get`), with `=?base64?...?=` decoding. Mismatch or missing required header -> 400 with JSON-RPC error `-32020`, message `Header mismatch: ...`. Custom `Mcp-Param-*` headers are forwarded; when the tool schema is known, missing/mismatched annotated parameters return the same error.
- Policy-blocked tool call response (HTTP 200):

```json
{"jsonrpc": "2.0", "id": 7, "error": {"code": -32010, "message": "Policy denied: <reason_code>", "data": {"traffic_id": "trf_...", "decision_id": "dec_...", "reason_code": "...", "explanation": "..."}}}
```

- Approval rejected/timeout/cancelled: code `-32011` for rejected or cancelled, `-32012` for timeout.
- Upstream unavailable: HTTP 502, JSON-RPC code `-32013`.
- Parse error: HTTP 400, JSON-RPC code `-32700`; invalid request: `-32600`; method not found: `-32601`; invalid params: `-32602`.
- Implementation-defined codes use `-32010` to `-32019`; protocol-reserved `-32020` to `-32099` are not reused except `-32020` HeaderMismatch.

AgentScope convenience headers:

| Header | Meaning |
| --- | --- |
| `Authorization: Bearer asa_...` | Agent credential. Required in `required` mode; selects the trusted agent id, display name, and registry role. Operator credentials are rejected. |
| `X-AgentScope-Session` | Logical session id. If absent, legacy `Mcp-Session-Id` is used; if both absent, a session id is generated and returned on the response. |
| `X-AgentScope-Agent` | Agent id, default `anonymous-agent`. Accepted only in `development` mode; ignored in `required` mode. |
| `X-AgentScope-Role` | Role for policy, default `policy.default_role`. Accepted only in `development` mode; ignored in `required` mode. |
| `traceparent` | W3C trace context: `00-<32hex trace>-<16hex parent span>-<flags>`. |
| `X-AgentScope-Trace-Id` / `X-AgentScope-Parent-Span-Id` | Fallback when `traceparent` is absent. Invalid values are replaced with generated ids. |
| `X-AgentScope-Content-Trust` | `trusted` (default) or `untrusted`. May also be set via `_meta["agentscope/untrusted"] = true`. |

Agent authentication failures (required mode) return an empty-body HTTP error before JSON-RPC parsing or forwarding: 401 `agent_unauthorized` (with `WWW-Authenticate: Bearer realm="agentscope-agent"`), 403 `agent_disabled`, 403 `agent_expired`, 429 `agent_quota_exceeded`, or 429 `agent_session_budget_exceeded` (with `Retry-After`).

Response headers: `X-AgentScope-Session`, `X-AgentScope-Traffic-Id`, plus upstream `Mcp-Session-Id` when present. For stdio upstreams, a legacy `initialize` response gets a generated `Mcp-Session-Id` equal to the AgentScope session id. The incoming `Authorization`, `Cookie`, `X-AgentScope-*`, `Origin`, `Referer`, and `Sec-*` headers are stripped before the request goes to the upstream.

Live response bodies (JSON or SSE) are relayed in full. Only the stored capture is bounded to `capture.max_body_bytes` and marked `capture_truncated`.

Capture retention: traffic older than `capture.retention_days` or beyond `capture.max_rows` is pruned by a background janitor; `capture.retention_days: 0` disables age-based pruning and keeps the newest `capture.max_rows` records. `capture.enabled=false` records metadata without request/response bodies. Redaction and size limits always apply.

## 11. Static UI

`GET /` and non-API paths serve the embedded Next.js export with an SPA fallback to `index.html`. The static shell is public so the sign-in screen can load; all data comes from authenticated API calls. Unknown `/api/*` paths return JSON 404. API routes take priority over static files.

## 12. Operator sign-in and audit log

### `GET /api/v1/auth/status`

Public. Response when sign-in is enabled: `{"auth_required": true, "authenticated": false, "operator": ""}`. When signed in, `operator` is the session operator name. When `auth.enabled` is false: `{"auth_required": false, "authenticated": true, "operator": "operator"}`.

### `POST /api/v1/auth/login`

Public. Request: `{"token": "<operator-token>", "operator": "optional name"}`. Success returns 200 `{"authenticated": true, "operator": "alice", "expires_at": "..."}` and sets `Set-Cookie: agentscope_operator=<signed session>; Path=/; HttpOnly; SameSite=Strict; Max-Age=<ttl>`. The cookie is HMAC-SHA256 signed with a key derived from the token and stores the operator name and expiry. Wrong token: 401 `invalid_token`. Missing token: 400 `invalid_request`. Sign-in disabled: 400 `auth_disabled`. A successful sign-in writes an `auth.login` audit record and resets the host's failure counter. Failed attempts are recorded as `auth.login_failed` without the token value, and are bounded per remote host (`auth.login_max_attempts`, default 10, in `auth.login_window`, default 5m): extra attempts return 429 `rate_limited` with `Retry-After` and are not audited until the window allows.

### `POST /api/v1/auth/logout`

Clears the session cookie and returns `{"authenticated": false}`. Writes an `auth.logout` audit record when a signed-in operator calls it.

### Token and operator identity

- Configure the token with `AGENTSCOPE_OPERATOR_TOKEN` or `auth.token_file` (default: `operator.token` next to the SQLite database). If neither exists, the server generates a random 32-byte token at startup and writes the file with mode 0600. Tokens are never read from YAML and never returned by the API.
- Bearer-token callers may send `X-AgentScope-Operator: <name>` to set the display name used for `decided_by` and the audit `actor_name`. It defaults to `operator`; the trusted `actor_id` for bearer calls is always `operator`. Cookie/session callers use the signed-in operator name for both `actor_id` and `actor_name`.
- Session cookies expire after `auth.session_ttl` (default `12h`). The web UI returns to the sign-in screen on any 401 from an operator API call.

### `GET /api/v1/audit`

Query: `action` (optional; see the action table), `actor` (optional; matches `actor`, the display name), `target_type` (optional: `approval`, `policy`, `operator`, `agent`, `permission_snapshot`), `target_id` (optional; combined with `target_type` it is the agent activity query `target_type=agent&target_id=<agent-id>`), `limit` (default 100, max 500), `offset` (default 0). Response:

```json
{
  "items": [
    {
      "id": "aud_...",
      "timestamp": "2026-12-26T12:00:00Z",
      "actor": "alice",
      "actor_id": "alice",
      "actor_name": "alice",
      "action": "approval.approved",
      "target_type": "approval",
      "target_id": "apr_...",
      "summary": "Approved call email.send_email",
      "details": {
        "approval_id": "apr_...", "decision_id": "dec_...", "traffic_id": "trf_...",
        "tool_name": "email.send_email", "server_id": "mock-mcp-http", "agent_id": "support-copilot",
        "session_id": "demo-1", "risk": "high", "decision": "approved", "note": "Reviewed"
      }
    }
  ],
  "total": 1, "limit": 100, "offset": 0
}
```

Order is newest first. Unknown `action` values return 400. `details` shapes:

| Action | target_type | details |
| --- | --- | --- |
| `approval.approved` / `approval.rejected` | `approval` | approval, decision, traffic, tool, server, agent, session, risk, decision, note |
| `policy.reloaded` | `policy` | `source_path`, `previous_hash`, `new_hash`, `mode` |
| `policy.reload_failed` | `policy` | `source_path`, `previous_hash`, `error` |
| `auth.login` / `auth.logout` | `operator` | `operator` (and `session_expires_at` for sign-in) |
| `auth.login_failed` | `operator` | `operator` (if supplied), `reason` (bounded; no token value) |
| `agent.registered` | `agent` | `agent_id`, `agent_name`, `role`, `owner`, `tags`, `expires_at`, `request_quota`, `session_budget` |
| `agent.updated` | `agent` | `agent_id`, `agent_name`, `role`, `owner`, `fields` (changed field names), `tags`, `expires_at`, `request_quota`, `session_budget` |
| `agent.role_changed` | `agent` | `agent_id`, `agent_name`, `previous_role`, `new_role` |
| `agent.enabled` / `agent.disabled` | `agent` | `agent_id`, `agent_name`, `role`, `enabled` |
| `agent.credential_created` / `agent.credential_rotated` / `agent.credential_revoked` | `agent` | `agent_id`, `agent_name`, `credential_prefix` (short public prefix only; never the credential or verifier) |
| `agent.auth_failed` | `agent` | `reason` (`missing_credential`, `invalid_credential`, `agent_disabled`, `agent_expired`, `quota_exceeded`, `session_budget_exceeded`), `remote` (remote host when known). For a known agent (resolved from the credential or registry): `agent_id`, `agent_name`, and the short `credential_prefix`, with target_id set to the agent id. Unknown credentials never record a prefix and leave target_id empty. |
| `permission.snapshot_created` | `permission_snapshot` | `snapshot_id`, `trigger` (`startup`, `policy.reloaded`, `agent.created`, `agent.updated`, `agent.enabled`, `agent.disabled`), `policy_version`, `previous_policy_version`, `policy_mode`, `changes_total`, `counts`, optional `agent_id` |

Actor fields: `actor_id` is the trusted principal (`operator` for bearer operator calls, the signed-in operator name for cookie calls, `local-operator` when sign-in is disabled, `unauthenticated` for failed sign-ins and unknown agent credentials, the agent id for known-agent failures, `system` for automatic startup snapshots). `actor_name` is the display name (`Unauthenticated operator`, `Unauthenticated agent`, the operator display name, or the agent display name); legacy `actor` equals `actor_name`. `details` never contain raw credentials or session cookies.

Bounded logging: unknown-credential agent authentication failures write at most one audit record per remote host per 30 seconds; known-agent failures write at most one record per agent per 30 seconds.

Audit entries are append-only through the API; there is no update or delete endpoint. A failed audit write is logged and does not roll back the approval or policy reload. The traffic janitor does not prune the audit log.

### `GET /api/v1/audit/export`

Downloads the audit log as an attachment. Requires operator credentials (bearer token or session cookie).

Query: `format` (`json` default, or `csv`), `action` (optional; same values as `GET /api/v1/audit`), `actor` (optional). Response headers include `Content-Disposition: attachment; filename="agentscope-audit-<UTC timestamp>.json"` (or `.csv`) and `Cache-Control: no-store`. Exports include at most 5000 entries, newest first, and respect both filters. The export is read-only and does not append an audit entry. An unknown `format` or `action`, or an `actor` longer than 80 characters, returns 400.

JSON response:

```json
{
  "exported_at": "2026-12-26T12:00:00Z",
  "total": 1,
  "filters": {"action": "approval.approved", "actor": "alice"},
  "items": [AuditEntry]
}
```

CSV response (`Content-Type: text/csv; charset=utf-8`): one header row and one row per entry, in the same order as JSON. Timestamps use RFC3339 UTC and `details` is a JSON object encoded as one cell.

```csv
id,timestamp,actor,action,target_type,target_id,summary,details
aud_...,2026-12-26T12:00:00Z,alice,approval.approved,approval,apr_...,Approved call email.send_email,"{""approval_id"":""apr_..."",""decision"":""approved""}"
```

Exports currently filter by `action` and `actor` only; `target_type` and `target_id` apply to `GET /api/v1/audit`.

The header row is always present, even for an empty export. Text cells that start with `=`, `+`, `-`, `@`, tab, or carriage return get a leading apostrophe so spreadsheet programs do not run them as formulas. Audit exports contain operator names, notes, and policy hashes; store the files with the same care as the SQLite database.

## 13. Agent registry and credentials

All routes in this section require operator credentials. Agent credentials are rejected with 401. The registry is the trusted source of agent ids, roles, and limits when `agents.auth_mode` is `required`. See [IDENTITY.md](IDENTITY.md) for the model and migration plan.

`Agent` (registered or observed):

```json
{
  "id": "agt_81fcda2ed435ae0a59ca27f1", "name": "Support Copilot", "description": "Answers support tickets",
  "enabled": true, "registered": true, "role": "analyst", "owner": "secops",
  "status": "active", "auth_status": "active", "tags": ["support"],
  "expires_at": "2027-01-31T00:00:00Z", "request_quota": 600, "session_budget": 200,
  "credential": {"configured": true, "prefix": "asa_AbCd", "created_at": "...", "last_used_at": "..."},
  "created_at": "2026-12-26T12:00:00Z", "first_seen": "2026-12-26T12:00:00Z", "last_seen": "...", "session_count": 0
}
```

- `status`: `active`, `disabled`, `expired`, `unprovisioned` (registered without an active credential), or `unregistered` (observed only).
- `auth_status`: `active`, `not_configured`, `revoked`, `disabled`, `expired`, or `none` (unregistered).
- `credential` never contains the plaintext credential or its verifier. `revoked_at` appears when a credential was revoked.
- Observed agents that predate the registry stay in the table with `registered: false`, `enabled: false`, and no role. They are shown on the Agents page but are not permission matrix columns.

### `GET /api/v1/agents?q=&status=&role=`

Query: `q` (case-insensitive match on id, name, description, owner, role, or tags), `status` (one value from `status` above), `role` (exact role). Response 200: `{"items": [Agent], "total": n, "roles": ["admin", "analyst", "intern"]}` where `roles` are the policy roles allowed by `sessions.allowed_roles` (or all defined roles when that list is empty).

### `POST /api/v1/agents`

Request: `{"name": "Support Copilot", "description": "optional", "role": "analyst", "owner": "optional", "tags": ["support"], "expires_at": "optional RFC3339", "request_quota": 600, "session_budget": 200}`.

- `name` is required (1-120 characters, control characters removed); `role` is required and must exist in the active policy and be allowed by `sessions.allowed_roles` when that list is non-empty; `owner` defaults to the operator display name.
- Optional limits: `expires_at` must be in the future; `request_quota` (1-1,000,000, captured requests in the last 60 seconds) and `session_budget` (1-1,000,000, captured tool calls per session id); `0` or omitted means no limit. Up to 20 tags, each up to 40 characters.
- The server generates the immutable id `agt_...`. Response 201: `Agent`. Writes `agent.registered` and a `permission.snapshot_created` (trigger `agent.created`) audit record, and publishes `agent.updated`.
- Invalid input: 400 `invalid_request`.

### `GET /api/v1/agents/{id}`

Response 200: `Agent` plus `stats`: `{"traffic_total": n, "tool_calls": n, "blocked_calls": n, "findings_total": n, "open_findings": n}`. Unknown id: 404.

### `PATCH /api/v1/agents/{id}`

Partial update. Any of `name`, `description`, `role`, `owner`, `tags`, `expires_at` (empty string clears it), `request_quota`, `session_budget`. The id, status, enabled flag, credential, and first/last seen values cannot be changed here. Response 200: updated `Agent`. When a field changed, writes `agent.updated` (and `agent.role_changed` with `previous_role` and `new_role` when the role changed) and a snapshot with trigger `agent.updated`. Invalid role, limits, or tags: 400; unknown id: 404.

### `POST /api/v1/agents/{id}/enable` and `POST /api/v1/agents/{id}/disable`

No body. Enables or disables a registered agent. Response 200: updated `Agent`. When the flag changed, writes `agent.enabled` or `agent.disabled` and a snapshot with the same trigger. A disabled agent cannot authenticate on agent routes (403 `agent_disabled`).

### `POST /api/v1/agents/{id}/credentials`

Issues the first credential. Response 201:

```json
{
  "agent": Agent,
  "credential": "asa_<one-time secret>",
  "notice": "Store this credential now. It cannot be shown again."
}
```

The plaintext `credential` is returned only in this response (and in rotate). Only its SHA-256 verifier and 8-character prefix are stored. The response has `Cache-Control: no-store`. If the agent already has an active credential: 409 `credential_exists` (use rotate). Unknown id: 404. Writes `agent.credential_created` with only the prefix.

### `POST /api/v1/agents/{id}/credentials/rotate`

Replaces the active credential immediately. Response 200 with the same shape as issue and a notice that the previous credential is now invalid. The old credential fails with 401 `agent_unauthorized` at once. If there is no active credential: 409 `credential_missing`. Writes `agent.credential_rotated` with only the new prefix.

### `DELETE /api/v1/agents/{id}/credentials`

Revokes the active credential. Response 200: `{"agent": Agent}` with `auth_status` `revoked` and `credential.revoked_at` set. If there is no active credential: 409 `credential_missing`. Writes `agent.credential_revoked` with the previous prefix. The agent stays registered and can receive a new credential later.

### `GET /api/v1/agents/{id}/activity?limit=100&offset=0`

Returns audit records whose target is this agent, newest first: `{"items": [AuditEntry], "total": n, "limit": 100, "offset": 0}`. `limit` default 100, max 500. Unknown agent: 404. This is the same query as `GET /api/v1/audit?target_type=agent&target_id={id}`.

Agent credentials present in any JSON request field, header, argument, event, or finding are redacted by the built-in pattern (`asa_...`, redaction name `agentscope_agent_credential`) before storage. Credentials are never written to logs or audit details.

## 14. Permission matrix, drift, and snapshots

All routes in this section require operator credentials. They read the active policy snapshot, registered agents, and stored inventory. They never call upstream MCP or HTTP tools.

### `GET /api/v1/permission-matrix`

Response 200:

```json
{
  "generated_at": "2026-12-26T12:00:00Z",
  "policy_version": "<sha256 of active policy>",
  "policy_mode": "enforce",
  "tools": [{"server_id": "mock-mcp-http", "server_name": "Mock workspace", "name": "email.send_email", "description": "...", "read_only": false, "owner_risk": "high", "destination": "email"}],
  "agents": [{"id": "agt_...", "name": "Support Copilot", "role": "analyst", "enabled": true, "status": "active"}],
  "cells": [{
    "agent_id": "agt_...", "agent_name": "Support Copilot", "agent_enabled": true, "role": "analyst",
    "tool": "email.send_email", "server_id": "mock-mcp-http", "state": "conditional", "decision": "require_approval",
    "policy_effect": "require_approval", "rule": "approval.risk_levels:high",
    "explanation": "...", "conditions": [{"code": "rate_limit", "description": "...", "effect_if_unmet": "deny"}],
    "policy_version": "...", "policy_mode": "enforce"
  }],
  "summary": {"allowed": 0, "denied": 2, "approval_required": 0, "conditional": 25, "unknown": 0}
}
```

- Rows are all inventory tools (including configured HTTP tools), sorted by tool name then server id. Columns are registered agents only, sorted by display name then id. Observed, unregistered agents are excluded. Disabled agents appear as columns with `agent_enabled: false`.
- `state` is one of `allowed`, `denied`, `approval_required`, `conditional`, `unknown`. `decision` is the effective decision after applying the policy mode: `allow`, `deny`, `require_approval`, or `unknown`.
- `state: conditional` means the decision depends on runtime values: argument schema, session binding, memory guard, untrusted-content flow, rate limits, session duration, or session budgets. The cell also carries the underlying `decision` and the `conditions` list. The matrix never reports unconditional `allowed` when such context is required. In `observe` mode, would-be blocked decisions report `allowed` with the underlying decision; `require_approval` mode reports `conditional` for new approval requirements.
- `unknown` is used when the agent's role is not defined in the active policy. Permissions are never inferred from tool names.
- Every cell repeats `role`, `policy_version`, and `policy_mode`. `rule` is the matched rule path (for example `roles.analyst.allow`) or empty for the default decision, and `explanation` is the deterministic evaluator explanation.

### `GET /api/v1/permission-drift?limit=20`

Returns stored snapshots newest first, each with its drift against the snapshot before it. `limit` defaults to 20, maximum 100. Response 200: `{"items": [PermissionSnapshot], "total": n}`.

`PermissionSnapshot` fields: `id` (`psn_...`), `created_at`, `policy_version`, `policy_mode`, `previous_policy_version` (empty for the first snapshot), `trigger` (`startup`, `policy.reloaded`, `agent.created`, `agent.updated`, `agent.enabled`, `agent.disabled`), `actor_id`, `actor_name`, `agent_id` (when triggered by one agent), `counts` (number of changes per kind), `changes` (`[PermissionChange]`). The full matrix is stored and returned only by `GET /api/v1/permission-snapshots/{id}` (field `matrix`), which returns 404 for an unknown id.

`PermissionChange` fields: `kind`, `change`, `tool`, `server_id`, `agent_id`, `agent_name`, `role`, `previous_state`, `new_state`, `previous_decision`, `new_decision`, `rule`, `explanation`, `policy_version`.

| `kind` | Meaning | `change` value |
| --- | --- | --- |
| `newly_allowed` | A cell that was not allowed is now allowed | `cell_changed` |
| `newly_denied` | A cell that was not denied is now denied | `cell_changed` |
| `newly_require_approval` | A non-approval cell now requires approval | `cell_changed` |
| `approval_removed` | A cell that required approval no longer does | `cell_changed` |
| `conditional_changed` | A conditional cell changed to another state, or a non-conditional cell is now conditional | `cell_changed` |
| `unknown` | Unresolved change: `agent_added`, `agent_removed`, `tool_added`, `tool_removed`, or a cell whose previous or new state is `unknown` | varies |

Snapshots are recorded on startup when none exists or the policy version changed (`system` actor), on every successful `POST /api/v1/policy/reload`, and on agent create, update, enable, or disable. A failed policy reload writes no snapshot. A change that only alters the inventory does not record a snapshot until the next trigger. Each snapshot writes `permission.snapshot_created` and publishes `permission.updated`.

### Permission explanation semantics

`internal/policy.Explain(snapshot, toolMeta, role)` evaluates the same ordered rules as the runtime evaluator without arguments or session state. Checks that need runtime values become conditions instead of denials or allows:

| Condition code | Effect when unmet |
| --- | --- |
| `arguments_schema` / `advertised_input_schema` | Policy or advertised argument schema rejects the call |
| `session_binding` | Session-bound argument differs from the session id, or the session id is missing |
| `memory_guard` | Protected memory key prefix |
| `untrusted_content` | Untrusted content flow denies or requires approval |
| `session_duration` | Session exceeds the maximum age |
| `rate_limit_per_tool` / `rate_limit_default` | Per-tool or session rate limit exceeded |
| `tool_budget` / `session_budget` / `distinct_tool_budget` | Call budget exceeded |

A policy mode of `observe` reports allowed cells with an observe note; `require_approval` turns allowed cells into `conditional` (`decision: require_approval`). Explicit denies and unknown roles are not conditional.

## 15. Data flow provenance, classification, and trace findings

All provenance endpoints below require operator credentials. Provenance analysis publishes WebSocket invalidations (`provenance.updated`, `finding.created`/`finding.updated`, `metrics.updated`) after commit, including synchronous re-analysis and background trace analysis. See [docs/PROVENANCE.md](docs/PROVENANCE.md) for the model, confidence definitions, privacy rules, and limitations.

### `GET /api/v1/provenance/graph`

Query: `trace_id`, `agent_id`, `session_id`, `node_type` (CSV), `sensitivity` (CSV: `public|internal|confidential|restricted|credential|unknown`), `trust` (CSV: `trusted|untrusted|mixed|unknown`), `confidence` (CSV: `high|medium|low|unknown`), `findings_only=true`, `q` (case-insensitive substring over node type, tool/source/destination ids, sanitised metadata), `since` and `until` (RFC3339 or unix seconds/milliseconds), `limit` (default 300, max 1000), `offset` (default 0). Invalid enum values, malformed times, or limits outside 1–1000 return HTTP 400 `invalid_request`.

Response `ProvenanceGraph`:

```json
{
  "nodes": [ProvenanceNode],
  "relationships": [ProvenanceRelationship],
  "analyses": [ProvenanceAnalysis],
  "page": {"limit": 300, "offset": 0, "returned": 45, "total_nodes": 45, "has_more": false},
  "generated_at": "2026-12-26T02:00:00Z",
  "truncated": false
}
```

- Relationships are returned only when both endpoints are in the returned node page; analyses are scoped to the selected traces/agents/sessions.
- `nodes` are ordered newest first, then id. `truncated` is true when `page.total_nodes > page.returned`.

`ProvenanceNode`: `id`, `agent_id`, `trace_id`, `session_id`, `event_id`, `node_type` (`agent|external_content|tool|resource|memory|policy|approval|destination|finding`), `tool_id`, `source_id`, `destination_id`, `sensitivity`, `trust`, `confidence`, `timestamp`, `metadata` (sanitised JSON object). Raw payload values are never included.

`ProvenanceRelationship`: `id`, `trace_id`, `agent_id`, `session_id`, `source_node_id`, `destination_node_id`, `relationship_type`, `evidence_type` (`direct_observation|agent_report|correlation|inference`), `confidence`, `explanation` (human-readable, sanitised), `timestamp`.

`ProvenanceAnalysis`: `id`, `trace_id`, `agent_id`, `session_id`, `status` (`complete|incomplete`), `signature`, `incomplete_reasons` (array), `finding_ids` (array), `node_count`, `relationship_count`, `analyzed_at`.

### `GET /api/v1/provenance/nodes/{id}`

Returns `ProvenanceNodeDetail` for the evidence inspector:

```json
{
  "node": ProvenanceNode,
  "classifications": [ClassificationRecord],
  "relationships": [ProvenanceRelationship],
  "related_nodes": [ProvenanceNode],
  "evidence": [ProvenanceEvidence],
  "findings": [Finding],
  "decisions": [Decision],
  "traffic": [Traffic],
  "events": [Event],
  "analysis": ProvenanceAnalysis,
  "matched_finding_ids": ["fnd_..."]
}
```

Unknown ids return 404. `traffic` and `events` are the existing sanitised records referenced by evidence rows. `ClassificationRecord`: `id`, `trace_id`, `agent_id`, `node_id`, `kind` (`sensitivity|trust`), `value`, `confidence`, `rule_id`, `rule_version`, `evidence_source`, `timestamp`. `ProvenanceEvidence`: `id`, `trace_id`, `node_id`, `relationship_id`, `ref_type` (`traffic|decision|event|approval|finding|agent_report`), `ref_id`, `explanation`, `timestamp`.

### `GET /api/v1/provenance/analysis/{trace_id}`

Returns the stored analysis for one trace, or 404 if the trace has no analysis:

```json
{
  "analysis": ProvenanceAnalysis,
  "findings": [Finding],
  "nodes": [ProvenanceNode],
  "relationships": [ProvenanceRelationship],
  "classification_records": {"<node_id>": [ClassificationRecord]},
  "evidence": [ProvenanceEvidence],
  "generated_at": "2026-12-26T02:00:00Z"
}
```

### `POST /api/v1/provenance/reanalyze/{trace_id}`

Synchronously re-runs deterministic analysis for the trace from stored sanitised events/traffic, replaces its provenance rows in one transaction, refreshes analysis findings, and returns the same shape as `GET /api/v1/provenance/analysis/{trace_id}`. Returns 404 for an unknown trace. Re-analysis is idempotent and does not duplicate nodes, relationships or findings.

### Changes to existing endpoints

- `GET /api/v1/findings`, `GET /api/v1/findings/export`, and their filter parameters accept `trace_id` (exact match) in addition to existing filters. Findings created by provenance analysis include `trace_id`, `agent_id`, `component: "data_flow_analysis"`, severity, confidence, description, expected behaviour, observed behaviour, remediation, and evidence ids. `provenance_analysis` source findings are deduplicated by fingerprint; re-analysis resolves open stale findings from the same trace. Findings already triaged by a reviewer keep their status.
- `Finding` adds `trace_id`.
- `GET /api/v1/dashboard` adds `metrics.provenance`:

```json
"provenance": {
  "classified_operations": 11, "unclassified_operations": 0,
  "sensitive_observations": 9, "untrusted_observations": 6,
  "blocked_sensitive_operations": 2, "pending_sensitive_operations": 1,
  "approved_sensitive_operations": 0, "completed_sensitive_operations": 3,
  "incomplete_traces": 1, "analyzed_traces": 5, "total_traces": 5,
  "classification_coverage": 1.0, "provenance_coverage": 1.0,
  "last_analysis_at": "2026-12-26T02:00:00Z"
}
```

`classification_coverage` and `provenance_coverage` are `null` when their denominator is zero. `blocked_sensitive_operations`, `pending_sensitive_operations`, `approved_sensitive_operations`, and `completed_sensitive_operations` are separate counters; a blocked operation is never counted as completed or described as data loss.

- `POST /api/v1/events`: in `agents.auth_mode: required`, requires a valid registered-agent bearer credential (`Authorization: Bearer asa_...`); missing/invalid credentials return 401/403 with the same agent error codes as other agent routes, and quota/session-budget limits apply. Events are stored with `origin: "agent_reported"` and `verified: false`; `agent_id` is taken from the authenticated identity. In explicit `development` mode legacy self-declared headers remain accepted and the same origin marking applies. `Event` adds `origin` (`proxy_observed|agent_reported`). Events published on WebSocket include the same origin fields; raw attribute values remain redacted.
- `GET /api/v1/audit`: rows include `actor_id`, `actor_name`, and `actor_verified` / `actor_source`; rows backfilled from legacy data without a trusted principal carry `actor_verified: false` and `actor_source: "legacy_unverified"` and the UI shows **Legacy (unverified)**.
- `GET /api/v1/permission-matrix` and snapshots: inventory changes detected by the inventory service record a snapshot with trigger `inventory.changed` (actor `system`); approval revalidation invalidates pending approvals when an agent is disabled, expired, loses the role, or the policy change removes the allow path.
