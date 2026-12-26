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
| 403 | Origin rejected, or HTTP tool blocked by policy |
| 404 | Unknown id / server / tool |
| 405 | Method not allowed |
| 409 | Approval already decided |
| 413 | Request body too large |
| 415 | Unsupported Content-Type (MCP proxy) |
| 500 | Internal error (message is safe, no payloads) |
| 502 | Upstream failed |
| 503 | Storage unavailable (health check) |

Common headers: `X-AgentScope-Session` (MCP proxy), `X-AgentScope-Traffic-Id` (proxy and HTTP gateway), `X-Request-Id` (API). CORS is enabled only for `server.allowed_origins`.

Operator authentication: all routes below require either `Authorization: Bearer <operator-token>` or the signed session cookie (`agentscope_operator`, set by `POST /api/v1/auth/login`), except `GET /api/v1/health`, the `/api/v1/auth/*` endpoints, `/api/v1/http-tools/*` (agent gateway), static UI files, and `/mcp/*`. Missing or invalid credentials return HTTP 401 (`{"error":{"code":"unauthorized",...}}`) with `WWW-Authenticate: Bearer realm="agentscope"`. See §12 for the auth and audit endpoints.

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
    "findings_by_severity": {"critical": 0, "high": 2, "medium": 3, "low": 1}
  },
  "activity": [
    {"bucket": "2026-12-25T14:00:00Z", "tool_invocations": 2, "blocked_operations": 1, "avg_latency_ms": 31.0}
  ],
  "recent_traffic": [TrafficSummary],
  "pending_approvals": [Approval],
  "generated_at": "2026-12-26T02:00:00Z"
}
```

`security_test_pass_rate` is `null` when no lab run exists. Metric definitions are in `docs/ARCHITECTURE.md` §5.8.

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

Agent event ingest. Request: single EventInput or `{"events": [EventInput]}` (at most 100 events). Response 201: `{"items": [Event]}`.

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

### `GET /api/v1/findings?severity=&status=&category=&q=&limit=200&offset=0`

Response: `{"items": [Finding], "total": n, "limit": 200, "offset": 0}` ordered by severity (critical→low), then `last_seen` desc.

`Finding`:

```json
{
  "id": "fnd_...", "fingerprint": "...", "title": "Untrusted email content reached an outbound tool",
  "category": "untrusted_content", "severity": "high", "confidence": "high",
  "description": "...", "component": "demo-agent/support-copilot",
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

Runs all ten cases in an isolated in-memory store; synchronous, bounded to 30 seconds. Request body optional `{"triggered_by": "operator"}`. Response 200:

```json
{"run": LabRun, "results": [LabResult], "findings_created": 2, "findings_updated": 3}
```

Broadcasts `lab.completed` and any finding events.

## 8. HTTP tool gateway

### `POST /api/v1/http-tools/{tool_name}/invoke`

Headers: `X-AgentScope-Session`, `X-AgentScope-Agent`, `X-AgentScope-Role`, `traceparent` and/or `X-AgentScope-Trace-Id` + `X-AgentScope-Parent-Span-Id`, `X-AgentScope-Content-Trust: trusted|untrusted`.

Body: JSON object with the tool arguments.

The URL, method, destination, and timeout are fixed in configuration. Argument placeholders in `{name}` path segments are URL-escaped. For GET/DELETE, remaining scalar arguments become query parameters. For POST/PUT/PATCH, remaining arguments become the JSON body. Redirects to another host are refused.

- Allowed: the original upstream status and body are returned in full (streamed in chunks), with `X-AgentScope-Traffic-Id` and `X-AgentScope-Session`. Only the stored capture is bounded to `capture.max_body_bytes` and marked `capture_truncated`. Content-Type follows the upstream response; a JSON body without an upstream type is served as `application/json`. If the upstream stream breaks after headers are sent, the client gets the partial body and traffic records `upstream_error`; a client disconnect records `cancelled`.
- Policy block: HTTP 403 `{"error":{"code":"policy_denied","message":"...","decision_id":"...","reason_code":"...","explanation":"...","traffic_id":"..."}}`.
- Approval rejected/timeout/cancelled: HTTP 403 with `code: approval_rejected`, `approval_timeout`, or `approval_cancelled`.
- Unknown tool: 404; invalid args: 400; upstream failure: 502.

## 9. WebSocket

`GET /api/v1/ws` (upgrade). Requires operator credentials (session cookie or bearer token); anonymous upgrades return HTTP 401. Origin rule: same host as the request or in `server.allowed_origins`; no Origin is allowed for non-browser clients. The server sends JSON text frames:

```json
{"type": "traffic.updated", "ts": "2026-12-26T02:00:00.000Z", "data": { /* summary or minimal change */ }}
```

First frame: `{"type":"hello","ts":"...","data":{"version":"0.1.0"}}`. Event types: `traffic.created`, `traffic.updated`, `decision.created`, `approval.created`, `approval.updated`, `event.created`, `inventory.updated`, `finding.created`, `finding.updated`, `lab.completed`, `policy.updated`, `server.health`, `metrics.updated`, `audit.created`. Server pings every 30 seconds. Clients do not need to send messages; inbound data is ignored. A client whose send buffer fills is disconnected. Clients should refetch the related resource (events are invalidations, not full state).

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
| `X-AgentScope-Session` | Logical session id. If absent, legacy `Mcp-Session-Id` is used; if both absent, a session id is generated and returned on the response. |
| `X-AgentScope-Agent` | Agent id, default `anonymous-agent`. |
| `X-AgentScope-Role` | Role for policy, default `policy.default_role`. |
| `traceparent` | W3C trace context: `00-<32hex trace>-<16hex parent span>-<flags>`. |
| `X-AgentScope-Trace-Id` / `X-AgentScope-Parent-Span-Id` | Fallback when `traceparent` is absent. Invalid values are replaced with generated ids. |
| `X-AgentScope-Content-Trust` | `trusted` (default) or `untrusted`. May also be set via `_meta["agentscope/untrusted"] = true`. |

Response headers: `X-AgentScope-Session`, `X-AgentScope-Traffic-Id`, plus upstream `Mcp-Session-Id` when present. For stdio upstreams, a legacy `initialize` response gets a generated `Mcp-Session-Id` equal to the AgentScope session id.

Live response bodies (JSON or SSE) are relayed in full. Only the stored capture is bounded to `capture.max_body_bytes` and marked `capture_truncated`.

Capture retention: traffic older than `capture.retention_days` or beyond `capture.max_rows` is pruned by a background janitor; `capture.retention_days: 0` disables age-based pruning and keeps the newest `capture.max_rows` records. `capture.enabled=false` records metadata without request/response bodies. Redaction and size limits always apply.

## 11. Static UI

`GET /` and non-API paths serve the embedded Next.js export with an SPA fallback to `index.html`. The static shell is public so the sign-in screen can load; all data comes from authenticated API calls. Unknown `/api/*` paths return JSON 404. API routes take priority over static files.

## 12. Operator sign-in and audit log

### `GET /api/v1/auth/status`

Public. Response when sign-in is enabled: `{"auth_required": true, "authenticated": false, "operator": ""}`. When signed in, `operator` is the session operator name. When `auth.enabled` is false: `{"auth_required": false, "authenticated": true, "operator": "operator"}`.

### `POST /api/v1/auth/login`

Public. Request: `{"token": "<operator-token>", "operator": "optional name"}`. Success returns 200 `{"authenticated": true, "operator": "alice", "expires_at": "..."}` and sets `Set-Cookie: agentscope_operator=<signed session>; Path=/; HttpOnly; SameSite=Strict; Max-Age=<ttl>`. The cookie is HMAC-SHA256 signed with a key derived from the token and stores the operator name and expiry. Wrong token: 401 `invalid_token`. Missing token: 400 `invalid_request`. Sign-in disabled: 400 `auth_disabled`. A successful sign-in writes an `auth.login` audit record. Failed attempts are logged without the token value.

### `POST /api/v1/auth/logout`

Clears the session cookie and returns `{"authenticated": false}`. Writes an `auth.logout` audit record when a signed-in operator calls it.

### Token and operator identity

- Configure the token with `AGENTSCOPE_OPERATOR_TOKEN` or `auth.token_file` (default: `operator.token` next to the SQLite database). If neither exists, the server generates a random 32-byte token at startup and writes the file with mode 0600. Tokens are never read from YAML and never returned by the API.
- Bearer-token callers may send `X-AgentScope-Operator: <name>` to set the operator identity used for `decided_by` and audit records. It defaults to `operator`.
- Session cookies expire after `auth.session_ttl` (default `12h`). The web UI returns to the sign-in screen on any 401 from an operator API call.

### `GET /api/v1/audit`

Query: `action` (optional; one of `auth.login`, `auth.logout`, `approval.approved`, `approval.rejected`, `policy.reloaded`, `policy.reload_failed`), `actor` (optional), `limit` (default 100, max 500), `offset` (default 0). Response:

```json
{
  "items": [
    {
      "id": "aud_...",
      "timestamp": "2026-12-26T12:00:00Z",
      "actor": "alice",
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

The header row is always present, even for an empty export. Text cells that start with `=`, `+`, `-`, `@`, tab, or carriage return get a leading apostrophe so spreadsheet programs do not run them as formulas. Audit exports contain operator names, notes, and policy hashes; store the files with the same care as the SQLite database.
