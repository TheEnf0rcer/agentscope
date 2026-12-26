# AgentScope Architecture

Status: implemented. This document records the design contract, including the Trusted Agent Identity and Permission Intelligence milestone. See `docs/IDENTITY.md` for the identity model and migration plan.

## 1. Product boundary

AgentScope is a local, developer-focused security workbench for AI agents that call tools through Model Context Protocol (MCP) servers and configured HTTP APIs. It gives one place to inspect traffic, review the tool inventory, see how a request moved through an agent, enforce a YAML policy, run deterministic synthetic security checks, and track findings.

It is not an AI model, an autonomous attacker, or a scanner for external targets. AgentScope sits between a developer-owned agent and developer-owned tools. It records only protocol traffic and observable events that an agent explicitly reports. It never tries to read private model reasoning.

### Operating modes

| Mode | Behaviour |
| --- | --- |
| `observe` | Evaluate the policy, record the verdict, and let every call continue. The dashboard shows calls that "would be denied" or "would need approval". |
| `enforce` | Apply the policy verdict. Deny rules block calls. Approval rules wait for a person. |
| `require_approval` | Explicit deny rules still block. Every other tool call waits for a person. |

### Protocol versions

Verified against the official MCP documentation on 2026-12-26:

- Current specification: `2026-07-28` (stateless core, per-request metadata, POST-only Streamable HTTP, request-scoped SSE, no `Mcp-Session-Id`, no GET stream).
- Legacy Streamable HTTP still supported: `2025-11-25`, `2025-06-18`, `2025-03-26` (`initialize`, `Mcp-Session-Id`, optional GET/DELETE pass-through).
- Deprecated HTTP+SSE transport from `2024-11-05` is not supported.
- Official Go SDK: `github.com/modelcontextprotocol/go-sdk` v1.9.1. It is used for the mock MCP server and for reading the SDK-advertised tool catalog. The proxy works at the JSON-RPC message layer so it can preserve unknown fields, headers, and streaming bytes without depending on SDK internals.

`MCP-Protocol-Version`, `Mcp-Method`, `Mcp-Name`, `Mcp-Param-*`, and `Mcp-Session-Id` headers are forwarded unchanged. For `2026-07-28` requests, the proxy validates the standard mirrored headers against the JSON-RPC body and returns HTTP 400 with JSON-RPC error `-32020` (`HeaderMismatch`) on a mismatch. Custom `Mcp-Param-*` values are validated when the tool schema is known; otherwise they are forwarded for the upstream server to validate.

## 2. System context

```
 Browser (Next.js static UI, same origin)
        |  REST /api/v1/*   WebSocket /api/v1/ws
        v
 +--------------------------------------------------------------+
 | AgentScope server (Go)                                       |
 |                                                              |
 |  API layer (net/http)                                        |
 |    dashboard, traffic, inventory, traces, policy, approvals  |
 |    findings, lab, WebSocket hub, HTTP-tool gateway           |
 |                                                              |
 |  Execution engine                                            |
 |    BeginInvocation -> policy gate -> approval gate           |
 |    -> transport executor -> FinishInvocation -> events       |
 |                                                              |
 |  Agent auth gate (required mode: Bearer asa_...)             |
 |  Agent registry / credential verifier (SHA-256)              |
 |  Policy engine (YAML, JSON Schema, rules)                    |
 |  Permission matrix and versioned drift snapshots             |
 |  Inventory service      Finding service     Lab runner       |
 |  Audit log service      Redactor            Tracer (W3C/OTLP)|
 |  Store interface  -----> SQLite (modernc, pure Go)           |
 |                                                              |
 |  MCP inspection proxy (/mcp/{server_id})                     |
 |    Streamable HTTP upstream  |  stdio upstream subprocess   |
 +--------------------------------------------------------------+
        |  JSON-RPC over POST / SSE           | spawned process
        v                                     v
  Developer MCP server (HTTP)          Developer MCP server (stdio)
        |
        +--> HTTP tool gateway (/api/v1/http-tools/{tool}/invoke)
                 fixed configured URLs only --> developer HTTP API

 Embedded synthetic lab (127.0.0.1:9090, no outbound calls):
   /lab/*  in-memory Email, Tickets, Documents, CRM, Infra, Memory
   /mcp    mock MCP server over Streamable HTTP (official Go SDK)
```

## 3. Core design decisions

1. **Local first, loopback by default.** Server, lab, and upstream defaults bind `127.0.0.1`. A wider bind requires an explicit environment or config value. This is a single-operator workbench: the dashboard uses local operator sign-in (token + signed cookie or bearer token), and agent-facing routes use independent registered agent credentials in `required` mode (the built-in default and `config/agentscope.yaml`; the separate demo config `config/agentscope.dev.yaml` selects explicit `development` mode). A shared deployment still needs TLS and network controls.
2. **Redact before persist.** Request bodies, arguments, headers, responses, events, findings evidence, exports, and logs pass through the redactor before storage or output. Raw tokens never enter SQLite or log lines. Configured literal secrets are replaced in the same pass. Captured bodies are bounded by `capture.max_body_bytes`.
3. **Protocol code is separate from business logic.** The MCP proxy parses, validates, forwards, and streams. Policy, approval, recording, findings, and inventory are services. The HTTP gateway and MCP proxy call the same `Engine.BeginInvocation` / `Engine.FinishInvocation` functions.
4. **Two graphs are kept separate.** Traffic and policy decisions are facts about one call. Execution events form a trace graph (asset-like call facts plus agent-reported events). Edges come only from `trace_id` and `parent_span_id`.
5. **Current and legacy MCP.** AgentScope session tracking uses `X-AgentScope-Session` (or legacy `Mcp-Session-Id`) and works for stateless 2026-07-28 calls too. Stdio upstream uses JSON-RPC id remapping so several downstream clients cannot collide on the same id.
6. **Streaming is byte-preserving.** Upstream SSE bytes are written and flushed to the client without buffering the whole stream. A bounded copy is parsed after the stream ends for capture. Closing the client stream cancels the upstream request.
7. **Deterministic policy.** The policy engine is pure and deterministic. A decision contains a machine code (`reason_code`), an explanation, the policy effect, the applied action, risk, matched rule, and mode. No model decides authorization.
8. **Honest capability labels.** Advertised = present in `tools/list` / `resources/list` / `prompts/list` or owner configuration. Observed = counted from real traffic. Verified authorization = explicit match in active policy for at least one role. Tool names never grant permission and MCP annotations are not treated as verified permissions.
9. **Synthetic lab is isolated.** The lab uses in-memory fictional data, `.example` / `.invalid` names, no real side effects, no outbound network calls, and fixed mock handlers. It is not an exploit toolkit.
10. **OpenTelemetry-compatible tracing without a heavy SDK.** Trace ids are 16 random bytes (32 hex), span ids are 8 random bytes (16 hex), incoming `traceparent` is parsed, and each trace exports OTLP/JSON-shaped spans at `/api/v1/traces/{trace_id}/otlp`. This is W3C Trace Context compatible and can be imported into an OTLP pipeline.

## 4. Repository structure

```
.
├── cmd/
│   ├── agentscope/          main server (API, UI, proxy, lab, seeding)
│   └── mock-mcp/            standalone stdio mock MCP server (official SDK)
├── internal/
│   ├── api/                 REST handlers, middleware, WebSocket, static UI mount
│   ├── approval/            approval queue, waiters, expiry
│   ├── auditlog/            shared audit writer and bounded failure limiter
│   ├── config/              YAML + environment config, validation
│   ├── domain/              shared data types
│   ├── engine/              BeginInvocation / FinishInvocation pipeline
│   ├── events/              in-process pub/sub hub for WebSocket
│   ├── ids/                 prefixed random id helpers
│   ├── inventory/           tools/resources/prompts inventory + authorization view
│   ├── lab/                 lab HTTP services, catalog, regression runner
│   ├── mockmcp/             mock MCP server and SDK catalog (shared)
│   ├── permission/          permission matrix computation, snapshots, drift
│   ├── policy/              YAML schema, compile, evaluate, authorization view, Explain
│   ├── proxy/               JSON-RPC validation, agent auth, HTTP/stdio upstreams, SSE, HTTP tool gateway
│   ├── redact/              headers, JSON, strings, literals (including asa_ credentials)
│   ├── registry/            agent registry, credential issue/rotate/revoke/auth, limits
│   ├── seed/                deterministic demo data and seeded scenarios
│   ├── store/               Store interface + SQLite implementation, findings/lab/dashboard queries
│   ├── synth/               in-memory synthetic services (email, tickets, docs, CRM, infra, memory)
│   ├── tracing/             W3C traceparent, span ids, OTLP export
│   └── webui/               embed.FS for static Next.js export
├── web/                     Next.js 16 + React 19 + TypeScript + Tailwind v4; e2e/ holds Playwright tests
├── config/
│   ├── agentscope.yaml      example runtime config
│   └── policy.yaml          example declarative policy
├── docs/                    architecture, identity, database, API, policy, threat model, roadmap
├── scripts/                 helper scripts (build, run demo, e2e server, smoke)
├── .github/workflows/ci.yml
├── Dockerfile
├── docker-compose.yml
├── Makefile
├── TASKS.md
└── README.md
```

The Go module path is `github.com/TheEnf0rcer/agentscope`. The frontend is exported as static files and embedded into the Go binary for one-process serving at the same origin. During development, Next.js can run separately against the Go API.

## 5. Module responsibilities and data flow

### 5.1 MCP inspection proxy

Endpoint: `POST|GET|DELETE /mcp/{server_id}`.

1. Validate `Origin` (absent, same host, or in `server.allowed_origins`), body size, content type, and JSON-RPC envelope. JSON-RPC batches and malformed objects are rejected safely with JSON-RPC errors.
2. Authenticate the agent before parsing JSON-RPC. In `required` mode the registry verifies `Authorization: Bearer asa_...` against a SHA-256 verifier, checks enabled and expiry, and enforces the optional request quota and session budget; identity and role come only from the registry row. In explicit `development` mode, identity and role are read from headers. Then derive session, trace context, and trust label (`X-AgentScope-Session`, `traceparent`, `X-AgentScope-Trace-Id`, `X-AgentScope-Parent-Span-Id`, `X-AgentScope-Content-Trust`) or legacy `Mcp-Session-Id`. The session id is echoed as `X-AgentScope-Session`. For legacy `initialize`, a generated `Mcp-Session-Id` is returned for stdio upstreams; HTTP upstream session ids pass through.
3. For `tools/call`: extract tool name and arguments, call `Engine.BeginInvocation`. If blocked, return a JSON-RPC error response (HTTP 200) and do not contact the upstream. If pending approval, wait until a decision, timeout, or client cancel.
4. Forward to the upstream:
   - **Streamable HTTP:** rebuild the request to the configured URL, preserve end-to-end and `Mcp-*` headers, strip incoming `Authorization`, cookies, `X-AgentScope-*`, `Origin`, `Referer`, and `Sec-*` headers, apply only configured upstream auth headers, stream the upstream response unchanged (JSON or SSE), and flush each chunk. GET (legacy SSE) and DELETE (legacy session end) forward when the upstream is HTTP.
   - **stdio:** remap the JSON-RPC request id to an AgentScope id, write one newline-delimited line to the child stdin, read responses from stdout, restore the client id, and stream progress notifications as SSE if a notification arrives before the final response (otherwise return JSON). Malformed stdout lines are skipped and logged without content. Child stderr is drained and discarded; it is never logged or stored. The child is restarted lazily after an unexpected exit.
5. `Engine.FinishInvocation` records duration, status, sanitized response, stream flag, notifications count, and the `tool_response` event. For `tools/list`, `resources/list`, and `prompts/list` responses, the inventory updater parses advertised capabilities. For `resources/read` and `prompts/get`, observed counters increment.
6. Non-tool methods are forwarded and recorded as traffic with `policy_action = not_evaluated`. Notifications return HTTP 202 when the upstream accepts them.

Streaming: downstream SSE support is required for both upstream kinds. For stdio, an SSE response starts only if a server notification arrives before the final response. HTTP upstream SSE is forwarded as received. Error/blocked responses are always `application/json`.

### 5.2 Execution engine

`BeginInvocation` is shared by the MCP proxy, HTTP gateway, and any future adapter.

```
BeginInvocation(input InvocationInput) (State, error)
  - upsert agent + session
  - create trace/span ids and redacted capture previews
  - read evaluation counts from the store
  - compile schema from inventory + policy rule, evaluate policy
  - create traffic row (pending), decision row, tool_request event, policy_evaluation event
  - if require approval: create approval + pending approval_decision event; wait for decision
  - update decision disposition; if blocked: write policy error response, tool_response event, finish
  - return authorized State for the transport adapter to execute
FinishInvocation(state, ExecOutcome)
  - bound and redact the stored response capture (the live response was already relayed in full), update traffic, observed counters, tool_response event, broadcast
```

`BeginInvocation` is deterministic except for ids/timestamps. The only blocking part is an approval wait. If the downstream request is cancelled while waiting, the approval is rejected with disposition `cancelled`.

### 5.3 Policy engine

YAML file loaded at startup and on `POST /api/v1/policy/reload`. A reload validates fully before swapping an immutable compiled snapshot. Invalid reloads keep the old snapshot and return the validation error.

Evaluation order:

1. Arguments must be a JSON object -> `invalid_parameters`.
2. Session role: `sessions.allowed_roles` -> `session_role_not_allowed`; role defined in `roles` -> `unknown_role`; session age limit -> `session_duration_exceeded`.
3. Explicit deny (`tools.deny`, then role deny) -> `deny`, `explicit_deny`.
4. Allowlists: `tools.allow` -> `tool_not_allowlisted`, then role allowlist -> `role_not_allowed`.
5. Destination deny/allow list -> `deny`, `destination_denied`.
6. Global `read_only: true` blocks tools that are not marked read-only -> `deny`, `read_only_mode`.
7. Parameter schema validation (policy rule schema first, then advertised input schema) -> `deny`, `invalid_parameters`.
8. Session binding: the named argument must equal the session id -> `deny`, `session_isolation`.
9. Memory guard: configured `memory_guard.protected_prefixes` check on the key field -> `deny`, `protected_memory_key`.
10. Untrusted content rule (`untrusted` flag or configured content patterns) for applicable tools -> `deny` or `require_approval`, `untrusted_content_flow`.
11. Rate limits (per-tool window, then session window) -> `deny`, `rate_limit_exceeded`.
12. Budgets: per-tool per-session calls -> `tool_budget_exceeded`, session calls -> `session_budget_exceeded`, then new distinct tools -> `distinct_tool_budget_exceeded`.
13. Approval rules (tool rule, approval tool glob, approval risk level) -> `require_approval`, `approval_required`.
14. Otherwise `allow`, `allowed_by_policy`.

Mode application: `observe` sets applied action `allow` for every verdict; `require_approval` keeps deny verdicts blocked, keeps verdicts that already require approval, and turns allowed verdicts into `require_approval` with reason `mode_requires_approval`; `enforce` uses the verdict. Every result carries risk (`low|medium|high|critical`), `reason_code`, `explanation`, and matched `rule`. See `docs/POLICY.md` for reason codes and edge cases.

### 5.4 Redaction

- Header names are case-insensitive: `authorization`, `proxy-authorization`, `cookie`, `set-cookie`, `x-api-key`, `api-key`, `x-auth-token`.
- JSON keys are matched case-insensitively: `password`, `passwd`, `secret`, `token`, `api_key`, `apikey`, `access_token`, `refresh_token`, `client_secret`, `authorization`, `cookie`, `session_token`, `private_key`.
- Form-encoded bodies (`application/x-www-form-urlencoded`) are matched with the same field names when the payload is clearly a form body (no whitespace, quotes, or JSON braces).
- Regex patterns cover bearer tokens, common key prefixes (`sk-`, `ghp_`, `github_pat_`, `AKIA`, `xoxb-`), `key=value` query parameters, configured literals, and the built-in AgentScope agent credential pattern (`asa_...`, `agentscope_agent_credential`).
- Replacement is `[REDACTED]`. Literal values come from `redaction.literals` and `AGENTSCOPE_REDACT_VALUES` (comma-separated).
- Redaction applies to strings inside nested JSON, argument objects, headers, event attributes, findings evidence, exports, and error previews. The stored traffic copies are always sanitized; the live upstream still receives the original arguments.

### 5.5 Inventory

Sources: (a) explicit MCP server config, (b) owner tool annotations in config, (c) configured HTTP tools, (d) observed `tools/list`, `resources/list`, `prompts/list`, `resources/read`, `prompts/get` traffic. Observed usage comes only from executed `tools/call` traffic. Authorization view is computed from the active policy at read time. See `Tool` in `docs/API.md` for the exact response shape.

### 5.6 Security validation lab

In-memory synthetic services on loopback: email, tickets, documents, customer database, infrastructure, and persistent memory. A second mock MCP server runs over Streamable HTTP at `/mcp`; the standalone `mock-mcp` process speaks stdio against an equivalent in-memory synthetic store.

The regression runner executes 38 deterministic cases in an isolated in-memory SQLite database (so live data is not changed), using the real policy engine, approval gate, redactor, memory service, classification engine, and provenance service. It records run summaries and per-test results in the main database. Findings created from lab scenarios are deduplicated by fingerprint so repeated runs update `last_seen` and `occurrences`.

Core cases (10): untrusted content handling, role permission enforcement, input schema validation, sensitive information redaction, approval workflow, memory integrity, unexpected tool invocation, excessive tool-call loops, cross-session isolation, trusted/untrusted data separation. Provenance/classification scenarios (28): rule-based sensitivity and trust, structured field and schema rules, credential fields and redaction preservation, deterministic conflicts, unknown classification, missing destination, untrusted protected operation correlation, correlation requirements, agent-reported unverified events, sensitive outbound action states (proposed/blocked/completed), approval interactions and missing approval evidence, incomplete traces and missing metadata/policy decisions, duplicate/idempotent processing, retention and pruning, agent isolation, session isolation, unknown metrics, and analysis coverage. The API lab run is bounded to 90 seconds; the runner keeps per-case contexts bounded.

### 5.7 Findings

Findings have a fingerprint over category + component + title. Upsert keeps the original id and `first_seen`, updates `last_seen`, increments occurrences, refreshes evidence, and reopens resolved/false-positive items when seen again. Exports: JSON and a self-contained HTML report. All evidence is stored already redacted.

### 5.8 Dashboard

Every metric comes from a single backend query service over SQLite and the server-health registry:

- Connected agents: distinct agents with traffic in the last 15 minutes.
- Connected MCP servers: configured MCP servers whose health is `healthy`.
- Registered tools: inventory rows.
- Tool invocations: all executed tool calls (MCP `tools/call` and HTTP API tools).
- Policy violations: decisions with effect `deny` or `require_approval` (includes shadow verdicts in observe mode).
- Blocked operations: traffic with disposition `blocked`.
- Pending approvals: pending, unexpired approval rows.
- Security test pass rate: latest lab run `passed / total`, or `null` before the first run.
- Average tool latency: mean duration of executed tool calls.
- Findings by severity: open findings grouped by severity (excludes `resolved` and `false_positive`).
- Activity series: 12 buckets over the last 24 hours (invocations, blocked, average latency).

### 5.9 Agent registry, credentials, and limits

- `internal/registry.Service` owns create/update/enable/disable, credential issue/rotate/revoke/authenticate, policy role validation, and limit checks. It stores only credential metadata and a SHA-256 verifier in SQLite; the plaintext credential (`asa_` + base64url of 32 random bytes) is returned once by the operator API. Credential matching uses the unique verifier lookup and constant-time comparison.
- `agents.auth_mode` is `required` by default and `development` only when explicitly configured; the server logs a warning in development mode. In `required` mode `X-AgentScope-Agent` and `X-AgentScope-Role` are ignored, operator credentials fail on agent routes, and agent credentials fail on operator routes.
- Optional limits: `request_quota` counts captured requests in a fixed 60-second window; `session_budget` counts captured tool calls for the agent id and session id. `expires_at` is checked at authentication time.
- Authentication failures write bounded `agent.auth_failed` audit records (per agent for known agents; per remote host for unknown credentials; 30-second limiter). Unknown credentials never write a prefix or a hash.
- The caller's `Authorization` header is never forwarded to upstream MCP or HTTP servers. Upstream secrets stay in server configuration.

### 5.10 Permission matrix and drift

- `internal/policy.Explain` runs the evaluator's ordered checks against an inventory tool and a role without arguments or session state. Runtime checks (argument schemas, session binding, memory guard, untrusted content, rate limits, duration, budgets) become conditions; a cell with any condition is `conditional` and keeps the underlying decision. Undefined roles yield `unknown`. See `docs/IDENTITY.md` and `docs/API.md` section 14.
- `internal/permission.Service` computes matrices from the active policy snapshot, registered agents, and inventory rows. It never calls upstream tools. Observed unregistered agents are excluded.
- Snapshots (`permission_snapshots`) store the matrix, policy version, previous version, trigger, timestamp, trusted `actor_id`/`actor_name`, optional agent id, and drift changes. `EnsureBaseline` records a startup snapshot when none exists or the policy hash changed; policy reloads and agent create/update/enable/disable record snapshots through the same service. Drift classifies changes as newly allowed, newly denied, new approval, approval removed, conditional changed, or unknown/unresolved.

### 5.11 Operator authentication and audit hardening

- `internal/auditlog` centralizes audit writes and identity separation: `actor_id` is the trusted principal and `actor_name` is the display name; legacy `actor` equals `actor_name`. Policy reload, agent lifecycle, credential operations, approvals, sign-in/out, failed sign-ins, bounded agent authentication failures, and permission snapshots all use it.
- Operator sign-in is rate-limited per remote host in memory (`auth.login_max_attempts`, default 10, `auth.login_window`, default 5m). Extra attempts return HTTP 429 `rate_limited` with `Retry-After`; success resets the counter. Failed attempts inside the limit write `auth.login_failed` without token values.


### 5.12 Data flow provenance and classification

- `internal/classification` is a pure deterministic engine over `Context` values (tool, server, destination, resource, owner risk, read-only, permissions, declared input/output schemas, structured field names, redaction fields). It returns sensitivity and trust results with confidence, rule id/version, evidence source, and timestamp, plus conflict suffixes. Caller-supplied labels and raw values are not part of the input type. It integrates with redaction by treating configured redaction field names as credential evidence and emitting only field names. See `docs/PROVENANCE.md`.
- `internal/provenance.Service` consumes execution events through a non-blocking `NotifyEvent` hook called by `internal/engine` after events are published. A bounded queue with coalescing and two background workers analyses traces off the request path. `SyncTrace` loads stored sanitised events, traffic, decisions and approvals for one trace, builds stable-hash nodes, relationships, classification records and evidence, runs defensive analysis, and atomically replaces derived rows plus upserts trace-scoped findings. A signature skips unchanged re-analysis.
- `internal/provenance/analyze.go` builds the graph model: 9 node types, 13 relationship types, four evidence types (`direct_observation`, `agent_report`, `correlation`, `inference`), explicit action states (`proposed`, `blocked`, `approved`, `completed`), incomplete reasons, and findings for eight defensive categories. Correlation requires the same agent, session, and trace, earlier external content, a later non-read-only operation, and at least one shared application field name (JSON-RPC envelopes are excluded); it is always low confidence and never claims confirmed transfer. Analysis never reads raw model reasoning.
- `internal/store` adds provenance tables, indexed queries, pagination, `ReplaceTraceProvenance`, `PruneProvenance`, `ProvenanceMetrics`, and trace-scoped finding helpers. `internal/store/findings.go` scopes findings by trace and resolves stale provenance findings after re-analysis.
- `cmd/agentscope` wires the classification engine from config and redaction field names, starts the provenance service, runs startup backfill for traces without an analysis and retries incomplete analyses, and runs periodic retention pruning with the traffic janitor.
- Dashboard `metrics.provenance` is computed from stored sanitised provenance/findings/analyses, never estimated. Coverage fields are `null` with zero denominators.
- The Data Flow page (`web/src/app/provenance/page.tsx`, `web/src/components/graph/data-flow-graph.tsx`) is a custom React Flow view layered by node type per trace; it shares the existing graph page shell patterns, badges, and API client. It provides search and filters, trace/agent/session/classification/trust/confidence/time filtering, findings highlight and finding-only mode, fit-to-screen, expand/collapse, minimap, legend, and an 8-tab evidence inspector with navigation to the execution graph, traffic, agent detail, permission matrix, findings, and audit records.
- `internal/events` and event DTOs add `origin` (`proxy_observed` or `agent_reported`) and WebSocket invalidation for provenance changes. The engine sets `proxy_observed` for events it records; agent ingest authenticates the agent in `required` mode and stores `agent_reported` events as unverified.

Key bounds: queue size default 1024 with coalescing and drop counter, two workers, per-trace analysis is serialised, classification inputs are bounded by stored schema/field lists, graph page max 1000 nodes, findings deduplicated by fingerprint, retention default 30 days.

## 6. Core Go contracts

The contracts live in code; the main entry points are:

- `internal/store`: the `Store` repository interface below, implemented by `store.SQLite`. `Dialect` holds driver-specific pragmas and a placeholder-rebinding hook.
- `internal/policy`: `Engine` with `Evaluate`, `Reload`, `Snapshot`, `DescribeAuthorization`, `Path`, and `Redactor`; `Explain` produces matrix cells and conditions. Compiled `Snapshot` values are immutable.
- `internal/registry`: `Service` with `Create`, `Update`, `SetEnabled`, `IssueCredential`, `RotateCredential`, `RevokeCredential`, `Authenticate`, `CheckLimits`, `RecordAuthFailure`, and `PolicyRoles`.
- `internal/permission`: `Service` with `Matrix`, `RecordSnapshot`, `EnsureBaseline`, `Drift`, plus pure `ComputeMatrix` and `DiffMatrices`.
- `internal/auditlog`: `Write` and `Actor{ID, Name}` with a shared bounded limiter.
- `internal/engine`: `Engine.BeginInvocation` and `Engine.FinishInvocation` drive policy, approval, capture, and events for the MCP proxy and HTTP gateway. `InvocationInput` carries trusted `AgentName`, `IdentityTrusted`, and `AuthMethod` alongside the agent id and role.
- `internal/approval`: `Gate` with `Request`, `Decide`, `Pending`, and `Expire` coordinates waiting callers and approval persistence.
- `internal/events`: `Hub` with `Publish` and `Subscribe` fans messages out to WebSocket clients.
- `internal/proxy`: `Manager` owns configured upstreams, health checks, the MCP handler, and the HTTP tool gateway.
- `internal/classification`: `Engine` with deterministic `Classify` over tool/server/destination/resource/schema/field context, conflict resolution, fingerprint, and built-in rules.
- `internal/provenance`: `Service` with `NotifyEvent`, `SyncTrace`, `Backfill`, `Reanalyze`, `Prune`, graph/node/analysis queries, and defensive analysis.

```go
// internal/store
type Store interface {
    Close() error
    Ping(context.Context) error

    // agents, sessions
    UpsertAgent(context.Context, domain.Agent) error
    UpsertSession(context.Context, domain.Session) error
    ListAgents(context.Context, time.Time) ([]domain.AgentSummary, error)

    // traffic + decisions
    CreateTraffic(context.Context, *domain.Traffic) error
    UpdateTraffic(context.Context, *domain.Traffic) error
    GetTraffic(context.Context, string) (*domain.Traffic, error)
    ListTraffic(context.Context, domain.TrafficFilter) ([]domain.Traffic, int, error)
    ExportTraffic(context.Context, domain.TrafficFilter) ([]domain.Traffic, error)
    CreateDecision(context.Context, *domain.Decision) error
    UpdateDecision(context.Context, *domain.Decision) error
    ListDecisions(context.Context, domain.DecisionFilter) ([]domain.Decision, error)
    CountDecisions(context.Context, domain.DecisionFilter) (int, error)
    ListDecisionsByTraffic(context.Context, string) ([]domain.Decision, error)
    EvalCounts(context.Context, domain.EvalCountQuery) (domain.EvalCounts, error)

    // approvals
    CreateApproval(context.Context, *domain.Approval) error
    GetApproval(context.Context, string) (*domain.Approval, error)
    UpdateApproval(context.Context, *domain.Approval) error
    ListApprovals(context.Context, domain.ApprovalFilter) ([]domain.Approval, error)
    CountApprovals(context.Context, domain.ApprovalFilter) (int, error)
    ExpireApprovals(context.Context, time.Time) error

    // inventory
    UpsertTool(context.Context, *domain.Tool) error
    GetTool(context.Context, string, string) (*domain.Tool, error)
    ListTools(context.Context) ([]domain.Tool, error)
    RecordToolObservation(context.Context, string, string, time.Time, bool) error
    UpsertResource(context.Context, *domain.Resource) error
    ListResources(context.Context) ([]domain.Resource, error)
    RecordResourceRead(context.Context, string, string, string, time.Time) error
    UpsertPrompt(context.Context, *domain.Prompt) error
    ListPrompts(context.Context) ([]domain.Prompt, error)
    RecordPromptGet(context.Context, string, string, string, time.Time) error

    // traces + events
    CreateEvent(context.Context, *domain.Event) error
    CreateEvents(context.Context, []*domain.Event) error
    UpdateEvent(context.Context, *domain.Event) error
    ListTraceEvents(context.Context, string) ([]domain.Event, error)
    ListTraceSummaries(context.Context, int) ([]domain.TraceSummary, error)
    GetTraceSummary(context.Context, string) (*domain.TraceSummary, error)
    ListEventsByTraffic(context.Context, string) ([]domain.Event, error)
    ListDecisionsForTrace(context.Context, string) ([]domain.Decision, error)
    ListTrafficForTrace(context.Context, string) ([]domain.Traffic, error)

    // findings
    UpsertFinding(context.Context, *domain.Finding) (*domain.Finding, bool, error)
    GetFinding(context.Context, string) (*domain.Finding, error)
    UpdateFindingStatus(context.Context, string, string) (*domain.Finding, error)
    ListFindings(context.Context, domain.FindingFilter) ([]domain.Finding, error)
    CountFindings(context.Context, domain.FindingFilter) (int, error)

    // lab
    CreateLabRun(context.Context, *domain.LabRun, []domain.LabResult) error
    LatestLabRun(context.Context) (*domain.LabRun, []domain.LabResult, error)
    ListLabRuns(context.Context, int) ([]domain.LabRun, error)

    // dashboard + retention
    DashboardCounts(context.Context, time.Time) (domain.DashboardCounts, error)
    TrafficSince(context.Context, time.Time) ([]domain.Traffic, error)
    DecisionsSince(context.Context, time.Time) ([]domain.Decision, error)
    PruneTraffic(context.Context, time.Time, int) (int64, error)
    HasSeedData(context.Context) (bool, error)
}
```

The interface also includes registry, permission snapshot, audit log, and audit target query methods; see `docs/DATABASE.md` for the tables and `docs/API.md` for the consuming endpoints. `Store` is implemented by `store.SQLite` using plain SQL, `ON CONFLICT` upserts, TEXT ids generated in Go, and integer 0/1 booleans. `SQLiteDialect` provides the SQLite pragmas, and `Dialect.Rebind` is a helper for translating `?` placeholders in another driver. No PostgreSQL driver is shipped or claimed as tested; adding one means wiring placeholder rebinding into the query layer, importing the driver, and running the same store tests. See `docs/DATABASE.md`.

## 7. Configuration and environment

Precedence: built-in defaults < YAML file < environment variables < command-line flags.

All supported environment variables are listed in `.env.example`. Key ones: `AGENTSCOPE_CONFIG`, `AGENTSCOPE_ADDR`, `AGENTSCOPE_DB_DSN` (or `AGENTSCOPE_DATA_DIR`), `AGENTSCOPE_POLICY_PATH`, `AGENTSCOPE_AGENT_AUTH_MODE` (`required` or `development`), `AGENTSCOPE_AUTH_LOGIN_MAX_ATTEMPTS`, `AGENTSCOPE_AUTH_LOGIN_WINDOW`, `AGENTSCOPE_LAB_ADDR`, `AGENTSCOPE_LAB_ENABLED`, `AGENTSCOPE_DEMO_SEED`, `AGENTSCOPE_DEMO_RUN_LAB`, `AGENTSCOPE_ALLOWED_ORIGINS`, `AGENTSCOPE_LOG_LEVEL`, `AGENTSCOPE_REDACT_VALUES`, `AGENTSCOPE_CAPTURE_ENABLED`, `AGENTSCOPE_CAPTURE_RETENTION_DAYS`, `AGENTSCOPE_UPSTREAM_TIMEOUT`.

Validation fails startup on: missing/invalid YAML, bad policy, invalid regex, unsupported storage driver, bad URL scheme, missing stdio command, negative limits, capture size > 16 MiB, bad durations, invalid server ids, duplicate tool names inside `http_tools`, or an unknown `agents.auth_mode` value.

## 8. Graceful shutdown and resource bounds

- `http.Server` uses `ReadHeaderTimeout`, `IdleTimeout`, and no short `WriteTimeout` because SSE, WebSocket, and approval waits are long-lived. Per-call contexts are bounded by configurable upstream timeout and approval timeout.
- On SIGINT/SIGTERM: stop accepting HTTP and wait for active requests (bounded by `server.shutdown_timeout`), cancel the health and janitor loops, stop stdio children (close stdin, then kill after 2 seconds), shut down the lab listener, and close SQLite. WebSocket connections end when the process exits.
- All captures, SSE buffers, JSON-RPC bodies, WebSocket sends, and event attributes have explicit size limits. Slow WebSocket clients are disconnected rather than blocking publishers.

## 9. Frontend architecture

- Next.js App Router, static export (`output: "export"`), client-side data loading from `/api/v1` (same origin by default; `NEXT_PUBLIC_API_BASE` can point to another allowed origin). Query parameters hold selected ids so export works on any static host.
- shadcn/ui-style components (Button, Card, Badge, Input, Select, Tabs, Sheet, Table, Textarea, Skeleton), plus shared page header, metric card, JSON viewer, event timeline, and state components.
- Pages: Dashboard, Traffic, Inventory, Execution Graph, Policies, Validation Lab, Findings, Agents (overview and detail), Permission matrix (with drift history), Audit log. The Agents sidebar group links Agent overview (`/agents`) and Permission matrix (`/agents/matrix`). Findings and Traffic accept an `agent` query filter linked from the agent detail page.
- Shared WebSocket hook reconnects with backoff and debounces data refreshes. The dashboard never computes metrics in the browser; it renders backend values.
- React Flow (`@xyflow/react`) uses one custom node that renders the nine observable event types with distinct icons/colors, expand/collapse, risk highlighting, zoom/pan, minimap, timeline, live updates, and side-by-side trace comparison. TanStack Table drives traffic and findings tables. Recharts renders activity, latency, and severity charts.

## 10. Logging

Structured JSON logs via `log/slog`. Log fields are limited to request id, method, path, status, duration, ids, tool name, decision effect/reason, and error class. Bodies, headers, arguments, query strings, tokens, cookies, agent credentials, operator tokens, and upstream stderr are never logged. Redaction counters may be logged without values.
