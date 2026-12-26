# AgentScope Identity and Authorization Architecture

This document records how agent identity and authorization worked before the **Trusted Agent Identity and Permission Intelligence** milestone, the architecture implemented by the milestone, the trust boundaries, and the migration path for existing installations.

## 1. Current architecture (before this milestone)

### Where agent identity originated

- The MCP proxy (`/mcp/{server_id}`) and the fixed HTTP tool gateway (`/api/v1/http-tools/{tool}/invoke`) read identity from request headers in `proxy.IdentityFromRequest`:
  - `X-AgentScope-Agent`: agent id (default `anonymous`).
  - `X-AgentScope-Role`: policy role (default `policy.default_role`, for example `analyst`).
  - `X-AgentScope-Session`: session id (default `Mcp-Session-Id`, or a generated id).
  - `X-AgentScope-Content-Trust`, trace headers, and mirrored MCP headers joined the same structure.
- Every one of these attributes was **self-declared by the caller**. Nothing on the agent-facing routes verified who the caller was.
- The only authenticated identity in the system was the **operator**: a local token (`AGENTSCOPE_OPERATOR_TOKEN` or token file), signed HttpOnly session cookie, or bearer token on `/api/v1/*`.

### How role information reached the policy engine

1. `proxy.IdentityFromRequest` copied `X-AgentScope-Role`.
2. The proxy or gateway called `engine.BeginInvocation` with `InvocationInput{AgentID, Role, SessionID, ...}`.
3. The engine stored agent, session, and traffic rows and passed `policy.EvalInput{Role: role, ...}` to the deterministic policy evaluator.
4. Any caller that could reach the listener could send `X-AgentScope-Role: admin` and receive the `admin` role. Network isolation was the only protection.

### How identity reached audit records

- The audit log recorded **operator** actions only: sign-in, sign-out, approval decisions, and policy reloads.
- Agent tool calls were recorded in `traffic`, `decisions`, and `events`. Those rows carried the self-declared agent id and role but no audit record and no trusted principal.
- `audit_log` had a single `actor` string. There was no separate trusted principal id and display name.

### MCP and HTTP gateway differences

| Aspect | MCP proxy | HTTP tool gateway |
| --- | --- | --- |
| Transport | JSON-RPC over Streamable HTTP; stdio upstream is spawned by AgentScope | Fixed HTTP method and URL per configured tool |
| Caller identity source | Same self-declared headers | Same self-declared headers |
| Tool selection | JSON-RPC `params.name` for `tools/call` | Tool name in the URL path, checked against configured tools |
| Policy timing | Evaluated before every forwarded JSON-RPC request that is a tool call; non-tool methods are observed | Evaluated before the outbound HTTP request |
| Upstream credentials | Forwarded caller `Authorization` plus configured headers | Forwarded caller `Authorization` plus configured headers |
| Session id | `X-AgentScope-Session` or `Mcp-Session-Id` | `X-AgentScope-Session` |

### Local stdio clients

- AgentScope does **not** expose a downstream stdio transport. A local stdio MCP server is attached as an **upstream** with `agentscope wrap --id <server-id> -- <command>` (or a `stdio` entry in `config/agentscope.yaml`).
- AgentScope spawns the stdio process, remaps JSON-RPC ids, and exposes it at `/mcp/<server-id>`. The MCP client still connects to that HTTP URL and sends headers. Before this milestone it identified itself only with self-declared headers.
- The stdio process itself never sees AgentScope headers or credentials: `buildUpstreamHeaders` strips all `x-agentscope-*` headers.

## 2. Proposed architecture (implemented by this milestone)

### Agent registry and trusted credentials

- A persistent registry row is the same `agents` table with additional columns (`registered`, `description`, `enabled`, `role`, `owner`, `tags`, `expires_at`, `request_quota`, `session_budget`, credential metadata, `created_at`). Observed agents from traffic stay in the table with `registered=0`.
- Registered agents receive an immutable server-generated id (`agt_...`). The operator selects a **display name** (mutable) and a **policy role** from the server-side policy. A role must exist in `policy.roles` and, when `sessions.allowed_roles` is non-empty, must be listed there.
- Agent credentials are independent from operator credentials:
  - Random value: `asa_` + base64url of 32 random bytes (256 bits).
  - Stored verifier: SHA-256 hex in `credential_hash`; plaintext is returned once on issue or rotate and never stored, logged, exported, or audited.
  - Safe metadata: 8-character prefix (for example `asa_AbCd`), created, last-used, and revoked timestamps. At most one active credential exists per agent.
  - Rotation replaces the verifier immediately; revocation clears it and records `credential_revoked_at`.
- New credentials are redacted by a built-in redaction pattern (`agentscope_agent_credential`, `\basa_[A-Za-z0-9_-]{16,}\b`) before any event, traffic, finding, or export storage.

### Agent authentication modes

Configuration: `agents.auth_mode` (environment `AGENTSCOPE_AGENT_AUTH_MODE`).

| Mode | Behaviour |
| --- | --- |
| `required` (built-in default) | `/mcp/*` and `/api/v1/http-tools/*` accept only `Authorization: Bearer asa_...` for an active, enabled, non-expired registered agent. `X-AgentScope-Agent` and `X-AgentScope-Role` are ignored. Missing or unknown credential: 401 `agent_unauthorized` with `WWW-Authenticate: Bearer realm="agentscope-agent"`. Disabled: 403 `agent_disabled`. Expired: 403 `agent_expired`. Quota or session budget exceeded: 429 `agent_quota_exceeded` / `agent_session_budget_exceeded` with `Retry-After`. |
| `development` | Explicit local/demo mode that accepts self-declared headers for synthetic clients. Startup logs a warning. The normal `config/agentscope.yaml` sets `required`. `config/agentscope.dev.yaml` selects `development` mode for the synthetic demo, seeder, and E2E tests. It is never entered silently: a missing or unknown value fails validation or defaults to `required`. |

- The agent's trusted identity (`agent_id`, display name, role) always comes from the registry row selected by the credential, never from headers.
- Operator credentials (bearer token or session cookie) are not accepted on agent routes; agent credentials are not accepted on `/api/v1/*`.
- Upstream credentials stay separate. The proxy **never forwards the caller's `Authorization` header** to an upstream MCP or HTTP server. Upstream authentication continues to use configured `headers` or `headers_from_env`.
- Agent-level limits are enforced before forwarding: optional `request_quota` (captured requests in the last 60 seconds) and optional `session_budget` (captured tool calls in the session).

### Trust boundaries

```
Untrusted agent / MCP client
   │  Authorization: Bearer asa_...        (required mode)
   │  or self-declared headers             (explicit development mode only)
   ▼
AgentScope edge: proxy / gateway ── registry.Authenticate ──► agents table (SHA-256 verifier)
   │  trusted Identity{AgentID, AgentName, Role, Trusted, AuthMethod}
   ▼
Engine ── policy engine (role from registry) ──► decision ──► configured upstream
   │                                              │
   ├── traffic / decisions / events (redacted)     └── separate upstream credentials from config
   └── audit log (operator + agent lifecycle + bounded auth failures)

Operator browser / script
   │  operator token / signed cookie
   ▼
Operator API (/api/v1/*) ──► registry, permission matrix, snapshots, audit
```

1. **Agent → AgentScope.** Untrusted body and headers. In `required` mode, identity is proven only by a credential whose verifier matches an enabled, non-expired registry row.
2. **AgentScope → upstream.** Only configured servers/URLs. Incoming `Authorization`, cookies, `x-agentscope-*`, `origin`, `referer`, and `sec-*` headers are stripped. Upstream credentials come from server configuration.
3. **Operator → AgentScope.** Operator routes require operator credentials and are separate from agent credentials. Agent lifecycle actions, credential operations, policy reloads, and snapshots are audited with `actor_id` (trusted principal) and `actor_name` (display name) in addition to the legacy `actor` field.
4. **AgentScope → SQLite/exports.** Credential verifiers are stored; plaintext credentials are never persisted. Audit details never contain raw credentials or session cookies.
5. **Synthetic lab → live system.** Unchanged: loopback-only, separate in-memory store.

### How identity reaches policy and audit

- Proxy and gateway call `authenticateAgent`, which returns `Identity{AgentID, AgentName, Role, Trusted, AuthMethod}`. `engine.BeginInvocation` writes the trusted agent id, display name, role, and `identity_trusted`/`auth_method` into invocation context and `tool_request` event attributes. The policy engine still receives the role; that role is now registry-controlled.
- Audit log changes:
  - New columns `actor_id` and `actor_name`; `actor` remains for compatibility and equals `actor_name`.
  - Bearer-token operator calls record `actor_id: "operator"`; cookie calls record the signed-in operator name as both id and display name; sign-in failures use `actor_id: "unauthenticated"`, `actor_name: "Unauthenticated operator"`.
  - New actions: `auth.login_failed`, `agent.registered`, `agent.updated`, `agent.role_changed`, `agent.enabled`, `agent.disabled`, `agent.credential_created`, `agent.credential_rotated`, `agent.credential_revoked`, `agent.auth_failed`, `permission.snapshot_created`.
  - Agent authentication failures are recorded with a bounded limiter (one record per agent, or per remote host for unknown credentials, per 30 seconds). Unknown credentials never record a prefix.
- Operator sign-in has a bounded in-memory rate limit per remote host (`auth.login_max_attempts`, default 10; `auth.login_window`, default 5m). Exceeding it returns 429 `rate_limited` with `Retry-After`; a successful sign-in resets the counter.

### Permission matrix and drift

- `GET /api/v1/permission-matrix` computes a matrix from the active policy snapshot, the registered agents, and inventory tool rows. No upstream tool is called. Observed, unregistered agents are not columns.
- Each cell is `allowed`, `denied`, `approval_required`, `conditional`, or `unknown`, and carries the effective decision, matching rule, explanation, role, conditions, policy version, and policy mode.
- The explanation follows evaluator order. Argument schemas, session binding, memory guard, untrusted-content flow, rate limits, session duration, and budgets are reported as conditions and make the cell `conditional`; the matrix never reports unconditional access when runtime values are required. An undefined role yields `unknown`. Permissions are never inferred from tool names.
- Versioned snapshots (`permission_snapshots`) store the matrix JSON, the policy version (snapshot hash), previous version, trigger, timestamp, `actor_id`/`actor_name`, optional agent id, and drift changes. Snapshots are recorded at startup when missing or when the policy hash changed (`system`), on policy reload, and on agent create/update/enable/disable.
- Drift (`GET /api/v1/permission-drift`) diffs stored matrices: newly allowed, newly denied, new approval requirement, approval removed, conditional changed, and unknown/unresolved (added or removed agents/tools, or unreachable transitions). Drift never calls upstream tools.

### MCP authentication compatibility and limits

- Agent authentication for MCP uses a standard HTTP `Authorization: Bearer <agent-credential>` header on the Streamable HTTP endpoint `/mcp/{server_id}`. MCP clients that support custom request headers can send it (see `docs/CLIENTS.md`).
- AgentScope does not implement the MCP OAuth authorization-server discovery flow, dynamic client registration, or token refresh. It does not accept credentials in query strings.
- AgentScope does not expose a stdio downstream server. Local stdio MCP servers remain upstreams via `agentscope wrap`; the client connects over HTTP and must send the agent credential.
- MCP HTTP+SSE (`2024-11-05`) remains unsupported.
- `X-AgentScope-Session`, `X-AgentScope-Content-Trust`, and trace headers remain self-declared: they shape session grouping, trust marking, and tracing, not identity or permissions. `X-AgentScope-Agent` and `X-AgentScope-Role` are ignored in `required` mode.
- The host still needs its own network controls; the proxy does not provide TLS. Use a loopback listener or a TLS-terminating reverse proxy.

## 3. Migration plan for existing installations

1. **Keep the current version running, then upgrade.** The database migration is additive: new columns on `agents`, `findings.agent_id`, `audit_log.actor_id`/`actor_name`, and the `permission_snapshots` table, with idempotent backfills (existing findings for `demo-agent/support-copilot` map to `support-copilot`; existing audit rows copy `actor` into `actor_id`/`actor_name`).
2. **Start the upgraded server once without `agents.auth_mode`.** The built-in default is `required`. Existing clients that send no agent credential receive HTTP 401 `agent_unauthorized`; traffic is not forwarded. The startup baseline permission snapshot is written automatically.
3. **Review the Agents page.** Agents seen earlier in traffic are listed as **Observed** and remain excluded from the permission matrix. Register the agents you trust with a server-side role, then issue a credential for each and copy it immediately (it is shown once).
4. **Update clients.** Add `Authorization: Bearer <agent-credential>` to MCP client headers and HTTP gateway calls. Remove reliance on `X-AgentScope-Agent` and `X-AgentScope-Role`. Keep upstream secrets in server `headers` / `headers_from_env`; caller `Authorization` is no longer forwarded upstream, so move any previously passed-through upstream token into server configuration.
5. **Check limits and expiry.** Set optional `expires_at`, `request_quota`, and `session_budget` per agent if needed. Rotate credentials from the Agents page if a value is exposed; revoke immediately if compromised.
6. **Use development mode only when required.** For local synthetic environments that cannot send headers, set `agents.auth_mode: development` (or `AGENTSCOPE_AGENT_AUTH_MODE=development`) deliberately. The server logs a warning at startup. Never use it on a shared listener.
7. **Seed/demo configuration.** The normal `config/agentscope.yaml` sets `agents.auth_mode: required`. The synthetic demo and E2E tests use `config/agentscope.dev.yaml` (`make run-dev`), which selects explicit `development` mode. Do not use development mode for real deployments.
8. **Rollback.** Stopping the new server and running an older binary works because all schema changes are additive. Plaintext agent credentials are not stored, so an older binary simply ignores the new columns. Keep operator credentials unchanged.

## 4. Known limits

- Agent authentication covers HTTP-facing agent routes (`/mcp/*`, `/api/v1/http-tools/*`, and `POST /api/v1/events`). Events ingested through `/api/v1/events` in `required` mode are tied to the authenticated agent and marked agent-reported (`origin: agent_reported`) and unverified; they remain untrusted data and do not grant permissions. Caller-declared trust labels are unverified metadata.
- One active credential per agent; there is no multi-credential overlap window for zero-downtime rotation. Issue a rotation and update the client promptly.
- Per-agent request quota uses a fixed 60-second window over captured traffic rows. Session budget counts captured tool calls for the same agent id and session id.
- Permission drift classifies additions and removals of agents or tools as `unknown`; transition between a conditional cell and a non-conditional state is classified as `conditional_changed`.
- The permission matrix uses inventory metadata at snapshot time; inventory changes detected by the inventory service trigger a snapshot with trigger `inventory.changed`, and the startup baseline records one when the matrix differs from the latest snapshot; direct database edits wait for restart or another trigger. Audit rows backfilled from legacy data without a trusted principal are marked legacy and unverified.
