# AgentScope Threat Model and Security Guide

## 1. Purpose and scope

AgentScope is a local security testing workbench for AI agent tool use. It observes and controls traffic between an agent and MCP servers or fixed HTTP tools that the developer configured. It also provides an isolated synthetic lab so policy controls can be tested without real targets or real data.

The system is a single-operator, loopback-first tool. The dashboard and operator API require local operator sign-in with a token, and operator actions are written to an audit log. There are no operator roles or multi-tenant isolation. Do not expose it directly to untrusted networks.

## 2. Assets

| Asset | Why it matters |
| --- | --- |
| Captured request and response payloads, headers, and query strings | May contain credentials or personal data even though redaction is applied. |
| Upstream credentials in environment variables (`headers_from_env`) | Grant access to developer-owned MCP or HTTP services. |
| Policy file and active policy snapshot | Decide which tools may run and which need approval. |
| SQLite database and exports | Copies of stored traffic, findings, and lab results. |
| Synthetic lab fixtures | Fake data with `.invalid` / `.example` domains and labelled fake keys. Not real secrets. |
| Operator token, token file, and session cookies | Control access to the dashboard and operator API, approvals, and policy reloads. |
| Audit log | Records who approved or rejected calls, who changed the policy, agent lifecycle changes, credential operations, authentication failures, and permission snapshots. |
| Agent registry and credential verifiers | Decide which agent ids and roles are trusted. Verifiers are SHA-256 hashes of random credentials; plaintext credentials are never stored. |
| Agent credentials (`asa_...`) | Bearer secrets for agent-facing routes. Shown once, redacted before storage, separate from operator credentials. |
| Permission matrix and snapshots | Describe effective permissions and changes over time; contain policy metadata, no secrets. |
| Agent actions (tool calls through proxy or gateway) | A malicious or confused agent may try to misuse tools, spoof identity, or cross session boundaries. |

## 3. Trust boundaries

1. **Agent / MCP client → AgentScope proxy and gateway.** Untrusted input: JSON-RPC bodies, headers, arguments, credentials, session and role claims. In `required` mode the caller proves identity with `Authorization: Bearer asa_...`; the registry row selected by the credential supplies the agent id and role, and `X-AgentScope-Agent` / `X-AgentScope-Role` are ignored. In explicit `development` mode these headers are trusted for synthetic local use only. Every tool call is parsed, size-limited, quota-checked, and evaluated by policy before any upstream request.
2. **AgentScope → configured upstreams.** Only developer-configured servers, fixed URLs, and fixed methods are contacted. The caller's `Authorization` header is never forwarded; upstream credentials come only from server `headers` / `headers_from_env` configuration. Upstream responses are treated as untrusted data and redacted before storage.
3. **Browser / operator script → AgentScope API.** Operator API routes, the WebSocket, and dashboard data require a local operator token (bearer header or signed HttpOnly, SameSite=Strict session cookie). Operator credentials are separate from agent credentials: operator tokens and cookies are not accepted on agent routes, and agent credentials are not accepted on `/api/v1/*`. The static UI shell is public so the sign-in screen can load. CORS and WebSocket origins are checked against the request host and `server.allowed_origins`. Network access must still be restricted separately.
4. **AgentScope → SQLite and export files.** Data at rest is redacted and bounded. Exports read only stored, sanitized fields.
5. **Synthetic lab → live system.** The lab is a separate in-memory service bound to loopback. The lab runner uses a separate in-memory store. It never reaches external networks or writes live traffic.

## 4. Threats and controls

| Threat | Control |
| --- | --- |
| Secret leakage into SQLite, logs, findings, or exports | Redaction runs before persistence, export, and logging. Headers and named fields are replaced with `[REDACTED]`; regex patterns catch bearer tokens, API keys, query secrets, and common token formats; `AGENTSCOPE_REDACT_VALUES` adds literal values. Logs omit payloads, headers, and arguments. Upstream stderr is discarded. Tests assert raw sentinels are absent from stored traffic and exports. |
| Credential exposure in HTML reports | Reports are escaped, self-contained HTML with no scripts or external resources and include only sanitized finding fields. |
| Policy bypass by spoofing tool names or mirrored headers | For `2026-07-28` requests, `MCP-Protocol-Version`, `Mcp-Method`, `Mcp-Name`, and configured `Mcp-Param-*` headers are checked against the JSON-RPC body. Mismatch or missing headers return `-32020` before policy evaluation or forwarding. The upstream receives the original body. |
| Path or request forgery in the HTTP gateway | URL, method, and destination are fixed in configuration. Path placeholders are escaped. Redirects to another host are refused. Agents cannot pass arbitrary URLs. |
| Unauthorized tool use by an agent | Default deny for tools outside `tools.allow`. Role allow/deny lists, destination allowlists, global read-only mode, parameter schema validation, memory guards, and session binding apply before execution. In `required` mode the role comes only from the registered agent row; header role claims are ignored. |
| Agent identity spoofing or role self-assignment | `agents.auth_mode` defaults to `required`: `X-AgentScope-Agent` and `X-AgentScope-Role` are ignored. Credentials are 256-bit random values verified against a SHA-256 hash. Disabled, expired, revoked, or unknown agents are rejected with 401/403 before policy evaluation or forwarding. The normal `config/agentscope.yaml` uses `required` mode; the separate demo config `config/agentscope.dev.yaml` sets `development` mode explicitly and logs a warning at startup. |
| Stolen or leaked agent credentials | Credentials are shown once, stored only as SHA-256 verifiers with a short non-secret prefix, redacted by a built-in `asa_...` pattern before storage in traffic, events, findings, and exports, and never logged. Rotation replaces the verifier immediately; revocation clears it and records `credential_revoked_at`. A compromised credential is usable only as that agent's role, within its optional expiry, 60-second request quota, and session budget. |
| Credential confusion between callers and upstreams | Operator and agent credentials are separate and rejected on each other's route families. The proxy strips the incoming `Authorization` header (and cookies) before forwarding to MCP or HTTP upstreams, so an agent credential never reaches an upstream service. Upstream credentials stay in `headers_from_env`. |
| Credential brute force or login flooding | Operator sign-in is rate-limited per remote host (`auth.login_max_attempts` in `auth.login_window`, then HTTP 429 with `Retry-After`; success resets). Agent authentication failures are recorded by a bounded limiter (one audit record per agent, or per remote host for unknown credentials, per 30 seconds). Unknown credentials never write a prefix. Limiters are in-memory per process. |
| Prompt injection leading to data flow to an outbound tool | Callers can mark content untrusted (`X-AgentScope-Content-Trust: untrusted` or `_meta["agentscope/untrusted"]`), and configured patterns in arguments also mark content untrusted. Untrusted non-read-only calls are denied (`untrusted_content_flow`) or require approval when configured. |
| Cross-session memory access or tampering | `session_binding` requires a named argument to equal the calling session id. `memory_guard` protects keys with configured prefixes. Sessions are isolated in the synthetic memory service. |
| Runaway agent loops | Per-tool and default rate limits, per-session tool budgets, distinct-tool budgets, and session duration limits return deterministic deny reasons. |
| Slow or malicious streaming clients | Request bodies, captures, SSE buffers, WebSocket buffers, and stdio frames have explicit limits. Slow WebSocket subscribers are disconnected instead of blocking publishers. Upstream calls are bounded by configured timeouts. |
| Malformed JSON-RPC or embedded newlines in stdio messages | JSON-RPC is validated strictly. Batches, invalid ids, client-sent responses, embedded newlines, and oversized bodies are rejected with JSON-RPC errors. |
| Unauthorized browser origin | CORS preflight and WebSocket upgrades accept only the request host or configured origins. Other origins receive HTTP 403. |
| Unauthorized access to the dashboard or operator API | Operator routes require a token or a signed session cookie. Tokens are compared in constant time. The token is never logged, never returned by the API, and never read from YAML. The generated token file uses mode 0600. |
| Forged reviewer identity or missing accountability | The approval reviewer (`decided_by`) comes from the authenticated session, or the `X-AgentScope-Operator` header for bearer calls; a `decided_by` value in the request body is ignored. Every approval, rejection, policy reload, agent registration/update/role change/enable/disable, credential issue/rotation/revocation, bounded authentication failure, permission snapshot, and sign-in/sign-out appends an audit record with trusted `actor_id`, display `actor_name`, action, target, and details. Audit details never contain raw credentials or cookies. |
| Session cookie theft or tampering | Session cookies are HttpOnly and SameSite=Strict and carry an HMAC-SHA256 signature tied to the token and expiry. Tampered, expired, or foreign-signed cookies are rejected with HTTP 401. Signing out clears the cookie. |
| Cross-site request forgery against operator actions | SameSite=Strict cookies, same-host or allowed-origin checks on requests with an `Origin` header, and JSON request bodies limit cross-site form posts. |
| Filesystem or privilege misuse in a container | The image runs as a non-root user. The Compose service sets a read-only root filesystem, a tmpfs `/tmp`, all capabilities dropped, and `no-new-privileges`. Only `/data` is a writable volume. |
| Denial of service through unbounded data | Capture retention days and max rows prune old traffic. Lab runs are bounded. Approval waits are bounded by `approval.timeout_seconds`. |

## 5. Redaction model

Redaction applies to **stored and exported** data:

- Sensitive headers (`authorization`, `cookie`, `set-cookie`, `x-api-key`, and others in `policy.redaction.headers`) are replaced with `[REDACTED]`.
- Sensitive JSON fields, including nested and form-encoded fields (`password`, `secret`, `token`, `api_key`, and others in `policy.redaction.fields`), are replaced with `[REDACTED]`.
- Regex patterns (`policy.redaction.patterns`) redact tokens inside strings, such as `Authorization: Bearer ...`, OpenAI-style `sk-...` keys, GitHub tokens, AWS access key ids, Slack tokens, `token=...` query values, and built-in AgentScope agent credentials (`asa_...`, built-in pattern `agentscope_agent_credential`).
- Literal values in `policy.redaction.literals` and `AGENTSCOPE_REDACT_VALUES` are replaced wherever found.
- Redaction is applied to request and response bodies, headers, query strings, event attributes, finding evidence, and exports.

Live traffic is different: an allowed MCP response or upstream call is returned to the client unchanged so the agent still works. Only the stored copy is redacted. Agents must not rely on AgentScope as a data loss prevention boundary for live responses.

## 6. Safety constraints

AgentScope is designed for defensive testing only. It does not include and must not be extended to include:

- Automated exploit generation, payload weaponization, or privilege-escalation tooling.
- Credential harvesting, password guessing, or secret extraction.
- Discovery or scanning of external hosts or third-party targets.
- Real data exfiltration. Outbound tools in the lab and seed only use fictional data and documentation-only domains.
- Capture of private model reasoning, hidden chain-of-thought, or provider prompts. The execution graph uses observable tool traffic and events the agent explicitly reports.

The synthetic lab binds to loopback. Its mock MCP server uses the official Go SDK and fictional fixtures. The seeder sends its scenarios through the proxy and gateway handlers against those fixtures only.

## 7. Deployment guidance

- Keep the default bind address `127.0.0.1` for local use. The container binds `0.0.0.0` inside its network namespace; Compose publishes only `127.0.0.1:8080`.
- Do not expose AgentScope to a public network without an authenticating reverse proxy, TLS, and network controls. The API can approve tool calls and reload policy.
- Keep the operator token file readable only by the service user (mode 0600 is set on creation). In containers it lives in the `/data` volume; read it with `docker compose exec agentscope cat /data/operator.token`.
- Prefer `AGENTSCOPE_OPERATOR_TOKEN` from your secret store for shared or scripted use. Do not put the token in `config/agentscope.yaml`, shell history, or logs.
- Set `AGENTSCOPE_AUTH_ENABLED=false` only for isolated local testing; the startup log warns when sign-in is disabled.
- Keep `agents.auth_mode: required` (the built-in default and the setting in `config/agentscope.yaml`) for any real or shared deployment. `config/agentscope.dev.yaml` sets `development` for the synthetic demo and E2E tests; use it only locally. Development mode trusts self-declared identity headers and logs a warning. Never disable agent authentication by leaving headers open on a shared listener.
- Register each agent with the least-privileged role it needs, set optional `expires_at`, `request_quota`, and `session_budget`, and issue a separate credential per agent. Transfer credentials out of band, never commit them, and rotate or revoke from the Agents page if exposed. The Agents page shows a new credential once and keeps it only in page memory.
- Move previously pass-through upstream tokens from clients into server `headers` / `headers_from_env` configuration before enabling `required` mode; caller `Authorization` headers are no longer forwarded.
- Put a TLS-terminating reverse proxy in front of any non-loopback listener. Agent credentials are sent as bearer headers; plain HTTP exposes them on the network.
- Log in from a trusted workstation. Failed sign-ins are rate-limited per host (default 10 failures in 5 minutes) and recorded as `auth.login_failed` until the limit is reached.
- Use a long random token (the generated token has 256 bits of entropy) and sign out on shared workstations. Sessions last `auth.session_ttl` (default 12 hours).
- Audit exports (JSON and CSV) contain operator names, notes, and policy hashes in plain files. Store downloaded exports with the same care as the SQLite database.
- Restrict filesystem permissions on the SQLite database, exports, and `.env` files. Even with redaction, captured metadata can be sensitive.
- Store upstream credentials in host environment variables and reference them with `headers_from_env`. Never commit them to `config/agentscope.yaml` or `policy.yaml`.
- Keep `capture.retention_days` and `capture.max_rows` small. Set `capture.enabled=false` to record metadata without bodies if you do not need payloads.
- Review `server.allowed_origins` before adding remote UI origins. Same-origin access is always allowed.
- Reload policy after edits and run the validation lab. A failed reload keeps the previous policy active and returns an error.
- Use `observe` mode first when rolling out a new policy. It records would-be verdicts without blocking live calls.
- The default policy is a demonstration baseline. Review roles, tool rules, approval rules, and allowlists for your own tools before relying on them.
- Report security issues privately to the repository maintainers. Do not include real secrets or customer data in reports.

## 8. Known residual risks

- SQLite is the only shipped driver and runs in-process without encryption at rest. Protect the host and volume.
- Legacy stateful stdio upstreams may keep state across downstream clients. Use one AgentScope server per client when this matters.
- Deprecated MCP HTTP+SSE (`2024-11-05`) is not supported and should be upgraded or handled outside the proxy.
- Pattern-based untrusted-content detection is best-effort. Explicit trust marking by the agent or caller is stronger.
- Redaction is pattern- and name-based. Unknown secret formats can pass through if they are not in a sensitive field, header, or pattern. Add literals or patterns for your own formats.
- Operator sign-in uses one shared local token. The optional operator name is self-declared and gives attribution, not separate accounts. Use an authenticating reverse proxy with individual accounts for shared deployments.
- The audit log is stored in the same SQLite database and has no external append-only sink or hash chain. A host or database administrator can alter it. Ship records to an external collector if you need tamper evidence.
- Agent authentication relies on static bearer credentials over HTTP. There is no MCP OAuth discovery, dynamic client registration, token refresh, mutual TLS, or per-call signing. One active credential per agent means rotation has no overlap window. Limiters are in-memory and reset on restart, and run per process.
- In `required` mode, `/api/v1/events` authenticates the registered agent; ingested events are still unverified claims marked `origin: agent_reported` and never change policy, roles, or permissions. In explicit `development` mode self-declared identities remain accepted for synthetic use only.
- `X-AgentScope-Session`, `X-AgentScope-Content-Trust`, and trace headers remain self-declared even in `required` mode. They affect session grouping, trust marking, and tracing, not identity or role. An authenticated agent can still choose these values for its own calls.
- The permission matrix and snapshots come from the active policy and inventory metadata at snapshot time. They are a planning view, not a live enforcement log. Inventory changes detected by the inventory service record a snapshot (`inventory.changed`); direct database edits wait for restart or another trigger.
- The normal `config/agentscope.yaml` sets `agents.auth_mode: required` (also the Go built-in default). `config/agentscope.dev.yaml` sets explicit `development` mode for synthetic demos and E2E tests; treat it as a local sample, not a hardened default.
- Provenance and defensive analysis are observational and deterministic. Correlation compares structured field names within one agent/session/trace and is low confidence; it is not taint tracking, does not inspect payload values, and cannot prove data transfer or intent. Missing or non-structured evidence remains unknown. Do not treat a correlation as evidence of compromise or exfiltration without manual review.
- Provenance metadata (field names, tool names, destinations, resource URIs without query strings) and findings are stored in SQLite without encryption at rest. They contain no raw sensitive values, but their aggregate can reveal agent behaviour; protect the host and database like the rest of AgentScope.
- Provenance rows are pruned after `provenance.retention_days` (default 30; 0 disables age pruning); findings remain until triaged. Retention and backfill are best-effort background work and do not block traffic.
- Approval revalidation invalidates pending approvals on agent disable/role change/expiry and policy changes; a disconnected or cancelled approval wait is not replayed in the background.
- Backfilled audit rows without trusted identity columns are marked legacy and unverified (`actor_verified: false`, `actor_source: legacy_unverified`); they are weaker evidence than new records.
