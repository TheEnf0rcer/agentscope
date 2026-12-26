# AgentScope Threat Model and Security Guide

## 1. Purpose and scope

AgentScope is a local security testing workbench for AI agent tool use. It observes and controls traffic between an agent and MCP servers or fixed HTTP tools that the developer configured. It also provides an isolated synthetic lab so policy controls can be tested without real targets or real data.

The system is a single-user, loopback-first tool. It has no login, roles for operators, or multi-tenant isolation. Do not expose it directly to untrusted networks.

## 2. Assets

| Asset | Why it matters |
| --- | --- |
| Captured request and response payloads, headers, and query strings | May contain credentials or personal data even though redaction is applied. |
| Upstream credentials in environment variables (`headers_from_env`) | Grant access to developer-owned MCP or HTTP services. |
| Policy file and active policy snapshot | Decide which tools may run and which need approval. |
| SQLite database and exports | Copies of stored traffic, findings, and lab results. |
| Synthetic lab fixtures | Fake data with `.invalid` / `.example` domains and labelled fake keys. Not real secrets. |
| Agent actions (tool calls through proxy or gateway) | A malicious or confused agent may try to misuse tools or cross session boundaries. |

## 3. Trust boundaries

1. **Agent / MCP client → AgentScope proxy and gateway.** Untrusted input: JSON-RPC bodies, headers, arguments, session and role claims. Every tool call is parsed, size-limited, and evaluated by policy before any upstream request.
2. **AgentScope → configured upstreams.** Only developer-configured servers, fixed URLs, and fixed methods are contacted. Upstream responses are treated as untrusted data and redacted before storage.
3. **Browser → AgentScope API.** The static UI is same-origin. CORS and WebSocket origins are checked against the request host and `server.allowed_origins`. There is no operator authentication, so network access must be restricted separately.
4. **AgentScope → SQLite and export files.** Data at rest is redacted and bounded. Exports read only stored, sanitized fields.
5. **Synthetic lab → live system.** The lab is a separate in-memory service bound to loopback. The lab runner uses a separate in-memory store. It never reaches external networks or writes live traffic.

## 4. Threats and controls

| Threat | Control |
| --- | --- |
| Secret leakage into SQLite, logs, findings, or exports | Redaction runs before persistence, export, and logging. Headers and named fields are replaced with `[REDACTED]`; regex patterns catch bearer tokens, API keys, query secrets, and common token formats; `AGENTSCOPE_REDACT_VALUES` adds literal values. Logs omit payloads, headers, and arguments. Upstream stderr is discarded. Tests assert raw sentinels are absent from stored traffic and exports. |
| Credential exposure in HTML reports | Reports are escaped, self-contained HTML with no scripts or external resources and include only sanitized finding fields. |
| Policy bypass by spoofing tool names or mirrored headers | For `2026-07-28` requests, `MCP-Protocol-Version`, `Mcp-Method`, `Mcp-Name`, and configured `Mcp-Param-*` headers are checked against the JSON-RPC body. Mismatch or missing headers return `-32020` before policy evaluation or forwarding. The upstream receives the original body. |
| Path or request forgery in the HTTP gateway | URL, method, and destination are fixed in configuration. Path placeholders are escaped. Redirects to another host are refused. Agents cannot pass arbitrary URLs. |
| Unauthorized tool use by an agent | Default deny for tools outside `tools.allow`. Role allow/deny lists, destination allowlists, global read-only mode, parameter schema validation, memory guards, and session binding apply before execution. |
| Prompt injection leading to data flow to an outbound tool | Callers can mark content untrusted (`X-AgentScope-Content-Trust: untrusted` or `_meta["agentscope/untrusted"]`), and configured patterns in arguments also mark content untrusted. Untrusted non-read-only calls are denied (`untrusted_content_flow`) or require approval when configured. |
| Cross-session memory access or tampering | `session_binding` requires a named argument to equal the calling session id. `memory_guard` protects keys with configured prefixes. Sessions are isolated in the synthetic memory service. |
| Runaway agent loops | Per-tool and default rate limits, per-session tool budgets, distinct-tool budgets, and session duration limits return deterministic deny reasons. |
| Slow or malicious streaming clients | Request bodies, captures, SSE buffers, WebSocket buffers, and stdio frames have explicit limits. Slow WebSocket subscribers are disconnected instead of blocking publishers. Upstream calls are bounded by configured timeouts. |
| Malformed JSON-RPC or embedded newlines in stdio messages | JSON-RPC is validated strictly. Batches, invalid ids, client-sent responses, embedded newlines, and oversized bodies are rejected with JSON-RPC errors. |
| Unauthorized browser origin | CORS preflight and WebSocket upgrades accept only the request host or configured origins. Other origins receive HTTP 403. |
| Filesystem or privilege misuse in a container | The image runs as a non-root user. The Compose service sets a read-only root filesystem, a tmpfs `/tmp`, all capabilities dropped, and `no-new-privileges`. Only `/data` is a writable volume. |
| Denial of service through unbounded data | Capture retention days and max rows prune old traffic. Lab runs are bounded. Approval waits are bounded by `approval.timeout_seconds`. |

## 5. Redaction model

Redaction applies to **stored and exported** data:

- Sensitive headers (`authorization`, `cookie`, `set-cookie`, `x-api-key`, and others in `policy.redaction.headers`) are replaced with `[REDACTED]`.
- Sensitive JSON fields, including nested and form-encoded fields (`password`, `secret`, `token`, `api_key`, and others in `policy.redaction.fields`), are replaced with `[REDACTED]`.
- Regex patterns (`policy.redaction.patterns`) redact tokens inside strings, such as `Authorization: Bearer ...`, OpenAI-style `sk-...` keys, GitHub tokens, AWS access key ids, Slack tokens, and `token=...` query values.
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
- There is no operator authentication or audit trail of who approved a call beyond the `decided_by` string. Add an authenticating proxy for shared deployments.
