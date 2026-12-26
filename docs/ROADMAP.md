# AgentScope Roadmap, Risks, and Assumptions

## Phased implementation roadmap

Each phase ends with `go test ./...` (plus `npm run typecheck` / `npm run build` for frontend phases), a `TASKS.md` update, and a short report. End-to-end and Docker checks happen in the last phase.

### Phase 0 - Design and contracts (this document set)

- Architecture, repository structure, database schema, core Go interfaces, REST/WebSocket/MCP contract, roadmap, risks, assumptions, `TASKS.md`.
- Acceptance: documents exist and agree with each other before application code starts.

### Phase 1 - Foundation

- Go module, pinned dependencies, configuration loader and validator.
- Domain types, SQLite store + migrations, repository interface and dialect helper.
- Redactor, tracing helpers (W3C ids, OTLP export), structured logging.
- Policy compiler/evaluator with mode handling and authorization description.
- Unit tests: config, redaction, policy, tracing, store.

### Phase 2 - Runtime and API

- Event hub (WebSocket), approval gate, inventory service, execution engine (`BeginInvocation`, `FinishInvocation`), findings service.
- MCP proxy: JSON-RPC validation, header validation, Streamable HTTP upstream (JSON + SSE), stdio upstream (process manager, id remap, SSE on notifications), legacy GET/DELETE forwarding.
- HTTP tool gateway.
- REST handlers and WebSocket endpoint, static UI serving hook, health and retention loops.
- Server wiring, seeding hook, graceful shutdown.
- Unit/integration tests: streaming preservation, policy block, approval approve/reject, redaction at rest, header mismatch, stdio id remapping, REST contract.

### Phase 3 - Lab, mocks, seed, demo agent

- Synthetic lab services (Email, Tickets, Documents, CRM, Infra, Memory) on loopback with fictional data.
- Mock MCP server (official Go SDK) both stdio (`cmd/mock-mcp`) and Streamable HTTP (lab `/mcp`).
- Lab catalog, ten deterministic regression tests, findings upserts, pass-rate persistence.
- Seeder: inventory, agents, sessions, traffic, decisions, traces, approvals, findings, lab run.
- Seeded demo scenarios through the proxy and gateway handlers (benign, denied, approval, untrusted content, memory); seeded events label their source as `mock-agent`.
- Tests: lab HTTP services and runner, synthetic store, mock MCP server, seeding idempotence.

### Phase 4 - Frontend

- Next.js static export, Tailwind v4, shadcn-style UI kit, API client, live WebSocket hook.
- Pages: Dashboard, Traffic with inspector and export, Inventory with detail sheet, Execution Graph with React Flow, timeline, live updates and comparison, Policies with simulator, Validation Lab with run button, Findings with status updates and exports.
- Checks: `npm run typecheck`, `npm run build`, embedded UI served by Go.

### Phase 5 - End-to-end, infrastructure, documentation

- Playwright E2E suite against a built Go server with a fresh seeded database.
- Dockerfile, Docker Compose, Makefile, `.env.example`, GitHub Actions CI.
- README, threat model, policy guide, API docs final pass, TASKS.md completion.
- Final checks: `go test ./...`, `go vet ./...`, frontend build, E2E, optional preview smoke test.
- Docker Compose cannot be executed in this workspace (no Docker daemon); its files are syntax-reviewed and the same build/start steps are exercised outside Docker. This limitation is reported honestly.

## Technical risks and mitigations

| Risk | Impact | Mitigation |
| --- | --- | --- |
| MCP revision drift (2026-07-28 removed sessions/GET) | Proxy breaks newer or older clients | Forward unknown headers/messages; validate modern headers; pass through legacy `Mcp-Session-Id`; test both legacy initialize flow and modern header validation; document unsupported HTTP+SSE 2024-11-05. |
| Stdio upstream shared across downstream sessions | Legacy stateful servers may mix session state | Upstream is explicitly configured per server id; id remapping prevents JSON-RPC id collisions; per-request execution and cancellation; documented limitation for legacy stateful stdio servers with multiple simultaneous clients. |
| SSE buffering or truncation | Broken streaming semantics | Stream and flush raw bytes, parse only a bounded copy after/while streaming; integration test gates final SSE event behind a channel to prove early chunks arrive first. |
| Secret leakage into SQLite, logs, findings, or exports | Credential exposure | Redact before storage; export reads only sanitized fields; headers/arguments never logged; child stderr discarded; tests assert raw sentinels are absent from DB, API, and export. |
| Policy bypass through header/body mismatch | Wrong tool allowed | Validate modern mirrored headers against body; Mcp-Name base64 decoding; upstream receives original body; tests cover mismatch. |
| Malicious or broken upstream output | Crashes, memory growth, log injection | Body/line/capture limits; malformed lines skipped; JSON parsing errors handled; no raw body logging. |
| SSRF through HTTP tool gateway | Access to arbitrary internal hosts | Only fixed configured URLs; no URL argument; redirects to other hosts refused; loopback lab; destination policy check. |
| Approval races / hangs | Stuck requests or double execution | Per-approval mutex/channel; atomic status transition in store; expiry timer; context cancellation; 409 on duplicate decisions. |
| Redaction false negatives | Unknown secret formats leak | Regex + key names + literals + configurable fields; capture can be disabled; documented residual risk. |
| Tool poisoning via descriptions/schemas | Misleading UI or policy | Treat descriptions as untrusted display text; never derive authorization/risk/read-only from tool names or annotations; owner configuration is explicit. |
| SQLite write contention | Slow API under heavy load | WAL, busy timeout, small local workload; single-writer design accepted for local workbench. |
| Dashboard exposed beyond localhost | Unauthorized access to captured data | Loopback default; Origin checks; docs require reverse-proxy auth/TLS when exposed; no public bind in Docker (publishes 127.0.0.1). |
| Lab mistaken for a real target scanner | Ethical/legal confusion | Lab is in-memory synthetic only; no outbound calls; docs and UI label it clearly. |
| Frontend/backend contract drift | Broken pages | Single typed contract in `docs/API.md`; API integration tests; Playwright E2E. |

## Assumptions and explicit decisions

1. **Single-operator, single-node workbench.** No user accounts, RBAC for the dashboard, or multi-tenant isolation. The dashboard operator is trusted; localhost is the security boundary. Any wider exposure needs a reverse proxy with authentication.
2. **Roles come from the agent-facing request** (`X-AgentScope-Role`, default `policy.default_role`). The proxy does not authenticate agents; it enforces declared roles for authorized local testing. This is a local policy control, not an identity system.
3. **Rate limits and budgets are database-backed counts of executed calls.** Under concurrent calls, two requests can pass the limit at the boundary; acceptable for local use and documented.
4. **Approval waits are synchronous** (bounded by `approval.timeout_seconds`, default 60). A disconnected client cancels its wait; no background replay.
5. **Untrusted content detection is deterministic**, using the trust header/`_meta` flag and configured text patterns. It is not a semantic taint tracker over model context. The lab fixtures exercise this contract.
6. **HTTP API tools are preconfigured** with method, URL template, schema, destination, and risk. AgentScope never fetches an arbitrary URL supplied by an agent.
7. **Only observable events are stored.** The seeded demo scenarios and any instrumented agent report model invocations as observable events with metadata (model name, token counts if desired); no chain-of-thought or hidden reasoning is requested, captured, or displayed.
8. **SQLite is the shipped storage driver.** The repository interface and SQL avoid SQLite-only syntax except `?` placeholders and PRAGMAs; PostgreSQL is an extension point, not a claimed feature.
9. **Dependencies:** Go 1.27.5 toolchain, `go-sdk v1.9.1`, `modernc.org/sqlite v1.64.0`, `coder/websocket v1.8.17`, `yaml.v3 v3.0.1`, `jsonschema/v6 v6.0.3`; Next 16.5.3, React 19.3.1, TypeScript 5.9.3, Tailwind 4.3.5, `@xyflow/react` 12.12.1, `@tanstack/react-table` 8.21.3 (v8 API), Recharts 3.11.3, lucide-react 1.96.0, Radix primitives, Playwright 1.66.1.
10. **OpenTelemetry compatibility** is provided via W3C `traceparent` propagation and an OTLP/JSON trace export endpoint rather than embedding a collector exporter; this keeps the binary small and avoids a hard collector dependency.
11. **Ports:** server `127.0.0.1:8080`, lab `127.0.0.1:9090` by default. Any wider bind is an explicit override such as `AGENTSCOPE_ADDR=0.0.0.0:8080`.
12. **Docker execution was not verified in the build environment for this release.** No Docker daemon was available, so the Dockerfile and Compose file are provided but `docker build` and `docker compose up` must be validated on a machine with Docker.

## Out of scope for this release

- Automated exploit generation, credential harvesting, privilege-escalation payloads, external target discovery, and real data exfiltration.
- Active vulnerability scanning of external hosts or port scanning.
- Capturing private model reasoning or prompt/response content from model providers.
- Multi-user authentication, hosted SaaS billing, distributed tracing storage backends, and multi-node rate limiting.
- Deprecated HTTP+SSE transport (2024-11-05).
