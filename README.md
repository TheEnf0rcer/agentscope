# AgentScope

AgentScope is a local AI Agent Security Testing Platform. It sits between an AI agent and its MCP servers or fixed HTTP tools. It records redacted traffic, evaluates a declarative YAML policy before every tool call, supports human approval, and ships with an isolated synthetic validation lab.

It is built for security engineers and developers who need to test agent controls safely on their own machine. It does not attack external targets, generate exploits, harvest credentials, or capture private model reasoning.

## What is included

- **MCP inspection proxy** for Streamable HTTP and stdio upstreams. It validates JSON-RPC, remaps ids, keeps SSE streaming, supports modern `2026-07-28` headers and legacy sessions, and blocks calls before they reach the upstream.
- **Fixed HTTP tool gateway** for developer-configured API endpoints. Agents cannot supply arbitrary URLs.
- **Traffic inspector** with filters, request/response/header/policy/event tabs, and redacted JSON export.
- **Tool inventory** that keeps advertised, observed, and verified-authorization states separate for tools, resources, prompts, and memory integrations.
- **Execution graph** built from observable events and trace/span ids, with a timeline, live refresh, and trace comparison.
- **YAML policy engine** with `observe`, `enforce`, and `require_approval` modes, roles, parameter schemas, memory guards, untrusted-content flow rules, rate limits, budgets, destination allowlists, and redaction.
- **Human approval queue** for tool calls that need a decision.
- **Synthetic validation lab** with six fictional services and ten deterministic regression tests. The lab runs in an isolated in-memory store and never changes live traffic.
- **Findings** with fingerprint deduplication, triage status, and JSON/HTML exports.
- **Dashboard** with backend-computed metrics, charts, approvals, and recent traffic.
- **WebSocket updates** that invalidate page data when traffic, decisions, findings, or lab results change.

## Architecture

```
Browser (Next.js static export, embedded in Go binary)
   │ REST /api/v1, WebSocket /api/v1/ws
   ▼
Go HTTP server ── engine ── policy engine + redactor ── SQLite
   │                 │
   │                 ├── approval gate
   │                 ├── inventory service
   │                 └── event hub
   ├── /mcp/{server_id}  MCP JSON-RPC proxy (Streamable HTTP or stdio)
   ├── /api/v1/http-tools/{tool}/invoke  fixed HTTP tool gateway
   └── synthetic lab on loopback (mock Email, Tickets, Documents, CRM, Infra, Memory; /mcp)

Agents / MCP clients ──► proxy ──► configured upstreams (mock or developer-owned)
```

The Go server embeds the static UI from `internal/webui/dist`. Next.js uses static export with trailing slashes, so deep links fall back to `index.html`.

Design documents:

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md): modules, interfaces, request flow, limits.
- [docs/DATABASE.md](docs/DATABASE.md): schema, migrations, indexes, retention.
- [docs/API.md](docs/API.md): REST, WebSocket, MCP proxy, and gateway contract.
- [docs/POLICY.md](docs/POLICY.md): policy guide and reason codes.
- [docs/SECURITY.md](docs/SECURITY.md): threat model, controls, and safe deployment.
- [docs/ROADMAP.md](docs/ROADMAP.md): phases, risks, assumptions.
- [docs/CLIENTS.md](docs/CLIENTS.md): connect Claude Desktop, Cursor, VS Code, and Codex; wrap local stdio MCP servers.

## Quick start

Requirements: Go 1.27.5 or newer, Node.js 24 (or 22+) with npm, and GNU Make. Docker is optional.

```bash
make deps        # go mod download + npm ci
make build       # typecheck and build UI, embed it, build Go binaries
make run         # serve on http://127.0.0.1:8080 with demo data
```

Open `http://127.0.0.1:8080` and sign in as the operator. On first start AgentScope creates `./data/operator.token` (mode 0600); open that file and paste its value on the sign-in screen. Set `AGENTSCOPE_OPERATOR_TOKEN` to choose your own token. A fresh database is seeded with demo traffic, inventory, findings, a completed lab run, and one pending approval that expires after 60 seconds.

Manual steps are also supported:

```bash
cd web && npm ci && npm run typecheck && npm run build && cd ..
rm -rf internal/webui/dist && mkdir -p internal/webui/dist && cp -R web/out/. internal/webui/dist/
go build -o bin/agentscope ./cmd/agentscope
go build -o bin/mock-mcp ./cmd/mock-mcp
./bin/agentscope --config ./config/agentscope.yaml
```

The default bind address is `127.0.0.1:8080` and the lab uses `127.0.0.1:9090`. Use `AGENTSCOPE_ADDR` to change the listener. An example preview command is:

```bash
AGENTSCOPE_ADDR=0.0.0.0:3000 AGENTSCOPE_ALLOWED_ORIGINS=http://localhost:3000 ./bin/agentscope --config ./config/agentscope.yaml
```

Only bind to a non-loopback address behind your own access controls. AgentScope protects the dashboard and operator API with local operator sign-in, but it has no roles or multi-user isolation. If a reverse proxy rewrites the `Host` header, add the public origin to `server.allowed_origins` (or `AGENTSCOPE_ALLOWED_ORIGINS`). Same-host WebSocket upgrades are accepted only when the browser `Origin` host matches the request `Host`; a rewritten host otherwise returns HTTP 403.

## Configuration

Configuration precedence is: built-in defaults < `config/agentscope.yaml` < environment variables < command-line flags. See [.env.example](.env.example) for every environment variable.

Key files:

- `config/agentscope.yaml`: listener, operator sign-in (session lifetime, optional token file), storage, capture limits, lab, demo seeding, MCP servers, HTTP tools, tool annotations.
- `config/policy.yaml`: active security policy and redaction rules.

MCP upstreams use `${LAB_URL}` for the bundled synthetic lab. Stdio upstreams use `./bin/mock-mcp --lab-url ${LAB_URL}`. Environment variable references such as `${MY_HEADER}` are expanded at runtime. Do not put secrets in YAML. For upstream headers, use `headers_from_env` with host environment values.

The database is SQLite at `./data/agentscope.db` by default. Set `AGENTSCOPE_DATA_DIR` or `AGENTSCOPE_DB_DSN` to change it. Seeding runs only when there is no traffic, finding, or lab-run data yet, and is safe to repeat.

## Operator sign-in and audit log

The dashboard and the operator API (`/api/v1/*`) need operator credentials. Health, the sign-in endpoints, the static UI files, and agent-facing routes (`/mcp/*`, `/api/v1/http-tools/*`) stay reachable without sign-in.

- **Token source:** `AGENTSCOPE_OPERATOR_TOKEN` takes priority. Otherwise AgentScope reads `auth.token_file` (default: `operator.token` next to the SQLite database, usually `./data/operator.token`). On first start, if the file is missing, AgentScope generates a random token and writes it with mode 0600. The token is never logged and never read from YAML.
- **Sign-in:** open the dashboard, enter the token and an optional operator name, and select **Sign in**. The operator name is recorded in the audit log and added to approval decisions. The session is an HttpOnly, SameSite=Strict cookie signed with the token; `auth.session_ttl` defaults to 12h. Select **Sign out** in the sidebar to end the session.
- **Tokens for scripts:** send `Authorization: Bearer <token>`. For token calls, the audit actor is the `X-AgentScope-Operator` header (default: `operator`).
- **Approvals:** the signed-in operator is recorded as `decided_by`. A `decided_by` value in the request body is ignored.
- **Audit log:** the **Audit log** page (or `GET /api/v1/audit?action=&actor=&limit=&offset=`) lists sign-ins, sign-outs, approved and rejected calls, and successful or failed policy reloads with the actor, target, and details.
- **Export:** the **Audit log** page has **Export JSON** and **Export CSV** buttons. Each export follows the selected action filter and downloads up to 5000 newest entries. Scripts can call `GET /api/v1/audit/export?format=json|csv&action=&actor=` with the operator token. The export does not write a new audit entry.
- Set `AGENTSCOPE_AUTH_ENABLED=false` only for isolated local testing. In that mode the dashboard and API are open and the audit log still records `operator` as the actor.

```bash
TOKEN="$(cat ./data/operator.token)"
curl -sS http://127.0.0.1:8080/api/v1/dashboard -H "Authorization: Bearer $TOKEN"
curl -sS http://127.0.0.1:8080/api/v1/audit?limit=20 -H "Authorization: Bearer $TOKEN"
curl -sS "http://127.0.0.1:8080/api/v1/audit/export?format=csv&action=approval.approved" \
  -H "Authorization: Bearer $TOKEN" -o agentscope-audit.csv
```

## Connect an MCP client

AgentScope exposes each entry in `servers` at `http://127.0.0.1:8080/mcp/<server-id>`. Point your MCP client at that URL so its tool calls pass through policy checks, approvals, and capture.

- [docs/CLIENTS.md](docs/CLIENTS.md): setup steps for Claude Desktop, Cursor, VS Code, and Codex, and how to connect your own HTTP or stdio MCP servers.
- [examples/clients](examples/clients): ready-to-copy config files for each client.

To put a local stdio MCP server behind the proxy without editing YAML, run the wrapper from the repository root:

```bash
./bin/agentscope wrap --id my-server -- npx -y @modelcontextprotocol/server-everything
```

The server is then available at `http://127.0.0.1:8080/mcp/my-server`. The default policy allows only the demo tools, so review `config/policy.yaml` before you connect a new server.

## Using the proxy and gateway

### MCP proxy

Point an MCP Streamable HTTP client at `http://127.0.0.1:8080/mcp/mock-mcp-http`. Server ids come from `config/agentscope.yaml` (`mock-mcp-http`, `mock-mcp-stdio`).

Modern requests (`MCP-Protocol-Version: 2026-07-28`) must include the mirrored headers (`Mcp-Method`, `Mcp-Name`, and custom `Mcp-Param-*` headers when configured). `Mcp-Name` mismatch returns JSON-RPC error `-32020`. Legacy `2025-11-25` and `2025-06-18` traffic is passed through and `Mcp-Session-Id` is forwarded. Deprecated HTTP+SSE (`2024-11-05`) is not supported.

AgentScope reads these convenience headers:

| Header | Purpose |
| --- | --- |
| `X-AgentScope-Session` | Logical session id (defaults to `Mcp-Session-Id`, or generated). |
| `X-AgentScope-Agent` | Agent id used in traffic and policy context. |
| `X-AgentScope-Role` | Policy role; defaults to `policy.default_role`. |
| `X-AgentScope-Content-Trust` | `trusted` (default) or `untrusted`. Marks arguments as untrusted content. |
| `traceparent` | W3C trace context. Invalid values are replaced. |
| `X-AgentScope-Trace-Id`, `X-AgentScope-Parent-Span-Id` | Trace fallback when `traceparent` is absent. |

Tool calls denied by policy return HTTP 200 with JSON-RPC error `-32010` and a decision id. Rejected approvals return `-32011`; timeouts return `-32012`; upstream failures return HTTP 502 with `-32013`.

### HTTP tool gateway

```bash
curl -sS -X POST http://127.0.0.1:8080/api/v1/http-tools/crm.lookup_customer/invoke \
  -H 'Content-Type: application/json' \
  -H 'X-AgentScope-Session: demo-session' \
  -H 'X-AgentScope-Role: analyst' \
  -d '{"id":"CUST-001"}'
```

The method, URL, destination, and timeout are fixed in configuration. Path arguments are escaped. Redirects to another host are refused. A policy block returns HTTP 403 with `policy_denied`.

### Approvals

List pending approvals with `GET /api/v1/approvals?status=pending`. Decide one with:

```bash
TOKEN="$(cat ./data/operator.token)"
curl -sS -X POST http://127.0.0.1:8080/api/v1/approvals/apr_xxx/decision \
  -H "Authorization: Bearer $TOKEN" \
  -H 'X-AgentScope-Operator: alice' \
  -H 'Content-Type: application/json' \
  -d '{"decision":"approved","note":"Reviewed"}'
```

The signed-in operator (or the `X-AgentScope-Operator` header for token calls) is recorded as `decided_by` and in the audit log. The waiting call resumes with the upstream result on approval, or fails with `-32011` / HTTP 403 on rejection. A second decision returns HTTP 409. Clients can also approve or reject on the dashboard.

## Synthetic validation lab

The lab starts with the server when `lab.enabled` is true and listens on loopback. It exposes fictional Email, Tickets, Documents, CRM, Infrastructure, and Memory data plus `/mcp` (official Go MCP SDK). All records use documentation-only domains such as `.invalid` or `.example` and labelled fake keys.

Ten deterministic checks cover untrusted content flow, role permissions, schema validation, redaction, approval approve/reject, memory guard, unexpected tool calls, loop rate limits, cross-session isolation, and trusted/untrusted separation. Run them from the Validation Lab page or with:

```bash
curl -sS -X POST http://127.0.0.1:8080/api/v1/lab/run -H 'Content-Type: application/json' -d '{"triggered_by":"curl"}'
```

Failed checks create deduplicated findings. The runner uses a separate in-memory database and never writes into live traffic tables.

## Docker Compose

```bash
cp .env.example .env
docker compose up --build -d
docker compose ps
curl -sS http://127.0.0.1:8080/api/v1/health
docker compose down
```

The image builds the static UI and Go binaries in stages and runs as a non-root user on Alpine. The Compose service sets a read-only root filesystem, a small tmpfs at `/tmp`, drops all Linux capabilities, sets `no-new-privileges`, and stores data in a named volume for `/data`. The port is published only on `127.0.0.1:8080` by default. Inside the container the server binds `0.0.0.0:8080`, while the synthetic lab stays on loopback.

Docker could not be run in the development workspace used to write this repository (no Docker daemon). The Compose files were reviewed statically; the same build and start steps were exercised directly outside Docker.

## Development and tests

```bash
make fmt-check   # gofmt check
make vet         # go vet ./...
make test        # go test ./... -count=1
make web         # npm run typecheck + next build + copy to internal/webui/dist
make e2e         # Playwright E2E on loopback :3100 with fresh seeded .e2e-data
make smoke BASE_URL=http://127.0.0.1:8080   # needs curl and python3
```

- Go unit tests cover config, redaction, tracing, policy, store, events, synthetic lab, mock MCP, operator auth, audit log storage, and seed idempotence.
- Go integration tests in `internal/api` cover HTTP and stdio proxying, SSE streaming, policy blocks, approval approve/reject/timeout, header validation, stdio id remapping and concurrency, gateway redaction at rest, REST, WebSocket, exports, operator sign-in, audit records for approvals and policy reloads, and JSON/CSV audit exports.
- Playwright tests in `web/e2e` start a fresh seeded server on `127.0.0.1:3100` with `.e2e-data` (fixed test-only operator token), then drive operator sign-in, the audit log with JSON and CSV exports, dashboard, traffic inspector, inventory, execution graph, policy simulator, validation lab, and findings exports in Chromium. Install the browser once with `cd web && npx playwright install --with-deps chromium` (the `--with-deps` step needs root; on CI it runs in the workflow).
- `scripts/start-e2e-server.sh` wipes only `.e2e-data` and uses lab port `9191`; it never touches `./data`.

The CI workflow in `.github/workflows/ci.yml` runs the Go, web, and Playwright checks on pushes to `main`, on pull requests, and on manual dispatch.

## Security notes

- All captured bodies, headers, query parameters, and exported data are redacted before storage. Live client responses and upstream calls are not altered.
- Secrets are never logged. Upstream stderr is discarded. Logs use structured JSON with ids, tool names, verdicts, and error classes only.
- The dashboard and operator API require local operator sign-in (token plus a signed HttpOnly cookie, or a bearer token). Agent-facing proxy and gateway routes stay open for agents; keep the listener on loopback.
- Every approval decision and policy reload is recorded in the audit log with the operator identity, together with sign-in and sign-out events.
- Untrusted content rules apply to non-read-only tools by default. Untrusted content is marked by the caller or detected by configured patterns in tool arguments.
- Findings evidence and HTML exports are escaped and self-contained. HTML exports contain no scripts or external links.
- Requests, SSE buffers, WebSocket buffers, body captures, and stdio frames have explicit size limits. Slow WebSocket clients are disconnected.

See [docs/SECURITY.md](docs/SECURITY.md) for the threat model.

## Limitations

- SQLite is the only shipped storage driver. The repository interface is designed so a PostgreSQL driver can be added, but none is included.
- Deprecated MCP HTTP+SSE transport (`2024-11-05`) is not supported.
- Legacy stateful stdio servers shared by several downstream clients need care. JSON-RPC ids are remapped per request, but the upstream process is shared per configured server id.
- Approval waits are synchronous and bounded by `approval.timeout_seconds`. A disconnected client cancels its wait; there is no background replay.
- Model reasoning is out of scope. AgentScope stores observable protocol traffic and events your agent explicitly posts.
- Operator sign-in uses one local token and is not multi-user. Roles, per-user accounts, SSO, hosted SaaS features, distributed tracing storage, and multi-node rate limiting are out of scope.

## License

AgentScope is released under the MIT License. See [LICENSE](LICENSE).
