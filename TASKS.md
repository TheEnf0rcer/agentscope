# AgentScope Tasks

Persistent work tracker. Updated after every phase.

## Phase 0 - Design and contracts

- [x] Architecture and module boundaries (`docs/ARCHITECTURE.md`)
- [x] Repository structure
- [x] Database schema (`docs/DATABASE.md`)
- [x] Core Go interfaces
- [x] REST, WebSocket, and MCP proxy contract (`docs/API.md`)
- [x] Phased roadmap, risks, and assumptions (`docs/ROADMAP.md`)

## Phase 1 - Foundation

- [x] Go module and pinned dependencies
- [x] Config loader, env overrides, validation
- [x] Domain types
- [x] SQLite store + migrations + repository interface
- [x] Redactor
- [x] Trace helpers (W3C traceparent, ids, OTLP export)
- [x] Policy compiler, evaluator, mode handling, authorization view
- [x] Unit tests for config, redaction, policy, tracing, store

## Phase 2 - Runtime and API

- [x] Event hub and WebSocket endpoint
- [x] Approval gate
- [x] Inventory service
- [x] Findings service
- [x] Execution engine (begin/finish invocation)
- [x] MCP JSON-RPC validation and header validation
- [x] Streamable HTTP upstream proxy (JSON + SSE, legacy GET/DELETE)
- [x] Stdio upstream proxy (process manager, id remap, SSE notifications)
- [x] HTTP tool gateway
- [x] REST handlers
- [x] Static UI serving, retention loop, health loop, main server with graceful shutdown
- [x] Runtime tests

## Phase 3 - Lab, mocks, and seed

- [x] Synthetic lab services (Email, Tickets, Documents, CRM, Infra, Memory)
- [x] Mock MCP server catalog and stdio command (official Go SDK)
- [x] Lab Streamable HTTP MCP endpoint
- [x] Lab regression runner: 10 deterministic tests
- [x] Seeder (inventory, traffic, traces, approvals, findings, lab)
- [x] Seeded demo scenarios through the proxy and gateway handlers (benign, denied, approval, untrusted content, memory)
- [x] Lab, seed, and mock MCP tests

## Phase 4 - Frontend

- [x] Next.js static export and Tailwind/shadcn UI kit
- [x] API client, types, live WebSocket hook
- [x] Dashboard page
- [x] Traffic page with inspector and export
- [x] Inventory page
- [x] Execution Graph page (React Flow, timeline, live, compare)
- [x] Policies page with simulator
- [x] Validation Lab page
- [x] Findings page with status updates and exports
- [x] Typecheck and production build

## Phase 5 - E2E, infrastructure, docs

- [x] Playwright E2E suite executed
- [x] Dockerfile and Docker Compose
- [x] Makefile and helper scripts
- [x] GitHub Actions CI
- [x] README, threat model, policy guide, API docs final pass
- [x] Final verification and TASKS.md completion
- [x] MIT License file (`LICENSE`)

## Post-implementation review pass

- [x] Fixed live MCP proxy and gateway responses being cut at `capture.max_body_bytes`; added one shared streaming capture relay and regression tests
- [x] Made `POST /api/v1/events` validate whole batches and store them in one transaction
- [x] Closed redaction gaps: form-encoded fields, agent event titles and summaries
- [x] Fixed stdio progress notifications reaching wrong waiters, cancelled SSE waiter cleanup, and WebSocket publishing of mutable structs
- [x] Removed dead Go and TypeScript code and stale exports; moved drifted store methods into the `Store` interface
- [x] Replaced the SQLite-only `LIMIT -1` query and corrected SQLite/PostgreSQL and module docs to match the code
- [x] Re-reviewed Dockerfile and Compose; `.dockerignore` excludes host build/test leftovers; Compose forwards capture, lab, timeout, and redaction variables from `.env`
- [x] Simulated the Docker web and Go stages from a `.dockerignore`-filtered context and ran the result with read-only app files and a writable data directory

## Operator sign-in and audit log

- [x] Local operator token (`AGENTSCOPE_OPERATOR_TOKEN` or `auth.token_file`, auto-generated with mode 0600) and signed HttpOnly session cookies
- [x] Auth gate on dashboard API, WebSocket, and embedded UI sign-in screen; health, auth endpoints, and agent-facing MCP/HTTP gateway routes stay open
- [x] Approval decisions record the signed-in operator as `decided_by` and write `approval.approved` / `approval.rejected` audit records
- [x] Policy reloads write `policy.reloaded` / `policy.reload_failed` audit records; sign-in and sign-out are recorded too
- [x] Audit log store table, `GET /api/v1/audit`, and dashboard Audit log page with action filters and live refresh
- [x] Tests: auth package, store audit log, config auth env/validation, API auth gate and audit records, Playwright sign-in and audit assertions
- [x] Docs and examples updated (README, API, SECURITY, DATABASE, .env.example, docker-compose.yml, smoke script)
- [x] Audit log export as JSON and CSV (`GET /api/v1/audit/export` and Audit log page buttons), with tests and docs

## Verification log

- `gofmt -l cmd internal`: clean.
- `go vet ./...`: passed.
- `go test ./... -count=1`: all packages passed (api, config, events, lab, mockmcp, policy, redact, seed, store, synth, tracing).
- `npm run typecheck` and `npm run build` in `web/`: passed; static export embedded in `internal/webui/dist`.
- `npx playwright test` in `web/`: 7 passed on Chromium against a fresh seeded server on `127.0.0.1:3100` (dashboard approval, traffic inspect + redacted export, inventory tabs/search, execution graph comparison, policy simulator + reload, validation lab 10/10, findings triage + HTML/JSON exports).
- `bash scripts/smoke.sh http://127.0.0.1:3000`: passed against the fresh preview server.
- Go `yaml.v3` parse of `docker-compose.yml`, `.github/workflows/ci.yml`, `config/agentscope.yaml`, and `config/policy.yaml`: passed; `bash -n scripts/*.sh`: passed; `make help`: passed.
- Review pass (2026-12-26): `gofmt -l cmd internal` clean; `go vet ./...` passed; `go test ./... -count=1` all packages passed, including new tests for large-response streaming, event batch validation/atomicity, form redaction, and stdio progress routing; race tests passed on the changed proxy, api, redact, and store packages.
- Review pass: `npm run typecheck` and `npm run build` in `web/` passed; `tsc --noEmit --noUnusedLocals --noUnusedParameters` passed; embedded UI rebuilt and both binaries rebuilt.
- Review pass: YAML parse of `docker-compose.yml`, `.github/workflows/ci.yml`, `config/agentscope.yaml`, and `config/policy.yaml`; `bash -n scripts/*.sh`; `make help`: passed.
- Review pass: Docker stages simulated outside Docker from a `.dockerignore`-filtered context (web `npm ci` + build, Go embed + `CGO_ENABLED=0` builds); the binary served health, static UI, seeded metrics, and a 10/10 lab run with read-only app files and a writable data directory.
- Review pass: Playwright E2E was not rerun after the review edits because Chromium system libraries were not present in the restarted runner; e2e selectors were not changed.
- GitHub Actions CI on GitHub: passed on `main` (Go, web, and Playwright).
- Operator sign-in and audit log: `gofmt -l cmd internal` clean; `go vet ./...` passed; `go test ./... -count=1` all packages passed (new auth, store audit, config auth, and API auth/audit tests); `npm run typecheck` and `npm run build` in `web/` passed; `npx playwright test` 8 passed on Chromium (new sign-in gate and audit log checks); `scripts/smoke.sh` passed against a fresh server with a generated operator token (anonymous dashboard returns 401).
- Audit export: `gofmt -l cmd internal` clean; `go vet ./...` passed; `go test ./... -count=1` all packages passed, including JSON/CSV export tests (default format, filters, CSV quoting, formula protection, empty export, paging past 500 rows, invalid parameters); `npm run typecheck` and `npm run build` passed; `npx playwright test` 9 passed, including the filtered Export JSON and Export CSV downloads; `scripts/smoke.sh` verified the CSV export headers; the preview server was rebuilt, restarted, and checked.
- Not executed: Docker image build and `docker compose up` (no Docker daemon in this workspace).

## Known limitations / follow-ups

- PostgreSQL driver is not included. Schema and queries avoid SQLite-only SQL except `?` placeholders and PRAGMAs; `Dialect.Rebind` is a helper and is not wired into the SQLite store.
- HTTP+SSE transport (2024-11-05) is not supported.
- Docker Compose could not be executed in this workspace (no Docker daemon). The Docker stages were simulated outside Docker and the runtime layout was tested with read-only app files.
- Legacy stateful stdio servers shared by several downstream sessions need care; current MCP is stateless.
- Operator sign-in uses one local token with no roles or multi-user accounts; agent-facing proxy and gateway routes stay open on the listener. Keep the default loopback bind or add an authenticating reverse proxy for shared deployments.
