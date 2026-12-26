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
- [x] Auth gate on dashboard API, WebSocket, and embedded UI sign-in screen; health, auth endpoints, and agent-facing MCP/HTTP gateway routes do not use operator sign-in (they use independent agent credentials in `required` mode, added later)
- [x] Approval decisions record the signed-in operator as `decided_by` and write `approval.approved` / `approval.rejected` audit records
- [x] Policy reloads write `policy.reloaded` / `policy.reload_failed` audit records; sign-in and sign-out are recorded too
- [x] Audit log store table, `GET /api/v1/audit`, and dashboard Audit log page with action filters and live refresh
- [x] Tests: auth package, store audit log, config auth env/validation, API auth gate and audit records, Playwright sign-in and audit assertions
- [x] Docs and examples updated (README, API, SECURITY, DATABASE, .env.example, docker-compose.yml, smoke script)
- [x] Audit log export as JSON and CSV (`GET /api/v1/audit/export` and Audit log page buttons), with tests and docs

## Trusted Agent Identity and Permission Intelligence

- [x] Phase 1: identity and authorization architecture review documented in `docs/IDENTITY.md` (current model, proposed model, trust boundaries, migration plan, MCP compatibility and limits)
- [x] Phase 2: persistent agent registry columns and migration; domain models and repository methods; operator API to create, list, update, enable, disable, and inspect agents with activity history
- [x] Phase 3: independent agent credentials (`asa_` + 32 random bytes, SHA-256 verifier, safe prefix, one-time display), issue/rotate/revoke, optional expiry, request quota (60s window), session budget; `agents.auth_mode` with built-in `required` default and explicit `development` mode that logs a warning; trusted role from the registry; incoming `Authorization` stripped before upstream forwarding
- [x] Phase 4: permission matrix computed from the active policy snapshot, registered agents, and inventory without calling upstream tools; states allowed/denied/approval required/conditional/unknown; each cell carries decision, rule, explanation, role, conditions, policy version, and mode
- [x] Phase 5: Agents sidebar group; Agent overview (search, status/role filters, registration sheet); Agent detail page (auth status, credential lifecycle with one-time display and revoke confirmation, role/limits/tags edit, enable/disable, activity, findings, traffic links); Permission matrix page (sticky headers, tooltips, drift history); agent-specific findings and traffic filters with banners and export parameter; credentials kept only in memory, never browser storage
- [x] Phase 6: versioned `permission_snapshots` (matrix, policy version, previous version, trigger, timestamp, trusted operator id/name, optional agent id, changes); snapshots on startup, policy reload, and agent create/update/enable/disable; drift classification for newly allowed, newly denied, new approval, approval removed, conditional changed, and unknown/unresolved
- [x] Phase 7: audit actions for agent registration, update, role change, enable, disable, credential created/rotated/revoked, bounded authentication failures, and permission snapshot creation; `actor_id` and `actor_name` columns with legacy `actor` kept as display name; bounded login rate limit on `POST /api/v1/auth/login`; no raw credentials or cookies stored
- [x] Phase 8: Go unit/integration/race tests for registry, permission explanations, matrices and drift, agent authentication and limits, credential redaction, audit events, login limiting, concurrent registry operations; Playwright tests for agent lifecycle, one-time credential display, matrix, drift, and filters; full existing suite and smoke tests pass
- [x] Phase 9: README, TASKS, ARCHITECTURE, SECURITY, API, DATABASE, CLIENTS, POLICY, IDENTITY, example config, `.env.example`, smoke script, and `CHANGELOG.md`

## Data Flow Intelligence and Provenance Tracking

- [x] Phase 0: inspected working tree; confirmed previous milestone present; verified normal vs development configs (`config/agentscope.yaml` required, `config/agentscope.dev.yaml` explicit development); authenticated `/api/v1/events` in required mode; added `origin` (`proxy_observed` / `agent_reported`) to events and UI badges; kept caller trust labels unverified; marked backfilled audit identities legacy/unverified; triggered permission snapshots on relevant inventory changes; revalidated pending approvals on agent/policy authorization changes; added regression tests (`phase0_test.go`, identity tests)
- [x] Phase 1: created `docs/PROVENANCE.md` covering observable evidence, sources/destinations, classification, trust and confidence models, correlation limits, privacy, retention, execution graph integration, and the five evidence levels; never claims private model reasoning or treats proximity as confirmed transfer
- [x] Phase 2: `internal/classification` engine with sensitivity/trust classes, operator rules, schema annotations, metadata/server/destination/field/redaction evidence, rule id/version/source/timestamp, conflict handling, caller-label isolation, and redaction integration
- [x] Phase 3: SQLite migrations for `provenance_nodes`, `provenance_relationships`, `classification_records`, `provenance_evidence`, `provenance_analyses`, and `findings.trace_id`; stable ids, sanitised metadata, indexes, pagination, retention, no payload duplication
- [x] Phase 4: engine event hook to bounded coalescing provenance queue; trace sync for MCP/HTTP requests, responses, resources, memory, policy, approvals and agent reports; agent/session isolation; idempotent retries; incomplete reasons; startup backfill
- [x] Phase 5: defensive analysis and findings for sensitive outbound, untrusted protected, unknown classification, missing destination, restricted/unapproved destination, unverified assertion, missing approval evidence, and incomplete trace; action states proposed/blocked/pending/approved/completed; evidence, expected/observed behaviour and remediation
- [x] Phase 6: Data Flow explorer with 9 node types, distinct evidence line styles, legend, zoom/pan/fit/minimap, expand/collapse, search, agent/session/trace/classification/trust/confidence/time filters, findings highlight/filter, risk colours/icons/labels
- [x] Phase 7: evidence inspector with Overview, Classification, Trust, Relationships, Policy decisions, Related findings, Traffic and Timeline tabs; links to execution graph, traffic, agent detail, permission matrix, findings and audit; human-readable relationship explanations
- [x] Phase 8: backend-derived dashboard provenance metrics with `null` coverage shown as Unknown; blocked/pending/approved/completed sensitive operations separated
- [x] Phase 9: lab extended to 38 deterministic cases (28 provenance/classification scenarios); catalog/test expectations updated
- [x] Phase 10: Go benchmarks (classification, trace processing, enqueue, concurrent ingestion, graph query, database growth), measured browser rendering of a 300-node/600-edge synthetic graph, screenshots reviewed, focused browser tests added
- [x] Phase 11: README, TASKS, CHANGELOG, ARCHITECTURE, API, DATABASE, SECURITY, IDENTITY, ROADMAP, and new PROVENANCE docs updated with measured results and limitations
- [x] Phase 12: pre-commit review with fresh eyes: fixed stale-incomplete signature escalation, tool-inventory/redaction signature coverage, deterministic schema trust merging, finding scope for read-only operations, agent/session destination ownership, agent-node finding matching, WebSocket analysis invalidations, event retry idempotency and 409 conflicts, whole-trace retention, URI/field-name privacy bounds, pending-approval invalidation filtering, and UI graph/selection/badge/empty-state issues; updated docs and added focused regression tests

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
- Trusted Agent Identity and Permission Intelligence: `gofmt -l cmd internal` clean; `go vet ./...` passed; `go test ./... -count=1` all packages passed (new registry, permission, policy permission, and API identity tests); `go test -race ./... -count=1` all packages passed; `npm run typecheck` and `npm run build` in `web/` passed (13 static routes, including `/agents`, `/agents/detail`, `/agents/matrix`); embedded UI and binaries rebuilt; Playwright `npx playwright test` 11 passed on Chromium (2 new identity tests plus the 9 existing tests); `scripts/smoke.sh` passed against the preview server (registered agents, 29x2 permission matrix, snapshots, required-mode agent auth, static UI). `gofmt`, `go vet`, `go test`, and race checks were not rerun after doc-only edits.
- Data Flow Intelligence and Provenance Tracking (2026-12-26): `gofmt -l cmd internal` clean; `go vet ./...` passed; `go test ./... -count=1` all packages passed including 38/38 lab cases; `go test -race ./... -count=1` all packages passed; `npm run typecheck` and `npm run build` in `web/` passed (14 static routes including `/provenance`); embedded UI copied to `internal/webui/dist` and `bin/agentscope` / `bin/mock-mcp` rebuilt; Playwright `npx playwright test` 14 passed on Chromium (1 worker, 54.1s) after updating two existing tests for intended new data (audit CSV identity columns and findings export totals that now include provenance/lab findings); all 3 provenance tests passed. `scripts/smoke.sh` passed against the rebuilt preview server on `http://127.0.0.1:3000` (operator auth protection, dashboard provenance metrics, provenance graph + node detail, identity and provenance API protection, 14-column audit CSV header, static UI). `go test -race ./... -count=1` passed for every package after fixing race-only test timing issues (race build-tag guard for the lab timing assertion, 3-minute test contexts, 2-minute API test client timeout) and raising the lab run API limit to 90 seconds for 38 cases under instrumentation. Race-only test changes and the 90-second lab limit were checked with `gofmt`, `go vet`, `go test`, and both race runs; the E2E test edits were checked with the full Playwright run. Chromium visual review of Data Flow (full graph, trace-filtered graph), evidence inspector (Overview, Classification, Relationships), dashboard provenance metrics, findings trace reference, and 300-node synthetic graph completed with no console errors. Benchmarks measured and recorded in `docs/PROVENANCE.md` §16; visual inspection found no functional UI defects, but inspector screenshots were captured immediately after tab clicks and showed stale content lag (the Playwright assertions for Classification and Relationships content passed).
- Pre-commit provenance review (2026-12-26): `gofmt -l cmd internal` clean; `go vet ./...` passed; `go test ./... -count=1` all packages passed (including new tests for schema trust determinism and field-name bounds, stale-incomplete escalation, tool-inventory signature refresh, read-only findings, URI/field scrubbing, agent/session destination ownership, event retry idempotency and 409 conflicts, agent finding scoping, whole-trace retention, and pending-approval invalidation beyond the global page limit); `go test -race ./... -count=1` all packages passed; `npm run typecheck` and `npm run build` in `web/` passed (14 static routes); embedded UI copied to `internal/webui/dist` and both binaries rebuilt; Playwright `npx playwright test` 14 passed on Chromium (1 worker, 49.8s) with updated selection-highlight and legacy/new-unverified audit badge checks; `scripts/smoke.sh` passed against the rebuilt preview server on `http://127.0.0.1:3000`; a focused Chromium check on the preview verified resource/memory card titles do not show traffic ids, all three expanded chips do not overlap, node selection highlights and clears on trace change, and no page errors occurred.
- Not executed: Docker image build and `docker compose up` (no Docker daemon in this workspace).

## Known limitations / follow-ups

- PostgreSQL driver is not included. Schema and queries avoid SQLite-only SQL except `?` placeholders and PRAGMAs; `Dialect.Rebind` is a helper and is not wired into the SQLite store.
- HTTP+SSE transport (2024-11-05) is not supported.
- Docker Compose could not be executed in this workspace (no Docker daemon). The Docker stages were simulated outside Docker and the runtime layout was tested with read-only app files.
- Legacy stateful stdio servers shared by several downstream sessions need care; current MCP is stateless.
- Operator sign-in uses one local token with no roles or multi-user accounts. Agent-facing proxy, gateway, and event ingest routes authenticate registered agents in `required` mode (`config/agentscope.yaml`, the built-in default); the synthetic demo config (`config/agentscope.dev.yaml`) uses explicit `development` mode. Keep the loopback bind or add TLS and network controls.
- Each agent has one active credential, so rotation replaces it immediately. There is no MCP OAuth discovery, dynamic client registration, or token refresh, and no downstream stdio transport; local stdio servers stay upstreams via `agentscope wrap`. `/api/v1/events` authenticates the agent in `required` mode, but ingested events remain unverified agent-reported claims (`origin: agent_reported`).
- Login and agent authentication failure limiters are in-memory and per process. Permission drift reports added or removed agents/tools as `unknown`; snapshots are created on startup, policy reload, agent changes, and inventory changes detected by the inventory service (`inventory.changed`), while direct database edits wait for restart or another trigger.
- Permission matrix cells are computed from policy and inventory only; almost all allowed cells in the demo policy are `conditional` because global rate limits and session budgets require runtime context.
- Provenance correlation is name-based within one agent, session, and trace and is always low confidence; it does not inspect payload values, is not transitive, does not link cross-session/cross-agent activity, and does not prove transfer or intent. Agent-reported events are never correlation sources.
- The UI requests at most 400 provenance nodes by default (API maximum 1000). Traces above that limit are truncated with a notice; dense multi-trace views need filters. Chromium rendering was measured on synthetic data at 300 nodes/600 edges (408–458 ms after API response); larger or slower hardware was not measured.
- Classification rules are configuration-driven (YAML/env) with no UI rule editor. Schema annotations apply only to JSON schemas that carry `x-agentscope-classification` or `x-agentscope-trust`.
- Provenance retention prunes provenance rows only; findings are retained until triaged/removed. Database growth measurements include SQLite WAL and index overhead and vary with checkpoint timing.
