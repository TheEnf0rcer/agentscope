# Changelog

All notable changes to AgentScope are recorded in this file. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses semantic versioning for releases.

## [Unreleased] - 2026-12-26

### Data Flow Intelligence and Provenance Tracking

#### Added

- **Data provenance architecture.** `docs/PROVENANCE.md` documents observable evidence, data sources and destinations, classification and trust models, confidence semantics, correlation limits, privacy, retention, execution-graph/frontend integration, measured benchmarks, limitations, and synthetic example investigations.
- **Classification engine (`internal/classification`).** Deterministic sensitivity (`public`, `internal`, `confidential`, `restricted`, `credential`, `unknown`) and independent trust (`trusted`, `untrusted`, `mixed`, `unknown`) classification from tool/server/destination metadata, structured field names, explicit `x-agentscope-*` schema annotations, operator rules, built-in credential fields, and existing redaction-configured fields. Each result records confidence, rule id (with conflict markers), rule version, evidence source, and timestamp. Caller-supplied labels and raw values are never inputs.
- **Provenance storage (`provenance_nodes`, `provenance_relationships`, `classification_records`, `provenance_evidence`, `provenance_analyses`, `findings.trace_id`).** Stable hashed ids, sanitised metadata only, indexes, pagination, trace/agent/session queries, idempotent transactional replacement, and retention pruning (`provenance.retention_days`, default 30; `0` disables age pruning).
- **Event integration.** `internal/provenance.Service` hooks execution events through a bounded, coalescing, non-blocking queue with a serialised worker by default and drop accounting. Tool requests/responses, resource reads, memory operations, policy decisions, approval decisions, HTTP gateway invocations, and agent-reported events produce nodes/relationships. Retries/re-analysis do not duplicate records; incomplete analyses list explicit reasons and are retried by backfill.
- **Defensive data-flow analysis.** Findings for `sensitive_outbound_action`, `untrusted_protected_operation`, `unknown_data_classification`, `missing_destination_classification`, `restricted_unapproved_destination`, `unverified_provenance_assertion`, `missing_required_approval_evidence`, and `incomplete_security_trace`. Findings include title, agent, trace reference, sanitised evidence, severity, confidence, expected vs observed behaviour, and remediation; action states distinguish proposed, blocked, pending, approved, and completed without implying blocked actions caused data loss.
- **Data Flow explorer (`/provenance`).** React Flow graph with all nine node types, solid direct edges, dashed agent-report and correlation edges, dotted inference edges, risk colours/icons/labels, legend, zoom/pan/fit/minimap, node expand/collapse, search, agent/session/trace/sensitivity/trust/confidence/node-type/time-range filters, findings-only and findings-highlight modes, and URL trace links.
- **Evidence inspector.** Overview, Classification, Trust, Relationships, Policy decisions, Related findings, Traffic, and Timeline tabs with human-readable relationship explanations and navigation to execution graph, traffic, agent details, permission matrix, findings, and audit records.
- **Dashboard provenance metrics.** Classified/unclassified operations, sensitive and untrusted observations, blocked/pending/approved/completed sensitive operations, incomplete traces, analysis/trace totals, and classification/provenance coverage (`null` shown as unknown when no denominator exists).
- **API:** `GET /api/v1/provenance/graph`, `GET /api/v1/provenance/nodes/{id}`, `GET /api/v1/provenance/analysis/{trace_id}`, `POST /api/v1/provenance/reanalyze/{trace_id}`, `trace_id` filter on findings and exports, and `metrics.provenance` on the dashboard.
- **Synthetic lab:** 28 new deterministic provenance/classification scenarios (38 total), covering classification accuracy, trust propagation, conflicts, unknown classifications, redaction preservation, agent/session isolation, policy and approval interaction, blocked and incomplete reporting, duplicate event handling, retention, and correlation confidence.
- **Benchmarks and tests:** classification latency, trace sync, event enqueue, concurrent ingestion, graph query, database growth, provenance unit tests, API privacy/isolation tests, and Playwright coverage for the graph, inspector, filters, dashboard, findings trace links, and navigation.

#### Changed (Phase 0 completion)

- **Configuration split.** `config/agentscope.yaml` is the normal configuration with `agents.auth_mode: required`; `config/agentscope.dev.yaml` is the explicit synthetic development configuration used by `make run-dev`, E2E tests, and demo tooling.
- **Event authenticity.** `POST /api/v1/events` authenticates the registered agent in `required` mode. Events carry `origin` (`proxy_observed` or `agent_reported`), shown in the event timeline, execution graph, and provenance inspector; caller-declared trust labels remain unverified metadata.
- **Legacy audit identities.** Audit rows backfilled from legacy data without a trusted principal are returned with `actor_verified: false` and `actor_source: "legacy_unverified"`, and the Audit log UI marks them **Legacy (unverified)**.
- **Permission snapshots and approvals.** Relevant inventory changes record permission snapshots; pending approvals are revalidated and invalidated when agent status, role, expiry, or policy authorization changes.
- **Defensive fixes from validation:** built-in credential field matching no longer creates duplicate conflicting candidates with redaction-config rules; JSON-RPC/MCP envelope fields cannot create correlations; analysis findings use non-nil evidence arrays; policy block findings require a real policy decision; retention/lab clocks are deterministic.

#### Fixed

- Pre-commit review fixes: stale incomplete traces now escalate because the analysis signature includes non-terminal staleness; tool inventory changes and referenced redaction fields invalidate the signature; multi-property schema annotations and mixed trust are deterministic; read-only operations receive unknown-classification, missing-destination, and restricted-unapproved findings; agent/session destination nodes and relationships keep endpoint ownership; agent nodes match only their own findings.
- Event retry idempotency: reusing a valid `trace_id` and `span_id` returns the stored event with `deduplicated` count instead of duplicating or returning HTTP 500; mismatched retries return 409 `event_conflict`.
- Provenance analysis now publishes `provenance.updated`, `finding.created`/`finding.updated`, and `metrics.updated`; retention prunes whole traces to avoid partial graphs; caller-controlled URI userinfo/query/fragment and field names are sanitised and bounded; pending approval invalidation finds all pending approvals for an agent beyond the global page limit.
- UI fixes: resource/memory cards show sanitised URIs or tool names instead of traffic ids; node selection highlight works without drag state; expansion pushes cards down; legacy and new unverified audit actors use distinct badges; URL trace filtering clears old selection; pruned source traffic is reported as unavailable.
- Duplicate classification candidates/conflicts for credential fields already covered by built-in names.
- Spurious outbound/incomplete findings caused by protocol envelope fields or `not_evaluated` decisions in synthetic traces.

#### Documentation

- New `docs/PROVENANCE.md`; updated `README.md`, `TASKS.md`, `CHANGELOG.md`, `docs/ARCHITECTURE.md`, `docs/API.md`, `docs/DATABASE.md`, `docs/SECURITY.md`, `docs/IDENTITY.md`, and `docs/ROADMAP.md`.

#### Measured performance (Linux amd64, Intel Xeon E-2386G, 2 logical CPUs, 2026-12-26)

- Classification: 4.7–5.7 µs/op rule match (224 B, 4 allocs); 2.6–3.3 µs/op conflict + fields (1,528 B, 13 allocs).
- Large trace sync (120 operations, 360 stored events, 481 nodes, 2,367 relationships): 246–269 ms/op, 23.3 MB/op.
- Event enqueue: 159–164 ns/op, 24–25 B, 1 alloc, 0 dropped across 48 traces.
- Concurrent trace sync (4 operations/trace, 2 CPUs): 6.0–7.5 ms/op wall clock, 352 KB/op.
- Large graph query (601 nodes, 3,522 relationships, limit 1000): 20.8–24.2 ms/op, 7.2 MB/op.
- Database growth (8 operations/trace, 33 nodes/trace): 12.5–14.8 ms/op, ~326 KB on-disk per trace including WAL.
- Chromium rendering of a synthetic 300-node/600-edge graph across 20 traces: 408–458 ms from API response to all nodes rendered; 552–584 ms from navigation to rendered, 3 runs, no errors. See `docs/PROVENANCE.md` §16 for workload details and caveats.

### Trusted Agent Identity and Permission Intelligence

#### Added

- **Persistent agent registry.** Registered agents have an immutable `agt_...` id, display name, description, enabled flag, policy role, owner, tags, optional expiry, optional request quota (60-second window), optional session budget, safe credential metadata, and creation/last-seen timestamps. Observed agents from traffic remain as unregistered rows.
- **Operator API for agents.** `GET/POST /api/v1/agents`, `GET/PATCH /api/v1/agents/{id}`, `POST /api/v1/agents/{id}/enable|disable`, `POST /api/v1/agents/{id}/credentials`, `POST /api/v1/agents/{id}/credentials/rotate`, `DELETE /api/v1/agents/{id}/credentials`, and `GET /api/v1/agents/{id}/activity`.
- **Trusted agent authentication.** Independent agent credentials (`asa_` + 32 random bytes) are stored only as SHA-256 verifiers with an 8-character public prefix. Credentials are shown once, can be rotated or revoked immediately, and never appear in logs, audit details, traffic, findings, or exports. Agent authentication supports `Authorization: Bearer` on `/mcp/*` and `/api/v1/http-tools/*`.
- **`agents.auth_mode`.** Built-in default `required` (only valid registry credentials, trusted role from the registry, self-declared identity headers ignored). Explicit `development` mode accepts legacy self-declared headers for local synthetic use and logs a warning. `config/agentscope.yaml` uses `required`; `config/agentscope.dev.yaml` sets `development` for the demo and synthetic tests.
- **Agent limits and status.** Optional agent expiry, 60-second request quota, and per-session tool-call budget return deterministic 403/429 errors (`agent_disabled`, `agent_expired`, `agent_quota_exceeded`, `agent_session_budget_exceeded`) with `Retry-After` for limits. Status and authentication status are computed for display.
- **Permission matrix.** `GET /api/v1/permission-matrix` computes tool x registered-agent cells from the active policy snapshot and inventory without calling upstream tools. Each cell has state (`allowed`, `denied`, `approval_required`, `conditional`, `unknown`), effective decision, matching rule, explanation, role, conditions, policy version, and policy mode. Runtime-dependent rules are reported as `conditional`, never unconditional.
- **Permission drift and snapshots.** `GET /api/v1/permission-drift` and `GET /api/v1/permission-snapshots/{id}` expose versioned snapshots recorded at startup, on policy reload, and on agent registration, update, enable, or disable. Changes are grouped as newly allowed, newly denied, new approval required, approval removed, conditional changed, and unknown/unresolved, with policy version, timestamp, and trusted operator id/display name.
- **Agents UI.** New sidebar group with **Agent overview** (`/agents`) and **Permission matrix** (`/agents/matrix`), plus an agent detail page (`/agents/detail?id=...`): searchable/filterable table, registration sheet, clear status and authentication indicators, credential issue/rotate/revoke with one-time display and revoke confirmation, role/limits/tags edit, enable/disable, activity history, and links to agent-filtered findings and traffic. Permission matrix has sticky headers and first column, policy tooltips, and a drift history view.
- **Agent-specific findings and traffic.** `agent` filter on findings (including exports) and traffic (including export), with page banners and clear action; the findings filter is additive over existing filters.
- **Audit hardening.** New audit actions: `auth.login_failed`, `agent.registered`, `agent.updated`, `agent.role_changed`, `agent.enabled`, `agent.disabled`, `agent.credential_created`, `agent.credential_rotated`, `agent.credential_revoked`, `agent.auth_failed`, and `permission.snapshot_created`. Audit records now separate trusted `actor_id` from display `actor_name`; legacy `actor` equals `actor_name`. `GET /api/v1/audit` accepts `target_type` and `target_id`.
- **Login rate limiting.** Failed operator sign-ins are bounded per remote host (`auth.login_max_attempts`, default 10, in `auth.login_window`, default 5m). Extra attempts return HTTP 429 `rate_limited` with `Retry-After`; a successful sign-in resets the counter.
- **Built-in credential redaction.** Redaction pattern `agentscope_agent_credential` (`\basa_[A-Za-z0-9_-]{16,}\b`) masks AgentScope agent credentials before events, traffic, findings, reports, or exports are stored.
- **Documentation.** `docs/IDENTITY.md` (current and proposed model, trust boundaries, MCP compatibility, migration plan), `CHANGELOG.md`, and updates to README, TASKS, ARCHITECTURE, SECURITY, API, DATABASE, CLIENTS, POLICY, `.env.example`, and `config/agentscope.yaml`.

#### Changed

- The MCP proxy and HTTP gateway now authenticate agents in `required` mode and record trusted agent identity, display name, `identity_trusted`, and `auth_method` in invocation context and tool-request events.
- The caller's `Authorization` header is **no longer forwarded** to upstream MCP or HTTP servers. Upstream authentication must use configured `headers` or `headers_from_env`. Previously, a caller's bearer token passed through to upstreams; move any such token into server configuration.
- Audit records now distinguish the trusted principal id from the display name. Bearer operator calls record `actor_id: "operator"` with the `X-AgentScope-Operator` value as `actor_name`.
- Display names in the demo seed include two registered agents (`Support Copilot` and `Sales Assistant`, both `analyst`) and seeded findings carry `agent_id`. Permission baseline snapshots are created at startup.
- `scripts/smoke.sh` now requires at least one registered agent, checks that the agent API exposes no credential hash or full credential, verifies the permission matrix shape and snapshot baseline, and checks that agent, matrix, and drift endpoints reject unauthenticated operator calls.

#### Database

- Additive migration on `agents` (15 new columns), `findings.agent_id`, and `audit_log.actor_id` / `audit_log.actor_name`, plus the new `permission_snapshots` table, created through the existing idempotent migration helpers.
- Backfills: existing `audit_log` rows copy `actor` into `actor_id` and `actor_name`; findings with `component = 'demo-agent/support-copilot'` get `agent_id = 'support-copilot'`.
- New indexes: unique partial `agents(credential_hash) WHERE credential_hash <> ''`, `agents(registered)`, `audit_log(target_type, target_id)`, `findings(agent_id)`, `permission_snapshots(created_at DESC)`.
- Observed agents are not converted automatically; register the agents you trust and issue credentials.

#### Security

- Agent identity is no longer taken from unverified request headers in `required` mode. Disabled, expired, unknown, and revoked credentials are rejected before policy evaluation or forwarding.
- Operator and agent credentials are separated by route family and are not interchangeable.
- Incoming `Authorization`, cookie, `X-AgentScope-*`, `Origin`, `Referer`, and `Sec-*` headers are stripped before forwarding to upstreams.
- Credential failure audit logging is bounded (one record per agent, or per remote host for unknown credentials, per 30 seconds). Unknown credentials never write a prefix.
- Operator login failures write bounded `auth.login_failed` audits and are rate-limited in memory.

#### Tests

- New Go unit tests: `internal/registry/service_test.go`, `internal/policy/permission_test.go`, `internal/permission/service_test.go`.
- New Go API tests: `internal/api/identity_test.go`, plus registry and permission service wiring in the shared API test app. Coverage includes agent registration, credential issue/expiry/revocation/rotation, disabled agents, trusted roles, operator/agent separation, quota and session budget limits, matrix correctness, conditional reporting, drift calculations, credential redaction, audit events, login limiting, concurrent registry operations, and compatibility with existing client tests.
- New Playwright spec: `web/e2e/identity.spec.ts` (agent lifecycle, one-time credential display, storage check, revoke confirmation, role edit, sticky matrix headers and tooltips, drift history, agent-filtered findings and traffic, audit filters). Full suite: 11 passed.
- Verified: `gofmt -l cmd internal` clean, `go vet ./...`, `go test ./... -count=1`, `go test -race ./... -count=1`, `npm run typecheck`, `npm run build`, Playwright (11 passed), `scripts/smoke.sh` passed.
- Not executed: Docker image build and `docker compose up` (no Docker daemon in this workspace).

#### Compatibility and migration notes

- Existing synthetic clients that send only `X-AgentScope-Agent` / `X-AgentScope-Role` need credentials when `agents.auth_mode` is `required`. The built-in default and `config/agentscope.yaml` use `required`; the separate demo config `config/agentscope.dev.yaml` explicitly sets `development`. See `docs/IDENTITY.md` section 3 for the step-by-step migration.
- Existing installations can open the database with the new binary; the migration is additive and rollback to the previous binary works.
- AgentScope does not implement MCP OAuth discovery, dynamic client registration, token refresh, or a downstream stdio transport. Local stdio servers remain upstreams via `agentscope wrap`, and clients connect over HTTP with the agent credential header.
- `/api/v1/events` ingest still accepts agent-reported events without agent authentication; those events remain untrusted and do not grant permissions.
