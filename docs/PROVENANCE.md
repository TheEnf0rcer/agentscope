# AgentScope Data Provenance Architecture

This document describes the **Data Flow Intelligence and Provenance Tracking** model in AgentScope. Provenance explains the observable movement of information between agents, tools, resources, memory, policies, approvals, destinations and security findings. It does not observe model internals and does not claim knowledge of private model reasoning.

## 1. Product boundary and principles

- Provenance is built only from existing sanitised traffic, deterministic decisions, approvals, execution events, registered inventory metadata, operator classification rules, and explicit agent-reported events.
- Raw sensitive field values are never copied into provenance nodes, relationships, classification records, evidence references, findings, logs or WebSocket messages. Provenance stores field **names**, identifiers, classifications and references to existing sanitised records.
- Caller-supplied classification or trust labels are never trusted. `sensitivity`, `trust`, `classification` or similar fields in tool arguments, tool metadata or request headers cannot raise or lower a classification.
- Every relationship states what kind of evidence supports it. Temporal proximity alone is never presented as confirmed information transfer.
- Missing evidence is labelled `unknown`. There is no default "trusted" or "public" fallback.
- AgentScope never captures or claims private chain-of-thought or hidden model reasoning. Agent-reported events are explicit claims, marked unverified, and kept separate from proxy-observed facts.

## 2. Available observable evidence and data sources

| Source | What is observable | Origin label | Use in provenance |
| --- | --- | --- | --- |
| MCP inspection proxy | JSON-RPC tool requests/responses after redaction, tool name, server id, session id, agent id, trace/span ids | `proxy_observed` | Tool, external content, destination, resource, policy and approval nodes; direct relationships |
| Fixed HTTP tool gateway | Sanitised request/response for configured HTTP tools, destination from configuration | `proxy_observed` | Tool, external content and destination nodes; direct relationships |
| Deterministic policy engine | Effect, action, disposition, reason code, rule, risk, explanation | `proxy_observed` | Policy node and `evaluated_by` relationship |
| Approval workflow | Pending/approved/rejected/expired/invalidated records, reviewer display name | `proxy_observed` | Approval node, `requires_approval` and `approval_decision` relationships |
| Registered inventory metadata | Tool description, declared destination, read-only flag, owner risk, schemas, memory integration, resources | `proxy_observed` | Classification inputs, destination derivation, schema annotations |
| Execution events | Request, policy evaluation, approval, response, resource/memory events with unique trace/span ids | `proxy_observed` | Event evidence, timeline, action states |
| Agent event ingest | Events posted to `POST /api/v1/events` by an authenticated agent | `agent_reported` | Standalone `external_content` node, `reported_event` relationship and unverified finding |
| Operator classification rules | Rule id, version, sensitivity/trust results, confidence, match criteria | `operator_rule` | Classification records and findings |

AgentScope does **not** observe model prompts, hidden reasoning, provider-side state, local file contents, or network activity outside its proxy, gateway and event API. Anything outside those boundaries stays unknown.

## 3. Data destinations

Destinations come from configured tool metadata (`destination`) and registered operator rules. A missing destination is not guessed. The destination node states `known: false` and a missing-destination finding is generated. Destination-only classification rules classify destination nodes, not tool operations. Operator-approved destinations are configured in `classification.approved_destinations`; an unapproved or untrusted destination combined with restricted/credential information produces a finding.

## 4. Provenance model

### 4.1 Node types

| Node type | Meaning | Key metadata |
| --- | --- | --- |
| `agent` | Agent that initiated or reported activity | `agent_id` |
| `external_content` | Content returned by a tool/resource/memory, or a standalone agent-reported event | `tool_name`, `origin`, `field_names`, `argument_field_names`, `traffic_id`, `verified: false` for reports |
| `tool` | MCP tool call or fixed HTTP tool invocation | `tool_name`, `server_id`, `transport`, `action_state`, `requires_approval`, `metadata_known` |
| `resource` | Configured MCP resource read | `resource_uri` (query string removed), `server_id`, field names |
| `memory` | Configured memory operation | `tool_name`, `memory_integration`, `action_state` |
| `policy` | Deterministic policy decision | `effect`, `action`, `disposition`, `reason_code`, `rule`, `explanation` |
| `approval` | Human approval record | `approval_id`, `status`, `invalidated`, `decided_by`, `expires_at` |
| `destination` | Declared destination | `destination`, `known`, `observed: "configured_destination_metadata"` |
| `finding` | Security finding generated by provenance analysis | `finding_id`, `title`, `category`, `severity`, `confidence`, `status` |

Every node stores: immutable hashed ID (`pvn_` + hash), agent id, trace id, session id, event id, node type, tool id, source id, destination id, sensitivity, trust, evidence confidence, timestamp and sanitised metadata. IDs are stable hashes of `(trace_id, node_type, natural key)` so re-analysis and retries do not create duplicates.

### 4.2 Relationship types

| Relationship | Typical source → destination |
| --- | --- |
| `invoked_tool` | agent → tool |
| `returned_content` | tool → external_content |
| `accessed_resource` | agent → resource |
| `used_memory` | agent → memory |
| `sent_to` | tool/memory → destination |
| `evaluated_by` | tool/memory → policy |
| `requires_approval` | tool → approval |
| `approval_decision` | approval → tool |
| `reported_event` | agent → external_content (agent reported) |
| `correlated_with` | earlier external_content → later outbound tool/memory (low confidence) |
| `may_reach` | earlier external_content → destination (inferred) |
| `generated_finding` | subject node → finding |
| `related_to` | general fallback when only association is known |

Each relationship stores ID (`pvr_`), trace id, agent id, session id, source node, destination node, relationship type, evidence type, confidence, a sanitised human-readable explanation and timestamp.

### 4.3 Evidence types and honesty levels

| Evidence type | UI line style | Meaning |
| --- | --- | --- |
| `direct_observation` | solid cyan | Recorded by the proxy, gateway or backend: an observed invocation, traffic record, decision, approval or resource read |
| `agent_report` | dashed amber | Claimed by an agent through event ingest. Not independently observed and always unverified |
| `correlation` | dashed orange | Shared trace, session, agent and overlapping application field names between earlier content and a later non-read-only operation. Low confidence, never a confirmed transfer |
| `inference` | dotted violet | Derived possibility: missing destination, `may_reach`, or analysis-generated links such as `generated_finding` and `requires_approval` |
| unknown | dotted slate | Evidence type not recorded; treated as unknown |

### 4.4 Correlated and inferred relationships

Correlation requires all of the following:

1. Same trace, same session and same agent.
2. An earlier `external_content` node with a recorded timestamp.
3. A later non-read-only tool or memory operation.
4. At least one shared application field name (for example `body` or `subject`).

JSON-RPC/MCP envelope field names (`jsonrpc`, `id`, `method`, `params`, `arguments`, `result`, `content`, `type`, `text`, `uri`, `name`, `_meta`, etc.) are excluded so that protocol envelopes cannot create false correlations. Correlation text explicitly says that temporal proximity alone does not confirm that content was included in the request. A single shared field name is weak evidence; the confidence is always `low` and the finding recommends manual review. `may_reach` is an inference, not a transfer claim.

## 5. Classification model

The dedicated `internal/classification` package evaluates deterministic rules and built-ins. It receives only privacy-safe context: tool name, server id, destination, resource URI, input/output schemas, structured field **names**, and redaction-configured field names. It never receives payload values and has no field for caller-supplied labels. Multiple schema annotations are merged deterministically: property keys are visited in sorted order and conflicting trust values become `mixed` with low confidence.

### 5.1 Sensitivity classes

Ordered from least to most sensitive:

`public` < `internal` < `confidential` < `restricted` < `credential` < `unknown` (unknown is no match).

### 5.2 Trust classes

`trusted`, `untrusted`, `mixed`, `unknown`. Sensitivity and trust are independent. Conflicting trusted and untrusted rules resolve to `mixed` with low confidence. No matching trust rule yields `unknown`, which is not treated as trusted.

### 5.3 Rule sources

| Evidence source | How it is derived |
| --- | --- |
| `tool_metadata` | Operator rule matching `tools`/`servers`/`destinations` and/or fields against registered metadata |
| `server_identity` | Operator rule matching `servers` |
| `destination_rule` | Operator rule matching `destinations` (destination-only rules apply only to destination nodes) |
| `operator_rule` | Explicit rule `evidence_source` override |
| `field_name` | Operator rule `fields`, built-in credential field names, or a rule matching observed structured field names |
| `schema_annotation` | Explicit `x-agentscope-classification` / `x-agentscope-trust` annotations in tool input/output schemas; built-in rule `builtin-schema-annotation` |
| `redaction_config` | Fields configured for redaction are classified `credential` by `builtin-redaction-fields` when not already a built-in credential field |
| `none` | No rule matched (`unclassified` / `unclassified-trust`, value `unknown`, confidence low) |

Built-in credential field names include `password`, `passwd`, `secret`, `token`, `api_key`, `apikey`, `access_token`, `refresh_token`, `client_secret`, `authorization`, `cookie`, `session_token`, `private_key`, `credential`, `credentials` and `api_token`.

Match criteria inside `match` are glob patterns (case-insensitive). Non-empty criteria groups are combined with AND; values inside one group are OR. Rules with `destinations` only are destination-only.

### 5.4 Conflict resolution

- **Sensitivity:** highest precedence wins. If rules disagree on the value, confidence becomes `low`; if rules agree with different IDs, confidence is lowered one step. `rule_id` is `best-id;conflict=id1,id2,...` so the conflict stays visible.
- **Trust:** trusted + untrusted becomes `mixed` with confidence `low`; multiple agreeing rules lower confidence one step and record `;conflict=`.
- The result is deterministic for the same inputs and configuration. `Engine.Fingerprint()` identifies the active classification configuration.

### 5.5 Recorded facts

Every classification record stores classification result (`value`), `confidence`, `rule_id`, `rule_version`, `evidence_source`, `timestamp`, plus trace, agent, node and kind (`sensitivity` or `trust`). Rule IDs include conflict suffixes; built-ins use version `1`.

### 5.6 Configuration example

```yaml
classification:
  approved_destinations:
    - "mock-email.local"
    - "mock-docs.local"
  rules:
    - id: "outbound-email"
      version: "2"
      description: "Outbound email is confidential and may carry external input."
      sensitivity: confidential
      trust: untrusted
      confidence: medium
      evidence_source: operator_rule   # optional override
      match:
        tools: ["email.send_email"]
    - id: "crm-destination"
      version: "1"
      sensitivity: confidential
      trust: trusted
      confidence: medium
      match:
        destinations: ["crm.example.invalid"]
```

Schema annotations are explicit tool-side metadata:

```json
{
  "type": "object",
  "x-agentscope-classification": "confidential",
  "properties": {
    "customer_email": { "type": "string", "x-agentscope-classification": "restricted" },
    "note": { "type": "string", "x-agentscope-trust": "untrusted" }
  }
}
```

### 5.7 Redaction integration

Classification uses only field names from request arguments and response payloads, plus `RedactionFields()` from the configured redactor per trace. Redaction still runs before traffic, events, findings, reports and exports are stored. A field marked for redaction becomes a `credential` classification even when its name is not in the built-in list. Raw values are not copied into provenance.

## 6. Trust model

- Trust is a property of the **source or content**, assigned by deterministic operator rules, server/destination rules, or schema annotations. It is never derived from the tool's display name, model output, or caller claims.
- A trusted tool can return `untrusted` content. A destination can be `trusted` while carrying `confidential` data. These are reported independently.
- `mixed` trust means rules disagreed and confidence is low.
- `unknown` trust means no trust rule matched. Findings and UI treat unknown as unknown.

## 7. Evidence confidence model

| Confidence | Meaning |
| --- | --- |
| `high` | Directly observed by proxy/gateway/backend (invocation, decision, approval, traffic event), unambiguous built-in field/redaction/schema match, or high-confidence single classification rule |
| `medium` | Operator rule with medium confidence, a lower-specificity match, or agreement of several rules after lowering |
| `low` | Rule conflicts, correlation, inference, agent-reported evidence, unclassified results, or incomplete inference |
| `unknown` | No evidence. Displayed explicitly as unknown; never replaced with a fabricated value |

Node confidence describes confidence in the node's evidence; each classification record carries its own confidence. An observed tool invocation can therefore have high-confidence node evidence while its sensitivity classification is unknown with low confidence.

## 8. Defensive data flow analysis and findings

Analysis runs per trace and produces deterministic findings through the existing findings table (fingerprint deduplicated, new `trace_id` column). Categories:

| Category | Condition |
| --- | --- |
| `sensitive_outbound_action` | Confidential, restricted or credential information is associated with a non-read-only outbound action |
| `untrusted_protected_operation` | Untrusted external content is associated with a protected operation (via shared untrusted flow or low-confidence correlation) |
| `unknown_data_classification` | A tool/memory operation has sensitivity `unknown` |
| `missing_destination_classification` | Destination metadata is missing, or the declared destination has no destination classification rule |
| `restricted_unapproved_destination` | Restricted/credential data is associated with a destination that is not operator-approved or is untrusted |
| `unverified_provenance_assertion` | Agent-reported event is presented as provenance evidence without proxy observation |
| `missing_required_approval_evidence` | A tool requires approval but no approval evidence exists for the proposed/executed operation |
| `incomplete_security_trace` | Required evidence is missing (incomplete analysis) |

Each finding includes title, affected agent (`agent_id`), trace reference (`trace_id`), relevant event/traffic/decision/approval IDs in sanitised evidence, severity, confidence, description/evidence explanation, expected policy behaviour, observed behaviour, and recommended remediation.

`unknown_data_classification`, `missing_destination_classification`, and `restricted_unapproved_destination` apply to all tool and memory operations, including read-only ones; the other categories keep their protected-operation or evidence conditions.

Action states are kept distinct: `proposed`, `blocked`, `approved`, `completed` (plus `pending` for awaiting approval). A blocked operation appears as blocked in metadata and finding text; **the model never claims that a blocked action caused data loss**. A pending approval is not treated as approved. An approved operation is counted separately from a completed one.

### 8.1 Incomplete analysis

The analysis is marked `incomplete` and an `incomplete_security_trace` finding is generated when hard evidence is missing, for example:

- missing tool metadata,
- missing destination metadata (the associated missing-destination finding also explains why),
- missing policy decision for an executed tool call,
- missing terminal response after `provenance.incomplete_after`,
- an event that references a traffic record which is not stored.

Missing required approval evidence for an operation that needs approval generates a `missing_required_approval_evidence` finding. Transient conditions `awaiting_response:<traffic id>` and `approval_pending:<approval id>` are recorded while the wait window is open and also make the analysis incomplete until resolved. Incomplete reasons are stored in `provenance_analyses.incomplete_reasons`, shown in the UI banner and inspector, and re-analysis is retried by backfill for incomplete traces older than `provenance.incomplete_after` (up to 300 per pass). Findings are trace-scoped; when a trace is re-analysed, open stale findings no longer produced by the analysis are automatically marked resolved, while findings already triaged (for example acknowledged or fixed) keep their status.

## 9. Event integration, retries and bounds

- `internal/engine` calls an event hook after publishing every execution event. The hook calls `provenance.Service.NotifyEvent`, which is non-blocking.
- The queue is bounded by `provenance.queue_size` (default 1024). Pending trace IDs are coalesced, so repeated events or retries for the same trace produce one analysis. The queue never blocks proxy traffic; overflow is counted in `Stats().Dropped` and the next event/backfill can re-queue the trace. The worker count defaults to 1; database writes are serialised per trace and globally by the store.
- `SyncTrace` is serialised and idempotent. It computes a signature over observable trace state, referenced tool metadata, referenced redaction fields, each non-terminal operation's staleness phase (`awaiting` vs `stale`), and the analysis logic/classification fingerprint; if unchanged, database writes are skipped. Derived rows for a trace are replaced in one transaction inside `ReplaceTraceProvenance`, and findings are upserted by fingerprint.
- Event retries: `POST /api/v1/events` is idempotent when the caller reuses a valid `trace_id` and `span_id`. An identical retry returns the stored event (201) with `deduplicated` incremented and does not insert, publish, or notify again. A retry with the same key but different event type, agent, session, or traffic id returns 409 `event_conflict`. Duplicate explicit keys inside one batch are deduplicated the same way.
- Provenance failures are logged with error classes and never fail the proxy request. Missing or failed analysis leaves the trace unanalysed or incomplete and is shown as unknown.
- Backfill runs at startup after seeding. It analyses up to 300 of the most recent traces without an analysis and retries up to 300 incomplete analyses older than `incomplete_after`.
- Agent and session isolation are maintained: every query can be scoped by agent/session/trace, and correlation cannot cross agents or sessions even in the same trace.

## 10. Storage and retention

SQLite migrations create:

- `provenance_nodes` (stable `pvn_` id, agent/trace/session/event ids, node type, tool/source/destination ids, sensitivity, trust, confidence, timestamp, sanitised metadata JSON)
- `provenance_relationships` (`pvr_` id, trace/agent/session, source and destination node ids, relationship type, evidence type, confidence, sanitised explanation, timestamp)
- `classification_records` (`pvc_` id, trace/agent/node, kind, value, confidence, rule id, rule version, evidence source, timestamp)
- `provenance_evidence` (`pve_` id, trace, optional node/relationship id, ref type and ref id pointing at traffic/decision/event/approval/finding/agent_report, explanation, timestamp)
- `provenance_analyses` (`pva_` id, trace id unique, agent, session, status, signature, incomplete reasons JSON, finding ids JSON, node/relationship counts, analysed_at)
- `findings.trace_id` with an index for trace-scoped finding queries and scoping.

Indexes cover trace/agent/session/node type/sensitivity/trust/timestamp on nodes, trace/source/destination on relationships, node and (trace, kind, value) on classification records, trace/node/relationship on evidence, agent/status on analyses, and `trace_id` plus `agent_id` on findings. Graph queries are paginated (`limit` 1–1000, default 300; offset) and return `page` metadata and a `truncated` flag. No raw traffic payload is duplicated into provenance tables; evidence rows reference existing sanitised traffic/decisions/events/approvals.

Retention: `provenance.retention_days` (default 30; `0` disables age pruning). `PruneProvenance` removes whole traces whose analysis `analyzed_at` is older than the cutoff (all nodes, relationships, classification records, evidence, and the analysis row), plus orphan rows from older releases, so retention never leaves a partial graph. Findings are a separate review record and are not deleted by provenance retention; their evidence stores references, not raw payloads. `provenance.incomplete_after` (default `30s`) bounds how long a missing terminal response is treated as merely awaiting; `provenance.enabled` toggles background tracking.

```yaml
provenance:
  enabled: true
  retention_days: 30
  incomplete_after: 30s
  queue_size: 1024
```

Environment overrides: `AGENTSCOPE_PROVENANCE_ENABLED`, `AGENTSCOPE_PROVENANCE_RETENTION_DAYS`, `AGENTSCOPE_PROVENANCE_INCOMPLETE_AFTER`, `AGENTSCOPE_PROVENANCE_QUEUE_SIZE`.

## 11. API

| Endpoint | Purpose |
| --- | --- |
| `GET /api/v1/provenance/graph` | Filtered provenance graph (nodes, relationships among returned nodes, analyses, page metadata). Filters: `trace_id`, `agent_id`, `session_id`, `node_type` (CSV), `sensitivity` (CSV), `trust` (CSV), `confidence` (CSV), `findings_only=true`, `q`, `since`, `until` (RFC3339 or unix seconds/ms), `limit`, `offset` |
| `GET /api/v1/provenance/nodes/{id}` | Evidence inspector detail: node, classification records, relationships, related nodes, evidence refs, related findings, decisions, sanitised traffic, events, analysis |
| `GET /api/v1/provenance/analysis/{trace_id}` | Stored analysis plus findings, nodes, relationships, classification records and evidence for one trace |
| `POST /api/v1/provenance/reanalyze/{trace_id}` | Synchronously re-run analysis for one trace and return the analysis response |
| `GET /api/v1/findings?trace_id=...` | Existing findings endpoint now accepts a trace filter |
| `GET /api/v1/dashboard` | `metrics.provenance` adds the counters below |

Dashboard provenance metrics: `classified_operations`, `unclassified_operations`, `sensitive_observations`, `untrusted_observations`, `blocked_sensitive_operations`, `pending_sensitive_operations`, `approved_sensitive_operations`, `completed_sensitive_operations`, `incomplete_traces`, `analyzed_traces`, `total_traces`, `classification_coverage`, `provenance_coverage`, `last_analysis_at`. Coverage fields are `null` when the denominator is zero, and the UI shows **Unknown** rather than a fabricated 0%.

Graph node filters are validated: unknown node types, sensitivity/trust/confidence values, bad times and out-of-range limits return HTTP 400 `invalid_request`.

## 12. Integration with the execution graph and frontend

The existing execution graph (`/graph`) remains the event/span view and now shows an origin badge on every event (`Proxy observed`, `Agent reported · unverified`, or `Origin unknown`). The **Data Flow** page (`/provenance`) is a separate React Flow graph reusing the existing graph infrastructure:

- **Controls:** zoom via React Flow controls, pan (scroll/drag background), fit to screen, minimap, node selection highlight, per-node expand/collapse and expand-all/collapse-all. Node cards are not draggable; expanding a card pushes the cards below it down so they do not overlap.
- **Filters:** free-text search, trace id, agent id, session id, sensitivity, trust, confidence, node type, time range (last hour/24 hours/7 days/all), findings only, findings highlighting; Apply/Reset; URL `?trace_id=` links from findings and inspector.
- **Visual language:** colour, icon and text label per node type; sensitivity, trust and confidence badges; solid direct edges, dashed amber agent-report edges, dashed orange correlation edges, dotted violet inference edges with relationship labels; explanatory legend including the "temporal proximity alone" and "no private reasoning" statements.
- **Evidence inspector tabs:** Overview, Classification, Trust, Relationships, Policy decisions, Related findings, Traffic (sanitised request/response), Timeline (origin badges). Relationship rows show human-readable explanations and let you select the neighbouring node.
- **Related views navigation:** Data flow graph, Execution graph (`/graph?trace=`), Traffic inspector (`/traffic?traffic=` when linked), Agent details (`/agents/detail?id=`), Permission matrix (`/agents/matrix`), Findings (`/findings?trace_id=` or `?finding=`), Audit records (`/audit`).
- **Dashboard:** backend-derived data-flow metric cards; coverage shows "Unknown" when null. Audit log rows with `actor_source=legacy_unverified` (or unverified rows with no source) show a **Legacy (unverified)** badge; new unverified actors (for example `unauthenticated` failed sign-ins) show **Unverified actor**. Findings show their trace reference and can open the trace-filtered Data Flow view.
- **Resource and memory titles:** resource cards show the sanitised resource URI and memory cards show the memory tool or integration, never the internal traffic id.

## 13. Correlation limitations

- Correlation compares field **names**, not values. It cannot prove that data flowed; two unrelated payloads with a common field such as `subject` can correlate. This is why confidence is always low and the UI/finding uses "correlated"/"may reach", never "transferred".
- Field names are extracted from JSON-RPC `params.arguments` for requests and `result` for responses (depth-limited). Non-JSON payloads, opaque text blobs, encoded content, images and streaming fragments yield few or no field names, so correlation is not attempted without shared names.
- If an agent splits content across sessions, transforms field names, or rephrases content, AgentScope will not link the operations. It does not perform semantic similarity, taint tracking inside the model, or content fingerprinting of raw values.
- Correlation requires same agent, same session and same trace. Cross-session or cross-agent flows are intentionally not linked, which prevents false mixing and also limits detection of multi-session exfiltration chains.
- Correlation currently compares an outbound operation only with earlier `external_content` within the same trace and session; chains of correlations are not transitive.
- Temporal ordering uses stored UTC timestamps; skewed client clocks on agent-reported events can change ordering or prevent correlation. Agent-reported events are not used as correlation sources.

## 14. Privacy implications

- Provenance never stores raw payload values. Field lists, tool names, destinations, resource URIs (userinfo, query, and fragment removed and capped at 512 characters), rules, explanations, ids and classification values are stored. Caller-controlled field names are lowercased, scrubbed with the configured redactor, stripped of control characters and names over 64 characters, sorted, and capped at 64 names per payload.
- Sanitised metadata can still be sensitive in aggregate (for example which tools an agent uses and with which destinations). Access is protected by the same operator sign-in and loopback-by-default listener as the rest of AgentScope.
- Findings reference traffic/event/decision/approval IDs; the evidence inspector loads the existing sanitised traffic records, which are already redacted.
- Agent-reported events are untrusted claims and their raw attributes are not copied into provenance metadata.
- `Store.ProvenanceContains(traceID, needle)` tests assert that raw sentinel values from arguments/responses/agent reports never appear in provenance tables or generated findings.
- Retention removes whole provenance traces after `retention_days`; existing traffic retention is separate. Findings are retained until triaged/removed through the normal findings lifecycle. If source traffic was pruned, the inspector shows that source traffic is unavailable instead of claiming no traffic was linked.

## 15. Synthetic validation lab

The isolated validation lab now has **38 deterministic cases**: the 10 existing cases plus 28 provenance/classification scenarios using fictional data and in-memory stores only. The provenance scenarios cover: rule-based sensitivity/trust, structured field rules, credential field and redaction preservation, deterministic conflict resolution, unknown classification, missing destination, untrusted protected correlation, correlation requirements (shared field names not proximity), agent-reported unverified events, sensitive outbound action states (proposed/blocked/completed), approval interactions, missing approval evidence, incomplete traces and missing metadata/policy decisions, duplicate/idempotent processing, retention and pruning, agent isolation, session isolation, unknown metrics, and analysis coverage.

Run the lab from `/lab` or `POST /api/v1/lab/run`. All 38 cases pass in the Go test suite.

## 16. Measured performance

Measured on the workspace VM: Linux amd64, Intel Xeon E-2386G, Go benchmark `-cpu` default reported as 2 logical CPUs. Numbers below come from actual runs recorded on 2026-12-26. They are not guarantees for other hardware.

### Go benchmarks

Commands:

```bash
go test ./internal/classification -run '^$' -bench . -benchmem -count=3
go test ./internal/provenance -run '^$' -bench 'BenchmarkSyncTraceLarge|BenchmarkGraphQueryLarge|BenchmarkDatabaseGrowth' -benchmem -benchtime=5x -count=3
go test ./internal/provenance -run '^$' -bench 'BenchmarkEnqueueEvent|BenchmarkConcurrentSyncTraces' -benchmem -benchtime=300ms -count=3
go test ./internal/provenance -run '^$' -bench 'BenchmarkGraphQueryLarge|BenchmarkDatabaseGrowth' -benchmem -benchtime=20x -count=3
```

| Benchmark | Workload | Measured result (min–max of 3 runs) |
| --- | --- | --- |
| `BenchmarkClassifyRuleMatch` | Lab config, one tool + fields | 4.7–5.7 µs/op, 224 B/op, 4 allocs/op |
| `BenchmarkClassifyConflictAndFields` | Conflicting rules + 4 fields | 2.6–3.3 µs/op, 1,528 B/op, 13 allocs/op |
| `BenchmarkSyncTraceLarge` | 1 trace, 120 operations (360 stored events); analysis + classification + transactional storage | 0.246–0.269 s/op, 481 nodes/op, 2,367 relationships/op, 23.3 MB/op, ~318k allocs/op |
| `BenchmarkEnqueueEvent` | Non-blocking `NotifyEvent` hand-off across 48 traces | 159–164 ns/op, 24–25 B/op, 1 alloc/op, 0 dropped, 48 traces processed |
| `BenchmarkConcurrentSyncTraces` | Concurrent `SyncTrace` of distinct 4-operation traces, `RunParallel` (2 CPUs) | 6.0–7.5 ms/op wall clock, 352 KB/op, ~5,450 allocs/op |
| `BenchmarkGraphQueryLarge` | Node query (limit 1000) + relationship lookup + analyses for 1 trace | 20.8–24.2 ms/op, 7.2 MB/op, 61,440 allocs/op; graph size 601 nodes, 3,522 relationships |
| `BenchmarkDatabaseGrowth` | Ingest 8-operation traces (33 provenance nodes/trace) into a file-backed SQLite store | 12.5–14.8 ms/op, ~326 KB on-disk growth/trace including SQLite WAL (20 traces: 6.52 MB incremental for 660 nodes), ~895 KB/op allocations, 33 nodes/trace |

Notes:

- The large-trace benchmarks use 120–150 operations alternating read and outbound email calls, which creates many content/operation pairs and therefore a dense correlation graph (2,367–3,522 relationships). This is a stress shape, not typical traffic.
- `BenchmarkDatabaseGrowth` measures file size growth of the database plus its `-wal` file while the connection is open. It includes indexes, WAL frames and page overhead, so it is larger than a compact per-row payload estimate. Absolute size depends on SQLite page cache/checkpoint timing.
- The graph API default page limit is 300 nodes (max 1000); the large-trace benchmark uses limit 1000 to measure the full stress graph. The UI default requests 400 nodes and shows a truncation notice when more exist.

### Browser rendering measurement (large synthetic trace)

A Playwright Chromium run against the built preview server intercepted `GET /api/v1/provenance/graph` with a synthetic response containing **300 nodes and 600 edges across 20 traces** (fictional metadata, mixed sensitivities/trust/confidences and all four evidence types). Time was measured from route fulfilment to all 300 node cards rendered in the DOM (two animation frames), at viewport 1440×1000:

| Run | Nodes rendered | Edges rendered | API response → rendered | Navigation → rendered |
| --- | --- | --- | --- | --- |
| 1 | 300 | 600 | 429 ms | 578 ms |
| 2 | 300 | 600 | 458 ms | 584 ms |
| 3 | 300 | 600 | 408 ms | 552 ms |

No page or console errors occurred during the seeded screenshots or synthetic render runs. This measures DOM render after data arrival, not real-user perceived latency on all hardware; at 300 nodes the fit-to-screen view is dense, and trace/sensitivity filters are the intended way to inspect large graphs.

## 17. Example synthetic investigations

1. **Correlated outbound email (lab: `prov_untrusted_protected_correlation`)** — A fictional `docs.read` returns external content with fields `body, subject`; a later `email.send_email` from the same agent and session uses `body, subject`. The graph shows solid `agent → tool` and `tool → external_content` edges plus a dashed orange `correlated_with` content → outbound tool edge and a dotted `may_reach` content → destination edge. Confidence is low; the finding says correlation is not confirmed transfer.
2. **Blocked sensitive export (seeded demo / lab blocked action state)** — A blocked `crm.export_customers` call shows the tool node with `action_state: blocked`, the policy node with the deny disposition and finding text "blocked" rather than data loss. No completed-action metric is incremented for the blocked call.
3. **Unverified agent report (seeded demo)** — An agent posts a standalone event; the trace shows an `external_content` node with `origin: agent_reported`, confidence low, a dashed `reported_event` edge and an `unverified_provenance_assertion` finding. The Timeline tab shows **Agent reported · unverified**.
4. **Missing evidence (lab: `prov_incomplete_missing_metadata`)** — A tool call without registered metadata and without a policy decision produces unknown sensitivity/trust, an unknown destination ("actual destination unknown"), an incomplete analysis with `missing_tool_metadata` and `missing_policy_decision` reasons, and both `incomplete_security_trace`, `missing_destination_classification` and `unknown_data_classification` findings.
5. **Retention (lab: `prov_retention`)** — After the retention window, old nodes, relationships, classifications, evidence and analyses are removed while the associated finding remains available for review with references to removed provenance; new traces remain intact.
