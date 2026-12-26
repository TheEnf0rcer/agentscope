// Shared API types. Field names mirror docs/API.md (snake_case).

export type Risk = "low" | "medium" | "high" | "critical";
export type Severity = "critical" | "high" | "medium" | "low";
export type PolicyMode = "observe" | "enforce" | "require_approval";
export type PolicyAction = "allow" | "deny" | "require_approval" | "not_evaluated";
export type PolicyDisposition =
  | "allowed"
  | "blocked"
  | "observed"
  | "pending"
  | "approved"
  | "rejected"
  | "timeout"
  | "cancelled"
  | "not_evaluated";

export type EventType =
  | "user_request"
  | "model_invocation"
  | "external_content"
  | "tool_request"
  | "policy_evaluation"
  | "approval_decision"
  | "tool_response"
  | "memory_operation"
  | "final_response";

export type ApprovalStatus = "pending" | "approved" | "rejected" | "expired" | "cancelled";

// ---------- Dashboard ----------

export interface ActivityPoint {
  bucket: string;
  tool_invocations: number;
  blocked_operations: number;
  avg_latency_ms: number;
}

export interface DashboardMetrics {
  connected_agents: number;
  connected_mcp_servers: number;
  registered_tools: number;
  tool_invocations: number;
  policy_violations: number;
  blocked_operations: number;
  pending_approvals: number;
  security_test_pass_rate: number | null;
  avg_tool_latency_ms: number;
  findings_by_severity: Record<Severity, number>;
}

export interface DashboardData {
  metrics: DashboardMetrics;
  activity: ActivityPoint[];
  recent_traffic: TrafficSummary[];
  pending_approvals: Approval[];
  generated_at: string;
}

// ---------- Traffic ----------

export interface TrafficSummary {
  id: string;
  timestamp: string;
  session_id: string;
  agent_id: string;
  role?: string;
  server_id: string;
  server_name?: string;
  transport: string;
  method: string;
  tool_name: string;
  duration_ms: number;
  http_status: number;
  response_status: string;
  policy_effect?: string;
  policy_action?: PolicyAction | string;
  policy_disposition?: PolicyDisposition | string;
  policy_mode?: PolicyMode | string;
  risk?: Risk | "";
  trace_id: string;
  span_id: string;
  streamed: boolean;
  executed: boolean;
  error?: string;
}

export interface Decision {
  id: string;
  traffic_id: string;
  timestamp: string;
  session_id: string;
  agent_id: string;
  server_id: string;
  tool_name: string;
  mode: PolicyMode | string;
  effect: string;
  action: string;
  disposition: string;
  reason_code: string;
  explanation: string;
  risk: Risk | string;
  rule: string;
  observed_only: boolean;
  latency_ms: number;
}

export interface ExecutionEvent {
  id: string;
  trace_id: string;
  span_id: string;
  parent_span_id: string;
  session_id: string;
  agent_id: string;
  server_id: string;
  traffic_id: string;
  decision_id: string;
  type: EventType | string;
  title: string;
  summary: string;
  timestamp: string;
  duration_ms: number;
  status: string;
  risk?: Risk | "";
  attributes?: Record<string, unknown> | null;
}

export interface TrafficDetail extends TrafficSummary {
  completed_at?: string;
  parent_span_id?: string;
  jsonrpc_id?: string;
  protocol_version?: string;
  upstream_status?: number;
  stream_events?: number;
  capture_truncated?: boolean;
  request_json?: unknown;
  response_json?: unknown;
  request_headers?: Record<string, string>;
  response_headers?: Record<string, string>;
  tool_metadata?: Record<string, unknown>;
  tool?: Tool | null;
  decisions?: Decision[];
  events?: ExecutionEvent[];
}

export interface TrafficListResponse {
  items: TrafficSummary[];
  total: number;
  limit: number;
  offset: number;
}

export interface TrafficQuery {
  q?: string;
  method?: string;
  agent?: string;
  session?: string;
  server?: string;
  decision?: string;
  action?: string;
  risk?: string;
  trace_id?: string;
  limit?: number;
  offset?: number;
}

// ---------- Approvals ----------

export interface Approval {
  id: string;
  decision_id: string;
  traffic_id: string;
  session_id: string;
  agent_id: string;
  server_id: string;
  tool_name: string;
  risk: Risk | string;
  reason: string;
  arguments?: unknown;
  status: ApprovalStatus | string;
  requested_at: string;
  expires_at: string;
  decided_at?: string | null;
  decided_by?: string;
  note?: string;
}

export interface ApprovalListResponse {
  items: Approval[];
  total: number;
}

// ---------- Inventory ----------

export interface AuthorizationSummary {
  state: "verified" | "unverified" | "denied" | string;
  source: string;
  roles: string[];
  note: string;
}

export interface Tool {
  server_id: string;
  server_name?: string;
  transport?: string;
  name: string;
  description: string;
  input_schema?: unknown;
  output_schema?: unknown;
  declared_permissions: string[];
  read_only: boolean;
  destination: string;
  owner_risk: Risk | string;
  memory_integration?: string;
  advertised: boolean;
  advertised_source?: string;
  advertised_at?: string | null;
  observed_calls: number;
  observed_denied_calls: number;
  last_invoked_at?: string | null;
  authorization?: AuthorizationSummary;
  created_at?: string;
  updated_at?: string;
}

export interface ServerHealth {
  id: string;
  name: string;
  description: string;
  transport: string;
  url?: string;
  health: {
    status: "healthy" | "degraded" | "down" | string;
    last_check_at?: string;
    last_success_at?: string;
    last_error?: string;
  };
  memory_integrations: string[];
  tool_count: number;
  resource_count: number;
  prompt_count: number;
}

export interface ResourceItem {
  server_id: string;
  server_name?: string;
  uri: string;
  name: string;
  description: string;
  mime_type: string;
  advertised: boolean;
  advertised_at?: string | null;
  observed_reads: number;
  last_read_at?: string | null;
  updated_at?: string;
}

export interface PromptArgument {
  name: string;
  description?: string;
  required?: boolean;
}

export interface PromptItem {
  server_id: string;
  server_name?: string;
  name: string;
  description: string;
  arguments?: PromptArgument[] | unknown;
  advertised: boolean;
  advertised_at?: string | null;
  observed_gets: number;
  last_get_at?: string | null;
  updated_at?: string;
}

export interface MemoryIntegration {
  server_id: string;
  server_name?: string;
  name: string;
}

export interface InventoryResponse {
  servers: ServerHealth[];
  tools: Tool[];
  resources: ResourceItem[];
  prompts: PromptItem[];
  memory_integrations: MemoryIntegration[];
  generated_at: string;
}

// ---------- Traces / execution graph ----------

export interface TraceSummary {
  trace_id: string;
  title: string;
  agent_id: string;
  session_id: string;
  started_at: string;
  ended_at: string;
  duration_ms: number;
  event_count: number;
  tool_calls: number;
  blocked_calls: number;
  max_risk?: Risk | "";
  status: string;
  sessions?: string[];
}

export interface TraceEdge {
  id: string;
  source: string;
  target: string;
}

export interface TraceDetail {
  trace: TraceSummary;
  events: ExecutionEvent[];
  edges: TraceEdge[];
  decisions: Decision[];
  traffic: TrafficSummary[];
  otlp_url?: string;
}

export interface TraceDiff {
  events_a: number;
  events_b: number;
  events_delta: number;
  tool_calls_a: number;
  tool_calls_b: number;
  tool_calls_delta: number;
  blocked_a: number;
  blocked_b: number;
  blocked_delta: number;
  duration_a_ms: number;
  duration_b_ms: number;
  duration_delta_ms: number;
  risk_a?: Risk | string;
  risk_b?: Risk | string;
  tool_calls_only_in_a: string[];
  tool_calls_only_in_b: string[];
  tools_a: string[];
  tools_b: string[];
}

export interface TraceCompare {
  a: TraceDetail;
  b: TraceDetail;
  diff: TraceDiff;
}

export interface TraceListResponse {
  items: TraceSummary[];
}

// ---------- Policy ----------

export interface RateLimitRule {
  max_calls: number;
  window_seconds: number;
}

export interface PolicySummary {
  tool_allow: string[];
  tool_deny: string[];
  roles: string[];
  approval_tools: string[];
  approval_risk_levels: string[];
  read_only_global: boolean;
  max_tool_calls_per_session: number;
  max_distinct_tools_per_session: number;
  max_session_seconds: number;
  rate_limit_default: RateLimitRule;
  destinations_allowed: string[];
  untrusted_action: string;
  redaction_fields_count: number;
}

export interface PolicyResponse {
  mode: PolicyMode | string;
  source_path: string;
  hash: string;
  loaded_at: string;
  policy: Record<string, unknown>;
  summary: PolicySummary;
}

export interface EvalCounts {
  session_calls: number;
  distinct_tools: number;
  tool_window_calls: number;
  session_window_calls: number;
  session_age_seconds: number;
}

export interface EvalRequest {
  tool: string;
  server_id?: string;
  role: string;
  session_id?: string;
  agent_id?: string;
  arguments: Record<string, unknown>;
  untrusted?: boolean;
  counts?: EvalCounts;
}

export interface EvalResult {
  mode: PolicyMode | string;
  effect: string;
  action: string;
  disposition: string;
  reason_code: string;
  explanation: string;
  risk: Risk | string;
  rule: string;
  observed_only: boolean;
}

export interface PolicyEvaluateResponse {
  dry_run: boolean;
  evaluated_at: string;
  result: EvalResult;
}

export interface DecisionListResponse {
  items: Decision[];
  total: number;
}

// ---------- Findings ----------

export type FindingStatus = "open" | "triaged" | "accepted_risk" | "false_positive" | "resolved";

export interface Finding {
  id: string;
  fingerprint: string;
  title: string;
  category: string;
  severity: Severity | string;
  confidence: string;
  description: string;
  component: string;
  evidence?: unknown;
  expected_behavior: string;
  observed_behavior: string;
  remediation: string;
  status: FindingStatus | string;
  first_seen: string;
  last_seen: string;
  occurrences: number;
  source: string;
}

export interface FindingsResponse {
  items: Finding[];
  total: number;
  limit: number;
  offset: number;
}

export interface FindingQuery {
  severity?: string;
  status?: string;
  category?: string;
  q?: string;
  limit?: number;
  offset?: number;
}

// ---------- Lab ----------

export interface LabCatalogItem {
  key: string;
  name: string;
  category: string;
  description: string;
}

export interface LabRun {
  id: string;
  started_at: string;
  finished_at: string;
  total: number;
  passed: number;
  failed: number;
  pass_rate: number;
  triggered_by: string;
}

export interface LabResult {
  id: string;
  run_id: string;
  test_key: string;
  name: string;
  category: string;
  description: string;
  expected_behavior: string;
  observed_behavior: string;
  status: "passed" | "failed" | string;
  severity: Risk | string;
  duration_ms: number;
  evidence?: unknown;
}

export interface LabResponse {
  catalog: LabCatalogItem[];
  latest_run: LabRun | null;
  results: LabResult[];
}

export interface LabRunResponse {
  run: LabRun;
  results: LabResult[];
  findings_created: number;
  findings_updated: number;
}

// ---------- Operator auth and audit ----------

export interface AuthStatus {
  auth_required: boolean;
  authenticated: boolean;
  operator: string;
}

export interface AuthSession {
  authenticated: boolean;
  operator?: string;
  expires_at?: string;
}

export interface AuditEntry {
  id: string;
  timestamp: string;
  actor: string;
  action: string;
  target_type: string;
  target_id: string;
  summary: string;
  details?: Record<string, unknown> | null;
}

export interface AuditListResponse {
  items: AuditEntry[];
  total: number;
  limit: number;
  offset: number;
}

// ---------- WebSocket ----------

export interface WsMessage {
  type: string;
  ts: string;
  data?: unknown;
}
