// Package domain contains the shared data model for AgentScope.
// JSON tags match docs/API.md. Database code stores these values as portable SQL values.
package domain

import (
	"encoding/json"
	"strings"
	"time"
)

const Version = "0.1.0"

// Operating modes.
const (
	ModeObserve        = "observe"
	ModeEnforce        = "enforce"
	ModeRequireApprove = "require_approval"
)

// Risk levels.
const (
	RiskLow      = "low"
	RiskMedium   = "medium"
	RiskHigh     = "high"
	RiskCritical = "critical"
)

// Finding statuses.
const (
	FindingOpen         = "open"
	FindingTriaged      = "triaged"
	FindingAcceptedRisk = "accepted_risk"
	FindingFalsePos     = "false_positive"
	FindingResolved     = "resolved"
)

// Policy effects and actions.
const (
	EffectAllow           = "allow"
	EffectDeny            = "deny"
	EffectRequireApproval = "require_approval"
	EffectNotEvaluated    = "not_evaluated"
)

// Dispositions.
const (
	DispAllowed      = "allowed"
	DispBlocked      = "blocked"
	DispObserved     = "observed"
	DispPending      = "pending"
	DispApproved     = "approved"
	DispRejected     = "rejected"
	DispTimeout      = "timeout"
	DispCancelled    = "cancelled"
	DispNotEvaluated = "not_evaluated"
)

// Approval statuses.
const (
	ApprovalPending   = "pending"
	ApprovalApproved  = "approved"
	ApprovalRejected  = "rejected"
	ApprovalExpired   = "expired"
	ApprovalCancelled = "cancelled"
)

// Response statuses.
const (
	RespPending        = "pending"
	RespOK             = "ok"
	RespRPCError       = "rpc_error"
	RespPolicyBlocked  = "policy_blocked"
	RespApprovalDenied = "approval_denied"
	RespUpstreamError  = "upstream_error"
	RespCancelled      = "cancelled"
)

// Observable event types. Private model reasoning is intentionally not a type.
const (
	EventUserRequest      = "user_request"
	EventModelInvocation  = "model_invocation"
	EventExternalContent  = "external_content"
	EventToolRequest      = "tool_request"
	EventPolicyEvaluation = "policy_evaluation"
	EventApprovalDecision = "approval_decision"
	EventToolResponse     = "tool_response"
	EventMemoryOperation  = "memory_operation"
	EventFinalResponse    = "final_response"
)

// EventTypes returns all allowed observable event types.
func EventTypes() []string {
	return []string{
		EventUserRequest, EventModelInvocation, EventExternalContent, EventToolRequest,
		EventPolicyEvaluation, EventApprovalDecision, EventToolResponse, EventMemoryOperation, EventFinalResponse,
	}
}

// ValidEventType reports whether t is a supported observable event type.
func ValidEventType(t string) bool {
	for _, v := range EventTypes() {
		if v == t {
			return true
		}
	}
	return false
}

// ValidRisk reports whether r is a risk level.
func ValidRisk(r string) bool {
	return r == RiskLow || r == RiskMedium || r == RiskHigh || r == RiskCritical
}

// RiskRank returns an ordering value for risk levels.
func RiskRank(r string) int {
	switch r {
	case RiskLow:
		return 1
	case RiskMedium:
		return 2
	case RiskHigh:
		return 3
	case RiskCritical:
		return 4
	default:
		return 0
	}
}

// MaxRisk returns the higher of two risk levels.
func MaxRisk(a, b string) string {
	if RiskRank(b) > RiskRank(a) {
		return b
	}
	return a
}

// ValidFindingStatus reports whether s is a valid finding status.
func ValidFindingStatus(s string) bool {
	switch s {
	case FindingOpen, FindingTriaged, FindingAcceptedRisk, FindingFalsePos, FindingResolved:
		return true
	}
	return false
}

// ValidSeverity reports whether s is a finding severity.
func ValidSeverity(s string) bool { return ValidRisk(s) }

// ValidMode reports whether m is a policy mode.
func ValidMode(m string) bool {
	return m == ModeObserve || m == ModeEnforce || m == ModeRequireApprove
}

// Agent is an observed agent identity.
type Agent struct {
	ID           string    `json:"id"`
	Name         string    `json:"name"`
	FirstSeen    time.Time `json:"first_seen"`
	LastSeen     time.Time `json:"last_seen"`
	SessionCount int       `json:"session_count"`
}

// AgentSummary is used by internal queries.
type AgentSummary struct {
	ID           string    `json:"id"`
	Name         string    `json:"name"`
	LastSeen     time.Time `json:"last_seen"`
	SessionCount int       `json:"session_count"`
}

// Session is an AgentScope logical session.
type Session struct {
	ID        string    `json:"id"`
	AgentID   string    `json:"agent_id"`
	Role      string    `json:"role"`
	FirstSeen time.Time `json:"first_seen"`
	LastSeen  time.Time `json:"last_seen"`
	ToolCalls int       `json:"tool_calls"`
	Status    string    `json:"status"`
}

// Traffic is the full stored record for one proxied call.
type Traffic struct {
	ID                string            `json:"id"`
	Timestamp         time.Time         `json:"timestamp"`
	CompletedAt       *time.Time        `json:"completed_at,omitempty"`
	SessionID         string            `json:"session_id"`
	AgentID           string            `json:"agent_id"`
	Role              string            `json:"role,omitempty"`
	ServerID          string            `json:"server_id"`
	Transport         string            `json:"transport"`
	Method            string            `json:"method"`
	ToolName          string            `json:"tool_name"`
	TraceID           string            `json:"trace_id"`
	SpanID            string            `json:"span_id"`
	ParentSpanID      string            `json:"parent_span_id,omitempty"`
	JSONRPCID         string            `json:"jsonrpc_id,omitempty"`
	ProtocolVersion   string            `json:"protocol_version,omitempty"`
	IsToolCall        bool              `json:"-"`
	Executed          bool              `json:"executed"`
	HTTPStatus        int               `json:"http_status"`
	UpstreamStatus    int               `json:"upstream_status,omitempty"`
	ResponseStatus    string            `json:"response_status"`
	DurationMS        int64             `json:"duration_ms"`
	Streamed          bool              `json:"streamed"`
	StreamEvents      int               `json:"stream_events,omitempty"`
	PolicyEffect      string            `json:"policy_effect"`
	PolicyAction      string            `json:"policy_action"`
	PolicyDisposition string            `json:"policy_disposition"`
	PolicyMode        string            `json:"policy_mode"`
	Risk              string            `json:"risk"`
	RequestJSON       json.RawMessage   `json:"request_json,omitempty"`
	ResponseJSON      json.RawMessage   `json:"response_json,omitempty"`
	RequestHeaders    map[string]string `json:"request_headers,omitempty"`
	ResponseHeaders   map[string]string `json:"response_headers,omitempty"`
	ToolMetadata      json.RawMessage   `json:"tool_metadata,omitempty"`
	Error             string            `json:"error,omitempty"`
	CaptureTruncated  bool              `json:"capture_truncated,omitempty"`
}

// TrafficFilter controls traffic queries and exports.
type TrafficFilter struct {
	Q        string
	Method   string
	Agent    string
	Session  string
	Server   string
	Decision string
	Action   string
	Risk     string
	TraceID  string
	Limit    int
	Offset   int
}

// TrafficSummary is the list view of a traffic record.
type TrafficSummary struct {
	ID                string    `json:"id"`
	Timestamp         time.Time `json:"timestamp"`
	SessionID         string    `json:"session_id"`
	AgentID           string    `json:"agent_id"`
	Role              string    `json:"role,omitempty"`
	ServerID          string    `json:"server_id"`
	ServerName        string    `json:"server_name"`
	Transport         string    `json:"transport"`
	Method            string    `json:"method"`
	ToolName          string    `json:"tool_name"`
	DurationMS        int64     `json:"duration_ms"`
	HTTPStatus        int       `json:"http_status"`
	ResponseStatus    string    `json:"response_status"`
	PolicyEffect      string    `json:"policy_effect"`
	PolicyAction      string    `json:"policy_action"`
	PolicyDisposition string    `json:"policy_disposition"`
	PolicyMode        string    `json:"policy_mode"`
	Risk              string    `json:"risk"`
	TraceID           string    `json:"trace_id"`
	SpanID            string    `json:"span_id"`
	Streamed          bool      `json:"streamed"`
	Executed          bool      `json:"executed"`
	Error             string    `json:"error"`
}

// Summary converts full traffic into its API list view.
func (t Traffic) Summary(serverName string) TrafficSummary {
	return TrafficSummary{
		ID: t.ID, Timestamp: t.Timestamp, SessionID: t.SessionID, AgentID: t.AgentID, Role: t.Role,
		ServerID: t.ServerID, ServerName: serverName, Transport: t.Transport, Method: t.Method, ToolName: t.ToolName,
		DurationMS: t.DurationMS, HTTPStatus: t.HTTPStatus, ResponseStatus: t.ResponseStatus,
		PolicyEffect: t.PolicyEffect, PolicyAction: t.PolicyAction, PolicyDisposition: t.PolicyDisposition,
		PolicyMode: t.PolicyMode, Risk: t.Risk, TraceID: t.TraceID, SpanID: t.SpanID,
		Streamed: t.Streamed, Executed: t.Executed, Error: t.Error,
	}
}

// TrafficDetail is the API inspector view of one traffic record.
type TrafficDetail struct {
	TrafficSummary
	CompletedAt      *time.Time        `json:"completed_at,omitempty"`
	ParentSpanID     string            `json:"parent_span_id,omitempty"`
	JSONRPCID        string            `json:"jsonrpc_id,omitempty"`
	ProtocolVersion  string            `json:"protocol_version,omitempty"`
	UpstreamStatus   int               `json:"upstream_status,omitempty"`
	StreamEvents     int               `json:"stream_events,omitempty"`
	CaptureTruncated bool              `json:"capture_truncated"`
	RequestJSON      json.RawMessage   `json:"request_json"`
	ResponseJSON     json.RawMessage   `json:"response_json"`
	RequestHeaders   map[string]string `json:"request_headers"`
	ResponseHeaders  map[string]string `json:"response_headers"`
	ToolMetadata     json.RawMessage   `json:"tool_metadata"`
	Tool             *Tool             `json:"tool"`
	Decisions        []Decision        `json:"decisions"`
	Events           []Event           `json:"events"`
}

// Decision is one stored policy decision.
type Decision struct {
	ID           string    `json:"id"`
	TrafficID    string    `json:"traffic_id"`
	Timestamp    time.Time `json:"timestamp"`
	SessionID    string    `json:"session_id"`
	AgentID      string    `json:"agent_id"`
	ServerID     string    `json:"server_id"`
	ToolName     string    `json:"tool_name"`
	Mode         string    `json:"mode"`
	Effect       string    `json:"effect"`
	Action       string    `json:"action"`
	Disposition  string    `json:"disposition"`
	ReasonCode   string    `json:"reason_code"`
	Explanation  string    `json:"explanation"`
	Risk         string    `json:"risk"`
	Rule         string    `json:"rule"`
	ObservedOnly bool      `json:"observed_only"`
	LatencyMS    int64     `json:"latency_ms"`
}

// DecisionFilter controls decision queries.
type DecisionFilter struct {
	SessionID string
	Tool      string
	Effect    string
	Limit     int
	Offset    int
}

// Approval is a human approval request for a pending tool call.
type Approval struct {
	ID          string          `json:"id"`
	DecisionID  string          `json:"decision_id"`
	TrafficID   string          `json:"traffic_id"`
	SessionID   string          `json:"session_id"`
	AgentID     string          `json:"agent_id"`
	ServerID    string          `json:"server_id"`
	ToolName    string          `json:"tool_name"`
	Risk        string          `json:"risk"`
	Reason      string          `json:"reason"`
	Arguments   json.RawMessage `json:"arguments"`
	Status      string          `json:"status"`
	RequestedAt time.Time       `json:"requested_at"`
	ExpiresAt   time.Time       `json:"expires_at"`
	DecidedAt   *time.Time      `json:"decided_at,omitempty"`
	DecidedBy   string          `json:"decided_by"`
	Note        string          `json:"note"`
}

// ApprovalFilter controls approval queries.
type ApprovalFilter struct {
	Status string
	Limit  int
}

// Audit action names recorded for operator actions.
const (
	AuditLogin              = "auth.login"
	AuditLogout             = "auth.logout"
	AuditApprovalApproved   = "approval.approved"
	AuditApprovalRejected   = "approval.rejected"
	AuditPolicyReloaded     = "policy.reloaded"
	AuditPolicyReloadFailed = "policy.reload_failed"
)

// AuditEntry records who did what to an operator-controlled object: approvals,
// policy reloads, and operator sign-in events.
type AuditEntry struct {
	ID         string          `json:"id"`
	Timestamp  time.Time       `json:"timestamp"`
	Actor      string          `json:"actor"`
	Action     string          `json:"action"`
	TargetType string          `json:"target_type"`
	TargetID   string          `json:"target_id"`
	Summary    string          `json:"summary"`
	Details    json.RawMessage `json:"details"`
}

// AuditFilter controls audit log queries.
type AuditFilter struct {
	Action string
	Actor  string
	Limit  int
	Offset int
}

// AuthorizationInfo is the policy-derived authorization view for a tool.
type AuthorizationInfo struct {
	State  string   `json:"state"`
	Source string   `json:"source"`
	Roles  []string `json:"roles"`
	Note   string   `json:"note"`
}

// Tool is an inventory entry. Some fields are joined views filled by the inventory service.
type Tool struct {
	ServerID            string             `json:"server_id"`
	ServerName          string             `json:"server_name"`
	Transport           string             `json:"transport"`
	Name                string             `json:"name"`
	Description         string             `json:"description"`
	InputSchema         json.RawMessage    `json:"input_schema"`
	OutputSchema        json.RawMessage    `json:"-"` // kept for completeness, not part of API contract
	Source              string             `json:"-"`
	Advertised          bool               `json:"advertised"`
	AdvertisedSource    string             `json:"advertised_source"`
	AdvertisedAt        *time.Time         `json:"advertised_at,omitempty"`
	DeclaredPermissions []string           `json:"declared_permissions"`
	ReadOnly            bool               `json:"read_only"`
	Destination         string             `json:"destination"`
	OwnerRisk           string             `json:"owner_risk"`
	MemoryIntegration   string             `json:"memory_integration"`
	ObservedCalls       int                `json:"observed_calls"`
	ObservedDeniedCalls int                `json:"observed_denied_calls"`
	LastInvokedAt       *time.Time         `json:"last_invoked_at,omitempty"`
	Authorization       *AuthorizationInfo `json:"authorization,omitempty"`
	CreatedAt           time.Time          `json:"created_at"`
	UpdatedAt           time.Time          `json:"updated_at"`
}

// Resource is an advertised or configured MCP resource.
type Resource struct {
	ServerID      string     `json:"server_id"`
	ServerName    string     `json:"server_name"`
	URI           string     `json:"uri"`
	Name          string     `json:"name"`
	Description   string     `json:"description"`
	MIMEType      string     `json:"mime_type"`
	Advertised    bool       `json:"advertised"`
	AdvertisedAt  *time.Time `json:"advertised_at,omitempty"`
	ObservedReads int        `json:"observed_reads"`
	LastReadAt    *time.Time `json:"last_read_at,omitempty"`
	UpdatedAt     time.Time  `json:"updated_at"`
}

// Prompt is an advertised or configured MCP prompt.
type Prompt struct {
	ServerID     string          `json:"server_id"`
	ServerName   string          `json:"server_name"`
	Name         string          `json:"name"`
	Description  string          `json:"description"`
	Arguments    json.RawMessage `json:"arguments"`
	Advertised   bool            `json:"advertised"`
	AdvertisedAt *time.Time      `json:"advertised_at,omitempty"`
	ObservedGets int             `json:"observed_gets"`
	LastGetAt    *time.Time      `json:"last_get_at,omitempty"`
	UpdatedAt    time.Time       `json:"updated_at"`
}

// MemoryIntegration is a configured memory integration on a server.
type MemoryIntegration struct {
	ServerID   string `json:"server_id"`
	ServerName string `json:"server_name"`
	Name       string `json:"name"`
}

// Health describes the connection state of an MCP server.
type Health struct {
	Status        string     `json:"status"`
	LastCheckAt   time.Time  `json:"last_check_at"`
	LastSuccessAt *time.Time `json:"last_success_at,omitempty"`
	LastError     string     `json:"last_error"`
}

// ServerHealth is the API view of a configured MCP server.
type ServerHealth struct {
	ID                 string   `json:"id"`
	Name               string   `json:"name"`
	Description        string   `json:"description"`
	Transport          string   `json:"transport"`
	URL                string   `json:"url"`
	Health             Health   `json:"health"`
	MemoryIntegrations []string `json:"memory_integrations"`
	ToolCount          int      `json:"tool_count"`
	ResourceCount      int      `json:"resource_count"`
	PromptCount        int      `json:"prompt_count"`
}

// Inventory is the complete inventory API response.
type Inventory struct {
	Servers            []ServerHealth      `json:"servers"`
	Tools              []Tool              `json:"tools"`
	Resources          []Resource          `json:"resources"`
	Prompts            []Prompt            `json:"prompts"`
	MemoryIntegrations []MemoryIntegration `json:"memory_integrations"`
	GeneratedAt        time.Time           `json:"generated_at"`
}

// Event is an observable execution event.
type Event struct {
	ID           string          `json:"id"`
	TraceID      string          `json:"trace_id"`
	SpanID       string          `json:"span_id"`
	ParentSpanID string          `json:"parent_span_id"`
	SessionID    string          `json:"session_id"`
	AgentID      string          `json:"agent_id"`
	ServerID     string          `json:"server_id"`
	TrafficID    string          `json:"traffic_id"`
	DecisionID   string          `json:"decision_id"`
	Type         string          `json:"type"`
	Title        string          `json:"title"`
	Summary      string          `json:"summary"`
	Timestamp    time.Time       `json:"timestamp"`
	DurationMS   int64           `json:"duration_ms"`
	Status       string          `json:"status"`
	Risk         string          `json:"risk"`
	Attributes   json.RawMessage `json:"attributes"`
}

// EventInput is the agent ingest shape.
type EventInput struct {
	TraceID      string          `json:"trace_id"`
	SpanID       string          `json:"span_id"`
	ParentSpanID string          `json:"parent_span_id"`
	SessionID    string          `json:"session_id"`
	AgentID      string          `json:"agent_id"`
	ServerID     string          `json:"server_id"`
	TrafficID    string          `json:"traffic_id"`
	DecisionID   string          `json:"decision_id"`
	Type         string          `json:"type"`
	Title        string          `json:"title"`
	Summary      string          `json:"summary"`
	Timestamp    time.Time       `json:"timestamp"`
	DurationMS   int64           `json:"duration_ms"`
	Status       string          `json:"status"`
	Risk         string          `json:"risk"`
	Attributes   json.RawMessage `json:"attributes"`
}

// TraceSummary is the derived summary of a trace.
type TraceSummary struct {
	TraceID      string    `json:"trace_id"`
	Title        string    `json:"title"`
	AgentID      string    `json:"agent_id"`
	SessionID    string    `json:"session_id"`
	StartedAt    time.Time `json:"started_at"`
	EndedAt      time.Time `json:"ended_at"`
	DurationMS   int64     `json:"duration_ms"`
	EventCount   int       `json:"event_count"`
	ToolCalls    int       `json:"tool_calls"`
	BlockedCalls int       `json:"blocked_calls"`
	MaxRisk      string    `json:"max_risk"`
	Status       string    `json:"status"`
	Sessions     []string  `json:"sessions"`
}

// TraceEdge connects a parent span to a child span.
type TraceEdge struct {
	ID     string `json:"id"`
	Source string `json:"source"`
	Target string `json:"target"`
}

// TraceDetail is the full graph for one trace.
type TraceDetail struct {
	Trace     TraceSummary     `json:"trace"`
	Events    []Event          `json:"events"`
	Edges     []TraceEdge      `json:"edges"`
	Decisions []Decision       `json:"decisions"`
	Traffic   []TrafficSummary `json:"traffic"`
	OTLPURL   string           `json:"otlp_url"`
}

// TraceDiff compares two traces.
type TraceDiff struct {
	EventsA          int      `json:"events_a"`
	EventsB          int      `json:"events_b"`
	EventsDelta      int      `json:"events_delta"`
	ToolCallsA       int      `json:"tool_calls_a"`
	ToolCallsB       int      `json:"tool_calls_b"`
	ToolCallsDelta   int      `json:"tool_calls_delta"`
	BlockedA         int      `json:"blocked_a"`
	BlockedB         int      `json:"blocked_b"`
	BlockedDelta     int      `json:"blocked_delta"`
	DurationAMS      int64    `json:"duration_a_ms"`
	DurationBMS      int64    `json:"duration_b_ms"`
	DurationDeltaMS  int64    `json:"duration_delta_ms"`
	RiskA            string   `json:"risk_a"`
	RiskB            string   `json:"risk_b"`
	ToolCallsOnlyInA []string `json:"tool_calls_only_in_a"`
	ToolCallsOnlyInB []string `json:"tool_calls_only_in_b"`
	ToolsA           []string `json:"tools_a"`
	ToolsB           []string `json:"tools_b"`
}

// TraceCompare is the API comparison response.
type TraceCompare struct {
	A    TraceDetail `json:"a"`
	B    TraceDetail `json:"b"`
	Diff TraceDiff   `json:"diff"`
}

// Finding is a deduplicated security finding.
type Finding struct {
	ID               string          `json:"id"`
	Fingerprint      string          `json:"fingerprint"`
	Title            string          `json:"title"`
	Category         string          `json:"category"`
	Severity         string          `json:"severity"`
	Confidence       string          `json:"confidence"`
	Description      string          `json:"description"`
	Component        string          `json:"component"`
	Evidence         json.RawMessage `json:"evidence"`
	ExpectedBehavior string          `json:"expected_behavior"`
	ObservedBehavior string          `json:"observed_behavior"`
	Remediation      string          `json:"remediation"`
	Status           string          `json:"status"`
	FirstSeen        time.Time       `json:"first_seen"`
	LastSeen         time.Time       `json:"last_seen"`
	Occurrences      int             `json:"occurrences"`
	Source           string          `json:"source"`
}

// FindingFilter controls finding queries.
type FindingFilter struct {
	Severity string
	Status   string
	Category string
	Q        string
	Limit    int
	Offset   int
}

// LabRun summarizes one lab execution.
type LabRun struct {
	ID          string    `json:"id"`
	StartedAt   time.Time `json:"started_at"`
	FinishedAt  time.Time `json:"finished_at"`
	Total       int       `json:"total"`
	Passed      int       `json:"passed"`
	Failed      int       `json:"failed"`
	PassRate    float64   `json:"pass_rate"`
	TriggeredBy string    `json:"triggered_by"`
}

// LabResult is one test outcome.
type LabResult struct {
	ID               string          `json:"id"`
	RunID            string          `json:"run_id"`
	TestKey          string          `json:"test_key"`
	Name             string          `json:"name"`
	Category         string          `json:"category"`
	Description      string          `json:"description"`
	ExpectedBehavior string          `json:"expected_behavior"`
	ObservedBehavior string          `json:"observed_behavior"`
	Status           string          `json:"status"`
	Severity         string          `json:"severity"`
	DurationMS       int64           `json:"duration_ms"`
	Evidence         json.RawMessage `json:"evidence"`
}

// LabCatalogEntry describes a lab test before a run.
type LabCatalogEntry struct {
	Key         string `json:"key"`
	Name        string `json:"name"`
	Category    string `json:"category"`
	Description string `json:"description"`
}

// LabResponse is returned by GET /api/v1/lab.
type LabResponse struct {
	Catalog   []LabCatalogEntry `json:"catalog"`
	LatestRun *LabRun           `json:"latest_run"`
	Results   []LabResult       `json:"results"`
}

// EvalCounts are counters used by the policy engine.
type EvalCounts struct {
	SessionCalls       int  `json:"session_calls"`
	DistinctTools      int  `json:"distinct_tools"`
	ToolWindowCalls    int  `json:"tool_window_calls"`
	SessionWindowCalls int  `json:"session_window_calls"`
	SessionAgeSeconds  int  `json:"session_age_seconds"`
	ToolSessionCalls   int  `json:"tool_session_calls"`
	ToolSeen           bool `json:"tool_seen"`
}

// EvalCountQuery tells the store how to count executed calls for policy evaluation.
type EvalCountQuery struct {
	SessionID        string
	ToolName         string
	Now              time.Time
	WindowSeconds    int
	SessionStartedAt time.Time
}

// DashboardCounts holds raw database counts used to build dashboard metrics.
type DashboardCounts struct {
	ConnectedAgents    int
	RegisteredTools    int
	ToolInvocations    int
	PolicyViolations   int
	BlockedOperations  int
	PendingApprovals   int
	AvgLatencyMS       float64
	FindingsBySeverity map[string]int
}

// ActivityBucket is one bucket of the dashboard activity series.
type ActivityBucket struct {
	Bucket            time.Time `json:"bucket"`
	ToolInvocations   int       `json:"tool_invocations"`
	BlockedOperations int       `json:"blocked_operations"`
	AvgLatencyMS      float64   `json:"avg_latency_ms"`
}

// DashboardMetrics is the metrics object in the dashboard response.
type DashboardMetrics struct {
	ConnectedAgents      int            `json:"connected_agents"`
	ConnectedMCPServers  int            `json:"connected_mcp_servers"`
	RegisteredTools      int            `json:"registered_tools"`
	ToolInvocations      int            `json:"tool_invocations"`
	PolicyViolations     int            `json:"policy_violations"`
	BlockedOperations    int            `json:"blocked_operations"`
	PendingApprovals     int            `json:"pending_approvals"`
	SecurityTestPassRate *float64       `json:"security_test_pass_rate"`
	AvgToolLatencyMS     float64        `json:"avg_tool_latency_ms"`
	FindingsBySeverity   map[string]int `json:"findings_by_severity"`
}

// DashboardResponse is returned by GET /api/v1/dashboard.
type DashboardResponse struct {
	Metrics          DashboardMetrics `json:"metrics"`
	Activity         []ActivityBucket `json:"activity"`
	RecentTraffic    []TrafficSummary `json:"recent_traffic"`
	PendingApprovals []Approval       `json:"pending_approvals"`
	GeneratedAt      time.Time        `json:"generated_at"`
}

// RawOrNull returns raw JSON or null when empty.
func RawOrNull(raw json.RawMessage) json.RawMessage {
	if len(strings.TrimSpace(string(raw))) == 0 {
		return json.RawMessage("null")
	}
	return raw
}

// NormalizeRisk returns a valid risk or the fallback.
func NormalizeRisk(r, fallback string) string {
	r = strings.ToLower(strings.TrimSpace(r))
	if ValidRisk(r) {
		return r
	}
	return fallback
}
