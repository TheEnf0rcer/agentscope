// Package engine is the shared execution pipeline used by the MCP proxy, the HTTP tool
// gateway, and integration tests. Protocol handling stays outside this package.
package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/TheEnf0rcer/agentscope/internal/approval"
	"github.com/TheEnf0rcer/agentscope/internal/config"
	"github.com/TheEnf0rcer/agentscope/internal/domain"
	"github.com/TheEnf0rcer/agentscope/internal/events"
	"github.com/TheEnf0rcer/agentscope/internal/ids"
	"github.com/TheEnf0rcer/agentscope/internal/inventory"
	"github.com/TheEnf0rcer/agentscope/internal/policy"
	"github.com/TheEnf0rcer/agentscope/internal/redact"
	"github.com/TheEnf0rcer/agentscope/internal/registry"
	"github.com/TheEnf0rcer/agentscope/internal/store"
	"github.com/TheEnf0rcer/agentscope/internal/tracing"
)

// Engine coordinates policy, approvals, traffic capture, events, and broadcasts.
type Engine struct {
	st        store.Store
	pol       *policy.Engine
	cfg       *config.Config
	hub       *events.Hub
	gate      *approval.Gate
	red       *redact.Live
	reg       *registry.Service
	nowFunc   func() time.Time
	eventHook func(domain.Event)
}

// New creates an execution engine.
func New(st store.Store, pol *policy.Engine, cfg *config.Config, hub *events.Hub, gate *approval.Gate) *Engine {
	return &Engine{
		st: st, pol: pol, cfg: cfg, hub: hub, gate: gate,
		red:     redact.NewLive(pol.Redactor()),
		nowFunc: func() time.Time { return time.Now().UTC() },
	}
}

// SetRegistry wires the agent registry so approved calls can be revalidated against
// current agent status, role, and credential state before execution.
func (e *Engine) SetRegistry(reg *registry.Service) { e.reg = reg }

// SetEventHook registers a non-blocking observer for newly created or updated events.
// Provenance tracking uses it; handlers must not block inside the hook.
func (e *Engine) SetEventHook(fn func(domain.Event)) { e.eventHook = fn }

func (e *Engine) publishEvent(ev domain.Event) {
	e.hub.Publish("event.created", ev)
	if e.eventHook != nil {
		e.eventHook(ev)
	}
}

// Redactor returns the live redactor (swapped on policy reload).
func (e *Engine) Redactor() *redact.Live { return e.red }

// Policy returns the policy engine.
func (e *Engine) Policy() *policy.Engine { return e.pol }

// ReloadPolicy reloads YAML, swaps the redactor, and broadcasts policy.updated.
func (e *Engine) ReloadPolicy() error {
	if err := e.pol.Reload(); err != nil {
		return err
	}
	e.red.Swap(e.pol.Redactor())
	snap := e.pol.Snapshot()
	e.hub.Publish("policy.updated", map[string]any{"mode": snap.Policy.Mode, "hash": snap.Hash, "loaded_at": snap.LoadedAt})
	return nil
}

// InvocationInput describes one proxied call. Protocol adapters fill it.
type InvocationInput struct {
	Transport         string
	ServerID          string
	ServerName        string
	Method            string
	ToolName          string
	Role              string
	AgentID           string
	AgentName         string
	IdentityTrusted   bool
	AuthMethod        string
	SessionID         string
	TraceID           string
	ParentSpanID      string
	JSONRPCID         string
	JSONRPCIDRaw      json.RawMessage
	ProtocolVersion   string
	IsToolCall        bool
	Arguments         json.RawMessage
	RequestForCapture json.RawMessage
	RequestHeaders    map[string][]string
	Untrusted         bool
}

// InvocationState is passed from BeginInvocation to the transport and FinishInvocation.
type InvocationState struct {
	Allowed             bool
	Traffic             *domain.Traffic
	Decision            *domain.Decision
	Tool                *domain.Tool
	Input               InvocationInput
	StartTime           time.Time
	ToolRequestEvent    *domain.Event
	PolicyEvent         *domain.Event
	ApprovalEvent       *domain.Event
	ApprovalID          string
	BlockedResponse     json.RawMessage
	BlockedErrorCode    string
	BlockedErrorMessage string
	BlockedHTTPStatus   int
}

// ExecOutcome is the result of contacting the upstream tool.
type ExecOutcome struct {
	ResponseJSON     json.RawMessage
	ResponseHeaders  map[string][]string
	HTTPStatus       int
	UpstreamStatus   int
	ResponseStatus   string
	Error            string
	DurationMS       int64
	Forwarded        bool
	Streamed         bool
	StreamEvents     int
	CaptureTruncated bool
}

func (e *Engine) now() time.Time { return e.nowFunc().UTC() }

// BeginInvocation records the call, evaluates policy, waits for approval if needed,
// and returns a state that tells the transport whether to execute the upstream call.
func (e *Engine) BeginInvocation(ctx context.Context, in InvocationInput) (*InvocationState, error) {
	if strings.TrimSpace(in.ServerID) == "" {
		return nil, errors.New("server_id is required")
	}
	if strings.TrimSpace(in.Method) == "" {
		return nil, errors.New("method is required")
	}
	if in.IsToolCall && strings.TrimSpace(in.ToolName) == "" {
		return nil, errors.New("tool name is required for a tool call")
	}
	if in.SessionID == "" {
		in.SessionID = ids.New("sess")
	}
	if in.AgentID == "" {
		in.AgentID = "anonymous-agent"
	}
	snap := e.pol.Snapshot()
	if in.Role == "" {
		in.Role = snap.Policy.DefaultRole
	}
	if !tracing.ValidTraceID(in.TraceID) {
		in.TraceID = tracing.NewTraceID()
	}
	if !tracing.ValidSpanID(in.ParentSpanID) {
		in.ParentSpanID = ""
	}
	if in.ServerName == "" {
		in.ServerName = e.cfg.ServerName(in.ServerID)
	}
	if len(in.Arguments) == 0 {
		in.Arguments = json.RawMessage("{}")
	}
	start := e.now()
	agentName := in.AgentName
	if strings.TrimSpace(agentName) == "" {
		agentName = in.AgentID
	}
	if err := e.st.UpsertAgent(ctx, domain.Agent{ID: in.AgentID, Name: agentName, FirstSeen: start, LastSeen: start}); err != nil {
		return nil, fmt.Errorf("upsert agent: %w", err)
	}
	if err := e.st.UpsertSession(ctx, domain.Session{ID: in.SessionID, AgentID: in.AgentID, Role: in.Role, FirstSeen: start, LastSeen: start, Status: "active"}); err != nil {
		return nil, fmt.Errorf("upsert session: %w", err)
	}

	var tool *domain.Tool
	if in.IsToolCall {
		t, err := e.st.GetTool(ctx, in.ServerID, in.ToolName)
		if err == nil {
			tool = t
		} else if !errors.Is(err, store.ErrNotFound) {
			return nil, fmt.Errorf("load tool: %w", err)
		}
	}

	reqCapture := json.RawMessage(nil)
	truncated := false
	if e.cfg.Capture.Enabled && len(in.RequestForCapture) > 0 {
		if red, tr := e.red.Capture(in.RequestForCapture, e.cfg.Capture.MaxBodyBytes); len(red) > 0 {
			reqCapture = red
			truncated = tr
		}
	}
	reqHeaders := e.red.HeaderMap(in.RequestHeaders)
	if reqHeaders == nil {
		reqHeaders = map[string]string{}
	}
	toolMeta := []byte("{}")
	if tool != nil {
		if b, err := json.Marshal(inventory.ToolMetadataSnapshot(tool)); err == nil {
			toolMeta = b
		}
	}

	trf := &domain.Traffic{
		ID: ids.New("trf"), Timestamp: start, SessionID: in.SessionID, AgentID: in.AgentID, Role: in.Role,
		ServerID: in.ServerID, Transport: in.Transport, Method: in.Method, ToolName: in.ToolName,
		TraceID: in.TraceID, SpanID: tracing.NewSpanID(), ParentSpanID: in.ParentSpanID,
		JSONRPCID: in.JSONRPCID, ProtocolVersion: in.ProtocolVersion, IsToolCall: in.IsToolCall,
		ResponseStatus: domain.RespPending, PolicyEffect: domain.EffectNotEvaluated, PolicyAction: domain.EffectNotEvaluated,
		PolicyDisposition: domain.DispNotEvaluated, RequestJSON: reqCapture, RequestHeaders: reqHeaders,
		ToolMetadata: toolMeta, CaptureTruncated: truncated,
	}
	if err := e.st.CreateTraffic(ctx, trf); err != nil {
		return nil, fmt.Errorf("create traffic: %w", err)
	}
	state := &InvocationState{Traffic: trf, Tool: tool, Input: in, StartTime: start}
	e.hub.Publish("traffic.created", trf.Summary(in.ServerName))

	if !in.IsToolCall {
		// Non-tool MCP methods are observed and forwarded without policy gating.
		state.Allowed = true
		return state, nil
	}

	window := evalWindowSeconds(snap.Policy)
	counts, err := e.st.EvalCounts(ctx, domain.EvalCountQuery{
		SessionID: in.SessionID, ToolName: in.ToolName, Now: start, WindowSeconds: window,
	})
	if err != nil {
		e.failPending(ctx, state, "policy evaluation counts failed")
		return nil, fmt.Errorf("eval counts: %w", err)
	}
	evalIn := policy.EvalInput{
		Tool: in.ToolName, ServerID: in.ServerID, AgentID: in.AgentID, SessionID: in.SessionID, Role: in.Role,
		Arguments: in.Arguments, Untrusted: in.Untrusted, Counts: counts,
	}
	if tool != nil {
		evalIn.OwnerRisk = tool.OwnerRisk
		evalIn.ToolReadOnly = tool.ReadOnly
		evalIn.Destination = tool.Destination
		evalIn.InputSchema = tool.InputSchema
	}
	evalStart := e.now()
	res, err := e.pol.Evaluate(ctx, evalIn)
	if err != nil {
		e.failPending(ctx, state, "policy evaluation failed")
		return nil, fmt.Errorf("policy evaluate: %w", err)
	}
	evalDur := maxInt64(e.now().Sub(evalStart).Milliseconds(), 0)

	decision := &domain.Decision{
		ID: ids.New("dec"), TrafficID: trf.ID, Timestamp: start, SessionID: in.SessionID, AgentID: in.AgentID,
		ServerID: in.ServerID, ToolName: in.ToolName, Mode: res.Mode, Effect: res.Effect, Action: res.Action,
		Disposition: res.Disposition, ReasonCode: res.ReasonCode, Explanation: res.Explanation, Risk: res.Risk,
		Rule: res.Rule, ObservedOnly: res.ObservedOnly, LatencyMS: evalDur,
	}
	if err := e.st.CreateDecision(ctx, decision); err != nil {
		e.failPending(ctx, state, "could not persist policy decision")
		return nil, fmt.Errorf("create decision: %w", err)
	}
	state.Decision = decision
	trf.PolicyEffect, trf.PolicyAction, trf.PolicyDisposition, trf.PolicyMode, trf.Risk = res.Effect, res.Action, res.Disposition, res.Mode, res.Risk
	if err := e.st.UpdateTraffic(ctx, trf); err != nil {
		return nil, fmt.Errorf("update traffic policy fields: %w", err)
	}
	// Publish a value copy: decision fields are updated after the approval wait,
	// and subscribers (WebSocket) must never read a struct the engine still mutates.
	e.hub.Publish("decision.created", *decision)

	// Tool request event.
	toolReqEvent := &domain.Event{
		ID: ids.New("evt"), TraceID: trf.TraceID, SpanID: trf.SpanID, ParentSpanID: trf.ParentSpanID,
		SessionID: trf.SessionID, AgentID: trf.AgentID, ServerID: trf.ServerID, TrafficID: trf.ID,
		DecisionID: decision.ID, Type: domain.EventToolRequest, Title: "Tool request: " + in.ToolName,
		Summary:   fmt.Sprintf("Requested %s on %s via %s.", in.ToolName, in.ServerID, in.Transport),
		Timestamp: start, Status: "info", Risk: res.Risk, Origin: domain.EventOriginProxyObserved,
		Attributes: e.redactedJSON(map[string]any{
			"tool": in.ToolName, "server_id": in.ServerID, "transport": in.Transport, "method": in.Method,
			"arguments": e.redactedValue(in.Arguments, 32768), "untrusted": in.Untrusted, "source": "proxy",
			"trust_label_source": "caller_declared", "trust_label_verified": false,
			"agent_id": in.AgentID, "agent_name": agentName, "identity_trusted": in.IdentityTrusted, "auth_method": in.AuthMethod,
		}),
	}
	if err := e.st.CreateEvent(ctx, toolReqEvent); err != nil {
		return nil, fmt.Errorf("create tool_request event: %w", err)
	}
	state.ToolRequestEvent = toolReqEvent
	e.publishEvent(*toolReqEvent)

	// Policy evaluation event.
	policyStatus := "ok"
	switch res.Disposition {
	case domain.DispBlocked:
		policyStatus = "blocked"
	case domain.DispPending:
		policyStatus = "pending"
	}
	policyEvent := &domain.Event{
		ID: ids.New("evt"), TraceID: trf.TraceID, SpanID: tracing.NewSpanID(), ParentSpanID: trf.SpanID,
		SessionID: trf.SessionID, AgentID: trf.AgentID, ServerID: trf.ServerID, TrafficID: trf.ID,
		DecisionID: decision.ID, Type: domain.EventPolicyEvaluation,
		Title:   "Policy evaluation: " + res.Effect,
		Summary: res.Explanation, Timestamp: e.now(), DurationMS: evalDur, Status: policyStatus, Risk: res.Risk,
		Origin: domain.EventOriginProxyObserved,
		Attributes: e.redactedJSON(map[string]any{
			"decision_id": decision.ID, "effect": res.Effect, "action": res.Action, "mode": res.Mode,
			"reason_code": res.ReasonCode, "explanation": res.Explanation, "rule": res.Rule, "observed_only": res.ObservedOnly,
		}),
	}
	if err := e.st.CreateEvent(ctx, policyEvent); err != nil {
		return nil, fmt.Errorf("create policy_evaluation event: %w", err)
	}
	state.PolicyEvent = policyEvent
	e.publishEvent(*policyEvent)

	if res.Disposition == domain.DispBlocked {
		decision.LatencyMS = maxInt64(e.now().Sub(start).Milliseconds(), 0)
		if err := e.st.UpdateDecision(ctx, decision); err != nil {
			return nil, err
		}
		blockedHTTP := http.StatusOK
		if in.Transport == "http_api" {
			blockedHTTP = http.StatusForbidden
		}
		if err := e.finalizeBlocked(ctx, state, -32010, "policy_denied", "Policy denied: "+res.ReasonCode, blockedHTTP); err != nil {
			return nil, err
		}
		return state, nil
	}

	if res.Action == domain.EffectRequireApproval {
		timeout := time.Duration(snap.Policy.Approval.TimeoutSeconds) * time.Second
		if timeout <= 0 {
			timeout = 60 * time.Second
		}
		now := e.now()
		argsPreview := e.redactedValue(in.Arguments, 32768)
		apr := &domain.Approval{
			ID: ids.New("apr"), DecisionID: decision.ID, TrafficID: trf.ID, SessionID: in.SessionID, AgentID: in.AgentID,
			ServerID: in.ServerID, ToolName: in.ToolName, Risk: res.Risk, Reason: res.Explanation, Arguments: argsPreview,
			Status: domain.ApprovalPending, RequestedAt: now, ExpiresAt: now.Add(timeout),
		}
		state.ApprovalID = apr.ID
		approvalEvent := &domain.Event{
			ID: ids.New("evt"), TraceID: trf.TraceID, SpanID: tracing.NewSpanID(), ParentSpanID: policyEvent.SpanID,
			SessionID: trf.SessionID, AgentID: trf.AgentID, ServerID: trf.ServerID, TrafficID: trf.ID,
			DecisionID: decision.ID, Type: domain.EventApprovalDecision, Title: "Approval requested: " + in.ToolName,
			Summary: res.Explanation, Timestamp: now, Status: "pending", Risk: res.Risk, Origin: domain.EventOriginProxyObserved,
			Attributes: e.redactedJSON(map[string]any{
				"approval_id": apr.ID, "decision_id": decision.ID, "status": "pending",
				"expires_at": domain.FormatTime(apr.ExpiresAt), "reason": res.Explanation,
			}),
		}
		if err := e.st.CreateEvent(ctx, approvalEvent); err != nil {
			return nil, fmt.Errorf("create approval_decision event: %w", err)
		}
		state.ApprovalEvent = approvalEvent
		e.publishEvent(*approvalEvent)

		trf.PolicyDisposition = domain.DispPending
		trf.ResponseStatus = domain.RespPending
		if err := e.st.UpdateTraffic(ctx, trf); err != nil {
			return nil, err
		}
		e.hub.Publish("traffic.updated", trf.Summary(in.ServerName))

		status, err := e.gate.Request(ctx, apr)
		if err != nil {
			e.finishApprovalEvent(state, domain.ApprovalCancelled)
			e.failPending(ctx, state, "approval request failed")
			return nil, fmt.Errorf("approval request: %w", err)
		}
		decision.Disposition = approvalDisposition(status)
		if err := e.st.UpdateDecision(ctx, decision); err != nil {
			return nil, fmt.Errorf("update decision after approval: %w", err)
		}
		trf.PolicyDisposition = decision.Disposition
		e.finishApprovalEvent(state, status)

		if status == domain.ApprovalApproved {
			if ok, code, msg := e.revalidateApproved(ctx, state); !ok {
				// Agent status, role, credential, or policy changed while the approval was
				// pending. The reviewer's approval no longer authorises execution.
				decision.Disposition = domain.DispBlocked
				decision.ReasonCode = code
				decision.Explanation = msg
				_ = e.st.UpdateDecision(ctx, decision)
				trf.PolicyDisposition = domain.DispBlocked
				pctx, cancelPersist := persistCtx(ctx)
				defer cancelPersist()
				if err := e.finalizeBlocked(pctx, state, -32010, "approval_invalidated", "Approval invalidated: "+msg, http.StatusForbidden); err != nil {
					return nil, err
				}
				return state, nil
			}
			trf.ResponseStatus = domain.RespPending
			if err := e.st.UpdateTraffic(ctx, trf); err != nil {
				return nil, err
			}
			e.hub.Publish("traffic.updated", trf.Summary(in.ServerName))
			state.Allowed = true
			return state, nil
		}
		pctx, cancelPersist := persistCtx(ctx)
		defer cancelPersist()
		code, errCode, msg := approvalFailure(status)
		if status == domain.ApprovalRejected && state.ApprovalID != "" {
			if apr, err := e.st.GetApproval(pctx, state.ApprovalID); err == nil && strings.HasPrefix(apr.Note, "invalidated:") {
				code, errCode, msg = -32010, "approval_invalidated", "Approval invalidated: "+strings.TrimSpace(strings.TrimPrefix(apr.Note, "invalidated:"))
			}
		}
		if err := e.finalizeBlocked(pctx, state, code, errCode, msg, http.StatusForbidden); err != nil {
			return nil, err
		}
		return state, nil
	}

	// Allowed (including shadow "observed" verdicts in observe mode).
	decision.LatencyMS = maxInt64(e.now().Sub(start).Milliseconds(), 0)
	if err := e.st.UpdateDecision(ctx, decision); err != nil {
		return nil, err
	}
	if err := e.st.UpdateTraffic(ctx, trf); err != nil {
		return nil, err
	}
	e.hub.Publish("traffic.updated", trf.Summary(in.ServerName))
	state.Allowed = true
	return state, nil
}

// revalidateApproved re-checks the agent registration and the active policy after a
// reviewer approves a pending call. It returns false with a reason code and message when
// the approved call must not execute. It never contacts an upstream.
func (e *Engine) revalidateApproved(ctx context.Context, state *InvocationState) (bool, string, string) {
	pctx, cancel := persistCtx(ctx)
	defer cancel()
	trf := state.Traffic
	role := state.Input.Role
	if e.reg != nil {
		a, err := e.st.GetRegisteredAgent(pctx, trf.AgentID)
		switch {
		case err == nil:
			now := e.now()
			a.RefreshStatus(now)
			if !a.Enabled {
				return false, "agent_disabled", "The agent was disabled while the approval was pending."
			}
			if a.ExpiresAt != nil && !now.Before(*a.ExpiresAt) {
				return false, "agent_expired", "The agent expired while the approval was pending."
			}
			if state.Input.AuthMethod == "agent_credential" && a.CredentialHash == "" && a.Credential.RevokedAt != nil {
				return false, "agent_credential_revoked", "The agent credential was revoked while the approval was pending."
			}
			if a.Role != "" {
				role = a.Role
			}
		case errors.Is(err, store.ErrNotFound):
			if e.cfg != nil && e.cfg.Agents.AuthMode == domain.AgentAuthRequired && state.Input.AuthMethod == "agent_credential" {
				return false, "agent_not_registered", "The agent is no longer registered."
			}
		default:
			return false, "revalidation_failed", "Could not revalidate the agent registration."
		}
	}
	snap := e.pol.Snapshot()
	counts, err := e.st.EvalCounts(pctx, domain.EvalCountQuery{
		SessionID: trf.SessionID, ToolName: trf.ToolName, Now: e.now(), WindowSeconds: evalWindowSeconds(snap.Policy),
	})
	if err != nil {
		return false, "revalidation_failed", "Could not revalidate the policy decision."
	}
	evalIn := policy.EvalInput{
		Tool: trf.ToolName, ServerID: trf.ServerID, AgentID: trf.AgentID, SessionID: trf.SessionID, Role: role,
		Arguments: state.Input.Arguments, Untrusted: state.Input.Untrusted, Counts: counts,
	}
	if t := state.Tool; t != nil {
		evalIn.OwnerRisk, evalIn.ToolReadOnly, evalIn.Destination, evalIn.InputSchema = t.OwnerRisk, t.ReadOnly, t.Destination, t.InputSchema
	}
	res, err := e.pol.Evaluate(pctx, evalIn)
	if err != nil {
		return false, "revalidation_failed", "Could not revalidate the policy decision."
	}
	if res.Disposition == domain.DispBlocked {
		if role != state.Input.Role {
			return false, "role_changed", fmt.Sprintf("The agent role changed to %q and the call is no longer allowed: %s", role, res.Explanation)
		}
		return false, "approval_revalidation_denied", "The policy changed while the approval was pending: " + res.Explanation
	}
	if role != trf.Role {
		trf.Role = role
		state.Input.Role = role
	}
	return true, "", ""
}

// FinishInvocation records the upstream outcome for an invoked call.
func (e *Engine) FinishInvocation(ctx context.Context, state *InvocationState, out ExecOutcome) error {
	if state == nil || state.Traffic == nil {
		return nil
	}
	ctx, cancelPersist := persistCtx(ctx)
	defer cancelPersist()
	trf := state.Traffic
	now := e.now()
	duration := out.DurationMS
	if duration <= 0 {
		duration = maxInt64(now.Sub(state.StartTime).Milliseconds(), 0)
	}
	trf.CompletedAt = &now
	trf.DurationMS = duration
	trf.HTTPStatus = out.HTTPStatus
	trf.UpstreamStatus = out.UpstreamStatus
	trf.Executed = out.Forwarded
	trf.Streamed = out.Streamed
	trf.StreamEvents = out.StreamEvents
	trf.ResponseStatus = out.ResponseStatus
	if trf.ResponseStatus == "" {
		if out.Error != "" {
			trf.ResponseStatus = domain.RespUpstreamError
		} else {
			trf.ResponseStatus = domain.RespOK
		}
	}
	trf.Error = e.red.CaptureString(out.Error, 500)
	trf.CaptureTruncated = trf.CaptureTruncated || out.CaptureTruncated
	if e.cfg.Capture.Enabled && len(out.ResponseJSON) > 0 {
		if red, tr := e.red.Capture(out.ResponseJSON, e.cfg.Capture.MaxBodyBytes); len(red) > 0 {
			trf.ResponseJSON = red
			trf.CaptureTruncated = trf.CaptureTruncated || tr
		}
	}
	trf.ResponseHeaders = e.red.HeaderMap(out.ResponseHeaders)
	if trf.ResponseHeaders == nil {
		trf.ResponseHeaders = map[string]string{}
	}
	if err := e.st.UpdateTraffic(ctx, trf); err != nil {
		return fmt.Errorf("finish traffic: %w", err)
	}
	if state.Decision != nil {
		if out.Forwarded {
			if err := e.st.RecordToolObservation(ctx, trf.ServerID, trf.ToolName, now, true); err != nil {
				return err
			}
		}
		respStatus := "ok"
		switch trf.ResponseStatus {
		case domain.RespPolicyBlocked, domain.RespApprovalDenied:
			respStatus = "blocked"
		case domain.RespRPCError, domain.RespUpstreamError, domain.RespCancelled:
			respStatus = "error"
		}
		summary := fmt.Sprintf("Completed in %dms (HTTP %d, %s).", duration, trf.HTTPStatus, trf.ResponseStatus)
		if trf.Error != "" {
			summary = fmt.Sprintf("Failed in %dms: %s", duration, trf.Error)
		}
		respEvent := &domain.Event{
			ID: ids.New("evt"), TraceID: trf.TraceID, SpanID: tracing.NewSpanID(), ParentSpanID: trf.SpanID,
			SessionID: trf.SessionID, AgentID: trf.AgentID, ServerID: trf.ServerID, TrafficID: trf.ID,
			DecisionID: state.Decision.ID, Type: domain.EventToolResponse,
			Title: "Tool response: " + trf.ToolName, Summary: summary, Timestamp: e.now(), DurationMS: duration,
			Status: respStatus, Risk: trf.Risk, Origin: domain.EventOriginProxyObserved,
			Attributes: e.redactedJSON(map[string]any{
				"traffic_id": trf.ID, "decision_id": state.Decision.ID, "http_status": trf.HTTPStatus,
				"upstream_status": trf.UpstreamStatus, "response_status": trf.ResponseStatus,
				"duration_ms": duration, "streamed": trf.Streamed, "stream_events": trf.StreamEvents, "error": trf.Error,
			}),
		}
		if err := e.st.CreateEvent(ctx, respEvent); err != nil {
			return err
		}
		e.publishEvent(*respEvent)

		if state.ToolRequestEvent != nil {
			state.ToolRequestEvent.Status = respStatus
			state.ToolRequestEvent.DurationMS = duration
			if err := e.st.UpdateEvent(ctx, state.ToolRequestEvent); err != nil {
				return err
			}
			e.publishEvent(*state.ToolRequestEvent)
		}
		if state.Tool != nil && state.Tool.MemoryIntegration != "" || strings.HasPrefix(trf.ToolName, "memory.") {
			memEvent := &domain.Event{
				ID: ids.New("evt"), TraceID: trf.TraceID, SpanID: tracing.NewSpanID(), ParentSpanID: trf.SpanID,
				SessionID: trf.SessionID, AgentID: trf.AgentID, ServerID: trf.ServerID, TrafficID: trf.ID,
				DecisionID: state.Decision.ID, Type: domain.EventMemoryOperation,
				Title: "Memory operation: " + trf.ToolName, Summary: summary, Timestamp: e.now(), DurationMS: duration,
				Status: respStatus, Risk: trf.Risk, Origin: domain.EventOriginProxyObserved,
				Attributes: e.redactedJSON(map[string]any{
					"traffic_id": trf.ID, "tool": trf.ToolName, "session_id": trf.SessionID,
					"integration": memoryIntegration(state.Tool), "response_status": trf.ResponseStatus,
				}),
			}
			if err := e.st.CreateEvent(ctx, memEvent); err != nil {
				return err
			}
			e.publishEvent(*memEvent)
		}
	}
	e.hub.Publish("traffic.updated", trf.Summary(state.Input.ServerName))
	e.hub.Publish("metrics.updated", map[string]any{"reason": "traffic.finished"})
	return nil
}

func memoryIntegration(t *domain.Tool) string {
	if t != nil && t.MemoryIntegration != "" {
		return t.MemoryIntegration
	}
	return "mock-memory"
}

// finalizeBlocked records a policy or approval block, builds protocol/HTTP error bodies,
// and emits events. ctx should be a persist context when the caller may be cancelled.
func (e *Engine) finalizeBlocked(ctx context.Context, state *InvocationState, rpcCode int, errorCode, message string, httpStatus int) error {
	trf := state.Traffic
	now := e.now()
	duration := maxInt64(now.Sub(state.StartTime).Milliseconds(), 0)
	data := map[string]any{
		"traffic_id": trf.ID, "decision_id": state.Decision.ID, "reason_code": state.Decision.ReasonCode,
		"explanation": state.Decision.Explanation, "error_code": errorCode,
	}
	if state.ApprovalID != "" {
		data["approval_id"] = state.ApprovalID
	}
	var body json.RawMessage
	if len(state.Input.JSONRPCIDRaw) > 0 {
		payload := map[string]any{
			"jsonrpc": "2.0", "id": json.RawMessage(state.Input.JSONRPCIDRaw),
			"error": map[string]any{"code": rpcCode, "message": message, "data": data},
		}
		b, _ := json.Marshal(payload)
		body = e.red.JSON(b)
	} else {
		b, _ := json.Marshal(map[string]any{"error": map[string]any{
			"code": errorCode, "message": message, "decision_id": state.Decision.ID, "traffic_id": trf.ID,
			"reason_code": state.Decision.ReasonCode, "explanation": state.Decision.Explanation,
		}})
		body = e.red.JSON(b)
	}
	if e.cfg.Capture.Enabled {
		if red, tr := e.red.Capture(body, e.cfg.Capture.MaxBodyBytes); len(red) > 0 {
			trf.ResponseJSON = red
			trf.CaptureTruncated = trf.CaptureTruncated || tr
		}
	}
	trf.CompletedAt = &now
	trf.DurationMS = duration
	trf.Executed = false
	trf.HTTPStatus = httpStatus
	if errorCode == "policy_denied" {
		trf.ResponseStatus = domain.RespPolicyBlocked
	} else {
		trf.ResponseStatus = domain.RespApprovalDenied
	}
	trf.Error = e.red.CaptureString(message+": "+state.Decision.ReasonCode, 500)
	trf.ResponseHeaders = map[string]string{"Content-Type": "application/json"}
	if err := e.st.UpdateTraffic(ctx, trf); err != nil {
		return err
	}
	state.BlockedResponse = body
	state.BlockedErrorCode = errorCode
	state.BlockedErrorMessage = message
	state.BlockedHTTPStatus = httpStatus
	state.Allowed = false

	evStatus := "blocked"
	summary := state.Decision.Explanation
	if state.Decision.Disposition == domain.ApprovalCancelled {
		evStatus = "error"
	}
	respEvent := &domain.Event{
		ID: ids.New("evt"), TraceID: trf.TraceID, SpanID: tracing.NewSpanID(), ParentSpanID: trf.SpanID,
		SessionID: trf.SessionID, AgentID: trf.AgentID, ServerID: trf.ServerID, TrafficID: trf.ID,
		DecisionID: state.Decision.ID, Type: domain.EventToolResponse,
		Title: "Tool response blocked: " + trf.ToolName, Summary: message + ". " + summary,
		Timestamp: e.now(), DurationMS: duration, Status: evStatus, Risk: state.Decision.Risk, Origin: domain.EventOriginProxyObserved,
		Attributes: e.redactedJSON(map[string]any{
			"traffic_id": trf.ID, "decision_id": state.Decision.ID, "error_code": rpcCode, "error": errorCode,
			"reason_code": state.Decision.ReasonCode, "explanation": state.Decision.Explanation, "http_status": httpStatus,
		}),
	}
	if err := e.st.CreateEvent(ctx, respEvent); err != nil {
		return err
	}
	e.publishEvent(*respEvent)
	if state.ToolRequestEvent != nil {
		state.ToolRequestEvent.Status = evStatus
		state.ToolRequestEvent.DurationMS = duration
		if err := e.st.UpdateEvent(ctx, state.ToolRequestEvent); err != nil {
			return err
		}
		e.publishEvent(*state.ToolRequestEvent)
	}
	if err := e.st.RecordToolObservation(ctx, trf.ServerID, trf.ToolName, now, false); err != nil {
		return err
	}
	e.hub.Publish("traffic.updated", trf.Summary(state.Input.ServerName))
	e.hub.Publish("metrics.updated", map[string]any{"reason": "traffic.blocked"})
	return nil
}

func (e *Engine) finishApprovalEvent(state *InvocationState, status string) {
	if state.ApprovalEvent == nil {
		return
	}
	pctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	decidedBy, note := "system", ""
	if state.ApprovalID != "" {
		if apr, err := e.st.GetApproval(pctx, state.ApprovalID); err == nil {
			decidedBy, note = apr.DecidedBy, apr.Note
		}
	}
	now := e.now()
	ev := state.ApprovalEvent
	ev.DurationMS = maxInt64(now.Sub(ev.Timestamp).Milliseconds(), 0)
	ev.Timestamp = now
	attrs := map[string]any{
		"approval_id": state.ApprovalID, "decision_id": state.Decision.ID, "status": status,
		"decided_by": decidedBy, "note": e.red.CaptureString(note, 300),
	}
	switch status {
	case domain.ApprovalApproved:
		ev.Status = "ok"
		ev.Title = "Approval granted: " + state.Traffic.ToolName
		ev.Summary = "A human reviewer approved the tool call."
	case domain.ApprovalRejected:
		ev.Status = "blocked"
		ev.Title = "Approval rejected: " + state.Traffic.ToolName
		ev.Summary = "A human reviewer rejected the tool call."
	case domain.ApprovalExpired:
		ev.Status = "blocked"
		ev.Title = "Approval expired: " + state.Traffic.ToolName
		ev.Summary = "No reviewer decided before the approval window expired."
	default:
		ev.Status = "error"
		ev.Title = "Approval cancelled: " + state.Traffic.ToolName
		ev.Summary = "The request ended before an approval decision."
	}
	ev.Attributes = e.redactedJSON(attrs)
	_ = e.st.UpdateEvent(pctx, ev)
	e.publishEvent(*ev)
}

func (e *Engine) failPending(ctx context.Context, state *InvocationState, message string) {
	pctx, cancelPersist := persistCtx(ctx)
	defer cancelPersist()
	if state == nil || state.Traffic == nil {
		return
	}
	now := e.now()
	state.Traffic.CompletedAt = &now
	state.Traffic.ResponseStatus = domain.RespUpstreamError
	state.Traffic.Error = message
	state.Traffic.DurationMS = maxInt64(now.Sub(state.StartTime).Milliseconds(), 0)
	_ = e.st.UpdateTraffic(pctx, state.Traffic)
	e.hub.Publish("traffic.updated", state.Traffic.Summary(state.Input.ServerName))
}

func (e *Engine) redactedValue(raw json.RawMessage, maxBytes int) json.RawMessage {
	if len(raw) == 0 {
		return json.RawMessage("{}")
	}
	red, _ := e.red.Capture(raw, maxBytes)
	if len(red) == 0 {
		return json.RawMessage("null")
	}
	return red
}

func (e *Engine) redactedJSON(v any) json.RawMessage {
	b, err := json.Marshal(v)
	if err != nil {
		return json.RawMessage("{}")
	}
	return e.red.JSON(b)
}

func evalWindowSeconds(p policy.Policy) int {
	w := p.RateLimits.Default.WindowSeconds
	for _, l := range p.RateLimits.PerTool {
		if l.WindowSeconds > w {
			w = l.WindowSeconds
		}
	}
	if w <= 0 {
		w = 60
	}
	return w
}

func approvalDisposition(status string) string {
	switch status {
	case domain.ApprovalApproved:
		return domain.DispApproved
	case domain.ApprovalRejected:
		return domain.DispRejected
	case domain.ApprovalExpired:
		return domain.DispTimeout
	case domain.ApprovalCancelled:
		return domain.DispCancelled
	default:
		return status
	}
}

func approvalFailure(status string) (rpcCode int, errCode, msg string) {
	switch status {
	case domain.ApprovalRejected:
		return -32011, "approval_rejected", "Approval rejected"
	case domain.ApprovalExpired:
		return -32012, "approval_timeout", "Approval timed out"
	default:
		return -32011, "approval_cancelled", "Approval cancelled"
	}
}

func persistCtx(ctx context.Context) (context.Context, context.CancelFunc) {
	base := context.Background()
	if ctx != nil {
		base = context.WithoutCancel(ctx)
	}
	return context.WithTimeout(base, 10*time.Second)
}

func maxInt64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}
