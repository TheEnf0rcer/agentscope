package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/TheEnf0rcer/agentscope/internal/domain"
	"github.com/TheEnf0rcer/agentscope/internal/ids"
	"github.com/TheEnf0rcer/agentscope/internal/registry"
	"github.com/TheEnf0rcer/agentscope/internal/store"
	"github.com/TheEnf0rcer/agentscope/internal/tracing"
)

// ---------- health ----------

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	storage := "ok"
	status := "ok"
	code := http.StatusOK
	if err := s.st.Ping(ctx); err != nil {
		storage = "error"
		status = "error"
		code = http.StatusServiceUnavailable
	}
	writeJSON(w, code, map[string]any{"status": status, "version": domain.Version, "time": s.now(), "storage": storage})
}

// ---------- dashboard ----------

func (s *Server) handleDashboard(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	now := s.now()
	counts, err := s.st.DashboardCounts(ctx, now)
	if err != nil {
		s.log.Error("dashboard counts failed", "error_class", fmt.Sprintf("%T", err))
		apiError(w, http.StatusInternalServerError, "internal_error", "Could not load dashboard")
		return
	}
	metrics := domain.DashboardMetrics{
		ConnectedAgents: counts.ConnectedAgents, RegisteredTools: counts.RegisteredTools,
		ToolInvocations: counts.ToolInvocations, PolicyViolations: counts.PolicyViolations,
		BlockedOperations: counts.BlockedOperations, PendingApprovals: counts.PendingApprovals,
		AvgToolLatencyMS: math.Round(counts.AvgLatencyMS*100) / 100,
		FindingsBySeverity: map[string]int{
			domain.RiskCritical: counts.FindingsBySeverity[domain.RiskCritical], domain.RiskHigh: counts.FindingsBySeverity[domain.RiskHigh],
			domain.RiskMedium: counts.FindingsBySeverity[domain.RiskMedium], domain.RiskLow: counts.FindingsBySeverity[domain.RiskLow],
		},
	}
	if s.cfg != nil {
		for _, srv := range s.cfg.Servers {
			if s.proxy != nil && s.proxy.HealthFor(srv.ID).Status == "healthy" {
				metrics.ConnectedMCPServers++
			}
		}
	}
	if run, _, err := s.st.LatestLabRun(ctx); err == nil && run != nil {
		rate := run.PassRate
		metrics.SecurityTestPassRate = &rate
	}
	if pm, perr := s.st.ProvenanceMetrics(ctx); perr == nil {
		metrics.Provenance = pm
	} else {
		s.log.Warn("dashboard provenance metrics failed", "error_class", fmt.Sprintf("%T", perr))
	}

	// Activity: 12 buckets of 2 hours covering the last 24 hours.
	anchor := now.Truncate(2 * time.Hour)
	start := anchor.Add(-22 * time.Hour)
	buckets := make([]domain.ActivityBucket, 12)
	for i := range buckets {
		buckets[i] = domain.ActivityBucket{Bucket: start.Add(time.Duration(i) * 2 * time.Hour)}
	}
	traffic, err := s.st.TrafficSince(ctx, start)
	if err != nil {
		s.log.Error("dashboard activity query failed", "error_class", fmt.Sprintf("%T", err))
		apiError(w, http.StatusInternalServerError, "internal_error", "Could not load dashboard")
		return
	}
	type agg struct {
		invocations int
		blocked     int
		latencySum  int64
		latencyN    int
	}
	aggs := make([]agg, 12)
	for _, t := range traffic {
		idx := int(t.Timestamp.Sub(start) / (2 * time.Hour))
		if idx < 0 || idx >= len(aggs) {
			continue
		}
		if t.IsToolCall && t.Executed {
			aggs[idx].invocations++
			aggs[idx].latencySum += t.DurationMS
			aggs[idx].latencyN++
		}
		if t.PolicyDisposition == domain.DispBlocked {
			aggs[idx].blocked++
		}
	}
	for i := range buckets {
		buckets[i].ToolInvocations = aggs[i].invocations
		buckets[i].BlockedOperations = aggs[i].blocked
		if aggs[i].latencyN > 0 {
			buckets[i].AvgLatencyMS = math.Round(float64(aggs[i].latencySum)/float64(aggs[i].latencyN)*100) / 100
		}
	}

	recent, _, err := s.st.ListTraffic(ctx, domain.TrafficFilter{Limit: 8})
	if err != nil {
		s.log.Error("dashboard recent traffic failed", "error_class", fmt.Sprintf("%T", err))
		apiError(w, http.StatusInternalServerError, "internal_error", "Could not load dashboard")
		return
	}
	recentSummaries := make([]domain.TrafficSummary, 0, len(recent))
	for _, t := range recent {
		recentSummaries = append(recentSummaries, t.Summary(s.cfg.ServerName(t.ServerID)))
	}
	pending, err := s.gate.Pending(ctx)
	if err != nil {
		s.log.Error("dashboard pending approvals failed", "error_class", fmt.Sprintf("%T", err))
		apiError(w, http.StatusInternalServerError, "internal_error", "Could not load dashboard")
		return
	}
	if pending == nil {
		pending = []domain.Approval{}
	}
	writeJSON(w, http.StatusOK, domain.DashboardResponse{
		Metrics: metrics, Activity: buckets, RecentTraffic: recentSummaries, PendingApprovals: pending, GeneratedAt: now,
	})
}

// ---------- traffic ----------

var validDispositions = map[string]bool{
	domain.DispAllowed: true, domain.DispBlocked: true, domain.DispObserved: true, domain.DispPending: true,
	domain.DispApproved: true, domain.DispRejected: true, domain.DispTimeout: true, domain.DispCancelled: true,
	domain.DispNotEvaluated: true,
}

var validActions = map[string]bool{
	domain.EffectAllow: true, domain.EffectDeny: true, domain.EffectRequireApproval: true, domain.EffectNotEvaluated: true,
}

func parseTrafficFilter(r *http.Request, withPage bool) (domain.TrafficFilter, error) {
	q := r.URL.Query()
	f := domain.TrafficFilter{
		Q: strings.TrimSpace(q.Get("q")), Method: strings.TrimSpace(q.Get("method")), Agent: strings.TrimSpace(q.Get("agent")),
		Session: strings.TrimSpace(q.Get("session")), Server: strings.TrimSpace(q.Get("server")),
		Decision: strings.TrimSpace(q.Get("decision")), Action: strings.TrimSpace(q.Get("action")),
		Risk: strings.TrimSpace(q.Get("risk")), TraceID: strings.TrimSpace(q.Get("trace_id")),
	}
	if f.Decision != "" && !validDispositions[f.Decision] {
		return f, errors.New("unknown decision filter")
	}
	if f.Action != "" && !validActions[f.Action] {
		return f, errors.New("unknown action filter")
	}
	if f.Risk != "" && !domain.ValidRisk(f.Risk) {
		return f, errors.New("unknown risk filter")
	}
	if withPage {
		limit, err := parseLimit(r, 100, 500)
		if err != nil {
			return f, err
		}
		offset, err := parseOffset(r)
		if err != nil {
			return f, err
		}
		f.Limit, f.Offset = limit, offset
	} else {
		f.Limit = 5000
	}
	return f, nil
}

func trafficFiltersMap(f domain.TrafficFilter) map[string]any {
	return map[string]any{
		"q": f.Q, "method": f.Method, "agent": f.Agent, "session": f.Session, "server": f.Server,
		"decision": f.Decision, "action": f.Action, "risk": f.Risk, "trace_id": f.TraceID,
	}
}

func (s *Server) handleTrafficList(w http.ResponseWriter, r *http.Request) {
	f, err := parseTrafficFilter(r, true)
	if err != nil {
		apiError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	items, total, err := s.st.ListTraffic(r.Context(), f)
	if err != nil {
		s.log.Error("traffic list failed", "error_class", fmt.Sprintf("%T", err))
		apiError(w, http.StatusInternalServerError, "internal_error", "Could not load traffic")
		return
	}
	summaries := make([]domain.TrafficSummary, 0, len(items))
	for _, t := range items {
		summaries = append(summaries, t.Summary(s.cfg.ServerName(t.ServerID)))
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": summaries, "total": total, "limit": f.Limit, "offset": f.Offset})
}

func (s *Server) inventoryTools(ctx context.Context) []domain.Tool {
	if s.inv == nil {
		return nil
	}
	inv, err := s.inv.Inventory(ctx)
	if err != nil {
		return nil
	}
	return inv.Tools
}

func (s *Server) buildTrafficDetail(ctx context.Context, t *domain.Traffic, tools []domain.Tool) (domain.TrafficDetail, error) {
	det := domain.TrafficDetail{
		TrafficSummary: t.Summary(s.cfg.ServerName(t.ServerID)), CompletedAt: t.CompletedAt, ParentSpanID: t.ParentSpanID,
		JSONRPCID: t.JSONRPCID, ProtocolVersion: t.ProtocolVersion, UpstreamStatus: t.UpstreamStatus,
		StreamEvents: t.StreamEvents, CaptureTruncated: t.CaptureTruncated,
		RequestJSON: domain.RawOrNull(t.RequestJSON), ResponseJSON: domain.RawOrNull(t.ResponseJSON),
		RequestHeaders: t.RequestHeaders, ResponseHeaders: t.ResponseHeaders, ToolMetadata: domain.RawOrNull(t.ToolMetadata),
		Decisions: []domain.Decision{}, Events: []domain.Event{},
	}
	if det.RequestHeaders == nil {
		det.RequestHeaders = map[string]string{}
	}
	if det.ResponseHeaders == nil {
		det.ResponseHeaders = map[string]string{}
	}
	if t.IsToolCall && t.ToolName != "" {
		for i := range tools {
			if tools[i].ServerID == t.ServerID && tools[i].Name == t.ToolName {
				tool := tools[i]
				det.Tool = &tool
				break
			}
		}
	}
	decs, err := s.st.ListDecisionsByTraffic(ctx, t.ID)
	if err != nil {
		return det, err
	}
	if decs != nil {
		det.Decisions = decs
	}
	events, err := s.st.ListEventsByTraffic(ctx, t.ID)
	if err != nil {
		return det, err
	}
	if events != nil {
		det.Events = events
	}
	return det, nil
}

func (s *Server) handleTrafficDetailRoute(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimPrefix(r.URL.Path, "/api/v1/traffic/")
	if id == "" || strings.Contains(id, "/") {
		apiError(w, http.StatusNotFound, "not_found", "Traffic record not found")
		return
	}
	t, err := s.st.GetTraffic(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		apiError(w, http.StatusNotFound, "not_found", "Traffic record not found")
		return
	}
	if err != nil {
		apiError(w, http.StatusInternalServerError, "internal_error", "Could not load traffic record")
		return
	}
	det, err := s.buildTrafficDetail(r.Context(), t, s.inventoryTools(r.Context()))
	if err != nil {
		apiError(w, http.StatusInternalServerError, "internal_error", "Could not load traffic record")
		return
	}
	writeJSON(w, http.StatusOK, det)
}

func (s *Server) handleTrafficExport(w http.ResponseWriter, r *http.Request) {
	format := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format")))
	if format == "" {
		format = "json"
	}
	if format != "json" {
		apiError(w, http.StatusBadRequest, "invalid_request", "Only format=json is supported for traffic export")
		return
	}
	f, err := parseTrafficFilter(r, false)
	if err != nil {
		apiError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	items, err := s.st.ExportTraffic(r.Context(), f)
	if err != nil {
		apiError(w, http.StatusInternalServerError, "internal_error", "Could not export traffic")
		return
	}
	if len(items) > 5000 {
		items = items[:5000]
	}
	tools := s.inventoryTools(r.Context())
	details := make([]domain.TrafficDetail, 0, len(items))
	for i := range items {
		det, derr := s.buildTrafficDetail(r.Context(), &items[i], tools)
		if derr != nil {
			det = domain.TrafficDetail{TrafficSummary: items[i].Summary(s.cfg.ServerName(items[i].ServerID))}
		}
		details = append(details, det)
	}
	now := s.now()
	filename := "agentscope-traffic-" + now.Format("20060102T150405Z") + ".json"
	w.Header().Set("Content-Disposition", `attachment; filename="`+filename+`"`)
	writeJSON(w, http.StatusOK, map[string]any{
		"exported_at": now, "filters": trafficFiltersMap(f), "total": len(details), "items": details,
	})
}

// ---------- inventory ----------

func (s *Server) handleInventory(w http.ResponseWriter, r *http.Request) {
	inv, err := s.inv.Inventory(r.Context())
	if err != nil {
		s.log.Error("inventory failed", "error_class", fmt.Sprintf("%T", err))
		apiError(w, http.StatusInternalServerError, "internal_error", "Could not load inventory")
		return
	}
	writeJSON(w, http.StatusOK, inv)
}

func (s *Server) handleServers(w http.ResponseWriter, r *http.Request) {
	inv, err := s.inv.Inventory(r.Context())
	if err != nil {
		apiError(w, http.StatusInternalServerError, "internal_error", "Could not load servers")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"servers": inv.Servers})
}

// ---------- traces ----------

func (s *Server) handleTraceList(w http.ResponseWriter, r *http.Request) {
	limit, err := parseLimit(r, 50, 200)
	if err != nil {
		apiError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	items, err := s.st.ListTraceSummaries(r.Context(), limit)
	if err != nil {
		s.log.Error("trace list failed", "error_class", fmt.Sprintf("%T", err))
		apiError(w, http.StatusInternalServerError, "internal_error", "Could not load traces")
		return
	}
	if items == nil {
		items = []domain.TraceSummary{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) buildTraceDetail(ctx context.Context, traceID string) (domain.TraceDetail, error) {
	events, err := s.st.ListTraceEvents(ctx, traceID)
	if err != nil {
		return domain.TraceDetail{}, err
	}
	if len(events) == 0 {
		return domain.TraceDetail{}, store.ErrNotFound
	}
	summary := store.SummarizeTrace(events)
	edges := []domain.TraceEdge{}
	seen := map[string]bool{}
	for _, ev := range events {
		if ev.ParentSpanID == "" || ev.SpanID == "" {
			continue
		}
		id := "e-" + ev.ParentSpanID + "-" + ev.SpanID
		if seen[id] {
			continue
		}
		seen[id] = true
		edges = append(edges, domain.TraceEdge{ID: id, Source: ev.ParentSpanID, Target: ev.SpanID})
	}
	decisions, err := s.st.ListDecisionsForTrace(ctx, traceID)
	if err != nil {
		return domain.TraceDetail{}, err
	}
	if decisions == nil {
		decisions = []domain.Decision{}
	}
	traffic, err := s.st.ListTrafficForTrace(ctx, traceID)
	if err != nil {
		return domain.TraceDetail{}, err
	}
	summaries := make([]domain.TrafficSummary, 0, len(traffic))
	for _, t := range traffic {
		summaries = append(summaries, t.Summary(s.cfg.ServerName(t.ServerID)))
	}
	return domain.TraceDetail{
		Trace: summary, Events: events, Edges: edges, Decisions: decisions, Traffic: summaries,
		OTLPURL: "/api/v1/traces/" + traceID + "/otlp",
	}, nil
}

func (s *Server) handleTraceSubroute(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		apiError(w, http.StatusMethodNotAllowed, "method_not_allowed", "Method not allowed")
		return
	}
	rest := strings.TrimPrefix(r.URL.Path, "/api/v1/traces/")
	if strings.HasSuffix(rest, "/otlp") {
		traceID := strings.TrimSuffix(rest, "/otlp")
		if traceID == "" || strings.Contains(traceID, "/") {
			apiError(w, http.StatusNotFound, "not_found", "Trace not found")
			return
		}
		s.handleTraceOTLP(w, r, traceID)
		return
	}
	if rest == "" || strings.Contains(rest, "/") {
		apiError(w, http.StatusNotFound, "not_found", "Trace not found")
		return
	}
	det, err := s.buildTraceDetail(r.Context(), rest)
	if errors.Is(err, store.ErrNotFound) {
		apiError(w, http.StatusNotFound, "not_found", "Trace not found")
		return
	}
	if err != nil {
		s.log.Error("trace detail failed", "error_class", fmt.Sprintf("%T", err))
		apiError(w, http.StatusInternalServerError, "internal_error", "Could not load trace")
		return
	}
	writeJSON(w, http.StatusOK, det)
}

func (s *Server) handleTraceOTLP(w http.ResponseWriter, r *http.Request, traceID string) {
	events, err := s.st.ListTraceEvents(r.Context(), traceID)
	if err != nil {
		apiError(w, http.StatusInternalServerError, "internal_error", "Could not load trace")
		return
	}
	if len(events) == 0 {
		apiError(w, http.StatusNotFound, "not_found", "Trace not found")
		return
	}
	out, err := tracing.BuildOTLP(store.SummarizeTrace(events), events)
	if err != nil {
		apiError(w, http.StatusInternalServerError, "internal_error", "Could not build OTLP export")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(out)
}

func (s *Server) handleTraceCompare(w http.ResponseWriter, r *http.Request) {
	aID := strings.TrimSpace(r.URL.Query().Get("a"))
	bID := strings.TrimSpace(r.URL.Query().Get("b"))
	if aID == "" || bID == "" {
		apiError(w, http.StatusBadRequest, "invalid_request", "Both a and b trace ids are required")
		return
	}
	a, errA := s.buildTraceDetail(r.Context(), aID)
	b, errB := s.buildTraceDetail(r.Context(), bID)
	if errors.Is(errA, store.ErrNotFound) || errors.Is(errB, store.ErrNotFound) {
		apiError(w, http.StatusNotFound, "not_found", "Trace not found")
		return
	}
	if errA != nil || errB != nil {
		apiError(w, http.StatusInternalServerError, "internal_error", "Could not load traces")
		return
	}
	toolsA, toolsB := traceTools(a), traceTools(b)
	onlyA := diffStrings(toolsA, toolsB)
	onlyB := diffStrings(toolsB, toolsA)
	diff := domain.TraceDiff{
		EventsA: a.Trace.EventCount, EventsB: b.Trace.EventCount, EventsDelta: a.Trace.EventCount - b.Trace.EventCount,
		ToolCallsA: a.Trace.ToolCalls, ToolCallsB: b.Trace.ToolCalls, ToolCallsDelta: a.Trace.ToolCalls - b.Trace.ToolCalls,
		BlockedA: a.Trace.BlockedCalls, BlockedB: b.Trace.BlockedCalls, BlockedDelta: a.Trace.BlockedCalls - b.Trace.BlockedCalls,
		DurationAMS: a.Trace.DurationMS, DurationBMS: b.Trace.DurationMS, DurationDeltaMS: a.Trace.DurationMS - b.Trace.DurationMS,
		RiskA: a.Trace.MaxRisk, RiskB: b.Trace.MaxRisk,
		ToolCallsOnlyInA: onlyA, ToolCallsOnlyInB: onlyB, ToolsA: toolsA, ToolsB: toolsB,
	}
	writeJSON(w, http.StatusOK, domain.TraceCompare{A: a, B: b, Diff: diff})
}

func traceTools(det domain.TraceDetail) []string {
	set := map[string]bool{}
	for _, t := range det.Traffic {
		if t.ToolName != "" {
			set[t.ToolName] = true
		}
	}
	out := make([]string, 0, len(set))
	for name := range set {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

func diffStrings(a, b []string) []string {
	inB := map[string]bool{}
	for _, s := range b {
		inB[s] = true
	}
	out := []string{}
	for _, s := range a {
		if !inB[s] {
			out = append(out, s)
		}
	}
	return out
}

// ---------- event ingest ----------

func (s *Server) handleEventsIngest(w http.ResponseWriter, r *http.Request) {
	var agent *domain.RegisteredAgent
	if s.agentAuthRequired() {
		var ok bool
		agent, ok = s.authenticateEventAgent(w, r)
		if !ok {
			return
		}
	}
	body, ok := readBody(w, r, 1<<20)
	if !ok {
		return
	}
	trimmed := strings.TrimSpace(string(body))
	if trimmed == "" || trimmed[0] != '{' {
		apiError(w, http.StatusBadRequest, "invalid_request", "Request body must be a JSON object")
		return
	}
	var envelope map[string]json.RawMessage
	if err := json.Unmarshal(body, &envelope); err != nil || envelope == nil {
		apiError(w, http.StatusBadRequest, "invalid_request", "Request body must be valid JSON")
		return
	}
	var inputs []domain.EventInput
	if rawEvents, ok := envelope["events"]; ok {
		if err := json.Unmarshal(rawEvents, &inputs); err != nil {
			apiError(w, http.StatusBadRequest, "invalid_request", "events must be an array of event inputs")
			return
		}
	} else {
		var one domain.EventInput
		if err := json.Unmarshal(body, &one); err != nil {
			apiError(w, http.StatusBadRequest, "invalid_request", "Request body must be a valid event input")
			return
		}
		inputs = []domain.EventInput{one}
	}
	if len(inputs) == 0 {
		apiError(w, http.StatusBadRequest, "invalid_request", "At least one event is required")
		return
	}
	if len(inputs) > 100 {
		apiError(w, http.StatusBadRequest, "invalid_request", "At most 100 events can be ingested at once")
		return
	}
	now := s.now()
	if agent != nil {
		// Trusted identity always wins over any agent_id supplied in the body.
		firstSession := ""
		for i := range inputs {
			inputs[i].AgentID = agent.ID
			if firstSession == "" {
				firstSession = inputs[i].SessionID
			}
		}
		reason, lerr := s.reg.CheckLimits(r.Context(), agent, firstSession)
		if lerr != nil {
			s.log.Error("event agent limit check failed", "error_class", fmt.Sprintf("%T", lerr))
			apiError(w, http.StatusInternalServerError, "internal_error", "Could not check agent limits")
			return
		}
		if reason != "" {
			s.recordEventAuthFailure(r, agent, reason)
			code, msg := "agent_quota_exceeded", "Agent request quota exceeded"
			if reason == registry.ReasonSessionBudgetExceeded {
				code, msg = "agent_session_budget_exceeded", "Agent session budget exceeded"
			}
			w.Header().Set("Retry-After", "60")
			apiError(w, http.StatusTooManyRequests, code, msg)
			return
		}
	}
	items := make([]domain.Event, 0, len(inputs))
	explicitSpans := make([]bool, len(inputs))
	for i := range inputs {
		explicitSpans[i] = tracing.ValidSpanID(strings.ToLower(strings.TrimSpace(inputs[i].SpanID)))
		ev, msg := s.eventFromInput(inputs[i], now)
		if msg != "" {
			apiError(w, http.StatusBadRequest, "invalid_request", fmt.Sprintf("events[%d]: %s", i, msg))
			return
		}
		items = append(items, ev)
	}
	// A retry that reuses trace_id and span_id is idempotent: return the stored event
	// instead of conflicting or creating a second provenance node.
	existingByKey := map[string]domain.Event{}
	for i := range items {
		if !explicitSpans[i] {
			continue
		}
		traceEvents, lerr := s.st.ListTraceEvents(r.Context(), items[i].TraceID)
		if lerr != nil {
			s.log.Error("event replay lookup failed", "error_class", fmt.Sprintf("%T", lerr))
			apiError(w, http.StatusInternalServerError, "internal_error", "Could not store event")
			return
		}
		for _, existing := range traceEvents {
			existingByKey[existing.TraceID+"\x00"+existing.SpanID] = existing
		}
	}
	sameEvent := func(a, b domain.Event) bool {
		return a.Type == b.Type && a.AgentID == b.AgentID && a.SessionID == b.SessionID && a.TrafficID == b.TrafficID
	}
	deduplicated := make([]bool, len(items))
	batchKeys := map[string]domain.Event{}
	for i := range items {
		if !explicitSpans[i] {
			continue
		}
		key := items[i].TraceID + "\x00" + items[i].SpanID
		if existing, ok := existingByKey[key]; ok {
			if !sameEvent(existing, items[i]) {
				apiError(w, http.StatusConflict, "event_conflict", "An event with this trace_id and span_id already exists with different content")
				return
			}
			items[i] = existing
			deduplicated[i] = true
			continue
		}
		if first, ok := batchKeys[key]; ok {
			if !sameEvent(first, items[i]) {
				apiError(w, http.StatusConflict, "event_conflict", "Duplicate trace_id and span_id in the batch have different content")
				return
			}
			items[i] = first
			deduplicated[i] = true
			continue
		}
		batchKeys[key] = items[i]
	}
	ptrs := make([]*domain.Event, 0, len(items))
	for i := range items {
		if !deduplicated[i] {
			ptrs = append(ptrs, &items[i])
		}
	}
	if len(ptrs) > 0 {
		if err := s.st.CreateEvents(r.Context(), ptrs); err != nil {
			if !errors.Is(err, store.ErrConflict) {
				s.log.Error("event ingest failed", "error_class", fmt.Sprintf("%T", err))
				apiError(w, http.StatusInternalServerError, "internal_error", "Could not store event")
				return
			}
			// A concurrent retry won the insert race. Resolve replays against stored rows.
			for i := range items {
				if deduplicated[i] || !explicitSpans[i] {
					continue
				}
				traceEvents, lerr := s.st.ListTraceEvents(r.Context(), items[i].TraceID)
				if lerr != nil {
					apiError(w, http.StatusInternalServerError, "internal_error", "Could not store event")
					return
				}
				matched := false
				for _, existing := range traceEvents {
					if existing.SpanID == items[i].SpanID && sameEvent(existing, items[i]) {
						items[i] = existing
						deduplicated[i] = true
						matched = true
						break
					}
				}
				if !matched {
					apiError(w, http.StatusConflict, "event_conflict", "An event with this trace_id and span_id already exists with different content")
					return
				}
			}
		}
	}
	for i := range items {
		if deduplicated[i] {
			continue
		}
		s.hub.Publish("event.created", items[i])
		if s.prov != nil {
			s.prov.NotifyEvent(items[i])
		}
	}
	writeJSON(w, http.StatusCreated, map[string]any{"items": items, "deduplicated": countTrue(deduplicated)})
}

func countTrue(flags []bool) int {
	n := 0
	for _, f := range flags {
		if f {
			n++
		}
	}
	return n
}

func (s *Server) eventFromInput(in domain.EventInput, now time.Time) (domain.Event, string) {
	if !domain.ValidEventType(in.Type) {
		return domain.Event{}, "type must be one of the nine observable event types"
	}
	red := s.eng.Redactor()
	title := red.CaptureString(strings.TrimSpace(in.Title), 300)
	if title == "" {
		return domain.Event{}, "title is required"
	}
	summary := red.CaptureString(in.Summary, 2000)
	status := strings.TrimSpace(in.Status)
	if status == "" {
		status = "ok"
	}
	if len(status) > 32 {
		status = status[:32]
	}
	risk := ""
	if strings.TrimSpace(in.Risk) != "" {
		if !domain.ValidRisk(strings.ToLower(strings.TrimSpace(in.Risk))) {
			return domain.Event{}, "risk must be low, medium, high, or critical"
		}
		risk = strings.ToLower(strings.TrimSpace(in.Risk))
	}
	traceID := strings.ToLower(strings.TrimSpace(in.TraceID))
	if !tracing.ValidTraceID(traceID) {
		traceID = tracing.NewTraceID()
	}
	spanID := strings.ToLower(strings.TrimSpace(in.SpanID))
	if !tracing.ValidSpanID(spanID) {
		spanID = tracing.NewSpanID()
	}
	parentSpanID := strings.ToLower(strings.TrimSpace(in.ParentSpanID))
	if !tracing.ValidSpanID(parentSpanID) {
		parentSpanID = ""
	}
	ts := now
	if !in.Timestamp.IsZero() {
		ts = in.Timestamp.UTC()
	}
	dur := in.DurationMS
	if dur < 0 {
		dur = 0
	}
	attrs := json.RawMessage("{}")
	trim := strings.TrimSpace(string(in.Attributes))
	if trim != "" && trim != "null" {
		if trim[0] != '{' {
			return domain.Event{}, "attributes must be a JSON object"
		}
		if len(trim) > 64<<10 {
			attrs = json.RawMessage(`{"truncated":true}`)
		} else if !json.Valid([]byte(trim)) {
			return domain.Event{}, "attributes must be valid JSON"
		} else {
			redAttrs := red.JSON(in.Attributes)
			if len(redAttrs) > 16384 {
				attrs = json.RawMessage(`{"truncated":true}`)
			} else if len(redAttrs) > 0 {
				attrs = redAttrs
			}
		}
	}
	return domain.Event{
		ID: ids.New("evt"), TraceID: traceID, SpanID: spanID, ParentSpanID: parentSpanID,
		SessionID: clip(in.SessionID, 128), AgentID: clip(in.AgentID, 128), ServerID: clip(in.ServerID, 128),
		TrafficID: clip(in.TrafficID, 128), DecisionID: clip(in.DecisionID, 128), Type: in.Type, Title: title,
		Summary: summary, Timestamp: ts, DurationMS: dur, Status: status, Risk: risk,
		Origin: domain.EventOriginAgentReported, Attributes: attrs,
	}, ""
}

func clip(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) > n {
		return s[:n]
	}
	return s
}
