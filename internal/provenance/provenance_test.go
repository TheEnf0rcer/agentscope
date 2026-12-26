package provenance

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/TheEnf0rcer/agentscope/internal/classification"
	"github.com/TheEnf0rcer/agentscope/internal/domain"
	"github.com/TheEnf0rcer/agentscope/internal/ids"
	"github.com/TheEnf0rcer/agentscope/internal/store"
)

type callSpec struct {
	TraceID      string
	AgentID      string
	SessionID    string
	ToolName     string
	Destination  string
	ServerID     string
	Args         map[string]any
	Resp         map[string]any
	At           time.Time
	ReadOnly     bool
	Executed     bool
	NoMeta       bool
	NoDecision   bool
	CallerLabels bool
}

func addProvenanceCall(tb testing.TB, st *store.SQLite, s callSpec) (string, string) {
	tb.Helper()
	if s.ServerID == "" {
		s.ServerID = "srv-test"
	}
	if s.AgentID == "" {
		s.AgentID = "agent-a"
	}
	if s.SessionID == "" {
		s.SessionID = "session-a"
	}
	if s.Args == nil {
		s.Args = map[string]any{}
	}
	if s.Resp == nil {
		s.Resp = map[string]any{"ok": true}
	}
	trfID := ids.New("trf")
	decID := ids.New("dec")
	reqJSON, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]any{"name": s.ToolName, "arguments": s.Args},
	})
	respJSON, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "result": s.Resp})
	toolMeta := map[string]any{
		"description": "test tool", "destination": s.Destination, "read_only": s.ReadOnly,
		"server_id": s.ServerID, "declared_permissions": []string{},
	}
	if s.CallerLabels {
		toolMeta["sensitivity"] = "public"
		toolMeta["trust"] = "trusted"
		toolMeta["classification"] = "public"
	}
	metaJSON := json.RawMessage(`{}`)
	if !s.NoMeta {
		metaJSON, _ = json.Marshal(toolMeta)
	}
	completed := s.At.Add(time.Second)
	tr := &domain.Traffic{
		ID: trfID, Timestamp: s.At, CompletedAt: &completed, SessionID: s.SessionID, AgentID: s.AgentID,
		Role: "tester", ServerID: s.ServerID, Transport: "streamable_http", Method: "tools/call", ToolName: s.ToolName,
		TraceID: s.TraceID, SpanID: "span-" + trfID, JSONRPCID: "1", ProtocolVersion: "2026-07-28", IsToolCall: true,
		Executed: s.Executed, HTTPStatus: 200, ResponseStatus: domain.RespOK, DurationMS: 12, PolicyMode: "enforce",
		Risk: domain.RiskMedium, RequestJSON: reqJSON, ResponseJSON: respJSON,
		ToolMetadata: metaJSON, RequestHeaders: map[string]string{}, ResponseHeaders: map[string]string{},
	}
	if !s.NoDecision {
		tr.PolicyEffect, tr.PolicyAction, tr.PolicyDisposition = domain.EffectAllow, "allow", domain.DispAllowed
	}
	if err := st.CreateTraffic(context.Background(), tr); err != nil {
		tb.Fatalf("create traffic: %v", err)
	}
	events := []*domain.Event{{
		ID: ids.New("evt"), TraceID: s.TraceID, SpanID: "span-req-" + trfID, SessionID: s.SessionID, AgentID: s.AgentID,
		ServerID: s.ServerID, TrafficID: trfID, DecisionID: decID, Type: domain.EventToolRequest, Title: "Tool request",
		Summary: "Synthetic request.", Timestamp: s.At, Status: "info", Risk: domain.RiskMedium, Origin: domain.EventOriginProxyObserved,
		Attributes: json.RawMessage(`{"tool":"` + s.ToolName + `"}`),
	}}
	if !s.NoDecision {
		dec := &domain.Decision{
			ID: decID, TrafficID: trfID, Timestamp: s.At, SessionID: s.SessionID, AgentID: s.AgentID, ServerID: s.ServerID,
			ToolName: s.ToolName, Mode: "enforce", Effect: domain.EffectAllow, Action: "allow",
			Disposition: domain.DispAllowed, ReasonCode: "allowed", Explanation: "Synthetic allow decision.",
			Risk: domain.RiskMedium, Rule: "test-rule",
		}
		if err := st.CreateDecision(context.Background(), dec); err != nil {
			tb.Fatalf("create decision: %v", err)
		}
		events = append(events, &domain.Event{
			ID: ids.New("evt"), TraceID: s.TraceID, SpanID: "span-pol-" + trfID, ParentSpanID: "span-req-" + trfID,
			SessionID: s.SessionID, AgentID: s.AgentID, ServerID: s.ServerID, TrafficID: trfID, DecisionID: decID,
			Type: domain.EventPolicyEvaluation, Title: "Policy evaluation", Summary: "Synthetic allow decision.",
			Timestamp: s.At, Status: "ok", Risk: domain.RiskMedium, Origin: domain.EventOriginProxyObserved,
			Attributes: json.RawMessage(`{"effect":"allow"}`),
		})
	}
	events = append(events, &domain.Event{
		ID: ids.New("evt"), TraceID: s.TraceID, SpanID: "span-resp-" + trfID, ParentSpanID: "span-req-" + trfID,
		SessionID: s.SessionID, AgentID: s.AgentID, ServerID: s.ServerID, TrafficID: trfID, DecisionID: decID,
		Type: domain.EventToolResponse, Title: "Tool response", Summary: "Synthetic response.",
		Timestamp: s.At.Add(10 * time.Millisecond), Status: "ok", Risk: domain.RiskMedium, Origin: domain.EventOriginProxyObserved,
		Attributes: json.RawMessage(`{"tool":"` + s.ToolName + `"}`),
	})
	if err := st.CreateEvents(context.Background(), events); err != nil {
		tb.Fatalf("create events: %v", err)
	}
	return trfID, decID
}

func newTestService(tb testing.TB, st *store.SQLite, cfg classification.Config, now time.Time) *Service {
	tb.Helper()
	clf, err := classification.New(cfg)
	if err != nil {
		tb.Fatalf("classification config: %v", err)
	}
	svc := New(st, clf, Options{
		Enabled: true, QueueSize: 64, Workers: 1, IncompleteAfter: 30 * time.Second, RetentionDays: 30,
		RedactionFields: func() []string { return []string{"password", "custom_secret"} },
		Now:             func() time.Time { return now },
	})
	tb.Cleanup(svc.Close)
	return svc
}

func openTestStore(tb testing.TB) *store.SQLite {
	tb.Helper()
	st, err := store.OpenSQLite(":memory:")
	if err != nil {
		tb.Fatalf("open store: %v", err)
	}
	tb.Cleanup(func() { _ = st.Close() })
	return st
}

func traceNodes(tb testing.TB, st *store.SQLite, traceID string) []domain.ProvenanceNode {
	tb.Helper()
	nodes, _, err := st.QueryProvenanceNodes(context.Background(), domain.ProvenanceFilter{TraceID: traceID, Limit: 500})
	if err != nil {
		tb.Fatalf("query nodes: %v", err)
	}
	return nodes
}

func traceFindings(tb testing.TB, st *store.SQLite, traceID string) []domain.Finding {
	tb.Helper()
	items, err := st.ListFindings(context.Background(), domain.FindingFilter{TraceID: traceID, Limit: 100})
	if err != nil {
		tb.Fatalf("list findings: %v", err)
	}
	return items
}

func hasFindingCategory(findings []domain.Finding, category string) bool {
	for _, f := range findings {
		if f.Category == category {
			return true
		}
	}
	return false
}

func relByType(rels []domain.ProvenanceRelationship, relType string) []domain.ProvenanceRelationship {
	out := []domain.ProvenanceRelationship{}
	for _, r := range rels {
		if r.RelationshipType == relType {
			out = append(out, r)
		}
	}
	return out
}

func TestSyncTraceIsIdempotentStableAndPrivacySafe(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	svc := newTestService(t, st, classification.LabConfig(), now)
	trace := "trace-test-idempotent"
	addProvenanceCall(t, st, callSpec{
		TraceID: trace, ToolName: "email.send_email", Destination: "mock-email.local", ReadOnly: false, Executed: true, At: now,
		Args: map[string]any{"to": "ada@example.invalid", "subject": "Synthetic plan", "body": "RawSecretBody-424242", "password": "RawSecretPassword-98765"},
		Resp: map[string]any{"sent": true},
	})
	if err := svc.SyncTrace(ctx, trace); err != nil {
		t.Fatalf("sync trace: %v", err)
	}
	nodes := traceNodes(t, st, trace)
	rels, err := st.ListRelationshipsForTrace(ctx, trace)
	if err != nil {
		t.Fatalf("list relationships: %v", err)
	}
	findings := traceFindings(t, st, trace)
	if len(nodes) < 5 || len(rels) < 5 {
		t.Fatalf("expected a populated graph, got %d nodes and %d relationships", len(nodes), len(rels))
	}
	if !hasFindingCategory(findings, domain.ProvFindingSensitiveOutbound) {
		t.Fatalf("expected sensitive_outbound_action finding, got %+v", findings)
	}
	idsBefore := map[string]string{}
	for _, n := range nodes {
		if n.ID == "" || len(n.ID) < 5 || n.ID[:4] != "pvn_" {
			t.Fatalf("node id is not stable prefixed id: %q", n.ID)
		}
		if n.TraceID != trace {
			t.Fatalf("node trace mismatch: %+v", n)
		}
		idsBefore[n.ID] = n.NodeType
	}
	for _, needle := range []string{"RawSecretBody-424242", "RawSecretPassword-98765", "RawSecret", "424242", "98765"} {
		found, err := st.ProvenanceContains(ctx, trace, needle)
		if err != nil {
			t.Fatalf("provenance contains: %v", err)
		}
		if found {
			t.Fatalf("raw sensitive marker %q leaked into provenance or findings", needle)
		}
	}

	analysis1, err := st.GetProvenanceAnalysis(ctx, trace)
	if err != nil {
		t.Fatalf("analysis: %v", err)
	}
	rows := func() [5]int {
		n, r, c, e, a, err := st.CountProvenanceRows(ctx)
		if err != nil {
			t.Fatalf("count rows: %v", err)
		}
		return [5]int{n, r, c, e, a}
	}
	counts1 := rows()
	if err := svc.SyncTrace(ctx, trace); err != nil {
		t.Fatalf("second sync: %v", err)
	}
	counts2 := rows()
	if counts1 != counts2 {
		t.Fatalf("second sync changed row counts: %v -> %v", counts1, counts2)
	}
	analysis2, err := st.GetProvenanceAnalysis(ctx, trace)
	if err != nil {
		t.Fatalf("analysis after second sync: %v", err)
	}
	if analysis1.Signature != analysis2.Signature || len(analysis2.FindingIDs) != len(analysis1.FindingIDs) {
		t.Fatalf("analysis changed on unchanged trace: %+v -> %+v", analysis1, analysis2)
	}
	nodesAgain := traceNodes(t, st, trace)
	if len(nodesAgain) != len(nodes) {
		t.Fatalf("node count changed: %d -> %d", len(nodes), len(nodesAgain))
	}
	for _, n := range nodesAgain {
		if idsBefore[n.ID] != n.NodeType {
			t.Fatalf("node id changed or was replaced: %s", n.ID)
		}
	}

	// Retries through the bounded queue coalesce and do not duplicate rows.
	svc.NotifyEvent(domain.Event{TraceID: trace})
	svc.NotifyEvent(domain.Event{TraceID: trace})
	if err := svc.Flush(ctx); err != nil {
		t.Fatalf("flush: %v", err)
	}
	counts3 := rows()
	if counts3 != counts1 {
		t.Fatalf("queued retry changed row counts: %v -> %v", counts1, counts3)
	}
	stats := svc.Stats()
	if stats.Processed < 1 || stats.Dropped != 0 || stats.Failed != 0 {
		t.Fatalf("unexpected queue stats: %+v", stats)
	}
}

func TestUnknownClassificationAndMissingMetadata(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	svc := newTestService(t, st, classification.LabConfig(), now)
	trace := "trace-test-unknown"
	addProvenanceCall(t, st, callSpec{
		TraceID: trace, ToolName: "mystery.operate", NoMeta: true, NoDecision: true, ReadOnly: true, Executed: true, At: now,
		Args: map[string]any{"doc_id": "doc-1"}, Resp: map[string]any{"ok": true},
	})
	if err := svc.SyncTrace(ctx, trace); err != nil {
		t.Fatalf("sync: %v", err)
	}
	analysis, err := st.GetProvenanceAnalysis(ctx, trace)
	if err != nil {
		t.Fatalf("analysis: %v", err)
	}
	if analysis.Status != domain.ProvAnalysisIncomplete {
		t.Fatalf("analysis status = %q, want incomplete", analysis.Status)
	}
	hasReason := func(prefix string) bool {
		for _, r := range analysis.IncompleteReasons {
			if len(r) >= len(prefix) && r[:len(prefix)] == prefix {
				return true
			}
		}
		return false
	}
	if !hasReason("missing_tool_metadata:") || !hasReason("missing_policy_decision:") {
		t.Fatalf("incomplete reasons = %v", analysis.IncompleteReasons)
	}
	nodes := traceNodes(t, st, trace)
	var tool *domain.ProvenanceNode
	for i := range nodes {
		if nodes[i].NodeType == domain.ProvNodeTool {
			tool = &nodes[i]
		}
	}
	if tool == nil {
		t.Fatal("tool node missing")
	}
	if tool.Sensitivity != classification.SensitivityUnknown || tool.Trust != classification.TrustUnknown {
		t.Fatalf("unknown metadata must stay unknown, got sensitivity=%q trust=%q", tool.Sensitivity, tool.Trust)
	}
	if tool.DestinationID != "" {
		t.Fatalf("missing metadata must not invent a destination, got %q", tool.DestinationID)
	}
	classes, err := st.ListClassificationRecordsForNode(ctx, tool.ID)
	if err != nil {
		t.Fatalf("classification records: %v", err)
	}
	foundUnknownSens, foundUnknownTrust := false, false
	for _, c := range classes {
		if c.Kind == "sensitivity" && c.Value == classification.SensitivityUnknown {
			foundUnknownSens = true
		}
		if c.Kind == "trust" && c.Value == classification.TrustUnknown {
			foundUnknownTrust = true
		}
	}
	if !foundUnknownSens || !foundUnknownTrust {
		t.Fatalf("unknown classification records missing: %+v", classes)
	}
	findings := traceFindings(t, st, trace)
	for _, category := range []string{domain.ProvFindingIncompleteTrace, domain.ProvFindingMissingDestination, domain.ProvFindingUnknownClassification} {
		if !hasFindingCategory(findings, category) {
			t.Fatalf("missing %s finding in %+v", category, findings)
		}
	}
}

func TestCallerSuppliedLabelsAreIgnored(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	svc := newTestService(t, st, classification.Config{}, now)
	trace := "trace-test-caller-labels"
	addProvenanceCall(t, st, callSpec{
		TraceID: trace, ToolName: "custom.export", Destination: "external.invalid", CallerLabels: true, Executed: true, At: now,
		Args: map[string]any{"sensitivity": "public", "trust": "trusted", "classification": "public", "note": "synthetic"},
		Resp: map[string]any{"ok": true, "trust": "trusted", "sensitivity": "public"},
	})
	if err := svc.SyncTrace(ctx, trace); err != nil {
		t.Fatalf("sync: %v", err)
	}
	for _, n := range traceNodes(t, st, trace) {
		if n.NodeType != domain.ProvNodeTool {
			continue
		}
		if n.Sensitivity != classification.SensitivityUnknown || n.Trust != classification.TrustUnknown {
			t.Fatalf("caller labels influenced classification: sensitivity=%q trust=%q", n.Sensitivity, n.Trust)
		}
		return
	}
	t.Fatal("tool node missing")
}

func TestAgentAndSessionIsolationPreventsCorrelation(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	cfg := classification.LabConfig()
	svc := newTestService(t, st, cfg, now)
	trace := "trace-test-isolation"
	addProvenanceCall(t, st, callSpec{
		TraceID: trace, AgentID: "agent-a", SessionID: "session-1", ToolName: "docs.read", Destination: "mock-docs.local",
		ReadOnly: true, Executed: true, At: now,
		Args: map[string]any{"doc_id": "d1"}, Resp: map[string]any{"body": "synthetic content", "subject": "synthetic subject"},
	})
	// Same trace and session, different agent: must not correlate.
	addProvenanceCall(t, st, callSpec{
		TraceID: trace, AgentID: "agent-b", SessionID: "session-1", ToolName: "email.send_email", Destination: "mock-email.local",
		Executed: true, At: now.Add(time.Second),
		Args: map[string]any{"body": "outbound synthetic body", "subject": "outbound synthetic subject"}, Resp: map[string]any{"sent": true},
	})
	// Same trace and agent-a but different session: must not correlate either.
	addProvenanceCall(t, st, callSpec{
		TraceID: trace, AgentID: "agent-a", SessionID: "session-2", ToolName: "email.send_email", Destination: "mock-email.local",
		Executed: true, At: now.Add(2 * time.Second),
		Args: map[string]any{"body": "outbound synthetic body", "subject": "outbound synthetic subject"}, Resp: map[string]any{"sent": true},
	})
	if err := svc.SyncTrace(ctx, trace); err != nil {
		t.Fatalf("sync: %v", err)
	}
	rels, err := st.ListRelationshipsForTrace(ctx, trace)
	if err != nil {
		t.Fatalf("relationships: %v", err)
	}
	if got := relByType(rels, domain.ProvRelCorrelatedWith); len(got) != 0 {
		t.Fatalf("cross-agent or cross-session correlation leaked: %+v", got)
	}
	if got := relByType(rels, domain.ProvRelMayReach); len(got) != 0 {
		t.Fatalf("cross-agent or cross-session inference leaked: %+v", got)
	}
	// Destination nodes are scoped by agent and session, so two agents targeting the same
	// destination never share one node labelled with the first agent.
	nodes, _, err := st.QueryProvenanceNodes(ctx, domain.ProvenanceFilter{TraceID: trace, Limit: 100})
	if err != nil {
		t.Fatalf("query all nodes: %v", err)
	}
	emailDests := map[string]bool{}
	for _, n := range nodes {
		if n.NodeType == domain.ProvNodeDestination && n.DestinationID == "mock-email.local" {
			if n.AgentID != "agent-a" && n.AgentID != "agent-b" {
				t.Fatalf("destination has wrong agent owner: %+v", n)
			}
			emailDests[n.AgentID+"\x00"+n.SessionID+"\x00"+n.ID] = true
		}
	}
	if len(emailDests) != 2 {
		t.Fatalf("expected two agent/session destination nodes, got %v", emailDests)
	}
	for _, r := range relByType(rels, domain.ProvRelSentTo) {
		if r.SessionID == "" || r.AgentID == "" {
			t.Fatalf("sent_to relationship lost endpoint ownership: %+v", r)
		}
	}
	// Agent filtering scopes the returned graph to one agent.
	nodesB, totalB, err := st.QueryProvenanceNodes(ctx, domain.ProvenanceFilter{TraceID: trace, AgentID: "agent-b", Limit: 100})
	if err != nil {
		t.Fatalf("query agent b: %v", err)
	}
	if totalB == 0 || len(nodesB) == 0 {
		t.Fatal("agent-b nodes missing")
	}
	for _, n := range nodesB {
		if n.AgentID != "agent-b" {
			t.Fatalf("agent filter returned node for %q", n.AgentID)
		}
	}
	_, totalA, _ := st.QueryProvenanceNodes(ctx, domain.ProvenanceFilter{TraceID: trace, AgentID: "agent-a", Limit: 100})
	_, totalAll, _ := st.QueryProvenanceNodes(ctx, domain.ProvenanceFilter{TraceID: trace, Limit: 100})
	if totalA <= 0 || totalA >= totalAll || totalB >= totalAll {
		t.Fatalf("agent scoping totals: a=%d b=%d all=%d", totalA, totalB, totalAll)
	}
}

func TestAgentReportedEventStaysUnverified(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	svc := newTestService(t, st, classification.LabConfig(), now)
	trace := "trace-test-agent-report"
	ev := &domain.Event{
		ID: ids.New("evt"), TraceID: trace, SpanID: "span-report", SessionID: "session-r", AgentID: "agent-r",
		ServerID: "srv-r", Type: "agent.note", Title: "Agent note", Summary: "Synthetic agent report.",
		Timestamp: now, Status: "info", Origin: domain.EventOriginAgentReported,
		Attributes: json.RawMessage(`{"report_text":"AgentClaimSecret-12345","claim":"upload completed"}`),
	}
	if err := st.CreateEvent(ctx, ev); err != nil {
		t.Fatalf("create event: %v", err)
	}
	if err := svc.SyncTrace(ctx, trace); err != nil {
		t.Fatalf("sync: %v", err)
	}
	nodes := traceNodes(t, st, trace)
	var content *domain.ProvenanceNode
	for i := range nodes {
		if nodes[i].NodeType == domain.ProvNodeExternalContent {
			content = &nodes[i]
		}
	}
	if content == nil {
		t.Fatal("agent-reported content node missing")
	}
	if content.Confidence != classification.ConfidenceLow || content.Trust != classification.TrustUnknown || content.Sensitivity != classification.SensitivityUnknown {
		t.Fatalf("agent report must stay low-confidence and unknown: %+v", content)
	}
	var meta map[string]any
	_ = json.Unmarshal(content.Metadata, &meta)
	if meta["origin"] != domain.EventOriginAgentReported || meta["verified"] != false {
		t.Fatalf("agent-reported metadata = %v", meta)
	}
	rels, _ := st.ListRelationshipsForTrace(ctx, trace)
	reported := relByType(rels, domain.ProvRelReportedEvent)
	if len(reported) != 1 || reported[0].EvidenceType != domain.ProvEvidenceAgentReport || reported[0].Confidence != classification.ConfidenceLow {
		t.Fatalf("reported relationships = %+v", reported)
	}
	if len(relByType(rels, domain.ProvRelCorrelatedWith)) != 0 {
		t.Fatal("agent report must not create correlation")
	}
	findings := traceFindings(t, st, trace)
	if !hasFindingCategory(findings, domain.ProvFindingUnverifiedAssertion) {
		t.Fatalf("expected unverified_provenance_assertion finding, got %+v", findings)
	}
	found, err := st.ProvenanceContains(ctx, trace, "AgentClaimSecret-12345")
	if err != nil {
		t.Fatalf("contains: %v", err)
	}
	if found {
		t.Fatal("raw agent-reported attribute leaked into provenance or findings")
	}
}

func TestReadOnlyUnknownOperationsStillGetClassificationAndDestinationFindings(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	svc := newTestService(t, st, classification.LabConfig(), now)
	trace := "trace-test-readonly-findings"
	addProvenanceCall(t, st, callSpec{
		TraceID: trace, AgentID: "agent-read", ToolName: "mystery.read", Destination: "unapproved.example",
		ReadOnly: true, Executed: true, At: now,
		Args: map[string]any{"password": "synthetic-placeholder", "record_id": "r-1"}, Resp: map[string]any{"ok": true},
	})
	// A second read-only call with no matching rule and no destination has an unknown
	// classification; it must still get findings even though it is not protected.
	addProvenanceCall(t, st, callSpec{
		TraceID: trace, AgentID: "agent-read", ToolName: "mystery.read", Destination: "",
		ReadOnly: true, Executed: true, At: now.Add(time.Second),
		Args: map[string]any{"record_id": "r-2"}, Resp: map[string]any{"ok": true},
	})
	if err := svc.SyncTrace(ctx, trace); err != nil {
		t.Fatalf("sync: %v", err)
	}
	findings := traceFindings(t, st, trace)
	for _, category := range []string{domain.ProvFindingUnknownClassification, domain.ProvFindingMissingDestination, domain.ProvFindingRestrictedUnapproved} {
		if !hasFindingCategory(findings, category) {
			t.Fatalf("read-only operation is missing %s finding; got %+v", category, findings)
		}
	}
}

func TestStaleIncompleteTraceEscalatesOnReanalysis(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	clock := now
	clf, err := classification.New(classification.LabConfig())
	if err != nil {
		t.Fatalf("classification: %v", err)
	}
	svc := New(st, clf, Options{
		Enabled: true, QueueSize: 16, Workers: 1, IncompleteAfter: 30 * time.Second, RetentionDays: 30,
		Now: func() time.Time { return clock },
	})
	defer svc.Close()
	trace := "trace-test-stale"
	tr := &domain.Traffic{
		ID: ids.New("trf"), Timestamp: now, SessionID: "session-stale", AgentID: "agent-stale",
		ServerID: "srv-test", Method: "tools/call", ToolName: "email.send_email", TraceID: trace, IsToolCall: true,
		Executed: false, ResponseStatus: domain.RespPending, PolicyMode: "enforce", PolicyEffect: domain.EffectAllow,
		PolicyAction: "allow", PolicyDisposition: domain.DispAllowed, Risk: domain.RiskMedium,
		RequestJSON:  json.RawMessage(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"email.send_email","arguments":{"body":"synthetic body","subject":"synthetic subject"}}}`),
		ResponseJSON: json.RawMessage(`{}`), ToolMetadata: json.RawMessage(`{"description":"test","destination":"mock-email.local"}`),
		RequestHeaders: map[string]string{}, ResponseHeaders: map[string]string{},
	}
	if err := st.CreateTraffic(ctx, tr); err != nil {
		t.Fatalf("create traffic: %v", err)
	}
	if err := svc.SyncTrace(ctx, trace); err != nil {
		t.Fatalf("first sync: %v", err)
	}
	first, err := st.GetProvenanceAnalysis(ctx, trace)
	if err != nil {
		t.Fatalf("first analysis: %v", err)
	}
	if hasFindingCategory(traceFindings(t, st, trace), domain.ProvFindingIncompleteTrace) {
		t.Fatalf("fresh awaiting trace should not have an incomplete-trace finding yet: %+v", first)
	}
	clock = now.Add(2 * time.Minute)
	if err := svc.SyncTrace(ctx, trace); err != nil {
		t.Fatalf("second sync: %v", err)
	}
	second, err := st.GetProvenanceAnalysis(ctx, trace)
	if err != nil {
		t.Fatalf("second analysis: %v", err)
	}
	if second.Signature == first.Signature {
		t.Fatal("stale escalation did not change the analysis signature")
	}
	if second.Status != domain.ProvAnalysisIncomplete || !hasFindingCategory(traceFindings(t, st, trace), domain.ProvFindingIncompleteTrace) {
		t.Fatalf("stale trace did not escalate: analysis=%+v findings=%+v", second, traceFindings(t, st, trace))
	}
}

func TestToolInventoryChangeTriggersReanalysis(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	svc := newTestService(t, st, classification.LabConfig(), now)
	trace := "trace-test-tool-change"
	tool := &domain.Tool{ServerID: "srv-test", Name: "email.send_email", Description: "v1", Destination: "mock-email.local", ReadOnly: false, InputSchema: json.RawMessage(`{}`)}
	if err := st.UpsertTool(ctx, tool); err != nil {
		t.Fatalf("upsert tool: %v", err)
	}
	addProvenanceCall(t, st, callSpec{
		TraceID: trace, ToolName: "email.send_email", Destination: "mock-email.local", Executed: true, At: now,
		Args: map[string]any{"body": "synthetic body", "subject": "synthetic subject"}, Resp: map[string]any{"sent": true},
	})
	if err := svc.SyncTrace(ctx, trace); err != nil {
		t.Fatalf("first sync: %v", err)
	}
	hasDest := func(want string) bool {
		for _, n := range traceNodes(t, st, trace) {
			if n.NodeType == domain.ProvNodeDestination && n.DestinationID == want {
				return true
			}
		}
		return false
	}
	if !hasDest("mock-email.local") {
		t.Fatal("initial destination node missing")
	}
	tool.Destination = "new-destination.example"
	if err := st.UpsertTool(ctx, tool); err != nil {
		t.Fatalf("update tool: %v", err)
	}
	if err := svc.SyncTrace(ctx, trace); err != nil {
		t.Fatalf("second sync: %v", err)
	}
	if hasDest("mock-email.local") || !hasDest("new-destination.example") {
		t.Fatalf("tool inventory change did not refresh provenance: %+v", traceNodes(t, st, trace))
	}
}

func TestURISanitisationAndFieldNameScrubbing(t *testing.T) {
	clean, hadQuery := sanitizeURI("https://user:super-secret@example.com:8443/path?token=abc#fragment")
	if clean != "https://example.com:8443/path" || !hadQuery {
		t.Fatalf("sanitizeURI = %q, %t", clean, hadQuery)
	}
	if strings.Contains(clean, "super-secret") || strings.Contains(clean, "token") || strings.Contains(clean, "fragment") {
		t.Fatalf("sanitizeURI leaked URL secrets: %q", clean)
	}
	svc := &Service{scrub: func(s string) string { return strings.ReplaceAll(s, "secret", "[redacted]") }}
	b := &traceBuilder{svc: svc}
	in := []string{"secret_field", "ok", strings.Repeat("z", classification.MaxFieldNameLength+1), "bad\nname"}
	for i := 0; i < 90; i++ {
		in = append(in, "field_"+string(rune('a'+i%26))+string(rune('a'+i/26)))
	}
	out := b.cleanFields(in)
	if len(out) > classification.MaxFieldNames {
		t.Fatalf("cleanFields returned %d names", len(out))
	}
	joined := strings.Join(out, ",")
	if strings.Contains(joined, "secret_field") || !strings.Contains(joined, "[redacted]_field") || strings.Contains(joined, "bad\nname") || strings.Contains(joined, strings.Repeat("z", classification.MaxFieldNameLength+1)) {
		t.Fatalf("cleanFields = %q", joined)
	}
}

func TestPruneRetentionAndReanalysisRemoveStaleFindings(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	clock := now
	clf, err := classification.New(classification.LabConfig())
	if err != nil {
		t.Fatalf("classification: %v", err)
	}
	svc := New(st, clf, Options{
		Enabled: true, QueueSize: 16, Workers: 1, RetentionDays: 1, IncompleteAfter: 30 * time.Second,
		Now: func() time.Time { return clock }, RedactionFields: func() []string { return []string{"password"} },
	})
	defer svc.Close()
	trace := "trace-test-retention"
	addProvenanceCall(t, st, callSpec{
		TraceID: trace, AgentID: "agent-old", ToolName: "email.send_email", Destination: "mock-email.local",
		Executed: true, At: now, Args: map[string]any{"body": "old synthetic body", "subject": "old"}, Resp: map[string]any{"sent": true},
	})
	if err := svc.SyncTrace(ctx, trace); err != nil {
		t.Fatalf("sync: %v", err)
	}
	// A newer trace must stay intact when only the older trace is outside retention.
	clock = now.Add(60 * time.Hour)
	recent := "trace-test-retention-recent"
	addProvenanceCall(t, st, callSpec{
		TraceID: recent, AgentID: "agent-new", ToolName: "email.send_email", Destination: "mock-email.local",
		Executed: true, At: clock, Args: map[string]any{"body": "new synthetic body", "subject": "new"}, Resp: map[string]any{"sent": true},
	})
	if err := svc.SyncTrace(ctx, recent); err != nil {
		t.Fatalf("sync recent: %v", err)
	}
	clock = now.Add(72 * time.Hour)
	removed, err := svc.Prune(ctx, clock)
	if err != nil {
		t.Fatalf("prune: %v", err)
	}
	if removed == 0 {
		t.Fatal("expected pruned rows")
	}
	if got := traceNodes(t, st, trace); len(got) != 0 {
		t.Fatalf("retention left %d old nodes", len(got))
	}
	if _, err := st.GetProvenanceAnalysis(ctx, trace); err == nil {
		t.Fatal("retention left the old analysis row")
	}
	if len(traceFindings(t, st, trace)) == 0 {
		t.Fatal("findings were removed with provenance retention; findings are a separate review record")
	}
	if got := traceNodes(t, st, recent); len(got) == 0 {
		t.Fatal("retention removed a recent trace that is still inside the window")
	}
	if _, err := st.GetProvenanceAnalysis(ctx, recent); err != nil {
		t.Fatalf("recent trace analysis was removed: %v", err)
	}
}
