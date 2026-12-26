package store

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/TheEnf0rcer/agentscope/internal/domain"
)

func openTestStore(t *testing.T) *SQLite {
	t.Helper()
	st, err := OpenSQLite(":memory:")
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func TestOpenSQLiteAndPing(t *testing.T) {
	if _, err := OpenSQLite(""); err == nil {
		t.Fatal("expected empty DSN error")
	}
	dsn := filepath.Join(t.TempDir(), "nested", "agentscope.db")
	st, err := OpenSQLite(dsn)
	if err != nil {
		t.Fatalf("OpenSQLite file: %v", err)
	}
	ctx := context.Background()
	if err := st.Ping(ctx); err != nil {
		t.Fatalf("Ping: %v", err)
	}
	if st.DB() == nil {
		t.Fatal("DB() returned nil")
	}
	// Reopening the same file must be safe (migrations are idempotent).
	if err := st.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	st2, err := OpenSQLite(dsn)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer st2.Close()
	if err := st2.Ping(ctx); err != nil {
		t.Fatalf("reopen ping: %v", err)
	}
}

func TestDialectRebind(t *testing.T) {
	q := "SELECT * FROM t WHERE a = ? AND b = ?"
	if got := SQLiteDialect.Rebind(q); got != q {
		t.Fatalf("sqlite rebind = %q", got)
	}
	pg := Dialect{Name: "postgres", RebindFn: func(s string) string {
		n := 0
		var b strings.Builder
		for _, r := range s {
			if r == '?' {
				n++
				b.WriteString("$" + string(rune('0'+n)))
			} else {
				b.WriteRune(r)
			}
		}
		return b.String()
	}}
	if got := pg.Rebind(q); got != "SELECT * FROM t WHERE a = $1 AND b = $2" {
		t.Fatalf("postgres rebind = %q", got)
	}
}

func TestAgentsSessionsAndTrafficLifecycle(t *testing.T) {
	st := openTestStore(t)
	ctx := context.Background()
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)

	if err := st.UpsertAgent(ctx, domain.Agent{ID: "", Name: "bad"}); err == nil {
		t.Fatal("expected empty agent id error")
	}
	if err := st.UpsertAgent(ctx, domain.Agent{ID: "agent-1", Name: "Agent One", FirstSeen: now.Add(-time.Hour), LastSeen: now}); err != nil {
		t.Fatalf("UpsertAgent: %v", err)
	}
	// Second upsert without a name keeps the previous name.
	if err := st.UpsertAgent(ctx, domain.Agent{ID: "agent-1", LastSeen: now.Add(time.Hour)}); err != nil {
		t.Fatalf("UpsertAgent update: %v", err)
	}
	agents, err := st.ListAgents(ctx, now.Add(-2*time.Hour))
	if err != nil || len(agents) != 1 || agents[0].Name != "Agent One" || !agents[0].LastSeen.Equal(now.Add(time.Hour)) {
		t.Fatalf("ListAgents = %+v, %v", agents, err)
	}
	if empty, _ := st.ListAgents(ctx, now.Add(2*time.Hour)); len(empty) != 0 {
		t.Fatalf("future filter returned agents: %+v", empty)
	}

	if err := st.UpsertSession(ctx, domain.Session{ID: "", AgentID: "agent-1"}); err == nil {
		t.Fatal("expected empty session id error")
	}
	if err := st.UpsertSession(ctx, domain.Session{ID: "sess-1", AgentID: "agent-1", Role: "analyst", FirstSeen: now, LastSeen: now}); err != nil {
		t.Fatalf("UpsertSession: %v", err)
	}
	if err := st.UpsertSession(ctx, domain.Session{ID: "sess-1", AgentID: "agent-1", Role: "admin", LastSeen: now.Add(time.Minute), ToolCalls: 3, Status: "idle"}); err != nil {
		t.Fatalf("UpsertSession update: %v", err)
	}
	agents, _ = st.ListAgents(ctx, now.Add(-time.Hour))
	if len(agents) != 1 || agents[0].SessionCount != 1 {
		t.Fatalf("agent session count = %+v", agents)
	}
	// Anonymous session creates an agent row.
	if err := st.UpsertSession(ctx, domain.Session{ID: "sess-2"}); err != nil {
		t.Fatalf("anonymous session: %v", err)
	}

	completed := now.Add(500 * time.Millisecond)
	tr := &domain.Traffic{
		ID: "trf_1", Timestamp: now, SessionID: "sess-1", AgentID: "agent-1", Role: "analyst", ServerID: "srv-a",
		Transport: "streamable_http", Method: "tools/call", ToolName: "docs.read", TraceID: "trace-a", SpanID: "span-a",
		JSONRPCID: "1", ProtocolVersion: "2026-07-28", IsToolCall: true, Executed: true, HTTPStatus: 200, UpstreamStatus: 200,
		PolicyEffect: "allow", PolicyAction: "allow", PolicyDisposition: "allowed", PolicyMode: "enforce", Risk: "low",
		RequestJSON: json.RawMessage(`{"q":"x"}`), RequestHeaders: map[string]string{"Content-Type": "application/json"},
		ToolMetadata: json.RawMessage(`{"k":"v"}`),
	}
	if err := st.CreateTraffic(ctx, tr); err != nil {
		t.Fatalf("CreateTraffic: %v", err)
	}
	if tr.ResponseStatus != domain.RespPending || tr.ToolMetadata == nil {
		t.Fatalf("CreateTraffic defaults missing: %+v", tr)
	}
	tr.ResponseJSON = json.RawMessage(`{"ok":true}`)
	tr.ResponseStatus = domain.RespOK
	tr.ResponseHeaders = map[string]string{"Content-Type": "application/json"}
	tr.HTTPStatus = 201
	tr.UpstreamStatus = 201
	tr.DurationMS = 42
	tr.Streamed = true
	tr.StreamEvents = 2
	tr.CompletedAt = &completed
	tr.ParentSpanID = "parent-a"
	tr.CaptureTruncated = true
	tr.Error = ""
	if err := st.UpdateTraffic(ctx, tr); err != nil {
		t.Fatalf("UpdateTraffic: %v", err)
	}
	got, err := st.GetTraffic(ctx, "trf_1")
	if err != nil {
		t.Fatalf("GetTraffic: %v", err)
	}
	if got.CompletedAt == nil || !got.CompletedAt.Equal(completed) || got.DurationMS != 42 || !got.Streamed || got.StreamEvents != 2 || !got.CaptureTruncated {
		t.Fatalf("GetTraffic mismatch: %+v", got)
	}
	if string(got.RequestJSON) != `{"q":"x"}` || string(got.ResponseJSON) != `{"ok":true}` || got.RequestHeaders["Content-Type"] != "application/json" || string(got.ToolMetadata) != `{"k":"v"}` {
		t.Fatalf("GetTraffic JSON mismatch: %+v", got)
	}
	if _, err := st.GetTraffic(ctx, "missing"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing traffic err = %v", err)
	}
	if err := st.UpdateTraffic(ctx, &domain.Traffic{ID: "missing"}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing update err = %v", err)
	}
	if err := st.CreateTraffic(ctx, &domain.Traffic{}); err == nil {
		t.Fatal("expected traffic id error")
	}

	// More rows for filters and pagination.
	for i, spec := range []struct {
		id, session, agent, server, method, tool, disp, risk, trace string
		ts                                                          time.Time
	}{
		{"trf_2", "sess-1", "agent-1", "srv-a", "tools/call", "email.send_email", "blocked", "high", "trace-b", now.Add(time.Minute)},
		{"trf_3", "sess-2", "agent-2", "srv-b", "tools/list", "", "not_evaluated", "", "trace-b", now.Add(2 * time.Minute)},
		{"trf_4", "sess-2", "agent-2", "srv-b", "tools/call", "docs.read", "allowed", "low", "trace-c", now.Add(3 * time.Minute)},
	} {
		_ = i
		action := "allow"
		if spec.disp == "blocked" {
			action = "deny"
		} else if spec.disp == "not_evaluated" {
			action = "not_evaluated"
		}
		row := &domain.Traffic{ID: spec.id, Timestamp: spec.ts, SessionID: spec.session, AgentID: spec.agent, ServerID: spec.server,
			Transport: "stdio", Method: spec.method, ToolName: spec.tool, TraceID: spec.trace, SpanID: "span-" + spec.id,
			IsToolCall: spec.tool != "", Executed: spec.tool != "", PolicyDisposition: spec.disp, PolicyAction: action, Risk: spec.risk,
			ResponseStatus: "ok", HTTPStatus: 200, DurationMS: 10}
		if err := st.CreateTraffic(ctx, row); err != nil {
			t.Fatalf("create %s: %v", spec.id, err)
		}
	}
	items, total, err := st.ListTraffic(ctx, domain.TrafficFilter{Limit: 2})
	if err != nil || total != 4 || len(items) != 2 {
		t.Fatalf("list limit: total=%d len=%d err=%v", total, len(items), err)
	}
	// Ordered newest first.
	if items[0].ID != "trf_4" || items[1].ID != "trf_3" {
		t.Fatalf("order = %s, %s", items[0].ID, items[1].ID)
	}
	items, total, _ = st.ListTraffic(ctx, domain.TrafficFilter{Limit: 2, Offset: 2})
	if total != 4 || len(items) != 2 || items[0].ID != "trf_2" {
		t.Fatalf("offset page = %+v total=%d", items, total)
	}
	filters := []struct {
		f    domain.TrafficFilter
		want int
	}{
		{domain.TrafficFilter{Q: "EMAIL"}, 1},
		{domain.TrafficFilter{Method: "tools/list"}, 1},
		{domain.TrafficFilter{Agent: "agent-2"}, 2},
		{domain.TrafficFilter{Session: "sess-1"}, 2},
		{domain.TrafficFilter{Server: "srv-a"}, 2},
		{domain.TrafficFilter{Decision: "blocked"}, 1},
		{domain.TrafficFilter{Action: "not_evaluated"}, 1},
		{domain.TrafficFilter{Risk: "high"}, 1},
		{domain.TrafficFilter{TraceID: "trace-b"}, 2},
	}
	for _, tc := range filters {
		_, n, err := st.ListTraffic(ctx, tc.f)
		if err != nil || n != tc.want {
			t.Fatalf("filter %+v: n=%d err=%v want=%d", tc.f, n, err, tc.want)
		}
	}
	exp, err := st.ExportTraffic(ctx, domain.TrafficFilter{TraceID: "trace-b"})
	if err != nil || len(exp) != 2 {
		t.Fatalf("ExportTraffic = %d, %v", len(exp), err)
	}
	// Default limit (0 -> 100) and clamp.
	if items, _, _ := st.ListTraffic(ctx, domain.TrafficFilter{}); len(items) != 4 {
		t.Fatalf("unbounded list len = %d", len(items))
	}
	since, err := st.TrafficSince(ctx, now.Add(90*time.Second))
	if err != nil || len(since) != 2 {
		t.Fatalf("TrafficSince = %d, %v", len(since), err)
	}
}

func TestDecisionsApprovalsAndEvalCounts(t *testing.T) {
	st := openTestStore(t)
	ctx := context.Background()
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)

	if err := st.CreateDecision(ctx, &domain.Decision{ID: ""}); err == nil {
		t.Fatal("expected decision id error")
	}
	for i, d := range []domain.Decision{
		{ID: "dec_1", TrafficID: "trf_1", Timestamp: now, SessionID: "s1", ToolName: "docs.read", Mode: "enforce", Effect: "allow", Action: "allow", Disposition: "allowed", ReasonCode: "allowed_by_policy", Risk: "low", Rule: "role", LatencyMS: 2},
		{ID: "dec_2", TrafficID: "trf_2", Timestamp: now.Add(time.Second), SessionID: "s1", ToolName: "email.send_email", Mode: "enforce", Effect: "require_approval", Action: "require_approval", Disposition: "pending", ReasonCode: "approval_required", Risk: "high", Rule: "approval", ObservedOnly: true},
		{ID: "dec_3", TrafficID: "trf_2", Timestamp: now.Add(2 * time.Second), SessionID: "s2", ToolName: "system.shell", Mode: "observe", Effect: "deny", Action: "allow", Disposition: "observed", ReasonCode: "explicit_deny", Risk: "medium", Rule: "tools.deny", ObservedOnly: true},
	} {
		_ = i
		row := d
		if err := st.CreateDecision(ctx, &row); err != nil {
			t.Fatalf("CreateDecision %s: %v", d.ID, err)
		}
	}
	list, err := st.ListDecisions(ctx, domain.DecisionFilter{Limit: 2})
	if err != nil || len(list) != 2 || list[0].ID != "dec_3" {
		t.Fatalf("ListDecisions = %+v, %v", list, err)
	}
	for _, tc := range []struct {
		f    domain.DecisionFilter
		want int
	}{
		{domain.DecisionFilter{SessionID: "s1"}, 2},
		{domain.DecisionFilter{Tool: "system.shell"}, 1},
		{domain.DecisionFilter{Effect: "deny"}, 1},
	} {
		l, err := st.ListDecisions(ctx, tc.f)
		if err != nil || len(l) != tc.want {
			t.Fatalf("decision filter %+v: %d %v", tc.f, len(l), err)
		}
		n, err := st.CountDecisions(ctx, tc.f)
		if err != nil || n != tc.want {
			t.Fatalf("CountDecisions %+v: %d %v", tc.f, n, err)
		}
	}
	if n, _ := st.CountDecisions(ctx, domain.DecisionFilter{}); n != 3 {
		t.Fatalf("CountDecisions all = %d", n)
	}
	byTraffic, err := st.ListDecisionsByTraffic(ctx, "trf_2")
	if err != nil || len(byTraffic) != 2 {
		t.Fatalf("ListDecisionsByTraffic = %+v, %v", byTraffic, err)
	}
	dec := list[0]
	dec.Explanation = "updated"
	if err := st.UpdateDecision(ctx, &dec); err != nil {
		t.Fatalf("UpdateDecision: %v", err)
	}
	if err := st.UpdateDecision(ctx, &domain.Decision{ID: "missing"}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing decision update = %v", err)
	}
	since, _ := st.DecisionsSince(ctx, now.Add(time.Second))
	if len(since) != 2 {
		t.Fatalf("DecisionsSince len = %d", len(since))
	}

	// Approvals.
	if err := st.CreateApproval(ctx, &domain.Approval{ID: ""}); err == nil {
		t.Fatal("expected approval id error")
	}
	pending := &domain.Approval{ID: "apr_1", DecisionID: "dec_2", TrafficID: "trf_2", SessionID: "s1", ToolName: "email.send_email", Risk: "high", Reason: "approval", Arguments: json.RawMessage(`{"to":"a@b.c"}`), RequestedAt: now, ExpiresAt: now.Add(time.Minute)}
	if err := st.CreateApproval(ctx, pending); err != nil {
		t.Fatalf("CreateApproval: %v", err)
	}
	if pending.Status != domain.ApprovalPending {
		t.Fatalf("approval default status = %q", pending.Status)
	}
	approvedAt := now.Add(10 * time.Second)
	approved := &domain.Approval{ID: "apr_2", DecisionID: "dec_2", RequestedAt: now, ExpiresAt: now.Add(time.Minute)}
	if err := st.CreateApproval(ctx, approved); err != nil {
		t.Fatal(err)
	}
	approved.Status = domain.ApprovalApproved
	approved.DecidedAt = &approvedAt
	approved.DecidedBy = "operator"
	approved.Note = "ok"
	if err := st.UpdateApproval(ctx, approved); err != nil {
		t.Fatalf("UpdateApproval: %v", err)
	}
	got, err := st.GetApproval(ctx, "apr_2")
	if err != nil || got.Status != domain.ApprovalApproved || got.DecidedBy != "operator" || got.DecidedAt == nil {
		t.Fatalf("GetApproval = %+v, %v", got, err)
	}
	if _, err := st.GetApproval(ctx, "missing"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing approval = %v", err)
	}
	if err := st.UpdateApproval(ctx, &domain.Approval{ID: "missing"}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing approval update = %v", err)
	}
	pend, err := st.ListApprovals(ctx, domain.ApprovalFilter{Status: domain.ApprovalPending})
	if err != nil || len(pend) != 1 || pend[0].ID != "apr_1" || string(pend[0].Arguments) != `{"to":"a@b.c"}` {
		t.Fatalf("pending approvals = %+v, %v", pend, err)
	}
	if n, _ := st.CountApprovals(ctx, domain.ApprovalFilter{Status: domain.ApprovalPending}); n != 1 {
		t.Fatalf("CountApprovals pending = %d", n)
	}
	if n, _ := st.CountApprovals(ctx, domain.ApprovalFilter{}); n != 2 {
		t.Fatalf("CountApprovals all = %d", n)
	}
	if err := st.ExpireApprovals(ctx, now.Add(2*time.Minute)); err != nil {
		t.Fatalf("ExpireApprovals: %v", err)
	}
	got, _ = st.GetApproval(ctx, "apr_1")
	if got.Status != domain.ApprovalExpired || got.Note != "expired" {
		t.Fatalf("expired approval = %+v", got)
	}
	got2, _ := st.GetApproval(ctx, "apr_2")
	if got2.Status != domain.ApprovalApproved {
		t.Fatalf("approved approval expired: %+v", got2)
	}

	// EvalCounts are based on executed tool calls.
	if err := st.UpsertSession(ctx, domain.Session{ID: "s1", FirstSeen: now.Add(-30 * time.Second), LastSeen: now}); err != nil {
		t.Fatal(err)
	}
	for i, row := range []struct {
		id, tool string
		ts       time.Time
		exec     bool
	}{
		{"t1", "docs.read", now.Add(-20 * time.Second), true},
		{"t2", "docs.read", now.Add(-10 * time.Second), true},
		{"t3", "email.send_email", now.Add(-5 * time.Second), true},
		{"t4", "docs.read", now.Add(-90 * time.Second), true},
		{"t5", "system.shell", now.Add(-1 * time.Second), false},
	} {
		_ = i
		tr := &domain.Traffic{ID: row.id, Timestamp: row.ts, SessionID: "s1", AgentID: "a1", ServerID: "s", Method: "tools/call", ToolName: row.tool, IsToolCall: true, Executed: row.exec, ResponseStatus: "ok"}
		if err := st.CreateTraffic(ctx, tr); err != nil {
			t.Fatal(err)
		}
	}
	counts, err := st.EvalCounts(ctx, domain.EvalCountQuery{SessionID: "s1", ToolName: "docs.read", Now: now, WindowSeconds: 60})
	if err != nil {
		t.Fatalf("EvalCounts: %v", err)
	}
	if counts.SessionCalls != 4 || counts.DistinctTools != 2 || counts.ToolSessionCalls != 3 || counts.ToolWindowCalls != 2 || counts.SessionWindowCalls != 3 || !counts.ToolSeen || counts.SessionAgeSeconds != 30 {
		t.Fatalf("EvalCounts = %+v", counts)
	}
	// Unknown session/tool returns zeros without error.
	empty, err := st.EvalCounts(ctx, domain.EvalCountQuery{SessionID: "ghost", ToolName: "x", Now: now})
	if err != nil || empty.SessionCalls != 0 || empty.ToolSeen {
		t.Fatalf("empty EvalCounts = %+v, %v", empty, err)
	}
}

func TestInventoryObserveAndCounts(t *testing.T) {
	st := openTestStore(t)
	ctx := context.Background()
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)

	if err := st.UpsertTool(ctx, &domain.Tool{ServerID: "srv"}); err == nil {
		t.Fatal("expected tool server/name error")
	}
	advAt := now.Add(-time.Hour)
	tool := &domain.Tool{ServerID: "srv", Name: "docs.read", Description: "Read docs", InputSchema: json.RawMessage(`{"type":"object"}`),
		OwnerRisk: "low", ReadOnly: true, Destination: "docs.local", DeclaredPermissions: []string{"docs:read"}, Advertised: true,
		Source: "tools_list", AdvertisedAt: &advAt, ObservedCalls: 5, ObservedDeniedCalls: 1}
	if err := st.UpsertTool(ctx, tool); err != nil {
		t.Fatalf("UpsertTool: %v", err)
	}
	// Upsert without observations must not reset counters; empty destination keeps old.
	update := &domain.Tool{ServerID: "srv", Name: "docs.read", Description: "Read docs v2", InputSchema: json.RawMessage(`{"type":"object","properties":{"q":{"type":"string"}}}`), OwnerRisk: "", Advertised: false, ReadOnly: false, Destination: ""}
	if err := st.UpsertTool(ctx, update); err != nil {
		t.Fatalf("UpsertTool update: %v", err)
	}
	got, err := st.GetTool(ctx, "srv", "docs.read")
	if err != nil {
		t.Fatalf("GetTool: %v", err)
	}
	// Empty owner_risk/source on upsert fall back to defaults while destination and counters are kept.
	if got.Description != "Read docs v2" || got.ObservedCalls != 5 || got.Destination != "docs.local" || got.OwnerRisk != "medium" || got.Source != "configured" || !got.Advertised {
		t.Fatalf("GetTool merge = %+v", got)
	}
	if _, err := st.GetTool(ctx, "srv", "missing"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing tool = %v", err)
	}
	if err := st.RecordToolObservation(ctx, "srv", "docs.read", now, true); err != nil {
		t.Fatalf("observe executed: %v", err)
	}
	if err := st.RecordToolObservation(ctx, "srv", "docs.read", now, false); err != nil {
		t.Fatalf("observe denied: %v", err)
	}
	got, _ = st.GetTool(ctx, "srv", "docs.read")
	if got.ObservedCalls != 6 || got.ObservedDeniedCalls != 2 || got.LastInvokedAt == nil {
		t.Fatalf("observation counters = %+v", got)
	}
	// Unadvertised tool becomes visible after observation.
	if err := st.RecordToolObservation(ctx, "srv", "rogue.tool", now, false); err != nil {
		t.Fatalf("observe rogue: %v", err)
	}
	rogue, err := st.GetTool(ctx, "srv", "rogue.tool")
	if err != nil || rogue.ObservedDeniedCalls != 1 || rogue.Source != "observed" || rogue.Advertised || rogue.OwnerRisk != "medium" {
		t.Fatalf("rogue tool = %+v, %v", rogue, err)
	}
	tools, err := st.ListTools(ctx)
	if err != nil || len(tools) != 2 || tools[0].Name != "docs.read" || tools[1].Name != "rogue.tool" {
		t.Fatalf("ListTools = %+v, %v", tools, err)
	}

	// Resources.
	if err := st.UpsertResource(ctx, &domain.Resource{ServerID: "srv"}); err == nil {
		t.Fatal("expected resource ids error")
	}
	res := &domain.Resource{ServerID: "srv", URI: "mock://docs/DOC-001", Name: "Doc 1", Description: "d", MIMEType: "text/plain", Advertised: true, AdvertisedAt: &advAt}
	if err := st.UpsertResource(ctx, res); err != nil {
		t.Fatalf("UpsertResource: %v", err)
	}
	// Re-advertise without name must keep the previous name/counters.
	if err := st.UpsertResource(ctx, &domain.Resource{ServerID: "srv", URI: "mock://docs/DOC-001", Advertised: true}); err != nil {
		t.Fatal(err)
	}
	if err := st.RecordResourceRead(ctx, "srv", "mock://docs/DOC-001", "Doc 1", now); err != nil {
		t.Fatalf("RecordResourceRead: %v", err)
	}
	resources, err := st.ListResources(ctx)
	if err != nil || len(resources) != 1 || resources[0].ObservedReads != 1 || resources[0].Name != "Doc 1" || resources[0].LastReadAt == nil {
		t.Fatalf("ListResources = %+v, %v", resources, err)
	}

	// Prompts.
	if err := st.UpsertPrompt(ctx, &domain.Prompt{ServerID: "srv"}); err == nil {
		t.Fatal("expected prompt ids error")
	}
	prompt := &domain.Prompt{ServerID: "srv", Name: "triage_ticket", Description: "Triage", Arguments: json.RawMessage(`[{"name":"ticket_id"}]`), Advertised: true, AdvertisedAt: &advAt}
	if err := st.UpsertPrompt(ctx, prompt); err != nil {
		t.Fatalf("UpsertPrompt: %v", err)
	}
	if err := st.RecordPromptGet(ctx, "srv", "triage_ticket", "Triage", now); err != nil {
		t.Fatalf("RecordPromptGet: %v", err)
	}
	prompts, err := st.ListPrompts(ctx)
	if err != nil || len(prompts) != 1 || prompts[0].ObservedGets != 1 || prompts[0].LastGetAt == nil {
		t.Fatalf("ListPrompts = %+v, %v", prompts, err)
	}
}

func TestEventsTracesFindingsLabDashboardAndPrune(t *testing.T) {
	st := openTestStore(t)
	ctx := context.Background()
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	if ok, err := st.HasSeedData(ctx); err != nil || ok {
		t.Fatalf("empty HasSeedData = %v, %v", ok, err)
	}
	if run, results, err := st.LatestLabRun(ctx); err != nil || run != nil || len(results) != 0 {
		t.Fatalf("empty LatestLabRun = %+v, %+v, %v", run, results, err)
	}

	// Events and traces.
	traceID := "0123456789abcdef0123456789abcdef"
	base := domain.Event{TraceID: traceID, SpanID: "1111111111111111", SessionID: "s1", AgentID: "a1", Type: domain.EventUserRequest, Title: "User asks", Status: "ok", Timestamp: now}
	if err := st.CreateEvent(ctx, &domain.Event{}); err == nil {
		t.Fatal("expected event required error")
	}
	e1 := base
	e1.ID = "evt_1"
	if err := st.CreateEvent(ctx, &e1); err != nil {
		t.Fatalf("CreateEvent: %v", err)
	}
	// Duplicate event id -> conflict.
	if err := st.CreateEvent(ctx, &e1); !errors.Is(err, ErrConflict) {
		t.Fatalf("duplicate event err = %v", err)
	}
	e2 := base
	e2.ID, e2.SpanID, e2.ParentSpanID, e2.Type, e2.Title, e2.Status, e2.Risk = "evt_2", "2222222222222222", "1111111111111111", domain.EventToolRequest, "Calling docs.read", "ok", "low"
	e2.Timestamp = now.Add(time.Second)
	e2.TrafficID, e2.DecisionID = "trf_1", "dec_1"
	e2.Attributes = json.RawMessage(`{"tool":"docs.read"}`)
	if err := st.CreateEvent(ctx, &e2); err != nil {
		t.Fatal(err)
	}
	e3 := base
	e3.ID, e3.SpanID, e3.ParentSpanID, e3.Type, e3.Title, e3.Status, e3.Risk = "evt_3", "3333333333333333", "2222222222222222", domain.EventToolResponse, "Blocked", "blocked", "high"
	e3.Timestamp = now.Add(2 * time.Second)
	e3.DurationMS = 25
	e3.TrafficID, e3.DecisionID = "trf_1", "dec_1"
	if err := st.CreateEvent(ctx, &e3); err != nil {
		t.Fatal(err)
	}
	evts, err := st.ListTraceEvents(ctx, traceID)
	if err != nil || len(evts) != 3 || evts[0].ID != "evt_1" || evts[2].ID != "evt_3" {
		t.Fatalf("ListTraceEvents = %+v, %v", evts, err)
	}
	if string(evts[1].Attributes) != `{"tool":"docs.read"}` {
		t.Fatalf("attributes = %s", evts[1].Attributes)
	}
	evts[0].Summary = "updated summary"
	if err := st.UpdateEvent(ctx, &evts[0]); err != nil {
		t.Fatalf("UpdateEvent: %v", err)
	}
	if err := st.UpdateEvent(ctx, &domain.Event{ID: "missing"}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing event update = %v", err)
	}
	summary, err := st.GetTraceSummary(ctx, traceID)
	if err != nil {
		t.Fatalf("GetTraceSummary: %v", err)
	}
	if summary.EventCount != 3 || summary.ToolCalls != 1 || summary.BlockedCalls != 1 || summary.Status != "blocked" || summary.MaxRisk != "high" || summary.Title != "User asks" || summary.DurationMS != 2025 {
		t.Fatalf("trace summary = %+v", summary)
	}
	if _, err := st.GetTraceSummary(ctx, "missing"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing trace summary = %v", err)
	}
	summaries, err := st.ListTraceSummaries(ctx, 10)
	if err != nil || len(summaries) != 1 || summaries[0].TraceID != traceID {
		t.Fatalf("ListTraceSummaries = %+v, %v", summaries, err)
	}
	byTraffic, err := st.ListEventsByTraffic(ctx, "trf_1")
	if err != nil || len(byTraffic) != 2 {
		t.Fatalf("ListEventsByTraffic = %+v, %v", byTraffic, err)
	}

	// Link decisions/traffic to this trace for trace joins.
	if err := st.CreateTraffic(ctx, &domain.Traffic{ID: "trf_1", Timestamp: now, SessionID: "s1", AgentID: "a1", ServerID: "srv", Method: "tools/call", ToolName: "docs.read", TraceID: traceID, SpanID: "2222222222222222", IsToolCall: true, Executed: false, PolicyDisposition: "blocked", PolicyEffect: "deny", PolicyAction: "deny", Risk: "high", DurationMS: 25, ResponseStatus: "policy_blocked"}); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateDecision(ctx, &domain.Decision{ID: "dec_1", TrafficID: "trf_1", Timestamp: now, SessionID: "s1", ToolName: "docs.read", Effect: "deny", Action: "deny", Disposition: "blocked", ReasonCode: "explicit_deny", Risk: "high"}); err != nil {
		t.Fatal(err)
	}
	if decs, err := st.ListDecisionsForTrace(ctx, traceID); err != nil || len(decs) != 1 || decs[0].ID != "dec_1" {
		t.Fatalf("ListDecisionsForTrace = %+v, %v", decs, err)
	}
	if trs, err := st.ListTrafficForTrace(ctx, traceID); err != nil || len(trs) != 1 || trs[0].ID != "trf_1" {
		t.Fatalf("ListTrafficForTrace = %+v, %v", trs, err)
	}

	// Findings.
	if _, _, err := st.UpsertFinding(ctx, nil); err == nil {
		t.Fatal("expected nil finding error")
	}
	find := &domain.Finding{Title: "Policy bypass", Category: "unexpected_tool_invocation", Severity: "high", Confidence: "high", Description: "desc", Component: "proxy", ExpectedBehavior: "block", ObservedBehavior: "allowed", Remediation: "fix", FirstSeen: now, LastSeen: now, Source: "lab"}
	created, isNew, err := st.UpsertFinding(ctx, find)
	if err != nil || !isNew || created.ID == "" || created.Fingerprint == "" || created.Occurrences != 1 || created.Status != domain.FindingOpen {
		t.Fatalf("UpsertFinding create = %+v new=%v err=%v", created, isNew, err)
	}
	firstID := created.ID
	// Dedupe by fingerprint.
	dup := &domain.Finding{Title: "Policy bypass updated", Category: "unexpected_tool_invocation", Fingerprint: created.Fingerprint, Severity: "critical", Confidence: "medium", Evidence: json.RawMessage(`{"n":2}`), FirstSeen: now.Add(-time.Hour), LastSeen: now.Add(time.Hour)}
	merged, isNew, err := st.UpsertFinding(ctx, dup)
	if err != nil || isNew || merged.ID != firstID || merged.Occurrences != 2 || merged.Title != "Policy bypass updated" || merged.Severity != "critical" || merged.Confidence != "medium" || string(merged.Evidence) != `{"n":2}` {
		t.Fatalf("UpsertFinding merge = %+v new=%v err=%v", merged, isNew, err)
	}
	if _, err := st.UpdateFindingStatus(ctx, firstID, "resolved"); err != nil {
		t.Fatalf("resolve: %v", err)
	}
	// Seeing a resolved finding reopens it.
	merged, isNew, err = st.UpsertFinding(ctx, dup)
	if err != nil || isNew || merged.Status != domain.FindingOpen || merged.Occurrences != 3 {
		t.Fatalf("reopen = %+v new=%v err=%v", merged, isNew, err)
	}
	second := &domain.Finding{Title: "Missing approval", Category: "approval_workflow", Severity: "medium", Status: domain.FindingTriaged, Source: "lab"}
	if _, _, err := st.UpsertFinding(ctx, second); err != nil {
		t.Fatal(err)
	}
	if _, err := st.UpdateFindingStatus(ctx, "missing", "resolved"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing finding status = %v", err)
	}
	if _, err := st.UpdateFindingStatus(ctx, firstID, "bogus"); err == nil {
		t.Fatal("invalid status accepted")
	}
	list, err := st.ListFindings(ctx, domain.FindingFilter{Limit: 10})
	if err != nil || len(list) != 2 || list[0].Severity != "critical" || list[1].Severity != "medium" {
		t.Fatalf("ListFindings = %+v, %v", list, err)
	}
	for _, tc := range []struct {
		f    domain.FindingFilter
		want int
	}{
		{domain.FindingFilter{Severity: "critical"}, 1},
		{domain.FindingFilter{Status: "triaged"}, 1},
		{domain.FindingFilter{Category: "approval_workflow"}, 1},
		{domain.FindingFilter{Q: "bypass"}, 1},
		{domain.FindingFilter{Limit: 1, Offset: 1}, 1},
	} {
		items, err := st.ListFindings(ctx, tc.f)
		if err != nil || len(items) != tc.want {
			t.Fatalf("finding filter %+v: %d %v", tc.f, len(items), err)
		}
		countWant := tc.want
		if tc.f.Limit > 0 {
			countWant = 2 // Limit/Offset do not change the total count.
		}
		n, err := st.CountFindings(ctx, tc.f)
		if err != nil || n != countWant {
			t.Fatalf("CountFindings %+v: %d %v", tc.f, n, err)
		}
	}
	gotFinding, err := st.GetFinding(ctx, firstID)
	if err != nil || gotFinding.ID != firstID {
		t.Fatalf("GetFinding = %+v, %v", gotFinding, err)
	}
	if _, err := st.GetFinding(ctx, "missing"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing finding = %v", err)
	}

	// Lab runs.
	if err := st.CreateLabRun(ctx, &domain.LabRun{}, nil); err == nil {
		t.Fatal("expected lab run id error")
	}
	run := &domain.LabRun{ID: "lab_1", StartedAt: now, FinishedAt: now.Add(time.Second), Total: 2, Passed: 1, Failed: 1, PassRate: 0.5, TriggeredBy: "test"}
	results := []domain.LabResult{
		{TestKey: "b", Name: "B", Status: "failed", Severity: "high", Evidence: json.RawMessage(`{"ok":false}`)},
		{TestKey: "a", Name: "A", Status: "passed", Severity: "low"},
	}
	if err := st.CreateLabRun(ctx, run, results); err != nil {
		t.Fatalf("CreateLabRun: %v", err)
	}
	latest, latestResults, err := st.LatestLabRun(ctx)
	if err != nil || latest == nil || latest.ID != "lab_1" || latest.Passed != 1 || latest.PassRate != 0.5 || len(latestResults) != 2 {
		t.Fatalf("LatestLabRun = %+v, %d, %v", latest, len(latestResults), err)
	}
	if latestResults[0].ID == "" || latestResults[0].RunID != "lab_1" {
		t.Fatalf("stored lab results lack ids: %+v", latestResults[0])
	}
	if latestResults[0].TestKey != "b" || latestResults[1].TestKey != "a" || string(latestResults[0].Evidence) != `{"ok":false}` {
		t.Fatalf("lab ordering/evidence = %+v", latestResults)
	}
	run2 := &domain.LabRun{ID: "lab_2", StartedAt: now.Add(time.Minute), Total: 2, Passed: 2, PassRate: 1, TriggeredBy: "test"}
	if err := st.CreateLabRun(ctx, run2, nil); err != nil {
		t.Fatal(err)
	}
	runs, err := st.ListLabRuns(ctx, 10)
	if err != nil || len(runs) != 2 || runs[0].ID != "lab_2" {
		t.Fatalf("ListLabRuns = %+v, %v", runs, err)
	}
	if has, _ := st.HasSeedData(ctx); !has {
		t.Fatal("HasSeedData should be true after inserting lab runs")
	}

	// Dashboard counts.
	counts, err := st.DashboardCounts(ctx, now.Add(2*time.Second))
	if err != nil {
		t.Fatalf("DashboardCounts: %v", err)
	}
	// Traffic rows: trf_1 (not executed, blocked) only; connected agents counts distinct recent agents.
	if counts.ConnectedAgents != 1 || counts.RegisteredTools != 0 || counts.ToolInvocations != 0 || counts.PolicyViolations != 1 || counts.BlockedOperations != 1 || counts.PendingApprovals != 0 {
		t.Fatalf("dashboard counts = %+v", counts)
	}
	if counts.FindingsBySeverity["critical"] != 1 || counts.FindingsBySeverity["medium"] != 1 || counts.FindingsBySeverity["high"] != 0 {
		t.Fatalf("findings severity counts = %+v", counts.FindingsBySeverity)
	}
	// Pending, unexpired approval is counted.
	if err := st.CreateApproval(ctx, &domain.Approval{ID: "apr_live", Status: domain.ApprovalPending, RequestedAt: now, ExpiresAt: now.Add(time.Hour), TrafficID: "trf_1"}); err != nil {
		t.Fatal(err)
	}
	if counts, _ = st.DashboardCounts(ctx, now.Add(2*time.Second)); counts.PendingApprovals != 1 {
		t.Fatalf("pending approvals count = %d", counts.PendingApprovals)
	}

	// Prune: remove old rows and cap max rows, plus dependent rows.
	oldTr := &domain.Traffic{ID: "trf_old", Timestamp: now.Add(-48 * time.Hour), SessionID: "s2", AgentID: "a2", ServerID: "srv", Method: "tools/call", ToolName: "docs.read", IsToolCall: true, Executed: true, ResponseStatus: "ok"}
	if err := st.CreateTraffic(ctx, oldTr); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateDecision(ctx, &domain.Decision{ID: "dec_old", TrafficID: "trf_old", Timestamp: now.Add(-48 * time.Hour)}); err != nil {
		t.Fatal(err)
	}
	removed, err := st.PruneTraffic(ctx, now.Add(-24*time.Hour), 0)
	if err != nil || removed != 1 {
		t.Fatalf("PruneTraffic cutoff removed=%d err=%v", removed, err)
	}
	if _, err := st.GetTraffic(ctx, "trf_old"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("old traffic not pruned: %v", err)
	}
	decisions, _ := st.ListDecisions(ctx, domain.DecisionFilter{Tool: ""})
	for _, d := range decisions {
		if d.ID == "dec_old" {
			t.Fatal("dependent decision not pruned")
		}
	}
	// Max rows keeps newest and removes dependent approvals.
	for i := 0; i < 3; i++ {
		ts := now.Add(time.Duration(i+1) * time.Minute)
		row := &domain.Traffic{ID: "trf_keep_" + string(rune('a'+i)), Timestamp: ts, SessionID: "s2", AgentID: "a2", ServerID: "srv", Method: "tools/call", ToolName: "docs.read", IsToolCall: true, Executed: true, ResponseStatus: "ok"}
		if err := st.CreateTraffic(ctx, row); err != nil {
			t.Fatal(err)
		}
	}
	removed, err = st.PruneTraffic(ctx, now.Add(-24*time.Hour), 2)
	if err != nil || removed != 2 { // trf_1 and trf_keep_a
		t.Fatalf("PruneTraffic maxRows removed=%d err=%v", removed, err)
	}
	remaining, total, _ := st.ListTraffic(ctx, domain.TrafficFilter{})
	if total != 2 || remaining[0].ID != "trf_keep_c" || remaining[1].ID != "trf_keep_b" {
		t.Fatalf("remaining after maxRows = %+v", remaining)
	}
	// Approval for trf_1 was removed because trf_1 was trimmed.
	for _, a := range func() []domain.Approval { l, _ := st.ListApprovals(ctx, domain.ApprovalFilter{}); return l }() {
		if a.ID == "apr_live" {
			t.Fatal("dependent approval not removed by maxRows prune")
		}
	}
}
