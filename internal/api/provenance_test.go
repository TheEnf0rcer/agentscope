package api

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/TheEnf0rcer/agentscope/internal/config"
	"github.com/TheEnf0rcer/agentscope/internal/domain"
)

func newProvenanceApp(t *testing.T, mutate func(cfg *config.Config)) *testApp {
	t.Helper()
	return newTestAppWith(t, func(cfg *config.Config) {
		cfg.Provenance.Enabled = true
		if mutate != nil {
			mutate(cfg)
		}
	})
}

func (a *testApp) flushProvenance(t *testing.T) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	if err := a.prov.Flush(ctx); err != nil {
		t.Fatalf("flush provenance: %v", err)
	}
}

func (a *testApp) mcpCall(t *testing.T, session, tool string, args map[string]any) (tid, traceID string, res httpResult) {
	t.Helper()
	res = a.do(t, http.MethodPost, "/mcp/test-http", mcpCallBody(1, tool, args, ""), mcpCallHeaders(session, tool))
	if res.Status != http.StatusOK {
		t.Fatalf("MCP %s = %d %s", tool, res.Status, res.Body)
	}
	tid = res.Header.Get("X-AgentScope-Traffic-Id")
	tr, err := a.st.GetTraffic(context.Background(), tid)
	if err != nil {
		t.Fatalf("get traffic %s: %v", tid, err)
	}
	return tid, tr.TraceID, res
}

func (a *testApp) provenanceGraph(t *testing.T, query string) domain.ProvenanceGraph {
	t.Helper()
	res := a.do(t, http.MethodGet, "/api/v1/provenance/graph"+query, nil, nil)
	if res.Status != http.StatusOK {
		t.Fatalf("graph %s = %d %s", query, res.Status, res.Body)
	}
	var g domain.ProvenanceGraph
	if err := json.Unmarshal(res.Body, &g); err != nil {
		t.Fatalf("decode graph: %v body=%s", err, res.Body)
	}
	return g
}

func nodesByType(g domain.ProvenanceGraph) map[string][]domain.ProvenanceNode {
	out := map[string][]domain.ProvenanceNode{}
	for _, n := range g.Nodes {
		out[n.NodeType] = append(out[n.NodeType], n)
	}
	return out
}

func nodeMeta(t *testing.T, n domain.ProvenanceNode) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(n.Metadata, &m); err != nil {
		t.Fatalf("node metadata: %v", err)
	}
	return m
}

func TestFindingMatchesNodeScopesAgentNodes(t *testing.T) {
	finding := &domain.Finding{AgentID: "agent-a", Evidence: json.RawMessage(`{"agent_id":"agent-a"}`)}
	nodeA := &domain.ProvenanceNode{ID: "pvn_a", NodeType: domain.ProvNodeAgent, AgentID: "agent-a"}
	nodeB := &domain.ProvenanceNode{ID: "pvn_b", NodeType: domain.ProvNodeAgent, AgentID: "agent-b"}
	if !findingMatchesNode(finding, nodeA) {
		t.Fatal("agent-a finding should match agent-a node")
	}
	if findingMatchesNode(finding, nodeB) {
		t.Fatal("agent-a finding must not match agent-b node")
	}
	legacy := &domain.Finding{AgentID: "agent-a", Evidence: json.RawMessage(`{"subject_node_id":"pvn_tool"}`)}
	if findingMatchesNode(legacy, nodeB) || !findingMatchesNode(legacy, nodeA) {
		t.Fatal("legacy finding fallback must still scope by agent_id")
	}
	toolNode := &domain.ProvenanceNode{ID: "pvn_tool", NodeType: domain.ProvNodeTool}
	if !findingMatchesNode(legacy, toolNode) {
		t.Fatal("legacy finding should match its subject tool node")
	}
}

func TestEventIngestRetryIsIdempotentAndConflictsOnMismatch(t *testing.T) {
	a := newProvenanceApp(t, nil)
	traceID := "aaaabbbbccccddddeeeeffff00001111"
	spanID := "1111222233334444"
	payload := map[string]any{
		"type": domain.EventToolRequest, "title": "Retryable event", "summary": "Synthetic retry event.",
		"trace_id": traceID, "span_id": spanID, "agent_id": "retry-agent", "session_id": "retry-session",
	}
	post := func(body map[string]any) httpResult {
		raw, _ := json.Marshal(body)
		return a.do(t, http.MethodPost, "/api/v1/events", raw, map[string]string{"Content-Type": "application/json"})
	}
	first := post(payload)
	if first.Status != http.StatusCreated {
		t.Fatalf("first ingest = %d %s", first.Status, first.Body)
	}
	firstItems := decodeJSON(t, first.Body)["items"].([]any)
	firstID := firstItems[0].(map[string]any)["id"]
	if firstID == "" || firstID == nil {
		t.Fatalf("first event id missing: %s", first.Body)
	}
	second := post(payload)
	if second.Status != http.StatusCreated {
		t.Fatalf("retry ingest = %d %s", second.Status, second.Body)
	}
	secondJSON := decodeJSON(t, second.Body)
	secondItems := secondJSON["items"].([]any)
	if secondItems[0].(map[string]any)["id"] != firstID || secondJSON["deduplicated"] != float64(1) {
		t.Fatalf("retry was not deduplicated: %s", second.Body)
	}
	events, err := a.st.ListTraceEvents(context.Background(), traceID)
	if err != nil {
		t.Fatalf("list trace events: %v", err)
	}
	if len(events) != 1 {
		t.Fatalf("retry stored %d events, want 1", len(events))
	}
	mismatch := post(map[string]any{
		"type": domain.EventToolRequest, "title": "Different event", "trace_id": traceID, "span_id": spanID,
		"agent_id": "other-agent", "session_id": "retry-session",
	})
	if mismatch.Status != http.StatusConflict || !strings.Contains(string(mismatch.Body), "event_conflict") {
		t.Fatalf("mismatched retry = %d %s, want 409 event_conflict", mismatch.Status, mismatch.Body)
	}
	// A batch that repeats the same explicit trace/span is also idempotent within the batch.
	batchBody := map[string]any{"events": []map[string]any{
		{"type": domain.EventToolRequest, "title": "Batch retry", "trace_id": traceID, "span_id": "5555666677778888", "agent_id": "retry-agent", "session_id": "retry-session"},
		{"type": domain.EventToolRequest, "title": "Batch retry", "trace_id": traceID, "span_id": "5555666677778888", "agent_id": "retry-agent", "session_id": "retry-session"},
	}}
	batch := post(batchBody)
	if batch.Status != http.StatusCreated {
		t.Fatalf("duplicate batch = %d %s", batch.Status, batch.Body)
	}
	batchJSON := decodeJSON(t, batch.Body)
	batchItems := batchJSON["items"].([]any)
	if len(batchItems) != 2 || batchItems[0].(map[string]any)["id"] != batchItems[1].(map[string]any)["id"] || batchJSON["deduplicated"] != float64(1) {
		t.Fatalf("duplicate batch was not deduplicated: %s", batch.Body)
	}
}

func TestProvenanceObservedToolCallGraphAndInspector(t *testing.T) {
	a := newProvenanceApp(t, nil)
	_, traceID, _ := a.mcpCall(t, "sess-prov-read", "docs.read", map[string]any{"query": "xylophone-unique-marker"})
	a.flushProvenance(t)
	g := a.provenanceGraph(t, "?trace_id="+traceID)
	if len(g.Analyses) != 1 || g.Analyses[0].Status != domain.ProvAnalysisComplete || g.Analyses[0].TraceID != traceID {
		t.Fatalf("analysis = %+v", g.Analyses)
	}
	byType := nodesByType(g)
	for _, typ := range []string{domain.ProvNodeAgent, domain.ProvNodeTool, domain.ProvNodeDestination, domain.ProvNodePolicy, domain.ProvNodeExternalContent} {
		if len(byType[typ]) == 0 {
			t.Fatalf("missing %s node; nodes=%+v", typ, g.Nodes)
		}
	}
	toolNode := byType[domain.ProvNodeTool][0]
	if toolNode.ToolID != "docs.read" || toolNode.Sensitivity != "internal" || toolNode.Trust != "untrusted" || toolNode.Confidence != "high" {
		t.Fatalf("tool node = %+v", toolNode)
	}
	if toolNode.SessionID != "sess-prov-read" || toolNode.AgentID != "test-agent" {
		t.Fatalf("tool node isolation fields = %q %q", toolNode.SessionID, toolNode.AgentID)
	}
	dest := byType[domain.ProvNodeDestination][0]
	if dest.DestinationID != "mock-docs.local" || dest.Sensitivity != "internal" || dest.Trust != "trusted" {
		t.Fatalf("destination node = %+v", dest)
	}
	// Raw argument and response values must never appear in provenance metadata.
	for _, n := range g.Nodes {
		if strings.Contains(string(n.Metadata), "xylophone-unique-marker") {
			t.Fatalf("raw argument leaked in node metadata: %s", n.Metadata)
		}
	}
	relTypes := map[string]domain.ProvenanceRelationship{}
	for _, r := range g.Relationships {
		relTypes[r.RelationshipType] = r
		if r.Explanation == "" || r.EvidenceType == "" || r.Confidence == "" {
			t.Fatalf("relationship missing explanation/evidence/confidence: %+v", r)
		}
	}
	for _, want := range []string{domain.ProvRelInvokedTool, domain.ProvRelSentTo, domain.ProvRelReturnedContent, domain.ProvRelEvaluatedBy} {
		r, ok := relTypes[want]
		if !ok {
			t.Fatalf("missing relationship %s; have %+v", want, g.Relationships)
		}
		if r.EvidenceType != domain.ProvEvidenceDirect || r.Confidence != "high" {
			t.Fatalf("relationship %s = %+v", want, r)
		}
	}
	// Evidence inspector.
	detailRes := a.do(t, http.MethodGet, "/api/v1/provenance/nodes/"+toolNode.ID, nil, nil)
	if detailRes.Status != http.StatusOK {
		t.Fatalf("node detail = %d %s", detailRes.Status, detailRes.Body)
	}
	var detail domain.ProvenanceNodeDetail
	if err := json.Unmarshal(detailRes.Body, &detail); err != nil {
		t.Fatalf("decode detail: %v", err)
	}
	if detail.Node.ID != toolNode.ID || len(detail.Classifications) != 2 || len(detail.Relationships) < 3 || len(detail.RelatedNodes) == 0 {
		t.Fatalf("detail incomplete: node=%v classes=%d rels=%d related=%d", detail.Node.ID, len(detail.Classifications), len(detail.Relationships), len(detail.RelatedNodes))
	}
	sawSensRule := false
	for _, c := range detail.Classifications {
		if c.Kind == "sensitivity" && c.Value == "internal" && c.RuleID == "demo-document-content" && c.RuleVersion == "1" && c.EvidenceSource == "tool_metadata" && c.Confidence == "medium" {
			sawSensRule = true
		}
	}
	if !sawSensRule {
		t.Fatalf("classification records = %+v", detail.Classifications)
	}
	if len(detail.Traffic) != 1 || detail.Traffic[0].ToolName != "docs.read" || len(detail.Events) == 0 || len(detail.Decisions) == 0 || len(detail.Evidence) == 0 {
		t.Fatalf("detail evidence traffic=%d events=%d decisions=%d evidence=%d", len(detail.Traffic), len(detail.Events), len(detail.Decisions), len(detail.Evidence))
	}
	if detail.Analysis == nil || detail.Analysis.TraceID != traceID {
		t.Fatalf("detail analysis = %+v", detail.Analysis)
	}

	// Filters and validation.
	filtered := a.provenanceGraph(t, "?trace_id="+traceID+"&node_type=tool&sensitivity=internal")
	if len(filtered.Nodes) != 1 || filtered.Nodes[0].ID != toolNode.ID {
		t.Fatalf("filtered nodes = %+v", filtered.Nodes)
	}
	bad := a.do(t, http.MethodGet, "/api/v1/provenance/graph?node_type=bogus", nil, nil)
	if bad.Status != http.StatusBadRequest {
		t.Fatalf("invalid node_type = %d %s", bad.Status, bad.Body)
	}
	bad = a.do(t, http.MethodGet, "/api/v1/provenance/graph?sensitivity=secret", nil, nil)
	if bad.Status != http.StatusBadRequest {
		t.Fatalf("invalid sensitivity = %d %s", bad.Status, bad.Body)
	}
}

func TestProvenanceAgentReportedEventIsUnverifiedAndDeduplicated(t *testing.T) {
	a := newProvenanceApp(t, nil)
	body, _ := json.Marshal(map[string]any{
		"type": domain.EventUserRequest, "title": "agent claim with raw-marker-9382", "agent_id": "dev-agent",
		"session_id": "sess-reported", "trace_id": "aaaaaaaabbbbbbbbccccccccdddddddd",
	})
	headers := map[string]string{"Content-Type": "application/json"}
	res := a.do(t, http.MethodPost, "/api/v1/events", body, headers)
	if res.Status != http.StatusCreated {
		t.Fatalf("event ingest = %d %s", res.Status, res.Body)
	}
	a.flushProvenance(t)
	traceID := "aaaaaaaabbbbbbbbccccccccdddddddd"
	g := a.provenanceGraph(t, "?trace_id="+traceID)
	byType := nodesByType(g)
	if len(byType[domain.ProvNodeAgent]) != 1 || len(byType[domain.ProvNodeExternalContent]) != 1 {
		t.Fatalf("reported graph = %+v", g.Nodes)
	}
	content := byType[domain.ProvNodeExternalContent][0]
	if content.Confidence != "low" || content.Trust != "unknown" || content.Sensitivity != "unknown" {
		t.Fatalf("reported content node = %+v", content)
	}
	if strings.Contains(string(content.Metadata), "raw-marker-9382") {
		t.Fatalf("agent-reported title copied into provenance metadata: %s", content.Metadata)
	}
	var reportRel *domain.ProvenanceRelationship
	for i := range g.Relationships {
		if g.Relationships[i].RelationshipType == domain.ProvRelReportedEvent {
			reportRel = &g.Relationships[i]
		}
	}
	if reportRel == nil || reportRel.EvidenceType != domain.ProvEvidenceAgentReport || reportRel.Confidence != "low" {
		t.Fatalf("reported relationship = %+v", reportRel)
	}
	if len(g.Analyses) != 1 || len(g.Analyses[0].FindingIDs) != 1 {
		t.Fatalf("reported analysis findings = %+v", g.Analyses)
	}
	findingsRes := a.do(t, http.MethodGet, "/api/v1/findings?trace_id="+traceID, nil, nil)
	fm := decodeJSON(t, findingsRes.Body)
	items := fm["items"].([]any)
	if len(items) != 1 {
		t.Fatalf("findings by trace = %s", findingsRes.Body)
	}
	f := items[0].(map[string]any)
	if f["category"] != domain.ProvFindingUnverifiedAssertion || f["source"] != domain.ProvenanceAnalysisSource || f["trace_id"] != traceID || f["confidence"] != "low" {
		t.Fatalf("finding = %v", f)
	}
	ev := f["evidence"].(map[string]any)
	if ev["trace_id"] != traceID || ev["verified"] != false {
		t.Fatalf("finding evidence = %v", ev)
	}
	if strings.Contains(string(findingsRes.Body), "raw-marker-9382") {
		t.Fatalf("agent-reported title leaked into finding: %s", findingsRes.Body)
	}

	// Reanalysis and duplicate ingestion do not create duplicate provenance rows or findings.
	beforeNodes, beforeRels, _, _, beforeAnalyses, err := a.st.CountProvenanceRows(context.Background())
	if err != nil {
		t.Fatalf("count rows before: %v", err)
	}
	nodeRes := a.do(t, http.MethodPost, "/api/v1/provenance/reanalyze/"+traceID, nil, nil)
	if nodeRes.Status != http.StatusOK {
		t.Fatalf("reanalyze = %d %s", nodeRes.Status, nodeRes.Body)
	}
	analysisAgain := a.do(t, http.MethodPost, "/api/v1/provenance/reanalyze/"+traceID, nil, nil)
	if analysisAgain.Status != http.StatusOK {
		t.Fatalf("reanalyze again = %d %s", analysisAgain.Status, analysisAgain.Body)
	}
	afterNodes, afterRels, _, _, afterAnalyses, err := a.st.CountProvenanceRows(context.Background())
	if err != nil {
		t.Fatalf("count rows: %v", err)
	}
	if afterNodes != beforeNodes || afterRels != beforeRels || afterAnalyses != beforeAnalyses {
		t.Fatalf("reanalysis duplicated rows: before nodes=%d rels=%d analyses=%d after nodes=%d rels=%d analyses=%d", beforeNodes, beforeRels, beforeAnalyses, afterNodes, afterRels, afterAnalyses)
	}
	f2 := a.do(t, http.MethodGet, "/api/v1/findings?trace_id="+traceID, nil, nil)
	fm2 := decodeJSON(t, f2.Body)
	items2 := fm2["items"].([]any)
	if len(items2) != 1 || items2[0].(map[string]any)["occurrences"].(float64) != 1 {
		t.Fatalf("duplicate finding after reanalysis: %s", f2.Body)
	}
}

func TestProvenancePendingAndBlockedApprovalActionStates(t *testing.T) {
	a := newProvenanceApp(t, nil)
	emailArgs := map[string]any{"to": "ada@example.invalid", "subject": "Status", "body": "Synthetic body-value-4471"}
	type callOut struct {
		res httpResult
		err error
	}
	ch := make(chan callOut, 1)
	go func() {
		res, err := rawMCPWithBearerDev(a, "sess-prov-approval", "email.send_email", emailArgs)
		ch <- callOut{res, err}
	}()
	apr := a.waitApproval(t, "sess-prov-approval")
	tid, err := a.st.GetTraffic(context.Background(), apr.TrafficID)
	if err != nil {
		t.Fatalf("approval traffic: %v", err)
	}
	traceID := tid.TraceID

	// Wait for the pending-state analysis.
	deadline := time.Now().Add(5 * time.Second)
	for {
		a.flushProvenance(t)
		g := a.provenanceGraph(t, "?trace_id="+traceID)
		if len(g.Analyses) == 1 && len(g.Nodes) > 0 {
			byType := nodesByType(g)
			if len(byType[domain.ProvNodeApproval]) == 0 || len(byType[domain.ProvNodeTool]) == 0 {
				t.Fatalf("pending graph missing nodes: %+v", g.Nodes)
			}
			toolNode := byType[domain.ProvNodeTool][0]
			meta := nodeMeta(t, toolNode)
			if meta["action_state"] != domain.ProvActionProposed || meta["approval_status"] != domain.ApprovalPending {
				t.Fatalf("pending tool metadata = %v", meta)
			}
			if g.Analyses[0].Status != domain.ProvAnalysisIncomplete {
				t.Fatalf("pending analysis status = %+v", g.Analyses[0])
			}
			// No incomplete-trace finding yet because the trace is fresh.
			for _, f := range g.Analyses[0].FindingIDs {
				if f != "" {
					found, _ := a.st.GetFinding(context.Background(), f)
					if found != nil && found.Category == domain.ProvFindingIncompleteTrace {
						t.Fatalf("fresh pending trace raised incomplete finding: %+v", found)
					}
				}
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("pending provenance analysis did not appear")
		}
		time.Sleep(15 * time.Millisecond)
	}

	if dec := a.json(t, http.MethodPost, "/api/v1/approvals/"+apr.ID+"/decision", map[string]any{"decision": "rejected"}, nil); dec.Status != http.StatusOK {
		t.Fatalf("reject approval = %d %s", dec.Status, dec.Body)
	}
	select {
	case out := <-ch:
		if out.err != nil {
			t.Fatalf("approval call: %v", out.err)
		}
	case <-time.After(8 * time.Second):
		t.Fatal("approval call did not finish")
	}
	// Wait for the terminal analysis.
	for {
		a.flushProvenance(t)
		g := a.provenanceGraph(t, "?trace_id="+traceID)
		if len(g.Analyses) == 1 && g.Analyses[0].Status == domain.ProvAnalysisComplete {
			byType := nodesByType(g)
			toolNode := byType[domain.ProvNodeTool][0]
			meta := nodeMeta(t, toolNode)
			if meta["action_state"] != domain.ProvActionBlocked || meta["approval_status"] != domain.ApprovalRejected {
				t.Fatalf("blocked tool metadata = %v", meta)
			}
			appNode := byType[domain.ProvNodeApproval][0]
			if nodeMeta(t, appNode)["status"] != domain.ApprovalRejected {
				t.Fatalf("approval node = %+v", appNode)
			}
			var sensFinding *domain.Finding
			for _, fid := range g.Analyses[0].FindingIDs {
				f, ferr := a.st.GetFinding(context.Background(), fid)
				if ferr == nil && f.Category == domain.ProvFindingSensitiveOutbound {
					sensFinding = f
				}
			}
			if sensFinding == nil {
				t.Fatalf("missing sensitive outbound finding; analysis=%+v", g.Analyses[0])
			}
			if sensFinding.TraceID != traceID || sensFinding.AgentID != "test-agent" || sensFinding.Source != domain.ProvenanceAnalysisSource || sensFinding.Severity != domain.RiskHigh {
				t.Fatalf("finding identity = %+v", sensFinding)
			}
			var fev map[string]any
			_ = json.Unmarshal(sensFinding.Evidence, &fev)
			if fev["action_state"] != domain.ProvActionBlocked || fev["trace_id"] != traceID || len(fev["traffic_ids"].([]any)) == 0 || len(fev["event_ids"].([]any)) == 0 {
				t.Fatalf("finding evidence = %v", fev)
			}
			if !strings.Contains(sensFinding.ObservedBehavior, "blocked") || !strings.Contains(sensFinding.ObservedBehavior, "does not imply") {
				t.Fatalf("blocked finding observed behavior = %q", sensFinding.ObservedBehavior)
			}
			if strings.Contains(string(sensFinding.Evidence), "Synthetic body-value-4471") || strings.Contains(sensFinding.Description, "Synthetic body-value-4471") {
				t.Fatalf("raw value leaked into finding: %+v", sensFinding)
			}
			if sensFinding.ExpectedBehavior == "" || sensFinding.Remediation == "" || sensFinding.Title == "" {
				t.Fatalf("finding fields incomplete: %+v", sensFinding)
			}
			// Dashboard metrics reflect the blocked sensitive operation without fabrication.
			dash := decodeJSON(t, a.do(t, http.MethodGet, "/api/v1/dashboard", nil, nil).Body)
			pm := dash["metrics"].(map[string]any)["provenance"].(map[string]any)
			if pm["blocked_sensitive_operations"].(float64) != 1 || pm["completed_sensitive_operations"].(float64) != 0 || pm["classified_operations"].(float64) < 1 {
				t.Fatalf("provenance dashboard metrics = %v", pm)
			}
			if pm["classification_coverage"] == nil || pm["provenance_coverage"] == nil {
				t.Fatalf("coverage should be derived when data exists: %v", pm)
			}
			break
		}
		if time.Now().After(deadline.Add(5 * time.Second)) {
			t.Fatal("terminal provenance analysis did not appear")
		}
		time.Sleep(15 * time.Millisecond)
	}
}

func rawMCPWithBearerDev(a *testApp, session, tool string, args map[string]any) (httpResult, error) {
	return rawMCPWithBearer(a, session, tool, args, "dev")
}
