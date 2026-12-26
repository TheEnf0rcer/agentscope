package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/TheEnf0rcer/agentscope/internal/classification"
	"github.com/TheEnf0rcer/agentscope/internal/domain"
	"github.com/TheEnf0rcer/agentscope/internal/store"
)

var validProvNodeTypes = map[string]bool{
	domain.ProvNodeAgent: true, domain.ProvNodeExternalContent: true, domain.ProvNodeTool: true,
	domain.ProvNodeResource: true, domain.ProvNodeMemory: true, domain.ProvNodePolicy: true,
	domain.ProvNodeApproval: true, domain.ProvNodeDestination: true, domain.ProvNodeFinding: true,
}

func parseTimeParam(raw string) (*time.Time, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	if t, err := time.Parse(time.RFC3339Nano, raw); err == nil {
		t = t.UTC()
		return &t, nil
	}
	if t, err := time.Parse(time.RFC3339, raw); err == nil {
		t = t.UTC()
		return &t, nil
	}
	if n, err := strconv.ParseInt(raw, 10, 64); err == nil {
		if n > 1e12 {
			t := time.UnixMilli(n).UTC()
			return &t, nil
		}
		t := time.Unix(n, 0).UTC()
		return &t, nil
	}
	return nil, fmt.Errorf("invalid time %q: use RFC3339 or unix seconds/milliseconds", raw)
}

func csvValues(raw string) []string {
	var out []string
	for _, part := range strings.Split(raw, ",") {
		if part = strings.ToLower(strings.TrimSpace(part)); part != "" {
			out = append(out, part)
		}
	}
	return out
}

func parseProvenanceFilter(r *http.Request) (domain.ProvenanceFilter, error) {
	q := r.URL.Query()
	f := domain.ProvenanceFilter{
		TraceID: strings.TrimSpace(q.Get("trace_id")), AgentID: strings.TrimSpace(q.Get("agent_id")),
		SessionID: strings.TrimSpace(q.Get("session_id")), Q: strings.TrimSpace(q.Get("q")),
		NodeTypes: csvValues(q.Get("node_type")), Sensitivity: csvValues(q.Get("sensitivity")),
		Trust: csvValues(q.Get("trust")), Confidence: csvValues(q.Get("confidence")),
		FindingsOnly: q.Get("findings_only") == "true" || q.Get("findings_only") == "1",
	}
	for _, t := range f.NodeTypes {
		if !validProvNodeTypes[t] {
			return f, fmt.Errorf("unknown node_type filter %q", t)
		}
	}
	for _, v := range f.Sensitivity {
		if !classification.ValidSensitivity(v) {
			return f, fmt.Errorf("unknown sensitivity filter %q", v)
		}
	}
	for _, v := range f.Trust {
		if !classification.ValidTrust(v) {
			return f, fmt.Errorf("unknown trust filter %q", v)
		}
	}
	for _, v := range f.Confidence {
		if !classification.ValidConfidence(v) {
			return f, fmt.Errorf("unknown confidence filter %q", v)
		}
	}
	var err error
	if f.Since, err = parseTimeParam(q.Get("since")); err != nil {
		return f, err
	}
	if f.Until, err = parseTimeParam(q.Get("until")); err != nil {
		return f, err
	}
	if f.Since != nil && f.Until != nil && f.Until.Before(*f.Since) {
		return f, errors.New("until must not be before since")
	}
	limit := 300
	if raw := q.Get("limit"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 || n > 1000 {
			return f, errors.New("limit must be between 1 and 1000")
		}
		limit = n
	}
	offset := 0
	if raw := q.Get("offset"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 0 {
			return f, errors.New("offset must be >= 0")
		}
		offset = n
	}
	f.Limit, f.Offset = limit, offset
	return f, nil
}

func (s *Server) handleProvenanceGraph(w http.ResponseWriter, r *http.Request) {
	f, err := parseProvenanceFilter(r)
	if err != nil {
		apiError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	ctx := r.Context()
	nodes, total, err := s.st.QueryProvenanceNodes(ctx, f)
	if err != nil {
		s.log.Error("provenance graph query failed", "error_class", fmt.Sprintf("%T", err))
		apiError(w, http.StatusInternalServerError, "internal_error", "Could not load provenance graph")
		return
	}
	ids := make([]string, 0, len(nodes))
	traceSeen := map[string]bool{}
	traces := []string{}
	for _, n := range nodes {
		ids = append(ids, n.ID)
		if !traceSeen[n.TraceID] {
			traceSeen[n.TraceID] = true
			traces = append(traces, n.TraceID)
		}
	}
	rels, err := s.st.ListRelationshipsForNodes(ctx, ids)
	if err != nil {
		s.log.Error("provenance relationship query failed", "error_class", fmt.Sprintf("%T", err))
		apiError(w, http.StatusInternalServerError, "internal_error", "Could not load provenance graph")
		return
	}
	analyses, err := s.st.ListAnalysesForTraces(ctx, traces)
	if err != nil {
		s.log.Error("provenance analysis query failed", "error_class", fmt.Sprintf("%T", err))
		apiError(w, http.StatusInternalServerError, "internal_error", "Could not load provenance graph")
		return
	}
	if nodes == nil {
		nodes = []domain.ProvenanceNode{}
	}
	if rels == nil {
		rels = []domain.ProvenanceRelationship{}
	}
	if analyses == nil {
		analyses = []domain.ProvenanceAnalysis{}
	}
	hasMore := f.Offset+len(nodes) < total
	page := domain.ProvenancePage{Limit: f.Limit, Offset: f.Offset, Returned: len(nodes), TotalNodes: total, HasMore: hasMore}
	if hasMore {
		page.NextOffset = f.Offset + len(nodes)
	}
	writeJSON(w, http.StatusOK, domain.ProvenanceGraph{
		Nodes: nodes, Relationships: rels, Analyses: analyses, Page: page,
		GeneratedAt: s.now(), Truncated: total > len(nodes),
	})
}

func (s *Server) handleProvenanceNode(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(strings.TrimPrefix(r.URL.Path, "/api/v1/provenance/nodes/"))
	if id == "" || strings.Contains(id, "/") {
		apiError(w, http.StatusNotFound, "not_found", "Unknown provenance node")
		return
	}
	ctx := r.Context()
	node, err := s.st.GetProvenanceNode(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		apiError(w, http.StatusNotFound, "not_found", "Provenance node not found")
		return
	}
	if err != nil {
		s.log.Error("provenance node load failed", "error_class", fmt.Sprintf("%T", err))
		apiError(w, http.StatusInternalServerError, "internal_error", "Could not load provenance node")
		return
	}
	detail, err := s.provenanceNodeDetail(ctx, node)
	if err != nil {
		s.log.Error("provenance node detail failed", "error_class", fmt.Sprintf("%T", err))
		apiError(w, http.StatusInternalServerError, "internal_error", "Could not load provenance evidence")
		return
	}
	writeJSON(w, http.StatusOK, detail)
}

func (s *Server) provenanceNodeDetail(ctx context.Context, node *domain.ProvenanceNode) (*domain.ProvenanceNodeDetail, error) {
	detail := &domain.ProvenanceNodeDetail{Node: *node}
	classes, err := s.st.ListClassificationRecordsForNode(ctx, node.ID)
	if err != nil {
		return nil, err
	}
	if classes == nil {
		classes = []domain.ClassificationRecord{}
	}
	detail.Classifications = classes
	traceRels, err := s.st.ListRelationshipsForTrace(ctx, node.TraceID)
	if err != nil {
		return nil, err
	}
	relIDs := map[string]bool{}
	relSet := []domain.ProvenanceRelationship{}
	neighborIDs := []string{}
	neighborSeen := map[string]bool{}
	for _, rel := range traceRels {
		if rel.SourceNodeID != node.ID && rel.DestinationNodeID != node.ID {
			continue
		}
		relSet = append(relSet, rel)
		relIDs[rel.ID] = true
		for _, other := range []string{rel.SourceNodeID, rel.DestinationNodeID} {
			if other != node.ID && !neighborSeen[other] {
				neighborSeen[other] = true
				neighborIDs = append(neighborIDs, other)
			}
		}
	}
	if relSet == nil {
		relSet = []domain.ProvenanceRelationship{}
	}
	detail.Relationships = relSet
	related, err := s.st.ListProvenanceNodesByIDs(ctx, neighborIDs)
	if err != nil {
		return nil, err
	}
	if related == nil {
		related = []domain.ProvenanceNode{}
	}
	detail.RelatedNodes = related

	traceEvidence, err := s.st.ListEvidenceForTrace(ctx, node.TraceID)
	if err != nil {
		return nil, err
	}
	evidence := []domain.ProvenanceEvidence{}
	trafficIDs := []string{}
	addTraffic := func(id string) {
		if id == "" {
			return
		}
		for _, x := range trafficIDs {
			if x == id {
				return
			}
		}
		trafficIDs = append(trafficIDs, id)
	}
	if m := map[string]any{}; len(node.Metadata) > 0 {
		_ = json.Unmarshal(node.Metadata, &m)
		if tid, ok := m["traffic_id"].(string); ok {
			addTraffic(tid)
		}
	}
	for _, ev := range traceEvidence {
		if ev.NodeID == node.ID || (ev.RelationshipID != "" && relIDs[ev.RelationshipID]) {
			evidence = append(evidence, ev)
		}
		if ev.RefType == "traffic" && (ev.NodeID == node.ID || relIDs[ev.RelationshipID]) {
			addTraffic(ev.RefID)
		}
	}
	detail.Evidence = evidence

	if analysis, err := s.st.GetProvenanceAnalysis(ctx, node.TraceID); err == nil {
		detail.Analysis = analysis
		findings := []domain.Finding{}
		matched := []string{}
		for _, fid := range analysis.FindingIDs {
			f, ferr := s.st.GetFinding(ctx, fid)
			if ferr != nil {
				continue
			}
			if findingMatchesNode(f, node) {
				matched = append(matched, f.ID)
				findings = append(findings, *f)
			}
		}
		detail.Findings = findings
		detail.MatchedFindingIDs = matched
	}

	allEvents, err := s.st.ListTraceEvents(ctx, node.TraceID)
	if err != nil {
		return nil, err
	}
	events := []domain.Event{}
	eventSeen := map[string]bool{}
	for _, ev := range allEvents {
		if ev.ID == node.EventID || containsString(trafficIDs, ev.TrafficID) {
			if !eventSeen[ev.ID] {
				eventSeen[ev.ID] = true
				events = append(events, ev)
			}
			if ev.TrafficID != "" && ev.ID == node.EventID {
				addTraffic(ev.TrafficID)
			}
		}
	}
	detail.Events = events
	traffic := []domain.Traffic{}
	decisionSeen := map[string]bool{}
	decisions := []domain.Decision{}
	for _, tid := range trafficIDs {
		tr, terr := s.st.GetTraffic(ctx, tid)
		if terr != nil {
			continue
		}
		traffic = append(traffic, *tr)
		ds, derr := s.st.ListDecisionsByTraffic(ctx, tid)
		if derr != nil {
			continue
		}
		for _, d := range ds {
			if !decisionSeen[d.ID] {
				decisionSeen[d.ID] = true
				decisions = append(decisions, d)
			}
		}
	}
	if traffic == nil {
		traffic = []domain.Traffic{}
	}
	if decisions == nil {
		decisions = []domain.Decision{}
	}
	if events == nil {
		events = []domain.Event{}
	}
	if detail.Findings == nil {
		detail.Findings = []domain.Finding{}
	}
	if detail.MatchedFindingIDs == nil {
		detail.MatchedFindingIDs = []string{}
	}
	detail.Traffic = traffic
	detail.Decisions = decisions
	return detail, nil
}

func containsString(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

func findingMatchesNode(f *domain.Finding, node *domain.ProvenanceNode) bool {
	if node.NodeType == domain.ProvNodeFinding && f.ID == node.SourceID {
		return true
	}
	if len(f.Evidence) == 0 {
		return node.NodeType == domain.ProvNodeAgent && f.AgentID != "" && f.AgentID == node.AgentID
	}
	var ev map[string]any
	if err := json.Unmarshal(f.Evidence, &ev); err != nil {
		return false
	}
	if node.NodeType == domain.ProvNodeAgent {
		if a, ok := ev["agent_id"].(string); ok {
			return a != "" && a == node.AgentID
		}
		return node.AgentID != "" && f.AgentID == node.AgentID
	}
	if s, ok := ev["subject_node_id"].(string); ok && s == node.ID {
		return true
	}
	for _, key := range []string{"subject_node_ids", "correlated_content_node_ids"} {
		if arr, ok := ev[key].([]any); ok {
			for _, v := range arr {
				if s, ok := v.(string); ok && s == node.ID {
					return true
				}
			}
		}
	}
	return false
}

func (s *Server) handleProvenanceAnalysisGet(w http.ResponseWriter, r *http.Request) {
	traceID := strings.TrimSpace(strings.TrimPrefix(r.URL.Path, "/api/v1/provenance/analysis/"))
	s.writeProvenanceAnalysis(w, r, traceID)
}

func (s *Server) handleProvenanceReanalyze(w http.ResponseWriter, r *http.Request) {
	traceID := strings.TrimSpace(strings.TrimPrefix(r.URL.Path, "/api/v1/provenance/reanalyze/"))
	if traceID == "" || strings.Contains(traceID, "/") {
		apiError(w, http.StatusBadRequest, "invalid_request", "trace id is required")
		return
	}
	if s.prov == nil {
		apiError(w, http.StatusServiceUnavailable, "provenance_disabled", "Provenance processing is disabled")
		return
	}
	if err := s.prov.SyncTrace(r.Context(), traceID); err != nil {
		s.log.Error("provenance reanalysis failed", "error_class", fmt.Sprintf("%T", err))
		apiError(w, http.StatusInternalServerError, "internal_error", "Could not analyze trace")
		return
	}
	s.writeProvenanceAnalysis(w, r, traceID)
}

func (s *Server) writeProvenanceAnalysis(w http.ResponseWriter, r *http.Request, traceID string) {
	if traceID == "" || strings.Contains(traceID, "/") {
		apiError(w, http.StatusBadRequest, "invalid_request", "trace id is required")
		return
	}
	ctx := r.Context()
	analysis, err := s.st.GetProvenanceAnalysis(ctx, traceID)
	if errors.Is(err, store.ErrNotFound) {
		apiError(w, http.StatusNotFound, "not_found", "No provenance analysis exists for this trace")
		return
	}
	if err != nil {
		s.log.Error("provenance analysis load failed", "error_class", fmt.Sprintf("%T", err))
		apiError(w, http.StatusInternalServerError, "internal_error", "Could not load provenance analysis")
		return
	}
	findings := []domain.Finding{}
	for _, fid := range analysis.FindingIDs {
		f, ferr := s.st.GetFinding(ctx, fid)
		if ferr == nil {
			findings = append(findings, *f)
		}
	}
	nodes, err := s.st.ListProvenanceNodesByTrace(ctx, traceID)
	if err != nil {
		s.log.Error("provenance analysis nodes failed", "error_class", fmt.Sprintf("%T", err))
		apiError(w, http.StatusInternalServerError, "internal_error", "Could not load provenance analysis")
		return
	}
	rels, err := s.st.ListRelationshipsForTrace(ctx, traceID)
	if err != nil {
		s.log.Error("provenance analysis relationships failed", "error_class", fmt.Sprintf("%T", err))
		apiError(w, http.StatusInternalServerError, "internal_error", "Could not load provenance analysis")
		return
	}
	classesByNode := map[string][]domain.ClassificationRecord{}
	for _, n := range nodes {
		cs, cerr := s.st.ListClassificationRecordsForNode(ctx, n.ID)
		if cerr != nil {
			s.log.Error("provenance analysis classifications failed", "error_class", fmt.Sprintf("%T", cerr))
			apiError(w, http.StatusInternalServerError, "internal_error", "Could not load provenance analysis")
			return
		}
		classesByNode[n.ID] = cs
	}
	evidence, err := s.st.ListEvidenceForTrace(ctx, traceID)
	if err != nil {
		s.log.Error("provenance analysis evidence failed", "error_class", fmt.Sprintf("%T", err))
		apiError(w, http.StatusInternalServerError, "internal_error", "Could not load provenance analysis")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"analysis": analysis, "findings": findings, "nodes": nodes, "relationships": rels,
		"classification_records": classesByNode, "evidence": evidence, "generated_at": s.now(),
	})
}
