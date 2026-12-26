package provenance

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"sort"
	"strings"
	"time"
	"unicode"

	"github.com/TheEnf0rcer/agentscope/internal/classification"
	"github.com/TheEnf0rcer/agentscope/internal/domain"
)

func stableID(prefix string, parts ...string) string {
	h := sha256.New()
	for _, p := range parts {
		h.Write([]byte(p))
		h.Write([]byte{0})
	}
	return prefix + hex.EncodeToString(h.Sum(nil))[:20]
}

func metaJSON(v map[string]any) json.RawMessage {
	b, err := json.Marshal(v)
	if err != nil {
		return json.RawMessage("{}")
	}
	return b
}

func shortTrace(traceID string) string {
	if len(traceID) > 8 {
		return traceID[:8]
	}
	if traceID == "" {
		return "unknown"
	}
	return traceID
}

// sanitizeURI strips userinfo, query values and fragments, then bounds the result, so
// credentials embedded in resource URIs do not leak into provenance.
func sanitizeURI(raw string) (clean string, hadQuery bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", false
	}
	hadQuery = strings.ContainsAny(raw, "?#")
	if u, err := url.Parse(raw); err == nil && (u.Scheme != "" || u.Host != "") {
		u.User = nil
		u.RawQuery = ""
		u.ForceQuery = false
		u.Fragment = ""
		u.RawFragment = ""
		raw = u.String()
	} else if i := strings.IndexAny(raw, "?#"); i >= 0 {
		raw = raw[:i]
	}
	if len(raw) > 512 {
		raw = raw[:512]
	}
	return raw, hadQuery
}

// protocolFieldSet lists JSON-RPC and MCP envelope keys that are never application data
// fields. Excluding them keeps classification and correlation focused on tool payloads.
var protocolFieldSet = map[string]bool{
	"jsonrpc": true, "id": true, "method": true, "params": true, "arguments": true, "result": true,
	"content": true, "type": true, "text": true, "_meta": true, "name": true, "iserror": true,
	"uri": true, "tools": true, "nextcursor": true, "mimetype": true, "annotations": true,
	"io.modelcontextprotocol/protocolversion": true, "io.modelcontextprotocol/clientcapabilities": true,
	"progresstoken": true, "structuredcontent": true,
}

func filterAppFields(fields []string) []string {
	out := make([]string, 0, len(fields))
	for _, f := range fields {
		lf := strings.ToLower(strings.TrimSpace(f))
		if lf == "" || protocolFieldSet[lf] {
			continue
		}
		out = append(out, lf)
	}
	sort.Strings(out)
	return out
}

// requestArgumentFields returns field names from JSON-RPC params.arguments only. For
// non-tool requests it falls back to filtered top-level field names.
func requestArgumentFields(raw json.RawMessage) []string {
	if len(raw) == 0 {
		return []string{}
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return []string{}
	}
	if params, ok := doc["params"].(map[string]any); ok {
		if args, ok := params["arguments"]; ok {
			b, err := json.Marshal(args)
			if err == nil {
				return filterAppFields(classification.ExtractFieldNames(b))
			}
		}
	}
	return filterAppFields(classification.ExtractFieldNames(raw))
}

// responsePayloadFields returns field names from a JSON-RPC result payload.
func responsePayloadFields(raw json.RawMessage) []string {
	if len(raw) == 0 {
		return []string{}
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return []string{}
	}
	if result, ok := doc["result"]; ok {
		b, err := json.Marshal(result)
		if err == nil {
			return filterAppFields(classification.ExtractFieldNames(b))
		}
	}
	return filterAppFields(classification.ExtractFieldNames(raw))
}

func requestParamsResource(raw json.RawMessage) (uri string, fields []string) {
	if len(raw) == 0 {
		return "", nil
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return "", nil
	}
	params, _ := doc["params"].(map[string]any)
	if params == nil {
		return "", nil
	}
	if v, ok := params["uri"].(string); ok {
		uri = v
	} else if v, ok := params["name"].(string); ok {
		uri = v
	}
	return uri, requestArgumentFields(raw)
}

type trafficToolMeta struct {
	Description         string   `json:"description"`
	Destination         string   `json:"destination"`
	MemoryIntegration   string   `json:"memory_integration"`
	OwnerRisk           string   `json:"owner_risk"`
	ReadOnly            bool     `json:"read_only"`
	DeclaredPermissions []string `json:"declared_permissions"`
}

type operationFact struct {
	node              *domain.ProvenanceNode
	kind              string
	toolName          string
	serverID          string
	agentID           string
	destination       string
	risk              string
	readOnly          bool
	actionState       string
	requiresApproval  bool
	approvalStatus    string
	app               *domain.Approval
	tr                *domain.Traffic
	argsFields        []string
	respFields        []string
	sens              classification.Classification
	trust             classification.Classification
	destinationNodeID string
	destApproved      bool
	destSens          string
	destTrust         string
	destKnown         bool
	trafficID         string
	eventIDs          []string
	decisionIDs       []string
	approvalIDs       []string
}

func (o operationFact) sensitive() bool {
	switch o.sens.Value {
	case classification.SensitivityConfidential, classification.SensitivityRestricted, classification.SensitivityCredential:
		return true
	}
	return false
}

func (o operationFact) untrusted() bool {
	return o.trust.Value == classification.TrustUntrusted || o.trust.Value == classification.TrustMixed
}

func (o operationFact) protected() bool {
	return !o.readOnly || o.risk == "high" || o.risk == "critical" || o.requiresApproval
}

type contentFact struct {
	node        *domain.ProvenanceNode
	fields      map[string]bool
	trust       classification.Classification
	sensitivity classification.Classification
	timestamp   time.Time
	sessionID   string
	agentID     string
	trafficID   string
}

type traceBuilder struct {
	svc        *Service
	traceID    string
	now        time.Time
	nodes      map[string]*domain.ProvenanceNode
	rels       map[string]*domain.ProvenanceRelationship
	classes    map[string]domain.ClassificationRecord
	evidence   map[string]domain.ProvenanceEvidence
	ops        []operationFact
	contents   []contentFact
	reasons    []string
	hardReason bool
	agentID    string
	sessionID  string
	tools      map[string]*domain.Tool
	redFields  []string
	events     []domain.Event
	traffic    []domain.Traffic
	approvals  []domain.Approval
}

func newTraceBuilder(svc *Service, traceID string, now time.Time, tools map[string]*domain.Tool, events []domain.Event, traffic []domain.Traffic, approvals []domain.Approval) *traceBuilder {
	return &traceBuilder{
		svc: svc, traceID: traceID, now: now, nodes: map[string]*domain.ProvenanceNode{}, rels: map[string]*domain.ProvenanceRelationship{},
		classes: map[string]domain.ClassificationRecord{}, evidence: map[string]domain.ProvenanceEvidence{}, tools: tools,
		redFields: svc.redFields(), events: events, traffic: traffic, approvals: approvals,
	}
}

func (b *traceBuilder) addReason(reason string, hard bool) {
	for _, r := range b.reasons {
		if r == reason {
			return
		}
	}
	b.reasons = append(b.reasons, reason)
	if hard {
		b.hardReason = true
	}
}

func (b *traceBuilder) addNode(n *domain.ProvenanceNode) *domain.ProvenanceNode {
	if existing, ok := b.nodes[n.ID]; ok {
		if n.Timestamp.Before(existing.Timestamp) {
			existing.Timestamp = n.Timestamp
		}
		return existing
	}
	b.nodes[n.ID] = n
	return n
}

func (b *traceBuilder) addEvidence(nodeID, relID, refType, refID, explanation string, ts time.Time) {
	if refID == "" {
		return
	}
	id := stableID("pve_", b.traceID, nodeID, relID, refType, refID)
	if _, ok := b.evidence[id]; ok {
		return
	}
	b.evidence[id] = domain.ProvenanceEvidence{ID: id, TraceID: b.traceID, NodeID: nodeID, RelationshipID: relID, RefType: refType, RefID: refID, Explanation: explanation, Timestamp: ts}
}

func (b *traceBuilder) addRel(source, dest, relType, evidenceType, confidence, explanation string, ts time.Time, refs ...[]string) *domain.ProvenanceRelationship {
	id := stableID("pvr_", b.traceID, source, dest, relType, evidenceType)
	if existing, ok := b.rels[id]; ok {
		return existing
	}
	if ts.IsZero() {
		ts = b.now
	}
	// Scope each relationship to the agents and sessions of its endpoint nodes. A trace
	// can contain several agents or sessions, so trace-global ownership is not safe.
	agentID, sessionID := "", ""
	for _, nodeID := range []string{source, dest} {
		n := b.nodes[nodeID]
		if n == nil {
			continue
		}
		if agentID == "" {
			agentID = n.AgentID
		}
		if sessionID == "" {
			sessionID = n.SessionID
		}
	}
	r := &domain.ProvenanceRelationship{
		ID: id, TraceID: b.traceID, AgentID: agentID, SessionID: sessionID,
		SourceNodeID: source, DestinationNodeID: dest, RelationshipType: relType,
		EvidenceType: evidenceType, Confidence: confidence, Explanation: explanation, Timestamp: ts,
	}
	b.rels[id] = r
	for _, ref := range refs {
		if len(ref) >= 2 {
			b.addEvidence("", id, ref[0], ref[1], explanation, ts)
		}
	}
	return r
}

func (b *traceBuilder) addClassification(nodeID, agentID string, sens, trust classification.Classification) {
	for _, c := range []classification.Classification{sens, trust} {
		id := stableID("pvc_", b.traceID, nodeID, c.Kind)
		b.classes[id] = domain.ClassificationRecord{
			ID: id, TraceID: b.traceID, AgentID: agentID, NodeID: nodeID, Kind: c.Kind, Value: c.Value,
			Confidence: c.Confidence, RuleID: c.RuleID, RuleVersion: c.RuleVersion, EvidenceSource: c.EvidenceSource, Timestamp: c.Timestamp,
		}
	}
}

// cleanFields scrubs caller-controlled field names with the active redactor and applies
// the same deterministic bounds used for extraction.
func (b *traceBuilder) cleanFields(fields []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(fields))
	for _, f := range fields {
		f = strings.ToLower(strings.TrimSpace(b.svc.scrub(f)))
		if f == "" || len(f) > classification.MaxFieldNameLength || strings.IndexFunc(f, unicode.IsControl) >= 0 || seen[f] {
			continue
		}
		seen[f] = true
		out = append(out, f)
	}
	sort.Strings(out)
	if len(out) > classification.MaxFieldNames {
		out = out[:classification.MaxFieldNames]
	}
	return out
}

func (b *traceBuilder) classify(toolName, serverID, dest, resourceURI string, inputSchema, outputSchema json.RawMessage, fields []string) classification.Result {
	now := b.now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	return b.svc.clf.Classify(classification.Input{
		Tool: toolName, ServerID: serverID, Destination: dest, ResourceURI: resourceURI,
		InputSchema: inputSchema, OutputSchema: outputSchema, Fields: fields, RedactionFields: b.redFields, Now: now,
	})
}

func (b *traceBuilder) ensureAgent(agentID, sessionID string, ts time.Time, observed bool) *domain.ProvenanceNode {
	if agentID == "" {
		agentID = "anonymous-agent"
	}
	id := stableID("pvn_", b.traceID, domain.ProvNodeAgent, agentID, sessionID)
	n, ok := b.nodes[id]
	if !ok {
		n = &domain.ProvenanceNode{
			ID: id, AgentID: agentID, TraceID: b.traceID, SessionID: sessionID, NodeType: domain.ProvNodeAgent, SourceID: agentID,
			Sensitivity: classification.SensitivityUnknown, Trust: classification.TrustUnknown, Confidence: classification.ConfidenceLow,
			Timestamp: ts, Metadata: metaJSON(map[string]any{"agent_id": agentID, "session_id": sessionID}),
		}
		b.nodes[id] = n
	}
	if observed {
		n.Confidence = classification.ConfidenceHigh
	}
	if ts.Before(n.Timestamp) {
		n.Timestamp = ts
	}
	return n
}

func lookupTool(tools map[string]*domain.Tool, serverID, name string) *domain.Tool {
	if tools == nil {
		return nil
	}
	return tools[serverID+"\x00"+name]
}

func fieldsSet(fields []string) map[string]bool {
	set := map[string]bool{}
	for _, f := range fields {
		f = strings.ToLower(strings.TrimSpace(f))
		if f != "" {
			set[f] = true
		}
	}
	return set
}

func sharedFields(a, c map[string]bool) []string {
	var out []string
	for k := range a {
		if c[k] {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

func appendUnique(list []string, v string) []string {
	if v == "" {
		return list
	}
	for _, x := range list {
		if x == v {
			return list
		}
	}
	return append(list, v)
}

func blockedDisposition(disposition, responseStatus string) bool {
	disp := strings.ToLower(disposition)
	status := strings.ToLower(responseStatus)
	return disp == domain.DispBlocked || disp == "rejected" || disp == "timeout" || disp == "cancelled" ||
		status == strings.ToLower(domain.RespPolicyBlocked) || status == strings.ToLower(domain.RespApprovalDenied) ||
		strings.Contains(status, "blocked") || strings.Contains(status, "denied")
}

func actionState(tr *domain.Traffic, app *domain.Approval) string {
	if tr.Executed {
		return domain.ProvActionCompleted
	}
	if blockedDisposition(tr.PolicyDisposition, tr.ResponseStatus) {
		return domain.ProvActionBlocked
	}
	if strings.EqualFold(tr.PolicyDisposition, domain.DispApproved) || (app != nil && app.Status == domain.ApprovalApproved) {
		return domain.ProvActionApproved
	}
	return domain.ProvActionProposed
}

func isBlockedTraffic(tr *domain.Traffic) bool {
	return blockedDisposition(tr.PolicyDisposition, tr.ResponseStatus)
}

func isTerminalTraffic(tr *domain.Traffic) bool {
	status := strings.ToLower(tr.ResponseStatus)
	return tr.CompletedAt != nil || tr.Executed || (status != "" && status != strings.ToLower(domain.RespPending))
}

func (s *Service) syncTraceLocked(ctx context.Context, traceID string) error {
	traffic, err := s.st.ListTrafficForTrace(ctx, traceID)
	if err != nil {
		return err
	}
	events, err := s.st.ListTraceEvents(ctx, traceID)
	if err != nil {
		return err
	}
	if len(traffic) == 0 && len(events) == 0 {
		return nil
	}
	approvals, err := s.st.ListApprovals(ctx, domain.ApprovalFilter{TraceID: traceID, Limit: 500})
	if err != nil {
		return err
	}
	decisions, err := s.st.ListDecisionsForTrace(ctx, traceID)
	if err != nil {
		return err
	}
	allTools, err := s.st.ListTools(ctx)
	if err != nil {
		return err
	}
	toolMap := map[string]*domain.Tool{}
	for i := range allTools {
		t := allTools[i]
		toolMap[t.ServerID+"\x00"+t.Name] = &t
	}
	now := s.now().UTC()
	sig := traceSignature(traceID, traffic, events, approvals, decisions, toolMap, s.redFields(), s.clf, now, s.incomplete)
	prev, prevErr := s.st.GetProvenanceAnalysis(ctx, traceID)
	if prevErr == nil && prev != nil && prev.Signature == sig {
		s.mu.Lock()
		s.skipped++
		s.mu.Unlock()
		return nil
	}
	b := newTraceBuilder(s, traceID, now, toolMap, events, traffic, approvals)
	b.buildTraffic(decisions)
	b.buildReported(events, traffic)
	findings, err := b.analyze()
	if err != nil {
		return err
	}
	// Persist findings first so finding nodes carry stored finding ids and status.
	savedFindings := make([]*domain.Finding, 0, len(findings))
	createdFindings := map[string]bool{}
	for _, f := range findings {
		saved, created, err := s.st.UpsertFinding(ctx, f)
		if err != nil {
			return err
		}
		savedFindings = append(savedFindings, saved)
		if created {
			createdFindings[saved.ID] = true
		}
	}
	prevFindingIDs := []string{}
	if prev != nil {
		prevFindingIDs = prev.FindingIDs
	}
	current := map[string]bool{}
	for _, f := range savedFindings {
		current[f.ID] = true
	}
	resolvedFindingIDs := []string{}
	for _, oldID := range prevFindingIDs {
		if current[oldID] {
			continue
		}
		if old, err := s.st.GetFinding(ctx, oldID); err == nil && old.Status == domain.FindingOpen {
			if _, uerr := s.st.UpdateFindingStatus(ctx, oldID, domain.FindingResolved); uerr == nil {
				resolvedFindingIDs = append(resolvedFindingIDs, oldID)
			}
		}
	}
	findingIDs := make([]string, 0, len(savedFindings))
	for _, f := range savedFindings {
		findingIDs = append(findingIDs, f.ID)
		nodeID := b.addFindingNode(f)
		subject := findingSubject(b, f)
		if subject != "" {
			b.addRel(subject, nodeID, domain.ProvRelGeneratedFinding, domain.ProvEvidenceInference, f.Confidence,
				"Generated by deterministic defensive provenance analysis from the linked sanitized evidence.", f.LastSeen,
				[]string{"finding", f.ID})
		}
	}
	status := domain.ProvAnalysisComplete
	if len(b.reasons) > 0 {
		status = domain.ProvAnalysisIncomplete
	}
	analysis := &domain.ProvenanceAnalysis{
		ID: stableID("pva_", traceID), TraceID: traceID, AgentID: b.agentID, SessionID: b.sessionID,
		Status: status, Signature: sig, IncompleteReasons: b.reasons, FindingIDs: findingIDs,
		NodeCount: len(b.nodes), RelationshipCount: len(b.rels), AnalyzedAt: now,
	}
	if analysis.IncompleteReasons == nil {
		analysis.IncompleteReasons = []string{}
	}
	if err := s.st.ReplaceTraceProvenance(ctx, traceID, b.sortedNodes(), b.sortedRels(), b.sortedClasses(), b.sortedEvidence(), analysis); err != nil {
		return err
	}
	if s.hub != nil {
		s.hub.Publish("provenance.updated", map[string]any{
			"trace_id": traceID, "analysis_id": analysis.ID, "status": status,
			"nodes": analysis.NodeCount, "relationships": analysis.RelationshipCount,
		})
		for _, f := range savedFindings {
			ev := "finding.updated"
			if createdFindings[f.ID] {
				ev = "finding.created"
			}
			s.hub.Publish(ev, map[string]any{"id": f.ID, "trace_id": f.TraceID, "category": f.Category, "status": f.Status})
		}
		for _, id := range resolvedFindingIDs {
			s.hub.Publish("finding.updated", map[string]any{"id": id, "trace_id": traceID, "status": domain.FindingResolved})
		}
		s.hub.Publish("metrics.updated", map[string]any{"reason": "provenance.updated", "trace_id": traceID})
	}
	s.mu.Lock()
	s.processed++
	s.mu.Unlock()
	return nil
}

func (b *traceBuilder) addFindingNode(f *domain.Finding) string {
	id := stableID("pvn_", b.traceID, domain.ProvNodeFinding, f.ID)
	sessionID := b.sessionID
	var ev struct {
		SubjectNodeID string `json:"subject_node_id"`
	}
	if json.Unmarshal(f.Evidence, &ev) == nil && ev.SubjectNodeID != "" {
		if subject := b.nodes[ev.SubjectNodeID]; subject != nil && subject.SessionID != "" {
			sessionID = subject.SessionID
		}
	}
	b.addNode(&domain.ProvenanceNode{
		ID: id, AgentID: f.AgentID, TraceID: b.traceID, SessionID: sessionID, EventID: "", NodeType: domain.ProvNodeFinding,
		ToolID: f.Category, SourceID: f.ID, Sensitivity: classification.SensitivityUnknown, Trust: classification.TrustUnknown,
		Confidence: f.Confidence, Timestamp: f.LastSeen,
		Metadata: metaJSON(map[string]any{"finding_id": f.ID, "category": f.Category, "severity": f.Severity, "confidence": f.Confidence, "status": f.Status, "title": f.Title, "fingerprint": f.Fingerprint}),
	})
	b.addEvidence(id, "", "finding", f.ID, "Finding generated by defensive provenance analysis: "+f.Title, f.LastSeen)
	return id
}

func findingSubject(b *traceBuilder, f *domain.Finding) string {
	var ev struct {
		SubjectNodeID string `json:"subject_node_id"`
	}
	_ = json.Unmarshal(f.Evidence, &ev)
	if ev.SubjectNodeID != "" {
		if _, ok := b.nodes[ev.SubjectNodeID]; ok {
			return ev.SubjectNodeID
		}
	}
	// Prefer the trace-level agent node, then fall back to the first agent node in
	// deterministic id order when a trace contains several agents or sessions.
	if id := stableID("pvn_", b.traceID, domain.ProvNodeAgent, b.agentID, b.sessionID); b.nodes[id] != nil {
		return id
	}
	ids := make([]string, 0, len(b.nodes))
	for id, n := range b.nodes {
		if n.NodeType == domain.ProvNodeAgent {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	for _, id := range ids {
		if f.AgentID == "" || b.nodes[id].AgentID == f.AgentID {
			return id
		}
	}
	return ""
}

func (b *traceBuilder) sortedNodes() []domain.ProvenanceNode {
	out := make([]domain.ProvenanceNode, 0, len(b.nodes))
	for _, n := range b.nodes {
		out = append(out, *n)
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].Timestamp.Equal(out[j].Timestamp) {
			return out[i].Timestamp.Before(out[j].Timestamp)
		}
		return out[i].ID < out[j].ID
	})
	return out
}

func (b *traceBuilder) sortedRels() []domain.ProvenanceRelationship {
	out := make([]domain.ProvenanceRelationship, 0, len(b.rels))
	for _, r := range b.rels {
		out = append(out, *r)
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].Timestamp.Equal(out[j].Timestamp) {
			return out[i].Timestamp.Before(out[j].Timestamp)
		}
		return out[i].ID < out[j].ID
	})
	return out
}

func (b *traceBuilder) sortedClasses() []domain.ClassificationRecord {
	out := make([]domain.ClassificationRecord, 0, len(b.classes))
	for _, c := range b.classes {
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func (b *traceBuilder) sortedEvidence() []domain.ProvenanceEvidence {
	out := make([]domain.ProvenanceEvidence, 0, len(b.evidence))
	for _, e := range b.evidence {
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].Timestamp.Equal(out[j].Timestamp) {
			return out[i].Timestamp.Before(out[j].Timestamp)
		}
		return out[i].ID < out[j].ID
	})
	return out
}

// traceSignature hashes observable state and configuration without storing raw content.
// It includes the staleness phase of non-terminal traffic, referenced tool metadata,
// and referenced redaction fields so time-based escalation and inventory fixes trigger
// a rebuild when the previous analysis is re-run or retried.
func traceSignature(traceID string, traffic []domain.Traffic, events []domain.Event, approvals []domain.Approval, decisions []domain.Decision, tools map[string]*domain.Tool, redFields []string, clf *classification.Engine, now time.Time, incompleteAfter time.Duration) string {
	h := sha256.New()
	write := func(parts ...string) {
		for _, p := range parts {
			h.Write([]byte(p))
			h.Write([]byte{0})
		}
	}
	write("v2", traceID)
	referencedTools := map[string]bool{}
	for _, t := range traffic {
		req := sha256.Sum256(t.RequestJSON)
		resp := sha256.Sum256(t.ResponseJSON)
		meta := sha256.Sum256(t.ToolMetadata)
		waitState := "terminal"
		if t.ToolName != "" && !isTerminalTraffic(&t) {
			waitState = "awaiting"
			if incompleteAfter > 0 && now.Sub(t.Timestamp) > incompleteAfter {
				waitState = "stale"
			}
		}
		write("t", t.ID, domain.FormatTime(t.Timestamp), fmt.Sprint(t.CompletedAt), t.SessionID, t.AgentID, t.ServerID, t.Method, t.ToolName,
			fmt.Sprint(t.Executed, t.IsToolCall, t.HTTPStatus, t.UpstreamStatus, t.ResponseStatus, t.PolicyEffect, t.PolicyAction, t.PolicyDisposition, t.PolicyMode, t.Risk, waitState),
			hex.EncodeToString(req[:]), hex.EncodeToString(resp[:]), hex.EncodeToString(meta[:]), t.Error)
		if t.ToolName != "" {
			referencedTools[t.ServerID+"\x00"+t.ToolName] = true
		}
	}
	toolKeys := make([]string, 0, len(referencedTools))
	for key := range referencedTools {
		toolKeys = append(toolKeys, key)
	}
	sort.Strings(toolKeys)
	for _, key := range toolKeys {
		tool := tools[key]
		if tool == nil {
			write("tool", key, "missing")
			continue
		}
		in := sha256.Sum256(tool.InputSchema)
		out := sha256.Sum256(tool.OutputSchema)
		perms := append([]string(nil), tool.DeclaredPermissions...)
		sort.Strings(perms)
		write("tool", key, tool.Name, tool.ServerID, tool.Description, tool.Destination, tool.MemoryIntegration, tool.OwnerRisk,
			fmt.Sprint(tool.ReadOnly), strings.Join(perms, ","), hex.EncodeToString(in[:]), hex.EncodeToString(out[:]))
	}
	for _, e := range events {
		attrs := sha256.Sum256(e.Attributes)
		write("e", e.ID, e.Type, e.TraceID, e.TrafficID, e.Timestamp.UTC().Format(time.RFC3339Nano), e.Status, e.Origin, e.Title, e.Summary, hex.EncodeToString(attrs[:]))
	}
	for _, a := range approvals {
		decided := ""
		if a.DecidedAt != nil {
			decided = domain.FormatTime(*a.DecidedAt)
		}
		write("a", a.ID, a.TrafficID, a.Status, a.DecidedBy, decided, a.Note, domain.FormatTime(a.RequestedAt), domain.FormatTime(a.ExpiresAt))
	}
	for _, d := range decisions {
		write("d", d.ID, d.TrafficID, d.Disposition, d.ReasonCode, d.Effect, d.Action, d.Risk)
	}
	fields := append([]string(nil), redFields...)
	sort.Strings(fields)
	write("r", strings.Join(fields, ","))
	if clf != nil {
		write("c", clf.Fingerprint())
	}
	return hex.EncodeToString(h.Sum(nil))
}

func (b *traceBuilder) buildTraffic(decisions []domain.Decision) {
	decisionsByTraffic := map[string][]domain.Decision{}
	for _, d := range decisions {
		decisionsByTraffic[d.TrafficID] = append(decisionsByTraffic[d.TrafficID], d)
	}
	eventsByTraffic := map[string][]domain.Event{}
	for _, e := range b.events {
		if e.TrafficID != "" {
			eventsByTraffic[e.TrafficID] = append(eventsByTraffic[e.TrafficID], e)
		}
	}
	appByTraffic := map[string]*domain.Approval{}
	for i := range b.approvals {
		a := b.approvals[i]
		appByTraffic[a.TrafficID] = &a
	}
	trafficByID := map[string]*domain.Traffic{}
	destNodes := map[string]*domain.ProvenanceNode{}
	for i := range b.traffic {
		tr := &b.traffic[i]
		trafficByID[tr.ID] = tr
		if b.agentID == "" && tr.AgentID != "" {
			b.agentID = tr.AgentID
		}
		if b.sessionID == "" && tr.SessionID != "" {
			b.sessionID = tr.SessionID
		}
	}
	// Orphan proxy events that reference missing traffic are explicit incomplete evidence.
	for _, e := range b.events {
		if e.TrafficID != "" && trafficByID[e.TrafficID] == nil && (e.Type == domain.EventToolRequest || e.Type == domain.EventToolResponse || e.Type == domain.EventMemoryOperation) {
			b.addReason("missing_traffic_record:"+e.TrafficID, true)
		}
	}
	for i := range b.traffic {
		tr := &b.traffic[i]
		agentID := tr.AgentID
		agent := b.ensureAgent(agentID, tr.SessionID, tr.Timestamp, true)
		tevents := eventsByTraffic[tr.ID]
		tdecisions := decisionsByTraffic[tr.ID]
		app := appByTraffic[tr.ID]
		var toolEvent, polEvent, respEvent, memEvent, appEvent domain.Event
		for _, e := range tevents {
			switch e.Type {
			case domain.EventToolRequest:
				toolEvent = e
			case domain.EventPolicyEvaluation:
				polEvent = e
			case domain.EventToolResponse:
				if respEvent.ID == "" || e.Timestamp.After(respEvent.Timestamp) {
					respEvent = e
				}
			case domain.EventMemoryOperation:
				memEvent = e
			case domain.EventApprovalDecision:
				if appEvent.ID == "" || e.Timestamp.After(appEvent.Timestamp) {
					appEvent = e
				}
			}
		}
		// Classify which kind of traffic record this is.
		method := strings.ToLower(strings.TrimSpace(tr.Method))
		isResource := !tr.IsToolCall && tr.ToolName == "" && (strings.HasPrefix(method, "resources/read") || strings.HasPrefix(method, "prompts/get"))
		isCall := tr.IsToolCall || tr.ToolName != "" || isResource
		if !isCall {
			continue
		}
		var catalogTool *domain.Tool
		metaKnown := false
		if tr.ToolName != "" {
			catalogTool = lookupTool(b.tools, tr.ServerID, tr.ToolName)
			metaKnown = catalogTool != nil || len(tr.ToolMetadata) > 0 && string(tr.ToolMetadata) != "{}" && string(tr.ToolMetadata) != "null"
		}
		var tm trafficToolMeta
		_ = json.Unmarshal(tr.ToolMetadata, &tm)
		toolName := tr.ToolName
		serverID := tr.ServerID
		destination := ""
		readOnly := false
		risk := tr.Risk
		ownerRisk := ""
		inputSchema := json.RawMessage(nil)
		outputSchema := json.RawMessage(nil)
		memIntegration := ""
		declaredPerms := []string(nil)
		if catalogTool != nil {
			toolName = catalogTool.Name
			destination = catalogTool.Destination
			readOnly = catalogTool.ReadOnly
			if catalogTool.OwnerRisk != "" {
				ownerRisk = catalogTool.OwnerRisk
			}
			inputSchema = catalogTool.InputSchema
			outputSchema = catalogTool.OutputSchema
			memIntegration = catalogTool.MemoryIntegration
			declaredPerms = catalogTool.DeclaredPermissions
		} else if tm.Description != "" || tm.Destination != "" || tm.MemoryIntegration != "" || tm.OwnerRisk != "" || tm.ReadOnly {
			destination = tm.Destination
			readOnly = tm.ReadOnly
			ownerRisk = tm.OwnerRisk
			memIntegration = tm.MemoryIntegration
			declaredPerms = tm.DeclaredPermissions
		}
		if risk == "" {
			risk = ownerRisk
		}
		if risk == "" || risk == "unknown" {
			if len(tdecisions) > 0 {
				risk = tdecisions[0].Risk
			}
		}
		if toolName == "" {
			risk = domain.RiskLow
		}
		argsFields := b.cleanFields(requestArgumentFields(tr.RequestJSON))
		respFields := b.cleanFields(responsePayloadFields(tr.ResponseJSON))
		state := actionState(tr, app)
		approvalStatus := ""
		if app != nil {
			approvalStatus = app.Status
		}
		requiresApproval := app != nil || strings.EqualFold(tr.PolicyAction, domain.EffectRequireApproval)

		// Caller-declared trust labels are copied only as explicitly unverified metadata.
		callerLabel := ""
		for k, v := range tr.RequestHeaders {
			if strings.EqualFold(k, "X-AgentScope-Content-Trust") {
				lv := strings.ToLower(strings.TrimSpace(v))
				switch lv {
				case "trusted", "untrusted", "mixed":
					callerLabel = lv
				default:
					callerLabel = "custom"
				}
			}
		}

		// Resource read node.
		if isResource {
			rawURI, reqFields := requestParamsResource(tr.RequestJSON)
			reqFields = b.cleanFields(reqFields)
			cleanURI, hadQuery := sanitizeURI(rawURI)
			cleanURI = strings.TrimSpace(b.svc.scrub(cleanURI))
			if len(cleanURI) > 512 {
				cleanURI = cleanURI[:512]
			}
			if cleanURI == "" {
				cleanURI = "resource:unidentified:" + tr.ID
			}
			nodeID := stableID("pvn_", b.traceID, domain.ProvNodeResource, tr.ID, cleanURI)
			res := b.classify("", serverID, "", cleanURI, nil, nil, append(reqFields, respFields...))
			node := b.addNode(&domain.ProvenanceNode{
				ID: nodeID, AgentID: agentID, TraceID: b.traceID, SessionID: tr.SessionID,
				EventID: toolEvent.ID, NodeType: domain.ProvNodeResource, ToolID: cleanURI, SourceID: tr.ID, DestinationID: "",
				Sensitivity: res.Sensitivity.Value, Trust: res.Trust.Value, Confidence: classification.ConfidenceHigh, Timestamp: tr.Timestamp,
				Metadata: metaJSON(map[string]any{
					"resource_uri": cleanURI, "uri_query_removed": hadQuery, "uri_sanitised": cleanURI != rawURI, "method": tr.Method, "server_id": serverID,
					"transport": tr.Transport, "response_status": tr.ResponseStatus, "traffic_id": tr.ID,
					"request_field_names": reqFields, "response_field_names": respFields, "observed": "proxy",
				}),
			})
			b.addClassification(nodeID, agentID, res.Sensitivity, res.Trust)
			b.addEvidence(nodeID, "", "traffic", tr.ID, "Resource read observed in proxy traffic.", tr.Timestamp)
			b.addEvidence(nodeID, "", "event", toolEvent.ID, "Tool request event recorded for the resource read.", toolEvent.Timestamp)
			if respEvent.ID != "" {
				b.addEvidence(nodeID, "", "event", respEvent.ID, "Tool response event recorded for the resource read.", respEvent.Timestamp)
			}
			b.addRel(agent.ID, nodeID, domain.ProvRelAccessedResource, domain.ProvEvidenceDirect, classification.ConfidenceHigh,
				fmt.Sprintf("Proxy observed agent %s read resource %s on server %s.", agentID, cleanURI, serverID), tr.Timestamp, []string{"traffic", tr.ID})
			b.ops = append(b.ops, operationFact{
				node: node, kind: domain.ProvNodeResource, toolName: cleanURI, serverID: serverID, agentID: agentID,
				destination: "", risk: domain.RiskLow, readOnly: true, actionState: state, tr: tr, argsFields: reqFields, respFields: respFields,
				sens: res.Sensitivity, trust: res.Trust, trafficID: tr.ID,
				eventIDs: compactIDs(toolEvent.ID, respEvent.ID), decisionIDs: decisionIDs(tdecisions), approvalIDs: approvalIDs(app),
			})
			continue
		}

		// Tool or memory operation node.
		isMemory := strings.HasPrefix(toolName, "memory.") || memIntegration != "" || memEvent.ID != ""
		nodeType := domain.ProvNodeTool
		relType := domain.ProvRelInvokedTool
		if isMemory {
			nodeType = domain.ProvNodeMemory
			relType = domain.ProvRelUsedMemory
		}
		if tr.ToolName == "" {
			continue
		}
		nodeID := stableID("pvn_", b.traceID, nodeType, tr.ID)
		classFields := append(append([]string(nil), argsFields...), respFields...)
		res := b.classify(toolName, serverID, destination, "", inputSchema, outputSchema, classFields)
		actionMeta := map[string]any{
			"tool_name": toolName, "server_id": serverID, "transport": tr.Transport, "method": tr.Method,
			"action_state": state, "read_only": readOnly, "risk": risk, "owner_risk": ownerRisk,
			"destination": destination, "declared_permissions": declaredPerms, "memory_integration": memIntegration,
			"traffic_id": tr.ID, "decision_id": firstDecisionID(tdecisions), "approval_status": approvalStatus,
			"requires_approval": requiresApproval, "argument_field_names": argsFields, "response_field_names": respFields,
			"metadata_known": metaKnown, "observed": "proxy", "content_truncated": tr.CaptureTruncated,
		}
		if callerLabel != "" {
			actionMeta["caller_declared_trust_label"] = callerLabel
			actionMeta["caller_trust_label_verified"] = false
		}
		node := b.addNode(&domain.ProvenanceNode{
			ID: nodeID, AgentID: agentID, TraceID: b.traceID, SessionID: tr.SessionID, EventID: toolEvent.ID,
			NodeType: nodeType, ToolID: toolName, SourceID: tr.ID, DestinationID: destination,
			Sensitivity: res.Sensitivity.Value, Trust: res.Trust.Value, Confidence: classification.ConfidenceHigh,
			Timestamp: tr.Timestamp, Metadata: metaJSON(actionMeta),
		})
		b.addClassification(nodeID, agentID, res.Sensitivity, res.Trust)
		b.addEvidence(nodeID, "", "traffic", tr.ID, "Proxy observed the tool request and recorded its sanitized metadata.", tr.Timestamp)
		if toolEvent.ID != "" {
			b.addEvidence(nodeID, "", "event", toolEvent.ID, "Tool request event recorded the proposed action.", toolEvent.Timestamp)
		}
		if respEvent.ID != "" {
			b.addEvidence(nodeID, "", "event", respEvent.ID, "Tool response event recorded the terminal result.", respEvent.Timestamp)
		}
		for _, d := range tdecisions {
			b.addEvidence(nodeID, "", "decision", d.ID, "Policy decision recorded for this operation.", d.Timestamp)
		}
		if app != nil {
			b.addEvidence(nodeID, "", "approval", app.ID, "Approval record linked to this operation.", app.RequestedAt)
		}
		b.addRel(agent.ID, nodeID, relType, domain.ProvEvidenceDirect, classification.ConfidenceHigh,
			fmt.Sprintf("Proxy observed agent %s invoke %s on server %s.", agentID, toolName, serverID), tr.Timestamp, []string{"traffic", tr.ID})

		// Destination node and observed configured route.
		destName := destination
		destKey := destName
		if destKey == "" {
			destKey = "unknown"
		}
		destNodeID := stableID("pvn_", b.traceID, domain.ProvNodeDestination, agentID, tr.SessionID, destKey)
		destNode, ok := destNodes[destNodeID]
		if !ok {
			dres := b.classify("", "", destName, "", nil, nil, nil)
			destNode = b.addNode(&domain.ProvenanceNode{
				ID: destNodeID, AgentID: agentID, TraceID: b.traceID, SessionID: tr.SessionID, NodeType: domain.ProvNodeDestination,
				DestinationID: destName, SourceID: destName, Sensitivity: dres.Sensitivity.Value, Trust: dres.Trust.Value,
				Confidence: classification.ConfidenceHigh, Timestamp: tr.Timestamp,
				Metadata: metaJSON(map[string]any{"destination": destName, "known": destName != "", "observed": "configured_destination_metadata"}),
			})
			b.addClassification(destNodeID, agentID, dres.Sensitivity, dres.Trust)
			destNodes[destNodeID] = destNode
		}
		destSens, destTrust := destNode.Sensitivity, destNode.Trust
		destKnown := destName != ""
		destApproved := b.svc.clf.IsApprovedDestination(destName)
		if destName == "" {
			b.addRel(nodeID, destNodeID, domain.ProvRelSentTo, domain.ProvEvidenceInference, classification.ConfidenceLow,
				fmt.Sprintf("Destination metadata for %s is missing, so the actual destination is unknown.", toolName), tr.Timestamp, []string{"traffic", tr.ID})
		} else {
			b.addRel(nodeID, destNodeID, domain.ProvRelSentTo, domain.ProvEvidenceDirect, classification.ConfidenceHigh,
				fmt.Sprintf("Tool metadata declares destination %s for %s; the proxy observed this invocation targeting that tool.", destName, toolName), tr.Timestamp, []string{"traffic", tr.ID})
		}

		// Policy node.
		var polNodeID string
		decisionIDList := decisionIDs(tdecisions)
		firstDecision := firstDecisionID(tdecisions)
		hasPolicyRecord := len(tdecisions) > 0 || (tr.PolicyDisposition != "" && tr.PolicyDisposition != domain.DispNotEvaluated) || (tr.PolicyEffect != "" && tr.PolicyEffect != domain.EffectNotEvaluated)
		if hasPolicyRecord {
			var d domain.Decision
			if len(tdecisions) > 0 {
				d = tdecisions[0]
			}
			effect, action, disp, reason, riskv, rule, expl := d.Effect, d.Action, d.Disposition, d.ReasonCode, d.Risk, d.Rule, d.Explanation
			observedOnly := d.ObservedOnly
			if effect == "" && action == "" && disp == "" {
				effect, action, disp, reason = tr.PolicyEffect, tr.PolicyAction, tr.PolicyDisposition, tr.Error
			}
			if riskv == "" {
				riskv = tr.Risk
			}
			polNodeID = stableID("pvn_", b.traceID, domain.ProvNodePolicy, tr.ID)
			b.addNode(&domain.ProvenanceNode{
				ID: polNodeID, AgentID: agentID, TraceID: b.traceID, SessionID: tr.SessionID, EventID: polEvent.ID,
				NodeType: domain.ProvNodePolicy, ToolID: toolName, SourceID: tr.ID, DestinationID: destination,
				Sensitivity: classification.SensitivityUnknown, Trust: classification.TrustUnknown,
				Confidence: classification.ConfidenceHigh, Timestamp: firstNonZero(d.Timestamp, tr.Timestamp),
				Metadata: metaJSON(map[string]any{
					"effect": effect, "action": action, "disposition": disp, "reason_code": reason, "risk": riskv,
					"rule": rule, "explanation": expl, "observed_only": observedOnly, "decision_id": firstDecision,
					"traffic_id": tr.ID, "policy_mode": tr.PolicyMode, "observed": "proxy",
				}),
			})
			if firstDecision != "" {
				b.addEvidence(polNodeID, "", "decision", firstDecision, "Deterministic policy decision recorded for the operation.", firstNonZero(d.Timestamp, tr.Timestamp))
			}
			if polEvent.ID != "" {
				b.addEvidence(polNodeID, "", "event", polEvent.ID, "Policy evaluation event recorded by the engine.", polEvent.Timestamp)
			}
			b.addRel(nodeID, polNodeID, domain.ProvRelEvaluatedBy, domain.ProvEvidenceDirect, classification.ConfidenceHigh,
				fmt.Sprintf("The deterministic policy engine evaluated this operation with effect %s and disposition %s.", effect, disp), firstNonZero(d.Timestamp, tr.Timestamp), []string{"decision", firstDecision})
		} else {
			b.addReason("missing_policy_decision:"+tr.ID, true)
		}
		if !metaKnown && !isMemory {
			b.addReason("missing_tool_metadata:"+tr.ID, true)
		}

		// Approval node.
		if app != nil {
			appNodeID := stableID("pvn_", b.traceID, domain.ProvNodeApproval, app.ID)
			invalidated := strings.HasPrefix(app.Note, "invalidated:")
			appMeta := map[string]any{
				"approval_id": app.ID, "status": app.Status, "tool_name": app.ToolName, "risk": app.Risk,
				"reason": app.Reason, "decided_by": app.DecidedBy, "invalidated": invalidated,
				"requested_at": domain.FormatTime(app.RequestedAt), "expires_at": domain.FormatTime(app.ExpiresAt),
				"traffic_id": tr.ID, "observed": "approval_workflow",
			}
			if app.DecidedAt != nil {
				appMeta["decided_at"] = domain.FormatTime(*app.DecidedAt)
			}
			appTS := app.RequestedAt
			if app.DecidedAt != nil {
				appTS = *app.DecidedAt
			}
			b.addNode(&domain.ProvenanceNode{
				ID: appNodeID, AgentID: agentID, TraceID: b.traceID, SessionID: tr.SessionID, EventID: appEvent.ID,
				NodeType: domain.ProvNodeApproval, ToolID: toolName, SourceID: app.ID, DestinationID: destination,
				Sensitivity: classification.SensitivityUnknown, Trust: classification.TrustUnknown,
				Confidence: classification.ConfidenceHigh, Timestamp: appTS, Metadata: metaJSON(appMeta),
			})
			b.addEvidence(appNodeID, "", "approval", app.ID, "Approval workflow record for the protected operation.", app.RequestedAt)
			if appEvent.ID != "" {
				b.addEvidence(appNodeID, "", "event", appEvent.ID, "Approval decision event recorded by the engine.", appEvent.Timestamp)
			}
			if polNodeID != "" {
				b.addRel(polNodeID, appNodeID, domain.ProvRelRequiresApproval, domain.ProvEvidenceInference, classification.ConfidenceMedium,
					fmt.Sprintf("The approval requirement is inferred from the recorded policy action %s and the observed approval request.", tr.PolicyAction), app.RequestedAt, []string{"approval", app.ID})
			}
			expl := fmt.Sprintf("Approval %s has observed status %s.", app.ID, app.Status)
			switch app.Status {
			case domain.ApprovalApproved:
				expl = fmt.Sprintf("A human reviewer approved the call before execution (reviewer %s).", app.DecidedBy)
			case domain.ApprovalRejected:
				if invalidated {
					expl = "The pending approval was invalidated because the agent or policy changed; the action was not executed."
				} else {
					expl = "The approval request was rejected; the action was not executed."
				}
			case domain.ApprovalPending:
				expl = "Approval is pending. The action is proposed and has not been executed."
			case domain.ApprovalExpired:
				expl = "The approval request expired before a decision; the action was not executed."
			}
			b.addRel(appNodeID, nodeID, domain.ProvRelApprovalDecision, domain.ProvEvidenceDirect, classification.ConfidenceHigh, expl, appTS, []string{"approval", app.ID})
		}
		op := operationFact{
			node: node, kind: nodeType, toolName: toolName, serverID: serverID, agentID: agentID,
			destination: destination, risk: risk, readOnly: readOnly, actionState: state,
			requiresApproval: requiresApproval, approvalStatus: approvalStatus, app: app, tr: tr,
			argsFields: argsFields, respFields: respFields, sens: res.Sensitivity, trust: res.Trust,
			destinationNodeID: destNodeID, destApproved: destApproved,
			destSens: destSens, destTrust: destTrust, destKnown: destKnown, trafficID: tr.ID,
			eventIDs: compactIDs(toolEvent.ID, respEvent.ID, memEvent.ID), decisionIDs: decisionIDList, approvalIDs: approvalIDs(app),
		}
		b.ops = append(b.ops, op)

		// External content node for an observed tool response.
		contentPresent := tr.Executed && len(tr.ResponseJSON) > 0 && string(tr.ResponseJSON) != "{}" && string(tr.ResponseJSON) != "null" && !isBlockedTraffic(tr)
		if contentPresent {
			contentID := stableID("pvn_", b.traceID, domain.ProvNodeExternalContent, tr.ID)
			cres := b.classify(toolName, serverID, destination, "", inputSchema, outputSchema, respFields)
			contentTS := tr.Timestamp
			if tr.CompletedAt != nil {
				contentTS = *tr.CompletedAt
			}
			contentNode := b.addNode(&domain.ProvenanceNode{
				ID: contentID, AgentID: agentID, TraceID: b.traceID, SessionID: tr.SessionID, EventID: respEvent.ID,
				NodeType: domain.ProvNodeExternalContent, ToolID: toolName, SourceID: tr.ID, DestinationID: serverID,
				Sensitivity: cres.Sensitivity.Value, Trust: cres.Trust.Value, Confidence: classification.ConfidenceHigh,
				Timestamp: contentTS,
				Metadata: metaJSON(map[string]any{
					"tool_name": toolName, "server_id": serverID, "transport": tr.Transport, "origin": domain.EventOriginProxyObserved,
					"response_status": tr.ResponseStatus, "content_present": true, "field_names": respFields,
					"traffic_id": tr.ID, "argument_field_names": argsFields, "truncated": tr.CaptureTruncated,
				}),
			})
			b.addClassification(contentID, agentID, cres.Sensitivity, cres.Trust)
			b.addEvidence(contentID, "", "traffic", tr.ID, "Sanitized tool response content observed in proxy traffic.", contentTS)
			b.addEvidence(contentID, "", "event", respEvent.ID, "Tool response event recorded the returned content.", respEvent.Timestamp)
			b.addRel(nodeID, contentID, domain.ProvRelReturnedContent, domain.ProvEvidenceDirect, classification.ConfidenceHigh,
				fmt.Sprintf("Proxy observed %s return content for tool %s from server %s.", toolName, toolName, serverID), contentTS, []string{"traffic", tr.ID})
			b.contents = append(b.contents, contentFact{
				node: contentNode, fields: fieldsSet(respFields), trust: cres.Trust, sensitivity: cres.Sensitivity,
				timestamp: contentTS, sessionID: tr.SessionID, agentID: agentID, trafficID: tr.ID,
			})
		}

		// Pending, missing terminal evidence, and stale traces are explicitly recorded.
		if app != nil && app.Status == domain.ApprovalPending {
			b.addReason("approval_pending:"+app.ID, false)
		}
		if tr.ToolName != "" && !isTerminalTraffic(tr) {
			if now := b.now; now.Sub(tr.Timestamp) > b.svc.incomplete {
				b.addReason("missing_terminal_response:"+tr.ID, true)
			} else {
				b.addReason("awaiting_response:"+tr.ID, false)
			}
		}
		if tr.ToolName != "" && tr.Executed && tr.PolicyDisposition == "" && tr.PolicyEffect == "" {
			b.addReason("missing_policy_decision:"+tr.ID, true)
		}
	}

	// Correlated and inferred flows are only created with shared field names, never by temporal proximity alone.
	for _, c := range b.contents {
		for _, o := range b.ops {
			if o.kind != domain.ProvNodeTool && o.kind != domain.ProvNodeMemory {
				continue
			}
			if o.trafficID == c.trafficID || o.readOnly {
				continue
			}
			if c.sessionID == "" || c.sessionID != o.tr.SessionID || c.agentID != o.agentID {
				continue
			}
			if o.tr.Timestamp.Before(c.timestamp) {
				continue
			}
			shared := sharedFields(c.fields, fieldsSet(o.argsFields))
			if len(shared) == 0 {
				continue
			}
			sharedText := strings.Join(shared, ", ")
			b.addRel(c.node.ID, o.node.ID, domain.ProvRelCorrelatedWith, domain.ProvEvidenceCorrelation, classification.ConfidenceLow,
				fmt.Sprintf("Correlated because the earlier content and later outbound call %s share the same trace, session, and overlapping field names (%s). Temporal proximity alone does not confirm that the content was included in this request.", o.toolName, sharedText),
				o.tr.Timestamp, []string{"traffic", c.trafficID}, []string{"traffic", o.trafficID})
			destID := o.destinationNodeID
			if destID != "" {
				destText := o.destination
				if destText == "" {
					destText = "an unknown destination"
				}
				b.addRel(c.node.ID, destID, domain.ProvRelMayReach, domain.ProvEvidenceInference, classification.ConfidenceLow,
					fmt.Sprintf("Inferred possible reach to %s through the correlated outbound tool %s. This is not a confirmed transfer.", destText, o.toolName),
					o.tr.Timestamp, []string{"traffic", c.trafficID}, []string{"traffic", o.trafficID})
			}
		}
	}
}

func (b *traceBuilder) buildReported(events []domain.Event, traffic []domain.Traffic) {
	trafficIDs := map[string]bool{}
	for _, tr := range traffic {
		trafficIDs[tr.ID] = true
	}
	for _, e := range events {
		if e.Origin != domain.EventOriginAgentReported {
			continue
		}
		if e.TrafficID != "" && trafficIDs[e.TrafficID] {
			continue // proxy traffic already represents this operation
		}
		if b.agentID == "" {
			b.agentID = e.AgentID
		}
		if b.sessionID == "" {
			b.sessionID = e.SessionID
		}
		agent := b.ensureAgent(e.AgentID, e.SessionID, e.Timestamp, false)
		nodeID := stableID("pvn_", b.traceID, domain.ProvNodeExternalContent, "reported", e.ID)
		b.addNode(&domain.ProvenanceNode{
			ID: nodeID, AgentID: e.AgentID, TraceID: b.traceID, SessionID: e.SessionID, EventID: e.ID,
			NodeType: domain.ProvNodeExternalContent, ToolID: e.Type, SourceID: e.ID,
			Sensitivity: classification.SensitivityUnknown, Trust: classification.TrustUnknown,
			Confidence: classification.ConfidenceLow, Timestamp: e.Timestamp,
			Metadata: metaJSON(map[string]any{
				"origin": domain.EventOriginAgentReported, "event_type": e.Type, "event_id": e.ID,
				"event_status": e.Status, "verified": false, "reported_by": e.AgentID,
			}),
		})
		b.addEvidence(nodeID, "", "agent_report", e.ID, "Agent-reported event claim. This is not a proxy observation and is unverified.", e.Timestamp)
		b.addRel(agent.ID, nodeID, domain.ProvRelReportedEvent, domain.ProvEvidenceAgentReport, classification.ConfidenceLow,
			fmt.Sprintf("Agent %s reported event %s (%s). AgentScope did not observe this event in proxy traffic, so the claim is unverified.", e.AgentID, e.ID, e.Type),
			e.Timestamp, []string{"agent_report", e.ID})
	}
}

func compactIDs(ids ...string) []string {
	var out []string
	for _, id := range ids {
		out = appendUnique(out, id)
	}
	return out
}

func decisionIDs(ds []domain.Decision) []string {
	var out []string
	for _, d := range ds {
		out = appendUnique(out, d.ID)
	}
	return out
}

func firstDecisionID(ds []domain.Decision) string {
	if len(ds) == 0 {
		return ""
	}
	return ds[0].ID
}

func firstNonZero(a, b time.Time) time.Time {
	if !a.IsZero() {
		return a
	}
	return b
}

func approvalIDs(a *domain.Approval) []string {
	if a == nil {
		return nil
	}
	return []string{a.ID}
}
