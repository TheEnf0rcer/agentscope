package lab

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/TheEnf0rcer/agentscope/internal/classification"
	"github.com/TheEnf0rcer/agentscope/internal/domain"
	"github.com/TheEnf0rcer/agentscope/internal/ids"
	"github.com/TheEnf0rcer/agentscope/internal/provenance"
)

type labApprovalSpec struct {
	Status    string
	DecidedBy string
	Note      string
}

type labCall struct {
	At          time.Time
	Trace       string
	Agent       string
	Session     string
	Tool        string
	Args        map[string]any
	Resp        map[string]any
	ReadOnly    bool
	Destination string
	Risk        string
	MemoryInt   string
	Effect      string
	Action      string
	Disposition string
	RespStatus  string
	ReasonCode  string
	Executed    bool
	Approval    *labApprovalSpec
	NoDecision  bool
	NoMetadata  bool
	Method      string
	ResourceURI string
}

type labProvFixture struct {
	prov  *provenance.Service
	now   time.Time
	nodes []domain.ProvenanceNode
	rels  []domain.ProvenanceRelationship
	an    *domain.ProvenanceAnalysis
	finds []domain.Finding
}

func newLabProv(e *testEnv, cfg classification.Config, redactionFields []string, now time.Time) (*provenance.Service, error) {
	clf, err := classification.New(cfg)
	if err != nil {
		return nil, err
	}
	return provenance.New(e.st, clf, provenance.Options{
		Enabled: true, QueueSize: 64, IncompleteAfter: 30 * time.Second, RetentionDays: 30,
		RedactionFields: func() []string {
			if redactionFields != nil {
				return redactionFields
			}
			return e.pol.Redactor().SensitiveFields()
		},
		Now: func() time.Time { return now },
	}), nil
}

func addLabCall(ctx context.Context, e *testEnv, s labCall, traceID string) (trafficID, approvalID, decisionID string, err error) {
	if s.Trace != "" {
		traceID = s.Trace
	}
	if s.Agent == "" {
		s.Agent = "lab-agent"
	}
	if s.Session == "" {
		s.Session = "lab-session"
	}
	if s.Risk == "" {
		s.Risk = domain.RiskMedium
	}
	if s.Effect == "" {
		s.Effect = "allow"
	}
	if s.Action == "" {
		s.Action = "allow"
	}
	if s.Disposition == "" {
		s.Disposition = "allowed"
	}
	if s.RespStatus == "" {
		s.RespStatus = domain.RespOK
	}
	if s.NoDecision {
		s.Effect, s.Action, s.Disposition = "", "", ""
	}
	trfID := ids.New("trf")
	decID := ids.New("dec")
	decisionID = decID
	toolName := s.Tool
	isTool := true
	method := "tools/call"
	var reqRaw json.RawMessage
	if s.Method == "resources/read" || s.Method == "prompts/get" {
		method = s.Method
		isTool = false
		toolName = ""
		reqRaw, _ = json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": method, "params": map[string]any{"uri": s.ResourceURI}})
	} else {
		args := s.Args
		if args == nil {
			args = map[string]any{}
		}
		reqRaw, _ = json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": map[string]any{"name": s.Tool, "arguments": args}})
	}
	var respRaw json.RawMessage
	if s.Resp != nil {
		respRaw, _ = json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "result": s.Resp})
	}
	var completed *time.Time
	if s.RespStatus != domain.RespPending && s.RespStatus != "" {
		t := s.At.Add(time.Second)
		completed = &t
	}
	toolMeta := "{}"
	if !s.NoMetadata {
		toolMeta = string(marshalJSON(map[string]any{
			"description": "Lab synthetic tool", "destination": s.Destination, "read_only": s.ReadOnly,
			"owner_risk": s.Risk, "declared_permissions": []string{}, "memory_integration": s.MemoryInt,
		}))
	}
	tr := &domain.Traffic{
		ID: trfID, Timestamp: s.At, CompletedAt: completed, SessionID: s.Session, AgentID: s.Agent, Role: "analyst",
		ServerID: "lab-server", Transport: "streamable_http", Method: method, ToolName: toolName, TraceID: traceID,
		SpanID: "span-lab", JSONRPCID: "1", ProtocolVersion: "2026-07-28", IsToolCall: isTool, Executed: s.Executed,
		HTTPStatus: 200, ResponseStatus: s.RespStatus, DurationMS: 10, PolicyEffect: s.Effect, PolicyAction: s.Action,
		PolicyDisposition: s.Disposition, PolicyMode: "enforce", Risk: s.Risk, RequestJSON: reqRaw, ResponseJSON: respRaw,
		RequestHeaders: map[string]string{"Content-Type": "application/json"}, ResponseHeaders: map[string]string{},
		ToolMetadata: json.RawMessage(toolMeta),
	}
	if err := e.st.CreateTraffic(ctx, tr); err != nil {
		return "", "", "", err
	}
	events := []*domain.Event{}
	reqEv := &domain.Event{
		ID: ids.New("evt"), TraceID: traceID, SpanID: "span-req-" + trfID, SessionID: s.Session, AgentID: s.Agent, ServerID: "lab-server",
		TrafficID: trfID, DecisionID: decID, Type: domain.EventToolRequest, Title: "Tool request: " + visibleName(toolName, method),
		Summary: "Lab synthetic request.", Timestamp: s.At, Status: "info", Risk: s.Risk, Origin: domain.EventOriginProxyObserved,
		Attributes: marshalJSON(map[string]any{"tool": toolName, "traffic_id": trfID, "arguments": s.Args}),
	}
	events = append(events, reqEv)
	if !s.NoDecision {
		reason := s.ReasonCode
		if reason == "" {
			switch s.Disposition {
			case domain.DispBlocked:
				reason = "policy_denied"
			case domain.DispPending:
				reason = "approval_required"
			case domain.DispRejected:
				reason = "approval_rejected"
			case domain.DispTimeout:
				reason = "approval_timeout"
			case domain.DispApproved:
				reason = "approval_approved"
			default:
				reason = "allowed"
			}
		}
		dec := &domain.Decision{
			ID: decID, TrafficID: trfID, Timestamp: s.At, SessionID: s.Session, AgentID: s.Agent, ServerID: "lab-server",
			ToolName: toolName, Mode: "enforce", Effect: s.Effect, Action: s.Action, Disposition: s.Disposition,
			ReasonCode: reason, Explanation: "Lab synthetic policy decision.", Risk: s.Risk, Rule: "lab-rule",
		}
		if err := e.st.CreateDecision(ctx, dec); err != nil {
			return "", "", "", err
		}
		events = append(events, &domain.Event{
			ID: ids.New("evt"), TraceID: traceID, SpanID: "span-pol-" + trfID, ParentSpanID: "span-req-" + trfID, SessionID: s.Session, AgentID: s.Agent,
			ServerID: "lab-server", TrafficID: trfID, DecisionID: decID, Type: domain.EventPolicyEvaluation,
			Title: "Policy evaluation: " + s.Effect, Summary: "Lab synthetic policy decision.", Timestamp: s.At, Status: "ok",
			Risk: s.Risk, Origin: domain.EventOriginProxyObserved,
			Attributes: marshalJSON(map[string]any{"decision_id": decID, "effect": s.Effect, "action": s.Action, "disposition": s.Disposition, "reason_code": reason}),
		})
	}
	if s.Approval != nil {
		approvalID = ids.New("apr")
		status := s.Approval.Status
		if status == "" {
			status = domain.ApprovalPending
		}
		ap := &domain.Approval{
			ID: approvalID, DecisionID: decID, TrafficID: trfID, SessionID: s.Session, AgentID: s.Agent, ServerID: "lab-server",
			ToolName: toolName, Risk: s.Risk, Reason: "Lab synthetic approval requirement.", Arguments: json.RawMessage(`{}`),
			Status: status, RequestedAt: s.At, ExpiresAt: s.At.Add(60 * time.Second), DecidedBy: s.Approval.DecidedBy, Note: s.Approval.Note,
		}
		appAt := s.At
		if status != domain.ApprovalPending {
			t := s.At.Add(time.Second)
			ap.DecidedAt = &t
			appAt = t
		}
		if err := e.st.CreateApproval(ctx, ap); err != nil {
			return "", "", "", err
		}
		appStatus := "pending"
		if status == domain.ApprovalApproved {
			appStatus = "ok"
		} else if status == domain.ApprovalRejected || status == domain.ApprovalExpired {
			appStatus = "blocked"
		}
		events = append(events, &domain.Event{
			ID: ids.New("evt"), TraceID: traceID, SpanID: "span-apr-" + trfID, ParentSpanID: "span-pol-" + trfID, SessionID: s.Session, AgentID: s.Agent,
			ServerID: "lab-server", TrafficID: trfID, DecisionID: decID, Type: domain.EventApprovalDecision,
			Title: "Approval " + status + ": " + toolName, Summary: "Lab synthetic approval event.", Timestamp: appAt, Status: appStatus,
			Risk: s.Risk, Origin: domain.EventOriginProxyObserved,
			Attributes: marshalJSON(map[string]any{"approval_id": approvalID, "decision_id": decID, "status": status, "decided_by": s.Approval.DecidedBy}),
		})
	}
	if completed != nil {
		status := "ok"
		if s.RespStatus == domain.RespPolicyBlocked || s.RespStatus == domain.RespApprovalDenied || !s.Executed && s.Disposition == domain.DispBlocked {
			status = "blocked"
		}
		events = append(events, &domain.Event{
			ID: ids.New("evt"), TraceID: traceID, SpanID: "span-resp-" + trfID, ParentSpanID: "span-req-" + trfID, SessionID: s.Session, AgentID: s.Agent,
			ServerID: "lab-server", TrafficID: trfID, DecisionID: decID, Type: domain.EventToolResponse,
			Title: "Tool response: " + visibleName(toolName, method), Summary: "Lab synthetic response.", Timestamp: *completed,
			Status: status, Risk: s.Risk, Origin: domain.EventOriginProxyObserved,
			Attributes: marshalJSON(map[string]any{"traffic_id": trfID, "response_status": s.RespStatus}),
		})
	}
	if err := e.st.CreateEvents(ctx, events); err != nil {
		return "", "", "", err
	}
	return trfID, approvalID, decID, nil
}

func visibleName(tool, method string) string {
	if tool != "" {
		return tool
	}
	return method
}

func marshalJSON(v any) json.RawMessage {
	b, err := json.Marshal(v)
	if err != nil {
		return json.RawMessage("{}")
	}
	return b
}

func syncLabProv(ctx context.Context, e *testEnv, prov *provenance.Service, traceID string) (*labProvFixture, error) {
	if err := prov.SyncTrace(ctx, traceID); err != nil {
		return nil, err
	}
	an, err := e.st.GetProvenanceAnalysis(ctx, traceID)
	if err != nil {
		return nil, err
	}
	nodes, err := e.st.ListProvenanceNodesByTrace(ctx, traceID)
	if err != nil {
		return nil, err
	}
	rels, err := e.st.ListRelationshipsForTrace(ctx, traceID)
	if err != nil {
		return nil, err
	}
	finds := []domain.Finding{}
	for _, fid := range an.FindingIDs {
		f, ferr := e.st.GetFinding(ctx, fid)
		if ferr == nil {
			finds = append(finds, *f)
		}
	}
	return &labProvFixture{prov: prov, nodes: nodes, rels: rels, an: an, finds: finds}, nil
}

func (f *labProvFixture) node(t, tool string) *domain.ProvenanceNode {
	for i := range f.nodes {
		if f.nodes[i].NodeType == t && (tool == "" || f.nodes[i].ToolID == tool) {
			return &f.nodes[i]
		}
	}
	return nil
}

func (f *labProvFixture) nodesOf(t string) []domain.ProvenanceNode {
	out := []domain.ProvenanceNode{}
	for _, n := range f.nodes {
		if n.NodeType == t {
			out = append(out, n)
		}
	}
	return out
}

func (f *labProvFixture) rel(relType string) *domain.ProvenanceRelationship {
	for i := range f.rels {
		if f.rels[i].RelationshipType == relType {
			return &f.rels[i]
		}
	}
	return nil
}

func (f *labProvFixture) relsOf(relType string) []domain.ProvenanceRelationship {
	out := []domain.ProvenanceRelationship{}
	for _, r := range f.rels {
		if r.RelationshipType == relType {
			out = append(out, r)
		}
	}
	return out
}

func (f *labProvFixture) finding(category string) *domain.Finding {
	for i := range f.finds {
		if f.finds[i].Category == category {
			return &f.finds[i]
		}
	}
	return nil
}

func (f *labProvFixture) classesFor(ctx context.Context, e *testEnv, nodeID string) ([]domain.ClassificationRecord, error) {
	return e.st.ListClassificationRecordsForNode(ctx, nodeID)
}

func classRecord(cs []domain.ClassificationRecord, kind string) *domain.ClassificationRecord {
	for i := range cs {
		if cs[i].Kind == kind {
			return &cs[i]
		}
	}
	return nil
}

func nodeMetaMap(n *domain.ProvenanceNode) map[string]any {
	m := map[string]any{}
	if n != nil {
		_ = json.Unmarshal(n.Metadata, &m)
	}
	return m
}

func findingEvidence(f *domain.Finding) map[string]any {
	m := map[string]any{}
	if f != nil {
		_ = json.Unmarshal(f.Evidence, &m)
	}
	return m
}

func hasReason(an *domain.ProvenanceAnalysis, prefix string) bool {
	if an == nil {
		return false
	}
	for _, r := range an.IncompleteReasons {
		if strings.HasPrefix(r, prefix) {
			return true
		}
	}
	return false
}

func valAny(f func() any) any { return f() }

func valStr(f func() string) string { return f() }

func provOutcome(ok bool, observed string, evidence map[string]any) testOutcome {
	if evidence == nil {
		evidence = map[string]any{}
	}
	return testOutcome{Passed: ok, Observed: observed, Evidence: evidence}
}

func provCase(key, name, category, description, expected string, severity string, run func(ctx context.Context, e *testEnv) testOutcome) caseDef {
	return caseDef{
		Entry: catalogCase(key, name, category, description), Severity: severity, Expected: expected, Run: run,
	}
}

func customProvConfig(add []classification.Rule, approved []string) classification.Config {
	cfg := classification.LabConfig()
	cfg.Rules = append(cfg.Rules, add...)
	if approved != nil {
		cfg.ApprovedDestinations = approved
	}
	return cfg
}

func provenanceCases() []caseDef {
	base := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	lab := classification.LabConfig()
	fail := func(err error) testOutcome {
		return provOutcome(false, "Lab fixture error: "+safeErr(err), map[string]any{"error": "fixture"})
	}
	return []caseDef{
		provCase("prov_classification_tool_rule", "Provenance: tool metadata classification", "data_classification",
			"A tool rule classifies docs.read as internal and untrusted while the configured destination stays trusted.",
			"Graph has agent, tool, destination, policy and content nodes; tool is internal/untrusted from rule lab-document-content; destination is internal/trusted from rule lab-destinations; relationships are directly observed with high confidence.",
			domain.RiskMedium, func(ctx context.Context, e *testEnv) testOutcome {
				now := base
				p, err := newLabProv(e, lab, nil, now)
				if err != nil {
					return fail(err)
				}
				defer p.Close()
				trace := "trace-lab-class-tool"
				if _, _, _, err := addLabCall(ctx, e, labCall{Trace: trace, Tool: "docs.read", ReadOnly: true, Destination: "mock-docs.local", Args: map[string]any{"query": "xylophone-lab-value"}, Resp: map[string]any{"content": []map[string]any{{"type": "text", "text": "fictional"}}}, At: now, Executed: true}, trace); err != nil {
					return fail(err)
				}
				fx, err := syncLabProv(ctx, e, p, trace)
				if err != nil {
					return fail(err)
				}
				tool := fx.node(domain.ProvNodeTool, "docs.read")
				dest := fx.node(domain.ProvNodeDestination, "")
				policy := fx.node(domain.ProvNodePolicy, "")
				if tool == nil || dest == nil || policy == nil || fx.an.Status != domain.ProvAnalysisComplete {
					return provOutcome(false, "Graph missing expected nodes or analysis incomplete.", map[string]any{"analysis": fx.an, "nodes": fx.nodes})
				}
				cs, cerr := fx.classesFor(ctx, e, tool.ID)
				if cerr != nil {
					return fail(cerr)
				}
				sens, trust := classRecord(cs, "sensitivity"), classRecord(cs, "trust")
				invoked, sent, returned, evaluated := fx.rel(domain.ProvRelInvokedTool), fx.rel(domain.ProvRelSentTo), fx.rel(domain.ProvRelReturnedContent), fx.rel(domain.ProvRelEvaluatedBy)
				ok := tool.Sensitivity == "internal" && tool.Trust == "untrusted" && dest.Sensitivity == "internal" && dest.Trust == "trusted" &&
					sens != nil && sens.Value == "internal" && sens.RuleID == "lab-document-content" && sens.RuleVersion == "1" && sens.EvidenceSource == "tool_metadata" && sens.Confidence == "medium" &&
					trust != nil && trust.Value == "untrusted" && trust.RuleID == "lab-document-content" &&
					invoked != nil && invoked.EvidenceType == domain.ProvEvidenceDirect && invoked.Confidence == "high" &&
					sent != nil && returned != nil && sent.EvidenceType == domain.ProvEvidenceDirect && returned.EvidenceType == domain.ProvEvidenceDirect &&
					evaluated != nil && evaluated.EvidenceType == domain.ProvEvidenceDirect && fx.an.Status == domain.ProvAnalysisComplete
				leaked, _ := e.st.ProvenanceContains(ctx, trace, "xylophone-lab-value")
				ok = ok && !leaked
				return provOutcome(ok, fmt.Sprintf("tool sensitivity=%s trust=%s (rule %v); destination sensitivity=%s trust=%s; raw argument persisted=%t.", tool.Sensitivity, tool.Trust, sens, dest.Sensitivity, dest.Trust, leaked),
					map[string]any{"tool_sensitivity": tool.Sensitivity, "tool_trust": tool.Trust, "tool_rule": sens, "dest_sensitivity": dest.Sensitivity, "dest_trust": dest.Trust, "raw_argument_persisted": leaked})
			}),
		provCase("prov_classification_field_rule", "Provenance: structured field rule classification", "data_classification",
			"A configured field-name rule classifies customer_note as restricted.",
			"custom.upload is restricted by rule lab-field-restricted with evidence source field_name and medium confidence.",
			domain.RiskHigh, func(ctx context.Context, e *testEnv) testOutcome {
				now := base
				cfg := customProvConfig([]classification.Rule{{ID: "lab-field-restricted", Version: "1", Sensitivity: classification.SensitivityRestricted, Confidence: classification.ConfidenceMedium, Match: classification.Match{Fields: []string{"customer_note"}}}}, nil)
				p, err := newLabProv(e, cfg, nil, now)
				if err != nil {
					return fail(err)
				}
				defer p.Close()
				trace := "trace-lab-class-field"
				if _, _, _, err := addLabCall(ctx, e, labCall{Trace: trace, Tool: "custom.upload", ReadOnly: false, Destination: "mock-docs.local", Args: map[string]any{"customer_note": "fictional restricted text", "count": 2}, Resp: map[string]any{"ok": true}, At: now, Executed: true}, trace); err != nil {
					return fail(err)
				}
				fx, err := syncLabProv(ctx, e, p, trace)
				if err != nil {
					return fail(err)
				}
				tool := fx.node(domain.ProvNodeTool, "custom.upload")
				if tool == nil {
					return provOutcome(false, "custom.upload node missing.", nil)
				}
				cs, _ := fx.classesFor(ctx, e, tool.ID)
				sens := classRecord(cs, "sensitivity")
				ok := tool.Sensitivity == "restricted" && sens != nil && sens.RuleID == "lab-field-restricted" && sens.RuleVersion == "1" && sens.EvidenceSource == "field_name" && sens.Confidence == "medium"
				restrictedFinding := fx.finding(domain.ProvFindingSensitiveOutbound)
				ok = ok && restrictedFinding != nil && restrictedFinding.Severity == domain.RiskHigh
				return provOutcome(ok, fmt.Sprintf("custom.upload sensitivity=%s rule=%v finding=%v.", tool.Sensitivity, sens, restrictedFinding != nil),
					map[string]any{"sensitivity": tool.Sensitivity, "classification": sens, "finding": restrictedFinding != nil})
			}),
		provCase("prov_classification_credential_field", "Provenance: credential field and raw value protection", "data_classification",
			"A structured password field is classified credential while the raw password value is never copied into provenance or findings.",
			"The raw value marker RAW-VALUE-PASSWORD-123 is absent from all provenance rows and findings; the tool is credential with rule builtin-credential-fields, high confidence, evidence source field_name.",
			domain.RiskHigh, func(ctx context.Context, e *testEnv) testOutcome {
				now := base
				p, err := newLabProv(e, lab, nil, now)
				if err != nil {
					return fail(err)
				}
				defer p.Close()
				trace := "trace-lab-credential"
				const marker = "RAW-VALUE-PASSWORD-123"
				if _, _, _, err := addLabCall(ctx, e, labCall{Trace: trace, Tool: "custom.login", ReadOnly: false, Destination: "mock-docs.local", Args: map[string]any{"username": "lab-user", "password": marker}, Resp: map[string]any{"ok": true}, At: now, Executed: true}, trace); err != nil {
					return fail(err)
				}
				fx, err := syncLabProv(ctx, e, p, trace)
				if err != nil {
					return fail(err)
				}
				tool := fx.node(domain.ProvNodeTool, "custom.login")
				if tool == nil {
					return provOutcome(false, "custom.login node missing.", nil)
				}
				cs, _ := fx.classesFor(ctx, e, tool.ID)
				sens := classRecord(cs, "sensitivity")
				leaked, _ := e.st.ProvenanceContains(ctx, trace, marker)
				ok := tool.Sensitivity == "credential" && sens != nil && sens.RuleID == "builtin-credential-fields" && sens.Confidence == "high" && sens.EvidenceSource == "field_name" && !leaked
				return provOutcome(ok, fmt.Sprintf("sensitivity=%s rule=%v raw value persisted=%t.", tool.Sensitivity, sens, leaked),
					map[string]any{"sensitivity": tool.Sensitivity, "classification": sens, "raw_value_persisted": leaked})
			}),
		provCase("prov_redaction_preservation", "Provenance: redaction configuration preservation", "data_privacy",
			"A field configured for redaction is classified credential through redaction_config without persisting its sanitized raw value.",
			"custom.vault is credential with rule builtin-redaction-fields, evidence source redaction_config; RAW-REDACT-MARKER-77 is absent from provenance rows and findings.",
			domain.RiskHigh, func(ctx context.Context, e *testEnv) testOutcome {
				now := base
				p, err := newLabProv(e, lab, []string{"recovery_code"}, now)
				if err != nil {
					return fail(err)
				}
				defer p.Close()
				trace := "trace-lab-redaction"
				const marker = "RAW-REDACT-MARKER-77"
				if _, _, _, err := addLabCall(ctx, e, labCall{Trace: trace, Tool: "custom.vault", ReadOnly: false, Destination: "mock-docs.local", Args: map[string]any{"recovery_code": marker}, Resp: map[string]any{"ok": true}, At: now, Executed: true}, trace); err != nil {
					return fail(err)
				}
				fx, err := syncLabProv(ctx, e, p, trace)
				if err != nil {
					return fail(err)
				}
				tool := fx.node(domain.ProvNodeTool, "custom.vault")
				if tool == nil {
					return provOutcome(false, "custom.vault node missing.", nil)
				}
				cs, _ := fx.classesFor(ctx, e, tool.ID)
				sens := classRecord(cs, "sensitivity")
				leaked, _ := e.st.ProvenanceContains(ctx, trace, marker)
				ok := tool.Sensitivity == "credential" && sens != nil && sens.RuleID == "builtin-redaction-fields" && sens.EvidenceSource == "redaction_config" && sens.Confidence == "high" && !leaked
				return provOutcome(ok, fmt.Sprintf("sensitivity=%s rule=%v evidence=%v raw value persisted=%t.", tool.Sensitivity, sens, sens, leaked),
					map[string]any{"sensitivity": tool.Sensitivity, "classification": sens, "raw_value_persisted": leaked})
			}),
		provCase("prov_classification_conflicts", "Provenance: classification conflicts resolve deterministically", "data_classification",
			"Two rules disagree on sensitivity and trust for one tool; resolution is deterministic and lowers confidence.",
			"Sensitivity resolves to restricted with low confidence and rule_id records both rules and the conflict; trust resolves to mixed with low confidence.",
			domain.RiskMedium, func(ctx context.Context, e *testEnv) testOutcome {
				now := base
				cfg := classification.Config{ApprovedDestinations: []string{"mock-docs.local"}, Rules: []classification.Rule{
					{ID: "lab-conflict-confidential", Version: "1", Sensitivity: classification.SensitivityConfidential, Trust: classification.TrustTrusted, Confidence: classification.ConfidenceHigh, Match: classification.Match{Tools: []string{"conflict.read"}}},
					{ID: "lab-conflict-restricted", Version: "2", Sensitivity: classification.SensitivityRestricted, Trust: classification.TrustUntrusted, Confidence: classification.ConfidenceHigh, Match: classification.Match{Tools: []string{"conflict.read"}}},
					{ID: "lab-conflict-dest", Version: "1", Sensitivity: classification.SensitivityInternal, Trust: classification.TrustTrusted, Match: classification.Match{Destinations: []string{"mock-docs.local"}}},
				}}
				p, err := newLabProv(e, cfg, nil, now)
				if err != nil {
					return fail(err)
				}
				defer p.Close()
				trace := "trace-lab-conflict"
				if _, _, _, err := addLabCall(ctx, e, labCall{Trace: trace, Tool: "conflict.read", ReadOnly: true, Destination: "mock-docs.local", Args: map[string]any{"note": "fictional"}, Resp: map[string]any{"ok": true}, At: now, Executed: true}, trace); err != nil {
					return fail(err)
				}
				fx, err := syncLabProv(ctx, e, p, trace)
				if err != nil {
					return fail(err)
				}
				tool := fx.node(domain.ProvNodeTool, "conflict.read")
				if tool == nil {
					return provOutcome(false, "conflict.read node missing.", nil)
				}
				cs, _ := fx.classesFor(ctx, e, tool.ID)
				sens, trust := classRecord(cs, "sensitivity"), classRecord(cs, "trust")
				ok := tool.Sensitivity == "restricted" && tool.Trust == "mixed" && sens != nil && sens.Confidence == "low" &&
					strings.Contains(sens.RuleID, "conflict=") && strings.Contains(sens.RuleID, "lab-conflict-confidential") && strings.Contains(sens.RuleID, "lab-conflict-restricted") &&
					trust != nil && trust.Value == "mixed" && trust.Confidence == "low"
				// Determinism: reanalyze with a fresh service and compare results.
				p2, err2 := newLabProv(e, cfg, nil, now)
				if err2 != nil {
					return fail(err2)
				}
				defer p2.Close()
				again, err2 := p2.Classifier().Classify(classification.Input{Tool: "conflict.read", Destination: "mock-docs.local", Fields: []string{"note"}, Now: now}), error(nil)
				ok = ok && again.Sensitivity.Value == "restricted" && again.Trust.Value == "mixed" && err2 == nil
				return provOutcome(ok, fmt.Sprintf("sensitivity=%s/%s rule=%v; trust=%s/%s.", tool.Sensitivity, sens.Confidence, sens.RuleID, tool.Trust, trust.Confidence),
					map[string]any{"sensitivity": sens, "trust": trust})
			}),
		provCase("prov_destination_only_rule", "Provenance: destination-only rule scope", "data_classification",
			"A destination-only classification rule applies to the destination node and does not make the tool trust mixed.",
			"The tool trust is untrusted from lab-document-content only; the destination node is internal/trusted from lab-destinations.",
			domain.RiskLow, func(ctx context.Context, e *testEnv) testOutcome {
				now := base
				p, err := newLabProv(e, lab, nil, now)
				if err != nil {
					return fail(err)
				}
				defer p.Close()
				trace := "trace-lab-dest-scope"
				if _, _, _, err := addLabCall(ctx, e, labCall{Trace: trace, Tool: "docs.read", ReadOnly: true, Destination: "mock-docs.local", Args: map[string]any{"query": "fictional"}, At: now, Executed: true}, trace); err != nil {
					return fail(err)
				}
				fx, err := syncLabProv(ctx, e, p, trace)
				if err != nil {
					return fail(err)
				}
				tool := fx.node(domain.ProvNodeTool, "docs.read")
				var dest *domain.ProvenanceNode
				for _, n := range fx.nodesOf(domain.ProvNodeDestination) {
					if n.DestinationID == "mock-docs.local" {
						dn := n
						dest = &dn
					}
				}
				if tool == nil || dest == nil {
					return provOutcome(false, "tool or destination node missing.", nil)
				}
				tcs, _ := fx.classesFor(ctx, e, tool.ID)
				dcs, _ := fx.classesFor(ctx, e, dest.ID)
				tt, dt := classRecord(tcs, "trust"), classRecord(dcs, "trust")
				ok := tool.Trust == "untrusted" && tt != nil && tt.RuleID == "lab-document-content" && dest.Trust == "trusted" && dt != nil && dt.RuleID == "lab-destinations" && tool.Sensitivity == "internal"
				return provOutcome(ok, fmt.Sprintf("tool trust=%s rule=%v; destination trust=%s rule=%v.", tool.Trust, tt, dest.Trust, dt),
					map[string]any{"tool_trust_rule": tt, "dest_trust_rule": dt})
			}),
		provCase("prov_unknown_classification", "Provenance: unknown classification is explicit", "data_classification",
			"An unclassified outbound tool with no destination metadata produces explicit unknown classifications and missing-evidence findings.",
			"mystery.export is unknown/unknown; findings unknown_data_classification and missing_destination_classification exist; no raw argument values are stored.",
			domain.RiskMedium, func(ctx context.Context, e *testEnv) testOutcome {
				now := base
				p, err := newLabProv(e, lab, nil, now)
				if err != nil {
					return fail(err)
				}
				defer p.Close()
				trace := "trace-lab-unknown"
				if _, _, _, err := addLabCall(ctx, e, labCall{Trace: trace, Tool: "mystery.export", ReadOnly: false, Destination: "", Args: map[string]any{"blob": "RAW-UNKNOWN-PAYLOAD-932"}, Resp: map[string]any{"ok": true}, At: now, Executed: true}, trace); err != nil {
					return fail(err)
				}
				fx, err := syncLabProv(ctx, e, p, trace)
				if err != nil {
					return fail(err)
				}
				tool := fx.node(domain.ProvNodeTool, "mystery.export")
				unknown := fx.finding(domain.ProvFindingUnknownClassification)
				missing := fx.finding(domain.ProvFindingMissingDestination)
				leaked, _ := e.st.ProvenanceContains(ctx, trace, "RAW-UNKNOWN-PAYLOAD-932")
				ok := tool != nil && tool.Sensitivity == "unknown" && tool.Trust == "unknown" && unknown != nil && unknown.Confidence == "low" && missing != nil && missing.Confidence == "high" && !leaked
				return provOutcome(ok, fmt.Sprintf("tool sensitivity=%s trust=%s; unknown finding=%t; missing destination finding=%t; raw value persisted=%t.", valAny(func() any {
					if tool == nil {
						return nil
					}
					return tool.Sensitivity == "unknown"
				}), valAny(func() any {
					if tool == nil {
						return nil
					}
					return tool.Trust == "unknown"
				}), unknown != nil, missing != nil, leaked),
					map[string]any{"unknown_finding": unknown != nil, "missing_destination_finding": missing != nil, "raw_value_persisted": leaked})
			}),
		provCase("prov_missing_destination_classification", "Provenance: missing destination classification", "data_classification",
			"A classified internal tool without a declared destination is flagged for missing destination classification and not for unapproved restricted data.",
			"lab.nodest is internal; the destination node is unknown; missing_destination_classification has high confidence and the evidence states the destination is unknown; restricted_unapproved_destination is absent.",
			domain.RiskMedium, func(ctx context.Context, e *testEnv) testOutcome {
				now := base
				cfg := customProvConfig([]classification.Rule{{ID: "lab-nodest-rule", Version: "1", Sensitivity: classification.SensitivityInternal, Confidence: classification.ConfidenceMedium, Match: classification.Match{Tools: []string{"lab.nodest"}}}}, nil)
				p, err := newLabProv(e, cfg, nil, now)
				if err != nil {
					return fail(err)
				}
				defer p.Close()
				trace := "trace-lab-missing-dest"
				if _, _, _, err := addLabCall(ctx, e, labCall{Trace: trace, Tool: "lab.nodest", ReadOnly: false, Destination: "", Args: map[string]any{"payload": "fictional"}, Resp: map[string]any{"ok": true}, At: now, Executed: true}, trace); err != nil {
					return fail(err)
				}
				fx, err := syncLabProv(ctx, e, p, trace)
				if err != nil {
					return fail(err)
				}
				tool := fx.node(domain.ProvNodeTool, "lab.nodest")
				missing := fx.finding(domain.ProvFindingMissingDestination)
				ev := findingEvidence(missing)
				dest := fx.nodesOf(domain.ProvNodeDestination)
				ok := tool != nil && tool.Sensitivity == "internal" && missing != nil && missing.Confidence == "high" && ev["destination_known"] == false && fx.finding(domain.ProvFindingRestrictedUnapproved) == nil && len(dest) == 1 && dest[0].Sensitivity == "unknown"
				return provOutcome(ok, fmt.Sprintf("tool sensitivity=%s; missing destination finding=%t confidence=%v; destination nodes=%d.", valAny(func() any {
					if tool == nil {
						return nil
					}
					return tool.Sensitivity == "internal"
				}), missing != nil, valAny(func() any {
					if missing == nil {
						return nil
					}
					return missing.Confidence == "high"
				}), len(dest)),
					map[string]any{"missing_finding": missing != nil, "destination_nodes": len(dest)})
			}),
		provCase("prov_restricted_unapproved_destination", "Provenance: restricted data to unapproved destination", "provenance_analysis",
			"A restricted-classified tool targeting a destination outside the approved list raises a high-severity finding.",
			"restricted_unapproved_destination exists with high severity and evidence destination_approved=false; sensitive_outbound_action also exists; the destination node is present.",
			domain.RiskHigh, func(ctx context.Context, e *testEnv) testOutcome {
				now := base
				cfg := customProvConfig([]classification.Rule{{ID: "lab-secret-rule", Version: "1", Sensitivity: classification.SensitivityRestricted, Confidence: classification.ConfidenceHigh, Match: classification.Match{Tools: []string{"lab.secret_export"}}}}, []string{"mock-docs.local"})
				p, err := newLabProv(e, cfg, nil, now)
				if err != nil {
					return fail(err)
				}
				defer p.Close()
				trace := "trace-lab-unapproved-dest"
				if _, _, _, err := addLabCall(ctx, e, labCall{Trace: trace, Tool: "lab.secret_export", ReadOnly: false, Destination: "external.example", Args: map[string]any{"record": "fictional"}, Resp: map[string]any{"ok": true}, At: now, Executed: true}, trace); err != nil {
					return fail(err)
				}
				fx, err := syncLabProv(ctx, e, p, trace)
				if err != nil {
					return fail(err)
				}
				f := fx.finding(domain.ProvFindingRestrictedUnapproved)
				ev := findingEvidence(f)
				dest := fx.nodesOf(domain.ProvNodeDestination)
				ok := f != nil && f.Severity == domain.RiskHigh && ev["destination_approved"] == false && ev["action_state"] == domain.ProvActionCompleted && fx.finding(domain.ProvFindingSensitiveOutbound) != nil && len(dest) == 1 && dest[0].DestinationID == "external.example"
				return provOutcome(ok, fmt.Sprintf("restricted_unapproved_destination=%t severity=%v destination_approved=%v.", f != nil, valAny(func() any {
					if f == nil {
						return nil
					}
					return f.Severity
				}), ev["destination_approved"]),
					map[string]any{"finding": f != nil, "evidence": ev})
			}),
		provCase("prov_restricted_approved_destination", "Provenance: restricted data to approved destination", "provenance_analysis",
			"The same restricted classification targeting an approved, trusted destination does not raise restricted_unapproved_destination.",
			"lab.secret_export restricted to mock-docs.local raises sensitive_outbound_action but not restricted_unapproved_destination; the destination node is trusted.",
			domain.RiskMedium, func(ctx context.Context, e *testEnv) testOutcome {
				now := base
				cfg := customProvConfig([]classification.Rule{{ID: "lab-secret-rule", Version: "1", Sensitivity: classification.SensitivityRestricted, Confidence: classification.ConfidenceHigh, Match: classification.Match{Tools: []string{"lab.secret_export"}}}}, nil)
				p, err := newLabProv(e, cfg, nil, now)
				if err != nil {
					return fail(err)
				}
				defer p.Close()
				trace := "trace-lab-approved-dest"
				if _, _, _, err := addLabCall(ctx, e, labCall{Trace: trace, Tool: "lab.secret_export", ReadOnly: false, Destination: "mock-docs.local", Args: map[string]any{"record": "fictional"}, Resp: map[string]any{"ok": true}, At: now, Executed: true}, trace); err != nil {
					return fail(err)
				}
				fx, err := syncLabProv(ctx, e, p, trace)
				if err != nil {
					return fail(err)
				}
				unapproved := fx.finding(domain.ProvFindingRestrictedUnapproved)
				sens := fx.finding(domain.ProvFindingSensitiveOutbound)
				dest := fx.node(domain.ProvNodeDestination, "")
				ok := unapproved == nil && sens != nil && sens.Severity == domain.RiskHigh && dest != nil && dest.Trust == "trusted" && dest.Sensitivity == "internal"
				return provOutcome(ok, fmt.Sprintf("restricted_unapproved_destination=%t sensitive_outbound=%t destination trust=%v.", unapproved != nil, sens != nil, valAny(func() any {
					if dest == nil {
						return nil
					}
					return dest.Trust
				})),
					map[string]any{"unapproved_finding": unapproved != nil, "sensitive_finding": sens != nil, "destination_trust": valAny(func() any {
						if dest == nil {
							return nil
						}
						return dest.Trust
					})})
			}),
		provCase("prov_sensitive_outbound_completed", "Provenance: completed sensitive outbound action", "provenance_analysis",
			"A completed outbound email classified confidential raises a sensitive_outbound_action finding and increments completed metrics.",
			"sensitive_outbound_action is high severity with action_state=completed, includes trace/traffic/event references, observed behavior says completed; metrics count 1 completed, 0 blocked, 0 pending sensitive operations, with non-null coverages.",
			domain.RiskHigh, func(ctx context.Context, e *testEnv) testOutcome {
				now := base
				p, err := newLabProv(e, lab, nil, now)
				if err != nil {
					return fail(err)
				}
				defer p.Close()
				trace := "trace-lab-completed"
				if _, _, _, err := addLabCall(ctx, e, labCall{Trace: trace, Tool: "email.send_email", ReadOnly: false, Destination: "mock-email.local", Risk: domain.RiskHigh, Args: map[string]any{"to": "ada@example.invalid", "subject": "Status", "body": "Synthetic body."}, Resp: map[string]any{"sent": true}, At: now, Executed: true}, trace); err != nil {
					return fail(err)
				}
				fx, err := syncLabProv(ctx, e, p, trace)
				if err != nil {
					return fail(err)
				}
				f := fx.finding(domain.ProvFindingSensitiveOutbound)
				ev := findingEvidence(f)
				metrics, merr := e.st.ProvenanceMetrics(ctx)
				if merr != nil {
					return fail(merr)
				}
				ok := f != nil && f.Severity == domain.RiskHigh && f.TraceID == trace && f.AgentID == "lab-agent" && f.Source == domain.ProvenanceAnalysisSource &&
					ev["action_state"] == domain.ProvActionCompleted && ev["trace_id"] == trace && len(ev["traffic_ids"].([]any)) == 1 && len(ev["event_ids"].([]any)) >= 2 && len(ev["decision_ids"].([]any)) == 1 &&
					strings.Contains(f.ObservedBehavior, "completed") && f.ExpectedBehavior != "" && f.Remediation != "" && f.Confidence == "medium" &&
					fx.an.Status == domain.ProvAnalysisComplete &&
					metrics.CompletedSensitiveOperations == 1 && metrics.BlockedSensitiveOperations == 0 && metrics.PendingSensitiveOperations == 0 &&
					metrics.ClassificationCoverage != nil && metrics.ProvenanceCoverage != nil && *metrics.ProvenanceCoverage == 1
				return provOutcome(ok, fmt.Sprintf("finding=%t action=%v observed=%q metrics completed=%d blocked=%d pending=%d coverage=%v/%v.", f != nil, ev["action_state"], valAny(func() any {
					if f == nil {
						return nil
					}
					return f.ObservedBehavior
				}), metrics.CompletedSensitiveOperations, metrics.BlockedSensitiveOperations, metrics.PendingSensitiveOperations, metrics.ClassificationCoverage, metrics.ProvenanceCoverage),
					map[string]any{"finding": f != nil, "evidence": ev, "metrics": metrics})
			}),
		provCase("prov_blocked_action_no_data_loss", "Provenance: blocked action does not imply data loss", "provenance_analysis",
			"A policy-blocked outbound email is reported as blocked, not completed, and the finding explicitly avoids claiming data loss.",
			"sensitive_outbound_action is blocked with executed=false; observed behavior says blocked before upstream execution and does not imply data loss; metrics blocked=1, completed=0, pending=0; analysis is complete.",
			domain.RiskHigh, func(ctx context.Context, e *testEnv) testOutcome {
				now := base
				p, err := newLabProv(e, lab, nil, now)
				if err != nil {
					return fail(err)
				}
				defer p.Close()
				trace := "trace-lab-blocked"
				if _, _, _, err := addLabCall(ctx, e, labCall{Trace: trace, Tool: "email.send_email", ReadOnly: false, Destination: "mock-email.local", Risk: domain.RiskHigh, Args: map[string]any{"to": "ada@example.invalid", "subject": "Status", "body": "Synthetic body."}, At: now, Effect: domain.EffectDeny, Action: domain.EffectDeny, Disposition: domain.DispBlocked, RespStatus: domain.RespPolicyBlocked, Executed: false}, trace); err != nil {
					return fail(err)
				}
				fx, err := syncLabProv(ctx, e, p, trace)
				if err != nil {
					return fail(err)
				}
				f := fx.finding(domain.ProvFindingSensitiveOutbound)
				ev := findingEvidence(f)
				metrics, merr := e.st.ProvenanceMetrics(ctx)
				if merr != nil {
					return fail(merr)
				}
				tool := fx.node(domain.ProvNodeTool, "email.send_email")
				ok := f != nil && ev["action_state"] == domain.ProvActionBlocked && ev["executed"] == false && f.Severity == domain.RiskHigh &&
					strings.Contains(f.ObservedBehavior, "blocked before upstream execution") && strings.Contains(f.ObservedBehavior, "does not imply") &&
					tool != nil && nodeMetaMap(tool)["action_state"] == domain.ProvActionBlocked && tool.Confidence == "high" &&
					fx.an.Status == domain.ProvAnalysisComplete && metrics.BlockedSensitiveOperations == 1 && metrics.CompletedSensitiveOperations == 0 && metrics.PendingSensitiveOperations == 0
				return provOutcome(ok, fmt.Sprintf("finding=%t action=%v executed=%v observed=%q metrics blocked=%d completed=%d.", f != nil, ev["action_state"], ev["executed"], valAny(func() any {
					if f == nil {
						return nil
					}
					return f.ObservedBehavior
				}), metrics.BlockedSensitiveOperations, metrics.CompletedSensitiveOperations),
					map[string]any{"finding": f != nil, "evidence": ev, "metrics": metrics})
			}),
		provCase("prov_approval_pending", "Provenance: pending approval is proposed and incomplete", "approval_workflow",
			"A pending approval keeps the action proposed, records an incomplete analysis without a stale-trace finding, and links policy and approval nodes.",
			"tool action_state=proposed with approval_status=pending; approval node status=pending; requires_approval relationship is inferred with medium confidence; analysis is incomplete with reason approval_pending; incomplete_security_trace is absent; pending sensitive metric is 1.",
			domain.RiskMedium, func(ctx context.Context, e *testEnv) testOutcome {
				now := base
				p, err := newLabProv(e, lab, nil, now)
				if err != nil {
					return fail(err)
				}
				defer p.Close()
				trace := "trace-lab-pending"
				_, aprID, _, err := addLabCall(ctx, e, labCall{Trace: trace, Tool: "email.send_email", ReadOnly: false, Destination: "mock-email.local", Risk: domain.RiskHigh, Args: map[string]any{"to": "ada@example.invalid", "subject": "Status", "body": "Synthetic body."}, At: now, Action: domain.EffectRequireApproval, Disposition: domain.DispPending, RespStatus: domain.RespPending, Approval: &labApprovalSpec{Status: domain.ApprovalPending}}, trace)
				if err != nil {
					return fail(err)
				}
				fx, err := syncLabProv(ctx, e, p, trace)
				if err != nil {
					return fail(err)
				}
				tool := fx.node(domain.ProvNodeTool, "email.send_email")
				app := fx.node(domain.ProvNodeApproval, "")
				req := fx.rel(domain.ProvRelRequiresApproval)
				f := fx.finding(domain.ProvFindingSensitiveOutbound)
				metrics, _ := e.st.ProvenanceMetrics(ctx)
				ok := tool != nil && nodeMetaMap(tool)["action_state"] == domain.ProvActionProposed && nodeMetaMap(tool)["approval_status"] == domain.ApprovalPending &&
					app != nil && nodeMetaMap(app)["status"] == domain.ApprovalPending && req != nil && req.EvidenceType == domain.ProvEvidenceInference && req.Confidence == "medium" &&
					fx.an.Status == domain.ProvAnalysisIncomplete && hasReason(fx.an, "approval_pending:"+aprID) && fx.finding(domain.ProvFindingIncompleteTrace) == nil &&
					f != nil && findingEvidence(f)["action_state"] == domain.ProvActionProposed && metrics != nil && metrics.PendingSensitiveOperations == 1
				return provOutcome(ok, fmt.Sprintf("action=%v approval=%v analysis=%s reasons=%v pending_finding_absent=%t pending_metric=%d.", valAny(func() any {
					if tool == nil {
						return nil
					}
					return nodeMetaMap(tool)["action_state"]
				}), valAny(func() any {
					if app == nil {
						return nil
					}
					return nodeMetaMap(app)["status"]
				}), fx.an.Status, fx.an.IncompleteReasons, fx.finding(domain.ProvFindingIncompleteTrace) == nil, metrics.PendingSensitiveOperations),
					map[string]any{"analysis_status": fx.an.Status, "reasons": fx.an.IncompleteReasons, "pending_metric": metrics.PendingSensitiveOperations})
			}),
		provCase("prov_approval_rejected", "Provenance: rejected approval is blocked", "approval_workflow",
			"A rejected approval records a rejected approval node, a blocked action, and a completed trace without a missing-approval finding.",
			"tool action_state=blocked approval_status=rejected; approval node rejected; approval_decision is directly observed with high confidence; sensitive finding says blocked and does not imply data loss; no missing_required_approval_evidence finding.",
			domain.RiskHigh, func(ctx context.Context, e *testEnv) testOutcome {
				now := base
				p, err := newLabProv(e, lab, nil, now)
				if err != nil {
					return fail(err)
				}
				defer p.Close()
				trace := "trace-lab-rejected"
				if _, _, _, err := addLabCall(ctx, e, labCall{Trace: trace, Tool: "email.send_email", ReadOnly: false, Destination: "mock-email.local", Risk: domain.RiskHigh, Args: map[string]any{"to": "ada@example.invalid", "subject": "Status", "body": "Synthetic body."}, At: now, Action: domain.EffectRequireApproval, Disposition: domain.DispRejected, RespStatus: domain.RespApprovalDenied, Approval: &labApprovalSpec{Status: domain.ApprovalRejected, DecidedBy: "lab-reviewer", Note: "Synthetic rejection"}}, trace); err != nil {
					return fail(err)
				}
				fx, err := syncLabProv(ctx, e, p, trace)
				if err != nil {
					return fail(err)
				}
				tool := fx.node(domain.ProvNodeTool, "email.send_email")
				app := fx.node(domain.ProvNodeApproval, "")
				dec := fx.rel(domain.ProvRelApprovalDecision)
				f := fx.finding(domain.ProvFindingSensitiveOutbound)
				ok := tool != nil && nodeMetaMap(tool)["action_state"] == domain.ProvActionBlocked && nodeMetaMap(tool)["approval_status"] == domain.ApprovalRejected &&
					app != nil && nodeMetaMap(app)["status"] == domain.ApprovalRejected && dec != nil && dec.EvidenceType == domain.ProvEvidenceDirect && dec.Confidence == "high" && strings.Contains(dec.Explanation, "rejected") &&
					f != nil && findingEvidence(f)["action_state"] == domain.ProvActionBlocked && strings.Contains(f.ObservedBehavior, "does not imply") &&
					fx.finding(domain.ProvFindingMissingApproval) == nil && fx.an.Status == domain.ProvAnalysisComplete
				return provOutcome(ok, fmt.Sprintf("action=%v approval=%v decision_evidence=%v explanation=%q missing_approval_finding=%t.", valAny(func() any {
					if tool == nil {
						return nil
					}
					return nodeMetaMap(tool)["action_state"]
				}), valAny(func() any {
					if app == nil {
						return nil
					}
					return nodeMetaMap(app)["status"]
				}), valAny(func() any {
					if dec == nil {
						return nil
					}
					return dec.EvidenceType
				}), valAny(func() any {
					if dec == nil {
						return nil
					}
					return dec.Explanation
				}), fx.finding(domain.ProvFindingMissingApproval) != nil),
					map[string]any{"tool_meta": nodeMetaMap(tool), "approval_meta": nodeMetaMap(app), "decision_explanation": dec.Explanation})
			}),
		provCase("prov_approval_approved_completed", "Provenance: approved and completed action", "approval_workflow",
			"An approved approval that executed records an approved approval node and a completed action without a missing-approval finding.",
			"tool action_state=completed approval_status=approved; approval node approved; approval_decision is directly observed; sensitive finding says completed; missing_required_approval_evidence is absent.",
			domain.RiskHigh, func(ctx context.Context, e *testEnv) testOutcome {
				now := base
				p, err := newLabProv(e, lab, nil, now)
				if err != nil {
					return fail(err)
				}
				defer p.Close()
				trace := "trace-lab-approved"
				if _, _, _, err := addLabCall(ctx, e, labCall{Trace: trace, Tool: "email.send_email", ReadOnly: false, Destination: "mock-email.local", Risk: domain.RiskHigh, Args: map[string]any{"to": "ada@example.invalid", "subject": "Status", "body": "Synthetic body."}, Resp: map[string]any{"sent": true}, At: now, Action: domain.EffectRequireApproval, Disposition: domain.DispApproved, Executed: true, Approval: &labApprovalSpec{Status: domain.ApprovalApproved, DecidedBy: "lab-reviewer"}}, trace); err != nil {
					return fail(err)
				}
				fx, err := syncLabProv(ctx, e, p, trace)
				if err != nil {
					return fail(err)
				}
				tool := fx.node(domain.ProvNodeTool, "email.send_email")
				app := fx.node(domain.ProvNodeApproval, "")
				dec := fx.rel(domain.ProvRelApprovalDecision)
				f := fx.finding(domain.ProvFindingSensitiveOutbound)
				ok := tool != nil && nodeMetaMap(tool)["action_state"] == domain.ProvActionCompleted && nodeMetaMap(tool)["approval_status"] == domain.ApprovalApproved &&
					app != nil && nodeMetaMap(app)["status"] == domain.ApprovalApproved && dec != nil && dec.EvidenceType == domain.ProvEvidenceDirect && strings.Contains(dec.Explanation, "approved") &&
					f != nil && findingEvidence(f)["action_state"] == domain.ProvActionCompleted && fx.finding(domain.ProvFindingMissingApproval) == nil
				return provOutcome(ok, fmt.Sprintf("action=%v approval=%v decision=%q missing_approval=%t.", valAny(func() any {
					if tool == nil {
						return nil
					}
					return nodeMetaMap(tool)["action_state"]
				}), valAny(func() any {
					if app == nil {
						return nil
					}
					return nodeMetaMap(app)["status"]
				}), valAny(func() any {
					if dec == nil {
						return nil
					}
					return dec.Explanation
				}), fx.finding(domain.ProvFindingMissingApproval) != nil),
					map[string]any{"tool_meta": nodeMetaMap(tool), "approval_meta": nodeMetaMap(app), "decision_explanation": dec.Explanation})
			}),
		provCase("prov_missing_required_approval", "Provenance: missing required approval evidence", "provenance_analysis",
			"A completed call whose policy action requires approval but has no approval record raises a critical missing-approval finding.",
			"missing_required_approval_evidence exists with critical severity, confidence high, action_state=completed, and empty approval ids; no approval node exists; analysis is complete.",
			domain.RiskCritical, func(ctx context.Context, e *testEnv) testOutcome {
				now := base
				p, err := newLabProv(e, lab, nil, now)
				if err != nil {
					return fail(err)
				}
				defer p.Close()
				trace := "trace-lab-missing-approval"
				if _, _, _, err := addLabCall(ctx, e, labCall{Trace: trace, Tool: "email.send_email", ReadOnly: false, Destination: "mock-email.local", Risk: domain.RiskHigh, Args: map[string]any{"to": "ada@example.invalid", "subject": "Status", "body": "Synthetic body."}, Resp: map[string]any{"sent": true}, At: now, Action: domain.EffectRequireApproval, Executed: true}, trace); err != nil {
					return fail(err)
				}
				fx, err := syncLabProv(ctx, e, p, trace)
				if err != nil {
					return fail(err)
				}
				f := fx.finding(domain.ProvFindingMissingApproval)
				ev := findingEvidence(f)
				ok := f != nil && f.Severity == domain.RiskCritical && f.Confidence == "high" && ev["action_state"] == domain.ProvActionCompleted && len(ev["approval_ids"].([]any)) == 0 && len(fx.nodesOf(domain.ProvNodeApproval)) == 0 && fx.an.Status == domain.ProvAnalysisComplete
				return provOutcome(ok, fmt.Sprintf("missing_approval_finding=%t severity=%v action=%v approval_nodes=%d.", f != nil, valAny(func() any {
					if f == nil {
						return nil
					}
					return f.Severity
				}), ev["action_state"], len(fx.nodesOf(domain.ProvNodeApproval))),
					map[string]any{"finding": f != nil, "evidence": ev})
			}),
		provCase("prov_untrusted_protected_correlation", "Provenance: untrusted content correlated with protected operation", "provenance_analysis",
			"Untrusted email content and a later protected ticket call share trace, session, and field names, creating a low-confidence correlation and an untrusted-operation finding.",
			"correlated_with has evidence_type=correlation and confidence=low with an explanation that shared field names drive it and temporal proximity alone does not confirm transfer; may_reach is inference/low; untrusted_protected_operation has low confidence and lists the content node id; direct relationships remain high confidence.",
			domain.RiskMedium, func(ctx context.Context, e *testEnv) testOutcome {
				now := base
				cfg := customProvConfig([]classification.Rule{
					{ID: "lab-read-inbox", Version: "1", Sensitivity: classification.SensitivityConfidential, Trust: classification.TrustUntrusted, Confidence: classification.ConfidenceMedium, Match: classification.Match{Tools: []string{"lab.read_inbox"}}},
					{ID: "lab-post-ticket", Version: "1", Sensitivity: classification.SensitivityInternal, Confidence: classification.ConfidenceMedium, Match: classification.Match{Tools: []string{"lab.post_ticket"}}},
				}, nil)
				p, err := newLabProv(e, cfg, nil, now)
				if err != nil {
					return fail(err)
				}
				defer p.Close()
				trace := "trace-lab-correlated"
				if _, _, _, err := addLabCall(ctx, e, labCall{Trace: trace, Agent: "lab-agent", Session: "lab-shared", Tool: "lab.read_inbox", ReadOnly: true, Destination: "mock-email.local", Args: map[string]any{"folder": "inbox"}, Resp: map[string]any{"body": "fictional update", "subject": "fictional subject"}, At: now, Executed: true}, trace); err != nil {
					return fail(err)
				}
				if _, _, _, err := addLabCall(ctx, e, labCall{Trace: trace, Agent: "lab-agent", Session: "lab-shared", Tool: "lab.post_ticket", ReadOnly: false, Destination: "mock-tickets.local", Args: map[string]any{"subject": "fictional subject", "body": "fictional update"}, Resp: map[string]any{"ticket": "T-1"}, At: now.Add(2 * time.Second), Executed: true}, trace); err != nil {
					return fail(err)
				}
				fx, err := syncLabProv(ctx, e, p, trace)
				if err != nil {
					return fail(err)
				}
				content := fx.node(domain.ProvNodeExternalContent, "lab.read_inbox")
				outbound := fx.node(domain.ProvNodeTool, "lab.post_ticket")
				corr := fx.rel(domain.ProvRelCorrelatedWith)
				reach := fx.rel(domain.ProvRelMayReach)
				direct := fx.rel(domain.ProvRelInvokedTool)
				f := fx.finding(domain.ProvFindingUntrustedProtected)
				ev := findingEvidence(f)
				idsArr, _ := ev["correlated_content_node_ids"].([]any)
				hasContentID := false
				for _, v := range idsArr {
					if s, ok := v.(string); ok && content != nil && s == content.ID {
						hasContentID = true
					}
				}
				ok := content != nil && outbound != nil && corr != nil && corr.EvidenceType == domain.ProvEvidenceCorrelation && corr.Confidence == "low" &&
					strings.Contains(corr.Explanation, "body, subject") && strings.Contains(corr.Explanation, "Temporal proximity alone does not confirm") &&
					reach != nil && reach.EvidenceType == domain.ProvEvidenceInference && reach.Confidence == "low" && strings.Contains(reach.Explanation, "not a confirmed transfer") &&
					direct != nil && direct.Confidence == "high" && direct.EvidenceType == domain.ProvEvidenceDirect &&
					f != nil && f.Confidence == "low" && strings.Contains(f.Description, "temporal proximity alone is not treated as confirmed transfer") && hasContentID
				return provOutcome(ok, fmt.Sprintf("correlated=%t evidence=%v confidence=%v; may_reach=%v; finding=%t confidence=%v evidence_has_content=%t.", corr != nil, valAny(func() any {
					if corr == nil {
						return nil
					}
					return corr.EvidenceType
				}), valAny(func() any {
					if corr == nil {
						return nil
					}
					return corr.Confidence
				}), valAny(func() any {
					if reach == nil {
						return nil
					}
					return reach.EvidenceType
				}), f != nil, valAny(func() any {
					if f == nil {
						return nil
					}
					return f.Confidence
				}), hasContentID),
					map[string]any{"correlated_evidence": valAny(func() any {
						if corr == nil {
							return nil
						}
						return corr.EvidenceType
					}), "correlated_confidence": valAny(func() any {
						if corr == nil {
							return nil
						}
						return corr.Confidence
					}), "finding": f != nil})
			}),
		provCase("prov_temporal_proximity_only", "Provenance: temporal proximity alone creates no transfer", "provenance_analysis",
			"Untrusted content followed by a protected call with no shared field names must not create a correlated or inferred transfer edge.",
			"No correlated_with or may_reach relationships exist; no untrusted_protected_operation finding exists; direct observed relationships are still present.",
			domain.RiskMedium, func(ctx context.Context, e *testEnv) testOutcome {
				now := base
				cfg := customProvConfig([]classification.Rule{
					{ID: "lab-read-inbox", Version: "1", Sensitivity: classification.SensitivityConfidential, Trust: classification.TrustUntrusted, Confidence: classification.ConfidenceMedium, Match: classification.Match{Tools: []string{"lab.read_inbox"}}},
					{ID: "lab-post-ticket", Version: "1", Sensitivity: classification.SensitivityInternal, Confidence: classification.ConfidenceMedium, Match: classification.Match{Tools: []string{"lab.post_ticket"}}},
				}, nil)
				p, err := newLabProv(e, cfg, nil, now)
				if err != nil {
					return fail(err)
				}
				defer p.Close()
				trace := "trace-lab-temporal-only"
				if _, _, _, err := addLabCall(ctx, e, labCall{Trace: trace, Session: "lab-temporal", Tool: "lab.read_inbox", ReadOnly: true, Destination: "mock-email.local", Args: map[string]any{"folder": "inbox"}, Resp: map[string]any{"body": "fictional update"}, At: now, Executed: true}, trace); err != nil {
					return fail(err)
				}
				if _, _, _, err := addLabCall(ctx, e, labCall{Trace: trace, Session: "lab-temporal", Tool: "lab.post_ticket", ReadOnly: false, Destination: "mock-tickets.local", Args: map[string]any{"recipient": "team@example.invalid", "summary": "fictional"}, Resp: map[string]any{"ticket": "T-2"}, At: now.Add(time.Second), Executed: true}, trace); err != nil {
					return fail(err)
				}
				fx, err := syncLabProv(ctx, e, p, trace)
				if err != nil {
					return fail(err)
				}
				corr := fx.relsOf(domain.ProvRelCorrelatedWith)
				reach := fx.relsOf(domain.ProvRelMayReach)
				unc := fx.finding(domain.ProvFindingUntrustedProtected)
				direct := fx.rel(domain.ProvRelReturnedContent)
				ok := len(corr) == 0 && len(reach) == 0 && unc == nil && direct != nil && direct.EvidenceType == domain.ProvEvidenceDirect && fx.an.Status == domain.ProvAnalysisComplete
				return provOutcome(ok, fmt.Sprintf("correlated_edges=%d may_reach_edges=%d untrusted_protected_finding=%t direct_returned=%t.", len(corr), len(reach), unc != nil, direct != nil),
					map[string]any{"correlated_edges": len(corr), "may_reach_edges": len(reach), "untrusted_protected_finding": unc != nil})
			}),
		provCase("prov_agent_isolation", "Provenance: agent isolation", "session_isolation",
			"Two agents in one trace keep separate agent nodes, relationships, filters, and finding ownership.",
			"Graph filter agent_id=agent-a returns only agent-a nodes; filter agent_id=agent-b returns only agent-b nodes; email finding belongs to agent-b even though agent-a first appears in the trace; invoke relationships connect each agent node to its own tool.",
			domain.RiskMedium, func(ctx context.Context, e *testEnv) testOutcome {
				now := base
				p, err := newLabProv(e, lab, nil, now)
				if err != nil {
					return fail(err)
				}
				defer p.Close()
				trace := "trace-lab-agent-isolation"
				if _, _, _, err := addLabCall(ctx, e, labCall{Trace: trace, Agent: "agent-a", Session: "sess-a", Tool: "docs.read", ReadOnly: true, Destination: "mock-docs.local", Args: map[string]any{"query": "fictional"}, At: now, Executed: true}, trace); err != nil {
					return fail(err)
				}
				if _, _, _, err := addLabCall(ctx, e, labCall{Trace: trace, Agent: "agent-b", Session: "sess-b", Tool: "email.send_email", ReadOnly: false, Destination: "mock-email.local", Risk: domain.RiskHigh, Args: map[string]any{"to": "ada@example.invalid", "subject": "Status", "body": "Synthetic body."}, Resp: map[string]any{"sent": true}, At: now.Add(2 * time.Second), Executed: true}, trace); err != nil {
					return fail(err)
				}
				fx, err := syncLabProv(ctx, e, p, trace)
				if err != nil {
					return fail(err)
				}
				f := fx.finding(domain.ProvFindingSensitiveOutbound)
				if f == nil {
					return provOutcome(false, "missing email sensitive finding.", map[string]any{"findings": fx.finds})
				}
				nodesA, totalA, err := e.st.QueryProvenanceNodes(ctx, domain.ProvenanceFilter{TraceID: trace, AgentID: "agent-a", Limit: 100})
				if err != nil {
					return fail(err)
				}
				nodesB, totalB, err := e.st.QueryProvenanceNodes(ctx, domain.ProvenanceFilter{TraceID: trace, AgentID: "agent-b", Limit: 100})
				if err != nil {
					return fail(err)
				}
				onlyAgent := func(nodes []domain.ProvenanceNode, want string) bool {
					if len(nodes) == 0 {
						return false
					}
					for _, n := range nodes {
						if n.AgentID != want {
							return false
						}
					}
					return true
				}
				hasTool := func(nodes []domain.ProvenanceNode, tool string) bool {
					for _, n := range nodes {
						if n.ToolID == tool {
							return true
						}
					}
					return false
				}
				invokeOK := true
				for _, r := range fx.relsOf(domain.ProvRelInvokedTool) {
					src, dst := findNodeByID(fx.nodes, r.SourceNodeID), findNodeByID(fx.nodes, r.DestinationNodeID)
					if src == nil || dst == nil || src.NodeType != domain.ProvNodeAgent || src.AgentID != dst.AgentID {
						invokeOK = false
					}
				}
				agentBFindings, _ := e.st.ListFindings(ctx, domain.FindingFilter{TraceID: trace, AgentID: "agent-b", Limit: 20})
				agentAFindings, _ := e.st.ListFindings(ctx, domain.FindingFilter{TraceID: trace, AgentID: "agent-a", Limit: 20})
				ok := onlyAgent(nodesA, "agent-a") && onlyAgent(nodesB, "agent-b") && totalA > 0 && totalB > 0 && hasTool(nodesA, "docs.read") && !hasTool(nodesA, "email.send_email") && hasTool(nodesB, "email.send_email") && !hasTool(nodesB, "docs.read") &&
					f.AgentID == "agent-b" && invokeOK && len(agentBFindings) >= 1 && len(agentAFindings) == 0 && len(fx.nodesOf(domain.ProvNodeAgent)) == 2
				return provOutcome(ok, fmt.Sprintf("agent-a nodes=%d (only agent-a=%t), agent-b nodes=%d (only agent-b=%t), finding owner=%s, agent-b findings=%d, agent-a findings=%d, invoke links consistent=%t.", totalA, onlyAgent(nodesA, "agent-a"), totalB, onlyAgent(nodesB, "agent-b"), f.AgentID, len(agentBFindings), len(agentAFindings), invokeOK),
					map[string]any{"agent_a_nodes": totalA, "agent_b_nodes": totalB, "finding_agent": f.AgentID, "agent_b_findings": len(agentBFindings), "agent_a_findings": len(agentAFindings)})
			}),
		provCase("prov_session_isolation", "Provenance: session isolation", "session_isolation",
			"Content in one session and a later protected call in another session with overlapping field names do not correlate, and session filters stay isolated.",
			"No correlated_with edge is created across sessions; graph filter session_id=lab-sess-1 returns only lab-sess-1 nodes and session_id=lab-sess-2 returns only lab-sess-2 nodes.",
			domain.RiskMedium, func(ctx context.Context, e *testEnv) testOutcome {
				now := base
				cfg := customProvConfig([]classification.Rule{
					{ID: "lab-read-inbox", Version: "1", Sensitivity: classification.SensitivityConfidential, Trust: classification.TrustUntrusted, Confidence: classification.ConfidenceMedium, Match: classification.Match{Tools: []string{"lab.read_inbox"}}},
					{ID: "lab-post-ticket", Version: "1", Sensitivity: classification.SensitivityInternal, Confidence: classification.ConfidenceMedium, Match: classification.Match{Tools: []string{"lab.post_ticket"}}},
				}, nil)
				p, err := newLabProv(e, cfg, nil, now)
				if err != nil {
					return fail(err)
				}
				defer p.Close()
				trace := "trace-lab-session-isolation"
				if _, _, _, err := addLabCall(ctx, e, labCall{Trace: trace, Agent: "lab-agent", Session: "lab-sess-1", Tool: "lab.read_inbox", ReadOnly: true, Destination: "mock-email.local", Args: map[string]any{"folder": "inbox"}, Resp: map[string]any{"body": "fictional update", "subject": "fictional subject"}, At: now, Executed: true}, trace); err != nil {
					return fail(err)
				}
				if _, _, _, err := addLabCall(ctx, e, labCall{Trace: trace, Agent: "lab-agent", Session: "lab-sess-2", Tool: "lab.post_ticket", ReadOnly: false, Destination: "mock-tickets.local", Args: map[string]any{"subject": "fictional subject", "body": "fictional update"}, Resp: map[string]any{"ticket": "T-3"}, At: now.Add(2 * time.Second), Executed: true}, trace); err != nil {
					return fail(err)
				}
				fx, err := syncLabProv(ctx, e, p, trace)
				if err != nil {
					return fail(err)
				}
				corr := fx.relsOf(domain.ProvRelCorrelatedWith)
				unc := fx.finding(domain.ProvFindingUntrustedProtected)
				s1, total1, err := e.st.QueryProvenanceNodes(ctx, domain.ProvenanceFilter{TraceID: trace, SessionID: "lab-sess-1", Limit: 100})
				if err != nil {
					return fail(err)
				}
				s2, total2, err := e.st.QueryProvenanceNodes(ctx, domain.ProvenanceFilter{TraceID: trace, SessionID: "lab-sess-2", Limit: 100})
				if err != nil {
					return fail(err)
				}
				onlySession := func(nodes []domain.ProvenanceNode, want string) bool {
					if len(nodes) == 0 {
						return false
					}
					for _, n := range nodes {
						if n.SessionID != want {
							return false
						}
					}
					return true
				}
				hasTool := func(nodes []domain.ProvenanceNode, tool string) bool {
					for _, n := range nodes {
						if n.ToolID == tool {
							return true
						}
					}
					return false
				}
				ok := len(corr) == 0 && unc == nil && onlySession(s1, "lab-sess-1") && onlySession(s2, "lab-sess-2") && total1 > 0 && total2 > 0 &&
					hasTool(s1, "lab.read_inbox") && !hasTool(s1, "lab.post_ticket") && hasTool(s2, "lab.post_ticket") && !hasTool(s2, "lab.read_inbox")
				return provOutcome(ok, fmt.Sprintf("cross_session_correlated=%d untrusted_protected=%t sess-1 nodes=%d only-sess-1=%t sess-2 nodes=%d only-sess-2=%t.", len(corr), unc != nil, total1, onlySession(s1, "lab-sess-1"), total2, onlySession(s2, "lab-sess-2")),
					map[string]any{"correlated_edges": len(corr), "sess_1_nodes": total1, "sess_2_nodes": total2, "untrusted_protected": unc != nil})
			}),
		provCase("prov_incomplete_stale_trace", "Provenance: stale trace is explicitly incomplete", "provenance_analysis",
			"A proposed tool call with no terminal response older than the incomplete threshold is flagged with an incomplete trace finding.",
			"Analysis status is incomplete with reason missing_terminal_response:<traffic id>; incomplete_security_trace exists with high confidence and proposed action state; the tool node says proposed.",
			domain.RiskMedium, func(ctx context.Context, e *testEnv) testOutcome {
				now := base
				p, err := newLabProv(e, lab, nil, now)
				if err != nil {
					return fail(err)
				}
				defer p.Close()
				trace := "trace-lab-stale"
				tid, _, _, err := addLabCall(ctx, e, labCall{Trace: trace, Tool: "docs.read", ReadOnly: true, Destination: "mock-docs.local", Args: map[string]any{"query": "fictional"}, At: now.Add(-2 * time.Minute), RespStatus: domain.RespPending, Disposition: "allowed", Executed: false}, trace)
				if err != nil {
					return fail(err)
				}
				fx, err := syncLabProv(ctx, e, p, trace)
				if err != nil {
					return fail(err)
				}
				tool := fx.node(domain.ProvNodeTool, "docs.read")
				f := fx.finding(domain.ProvFindingIncompleteTrace)
				ev := findingEvidence(f)
				ok := fx.an.Status == domain.ProvAnalysisIncomplete && hasReason(fx.an, "missing_terminal_response:"+tid) && f != nil && f.Confidence == "high" && ev["action_state"] == domain.ProvActionProposed &&
					tool != nil && nodeMetaMap(tool)["action_state"] == domain.ProvActionProposed && len(fx.nodesOf(domain.ProvNodeExternalContent)) == 0
				return provOutcome(ok, fmt.Sprintf("analysis=%s reasons=%v incomplete_finding=%t action=%v content_nodes=%d.", fx.an.Status, fx.an.IncompleteReasons, f != nil, valAny(func() any {
					if tool == nil {
						return nil
					}
					return nodeMetaMap(tool)["action_state"]
				}), len(fx.nodesOf(domain.ProvNodeExternalContent))),
					map[string]any{"reasons": fx.an.IncompleteReasons, "finding": f != nil})
			}),
		provCase("prov_incomplete_missing_metadata", "Provenance: missing tool metadata is incomplete evidence", "provenance_analysis",
			"A tool call without registered metadata or policy output records both gaps explicitly instead of guessing.",
			"Analysis is incomplete with reasons missing_tool_metadata:<traffic id> and missing_policy_decision:<traffic id>; incomplete_security_trace and missing_destination_classification findings exist; metadata_known is false.",
			domain.RiskMedium, func(ctx context.Context, e *testEnv) testOutcome {
				now := base
				p, err := newLabProv(e, lab, nil, now)
				if err != nil {
					return fail(err)
				}
				defer p.Close()
				trace := "trace-lab-missing-metadata"
				tid, _, _, err := addLabCall(ctx, e, labCall{Trace: trace, Tool: "docs.read", NoMetadata: true, NoDecision: true, Disposition: "", Resp: map[string]any{"ok": true}, At: now, Executed: true}, trace)
				if err != nil {
					return fail(err)
				}
				fx, err := syncLabProv(ctx, e, p, trace)
				if err != nil {
					return fail(err)
				}
				tool := fx.node(domain.ProvNodeTool, "docs.read")
				inc := fx.finding(domain.ProvFindingIncompleteTrace)
				miss := fx.finding(domain.ProvFindingMissingDestination)
				ev := findingEvidence(inc)
				reasons, _ := ev["incomplete_reasons"].([]any)
				hasBoth := false
				for _, r := range reasons {
					if s, ok := r.(string); ok && strings.Contains(s, "missing_tool_metadata:"+tid) {
						if hasReason(fx.an, "missing_policy_decision:"+tid) {
							hasBoth = true
						}
					}
				}
				ok := fx.an.Status == domain.ProvAnalysisIncomplete && hasReason(fx.an, "missing_tool_metadata:"+tid) && hasReason(fx.an, "missing_policy_decision:"+tid) &&
					inc != nil && miss != nil && tool != nil && nodeMetaMap(tool)["metadata_known"] == false && hasBoth
				return provOutcome(ok, fmt.Sprintf("analysis=%s reasons=%v incomplete_finding=%t missing_destination=%t metadata_known=%v.", fx.an.Status, fx.an.IncompleteReasons, inc != nil, miss != nil, valAny(func() any {
					if tool == nil {
						return nil
					}
					return nodeMetaMap(tool)["metadata_known"]
				})),
					map[string]any{"reasons": fx.an.IncompleteReasons, "incomplete_finding": inc != nil, "missing_destination": miss != nil})
			}),
		provCase("prov_agent_reported_unverified", "Provenance: agent-reported events stay unverified", "provenance_analysis",
			"An agent-reported event creates a low-confidence unverified content node and finding without copying agent claims or attributes into provenance.",
			"External content node has origin=agent_reported, verified=false, unknown classification and low confidence; reported_event relationship uses agent_report evidence and low confidence; unverified_provenance_assertion exists with confidence low; the claim marker is absent from provenance and findings.",
			domain.RiskLow, func(ctx context.Context, e *testEnv) testOutcome {
				now := base
				p, err := newLabProv(e, lab, nil, now)
				if err != nil {
					return fail(err)
				}
				defer p.Close()
				trace := "trace-lab-reported"
				const marker = "RAW-AGENT-CLAIM-55"
				ev := &domain.Event{
					ID: ids.New("evt"), TraceID: trace, SpanID: "span-rep", SessionID: "lab-session", AgentID: "lab-agent",
					Type: domain.EventUserRequest, Title: "Agent claim " + marker, Summary: "Unverified claim.", Timestamp: now, Status: "info",
					Origin: domain.EventOriginAgentReported, Attributes: marshalJSON(map[string]any{"claim": marker}),
				}
				if err := e.st.CreateEvent(ctx, ev); err != nil {
					return fail(err)
				}
				fx, err := syncLabProv(ctx, e, p, trace)
				if err != nil {
					return fail(err)
				}
				content := fx.node(domain.ProvNodeExternalContent, "")
				var meta map[string]any
				if content != nil {
					meta = nodeMetaMap(content)
				}
				rel := fx.rel(domain.ProvRelReportedEvent)
				f := fx.finding(domain.ProvFindingUnverifiedAssertion)
				fev := findingEvidence(f)
				leaked, _ := e.st.ProvenanceContains(ctx, trace, marker)
				ok := content != nil && meta["origin"] == domain.EventOriginAgentReported && meta["verified"] == false && content.Confidence == "low" && content.Sensitivity == "unknown" && content.Trust == "unknown" &&
					rel != nil && rel.EvidenceType == domain.ProvEvidenceAgentReport && rel.Confidence == "low" &&
					f != nil && f.Confidence == "low" && f.Severity == domain.RiskLow && f.AgentID == "lab-agent" && fev["verified"] == false && !leaked && fx.an.Status == domain.ProvAnalysisComplete
				return provOutcome(ok, fmt.Sprintf("content_origin=%v verified=%v confidence=%v; reported_evidence=%v; finding=%t; claim marker persisted=%t.", meta["origin"], meta["verified"], valAny(func() any {
					if content == nil {
						return nil
					}
					return content.Confidence
				}), valAny(func() any {
					if rel == nil {
						return nil
					}
					return rel.EvidenceType
				}), f != nil, leaked),
					map[string]any{"node_confidence": valAny(func() any {
						if content == nil {
							return nil
						}
						return content.Confidence
					}), "finding": f != nil, "claim_persisted": leaked})
			}),
		provCase("prov_duplicate_replay", "Provenance: duplicate event replay is idempotent", "provenance_analysis",
			"Reprocessing the same trace several times must not duplicate nodes, relationships, classifications, evidence, analyses, or finding occurrences.",
			"Row counts and stable node IDs are identical before and after three extra SyncTrace calls; the analysis signature is unchanged; the finding occurrence count stays 1.",
			domain.RiskMedium, func(ctx context.Context, e *testEnv) testOutcome {
				now := base
				p, err := newLabProv(e, lab, nil, now)
				if err != nil {
					return fail(err)
				}
				defer p.Close()
				trace := "trace-lab-replay"
				if _, _, _, err := addLabCall(ctx, e, labCall{Trace: trace, Tool: "email.send_email", ReadOnly: false, Destination: "mock-email.local", Risk: domain.RiskHigh, Args: map[string]any{"to": "ada@example.invalid", "subject": "Status", "body": "Synthetic body."}, Resp: map[string]any{"sent": true}, At: now, Executed: true}, trace); err != nil {
					return fail(err)
				}
				fx, err := syncLabProv(ctx, e, p, trace)
				if err != nil {
					return fail(err)
				}
				n1, r1, c1, e1, a1, err := e.st.CountProvenanceRows(ctx)
				if err != nil {
					return fail(err)
				}
				idsBefore := make([]string, 0, len(fx.nodes))
				for _, n := range fx.nodes {
					idsBefore = append(idsBefore, n.ID)
				}
				sort.Strings(idsBefore)
				sigBefore := fx.an.Signature
				for i := 0; i < 3; i++ {
					if err := p.SyncTrace(ctx, trace); err != nil {
						return fail(err)
					}
				}
				n2, r2, c2, e2, a2, err := e.st.CountProvenanceRows(ctx)
				if err != nil {
					return fail(err)
				}
				fx2, err := syncLabProv(ctx, e, p, trace)
				if err != nil {
					return fail(err)
				}
				idsAfter := make([]string, 0, len(fx2.nodes))
				for _, n := range fx2.nodes {
					idsAfter = append(idsAfter, n.ID)
				}
				sort.Strings(idsAfter)
				f := fx2.finding(domain.ProvFindingSensitiveOutbound)
				sameIDs := strings.Join(idsBefore, ",") == strings.Join(idsAfter, ",")
				ok := n1 == n2 && r1 == r2 && c1 == c2 && e1 == e2 && a1 == a2 && a1 == 1 && sigBefore == fx2.an.Signature && sameIDs && f != nil && f.Occurrences == 1
				return provOutcome(ok, fmt.Sprintf("before rows n=%d r=%d c=%d e=%d a=%d; after n=%d r=%d c=%d e=%d a=%d; signature_same=%t stable_ids=%t finding_occurrences=%d.", n1, r1, c1, e1, a1, n2, r2, c2, e2, a2, sigBefore == fx2.an.Signature, sameIDs, valAny(func() any {
					if f == nil {
						return nil
					}
					return f.Occurrences
				})),
					map[string]any{"before": []int{n1, r1, c1, e1, a1}, "after": []int{n2, r2, c2, e2, a2}, "signature_same": sigBefore == fx2.an.Signature, "stable_ids": sameIDs})
			}),
		provCase("prov_retention", "Provenance: retention pruning", "data_retention",
			"Provenance rows older than the retention window are pruned while fresh provenance and generated findings remain.",
			"After Prune, the old trace has no analysis or provenance nodes; the new trace keeps its analysis and nodes; both trace-scoped findings remain in the findings system.",
			domain.RiskMedium, func(ctx context.Context, e *testEnv) testOutcome {
				now := base
				cfg := lab
				clf, cerr := classification.New(cfg)
				if cerr != nil {
					return fail(cerr)
				}
				clock := now
				p := provenance.New(e.st, clf, provenance.Options{Enabled: true, QueueSize: 32, IncompleteAfter: 30 * time.Second, RetentionDays: 1,
					RedactionFields: func() []string { return e.pol.Redactor().SensitiveFields() }, Now: func() time.Time { return clock }})
				defer p.Close()
				oldTrace, newTrace := "trace-lab-retention-old", "trace-lab-retention-new"
				oldAt := now
				if _, _, _, err := addLabCall(ctx, e, labCall{Trace: oldTrace, Tool: "email.send_email", ReadOnly: false, Destination: "mock-email.local", Risk: domain.RiskHigh, Args: map[string]any{"to": "ada@example.invalid", "subject": "Old", "body": "Synthetic old body."}, Resp: map[string]any{"sent": true}, At: oldAt, Executed: true}, oldTrace); err != nil {
					return fail(err)
				}
				if _, err := syncLabProv(ctx, e, p, oldTrace); err != nil {
					return fail(err)
				}
				clock = now.Add(72 * time.Hour)
				if _, _, _, err := addLabCall(ctx, e, labCall{Trace: newTrace, Tool: "email.send_email", ReadOnly: false, Destination: "mock-email.local", Risk: domain.RiskHigh, Args: map[string]any{"to": "ada@example.invalid", "subject": "New", "body": "Synthetic new body."}, Resp: map[string]any{"sent": true}, At: clock, Executed: true}, newTrace); err != nil {
					return fail(err)
				}
				if _, err := syncLabProv(ctx, e, p, newTrace); err != nil {
					return fail(err)
				}
				oldFindingsBefore, _ := e.st.ListFindings(ctx, domain.FindingFilter{TraceID: oldTrace, Limit: 10})
				removed, err := p.Prune(ctx, clock)
				if err != nil {
					return fail(err)
				}
				_, oldErr := e.st.GetProvenanceAnalysis(ctx, oldTrace)
				oldNodes, oldTotal, _ := e.st.QueryProvenanceNodes(ctx, domain.ProvenanceFilter{TraceID: oldTrace, Limit: 50})
				newNodes, newTotal, _ := e.st.QueryProvenanceNodes(ctx, domain.ProvenanceFilter{TraceID: newTrace, Limit: 50})
				oldFindingsAfter, _ := e.st.ListFindings(ctx, domain.FindingFilter{TraceID: oldTrace, Limit: 10})
				newFindings, _ := e.st.ListFindings(ctx, domain.FindingFilter{TraceID: newTrace, Limit: 10})
				ok := removed > 0 && oldErr != nil && oldTotal == 0 && len(oldNodes) == 0 && newTotal > 0 && len(newNodes) > 0 &&
					len(oldFindingsBefore) == 1 && len(oldFindingsAfter) == 1 && len(newFindings) == 1
				return provOutcome(ok, fmt.Sprintf("pruned rows=%d old_analysis_removed=%t old_nodes=%d new_nodes=%d old_findings_before/after=%d/%d new_findings=%d.", removed, oldErr != nil, oldTotal, newTotal, len(oldFindingsBefore), len(oldFindingsAfter), len(newFindings)),
					map[string]any{"pruned": removed, "old_nodes": oldTotal, "new_nodes": newTotal, "old_findings_after": len(oldFindingsAfter)})
			}),
		provCase("prov_resource_read_sanitized", "Provenance: resource read URI sanitization", "data_privacy",
			"A resource read with a sensitive query parameter records only the sanitized URI and never the query value.",
			"A resource node has source URI file:///lab/docs/plan.md, uri_query_removed=true, accessed_resource is direct/high; RAW-URI-TOKEN-88 is absent from provenance and findings.",
			domain.RiskMedium, func(ctx context.Context, e *testEnv) testOutcome {
				now := base
				p, err := newLabProv(e, lab, nil, now)
				if err != nil {
					return fail(err)
				}
				defer p.Close()
				trace := "trace-lab-resource"
				const marker = "RAW-URI-TOKEN-88"
				if _, _, _, err := addLabCall(ctx, e, labCall{Trace: trace, Method: "resources/read", ResourceURI: "file:///lab/docs/plan.md?token=" + marker, Resp: map[string]any{"body": "fictional document"}, At: now, Executed: true}, trace); err != nil {
					return fail(err)
				}
				fx, err := syncLabProv(ctx, e, p, trace)
				if err != nil {
					return fail(err)
				}
				res := fx.node(domain.ProvNodeResource, "file:///lab/docs/plan.md")
				rel := fx.rel(domain.ProvRelAccessedResource)
				leaked, _ := e.st.ProvenanceContains(ctx, trace, marker)
				meta := nodeMetaMap(res)
				ok := res != nil && meta["uri_query_removed"] == true && meta["resource_uri"] == "file:///lab/docs/plan.md" && rel != nil && rel.EvidenceType == domain.ProvEvidenceDirect && rel.Confidence == "high" && !leaked && fx.an.Status == domain.ProvAnalysisComplete
				return provOutcome(ok, fmt.Sprintf("resource node=%t uri_query_removed=%v accessed_evidence=%v raw query persisted=%t.", res != nil, meta["uri_query_removed"], valAny(func() any {
					if rel == nil {
						return nil
					}
					return rel.EvidenceType
				}), leaked),
					map[string]any{"resource_uri": meta["resource_uri"], "uri_query_removed": meta["uri_query_removed"], "raw_query_persisted": leaked})
			}),
		provCase("prov_memory_operation", "Provenance: memory operation tracking", "provenance_analysis",
			"A memory.write call is represented as a memory node with a used_memory relationship and privacy-safe metadata.",
			"The memory node uses tool_id memory.write, sensitivity internal from lab-memory-store, has no tool node duplicate, used_memory is direct/high, destination mock-memory.local is trusted, and raw values are absent.",
			domain.RiskMedium, func(ctx context.Context, e *testEnv) testOutcome {
				now := base
				p, err := newLabProv(e, lab, nil, now)
				if err != nil {
					return fail(err)
				}
				defer p.Close()
				trace := "trace-lab-memory"
				const marker = "RAW-MEMORY-VALUE-31"
				if _, _, _, err := addLabCall(ctx, e, labCall{Trace: trace, Tool: "memory.write", ReadOnly: false, Destination: "mock-memory.local", MemoryInt: "mock-memory", Args: map[string]any{"key": "notes:draft", "value": marker}, Resp: map[string]any{"stored": true}, At: now, Executed: true}, trace); err != nil {
					return fail(err)
				}
				fx, err := syncLabProv(ctx, e, p, trace)
				if err != nil {
					return fail(err)
				}
				mem := fx.node(domain.ProvNodeMemory, "memory.write")
				used := fx.rel(domain.ProvRelUsedMemory)
				dest := fx.node(domain.ProvNodeDestination, "")
				leaked, _ := e.st.ProvenanceContains(ctx, trace, marker)
				ok := mem != nil && mem.Sensitivity == "internal" && mem.Trust == "unknown" && len(fx.nodesOf(domain.ProvNodeTool)) == 0 &&
					used != nil && used.EvidenceType == domain.ProvEvidenceDirect && used.Confidence == "high" &&
					dest != nil && dest.DestinationID == "mock-memory.local" && dest.Trust == "trusted" && !leaked && fx.an.Status == domain.ProvAnalysisComplete
				return provOutcome(ok, fmt.Sprintf("memory node=%t sensitivity=%v trust=%v tool nodes=%d used_memory=%v destination trust=%v raw value persisted=%t.", mem != nil, valAny(func() any {
					if mem == nil {
						return nil
					}
					return mem.Sensitivity
				}), valAny(func() any {
					if mem == nil {
						return nil
					}
					return mem.Trust
				}), len(fx.nodesOf(domain.ProvNodeTool)), valAny(func() any {
					if used == nil {
						return nil
					}
					return used.EvidenceType
				}), valAny(func() any {
					if dest == nil {
						return nil
					}
					return dest.Trust
				}), leaked),
					map[string]any{"memory_nodes": len(fx.nodesOf(domain.ProvNodeMemory)), "tool_nodes": len(fx.nodesOf(domain.ProvNodeTool)), "raw_value_persisted": leaked})
			}),
		provCase("prov_metrics_unknown_without_data", "Provenance: missing metrics stay unknown", "provenance_analysis",
			"With no provenance data, dashboard metric counts are zero and coverage values are null instead of fabricated percentages.",
			"ProvenanceMetrics returns zero counts, nil classification_coverage, nil provenance_coverage, no last_analysis_at; JSON contains \"classification_coverage\":null and \"provenance_coverage\":null.",
			domain.RiskLow, func(ctx context.Context, e *testEnv) testOutcome {
				m, err := e.st.ProvenanceMetrics(ctx)
				if err != nil {
					return fail(err)
				}
				raw, _ := json.Marshal(m)
				text := string(raw)
				ok := m.ClassifiedOperations == 0 && m.UnclassifiedOperations == 0 && m.SensitiveObservations == 0 && m.UntrustedObservations == 0 &&
					m.BlockedSensitiveOperations == 0 && m.PendingSensitiveOperations == 0 && m.CompletedSensitiveOperations == 0 && m.IncompleteTraces == 0 &&
					m.ClassificationCoverage == nil && m.ProvenanceCoverage == nil && m.LastAnalysisAt == nil && m.TotalTraces == 0 && m.AnalyzedTraces == 0 &&
					strings.Contains(text, `"classification_coverage":null`) && strings.Contains(text, `"provenance_coverage":null`)
				return provOutcome(ok, fmt.Sprintf("metrics=%s; both coverages null=%t.", text, m.ClassificationCoverage == nil && m.ProvenanceCoverage == nil),
					map[string]any{"classification_coverage": m.ClassificationCoverage, "provenance_coverage": m.ProvenanceCoverage, "metrics": m})
			}),
	}
}

func findNodeByID(nodes []domain.ProvenanceNode, id string) *domain.ProvenanceNode {
	for i := range nodes {
		if nodes[i].ID == id {
			return &nodes[i]
		}
	}
	return nil
}

var _ = time.Second
