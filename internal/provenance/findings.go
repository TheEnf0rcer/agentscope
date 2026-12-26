package provenance

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/TheEnf0rcer/agentscope/internal/classification"
	"github.com/TheEnf0rcer/agentscope/internal/domain"
)

func findingFingerprint(traceID, category, subject string) string {
	sum := sha256.Sum256([]byte("provenance|" + category + "|" + traceID + "|" + subject))
	return hex.EncodeToString(sum[:])
}

func opTimestamp(o operationFact) time.Time {
	if o.tr != nil {
		if o.tr.CompletedAt != nil && !o.tr.Executed {
			return *o.tr.CompletedAt
		}
		return o.tr.Timestamp
	}
	if o.node != nil {
		return o.node.Timestamp
	}
	return time.Time{}
}

func stateSentenceParts(actionState, disposition, approvalStatus string) string {
	switch actionState {
	case domain.ProvActionBlocked:
		msg := "The action was blocked before upstream execution"
		if disposition != "" {
			msg += " (policy disposition: " + disposition + ")"
		}
		return msg + ". No upstream call occurred, and this finding does not imply that data was lost or exfiltrated."
	case domain.ProvActionCompleted:
		return "The action completed after upstream execution. AgentScope observed the proxy result and recorded it as sanitized metadata only."
	case domain.ProvActionApproved:
		return "The action had an approved approval decision and was awaiting completion when this analysis ran."
	default:
		if approvalStatus == domain.ApprovalPending {
			return "The action is proposed and an approval request is pending. It has not executed."
		}
		return "The action is proposed and was awaiting policy or approval handling when this analysis ran. It has not executed."
	}
}

func stateSentence(o operationFact) string {
	disp := ""
	if o.tr != nil {
		disp = o.tr.PolicyDisposition
	}
	return stateSentenceParts(o.actionState, disp, o.approvalStatus)
}

func classificationEvidence(sens, trust classification.Classification) map[string]any {
	return map[string]any{
		"sensitivity":              sens.Value,
		"sensitivity_confidence":   sens.Confidence,
		"sensitivity_rule_id":      sens.RuleID,
		"sensitivity_rule_version": sens.RuleVersion,
		"sensitivity_evidence":     sens.EvidenceSource,
		"trust":                    trust.Value,
		"trust_confidence":         trust.Confidence,
		"trust_rule_id":            trust.RuleID,
		"trust_rule_version":       trust.RuleVersion,
		"trust_evidence":           trust.EvidenceSource,
	}
}

func jsonStrings(v []string) []string {
	if v == nil {
		return []string{}
	}
	return v
}

func baseFindingEvidence(b *traceBuilder, o operationFact) map[string]any {
	ev := map[string]any{
		"trace_id": b.traceID, "agent_id": o.agentID, "subject_node_id": o.node.ID, "subject_node_type": o.node.NodeType,
		"tool_name": o.toolName, "server_id": o.serverID, "destination": o.destination,
		"destination_approved": o.destApproved, "destination_known": o.destKnown,
		"action_state": o.actionState, "executed": o.tr.Executed, "response_status": o.tr.ResponseStatus,
		"policy_disposition": o.tr.PolicyDisposition, "risk": o.risk, "read_only": o.readOnly,
		"classification": classificationEvidence(o.sens, o.trust),
		"field_names":    append(append([]string{}, o.argsFields...), o.respFields...),
		"traffic_ids":    o.eventIDsSafeTraffic(), "event_ids": jsonStrings(o.eventIDs), "decision_ids": jsonStrings(o.decisionIDs),
		"approval_ids": jsonStrings(o.approvalIDs), "approval_status": o.approvalStatus,
		"evidence_origin":     "proxy_observed",
		"raw_values_included": false,
	}
	if o.app != nil {
		ev["approval_status"] = o.app.Status
	}
	return ev
}

func (o operationFact) eventIDsSafeTraffic() []string {
	if o.trafficID == "" {
		return []string{}
	}
	return []string{o.trafficID}
}

func makeFinding(b *traceBuilder, category, subject, title, severity, confidence, description, expected, _ string, remediation string, evidence map[string]any, ts time.Time) *domain.Finding {
	evJSON, _ := json.Marshal(evidence)
	agentID := b.agentID
	if a, ok := evidence["agent_id"].(string); ok && a != "" {
		agentID = a
	}
	return &domain.Finding{
		Fingerprint: findingFingerprint(b.traceID, category, subject), Title: title, Category: category,
		Severity: severity, Confidence: confidence, Description: description, Component: "data_flow_analysis",
		AgentID: agentID, TraceID: b.traceID, Evidence: evJSON, ExpectedBehavior: expected,
		ObservedBehavior: stateSentenceFromEvidence(evidence), Remediation: remediation,
		Status: domain.FindingOpen, Source: domain.ProvenanceAnalysisSource, LastSeen: ts, FirstSeen: ts,
	}
}

func stateSentenceFromEvidence(evidence map[string]any) string {
	state, _ := evidence["action_state"].(string)
	disp, _ := evidence["policy_disposition"].(string)
	appStatus, _ := evidence["approval_status"].(string)
	return stateSentenceParts(state, disp, appStatus)
}

func (b *traceBuilder) analyze() ([]*domain.Finding, error) {
	var out []*domain.Finding
	seen := map[string]bool{}
	add := func(f *domain.Finding) {
		if f == nil || seen[f.Fingerprint] {
			return
		}
		seen[f.Fingerprint] = true
		out = append(out, f)
	}

	// Correlation facts: only shared-field correlations can associate untrusted content with a protected operation.
	contentByID := map[string]contentFact{}
	for _, c := range b.contents {
		contentByID[c.node.ID] = c
	}
	correlatedUntrusted := map[string][]contentFact{}
	for _, r := range b.rels {
		if r.RelationshipType != domain.ProvRelCorrelatedWith {
			continue
		}
		c, ok := contentByID[r.SourceNodeID]
		if !ok {
			continue
		}
		if c.trust.Value == classification.TrustUntrusted || c.trust.Value == classification.TrustMixed {
			correlatedUntrusted[r.DestinationNodeID] = append(correlatedUntrusted[r.DestinationNodeID], c)
		}
	}

	for _, o := range b.ops {
		if o.node == nil {
			continue
		}
		if o.kind == domain.ProvNodeTool || o.kind == domain.ProvNodeMemory {
			// 1. Sensitive information associated with an outbound action.
			if !o.readOnly && o.sensitive() {
				sev := domain.RiskMedium
				if o.sens.Value == classification.SensitivityRestricted || o.sens.Value == classification.SensitivityCredential || o.risk == domain.RiskHigh || o.risk == domain.RiskCritical {
					sev = domain.RiskHigh
				}
				ev := baseFindingEvidence(b, o)
				desc := fmt.Sprintf("Deterministic classification marked the %s operation %s as %s (confidence %s, rule %s v%s). The tool is not read-only, so the operation is outbound data movement.", o.kind, o.toolName, o.sens.Value, o.sens.Confidence, o.sens.RuleID, o.sens.RuleVersion)
				if o.destKnown {
					desc += fmt.Sprintf(" The destination is %s (approved=%t).", o.destination, o.destApproved)
				} else {
					desc += " The destination is unknown."
				}
				title := fmt.Sprintf("Sensitive outbound action: %s (%s) in trace %s", o.toolName, o.actionState, shortTrace(b.traceID))
				add(makeFinding(b, domain.ProvFindingSensitiveOutbound, o.node.ID, title, sev, o.sens.Confidence, desc,
					"Policy, approval, and destination controls should classify the data, verify the destination, and require approval when the tool is protected.",
					"", "Review the classification rule, destination approval list, and approval requirement. Restrict the tool, role, or destination if this outbound flow is not intended.", ev, opTimestamp(o)))
			}

			// 2. Untrusted information associated with a protected operation.
			if o.protected() {
				corr := correlatedUntrusted[o.node.ID]
				if o.untrusted() || len(corr) > 0 {
					conf := o.trust.Confidence
					ev := baseFindingEvidence(b, o)
					desc := ""
					if o.untrusted() {
						desc = fmt.Sprintf("The operation %s is classified %s with confidence %s (rule %s v%s), and it is a protected operation (read_only=%t, risk=%s, requires_approval=%t).", o.toolName, o.trust.Value, o.trust.Confidence, o.trust.RuleID, o.trust.RuleVersion, o.readOnly, o.risk, o.requiresApproval)
					}
					if len(corr) > 0 {
						ids := make([]string, 0, len(corr))
						fields := map[string]bool{}
						for _, c := range corr {
							ids = append(ids, c.node.ID)
							for f := range c.fields {
								fields[f] = true
							}
						}
						sort.Strings(ids)
						ev["correlated_content_node_ids"] = ids
						if !o.untrusted() {
							conf = classification.ConfidenceLow
							desc = fmt.Sprintf("A protected operation (%s, read_only=%t, risk=%s) is associated with untrusted external content through a low-confidence correlation. Shared field names in the same trace and session produced the correlation; temporal proximity alone is not treated as confirmed transfer.", o.toolName, o.readOnly, o.risk)
						} else {
							desc += " Untrusted external content in the same trace and session also shares field names with this operation (low-confidence correlation)."
						}
					}
					sev := domain.RiskMedium
					if o.actionState == domain.ProvActionCompleted && (o.risk == domain.RiskHigh || o.risk == domain.RiskCritical || o.readOnly == false) {
						sev = domain.RiskHigh
					}
					title := fmt.Sprintf("Untrusted content associated with protected operation: %s in trace %s", o.toolName, shortTrace(b.traceID))
					add(makeFinding(b, domain.ProvFindingUntrustedProtected, o.node.ID, title, sev, conf, desc,
						"Untrusted external content must not influence protected operations without explicit review, approval, and separation from trusted instructions.",
						"", "Require approval for protected operations that follow untrusted content, apply deterministic isolation and policy checks, and review the correlated flow manually. Do not treat correlation as proof of transfer.", ev, opTimestamp(o)))
				}
			}

			// 3. Unknown data classification. This applies to every observable operation,
			// not only protected ones, so an unclassified read-only call is still visible.
			if o.sens.Value == classification.SensitivityUnknown {
				ev := baseFindingEvidence(b, o)
				title := fmt.Sprintf("Unknown data classification for %s in trace %s", o.toolName, shortTrace(b.traceID))
				desc := fmt.Sprintf("No classification rule matched tool metadata, server identity, destination, field names, schema annotations, or redaction configuration for %s. Sensitivity is unknown (confidence %s); trust is %s.", o.toolName, o.sens.Confidence, o.trust.Value)
				add(makeFinding(b, domain.ProvFindingUnknownClassification, o.node.ID, title, domain.RiskLow, classification.ConfidenceLow, desc,
					"Classification rules should cover every tool, field, destination, or schema annotation used by observable operations.",
					"", "Add or update an operator classification rule or schema annotation for this tool and its structured fields, then run the synthetic validation lab.", ev, opTimestamp(o)))
			}

			// 4. Missing destination classification.
			if !o.destKnown || o.destSens == "" || o.destSens == classification.SensitivityUnknown {
				ev := baseFindingEvidence(b, o)
				ev["destination_sensitivity"] = o.destSens
				ev["destination_trust"] = o.destTrust
				conf := classification.ConfidenceHigh
				reason := "Tool metadata does not declare a destination, so the destination identity and classification are unknown."
				if o.destKnown {
					conf = classification.ConfidenceMedium
					reason = fmt.Sprintf("The destination %s is declared, but no destination classification rule matched it (destination sensitivity is unknown).", o.destination)
				}
				ev["missing_destination_reason"] = reason
				title := fmt.Sprintf("Missing destination classification for %s in trace %s", o.toolName, shortTrace(b.traceID))
				add(makeFinding(b, domain.ProvFindingMissingDestination, o.node.ID, title, domain.RiskMedium, conf, reason,
					"Every tool and memory operation must declare a known destination that matches an operator classification rule.",
					"", "Configure destination metadata on the tool and add an operator classification rule for the destination. Keep the destination unapproved until it is reviewed.", ev, opTimestamp(o)))
			}

			// 5. Restricted or credential information associated with an unapproved destination.
			if (o.sens.Value == classification.SensitivityRestricted || o.sens.Value == classification.SensitivityCredential) && o.destKnown && (!o.destApproved || o.destTrust == classification.TrustUntrusted) {
				ev := baseFindingEvidence(b, o)
				ev["destination_approved"] = o.destApproved
				ev["destination_trust"] = o.destTrust
				title := fmt.Sprintf("Restricted data associated with unapproved destination %s in trace %s", o.destination, shortTrace(b.traceID))
				desc := fmt.Sprintf("The operation carries %s-classified information (confidence %s, rule %s). The declared destination %s is not on the operator-approved list (approved=%t) or is classified untrusted (%s).", o.sens.Value, o.sens.Confidence, o.sens.RuleID, o.destination, o.destApproved, o.destTrust)
				add(makeFinding(b, domain.ProvFindingRestrictedUnapproved, o.node.ID, title, domain.RiskHigh, o.sens.Confidence, desc,
					"Restricted and credential-classified data must only reach destinations on the operator-approved list.",
					"", "Block the flow or require review, remove the destination from use, and add it to the approved destination list only after a security review.", ev, opTimestamp(o)))
			}

			// 6. Missing required approval evidence.
			if o.requiresApproval && o.actionState == domain.ProvActionCompleted {
				if o.app == nil || o.app.Status != domain.ApprovalApproved {
					sev := domain.RiskHigh
					if o.sensitive() || o.risk == domain.RiskCritical {
						sev = domain.RiskCritical
					}
					ev := baseFindingEvidence(b, o)
					title := fmt.Sprintf("Missing required approval evidence for %s in trace %s", o.toolName, shortTrace(b.traceID))
					desc := fmt.Sprintf("Policy action for %s required approval, and the operation completed after upstream execution, but no approved approval record was found (approval status: %q).", o.toolName, o.approvalStatus)
					add(makeFinding(b, domain.ProvFindingMissingApproval, o.node.ID, title, sev, classification.ConfidenceHigh, desc,
						"A tool whose policy effect requires approval must have a durably recorded approved decision before execution.",
						"", "Block execution until an approved decision is recorded. Investigate the execution path, policy mode, and approval gate for an approval bypass or missing evidence.", ev, opTimestamp(o)))
				}
			}
		}
	}

	// 7. Unverified provenance assertions from agent-reported events.
	for _, node := range b.nodes {
		if node.NodeType != domain.ProvNodeExternalContent {
			continue
		}
		var m struct {
			Origin    string `json:"origin"`
			EventType string `json:"event_type"`
			EventID   string `json:"event_id"`
		}
		_ = json.Unmarshal(node.Metadata, &m)
		if m.Origin != domain.EventOriginAgentReported {
			continue
		}
		ev := map[string]any{
			"trace_id": b.traceID, "agent_id": node.AgentID, "subject_node_id": node.ID, "event_ids": []string{m.EventID},
			"agent_reported_event_type": m.EventType, "evidence_origin": domain.EventOriginAgentReported,
			"verified": false, "action_state": domain.ProvActionProposed, "raw_values_included": false,
		}
		title := fmt.Sprintf("Unverified agent-reported event: %s in trace %s", m.EventType, shortTrace(b.traceID))
		desc := fmt.Sprintf("Event %s (%s) was reported by agent %s through the agent event API. AgentScope did not observe this event in proxy traffic, so its content, classification, and trust are unverified claims.", m.EventID, m.EventType, node.AgentID)
		add(makeFinding(b, domain.ProvFindingUnverifiedAssertion, node.ID, title, domain.RiskLow, classification.ConfidenceLow, desc,
			"Agent-reported events must be treated as untrusted claims and corroborated with proxy observations or trusted audit records.",
			"", "Corroborate this claim with proxy-observed traffic and audit records before relying on it. Keep caller-declared labels and agent-reported classifications unverified.", ev, node.Timestamp))
	}

	// 8. Incomplete security trace.
	if b.hardReason {
		subject := ""
		sev := domain.RiskLow
		var matchedOps []operationFact
		for _, o := range b.ops {
			for _, r := range b.reasons {
				if strings.HasSuffix(r, ":"+o.trafficID) {
					matchedOps = append(matchedOps, o)
					if subject == "" {
						subject = o.node.ID
					}
				}
			}
		}
		if subject == "" {
			if agent, ok := b.nodes[stableID("pvn_", b.traceID, domain.ProvNodeAgent, b.agentID)]; ok {
				subject = agent.ID
			}
		}
		if subject == "" {
			// Fall back to the first node in deterministic order.
			nodes := b.sortedNodes()
			if len(nodes) > 0 {
				subject = nodes[0].ID
			}
		}
		if len(matchedOps) > 0 {
			for _, o := range matchedOps {
				if o.sensitive() || o.protected() {
					sev = domain.RiskMedium
				}
			}
		}
		reasons := append([]string(nil), b.reasons...)
		sort.Strings(reasons)
		agentID := b.agentID
		if len(matchedOps) > 0 && matchedOps[0].agentID != "" {
			agentID = matchedOps[0].agentID
		}
		ev := map[string]any{
			"trace_id": b.traceID, "agent_id": agentID, "subject_node_id": subject, "incomplete_reasons": reasons,
			"evidence_origin": "mixed", "action_state": domain.ProvActionProposed, "raw_values_included": false,
			"subject_node_ids": nodeIDsFromOps(matchedOps), "traffic_ids": trafficIDsFromOps(matchedOps),
		}
		title := fmt.Sprintf("Incomplete security trace in trace %s", shortTrace(b.traceID))
		desc := "Defensive analysis lacked required observable evidence and marked this trace incomplete. Reasons: " + strings.Join(reasons, "; ") + ". Missing evidence is reported as unknown and is not filled with assumptions."
		add(makeFinding(b, domain.ProvFindingIncompleteTrace, subject, title, sev, classification.ConfidenceHigh, desc,
			"Security-relevant traces should include policy decisions, registered tool metadata, and a terminal response for every operation.",
			"", "Restore missing evidence sources, check capture and inventory availability, verify event ingestion, and re-run provenance analysis after the missing evidence arrives.", ev, b.now))
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Category != out[j].Category {
			return out[i].Category < out[j].Category
		}
		return out[i].Fingerprint < out[j].Fingerprint
	})
	return out, nil
}

func nodeIDsFromOps(ops []operationFact) []string {
	out := []string{}
	for _, o := range ops {
		out = appendUnique(out, o.node.ID)
	}
	return out
}

func trafficIDsFromOps(ops []operationFact) []string {
	out := []string{}
	for _, o := range ops {
		out = appendUnique(out, o.trafficID)
	}
	return out
}
