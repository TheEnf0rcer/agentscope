package policy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/TheEnf0rcer/agentscope/internal/domain"
)

// ToolMeta is the inventory metadata the permission matrix uses for a tool row.
// The matrix never calls upstream tools and never parses meaning from tool names.
type ToolMeta struct {
	ServerID    string
	Name        string
	Destination string
	OwnerRisk   string
	ReadOnly    bool
	InputSchema json.RawMessage
}

// Explain computes the effective permission for one registered agent role and one tool
// from a compiled snapshot. It follows the same evaluation order as Evaluate, but it
// treats argument, content-trust, rate-limit, and session-state checks as explicit
// conditions instead of guessing unavailable runtime values.
func Explain(snap *Snapshot, meta ToolMeta, role string) domain.PermissionExplanation {
	if snap == nil {
		return domain.PermissionExplanation{
			State: domain.PermissionUnknown, Decision: domain.PermissionDecisionUnknown,
			Explanation: "No compiled policy snapshot is available.", Conditions: []domain.PermissionCondition{},
		}
	}
	p := snap.Policy
	role = strings.TrimSpace(role)
	cond := []domain.PermissionCondition{}
	unknown := func(explanation string) domain.PermissionExplanation {
		return domain.PermissionExplanation{
			State: domain.PermissionUnknown, Decision: domain.PermissionDecisionUnknown, PolicyEffect: domain.PermissionDecisionUnknown,
			Rule: "roles", Explanation: explanation, Conditions: cond, Role: role, PolicyVersion: snap.Hash, PolicyMode: p.Mode,
		}
	}
	if role == "" {
		return unknown("No policy role is assigned to this agent, so its permissions cannot be resolved.")
	}
	if _, ok := p.Roles[role]; !ok {
		return unknown(fmt.Sprintf("Assigned role %q is not defined in the active policy. Assign a valid role or reload a policy that defines it.", role))
	}
	rp := p.Roles[role]
	tool := meta.Name
	rule, hasRule := p.ToolRules[tool]
	risk := domain.MaxRisk(p.DefaultRisk, domain.NormalizeRisk(meta.OwnerRisk, ""))
	if hasRule && rule.Risk != "" {
		risk = domain.MaxRisk(risk, rule.Risk)
	}
	readOnly := meta.ReadOnly || (hasRule && rule.ReadOnly)

	finish := func(state, decision, effect, ruleText, explanation string) domain.PermissionExplanation {
		res := domain.PermissionExplanation{
			State: state, Decision: decision, PolicyEffect: effect, Rule: ruleText, Explanation: explanation,
			Conditions: cond, Role: role, PolicyVersion: snap.Hash, PolicyMode: p.Mode,
		}
		applyMatrixMode(p.Mode, &res)
		return res
	}
	deny := func(code, explanation, ruleText string) domain.PermissionExplanation {
		return finish(domain.PermissionDenied, domain.PermissionDecisionDeny, domain.EffectDeny, ruleText, explanation)
	}

	if len(p.Sessions.AllowedRoles) > 0 && !contains(p.Sessions.AllowedRoles, role) {
		return deny("session_role_not_allowed", fmt.Sprintf("Role %q is not allowed to start or use a session under sessions.allowed_roles.", role), "sessions.allowed_roles")
	}
	if matchAny(p.Tools.Deny, tool) {
		return deny("explicit_deny", fmt.Sprintf("Tool %q is explicitly denied by tools.deny.", tool), "tools.deny: "+matchingPattern(p.Tools.Deny, tool))
	}
	if matchAny(rp.Deny, tool) {
		return deny("explicit_deny", fmt.Sprintf("Tool %q is explicitly denied for role %q.", tool, role), "roles."+role+".deny: "+matchingPattern(rp.Deny, tool))
	}
	if len(p.Tools.Allow) > 0 && !matchAny(p.Tools.Allow, tool) {
		return deny("tool_not_allowlisted", fmt.Sprintf("Tool %q is not listed in tools.allow. Unknown and unexpected tools are denied by default.", tool), "tools.allow")
	}
	if !matchAny(rp.Allow, tool) {
		return deny("role_not_allowed", fmt.Sprintf("Role %q is not allowed to use tool %q.", role, tool), "roles."+role+".allow")
	}
	dest := meta.Destination
	if hasRule && rule.Destination != "" {
		dest = rule.Destination
	}
	if matchAny(p.Destinations.Denied, dest) {
		return deny("destination_denied", fmt.Sprintf("Destination %q is denied by destinations.denied.", dest), "destinations.denied: "+matchingPattern(p.Destinations.Denied, dest))
	}
	if len(p.Destinations.Allowed) > 0 && !matchAny(p.Destinations.Allowed, dest) {
		msg := fmt.Sprintf("Destination %q is not in destinations.allowed.", dest)
		if dest == "" {
			msg = "Tool has no declared destination and destinations.allowed is enforced."
		}
		return deny("destination_denied", msg, "destinations.allowed")
	}
	if p.ReadOnly && !readOnly {
		return deny("read_only_mode", fmt.Sprintf("Global read-only mode is active and tool %q is not owner-marked read-only.", tool), "read_only")
	}

	// Runtime conditions. The policy needs values that are not available without a call.
	if hasRule && len(rule.ParameterSchema) > 0 {
		cond = append(cond, domain.PermissionCondition{
			Code: "arguments_schema", Description: fmt.Sprintf("Arguments must match tool_rules.%s.parameter_schema.", tool), EffectIfUnmet: domain.EffectDeny,
		})
	}
	if trimmed := bytes.TrimSpace(meta.InputSchema); len(trimmed) > 0 && !bytes.Equal(trimmed, []byte("{}")) && !bytes.Equal(trimmed, []byte("null")) {
		if _, err := CompileSchemaRaw(trimmed, "matrix:"+meta.ServerID+":"+tool); err != nil {
			return deny("invalid_parameters", "Tool input schema cannot be validated safely: "+compactErr(err), "input_schema")
		}
		cond = append(cond, domain.PermissionCondition{
			Code: "advertised_input_schema", Description: "Arguments must match the advertised tool input schema.", EffectIfUnmet: domain.EffectDeny,
		})
	}
	if hasRule && rule.SessionBinding != "" {
		cond = append(cond, domain.PermissionCondition{
			Code: "session_binding", Description: fmt.Sprintf("Argument %q must equal the calling session id; cross-session access is denied.", rule.SessionBinding), EffectIfUnmet: domain.EffectDeny,
		})
	}
	if contains(p.MemoryGuard.Tools, tool) && tool != "" && len(p.MemoryGuard.ProtectedPrefixes) > 0 {
		keyField := p.MemoryGuard.KeyField
		if keyField == "" {
			keyField = "key"
		}
		cond = append(cond, domain.PermissionCondition{
			Code:          "memory_guard",
			Description:   fmt.Sprintf("Argument %q must not use a protected prefix (%s).", keyField, strings.Join(p.MemoryGuard.ProtectedPrefixes, ", ")),
			EffectIfUnmet: domain.EffectDeny,
		})
	}
	if p.UntrustedContent.AppliesTo == "all_tools" || !readOnly {
		cond = append(cond, domain.PermissionCondition{
			Code:          "untrusted_content",
			Description:   fmt.Sprintf("Untrusted content (marked untrusted or matching configured patterns) triggers %s for this tool.", p.UntrustedContent.Action),
			EffectIfUnmet: p.UntrustedContent.Action,
		})
	}
	if lim, ok := p.RateLimits.PerTool[tool]; ok && lim.MaxCalls > 0 {
		cond = append(cond, domain.PermissionCondition{
			Code:          "rate_limit_per_tool",
			Description:   fmt.Sprintf("Tool %q has a rate limit of %d calls per %ds per session.", tool, lim.MaxCalls, lim.WindowSeconds),
			EffectIfUnmet: domain.EffectDeny,
		})
	}
	if def := p.RateLimits.Default; def.MaxCalls > 0 {
		cond = append(cond, domain.PermissionCondition{
			Code:          "rate_limit_default",
			Description:   fmt.Sprintf("Session rate limit of %d calls per %ds applies.", def.MaxCalls, def.WindowSeconds),
			EffectIfUnmet: domain.EffectDeny,
		})
	}
	if p.Budgets.MaxSessionSeconds > 0 {
		cond = append(cond, domain.PermissionCondition{
			Code:          "session_duration",
			Description:   fmt.Sprintf("Session age must stay within %ds.", p.Budgets.MaxSessionSeconds),
			EffectIfUnmet: domain.EffectDeny,
		})
	}
	if hasRule && rule.MaxCallsPerSession > 0 {
		cond = append(cond, domain.PermissionCondition{
			Code:          "tool_budget",
			Description:   fmt.Sprintf("Tool %q has a per-session budget of %d calls.", tool, rule.MaxCallsPerSession),
			EffectIfUnmet: domain.EffectDeny,
		})
	}
	if p.Budgets.MaxToolCallsPerSession > 0 {
		cond = append(cond, domain.PermissionCondition{
			Code:          "session_budget",
			Description:   fmt.Sprintf("Session has a budget of %d tool calls.", p.Budgets.MaxToolCallsPerSession),
			EffectIfUnmet: domain.EffectDeny,
		})
	}
	if p.Budgets.MaxDistinctToolsPerSession > 0 {
		cond = append(cond, domain.PermissionCondition{
			Code:          "distinct_tool_budget",
			Description:   fmt.Sprintf("Session may use at most %d distinct tools.", p.Budgets.MaxDistinctToolsPerSession),
			EffectIfUnmet: domain.EffectDeny,
		})
	}

	var effect, ruleText, explanation string
	switch {
	case (hasRule && rule.RequireApproval) || matchAny(p.Approval.Tools, tool):
		effect = domain.EffectRequireApproval
		ruleText = approvalRule(p, tool, hasRule && rule.RequireApproval)
		explanation = fmt.Sprintf("Tool %q requires human approval before it can run.", tool)
	case contains(p.Approval.RiskLevels, risk):
		effect = domain.EffectRequireApproval
		ruleText = "approval.risk_levels: " + risk
		explanation = fmt.Sprintf("Tool %q has risk level %q, which requires human approval.", tool, risk)
	default:
		effect = domain.EffectAllow
		ruleText = "role: " + role
		explanation = fmt.Sprintf("Tool %q is allowed for role %q by the active policy.", tool, role)
	}

	if len(cond) > 0 {
		codes := make([]string, 0, len(cond))
		for _, c := range cond {
			codes = append(codes, c.Code)
		}
		base := fmt.Sprintf("If the listed conditions pass: %s Otherwise the result can be deny or require approval as listed. Conditions: %s.", explanation, strings.Join(codes, ", "))
		return finish(domain.PermissionConditional, effect, effect, ruleText, base)
	}
	switch effect {
	case domain.EffectRequireApproval:
		return finish(domain.PermissionApprovalRequired, domain.PermissionDecisionRequireApproval, effect, ruleText, explanation)
	default:
		return finish(domain.PermissionAllowed, domain.PermissionDecisionAllow, effect, ruleText, explanation)
	}
}

// applyMatrixMode converts a raw policy verdict into the effective decision for the
// active policy mode and appends a clear note when the mode changes the result.
func applyMatrixMode(mode string, res *domain.PermissionExplanation) {
	if res.State == domain.PermissionUnknown {
		return
	}
	switch mode {
	case domain.ModeObserve:
		raw := res.PolicyEffect
		res.Decision = domain.PermissionDecisionAllow
		res.State = domain.PermissionAllowed
		if raw == domain.EffectAllow {
			res.Explanation += " Policy mode is observe: conditions are recorded for information and not enforced."
		} else {
			res.Explanation += " Policy mode is observe: the policy would " + raw + " this call, but it is recorded and allowed."
		}
	case domain.ModeRequireApprove:
		if res.PolicyEffect == domain.EffectAllow {
			res.Decision = domain.PermissionDecisionRequireApproval
			res.Rule = "mode: require_approval"
			if res.State != domain.PermissionConditional {
				res.State = domain.PermissionApprovalRequired
			}
			res.Explanation += " Policy mode is require_approval: every call that is not denied needs human approval."
		}
	}
}
