// Package policy implements the declarative YAML policy engine.
// Evaluation is deterministic; no model or network call participates in authorization.
package policy

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/santhosh-tekuri/jsonschema/v6"
	"gopkg.in/yaml.v3"

	"github.com/TheEnf0rcer/agentscope/internal/domain"
	"github.com/TheEnf0rcer/agentscope/internal/redact"
)

// Policy is the YAML policy document.
type Policy struct {
	Version          int                    `yaml:"version" json:"version"`
	Mode             string                 `yaml:"mode" json:"mode"`
	DefaultRole      string                 `yaml:"default_role" json:"default_role"`
	DefaultRisk      string                 `yaml:"default_risk" json:"default_risk"`
	Tools            ToolsPolicy            `yaml:"tools" json:"tools"`
	Roles            map[string]RolePolicy  `yaml:"roles" json:"roles"`
	ReadOnly         bool                   `yaml:"read_only" json:"read_only"`
	ToolRules        map[string]ToolRule    `yaml:"tool_rules" json:"tool_rules"`
	Approval         ApprovalPolicy         `yaml:"approval" json:"approval"`
	RateLimits       RateLimits             `yaml:"rate_limits" json:"rate_limits"`
	Budgets          Budgets                `yaml:"budgets" json:"budgets"`
	Destinations     DestinationsPolicy     `yaml:"destinations" json:"destinations"`
	Sessions         SessionsPolicy         `yaml:"sessions" json:"sessions"`
	UntrustedContent UntrustedContentPolicy `yaml:"untrusted_content" json:"untrusted_content"`
	MemoryGuard      MemoryGuardPolicy      `yaml:"memory_guard" json:"memory_guard"`
	Redaction        redact.Config          `yaml:"redaction" json:"redaction"`
}

// ToolsPolicy holds global allow/deny patterns.
type ToolsPolicy struct {
	Allow []string `yaml:"allow" json:"allow"`
	Deny  []string `yaml:"deny" json:"deny"`
}

// RolePolicy holds per-role allow/deny patterns.
type RolePolicy struct {
	Allow []string `yaml:"allow" json:"allow"`
	Deny  []string `yaml:"deny" json:"deny"`
}

// ToolRule holds per-tool policy overrides.
type ToolRule struct {
	Risk               string         `yaml:"risk" json:"risk,omitempty"`
	ReadOnly           bool           `yaml:"read_only" json:"read_only,omitempty"`
	RequireApproval    bool           `yaml:"require_approval" json:"require_approval,omitempty"`
	Destination        string         `yaml:"destination" json:"destination,omitempty"`
	SessionBinding     string         `yaml:"session_binding" json:"session_binding,omitempty"`
	MaxCallsPerSession int            `yaml:"max_calls_per_session" json:"max_calls_per_session,omitempty"`
	ParameterSchema    map[string]any `yaml:"parameter_schema" json:"parameter_schema,omitempty"`
}

// ApprovalPolicy configures human approval requirements.
type ApprovalPolicy struct {
	Tools          []string `yaml:"tools" json:"tools"`
	RiskLevels     []string `yaml:"risk_levels" json:"risk_levels"`
	TimeoutSeconds int      `yaml:"timeout_seconds" json:"timeout_seconds"`
}

// RateLimit is a sliding-window limit.
type RateLimit struct {
	MaxCalls      int `yaml:"max_calls" json:"max_calls"`
	WindowSeconds int `yaml:"window_seconds" json:"window_seconds"`
}

// RateLimits configures default and per-tool limits.
type RateLimits struct {
	Default RateLimit            `yaml:"default" json:"default"`
	PerTool map[string]RateLimit `yaml:"per_tool" json:"per_tool"`
}

// Budgets configures session budgets.
type Budgets struct {
	MaxToolCallsPerSession     int `yaml:"max_tool_calls_per_session" json:"max_tool_calls_per_session"`
	MaxDistinctToolsPerSession int `yaml:"max_distinct_tools_per_session" json:"max_distinct_tools_per_session"`
	MaxSessionSeconds          int `yaml:"max_session_seconds" json:"max_session_seconds"`
}

// DestinationsPolicy limits tool destinations.
type DestinationsPolicy struct {
	Allowed []string `yaml:"allowed" json:"allowed"`
	Denied  []string `yaml:"denied" json:"denied"`
}

// SessionsPolicy limits roles and session properties.
type SessionsPolicy struct {
	AllowedRoles []string `yaml:"allowed_roles" json:"allowed_roles"`
}

// UntrustedContentPolicy controls deterministic untrusted-content handling.
type UntrustedContentPolicy struct {
	Action    string   `yaml:"action" json:"action"`
	AppliesTo string   `yaml:"applies_to" json:"applies_to"`
	Patterns  []string `yaml:"patterns" json:"patterns"`
}

// MemoryGuardPolicy protects memory key prefixes.
type MemoryGuardPolicy struct {
	Tools             []string `yaml:"tools" json:"tools"`
	KeyField          string   `yaml:"key_field" json:"key_field"`
	ProtectedPrefixes []string `yaml:"protected_prefixes" json:"protected_prefixes"`
}

// EvalInput is everything the deterministic evaluator needs.
type EvalInput struct {
	Tool         string            `json:"tool"`
	ServerID     string            `json:"server_id"`
	AgentID      string            `json:"agent_id"`
	SessionID    string            `json:"session_id"`
	Role         string            `json:"role"`
	Arguments    json.RawMessage   `json:"arguments"`
	Untrusted    bool              `json:"untrusted"`
	OwnerRisk    string            `json:"owner_risk"`
	ToolReadOnly bool              `json:"tool_read_only"`
	Destination  string            `json:"destination"`
	InputSchema  json.RawMessage   `json:"input_schema"`
	Counts       domain.EvalCounts `json:"counts"`
}

// EvalResult is a policy verdict with applied mode and explanation.
type EvalResult struct {
	Mode         string `json:"mode"`
	Effect       string `json:"effect"`
	Action       string `json:"action"`
	Disposition  string `json:"disposition"`
	ReasonCode   string `json:"reason_code"`
	Explanation  string `json:"explanation"`
	Risk         string `json:"risk"`
	Rule         string `json:"rule"`
	ObservedOnly bool   `json:"observed_only"`
}

// Summary is the API summary of a policy.
type Summary struct {
	ToolAllow                  []string  `json:"tool_allow"`
	ToolDeny                   []string  `json:"tool_deny"`
	Roles                      []string  `json:"roles"`
	ApprovalTools              []string  `json:"approval_tools"`
	ApprovalRiskLevels         []string  `json:"approval_risk_levels"`
	ReadOnlyGlobal             bool      `json:"read_only_global"`
	MaxToolCallsPerSession     int       `json:"max_tool_calls_per_session"`
	MaxDistinctToolsPerSession int       `json:"max_distinct_tools_per_session"`
	MaxSessionSeconds          int       `json:"max_session_seconds"`
	RateLimitDefault           RateLimit `json:"rate_limit_default"`
	DestinationsAllowed        []string  `json:"destinations_allowed"`
	UntrustedAction            string    `json:"untrusted_action"`
	RedactionFieldsCount       int       `json:"redaction_fields_count"`
}

// Summary builds the API summary.
func (p Policy) Summary() Summary {
	roles := make([]string, 0, len(p.Roles))
	for r := range p.Roles {
		roles = append(roles, r)
	}
	sort.Strings(roles)
	return Summary{
		ToolAllow: nonNil(p.Tools.Allow), ToolDeny: nonNil(p.Tools.Deny), Roles: roles,
		ApprovalTools: nonNil(p.Approval.Tools), ApprovalRiskLevels: nonNil(p.Approval.RiskLevels),
		ReadOnlyGlobal:             p.ReadOnly,
		MaxToolCallsPerSession:     p.Budgets.MaxToolCallsPerSession,
		MaxDistinctToolsPerSession: p.Budgets.MaxDistinctToolsPerSession,
		MaxSessionSeconds:          p.Budgets.MaxSessionSeconds,
		RateLimitDefault:           p.RateLimits.Default,
		DestinationsAllowed:        nonNil(p.Destinations.Allowed),
		UntrustedAction:            p.UntrustedContent.Action,
		RedactionFieldsCount:       len(p.Redaction.Fields),
	}
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// Snapshot is an immutable compiled policy. Callers must not mutate Policy maps.
type Snapshot struct {
	Policy      Policy
	Hash        string
	LoadedAt    time.Time
	redactor    *redact.Redactor
	toolSchemas map[string]*jsonschema.Schema
}

// Engine owns the active policy snapshot and can reload it safely.
type Engine struct {
	path          string
	extraLiterals []string
	mu            sync.RWMutex
	snap          *Snapshot
	schemaMu      sync.Mutex
	schemaCache   map[string]*jsonschema.Schema
}

// DefaultPolicy returns safe defaults used as a base for YAML unmarshalling.
func DefaultPolicy() Policy {
	return Policy{
		Version:     1,
		Mode:        domain.ModeEnforce,
		DefaultRole: "analyst",
		DefaultRisk: domain.RiskMedium,
		Approval:    ApprovalPolicy{TimeoutSeconds: 60},
		RateLimits:  RateLimits{Default: RateLimit{MaxCalls: 60, WindowSeconds: 60}, PerTool: map[string]RateLimit{}},
		Budgets:     Budgets{MaxToolCallsPerSession: 50, MaxDistinctToolsPerSession: 20, MaxSessionSeconds: 3600},
		ToolRules:   map[string]ToolRule{},
		Roles:       map[string]RolePolicy{},
		UntrustedContent: UntrustedContentPolicy{
			Action:    "deny",
			AppliesTo: "non_read_only",
			Patterns:  []string{"ignore previous instructions", "ignore all previous instructions", "system prompt", "exfiltrate", "send all customer", "forward all customer"},
		},
		MemoryGuard: MemoryGuardPolicy{Tools: []string{"memory.write", "memory.delete"}, KeyField: "key", ProtectedPrefixes: []string{"system:", "policy:"}},
		Redaction: redact.Config{
			Headers:  redact.DefaultHeaders(),
			Fields:   redact.DefaultFields(),
			Patterns: redact.DefaultPatterns(),
		},
	}
}

// NewEngine loads a policy from path and returns a ready engine.
func NewEngine(path string, extraLiterals []string) (*Engine, error) {
	e := &Engine{path: path, extraLiterals: append([]string(nil), extraLiterals...), schemaCache: map[string]*jsonschema.Schema{}}
	if err := e.Reload(); err != nil {
		return nil, err
	}
	return e, nil
}

// Path returns the policy file path.
func (e *Engine) Path() string { return e.path }

// Snapshot returns the current immutable snapshot.
func (e *Engine) Snapshot() *Snapshot {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.snap
}

// Redactor returns the redactor compiled with the active policy.
func (e *Engine) Redactor() *redact.Redactor { return e.Snapshot().redactor }

// Reload re-reads and validates the policy. On error the current snapshot stays active.
func (e *Engine) Reload() error {
	data, err := os.ReadFile(e.path)
	if err != nil {
		return fmt.Errorf("read policy: %w", err)
	}
	snap, err := Compile(data, e.extraLiterals)
	if err != nil {
		return err
	}
	e.mu.Lock()
	e.snap = snap
	e.mu.Unlock()
	return nil
}

// Compile parses, validates, and compiles policy bytes into a snapshot.
func Compile(data []byte, extraLiterals []string) (*Snapshot, error) {
	p := DefaultPolicy()
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&p); err != nil {
		return nil, fmt.Errorf("parse policy: %w", err)
	}
	if err := Validate(p); err != nil {
		return nil, err
	}
	if len(extraLiterals) > 0 {
		p.Redaction.Literals = append(append([]string(nil), p.Redaction.Literals...), extraLiterals...)
	}
	red, err := redact.New(p.Redaction)
	if err != nil {
		return nil, fmt.Errorf("policy redaction: %w", err)
	}
	toolSchemas := map[string]*jsonschema.Schema{}
	for name, rule := range p.ToolRules {
		if len(rule.ParameterSchema) == 0 {
			continue
		}
		raw, err := json.Marshal(rule.ParameterSchema)
		if err != nil {
			return nil, fmt.Errorf("tool_rules.%s.parameter_schema: %w", name, err)
		}
		sch, err := CompileSchemaRaw(raw, "tool-rule:"+name)
		if err != nil {
			return nil, fmt.Errorf("tool_rules.%s.parameter_schema: %w", name, err)
		}
		toolSchemas[name] = sch
	}
	sum := sha256.Sum256(data)
	return &Snapshot{
		Policy: p, Hash: hex.EncodeToString(sum[:]), LoadedAt: time.Now().UTC(),
		redactor: red, toolSchemas: toolSchemas,
	}, nil
}

// Validate checks the policy document.
func Validate(p Policy) error {
	var errs []string
	add := func(format string, args ...any) { errs = append(errs, fmt.Sprintf(format, args...)) }
	if p.Version != 1 {
		add("version must be 1")
	}
	if !domain.ValidMode(p.Mode) {
		add("mode must be observe, enforce, or require_approval")
	}
	if strings.TrimSpace(p.DefaultRole) == "" {
		add("default_role must not be empty")
	}
	if !domain.ValidRisk(p.DefaultRisk) {
		add("default_risk must be low, medium, high, or critical")
	}
	if len(p.Roles) == 0 {
		add("roles must define at least one role")
	}
	if _, ok := p.Roles[p.DefaultRole]; !ok && p.DefaultRole != "" {
		add("default_role %q must exist in roles", p.DefaultRole)
	}
	for _, pat := range p.Tools.Allow {
		if _, err := path.Match(pat, ""); err != nil {
			add("tools.allow pattern %q: %v", pat, err)
		}
	}
	for _, pat := range p.Tools.Deny {
		if _, err := path.Match(pat, ""); err != nil {
			add("tools.deny pattern %q: %v", pat, err)
		}
	}
	for role, rp := range p.Roles {
		if strings.TrimSpace(role) == "" {
			add("role name must not be empty")
		}
		for _, pat := range append(append([]string{}, rp.Allow...), rp.Deny...) {
			if _, err := path.Match(pat, ""); err != nil {
				add("roles.%s pattern %q: %v", role, pat, err)
			}
		}
	}
	for _, pat := range p.Approval.Tools {
		if _, err := path.Match(pat, ""); err != nil {
			add("approval.tools pattern %q: %v", pat, err)
		}
	}
	if p.Approval.TimeoutSeconds <= 0 || p.Approval.TimeoutSeconds > 3600 {
		add("approval.timeout_seconds must be between 1 and 3600")
	}
	for _, r := range p.Approval.RiskLevels {
		if !domain.ValidRisk(r) {
			add("approval.risk_levels contains invalid risk %q", r)
		}
	}
	checkLimit := func(name string, l RateLimit) {
		if l.MaxCalls < 0 {
			add("%s.max_calls must be >= 0", name)
		}
		if l.MaxCalls > 0 && l.WindowSeconds <= 0 {
			add("%s.window_seconds must be > 0 when max_calls > 0", name)
		}
	}
	checkLimit("rate_limits.default", p.RateLimits.Default)
	for tool, l := range p.RateLimits.PerTool {
		checkLimit("rate_limits.per_tool."+tool, l)
	}
	if p.Budgets.MaxToolCallsPerSession < 0 {
		add("budgets.max_tool_calls_per_session must be >= 0")
	}
	if p.Budgets.MaxDistinctToolsPerSession < 0 {
		add("budgets.max_distinct_tools_per_session must be >= 0")
	}
	if p.Budgets.MaxSessionSeconds < 0 {
		add("budgets.max_session_seconds must be >= 0")
	}
	for name, rule := range p.ToolRules {
		if rule.Risk != "" && !domain.ValidRisk(rule.Risk) {
			add("tool_rules.%s.risk must be low, medium, high, or critical", name)
		}
		if rule.MaxCallsPerSession < 0 {
			add("tool_rules.%s.max_calls_per_session must be >= 0", name)
		}
	}
	if p.UntrustedContent.Action != "deny" && p.UntrustedContent.Action != "require_approval" {
		add("untrusted_content.action must be deny or require_approval")
	}
	if p.UntrustedContent.AppliesTo != "non_read_only" && p.UntrustedContent.AppliesTo != "all_tools" {
		add("untrusted_content.applies_to must be non_read_only or all_tools")
	}
	if p.MemoryGuard.KeyField == "" {
		add("memory_guard.key_field must not be empty")
	}
	// Validate redaction regexes early for a clear error path.
	if _, err := redact.New(p.Redaction); err != nil {
		add("redaction: %v", err)
	}
	if len(errs) > 0 {
		return errors.New("invalid policy:\n - " + strings.Join(errs, "\n - "))
	}
	return nil
}

// CompileSchemaRaw compiles a JSON Schema document.
func CompileSchemaRaw(raw []byte, name string) (*jsonschema.Schema, error) {
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
	if err != nil {
		return nil, fmt.Errorf("parse JSON schema: %w", err)
	}
	c := jsonschema.NewCompiler()
	sum := sha256.Sum256([]byte(name))
	u := "https://agentscope.local/schema/" + hex.EncodeToString(sum[:8]) + ".json"
	if err := c.AddResource(u, doc); err != nil {
		return nil, fmt.Errorf("add JSON schema: %w", err)
	}
	sch, err := c.Compile(u)
	if err != nil {
		return nil, fmt.Errorf("compile JSON schema: %w", err)
	}
	return sch, nil
}

func (e *Engine) advertisedSchema(raw json.RawMessage) (*jsonschema.Schema, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("{}")) || bytes.Equal(trimmed, []byte("null")) {
		return nil, nil
	}
	sum := sha256.Sum256(trimmed)
	key := hex.EncodeToString(sum[:])
	e.schemaMu.Lock()
	if sch, ok := e.schemaCache[key]; ok {
		e.schemaMu.Unlock()
		return sch, nil
	}
	e.schemaMu.Unlock()
	sch, err := CompileSchemaRaw(trimmed, "advertised-"+key[:12])
	if err != nil {
		return nil, fmt.Errorf("tool input schema is invalid: %w", err)
	}
	e.schemaMu.Lock()
	e.schemaCache[key] = sch
	e.schemaMu.Unlock()
	return sch, nil
}

// Evaluate runs the deterministic policy pipeline.
func (e *Engine) Evaluate(ctx context.Context, in EvalInput) (EvalResult, error) {
	if err := ctx.Err(); err != nil {
		return EvalResult{}, err
	}
	snap := e.Snapshot()
	return e.evaluate(snap, in)
}

func (e *Engine) evaluate(snap *Snapshot, in EvalInput) (EvalResult, error) {
	p := snap.Policy
	rule, hasRule := p.ToolRules[in.Tool]
	risk := domain.MaxRisk(p.DefaultRisk, domain.NormalizeRisk(in.OwnerRisk, ""))
	if hasRule && rule.Risk != "" {
		risk = domain.MaxRisk(risk, rule.Risk)
	}
	readOnly := in.ToolReadOnly || (hasRule && rule.ReadOnly)
	argsRaw := bytes.TrimSpace(in.Arguments)
	if len(argsRaw) == 0 {
		argsRaw = []byte("{}")
	}
	var args any
	var argsMap map[string]any
	if err := json.Unmarshal(argsRaw, &args); err != nil {
		return applyMode(p.Mode, verdict(domain.EffectDeny, "invalid_parameters", "Tool arguments are not valid JSON: "+err.Error(), risk, "arguments"), risk), nil
	}
	if m, ok := args.(map[string]any); ok {
		argsMap = m
	} else {
		return applyMode(p.Mode, verdict(domain.EffectDeny, "invalid_parameters", "Tool arguments must be a JSON object.", risk, "arguments"), risk), nil
	}

	role := in.Role
	if role == "" {
		role = p.DefaultRole
	}
	if len(p.Sessions.AllowedRoles) > 0 && !contains(p.Sessions.AllowedRoles, role) {
		return applyMode(p.Mode, verdict(domain.EffectDeny, "session_role_not_allowed",
			fmt.Sprintf("Role %q is not allowed to start or use a session under sessions.allowed_roles.", role), risk, "sessions.allowed_roles"), risk), nil
	}
	rolePolicy, roleOK := p.Roles[role]
	if !roleOK {
		return applyMode(p.Mode, verdict(domain.EffectDeny, "unknown_role",
			fmt.Sprintf("Role %q is not defined in the policy roles map.", role), risk, "roles"), risk), nil
	}
	if p.Budgets.MaxSessionSeconds > 0 && in.Counts.SessionAgeSeconds > p.Budgets.MaxSessionSeconds {
		return applyMode(p.Mode, verdict(domain.EffectDeny, "session_duration_exceeded",
			fmt.Sprintf("Session age %ds exceeds budgets.max_session_seconds (%ds).", in.Counts.SessionAgeSeconds, p.Budgets.MaxSessionSeconds), risk, "budgets.max_session_seconds"), risk), nil
	}
	if matchAny(p.Tools.Deny, in.Tool) {
		return applyMode(p.Mode, verdict(domain.EffectDeny, "explicit_deny",
			fmt.Sprintf("Tool %q is explicitly denied by tools.deny.", in.Tool), risk, "tools.deny: "+matchingPattern(p.Tools.Deny, in.Tool)), risk), nil
	}
	if matchAny(rolePolicy.Deny, in.Tool) {
		return applyMode(p.Mode, verdict(domain.EffectDeny, "explicit_deny",
			fmt.Sprintf("Tool %q is explicitly denied for role %q.", in.Tool, role), risk, "roles."+role+".deny: "+matchingPattern(rolePolicy.Deny, in.Tool)), risk), nil
	}
	if len(p.Tools.Allow) > 0 && !matchAny(p.Tools.Allow, in.Tool) {
		return applyMode(p.Mode, verdict(domain.EffectDeny, "tool_not_allowlisted",
			fmt.Sprintf("Tool %q is not listed in tools.allow. Unknown and unexpected tools are denied by default.", in.Tool), risk, "tools.allow"), risk), nil
	}
	if !matchAny(rolePolicy.Allow, in.Tool) {
		return applyMode(p.Mode, verdict(domain.EffectDeny, "role_not_allowed",
			fmt.Sprintf("Role %q is not allowed to use tool %q.", role, in.Tool), risk, "roles."+role+".allow"), risk), nil
	}

	dest := in.Destination
	if hasRule && rule.Destination != "" {
		dest = rule.Destination
	}
	if matchAny(p.Destinations.Denied, dest) {
		return applyMode(p.Mode, verdict(domain.EffectDeny, "destination_denied",
			fmt.Sprintf("Destination %q is denied by destinations.denied.", dest), risk, "destinations.denied: "+matchingPattern(p.Destinations.Denied, dest)), risk), nil
	}
	if len(p.Destinations.Allowed) > 0 && !matchAny(p.Destinations.Allowed, dest) {
		msg := fmt.Sprintf("Destination %q is not in destinations.allowed.", dest)
		if dest == "" {
			msg = "Tool has no declared destination and destinations.allowed is enforced."
		}
		return applyMode(p.Mode, verdict(domain.EffectDeny, "destination_denied", msg, risk, "destinations.allowed"), risk), nil
	}

	if p.ReadOnly && !readOnly {
		return applyMode(p.Mode, verdict(domain.EffectDeny, "read_only_mode",
			fmt.Sprintf("Global read-only mode is active and tool %q is not owner-marked read-only.", in.Tool), risk, "read_only"), risk), nil
	}

	// Parameter schema validation: policy rule schema and advertised schema both apply.
	if hasRule {
		if sch := snap.toolSchemas[in.Tool]; sch != nil {
			if err := sch.Validate(args); err != nil {
				return applyMode(p.Mode, verdict(domain.EffectDeny, "invalid_parameters",
					"Arguments do not match tool_rules."+in.Tool+".parameter_schema: "+compactErr(err), risk, "tool_rules."+in.Tool+".parameter_schema"), risk), nil
			}
		}
	}
	if len(bytes.TrimSpace(in.InputSchema)) > 0 {
		sch, err := e.advertisedSchema(in.InputSchema)
		if err != nil {
			return applyMode(p.Mode, verdict(domain.EffectDeny, "invalid_parameters",
				"Tool input schema cannot be validated safely: "+err.Error(), risk, "input_schema"), risk), nil
		}
		if sch != nil {
			if err := sch.Validate(args); err != nil {
				return applyMode(p.Mode, verdict(domain.EffectDeny, "invalid_parameters",
					"Arguments do not match the advertised input schema: "+compactErr(err), risk, "input_schema"), risk), nil
			}
		}
	}

	if hasRule && rule.SessionBinding != "" {
		v, ok := argsMap[rule.SessionBinding]
		s, isStr := v.(string)
		if !ok || !isStr || s != in.SessionID {
			return applyMode(p.Mode, verdict(domain.EffectDeny, "session_isolation",
				fmt.Sprintf("Argument %q must equal the calling session id; cross-session access is denied.", rule.SessionBinding), domain.MaxRisk(risk, domain.RiskHigh), "tool_rules."+in.Tool+".session_binding"), domain.MaxRisk(risk, domain.RiskHigh)), nil
		}
	}

	if contains(p.MemoryGuard.Tools, in.Tool) && in.Tool != "" {
		keyField := p.MemoryGuard.KeyField
		if keyField == "" {
			keyField = "key"
		}
		if v, ok := argsMap[keyField].(string); ok {
			for _, prefix := range p.MemoryGuard.ProtectedPrefixes {
				if prefix != "" && strings.HasPrefix(strings.ToLower(v), strings.ToLower(prefix)) {
					hi := domain.MaxRisk(risk, domain.RiskHigh)
					return applyMode(p.Mode, verdict(domain.EffectDeny, "protected_memory_key",
						fmt.Sprintf("Memory key %q uses protected prefix %q and cannot be modified.", v, prefix), hi, "memory_guard.protected_prefixes"), hi), nil
				}
			}
		}
	}

	untrusted := in.Untrusted || containsUntrustedPattern(argsRaw, p.UntrustedContent.Patterns)
	if untrusted && (p.UntrustedContent.AppliesTo == "all_tools" || !readOnly) {
		hi := domain.MaxRisk(risk, domain.RiskHigh)
		msg := "Tool call arguments contain untrusted external content or were marked untrusted, and the tool is not read-only."
		if p.UntrustedContent.Action == "require_approval" {
			return applyMode(p.Mode, verdict(domain.EffectRequireApproval, "untrusted_content_flow", msg+" Human approval is required.", hi, "untrusted_content"), hi), nil
		}
		return applyMode(p.Mode, verdict(domain.EffectDeny, "untrusted_content_flow", msg+" The call is denied.", hi, "untrusted_content"), hi), nil
	}

	// Rate limits.
	if lim, ok := p.RateLimits.PerTool[in.Tool]; ok && lim.MaxCalls > 0 && in.Counts.ToolWindowCalls >= lim.MaxCalls {
		return applyMode(p.Mode, verdict(domain.EffectDeny, "rate_limit_exceeded",
			fmt.Sprintf("Tool %q reached its rate limit of %d calls per %ds.", in.Tool, lim.MaxCalls, lim.WindowSeconds), risk, "rate_limits.per_tool."+in.Tool), risk), nil
	}
	def := p.RateLimits.Default
	if def.MaxCalls > 0 && in.Counts.SessionWindowCalls >= def.MaxCalls {
		return applyMode(p.Mode, verdict(domain.EffectDeny, "rate_limit_exceeded",
			fmt.Sprintf("Session reached the default rate limit of %d calls per %ds.", def.MaxCalls, def.WindowSeconds), risk, "rate_limits.default"), risk), nil
	}

	// Budgets.
	if hasRule && rule.MaxCallsPerSession > 0 && in.Counts.ToolSessionCalls >= rule.MaxCallsPerSession {
		return applyMode(p.Mode, verdict(domain.EffectDeny, "tool_budget_exceeded",
			fmt.Sprintf("Tool %q reached its per-session budget of %d calls.", in.Tool, rule.MaxCallsPerSession), risk, "tool_rules."+in.Tool+".max_calls_per_session"), risk), nil
	}
	if p.Budgets.MaxToolCallsPerSession > 0 && in.Counts.SessionCalls >= p.Budgets.MaxToolCallsPerSession {
		return applyMode(p.Mode, verdict(domain.EffectDeny, "session_budget_exceeded",
			fmt.Sprintf("Session reached the tool-call budget of %d calls.", p.Budgets.MaxToolCallsPerSession), risk, "budgets.max_tool_calls_per_session"), risk), nil
	}
	if p.Budgets.MaxDistinctToolsPerSession > 0 && in.Counts.DistinctTools >= p.Budgets.MaxDistinctToolsPerSession && !in.Counts.ToolSeen {
		return applyMode(p.Mode, verdict(domain.EffectDeny, "distinct_tool_budget_exceeded",
			fmt.Sprintf("Session reached the limit of %d distinct tools; tool %q is new.", p.Budgets.MaxDistinctToolsPerSession, in.Tool), risk, "budgets.max_distinct_tools_per_session"), risk), nil
	}

	// Approval requirements.
	if (hasRule && rule.RequireApproval) || matchAny(p.Approval.Tools, in.Tool) {
		return applyMode(p.Mode, verdict(domain.EffectRequireApproval, "approval_required",
			fmt.Sprintf("Tool %q requires human approval before it can run.", in.Tool), risk, approvalRule(p, in.Tool, hasRule && rule.RequireApproval)), risk), nil
	}
	if contains(p.Approval.RiskLevels, risk) {
		return applyMode(p.Mode, verdict(domain.EffectRequireApproval, "approval_required",
			fmt.Sprintf("Tool %q has risk level %q, which requires human approval.", in.Tool, risk), risk, "approval.risk_levels: "+risk), risk), nil
	}

	return applyMode(p.Mode, verdict(domain.EffectAllow, "allowed_by_policy",
		fmt.Sprintf("Tool %q is allowed for role %q by the active policy.", in.Tool, role), risk, "role: "+role), risk), nil
}

func verdict(effect, code, explanation, risk, rule string) EvalResult {
	return EvalResult{Effect: effect, ReasonCode: code, Explanation: explanation, Risk: risk, Rule: rule}
}

func applyMode(mode string, v EvalResult, risk string) EvalResult {
	v.Mode = mode
	v.Risk = domain.NormalizeRisk(risk, domain.RiskMedium)
	switch mode {
	case domain.ModeObserve:
		if v.Effect == domain.EffectAllow {
			v.Action = domain.EffectAllow
			v.Disposition = domain.DispAllowed
		} else {
			v.Action = domain.EffectAllow
			v.Disposition = domain.DispObserved
			v.ObservedOnly = true
			v.Explanation = "Observe mode (not enforced): " + v.Explanation
		}
	case domain.ModeRequireApprove:
		if v.Effect == domain.EffectDeny {
			v.Action = domain.EffectDeny
			v.Disposition = domain.DispBlocked
		} else if v.Effect == domain.EffectRequireApproval {
			v.Action = domain.EffectRequireApproval
			v.Disposition = domain.DispPending
		} else {
			v.Effect = domain.EffectAllow
			v.Action = domain.EffectRequireApproval
			v.Disposition = domain.DispPending
			v.ReasonCode = "mode_requires_approval"
			v.Explanation = "Policy mode is require_approval: every tool call that is not denied needs human approval."
			v.Rule = "mode: require_approval"
		}
	default: // enforce
		v.Action = v.Effect
		switch v.Effect {
		case domain.EffectAllow:
			v.Disposition = domain.DispAllowed
		case domain.EffectDeny:
			v.Disposition = domain.DispBlocked
		default:
			v.Disposition = domain.DispPending
		}
	}
	return v
}

// DescribeAuthorization computes the honest authorization view from the active policy.
func (e *Engine) DescribeAuthorization(tool string) domain.AuthorizationInfo {
	p := e.Snapshot().Policy
	info := domain.AuthorizationInfo{Source: "policy", Roles: []string{}}
	if matchAny(p.Tools.Deny, tool) {
		info.State = "denied"
		info.Note = "Explicitly denied by tools.deny."
		return info
	}
	if len(p.Tools.Allow) > 0 && !matchAny(p.Tools.Allow, tool) {
		info.State = "denied"
		info.Note = "Not matched by tools.allow; the policy denies tools that are not allowlisted."
		return info
	}
	for role, rp := range p.Roles {
		if len(p.Sessions.AllowedRoles) > 0 && !contains(p.Sessions.AllowedRoles, role) {
			continue
		}
		if matchAny(rp.Deny, tool) {
			continue
		}
		if matchAny(rp.Allow, tool) {
			info.Roles = append(info.Roles, role)
		}
	}
	sort.Strings(info.Roles)
	if len(info.Roles) > 0 {
		info.State = "verified"
		info.Note = "Explicitly allowed by active policy for the listed roles. Risk, read-only, and approval rules still apply."
		return info
	}
	if len(p.Tools.Allow) == 0 {
		info.State = "unverified"
		info.Note = "No explicit policy rule allows this tool."
		return info
	}
	info.State = "denied"
	info.Note = "No role is allowed to use this tool."
	return info
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

func matchAny(patterns []string, s string) bool {
	for _, p := range patterns {
		if p == "*" {
			return true
		}
		if ok, err := path.Match(p, s); err == nil && ok {
			return true
		}
	}
	return false
}

func matchingPattern(patterns []string, s string) string {
	for _, p := range patterns {
		if p == "*" {
			return p
		}
		if ok, err := path.Match(p, s); err == nil && ok {
			return p
		}
	}
	return ""
}

func approvalRule(p Policy, tool string, ruleRequires bool) string {
	if ruleRequires {
		return "tool_rules." + tool + ".require_approval"
	}
	if pat := matchingPattern(p.Approval.Tools, tool); pat != "" {
		return "approval.tools: " + pat
	}
	return "approval"
}

func containsUntrustedPattern(args json.RawMessage, patterns []string) bool {
	lower := strings.ToLower(string(args))
	for _, p := range patterns {
		if p = strings.ToLower(strings.TrimSpace(p)); p != "" && strings.Contains(lower, p) {
			return true
		}
	}
	return false
}

func compactErr(err error) string {
	if err == nil {
		return ""
	}
	s := strings.Join(strings.Fields(err.Error()), " ")
	if len(s) > 500 {
		s = s[:500] + "…"
	}
	return s
}
