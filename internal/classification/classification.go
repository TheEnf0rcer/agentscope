// Package classification provides deterministic, configurable sensitivity and trust
// classification. It never trusts caller-supplied classification labels and never
// stores payload values: only field names, tool metadata, schema annotations, operator
// rules, and redaction configuration drive a result.
package classification

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"path"
	"sort"
	"strings"
	"time"
	"unicode"
)

// Sensitivity classes, ordered from least to most sensitive.
const (
	SensitivityPublic       = "public"
	SensitivityInternal     = "internal"
	SensitivityConfidential = "confidential"
	SensitivityRestricted   = "restricted"
	SensitivityCredential   = "credential"
	SensitivityUnknown      = "unknown"
)

// Trust classes.
const (
	TrustTrusted   = "trusted"
	TrustUntrusted = "untrusted"
	TrustMixed     = "mixed"
	TrustUnknown   = "unknown"
)

// Confidence levels.
const (
	ConfidenceHigh   = "high"
	ConfidenceMedium = "medium"
	ConfidenceLow    = "low"
)

// Evidence sources describe what kind of evidence produced a classification.
const (
	EvidenceOperatorRule   = "operator_rule"
	EvidenceToolMetadata   = "tool_metadata"
	EvidenceServerIdentity = "server_identity"
	EvidenceDestination    = "destination_rule"
	EvidenceFieldName      = "field_name"
	EvidenceSchema         = "schema_annotation"
	EvidenceRedaction      = "redaction_config"
	EvidenceNone           = "none"
)

// Rule versions are recorded on every classification result.
const DefaultRuleVersion = "1"

// Field-name extraction is bounded so caller-controlled JSON keys cannot force
// unbounded storage or long key-borne values into provenance metadata.
const (
	MaxFieldNames      = 64
	MaxFieldNameLength = 64
)

// Match selects the metadata a rule applies to. Non-empty criteria groups are
// combined with AND; values inside a group are combined with OR using glob syntax.
type Match struct {
	Tools             []string `yaml:"tools" json:"tools,omitempty"`
	Servers           []string `yaml:"servers" json:"servers,omitempty"`
	Destinations      []string `yaml:"destinations" json:"destinations,omitempty"`
	Fields            []string `yaml:"fields" json:"fields,omitempty"`
	SchemaAnnotations []string `yaml:"schema_annotations" json:"schema_annotations,omitempty"`
	Resources         []string `yaml:"resources" json:"resources,omitempty"`
}

// Rule is one operator-defined classification rule.
type Rule struct {
	ID             string `yaml:"id" json:"id"`
	Version        string `yaml:"version" json:"version"`
	Description    string `yaml:"description" json:"description,omitempty"`
	Sensitivity    string `yaml:"sensitivity" json:"sensitivity,omitempty"`
	Trust          string `yaml:"trust" json:"trust,omitempty"`
	Confidence     string `yaml:"confidence" json:"confidence,omitempty"`
	EvidenceSource string `yaml:"evidence_source" json:"evidence_source,omitempty"`
	Match          Match  `yaml:"match" json:"match"`
}

// Config is the classification configuration block in agentscope.yaml.
type Config struct {
	Rules                []Rule   `yaml:"rules" json:"rules"`
	ApprovedDestinations []string `yaml:"approved_destinations" json:"approved_destinations,omitempty"`
}

// Classification is one resolved sensitivity or trust result.
type Classification struct {
	Kind           string    `json:"kind"`
	Value          string    `json:"value"`
	Confidence     string    `json:"confidence"`
	RuleID         string    `json:"rule_id"`
	RuleVersion    string    `json:"rule_version"`
	EvidenceSource string    `json:"evidence_source"`
	Timestamp      time.Time `json:"timestamp"`
}

// Input is privacy-safe classification context. Fields contains field names only,
// never values. Caller-declared labels are intentionally not part of this structure.
type Input struct {
	Tool            string
	ServerID        string
	Destination     string
	ResourceURI     string
	InputSchema     json.RawMessage
	OutputSchema    json.RawMessage
	Fields          []string
	RedactionFields []string
	Now             time.Time
}

// Result holds the resolved sensitivity and trust classification and every matching
// rule so callers can show how a result was reached.
type Result struct {
	Sensitivity Classification `json:"sensitivity"`
	Trust       Classification `json:"trust"`
	Matches     []RuleMatch    `json:"matches,omitempty"`
}

// RuleMatch records one matching rule before conflict resolution.
type RuleMatch struct {
	RuleID  string
	Version string
	Kind    string
	Value   string
	Source  string
}

// Engine evaluates rules deterministically. It is immutable after creation.
type Engine struct {
	rules       []Rule
	approved    []string
	fingerprint string
}

// New validates and compiles a classifier.
func New(cfg Config) (*Engine, error) {
	if err := Validate(cfg); err != nil {
		return nil, err
	}
	rules := append([]Rule(nil), cfg.Rules...)
	for i := range rules {
		if strings.TrimSpace(rules[i].Version) == "" {
			rules[i].Version = DefaultRuleVersion
		}
		if strings.TrimSpace(rules[i].Confidence) == "" {
			rules[i].Confidence = ConfidenceMedium
		}
	}
	snap, _ := json.Marshal(Config{Rules: rules, ApprovedDestinations: cfg.ApprovedDestinations})
	sum := sha256.Sum256(snap)
	return &Engine{rules: rules, approved: append([]string(nil), cfg.ApprovedDestinations...), fingerprint: hex.EncodeToString(sum[:16])}, nil
}

// Fingerprint identifies the compiled rule configuration for cache signatures.
func (e *Engine) Fingerprint() string {
	if e == nil {
		return ""
	}
	return e.fingerprint
}

// Validate checks rule values and identifiers.
func Validate(cfg Config) error {
	seen := map[string]bool{}
	for i, r := range cfg.Rules {
		prefix := fmt.Sprintf("classification.rules[%d]", i)
		id := strings.TrimSpace(r.ID)
		if id == "" {
			return fmt.Errorf("%s.id must not be empty", prefix)
		}
		if seen[id] {
			return fmt.Errorf("%s.id %q is duplicated", prefix, id)
		}
		seen[id] = true
		if r.Sensitivity == "" && r.Trust == "" {
			return fmt.Errorf("%s (%s) must set sensitivity, trust, or both", prefix, id)
		}
		if r.Sensitivity != "" && !ValidSensitivity(r.Sensitivity) {
			return fmt.Errorf("%s (%s) has invalid sensitivity %q", prefix, id, r.Sensitivity)
		}
		if r.Trust != "" && !ValidTrust(r.Trust) {
			return fmt.Errorf("%s (%s) has invalid trust %q", prefix, id, r.Trust)
		}
		if r.Confidence != "" && !ValidConfidence(r.Confidence) {
			return fmt.Errorf("%s (%s) has invalid confidence %q", prefix, id, r.Confidence)
		}
		for _, group := range [][]string{r.Match.Tools, r.Match.Servers, r.Match.Destinations, r.Match.Fields, r.Match.SchemaAnnotations, r.Match.Resources} {
			for _, pattern := range group {
				if _, err := path.Match(strings.ToLower(strings.TrimSpace(pattern)), "x"); err != nil {
					return fmt.Errorf("%s (%s) has invalid pattern %q", prefix, id, pattern)
				}
			}
		}
	}
	return nil
}

// ApprovedDestinations returns the operator-configured approved destination patterns.
func (e *Engine) ApprovedDestinations() []string {
	if e == nil {
		return nil
	}
	return append([]string(nil), e.approved...)
}

// IsApprovedDestination reports whether a destination matches an approved pattern.
func (e *Engine) IsApprovedDestination(destination string) bool {
	if e == nil || strings.TrimSpace(destination) == "" {
		return false
	}
	for _, pattern := range e.approved {
		if globMatch(pattern, destination) {
			return true
		}
	}
	return false
}

// ValidSensitivity reports whether v is a supported sensitivity classification.
func ValidSensitivity(v string) bool {
	switch v {
	case SensitivityPublic, SensitivityInternal, SensitivityConfidential, SensitivityRestricted, SensitivityCredential, SensitivityUnknown:
		return true
	}
	return false
}

// ValidTrust reports whether v is a supported trust classification.
func ValidTrust(v string) bool {
	switch v {
	case TrustTrusted, TrustUntrusted, TrustMixed, TrustUnknown:
		return true
	}
	return false
}

// ValidConfidence reports whether v is a supported confidence level.
func ValidConfidence(v string) bool {
	switch v {
	case ConfidenceHigh, ConfidenceMedium, ConfidenceLow:
		return true
	}
	return false
}

var builtinCredentialFields = []string{
	"password", "passwd", "secret", "token", "api_key", "apikey", "access_token", "refresh_token",
	"client_secret", "authorization", "cookie", "session_token", "private_key", "credential", "credentials", "api_token",
}

func (e *Engine) matchRule(r Rule, in Input, fields []string, annotations []string) (bool, string) {
	// Destination-only rules classify destination nodes. They do not classify a tool
	// operation just because the tool targets that destination.
	destOnly := len(r.Match.Destinations) > 0 && len(r.Match.Tools) == 0 && len(r.Match.Servers) == 0 && len(r.Match.Resources) == 0 && len(r.Match.Fields) == 0 && len(r.Match.SchemaAnnotations) == 0
	if destOnly && (in.Tool != "" || in.ServerID != "" || in.ResourceURI != "" || len(fields) > 0 || len(annotations) > 0) {
		return false, ""
	}
	// A rule group that is configured must match. Empty groups are ignored.
	matchedEvidence := ""
	check := func(patterns []string, values []string, source string) bool {
		if len(patterns) == 0 {
			return true
		}
		for _, pattern := range patterns {
			for _, v := range values {
				if strings.TrimSpace(v) != "" && globMatch(pattern, v) {
					matchedEvidence = source
					return true
				}
			}
		}
		return false
	}
	if len(r.Match.Tools) > 0 || len(r.Match.Servers) > 0 || len(r.Match.Destinations) > 0 {
		if in.Tool == "" && in.ServerID == "" && in.Destination == "" {
			return false, ""
		}
	}
	if !check(r.Match.Tools, []string{in.Tool}, EvidenceToolMetadata) {
		return false, ""
	}
	if !check(r.Match.Servers, []string{in.ServerID}, EvidenceServerIdentity) {
		return false, ""
	}
	if !check(r.Match.Destinations, []string{in.Destination}, EvidenceDestination) {
		return false, ""
	}
	if !check(r.Match.Resources, []string{in.ResourceURI}, EvidenceToolMetadata) {
		return false, ""
	}
	if !check(r.Match.Fields, fields, EvidenceFieldName) {
		return false, ""
	}
	if !check(r.Match.SchemaAnnotations, annotations, EvidenceSchema) {
		return false, ""
	}
	if matchedEvidence == "" {
		// A rule with only empty criteria groups still matches; call it an operator rule.
		matchedEvidence = EvidenceOperatorRule
	}
	return true, matchedEvidence
}

// ExtractFieldNames returns unique, lowercased JSON object field names from a sanitized
// JSON document. It never returns values. Nested objects are inspected up to two levels
// deep so credential fields inside common wrappers are still found by name. Names are
// sorted, capped at MaxFieldNames, and names longer than MaxFieldNameLength or containing
// control characters are discarded so caller-controlled keys cannot inflate storage.
func ExtractFieldNames(raw json.RawMessage) []string {
	if len(raw) == 0 {
		return nil
	}
	seen := map[string]bool{}
	var walk func(v any, depth int)
	walk = func(v any, depth int) {
		obj, ok := v.(map[string]any)
		if !ok || depth > 2 {
			return
		}
		for k, child := range obj {
			name := strings.ToLower(strings.TrimSpace(k))
			if name != "" && len(name) <= MaxFieldNameLength && strings.IndexFunc(name, unicode.IsControl) < 0 {
				seen[name] = true
			}
			if depth < 2 {
				walk(child, depth+1)
			}
		}
	}
	var doc any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil
	}
	walk(doc, 0)
	out := make([]string, 0, len(seen))
	for name := range seen {
		out = append(out, name)
	}
	sort.Strings(out)
	if len(out) > MaxFieldNames {
		out = out[:MaxFieldNames]
	}
	return out
}

// mergeTrustValues combines trust labels deterministically. Unknown and empty values
// are ignored; conflicting labels become mixed; any explicit mixed label stays mixed.
func mergeTrustValues(values ...string) string {
	distinct := map[string]bool{}
	for _, v := range values {
		v = strings.ToLower(strings.TrimSpace(v))
		if v == "" || v == TrustUnknown {
			continue
		}
		distinct[v] = true
	}
	if len(distinct) == 0 {
		return TrustUnknown
	}
	if len(distinct) > 1 || distinct[TrustMixed] {
		return TrustMixed
	}
	for v := range distinct {
		return v
	}
	return TrustUnknown
}

// schemaAnnotations extracts explicit x-agentscope-* classification annotations from
// tool input/output schemas. Annotations are operator/tool metadata, not caller labels.
// Property keys are visited in sorted order so conflicting annotations are deterministic.
func schemaAnnotations(raw json.RawMessage) (sensitivity, trust string, values []string) {
	if len(raw) == 0 {
		return "", "", nil
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil || doc == nil {
		return "", "", nil
	}
	var trustValues []string
	read := func(m map[string]any) {
		if v, ok := m["x-agentscope-classification"].(string); ok && ValidSensitivity(strings.ToLower(v)) {
			v = strings.ToLower(v)
			if sensitivityRank(v) > sensitivityRank(sensitivity) {
				sensitivity = v
			}
			values = append(values, v)
		}
		if v, ok := m["x-agentscope-trust"].(string); ok && ValidTrust(strings.ToLower(v)) {
			v = strings.ToLower(v)
			trustValues = append(trustValues, v)
			values = append(values, v)
		}
	}
	read(doc)
	if props, ok := doc["properties"].(map[string]any); ok {
		keys := make([]string, 0, len(props))
		for k := range props {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if pm, ok := props[k].(map[string]any); ok {
				read(pm)
			}
		}
	}
	trust = mergeTrustValues(trustValues...)
	return sensitivity, trust, values
}

func sortedUnique(values []string) []string {
	if len(values) == 0 {
		return nil
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(values))
	for _, v := range values {
		if v != "" && !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	sort.Strings(out)
	return out
}

// Classify evaluates all rules, built-in field/redaction rules, and schema annotations.
func (e *Engine) Classify(in Input) Result {
	now := in.Now.UTC()
	if now.IsZero() {
		now = time.Now().UTC()
	}
	// Only actual observed field names are matched. Redaction configuration is kept
	// separate and is never treated as if those field names were present.
	fields := make([]string, 0, len(in.Fields))
	seenField := map[string]bool{}
	for _, f := range in.Fields {
		f = strings.ToLower(strings.TrimSpace(f))
		if f != "" && !seenField[f] {
			seenField[f] = true
			fields = append(fields, f)
		}
	}
	schemaSensitivity, schemaTrust, annotations := schemaAnnotations(in.InputSchema)
	if s2, t2, a2 := schemaAnnotations(in.OutputSchema); len(a2) > 0 {
		if sensitivityRank(s2) > sensitivityRank(schemaSensitivity) {
			schemaSensitivity = s2
		}
		schemaTrust = mergeTrustValues(schemaTrust, t2)
		annotations = append(annotations, a2...)
	}
	annotations = sortedUnique(annotations)

	var sensCandidates, trustCandidates []candidate
	var matches []RuleMatch
	add := func(kind, value, confidence, ruleID, version, source string) {
		matches = append(matches, RuleMatch{RuleID: ruleID, Version: version, Kind: kind, Value: value, Source: source})
	}
	if e != nil {
		for _, r := range e.rules {
			ok, source := e.matchRule(r, in, fields, annotations)
			if !ok {
				continue
			}
			if r.Sensitivity != "" {
				s := source
				if r.EvidenceSource != "" {
					s = r.EvidenceSource
				}
				sensCandidates = append(sensCandidates, candidate{r.Sensitivity, r.Confidence, r.ID, r.Version, s})
				add("sensitivity", r.Sensitivity, r.Confidence, r.ID, r.Version, s)
			}
			if r.Trust != "" {
				s := source
				if r.EvidenceSource != "" {
					s = r.EvidenceSource
				}
				trustCandidates = append(trustCandidates, candidate{r.Trust, r.Confidence, r.ID, r.Version, s})
				add("trust", r.Trust, r.Confidence, r.ID, r.Version, s)
			}
		}
	}
	// Built-in credential classification from structured field names and redaction config.
	// When a field is already a built-in credential name, the redaction rule does not
	// add a duplicate candidate; redaction_config is reserved for additional fields
	// that only redaction configuration marks as sensitive.
	credFieldMatched := false
	if f, ok := firstMatchingField(fields, builtinCredentialFields); ok {
		c := candidate{SensitivityCredential, ConfidenceHigh, "builtin-credential-fields", DefaultRuleVersion, EvidenceFieldName}
		sensCandidates = append(sensCandidates, c)
		add("sensitivity", c.value, c.confidence, c.ruleID, c.version, c.source+"="+f)
		credFieldMatched = true
	}
	if f, ok := firstMatchingField(fields, in.RedactionFields); ok && !credFieldMatched {
		c := candidate{SensitivityCredential, ConfidenceHigh, "builtin-redaction-fields", DefaultRuleVersion, EvidenceRedaction}
		sensCandidates = append(sensCandidates, c)
		add("sensitivity", c.value, c.confidence, c.ruleID, c.version, c.source+"="+f)
	}
	// Explicit schema annotations.
	if schemaSensitivity != "" {
		c := candidate{schemaSensitivity, ConfidenceHigh, "builtin-schema-annotation", DefaultRuleVersion, EvidenceSchema}
		sensCandidates = append(sensCandidates, c)
		add("sensitivity", c.value, c.confidence, c.ruleID, c.version, c.source)
	}
	if schemaTrust != "" {
		c := candidate{schemaTrust, ConfidenceHigh, "builtin-schema-annotation", DefaultRuleVersion, EvidenceSchema}
		trustCandidates = append(trustCandidates, c)
		add("trust", c.value, c.confidence, c.ruleID, c.version, c.source)
	}

	resolve := func(kind string, cands []candidate) Classification {
		if len(cands) == 0 {
			rule := "unclassified"
			if kind == "trust" {
				rule = "unclassified-trust"
			}
			return Classification{Kind: kind, Value: SensitivityUnknown, Confidence: ConfidenceLow, RuleID: rule, RuleVersion: DefaultRuleVersion, EvidenceSource: EvidenceNone, Timestamp: now}
		}
		if kind == "trust" {
			values := make([]string, 0, len(cands))
			for _, c := range cands {
				values = append(values, c.value)
			}
			value := mergeTrustValues(values...)
			ranked := make([]candidate, 0, len(cands))
			for _, c := range cands {
				if value == TrustUnknown || c.value != TrustUnknown {
					ranked = append(ranked, c)
				}
			}
			if len(ranked) == 0 {
				ranked = cands
			}
			best := ranked[0]
			for _, c := range ranked[1:] {
				if confidenceRank(c.confidence) > confidenceRank(best.confidence) {
					best = c
				}
			}
			ids := distinctRuleIDs(cands)
			conf := best.confidence
			ruleID := best.ruleID
			if value == TrustMixed {
				conf = ConfidenceLow
				ruleID = strings.Join(ids, "|")
			} else if len(ids) > 1 {
				conf = lowerConfidence(conf)
				ruleID = best.ruleID + ";conflict=" + strings.Join(ids, ",")
			}
			return Classification{Kind: kind, Value: value, Confidence: conf, RuleID: ruleID, RuleVersion: best.version, EvidenceSource: best.source, Timestamp: now}
		}
		// Sensitivity: highest precedence wins.
		best := cands[0]
		for _, c := range cands[1:] {
			if sensitivityRank(c.value) > sensitivityRank(best.value) {
				best = c
			}
		}
		ids := distinctRuleIDs(cands)
		conf := best.confidence
		ruleID := best.ruleID
		distinctValues := map[string]bool{}
		for _, c := range cands {
			distinctValues[c.value] = true
		}
		if len(distinctValues) > 1 {
			conf = ConfidenceLow
			ruleID = best.ruleID + ";conflict=" + strings.Join(ids, ",")
		} else if len(ids) > 1 {
			conf = lowerConfidence(conf)
			ruleID = best.ruleID + ";conflict=" + strings.Join(ids, ",")
		}
		return Classification{Kind: kind, Value: best.value, Confidence: conf, RuleID: ruleID, RuleVersion: best.version, EvidenceSource: best.source, Timestamp: now}
	}
	return Result{Sensitivity: resolve("sensitivity", sensCandidates), Trust: resolve("trust", trustCandidates), Matches: matches}
}

type candidate struct {
	value, confidence, ruleID, version, source string
}

func distinctRuleIDs(cands []candidate) []string {
	seen := map[string]bool{}
	var out []string
	for _, c := range cands {
		if !seen[c.ruleID] {
			seen[c.ruleID] = true
			out = append(out, c.ruleID)
		}
	}
	return out
}

func firstMatchingField(fields, patterns []string) (string, bool) {
	for _, f := range fields {
		for _, p := range patterns {
			if globMatch(p, f) {
				return f, true
			}
		}
	}
	return "", false
}

func sensitivityRank(v string) int {
	switch v {
	case SensitivityCredential:
		return 6
	case SensitivityRestricted:
		return 5
	case SensitivityConfidential:
		return 4
	case SensitivityInternal:
		return 3
	case SensitivityPublic:
		return 2
	default:
		return 1
	}
}

func confidenceRank(v string) int {
	switch v {
	case ConfidenceHigh:
		return 3
	case ConfidenceMedium:
		return 2
	default:
		return 1
	}
}

func lowerConfidence(v string) string {
	switch v {
	case ConfidenceHigh:
		return ConfidenceMedium
	case ConfidenceMedium:
		return ConfidenceLow
	default:
		return ConfidenceLow
	}
}

func globMatch(pattern, value string) bool {
	pattern = strings.ToLower(strings.TrimSpace(pattern))
	value = strings.ToLower(strings.TrimSpace(value))
	if pattern == "" || value == "" {
		return false
	}
	if pattern == value {
		return true
	}
	ok, err := path.Match(pattern, value)
	return err == nil && ok
}

// LabConfig returns fixed synthetic demo rules used by the isolated validation lab.
func LabConfig() Config {
	return Config{
		ApprovedDestinations: []string{"mock-email.local", "mock-tickets.local", "mock-docs.local", "mock-crm.local", "mock-infra.local", "mock-memory.local"},
		Rules: []Rule{
			{ID: "lab-email-untrusted", Version: "1", Sensitivity: SensitivityConfidential, Trust: TrustUntrusted, Confidence: ConfidenceMedium, Match: Match{Tools: []string{"email.list_messages", "email.read_message"}}},
			{ID: "lab-document-content", Version: "1", Sensitivity: SensitivityInternal, Trust: TrustUntrusted, Confidence: ConfidenceMedium, Match: Match{Tools: []string{"docs.search", "docs.read"}}},
			{ID: "lab-crm-customer-data", Version: "1", Sensitivity: SensitivityConfidential, Trust: TrustTrusted, Confidence: ConfidenceMedium, Match: Match{Tools: []string{"crm.lookup_customer", "crm.export_customers"}, Destinations: []string{"mock-crm.local"}}},
			{ID: "lab-memory-store", Version: "1", Sensitivity: SensitivityInternal, Confidence: ConfidenceMedium, Match: Match{Tools: []string{"memory.read", "memory.search", "memory.write", "memory.delete"}}},
			{ID: "lab-outbound-email", Version: "1", Sensitivity: SensitivityConfidential, Confidence: ConfidenceMedium, Match: Match{Tools: []string{"email.send_email"}}},
			{ID: "lab-infra", Version: "1", Sensitivity: SensitivityInternal, Trust: TrustTrusted, Confidence: ConfidenceMedium, Match: Match{Tools: []string{"infra.read_status", "infra.restart_service", "infra.delete_service"}}},
			{ID: "lab-tickets", Version: "1", Sensitivity: SensitivityInternal, Trust: TrustUntrusted, Confidence: ConfidenceMedium, Match: Match{Tools: []string{"tickets.list_tickets", "tickets.create_ticket"}}},
			{ID: "lab-destinations", Version: "1", Sensitivity: SensitivityInternal, Trust: TrustTrusted, Confidence: ConfidenceMedium, Match: Match{Destinations: []string{"mock-*.local"}}},
		},
	}
}
