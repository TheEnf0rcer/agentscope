package classification

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

func testEngine(t *testing.T, cfg Config) *Engine {
	t.Helper()
	e, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return e
}

func TestClassifyRuleSourcesAndBuiltins(t *testing.T) {
	eng := testEngine(t, Config{
		ApprovedDestinations: []string{"approved.local"},
		Rules: []Rule{
			{ID: "tool-email", Version: "2", Sensitivity: SensitivityConfidential, Trust: TrustUntrusted, Confidence: ConfidenceHigh, Match: Match{Tools: []string{"email.*"}}},
			{ID: "server-crm", Version: "1", Sensitivity: SensitivityConfidential, Trust: TrustTrusted, Match: Match{Servers: []string{"srv-prod"}}},
			{ID: "field-note", Version: "3", Sensitivity: SensitivityRestricted, Confidence: ConfidenceMedium, Match: Match{Fields: []string{"customer_note"}}},
			{ID: "dest-approved", Version: "1", Trust: TrustTrusted, Confidence: ConfidenceHigh, Match: Match{Destinations: []string{"approved.local"}}},
		},
	})
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)

	res := eng.Classify(Input{Tool: "email.send", ServerID: "srv-1", Destination: "unknown.local", Fields: []string{"body"}, Now: now})
	if res.Sensitivity.Value != SensitivityConfidential || res.Sensitivity.RuleID != "tool-email" || res.Sensitivity.RuleVersion != "2" || res.Sensitivity.EvidenceSource != EvidenceToolMetadata || res.Sensitivity.Confidence != ConfidenceHigh {
		t.Fatalf("tool sensitivity = %+v", res.Sensitivity)
	}
	if res.Trust.Value != TrustUntrusted || res.Trust.RuleID != "tool-email" || !res.Sensitivity.Timestamp.Equal(now) {
		t.Fatalf("tool trust = %+v", res.Trust)
	}

	res = eng.Classify(Input{ServerID: "srv-prod", Now: now})
	if res.Sensitivity.RuleID != "server-crm" || res.Sensitivity.EvidenceSource != EvidenceServerIdentity || res.Trust.Value != TrustTrusted {
		t.Fatalf("server rule = %+v / %+v", res.Sensitivity, res.Trust)
	}

	res = eng.Classify(Input{Tool: "docs.read", Fields: []string{"Customer_Note", "body"}, Now: now})
	if res.Sensitivity.Value != SensitivityRestricted || res.Sensitivity.RuleID != "field-note" || res.Sensitivity.EvidenceSource != EvidenceFieldName {
		t.Fatalf("field rule = %+v", res.Sensitivity)
	}

	res = eng.Classify(Input{Destination: "approved.local", Now: now})
	if res.Trust.Value != TrustTrusted || res.Trust.EvidenceSource != EvidenceDestination {
		t.Fatalf("destination rule trust = %+v", res.Trust)
	}
	if res.Sensitivity.Value != SensitivityUnknown || res.Sensitivity.RuleID != "unclassified" || res.Sensitivity.EvidenceSource != EvidenceNone {
		t.Fatalf("unclassified sensitivity = %+v", res.Sensitivity)
	}
	res = eng.Classify(Input{Tool: "unmatched.tool", Destination: "unknown.local", Now: now})
	if res.Trust.RuleID != "unclassified-trust" || res.Trust.Value != TrustUnknown {
		t.Fatalf("unclassified trust = %+v", res.Trust)
	}
	if res.Sensitivity.Value != SensitivityUnknown {
		t.Fatalf("unmatched sensitivity = %+v", res.Sensitivity)
	}

	// Credential field names are classified credential with high confidence.
	res = eng.Classify(Input{Tool: "docs.read", Fields: []string{"body", "Password"}, Now: now})
	if res.Sensitivity.Value != SensitivityCredential || res.Sensitivity.RuleID != "builtin-credential-fields" || res.Sensitivity.Confidence != ConfidenceHigh || res.Sensitivity.EvidenceSource != EvidenceFieldName {
		t.Fatalf("credential field = %+v", res.Sensitivity)
	}
	if !strings.Contains(res.Sensitivity.RuleID, "builtin-credential-fields") {
		t.Fatalf("credential rule id = %q", res.Sensitivity.RuleID)
	}

	// Redaction configuration fields integrate with classification.
	res = eng.Classify(Input{Tool: "docs.read", Fields: []string{"custom_secret"}, RedactionFields: []string{"custom_secret"}, Now: now})
	if res.Sensitivity.Value != SensitivityCredential || !strings.Contains(res.Sensitivity.RuleID, "builtin-redaction-fields") || !strings.Contains(res.Sensitivity.EvidenceSource, EvidenceRedaction) {
		t.Fatalf("redaction field = %+v", res.Sensitivity)
	}

	// Explicit schema annotations are honored without rule configuration.
	schema := json.RawMessage(`{"type":"object","properties":{"record":{"type":"object","x-agentscope-classification":"restricted","x-agentscope-trust":"untrusted"}}}`)
	res = eng.Classify(Input{Tool: "custom.tool", InputSchema: schema, Now: now})
	if res.Sensitivity.Value != SensitivityRestricted || res.Sensitivity.EvidenceSource != EvidenceSchema {
		t.Fatalf("schema sensitivity = %+v", res.Sensitivity)
	}
	if res.Trust.Value != TrustUntrusted || res.Trust.EvidenceSource != EvidenceSchema {
		t.Fatalf("schema trust = %+v", res.Trust)
	}

	if !eng.IsApprovedDestination("approved.local") || eng.IsApprovedDestination("other.local") || eng.IsApprovedDestination("") || len(eng.ApprovedDestinations()) != 1 {
		t.Fatalf("approved destinations mismatch")
	}
	if eng.Fingerprint() == "" || eng.Fingerprint() != testEngine(t, Config{ApprovedDestinations: []string{"approved.local"}, Rules: []Rule{
		{ID: "tool-email", Version: "2", Sensitivity: SensitivityConfidential, Trust: TrustUntrusted, Confidence: ConfidenceHigh, Match: Match{Tools: []string{"email.*"}}},
		{ID: "server-crm", Version: "1", Sensitivity: SensitivityConfidential, Trust: TrustTrusted, Match: Match{Servers: []string{"srv-prod"}}},
		{ID: "field-note", Version: "3", Sensitivity: SensitivityRestricted, Confidence: ConfidenceMedium, Match: Match{Fields: []string{"customer_note"}}},
		{ID: "dest-approved", Version: "1", Trust: TrustTrusted, Confidence: ConfidenceHigh, Match: Match{Destinations: []string{"approved.local"}}},
	}}).Fingerprint() {
		t.Fatalf("engine fingerprint is not deterministic")
	}
}

func TestClassifyConflictsAreDeterministicAndLowerConfidence(t *testing.T) {
	eng := testEngine(t, Config{Rules: []Rule{
		{ID: "rule-confidential", Version: "1", Sensitivity: SensitivityConfidential, Trust: TrustTrusted, Confidence: ConfidenceHigh, Match: Match{Tools: []string{"mail.send"}}},
		{ID: "rule-restricted", Version: "1", Sensitivity: SensitivityRestricted, Trust: TrustUntrusted, Confidence: ConfidenceHigh, Match: Match{Tools: []string{"mail.send"}}},
	}})
	res := eng.Classify(Input{Tool: "mail.send", Fields: []string{"body"}, Now: time.Now().UTC()})
	// Higher sensitivity precedence wins, confidence is lowered, and the conflict is recorded in rule_id.
	if res.Sensitivity.Value != SensitivityRestricted || res.Sensitivity.Confidence != ConfidenceLow {
		t.Fatalf("sensitivity conflict = %+v", res.Sensitivity)
	}
	if !strings.Contains(res.Sensitivity.RuleID, "rule-restricted") || !strings.Contains(res.Sensitivity.RuleID, "conflict=") || !strings.Contains(res.Sensitivity.RuleID, "rule-confidential") {
		t.Fatalf("sensitivity conflict rule id = %q", res.Sensitivity.RuleID)
	}
	// Trust conflict resolves to mixed with low confidence.
	if res.Trust.Value != TrustMixed || res.Trust.Confidence != ConfidenceLow || !strings.Contains(res.Trust.RuleID, "rule-confidential") || !strings.Contains(res.Trust.RuleID, "rule-restricted") {
		t.Fatalf("trust conflict = %+v", res.Trust)
	}
	// Repeated evaluation is deterministic.
	again := eng.Classify(Input{Tool: "mail.send", Fields: []string{"body"}, Now: time.Now().UTC()})
	if again.Sensitivity.Value != res.Sensitivity.Value || again.Sensitivity.RuleID != res.Sensitivity.RuleID || again.Trust.Value != res.Trust.Value {
		t.Fatalf("classification not deterministic: %+v vs %+v", again, res)
	}
}

func TestClassifyDoesNotTrustCallerLabelsAndNeverNeedsValues(t *testing.T) {
	eng := testEngine(t, Config{Rules: []Rule{{ID: "only-public", Sensitivity: SensitivityPublic, Match: Match{Tools: []string{"public.echo"}}}}})
	// Corrupt caller-style labels are not fields on Input, so they cannot influence the result.
	res := eng.Classify(Input{Tool: "public.echo", Fields: []string{"message"}, Now: time.Now().UTC()})
	if res.Sensitivity.Value != SensitivityPublic || res.Trust.Value != TrustUnknown {
		t.Fatalf("public classification = %+v / %+v", res.Sensitivity, res.Trust)
	}
	// A caller label on an unclassified tool cannot upgrade the result.
	res = eng.Classify(Input{Tool: "other.tool", Fields: []string{"message"}, Now: time.Now().UTC()})
	if res.Sensitivity.Value != SensitivityUnknown || res.Trust.Value != TrustUnknown {
		t.Fatalf("caller label leaked into classification: %+v / %+v", res.Sensitivity, res.Trust)
	}
	if got := ExtractFieldNames(json.RawMessage(`{"outer":{"Password":"do-not-copy","nested":{"x":1}},"body":"secret-value"}`)); strings.Join(got, ",") != "body,nested,outer,password,x" {
		t.Fatalf("ExtractFieldNames = %v", got)
	}
}

func TestSchemaAnnotationsAreDeterministicAndFieldNamesAreBounded(t *testing.T) {
	eng := testEngine(t, Config{})
	schema := json.RawMessage(`{"type":"object","properties":{
		"zeta":{"x-agentscope-classification":"confidential","x-agentscope-trust":"untrusted"},
		"alpha":{"x-agentscope-classification":"internal","x-agentscope-trust":"trusted"},
		"mid":{"x-agentscope-trust":"untrusted"}
	}}`)
	first := eng.Classify(Input{Tool: "no.rule", InputSchema: schema, Now: time.Now().UTC()})
	if first.Trust.Value != TrustMixed || first.Trust.Confidence != ConfidenceLow {
		t.Fatalf("multi-property trust = %+v, want mixed/low", first.Trust)
	}
	if first.Sensitivity.Value != SensitivityConfidential {
		t.Fatalf("schema sensitivity = %+v, want confidential", first.Sensitivity)
	}
	for i := 0; i < 20; i++ {
		again := eng.Classify(Input{Tool: "no.rule", InputSchema: schema, Now: time.Now().UTC()})
		if again.Trust.Value != first.Trust.Value || again.Trust.RuleID != first.Trust.RuleID || again.Sensitivity.Value != first.Sensitivity.Value {
			t.Fatalf("schema classification not deterministic: %+v vs %+v", again, first)
		}
	}
	// An explicit unknown annotation must not override a known rule trust value.
	trustEng := testEngine(t, Config{Rules: []Rule{{ID: "trusted-rule", Trust: TrustTrusted, Match: Match{Tools: []string{"trusted.tool"}}}}})
	res := trustEng.Classify(Input{Tool: "trusted.tool", InputSchema: json.RawMessage(`{"properties":{"body":{"x-agentscope-trust":"unknown"}}}`), Now: time.Now().UTC()})
	if res.Trust.Value != TrustTrusted {
		t.Fatalf("unknown annotation overrode trusted rule: %+v", res.Trust)
	}

	// Field names longer than 64 characters or containing control characters are dropped,
	// and at most MaxFieldNames sorted names are returned.
	obj := map[string]any{"nested": map[string]any{"kept": 1, "deep": map[string]any{"level2": map[string]any{"too_deep": 1}}}}
	for i := 0; i < 100; i++ {
		obj[fmt.Sprintf("zzz_field_%03d", i)] = i
	}
	obj[strings.Repeat("a", MaxFieldNameLength+1)] = 1
	obj["bad\nname"] = 1
	raw, _ := json.Marshal(obj)
	names := ExtractFieldNames(raw)
	if len(names) != MaxFieldNames {
		t.Fatalf("field name count = %d, want %d", len(names), MaxFieldNames)
	}
	for i := 1; i < len(names); i++ {
		if names[i-1] >= names[i] {
			t.Fatalf("field names not sorted and unique: %q then %q", names[i-1], names[i])
		}
	}
	joined := strings.Join(names, ",")
	if strings.Contains(joined, "bad\nname") || strings.Contains(joined, strings.Repeat("a", MaxFieldNameLength+1)) || strings.Contains(joined, "too_deep") {
		t.Fatalf("unsafe or too-deep field names leaked: %q", joined)
	}
	if !strings.Contains(joined, "kept") || !strings.Contains(joined, "nested") {
		t.Fatalf("expected safe nested names: %q", joined)
	}
}

func TestConfigValidation(t *testing.T) {
	bad := []Config{
		{Rules: []Rule{{ID: "", Sensitivity: SensitivityPublic}}},
		{Rules: []Rule{{ID: "a", Sensitivity: SensitivityPublic}, {ID: "a", Sensitivity: SensitivityInternal}}},
		{Rules: []Rule{{ID: "a"}}},
		{Rules: []Rule{{ID: "a", Sensitivity: "top-secret"}}},
		{Rules: []Rule{{ID: "a", Trust: "maybe"}}},
		{Rules: []Rule{{ID: "a", Sensitivity: SensitivityPublic, Confidence: "certain"}}},
		{Rules: []Rule{{ID: "a", Sensitivity: SensitivityPublic, Match: Match{Tools: []string{"[bad"}}}}},
	}
	for i, cfg := range bad {
		if _, err := New(cfg); err == nil {
			t.Fatalf("case %d: expected validation error for %+v", i, cfg)
		}
	}
	lab := LabConfig()
	if _, err := New(lab); err != nil {
		t.Fatalf("LabConfig invalid: %v", err)
	}
	if len(lab.Rules) < 5 || len(lab.ApprovedDestinations) == 0 {
		t.Fatalf("LabConfig too small: %+v", lab)
	}
}
