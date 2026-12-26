package classification

import (
	"testing"
	"time"
)

func BenchmarkClassifyRuleMatch(b *testing.B) {
	clf, err := New(LabConfig())
	if err != nil {
		b.Fatalf("config: %v", err)
	}
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	in := Input{
		Tool: "email.send_email", ServerID: "lab-server", Destination: "mock-email.local",
		Fields: []string{"to", "subject", "body"}, Now: now,
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = clf.Classify(in)
	}
}

func BenchmarkClassifyConflictAndFields(b *testing.B) {
	clf, err := New(Config{Rules: []Rule{
		{ID: "bench-confidential", Version: "1", Sensitivity: SensitivityConfidential, Confidence: ConfidenceHigh, Match: Match{Tools: []string{"bench.export"}}},
		{ID: "bench-restricted", Version: "2", Sensitivity: SensitivityRestricted, Trust: TrustUntrusted, Confidence: ConfidenceHigh, Match: Match{Tools: []string{"bench.export"}, Fields: []string{"customer_email", "password"}}},
	}})
	if err != nil {
		b.Fatalf("config: %v", err)
	}
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	in := Input{
		Tool: "bench.export", ServerID: "bench-server", Destination: "bench.invalid",
		Fields: []string{"customer_email", "password", "note", "token"}, Now: now,
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = clf.Classify(in)
	}
}
