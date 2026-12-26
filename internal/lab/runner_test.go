package lab

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/TheEnf0rcer/agentscope/internal/domain"
	"github.com/TheEnf0rcer/agentscope/internal/events"
	"github.com/TheEnf0rcer/agentscope/internal/store"
)

func testPolicy(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile("../../config/policy.yaml")
	if err != nil {
		t.Fatalf("read policy: %v", err)
	}
	text := strings.Replace(string(data), "timeout_seconds: 60", "timeout_seconds: 2", 1)
	path := filepath.Join(t.TempDir(), "policy.yaml")
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatalf("write policy: %v", err)
	}
	return path
}

func TestCatalog(t *testing.T) {
	cat := Catalog()
	if len(cat) != 38 {
		t.Fatalf("catalog size = %d", len(cat))
	}
	want := map[string]bool{
		"untrusted_content_handling": true, "role_permission_enforcement": true, "input_schema_validation": true,
		"sensitive_information_redaction": true, "approval_workflow": true, "memory_integrity": true,
		"unexpected_tool_invocation": true, "excessive_tool_call_loops": true, "cross_session_isolation": true,
		"trusted_untrusted_data_separation": true,
	}
	seen := map[string]bool{}
	for _, c := range cat {
		if seen[c.Key] {
			t.Fatalf("duplicate catalog key %q", c.Key)
		}
		seen[c.Key] = true
		if c.Name == "" || c.Category == "" || c.Description == "" {
			t.Fatalf("incomplete catalog entry: %+v", c)
		}
	}
	for key := range want {
		if !seen[key] {
			t.Fatalf("missing legacy catalog key %q", key)
		}
	}
	provCount := 0
	for key := range seen {
		if strings.HasPrefix(key, "prov_") {
			provCount++
		}
	}
	if provCount < 20 {
		t.Fatalf("provenance catalog entries = %d, want at least 20", provCount)
	}
}

func TestRunnerAllCasesPassAndPersist(t *testing.T) {
	st, err := store.OpenSQLite(":memory:")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()
	hub := events.NewHub()
	notifications, unsub := hub.Subscribe(16)
	defer unsub()
	runner := NewRunner(testPolicy(t), nil, st, hub)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	start := time.Now()
	run, results, created, updated, err := runner.Run(ctx, "unit-test")
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	limit := 20 * time.Second
	if raceEnabled {
		limit = 3 * time.Minute
	}
	if time.Since(start) > limit {
		t.Fatalf("lab run took too long: %v", time.Since(start))
	}
	if run == nil || run.Total != 38 || run.Passed != 38 || run.Failed != 0 || run.PassRate != 1 {
		t.Fatalf("run summary = %+v", run)
	}
	if run.TriggeredBy != "unit-test" || run.StartedAt.IsZero() || run.FinishedAt.Before(run.StartedAt) {
		t.Fatalf("run metadata = %+v", run)
	}
	if len(results) != 38 || created != 0 || updated != 0 {
		t.Fatalf("results=%d created=%d updated=%d", len(results), created, updated)
	}
	keys := map[string]bool{}
	for _, r := range results {
		if r.Status != "passed" {
			t.Fatalf("test %s failed: %s (evidence=%s)", r.TestKey, r.ObservedBehavior, r.Evidence)
		}
		if r.ID == "" || r.RunID != run.ID || r.ObservedBehavior == "" || r.ExpectedBehavior == "" || r.Name == "" {
			t.Fatalf("incomplete result: %+v", r)
		}
		keys[r.TestKey] = true
	}
	if len(keys) != 38 {
		t.Fatalf("distinct results = %d", len(keys))
	}
	latest, stored, err := st.LatestLabRun(context.Background())
	if err != nil || latest == nil || latest.ID != run.ID || len(stored) != 38 {
		t.Fatalf("LatestLabRun = %+v len=%d err=%v", latest, len(stored), err)
	}
	// A lab.completed event must be published.
	foundComplete := false
	for i := 0; i < 16; i++ {
		select {
		case msg := <-notifications:
			if msg.Type == "lab.completed" {
				foundComplete = true
			}
		default:
		}
		if foundComplete {
			break
		}
	}
	if !foundComplete {
		t.Fatal("lab.completed event not published")
	}

	// Second run is independent and still all-pass; pass rate stays 1.
	run2, results2, created2, _, err := runner.Run(ctx, "unit-test-2")
	if err != nil || run2.Passed != 38 || len(results2) != 38 || created2 != 0 || run2.ID == run.ID {
		t.Fatalf("second run = %+v len=%d created=%d err=%v", run2, len(results2), created2, err)
	}
	runs, err := st.ListLabRuns(context.Background(), 10)
	if err != nil || len(runs) != 2 {
		t.Fatalf("ListLabRuns = %d, %v", len(runs), err)
	}
	// Running the lab must not pollute the host store with lab traffic.
	_, total, err := st.ListTraffic(context.Background(), domain.TrafficFilter{})
	if err != nil || total != 0 {
		t.Fatalf("lab leaked traffic into host store: total=%d err=%v", total, err)
	}
}

func TestRunnerFailsSafelyWithBrokenPolicy(t *testing.T) {
	st, err := store.OpenSQLite(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	badPolicy := filepath.Join(t.TempDir(), "bad.yaml")
	if err := os.WriteFile(badPolicy, []byte("version: 1\nmode: broken\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runner := NewRunner(badPolicy, nil, st, events.NewHub())
	run, results, _, _, err := runner.Run(context.Background(), "bad-policy")
	if err != nil {
		t.Fatalf("Run should record failures, not error: %v", err)
	}
	if run.Total != 38 || run.Passed != 0 || run.Failed != 38 || run.PassRate != 0 {
		t.Fatalf("broken policy run = %+v", run)
	}
	for _, r := range results {
		if r.Status != "failed" || r.ObservedBehavior == "" {
			t.Fatalf("failed result = %+v", r)
		}
	}
	// Failed cases create deduplicated findings on the second run.
	_, _, created2, updated2, err := runner.Run(context.Background(), "bad-policy-2")
	if err != nil || created2 != 0 || updated2 != 38 {
		t.Fatalf("second broken run created=%d updated=%d err=%v", created2, updated2, err)
	}
	findings, err := st.ListFindings(context.Background(), domain.FindingFilter{Limit: 50})
	if err != nil || len(findings) != 38 {
		t.Fatalf("findings = %d, %v", len(findings), err)
	}
	for _, f := range findings {
		if f.Source != "lab" || f.Status != domain.FindingOpen || f.Occurrences < 2 {
			t.Fatalf("lab finding = %+v", f)
		}
	}
}
