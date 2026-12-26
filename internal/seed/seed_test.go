package seed_test

import (
	"context"
	"io"
	"log/slog"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/TheEnf0rcer/agentscope/internal/approval"
	"github.com/TheEnf0rcer/agentscope/internal/config"
	"github.com/TheEnf0rcer/agentscope/internal/domain"
	"github.com/TheEnf0rcer/agentscope/internal/engine"
	"github.com/TheEnf0rcer/agentscope/internal/events"
	"github.com/TheEnf0rcer/agentscope/internal/inventory"
	"github.com/TheEnf0rcer/agentscope/internal/lab"
	"github.com/TheEnf0rcer/agentscope/internal/policy"
	"github.com/TheEnf0rcer/agentscope/internal/proxy"
	"github.com/TheEnf0rcer/agentscope/internal/seed"
	"github.com/TheEnf0rcer/agentscope/internal/store"
	"github.com/TheEnf0rcer/agentscope/internal/synth"
)

func TestSeedDemoDataIsIdempotentAndProducesActivity(t *testing.T) {
	policyData, err := os.ReadFile("../../config/policy.yaml")
	if err != nil {
		t.Fatal(err)
	}
	policyPath := filepath.Join(t.TempDir(), "policy.yaml")
	if err := os.WriteFile(policyPath, []byte(strings.Replace(string(policyData), "timeout_seconds: 60", "timeout_seconds: 1", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load("../../config/agentscope.yaml")
	if err != nil {
		t.Fatal(err)
	}
	labSrv := httptest.NewServer(lab.NewHTTPServer(synth.NewStore()).Handler())
	defer labSrv.Close()
	cfg.Storage.DSN = ":memory:"
	cfg.Policy.Path = policyPath
	cfg.Lab.Enabled = false
	cfg.Demo.Seed = true
	cfg.Demo.RunLabOnSeed = true
	cfg.Servers = []config.ServerConfigEntry{{
		ID: "mock-mcp-http", Name: "Mock MCP HTTP", Transport: "streamable_http",
		URL: labSrv.URL + "/mcp", Timeout: config.Duration(10 * time.Second),
	}}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("config invalid: %v", err)
	}
	st, err := store.OpenSQLite(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	pol, err := policy.NewEngine(policyPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	hub := events.NewHub()
	gate := approval.NewGate(st, hub)
	eng := engine.New(st, pol, cfg, hub, gate)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	mgr := proxy.NewManager(cfg, labSrv.URL, st, eng, hub, logger)
	inv := inventory.New(st, pol, cfg, labSrv.URL, mgr.HealthFor)
	mgr.SetInventory(inv)
	if err := inv.EnsureHTTPTools(context.Background()); err != nil {
		t.Fatal(err)
	}
	runner := lab.NewRunner(policyPath, nil, st, hub)
	deps := seed.Deps{Cfg: cfg, Store: st, Hub: hub, Inventory: inv, Proxy: mgr, Lab: runner, Logger: logger}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	rep, err := seed.Run(ctx, deps)
	if err != nil {
		t.Fatalf("seed.Run: %v", err)
	}
	if rep.Skipped || rep.TrafficSeeded < 15 || rep.FindingsCreated != 2 || rep.FindingsUpdated != 0 || !rep.ApprovalDeferred {
		t.Fatalf("seed report = %+v", rep)
	}
	if rep.LabRun == nil || rep.LabRun.Passed != 10 || rep.LabRun.Total != 10 {
		t.Fatalf("seed lab run = %+v", rep.LabRun)
	}
	// Give the intentionally deferred approval call time to expire (1s test timeout) before closing the store.
	time.Sleep(1300 * time.Millisecond)
	mgr.Close()
	// Traffic and decisions were persisted with redaction and expected outcomes.
	_, total, err := st.ListTraffic(ctx, domain.TrafficFilter{Limit: 500})
	if err != nil {
		t.Fatal(err)
	}
	if total < rep.TrafficSeeded {
		t.Fatalf("persisted traffic = %d, seeded = %d", total, rep.TrafficSeeded)
	}
	blocked, _, err := st.ListTraffic(ctx, domain.TrafficFilter{Decision: domain.DispBlocked, Limit: 100})
	if err != nil || len(blocked) < 3 {
		t.Fatalf("blocked seeded traffic = %d, %v", len(blocked), err)
	}
	approved, _, err := st.ListTraffic(ctx, domain.TrafficFilter{Decision: domain.DispApproved, Limit: 20})
	if err != nil || len(approved) != 0 {
		t.Fatalf("approved seeded traffic = %d, %v (no seed scenario approves)", len(approved), err)
	}
	timedOut, _, err := st.ListTraffic(ctx, domain.TrafficFilter{Decision: domain.DispTimeout, Limit: 20})
	if err != nil || len(timedOut) != 1 || timedOut[0].SessionID != "demo-approval-1" || timedOut[0].Executed {
		t.Fatalf("timed-out seeded traffic = %+v, %v", timedOut, err)
	}
	allowed, _, err := st.ListTraffic(ctx, domain.TrafficFilter{Decision: domain.DispAllowed, Limit: 50})
	if err != nil || len(allowed) < 5 {
		t.Fatalf("allowed seeded traffic = %d, %v", len(allowed), err)
	}
	for _, tr := range blocked {
		if tr.Executed {
			t.Fatalf("blocked traffic was executed: %+v", tr)
		}
	}
	findings, err := st.ListFindings(ctx, domain.FindingFilter{Limit: 50})
	if err != nil || len(findings) != 2 {
		t.Fatalf("findings = %d, %v", len(findings), err)
	}
	for _, f := range findings {
		if f.Source != "demo" || f.Severity != domain.RiskHigh || f.Status != domain.FindingOpen {
			t.Fatalf("unexpected demo finding: %+v", f)
		}
	}
	tools, err := st.ListTools(ctx)
	if err != nil || len(tools) < 15 {
		t.Fatalf("inventory tools = %d, %v", len(tools), err)
	}
	// Second run must skip without creating duplicate traffic or findings.
	rep2, err := seed.Run(ctx, deps)
	if err != nil || !rep2.Skipped || rep2.TrafficSeeded != 0 || rep2.LabRun != nil {
		t.Fatalf("second seed run = %+v, %v", rep2, err)
	}
	_, total2, _ := st.ListTraffic(ctx, domain.TrafficFilter{Limit: 500})
	if total2 != total {
		t.Fatalf("second seed changed traffic count: %d -> %d", total, total2)
	}
	runs, err := st.ListLabRuns(ctx, 10)
	if err != nil || len(runs) != 1 {
		t.Fatalf("lab runs after second seed = %d, %v", len(runs), err)
	}
	_ = st.Close()
}

func TestSeedDisabledIsNoOp(t *testing.T) {
	st, err := store.OpenSQLite(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	rep, err := seed.Run(context.Background(), seed.Deps{Cfg: &config.Config{}})
	if err != nil || !rep.Skipped {
		t.Fatalf("disabled seed = %+v, %v", rep, err)
	}
}
