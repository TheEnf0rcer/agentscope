package provenance

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TheEnf0rcer/agentscope/internal/classification"
	"github.com/TheEnf0rcer/agentscope/internal/domain"
	"github.com/TheEnf0rcer/agentscope/internal/store"
)

func openBenchStore(b *testing.B, name string) (*store.SQLite, string) {
	b.Helper()
	path := filepath.Join(b.TempDir(), name+".db")
	st, err := store.OpenSQLite(path)
	if err != nil {
		b.Fatalf("open store: %v", err)
	}
	b.Cleanup(func() { _ = st.Close() })
	return st, path
}

func newBenchService(b *testing.B, st *store.SQLite) *Service {
	b.Helper()
	clf, err := classification.New(classification.LabConfig())
	if err != nil {
		b.Fatalf("classification: %v", err)
	}
	svc := New(st, clf, Options{Enabled: true, QueueSize: 2048, Workers: 2, IncompleteAfter: 30 * time.Second, RetentionDays: 30})
	b.Cleanup(svc.Close)
	return svc
}

func seedBenchTrace(tb testing.TB, st *store.SQLite, traceID, agentID, sessionID string, calls int, start time.Time) {
	tb.Helper()
	for i := 0; i < calls; i++ {
		at := start.Add(time.Duration(i) * 250 * time.Millisecond)
		if i%2 == 0 {
			addProvenanceCall(tb, st, callSpec{
				TraceID: traceID, AgentID: agentID, SessionID: sessionID, ToolName: "docs.read", Destination: "mock-docs.local",
				ReadOnly: true, Executed: true, At: at,
				Args: map[string]any{"doc_id": fmt.Sprintf("doc-%d", i)},
				Resp: map[string]any{"body": "synthetic document body", "subject": fmt.Sprintf("Document %d", i)},
			})
			continue
		}
		addProvenanceCall(tb, st, callSpec{
			TraceID: traceID, AgentID: agentID, SessionID: sessionID, ToolName: "email.send_email", Destination: "mock-email.local",
			Executed: true, At: at,
			Args: map[string]any{"to": "ada@example.invalid", "subject": fmt.Sprintf("Update %d", i), "body": "synthetic outbound body"},
			Resp: map[string]any{"sent": true},
		})
	}
}

// BenchmarkSyncTraceLarge measures analysis, classification and transactional storage
// for one large synthetic trace with 120 operations (360 stored events).
func BenchmarkSyncTraceLarge(b *testing.B) {
	ctx := context.Background()
	st, _ := openBenchStore(b, "large")
	svc := newBenchService(b, st)
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		b.StopTimer()
		trace := fmt.Sprintf("bench-large-%d", i)
		seedBenchTrace(b, st, trace, "bench-agent", "bench-session", 120, now)
		b.StartTimer()
		if err := svc.SyncTrace(ctx, trace); err != nil {
			b.Fatalf("sync trace: %v", err)
		}
	}
	b.StopTimer()
	nodes, rels, _, _, _, err := st.CountProvenanceRows(ctx)
	if err == nil && b.N > 0 {
		b.ReportMetric(float64(nodes)/float64(b.N), "nodes/op")
		b.ReportMetric(float64(rels)/float64(b.N), "rels/op")
	}
}

// BenchmarkEnqueueEvent measures the non-blocking event processing hand-off. Workers
// coalesce repeated trace notifications and process queued traces in the background.
func BenchmarkEnqueueEvent(b *testing.B) {
	ctx := context.Background()
	st, _ := openBenchStore(b, "queue")
	svc := newBenchService(b, st)
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	const traces = 48
	for i := 0; i < traces; i++ {
		seedBenchTrace(b, st, fmt.Sprintf("bench-queue-%d", i), "bench-agent", "bench-session", 4, now)
	}
	ev := domain.Event{TraceID: "bench-queue-0"}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		ev.TraceID = fmt.Sprintf("bench-queue-%d", i%traces)
		svc.NotifyEvent(ev)
	}
	b.StopTimer()
	flushCtx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	if err := svc.Flush(flushCtx); err != nil {
		b.Fatalf("flush: %v", err)
	}
	stats := svc.Stats()
	b.ReportMetric(float64(stats.Processed), "traces_processed")
	b.ReportMetric(float64(stats.Dropped), "dropped")
}

// BenchmarkConcurrentSyncTraces measures concurrent ingestion and processing of distinct
// traces with 4 operations each across parallel callers.
func BenchmarkConcurrentSyncTraces(b *testing.B) {
	ctx := context.Background()
	st, _ := openBenchStore(b, "concurrent")
	svc := newBenchService(b, st)
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	traces := make([]string, b.N)
	for i := 0; i < b.N; i++ {
		traces[i] = fmt.Sprintf("bench-concurrent-%d", i)
		seedBenchTrace(b, st, traces[i], fmt.Sprintf("agent-%d", i%4), fmt.Sprintf("session-%d", i%4), 4, now)
	}
	var next int64
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			idx := int(atomic.AddInt64(&next, 1) - 1)
			if idx >= len(traces) {
				continue
			}
			if err := svc.SyncTrace(ctx, traces[idx]); err != nil {
				b.Errorf("sync trace: %v", err)
				return
			}
		}
	})
}

// BenchmarkGraphQueryLarge measures indexed graph queries over one large synthetic trace:
// the node page query, the relationship lookup for those nodes and the analysis lookup.
func BenchmarkGraphQueryLarge(b *testing.B) {
	ctx := context.Background()
	st, _ := openBenchStore(b, "graph")
	svc := newBenchService(b, st)
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	trace := "bench-graph-large"
	seedBenchTrace(b, st, trace, "bench-agent", "bench-session", 150, now)
	if err := svc.SyncTrace(ctx, trace); err != nil {
		b.Fatalf("sync trace: %v", err)
	}
	all, total, err := st.QueryProvenanceNodes(ctx, domain.ProvenanceFilter{TraceID: trace, Limit: 1000})
	if err != nil {
		b.Fatalf("query nodes: %v", err)
	}
	rels, _ := st.ListRelationshipsForNodes(ctx, func() []string {
		ids := make([]string, 0, len(all))
		for _, n := range all {
			ids = append(ids, n.ID)
		}
		return ids
	}())
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		nodes, _, err := st.QueryProvenanceNodes(ctx, domain.ProvenanceFilter{TraceID: trace, Limit: 1000})
		if err != nil {
			b.Fatalf("query nodes: %v", err)
		}
		ids := make([]string, 0, len(nodes))
		for _, n := range nodes {
			ids = append(ids, n.ID)
		}
		if _, err := st.ListRelationshipsForNodes(ctx, ids); err != nil {
			b.Fatalf("query relationships: %v", err)
		}
		if _, err := st.ListAnalysesForTraces(ctx, []string{trace}); err != nil {
			b.Fatalf("query analyses: %v", err)
		}
	}
	b.StopTimer()
	b.ReportMetric(float64(total), "total_nodes")
	b.ReportMetric(float64(len(rels)), "relationships")
}

// BenchmarkDatabaseGrowth measures end-to-end ingestion of small traces (8 operations
// each) and reports measured on-disk growth per trace after the run. On-disk bytes include
// the SQLite WAL file while the connection is open.
func BenchmarkDatabaseGrowth(b *testing.B) {
	ctx := context.Background()
	st, path := openBenchStore(b, "growth")
	svc := newBenchService(b, st)
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	fileSize := func() int64 {
		size := int64(0)
		for _, p := range []string{path, path + "-wal"} {
			if info, err := os.Stat(p); err == nil {
				size += info.Size()
			}
		}
		return size
	}
	baseline := fileSize()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		trace := fmt.Sprintf("bench-growth-%d", i)
		seedBenchTrace(b, st, trace, "growth-agent", "growth-session", 8, now)
		if err := svc.SyncTrace(ctx, trace); err != nil {
			b.Fatalf("sync trace: %v", err)
		}
	}
	b.StopTimer()
	nodes, _, _, _, _, err := st.CountProvenanceRows(ctx)
	if err != nil {
		b.Fatalf("count rows: %v", err)
	}
	size := fileSize()
	if b.N > 0 {
		b.ReportMetric(float64(size-baseline)/float64(b.N), "disk_bytes/trace")
		b.ReportMetric(float64(nodes)/float64(b.N), "nodes/trace")
	}
	b.ReportMetric(float64(size-baseline), "disk_bytes_ingested")
	b.ReportMetric(float64(nodes), "nodes_total")
}
