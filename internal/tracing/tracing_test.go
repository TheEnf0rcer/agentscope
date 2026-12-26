package tracing

import (
	"encoding/json"
	"strconv"
	"testing"
	"time"

	"github.com/TheEnf0rcer/agentscope/internal/domain"
)

func TestTraceparent(t *testing.T) {
	tid := "0123456789abcdef0123456789abcdef"
	sid := "0123456789abcdef"
	good := []string{
		"00-" + tid + "-" + sid + "-01",
		"00-" + tid + "-" + sid + "-00",
		"01-" + tid + "-" + sid + "-01-extra",
		" 00-" + tid + "-" + sid + "-01 ",
	}
	for _, h := range good {
		gotT, gotS, ok := ParseTraceparent(h)
		if !ok || gotT != tid || gotS != sid {
			t.Fatalf("ParseTraceparent(%q) = %q,%q,%v", h, gotT, gotS, ok)
		}
	}
	bad := []string{
		"", "00-abc-def-01", "ff-" + tid + "-" + sid + "-01",
		"00-00000000000000000000000000000000-" + sid + "-01",
		"00-" + tid + "-0000000000000000-01",
		"00-" + tid + "-" + sid + "-01-extra",
		"00-0123456789ABCDEF0123456789ABCDEF-" + sid + "-01", // uppercase rejected before trim/lower? trim/lower makes it valid; removed below
		"00-" + tid + "-" + sid,
	}
	// Uppercase is normalized to lowercase and accepted.
	if tt, ss, ok := ParseTraceparent("00-0123456789ABCDEF0123456789ABCDEF-0123456789ABCDEF-01"); !ok || tt != tid || ss != sid {
		t.Fatalf("uppercase traceparent should normalize, got %q %q %v", tt, ss, ok)
	}
	for _, h := range bad {
		if h == "00-0123456789ABCDEF0123456789ABCDEF-"+sid+"-01" {
			continue
		}
		if _, _, ok := ParseTraceparent(h); ok {
			t.Fatalf("expected invalid traceparent %q", h)
		}
	}
	if got := FormatTraceparent(tid, sid); got != "00-"+tid+"-"+sid+"-01" {
		t.Fatalf("FormatTraceparent = %q", got)
	}
}

func TestIDsAndResolve(t *testing.T) {
	tid := NewTraceID()
	sid := NewSpanID()
	if !ValidTraceID(tid) || !ValidSpanID(sid) {
		t.Fatalf("generated ids invalid: %q %q", tid, sid)
	}
	if ValidTraceID("00000000000000000000000000000000") || ValidSpanID("0000000000000000") {
		t.Fatal("zero ids must be invalid")
	}
	if ValidTraceID("ABCDEF0123456789abcdef0123456789") || ValidSpanID("short") {
		t.Fatal("invalid format accepted")
	}
	parent := "fedcba9876543210"
	gotT, gotP := Resolve("00-"+tid+"-"+parent+"-01", "ignored", "ignored")
	if gotT != tid || gotP != parent {
		t.Fatalf("traceparent precedence failed: %q %q", gotT, gotP)
	}
	gotT, gotP = Resolve("bad", tid, parent)
	if gotT != tid || gotP != parent {
		t.Fatalf("fallback failed: %q %q", gotT, gotP)
	}
	gotT, gotP = Resolve("bad", "bad", "bad")
	if !ValidTraceID(gotT) || gotP != "" {
		t.Fatalf("invalid inputs should generate trace and empty parent: %q %q", gotT, gotP)
	}
}

func TestBuildOTLP(t *testing.T) {
	start := time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC)
	traceID := "0123456789abcdef0123456789abcdef"
	events := []domain.Event{
		{ID: "evt_1", TraceID: traceID, SpanID: "1111111111111111", SessionID: "s1", AgentID: "a1",
			Type: domain.EventUserRequest, Title: "User request", Summary: "hello", Timestamp: start, Status: "ok", Risk: "low"},
		{ID: "evt_2", TraceID: traceID, SpanID: "2222222222222222", ParentSpanID: "1111111111111111",
			Type: domain.EventToolResponse, Title: "Blocked call", Summary: "denied", Timestamp: start.Add(50 * time.Millisecond),
			DurationMS: 25, Status: "blocked", Risk: "high", Attributes: json.RawMessage(`{"reason":"explicit_deny"}`)},
	}
	summary := domain.TraceSummary{TraceID: traceID, EventCount: 2}
	out, err := BuildOTLP(summary, events)
	if err != nil {
		t.Fatalf("BuildOTLP: %v", err)
	}
	var doc struct {
		ResourceSpans []struct {
			Resource struct {
				Attributes []struct {
					Key   string `json:"key"`
					Value struct {
						StringValue string `json:"stringValue"`
					} `json:"value"`
				} `json:"attributes"`
			} `json:"resource"`
			ScopeSpans []struct {
				Scope struct {
					Name string `json:"name"`
				} `json:"scope"`
				Spans []struct {
					TraceID           string `json:"traceId"`
					SpanID            string `json:"spanId"`
					ParentSpanID      string `json:"parentSpanId"`
					Name              string `json:"name"`
					StartTimeUnixNano string `json:"startTimeUnixNano"`
					EndTimeUnixNano   string `json:"endTimeUnixNano"`
					Attributes        []struct {
						Key string `json:"key"`
					} `json:"attributes"`
					Status struct {
						Code    int    `json:"code"`
						Message string `json:"message"`
					} `json:"status"`
				} `json:"spans"`
			} `json:"scopeSpans"`
		} `json:"resourceSpans"`
	}
	if err := json.Unmarshal(out, &doc); err != nil {
		t.Fatalf("unmarshal OTLP: %v", err)
	}
	if len(doc.ResourceSpans) != 1 || len(doc.ResourceSpans[0].ScopeSpans) != 1 {
		t.Fatalf("unexpected OTLP shape: %s", out)
	}
	spans := doc.ResourceSpans[0].ScopeSpans[0].Spans
	if len(spans) != 2 {
		t.Fatalf("span count = %d", len(spans))
	}
	if spans[0].TraceID != traceID || spans[0].Status.Code != 1 || spans[1].Status.Code != 2 {
		t.Fatalf("span status/trace mismatch: %+v", spans)
	}
	if spans[1].ParentSpanID != "1111111111111111" || spans[1].Name != "Blocked call" {
		t.Fatalf("parent/name mismatch: %+v", spans[1])
	}
	if spans[1].StartTimeUnixNano != strconv.FormatInt(start.Add(50*time.Millisecond).UnixNano(), 10) || spans[1].EndTimeUnixNano != strconv.FormatInt(start.Add(75*time.Millisecond).UnixNano(), 10) {
		t.Fatalf("timestamps: %s -> %s", spans[1].StartTimeUnixNano, spans[1].EndTimeUnixNano)
	}
	// Empty trace still returns a valid OTLP document.
	empty, err := BuildOTLP(domain.TraceSummary{}, nil)
	if err != nil || !json.Valid(empty) {
		t.Fatalf("empty BuildOTLP: %v %s", err, empty)
	}
}
