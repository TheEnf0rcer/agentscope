// Package tracing implements W3C Trace Context compatible ids and OTLP/JSON export.
package tracing

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/TheEnf0rcer/agentscope/internal/domain"
)

var (
	traceparentRe = regexp.MustCompile(`^([0-9a-f]{2})-([0-9a-f]{32})-([0-9a-f]{16})-([0-9a-f]{2})(-.*)?$`)
	hex32Re       = regexp.MustCompile(`^[0-9a-f]{32}$`)
	hex16Re       = regexp.MustCompile(`^[0-9a-f]{16}$`)
)

// NewTraceID returns 16 random bytes as 32 lowercase hex characters.
func NewTraceID() string { return randomHex(16) }

// NewSpanID returns 8 random bytes as 16 lowercase hex characters.
func NewSpanID() string { return randomHex(8) }

func randomHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic("tracing: crypto/rand failed: " + err.Error())
	}
	return hex.EncodeToString(b)
}

// ValidTraceID reports whether s is 32 lowercase hex characters and not all zero.
func ValidTraceID(s string) bool {
	return hex32Re.MatchString(s) && s != "00000000000000000000000000000000"
}

// ValidSpanID reports whether s is 16 lowercase hex characters and not all zero.
func ValidSpanID(s string) bool {
	return hex16Re.MatchString(s) && s != "0000000000000000"
}

// ParseTraceparent parses a W3C traceparent header.
func ParseTraceparent(h string) (traceID, spanID string, ok bool) {
	h = strings.TrimSpace(strings.ToLower(h))
	m := traceparentRe.FindStringSubmatch(h)
	if m == nil {
		return "", "", false
	}
	version := m[1]
	if version == "ff" {
		return "", "", false
	}
	// Version 00 is fixed length; future versions may append fields, which are ignored by v00 parsers.
	if version == "00" && len(h) != 55 {
		return "", "", false
	}
	if !ValidTraceID(m[2]) || !ValidSpanID(m[3]) {
		return "", "", false
	}
	return m[2], m[3], true
}

// FormatTraceparent builds a sampled v00 traceparent.
func FormatTraceparent(traceID, spanID string) string {
	return "00-" + traceID + "-" + spanID + "-01"
}

// Resolve extracts trace and parent span ids from traceparent or AgentScope fallback headers.
// Invalid or missing values are replaced; the returned trace id is always valid.
func Resolve(traceparent, traceHeader, parentHeader string) (traceID, parentSpanID string) {
	if tid, sid, ok := ParseTraceparent(traceparent); ok {
		return tid, sid
	}
	if t := strings.ToLower(strings.TrimSpace(traceHeader)); ValidTraceID(t) {
		traceID = t
	}
	if p := strings.ToLower(strings.TrimSpace(parentHeader)); ValidSpanID(p) {
		parentSpanID = p
	}
	if traceID == "" {
		traceID = NewTraceID()
	}
	return traceID, parentSpanID
}

// OTLP JSON structures (only the fields emitted by AgentScope).
type otlpExport struct {
	ResourceSpans []otlpResourceSpans `json:"resourceSpans"`
}
type otlpResourceSpans struct {
	Resource   otlpResource     `json:"resource"`
	ScopeSpans []otlpScopeSpans `json:"scopeSpans"`
}
type otlpResource struct {
	Attributes []otlpKeyValue `json:"attributes"`
}
type otlpScopeSpans struct {
	Scope otlpScope  `json:"scope"`
	Spans []otlpSpan `json:"spans"`
}
type otlpScope struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}
type otlpSpan struct {
	TraceID           string         `json:"traceId"`
	SpanID            string         `json:"spanId"`
	ParentSpanID      string         `json:"parentSpanId,omitempty"`
	Name              string         `json:"name"`
	Kind              int            `json:"kind"`
	StartTimeUnixNano string         `json:"startTimeUnixNano"`
	EndTimeUnixNano   string         `json:"endTimeUnixNano"`
	Attributes        []otlpKeyValue `json:"attributes"`
	Status            otlpStatus     `json:"status"`
}
type otlpKeyValue struct {
	Key   string    `json:"key"`
	Value otlpValue `json:"value"`
}
type otlpValue struct {
	StringValue *string `json:"stringValue,omitempty"`
}
type otlpStatus struct {
	Code    int    `json:"code"`
	Message string `json:"message,omitempty"`
}

func strAttr(k, v string) otlpKeyValue {
	if v == "" {
		return otlpKeyValue{Key: k, Value: otlpValue{StringValue: strPtr("")}}
	}
	return otlpKeyValue{Key: k, Value: otlpValue{StringValue: &v}}
}
func strPtr(s string) *string { return &s }

// BuildOTLP converts trace events to OTLP/JSON compatible spans.
func BuildOTLP(trace domain.TraceSummary, events []domain.Event) ([]byte, error) {
	spans := make([]otlpSpan, 0, len(events))
	for _, ev := range events {
		start := ev.Timestamp.UTC()
		end := start.Add(time.Duration(maxInt64(ev.DurationMS, 0)) * time.Millisecond)
		attrs := []otlpKeyValue{
			strAttr("agentscope.event.type", ev.Type),
			strAttr("agentscope.event.status", ev.Status),
			strAttr("agentscope.session.id", ev.SessionID),
			strAttr("agentscope.agent.id", ev.AgentID),
			strAttr("agentscope.server.id", ev.ServerID),
			strAttr("agentscope.traffic.id", ev.TrafficID),
			strAttr("agentscope.decision.id", ev.DecisionID),
			strAttr("agentscope.event.summary", ev.Summary),
		}
		if ev.Risk != "" {
			attrs = append(attrs, strAttr("agentscope.risk", ev.Risk))
		}
		if len(ev.Attributes) > 0 && string(ev.Attributes) != "null" {
			attrs = append(attrs, strAttr("agentscope.attributes", string(ev.Attributes)))
		}
		statusCode := 0 // STATUS_CODE_UNSET
		switch ev.Status {
		case "ok":
			statusCode = 1 // STATUS_CODE_OK
		case "error", "blocked":
			statusCode = 2 // STATUS_CODE_ERROR
		}
		spans = append(spans, otlpSpan{
			TraceID: ev.TraceID, SpanID: ev.SpanID, ParentSpanID: ev.ParentSpanID,
			Name: ev.Title, Kind: 1, // SPAN_KIND_INTERNAL
			StartTimeUnixNano: strconv.FormatInt(start.UnixNano(), 10),
			EndTimeUnixNano:   strconv.FormatInt(end.UnixNano(), 10),
			Attributes:        attrs,
			Status:            otlpStatus{Code: statusCode, Message: ev.Status},
		})
	}
	out := otlpExport{ResourceSpans: []otlpResourceSpans{{
		Resource: otlpResource{Attributes: []otlpKeyValue{
			strAttr("service.name", "agentscope"),
			strAttr("service.version", domain.Version),
		}},
		ScopeSpans: []otlpScopeSpans{{
			Scope: otlpScope{Name: "agentscope.trace", Version: domain.Version},
			Spans: spans,
		}},
	}}}
	b, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshal OTLP: %w", err)
	}
	return b, nil
}

func maxInt64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}
