package store

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/TheEnf0rcer/agentscope/internal/domain"
)

func TestCreateEventsBatchAtomic(t *testing.T) {
	st := openTestStore(t)
	ctx := context.Background()
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	existing := domain.Event{ID: "evt_existing", TraceID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", SpanID: "1111111111111111", Type: domain.EventUserRequest, Title: "Existing", Timestamp: now}
	if err := st.CreateEvent(ctx, &existing); err != nil {
		t.Fatalf("CreateEvent: %v", err)
	}
	traceID := "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	first := domain.Event{ID: "evt_batch_1", TraceID: traceID, SpanID: "2222222222222222", Type: domain.EventUserRequest, Title: "First", Timestamp: now}
	duplicate := domain.Event{ID: "evt_existing", TraceID: traceID, SpanID: "3333333333333333", Type: domain.EventUserRequest, Title: "Duplicate", Timestamp: now}
	if err := st.CreateEvents(ctx, []*domain.Event{&first, &duplicate}); !errors.Is(err, ErrConflict) {
		t.Fatalf("CreateEvents duplicate err = %v", err)
	}
	if got, err := st.ListTraceEvents(ctx, traceID); err != nil || len(got) != 0 {
		t.Fatalf("failed CreateEvents stored %d events (err=%v)", len(got), err)
	}
	second := domain.Event{ID: "evt_batch_2", TraceID: traceID, SpanID: "4444444444444444", Type: domain.EventToolRequest, Title: "Second", Timestamp: now.Add(time.Second)}
	if err := st.CreateEvents(ctx, []*domain.Event{&first, &second}); err != nil {
		t.Fatalf("CreateEvents valid batch: %v", err)
	}
	if got, err := st.ListTraceEvents(ctx, traceID); err != nil || len(got) != 2 {
		t.Fatalf("CreateEvents valid stored %d events (err=%v)", len(got), err)
	}
	if err := st.CreateEvents(ctx, nil); err != nil {
		t.Fatalf("CreateEvents empty: %v", err)
	}
}
