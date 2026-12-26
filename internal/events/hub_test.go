package events

import (
	"testing"
	"time"
)

func TestPublishSubscribeAndSlowClient(t *testing.T) {
	h := NewHub()
	if h.SubscriberCount() != 0 {
		t.Fatalf("initial subscribers = %d", h.SubscriberCount())
	}
	ch, unsub := h.Subscribe(2)
	if h.SubscriberCount() != 1 {
		t.Fatalf("subscribers after subscribe = %d", h.SubscriberCount())
	}
	h.Publish("event.created", map[string]any{"n": 1})
	h.Publish("decision.created", map[string]any{"n": 2})
	if h.SubscriberCount() != 1 {
		t.Fatalf("subscriber dropped too early: %d", h.SubscriberCount())
	}
	m1 := <-ch
	m2 := <-ch
	if m1.Type != "event.created" || m2.Type != "decision.created" {
		t.Fatalf("messages = %+v %+v", m1, m2)
	}
	if m1.TS.IsZero() || time.Since(m1.TS) > time.Minute {
		t.Fatalf("timestamp = %v", m1.TS)
	}

	// Unsubscribe is idempotent and removes the subscriber.
	unsub()
	unsub()
	if h.SubscriberCount() != 0 {
		t.Fatalf("subscribers after unsubscribe = %d", h.SubscriberCount())
	}
	h.Publish("ignored", nil)

	// Slow subscriber: buffer of 1 fills, the next publish closes the channel and removes it.
	slow, unsubSlow := h.Subscribe(1)
	defer unsubSlow()
	h.Publish("first", 1)
	if h.SubscriberCount() != 1 {
		t.Fatalf("slow subscriber dropped on first publish")
	}
	h.Publish("second", 2)
	if h.SubscriberCount() != 0 {
		t.Fatalf("slow subscriber was not removed: %d", h.SubscriberCount())
	}
	got, ok := <-slow
	if !ok || got.Type != "first" {
		t.Fatalf("first buffered message = %+v ok=%v", got, ok)
	}
	if _, ok := <-slow; ok {
		t.Fatal("slow subscriber channel should be closed")
	}
	// Other subscribers still receive messages after a slow subscriber is dropped.
	fast, unsubFast := h.Subscribe(4)
	defer unsubFast()
	h.Publish("after", 3)
	if got := <-fast; got.Type != "after" {
		t.Fatalf("fast subscriber got %+v", got)
	}
}

func TestNilHubAndFilteredTopics(t *testing.T) {
	var h *Hub
	h.Publish("noop", nil) // must not panic
	if h != nil {
		t.Fatal("unexpected hub")
	}
	h2 := NewHub()
	a, unsubA := h2.Subscribe(4)
	b, unsubB := h2.Subscribe(4)
	defer unsubA()
	defer unsubB()
	for i := 0; i < 3; i++ {
		h2.Publish("event.created", i)
	}
	for i := 0; i < 3; i++ {
		if m := <-a; m.Type != "event.created" {
			t.Fatalf("a type = %q", m.Type)
		}
		if m := <-b; m.Type != "event.created" {
			t.Fatalf("b type = %q", m.Type)
		}
	}
	select {
	case m := <-a:
		t.Fatalf("unexpected extra message: %+v", m)
	default:
	}
}
