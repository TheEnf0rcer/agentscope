// Package events provides a small in-process publish/subscribe hub used by the
// WebSocket endpoint. Publishing never blocks on a slow subscriber.
package events

import (
	"sync"
	"time"
)

// Message is the JSON envelope sent to WebSocket clients.
type Message struct {
	Type string    `json:"type"`
	TS   time.Time `json:"ts"`
	Data any       `json:"data"`
}

// Hub is a non-blocking fan-out publisher.
type Hub struct {
	mu     sync.RWMutex
	subs   map[int]chan Message
	nextID int
}

// NewHub creates an empty hub.
func NewHub() *Hub {
	return &Hub{subs: map[int]chan Message{}}
}

// Publish sends a message to every subscriber. A subscriber whose buffer is full
// is disconnected (its channel is closed) so slow clients cannot block publishers
// or accumulate unbounded state.
func (h *Hub) Publish(topic string, data any) {
	if h == nil {
		return
	}
	msg := Message{Type: topic, TS: time.Now().UTC(), Data: data}
	h.mu.Lock()
	defer h.mu.Unlock()
	for id, ch := range h.subs {
		select {
		case ch <- msg:
		default:
			close(ch)
			delete(h.subs, id)
		}
	}
}

// Subscribe returns a receive channel and an unsubscribe function.
func (h *Hub) Subscribe(buffer int) (<-chan Message, func()) {
	if buffer <= 0 {
		buffer = 64
	}
	ch := make(chan Message, buffer)
	h.mu.Lock()
	id := h.nextID
	h.nextID++
	h.subs[id] = ch
	h.mu.Unlock()
	var once sync.Once
	return ch, func() {
		once.Do(func() {
			h.mu.Lock()
			delete(h.subs, id)
			h.mu.Unlock()
			// Do not close ch here: deleting it under the lock stops future sends,
			// and the subscriber stops reading after unsubscribing.
		})
	}
}

// SubscriberCount returns the number of active subscribers (used in tests).
func (h *Hub) SubscriberCount() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.subs)
}
