// Package auditlog writes operator and identity audit records and provides small
// bounded in-memory helpers for authentication failure logging.
package auditlog

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/TheEnf0rcer/agentscope/internal/domain"
	"github.com/TheEnf0rcer/agentscope/internal/events"
	"github.com/TheEnf0rcer/agentscope/internal/ids"
	"github.com/TheEnf0rcer/agentscope/internal/store"
)

// Actor separates the trusted principal id from its display name. Verified is false
// for unauthenticated attempts and legacy backfilled rows. Source records how the
// identity was established (see domain.ActorSource* values).
type Actor struct {
	ID       string
	Name     string
	Verified bool
	Source   string
}

// Record describes one audit entry to append.
type Record struct {
	Actor      Actor
	Action     string
	TargetType string
	TargetID   string
	Summary    string
	Details    map[string]any
}

// Normalize returns a non-empty actor. The display name falls back to the id.
func (a Actor) Normalize() Actor {
	if a.Name == "" {
		a.Name = a.ID
	}
	if a.ID == "" {
		a.ID = a.Name
	}
	if a.Name == "" && a.ID == "" {
		a.ID, a.Name = "system", "system"
	}
	return a
}

// Write appends one audit record and broadcasts a lightweight invalidation event.
// A storage failure is logged without changing the caller's primary action.
func Write(ctx context.Context, st store.Store, hub *events.Hub, log *slog.Logger, now time.Time, rec Record) *domain.AuditEntry {
	if st == nil {
		return nil
	}
	actor := rec.Actor.Normalize()
	raw := json.RawMessage("{}")
	if rec.Details != nil {
		if b, err := json.Marshal(rec.Details); err == nil {
			raw = b
		}
	}
	summary := rec.Summary
	if len(summary) > 300 {
		summary = summary[:300] + "..."
	}
	source := actor.Source
	if source == "" {
		if actor.Verified {
			source = domain.ActorSourceSystem
		} else {
			source = domain.ActorSourceUnauth
		}
	}
	entry := &domain.AuditEntry{
		ID: ids.New("aud"), Timestamp: now.UTC(), Actor: actor.Name, ActorID: actor.ID, ActorName: actor.Name,
		ActorVerified: actor.Verified, ActorSource: source,
		Action: rec.Action, TargetType: rec.TargetType, TargetID: rec.TargetID, Summary: summary, Details: raw,
	}
	if err := st.CreateAuditEntry(ctx, entry); err != nil {
		if log != nil {
			log.Error("audit write failed", "action", rec.Action, "error_class", fmt.Sprintf("%T", err))
		}
		return nil
	}
	if hub != nil {
		hub.Publish("audit.created", map[string]any{
			"id": entry.ID, "action": entry.Action, "actor": entry.Actor, "actor_id": entry.ActorID,
			"actor_name": entry.ActorName, "target_id": entry.TargetID, "timestamp": entry.Timestamp,
		})
	}
	return entry
}

// Limiter allows at most one entry per key in each window. Its map is bounded so
// repeated failures from many keys cannot grow memory without limit.
type Limiter struct {
	mu      sync.Mutex
	window  time.Duration
	last    map[string]time.Time
	order   []string
	maxKeys int
}

// NewLimiter creates a limiter. A window <= 0 disables suppression.
func NewLimiter(window time.Duration) *Limiter {
	return &Limiter{window: window, last: map[string]time.Time{}, maxKeys: 2048}
}

// Allow reports whether an event for key may be recorded at now.
func (l *Limiter) Allow(key string, now time.Time) bool {
	if l == nil || l.window <= 0 {
		return true
	}
	now = now.UTC()
	l.mu.Lock()
	defer l.mu.Unlock()
	if prev, ok := l.last[key]; ok && now.Sub(prev) < l.window {
		return false
	}
	if _, exists := l.last[key]; !exists {
		if len(l.last) >= l.maxKeys {
			// Drop the oldest half of tracked keys to keep the map bounded.
			drop := len(l.order) / 2
			for _, k := range l.order[:drop] {
				delete(l.last, k)
			}
			l.order = append([]string(nil), l.order[drop:]...)
		}
		l.order = append(l.order, key)
	}
	l.last[key] = now
	return true
}
