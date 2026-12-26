// Package provenance builds privacy-safe data flow graphs, classification records,
// evidence references, and defensive findings from observable AgentScope events.
// It never stores raw payload values and never claims to observe private model reasoning.
package provenance

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/TheEnf0rcer/agentscope/internal/classification"
	"github.com/TheEnf0rcer/agentscope/internal/domain"
	"github.com/TheEnf0rcer/agentscope/internal/events"
	"github.com/TheEnf0rcer/agentscope/internal/redact"
	"github.com/TheEnf0rcer/agentscope/internal/store"
)

// Options bounds background processing and retention.
type Options struct {
	Enabled         bool
	QueueSize       int
	Workers         int
	IncompleteAfter time.Duration
	RetentionDays   int
	RedactionFields func() []string
	ScrubText       func(string) string
	Hub             *events.Hub
	Now             func() time.Time
}

// Stats reports bounded queue counters without blocking callers.
type Stats struct {
	Queued    int    `json:"queued"`
	InFlight  int    `json:"in_flight"`
	Processed int64  `json:"processed"`
	Skipped   int64  `json:"skipped_unchanged"`
	Failed    int64  `json:"failed"`
	Dropped   int64  `json:"dropped"`
	LastError string `json:"last_error,omitempty"`
}

// Service owns the bounded provenance queue and trace analysis.
type Service struct {
	st         store.Store
	clf        *classification.Engine
	enabled    bool
	incomplete time.Duration
	retention  time.Duration
	queueSize  int
	workers    int
	redFields  func() []string
	scrub      func(string) string
	hub        *events.Hub
	now        func() time.Time

	queue  chan string
	cancel context.CancelFunc
	wg     sync.WaitGroup
	closed bool

	mu        sync.Mutex
	pending   map[string]bool
	queued    int
	inFlight  int
	processed int64
	skipped   int64
	failed    int64
	dropped   int64
	lastErr   string

	processMu sync.Mutex
}

// New creates a provenance service and starts its bounded workers when enabled.
func New(st store.Store, clf *classification.Engine, opts Options) *Service {
	if opts.QueueSize <= 0 {
		opts.QueueSize = 1024
	}
	if opts.Workers <= 0 {
		// Trace processing is serialised around the store, so one worker is the
		// useful default; configuration may still request more.
		opts.Workers = 1
	}
	if opts.IncompleteAfter <= 0 {
		opts.IncompleteAfter = 30 * time.Second
	}
	if opts.Now == nil {
		opts.Now = func() time.Time { return time.Now().UTC() }
	}
	if opts.RedactionFields == nil {
		opts.RedactionFields = func() []string { return redact.DefaultFields() }
	}
	if opts.ScrubText == nil {
		opts.ScrubText = func(s string) string { return s }
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := &Service{
		st: st, clf: clf, enabled: opts.Enabled, incomplete: opts.IncompleteAfter,
		retention: time.Duration(opts.RetentionDays) * 24 * time.Hour, queueSize: opts.QueueSize,
		workers: opts.Workers, redFields: opts.RedactionFields, scrub: opts.ScrubText, hub: opts.Hub, now: opts.Now,
		queue: make(chan string, opts.QueueSize), cancel: cancel, pending: map[string]bool{},
	}
	if s.enabled {
		for i := 0; i < s.workers; i++ {
			s.wg.Add(1)
			go s.worker(ctx)
		}
	}
	return s
}

// Enabled reports whether provenance processing is active.
func (s *Service) Enabled() bool { return s != nil && s.enabled }

// Classifier returns the classifier used for classification and approved destinations.
func (s *Service) Classifier() *classification.Engine {
	if s == nil {
		return nil
	}
	return s.clf
}

// Close stops workers and waits for in-flight trace processing to finish.
func (s *Service) Close() {
	if s == nil {
		return
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	s.mu.Unlock()
	s.cancel()
	s.wg.Wait()
}

func (s *Service) worker(ctx context.Context) {
	defer s.wg.Done()
	for {
		select {
		case <-ctx.Done():
			return
		case traceID := <-s.queue:
			s.mu.Lock()
			s.queued--
			if s.queued < 0 {
				s.queued = 0
			}
			delete(s.pending, traceID)
			s.inFlight++
			s.mu.Unlock()
			if err := s.SyncTrace(ctx, traceID); err != nil && !errors.Is(err, context.Canceled) {
				s.mu.Lock()
				s.failed++
				s.lastErr = err.Error()
				s.mu.Unlock()
			}
			s.mu.Lock()
			s.inFlight--
			s.mu.Unlock()
		}
	}
}

// NotifyEvent enqueues the event's trace for background provenance processing.
// It never blocks proxy traffic: a full queue drops the notification and increments a counter.
func (s *Service) NotifyEvent(ev domain.Event) {
	if s == nil || !s.enabled || ev.TraceID == "" {
		return
	}
	s.Enqueue(ev.TraceID)
}

// Enqueue adds a trace to the bounded queue. Duplicate pending traces are coalesced.
func (s *Service) Enqueue(traceID string) bool {
	if s == nil || !s.enabled || traceID == "" {
		return true
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return false
	}
	if s.pending[traceID] {
		s.mu.Unlock()
		return true
	}
	if s.queued >= s.queueSize {
		s.dropped++
		s.mu.Unlock()
		return false
	}
	s.pending[traceID] = true
	s.queued++
	// The queue capacity equals queueSize and queued never exceeds it, so this send fits.
	s.queue <- traceID
	s.mu.Unlock()
	return true
}

// Flush waits until all queued and in-flight trace work has finished or ctx ends.
func (s *Service) Flush(ctx context.Context) error {
	if s == nil || !s.enabled {
		return nil
	}
	ticker := time.NewTicker(2 * time.Millisecond)
	defer ticker.Stop()
	for {
		s.mu.Lock()
		idle := s.queued == 0 && s.inFlight == 0
		s.mu.Unlock()
		if idle {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

// Stats returns bounded queue counters.
func (s *Service) Stats() Stats {
	if s == nil {
		return Stats{}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return Stats{Queued: s.queued, InFlight: s.inFlight, Processed: s.processed, Skipped: s.skipped, Failed: s.failed, Dropped: s.dropped, LastError: s.lastErr}
}

// Backfill synchronously analyzes the most recent traces without analyses and retries
// old incomplete traces, bounded by limit for each group.
func (s *Service) Backfill(ctx context.Context, limit int) (int, error) {
	if s == nil || !s.enabled {
		return 0, nil
	}
	missing, err := s.st.ListTraceIDsWithoutAnalysis(ctx, limit)
	if err != nil {
		return 0, err
	}
	done := 0
	for _, traceID := range missing {
		if err := ctx.Err(); err != nil {
			return done, err
		}
		if err := s.SyncTrace(ctx, traceID); err != nil {
			return done, err
		}
		done++
	}
	if s.incomplete > 0 {
		retry, err := s.st.ListIncompleteTraceIDs(ctx, s.now().Add(-s.incomplete), limit)
		if err != nil {
			return done, err
		}
		for _, traceID := range retry {
			if err := ctx.Err(); err != nil {
				return done, err
			}
			if err := s.SyncTrace(ctx, traceID); err != nil {
				return done, err
			}
		}
	}
	return done, nil
}

// Prune removes provenance rows older than the configured retention window.
func (s *Service) Prune(ctx context.Context, now time.Time) (int64, error) {
	if s == nil || s.retention <= 0 {
		return 0, nil
	}
	return s.st.PruneProvenance(ctx, now.Add(-s.retention))
}

// SyncTrace analyzes one trace synchronously. It is idempotent and skips DB writes
// when neither the observable trace state nor the analysis signature changed.
func (s *Service) SyncTrace(ctx context.Context, traceID string) error {
	if s == nil || !s.enabled || traceID == "" {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	s.processMu.Lock()
	defer s.processMu.Unlock()
	return s.syncTraceLocked(ctx, traceID)
}
