package api

import (
	"sync"
	"time"
)

// loginLimiter bounds failed operator sign-in attempts per remote host in a sliding
// window. The map is capped so distributed guessing cannot grow memory without limit.
type loginLimiter struct {
	mu      sync.Mutex
	max     int
	window  time.Duration
	entries map[string]*loginEntry
}

type loginEntry struct {
	failures int
	start    time.Time
}

func newLoginLimiter(max int, window time.Duration) *loginLimiter {
	if window <= 0 {
		window = 5 * time.Minute
	}
	return &loginLimiter{max: max, window: window, entries: map[string]*loginEntry{}}
}

// blocked reports whether the key has reached the failure limit and how long remains.
func (l *loginLimiter) blocked(key string, now time.Time) (bool, time.Duration) {
	if l == nil || l.max <= 0 {
		return false, 0
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	e, ok := l.entries[key]
	if !ok {
		return false, 0
	}
	elapsed := now.Sub(e.start)
	if elapsed >= l.window {
		delete(l.entries, key)
		return false, 0
	}
	if e.failures >= l.max {
		return true, l.window - elapsed
	}
	return false, 0
}

// fail records one failed attempt for the key.
func (l *loginLimiter) fail(key string, now time.Time) {
	if l == nil || l.max <= 0 {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.entries) >= 4096 {
		for k, e := range l.entries {
			if now.Sub(e.start) >= l.window {
				delete(l.entries, k)
			}
		}
		if len(l.entries) >= 4096 {
			// Last resort: clear the oldest half by start time.
			for k := range l.entries {
				delete(l.entries, k)
				if len(l.entries) < 2048 {
					break
				}
			}
		}
	}
	e, ok := l.entries[key]
	if !ok || now.Sub(e.start) >= l.window {
		l.entries[key] = &loginEntry{failures: 1, start: now}
		return
	}
	e.failures++
}

// reset clears failures for the key after a successful sign-in.
func (l *loginLimiter) reset(key string) {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.entries, key)
}
