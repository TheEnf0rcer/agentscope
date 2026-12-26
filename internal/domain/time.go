package domain

import (
	"strings"
	"time"
)

// TimeLayout is a fixed-width RFC3339 UTC layout. Fixed width makes string ordering
// in portable SQL identical to time ordering.
const TimeLayout = "2006-01-02T15:04:05.000000000Z07:00"

// FormatTime formats a time for storage (UTC, fixed width).
func FormatTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(TimeLayout)
}

// ParseTime parses a stored or RFC3339 timestamp. The zero time is returned for "".
func ParseTime(s string) time.Time {
	s = strings.TrimSpace(s)
	if s == "" {
		return time.Time{}
	}
	if t, err := time.Parse(TimeLayout, s); err == nil {
		return t.UTC()
	}
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return t.UTC()
	}
	return time.Time{}
}
