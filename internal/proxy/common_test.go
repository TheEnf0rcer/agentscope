package proxy

import (
	"bufio"
	"bytes"
	"errors"
	"strings"
	"testing"
)

func TestStreamCaptureForwardsFullBodyAndBoundsCapture(t *testing.T) {
	body := strings.Repeat("a", 100000)
	var dst bytes.Buffer
	chunks := 0
	captured, truncated, readErr, writeErr := streamCapture(&dst, strings.NewReader(body), 1024, func() { chunks++ }, nil)
	if readErr != nil || writeErr != nil {
		t.Fatalf("streamCapture errors: read=%v write=%v", readErr, writeErr)
	}
	if dst.String() != body {
		t.Fatalf("forwarded %d bytes, want %d", dst.Len(), len(body))
	}
	if !truncated || len(captured) != 1024 || captured[0] != 'a' {
		t.Fatalf("captured len=%d truncated=%v, want 1024 true", len(captured), truncated)
	}
	if chunks == 0 {
		t.Fatal("flush hook was not called")
	}
}

type failingWriter struct{ err error }

func (f failingWriter) Write([]byte) (int, error) { return 0, f.err }

func TestStreamCaptureReportsWriteFailure(t *testing.T) {
	boom := errors.New("client gone")
	captured, truncated, readErr, writeErr := streamCapture(failingWriter{boom}, strings.NewReader("payload"), 100, nil, nil)
	if !errors.Is(writeErr, boom) || readErr != nil || truncated || len(captured) != 0 {
		t.Fatalf("write failure result: captured=%q truncated=%v readErr=%v writeErr=%v", captured, truncated, readErr, writeErr)
	}
}

func TestSniffJSON(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want bool
	}{
		{`{"jsonrpc":"2.0"}`, true},
		{"  \n[1,2]", true},
		{"<html>", false},
		{"", false},
	} {
		if got := sniffJSON(bufio.NewReaderSize(strings.NewReader(tc.in), 32*1024)); got != tc.want {
			t.Fatalf("sniffJSON(%q) = %v, want %v", tc.in, got, tc.want)
		}
	}
}
