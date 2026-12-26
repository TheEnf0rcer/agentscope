package auth

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLoadOrCreateToken(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "nested", "operator.token")
	token, created, err := LoadOrCreateToken(path)
	if err != nil {
		t.Fatalf("LoadOrCreateToken: %v", err)
	}
	if !created || len(token) < 40 {
		t.Fatalf("created=%v token length=%d", created, len(token))
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat token file: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("token file mode = %o, want 600", perm)
	}
	again, createdAgain, err := LoadOrCreateToken(path)
	if err != nil {
		t.Fatalf("reload token: %v", err)
	}
	if createdAgain || again != token {
		t.Fatalf("token was not reused: created=%v match=%v", createdAgain, again == token)
	}
	if _, _, err := LoadOrCreateToken(""); err == nil {
		t.Fatal("expected empty path error")
	}

	short := filepath.Join(dir, "short.token")
	if err := os.WriteFile(short, []byte("short\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LoadOrCreateToken(short); err == nil || !strings.Contains(err.Error(), "at least") {
		t.Fatalf("short token error = %v", err)
	}
	if _, _, err := LoadOrCreateToken(dir); err == nil {
		t.Fatal("expected error when token path is a directory")
	}
}

func TestSanitizeOperator(t *testing.T) {
	if got := OperatorName(""); got != "operator" {
		t.Fatalf("empty operator = %q", got)
	}
	if got := OperatorName("  \n\t "); got != "operator" {
		t.Fatalf("blank operator = %q", got)
	}
	if got := SanitizeOperator(" Alice\x00\nSmith "); got != "AliceSmith" {
		t.Fatalf("sanitized = %q", got)
	}
	long := strings.Repeat("a", 200)
	if got := OperatorName(long); len(got) != maxOperatorLen {
		t.Fatalf("long operator length = %d", len(got))
	}
}

func TestSessionLifecycle(t *testing.T) {
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	svc := NewService("test-operator-token", time.Hour, true, func() time.Time { return now })
	if !svc.Enabled() || svc.TTL() != time.Hour {
		t.Fatalf("service defaults wrong: enabled=%v ttl=%v", svc.Enabled(), svc.TTL())
	}
	if !svc.VerifyToken("test-operator-token") || svc.VerifyToken("wrong-token") || svc.VerifyToken("") {
		t.Fatal("token verification failed")
	}

	value, expires := svc.NewSession(" Alice ", now)
	if !expires.Equal(now.Add(time.Hour)) {
		t.Fatalf("expiry = %v", expires)
	}
	operator, gotExpiry, ok := svc.ParseSession(value, now.Add(30*time.Minute))
	if !ok || operator != "Alice" || !gotExpiry.Equal(expires) {
		t.Fatalf("parse session = %q %v %v", operator, gotExpiry, ok)
	}
	if _, _, ok := svc.ParseSession(value, expires); ok {
		t.Fatal("expired session was accepted")
	}
	if _, _, ok := svc.ParseSession(value+"x", now); ok {
		t.Fatal("tampered session was accepted")
	}
	if _, _, ok := svc.ParseSession("garbage", now); ok {
		t.Fatal("malformed session was accepted")
	}
	other := NewService("another-operator-token", time.Hour, true, nil)
	if _, _, ok := other.ParseSession(value, now); ok {
		t.Fatal("session signed with another token was accepted")
	}

	disabled := NewService("test-operator-token", time.Hour, false, nil)
	if disabled.Enabled() || disabled.VerifyToken("test-operator-token") {
		t.Fatal("disabled service accepted a token")
	}
	if _, _, ok := disabled.ParseSession(value, now); ok {
		t.Fatal("disabled service accepted a session")
	}
	empty := NewService("", time.Hour, true, nil)
	if empty.VerifyToken("") || empty.VerifyToken("anything") {
		t.Fatal("empty token service accepted a token")
	}
	emptyValue, _ := empty.NewSession("operator", now)
	if _, _, ok := empty.ParseSession(emptyValue, now); ok {
		t.Fatal("empty token service signed a valid session")
	}
}
