// Package auth implements local operator authentication for AgentScope. It covers the
// operator dashboard and API with a local token, signed session cookies, and an operator
// identity for audit records. Agent-facing endpoints (MCP proxy and HTTP tool gateway)
// do not use this package.
package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode"
)

const (
	// CookieName is the HttpOnly cookie that holds the signed operator session.
	CookieName = "agentscope_operator"
	// MinTokenLength is the shortest accepted operator token.
	MinTokenLength = 8
	sessionVersion = "v1"
	maxOperatorLen = 80
)

// LoadOrCreateToken reads an operator token from path. If the file does not exist, it
// generates a random token and writes it with owner-only permissions (0600).
func LoadOrCreateToken(path string) (token string, created bool, err error) {
	if strings.TrimSpace(path) == "" {
		return "", false, errors.New("token file path is required")
	}
	b, rerr := os.ReadFile(path)
	if rerr == nil {
		token = strings.TrimSpace(string(b))
		if len(token) < MinTokenLength {
			return "", false, fmt.Errorf("operator token in %s must be at least %d characters", path, MinTokenLength)
		}
		_ = os.Chmod(path, 0o600)
		return token, false, nil
	}
	if !errors.Is(rerr, os.ErrNotExist) {
		return "", false, fmt.Errorf("read operator token file: %w", rerr)
	}
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return "", false, fmt.Errorf("create token directory: %w", err)
		}
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", false, errors.New("generate operator token: random source failed")
	}
	token = base64.RawURLEncoding.EncodeToString(raw)
	if err := os.WriteFile(path, []byte(token+"\n"), 0o600); err != nil {
		return "", false, fmt.Errorf("write operator token file: %w", err)
	}
	return token, true, nil
}

// SanitizeOperator cleans a display name for sessions and audit records. It removes
// control characters and bounds the length. It returns "" when nothing remains.
func SanitizeOperator(name string) string {
	name = strings.TrimSpace(name)
	var b strings.Builder
	count := 0
	for _, r := range name {
		if unicode.IsControl(r) {
			continue
		}
		if count >= maxOperatorLen {
			break
		}
		b.WriteRune(r)
		count++
	}
	return strings.TrimSpace(b.String())
}

// OperatorName returns a non-empty operator display name. Empty or invalid names fall
// back to "operator".
func OperatorName(name string) string {
	if clean := SanitizeOperator(name); clean != "" {
		return clean
	}
	return "operator"
}

// Service verifies operator tokens and signs session cookies.
type Service struct {
	token   []byte
	ttl     time.Duration
	enabled bool
	nowFn   func() time.Time
}

// NewService creates an operator auth service. A nil nowFn uses time.Now.
func NewService(token string, ttl time.Duration, enabled bool, nowFn func() time.Time) *Service {
	if nowFn == nil {
		nowFn = time.Now
	}
	if ttl <= 0 {
		ttl = 12 * time.Hour
	}
	return &Service{token: []byte(strings.TrimSpace(token)), ttl: ttl, enabled: enabled, nowFn: nowFn}
}

// Enabled reports whether operator sign-in is required.
func (s *Service) Enabled() bool { return s != nil && s.enabled }

// TTL returns the session lifetime.
func (s *Service) TTL() time.Duration {
	if s == nil || s.ttl <= 0 {
		return 12 * time.Hour
	}
	return s.ttl
}

// VerifyToken compares a candidate token with the configured token in constant time.
func (s *Service) VerifyToken(candidate string) bool {
	if s == nil || !s.enabled || len(s.token) == 0 {
		return false
	}
	cand := []byte(strings.TrimSpace(candidate))
	if len(cand) == 0 {
		return false
	}
	return subtle.ConstantTimeCompare(cand, s.token) == 1
}

func (s *Service) sessionKey() []byte {
	h := sha256.New()
	h.Write([]byte("agentscope-session-key:"))
	h.Write(s.token)
	return h.Sum(nil)
}

// NewSession returns a signed session cookie value and its expiry time.
func (s *Service) NewSession(operator string, now time.Time) (string, time.Time) {
	operator = OperatorName(operator)
	expires := now.UTC().Add(s.TTL())
	payload := sessionVersion + "." + strconv.FormatInt(expires.Unix(), 10) + "." +
		base64.RawURLEncoding.EncodeToString([]byte(operator))
	mac := hmac.New(sha256.New, s.sessionKey())
	mac.Write([]byte(payload))
	value := payload + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return value, expires
}

// ParseSession verifies a session cookie value and returns the operator name and expiry.
func (s *Service) ParseSession(value string, now time.Time) (string, time.Time, bool) {
	if s == nil || !s.enabled || len(s.token) == 0 || value == "" {
		return "", time.Time{}, false
	}
	parts := strings.Split(value, ".")
	if len(parts) != 4 || parts[0] != sessionVersion {
		return "", time.Time{}, false
	}
	expUnix, err := strconv.ParseInt(parts[1], 10, 64)
	if err != nil {
		return "", time.Time{}, false
	}
	gotMAC, err := base64.RawURLEncoding.DecodeString(parts[3])
	if err != nil {
		return "", time.Time{}, false
	}
	payload := parts[0] + "." + parts[1] + "." + parts[2]
	mac := hmac.New(sha256.New, s.sessionKey())
	mac.Write([]byte(payload))
	if !hmac.Equal(gotMAC, mac.Sum(nil)) {
		return "", time.Time{}, false
	}
	expires := time.Unix(expUnix, 0).UTC()
	if !now.UTC().Before(expires) {
		return "", time.Time{}, false
	}
	rawOperator, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return "", time.Time{}, false
	}
	return OperatorName(string(rawOperator)), expires, true
}
