// Package redact removes configured secrets from headers, JSON values, and strings
// before anything is persisted, logged, exported, or shown in the UI.
package redact

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync/atomic"
)

// Replacement is written in place of sensitive data.
const Replacement = "[REDACTED]"

// Pattern is a named regular expression.
type Pattern struct {
	Name  string `yaml:"name" json:"name"`
	Regex string `yaml:"regex" json:"regex"`
}

// Config controls one redactor instance.
type Config struct {
	Headers  []string  `yaml:"headers" json:"headers"`
	Fields   []string  `yaml:"fields" json:"fields"`
	Patterns []Pattern `yaml:"patterns" json:"patterns"`
	Literals []string  `yaml:"literals" json:"literals"`
}

// DefaultHeaders are sensitive HTTP headers.
func DefaultHeaders() []string {
	return []string{"authorization", "proxy-authorization", "cookie", "set-cookie", "x-api-key", "api-key", "x-auth-token"}
}

// DefaultFields are sensitive JSON object keys.
func DefaultFields() []string {
	return []string{"password", "passwd", "secret", "token", "api_key", "apikey", "access_token", "refresh_token", "client_secret", "authorization", "cookie", "session_token", "private_key"}
}

// DefaultPatterns cover common credential shapes and sensitive query parameters.
func DefaultPatterns() []Pattern {
	return []Pattern{
		{Name: "bearer_token", Regex: `(?i)bearer\s+[a-z0-9._~+/=-]{6,}`},
		{Name: "openai_key", Regex: `\bsk-[A-Za-z0-9_-]{12,}\b`},
		{Name: "github_token", Regex: `\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{16,}\b`},
		{Name: "github_pat", Regex: `\bgithub_pat_[A-Za-z0-9_]{20,}\b`},
		{Name: "aws_access_key", Regex: `\bAKIA[0-9A-Z]{16}\b`},
		{Name: "slack_token", Regex: `\bxox[baprs]-[A-Za-z0-9-]{10,}\b`},
		{Name: "sensitive_query", Regex: `(?i)\b(token|api_key|apikey|access_token|secret|password|passwd|key)=([^&\s"'#]+)`},
		{Name: "agentscope_agent_credential", Regex: `\basa_[A-Za-z0-9_-]{16,}\b`},
	}
}

// Redactor is immutable after creation.
type Redactor struct {
	headerSet map[string]struct{}
	fieldSet  map[string]struct{}
	patterns  []*regexp.Regexp
	literals  []string
}

// New compiles a redactor and rejects invalid regular expressions.
func New(cfg Config) (*Redactor, error) {
	r := &Redactor{
		headerSet: map[string]struct{}{},
		fieldSet:  map[string]struct{}{},
	}
	for _, h := range cfg.Headers {
		r.headerSet[strings.ToLower(strings.TrimSpace(h))] = struct{}{}
	}
	for _, f := range cfg.Fields {
		r.fieldSet[strings.ToLower(strings.TrimSpace(f))] = struct{}{}
	}
	for _, p := range cfg.Patterns {
		if strings.TrimSpace(p.Regex) == "" {
			continue
		}
		re, err := regexp.Compile(p.Regex)
		if err != nil {
			return nil, fmt.Errorf("redaction pattern %q: %w", p.Name, err)
		}
		r.patterns = append(r.patterns, re)
	}
	for _, l := range cfg.Literals {
		if l = strings.TrimSpace(l); l != "" {
			r.literals = append(r.literals, l)
		}
	}
	// Longer literals first so a shorter literal cannot partially mask a longer one.
	sort.SliceStable(r.literals, func(i, j int) bool { return len(r.literals[i]) > len(r.literals[j]) })
	return r, nil
}

// redactQueryPatterns need to keep the captured key name for the sensitive_query pattern.
var queryPattern = regexp.MustCompile(`(?i)\b(token|api_key|apikey|access_token|secret|password|passwd|key)=([^&\s"'#]+)`)

// SensitiveFields returns the configured lowercase sensitive JSON field names.
// Callers use these names as privacy-safe classification metadata, never their values.
func (r *Redactor) SensitiveFields() []string {
	if r == nil {
		return nil
	}
	out := make([]string, 0, len(r.fieldSet))
	for name := range r.fieldSet {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

// String redacts literals, patterns, and query parameters in a string.
func (r *Redactor) String(s string) string {
	if r == nil || s == "" {
		return s
	}
	for _, lit := range r.literals {
		s = strings.ReplaceAll(s, lit, Replacement)
	}
	for _, re := range r.patterns {
		// Keep the parameter name for key=value query pattern, hide everything else.
		if re.String() == queryPattern.String() {
			s = re.ReplaceAllString(s, "${1}="+Replacement)
			continue
		}
		// Bearer: keep the scheme word for readability.
		if strings.HasPrefix(re.String(), "(?i)bearer") {
			s = re.ReplaceAllString(s, "Bearer "+Replacement)
			continue
		}
		s = re.ReplaceAllString(s, Replacement)
	}
	return s
}

// redactFormFields replaces values of sensitive fields in an
// application/x-www-form-urlencoded payload, keeping key order and encoding. It
// reports ok=false when s is not clearly form-encoded.
func (r *Redactor) redactFormFields(s string) (string, bool) {
	if !strings.Contains(s, "=") || strings.ContainsAny(s, " \t\r\n\"'<>{}") {
		return "", false
	}
	parts := strings.Split(s, "&")
	changed := false
	var b strings.Builder
	b.Grow(len(s))
	for i, part := range parts {
		keyRaw, _, hasEq := strings.Cut(part, "=")
		if !hasEq || keyRaw == "" {
			return "", false
		}
		key, err := url.QueryUnescape(keyRaw)
		if err != nil {
			return "", false
		}
		if i > 0 {
			b.WriteByte('&')
		}
		if r.SensitiveField(key) {
			b.WriteString(keyRaw)
			b.WriteByte('=')
			b.WriteString(Replacement)
			changed = true
			continue
		}
		b.WriteString(part)
	}
	if !changed {
		return s, true
	}
	return b.String(), true
}

// stringValue redacts patterns and literals in a string, then form-encoded fields
// when the whole string is clearly a form body.
func (r *Redactor) stringValue(s string) string {
	s = r.String(s)
	if form, ok := r.redactFormFields(s); ok {
		return form
	}
	return s
}

// SensitiveHeader reports whether a header must be fully redacted.
func (r *Redactor) SensitiveHeader(name string) bool {
	h := strings.ToLower(strings.TrimSpace(name))
	if _, ok := r.headerSet[h]; ok {
		return true
	}
	// Defense in depth for common secret-bearing header names.
	for _, needle := range []string{"token", "secret", "api-key", "apikey", "password", "cookie", "authorization"} {
		if strings.Contains(h, needle) {
			return true
		}
	}
	return false
}

// SensitiveField reports whether a JSON key must be fully redacted.
func (r *Redactor) SensitiveField(key string) bool {
	k := strings.ToLower(strings.TrimSpace(key))
	if _, ok := r.fieldSet[k]; ok {
		return true
	}
	for _, needle := range []string{"password", "secret", "token", "api_key", "apikey", "private_key"} {
		if strings.Contains(k, needle) {
			return true
		}
	}
	return false
}

// HeaderMap redacts header values and returns a flattened copy. Raw values are never retained.
func (r *Redactor) HeaderMap(in map[string][]string) map[string]string {
	out := make(map[string]string, len(in))
	for k, vals := range in {
		if r.SensitiveHeader(k) {
			out[k] = Replacement
			continue
		}
		red := make([]string, 0, len(vals))
		for _, v := range vals {
			red = append(red, r.String(v))
		}
		out[k] = strings.Join(red, ", ")
	}
	return out
}

// HTTPHeader redacts http.Header.
func (r *Redactor) HTTPHeader(in http.Header) map[string]string {
	return r.HeaderMap(in)
}

// FlatHeaders redacts an already-flattened header map.
func (r *Redactor) FlatHeaders(in map[string]string) map[string]string {
	out := make(map[string]string, len(in))
	for k, v := range in {
		if r.SensitiveHeader(k) {
			out[k] = Replacement
		} else {
			out[k] = r.String(v)
		}
	}
	return out
}

// Value recursively redacts a decoded JSON value.
func (r *Redactor) Value(v any) any {
	if r == nil {
		return v
	}
	switch t := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, val := range t {
			if r.SensitiveField(k) {
				out[k] = Replacement
				continue
			}
			out[k] = r.Value(val)
		}
		return out
	case []any:
		out := make([]any, len(t))
		for i, val := range t {
			out[i] = r.Value(val)
		}
		return out
	case string:
		return r.stringValue(t)
	default:
		return v
	}
}

// JSON redacts a JSON document. Invalid JSON is treated as text and returned as a JSON string.
func (r *Redactor) JSON(raw []byte) []byte {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		b, _ := json.Marshal(r.stringValue(string(trimmed)))
		return b
	}
	b, err := json.Marshal(r.Value(v))
	if err != nil {
		b, _ = json.Marshal(Replacement)
	}
	return b
}

// Capture redacts JSON and bounds its size. Oversized captures become a valid JSON object
// containing a redacted preview and the original size.
func (r *Redactor) Capture(raw []byte, maxBytes int) ([]byte, bool) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, false
	}
	red := r.JSON(raw)
	if maxBytes <= 0 || len(red) <= maxBytes {
		return red, false
	}
	previewLen := maxBytes
	if previewLen > len(red) {
		previewLen = len(red)
	}
	if previewLen > 2048 {
		// Avoid duplicating huge truncated strings into DB; previews stay readable.
		previewLen = 2048
	}
	// red is already redacted, so a byte prefix cannot reveal a secret.
	preview := string(red[:previewLen])
	out, _ := json.Marshal(map[string]any{"_truncated": true, "size": len(red), "preview": preview})
	return out, true
}

// CaptureString redacts arbitrary text (SSE captures, summaries) and bounds it.
func (r *Redactor) CaptureString(s string, maxBytes int) string {
	s = r.String(s)
	if maxBytes > 0 && len(s) > maxBytes {
		return s[:maxBytes] + "…[truncated]"
	}
	return s
}

// Live holds a redactor that can be swapped atomically when policy reloads.
type Live struct {
	p atomic.Pointer[Redactor]
}

// NewLive wraps an initial redactor.
func NewLive(r *Redactor) *Live {
	l := &Live{}
	l.p.Store(r)
	return l
}

// Swap replaces the active redactor.
func (l *Live) Swap(r *Redactor) { l.p.Store(r) }

// Get returns the active redactor.
func (l *Live) Get() *Redactor { return l.p.Load() }

// JSON redacts JSON using the active redactor.
func (l *Live) JSON(raw []byte) []byte { return l.Get().JSON(raw) }

// Capture redacts and bounds JSON using the active redactor.
func (l *Live) Capture(raw []byte, maxBytes int) ([]byte, bool) {
	return l.Get().Capture(raw, maxBytes)
}

// CaptureString redacts and bounds text using the active redactor.
func (l *Live) CaptureString(s string, maxBytes int) string {
	return l.Get().CaptureString(s, maxBytes)
}

// HeaderMap redacts headers using the active redactor.
func (l *Live) HeaderMap(in map[string][]string) map[string]string { return l.Get().HeaderMap(in) }
