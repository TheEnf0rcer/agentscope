package redact

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

func defaultRedactor(t *testing.T, literals ...string) *Redactor {
	t.Helper()
	r, err := New(Config{
		Headers: DefaultHeaders(), Fields: DefaultFields(), Patterns: DefaultPatterns(), Literals: literals,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return r
}

func TestStringPatternsAndLiterals(t *testing.T) {
	r := defaultRedactor(t, "top-secret-literal")
	secrets := []string{
		"sk-abcdefghijklmnopqrstuvwxyz",
		"ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ",
		"github_pat_abcdefghijklmnopqrstuvwxyz0123456789",
		"AKIAABCDEFGHIJKLMNOP",
		"xoxb-1234567890-abcdef",
		"top-secret-literal",
	}
	for _, s := range secrets {
		out := r.String("value is " + s + " here")
		if strings.Contains(out, s) {
			t.Fatalf("secret %q leaked in %q", s, out)
		}
		if !strings.Contains(out, Replacement) {
			t.Fatalf("missing redaction marker in %q", out)
		}
	}
	if got := r.String("Bearer abcdef123456789"); got != "Bearer "+Replacement {
		t.Fatalf("bearer = %q", got)
	}
	if got := r.String("https://x.test/?token=abc123&page=2"); got != "https://x.test/?token="+Replacement+"&page=2" {
		t.Fatalf("query = %q", got)
	}
	if got := r.String("plain text stays"); got != "plain text stays" {
		t.Fatalf("plain text changed: %q", got)
	}
	if got := r.String(""); got != "" {
		t.Fatalf("empty string = %q", got)
	}
}

func TestNilAndEmptyRedactorSafety(t *testing.T) {
	var r *Redactor
	if got := r.String("secret"); got != "secret" {
		t.Fatalf("nil String = %q", got)
	}
	if got := r.Value(map[string]any{"a": "b"}); got == nil {
		t.Fatal("nil Value returned nil")
	}
	empty := defaultRedactor(t)
	if empty.String("nothing") != "nothing" {
		t.Fatal("empty config changed text")
	}
}

func TestHeaderRedaction(t *testing.T) {
	r := defaultRedactor(t)
	h := http.Header{}
	h.Set("Authorization", "Bearer xyz987654321")
	h.Set("X-Api-Key", "key-123")
	h.Set("X-Auth-Token", "auth-123")
	h.Set("Cookie", "sid=abc")
	h.Set("X-Trace-Note", "calling with Bearer abcdef123456")
	h.Set("Content-Type", "application/json")
	flat := r.HTTPHeader(h)
	for _, k := range []string{"Authorization", "X-Api-Key", "X-Auth-Token", "Cookie"} {
		if flat[k] != Replacement {
			t.Fatalf("%s = %q, want redacted", k, flat[k])
		}
	}
	if flat["Content-Type"] != "application/json" {
		t.Fatalf("Content-Type = %q", flat["Content-Type"])
	}
	if strings.Contains(flat["X-Trace-Note"], "abcdef123456") {
		t.Fatalf("pattern leak in non-sensitive header: %q", flat["X-Trace-Note"])
	}
	if !r.SensitiveHeader("X-Custom-Secret-Header") {
		t.Fatal("expected substring token heuristic to flag header")
	}
	multi := r.HeaderMap(map[string][]string{"X-Other": {"one", "Bearer abcdef123456"}})
	if strings.Contains(multi["X-Other"], "abcdef123456") || !strings.Contains(multi["X-Other"], ", ") {
		t.Fatalf("multi header = %q", multi["X-Other"])
	}
	flatMap := r.FlatHeaders(map[string]string{"authorization": "raw", "x-note": "token=abc"})
	if flatMap["authorization"] != Replacement || strings.Contains(flatMap["x-note"], "abc") {
		t.Fatalf("FlatHeaders = %#v", flatMap)
	}
}

func TestValueJSONAndCapture(t *testing.T) {
	r := defaultRedactor(t)
	raw := []byte(`{
		"name": "Ada",
		"password": "hunter2",
		"nested": {"access_token": "tok", "list": [{"secret": "s"}, "Bearer abcdef123456", "sk-abcdefghijklmnop"]},
		"user_password_hint": "should-hide",
		"note": "api_key=supersecret&x=1"
	}`)
	out := r.JSON(raw)
	if !json.Valid(out) {
		t.Fatalf("invalid JSON output: %s", out)
	}
	s := string(out)
	for _, leak := range []string{"hunter2", `"tok"`, "abcdef123456", "sk-abcdefghijklmnop", "should-hide", "supersecret"} {
		if strings.Contains(s, leak) {
			t.Fatalf("leak %q in redacted JSON: %s", leak, s)
		}
	}
	if !strings.Contains(s, `"name":"Ada"`) {
		t.Fatalf("safe value lost: %s", s)
	}
	if got := r.JSON([]byte("not json Bearer abcdef123456")); !strings.Contains(string(got), Replacement) || !json.Valid(got) {
		t.Fatalf("invalid JSON handling failed: %s", got)
	}
	if got := r.JSON(nil); got != nil {
		t.Fatalf("empty JSON = %v", got)
	}
	trunc, wasTrunc := r.Capture([]byte(`{"a":"`+strings.Repeat("x", 5000)+`"}`), 200)
	if !wasTrunc || !json.Valid(trunc) || !strings.Contains(string(trunc), `"_truncated":true`) {
		t.Fatalf("capture truncation failed: trunc=%v valid=%v body=%s", wasTrunc, json.Valid(trunc), trunc)
	}
	small, wasTrunc := r.Capture([]byte(`{"a":"b"}`), 200)
	if wasTrunc || string(small) != `{"a":"b"}` {
		t.Fatalf("small capture = %s trunc=%v", small, wasTrunc)
	}
	if got, wasTrunc := r.Capture([]byte("  "), 100); got != nil || wasTrunc {
		t.Fatalf("blank capture = %v trunc=%v", got, wasTrunc)
	}
}

func TestFormEncodedFieldRedaction(t *testing.T) {
	r := defaultRedactor(t)
	raw := "grant_type=refresh_token&refresh_token=refresh-secret-123&client_secret=client-secret-456&session_token=sess-secret-789&cookie=sid%3Dcookie-secret&page=2"
	out := r.JSON([]byte(raw))
	if !json.Valid(out) {
		t.Fatalf("form redaction returned invalid JSON: %s", out)
	}
	var s string
	if err := json.Unmarshal(out, &s); err != nil {
		t.Fatalf("form capture is not a JSON string: %v (%s)", err, out)
	}
	for _, leak := range []string{"refresh-secret-123", "client-secret-456", "sess-secret-789", "cookie-secret"} {
		if strings.Contains(s, leak) {
			t.Fatalf("form secret %q leaked in %q", leak, s)
		}
	}
	for _, want := range []string{"refresh_token=" + Replacement, "client_secret=" + Replacement, "session_token=" + Replacement, "cookie=" + Replacement, "grant_type=refresh_token", "page=2"} {
		if !strings.Contains(s, want) {
			t.Fatalf("form redaction output %q missing %q", s, want)
		}
	}
	// Capture uses the same path as stored request bodies.
	captured, _ := r.Capture([]byte(raw), 4096)
	if strings.Contains(string(captured), "refresh-secret-123") || !strings.Contains(string(captured), "refresh_token="+Replacement) {
		t.Fatalf("form capture leaked or lost redaction: %s", captured)
	}
	// Form-encoded payload inside a JSON string value.
	js := r.JSON([]byte(`{"body":"refresh_token=refresh-secret-123&page=2","safe":"ok"}`))
	if strings.Contains(string(js), "refresh-secret-123") || !strings.Contains(string(js), "refresh_token="+Replacement) {
		t.Fatalf("nested form string not redacted: %s", js)
	}
	// Plain text that is not clearly form-encoded keeps existing behavior.
	if got := r.JSON([]byte("plain text a=b with spaces")); string(got) != `"plain text a=b with spaces"` {
		t.Fatalf("non-form text changed: %s", got)
	}
	// Existing key=value query pattern still works alongside form parsing.
	if got := r.JSON([]byte("token=abc123&page=2")); !strings.Contains(string(got), "token="+Replacement) || strings.Contains(string(got), "abc123") {
		t.Fatalf("query-style form = %s", got)
	}
}

func TestNewRejectsInvalidRegex(t *testing.T) {
	if _, err := New(Config{Patterns: []Pattern{{Name: "bad", Regex: "("}}}); err == nil {
		t.Fatal("expected regex error")
	}
}

func TestStringRedactionLongLiteralOrder(t *testing.T) {
	r := defaultRedactor(t, "abc", "abcdef")
	out := r.String("token is abcdef")
	if strings.Contains(out, "abc") {
		t.Fatalf("literal leaked or partly preserved: %q", out)
	}
	if strings.Count(out, Replacement) != 1 {
		t.Fatalf("expected one replacement: %q", out)
	}
}
