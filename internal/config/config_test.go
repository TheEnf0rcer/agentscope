package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const minimalConfig = `
version: 1
storage:
  driver: sqlite
  dsn: "./data/test.db"
policy:
  path: "./config/policy.yaml"
`

func writeTemp(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "agentscope.yaml")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLoadDefaultsAndEnvOverrides(t *testing.T) {
	path := writeTemp(t, minimalConfig)
	t.Setenv("AGENTSCOPE_ADDR", "0.0.0.0:3999")
	t.Setenv("AGENTSCOPE_ALLOWED_ORIGINS", "http://localhost:3000, https://ui.example.test")
	t.Setenv("AGENTSCOPE_LOG_LEVEL", "DEBUG")
	t.Setenv("AGENTSCOPE_DATA_DIR", "/tmp/agentscope-data")
	t.Setenv("AGENTSCOPE_POLICY_PATH", "/etc/agentscope/policy.yaml")
	t.Setenv("AGENTSCOPE_LAB_ADDR", "127.0.0.1:9191")
	t.Setenv("AGENTSCOPE_LAB_ENABLED", "false")
	t.Setenv("AGENTSCOPE_DEMO_SEED", "true")
	t.Setenv("AGENTSCOPE_DEMO_RUN_LAB", "false")
	t.Setenv("AGENTSCOPE_CAPTURE_ENABLED", "false")
	t.Setenv("AGENTSCOPE_CAPTURE_RETENTION_DAYS", "3")
	t.Setenv("AGENTSCOPE_UPSTREAM_TIMEOUT", "12s")
	t.Setenv("AGENTSCOPE_REDACT_VALUES", "literal-one, literal-two")

	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.ConfigPath != path {
		t.Fatalf("ConfigPath = %q", cfg.ConfigPath)
	}
	if cfg.Server.Addr != "0.0.0.0:3999" {
		t.Fatalf("addr = %q", cfg.Server.Addr)
	}
	if len(cfg.Server.AllowedOrigins) != 2 || cfg.Server.AllowedOrigins[1] != "https://ui.example.test" {
		t.Fatalf("origins = %#v", cfg.Server.AllowedOrigins)
	}
	if cfg.Logging.Level != "debug" {
		t.Fatalf("log level = %q", cfg.Logging.Level)
	}
	if cfg.Storage.DSN != filepath.Join("/tmp/agentscope-data", "agentscope.db") {
		t.Fatalf("dsn = %q", cfg.Storage.DSN)
	}
	if cfg.Policy.Path != "/etc/agentscope/policy.yaml" {
		t.Fatalf("policy path = %q", cfg.Policy.Path)
	}
	if cfg.Lab.Addr != "127.0.0.1:9191" || cfg.Lab.Enabled {
		t.Fatalf("lab = %+v", cfg.Lab)
	}
	if !cfg.Demo.Seed || cfg.Demo.RunLabOnSeed {
		t.Fatalf("demo = %+v", cfg.Demo)
	}
	if cfg.Capture.Enabled || cfg.Capture.RetentionDays != 3 {
		t.Fatalf("capture = %+v", cfg.Capture)
	}
	if cfg.Upstream.Timeout.Std() != 12*time.Second {
		t.Fatalf("upstream timeout = %v", cfg.Upstream.Timeout.Std())
	}
	if len(cfg.Redaction.Literals) != 2 || cfg.Redaction.Literals[0] != "literal-one" {
		t.Fatalf("redaction literals = %#v", cfg.Redaction.Literals)
	}
	// Defaults must survive when the file omits sections.
	if cfg.Server.ReadHeaderTimeout.Std() != 10*time.Second || cfg.Capture.MaxBodyBytes != 1<<20 {
		t.Fatalf("defaults were lost: %+v %+v", cfg.Server, cfg.Capture)
	}
}

func TestAuthConfigAndEnvOverrides(t *testing.T) {
	t.Setenv("AGENTSCOPE_OPERATOR_TOKEN", "")
	cfg, err := Load(writeTemp(t, minimalConfig))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !cfg.Auth.Enabled || cfg.Auth.SessionTTL.Std() != 12*time.Hour || cfg.Auth.Token != "" {
		t.Fatalf("auth defaults = %+v", cfg.Auth)
	}
	if got := cfg.OperatorTokenFilePath(); got != filepath.Join("data", "operator.token") {
		t.Fatalf("default token file = %q", got)
	}
	cfg.Storage.DSN = ":memory:"
	if got := cfg.OperatorTokenFilePath(); got != filepath.Join("data", "operator.token") {
		t.Fatalf("memory token file = %q", got)
	}
	cfg.Storage.DSN = "file:/var/lib/agentscope/agentscope.db?cache=shared"
	if got := cfg.OperatorTokenFilePath(); got != filepath.Join("/var/lib/agentscope", "operator.token") {
		t.Fatalf("file URI token file = %q", got)
	}

	t.Setenv("AGENTSCOPE_AUTH_ENABLED", "false")
	t.Setenv("AGENTSCOPE_AUTH_TOKEN_FILE", "/tmp/custom-operator.token")
	t.Setenv("AGENTSCOPE_AUTH_SESSION_TTL", "30m")
	t.Setenv("AGENTSCOPE_OPERATOR_TOKEN", "test-operator-token")
	cfg, err = Load(writeTemp(t, minimalConfig))
	if err != nil {
		t.Fatalf("Load with env: %v", err)
	}
	if cfg.Auth.Enabled || cfg.Auth.TokenFile != "/tmp/custom-operator.token" || cfg.Auth.SessionTTL.Std() != 30*time.Minute || cfg.Auth.Token != "test-operator-token" {
		t.Fatalf("auth env overrides = %+v", cfg.Auth)
	}
	if got := cfg.OperatorTokenFilePath(); got != "/tmp/custom-operator.token" {
		t.Fatalf("configured token file = %q", got)
	}

	t.Setenv("AGENTSCOPE_OPERATOR_TOKEN", "short")
	if _, err := Load(writeTemp(t, minimalConfig)); err == nil || !strings.Contains(err.Error(), "at least 8") {
		t.Fatalf("short token error = %v", err)
	}
	// Token values must not be accepted in YAML.
	t.Setenv("AGENTSCOPE_OPERATOR_TOKEN", "")
	bad := minimalConfig + "auth:\n  enabled: true\n  token: secret-value\n"
	if _, err := Load(writeTemp(t, bad)); err == nil {
		t.Fatal("expected unknown field error for auth.token in YAML")
	}
	if err := func() error { c := Default(); c.Auth.SessionTTL = 0; return c.Validate() }(); err == nil || !strings.Contains(err.Error(), "auth.session_ttl") {
		t.Fatalf("session ttl validation = %v", err)
	}
}

func TestLoadExplicitPathAndRepoConfig(t *testing.T) {
	for _, p := range []string{"../../config/agentscope.yaml"} {
		cfg, err := Load(p)
		if err != nil {
			t.Fatalf("Load(%s): %v", p, err)
		}
		if len(cfg.Servers) != 2 || len(cfg.HTTPTools) != 5 {
			t.Fatalf("servers=%d http_tools=%d", len(cfg.Servers), len(cfg.HTTPTools))
		}
		srv, ok := cfg.ServerByID("mock-mcp-http")
		if !ok || srv.Transport != "streamable_http" {
			t.Fatalf("server lookup failed: %+v ok=%v", srv, ok)
		}
		if got := Expand(srv.URL, "http://127.0.0.1:9090/"); got != "http://127.0.0.1:9090/mcp" {
			t.Fatalf("expand = %q", got)
		}
		if cfg.ServerName("http-api") != "HTTP API Tools" || cfg.ServerName("missing") != "missing" {
			t.Fatalf("ServerName mismatch")
		}
		tool, ok := cfg.HTTPToolByName("crm.lookup_customer")
		if !ok || tool.Method != "GET" {
			t.Fatalf("HTTPToolByName failed: %+v", tool)
		}
		if _, ok := cfg.ServerByID("nope"); ok {
			t.Fatal("unknown server found")
		}
	}
}

func TestLoadErrors(t *testing.T) {
	cases := map[string]string{
		"missing file":    filepath.Join(t.TempDir(), "nope.yaml"),
		"unknown field":   "version: 1\nstorage:\n  driver: sqlite\n  dsn: x.db\n  surprise: true\n",
		"invalid yaml":    "version: [\n",
		"bad duration":    "version: 1\nserver:\n  read_header_timeout: not-a-duration\n",
		"bad log level":   "version: 1\nlogging:\n  level: verbose\nstorage:\n  driver: sqlite\n  dsn: x.db\n",
		"bad driver":      "version: 1\nstorage:\n  driver: postgres\n  dsn: x.db\n",
		"empty policy":    "version: 1\nstorage:\n  driver: sqlite\n  dsn: x.db\npolicy:\n  path: \"\"\n",
		"bad server addr": "version: 1\nserver:\n  addr: nope\nstorage:\n  driver: sqlite\n  dsn: x.db\n",
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "c.yaml")
			if !strings.HasPrefix(body, "version: 1\nstorage:\n  driver: sqlite\n  dsn: x.db\n  surprise") && body != filepath.Join(filepath.Dir(path), "nope.yaml") {
				if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := Load(path); err == nil {
				t.Fatalf("expected error for %s", name)
			}
		})
	}
	if _, err := Load(os.TempDir()); err == nil {
		t.Fatal("expected error when loading a directory")
	}
}

func TestValidateRules(t *testing.T) {
	t.Setenv("AGENTSCOPE_REDACT_VALUES", "")
	validServer := func(id string) ServerConfigEntry {
		return ServerConfigEntry{ID: id, Name: "Mock", Transport: "stdio", Command: []string{"./bin/mock-mcp"}}
	}
	validTool := func(name string) HTTPToolConfig {
		return HTTPToolConfig{Name: name, Method: "GET", URL: "http://127.0.0.1:9090/lab/x", Destination: "x.local",
			OwnerRisk: "low", InputSchema: map[string]any{"type": "object"}}
	}
	if err := Default().Validate(); err != nil {
		t.Fatalf("Default() should validate: %v", err)
	}
	cases := []struct {
		name   string
		mutate func(*Config)
		want   string
	}{
		{"version", func(c *Config) { c.Version = 2 }, "version must be 1"},
		{"addr", func(c *Config) { c.Server.Addr = "bad" }, "server.addr"},
		{"origin", func(c *Config) { c.Server.AllowedOrigins = []string{"ftp://x"} }, "allowed_origins"},
		{"read header timeout", func(c *Config) { c.Server.ReadHeaderTimeout = 0 }, "read_header_timeout"},
		{"idle timeout", func(c *Config) { c.Server.IdleTimeout = 0 }, "idle_timeout"},
		{"shutdown timeout", func(c *Config) { c.Server.ShutdownTimeout = 0 }, "shutdown_timeout"},
		{"log level", func(c *Config) { c.Logging.Level = "trace" }, "logging.level"},
		{"driver", func(c *Config) { c.Storage.Driver = "postgres" }, "storage.driver"},
		{"dsn", func(c *Config) { c.Storage.DSN = " " }, "storage.dsn"},
		{"policy path", func(c *Config) { c.Policy.Path = "" }, "policy.path"},
		{"capture size", func(c *Config) { c.Capture.MaxBodyBytes = 0 }, "capture.max_body_bytes"},
		{"capture size max", func(c *Config) { c.Capture.MaxBodyBytes = 17 << 20 }, "capture.max_body_bytes"},
		{"retention", func(c *Config) { c.Capture.RetentionDays = -1 }, "capture.retention_days"},
		{"max rows", func(c *Config) { c.Capture.MaxRows = 0 }, "capture.max_rows"},
		{"upstream timeout", func(c *Config) { c.Upstream.Timeout = 0 }, "upstream.timeout"},
		{"lab addr", func(c *Config) { c.Lab.Addr = "nope" }, "lab.addr"},
		{"server id", func(c *Config) { s := validServer("BAD ID"); c.Servers = []ServerConfigEntry{s} }, "must match"},
		{"duplicate server", func(c *Config) {
			c.Servers = []ServerConfigEntry{validServer("dup"), validServer("dup")}
		}, "duplicate server id"},
		{"server name", func(c *Config) { s := validServer("srv"); s.Name = ""; c.Servers = []ServerConfigEntry{s} }, "name must not be empty"},
		{"stdio command", func(c *Config) { s := validServer("srv"); s.Command = nil; c.Servers = []ServerConfigEntry{s} }, "command must not be empty"},
		{"stdio url", func(c *Config) { s := validServer("srv"); s.URL = "http://x"; c.Servers = []ServerConfigEntry{s} }, "url is not allowed"},
		{"http url", func(c *Config) {
			s := ServerConfigEntry{ID: "srv", Name: "x", Transport: "streamable_http", URL: "not-a-url"}
			c.Servers = []ServerConfigEntry{s}
		}, "absolute http"},
		{"http credentials", func(c *Config) {
			s := ServerConfigEntry{ID: "srv", Name: "x", Transport: "streamable_http", URL: "http://user:pass@host/mcp"}
			c.Servers = []ServerConfigEntry{s}
		}, "must not contain credentials"},
		{"http command", func(c *Config) {
			s := ServerConfigEntry{ID: "srv", Name: "x", Transport: "streamable_http", URL: "http://host/mcp", Command: []string{"x"}}
			c.Servers = []ServerConfigEntry{s}
		}, "command is not allowed"},
		{"transport", func(c *Config) {
			s := validServer("srv")
			s.Transport = "websocket"
			c.Servers = []ServerConfigEntry{s}
		}, "transport must be"},
		{"server timeout", func(c *Config) {
			s := validServer("srv")
			s.Timeout = Duration(-time.Second)
			c.Servers = []ServerConfigEntry{s}
		}, "timeout must be"},
		{"header env name", func(c *Config) {
			s := validServer("srv")
			s.HeadersFromEnv = map[string]string{"Bad Header": "ENV"}
			c.Servers = []ServerConfigEntry{s}
		}, "invalid header name"},
		{"http name", func(c *Config) { t := validTool(""); c.HTTPTools = []HTTPToolConfig{t} }, "name must not be empty"},
		{"http duplicate", func(c *Config) { c.HTTPTools = []HTTPToolConfig{validTool("dup"), validTool("dup")} }, "duplicate http tool"},
		{"http method", func(c *Config) { t := validTool("x"); t.Method = "TRACE"; c.HTTPTools = []HTTPToolConfig{t} }, "method must be"},
		{"http tool url", func(c *Config) { t := validTool("x"); t.URL = "relative"; c.HTTPTools = []HTTPToolConfig{t} }, "absolute http"},
		{"http tool creds", func(c *Config) { t := validTool("x"); t.URL = "http://u:p@h/x"; c.HTTPTools = []HTTPToolConfig{t} }, "must not contain credentials"},
		{"http destination", func(c *Config) { t := validTool("x"); t.Destination = ""; c.HTTPTools = []HTTPToolConfig{t} }, "destination must not be empty"},
		{"http risk", func(c *Config) { t := validTool("x"); t.OwnerRisk = "extreme"; c.HTTPTools = []HTTPToolConfig{t} }, "owner_risk must be"},
		{"http timeout", func(c *Config) {
			t := validTool("x")
			t.Timeout = Duration(-time.Second)
			c.HTTPTools = []HTTPToolConfig{t}
		}, "timeout must be"},
		{"http schema", func(c *Config) { t := validTool("x"); t.InputSchema = nil; c.HTTPTools = []HTTPToolConfig{t} }, "input_schema must not be empty"},
		{"annotation risk", func(c *Config) {
			c.ToolAnnotations = map[string]ToolAnnotation{"x": {OwnerRisk: "severe"}}
		}, "tool_annotations.x.owner_risk"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := Default()
			tc.mutate(c)
			err := c.Validate()
			if err == nil {
				t.Fatalf("expected error containing %q", tc.want)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error %q does not contain %q", err.Error(), tc.want)
			}
		})
	}
}
