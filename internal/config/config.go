// Package config loads and validates AgentScope runtime configuration.
package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/TheEnf0rcer/agentscope/internal/classification"
)

// Duration is a YAML/env friendly time.Duration ("10s", "1m").
type Duration time.Duration

// UnmarshalYAML accepts "10s" or an integer number of seconds.
func (d *Duration) UnmarshalYAML(v *yaml.Node) error {
	if v.Kind != yaml.ScalarNode {
		return fmt.Errorf("duration must be a string or integer")
	}
	if v.Tag == "!!int" {
		n, err := strconv.Atoi(v.Value)
		if err != nil {
			return fmt.Errorf("invalid duration: %w", err)
		}
		*d = Duration(time.Duration(n) * time.Second)
		return nil
	}
	parsed, err := time.ParseDuration(v.Value)
	if err != nil {
		return fmt.Errorf("invalid duration %q: %w", v.Value, err)
	}
	*d = Duration(parsed)
	return nil
}

// MarshalJSON renders the duration as a string.
func (d Duration) MarshalJSON() ([]byte, error) { return json.Marshal(time.Duration(d).String()) }

// Std returns the standard library duration.
func (d Duration) Std() time.Duration { return time.Duration(d) }

// Config is the root configuration.
type Config struct {
	Version         int                       `yaml:"version"`
	Server          ServerConfig              `yaml:"server"`
	Logging         LoggingConfig             `yaml:"logging"`
	Storage         StorageConfig             `yaml:"storage"`
	Auth            AuthConfig                `yaml:"auth"`
	Agents          AgentsConfig              `yaml:"agents"`
	Policy          PolicyConfig              `yaml:"policy"`
	Capture         CaptureConfig             `yaml:"capture"`
	Lab             LabConfig                 `yaml:"lab"`
	Demo            DemoConfig                `yaml:"demo"`
	Servers         []ServerConfigEntry       `yaml:"servers"`
	HTTPTools       []HTTPToolConfig          `yaml:"http_tools"`
	ToolAnnotations map[string]ToolAnnotation `yaml:"tool_annotations"`
	Upstream        UpstreamConfig            `yaml:"upstream"`
	Redaction       RedactionConfig           `yaml:"redaction"`
	Classification  classification.Config     `yaml:"classification"`
	Provenance      ProvenanceConfig          `yaml:"provenance"`
	ConfigPath      string                    `yaml:"-"`
}

// ServerConfig controls the HTTP listener.
type ServerConfig struct {
	Addr              string   `yaml:"addr"`
	AllowedOrigins    []string `yaml:"allowed_origins"`
	ReadHeaderTimeout Duration `yaml:"read_header_timeout"`
	IdleTimeout       Duration `yaml:"idle_timeout"`
	ShutdownTimeout   Duration `yaml:"shutdown_timeout"`
}

// LoggingConfig controls structured logging.
type LoggingConfig struct {
	Level string `yaml:"level"`
}

// StorageConfig selects the repository backend.
type StorageConfig struct {
	Driver string `yaml:"driver"`
	DSN    string `yaml:"dsn"`
}

// AuthConfig controls local operator sign-in. Token values are never read from YAML:
// set AGENTSCOPE_OPERATOR_TOKEN or use token_file.
type AuthConfig struct {
	Enabled          bool     `yaml:"enabled"`
	TokenFile        string   `yaml:"token_file"`
	SessionTTL       Duration `yaml:"session_ttl"`
	LoginMaxAttempts int      `yaml:"login_max_attempts"`
	LoginWindow      Duration `yaml:"login_window"`
	// Token is resolved at startup from AGENTSCOPE_OPERATOR_TOKEN or the token file.
	Token string `yaml:"-"`
}

// AgentsConfig controls agent-facing authentication. "required" needs a
// registered agent bearer credential on /mcp/* and /api/v1/http-tools/*.
// "development" accepts self-declared identity headers for local synthetic use only.
// It must be set explicitly and the server logs a warning.
type AgentsConfig struct {
	AuthMode string `yaml:"auth_mode"`
}

// PolicyConfig points to the YAML policy.
type PolicyConfig struct {
	Path string `yaml:"path"`
}

// CaptureConfig bounds and sanitizes captured traffic.
type CaptureConfig struct {
	Enabled       bool `yaml:"enabled"`
	MaxBodyBytes  int  `yaml:"max_body_bytes"`
	RetentionDays int  `yaml:"retention_days"`
	MaxRows       int  `yaml:"max_rows"`
}

// LabConfig controls the embedded synthetic lab.
type LabConfig struct {
	Enabled bool   `yaml:"enabled"`
	Addr    string `yaml:"addr"`
}

// DemoConfig controls demo seeding.
type DemoConfig struct {
	Seed         bool `yaml:"seed"`
	RunLabOnSeed bool `yaml:"run_lab_on_seed"`
}

// ServerConfigEntry configures one MCP upstream.
type ServerConfigEntry struct {
	ID                 string            `yaml:"id"`
	Name               string            `yaml:"name"`
	Description        string            `yaml:"description"`
	Transport          string            `yaml:"transport"`
	Command            []string          `yaml:"command"`
	Env                map[string]string `yaml:"env"`
	WorkDir            string            `yaml:"work_dir"`
	URL                string            `yaml:"url"`
	Timeout            Duration          `yaml:"timeout"`
	MemoryIntegrations []string          `yaml:"memory_integrations"`
	Headers            map[string]string `yaml:"headers"`
	HeadersFromEnv     map[string]string `yaml:"headers_from_env"`
}

// HTTPToolConfig configures one fixed HTTP API tool.
type HTTPToolConfig struct {
	Name                string         `yaml:"name"`
	Description         string         `yaml:"description"`
	Method              string         `yaml:"method"`
	URL                 string         `yaml:"url"`
	Destination         string         `yaml:"destination"`
	ReadOnly            bool           `yaml:"read_only"`
	OwnerRisk           string         `yaml:"owner_risk"`
	DeclaredPermissions []string       `yaml:"declared_permissions"`
	InputSchema         map[string]any `yaml:"input_schema"`
	MemoryIntegration   string         `yaml:"memory_integration"`
	Timeout             Duration       `yaml:"timeout"`
}

// ToolAnnotation records owner-declared metadata for an MCP-advertised tool.
type ToolAnnotation struct {
	Description         string   `yaml:"description"`
	OwnerRisk           string   `yaml:"owner_risk"`
	ReadOnly            *bool    `yaml:"read_only"`
	Destination         string   `yaml:"destination"`
	DeclaredPermissions []string `yaml:"declared_permissions"`
	MemoryIntegration   string   `yaml:"memory_integration"`
}

// UpstreamConfig controls upstream calls.
type UpstreamConfig struct {
	Timeout Duration `yaml:"timeout"`
}

// RedactionConfig holds extra literals (policy YAML holds headers, fields, patterns).
type RedactionConfig struct {
	Literals []string `yaml:"literals"`
}

// ProvenanceConfig bounds background provenance processing and retention.
type ProvenanceConfig struct {
	Enabled         bool     `yaml:"enabled"`
	RetentionDays   int      `yaml:"retention_days"`
	IncompleteAfter Duration `yaml:"incomplete_after"`
	QueueSize       int      `yaml:"queue_size"`
}

// Default returns the built-in defaults.
func Default() *Config {
	return &Config{
		Version: 1,
		Server: ServerConfig{
			Addr:              "127.0.0.1:8080",
			AllowedOrigins:    []string{"http://127.0.0.1:3000", "http://localhost:3000"},
			ReadHeaderTimeout: Duration(10 * time.Second),
			IdleTimeout:       Duration(120 * time.Second),
			ShutdownTimeout:   Duration(15 * time.Second),
		},
		Logging:    LoggingConfig{Level: "info"},
		Storage:    StorageConfig{Driver: "sqlite", DSN: "./data/agentscope.db"},
		Auth:       AuthConfig{Enabled: true, SessionTTL: Duration(12 * time.Hour), LoginMaxAttempts: 10, LoginWindow: Duration(5 * time.Minute)},
		Agents:     AgentsConfig{AuthMode: "required"},
		Policy:     PolicyConfig{Path: "./config/policy.yaml"},
		Capture:    CaptureConfig{Enabled: true, MaxBodyBytes: 1 << 20, RetentionDays: 7, MaxRows: 5000},
		Lab:        LabConfig{Enabled: true, Addr: "127.0.0.1:9090"},
		Demo:       DemoConfig{Seed: false, RunLabOnSeed: true},
		Upstream:   UpstreamConfig{Timeout: Duration(30 * time.Second)},
		Provenance: ProvenanceConfig{Enabled: true, RetentionDays: 30, IncompleteAfter: Duration(30 * time.Second), QueueSize: 1024},
	}
}

var idRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{1,39}$`)

// Load reads the config file (or AGENTSCOPE_CONFIG / default path), applies environment
// overrides, and validates the result.
func Load(explicitPath string) (*Config, error) {
	path := explicitPath
	if path == "" {
		path = os.Getenv("AGENTSCOPE_CONFIG")
	}
	if path == "" {
		path = "config/agentscope.yaml"
	}
	cfg := Default()
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config %s: %w", path, err)
	}
	dec := yaml.NewDecoder(strings.NewReader(string(data)))
	dec.KnownFields(true)
	if err := dec.Decode(cfg); err != nil {
		return nil, fmt.Errorf("parse config %s: %w", path, err)
	}
	cfg.ConfigPath = path
	applyEnv(cfg)
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

func applyEnv(cfg *Config) {
	if v := os.Getenv("AGENTSCOPE_ADDR"); v != "" {
		cfg.Server.Addr = v
	}
	if v := os.Getenv("AGENTSCOPE_ALLOWED_ORIGINS"); v != "" {
		cfg.Server.AllowedOrigins = splitCSV(v)
	}
	if v := os.Getenv("AGENTSCOPE_LOG_LEVEL"); v != "" {
		cfg.Logging.Level = strings.ToLower(v)
	}
	if v := os.Getenv("AGENTSCOPE_DATA_DIR"); v != "" {
		cfg.Storage.DSN = filepath.Join(v, "agentscope.db")
	}
	if v := os.Getenv("AGENTSCOPE_DB_DSN"); v != "" {
		cfg.Storage.DSN = v
	}
	if v, ok := os.LookupEnv("AGENTSCOPE_AUTH_ENABLED"); ok {
		if b, err := strconv.ParseBool(v); err == nil {
			cfg.Auth.Enabled = b
		}
	}
	if v := os.Getenv("AGENTSCOPE_AUTH_TOKEN_FILE"); v != "" {
		cfg.Auth.TokenFile = v
	}
	if v := os.Getenv("AGENTSCOPE_AUTH_SESSION_TTL"); v != "" {
		if d, err := time.ParseDuration(v); err == nil {
			cfg.Auth.SessionTTL = Duration(d)
		}
	}
	if v := os.Getenv("AGENTSCOPE_OPERATOR_TOKEN"); v != "" {
		cfg.Auth.Token = strings.TrimSpace(v)
	}
	if v := os.Getenv("AGENTSCOPE_AGENT_AUTH_MODE"); v != "" {
		cfg.Agents.AuthMode = strings.ToLower(strings.TrimSpace(v))
	}
	if v := os.Getenv("AGENTSCOPE_AUTH_LOGIN_MAX_ATTEMPTS"); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			cfg.Auth.LoginMaxAttempts = n
		}
	}
	if v := os.Getenv("AGENTSCOPE_AUTH_LOGIN_WINDOW"); v != "" {
		if d, err := time.ParseDuration(v); err == nil {
			cfg.Auth.LoginWindow = Duration(d)
		}
	}
	if v := os.Getenv("AGENTSCOPE_POLICY_PATH"); v != "" {
		cfg.Policy.Path = v
	}
	if v := os.Getenv("AGENTSCOPE_LAB_ADDR"); v != "" {
		cfg.Lab.Addr = v
	}
	if v, ok := os.LookupEnv("AGENTSCOPE_LAB_ENABLED"); ok {
		if b, err := strconv.ParseBool(v); err == nil {
			cfg.Lab.Enabled = b
		}
	}
	if v, ok := os.LookupEnv("AGENTSCOPE_DEMO_SEED"); ok {
		if b, err := strconv.ParseBool(v); err == nil {
			cfg.Demo.Seed = b
		}
	}
	if v, ok := os.LookupEnv("AGENTSCOPE_DEMO_RUN_LAB"); ok {
		if b, err := strconv.ParseBool(v); err == nil {
			cfg.Demo.RunLabOnSeed = b
		}
	}
	if v, ok := os.LookupEnv("AGENTSCOPE_CAPTURE_ENABLED"); ok {
		if b, err := strconv.ParseBool(v); err == nil {
			cfg.Capture.Enabled = b
		}
	}
	if v := os.Getenv("AGENTSCOPE_CAPTURE_RETENTION_DAYS"); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			cfg.Capture.RetentionDays = n
		}
	}
	if v := os.Getenv("AGENTSCOPE_UPSTREAM_TIMEOUT"); v != "" {
		if d, err := time.ParseDuration(v); err == nil {
			cfg.Upstream.Timeout = Duration(d)
		}
	}
	if v := os.Getenv("AGENTSCOPE_REDACT_VALUES"); v != "" {
		cfg.Redaction.Literals = append(cfg.Redaction.Literals, splitCSV(v)...)
	}
	if v, ok := os.LookupEnv("AGENTSCOPE_PROVENANCE_ENABLED"); ok {
		if b, err := strconv.ParseBool(v); err == nil {
			cfg.Provenance.Enabled = b
		}
	}
	if v := os.Getenv("AGENTSCOPE_PROVENANCE_RETENTION_DAYS"); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			cfg.Provenance.RetentionDays = n
		}
	}
	if v := os.Getenv("AGENTSCOPE_PROVENANCE_INCOMPLETE_AFTER"); v != "" {
		if d, err := time.ParseDuration(v); err == nil {
			cfg.Provenance.IncompleteAfter = Duration(d)
		}
	}
	if v := os.Getenv("AGENTSCOPE_PROVENANCE_QUEUE_SIZE"); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			cfg.Provenance.QueueSize = n
		}
	}
}

func splitCSV(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// Expand replaces ${LAB_URL} and ${VAR} environment references for runtime values.
func Expand(s, labURL string) string {
	s = strings.ReplaceAll(s, "${LAB_URL}", strings.TrimRight(labURL, "/"))
	return os.ExpandEnv(s)
}

// Validate checks the complete configuration.
func (c *Config) Validate() error {
	var errs []string
	add := func(format string, args ...any) { errs = append(errs, fmt.Sprintf(format, args...)) }
	if c.Version != 1 {
		add("version must be 1")
	}
	if _, _, err := net.SplitHostPort(c.Server.Addr); err != nil {
		add("server.addr %q is not host:port", c.Server.Addr)
	}
	for _, o := range c.Server.AllowedOrigins {
		u, err := url.Parse(o)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			add("server.allowed_origins contains invalid origin %q", o)
		}
	}
	if c.Server.ReadHeaderTimeout.Std() <= 0 {
		add("server.read_header_timeout must be > 0")
	}
	if c.Server.IdleTimeout.Std() <= 0 {
		add("server.idle_timeout must be > 0")
	}
	if c.Server.ShutdownTimeout.Std() <= 0 {
		add("server.shutdown_timeout must be > 0")
	}
	switch c.Logging.Level {
	case "debug", "info", "warn", "error":
	default:
		add("logging.level must be debug, info, warn, or error")
	}
	if c.Storage.Driver != "sqlite" {
		add("storage.driver must be sqlite (PostgreSQL is an extension point, not shipped)")
	}
	if strings.TrimSpace(c.Storage.DSN) == "" {
		add("storage.dsn must not be empty")
	}
	if strings.TrimSpace(c.Policy.Path) == "" {
		add("policy.path must not be empty")
	}
	if c.Auth.SessionTTL.Std() <= 0 {
		add("auth.session_ttl must be > 0")
	}
	if c.Auth.Token != "" && len(c.Auth.Token) < 8 {
		add("auth token must be at least 8 characters")
	}
	if c.Auth.LoginMaxAttempts < 0 {
		add("auth.login_max_attempts must be >= 0")
	}
	if c.Auth.LoginMaxAttempts > 0 && c.Auth.LoginWindow.Std() <= 0 {
		add("auth.login_window must be > 0 when auth.login_max_attempts > 0")
	}
	if c.Agents.AuthMode != "required" && c.Agents.AuthMode != "development" {
		add("agents.auth_mode must be required or development")
	}
	if c.Capture.MaxBodyBytes <= 0 || c.Capture.MaxBodyBytes > 16<<20 {
		add("capture.max_body_bytes must be between 1 and 16777216")
	}
	if c.Capture.RetentionDays < 0 {
		add("capture.retention_days must be >= 0")
	}
	if c.Capture.MaxRows <= 0 || c.Capture.MaxRows > 1000000 {
		add("capture.max_rows must be between 1 and 1000000")
	}
	if c.Upstream.Timeout.Std() <= 0 {
		add("upstream.timeout must be > 0")
	}
	if err := classification.Validate(c.Classification); err != nil {
		add("%v", err)
	}
	if c.Provenance.RetentionDays < 0 {
		add("provenance.retention_days must be >= 0")
	}
	if c.Provenance.IncompleteAfter.Std() <= 0 {
		add("provenance.incomplete_after must be > 0")
	}
	if c.Provenance.QueueSize < 16 || c.Provenance.QueueSize > 65536 {
		add("provenance.queue_size must be between 16 and 65536")
	}
	labURL := "http://" + c.Lab.Addr
	if _, _, err := net.SplitHostPort(c.Lab.Addr); err != nil {
		add("lab.addr %q is not host:port", c.Lab.Addr)
	}
	seenServers := map[string]bool{}
	for i, s := range c.Servers {
		prefix := fmt.Sprintf("servers[%d]", i)
		if !idRe.MatchString(s.ID) {
			add("%s.id %q must match %s", prefix, s.ID, idRe.String())
		}
		if seenServers[s.ID] {
			add("duplicate server id %q", s.ID)
		}
		seenServers[s.ID] = true
		if strings.TrimSpace(s.Name) == "" {
			add("%s.name must not be empty", prefix)
		}
		switch s.Transport {
		case "stdio":
			if len(s.Command) == 0 || strings.TrimSpace(s.Command[0]) == "" {
				add("%s.command must not be empty for stdio transport", prefix)
			}
			if s.URL != "" {
				add("%s.url is not allowed for stdio transport", prefix)
			}
		case "streamable_http":
			u, err := url.Parse(Expand(s.URL, labURL))
			if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
				add("%s.url must be an absolute http(s) URL", prefix)
			} else if u.User != nil {
				add("%s.url must not contain credentials", prefix)
			}
			if len(s.Command) > 0 {
				add("%s.command is not allowed for streamable_http transport", prefix)
			}
		default:
			add("%s.transport must be stdio or streamable_http", prefix)
		}
		if s.Timeout.Std() < 0 {
			add("%s.timeout must be >= 0", prefix)
		}
		for h := range s.HeadersFromEnv {
			if !headerNameRe.MatchString(h) {
				add("%s.headers_from_env has invalid header name %q", prefix, h)
			}
		}
	}
	seenHTTP := map[string]bool{}
	for i, t := range c.HTTPTools {
		prefix := fmt.Sprintf("http_tools[%d]", i)
		if strings.TrimSpace(t.Name) == "" {
			add("%s.name must not be empty", prefix)
		}
		if seenHTTP[t.Name] {
			add("duplicate http tool name %q", t.Name)
		}
		seenHTTP[t.Name] = true
		switch strings.ToUpper(t.Method) {
		case "GET", "POST", "PUT", "PATCH", "DELETE":
		default:
			add("%s.method must be GET, POST, PUT, PATCH, or DELETE", prefix)
		}
		u, err := url.Parse(Expand(t.URL, labURL))
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			add("%s.url must be an absolute http(s) URL", prefix)
		} else if u.User != nil {
			add("%s.url must not contain credentials", prefix)
		}
		if t.Destination == "" {
			add("%s.destination must not be empty", prefix)
		}
		if t.OwnerRisk != "" && !isRisk(t.OwnerRisk) {
			add("%s.owner_risk must be low, medium, high, or critical", prefix)
		}
		if t.Timeout.Std() < 0 {
			add("%s.timeout must be >= 0", prefix)
		}
		if len(t.InputSchema) == 0 {
			add("%s.input_schema must not be empty", prefix)
		}
	}
	for name, a := range c.ToolAnnotations {
		if a.OwnerRisk != "" && !isRisk(a.OwnerRisk) {
			add("tool_annotations.%s.owner_risk must be low, medium, high, or critical", name)
		}
	}
	if len(errs) > 0 {
		return errors.New("invalid configuration:\n - " + strings.Join(errs, "\n - "))
	}
	return nil
}

var headerNameRe = regexp.MustCompile(`^[A-Za-z0-9-]+$`)

func isRisk(s string) bool {
	switch s {
	case "low", "medium", "high", "critical":
		return true
	}
	return false
}

// OperatorTokenFilePath returns the configured token file. When auth.token_file is empty,
// the default is operator.token next to the SQLite database file.
func (c *Config) OperatorTokenFilePath() string {
	if strings.TrimSpace(c.Auth.TokenFile) != "" {
		return c.Auth.TokenFile
	}
	raw := strings.TrimSpace(c.Storage.DSN)
	if raw == ":memory:" || strings.HasPrefix(raw, "file::memory:") || strings.Contains(raw, "mode=memory") {
		return filepath.Join("data", "operator.token")
	}
	dsn := strings.TrimPrefix(raw, "file:")
	if i := strings.Index(dsn, "?"); i >= 0 {
		dsn = dsn[:i]
	}
	if dsn == "" {
		return filepath.Join("data", "operator.token")
	}
	dir := filepath.Dir(dsn)
	if dir == "." || dir == "" {
		return "operator.token"
	}
	return filepath.Join(dir, "operator.token")
}

// ServerByID returns a configured server entry.
func (c *Config) ServerByID(id string) (ServerConfigEntry, bool) {
	for _, s := range c.Servers {
		if s.ID == id {
			return s, true
		}
	}
	return ServerConfigEntry{}, false
}

// WrappedStdioServer builds a stdio upstream entry for a local MCP command. When id
// is empty it is derived from the command name. The entry is not added to the config.
func (c *Config) WrappedStdioServer(command []string, id, name string) (ServerConfigEntry, error) {
	if len(command) == 0 || strings.TrimSpace(command[0]) == "" {
		return ServerConfigEntry{}, errors.New("wrap requires a command after flags")
	}
	base := commandBase(command[0])
	if id == "" {
		id = deriveServerID(command[0])
		if id == "" {
			return ServerConfigEntry{}, fmt.Errorf("cannot derive a server id from %q; pass --id with 2-40 lowercase letters, digits, '_' or '-'", command[0])
		}
	} else if !idRe.MatchString(id) {
		return ServerConfigEntry{}, fmt.Errorf("server id %q must match %s", id, idRe.String())
	}
	if _, exists := c.ServerByID(id); exists {
		return ServerConfigEntry{}, fmt.Errorf("server id %q is already configured; use --id to choose another id", id)
	}
	if strings.TrimSpace(name) == "" {
		name = "Wrapped " + base
	}
	return ServerConfigEntry{
		ID:          id,
		Name:        name,
		Description: "Local stdio MCP server wrapped by 'agentscope wrap'.",
		Transport:   "stdio",
		Command:     append([]string(nil), command...),
		Timeout:     c.Upstream.Timeout,
	}, nil
}

// commandBase returns the last path element of a command for display and id derivation.
func commandBase(command string) string {
	command = strings.TrimSpace(command)
	base := filepath.Base(command)
	if base == "." || base == string(filepath.Separator) || base == "" {
		return command
	}
	return base
}

// deriveServerID converts a command path to a valid server id (2-40 lowercase
// letters, digits, '_' or '-'), or "" when no valid id can be derived.
func deriveServerID(command string) string {
	base := strings.ToLower(commandBase(command))
	base = strings.TrimSuffix(base, ".exe")
	var b strings.Builder
	lastDash := false
	for _, r := range base {
		valid := (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_' || r == '-'
		if !valid {
			if !lastDash {
				b.WriteByte('-')
				lastDash = true
			}
			continue
		}
		b.WriteRune(r)
		lastDash = false
	}
	id := strings.Trim(b.String(), "-_")
	if len(id) > 40 {
		id = strings.TrimRight(id[:40], "-_")
	}
	if !idRe.MatchString(id) {
		return ""
	}
	return id
}

// HTTPToolByID returns a configured HTTP tool entry.
func (c *Config) HTTPToolByName(name string) (HTTPToolConfig, bool) {
	for _, t := range c.HTTPTools {
		if t.Name == name {
			return t, true
		}
	}
	return HTTPToolConfig{}, false
}

// ServerName returns the display name for an MCP server id or the HTTP API bucket.
func (c *Config) ServerName(id string) string {
	if id == "http-api" {
		return "HTTP API Tools"
	}
	for _, s := range c.Servers {
		if s.ID == id && s.Name != "" {
			return s.Name
		}
	}
	return id
}
