package config

import (
	"strings"
	"testing"
)

func TestDeriveServerID(t *testing.T) {
	cases := []struct{ command, want string }{
		{"./bin/mock-mcp", "mock-mcp"},
		{"/usr/local/bin/My MCP Server", "my-mcp-server"},
		{"npx", "npx"},
		{"C:/Tools/MyServer.exe", "myserver"},
		{"__tools--x__", "tools--x"},
		{"a", ""},
		{"", ""},
		{"/", ""},
		{strings.Repeat("a", 50), strings.Repeat("a", 40)},
		{strings.Repeat("a", 39) + "-tail", strings.Repeat("a", 39)},
	}
	for _, tc := range cases {
		if got := deriveServerID(tc.command); got != tc.want {
			t.Errorf("deriveServerID(%q) = %q, want %q", tc.command, got, tc.want)
		}
	}
}

func TestWrappedStdioServer(t *testing.T) {
	cfg := Default()
	cmd := []string{"/opt/tools/my-mcp", "--flag", "value"}
	entry, err := cfg.WrappedStdioServer(cmd, "", "")
	if err != nil {
		t.Fatalf("WrappedStdioServer: %v", err)
	}
	if entry.ID != "my-mcp" {
		t.Fatalf("derived id = %q, want my-mcp", entry.ID)
	}
	if entry.Name != "Wrapped my-mcp" {
		t.Fatalf("default name = %q", entry.Name)
	}
	if entry.Transport != "stdio" || entry.Description == "" {
		t.Fatalf("entry = %+v", entry)
	}
	if len(entry.Command) != 3 || entry.Command[0] != "/opt/tools/my-mcp" || entry.Command[2] != "value" {
		t.Fatalf("command = %#v", entry.Command)
	}
	if entry.Timeout != cfg.Upstream.Timeout {
		t.Fatalf("timeout = %v, want %v", entry.Timeout.Std(), cfg.Upstream.Timeout.Std())
	}
	cmd[1] = "mutated"
	if entry.Command[1] != "--flag" {
		t.Fatalf("entry.Command shares the caller's slice: %#v", entry.Command)
	}

	explicit, err := cfg.WrappedStdioServer([]string{"npx", "-y", "pkg"}, "files", "Files Server")
	if err != nil {
		t.Fatalf("explicit WrappedStdioServer: %v", err)
	}
	if explicit.ID != "files" || explicit.Name != "Files Server" {
		t.Fatalf("explicit entry = %+v", explicit)
	}

	if _, err := cfg.WrappedStdioServer([]string{"npx"}, "Bad ID", ""); err == nil || !strings.Contains(err.Error(), "server id") {
		t.Fatalf("invalid explicit id error = %v", err)
	}
	if _, err := cfg.WrappedStdioServer(nil, "files", ""); err == nil {
		t.Fatal("expected an error for an empty command")
	}
	if _, err := cfg.WrappedStdioServer([]string{"x"}, "", ""); err == nil || !strings.Contains(err.Error(), "--id") {
		t.Fatalf("underivable id error = %v", err)
	}
	if e, err := cfg.WrappedStdioServer([]string{"x"}, "allowed-id", ""); err != nil || e.ID != "allowed-id" {
		t.Fatalf("explicit id with short command name: entry=%+v err=%v", e, err)
	}

	cfg.Servers = []ServerConfigEntry{entry}
	if _, err := cfg.WrappedStdioServer([]string{"./bin/my-mcp"}, "", ""); err == nil || !strings.Contains(err.Error(), "already configured") {
		t.Fatalf("duplicate id error = %v", err)
	}

	// A wrapped entry must pass full config validation when appended.
	cfg2 := Default()
	wrapped, err := cfg2.WrappedStdioServer([]string{"./bin/mock-mcp", "--lab-url", "http://127.0.0.1:9090"}, "mock-wrapped", "")
	if err != nil {
		t.Fatalf("wrapped entry: %v", err)
	}
	cfg2.Servers = append(cfg2.Servers, wrapped)
	if err := cfg2.Validate(); err != nil {
		t.Fatalf("validated config with wrapped server: %v", err)
	}
}
