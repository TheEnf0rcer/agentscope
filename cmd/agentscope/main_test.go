package main

import (
	"errors"
	"flag"
	"reflect"
	"testing"
)

func TestParseWrapArgs(t *testing.T) {
	opts, err := parseWrapArgs([]string{"--config", "config/custom.yaml", "--id", "files", "--name", "Files", "--", "npx", "-y", "pkg", "--flag"})
	if err != nil {
		t.Fatalf("parseWrapArgs: %v", err)
	}
	if opts.configPath != "config/custom.yaml" || opts.id != "files" || opts.name != "Files" {
		t.Fatalf("opts = %+v", opts)
	}
	if want := []string{"npx", "-y", "pkg", "--flag"}; !reflect.DeepEqual(opts.command, want) {
		t.Fatalf("command = %#v, want %#v", opts.command, want)
	}

	opts, err = parseWrapArgs([]string{"--", "./bin/mock-mcp", "--lab-url", "http://127.0.0.1:9090"})
	if err != nil {
		t.Fatalf("parseWrapArgs with defaults: %v", err)
	}
	if opts.configPath != "" || opts.id != "" || opts.name != "" {
		t.Fatalf("defaults = %+v", opts)
	}
	if want := []string{"./bin/mock-mcp", "--lab-url", "http://127.0.0.1:9090"}; !reflect.DeepEqual(opts.command, want) {
		t.Fatalf("command = %#v, want %#v", opts.command, want)
	}

	// Without "--", the first non-flag argument starts the command and its flags stay intact.
	opts, err = parseWrapArgs([]string{"python3", "server.py", "--stdio"})
	if err != nil {
		t.Fatalf("parseWrapArgs without separator: %v", err)
	}
	if want := []string{"python3", "server.py", "--stdio"}; !reflect.DeepEqual(opts.command, want) {
		t.Fatalf("command = %#v, want %#v", opts.command, want)
	}

	if _, err := parseWrapArgs([]string{"--id", "files"}); err == nil {
		t.Fatal("expected an error when the command is missing")
	}
	if _, err := parseWrapArgs([]string{"--"}); err == nil {
		t.Fatal("expected an error for an empty command after --")
	}
	if _, err := parseWrapArgs([]string{"--nope"}); err == nil {
		t.Fatal("expected an error for an unknown flag")
	}
	if _, err := parseWrapArgs([]string{"--help"}); !errors.Is(err, flag.ErrHelp) {
		t.Fatalf("--help error = %v, want flag.ErrHelp", err)
	}
}
