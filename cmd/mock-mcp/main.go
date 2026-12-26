// Command mock-mcp runs the synthetic MCP workspace server over stdio.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/TheEnf0rcer/agentscope/internal/mockmcp"
	"github.com/TheEnf0rcer/agentscope/internal/synth"
)

func main() {
	// The lab URL flag is accepted for configuration compatibility; the stdio
	// server keeps all synthetic state in memory and needs no network access.
	flag.String("lab-url", "", "synthetic lab base URL (optional, informational)")
	flag.Parse()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	srv := mockmcp.New(synth.NewStore())
	if err := srv.RunStdio(ctx); err != nil && ctx.Err() == nil {
		fmt.Fprintln(os.Stderr, "mock-mcp stopped with an error")
		os.Exit(1)
	}
}
