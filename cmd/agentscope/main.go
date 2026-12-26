// Command agentscope runs the AgentScope server: REST API, WebSocket, MCP inspection
// proxy, synthetic lab, HTTP tool gateway, and embedded web UI in one process. The
// "wrap" subcommand starts the same server with a local stdio MCP server behind the proxy.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/TheEnf0rcer/agentscope/internal/api"
	"github.com/TheEnf0rcer/agentscope/internal/approval"
	"github.com/TheEnf0rcer/agentscope/internal/auth"
	"github.com/TheEnf0rcer/agentscope/internal/config"
	"github.com/TheEnf0rcer/agentscope/internal/domain"
	"github.com/TheEnf0rcer/agentscope/internal/engine"
	"github.com/TheEnf0rcer/agentscope/internal/events"
	"github.com/TheEnf0rcer/agentscope/internal/inventory"
	"github.com/TheEnf0rcer/agentscope/internal/lab"
	"github.com/TheEnf0rcer/agentscope/internal/policy"
	"github.com/TheEnf0rcer/agentscope/internal/proxy"
	"github.com/TheEnf0rcer/agentscope/internal/seed"
	"github.com/TheEnf0rcer/agentscope/internal/store"
	"github.com/TheEnf0rcer/agentscope/internal/synth"
)

func main() {
	var err error
	if len(os.Args) > 1 && os.Args[1] == "wrap" {
		err = runWrap(os.Args[2:])
	} else {
		err = run()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "agentscope: "+err.Error())
		os.Exit(1)
	}
}

func run() error {
	configPath := flag.String("config", "", "path to agentscope.yaml (default: AGENTSCOPE_CONFIG or ./config/agentscope.yaml)")
	seedDemo := flag.Bool("seed-demo", false, "seed demo data when the database has no existing activity")
	showVersion := flag.Bool("version", false, "print version and exit")
	flag.Usage = func() {
		out := flag.CommandLine.Output()
		fmt.Fprintln(out, "Usage:")
		fmt.Fprintln(out, "  agentscope [flags]")
		fmt.Fprintln(out, "  agentscope wrap [--config path] [--id id] [--name name] -- <command> [args...]")
		fmt.Fprintln(out)
		fmt.Fprintln(out, "Server flags:")
		flag.PrintDefaults()
	}
	flag.Parse()
	if *showVersion {
		fmt.Println("agentscope " + domain.Version)
		return nil
	}

	cfg, err := config.Load(*configPath)
	if err != nil {
		return err
	}
	if *seedDemo {
		cfg.Demo.Seed = true
	}
	logger := newLogger(cfg.Logging.Level)
	slog.SetDefault(logger)
	return serve(cfg, logger, "")
}

type wrapOptions struct {
	configPath string
	id         string
	name       string
	command    []string
}

func parseWrapArgs(args []string) (wrapOptions, error) {
	fs := flag.NewFlagSet("agentscope wrap", flag.ContinueOnError)
	configPath := fs.String("config", "", "path to agentscope.yaml (default: AGENTSCOPE_CONFIG or ./config/agentscope.yaml)")
	id := fs.String("id", "", "server id for the wrapped MCP server (default: derived from the command name)")
	name := fs.String("name", "", "display name for the wrapped MCP server")
	fs.Usage = func() {
		out := fs.Output()
		fmt.Fprintln(out, "Usage: agentscope wrap [--config path] [--id id] [--name name] -- <command> [args...]")
		fmt.Fprintln(out)
		fmt.Fprintln(out, "Start AgentScope with a local stdio MCP server registered behind the MCP proxy.")
		fmt.Fprintln(out)
		fmt.Fprintln(out, "Flags:")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return wrapOptions{}, err
	}
	command := fs.Args()
	if len(command) == 0 || strings.TrimSpace(command[0]) == "" {
		return wrapOptions{}, errors.New("wrap requires a command after flags, for example: agentscope wrap --id my-server -- npx -y @modelcontextprotocol/server-everything")
	}
	return wrapOptions{configPath: *configPath, id: *id, name: *name, command: command}, nil
}

func runWrap(args []string) error {
	opts, err := parseWrapArgs(args)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	cfg, err := config.Load(opts.configPath)
	if err != nil {
		return err
	}
	entry, err := cfg.WrappedStdioServer(opts.command, opts.id, opts.name)
	if err != nil {
		return err
	}
	cfg.Servers = append(cfg.Servers, entry)
	if err := cfg.Validate(); err != nil {
		return err
	}
	logger := newLogger(cfg.Logging.Level)
	slog.SetDefault(logger)
	logger.Info("wrapped stdio MCP server registered", "server_id", entry.ID, "name", entry.Name)
	return serve(cfg, logger, entry.ID)
}

// serve runs the AgentScope server with a validated config. When wrappedServerID is set,
// the server logs the MCP endpoint for the stdio server added by "agentscope wrap".
func serve(cfg *config.Config, logger *slog.Logger, wrappedServerID string) error {
	if err := cfg.Validate(); err != nil {
		return err
	}
	if cfg.Storage.Driver != "sqlite" {
		return errors.New("only the sqlite storage driver is shipped")
	}
	if cfg.Auth.Enabled {
		if strings.TrimSpace(cfg.Auth.Token) == "" {
			tokenPath := cfg.OperatorTokenFilePath()
			token, created, terr := auth.LoadOrCreateToken(tokenPath)
			if terr != nil {
				return fmt.Errorf("operator token: %w", terr)
			}
			cfg.Auth.Token = token
			cfg.Auth.TokenFile = tokenPath
			if created {
				logger.Info("generated operator token file", "path", tokenPath)
			} else {
				logger.Info("loaded operator token file", "path", tokenPath)
			}
		}
	} else {
		logger.Warn("operator sign-in is disabled; the dashboard and API are open")
	}
	st, err := store.OpenSQLite(cfg.Storage.DSN)
	if err != nil {
		return err
	}
	defer st.Close()

	pol, err := policy.NewEngine(cfg.Policy.Path, cfg.Redaction.Literals)
	if err != nil {
		return fmt.Errorf("load policy: %w", err)
	}
	hub := events.NewHub()
	gate := approval.NewGate(st, hub)
	eng := engine.New(st, pol, cfg, hub, gate)

	rootCtx, rootCancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer rootCancel()

	labURL := "http://" + cfg.Lab.Addr
	var labHTTP *lab.HTTPServer
	if cfg.Lab.Enabled {
		labHTTP = lab.NewHTTPServer(synth.NewStore())
		started, lerr := labHTTP.Start(cfg.Lab.Addr)
		if lerr != nil {
			return fmt.Errorf("start lab on %s: %w", cfg.Lab.Addr, lerr)
		}
		labURL = started
	} else {
		logger.Warn("synthetic lab is disabled; mock upstreams may be unavailable", "lab_addr", cfg.Lab.Addr)
	}

	mgr := proxy.NewManager(cfg, labURL, st, eng, hub, logger)
	inv := inventory.New(st, pol, cfg, labURL, mgr.HealthFor)
	mgr.SetInventory(inv)
	if err := inv.EnsureHTTPTools(rootCtx); err != nil {
		return fmt.Errorf("load HTTP tools: %w", err)
	}
	mgr.CheckAll(rootCtx)

	runner := lab.NewRunner(cfg.Policy.Path, cfg.Redaction.Literals, st, hub)
	if rep, serr := seed.Run(rootCtx, seed.Deps{
		Cfg: cfg, Store: st, Hub: hub, Inventory: inv, Proxy: mgr, Lab: runner, Logger: logger,
	}); serr != nil {
		logger.Warn("demo seeding failed", "error_class", fmt.Sprintf("%T", serr))
	} else if !rep.Skipped {
		logger.Info("demo data ready", "traffic", rep.TrafficSeeded, "findings_created", rep.FindingsCreated,
			"findings_updated", rep.FindingsUpdated, "pending_approval", rep.ApprovalDeferred)
	}

	handler := api.New(api.Deps{
		Cfg: cfg, Store: st, Hub: hub, Engine: eng, Gate: gate, Inventory: inv, Proxy: mgr, Lab: runner, Logger: logger,
	}).Handler()

	httpSrv := &http.Server{
		Addr:              cfg.Server.Addr,
		Handler:           handler,
		ReadHeaderTimeout: cfg.Server.ReadHeaderTimeout.Std(),
		IdleTimeout:       cfg.Server.IdleTimeout.Std(),
		MaxHeaderBytes:    64 << 10,
		ErrorLog:          slog.NewLogLogger(logger.Handler(), slog.LevelWarn),
	}
	ln, err := net.Listen("tcp", cfg.Server.Addr)
	if err != nil {
		if labHTTP != nil {
			sctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			_ = labHTTP.Shutdown(sctx)
			cancel()
		}
		mgr.Close()
		return fmt.Errorf("listen on %s: %w", cfg.Server.Addr, err)
	}

	loopCtx, loopCancel := context.WithCancel(context.Background())
	mgr.StartHealthLoop(loopCtx)
	go janitor(loopCtx, cfg, st, gate, hub, logger)

	serveErr := make(chan error, 1)
	go func() {
		if err := httpSrv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			serveErr <- err
			return
		}
		serveErr <- nil
	}()
	snap := pol.Snapshot()
	logger.Info("agentscope started", "version", domain.Version, "addr", ln.Addr().String(), "url", "http://"+ln.Addr().String(),
		"lab_url", labURL, "lab_enabled", cfg.Lab.Enabled, "policy_mode", snap.Policy.Mode, "policy_hash", snap.Hash,
		"storage", "sqlite", "capture_enabled", cfg.Capture.Enabled, "auth_enabled", cfg.Auth.Enabled)
	if wrappedServerID != "" {
		logger.Info("wrapped stdio MCP server ready", "server_id", wrappedServerID, "mcp_url", "http://"+ln.Addr().String()+"/mcp/"+wrappedServerID)
	}

	select {
	case <-rootCtx.Done():
		logger.Info("shutdown requested")
	case err := <-serveErr:
		if err != nil {
			logger.Error("http server stopped unexpectedly", "error_class", fmt.Sprintf("%T", err))
		}
	}

	loopCancel()
	shutdownTimeout := cfg.Server.ShutdownTimeout.Std()
	if shutdownTimeout <= 0 {
		shutdownTimeout = 15 * time.Second
	}
	shutdownCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()
	if err := httpSrv.Shutdown(shutdownCtx); err != nil {
		logger.Warn("http shutdown timed out", "error_class", fmt.Sprintf("%T", err))
		_ = httpSrv.Close()
	}
	if labHTTP != nil {
		if err := labHTTP.Shutdown(shutdownCtx); err != nil {
			logger.Warn("lab shutdown timed out", "error_class", fmt.Sprintf("%T", err))
		}
	}
	mgr.Close()
	if err := st.Close(); err != nil {
		logger.Warn("storage close failed", "error_class", fmt.Sprintf("%T", err))
	}
	logger.Info("shutdown complete")
	return nil
}

func newLogger(level string) *slog.Logger {
	var lv slog.Level
	switch strings.ToLower(strings.TrimSpace(level)) {
	case "debug":
		lv = slog.LevelDebug
	case "warn":
		lv = slog.LevelWarn
	case "error":
		lv = slog.LevelError
	default:
		lv = slog.LevelInfo
	}
	return slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: lv}))
}

// janitor expires approvals, applies capture retention, and periodically refreshes metrics.
func janitor(ctx context.Context, cfg *config.Config, st store.Store, gate *approval.Gate, hub *events.Hub, logger *slog.Logger) {
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	lastPrune := time.Time{}
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			now = now.UTC()
			if err := gate.Expire(ctx); err != nil && ctx.Err() == nil {
				logger.Debug("approval expiry pass failed", "error_class", fmt.Sprintf("%T", err))
			}
			if lastPrune.IsZero() || now.Sub(lastPrune) >= 10*time.Minute {
				lastPrune = now
				cutoff := now.AddDate(0, 0, -cfg.Capture.RetentionDays)
				if cfg.Capture.RetentionDays <= 0 {
					cutoff = time.Unix(0, 0).UTC()
				}
				removed, err := st.PruneTraffic(ctx, cutoff, cfg.Capture.MaxRows)
				if err != nil && ctx.Err() == nil {
					logger.Warn("traffic retention pass failed", "error_class", fmt.Sprintf("%T", err))
				} else if removed > 0 {
					logger.Info("traffic retention pruned records", "removed", removed)
					hub.Publish("metrics.updated", map[string]any{"reason": "retention"})
				}
			}
		}
	}
}
