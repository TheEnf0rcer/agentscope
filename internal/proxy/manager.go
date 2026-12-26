// Package proxy implements the MCP inspection proxy, upstream process/HTTP managers,
// and the fixed-destination HTTP tool gateway helpers.
package proxy

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/TheEnf0rcer/agentscope/internal/config"
	"github.com/TheEnf0rcer/agentscope/internal/domain"
	"github.com/TheEnf0rcer/agentscope/internal/engine"
	"github.com/TheEnf0rcer/agentscope/internal/events"
	"github.com/TheEnf0rcer/agentscope/internal/inventory"
	"github.com/TheEnf0rcer/agentscope/internal/registry"
	"github.com/TheEnf0rcer/agentscope/internal/store"
)

const healthInterval = 10 * time.Second

// Manager owns upstream clients, stdio processes, and health state.
type Manager struct {
	cfg    *config.Config
	labURL string
	st     store.Store
	eng    *engine.Engine
	inv    *inventory.Service
	hub    *events.Hub
	log    *slog.Logger
	client *http.Client
	agents *registry.Service

	mu     sync.Mutex
	stdio  map[string]*stdioProcess
	health map[string]domain.Health

	nowFunc func() time.Time
}

// NewManager creates a proxy manager.
func NewManager(cfg *config.Config, labURL string, st store.Store, eng *engine.Engine, hub *events.Hub, log *slog.Logger) *Manager {
	if log == nil {
		log = slog.Default()
	}
	timeout := cfg.Upstream.Timeout.Std()
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	transport := &http.Transport{
		Proxy: nil, // Never route configured upstreams through environment proxies.
		DialContext: (&net.Dialer{
			Timeout: 5 * time.Second, KeepAlive: 30 * time.Second,
		}).DialContext,
		MaxIdleConns: 100, MaxIdleConnsPerHost: 10, IdleConnTimeout: 90 * time.Second,
		ResponseHeaderTimeout: timeout, TLSHandshakeTimeout: 10 * time.Second,
		ExpectContinueTimeout: time.Second, DisableCompression: true,
	}
	client := &http.Client{
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return errors.New("too many redirects")
			}
			if len(via) > 0 && !strings.EqualFold(req.URL.Host, via[0].URL.Host) {
				return errors.New("redirect to another host refused")
			}
			return nil
		},
	}
	m := &Manager{
		cfg: cfg, labURL: labURL, st: st, eng: eng, hub: hub, log: log, client: client,
		stdio: map[string]*stdioProcess{}, health: map[string]domain.Health{},
		nowFunc: func() time.Time { return time.Now().UTC() },
	}
	for _, srv := range cfg.Servers {
		if srv.Transport == "stdio" {
			m.stdio[srv.ID] = newStdioProcess(srv, log)
		}
		m.health[srv.ID] = domain.Health{Status: "down", LastCheckAt: m.nowFunc(), LastError: "not checked yet"}
	}
	return m
}

// SetInventory wires the inventory service after construction to avoid an init cycle.
func (m *Manager) SetInventory(inv *inventory.Service) { m.inv = inv }

// SetRegistry wires the agent registry used for required-mode agent authentication.
func (m *Manager) SetRegistry(svc *registry.Service) { m.agents = svc }

// Close stops every stdio child and closes idle HTTP connections.
func (m *Manager) Close() {
	m.mu.Lock()
	procs := make([]*stdioProcess, 0, len(m.stdio))
	for _, p := range m.stdio {
		procs = append(procs, p)
	}
	m.mu.Unlock()
	for _, p := range procs {
		p.close()
	}
	if tr, ok := m.client.Transport.(*http.Transport); ok {
		tr.CloseIdleConnections()
	}
}

func (m *Manager) now() time.Time { return m.nowFunc().UTC() }

func (m *Manager) maxCaptureBytes() int {
	if m.cfg.Capture.MaxBodyBytes > 0 {
		return m.cfg.Capture.MaxBodyBytes
	}
	return 256 << 10
}

func (m *Manager) stdioProcessFor(server config.ServerConfigEntry) *stdioProcess {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.stdio[server.ID]
	if !ok {
		p = newStdioProcess(server, m.log)
		m.stdio[server.ID] = p
	}
	return p
}

// HealthFor returns the last known health of a configured server.
func (m *Manager) HealthFor(serverID string) domain.Health {
	m.mu.Lock()
	defer m.mu.Unlock()
	if h, ok := m.health[serverID]; ok {
		return h
	}
	return domain.Health{Status: "down", LastError: "unknown server"}
}

// CheckAll runs one health check for every configured server.
func (m *Manager) CheckAll(ctx context.Context) {
	for _, srv := range m.cfg.Servers {
		m.checkServer(ctx, srv)
	}
}

// StartHealthLoop periodically checks upstream health until ctx ends.
func (m *Manager) StartHealthLoop(ctx context.Context) {
	go func() {
		ticker := time.NewTicker(healthInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				for _, srv := range m.cfg.Servers {
					cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
					m.checkServer(cctx, srv)
					cancel()
				}
			}
		}
	}()
}

func (m *Manager) checkServer(ctx context.Context, srv config.ServerConfigEntry) {
	now := m.now()
	h := domain.Health{LastCheckAt: now}
	var errClass string
	switch srv.Transport {
	case "stdio":
		proc := m.stdioProcessFor(srv)
		if err := proc.healthy(); err != nil {
			errClass = "process_start_failed"
		}
	case "streamable_http":
		base := config.Expand(srv.URL, m.labURL)
		u, err := url.Parse(base)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
			errClass = "invalid_url"
			break
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
		if err != nil {
			errClass = "request_failed"
			break
		}
		m.applyConfiguredHeaders(req.Header, srv)
		resp, err := m.client.Do(req)
		if err != nil {
			errClass = "unreachable"
			break
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
	default:
		errClass = "unsupported_transport"
	}
	prev := m.HealthFor(srv.ID)
	if errClass == "" {
		h.Status = "healthy"
		h.LastSuccessAt = &now
		h.LastError = ""
	} else {
		h.Status = "down"
		h.LastError = errClass
		if prev.LastSuccessAt != nil {
			h.LastSuccessAt = prev.LastSuccessAt
		}
	}
	m.mu.Lock()
	m.health[srv.ID] = h
	m.mu.Unlock()
	if prev.Status != h.Status || prev.LastError != h.LastError || prev.LastSuccessAt != h.LastSuccessAt {
		if m.hub != nil {
			m.hub.Publish("server.health", map[string]any{"server_id": srv.ID, "health": h})
		}
	}
}

// applyConfiguredHeaders adds configured static headers and env-sourced headers.
func (m *Manager) applyConfiguredHeaders(h http.Header, srv config.ServerConfigEntry) {
	for k, v := range srv.Headers {
		h.Set(k, v)
	}
	for header, envName := range srv.HeadersFromEnv {
		if val, ok := os.LookupEnv(envName); ok && val != "" {
			h.Set(header, val)
		}
	}
}

var hopByHopHeaders = map[string]bool{
	"connection": true, "keep-alive": true, "proxy-authenticate": true, "proxy-authorization": true,
	"te": true, "trailer": true, "transfer-encoding": true, "upgrade": true, "content-length": true,
	"host": true, "accept-encoding": true,
}

// buildUpstreamHeaders copies end-to-end incoming headers, strips AgentScope and
// browser-origin headers, and applies configured upstream headers.
func (m *Manager) buildUpstreamHeaders(incoming http.Header, srv config.ServerConfigEntry) http.Header {
	out := http.Header{}
	for k, vals := range incoming {
		lk := strings.ToLower(k)
		// Authorization is never forwarded from the caller. AgentScope consumes it for
		// agent authentication; upstream credentials come only from configured headers.
		if hopByHopHeaders[lk] || strings.HasPrefix(lk, "x-agentscope-") || lk == "authorization" || lk == "origin" || lk == "referer" || strings.HasPrefix(lk, "sec-") {
			continue
		}
		for _, v := range vals {
			out.Add(k, v)
		}
	}
	m.applyConfiguredHeaders(out, srv)
	return out
}

func copySafeResponseHeaders(dst, src http.Header) {
	for k, vals := range src {
		lk := strings.ToLower(k)
		if hopByHopHeaders[lk] || lk == "content-encoding" || lk == "set-cookie" {
			continue
		}
		for _, v := range vals {
			dst.Add(k, v)
		}
	}
}

func joinURLQuery(base *url.URL, incomingRawQuery string) string {
	u := *base
	if incomingRawQuery != "" {
		if u.RawQuery == "" {
			u.RawQuery = incomingRawQuery
		} else {
			u.RawQuery = u.RawQuery + "&" + incomingRawQuery
		}
	}
	return u.String()
}

func (m *Manager) upstreamURL(srv config.ServerConfigEntry, incomingRawQuery string) (string, error) {
	u, err := url.Parse(config.Expand(srv.URL, m.labURL))
	if err != nil {
		return "", err
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", errors.New("unsupported upstream URL scheme")
	}
	if u.Host == "" {
		return "", errors.New("upstream URL has no host")
	}
	return joinURLQuery(u, incomingRawQuery), nil
}

// forwardHTTP forwards one MCP POST to a Streamable HTTP upstream and relays JSON or SSE.
func (m *Manager) forwardHTTP(w http.ResponseWriter, r *http.Request, srv config.ServerConfigEntry, req *RPCRequest, ident Identity, state *engine.InvocationState, start time.Time) {
	target, err := m.upstreamURL(srv, r.URL.RawQuery)
	if err != nil {
		m.writeUpstreamUnavailable(w, req, state, false, "invalid_upstream_url")
		return
	}
	upReq, err := http.NewRequestWithContext(r.Context(), http.MethodPost, target, bytes.NewReader(req.Raw))
	if err != nil {
		m.writeUpstreamUnavailable(w, req, state, false, "request_build_failed")
		return
	}
	upReq.Header = m.buildUpstreamHeaders(r.Header, srv)
	if upReq.Header.Get("Content-Type") == "" {
		upReq.Header.Set("Content-Type", "application/json")
	}
	// Streamable HTTP upstreams require accepting both JSON and SSE responses.
	accept := strings.ToLower(upReq.Header.Get("Accept"))
	if !strings.Contains(accept, "application/json") || !strings.Contains(accept, "text/event-stream") {
		upReq.Header.Set("Accept", "application/json, text/event-stream")
	}
	resp, err := m.client.Do(upReq)
	if err != nil {
		if r.Context().Err() != nil {
			m.finishCancelled(state, start)
			return
		}
		m.writeUpstreamUnavailable(w, req, state, false, "request_failed")
		return
	}
	defer resp.Body.Close()

	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	isSSE := strings.HasPrefix(ct, "text/event-stream")
	maxCap := m.maxCaptureBytes()

	// Pass upstream session id through for legacy clients.
	if sid := resp.Header.Get("Mcp-Session-Id"); sid != "" {
		w.Header().Set("Mcp-Session-Id", sid)
	}

	if isSSE {
		copySafeResponseHeaders(w.Header(), resp.Header)
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("X-Accel-Buffering", "no")
		w.WriteHeader(resp.StatusCode)
		flusher, _ := w.(http.Flusher)
		if flusher != nil {
			flusher.Flush()
		}
		var flush func()
		if flusher != nil {
			flush = flusher.Flush
		}
		sseEvents := 0
		var streamErr, respStatus string
		captured, capturedTrunc, readErr, writeErr := streamCapture(w, resp.Body, maxCap, flush, func(chunk []byte) {
			sseEvents += countSSEData(chunk)
		})
		switch {
		case writeErr != nil || (readErr != nil && r.Context().Err() != nil):
			streamErr, respStatus = "client disconnected", "cancelled"
		case readErr != nil:
			streamErr, respStatus = "upstream stream interrupted", "upstream_error"
		default:
			respStatus = "ok"
			if resp.StatusCode >= 400 {
				respStatus = "upstream_error"
				streamErr = "upstream returned an error status"
			}
		}
		capJSON, _ := captureBody(captured, maxCap, true)
		_ = m.eng.FinishInvocation(r.Context(), state, engine.ExecOutcome{
			ResponseJSON: capJSON, ResponseHeaders: map[string][]string{"Content-Type": {"text/event-stream"}},
			HTTPStatus: resp.StatusCode, UpstreamStatus: resp.StatusCode, ResponseStatus: respStatus, Error: streamErr,
			Forwarded: true, Streamed: true, StreamEvents: sseEvents, CaptureTruncated: capturedTrunc,
			DurationMS: time.Since(start).Milliseconds(),
		})
		if respStatus == "ok" && resp.StatusCode < 400 {
			if final := parseSSEResponse(captured); len(final) > 0 && !capturedTrunc {
				if hasErr, result, _, ok := parseRPCResponse(final); ok && !hasErr {
					m.afterSuccessfulResponse(srv.ID, req.Method, final, result, req.ParamsObj)
				}
			}
		}
		return
	}

	reader := bufio.NewReaderSize(resp.Body, 32*1024)
	// Mirror the upstream Content-Type; default to JSON when the upstream omitted it.
	upCT := resp.Header.Get("Content-Type")
	if upCT == "" && sniffJSON(reader) {
		upCT = "application/json"
	}
	if upCT != "" {
		w.Header().Set("Content-Type", upCT)
	}
	for _, k := range []string{"Cache-Control", "ETag", "Last-Modified"} {
		if v := resp.Header.Get(k); v != "" {
			w.Header().Set(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	captured, truncated, readErr, writeErr := streamCapture(w, reader, maxCap, nil, nil)
	hasErr, parsed := false, false
	var result json.RawMessage
	if readErr == nil && !truncated {
		hasErr, result, _, parsed = parseRPCResponse(captured)
		if !parsed && resp.StatusCode < 400 {
			hasErr = false
		}
	}
	respStatus := m.responseStatus(hasErr)
	errText := ""
	switch {
	case writeErr != nil || (readErr != nil && r.Context().Err() != nil):
		respStatus, errText = "cancelled", "client disconnected"
	case readErr != nil:
		respStatus, errText = "upstream_error", "upstream stream interrupted"
	case resp.StatusCode >= 500:
		respStatus = "upstream_error"
	}
	capJSON, _ := captureBody(captured, maxCap, false)
	_ = m.eng.FinishInvocation(r.Context(), state, engine.ExecOutcome{
		ResponseJSON: capJSON, ResponseHeaders: resp.Header, HTTPStatus: resp.StatusCode, UpstreamStatus: resp.StatusCode,
		ResponseStatus: respStatus, Error: errText, Forwarded: true, CaptureTruncated: truncated, DurationMS: time.Since(start).Milliseconds(),
	})
	if resp.StatusCode >= 200 && resp.StatusCode < 300 && !hasErr && parsed {
		m.afterSuccessfulResponse(srv.ID, req.Method, captured, result, req.ParamsObj)
	}
}

func (m *Manager) finishCancelled(state *engine.InvocationState, start time.Time) {
	if state == nil {
		return
	}
	ctx, cancel := bgCtx()
	defer cancel()
	_ = m.eng.FinishInvocation(ctx, state, engine.ExecOutcome{
		HTTPStatus: 499, ResponseStatus: "cancelled", Error: "client disconnected", Forwarded: true,
		DurationMS: time.Since(start).Milliseconds(),
	})
}

// forwardLegacyGET handles legacy GET (SSE stream) and DELETE (session end) pass-through.
func (m *Manager) forwardLegacyGET(w http.ResponseWriter, r *http.Request, srv config.ServerConfigEntry, ident Identity, state *engine.InvocationState, start time.Time) {
	target, err := m.upstreamURL(srv, r.URL.RawQuery)
	if err != nil {
		writeRPCError(w, http.StatusBadGateway, nil, CodeUpstreamDown, "Upstream unavailable", map[string]any{"reason": "invalid_upstream_url"})
		_ = m.eng.FinishInvocation(r.Context(), state, engine.ExecOutcome{HTTPStatus: 502, ResponseStatus: "upstream_error", Error: "invalid upstream url", Forwarded: false})
		return
	}
	upReq, err := http.NewRequestWithContext(r.Context(), r.Method, target, nil)
	if err != nil {
		writeRPCError(w, http.StatusBadGateway, nil, CodeUpstreamDown, "Upstream unavailable", map[string]any{"reason": "request_build_failed"})
		_ = m.eng.FinishInvocation(r.Context(), state, engine.ExecOutcome{HTTPStatus: 502, ResponseStatus: "upstream_error", Error: "request build failed", Forwarded: false})
		return
	}
	upReq.Header = m.buildUpstreamHeaders(r.Header, srv)
	// Legacy GET streams require the SSE Accept header.
	if r.Method == http.MethodGet && upReq.Header.Get("Accept") == "" {
		upReq.Header.Set("Accept", "text/event-stream")
	}
	resp, err := m.client.Do(upReq)
	if err != nil {
		if r.Context().Err() != nil {
			m.finishCancelled(state, start)
			return
		}
		writeRPCError(w, http.StatusBadGateway, nil, CodeUpstreamDown, "Upstream unavailable", map[string]any{"reason": "request_failed"})
		_ = m.eng.FinishInvocation(r.Context(), state, engine.ExecOutcome{HTTPStatus: 502, ResponseStatus: "upstream_error", Error: "upstream unavailable: request failed", Forwarded: false})
		return
	}
	defer resp.Body.Close()
	if sid := resp.Header.Get("Mcp-Session-Id"); sid != "" {
		w.Header().Set("Mcp-Session-Id", sid)
	}
	copySafeResponseHeaders(w.Header(), resp.Header)
	w.WriteHeader(resp.StatusCode)
	flusher, _ := w.(http.Flusher)
	if flusher != nil {
		flusher.Flush()
	}
	maxCap := m.maxCaptureBytes()
	sseHeader := strings.HasPrefix(strings.ToLower(resp.Header.Get("Content-Type")), "text/event-stream")
	sseEvents := 0
	var onChunk func([]byte)
	if sseHeader {
		onChunk = func(chunk []byte) { sseEvents += countSSEData(chunk) }
	}
	var flush func()
	if flusher != nil {
		flush = flusher.Flush
	}
	captured, truncated, readErr, writeErr := streamCapture(w, resp.Body, maxCap, flush, onChunk)
	streamErr, respStatus := "", "ok"
	switch {
	case writeErr != nil || (readErr != nil && r.Context().Err() != nil):
		streamErr, respStatus = "client disconnected", "cancelled"
	case readErr != nil:
		streamErr, respStatus = "upstream stream interrupted", "upstream_error"
	case resp.StatusCode >= 400:
		respStatus = "upstream_error"
	}
	streamed := sseHeader && len(captured) > 0
	capJSON, _ := captureBody(captured, maxCap, streamed)
	_ = m.eng.FinishInvocation(r.Context(), state, engine.ExecOutcome{
		ResponseJSON: capJSON, ResponseHeaders: map[string][]string{"Content-Type": {resp.Header.Get("Content-Type")}},
		HTTPStatus: resp.StatusCode, UpstreamStatus: resp.StatusCode, ResponseStatus: respStatus, Error: streamErr,
		Forwarded: true, Streamed: streamed, StreamEvents: sseEvents, CaptureTruncated: truncated,
		DurationMS: time.Since(start).Milliseconds(),
	})
}
