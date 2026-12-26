package proxy

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/TheEnf0rcer/agentscope/internal/config"
	"github.com/TheEnf0rcer/agentscope/internal/engine"
)

const stdioMaxLineBytes = 4 << 20

type stdioWaiter struct {
	resp          chan json.RawMessage
	notif         chan json.RawMessage
	done          chan struct{}
	progressToken string
}

type stdioGen struct {
	cmd     *exec.Cmd
	stdin   io.WriteCloser
	done    chan struct{}
	waiters map[string]*stdioWaiter
}

// stdioProcess manages one lazily restarted child process. JSON-RPC ids are remapped
// per request so concurrent downstream clients never collide.
type stdioProcess struct {
	cfg     config.ServerConfigEntry
	mu      sync.Mutex
	gen     *stdioGen
	writeMu sync.Mutex
	nextID  atomic.Uint64
	log     *slog.Logger
}

func newStdioProcess(cfg config.ServerConfigEntry, log *slog.Logger) *stdioProcess {
	if log == nil {
		log = slog.Default()
	}
	return &stdioProcess{cfg: cfg, log: log}
}

func (p *stdioProcess) ensureStarted() (*stdioGen, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.gen != nil {
		return p.gen, nil
	}
	if len(p.cfg.Command) == 0 || strings.TrimSpace(p.cfg.Command[0]) == "" {
		return nil, errors.New("stdio command is empty")
	}
	cmd := exec.Command(p.cfg.Command[0], p.cfg.Command[1:]...)
	if p.cfg.WorkDir != "" {
		cmd.Dir = p.cfg.WorkDir
	}
	env := os.Environ()
	for k, v := range p.cfg.Env {
		env = append(env, k+"="+v)
	}
	cmd.Env = env
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, fmt.Errorf("stdin pipe: %w", err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, fmt.Errorf("stdout pipe: %w", err)
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		return nil, fmt.Errorf("stderr pipe: %w", err)
	}
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("start: %w", err)
	}
	gen := &stdioGen{cmd: cmd, stdin: stdin, done: make(chan struct{}), waiters: map[string]*stdioWaiter{}}
	p.gen = gen
	go drainDiscard(stderr)
	go p.readLoop(gen, stdout)
	go func() {
		_ = cmd.Wait()
		close(gen.done)
		p.handleExit(gen)
	}()
	return gen, nil
}

func drainDiscard(r io.Reader) {
	// Child stderr may contain anything; it is never logged or stored.
	_, _ = io.Copy(io.Discard, r)
}

func (p *stdioProcess) handleExit(gen *stdioGen) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.gen == gen {
		p.gen = nil
	}
	for id, w := range gen.waiters {
		delete(gen.waiters, id)
		close(w.done)
	}
}

func (p *stdioProcess) readLoop(gen *stdioGen, stdout io.Reader) {
	scanner := bufio.NewScanner(stdout)
	scanner.Buffer(make([]byte, 64*1024), stdioMaxLineBytes)
	for scanner.Scan() {
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		var env struct {
			JSONRPC string          `json:"jsonrpc"`
			ID      json.RawMessage `json:"id"`
			Method  string          `json:"method"`
			Params  json.RawMessage `json:"params"`
			Result  json.RawMessage `json:"result"`
			Error   json.RawMessage `json:"error"`
		}
		if json.Unmarshal(line, &env) != nil {
			p.log.Debug("malformed stdio upstream line skipped", "server_id", p.cfg.ID)
			continue
		}
		raw := append([]byte(nil), line...)
		if env.Method != "" {
			// Server-initiated notification
			if len(bytes.TrimSpace(env.ID)) == 0 || string(bytes.TrimSpace(env.ID)) == "null" {
				p.mu.Lock()
				if p.gen == gen {
					for _, ch := range stdioNotificationTargets(gen.waiters, raw) {
						select {
						case ch <- raw:
						default:
						}
					}
				}
				p.mu.Unlock()
				continue
			}
			// Server-initiated request: answer with method-not-found so the child does not hang.
			resp := ErrorResponse(env.ID, CodeMethodNotFound, "Method not found", nil)
			if err := p.writeLine(gen, resp); err != nil {
				p.log.Debug("stdio upstream write failed", "server_id", p.cfg.ID)
			}
			continue
		}
		id := idString(env.ID)
		if id == "" {
			continue
		}
		p.mu.Lock()
		var w *stdioWaiter
		if p.gen == gen {
			w = gen.waiters[id]
			delete(gen.waiters, id)
		}
		p.mu.Unlock()
		if w != nil {
			w.resp <- raw
		}
	}
	if err := scanner.Err(); err != nil {
		p.log.Debug("stdio upstream output stopped", "server_id", p.cfg.ID, "error_class", "malformed_or_oversized_output")
		if gen.cmd != nil && gen.cmd.Process != nil {
			_ = gen.cmd.Process.Kill()
		}
	}
}

// progressTokenKey returns a canonical key for a JSON-RPC progressToken, or "".
func progressTokenKey(raw json.RawMessage) string {
	t := bytes.TrimSpace(raw)
	if len(t) == 0 || string(t) == "null" {
		return ""
	}
	return compactJSON(t)
}

// stdioNotificationTargets selects the waiters that should receive one server
// notification. Notifications with a progressToken go only to the request that
// used that token; notifications without one are broadcast to all waiters.
func stdioNotificationTargets(waiters map[string]*stdioWaiter, raw json.RawMessage) []chan json.RawMessage {
	var note struct {
		Params struct {
			ProgressToken json.RawMessage `json:"progressToken"`
		} `json:"params"`
	}
	_ = json.Unmarshal(raw, &note)
	token := progressTokenKey(note.Params.ProgressToken)
	out := make([]chan json.RawMessage, 0, len(waiters))
	for _, w := range waiters {
		if token != "" && w.progressToken != token {
			continue
		}
		out = append(out, w.notif)
	}
	return out
}

func (p *stdioProcess) writeLine(gen *stdioGen, data []byte) error {
	data = bytes.TrimRight(data, "\r\n")
	if bytes.ContainsAny(data, "\r\n") {
		return errors.New("embedded newline in stdio message")
	}
	data = append(append([]byte(nil), data...), '\n')
	p.writeMu.Lock()
	defer p.writeMu.Unlock()
	_, err := gen.stdin.Write(data)
	return err
}

func (p *stdioProcess) close() {
	p.mu.Lock()
	gen := p.gen
	p.mu.Unlock()
	if gen == nil {
		return
	}
	_ = gen.stdin.Close()
	select {
	case <-gen.done:
	case <-time.After(2 * time.Second):
		if gen.cmd != nil && gen.cmd.Process != nil {
			_ = gen.cmd.Process.Kill()
		}
	}
}

func (p *stdioProcess) healthy() error {
	_, err := p.ensureStarted()
	return err
}

// forwardStdio sends one parsed request to the stdio child and streams the result back.
func (m *Manager) forwardStdio(w http.ResponseWriter, r *http.Request, server config.ServerConfigEntry, req *RPCRequest, ident Identity, state *engine.InvocationState, start time.Time) {
	proc := m.stdioProcessFor(server)
	setAgentScopeHeaders(w, ident.SessionID, state.Traffic.ID)
	if req.Method == "initialize" {
		w.Header().Set("Mcp-Session-Id", ident.SessionID)
	}
	gen, err := proc.ensureStarted()
	if err != nil {
		m.log.Warn("stdio upstream failed to start", "server_id", server.ID)
		m.writeUpstreamUnavailable(w, req, state, false, "process_start_failed")
		return
	}
	if !req.HasID {
		// Notification: forward without an id and accept.
		if err := proc.writeLine(gen, req.Raw); err != nil {
			m.writeUpstreamUnavailable(w, req, state, false, "write_failed")
			return
		}
		_ = m.eng.FinishInvocation(r.Context(), state, engine.ExecOutcome{HTTPStatus: http.StatusAccepted, UpstreamStatus: http.StatusAccepted, ResponseStatus: "ok", Forwarded: true})
		w.WriteHeader(http.StatusAccepted)
		return
	}

	internalID := fmt.Sprintf("agentscope-%d", proc.nextID.Add(1))
	upstreamBody, err := replaceRPCID(req.Raw, json.RawMessage(mustJSONString(internalID)))
	if err != nil {
		m.writeUpstreamUnavailable(w, req, state, false, "encode_failed")
		return
	}
	waiter := &stdioWaiter{
		resp: make(chan json.RawMessage, 1), notif: make(chan json.RawMessage, 64), done: make(chan struct{}),
		progressToken: progressTokenKey(req.Meta["progressToken"]),
	}
	proc.mu.Lock()
	if proc.gen != gen {
		proc.mu.Unlock()
		m.writeUpstreamUnavailable(w, req, state, false, "process_exited")
		return
	}
	gen.waiters[internalID] = waiter
	proc.mu.Unlock()
	if err := proc.writeLine(gen, upstreamBody); err != nil {
		proc.mu.Lock()
		delete(gen.waiters, internalID)
		proc.mu.Unlock()
		m.writeUpstreamUnavailable(w, req, state, false, "write_failed")
		return
	}

	timeout := server.Timeout.Std()
	if timeout <= 0 {
		timeout = m.cfg.Upstream.Timeout.Std()
	}
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()

	flusher, _ := w.(http.Flusher)
	headersSet := false
	sseStarted := false
	sseCount := 0
	var capture bytes.Buffer
	captureTrunc := false
	maxCap := m.maxCaptureBytes()
	appendCapture := func(b []byte) {
		if capture.Len() >= maxCap {
			captureTrunc = true
			return
		}
		remain := maxCap - capture.Len()
		if len(b) > remain {
			capture.Write(b[:remain])
			captureTrunc = true
		} else {
			capture.Write(b)
		}
	}
	startSSE := func() bool {
		if sseStarted {
			return true
		}
		if headersSet {
			return false
		}
		headersSet = true
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("X-Accel-Buffering", "no")
		w.WriteHeader(http.StatusOK)
		sseStarted = true
		if flusher != nil {
			flusher.Flush()
		}
		return true
	}
	writeSSE := func(raw []byte) bool {
		if !startSSE() {
			return false
		}
		ev := sseDataEvent(raw)
		if _, err := w.Write(ev); err != nil {
			return false
		}
		if flusher != nil {
			flusher.Flush()
		}
		appendCapture(ev)
		sseCount++
		return true
	}
	finish := func(finalRaw []byte, rpcErr bool, streamed bool, streamErr string, respStatus string) {
		ct := "application/json"
		if streamed {
			ct = "text/event-stream"
		}
		var capJSON json.RawMessage
		if streamed {
			capJSON, _ = captureBody(capture.Bytes(), maxCap, true)
		} else {
			capJSON, _ = captureBody(finalRaw, maxCap, false)
		}
		out := engine.ExecOutcome{
			ResponseJSON: capJSON, ResponseHeaders: map[string][]string{"Content-Type": {ct}},
			HTTPStatus: http.StatusOK, UpstreamStatus: http.StatusOK, Forwarded: true,
			ResponseStatus: respStatus, Error: streamErr, DurationMS: time.Since(start).Milliseconds(),
			Streamed: streamed, StreamEvents: sseCount, CaptureTruncated: captureTrunc,
		}
		_ = m.eng.FinishInvocation(r.Context(), state, out)
	}

	for {
		select {
		case respRaw := <-waiter.resp:
			// Drain notifications received before the response.
			for {
				select {
				case note := <-waiter.notif:
					writeSSE(note)
				default:
					goto drained
				}
			}
		drained:
			restored, rerr := restoreRPCID(respRaw, req.IDRaw, req.HasID)
			if rerr != nil {
				restored = respRaw
			}
			hasErr, result, _, parsed := parseRPCResponse(restored)
			if !parsed {
				hasErr = true
			}
			if sseStarted {
				if !writeSSE(restored) {
					finish(restored, hasErr, true, "client disconnected", "cancelled")
					return
				}
				finish(restored, hasErr, true, "", m.responseStatus(hasErr))
			} else {
				headersSet = true
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write(restored)
				finish(restored, hasErr, false, "", m.responseStatus(hasErr))
			}
			if !hasErr {
				m.afterSuccessfulResponse(server.ID, req.Method, restored, result, req.ParamsObj)
			}
			return
		case note := <-waiter.notif:
			if !writeSSE(note) {
				proc.mu.Lock()
				delete(gen.waiters, internalID)
				proc.mu.Unlock()
				finish(nil, true, true, "client disconnected", "cancelled")
				return
			}
		case <-timer.C:
			proc.mu.Lock()
			delete(gen.waiters, internalID)
			proc.mu.Unlock()
			m.handleStdioTimeout(w, req, state, sseStarted, capture.Bytes(), sseCount, "timeout")
			return
		case <-r.Context().Done():
			proc.mu.Lock()
			delete(gen.waiters, internalID)
			proc.mu.Unlock()
			finish(nil, true, sseStarted, "client disconnected", "cancelled")
			return
		case <-waiter.done:
			proc.mu.Lock()
			delete(gen.waiters, internalID)
			proc.mu.Unlock()
			if sseStarted {
				ev := ErrorResponse(req.IDRaw, CodeUpstreamDown, "Upstream unavailable", map[string]any{"reason": "process_exited"})
				_ = writeSSE(ev)
				finish(ev, true, true, "upstream process exited", "upstream_error")
				return
			}
			// Try to restart lazily for the next request.
			m.writeUpstreamUnavailable(w, req, state, true, "process_exited")
			return
		}
	}
}

func (m *Manager) handleStdioTimeout(w http.ResponseWriter, req *RPCRequest, state *engine.InvocationState, sseStarted bool, captured []byte, sseCount int, reason string) {
	if sseStarted {
		ev := ErrorResponse(req.IDRaw, CodeUpstreamDown, "Upstream unavailable", map[string]any{"reason": "timeout"})
		_, _ = w.Write(sseDataEvent(ev))
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		ctx, cancel := bgCtx()
		defer cancel()
		_ = m.eng.FinishInvocation(ctx, state, engine.ExecOutcome{
			ResponseJSON: jsonString(captured), HTTPStatus: http.StatusOK, UpstreamStatus: http.StatusOK,
			Forwarded: true, ResponseStatus: "upstream_error", Error: "upstream timeout",
			Streamed: true, StreamEvents: sseCount,
		})
		return
	}
	m.writeUpstreamUnavailable(w, req, state, true, reason)
}

func mustJSONString(s string) []byte {
	b, _ := json.Marshal(s)
	return b
}

func jsonString(b []byte) json.RawMessage {
	out, _ := json.Marshal(string(b))
	return out
}

func replaceRPCID(raw []byte, newID json.RawMessage) ([]byte, error) {
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err != nil {
		return nil, err
	}
	obj["id"] = newID
	return json.Marshal(obj)
}

func restoreRPCID(raw json.RawMessage, origID json.RawMessage, hasID bool) ([]byte, error) {
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err != nil {
		return nil, err
	}
	if hasID {
		obj["id"] = origID
	} else {
		delete(obj, "id")
	}
	return json.Marshal(obj)
}
