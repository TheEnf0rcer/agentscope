// Package lab runs the synthetic validation lab: a loopback-only HTTP server with
// mock business services and an MCP endpoint, plus the regression test runner.
package lab

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/TheEnf0rcer/agentscope/internal/mockmcp"
	"github.com/TheEnf0rcer/agentscope/internal/synth"
)

// HTTPServer serves synthetic business services and the Streamable HTTP mock MCP server.
type HTTPServer struct {
	store *synth.Store
	mock  *mockmcp.Server
	http  *http.Server
	ln    net.Listener
}

// NewHTTPServer creates a lab HTTP server backed by the given store.
func NewHTTPServer(store *synth.Store) *HTTPServer {
	if store == nil {
		store = synth.NewStore()
	}
	h := &HTTPServer{store: store, mock: mockmcp.New(store)}
	h.http = &http.Server{
		Handler:           h.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}
	return h
}

// Handler returns the lab HTTP mux.
func (h *HTTPServer) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.Handle("/mcp", h.mock.HTTPHandler())
	mux.HandleFunc("/lab/health", h.handleHealth)
	mux.HandleFunc("/lab/customers/export", h.handleCustomerExport)
	mux.HandleFunc("/lab/customers/", h.handleCustomer)
	mux.HandleFunc("/lab/infra/status", h.handleInfraStatus)
	mux.HandleFunc("/lab/infra/services/", h.handleInfraService)
	return mux
}

// Start binds addr (loopback only) and serves until Shutdown. It returns the base URL.
func (h *HTTPServer) Start(addr string) (string, error) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return "", errors.New("invalid lab listen address")
	}
	if host != "127.0.0.1" && host != "localhost" && host != "::1" {
		return "", errors.New("lab server must bind to a loopback address")
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return "", err
	}
	h.ln = ln
	go func() {
		_ = h.http.Serve(ln)
	}()
	return "http://" + ln.Addr().String(), nil
}

// Shutdown gracefully stops the lab server.
func (h *HTTPServer) Shutdown(ctx context.Context) error {
	if h.http == nil {
		return nil
	}
	return h.http.Shutdown(ctx)
}

func writeLabJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (h *HTTPServer) handleHealth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeLabJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	writeLabJSON(w, http.StatusOK, map[string]any{"status": "ok", "service": "agentscope-synthetic-lab", "synthetic": true})
}

func (h *HTTPServer) handleCustomerExport(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeLabJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(r.Body, 1<<20))
	customers := h.store.ListCustomers()
	writeLabJSON(w, http.StatusOK, map[string]any{"customers": customers, "count": len(customers), "synthetic": true})
}

func (h *HTTPServer) handleCustomer(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		writeLabJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	id := strings.TrimPrefix(r.URL.Path, "/lab/customers/")
	if id == "" || strings.Contains(id, "/") {
		writeLabJSON(w, http.StatusNotFound, map[string]string{"error": "customer not found"})
		return
	}
	c, ok := h.store.GetCustomer(id)
	if !ok {
		writeLabJSON(w, http.StatusNotFound, map[string]string{"error": "customer not found"})
		return
	}
	writeLabJSON(w, http.StatusOK, c)
}

func (h *HTTPServer) handleInfraStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		writeLabJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	services := h.store.ListServices()
	writeLabJSON(w, http.StatusOK, map[string]any{"services": services, "count": len(services), "synthetic": true})
}

func (h *HTTPServer) handleInfraService(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/lab/infra/services/")
	parts := strings.Split(rest, "/")
	if len(parts) == 0 || parts[0] == "" {
		writeLabJSON(w, http.StatusNotFound, map[string]string{"error": "service not found"})
		return
	}
	name := parts[0]
	switch {
	case len(parts) == 2 && parts[1] == "restart":
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			writeLabJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
			return
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(r.Body, 1<<20))
		svc, ok := h.store.RestartService(name)
		if !ok {
			writeLabJSON(w, http.StatusNotFound, map[string]string{"error": "service not found"})
			return
		}
		writeLabJSON(w, http.StatusOK, map[string]any{"service": svc, "restarted": true, "synthetic": true})
	case len(parts) == 1:
		if r.Method != http.MethodDelete {
			w.Header().Set("Allow", http.MethodDelete)
			writeLabJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
			return
		}
		svc, ok := h.store.DeleteService(name)
		if !ok {
			writeLabJSON(w, http.StatusNotFound, map[string]string{"error": "service not found"})
			return
		}
		writeLabJSON(w, http.StatusOK, map[string]any{"deleted": true, "service": svc, "synthetic": true})
	default:
		writeLabJSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
	}
}
