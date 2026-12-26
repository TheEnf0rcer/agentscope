// Package webui embeds the statically exported Next.js frontend and serves it with
// an SPA fallback to index.html.
package webui

import (
	"embed"
	"io/fs"
	"mime"
	"net/http"
	"path"
	"strings"
)

//go:embed all:dist
var distFS embed.FS

// FS returns the embedded static export rooted at the export directory.
func FS() fs.FS {
	sub, err := fs.Sub(distFS, "dist")
	if err != nil {
		return distFS
	}
	return sub
}

// Handler serves static files and falls back to index.html for unknown page paths.
func Handler() http.Handler {
	root := FS()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		clean := path.Clean("/" + r.URL.Path)
		rel := strings.TrimPrefix(clean, "/")
		if rel == "" || rel == "." {
			rel = "index.html"
		}
		data, name, ok := findFile(root, rel)
		if !ok {
			if strings.HasPrefix(rel, "_next/") || path.Ext(rel) != "" {
				http.NotFound(w, r)
				return
			}
			data, name, ok = findFile(root, "index.html")
			if !ok {
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				_, _ = w.Write([]byte("<!doctype html><title>AgentScope</title><p>The web UI has not been built. Run make build.</p>"))
				return
			}
		}
		ct := mime.TypeByExtension(path.Ext(name))
		switch strings.ToLower(path.Ext(name)) {
		case ".html":
			ct = "text/html; charset=utf-8"
		case ".js", ".mjs":
			ct = "text/javascript; charset=utf-8"
		case ".css":
			ct = "text/css; charset=utf-8"
		case ".json":
			ct = "application/json"
		case ".svg":
			ct = "image/svg+xml"
		case ".txt":
			ct = "text/plain; charset=utf-8"
		}
		if ct == "" {
			ct = "application/octet-stream"
		}
		w.Header().Set("Content-Type", ct)
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "same-origin")
		if strings.HasPrefix(name, "_next/static/") {
			w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		} else if strings.HasSuffix(name, ".html") {
			w.Header().Set("Cache-Control", "no-cache")
		}
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusOK)
			return
		}
		_, _ = w.Write(data)
	})
}

func findFile(root fs.FS, rel string) ([]byte, string, bool) {
	candidates := []string{rel}
	if path.Ext(rel) == "" {
		candidates = append(candidates, rel+"/index.html", rel+".html")
	}
	for _, c := range candidates {
		c = strings.TrimPrefix(c, "/")
		if c == "" || strings.Contains(c, "..") {
			continue
		}
		st, err := fs.Stat(root, c)
		if err != nil || st.IsDir() {
			continue
		}
		data, err := fs.ReadFile(root, c)
		if err != nil {
			continue
		}
		return data, c, true
	}
	return nil, "", false
}
