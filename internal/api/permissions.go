package api

import (
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/TheEnf0rcer/agentscope/internal/domain"
	"github.com/TheEnf0rcer/agentscope/internal/store"
)

func (s *Server) handlePermissionMatrix(w http.ResponseWriter, r *http.Request) {
	matrix, err := s.perm.Matrix(r.Context())
	if err != nil {
		s.log.Error("permission matrix failed", "error_class", fmt.Sprintf("%T", err))
		apiError(w, http.StatusInternalServerError, "internal_error", "Could not compute the permission matrix")
		return
	}
	writeJSON(w, http.StatusOK, matrix)
}

func (s *Server) handlePermissionDrift(w http.ResponseWriter, r *http.Request) {
	limit, err := parseLimit(r, 20, 100)
	if err != nil {
		apiError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	items, err := s.perm.Drift(r.Context(), limit)
	if err != nil {
		s.log.Error("permission drift failed", "error_class", fmt.Sprintf("%T", err))
		apiError(w, http.StatusInternalServerError, "internal_error", "Could not load permission drift")
		return
	}
	if items == nil {
		items = []domain.PermissionSnapshot{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "total": len(items)})
}

func (s *Server) handlePermissionSnapshotRoute(w http.ResponseWriter, r *http.Request) {
	id := strings.Trim(strings.TrimPrefix(r.URL.Path, "/api/v1/permission-snapshots/"), "/")
	if id == "" || strings.Contains(id, "/") {
		apiError(w, http.StatusNotFound, "not_found", "Permission snapshot not found")
		return
	}
	snap, err := s.st.GetPermissionSnapshot(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		apiError(w, http.StatusNotFound, "not_found", "Permission snapshot not found")
		return
	}
	if err != nil {
		s.log.Error("load permission snapshot failed", "error_class", fmt.Sprintf("%T", err))
		apiError(w, http.StatusInternalServerError, "internal_error", "Could not load permission snapshot")
		return
	}
	writeJSON(w, http.StatusOK, snap)
}
