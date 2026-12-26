package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"net/http"
	"strings"
	"time"

	"github.com/coder/websocket"

	"github.com/TheEnf0rcer/agentscope/internal/approval"
	"github.com/TheEnf0rcer/agentscope/internal/domain"
	"github.com/TheEnf0rcer/agentscope/internal/events"
	"github.com/TheEnf0rcer/agentscope/internal/policy"
	"github.com/TheEnf0rcer/agentscope/internal/proxy"
	"github.com/TheEnf0rcer/agentscope/internal/store"
)

// ---------- policy ----------

func (s *Server) handlePolicyGet(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.policyResponse())
}

func (s *Server) policyResponse() map[string]any {
	snap := s.eng.Policy().Snapshot()
	view := snap.Policy
	// Never echo configured redaction literal values back through the API.
	view.Redaction.Literals = []string{}
	return map[string]any{
		"mode": snap.Policy.Mode, "source_path": s.eng.Policy().Path(), "hash": snap.Hash, "loaded_at": snap.LoadedAt,
		"policy": view, "summary": snap.Policy.Summary(),
	}
}

func (s *Server) handlePolicyReload(w http.ResponseWriter, r *http.Request) {
	actor := s.actorIdentity(r)
	sourcePath := s.eng.Policy().Path()
	previousHash := s.eng.Policy().Snapshot().Hash
	if err := s.eng.ReloadPolicy(); err != nil {
		message := clipText(err.Error(), 400)
		s.recordAudit(r.Context(), actor, domain.AuditPolicyReloadFailed, "policy", sourcePath, "Policy reload failed: "+message, map[string]any{
			"source_path": sourcePath, "previous_hash": previousHash, "error": message,
		})
		apiError(w, http.StatusBadRequest, "policy_invalid", err.Error())
		return
	}
	snap := s.eng.Policy().Snapshot()
	s.recordAudit(r.Context(), actor, domain.AuditPolicyReloaded, "policy", sourcePath, "Reloaded policy from "+sourcePath, map[string]any{
		"source_path": sourcePath, "previous_hash": previousHash, "new_hash": snap.Hash, "mode": snap.Policy.Mode,
	})
	s.recordPermissionSnapshot(r, "policy.reloaded", "")
	writeJSON(w, http.StatusOK, s.policyResponse())
}

func (s *Server) handlePolicyEvaluate(w http.ResponseWriter, r *http.Request) {
	body, ok := readBody(w, r, 1<<20)
	if !ok {
		return
	}
	var req struct {
		Tool      string            `json:"tool"`
		ServerID  string            `json:"server_id"`
		Role      string            `json:"role"`
		SessionID string            `json:"session_id"`
		AgentID   string            `json:"agent_id"`
		Arguments json.RawMessage   `json:"arguments"`
		Untrusted bool              `json:"untrusted"`
		Counts    domain.EvalCounts `json:"counts"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		apiError(w, http.StatusBadRequest, "invalid_request", "Request body must be valid JSON")
		return
	}
	if strings.TrimSpace(req.Tool) == "" {
		apiError(w, http.StatusBadRequest, "invalid_request", "tool is required")
		return
	}
	args := json.RawMessage("{}")
	if len(bytes.TrimSpace(req.Arguments)) > 0 && string(bytes.TrimSpace(req.Arguments)) != "null" {
		t := bytes.TrimSpace(req.Arguments)
		if t[0] != '{' {
			apiError(w, http.StatusBadRequest, "invalid_request", "arguments must be a JSON object")
			return
		}
		args = append(json.RawMessage(nil), t...)
	}
	role := strings.TrimSpace(req.Role)
	if role == "" {
		role = s.eng.Policy().Snapshot().Policy.DefaultRole
	}
	in := policy.EvalInput{
		Tool: req.Tool, ServerID: strings.TrimSpace(req.ServerID), AgentID: req.AgentID, SessionID: req.SessionID,
		Role: role, Arguments: args, Untrusted: req.Untrusted, Counts: req.Counts,
	}
	var tool *domain.Tool
	if in.ServerID != "" {
		if t, err := s.st.GetTool(r.Context(), in.ServerID, req.Tool); err == nil {
			tool = t
		}
	} else if tools, err := s.st.ListTools(r.Context()); err == nil {
		for i := range tools {
			if tools[i].Name == req.Tool {
				tool = &tools[i]
				break
			}
		}
	}
	if tool != nil {
		in.OwnerRisk = tool.OwnerRisk
		in.ToolReadOnly = tool.ReadOnly
		in.Destination = tool.Destination
		in.InputSchema = tool.InputSchema
	}
	res, err := s.eng.Policy().Evaluate(r.Context(), in)
	if err != nil {
		s.log.Error("policy evaluate failed", "error_class", fmt.Sprintf("%T", err))
		apiError(w, http.StatusInternalServerError, "internal_error", "Could not evaluate policy")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"dry_run": true, "evaluated_at": s.now(), "result": res})
}

// ---------- decisions ----------

func (s *Server) handleDecisions(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	f := domain.DecisionFilter{
		SessionID: strings.TrimSpace(q.Get("session_id")), Tool: strings.TrimSpace(q.Get("tool")),
		Effect: strings.TrimSpace(q.Get("effect")),
	}
	if f.Effect != "" && f.Effect != domain.EffectAllow && f.Effect != domain.EffectDeny && f.Effect != domain.EffectRequireApproval {
		apiError(w, http.StatusBadRequest, "invalid_request", "unknown effect filter")
		return
	}
	limit, err := parseLimit(r, 100, 500)
	if err != nil {
		apiError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	offset, err := parseOffset(r)
	if err != nil {
		apiError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	f.Limit, f.Offset = limit, offset
	items, err := s.st.ListDecisions(r.Context(), f)
	if err != nil {
		apiError(w, http.StatusInternalServerError, "internal_error", "Could not load decisions")
		return
	}
	if items == nil {
		items = []domain.Decision{}
	}
	total, err := s.st.CountDecisions(r.Context(), f)
	if err != nil {
		s.log.Error("decision count failed", "error_class", fmt.Sprintf("%T", err))
		apiError(w, http.StatusInternalServerError, "internal_error", "Could not load decisions")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "total": total})
}

// ---------- approvals ----------

var validApprovalStatuses = map[string]bool{
	domain.ApprovalPending: true, domain.ApprovalApproved: true, domain.ApprovalRejected: true,
	domain.ApprovalExpired: true, domain.ApprovalCancelled: true,
}

func (s *Server) handleApprovalsList(w http.ResponseWriter, r *http.Request) {
	status := strings.TrimSpace(r.URL.Query().Get("status"))
	if status != "" && !validApprovalStatuses[status] {
		apiError(w, http.StatusBadRequest, "invalid_request", "unknown status filter")
		return
	}
	limit, err := parseLimit(r, 100, 500)
	if err != nil {
		apiError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	if err := s.gate.Expire(r.Context()); err != nil {
		apiError(w, http.StatusInternalServerError, "internal_error", "Could not load approvals")
		return
	}
	f := domain.ApprovalFilter{Status: status, Limit: limit}
	items, err := s.st.ListApprovals(r.Context(), f)
	if err != nil {
		apiError(w, http.StatusInternalServerError, "internal_error", "Could not load approvals")
		return
	}
	if items == nil {
		items = []domain.Approval{}
	}
	total, err := s.st.CountApprovals(r.Context(), f)
	if err != nil {
		s.log.Error("approval count failed", "error_class", fmt.Sprintf("%T", err))
		apiError(w, http.StatusInternalServerError, "internal_error", "Could not load approvals")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "total": total})
}

func (s *Server) handleApprovalDecisionRoute(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/api/v1/approvals/")
	if !strings.HasSuffix(rest, "/decision") {
		apiError(w, http.StatusNotFound, "not_found", "Unknown API endpoint")
		return
	}
	id := strings.TrimSuffix(rest, "/decision")
	if id == "" || strings.Contains(id, "/") {
		apiError(w, http.StatusNotFound, "not_found", "Approval not found")
		return
	}
	body, ok := readBody(w, r, 64<<10)
	if !ok {
		return
	}
	var req approval.DecisionInput
	if err := json.Unmarshal(body, &req); err != nil {
		apiError(w, http.StatusBadRequest, "invalid_request", "Request body must be valid JSON")
		return
	}
	// The signed-in operator is the reviewer. A caller-supplied decided_by value is ignored.
	actor := s.actor(r)
	auditActor := s.actorIdentity(r)
	req.DecidedBy = actor
	updated, err := s.gate.Decide(r.Context(), id, req)
	if errors.Is(err, store.ErrNotFound) {
		apiError(w, http.StatusNotFound, "not_found", "Approval not found")
		return
	}
	if errors.Is(err, store.ErrConflict) {
		code := "not_pending"
		if strings.Contains(strings.ToLower(err.Error()), "expired") {
			code = "expired"
		}
		apiError(w, http.StatusConflict, code, "Approval can no longer be decided")
		return
	}
	if err != nil {
		apiError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	action, verb := domain.AuditApprovalRejected, "Rejected"
	if updated.Status == domain.ApprovalApproved {
		action, verb = domain.AuditApprovalApproved, "Approved"
	}
	s.recordAudit(r.Context(), auditActor, action, "approval", updated.ID, verb+" call "+updated.ToolName, map[string]any{
		"approval_id": updated.ID, "decision_id": updated.DecisionID, "traffic_id": updated.TrafficID,
		"tool_name": updated.ToolName, "server_id": updated.ServerID, "agent_id": updated.AgentID,
		"session_id": updated.SessionID, "risk": updated.Risk, "decision": updated.Status, "note": updated.Note,
	})
	writeJSON(w, http.StatusOK, updated)
}

// ---------- findings ----------

func parseFindingFilter(r *http.Request) (domain.FindingFilter, error) {
	q := r.URL.Query()
	f := domain.FindingFilter{
		Severity: strings.ToLower(strings.TrimSpace(q.Get("severity"))), Status: strings.ToLower(strings.TrimSpace(q.Get("status"))),
		Category: strings.TrimSpace(q.Get("category")), AgentID: strings.TrimSpace(q.Get("agent")), TraceID: strings.TrimSpace(q.Get("trace_id")), Q: strings.TrimSpace(q.Get("q")),
	}
	if f.Severity != "" && !domain.ValidSeverity(f.Severity) {
		return f, errors.New("unknown severity filter")
	}
	if f.Status != "" && !domain.ValidFindingStatus(f.Status) {
		return f, errors.New("unknown status filter")
	}
	return f, nil
}

func findingsFiltersMap(f domain.FindingFilter) map[string]any {
	return map[string]any{"severity": f.Severity, "status": f.Status, "category": f.Category, "agent": f.AgentID, "trace_id": f.TraceID, "q": f.Q}
}

func (s *Server) handleFindingsList(w http.ResponseWriter, r *http.Request) {
	f, err := parseFindingFilter(r)
	if err != nil {
		apiError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	limit, err := parseLimit(r, 200, 500)
	if err != nil {
		apiError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	offset, err := parseOffset(r)
	if err != nil {
		apiError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	f.Limit, f.Offset = limit, offset
	total, err := s.st.CountFindings(r.Context(), f)
	if err != nil {
		apiError(w, http.StatusInternalServerError, "internal_error", "Could not load findings")
		return
	}
	items, err := s.st.ListFindings(r.Context(), f)
	if err != nil {
		apiError(w, http.StatusInternalServerError, "internal_error", "Could not load findings")
		return
	}
	if items == nil {
		items = []domain.Finding{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "total": total, "limit": limit, "offset": offset})
}

func (s *Server) handleFindingSubroute(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/api/v1/findings/")
	if rest == "" || strings.Contains(rest, "/") {
		apiError(w, http.StatusNotFound, "not_found", "Finding not found")
		return
	}
	switch r.Method {
	case http.MethodGet:
		f, err := s.st.GetFinding(r.Context(), rest)
		if errors.Is(err, store.ErrNotFound) {
			apiError(w, http.StatusNotFound, "not_found", "Finding not found")
			return
		}
		if err != nil {
			apiError(w, http.StatusInternalServerError, "internal_error", "Could not load finding")
			return
		}
		writeJSON(w, http.StatusOK, f)
	case http.MethodPatch:
		body, ok := readBody(w, r, 64<<10)
		if !ok {
			return
		}
		var req struct {
			Status string `json:"status"`
		}
		if err := json.Unmarshal(body, &req); err != nil {
			apiError(w, http.StatusBadRequest, "invalid_request", "Request body must be valid JSON")
			return
		}
		status := strings.ToLower(strings.TrimSpace(req.Status))
		if !domain.ValidFindingStatus(status) {
			apiError(w, http.StatusBadRequest, "invalid_request", "status must be open, triaged, accepted_risk, false_positive, or resolved")
			return
		}
		updated, err := s.st.UpdateFindingStatus(r.Context(), rest, status)
		if errors.Is(err, store.ErrNotFound) {
			apiError(w, http.StatusNotFound, "not_found", "Finding not found")
			return
		}
		if err != nil {
			apiError(w, http.StatusInternalServerError, "internal_error", "Could not update finding")
			return
		}
		s.hub.Publish("finding.updated", updated)
		writeJSON(w, http.StatusOK, updated)
	default:
		w.Header().Set("Allow", "GET, PATCH")
		apiError(w, http.StatusMethodNotAllowed, "method_not_allowed", "Method not allowed")
	}
}

func (s *Server) collectFindings(ctx context.Context, f domain.FindingFilter, limit int) ([]domain.Finding, error) {
	out := []domain.Finding{}
	offset := 0
	for len(out) < limit {
		batch := 1000
		if remain := limit - len(out); remain < batch {
			batch = remain
		}
		f.Limit = batch
		f.Offset = offset
		items, err := s.st.ListFindings(ctx, f)
		if err != nil {
			return nil, err
		}
		out = append(out, items...)
		if len(items) < batch {
			break
		}
		offset += len(items)
	}
	return out, nil
}

type countKV struct {
	Key   string
	Count int
}

var findingsHTMLTemplate = template.Must(template.New("findings").Parse(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>AgentScope Findings Report</title>
<style>
body{font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;margin:2rem auto;max-width:1000px;padding:0 1rem;color:#111827;background:#f9fafb;line-height:1.5}
h1{font-size:1.5rem;margin:0 0 .25rem}h2{font-size:1.1rem;margin:1.5rem 0 .5rem}
.muted{color:#6b7280;font-size:.9rem}
.counts{display:flex;flex-wrap:wrap;gap:.5rem;margin:1rem 0}
.pill{border:1px solid #d1d5db;border-radius:999px;padding:.15rem .6rem;background:#fff;font-size:.85rem}
.finding{background:#fff;border:1px solid #e5e7eb;border-radius:.5rem;padding:1rem;margin:.75rem 0}
.finding h3{margin:0 0 .5rem;font-size:1.05rem}
table{border-collapse:collapse;width:100%;margin-top:.5rem;font-size:.9rem}
th,td{text-align:left;vertical-align:top;padding:.35rem .5rem;border-top:1px solid #f3f4f6}
th{width:12rem;color:#374151;font-weight:600}
pre{white-space:pre-wrap;word-break:break-word;background:#f3f4f6;padding:.5rem;border-radius:.35rem;margin:0;font-size:.85rem}
.sev-critical{display:inline-block;background:#7f1d1d;color:#fff;border-radius:.25rem;padding:.05rem .4rem;font-size:.8rem}
.sev-high{display:inline-block;background:#dc2626;color:#fff;border-radius:.25rem;padding:.05rem .4rem;font-size:.8rem}
.sev-medium{display:inline-block;background:#d97706;color:#fff;border-radius:.25rem;padding:.05rem .4rem;font-size:.8rem}
.sev-low{display:inline-block;background:#2563eb;color:#fff;border-radius:.25rem;padding:.05rem .4rem;font-size:.8rem}
</style>
</head>
<body>
<h1>AgentScope Findings Report</h1>
<p class="muted">Generated at {{.GeneratedAt}} UTC &middot; {{.Total}} finding(s)</p>
<h2>Counts</h2>
<div class="counts">
{{range .SeverityCounts}}<span class="pill">severity {{.Key}}: {{.Count}}</span>{{end}}
{{range .StatusCounts}}<span class="pill">status {{.Key}}: {{.Count}}</span>{{end}}
</div>
<h2>Findings</h2>
{{if not .Findings}}<p class="muted">No findings match the selected filters.</p>{{end}}
{{range .Findings}}
<article class="finding">
<h3>{{.Title}} <span class="sev-{{.Severity}}">{{.Severity}}</span></h3>
<table>
<tr><th>ID</th><td>{{.ID}}</td></tr>
<tr><th>Fingerprint</th><td>{{.Fingerprint}}</td></tr>
<tr><th>Category</th><td>{{.Category}}</td></tr>
<tr><th>Severity</th><td>{{.Severity}}</td></tr>
<tr><th>Confidence</th><td>{{.Confidence}}</td></tr>
<tr><th>Status</th><td>{{.Status}}</td></tr>
<tr><th>Component</th><td>{{.Component}}</td></tr>
<tr><th>Source</th><td>{{.Source}}</td></tr>
<tr><th>First seen</th><td>{{.FirstSeen.Format "2006-01-02T15:04:05Z07:00"}}</td></tr>
<tr><th>Last seen</th><td>{{.LastSeen.Format "2006-01-02T15:04:05Z07:00"}}</td></tr>
<tr><th>Occurrences</th><td>{{.Occurrences}}</td></tr>
<tr><th>Description</th><td>{{.Description}}</td></tr>
<tr><th>Expected behavior</th><td>{{.ExpectedBehavior}}</td></tr>
<tr><th>Observed behavior</th><td>{{.ObservedBehavior}}</td></tr>
<tr><th>Remediation</th><td>{{.Remediation}}</td></tr>
<tr><th>Evidence</th><td><pre>{{printf "%s" .Evidence}}</pre></td></tr>
</table>
</article>
{{end}}
</body>
</html>
`))

func (s *Server) handleFindingsExport(w http.ResponseWriter, r *http.Request) {
	format := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format")))
	if format == "" {
		format = "json"
	}
	if format != "json" && format != "html" {
		apiError(w, http.StatusBadRequest, "invalid_request", "format must be json or html")
		return
	}
	f, err := parseFindingFilter(r)
	if err != nil {
		apiError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	items, err := s.collectFindings(r.Context(), f, 5000)
	if err != nil {
		apiError(w, http.StatusInternalServerError, "internal_error", "Could not export findings")
		return
	}
	now := s.now()
	stamp := now.Format("20060102T150405Z")
	if format == "json" {
		filename := "agentscope-findings-" + stamp + ".json"
		w.Header().Set("Content-Disposition", `attachment; filename="`+filename+`"`)
		writeJSON(w, http.StatusOK, map[string]any{
			"exported_at": now, "total": len(items), "filters": findingsFiltersMap(f), "findings": items,
		})
		return
	}
	sevCounts := map[string]int{domain.RiskCritical: 0, domain.RiskHigh: 0, domain.RiskMedium: 0, domain.RiskLow: 0}
	statusCounts := map[string]int{}
	for _, it := range items {
		sevCounts[it.Severity]++
		statusCounts[it.Status]++
	}
	sevOrder := []string{domain.RiskCritical, domain.RiskHigh, domain.RiskMedium, domain.RiskLow}
	statusOrder := []string{domain.FindingOpen, domain.FindingTriaged, domain.FindingAcceptedRisk, domain.FindingFalsePos, domain.FindingResolved}
	data := struct {
		GeneratedAt    string
		Total          int
		SeverityCounts []countKV
		StatusCounts   []countKV
		Findings       []domain.Finding
	}{GeneratedAt: now.Format("2006-01-02 15:04:05"), Total: len(items), Findings: items}
	for _, k := range sevOrder {
		data.SeverityCounts = append(data.SeverityCounts, countKV{Key: k, Count: sevCounts[k]})
	}
	for _, k := range statusOrder {
		data.StatusCounts = append(data.StatusCounts, countKV{Key: k, Count: statusCounts[k]})
	}
	var buf bytes.Buffer
	if err := findingsHTMLTemplate.Execute(&buf, data); err != nil {
		apiError(w, http.StatusInternalServerError, "internal_error", "Could not build HTML report")
		return
	}
	filename := "agentscope-findings-" + stamp + ".html"
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="`+filename+`"`)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(buf.Bytes())
}

// ---------- lab ----------

func (s *Server) handleLabGet(w http.ResponseWriter, r *http.Request) {
	catalog := s.lab.Catalog()
	if catalog == nil {
		catalog = []domain.LabCatalogEntry{}
	}
	latest, results, err := s.st.LatestLabRun(r.Context())
	if err != nil {
		apiError(w, http.StatusInternalServerError, "internal_error", "Could not load lab results")
		return
	}
	if results == nil {
		results = []domain.LabResult{}
	}
	writeJSON(w, http.StatusOK, domain.LabResponse{Catalog: catalog, LatestRun: latest, Results: results})
}

func (s *Server) handleLabRun(w http.ResponseWriter, r *http.Request) {
	body, ok := readBody(w, r, 64<<10)
	if !ok {
		return
	}
	triggeredBy := "operator"
	if len(bytes.TrimSpace(body)) > 0 {
		var req struct {
			TriggeredBy string `json:"triggered_by"`
		}
		if err := json.Unmarshal(body, &req); err != nil {
			apiError(w, http.StatusBadRequest, "invalid_request", "Request body must be valid JSON")
			return
		}
		if strings.TrimSpace(req.TriggeredBy) != "" {
			triggeredBy = strings.TrimSpace(req.TriggeredBy)
		}
	}
	ctx, cancel := context.WithTimeout(r.Context(), 90*time.Second)
	defer cancel()
	run, results, created, updated, err := s.lab.Run(ctx, triggeredBy)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
			apiError(w, http.StatusInternalServerError, "lab_timeout", "The lab run exceeded its 90 second limit")
			return
		}
		s.log.Error("lab run failed", "error_class", fmt.Sprintf("%T", err))
		apiError(w, http.StatusInternalServerError, "internal_error", "The lab run failed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"run": run, "results": results, "findings_created": created, "findings_updated": updated,
	})
}

// ---------- websocket ----------

func (s *Server) handleWS(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		apiError(w, http.StatusMethodNotAllowed, "method_not_allowed", "Method not allowed")
		return
	}
	if !proxy.OriginAllowed(r, s.cfg) {
		apiError(w, http.StatusForbidden, "forbidden_origin", "Origin is not allowed")
		return
	}
	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
	if err != nil {
		return
	}
	defer conn.CloseNow()
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()

	ch, unsub := s.hub.Subscribe(128)
	defer unsub()
	hello := events.Message{Type: "hello", TS: s.now(), Data: map[string]any{"version": domain.Version}}
	helloBytes, _ := json.Marshal(hello)
	wctx, wcancel := context.WithTimeout(ctx, 10*time.Second)
	err = conn.Write(wctx, websocket.MessageText, helloBytes)
	wcancel()
	if err != nil {
		return
	}

	// Inbound messages are ignored; reading lets us detect disconnects and pongs.
	go func() {
		defer cancel()
		for {
			conn.SetReadLimit(64 << 10)
			if _, _, rerr := conn.Read(ctx); rerr != nil {
				return
			}
		}
	}()

	ping := time.NewTicker(30 * time.Second)
	defer ping.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case msg, ok := <-ch:
			if !ok {
				// The hub closes slow subscribers; close this socket.
				_ = conn.Close(websocket.StatusPolicyViolation, "slow client")
				return
			}
			b, merr := json.Marshal(msg)
			if merr != nil {
				continue
			}
			wctx, wcancel := context.WithTimeout(ctx, 10*time.Second)
			werr := conn.Write(wctx, websocket.MessageText, b)
			wcancel()
			if werr != nil {
				return
			}
		case <-ping.C:
			pctx, pcancel := context.WithTimeout(ctx, 10*time.Second)
			perr := conn.Ping(pctx)
			pcancel()
			if perr != nil {
				return
			}
		}
	}
}
