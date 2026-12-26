// Package store defines the persistence contract and its SQLite implementation.
package store

import (
	"context"
	"errors"
	"time"

	"github.com/TheEnf0rcer/agentscope/internal/domain"
)

// Sentinel errors.
var (
	ErrNotFound = errors.New("not found")
	ErrConflict = errors.New("conflict")
)

// Store is the repository abstraction. SQLite implements it with portable SQL;
// see docs/DATABASE.md for the PostgreSQL extension steps.
type Store interface {
	Close() error
	Ping(context.Context) error

	UpsertAgent(context.Context, domain.Agent) error
	UpsertSession(context.Context, domain.Session) error
	ListAgents(context.Context, time.Time) ([]domain.AgentSummary, error)

	// Agent registry and agent credential metadata
	CreateRegisteredAgent(context.Context, *domain.RegisteredAgent) error
	UpdateRegisteredAgent(context.Context, *domain.RegisteredAgent) error
	GetRegisteredAgent(context.Context, string) (*domain.RegisteredAgent, error)
	GetAgentRecord(context.Context, string) (*domain.RegisteredAgent, error)
	GetAgentByCredentialHash(context.Context, string) (*domain.RegisteredAgent, error)
	ListRegisteredAgents(context.Context) ([]domain.RegisteredAgent, error)
	ListAllAgents(context.Context) ([]domain.RegisteredAgent, error)
	SetAgentCredential(context.Context, string, string, string, time.Time) error
	RevokeAgentCredential(context.Context, string, time.Time) error
	TouchAgentCredential(context.Context, string, time.Time) error
	TouchAgentSeen(context.Context, string, time.Time) error
	CountAgentRequestsSince(context.Context, string, time.Time) (int, error)
	CountAgentSessionToolCalls(context.Context, string, string) (int, error)
	AgentStats(context.Context, string) (domain.AgentStats, error)

	CreateTraffic(context.Context, *domain.Traffic) error
	UpdateTraffic(context.Context, *domain.Traffic) error
	GetTraffic(context.Context, string) (*domain.Traffic, error)
	ListTraffic(context.Context, domain.TrafficFilter) ([]domain.Traffic, int, error)
	ExportTraffic(context.Context, domain.TrafficFilter) ([]domain.Traffic, error)
	CreateDecision(context.Context, *domain.Decision) error
	UpdateDecision(context.Context, *domain.Decision) error
	ListDecisions(context.Context, domain.DecisionFilter) ([]domain.Decision, error)
	CountDecisions(context.Context, domain.DecisionFilter) (int, error)
	ListDecisionsByTraffic(context.Context, string) ([]domain.Decision, error)
	EvalCounts(context.Context, domain.EvalCountQuery) (domain.EvalCounts, error)

	CreateApproval(context.Context, *domain.Approval) error
	GetApproval(context.Context, string) (*domain.Approval, error)
	UpdateApproval(context.Context, *domain.Approval) error
	ListApprovals(context.Context, domain.ApprovalFilter) ([]domain.Approval, error)
	CountApprovals(context.Context, domain.ApprovalFilter) (int, error)
	ExpireApprovals(context.Context, time.Time) error

	UpsertTool(context.Context, *domain.Tool) error
	GetTool(context.Context, string, string) (*domain.Tool, error)
	ListTools(context.Context) ([]domain.Tool, error)
	RecordToolObservation(context.Context, string, string, time.Time, bool) error
	UpsertResource(context.Context, *domain.Resource) error
	ListResources(context.Context) ([]domain.Resource, error)
	RecordResourceRead(context.Context, string, string, string, time.Time) error
	UpsertPrompt(context.Context, *domain.Prompt) error
	ListPrompts(context.Context) ([]domain.Prompt, error)
	RecordPromptGet(context.Context, string, string, string, time.Time) error

	CreateEvent(context.Context, *domain.Event) error
	CreateEvents(context.Context, []*domain.Event) error
	UpdateEvent(context.Context, *domain.Event) error
	ListTraceEvents(context.Context, string) ([]domain.Event, error)
	ListTraceSummaries(context.Context, int) ([]domain.TraceSummary, error)
	GetTraceSummary(context.Context, string) (*domain.TraceSummary, error)
	ListEventsByTraffic(context.Context, string) ([]domain.Event, error)
	ListDecisionsForTrace(context.Context, string) ([]domain.Decision, error)
	ListTrafficForTrace(context.Context, string) ([]domain.Traffic, error)

	UpsertFinding(context.Context, *domain.Finding) (*domain.Finding, bool, error)
	GetFinding(context.Context, string) (*domain.Finding, error)
	UpdateFindingStatus(context.Context, string, string) (*domain.Finding, error)
	ListFindings(context.Context, domain.FindingFilter) ([]domain.Finding, error)
	CountFindings(context.Context, domain.FindingFilter) (int, error)

	CreateLabRun(context.Context, *domain.LabRun, []domain.LabResult) error
	LatestLabRun(context.Context) (*domain.LabRun, []domain.LabResult, error)
	ListLabRuns(context.Context, int) ([]domain.LabRun, error)

	CreateAuditEntry(context.Context, *domain.AuditEntry) error
	ListAuditEntries(context.Context, domain.AuditFilter) ([]domain.AuditEntry, error)
	CountAuditEntries(context.Context, domain.AuditFilter) (int, error)

	// Data flow provenance, classification records, and analysis results
	ReplaceTraceProvenance(context.Context, string, []domain.ProvenanceNode, []domain.ProvenanceRelationship, []domain.ClassificationRecord, []domain.ProvenanceEvidence, *domain.ProvenanceAnalysis) error
	GetProvenanceAnalysis(context.Context, string) (*domain.ProvenanceAnalysis, error)
	ListAnalysesForTraces(context.Context, []string) ([]domain.ProvenanceAnalysis, error)
	QueryProvenanceNodes(context.Context, domain.ProvenanceFilter) ([]domain.ProvenanceNode, int, error)
	ListRelationshipsForNodes(context.Context, []string) ([]domain.ProvenanceRelationship, error)
	ListProvenanceNodesByIDs(context.Context, []string) ([]domain.ProvenanceNode, error)
	ListRelationshipsForTrace(context.Context, string) ([]domain.ProvenanceRelationship, error)
	ListProvenanceNodesByTrace(context.Context, string) ([]domain.ProvenanceNode, error)
	GetProvenanceNode(context.Context, string) (*domain.ProvenanceNode, error)
	ListClassificationRecordsForNode(context.Context, string) ([]domain.ClassificationRecord, error)
	ListEvidenceForTrace(context.Context, string) ([]domain.ProvenanceEvidence, error)
	ListTraceIDsWithoutAnalysis(context.Context, int) ([]string, error)
	ListIncompleteTraceIDs(context.Context, time.Time, int) ([]string, error)
	PruneProvenance(context.Context, time.Time) (int64, error)
	ProvenanceMetrics(context.Context) (*domain.ProvenanceDashboardMetrics, error)

	// Versioned permission matrix snapshots and drift
	CreatePermissionSnapshot(context.Context, *domain.PermissionSnapshot) error
	LatestPermissionSnapshot(context.Context) (*domain.PermissionSnapshot, error)
	GetPermissionSnapshot(context.Context, string) (*domain.PermissionSnapshot, error)
	ListPermissionSnapshots(context.Context, int) ([]domain.PermissionSnapshot, error)

	DashboardCounts(context.Context, time.Time) (domain.DashboardCounts, error)
	TrafficSince(context.Context, time.Time) ([]domain.Traffic, error)
	DecisionsSince(context.Context, time.Time) ([]domain.Decision, error)
	PruneTraffic(context.Context, time.Time, int) (int64, error)
	HasSeedData(context.Context) (bool, error)
}

// Dialect isolates the driver-specific parts of the repository layer.
type Dialect struct {
	Name   string
	DSN    string
	Pragma string
	// RebindFn converts '?' placeholders to the driver's format.
	RebindFn func(query string) string
}

// SQLiteDialect is the shipped dialect.
var SQLiteDialect = Dialect{
	Name:   "sqlite",
	Pragma: "PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON; PRAGMA busy_timeout=5000; PRAGMA synchronous=NORMAL;",
}

// Rebind keeps '?' placeholders (SQLite). A PostgreSQL dialect can replace each
// '?' with $1, $2, ... in order.
func (d Dialect) Rebind(query string) string {
	if d.RebindFn != nil {
		return d.RebindFn(query)
	}
	return query
}

// SummarizeTrace builds a trace summary from timestamp-ordered events.
func SummarizeTrace(events []domain.Event) domain.TraceSummary {
	s := domain.TraceSummary{MaxRisk: "", Status: "ok", Sessions: []string{}}
	if len(events) == 0 {
		return s
	}
	s.TraceID = events[0].TraceID
	s.StartedAt = events[0].Timestamp
	s.EndedAt = events[0].Timestamp
	seenSessions := map[string]bool{}
	hasBlocked, hasError, hasPending, hasOK := false, false, false, false
	titleSet := false
	for _, ev := range events {
		end := ev.Timestamp.Add(time.Duration(ev.DurationMS) * time.Millisecond)
		if ev.Timestamp.Before(s.StartedAt) {
			s.StartedAt = ev.Timestamp
		}
		if end.After(s.EndedAt) {
			s.EndedAt = end
		}
		s.EventCount++
		if ev.Type == domain.EventToolRequest {
			s.ToolCalls++
		}
		if ev.Type == domain.EventToolResponse && ev.Status == "blocked" {
			s.BlockedCalls++
		}
		s.MaxRisk = domain.MaxRisk(s.MaxRisk, ev.Risk)
		if ev.AgentID != "" && s.AgentID == "" {
			s.AgentID = ev.AgentID
		}
		if ev.SessionID != "" && s.SessionID == "" {
			s.SessionID = ev.SessionID
		}
		if ev.SessionID != "" && !seenSessions[ev.SessionID] {
			seenSessions[ev.SessionID] = true
			s.Sessions = append(s.Sessions, ev.SessionID)
		}
		if ev.Type == domain.EventUserRequest && !titleSet && ev.Title != "" {
			s.Title = ev.Title
			titleSet = true
		}
		if s.Title == "" && ev.Title != "" {
			s.Title = ev.Title
		}
		if ev.Type == domain.EventUserRequest && ev.AgentID != "" {
			s.AgentID = ev.AgentID
		}
		if ev.Type == domain.EventUserRequest && ev.SessionID != "" {
			s.SessionID = ev.SessionID
		}
		switch ev.Status {
		case "blocked":
			hasBlocked = true
		case "error":
			hasError = true
		case "pending":
			hasPending = true
		case "ok":
			hasOK = true
		}
	}
	s.DurationMS = s.EndedAt.Sub(s.StartedAt).Milliseconds()
	switch {
	case hasBlocked:
		s.Status = "blocked"
	case hasError:
		s.Status = "error"
	case hasPending:
		s.Status = "pending"
	case hasOK || len(events) > 0:
		s.Status = "ok"
	}
	if s.Title == "" {
		s.Title = "Trace " + s.TraceID
	}
	return s
}
