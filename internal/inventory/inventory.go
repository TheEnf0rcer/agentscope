// Package inventory builds the inventory view from configuration, observed traffic,
// and owner annotations. Authorization is always derived from the active policy.
package inventory

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/TheEnf0rcer/agentscope/internal/config"
	"github.com/TheEnf0rcer/agentscope/internal/domain"
	"github.com/TheEnf0rcer/agentscope/internal/policy"
	"github.com/TheEnf0rcer/agentscope/internal/store"
)

// HealthFunc returns the live health of one configured MCP server.
type HealthFunc func(serverID string) domain.Health

// Service assembles inventory views and applies observed capability updates.
type Service struct {
	st            store.Store
	pol           *policy.Engine
	cfg           *config.Config
	labURL        string
	health        HealthFunc
	nowFunc       func() time.Time
	onToolsChange func(ctx context.Context)
}

// New creates an inventory service.
func New(st store.Store, pol *policy.Engine, cfg *config.Config, labURL string, health HealthFunc) *Service {
	return &Service{st: st, pol: pol, cfg: cfg, labURL: labURL, health: health, nowFunc: func() time.Time { return time.Now().UTC() }}
}

// SetOnToolsChange registers a callback that runs after a tool is added or its
// classification-relevant metadata changes. Permission snapshots use it.
func (s *Service) SetOnToolsChange(fn func(ctx context.Context)) { s.onToolsChange = fn }

func (s *Service) notifyToolsChanged(ctx context.Context) {
	if s.onToolsChange != nil {
		s.onToolsChange(ctx)
	}
}

func toolMetadataChanged(prev *domain.Tool, next *domain.Tool) bool {
	if prev == nil {
		return true
	}
	if prev.Description != next.Description || prev.OwnerRisk != next.OwnerRisk || prev.ReadOnly != next.ReadOnly ||
		prev.Destination != next.Destination || prev.MemoryIntegration != next.MemoryIntegration {
		return true
	}
	if strings.Join(prev.DeclaredPermissions, "\x00") != strings.Join(next.DeclaredPermissions, "\x00") {
		return true
	}
	if !jsonEqual(prev.InputSchema, next.InputSchema) || !jsonEqual(prev.OutputSchema, next.OutputSchema) {
		return true
	}
	return false
}

func jsonEqual(a, b json.RawMessage) bool {
	ta, tb := strings.TrimSpace(string(a)), strings.TrimSpace(string(b))
	if ta == tb {
		return true
	}
	if ta == "" || ta == "null" {
		ta = "{}"
	}
	if tb == "" || tb == "null" {
		tb = "{}"
	}
	return ta == tb
}

// EnsureHTTPTools writes configured HTTP tools into the inventory. It is idempotent and
// keeps observed counters because the store upsert does not overwrite them.
func (s *Service) EnsureHTTPTools(ctx context.Context) error {
	now := s.nowFunc()
	changed := false
	for _, t := range s.cfg.HTTPTools {
		schema, err := json.Marshal(t.InputSchema)
		if err != nil {
			return err
		}
		risk := domain.NormalizeRisk(t.OwnerRisk, domain.RiskMedium)
		perms := append([]string{}, t.DeclaredPermissions...)
		tool := &domain.Tool{
			ServerID: "http-api", Name: t.Name, Description: t.Description, InputSchema: schema,
			Source: "http_tool", Advertised: true, AdvertisedAt: &now, DeclaredPermissions: perms,
			ReadOnly: t.ReadOnly, Destination: t.Destination, OwnerRisk: risk, MemoryIntegration: t.MemoryIntegration,
			CreatedAt: now, UpdatedAt: now,
		}
		prev, gerr := s.st.GetTool(ctx, "http-api", t.Name)
		if gerr != nil && !errors.Is(gerr, store.ErrNotFound) {
			return gerr
		}
		if gerr != nil {
			prev = nil
		}
		if toolMetadataChanged(prev, tool) {
			changed = true
		}
		if err := s.st.UpsertTool(ctx, tool); err != nil {
			return err
		}
	}
	if changed {
		s.notifyToolsChanged(ctx)
	}
	return nil
}

// Inventory returns the complete inventory view.
func (s *Service) Inventory(ctx context.Context) (domain.Inventory, error) {
	tools, err := s.st.ListTools(ctx)
	if err != nil {
		return domain.Inventory{}, err
	}
	resources, err := s.st.ListResources(ctx)
	if err != nil {
		return domain.Inventory{}, err
	}
	prompts, err := s.st.ListPrompts(ctx)
	if err != nil {
		return domain.Inventory{}, err
	}
	now := s.nowFunc()
	inv := domain.Inventory{
		Servers: []domain.ServerHealth{}, Tools: make([]domain.Tool, 0, len(tools)),
		Resources: make([]domain.Resource, 0, len(resources)), Prompts: make([]domain.Prompt, 0, len(prompts)),
		MemoryIntegrations: []domain.MemoryIntegration{}, GeneratedAt: now,
	}
	toolCounts := map[string]int{}
	resourceCounts := map[string]int{}
	promptCounts := map[string]int{}
	for _, t := range tools {
		t.ServerName = s.cfg.ServerName(t.ServerID)
		t.Transport = s.transportFor(t.ServerID)
		t.AdvertisedSource = advertisedSource(t)
		toolCounts[t.ServerID]++
		auth := s.pol.DescribeAuthorization(t.Name)
		t.Authorization = &auth
		if t.InputSchema == nil {
			t.InputSchema = json.RawMessage("{}")
		}
		inv.Tools = append(inv.Tools, t)
	}
	for i := range resources {
		resources[i].ServerName = s.cfg.ServerName(resources[i].ServerID)
		resourceCounts[resources[i].ServerID]++
		inv.Resources = append(inv.Resources, resources[i])
	}
	for i := range prompts {
		prompts[i].ServerName = s.cfg.ServerName(prompts[i].ServerID)
		promptCounts[prompts[i].ServerID]++
		inv.Prompts = append(inv.Prompts, prompts[i])
	}
	for _, srv := range s.cfg.Servers {
		h := domain.Health{Status: "down", LastCheckAt: now, LastError: "health monitor is not running"}
		if s.health != nil {
			h = s.health(srv.ID)
		}
		inv.Servers = append(inv.Servers, domain.ServerHealth{
			ID: srv.ID, Name: srv.Name, Description: srv.Description, Transport: srv.Transport,
			URL: config.Expand(srv.URL, s.labURL), Health: h,
			MemoryIntegrations: nonNilStrings(srv.MemoryIntegrations),
			ToolCount:          toolCounts[srv.ID], ResourceCount: resourceCounts[srv.ID], PromptCount: promptCounts[srv.ID],
		})
		for _, m := range srv.MemoryIntegrations {
			if strings.TrimSpace(m) == "" {
				continue
			}
			inv.MemoryIntegrations = append(inv.MemoryIntegrations, domain.MemoryIntegration{ServerID: srv.ID, ServerName: srv.Name, Name: m})
		}
	}
	return inv, nil
}

func nonNilStrings(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func (s *Service) transportFor(serverID string) string {
	if serverID == "http-api" {
		return "http_api"
	}
	if srv, ok := s.cfg.ServerByID(serverID); ok {
		return srv.Transport
	}
	return "unknown"
}

func advertisedSource(t domain.Tool) string {
	switch {
	case t.Source == "http_tool":
		return "configured"
	case t.Advertised:
		return "tools_list"
	case t.Source == "observed":
		return "observed"
	default:
		return "configured"
	}
}

// ObserveResult extracts advertised tools/resources/prompts from a successful MCP list result.
func (s *Service) ObserveResult(ctx context.Context, serverID, method string, result json.RawMessage, at time.Time) error {
	if at.IsZero() {
		at = s.nowFunc()
	}
	at = at.UTC()
	toolsChanged := false
	var envelope map[string]json.RawMessage
	if err := json.Unmarshal(result, &envelope); err != nil || envelope == nil {
		return errors.New("list result is not a JSON object")
	}
	switch method {
	case "tools/list":
		var payload struct {
			Tools []struct {
				Name         string          `json:"name"`
				Description  string          `json:"description"`
				InputSchema  json.RawMessage `json:"inputSchema"`
				OutputSchema json.RawMessage `json:"outputSchema"`
			} `json:"tools"`
		}
		if raw, ok := envelope["tools"]; ok {
			if err := json.Unmarshal(raw, &payload.Tools); err != nil {
				return errors.New("tools/list payload is malformed")
			}
		}
		for _, adv := range payload.Tools {
			if strings.TrimSpace(adv.Name) == "" || len(adv.Name) > 200 {
				continue
			}
			t, err := s.st.GetTool(ctx, serverID, adv.Name)
			var prev *domain.Tool
			if errors.Is(err, store.ErrNotFound) {
				t = &domain.Tool{ServerID: serverID, Name: adv.Name, OwnerRisk: domain.RiskMedium, DeclaredPermissions: []string{}, CreatedAt: at}
			} else if err != nil {
				return err
			}
			if t != nil {
				cp := *t
				cp.InputSchema = append(json.RawMessage(nil), t.InputSchema...)
				cp.OutputSchema = append(json.RawMessage(nil), t.OutputSchema...)
				cp.DeclaredPermissions = append([]string(nil), t.DeclaredPermissions...)
				prev = &cp
			}
			t.Description = truncate(adv.Description, 2000)
			if len(adv.InputSchema) > 0 && string(adv.InputSchema) != "null" {
				t.InputSchema = adv.InputSchema
			} else if len(t.InputSchema) == 0 {
				t.InputSchema = json.RawMessage("{}")
			}
			if len(adv.OutputSchema) > 0 && string(adv.OutputSchema) != "null" {
				t.OutputSchema = adv.OutputSchema
			}
			t.Advertised = true
			t.AdvertisedAt = &at
			t.Source = "tools_list"
			t.UpdatedAt = at
			if ann, ok := s.cfg.ToolAnnotations[adv.Name]; ok {
				applyAnnotation(t, ann)
			}
			if toolMetadataChanged(prev, t) {
				toolsChanged = true
			}
			if err := s.st.UpsertTool(ctx, t); err != nil {
				return err
			}
		}
	case "resources/list":
		var items []struct {
			URI         string `json:"uri"`
			Name        string `json:"name"`
			Description string `json:"description"`
			MIMEType    string `json:"mimeType"`
		}
		if raw, ok := envelope["resources"]; ok {
			if err := json.Unmarshal(raw, &items); err != nil {
				return errors.New("resources/list payload is malformed")
			}
		}
		for _, it := range items {
			if strings.TrimSpace(it.URI) == "" {
				continue
			}
			_ = s.st.UpsertResource(ctx, &domain.Resource{
				ServerID: serverID, URI: it.URI, Name: truncate(it.Name, 300), Description: truncate(it.Description, 2000),
				MIMEType: truncate(it.MIMEType, 200), Advertised: true, AdvertisedAt: &at, UpdatedAt: at,
			})
		}
	case "prompts/list":
		var items []struct {
			Name        string          `json:"name"`
			Description string          `json:"description"`
			Arguments   json.RawMessage `json:"arguments"`
		}
		if raw, ok := envelope["prompts"]; ok {
			if err := json.Unmarshal(raw, &items); err != nil {
				return errors.New("prompts/list payload is malformed")
			}
		}
		for _, it := range items {
			if strings.TrimSpace(it.Name) == "" {
				continue
			}
			args := it.Arguments
			if len(args) == 0 || string(args) == "null" {
				args = json.RawMessage("[]")
			}
			_ = s.st.UpsertPrompt(ctx, &domain.Prompt{
				ServerID: serverID, Name: it.Name, Description: truncate(it.Description, 2000),
				Arguments: args, Advertised: true, AdvertisedAt: &at, UpdatedAt: at,
			})
		}
	}
	if toolsChanged {
		s.notifyToolsChanged(ctx)
	}
	return nil
}

func applyAnnotation(t *domain.Tool, ann config.ToolAnnotation) {
	if strings.TrimSpace(ann.Description) != "" {
		t.Description = ann.Description
	}
	if domain.ValidRisk(ann.OwnerRisk) {
		t.OwnerRisk = ann.OwnerRisk
	}
	if ann.ReadOnly != nil {
		t.ReadOnly = *ann.ReadOnly
	}
	if strings.TrimSpace(ann.Destination) != "" {
		t.Destination = ann.Destination
	}
	if ann.DeclaredPermissions != nil {
		t.DeclaredPermissions = append([]string{}, ann.DeclaredPermissions...)
	}
	if strings.TrimSpace(ann.MemoryIntegration) != "" {
		t.MemoryIntegration = ann.MemoryIntegration
	}
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

// ToolMetadataSnapshot returns the safe snapshot stored with traffic.
func ToolMetadataSnapshot(t *domain.Tool) map[string]any {
	if t == nil {
		return map[string]any{}
	}
	perms := t.DeclaredPermissions
	if perms == nil {
		perms = []string{}
	}
	return map[string]any{
		"description": t.Description, "read_only": t.ReadOnly, "owner_risk": t.OwnerRisk,
		"destination": t.Destination, "declared_permissions": perms, "memory_integration": t.MemoryIntegration,
	}
}
