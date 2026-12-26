package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/TheEnf0rcer/agentscope/internal/domain"
)

const toolCols = `server_id, name, description, input_schema, output_schema, source, advertised, advertised_at,
 declared_permissions, read_only, destination, owner_risk, memory_integration, observed_calls, observed_denied_calls,
 last_invoked_at, created_at, updated_at`

func scanTool(sc rowScanner) (*domain.Tool, error) {
	var t domain.Tool
	var inputSchema, outputSchema, perms, advertisedAt, lastInvoked, createdAt, updatedAt string
	var advertised, readOnly int
	if err := sc.Scan(&t.ServerID, &t.Name, &t.Description, &inputSchema, &outputSchema, &t.Source, &advertised, &advertisedAt,
		&perms, &readOnly, &t.Destination, &t.OwnerRisk, &t.MemoryIntegration, &t.ObservedCalls, &t.ObservedDeniedCalls,
		&lastInvoked, &createdAt, &updatedAt); err != nil {
		return nil, err
	}
	if strings.TrimSpace(inputSchema) == "" {
		inputSchema = "{}"
	}
	t.InputSchema = json.RawMessage(inputSchema)
	if strings.TrimSpace(outputSchema) != "" {
		t.OutputSchema = json.RawMessage(outputSchema)
	}
	t.DeclaredPermissions = []string{}
	if strings.TrimSpace(perms) != "" {
		_ = json.Unmarshal([]byte(perms), &t.DeclaredPermissions)
		if t.DeclaredPermissions == nil {
			t.DeclaredPermissions = []string{}
		}
	}
	t.Advertised = advertised == 1
	t.ReadOnly = readOnly == 1
	if t.OwnerRisk == "" {
		t.OwnerRisk = domain.RiskMedium
	}
	if advertisedAt != "" {
		v := domain.ParseTime(advertisedAt)
		t.AdvertisedAt = &v
	}
	if lastInvoked != "" {
		v := domain.ParseTime(lastInvoked)
		t.LastInvokedAt = &v
	}
	t.CreatedAt = domain.ParseTime(createdAt)
	t.UpdatedAt = domain.ParseTime(updatedAt)
	return &t, nil
}

func (s *SQLite) UpsertTool(ctx context.Context, t *domain.Tool) error {
	if t.ServerID == "" || t.Name == "" {
		return errors.New("tool server_id and name are required")
	}
	now := time.Now().UTC()
	if t.CreatedAt.IsZero() {
		t.CreatedAt = now
	}
	if t.UpdatedAt.IsZero() {
		t.UpdatedAt = now
	}
	if t.Source == "" {
		t.Source = "configured"
	}
	if t.OwnerRisk == "" {
		t.OwnerRisk = domain.RiskMedium
	}
	advAt := ""
	if t.AdvertisedAt != nil {
		advAt = domain.FormatTime(*t.AdvertisedAt)
	}
	lastInv := ""
	if t.LastInvokedAt != nil {
		lastInv = domain.FormatTime(*t.LastInvokedAt)
	}
	if t.DeclaredPermissions == nil {
		t.DeclaredPermissions = []string{}
	}
	perms, _ := json.Marshal(t.DeclaredPermissions)
	_, err := s.db.ExecContext(ctx, `INSERT INTO tools (`+toolCols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(server_id, name) DO UPDATE SET
		  description=excluded.description,
		  input_schema=excluded.input_schema,
		  output_schema=CASE WHEN excluded.output_schema <> '' THEN excluded.output_schema ELSE tools.output_schema END,
		  source=excluded.source,
		  advertised=CASE WHEN excluded.advertised = 1 THEN 1 ELSE tools.advertised END,
		  advertised_at=CASE WHEN excluded.advertised_at <> '' THEN excluded.advertised_at ELSE tools.advertised_at END,
		  declared_permissions=excluded.declared_permissions,
		  read_only=excluded.read_only,
		  destination=CASE WHEN excluded.destination <> '' THEN excluded.destination ELSE tools.destination END,
		  owner_risk=CASE WHEN excluded.owner_risk <> '' THEN excluded.owner_risk ELSE tools.owner_risk END,
		  memory_integration=CASE WHEN excluded.memory_integration <> '' THEN excluded.memory_integration ELSE tools.memory_integration END,
		  updated_at=excluded.updated_at`,
		t.ServerID, t.Name, t.Description, ensureJSON(t.InputSchema, "{}"), ensureJSON(t.OutputSchema, ""), t.Source,
		intBool(t.Advertised), advAt, string(perms), intBool(t.ReadOnly), t.Destination, t.OwnerRisk, t.MemoryIntegration,
		t.ObservedCalls, t.ObservedDeniedCalls, lastInv, domain.FormatTime(t.CreatedAt), domain.FormatTime(t.UpdatedAt))
	return err
}

func (s *SQLite) GetTool(ctx context.Context, serverID, name string) (*domain.Tool, error) {
	t, err := scanTool(s.db.QueryRowContext(ctx, `SELECT `+toolCols+` FROM tools WHERE server_id = ? AND name = ?`, serverID, name))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return t, err
}

func (s *SQLite) ListTools(ctx context.Context) ([]domain.Tool, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+toolCols+` FROM tools ORDER BY name ASC, server_id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.Tool{}
	for rows.Next() {
		t, err := scanTool(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *t)
	}
	return out, rows.Err()
}

func (s *SQLite) RecordToolObservation(ctx context.Context, serverID, toolName string, at time.Time, executed bool) error {
	at = nowOr(at)
	ts := domain.FormatTime(at)
	if executed {
		res, err := s.db.ExecContext(ctx, `UPDATE tools SET observed_calls = observed_calls + 1, last_invoked_at = ?, updated_at = ? WHERE server_id = ? AND name = ?`, ts, ts, serverID, toolName)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n > 0 {
			return nil
		}
	} else {
		res, err := s.db.ExecContext(ctx, `UPDATE tools SET observed_denied_calls = observed_denied_calls + 1, updated_at = ? WHERE server_id = ? AND name = ?`, ts, serverID, toolName)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n > 0 {
			return nil
		}
	}
	// Tool was never advertised or configured; record that it was observed so the inventory is honest.
	// Start counters at zero and apply the increment below so the first observation counts once.
	_, err := s.db.ExecContext(ctx, `INSERT INTO tools (server_id, name, input_schema, source, advertised, owner_risk, observed_calls, observed_denied_calls, created_at, updated_at)
		VALUES (?, ?, '{}', 'observed', 0, 'medium', 0, 0, ?, ?)
		ON CONFLICT(server_id, name) DO NOTHING`,
		serverID, toolName, ts, ts)
	if err != nil {
		return err
	}
	if executed {
		_, err = s.db.ExecContext(ctx, `UPDATE tools SET observed_calls = observed_calls + 1, last_invoked_at = ?, updated_at = ? WHERE server_id = ? AND name = ?`, ts, ts, serverID, toolName)
	} else {
		_, err = s.db.ExecContext(ctx, `UPDATE tools SET observed_denied_calls = observed_denied_calls + 1, updated_at = ? WHERE server_id = ? AND name = ?`, ts, serverID, toolName)
	}
	return err
}

// ---------- resources ----------

const resourceCols = `server_id, uri, name, description, mime_type, advertised, advertised_at, observed_reads, last_read_at, updated_at`

func scanResource(sc rowScanner) (*domain.Resource, error) {
	var r domain.Resource
	var advAt, lastRead, updated string
	var adv int
	if err := sc.Scan(&r.ServerID, &r.URI, &r.Name, &r.Description, &r.MIMEType, &adv, &advAt, &r.ObservedReads, &lastRead, &updated); err != nil {
		return nil, err
	}
	r.Advertised = adv == 1
	if advAt != "" {
		v := domain.ParseTime(advAt)
		r.AdvertisedAt = &v
	}
	if lastRead != "" {
		v := domain.ParseTime(lastRead)
		r.LastReadAt = &v
	}
	r.UpdatedAt = domain.ParseTime(updated)
	return &r, nil
}

func (s *SQLite) UpsertResource(ctx context.Context, r *domain.Resource) error {
	if r.ServerID == "" || r.URI == "" {
		return errors.New("resource server_id and uri are required")
	}
	if r.UpdatedAt.IsZero() {
		r.UpdatedAt = time.Now().UTC()
	}
	advAt := ""
	if r.AdvertisedAt != nil {
		advAt = domain.FormatTime(*r.AdvertisedAt)
	}
	lastRead := ""
	if r.LastReadAt != nil {
		lastRead = domain.FormatTime(*r.LastReadAt)
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO resources (`+resourceCols+`) VALUES (?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(server_id, uri) DO UPDATE SET
		  name = CASE WHEN excluded.name <> '' THEN excluded.name ELSE resources.name END,
		  description = CASE WHEN excluded.description <> '' THEN excluded.description ELSE resources.description END,
		  mime_type = CASE WHEN excluded.mime_type <> '' THEN excluded.mime_type ELSE resources.mime_type END,
		  advertised = CASE WHEN excluded.advertised = 1 THEN 1 ELSE resources.advertised END,
		  advertised_at = CASE WHEN excluded.advertised_at <> '' THEN excluded.advertised_at ELSE resources.advertised_at END,
		  updated_at = excluded.updated_at`,
		r.ServerID, r.URI, r.Name, r.Description, r.MIMEType, intBool(r.Advertised), advAt, r.ObservedReads, lastRead, domain.FormatTime(r.UpdatedAt))
	return err
}

func (s *SQLite) ListResources(ctx context.Context) ([]domain.Resource, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+resourceCols+` FROM resources ORDER BY server_id ASC, uri ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.Resource{}
	for rows.Next() {
		r, err := scanResource(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *r)
	}
	return out, rows.Err()
}

func (s *SQLite) RecordResourceRead(ctx context.Context, serverID, uri, label string, at time.Time) error {
	ts := domain.FormatTime(nowOr(at))
	res, err := s.db.ExecContext(ctx, `UPDATE resources SET observed_reads = observed_reads + 1, last_read_at = ?, updated_at = ? WHERE server_id = ? AND uri = ?`, ts, ts, serverID, uri)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n > 0 {
		return nil
	}
	_, err = s.db.ExecContext(ctx, `INSERT INTO resources (server_id, uri, name, advertised, observed_reads, last_read_at, updated_at) VALUES (?, ?, ?, 0, 1, ?, ?)
		ON CONFLICT(server_id, uri) DO UPDATE SET observed_reads = observed_reads + 1, last_read_at = excluded.last_read_at, updated_at = excluded.updated_at`,
		serverID, uri, label, ts, ts)
	return err
}

// ---------- prompts ----------

const promptCols = `server_id, name, description, arguments, advertised, advertised_at, observed_gets, last_get_at, updated_at`

func scanPrompt(sc rowScanner) (*domain.Prompt, error) {
	var p domain.Prompt
	var args, advAt, lastGet, updated string
	var adv int
	if err := sc.Scan(&p.ServerID, &p.Name, &p.Description, &args, &adv, &advAt, &p.ObservedGets, &lastGet, &updated); err != nil {
		return nil, err
	}
	if strings.TrimSpace(args) == "" {
		args = "[]"
	}
	p.Arguments = json.RawMessage(args)
	p.Advertised = adv == 1
	if advAt != "" {
		v := domain.ParseTime(advAt)
		p.AdvertisedAt = &v
	}
	if lastGet != "" {
		v := domain.ParseTime(lastGet)
		p.LastGetAt = &v
	}
	p.UpdatedAt = domain.ParseTime(updated)
	return &p, nil
}

func (s *SQLite) UpsertPrompt(ctx context.Context, p *domain.Prompt) error {
	if p.ServerID == "" || p.Name == "" {
		return errors.New("prompt server_id and name are required")
	}
	if p.UpdatedAt.IsZero() {
		p.UpdatedAt = time.Now().UTC()
	}
	advAt := ""
	if p.AdvertisedAt != nil {
		advAt = domain.FormatTime(*p.AdvertisedAt)
	}
	lastGet := ""
	if p.LastGetAt != nil {
		lastGet = domain.FormatTime(*p.LastGetAt)
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO prompts (`+promptCols+`) VALUES (?,?,?,?,?,?,?,?,?)
		ON CONFLICT(server_id, name) DO UPDATE SET
		  description = CASE WHEN excluded.description <> '' THEN excluded.description ELSE prompts.description END,
		  arguments = CASE WHEN excluded.arguments NOT IN ('', '[]') THEN excluded.arguments ELSE prompts.arguments END,
		  advertised = CASE WHEN excluded.advertised = 1 THEN 1 ELSE prompts.advertised END,
		  advertised_at = CASE WHEN excluded.advertised_at <> '' THEN excluded.advertised_at ELSE prompts.advertised_at END,
		  updated_at = excluded.updated_at`,
		p.ServerID, p.Name, p.Description, ensureJSON(p.Arguments, "[]"), intBool(p.Advertised), advAt, p.ObservedGets, lastGet, domain.FormatTime(p.UpdatedAt))
	return err
}

func (s *SQLite) ListPrompts(ctx context.Context) ([]domain.Prompt, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+promptCols+` FROM prompts ORDER BY server_id ASC, name ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.Prompt{}
	for rows.Next() {
		p, err := scanPrompt(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *p)
	}
	return out, rows.Err()
}

func (s *SQLite) RecordPromptGet(ctx context.Context, serverID, name, label string, at time.Time) error {
	ts := domain.FormatTime(nowOr(at))
	res, err := s.db.ExecContext(ctx, `UPDATE prompts SET observed_gets = observed_gets + 1, last_get_at = ?, updated_at = ? WHERE server_id = ? AND name = ?`, ts, ts, serverID, name)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n > 0 {
		return nil
	}
	_, err = s.db.ExecContext(ctx, `INSERT INTO prompts (server_id, name, description, arguments, advertised, observed_gets, last_get_at, updated_at) VALUES (?, ?, ?, '[]', 0, 1, ?, ?)
		ON CONFLICT(server_id, name) DO UPDATE SET observed_gets = observed_gets + 1, last_get_at = excluded.last_get_at, updated_at = excluded.updated_at`,
		serverID, name, label, ts, ts)
	return err
}
