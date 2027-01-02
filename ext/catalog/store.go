package catalog

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
)

// Store is the persistence + catalog surface used by the catalog module.
// The module depends on this interface (not *sql.DB directly) so tests can
// inject a fake store without a database.
type Store interface {
	ListProfiles(ctx context.Context) ([]Profile, error)
	GetProfile(ctx context.Context, id int64) (Profile, error)
	SaveProfile(ctx context.Context, p Profile) (Profile, error)
	DeleteProfile(ctx context.Context, id int64) error

	ListAgents(ctx context.Context) ([]Agent, error)
	GetAgent(ctx context.Context, key string) (Agent, error)
	AgentCatalog(ctx context.Context, agentKey string) (AgentCatalogView, error)
	ApplyProfile(ctx context.Context, p Profile, agentKey string) (ApplyResult, error)
	ApplySkillPreset(ctx context.Context, preset string, agentKeys []string, skills []string) []SkillPresetResult

	SkillUsageRows(ctx context.Context) (found, missing []SkillUsageRow, err error)
	ToolUsageRows(ctx context.Context) ([]ToolUsageRow, error)
	ToolCatalog(ctx context.Context) ([]ToolInfo, error)
	MCPCatalog(ctx context.Context) ([]MCPServerInfo, error)
}

// PostgresStore is the production Store backed by the shared *sql.DB.
type PostgresStore struct {
	db *sql.DB
}

// NewPostgresStore wraps an open *sql.DB (ext/schema.sql applied).
func NewPostgresStore(db *sql.DB) *PostgresStore { return &PostgresStore{db: db} }

func normList(in []string) []string {
	if in == nil {
		return []string{}
	}
	out := make([]string, 0, len(in))
	seen := map[string]bool{}
	for _, v := range in {
		v = strings.TrimSpace(v)
		if v == "" || seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	return out
}

func marshalList(in []string) string {
	b, _ := json.Marshal(normList(in))
	return string(b)
}

func decodeList(raw []byte) []string {
	if len(raw) == 0 {
		return []string{}
	}
	var out []string
	if err := json.Unmarshal(raw, &out); err != nil || out == nil {
		return []string{}
	}
	return out
}

func scanProfile(sc interface{ Scan(...any) error }) (Profile, error) {
	var p Profile
	var tools, skills, mcps []byte
	err := sc.Scan(&p.ID, &p.Name, &p.Description, &p.AgentKey,
		&tools, &skills, &mcps, &p.Enabled, &p.CreatedAt, &p.UpdatedAt)
	if err != nil {
		return Profile{}, err
	}
	p.Tools = decodeList(tools)
	p.Skills = decodeList(skills)
	p.MCPServers = decodeList(mcps)
	return p, nil
}

const profileCols = `id, name, description, agent_key, tools, skills, mcp_servers, enabled, created_at, updated_at`

// ListProfiles returns profiles ordered by name.
func (s *PostgresStore) ListProfiles(ctx context.Context) ([]Profile, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+profileCols+` FROM ext_catalog_profiles ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Profile{}
	for rows.Next() {
		p, err := scanProfile(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// GetProfile fetches one profile by id.
func (s *PostgresStore) GetProfile(ctx context.Context, id int64) (Profile, error) {
	row := s.db.QueryRowContext(ctx, `SELECT `+profileCols+` FROM ext_catalog_profiles WHERE id=$1`, id)
	return scanProfile(row)
}

// SaveProfile inserts (id=0, upsert by name) or updates (id>0) one profile.
func (s *PostgresStore) SaveProfile(ctx context.Context, p Profile) (Profile, error) {
	p.Name = strings.TrimSpace(p.Name)
	p.Description = strings.TrimSpace(p.Description)
	p.AgentKey = strings.ToLower(strings.TrimSpace(p.AgentKey))
	p.Tools = normList(p.Tools)
	p.Skills = normList(p.Skills)
	p.MCPServers = normList(p.MCPServers)
	if p.ID > 0 {
		return scanProfile(s.db.QueryRowContext(ctx, `
UPDATE ext_catalog_profiles
SET name=$2, description=$3, agent_key=$4, tools=$5::jsonb, skills=$6::jsonb,
    mcp_servers=$7::jsonb, enabled=$8, updated_at=now()
WHERE id=$1
RETURNING `+profileCols,
			p.ID, p.Name, p.Description, p.AgentKey, marshalList(p.Tools),
			marshalList(p.Skills), marshalList(p.MCPServers), p.Enabled))
	}
	return scanProfile(s.db.QueryRowContext(ctx, `
INSERT INTO ext_catalog_profiles(name, description, agent_key, tools, skills, mcp_servers, enabled)
VALUES ($1,$2,$3,$4::jsonb,$5::jsonb,$6::jsonb,$7)
ON CONFLICT (name) DO UPDATE
  SET description = EXCLUDED.description, agent_key = EXCLUDED.agent_key,
      tools = EXCLUDED.tools, skills = EXCLUDED.skills,
      mcp_servers = EXCLUDED.mcp_servers, enabled = EXCLUDED.enabled,
      updated_at = now()
RETURNING `+profileCols,
		p.Name, p.Description, p.AgentKey, marshalList(p.Tools),
		marshalList(p.Skills), marshalList(p.MCPServers), p.Enabled))
}

// DeleteProfile removes a profile by id.
func (s *PostgresStore) DeleteProfile(ctx context.Context, id int64) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM ext_catalog_profiles WHERE id=$1`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

// ListAgents returns all agents ordered by key.
func (s *PostgresStore) ListAgents(ctx context.Context) ([]Agent, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, key, name, role, enabled FROM agents ORDER BY key`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Agent{}
	for rows.Next() {
		var a Agent
		if err := rows.Scan(&a.ID, &a.Key, &a.Name, &a.Role, &a.Enabled); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// GetAgent fetches one agent by key.
func (s *PostgresStore) GetAgent(ctx context.Context, key string) (Agent, error) {
	var a Agent
	err := s.db.QueryRowContext(ctx, `SELECT id, key, name, role, enabled FROM agents WHERE key=$1`, key).
		Scan(&a.ID, &a.Key, &a.Name, &a.Role, &a.Enabled)
	return a, err
}

// AgentCatalog returns the agent's current bindings across tools/skills/MCP.
func (s *PostgresStore) AgentCatalog(ctx context.Context, agentKey string) (AgentCatalogView, error) {
	a, err := s.GetAgent(ctx, agentKey)
	if err != nil {
		return AgentCatalogView{}, err
	}
	v := AgentCatalogView{Agent: a, Tools: []string{}, Skills: []string{}, MCPServers: []int64{}, MCPNames: []string{}}
	rows, err := s.db.QueryContext(ctx, `SELECT key FROM tools WHERE agents ? $1 ORDER BY key`, agentKey)
	if err != nil {
		return v, err
	}
	for rows.Next() {
		var k string
		if err := rows.Scan(&k); err != nil {
			rows.Close()
			return v, err
		}
		v.Tools = append(v.Tools, k)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return v, err
	}
	rows.Close()
	rows, err = s.db.QueryContext(ctx, `SELECT skill_name FROM agent_skill_visibility WHERE agent_id=$1 AND enabled ORDER BY skill_name`, a.ID)
	if err != nil {
		return v, err
	}
	for rows.Next() {
		var k string
		if err := rows.Scan(&k); err != nil {
			rows.Close()
			return v, err
		}
		v.Skills = append(v.Skills, k)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return v, err
	}
	rows.Close()
	rows, err = s.db.QueryContext(ctx, `
SELECT v.resource_id, COALESCE(m.name,'')
FROM agent_visibility v
LEFT JOIN mcp_servers m ON m.id=v.resource_id
WHERE v.agent_id=$1 AND v.resource_kind='mcp' AND v.enabled
ORDER BY v.resource_id`, a.ID)
	if err != nil {
		return v, err
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		var name string
		if err := rows.Scan(&id, &name); err != nil {
			return v, err
		}
		v.MCPServers = append(v.MCPServers, id)
		if name != "" {
			v.MCPNames = append(v.MCPNames, name)
		}
	}
	return v, rows.Err()
}

// ApplyProfile replaces the agent's managed bindings with the profile's allowlists.
func (s *PostgresStore) ApplyProfile(ctx context.Context, p Profile, agentKey string) (ApplyResult, error) {
	agentKey = strings.ToLower(strings.TrimSpace(agentKey))
	if agentKey == "" && p.AgentKey != "" {
		agentKey = p.AgentKey
	}
	if agentKey == "" {
		return ApplyResult{}, fmt.Errorf("agent_key is required")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return ApplyResult{}, err
	}
	defer tx.Rollback()
	var agentID int64
	if err := tx.QueryRowContext(ctx, `SELECT id FROM agents WHERE key=$1`, agentKey).Scan(&agentID); err != nil {
		return ApplyResult{}, err
	}
	res := ApplyResult{
		ProfileID: p.ID, Profile: p.Name, AgentKey: agentKey,
		Tools: []string{}, Skills: []string{}, MCPServers: []string{},
	}
	// tools.agents: replace agent's bindings with the profile allowlist.
	if _, err := tx.ExecContext(ctx, `UPDATE tools SET agents = agents - $1 WHERE agents ? $1`, agentKey); err != nil {
		return res, err
	}
	for _, key := range normList(p.Tools) {
		r, err := tx.ExecContext(ctx, `
UPDATE tools SET agents = agents || to_jsonb($1::text)
WHERE key=$2 AND NOT (agents ? $1)`, agentKey, key)
		if err != nil {
			return res, err
		}
		if n, _ := r.RowsAffected(); n > 0 {
			res.Tools = append(res.Tools, key)
		}
	}
	res.ToolsAssigned = len(res.Tools)
	// MCP visibility: replace agent's mcp rows with resolved server ids.
	if _, err := tx.ExecContext(ctx, `DELETE FROM agent_visibility WHERE agent_id=$1 AND resource_kind='mcp'`, agentID); err != nil {
		return res, err
	}
	for _, spec := range normList(p.MCPServers) {
		var serverID int64
		var name string
		if id, err := strconv.ParseInt(spec, 10, 64); err == nil && id > 0 {
			serverID = id
			_ = tx.QueryRowContext(ctx, `SELECT name FROM mcp_servers WHERE id=$1`, id).Scan(&name)
		} else {
			if err := tx.QueryRowContext(ctx, `SELECT id FROM mcp_servers WHERE name=$1`, spec).Scan(&serverID); err != nil {
				if err == sql.ErrNoRows {
					continue
				}
				return res, err
			}
			name = spec
		}
		if _, err := tx.ExecContext(ctx, `
INSERT INTO agent_visibility(agent_id, resource_kind, resource_id, enabled)
VALUES ($1,'mcp',$2,true)
ON CONFLICT (agent_id, resource_kind, resource_id, mcp_tool_name) DO UPDATE SET enabled=true`, agentID, serverID); err != nil {
			return res, err
		}
		res.MCPAssigned++
		if name != "" {
			res.MCPServers = append(res.MCPServers, name)
		} else {
			res.MCPServers = append(res.MCPServers, spec)
		}
	}
	// Skill visibility.
	if _, err := tx.ExecContext(ctx, `DELETE FROM agent_skill_visibility WHERE agent_id=$1`, agentID); err != nil {
		return res, err
	}
	for _, skill := range normList(p.Skills) {
		if _, err := tx.ExecContext(ctx, `
INSERT INTO agent_skill_visibility(agent_id, skill_name, enabled)
VALUES ($1,$2,true)
ON CONFLICT (agent_id, skill_name) DO UPDATE SET enabled=true`, agentID, skill); err != nil {
			return res, err
		}
		res.Skills = append(res.Skills, skill)
	}
	res.SkillsAssigned = len(res.Skills)
	if err := tx.Commit(); err != nil {
		return res, err
	}
	return res, nil
}

// ApplySkillPreset replaces each agent's agent_skill_visibility with skills.
func (s *PostgresStore) ApplySkillPreset(ctx context.Context, preset string, agentKeys []string, skills []string) []SkillPresetResult {
	skills = normList(skills)
	out := make([]SkillPresetResult, 0, len(agentKeys))
	for _, key := range normList(agentKeys) {
		key = strings.ToLower(key)
		r := SkillPresetResult{AgentKey: key, Skills: append([]string{}, skills...)}
		tx, err := s.db.BeginTx(ctx, nil)
		if err != nil {
			r.Error = err.Error()
			out = append(out, r)
			continue
		}
		err = func() error {
			defer tx.Rollback()
			if err := tx.QueryRowContext(ctx, `SELECT id FROM agents WHERE key=$1`, key).Scan(&r.AgentID); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `DELETE FROM agent_skill_visibility WHERE agent_id=$1`, r.AgentID); err != nil {
				return err
			}
			for _, sk := range skills {
				if _, err := tx.ExecContext(ctx, `
INSERT INTO agent_skill_visibility(agent_id, skill_name, enabled)
VALUES ($1,$2,true)
ON CONFLICT (agent_id, skill_name) DO UPDATE SET enabled=true`, r.AgentID, sk); err != nil {
					return err
				}
			}
			return tx.Commit()
		}()
		if err != nil {
			r.Error = err.Error()
		} else {
			r.Applied = true
		}
		out = append(out, r)
	}
	return out
}

func splitAgents(v string) []string {
	if strings.TrimSpace(v) == "" {
		return []string{}
	}
	parts := strings.Split(v, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

// SkillUsageRows aggregates skill_usage into found and missing (not found) rows.
func (s *PostgresStore) SkillUsageRows(ctx context.Context) (found, missing []SkillUsageRow, err error) {
	query := func(where string) ([]SkillUsageRow, error) {
		rows, err := s.db.QueryContext(ctx, `
SELECT skill, COUNT(*) AS calls,
       COUNT(DISTINCT task_id) AS tasks,
       COALESCE(STRING_AGG(DISTINCT COALESCE(agent_key,''), ','), '') AS agents,
       MAX(ts) AS last_used, MAX(found) AS found
FROM skill_usage
WHERE `+where+`
GROUP BY skill
ORDER BY COUNT(*) DESC, skill`)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		out := []SkillUsageRow{}
		for rows.Next() {
			var r SkillUsageRow
			var agents string
			var last sql.NullTime
			if err := rows.Scan(&r.Skill, &r.Calls, &r.Tasks, &agents, &last, &r.Found); err != nil {
				return nil, err
			}
			r.Agents = splitAgents(agents)
			if last.Valid {
				t := last.Time
				r.LastUsed = &t
			}
			out = append(out, r)
		}
		return out, rows.Err()
	}
	found, err = query("found")
	if err != nil {
		return nil, nil, err
	}
	missing, err = query("NOT found")
	if err != nil {
		return nil, nil, err
	}
	return found, missing, nil
}

// ToolUsageRows aggregates tool_usage grouped by tool_key.
func (s *PostgresStore) ToolUsageRows(ctx context.Context) ([]ToolUsageRow, error) {
	rows, err := s.db.QueryContext(ctx, `
SELECT tool_key, COUNT(*) AS calls,
       COALESCE(STRING_AGG(DISTINCT COALESCE(agent_key,''), ','), '') AS agents,
       MAX(ts) AS last_used
FROM tool_usage
GROUP BY tool_key
ORDER BY COUNT(*) DESC, tool_key`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ToolUsageRow{}
	for rows.Next() {
		var r ToolUsageRow
		var agents string
		var last sql.NullTime
		if err := rows.Scan(&r.ToolKey, &r.Calls, &agents, &last); err != nil {
			return nil, err
		}
		r.Agents = splitAgents(agents)
		if last.Valid {
			t := last.Time
			r.LastUsed = &t
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// ToolCatalog returns all rows of the tools table.
func (s *PostgresStore) ToolCatalog(ctx context.Context) ([]ToolInfo, error) {
	rows, err := s.db.QueryContext(ctx, `
SELECT key, COALESCE(description,''), enabled, agents, COALESCE(kind,'builtin'), deferred
FROM tools ORDER BY key`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ToolInfo{}
	for rows.Next() {
		var t ToolInfo
		var agents []byte
		if err := rows.Scan(&t.Key, &t.Desc, &t.Enabled, &agents, &t.Kind, &t.Deferred); err != nil {
			return nil, err
		}
		t.Agents = decodeList(agents)
		out = append(out, t)
	}
	return out, rows.Err()
}

// MCPCatalog returns MCP servers with their cached tools.
func (s *PostgresStore) MCPCatalog(ctx context.Context) ([]MCPServerInfo, error) {
	rows, err := s.db.QueryContext(ctx, `
SELECT s.id, s.name, s.enabled, t.tool_name, COALESCE(t.description,'')
FROM mcp_servers s
LEFT JOIN mcp_tools_cache t ON t.server_id=s.id
ORDER BY s.id, t.tool_name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []MCPServerInfo{}
	index := map[int64]int{}
	for rows.Next() {
		var sid int64
		var serverName, desc string
		var enabled bool
		var toolName sql.NullString
		if err := rows.Scan(&sid, &serverName, &enabled, &toolName, &desc); err != nil {
			return nil, err
		}
		idx, ok := index[sid]
		if !ok {
			out = append(out, MCPServerInfo{ID: sid, Name: serverName, Enabled: enabled, Tools: []MCPToolInfo{}})
			idx = len(out) - 1
			index[sid] = idx
		}
		if toolName.Valid && toolName.String != "" {
			out[idx].Tools = append(out[idx].Tools, MCPToolInfo{
				ServerID: sid, ServerName: serverName,
				ToolName: toolName.String, RuntimeKey: "mcp__" + serverName + "__" + toolName.String,
				Desc: desc, Enabled: enabled,
			})
		}
	}
	return out, rows.Err()
}
