package catalog

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"

	"github.com/Autumn-27/artex/ext/kernel"
)

// Options configures the catalog module.
type Options struct {
	// SkillDir is the filesystem root of skill directories (used for the
	// "never used" report). Optional.
	SkillDir string
}

// Module implements the catalog ext module.
type Module struct {
	opts Options

	mu    sync.RWMutex
	store Store
}

// NewModule creates the catalog module.
func NewModule(opts Options) *Module { return &Module{opts: opts} }

func (m *Module) Name() string { return "catalog" }

// Init is called when ext.kernel.enabled and ext.catalog.enabled are true.
func (m *Module) Init(_ context.Context, deps kernel.Deps) error {
	if deps.DB == nil {
		return errors.New("catalog: database handle is required")
	}
	m.mu.Lock()
	m.store = NewPostgresStore(deps.DB)
	m.mu.Unlock()
	if deps.Events != nil {
		deps.Events.Publish(context.Background(), kernel.Event{
			Type:    "catalog.module.initialized",
			Payload: map[string]any{"presets": len(BuiltinPresets()), "skill_presets": len(BuiltinSkillPresets())},
		})
	}
	return nil
}

// Routes returns HTTP routes mounted behind existing auth by the server hook.
func (m *Module) Routes() []kernel.Route {
	return []kernel.Route{
		{Method: "GET", Pattern: "/api/ext/catalog/profiles", Handler: m.handleListProfiles},
		{Method: "POST", Pattern: "/api/ext/catalog/profiles", Handler: m.handleCreateProfile},
		{Method: "GET", Pattern: "/api/ext/catalog/profiles/{id}", Handler: m.handleGetProfile},
		{Method: "PUT", Pattern: "/api/ext/catalog/profiles/{id}", Handler: m.handleUpdateProfile},
		{Method: "DELETE", Pattern: "/api/ext/catalog/profiles/{id}", Handler: m.handleDeleteProfile},
		{Method: "POST", Pattern: "/api/ext/catalog/profiles/{id}/apply", Handler: m.handleApplyProfile},
		{Method: "GET", Pattern: "/api/ext/catalog/skills/visibility", Handler: m.handleListSkillVisibility},
		{Method: "POST", Pattern: "/api/ext/catalog/skills/visibility", Handler: m.handleApplySkillVisibility},
		{Method: "GET", Pattern: "/api/ext/catalog/skills/usage", Handler: m.handleSkillUsage},
		{Method: "GET", Pattern: "/api/ext/catalog/mcp/metrics", Handler: m.handleMCPMetrics},
	}
}

func (m *Module) Close() error { return nil }

func (m *Module) getStore() Store {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.store
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]any{"error": msg})
}

func pathID(r *http.Request) (int64, error) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		return 0, fmt.Errorf("invalid id")
	}
	return id, nil
}

type profileRequest struct {
	Name        string    `json:"name"`
	Description string    `json:"description"`
	Preset      string    `json:"preset"`
	AgentKey    string    `json:"agent_key"`
	Tools       *[]string `json:"tools"`
	Skills      *[]string `json:"skills"`
	MCPServers  *[]string `json:"mcp_servers"`
	Enabled     *bool     `json:"enabled"`
}

func (req profileRequest) toProfile(base Profile, isUpdate bool) (Profile, error) {
	p := base
	if !isUpdate {
		p.Enabled = true
	}
	if s := strings.TrimSpace(req.Preset); s != "" {
		preset, ok := PresetByName(strings.ToLower(s))
		if !ok {
			return p, fmt.Errorf("unknown preset %q", s)
		}
		if !isUpdate {
			p.Name = preset.Name
			p.Description = preset.Description
			p.AgentKey = preset.AgentKey
			p.Tools = append([]string{}, preset.Tools...)
			p.Skills = append([]string{}, preset.Skills...)
			p.MCPServers = append([]string{}, preset.MCPServers...)
		} else if req.Tools == nil && req.Skills == nil && req.MCPServers == nil {
			p.Tools = append([]string{}, preset.Tools...)
			p.Skills = append([]string{}, preset.Skills...)
			p.MCPServers = append([]string{}, preset.MCPServers...)
		}
	}
	if strings.TrimSpace(req.Name) != "" {
		p.Name = strings.TrimSpace(req.Name)
	}
	if req.Description != "" {
		p.Description = req.Description
	}
	if strings.TrimSpace(req.AgentKey) != "" {
		p.AgentKey = strings.ToLower(strings.TrimSpace(req.AgentKey))
	}
	if req.Tools != nil {
		p.Tools = normList(*req.Tools)
	}
	if req.Skills != nil {
		p.Skills = normList(*req.Skills)
	}
	if req.MCPServers != nil {
		p.MCPServers = normList(*req.MCPServers)
	}
	if req.Enabled != nil {
		p.Enabled = *req.Enabled
	}
	p.Tools = normList(p.Tools)
	p.Skills = normList(p.Skills)
	p.MCPServers = normList(p.MCPServers)
	if p.Name == "" {
		return p, errors.New("name is required")
	}
	if len(p.Name) > 128 {
		return p, errors.New("name too long")
	}
	return p, nil
}

func (m *Module) handleListProfiles(w http.ResponseWriter, r *http.Request) {
	st := m.getStore()
	if st == nil {
		writeErr(w, 503, "catalog module not initialized")
		return
	}
	profiles, err := st.ListProfiles(r.Context())
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if profiles == nil {
		profiles = []Profile{}
	}
	writeJSON(w, 200, map[string]any{
		"profiles": profiles,
		"presets":  BuiltinPresets(),
	})
}

func (m *Module) handleCreateProfile(w http.ResponseWriter, r *http.Request) {
	st := m.getStore()
	if st == nil {
		writeErr(w, 503, "catalog module not initialized")
		return
	}
	var req profileRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	p, err := req.toProfile(Profile{}, false)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	saved, err := st.SaveProfile(r.Context(), p)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if k := kernel.Current(); k != nil {
		k.Publish(r.Context(), kernel.Event{
			Type:    "catalog.profile.saved",
			Payload: map[string]any{"id": saved.ID, "name": saved.Name, "agent_key": saved.AgentKey},
		})
	}
	writeJSON(w, 201, map[string]any{"profile": saved})
}

func (m *Module) handleGetProfile(w http.ResponseWriter, r *http.Request) {
	st := m.getStore()
	if st == nil {
		writeErr(w, 503, "catalog module not initialized")
		return
	}
	id, err := pathID(r)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	p, err := st.GetProfile(r.Context(), id)
	if errors.Is(err, sql.ErrNoRows) {
		writeErr(w, 404, "profile not found")
		return
	}
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"profile": p})
}

func (m *Module) handleUpdateProfile(w http.ResponseWriter, r *http.Request) {
	st := m.getStore()
	if st == nil {
		writeErr(w, 503, "catalog module not initialized")
		return
	}
	id, err := pathID(r)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	cur, err := st.GetProfile(r.Context(), id)
	if errors.Is(err, sql.ErrNoRows) {
		writeErr(w, 404, "profile not found")
		return
	}
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	var req profileRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	p, err := req.toProfile(cur, true)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	p.ID = id
	saved, err := st.SaveProfile(r.Context(), p)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"profile": saved})
}

func (m *Module) handleDeleteProfile(w http.ResponseWriter, r *http.Request) {
	st := m.getStore()
	if st == nil {
		writeErr(w, 503, "catalog module not initialized")
		return
	}
	id, err := pathID(r)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	err = st.DeleteProfile(r.Context(), id)
	if errors.Is(err, sql.ErrNoRows) {
		writeErr(w, 404, "profile not found")
		return
	}
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "id": id})
}

func (m *Module) handleApplyProfile(w http.ResponseWriter, r *http.Request) {
	st := m.getStore()
	if st == nil {
		writeErr(w, 503, "catalog module not initialized")
		return
	}
	id, err := pathID(r)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	p, err := st.GetProfile(r.Context(), id)
	if errors.Is(err, sql.ErrNoRows) {
		writeErr(w, 404, "profile not found")
		return
	}
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	var body struct {
		AgentKey string `json:"agent_key"`
	}
	if r.Body != nil {
		_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&body)
	}
	agentKey := strings.ToLower(strings.TrimSpace(body.AgentKey))
	if agentKey == "" {
		agentKey = p.AgentKey
	}
	if agentKey == "" {
		writeErr(w, 400, "agent_key is required")
		return
	}
	res, err := st.ApplyProfile(r.Context(), p, agentKey)
	if errors.Is(err, sql.ErrNoRows) {
		writeErr(w, 404, "agent not found")
		return
	}
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if k := kernel.Current(); k != nil {
		k.Publish(r.Context(), kernel.Event{
			Type:    "catalog.profile.applied",
			Payload: map[string]any{"profile_id": p.ID, "profile": p.Name, "agent_key": agentKey},
		})
	}
	writeJSON(w, 200, map[string]any{"applied": res})
}

func (m *Module) handleListSkillVisibility(w http.ResponseWriter, r *http.Request) {
	st := m.getStore()
	if st == nil {
		writeErr(w, 503, "catalog module not initialized")
		return
	}
	agents, err := st.ListAgents(r.Context())
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	views := make([]AgentCatalogView, 0, len(agents))
	for _, a := range agents {
		if v, err := st.AgentCatalog(r.Context(), a.Key); err == nil {
			views = append(views, v)
		}
	}
	writeJSON(w, 200, map[string]any{
		"presets":          BuiltinSkillPresets(),
		"agents":           agents,
		"visibility":       views,
		"available_skills": ListSkillDirs(m.opts.SkillDir),
	})
}

func (m *Module) handleApplySkillVisibility(w http.ResponseWriter, r *http.Request) {
	st := m.getStore()
	if st == nil {
		writeErr(w, 503, "catalog module not initialized")
		return
	}
	var req struct {
		Preset string    `json:"preset"`
		Agents []string  `json:"agents"`
		Skills *[]string `json:"skills"`
		DryRun bool      `json:"dry_run"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	presetName := strings.ToLower(strings.TrimSpace(req.Preset))
	agents := normList(req.Agents)
	var skills []string
	if presetName != "" {
		preset, ok := SkillPresetByName(presetName)
		if !ok {
			writeErr(w, 400, fmt.Sprintf("unknown skill preset %q", presetName))
			return
		}
		if len(agents) == 0 {
			agents = append([]string{}, preset.Agents...)
		}
		skills = append([]string{}, preset.Skills...)
	}
	if req.Skills != nil {
		skills = normList(*req.Skills)
	}
	if len(agents) == 0 {
		writeErr(w, 400, "agents is required (or choose a preset)")
		return
	}
	if len(skills) == 0 && req.Skills == nil && presetName == "" {
		writeErr(w, 400, "skills is required (or choose a preset)")
		return
	}
	res := SkillVisibilityApply{Preset: presetName, DryRun: req.DryRun}
	if req.DryRun {
		for _, key := range agents {
			key = strings.ToLower(key)
			row := SkillPresetResult{AgentKey: key, Skills: append([]string{}, skills...)}
			a, err := st.GetAgent(r.Context(), key)
			if err != nil {
				row.Error = err.Error()
			} else {
				row.AgentID = a.ID
			}
			res.Results = append(res.Results, row)
		}
	} else {
		res.Results = st.ApplySkillPreset(r.Context(), presetName, agents, skills)
		if k := kernel.Current(); k != nil {
			k.Publish(r.Context(), kernel.Event{
				Type:    "catalog.skills.visibility.applied",
				Payload: map[string]any{"preset": presetName, "agents": agents, "skills": skills},
			})
		}
	}
	if res.Results == nil {
		res.Results = []SkillPresetResult{}
	}
	writeJSON(w, 200, res)
}

func (m *Module) handleSkillUsage(w http.ResponseWriter, r *http.Request) {
	st := m.getStore()
	if st == nil {
		writeErr(w, 503, "catalog module not initialized")
		return
	}
	found, missing, err := st.SkillUsageRows(r.Context())
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	toolsUsage, err := st.ToolUsageRows(r.Context())
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	tools, err := st.ToolCatalog(r.Context())
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	mcp, err := st.MCPCatalog(r.Context())
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	report := BuildSkillUsageReport(m.opts.SkillDir, found, missing, toolsUsage, tools, mcp)
	writeJSON(w, 200, report)
}

func (m *Module) handleMCPMetrics(w http.ResponseWriter, r *http.Request) {
	st := m.getStore()
	if st == nil {
		writeErr(w, 503, "catalog module not initialized")
		return
	}
	toolsUsage, err := st.ToolUsageRows(r.Context())
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	mcp, err := st.MCPCatalog(r.Context())
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	metrics := MCPMetricsFromCatalog(mcp, toolsUsage)
	writeJSON(w, 200, map[string]any{
		"metrics":    metrics,
		"never_used": metrics.NeverUsed,
	})
}
