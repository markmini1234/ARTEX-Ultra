package catalog

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/ext/kernel"
)

type fakeStore struct {
	profiles    map[int64]Profile
	nextID      int64
	agents      map[string]Agent
	agentTools  map[string][]string
	agentSkills map[string][]string
	agentMCP    map[string][]int64
	foundSkills []SkillUsageRow
	missing     []SkillUsageRow
	toolUsage   []ToolUsageRow
	tools       []ToolInfo
	mcp         []MCPServerInfo
	applyCalls  int
	lastApplied ApplyResult
	presetCalls int
}

func newFakeStore() *fakeStore {
	return &fakeStore{
		profiles: map[int64]Profile{},
		nextID:   1,
		agents: map[string]Agent{
			"worker":  {ID: 1, Key: "worker", Name: "Worker", Role: "worker", Enabled: true},
			"planner": {ID: 2, Key: "planner", Name: "Planner", Role: "planner", Enabled: true},
			"pentest": {ID: 3, Key: "pentest", Name: "Pentest", Role: "worker", Enabled: true},
		},
		agentTools:  map[string][]string{},
		agentSkills: map[string][]string{},
		agentMCP:    map[string][]int64{},
	}
}

func (f *fakeStore) ListProfiles(context.Context) ([]Profile, error) {
	out := make([]Profile, 0, len(f.profiles))
	for _, p := range f.profiles {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}
func (f *fakeStore) GetProfile(_ context.Context, id int64) (Profile, error) {
	p, ok := f.profiles[id]
	if !ok {
		return Profile{}, sql.ErrNoRows
	}
	return p, nil
}
func (f *fakeStore) SaveProfile(_ context.Context, p Profile) (Profile, error) {
	if p.ID > 0 {
		if _, ok := f.profiles[p.ID]; !ok {
			return Profile{}, sql.ErrNoRows
		}
		f.profiles[p.ID] = p
		return p, nil
	}
	for id, old := range f.profiles {
		if old.Name == p.Name {
			p.ID = id
			f.profiles[id] = p
			return p, nil
		}
	}
	p.ID = f.nextID
	f.nextID++
	f.profiles[p.ID] = p
	return p, nil
}
func (f *fakeStore) DeleteProfile(_ context.Context, id int64) error {
	if _, ok := f.profiles[id]; !ok {
		return sql.ErrNoRows
	}
	delete(f.profiles, id)
	return nil
}
func (f *fakeStore) ListAgents(context.Context) ([]Agent, error) {
	out := make([]Agent, 0, len(f.agents))
	for _, a := range f.agents {
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out, nil
}
func (f *fakeStore) GetAgent(_ context.Context, key string) (Agent, error) {
	a, ok := f.agents[key]
	if !ok {
		return Agent{}, sql.ErrNoRows
	}
	return a, nil
}
func (f *fakeStore) AgentCatalog(_ context.Context, key string) (AgentCatalogView, error) {
	a, err := f.GetAgent(context.Background(), key)
	if err != nil {
		return AgentCatalogView{}, err
	}
	return AgentCatalogView{
		Agent:      a,
		Tools:      append([]string{}, f.agentTools[key]...),
		Skills:     append([]string{}, f.agentSkills[key]...),
		MCPServers: append([]int64{}, f.agentMCP[key]...),
		MCPNames:   []string{},
	}, nil
}
func (f *fakeStore) ApplyProfile(_ context.Context, p Profile, agentKey string) (ApplyResult, error) {
	if _, ok := f.agents[agentKey]; !ok {
		return ApplyResult{}, sql.ErrNoRows
	}
	f.applyCalls++
	f.agentTools[agentKey] = append([]string{}, p.Tools...)
	f.agentSkills[agentKey] = append([]string{}, p.Skills...)
	ids := make([]int64, 0, len(p.MCPServers))
	for _, s := range p.MCPServers {
		if s == "browser" {
			ids = append(ids, 7)
		}
	}
	f.agentMCP[agentKey] = ids
	res := ApplyResult{
		ProfileID: p.ID, Profile: p.Name, AgentKey: agentKey,
		Tools: p.Tools, Skills: p.Skills, MCPServers: p.MCPServers,
		ToolsAssigned: len(p.Tools), SkillsAssigned: len(p.Skills), MCPAssigned: len(ids),
	}
	f.lastApplied = res
	return res, nil
}
func (f *fakeStore) ApplySkillPreset(_ context.Context, _ string, agents []string, skills []string) []SkillPresetResult {
	f.presetCalls++
	out := make([]SkillPresetResult, 0, len(agents))
	for _, key := range agents {
		r := SkillPresetResult{AgentKey: key, Skills: append([]string{}, skills...)}
		a, ok := f.agents[key]
		if !ok {
			r.Error = "sql: no rows in result set"
		} else {
			r.AgentID = a.ID
			r.Applied = true
			f.agentSkills[key] = append([]string{}, skills...)
		}
		out = append(out, r)
	}
	return out
}
func (f *fakeStore) SkillUsageRows(context.Context) ([]SkillUsageRow, []SkillUsageRow, error) {
	return f.foundSkills, f.missing, nil
}
func (f *fakeStore) ToolUsageRows(context.Context) ([]ToolUsageRow, error) { return f.toolUsage, nil }
func (f *fakeStore) ToolCatalog(context.Context) ([]ToolInfo, error) {
	out := make([]ToolInfo, len(f.tools))
	copy(out, f.tools)
	return out, nil
}
func (f *fakeStore) MCPCatalog(context.Context) ([]MCPServerInfo, error) { return f.mcp, nil }

func newTestMux(m *Module) *http.ServeMux {
	mux := http.NewServeMux()
	for _, r := range m.Routes() {
		mux.HandleFunc(r.Method+" "+r.Pattern, r.Handler)
	}
	return mux
}

func doReq(mux *http.ServeMux, method, path string, body any) *httptest.ResponseRecorder {
	var buf bytes.Buffer
	if body != nil {
		_ = json.NewEncoder(&buf).Encode(body)
	}
	req := httptest.NewRequest(method, path, &buf)
	req.Header.Set("Content-Type", "application/json")
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, req)
	return rr
}

func TestProfileCRUDAndApply(t *testing.T) {
	fs := newFakeStore()
	fs.agentTools["worker"] = []string{"old_tool"}
	fs.agentSkills["worker"] = []string{"old_skill"}
	m := &Module{store: fs}
	mux := newTestMux(m)

	rr := doReq(mux, "GET", "/api/ext/catalog/profiles", nil)
	if rr.Code != 200 || !strings.Contains(rr.Body.String(), `"presets"`) {
		t.Fatalf("list profiles: %d %s", rr.Code, rr.Body.String())
	}
	// Create from a builtin preset.
	rr = doReq(mux, "POST", "/api/ext/catalog/profiles", map[string]any{
		"preset": "worker", "name": "worker-curated",
	})
	if rr.Code != 201 {
		t.Fatalf("create: %d %s", rr.Code, rr.Body.String())
	}
	var created struct {
		Profile Profile `json:"profile"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	if created.Profile.ID != 1 || created.Profile.Name != "worker-curated" || len(created.Profile.Tools) == 0 {
		t.Fatalf("unexpected profile: %+v", created.Profile)
	}
	// Update.
	rr = doReq(mux, "PUT", "/api/ext/catalog/profiles/1", map[string]any{
		"tools": []string{"list_assets", "add_finding"}, "skills": []string{"api-recon"},
		"mcp_servers": []string{"browser"},
	})
	if rr.Code != 200 {
		t.Fatalf("update: %d %s", rr.Code, rr.Body.String())
	}
	var updated struct {
		Profile Profile `json:"profile"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &updated)
	if len(updated.Profile.Tools) != 2 || updated.Profile.Name != "worker-curated" {
		t.Fatalf("update result: %+v", updated.Profile)
	}
	// Apply to agent.
	rr = doReq(mux, "POST", "/api/ext/catalog/profiles/1/apply", map[string]any{"agent_key": "worker"})
	if rr.Code != 200 {
		t.Fatalf("apply: %d %s", rr.Code, rr.Body.String())
	}
	var applied struct {
		Applied ApplyResult `json:"applied"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &applied)
	if applied.Applied.ToolsAssigned != 2 || applied.Applied.SkillsAssigned != 1 || applied.Applied.MCPAssigned != 1 {
		t.Fatalf("apply result: %+v", applied.Applied)
	}
	if got := fs.agentTools["worker"]; len(got) != 2 || got[0] != "list_assets" {
		t.Fatalf("fake tools not replaced: %v", got)
	}
	if got := fs.agentSkills["worker"]; len(got) != 1 || got[0] != "api-recon" {
		t.Fatalf("fake skills not replaced: %v", got)
	}
	// Apply without agent key falls back to profile.AgentKey (worker from preset).
	rr = doReq(mux, "POST", "/api/ext/catalog/profiles/1/apply", nil)
	if rr.Code != 200 {
		t.Fatalf("apply default agent: %d %s", rr.Code, rr.Body.String())
	}
	// Get + delete + 404.
	if rr = doReq(mux, "GET", "/api/ext/catalog/profiles/1", nil); rr.Code != 200 {
		t.Fatalf("get: %d", rr.Code)
	}
	if rr = doReq(mux, "DELETE", "/api/ext/catalog/profiles/1", nil); rr.Code != 200 {
		t.Fatalf("delete: %d %s", rr.Code, rr.Body.String())
	}
	if rr = doReq(mux, "GET", "/api/ext/catalog/profiles/1", nil); rr.Code != 404 {
		t.Fatalf("expected 404 after delete, got %d", rr.Code)
	}
	// Validation.
	if rr = doReq(mux, "POST", "/api/ext/catalog/profiles", map[string]any{"preset": "nope"}); rr.Code != 400 {
		t.Fatalf("unknown preset expected 400, got %d", rr.Code)
	}
	if rr = doReq(mux, "POST", "/api/ext/catalog/profiles", map[string]any{"description": "x"}); rr.Code != 400 {
		t.Fatalf("missing name expected 400, got %d", rr.Code)
	}
	if rr = doReq(mux, "POST", "/api/ext/catalog/profiles/99/apply", map[string]any{"agent_key": "worker"}); rr.Code != 404 {
		t.Fatalf("missing profile expected 404, got %d", rr.Code)
	}
}

func TestSkillVisibilityPresetsAndDryRun(t *testing.T) {
	fs := newFakeStore()
	m := &Module{store: fs}
	mux := newTestMux(m)

	rr := doReq(mux, "GET", "/api/ext/catalog/skills/visibility", nil)
	if rr.Code != 200 || !strings.Contains(rr.Body.String(), `"worker"`) || !strings.Contains(rr.Body.String(), `"pentest"`) {
		t.Fatalf("visibility list: %d %s", rr.Code, rr.Body.String())
	}
	// Bulk apply worker preset to two agents.
	rr = doReq(mux, "POST", "/api/ext/catalog/skills/visibility", map[string]any{
		"preset": "worker", "agents": []string{"worker", "pentest"},
	})
	if rr.Code != 200 {
		t.Fatalf("apply preset: %d %s", rr.Code, rr.Body.String())
	}
	var res SkillVisibilityApply
	if err := json.Unmarshal(rr.Body.Bytes(), &res); err != nil {
		t.Fatal(err)
	}
	if len(res.Results) != 2 || !res.Results[0].Applied || !res.Results[1].Applied {
		t.Fatalf("preset results: %+v", res)
	}
	if got := fs.agentSkills["pentest"]; len(got) != 1 || got[0] != "api-recon" {
		t.Fatalf("pentest skills = %v", got)
	}
	// Dry run must not mutate.
	before := fs.presetCalls
	rr = doReq(mux, "POST", "/api/ext/catalog/skills/visibility", map[string]any{
		"preset": "pentest", "agents": []string{"planner"}, "dry_run": true,
	})
	if rr.Code != 200 || fs.presetCalls != before {
		t.Fatalf("dry run mutated store or failed: %d %s", rr.Code, rr.Body.String())
	}
	var dry SkillVisibilityApply
	_ = json.Unmarshal(rr.Body.Bytes(), &dry)
	if !dry.DryRun || len(dry.Results) != 1 || dry.Results[0].AgentID != 2 {
		t.Fatalf("dry run results: %+v", dry)
	}
	// Explicit empty skills list clears visibility.
	rr = doReq(mux, "POST", "/api/ext/catalog/skills/visibility", map[string]any{
		"preset": "worker", "agents": []string{"worker"}, "skills": []string{},
	})
	if rr.Code != 200 {
		t.Fatalf("clear: %d %s", rr.Code, rr.Body.String())
	}
	if got := fs.agentSkills["worker"]; len(got) != 0 {
		t.Fatalf("expected cleared skills, got %v", got)
	}
	// Validation failures.
	if rr = doReq(mux, "POST", "/api/ext/catalog/skills/visibility", map[string]any{"preset": "nope"}); rr.Code != 400 {
		t.Fatalf("unknown preset expected 400, got %d", rr.Code)
	}
	if rr = doReq(mux, "POST", "/api/ext/catalog/skills/visibility", map[string]any{}); rr.Code != 400 {
		t.Fatalf("empty body expected 400, got %d", rr.Code)
	}
}

func TestSkillUsageAndMCPMetrics(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"api-recon", "unused-skill"} {
		if err := os.MkdirAll(filepath.Join(dir, name), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name, "SKILL.md"), []byte("---\nname: "+name+"\n---\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	fs := newFakeStore()
	fs.foundSkills = []SkillUsageRow{{Skill: "api-recon", Calls: 3, Tasks: 2, Agents: []string{"worker"}, Found: true}}
	fs.missing = []SkillUsageRow{{Skill: "ghost", Calls: 1, Found: false}}
	fs.toolUsage = []ToolUsageRow{
		{ToolKey: "list_assets", Calls: 2},
		{ToolKey: "mcp__browser__navigate", Calls: 1},
	}
	fs.tools = []ToolInfo{
		{Key: "add_finding", Desc: "add finding"},
		{Key: "list_assets", Desc: "list assets"},
	}
	fs.mcp = []MCPServerInfo{
		{ID: 7, Name: "browser", Enabled: true, Tools: []MCPToolInfo{
			{ServerID: 7, ServerName: "browser", ToolName: "navigate", RuntimeKey: "mcp__browser__navigate"},
			{ServerID: 7, ServerName: "browser", ToolName: "click", RuntimeKey: "mcp__browser__click"},
		}},
		{ID: 8, Name: "off", Enabled: false, Tools: []MCPToolInfo{}},
	}
	m := &Module{opts: Options{SkillDir: dir}, store: fs}
	mux := newTestMux(m)

	rr := doReq(mux, "GET", "/api/ext/catalog/skills/usage", nil)
	if rr.Code != 200 {
		t.Fatalf("usage: %d %s", rr.Code, rr.Body.String())
	}
	var report SkillUsageReport
	if err := json.Unmarshal(rr.Body.Bytes(), &report); err != nil {
		t.Fatal(err)
	}
	if len(report.Skills) != 1 || report.Skills[0].Calls != 3 {
		t.Fatalf("skills ranking: %+v", report.Skills)
	}
	if len(report.MissingSkills) != 1 || report.MissingSkills[0].Skill != "ghost" {
		t.Fatalf("missing skills: %+v", report.MissingSkills)
	}
	if len(report.NeverUsedSkills) != 1 || report.NeverUsedSkills[0] != "unused-skill" {
		t.Fatalf("never used skills: %+v", report.NeverUsedSkills)
	}
	if len(report.NeverUsedTools) != 1 || report.NeverUsedTools[0].Key != "add_finding" {
		t.Fatalf("never used tools: %+v", report.NeverUsedTools)
	}
	if report.MCPSummary.TotalTools != 2 || report.MCPSummary.UsedTools != 1 || report.MCPSummary.NeverUsedTools != 1 {
		t.Fatalf("mcp summary: %+v", report.MCPSummary)
	}

	rr = doReq(mux, "GET", "/api/ext/catalog/mcp/metrics", nil)
	if rr.Code != 200 {
		t.Fatalf("mcp metrics: %d %s", rr.Code, rr.Body.String())
	}
	var body struct {
		Metrics   MCPMetrics    `json:"metrics"`
		NeverUsed []MCPToolInfo `json:"never_used"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body.Metrics.Servers != 2 || body.Metrics.EnabledServers != 1 || len(body.NeverUsed) != 1 {
		t.Fatalf("metrics body: %+v", body)
	}
	if body.NeverUsed[0].ToolName != "click" || body.NeverUsed[0].RuntimeKey != "mcp__browser__click" {
		t.Fatalf("never used entry: %+v", body.NeverUsed[0])
	}
	if body.Metrics.CoveragePct == nil || *body.Metrics.CoveragePct != 0.5 {
		t.Fatalf("coverage pct: %v", body.Metrics.CoveragePct)
	}
}

func TestModuleLifecycleAndFlagDefaults(t *testing.T) {
	m := NewModule(Options{})
	if m.Name() != "catalog" || len(m.Routes()) == 0 {
		t.Fatalf("module metadata: name=%s routes=%d", m.Name(), len(m.Routes()))
	}
	if err := m.Init(context.Background(), kernel.Deps{}); err == nil {
		t.Fatal("Init without DB should fail")
	}
	settings := map[string]string{}
	cfg := kernel.LoadConfig(memSettings(settings), func(string) string { return "" }, "catalog", "audit")
	if cfg.Enabled || cfg.ModuleEnabled("catalog") || cfg.ModuleEnabled("audit") {
		t.Fatalf("catalog/audit must default OFF: %+v", cfg)
	}
	settings["ext.kernel.enabled"] = "true"
	settings["ext.catalog.enabled"] = "true"
	cfg = kernel.LoadConfig(memSettings(settings), func(string) string { return "" }, "catalog", "audit")
	if !cfg.ModuleEnabled("catalog") || cfg.ModuleEnabled("audit") {
		t.Fatalf("flags not independent: %+v", cfg)
	}
}

type memSettings map[string]string

func (m memSettings) GetSetting(key string) (string, bool, error) {
	v, ok := m[key]
	return v, ok, nil
}
func (m memSettings) SetSetting(key, value string) error {
	m[key] = value
	return nil
}
