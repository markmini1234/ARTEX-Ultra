// Package catalog implements M7: curated MCP/tool/skill profiles (presets),
// bulk skill-visibility presets, usage ranking and MCP "never used" metrics.
//
// Everything is additive and feature-flagged (ext.catalog.enabled, default off).
package catalog

import "time"

// Profile is one curated catalog preset stored in ext_catalog_profiles.
// The lists are allowlists: applying a profile replaces the target agent's
// bindings in the managed dimensions (tools.agents, agent_visibility for MCP,
// agent_skill_visibility).
type Profile struct {
	ID          int64     `json:"id"`
	Name        string    `json:"name"`
	Description string    `json:"description,omitempty"`
	AgentKey    string    `json:"agent_key,omitempty"`
	Tools       []string  `json:"tools"`
	Skills      []string  `json:"skills"`
	MCPServers  []string  `json:"mcp_servers"`
	Enabled     bool      `json:"enabled"`
	CreatedAt   time.Time `json:"created_at,omitempty"`
	UpdatedAt   time.Time `json:"updated_at,omitempty"`
}

// BuiltinPreset is a read-only starting point for a catalog profile.
type BuiltinPreset struct {
	Name        string   `json:"name"`
	Description string   `json:"description"`
	AgentKey    string   `json:"agent_key,omitempty"`
	Tools       []string `json:"tools"`
	Skills      []string `json:"skills"`
	MCPServers  []string `json:"mcp_servers"`
}

// BuiltinPresets returns the curated defaults per agent role. They are only
// templates: applying a preset never mutates the database until an operator
// explicitly creates or applies a profile.
func BuiltinPresets() []BuiltinPreset {
	return []BuiltinPreset{
		{
			Name:        "worker",
			Description: "Focused worker toolset: graph facts/intents, findings and asset lookups.",
			AgentKey:    "worker",
			Tools: []string{
				"graph_overview", "node_detail", "list_facts", "record_fact",
				"add_intent", "add_finding", "list_assets", "insert_assets",
				"list_findings", "get_worker_output",
			},
			Skills: []string{"api-recon"},
		},
		{
			Name:        "planner",
			Description: "Planner toolset: observe graph, manage goals and steer workers.",
			AgentKey:    "planner",
			Tools: []string{
				"graph_overview", "node_detail", "list_facts", "list_findings",
				"add_intent", "list_goals", "prove_goal", "set_goals",
				"set_constraints", "kill_work", "steer_work", "get_worker_output",
				"list_worker_traces", "search_all_worker_traces",
			},
			Skills: []string{},
		},
		{
			Name:        "auto",
			Description: "Autonomous agent preset for asset management and findings.",
			AgentKey:    "auto",
			Tools: []string{
				"add_finding", "insert_assets", "add_company_scope",
				"list_assets", "list_companies", "list_findings",
			},
			Skills:     []string{"api-recon"},
			MCPServers: []string{"browser"},
		},
		{
			Name:        "pentest",
			Description: "Independent pentest agent preset (assets, findings, recon skill).",
			AgentKey:    "pentest",
			Tools: []string{
				"list_assets", "insert_assets", "add_finding", "list_findings",
				"list_companies", "graph_overview",
			},
			Skills:     []string{"api-recon", "playwright-cli"},
			MCPServers: []string{"browser"},
		},
	}
}

// PresetByName resolves a built-in profile preset.
func PresetByName(name string) (BuiltinPreset, bool) {
	for _, p := range BuiltinPresets() {
		if p.Name == name {
			return p, true
		}
	}
	return BuiltinPreset{}, false
}

// Agent is the minimal agent identity used by catalog APIs.
type Agent struct {
	ID      int64  `json:"id"`
	Key     string `json:"key"`
	Name    string `json:"name"`
	Role    string `json:"role"`
	Enabled bool   `json:"enabled"`
}

// AgentCatalogView is an agent's current effective bindings.
type AgentCatalogView struct {
	Agent      Agent    `json:"agent"`
	Tools      []string `json:"tools"`
	Skills     []string `json:"skills"`
	MCPServers []int64  `json:"mcp_servers"`
	MCPNames   []string `json:"mcp_server_names"`
}

// ApplyResult reports what applying a profile changed for one agent.
type ApplyResult struct {
	ProfileID      int64    `json:"profile_id"`
	Profile        string   `json:"profile"`
	AgentKey       string   `json:"agent_key"`
	Tools          []string `json:"tools"`
	Skills         []string `json:"skills"`
	MCPServers     []string `json:"mcp_servers"`
	ToolsAssigned  int      `json:"tools_assigned"`
	SkillsAssigned int      `json:"skills_assigned"`
	MCPAssigned    int      `json:"mcp_servers_assigned"`
}

// SkillPreset is a bulk visibility preset for one or more agent roles.
type SkillPreset struct {
	Name        string   `json:"name"`
	Description string   `json:"description"`
	Agents      []string `json:"agents"`
	Skills      []string `json:"skills"`
}

// BuiltinSkillPresets returns the worker/planner/auto/pentest visibility presets.
func BuiltinSkillPresets() []SkillPreset {
	return []SkillPreset{
		{
			Name:        "worker",
			Description: "Workers get the API recon procedure.",
			Agents:      []string{"worker"},
			Skills:      []string{"api-recon"},
		},
		{
			Name:        "planner",
			Description: "Planner works from the graph without procedure skills.",
			Agents:      []string{"planner"},
			Skills:      []string{},
		},
		{
			Name:        "auto",
			Description: "Auto agent gets recon and browser automation.",
			Agents:      []string{"auto"},
			Skills:      []string{"api-recon", "playwright-cli"},
		},
		{
			Name:        "pentest",
			Description: "Pentest agent gets recon, browser and ScopeSentry procedures.",
			Agents:      []string{"pentest"},
			Skills:      []string{"api-recon", "playwright-cli", "scopesentry"},
		},
	}
}

// SkillPresetByName resolves a built-in skill visibility preset.
func SkillPresetByName(name string) (SkillPreset, bool) {
	for _, p := range BuiltinSkillPresets() {
		if p.Name == name {
			return p, true
		}
	}
	return SkillPreset{}, false
}

// SkillPresetResult is one agent's applied visibility set.
type SkillPresetResult struct {
	AgentKey string   `json:"agent_key"`
	AgentID  int64    `json:"agent_id"`
	Skills   []string `json:"skills"`
	Applied  bool     `json:"applied"`
	Error    string   `json:"error,omitempty"`
}

// SkillVisibilityApply is the response for a bulk preset application.
type SkillVisibilityApply struct {
	Preset  string              `json:"preset"`
	DryRun  bool                `json:"dry_run"`
	Results []SkillPresetResult `json:"results"`
}

// SkillUsageRow is one aggregated skill_usage entry.
type SkillUsageRow struct {
	Skill    string     `json:"skill"`
	Calls    int        `json:"calls"`
	Tasks    int        `json:"tasks"`
	Agents   []string   `json:"agents"`
	LastUsed *time.Time `json:"last_used,omitempty"`
	Found    bool       `json:"found"`
}

// ToolUsageRow is one aggregated tool_usage entry.
type ToolUsageRow struct {
	ToolKey  string     `json:"tool_key"`
	Calls    int        `json:"calls"`
	Agents   []string   `json:"agents"`
	LastUsed *time.Time `json:"last_used,omitempty"`
}

// ToolInfo is one row of the built-in/custom tool catalog.
type ToolInfo struct {
	Key      string   `json:"key"`
	Desc     string   `json:"description"`
	Enabled  bool     `json:"enabled"`
	Agents   []string `json:"agents"`
	Kind     string   `json:"kind"`
	Deferred bool     `json:"deferred"`
	Calls    int      `json:"calls"`
}

// MCPToolInfo is one cached MCP tool.
type MCPToolInfo struct {
	ServerID   int64  `json:"server_id"`
	ServerName string `json:"server_name"`
	ToolName   string `json:"tool_name"`
	RuntimeKey string `json:"runtime_key"`
	Desc       string `json:"description,omitempty"`
	Enabled    bool   `json:"server_enabled"`
	Calls      int    `json:"calls"`
	Used       bool   `json:"used"`
}

// MCPServerInfo is one MCP server with its cached tools.
type MCPServerInfo struct {
	ID      int64         `json:"id"`
	Name    string        `json:"name"`
	Enabled bool          `json:"enabled"`
	Tools   []MCPToolInfo `json:"tools"`
}

// MCPMetrics is the MCP tool catalog metrics + "never used" report.
type MCPMetrics struct {
	Servers        int             `json:"servers"`
	EnabledServers int             `json:"enabled_servers"`
	TotalTools     int             `json:"total_tools"`
	UsedTools      int             `json:"used_tools"`
	NeverUsedTools int             `json:"never_used_tools"`
	CoveragePct    *float64        `json:"coverage_pct"`
	ByServer       []MCPServerStat `json:"by_server"`
	NeverUsed      []MCPToolInfo   `json:"never_used"`
}

// MCPServerStat is per-server usage metrics.
type MCPServerStat struct {
	ID           int64    `json:"id"`
	Name         string   `json:"name"`
	Enabled      bool     `json:"enabled"`
	TotalTools   int      `json:"total_tools"`
	UsedTools    int      `json:"used_tools"`
	NeverUsed    int      `json:"never_used"`
	NeverUsedPct *float64 `json:"never_used_pct"`
}

// SkillUsageReport is the ranking + never-used response for /skills/usage.
type SkillUsageReport struct {
	Skills          []SkillUsageRow `json:"skills"`
	MissingSkills   []SkillUsageRow `json:"missing_skills"`
	Tools           []ToolUsageRow  `json:"tools"`
	AvailableSkills []string        `json:"available_skills"`
	NeverUsedSkills []string        `json:"never_used_skills"`
	NeverUsedTools  []ToolInfo      `json:"never_used_tools"`
	MCPSummary      MCPMetrics      `json:"mcp_summary"`
}
