package catalog

import (
	"os"
	"sort"
	"strings"
)

// ListSkillDirs lists skill directory names under skillDir containing SKILL.md.
func ListSkillDirs(skillDir string) []string {
	if strings.TrimSpace(skillDir) == "" {
		return []string{}
	}
	entries, err := os.ReadDir(skillDir)
	if err != nil {
		return []string{}
	}
	out := []string{}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		if _, err := os.Stat(skillDir + "/" + e.Name() + "/SKILL.md"); err == nil {
			out = append(out, e.Name())
		}
	}
	sort.Strings(out)
	return out
}

// MCPMetricsFromCatalog computes tool-catalog usage metrics and the never-used
// report from the MCP catalog + tool_usage counts.
func MCPMetricsFromCatalog(cat []MCPServerInfo, usage []ToolUsageRow) MCPMetrics {
	counts := map[string]int{}
	for _, u := range usage {
		counts[u.ToolKey] = u.Calls
	}
	m := MCPMetrics{
		Servers:   len(cat),
		ByServer:  []MCPServerStat{},
		NeverUsed: []MCPToolInfo{},
	}
	for _, srv := range cat {
		if srv.Enabled {
			m.EnabledServers++
		}
		stat := MCPServerStat{ID: srv.ID, Name: srv.Name, Enabled: srv.Enabled}
		for _, t := range srv.Tools {
			m.TotalTools++
			stat.TotalTools++
			calls := counts[t.RuntimeKey]
			if calls == 0 {
				// Some harnesses log the bare tool name; accept that too.
				calls = counts[t.ToolName]
			}
			t.Calls = calls
			t.Used = calls > 0
			if t.Used {
				m.UsedTools++
				stat.UsedTools++
			} else {
				stat.NeverUsed++
				m.NeverUsed = append(m.NeverUsed, t)
			}
		}
		if stat.TotalTools > 0 {
			pct := float64(stat.NeverUsed) / float64(stat.TotalTools)
			stat.NeverUsedPct = &pct
		}
		m.ByServer = append(m.ByServer, stat)
	}
	m.NeverUsedTools = len(m.NeverUsed)
	if m.TotalTools > 0 {
		pct := float64(m.UsedTools) / float64(m.TotalTools)
		m.CoveragePct = &pct
	}
	sort.SliceStable(m.NeverUsed, func(i, j int) bool {
		if m.NeverUsed[i].ServerName != m.NeverUsed[j].ServerName {
			return m.NeverUsed[i].ServerName < m.NeverUsed[j].ServerName
		}
		return m.NeverUsed[i].ToolName < m.NeverUsed[j].ToolName
	})
	return m
}

// BuildSkillUsageReport merges usage ledgers, tool catalog, available skill
// directories and MCP catalog into the response for /skills/usage.
func BuildSkillUsageReport(skillDir string, skills, missing []SkillUsageRow, toolsUsage []ToolUsageRow, tools []ToolInfo, mcp []MCPServerInfo) SkillUsageReport {
	usageByTool := map[string]int{}
	for _, u := range toolsUsage {
		usageByTool[u.ToolKey] = u.Calls
	}
	for i := range tools {
		tools[i].Calls = usageByTool[tools[i].Key]
	}
	report := SkillUsageReport{
		Skills:          skills,
		MissingSkills:   missing,
		Tools:           toolsUsage,
		AvailableSkills: []string{},
		NeverUsedSkills: []string{},
		NeverUsedTools:  []ToolInfo{},
	}
	if report.Skills == nil {
		report.Skills = []SkillUsageRow{}
	}
	if report.MissingSkills == nil {
		report.MissingSkills = []SkillUsageRow{}
	}
	if report.Tools == nil {
		report.Tools = []ToolUsageRow{}
	}
	// Available skills = on-disk skills + any skill seen in visibility/usage.
	avail := map[string]bool{}
	for _, s := range ListSkillDirs(skillDir) {
		avail[s] = true
	}
	for _, s := range skills {
		avail[s.Skill] = true
	}
	usedSkills := map[string]bool{}
	for _, s := range skills {
		usedSkills[s.Skill] = true
	}
	for name := range avail {
		report.AvailableSkills = append(report.AvailableSkills, name)
		if !usedSkills[name] {
			report.NeverUsedSkills = append(report.NeverUsedSkills, name)
		}
	}
	sort.Strings(report.AvailableSkills)
	sort.Strings(report.NeverUsedSkills)
	for _, t := range tools {
		if t.Calls == 0 {
			report.NeverUsedTools = append(report.NeverUsedTools, t)
		}
	}
	report.MCPSummary = MCPMetricsFromCatalog(mcp, toolsUsage)
	return report
}
