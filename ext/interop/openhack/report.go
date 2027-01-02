package openhack

import (
	"encoding/json"
	"fmt"
	"strings"
)

// RenderMarkdown renders a concise human triage summary.
func (r *Report) RenderMarkdown() string {
	var b strings.Builder
	b.WriteString("# OpenHack Triage Report\n\n")
	fmt.Fprintf(&b, "- Generated: %s\n", r.GeneratedAt.Format("2006-01-02T15:04:05Z"))
	fmt.Fprintf(&b, "- Engagements: %d\n", len(r.Engagements))
	fmt.Fprintf(&b, "- Occurrences: %d (valid %d, weak-evidence %d, duplicate %d, rejected %d, unproven %d)\n",
		r.Totals.Total, r.Totals.Valid, r.Totals.WeakEvidence, r.Totals.Duplicate, r.Totals.Rejected, r.Totals.Unproven)
	if len(r.Totals.BySeverity) > 0 {
		b.WriteString("- By severity: " + formatCountMap(r.Totals.BySeverity) + "\n")
	}
	if len(r.Warnings) > 0 {
		b.WriteString("\n## Warnings\n\n")
		for _, w := range r.Warnings {
			fmt.Fprintf(&b, "- %s\n", w)
		}
	}

	b.WriteString("\n## Engagements\n\n")
	b.WriteString("| Engagement | Target | Runs | Valid | Weak | Duplicate | Rejected | Unproven | Unique |\n")
	b.WriteString("|---|---|---:|---:|---:|---:|---:|---:|---:|\n")
	for _, e := range r.Engagements {
		fmt.Fprintf(&b, "| %s | %s | %d | %d | %d | %d | %d | %d | %d |\n",
			escapeMarkdown(e.Name), escapeMarkdown(e.TargetURL), len(e.Runs),
			e.Statuses.Valid, e.Statuses.WeakEvidence, e.Statuses.Duplicate,
			e.Statuses.Rejected, e.Statuses.Unproven, e.Unique)
	}

	if len(r.TopFindings) > 0 {
		b.WriteString("\n## Top deduped findings\n\n")
		b.WriteString("| Severity | Status | Class | Title | Endpoint | Runs |\n")
		b.WriteString("|---|---|---|---|---|---:|\n")
		for _, f := range r.TopFindings {
			fmt.Fprintf(&b, "| %s | %s | %s | %s | `%s` | %d |\n",
				f.NormalizedSeverity, f.Status, escapeMarkdown(f.VulnClass),
				escapeMarkdown(f.Title), escapeMarkdown(f.Endpoint), len(f.Runs))
		}
	}

	// Per-engagement run detail.
	for _, e := range r.Engagements {
		fmt.Fprintf(&b, "\n## %s — runs\n\n", e.Name)
		if len(e.Runs) == 0 {
			b.WriteString("_No runs loaded._\n")
		} else {
			b.WriteString("| Run | Findings | Rejected | Unproven | Valid | Weak | Duplicate | Graph nodes/edges |\n")
			b.WriteString("|---|---:|---:|---:|---:|---:|---:|---|\n")
			for _, run := range e.Runs {
				fmt.Fprintf(&b, "| %s | %d | %d | %d | %d | %d | %d | %d/%d |\n",
					escapeMarkdown(run.Run), run.RawCounts[SourceFindings], run.RawCounts[SourceRejected],
					run.RawCounts[SourceUnproven], run.Statuses.Valid, run.Statuses.WeakEvidence,
					run.Statuses.Duplicate, run.Artifacts.GraphNodes, run.Artifacts.GraphEdges)
			}
		}
	}
	return b.String()
}

// RenderScanMarkdown renders the lightweight scan summary.
func (s *ScanSummary) RenderMarkdown() string {
	var b strings.Builder
	b.WriteString("# OpenHack Scan\n\n")
	fmt.Fprintf(&b, "- Engagements: %d, runs: %d, findings: %d, rejected: %d, unproven: %d\n",
		s.Totals["engagements"], s.Totals["runs"], s.Totals["findings"], s.Totals["rejected"], s.Totals["unproven"])
	for _, e := range s.Engagements {
		fmt.Fprintf(&b, "\n## %s (%s)\n\n", e.Name, e.TargetURL)
		for _, r := range e.Runs {
			fmt.Fprintf(&b, "- %s: findings=%d rejected=%d unproven=%d\n", r.Name, r.Findings, r.Rejected, r.Unproven)
		}
	}
	return b.String()
}

// JSON renders the report as indented JSON.
func (r *Report) JSON() ([]byte, error) { return json.MarshalIndent(r, "", "  ") }

func formatCountMap(m map[string]int) string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	// stable order by severity-ish/name
	for i := 0; i < len(keys); i++ {
		for j := i + 1; j < len(keys); j++ {
			if keys[j] < keys[i] {
				keys[i], keys[j] = keys[j], keys[i]
			}
		}
	}
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%s=%d", k, m[k]))
	}
	return strings.Join(parts, ", ")
}

func escapeMarkdown(s string) string {
	s = strings.ReplaceAll(s, "|", "\\|")
	s = strings.ReplaceAll(s, "\n", " ")
	return s
}
