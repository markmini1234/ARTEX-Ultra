package openhack

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode"
)

// EvidenceAssessment records the deterministic evidence checks for a finding.
type EvidenceAssessment struct {
	Complete        bool     `json:"complete"`
	RawRequest      bool     `json:"raw_request"`
	RawResponse     bool     `json:"raw_response"`
	Steps           bool     `json:"steps"`
	Impact          bool     `json:"impact"`
	PoC             bool     `json:"poc"`
	PlaceholderFree bool     `json:"placeholder_free"`
	Score           int      `json:"score"`
	Placeholders    []string `json:"placeholders,omitempty"`
	Issues          []string `json:"issues,omitempty"`
}

// TriagedFinding is one normalized occurrence (canonical or duplicate).
type TriagedFinding struct {
	Key                string             `json:"key"`
	EngagementID       string             `json:"engagement_id"`
	EngagementName     string             `json:"engagement_name"`
	Target             string             `json:"target"`
	Run                string             `json:"run,omitempty"`
	RunPath            string             `json:"run_path,omitempty"`
	SourceList         string             `json:"source_list"`
	FindingID          string             `json:"finding_id,omitempty"`
	Title              string             `json:"title"`
	VulnClass          string             `json:"vulnclass"`
	NormalizedClass    string             `json:"normalized_class"`
	Severity           string             `json:"severity"`
	NormalizedSeverity string             `json:"normalized_severity"`
	Endpoint           string             `json:"endpoint"`
	NormalizedEndpoint string             `json:"normalized_endpoint"`
	Host               string             `json:"host,omitempty"`
	Status             string             `json:"status"`
	StatusReason       string             `json:"status_reason,omitempty"`
	Fingerprint        string             `json:"fingerprint"`
	DuplicateOf        string             `json:"duplicate_of,omitempty"`
	DuplicateCount     int                `json:"duplicate_count,omitempty"`
	Runs               []string           `json:"runs,omitempty"`
	Evidence           EvidenceAssessment `json:"evidence"`
	Validation         string             `json:"validation,omitempty"`
	Confidence         string             `json:"confidence,omitempty"`
	PoCStatus          string             `json:"poc_status,omitempty"`
	// Evidence fields are used by the importer/markdown report.
	Steps             []string `json:"steps,omitempty"`
	RequestEvidence   string   `json:"request_evidence,omitempty"`
	ResponseEvidence  string   `json:"response_evidence,omitempty"`
	Impact            string   `json:"impact,omitempty"`
	ValidationReason  string   `json:"validation_reason,omitempty"`
	ValidatorEvidence string   `json:"validator_evidence,omitempty"`
	CWE               string   `json:"cwe,omitempty"`
	Remediation       string   `json:"remediation,omitempty"`
	PoCScript         string   `json:"poc_script,omitempty"`
	PoCReason         string   `json:"poc_reason,omitempty"`
	PoCStatusRaw      string   `json:"poc_status_raw,omitempty"`
	// Raw preserves the original JSON object for ext_interop_records.
	Raw map[string]any `json:"-"`
}

// StatusCounts aggregates triage statuses and breakdowns.
type StatusCounts struct {
	Total        int            `json:"total"`
	Valid        int            `json:"valid"`
	WeakEvidence int            `json:"weak_evidence"`
	Duplicate    int            `json:"duplicate"`
	Rejected     int            `json:"rejected"`
	Unproven     int            `json:"unproven"`
	BySeverity   map[string]int `json:"by_severity"`
	ByClass      map[string]int `json:"by_class"`
	ByStatus     map[string]int `json:"by_status"`
}

func newStatusCounts() StatusCounts {
	return StatusCounts{BySeverity: map[string]int{}, ByClass: map[string]int{}, ByStatus: map[string]int{}}
}

func (c *StatusCounts) add(f TriagedFinding) {
	c.Total++
	switch f.Status {
	case StatusValid:
		c.Valid++
	case StatusWeakEvidence:
		c.WeakEvidence++
	case StatusDuplicate:
		c.Duplicate++
	case StatusRejected:
		c.Rejected++
	case StatusUnproven:
		c.Unproven++
	}
	c.BySeverity[f.NormalizedSeverity]++
	class := f.NormalizedClass
	if class == "" {
		class = "unclassified"
	}
	c.ByClass[class]++
	c.ByStatus[f.Status]++
}

type OptionalSummary struct {
	GraphNodes  int  `json:"graph_nodes,omitempty"`
	GraphEdges  int  `json:"graph_edges,omitempty"`
	GraphAssets int  `json:"graph_assets,omitempty"`
	EventsCount int  `json:"events_count,omitempty"`
	HasReportMD bool `json:"has_report_md,omitempty"`
	HasRoutesMD bool `json:"has_routes_md,omitempty"`
}

type RunSummary struct {
	Run        string          `json:"run"`
	Path       string          `json:"path,omitempty"`
	StartedAt  string          `json:"started_at,omitempty"`
	FinishedAt string          `json:"finished_at,omitempty"`
	State      string          `json:"state,omitempty"`
	Model      string          `json:"model,omitempty"`
	StopReason string          `json:"stop_reason,omitempty"`
	RawCounts  map[string]int  `json:"raw_counts"`
	Statuses   StatusCounts    `json:"statuses"`
	Artifacts  OptionalSummary `json:"artifacts,omitempty"`
	Warnings   []string        `json:"warnings,omitempty"`
}

type EngagementSummary struct {
	EngagementID string           `json:"engagement_id"`
	Name         string           `json:"name"`
	TargetURL    string           `json:"target_url"`
	Scope        []string         `json:"scope,omitempty"`
	AuthorizedBy string           `json:"authorized_by,omitempty"`
	Runs         []RunSummary     `json:"runs"`
	Statuses     StatusCounts     `json:"statuses"`
	Unique       int              `json:"unique"`
	Duplicates   int              `json:"duplicates"`
	Findings     []TriagedFinding `json:"findings"`
	Warnings     []string         `json:"warnings,omitempty"`
}

// Report is the triage report JSON document.
type Report struct {
	Schema      string              `json:"schema"`
	GeneratedAt time.Time           `json:"generated_at"`
	Totals      StatusCounts        `json:"totals"`
	Engagements []EngagementSummary `json:"engagements"`
	TopFindings []TriagedFinding    `json:"top_findings"`
	Warnings    []string            `json:"warnings,omitempty"`
}

// ScanSummary is the lightweight discovery output for /openhack/scan.
type ScanSummary struct {
	Schema      string           `json:"schema"`
	GeneratedAt time.Time        `json:"generated_at"`
	Engagements []ScanEngagement `json:"engagements"`
	Totals      map[string]int   `json:"totals"`
	Warnings    []string         `json:"warnings,omitempty"`
}

type ScanEngagement struct {
	EngagementID string    `json:"engagement_id"`
	Name         string    `json:"name"`
	TargetURL    string    `json:"target_url"`
	Dir          string    `json:"dir,omitempty"`
	ScopeCount   int       `json:"scope_count"`
	Runs         []ScanRun `json:"runs"`
	Warnings     []string  `json:"warnings,omitempty"`
}

type ScanRun struct {
	Name       string          `json:"name"`
	Path       string          `json:"path"`
	Findings   int             `json:"findings"`
	Rejected   int             `json:"rejected"`
	Unproven   int             `json:"unproven"`
	Artifacts  OptionalSummary `json:"artifacts,omitempty"`
	StartedAt  string          `json:"started_at,omitempty"`
	FinishedAt string          `json:"finished_at,omitempty"`
}

// TriagePaths loads paths and computes the triage report.
func TriagePaths(paths ...string) (*Report, *Dataset, error) {
	ds, err := LoadPaths(paths...)
	if err != nil {
		return nil, nil, err
	}
	return Triage(ds), ds, nil
}

// SummarizeDataset returns the discovery/scan view of a loaded dataset.
func SummarizeDataset(ds *Dataset) *ScanSummary {
	out := &ScanSummary{
		Schema:      "artex.interop.openhack.scan.v1",
		GeneratedAt: time.Now().UTC(),
		Warnings:    append([]string(nil), ds.Warnings...),
		Totals:      map[string]int{},
	}
	for _, eng := range ds.Engagements {
		se := ScanEngagement{
			EngagementID: eng.Key,
			Name:         eng.Info.Name,
			TargetURL:    eng.Info.TargetURL,
			Dir:          eng.Dir,
			ScopeCount:   len(eng.Info.Scope),
			Warnings:     append([]string(nil), eng.Warnings...),
		}
		for _, run := range eng.Runs {
			sr := ScanRun{
				Name: run.Name,
				Path: run.ReportPath,
				Artifacts: OptionalSummary{
					GraphNodes: run.Artifacts.GraphNodes, GraphEdges: run.Artifacts.GraphEdges,
					GraphAssets: run.Artifacts.GraphAssets, EventsCount: run.Artifacts.EventsCount,
					HasReportMD: run.Artifacts.ReportMD != "", HasRoutesMD: run.Artifacts.RoutesMD != "",
				},
				StartedAt: run.Report.StartedAt, FinishedAt: run.Report.FinishedAt,
			}
			if run.Report != nil {
				sr.Findings = len(run.Report.Findings)
				sr.Rejected = len(run.Report.Rejected)
				sr.Unproven = len(run.Report.Unproven)
			}
			se.Runs = append(se.Runs, sr)
			out.Totals["runs"]++
			out.Totals["findings"] += sr.Findings
			out.Totals["rejected"] += sr.Rejected
			out.Totals["unproven"] += sr.Unproven
		}
		out.Totals["engagements"]++
		out.Engagements = append(out.Engagements, se)
	}
	return out
}

// Triage computes normalized statuses, evidence checks and dedupe for a dataset.
func Triage(ds *Dataset) *Report {
	now := time.Now().UTC()
	rep := &Report{
		Schema:      "artex.interop.openhack.triage.v1",
		GeneratedAt: now,
		Totals:      newStatusCounts(),
		Warnings:    append([]string(nil), ds.Warnings...),
	}
	if ds == nil {
		return rep
	}
	for _, eng := range ds.Engagements {
		es := triageEngagement(eng)
		rep.Engagements = append(rep.Engagements, es)
		for _, f := range es.Findings {
			rep.Totals.add(f)
		}
		for _, f := range es.Findings {
			if f.Status != StatusDuplicate {
				rep.TopFindings = append(rep.TopFindings, f)
			}
		}
	}
	sortFindings(rep.TopFindings)
	return rep
}

func triageEngagement(eng *EngagementData) EngagementSummary {
	es := EngagementSummary{
		EngagementID: eng.Key,
		Name:         firstStr(eng.Info.Name, eng.Key),
		TargetURL:    eng.Info.TargetURL,
		Scope:        append([]string(nil), eng.Info.Scope...),
		AuthorizedBy: firstStr(eng.Info.AuthorizedBy, eng.Info.AuthorizationRef),
		Statuses:     newStatusCounts(),
		Findings:     []TriagedFinding{},
		Warnings:     append([]string(nil), eng.Warnings...),
	}
	type occurrence struct {
		f   TriagedFinding
		raw RawFinding
	}
	all := []occurrence{}
	// Deterministic order: runs sorted by loader, source list findings/rejected/unproven, original order.
	for _, run := range eng.Runs {
		runSummary := RunSummary{
			Run:       run.Name,
			Path:      run.ReportPath,
			RawCounts: map[string]int{},
			Statuses:  newStatusCounts(),
			Warnings:  append([]string(nil), run.Warnings...),
			Artifacts: OptionalSummary{
				GraphNodes: run.Artifacts.GraphNodes, GraphEdges: run.Artifacts.GraphEdges,
				GraphAssets: run.Artifacts.GraphAssets, EventsCount: run.Artifacts.EventsCount,
				HasReportMD: run.Artifacts.ReportMD != "", HasRoutesMD: run.Artifacts.RoutesMD != "",
			},
		}
		if run.Report != nil {
			runSummary.StartedAt = run.Report.StartedAt
			runSummary.FinishedAt = run.Report.FinishedAt
			runSummary.State = run.Report.State
			runSummary.Model = run.Report.Model
			runSummary.StopReason = run.Report.StopReason
			lists := []struct {
				name string
				fs   []RawFinding
			}{
				{SourceFindings, run.Report.Findings},
				{SourceRejected, run.Report.Rejected},
				{SourceUnproven, run.Report.Unproven},
			}
			for _, list := range lists {
				runSummary.RawCounts[list.name] = len(list.fs)
				for idx, raw := range list.fs {
					nf, extraWarnings := normalizeFinding(eng, run, list.name, idx, raw)
					all = append(all, occurrence{f: nf, raw: raw})
					runSummary.Warnings = append(runSummary.Warnings, extraWarnings...)
				}
			}
		}
		es.Runs = append(es.Runs, runSummary)
	}

	// Group by fingerprint; choose canonical best occurrence.
	byFP := map[string][]int{}
	for i := range all {
		fp := all[i].f.Fingerprint
		byFP[fp] = append(byFP[fp], i)
	}
	for _, indices := range byFP {
		bestPos := indices[0]
		for _, idx := range indices[1:] {
			if betterOccurrence(all[idx].f, all[bestPos].f) {
				bestPos = idx
			}
		}
		canonicalKey := all[bestPos].f.Key
		runsSeen := map[string]bool{}
		for _, idx := range indices {
			runsSeen[all[idx].f.Run] = true
		}
		runList := make([]string, 0, len(runsSeen))
		for r := range runsSeen {
			if r != "" {
				runList = append(runList, r)
			}
		}
		sort.Strings(runList)
		for _, idx := range indices {
			if idx == bestPos {
				all[idx].f.Runs = runList
				all[idx].f.DuplicateCount = len(indices) - 1
				continue
			}
			dup := all[idx].f
			// Preserve original base status in reason before marking duplicate.
			dup.StatusReason = "duplicate of " + canonicalKey
			if dup.PoCStatus != "" {
				dup.StatusReason += " (original status: " + originalStatus(all[idx].f, all[idx].raw) + ")"
			}
			dup.Status = StatusDuplicate
			dup.DuplicateOf = canonicalKey
			dup.Runs = runList
			dup.DuplicateCount = len(indices) - 1
			all[idx].f = dup
		}
	}

	// Finalize deterministic order and aggregates.
	sort.SliceStable(all, func(i, j int) bool {
		if all[i].f.Run != all[j].f.Run {
			return all[i].f.Run < all[j].f.Run
		}
		return all[i].f.Key < all[j].f.Key
	})
	runIndex := map[string]int{}
	for i, rs := range es.Runs {
		runIndex[rs.Run] = i
	}
	for _, occ := range all {
		es.Findings = append(es.Findings, occ.f)
		es.Statuses.add(occ.f)
		if occ.f.Status != StatusDuplicate {
			es.Unique++
		} else {
			es.Duplicates++
		}
		if ri, ok := runIndex[occ.f.Run]; ok {
			es.Runs[ri].Statuses.add(occ.f)
		}
	}
	sortFindings(es.Findings)
	// Top per engagement is canonical sorted findings; keep JSON compact by
	// leaving es.Findings complete for importers and API consumers.
	return es
}

func originalStatus(f TriagedFinding, raw RawFinding) string {
	if f.SourceList == SourceRejected {
		return StatusRejected
	}
	if f.SourceList == SourceUnproven {
		return StatusUnproven
	}
	if f.Validation == "refuted" || f.Validation == "invalid" {
		return StatusRejected
	}
	if f.Evidence.Complete {
		return StatusValid
	}
	return StatusWeakEvidence
}

func betterOccurrence(a, b TriagedFinding) bool {
	ra, rb := statusRank(a.Status), statusRank(b.Status)
	if ra != rb {
		return ra > rb
	}
	sa, sb := a.Evidence.Score, b.Evidence.Score
	if sa != sb {
		return sa > sb
	}
	// Deterministic tie-breaker: earlier run name/key.
	if a.Run != b.Run {
		return a.Run < b.Run
	}
	return a.Key < b.Key
}

func statusRank(s string) int {
	switch s {
	case StatusValid:
		return 5
	case StatusWeakEvidence:
		return 4
	case StatusRejected:
		return 3
	case StatusUnproven:
		return 2
	case StatusDuplicate:
		return 1
	}
	return 0
}

func severityRank(s string) int {
	switch NormalizeSeverity(s) {
	case "critical":
		return 5
	case "high":
		return 4
	case "medium":
		return 3
	case "low":
		return 2
	case "info":
		return 1
	}
	return 0
}

func sortFindings(fs []TriagedFinding) {
	sort.SliceStable(fs, func(i, j int) bool {
		ri, rj := severityRank(fs[i].NormalizedSeverity), severityRank(fs[j].NormalizedSeverity)
		if ri != rj {
			return ri > rj
		}
		si, sj := statusRank(fs[i].Status), statusRank(fs[j].Status)
		if si != sj {
			return si > sj
		}
		if fs[i].NormalizedEndpoint != fs[j].NormalizedEndpoint {
			return fs[i].NormalizedEndpoint < fs[j].NormalizedEndpoint
		}
		return fs[i].Key < fs[j].Key
	})
}

func normalizeFinding(eng *EngagementData, run *Run, sourceList string, idx int, raw RawFinding) (TriagedFinding, []string) {
	var warnings []string
	target := firstStr(eng.Info.TargetURL, run.Report.TargetURL)
	endpoint := firstStr(raw.Endpoint, target)
	host := firstStr(raw.Host, hostFromEndpoint(endpoint))
	if host == "" {
		host = hostFromEndpoint(target)
	}
	title := firstStr(raw.Title, raw.VulnClass, raw.ID, "untitled finding")
	vulnClass := firstStr(raw.VulnClass, raw.Title)
	normClass := NormalizeVulnClass(vulnClass)
	if normClass == "" {
		normClass = NormalizeVulnClass(title)
	}
	normEndpoint := NormalizeEndpoint(endpoint)
	normSeverity := NormalizeSeverity(raw.Severity)
	if raw.Severity == "" {
		warnings = append(warnings, fmt.Sprintf("finding %s has no severity; defaulting to low", raw.ID))
	}
	evidence := AssessEvidence(raw)
	poCStatus := strings.ToLower(strings.TrimSpace(raw.PoC.Status))
	baseStatus := StatusWeakEvidence
	reason := ""
	switch sourceList {
	case SourceRejected:
		baseStatus = StatusRejected
		reason = firstStr(raw.ValidationReason, raw.PoC.Reason, "listed in report rejected[]")
	case SourceUnproven:
		baseStatus = StatusUnproven
		reason = firstStr(raw.PoC.Reason, raw.ValidationReason, "listed in report unproven[]")
	default:
		val := strings.ToLower(strings.TrimSpace(raw.Validation))
		switch {
		case strings.Contains(val, "refut") || val == "invalid" || val == "false-positive" || val == "false_positive":
			baseStatus = StatusRejected
			reason = firstStr(raw.ValidationReason, "validator refuted finding")
		case evidence.Complete:
			baseStatus = StatusValid
			if strings.Contains(val, "uncertain") || strings.Contains(val, "unconfirmed") {
				reason = "evidence complete; independent validator was uncertain"
			}
		default:
			baseStatus = StatusWeakEvidence
			if len(evidence.Issues) > 0 {
				reason = strings.Join(evidence.Issues, "; ")
			} else {
				reason = "incomplete evidence"
			}
		}
	}
	fp := Fingerprint(eng.Key, normEndpoint, normClass)
	findingID := strings.TrimSpace(raw.ID)
	if findingID == "" {
		findingID = fmt.Sprintf("anon-%d", idx)
	}
	key := fmt.Sprintf("%s/%s/%s/%s", eng.Key, run.Name, sourceList, findingID)
	tf := TriagedFinding{
		Key:                key,
		EngagementID:       eng.Key,
		EngagementName:     firstStr(eng.Info.Name, eng.Key),
		Target:             target,
		Run:                run.Name,
		RunPath:            run.ReportPath,
		SourceList:         sourceList,
		FindingID:          findingID,
		Title:              title,
		VulnClass:          vulnClass,
		NormalizedClass:    normClass,
		Severity:           firstStr(raw.Severity, "low"),
		NormalizedSeverity: normSeverity,
		Endpoint:           endpoint,
		NormalizedEndpoint: normEndpoint,
		Host:               host,
		Status:             baseStatus,
		StatusReason:       reason,
		Fingerprint:        fp,
		Evidence:           evidence,
		Validation:         strings.ToLower(strings.TrimSpace(raw.Validation)),
		Confidence:         raw.Confidence,
		PoCStatus:          poCStatus,
		Steps:              append([]string(nil), raw.Steps...),
		RequestEvidence:    raw.RequestEvidence,
		ResponseEvidence:   raw.ResponseEvidence,
		Impact:             raw.Impact,
		ValidationReason:   raw.ValidationReason,
		ValidatorEvidence:  raw.ValidatorEvidence,
		CWE:                raw.CWE,
		Remediation:        raw.Remediation,
		PoCScript:          raw.PoC.Script,
		PoCReason:          raw.PoC.Reason,
		PoCStatusRaw:       raw.PoC.Status,
		Raw:                raw.Raw,
	}
	return tf, warnings
}

var (
	httpRequestLineRe  = regexp.MustCompile(`(?m)^\s*(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|TRACE|CONNECT)\s+\S+\s+HTTP/\d(?:\.\d)?`)
	httpResponseLineRe = regexp.MustCompile(`(?m)^\s*HTTP/\d(?:\.\d)?\s+\d{3}`)
	placeholderMarkers = []string{
		"<id>", "<session>", "<token>", "<placeholder>", "<placeholder_id>",
		"<redacted>", "placeholder", "redacted", "comece aqui", "replace_me",
		"your_token",
	}
)

// AssessEvidence computes deterministic evidence completeness for a finding.
func AssessEvidence(f RawFinding) EvidenceAssessment {
	ev := EvidenceAssessment{PlaceholderFree: true}
	req := strings.TrimSpace(f.RequestEvidence)
	resp := strings.TrimSpace(f.ResponseEvidence)
	ev.RawRequest = req != "" && httpRequestLineRe.MatchString(req)
	if req == "" {
		ev.Issues = append(ev.Issues, "raw request evidence missing")
	} else if !ev.RawRequest {
		ev.Issues = append(ev.Issues, "raw request evidence is not a complete HTTP request")
	}
	ev.RawResponse = resp != "" && httpResponseLineRe.MatchString(resp)
	if resp == "" {
		ev.Issues = append(ev.Issues, "raw response evidence missing")
	} else if !ev.RawResponse {
		ev.Issues = append(ev.Issues, "raw response evidence is not a complete HTTP response")
	}
	steps := make([]string, 0, len(f.Steps))
	for _, s := range f.Steps {
		if strings.TrimSpace(s) != "" {
			steps = append(steps, strings.TrimSpace(s))
		}
	}
	ev.Steps = len(steps) > 0
	if !ev.Steps {
		ev.Issues = append(ev.Issues, "reproduction steps missing")
	}
	ev.Impact = strings.TrimSpace(f.Impact) != ""
	if !ev.Impact {
		ev.Issues = append(ev.Issues, "impact missing")
	}
	ev.PoC = f.PoC.Present && f.PoC.Proven() && f.PoC.HasProofArtifact()
	if !f.PoC.Present {
		ev.Issues = append(ev.Issues, "poc missing")
	} else if !f.PoC.Proven() {
		status := strings.TrimSpace(f.PoC.Status)
		if status == "" {
			status = "no status"
		}
		ev.Issues = append(ev.Issues, "poc not proven ("+status+")")
	} else if !f.PoC.HasProofArtifact() {
		ev.Issues = append(ev.Issues, "poc has no script or attack/control artifact")
	}

	fields := map[string]string{
		"request":     req,
		"response":    resp,
		"steps":       strings.Join(steps, "\n"),
		"impact":      f.Impact,
		"poc":         firstStr(f.PoC.Script, f.PoC.Attack, f.PoC.Control, f.PoC.Reason),
		"remediation": f.Remediation,
	}
	seen := map[string]bool{}
	for field, text := range fields {
		lower := strings.ToLower(text)
		for _, marker := range placeholderMarkers {
			if strings.Contains(lower, marker) {
				label := strings.ToUpper(strings.Trim(marker, "<>"))
				key := field + ":" + label
				if !seen[key] {
					seen[key] = true
					ev.Placeholders = append(ev.Placeholders, key)
				}
			}
		}
	}
	if len(ev.Placeholders) > 0 {
		ev.PlaceholderFree = false
		ev.Issues = append(ev.Issues, "placeholder/redacted marker in evidence: "+strings.Join(ev.Placeholders, ", "))
	}
	for _, b := range []bool{ev.RawRequest, ev.RawResponse, ev.Steps, ev.Impact, ev.PoC, ev.PlaceholderFree} {
		if b {
			ev.Score++
		}
	}
	ev.Complete = ev.RawRequest && ev.RawResponse && ev.Steps && ev.Impact && ev.PoC && ev.PlaceholderFree
	sort.Strings(ev.Placeholders)
	return ev
}

// NormalizeSeverity maps common OpenHack/other severity labels to a canonical
// lowercase value: critical|high|medium|low|info.
func NormalizeSeverity(s string) string {
	v := strings.ToLower(strings.TrimSpace(s))
	switch v {
	case "crit", "critical", "severe":
		return "critical"
	case "high", "important", "major":
		return "high"
	case "medium", "moderate", "med", "mid":
		return "medium"
	case "low", "minor":
		return "low"
	case "info", "informational", "information", "none", "note":
		return "info"
	}
	if strings.Contains(v, "critical") {
		return "critical"
	}
	if strings.Contains(v, "high") {
		return "high"
	}
	if strings.Contains(v, "medium") || strings.Contains(v, "moderate") {
		return "medium"
	}
	if strings.Contains(v, "info") {
		return "info"
	}
	if v == "" {
		return "low"
	}
	return "low"
}

// ArtexSeverity maps a normalized severity to the ARTEX findings whitelist
// (critical|high|medium|low). Informational findings collapse to low.
func ArtexSeverity(s string) string {
	switch NormalizeSeverity(s) {
	case "critical":
		return "critical"
	case "high":
		return "high"
	case "medium":
		return "medium"
	default:
		return "low"
	}
}

// NormalizeVulnClass canonicalizes a vulnerability class for dedupe keys.
func NormalizeVulnClass(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	// Drop common trailing CWE annotations for grouping.
	if i := strings.Index(s, "(cwe-"); i > 0 {
		s = s[:i]
	}
	var b strings.Builder
	lastSep := true
	for _, r := range s {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			b.WriteRune(r)
			lastSep = false
		} else if !lastSep {
			b.WriteByte(' ')
			lastSep = true
		}
	}
	return strings.TrimSpace(b.String())
}

// NormalizeEndpoint lowercases the scheme/host, strips fragments and trailing
// slashes, and preserves the path/query for route-level dedupe.
func NormalizeEndpoint(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err == nil && (u.Scheme != "" || u.Host != "") {
		scheme := strings.ToLower(u.Scheme)
		host := strings.ToLower(u.Host)
		if (scheme == "http" && strings.HasSuffix(host, ":80")) ||
			(scheme == "https" && strings.HasSuffix(host, ":443")) {
			host = strings.TrimSuffix(strings.TrimSuffix(host, ":80"), ":443")
		}
		path := u.EscapedPath()
		if path == "" {
			path = "/"
		}
		path = strings.TrimSuffix(path, "/")
		if path == "" {
			path = "/"
		}
		res := host + path
		if u.RawQuery != "" {
			res += "?" + u.RawQuery
		}
		if scheme != "" {
			res = scheme + "://" + res
		}
		return res
	}
	if i := strings.IndexByte(raw, '#'); i >= 0 {
		raw = raw[:i]
	}
	raw = strings.TrimSuffix(strings.TrimSpace(raw), "/")
	if raw == "" {
		return "/"
	}
	return strings.ToLower(raw)
}

func hostFromEndpoint(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	host := strings.ToLower(u.Hostname())
	return strings.TrimPrefix(host, "*.")
}

// Fingerprint is the dedupe key: engagement + normalized endpoint + normalized
// vulnclass (or title when class is absent).
func Fingerprint(engagementKey, normEndpoint, normClass string) string {
	h := sha256.Sum256([]byte(strings.ToLower(engagementKey) + "|" + normEndpoint + "|" + normClass))
	return "sha256:" + hex.EncodeToString(h[:])
}

// Slug creates a lowercase ASCII slug suitable for company nkeys and keys.
func Slug(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	var b strings.Builder
	lastDash := true
	for _, r := range s {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			b.WriteRune(r)
			lastDash = false
		} else if !lastDash {
			b.WriteByte('-')
			lastDash = true
		}
	}
	out := strings.Trim(b.String(), "-")
	if out == "" {
		return "item"
	}
	return out
}

// ValidFindingMarkdown renders the ARTEX finding report with raw evidence,
// reproduction steps, impact and PoC details.
func ValidFindingMarkdown(f TriagedFinding) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# %s\n\n", firstStr(f.Title, f.VulnClass, f.FindingID))
	fmt.Fprintf(&b, "- **Source:** OpenHack %s (%s)\n", f.FindingID, f.SourceList)
	fmt.Fprintf(&b, "- **Engagement:** %s (%s)\n", f.EngagementName, f.EngagementID)
	fmt.Fprintf(&b, "- **Run:** %s\n", f.Run)
	fmt.Fprintf(&b, "- **Severity:** %s\n", f.NormalizedSeverity)
	fmt.Fprintf(&b, "- **Class:** %s\n", f.VulnClass)
	if f.CWE != "" {
		fmt.Fprintf(&b, "- **CWE:** %s\n", f.CWE)
	}
	fmt.Fprintf(&b, "- **Endpoint:** `%s`\n", f.Endpoint)
	fmt.Fprintf(&b, "- **Triage status:** %s\n", f.Status)
	fmt.Fprintf(&b, "- **Fingerprint:** `%s`\n", f.Fingerprint)
	if f.Validation != "" {
		fmt.Fprintf(&b, "- **Validation:** %s\n", f.Validation)
	}
	if f.ValidationReason != "" {
		fmt.Fprintf(&b, "\n**Validation reason**\n\n%s\n", f.ValidationReason)
	}
	if f.StatusReason != "" {
		fmt.Fprintf(&b, "\n**Triage reason**\n\n%s\n", f.StatusReason)
	}
	if f.Impact != "" {
		fmt.Fprintf(&b, "\n## Impact\n\n%s\n", f.Impact)
	}
	if len(f.Steps) > 0 {
		b.WriteString("\n## Steps to reproduce\n\n")
		for i, s := range f.Steps {
			fmt.Fprintf(&b, "%d. %s\n", i+1, s)
		}
	}
	if f.RequestEvidence != "" {
		fmt.Fprintf(&b, "\n## Request\n\n```http\n%s\n```\n", strings.TrimRight(f.RequestEvidence, "\n"))
	}
	if f.ResponseEvidence != "" {
		fmt.Fprintf(&b, "\n## Response\n\n```http\n%s\n```\n", strings.TrimRight(f.ResponseEvidence, "\n"))
	}
	if f.PoCScript != "" || f.PoCReason != "" || f.PoCStatusRaw != "" {
		b.WriteString("\n## Proof of Concept\n\n")
		if f.PoCStatusRaw != "" {
			fmt.Fprintf(&b, "- **Status:** %s\n", f.PoCStatusRaw)
		}
		if f.PoCReason != "" {
			fmt.Fprintf(&b, "- **Reason:** %s\n", f.PoCReason)
		}
		if f.PoCScript != "" {
			fmt.Fprintf(&b, "\n```python\n%s\n```\n", strings.TrimRight(f.PoCScript, "\n"))
		}
	}
	if f.Remediation != "" {
		fmt.Fprintf(&b, "\n## Remediation\n\n%s\n", f.Remediation)
	}
	return b.String()
}

// MarshalJSON keeps the raw map out of normal JSON output; already excluded by
// json:"-" but this comment documents the deliberate compact representation.
var _ = json.Marshal
