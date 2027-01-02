// Package openhack loads, triages and imports OpenHack engagement output into
// ARTEX. It is deliberately independent of the HTTP kernel and PostgreSQL so
// the triage engine can run as a pure library/CLI (--dry-run) and the importer
// can be tested with SQL fakes.
package openhack

import (
	"encoding/json"
	"strings"
)

// Triage statuses for normalized findings.
const (
	StatusValid        = "valid"
	StatusWeakEvidence = "weak-evidence"
	StatusDuplicate    = "duplicate"
	StatusRejected     = "rejected"
	StatusUnproven     = "unproven"
)

// Source lists in an OpenHack report.
const (
	SourceFindings = "findings"
	SourceRejected = "rejected"
	SourceUnproven = "unproven"
)

// EngagementInfo is normalized metadata from either engagement.json (camelCase)
// or report.json's "engagement" object (snake_case).
type EngagementInfo struct {
	ID               string         `json:"id"`
	Name             string         `json:"name"`
	Description      string         `json:"description,omitempty"`
	TargetURL        string         `json:"target_url"`
	Scope            []string       `json:"scope"`
	AuthorizedBy     string         `json:"authorized_by,omitempty"`
	AuthorizationRef string         `json:"authorization_reference,omitempty"`
	Rules            map[string]any `json:"rules,omitempty"`
	CreatedAt        string         `json:"created_at,omitempty"`
	UpdatedAt        string         `json:"updated_at,omitempty"`
}

// PoCInfo is the normalized proof-of-concept block of an OpenHack finding.
type PoCInfo struct {
	Present bool   `json:"present"`
	Status  string `json:"status,omitempty"`
	Reason  string `json:"reason,omitempty"`
	Script  string `json:"script,omitempty"`
	Attack  string `json:"attack,omitempty"`
	Control string `json:"control,omitempty"`
	Marker  string `json:"marker,omitempty"`
}

// Proven reports whether the PoC claims a positive demonstration.
func (p PoCInfo) Proven() bool {
	s := strings.ToLower(strings.TrimSpace(p.Status))
	switch s {
	case "proven", "confirmed", "passed", "success", "poc-confirmed":
		return true
	}
	if s == "" {
		// Legacy/simple PoCs sometimes carry only a script; accept them as a
		// proof only when the script itself carries the POC-CONFIRMED marker.
		return strings.Contains(strings.ToUpper(p.Script), "POC-CONFIRMED")
	}
	return false
}

// HasProofArtifact reports whether a proven PoC also includes a script or
// attack/control commands rather than only a status string.
func (p PoCInfo) HasProofArtifact() bool {
	return strings.TrimSpace(p.Script) != "" ||
		strings.TrimSpace(p.Attack) != "" ||
		strings.TrimSpace(p.Control) != "" ||
		strings.TrimSpace(p.Marker) != ""
}

// RawFinding is a tolerant representation of one OpenHack finding/rejected/
// unproven item. Field aliases (affected_endpoint, demonstrated_impact, etc.)
// are normalized during UnmarshalJSON.
type RawFinding struct {
	ID                string         `json:"id"`
	Title             string         `json:"title"`
	VulnClass         string         `json:"vulnerability_class"`
	Endpoint          string         `json:"endpoint"`
	Host              string         `json:"host,omitempty"`
	Steps             []string       `json:"steps,omitempty"`
	RequestEvidence   string         `json:"request_evidence,omitempty"`
	ResponseEvidence  string         `json:"response_evidence,omitempty"`
	Impact            string         `json:"impact,omitempty"`
	Confidence        string         `json:"confidence,omitempty"`
	Validation        string         `json:"validation,omitempty"`
	ValidationReason  string         `json:"validation_reason,omitempty"`
	ValidatorEvidence string         `json:"validator_evidence,omitempty"`
	Severity          string         `json:"severity,omitempty"`
	CWE               string         `json:"cwe,omitempty"`
	Remediation       string         `json:"remediation,omitempty"`
	PoC               PoCInfo        `json:"poc"`
	Raw               map[string]any `json:"-"`
}

// UnmarshalJSON accepts the varying OpenHack finding schemas.
func (r *RawFinding) UnmarshalJSON(data []byte) error {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(data, &m); err != nil {
		return err
	}
	// Best-effort raw map (never fatal).
	var raw map[string]any
	if json.Unmarshal(data, &raw) == nil {
		r.Raw = raw
	}
	r.ID = firstStr(rawString(m["id"]), rawString(m["finding_id"]))
	r.Title = firstStr(rawString(m["title"]), rawString(m["name"]))
	r.VulnClass = firstStr(
		rawString(m["vulnerability_class"]), rawString(m["vulnclass"]),
		rawString(m["vuln_type"]), rawString(m["class"]), rawString(m["category"]),
	)
	r.Endpoint = firstStr(
		rawString(m["endpoint"]), rawString(m["affected_endpoint"]),
		rawString(m["url"]), rawString(m["route"]),
	)
	r.Host = rawString(m["host"])
	r.Steps = rawStringList(m["steps"])
	if len(r.Steps) == 0 {
		r.Steps = rawStringList(m["reproduction_steps"])
	}
	if len(r.Steps) == 0 {
		r.Steps = rawStringList(m["repro_steps"])
	}
	r.RequestEvidence = firstStr(
		rawString(m["request_evidence"]), rawString(m["raw_request"]),
		rawString(m["raw_http_request"]), rawString(m["request"]),
	)
	r.ResponseEvidence = firstStr(
		rawString(m["response_evidence"]), rawString(m["raw_response"]),
		rawString(m["raw_http_response"]), rawString(m["response"]),
	)
	r.Impact = firstStr(
		rawString(m["impact"]), rawString(m["demonstrated_impact"]),
		rawString(m["impact_summary"]),
	)
	r.Confidence = rawString(m["confidence"])
	r.Validation = rawString(m["validation"])
	r.ValidationReason = rawString(m["validation_reason"])
	r.ValidatorEvidence = rawString(m["validator_evidence"])
	r.Severity = rawString(m["severity"])
	r.CWE = firstStr(rawString(m["cwe"]), rawString(m["cwe_id"]))
	r.Remediation = rawString(m["remediation"])
	r.PoC = parsePoC(m["poc"])
	return nil
}

func parsePoC(raw json.RawMessage) PoCInfo {
	if len(raw) == 0 || string(raw) == "null" {
		return PoCInfo{}
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		trimmed := strings.TrimSpace(s)
		if trimmed == "" {
			return PoCInfo{}
		}
		var obj map[string]json.RawMessage
		if strings.HasPrefix(trimmed, "{") && json.Unmarshal([]byte(trimmed), &obj) == nil {
			return parsePoCMap(obj)
		}
		return PoCInfo{Present: true, Reason: trimmed}
	}
	var obj map[string]json.RawMessage
	if json.Unmarshal(raw, &obj) != nil {
		return PoCInfo{Present: true}
	}
	return parsePoCMap(obj)
}

func parsePoCMap(obj map[string]json.RawMessage) PoCInfo {
	p := PoCInfo{
		Present: true,
		Status:  rawString(obj["status"]),
		Reason:  firstStr(rawString(obj["reason"]), rawString(obj["summary"])),
		Script:  firstStr(rawString(obj["script"]), rawString(obj["poc_script"])),
		Attack:  rawString(obj["attack"]),
		Control: rawString(obj["control"]),
		Marker:  rawString(obj["marker"]),
	}
	if p.Script == "" {
		var attackObj map[string]json.RawMessage
		if a := obj["attack"]; len(a) > 0 && json.Unmarshal(a, &attackObj) == nil {
			p.Attack = firstStr(p.Attack, rawString(attackObj["script"]), rawString(attackObj["command"]))
		}
		var controlObj map[string]json.RawMessage
		if c := obj["control"]; len(c) > 0 && json.Unmarshal(c, &controlObj) == nil {
			p.Control = firstStr(p.Control, rawString(controlObj["script"]), rawString(controlObj["command"]))
		}
	}
	return p
}

func rawString(raw json.RawMessage) string {
	if len(raw) == 0 || string(raw) == "null" {
		return ""
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return strings.TrimSpace(s)
	}
	var n json.Number
	if json.Unmarshal(raw, &n) == nil {
		return n.String()
	}
	var b bool
	if json.Unmarshal(raw, &b) == nil {
		if b {
			return "true"
		}
		return "false"
	}
	return ""
}

func rawStringList(raw json.RawMessage) []string {
	if len(raw) == 0 || string(raw) == "null" {
		return nil
	}
	var arr []string
	if json.Unmarshal(raw, &arr) == nil {
		out := make([]string, 0, len(arr))
		for _, s := range arr {
			if s = strings.TrimSpace(s); s != "" {
				out = append(out, s)
			}
		}
		return out
	}
	var single string
	if json.Unmarshal(raw, &single) == nil {
		single = strings.TrimSpace(single)
		if single == "" {
			return nil
		}
		var nested []string
		if strings.HasPrefix(single, "[") && json.Unmarshal([]byte(single), &nested) == nil {
			return rawStringList(json.RawMessage(single))
		}
		return []string{single}
	}
	var objs []map[string]any
	if json.Unmarshal(raw, &objs) == nil {
		var out []string
		for _, o := range objs {
			for _, k := range []string{"step", "text", "description", "summary"} {
				if s, ok := o[k].(string); ok && strings.TrimSpace(s) != "" {
					out = append(out, strings.TrimSpace(s))
					break
				}
			}
		}
		return out
	}
	return nil
}

func firstStr(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// RunReport is the subset of a run's report.json used by ARTEX.
type RunReport struct {
	Schema     string         `json:"schema"`
	TargetURL  string         `json:"target_url"`
	StartedAt  string         `json:"started_at"`
	FinishedAt string         `json:"finished_at"`
	State      string         `json:"state"`
	Model      string         `json:"model"`
	StopReason string         `json:"stop_reason"`
	Engagement EngagementInfo `json:"engagement"`
	Findings   []RawFinding   `json:"findings"`
	Rejected   []RawFinding   `json:"rejected"`
	Unproven   []RawFinding   `json:"unproven"`
	Raw        map[string]any `json:"-"`
}

// UnmarshalJSON normalizes engagement metadata and target_url aliases.
func (r *RunReport) UnmarshalJSON(data []byte) error {
	type alias RunReport
	aux := struct {
		*alias
		RawEngagement json.RawMessage `json:"engagement"`
	}{alias: (*alias)(r)}
	if err := json.Unmarshal(data, &aux); err != nil {
		return err
	}
	if len(aux.RawEngagement) > 0 && string(aux.RawEngagement) != "null" {
		info, err := parseEngagementBytes(aux.RawEngagement)
		if err == nil {
			r.Engagement = info
		}
	}
	var raw map[string]any
	if json.Unmarshal(data, &raw) == nil {
		r.Raw = raw
	}
	return nil
}

func parseEngagementBytes(data []byte) (EngagementInfo, error) {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(data, &m); err != nil {
		return EngagementInfo{}, err
	}
	info := EngagementInfo{
		ID:          firstStr(rawString(m["id"]), rawString(m["engagement_id"])),
		Name:        firstStr(rawString(m["name"]), rawString(m["engagement_name"]), rawString(m["title"])),
		Description: rawString(m["description"]),
		TargetURL:   firstStr(rawString(m["targetUrl"]), rawString(m["target_url"]), rawString(m["target"])),
		CreatedAt:   firstStr(rawString(m["createdAt"]), rawString(m["created_at"])),
		UpdatedAt:   firstStr(rawString(m["updatedAt"]), rawString(m["updated_at"])),
	}
	// Scope: JSON array of strings.
	if raw, ok := m["scope"]; ok {
		var scope []string
		if json.Unmarshal(raw, &scope) == nil {
			for _, s := range scope {
				if s = strings.TrimSpace(s); s != "" {
					info.Scope = append(info.Scope, s)
				}
			}
		}
	}
	// Authorization can be an object or string.
	if raw, ok := m["authorization"]; ok {
		var obj map[string]json.RawMessage
		if json.Unmarshal(raw, &obj) == nil {
			info.AuthorizedBy = firstStr(rawString(obj["authorizedBy"]), rawString(obj["authorized_by"]))
			info.AuthorizationRef = firstStr(rawString(obj["reference"]), rawString(obj["ref"]))
		} else {
			info.AuthorizedBy = rawString(raw)
		}
	}
	if raw, ok := m["rules"]; ok {
		var rules map[string]any
		if json.Unmarshal(raw, &rules) == nil {
			info.Rules = rules
		}
	}
	return info, nil
}

// OptionalArtifacts captures optional OpenHack run artifacts.
type OptionalArtifacts struct {
	GraphPath    string `json:"graph_path,omitempty"`
	GraphNodes   int    `json:"graph_nodes,omitempty"`
	GraphEdges   int    `json:"graph_edges,omitempty"`
	GraphAssets  int    `json:"graph_assets,omitempty"`
	EventsPath   string `json:"events_path,omitempty"`
	EventsCount  int    `json:"events_count,omitempty"`
	ReportMDPath string `json:"report_md_path,omitempty"`
	ReportMD     string `json:"-"`
	RoutesMDPath string `json:"routes_md_path,omitempty"`
	RoutesMD     string `json:"-"`
}

// Run is one OpenHack run directory or standalone report file.
type Run struct {
	Name       string            `json:"name"`
	Dir        string            `json:"dir,omitempty"`
	ReportPath string            `json:"report_path"`
	Report     *RunReport        `json:"report"`
	Artifacts  OptionalArtifacts `json:"artifacts"`
	Warnings   []string          `json:"warnings,omitempty"`
}

// EngagementData is one engagement with its runs.
type EngagementData struct {
	Key      string         `json:"key"`
	Info     EngagementInfo `json:"info"`
	Dir      string         `json:"dir,omitempty"`
	Runs     []*Run         `json:"runs"`
	Warnings []string       `json:"warnings,omitempty"`
}

// Dataset is the loaded multi-engagement input.
type Dataset struct {
	Engagements []*EngagementData `json:"engagements"`
	Warnings    []string          `json:"warnings,omitempty"`
}
