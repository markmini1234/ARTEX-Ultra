package verify

import (
	"fmt"
	"strings"
)

// Finding evidence statuses (mirror db finding triage states relevant to the gate).
const (
	FindingStatusPending   = "pending"
	FindingStatusDraft     = "draft"
	FindingStatusConfirmed = "confirmed"
)

// FindingEvidence is the evidence bundle checked for a finding. Structured fields
// come from ext_graph_finding_evidence, falling back to the finding row.
type FindingEvidence struct {
	ID                int64  `json:"id"`
	TaskID            int64  `json:"task_id,omitempty"`
	VulnClass         string `json:"vulnclass,omitempty"`
	Title             string `json:"title,omitempty"`
	Status            string `json:"status"`
	Summary           string `json:"summary,omitempty"`
	Evidence          string `json:"evidence,omitempty"`
	RawHTTPRequest    string `json:"raw_http_request,omitempty"`
	RawHTTPResponse   string `json:"raw_http_response,omitempty"`
	Impact            string `json:"impact,omitempty"`
	PoCAttack         string `json:"poc_attack,omitempty"`
	PoCControl        string `json:"poc_control,omitempty"`
	PoCAttackRuns     int    `json:"poc_attack_runs,omitempty"`
	PoCControlRuns    int    `json:"poc_control_runs,omitempty"`
	PoCScript         string `json:"poc_script,omitempty"`
	ReproductionSteps string `json:"reproduction_steps,omitempty"`
}

// EvidencePolicy configures the finding evidence requirements. All strict checks
// default ON; Allow* class lists are the explicit configurable escapes.
type EvidencePolicy struct {
	RequireFindingsEvidence bool `json:"require_findings_evidence"`
	RequireRawHTTP          bool `json:"require_raw_http"`
	RequireImpact           bool `json:"require_impact"`
	RequirePoC              bool `json:"require_poc"`
	RequireControl          bool `json:"require_control"`
	RequireDoubleRun        bool `json:"require_double_run"`
	RequireReproduction     bool `json:"require_reproduction"`
	MinImpactLen            int  `json:"min_impact_len"`
	RejectPlaceholders      bool `json:"reject_placeholders"`

	AllowClassesWithoutRawHTTP   []string `json:"allow_classes_without_raw_http,omitempty"`
	AllowClassesWithoutPoC       []string `json:"allow_classes_without_poc,omitempty"`
	AllowClassesWithoutControl   []string `json:"allow_classes_without_control,omitempty"`
	AllowClassesWithoutDoubleRun []string `json:"allow_classes_without_double_run,omitempty"`
}

// DefaultEvidencePolicy is the strict POC-STRICT-aligned default.
func DefaultEvidencePolicy() EvidencePolicy {
	return EvidencePolicy{
		RequireFindingsEvidence: true,
		RequireRawHTTP:          true,
		RequireImpact:           true,
		RequirePoC:              true,
		RequireControl:          true,
		RequireDoubleRun:        true,
		RequireReproduction:     true,
		MinImpactLen:            12,
		RejectPlaceholders:      true,
	}
}

// FindingVerdict is the per-finding evidence gate outcome.
type FindingVerdict struct {
	FindingID       int64    `json:"finding_id"`
	Status          string   `json:"status"`
	EffectiveStatus string   `json:"effective_status"`
	OK              bool     `json:"ok"`
	Missing         []string `json:"missing,omitempty"`
	Reasons         []string `json:"reasons,omitempty"`
}

var placeholderMarkers = []string{
	"<id>", "<session>", "<token>", "<placeholder>", "placeholder",
	"redacted", "comece aqui", "your_token", "xxxxxx",
}

// HasPlaceholder reports whether text contains an obvious placeholder marker.
func HasPlaceholder(text string) bool {
	low := strings.ToLower(text)
	for _, m := range placeholderMarkers {
		if strings.Contains(low, m) {
			return true
		}
	}
	return false
}

func classAllowed(class string, allow []string) bool {
	class = strings.ToLower(strings.TrimSpace(class))
	for _, a := range allow {
		if strings.ToLower(strings.TrimSpace(a)) == class && class != "" {
			return true
		}
	}
	return false
}

// ValidateRawHTTP checks that req/resp look like raw HTTP messages.
func ValidateRawHTTP(req, resp string) (bool, string) {
	req = strings.TrimSpace(req)
	resp = strings.TrimSpace(resp)
	if req == "" {
		return false, "missing raw HTTP request"
	}
	if resp == "" {
		return false, "missing raw HTTP response"
	}
	if !strings.Contains(req, "HTTP/") {
		return false, "raw HTTP request lacks an HTTP request line"
	}
	if !strings.HasPrefix(resp, "HTTP/") && !strings.Contains(resp, "\nHTTP/") {
		return false, "raw HTTP response lacks an HTTP status line"
	}
	return true, ""
}

// EvaluateFinding checks one finding against the evidence policy. The effective
// status downgrades a non-compliant confirmed finding to pending (draft rule).
func EvaluateFinding(f FindingEvidence, p EvidencePolicy) FindingVerdict {
	status := strings.ToLower(strings.TrimSpace(f.Status))
	if status == "" {
		status = FindingStatusPending
	}
	v := FindingVerdict{FindingID: f.ID, Status: status, EffectiveStatus: status}
	class := f.VulnClass
	blocked := func(field, msg string) {
		v.Missing = append(v.Missing, field)
		v.Reasons = append(v.Reasons, msg)
	}
	if p.RejectPlaceholders {
		for _, pair := range []struct{ field, val string }{
			{"raw_http_request", f.RawHTTPRequest}, {"raw_http_response", f.RawHTTPResponse},
			{"impact", f.Impact}, {"poc_attack", f.PoCAttack}, {"poc_control", f.PoCControl},
			{"poc_script", f.PoCScript}, {"reproduction_steps", f.ReproductionSteps},
		} {
			if pair.val != "" && HasPlaceholder(pair.val) {
				blocked(pair.field, fmt.Sprintf("%s contains a placeholder marker", pair.field))
			}
		}
	}
	if p.RequireRawHTTP && !classAllowed(class, p.AllowClassesWithoutRawHTTP) {
		if ok, msg := ValidateRawHTTP(f.RawHTTPRequest, f.RawHTTPResponse); !ok {
			blocked("raw_http", msg)
		}
	}
	if p.RequireImpact {
		imp := strings.TrimSpace(f.Impact)
		if imp == "" {
			// Backwards-compatible: a long evidence text can state the impact itself.
			imp = strings.TrimSpace(f.Evidence)
		}
		if len([]rune(imp)) < p.MinImpactLen {
			blocked("impact", "missing concrete incremental impact")
		}
	}
	if p.RequirePoC && !classAllowed(class, p.AllowClassesWithoutPoC) {
		if strings.TrimSpace(f.PoCAttack) == "" && strings.TrimSpace(f.PoCScript) == "" {
			blocked("poc_attack", "missing PoC attack script/output")
		}
	}
	if p.RequireControl && !classAllowed(class, p.AllowClassesWithoutControl) {
		if strings.TrimSpace(f.PoCControl) == "" {
			blocked("poc_control", "missing PoC control run")
		}
	}
	if p.RequireDoubleRun && !classAllowed(class, p.AllowClassesWithoutDoubleRun) {
		if f.PoCAttackRuns < 2 {
			blocked("poc_attack_runs", "PoC attack must be confirmed twice (runs >= 2)")
		}
		if p.RequireControl && f.PoCControlRuns < 2 {
			blocked("poc_control_runs", "PoC control must be confirmed twice (runs >= 2)")
		}
	}
	if p.RequireReproduction && strings.TrimSpace(f.ReproductionSteps) == "" && strings.TrimSpace(f.PoCScript) == "" {
		blocked("reproduction_steps", "missing executable reproduction steps")
	}
	v.OK = len(v.Missing) == 0
	if status == FindingStatusConfirmed && !v.OK {
		v.EffectiveStatus = FindingStatusPending
	}
	return v
}

// GateFindingStatus applies the evidence gate to a proposed status. A confirmed
// finding that fails the evidence check is downgraded to pending (never silently
// dropped): ok is false only when the caller asked for confirmed without evidence.
func GateFindingStatus(f FindingEvidence, proposed string, p EvidencePolicy) (effective string, verdict FindingVerdict) {
	f.Status = proposed
	v := EvaluateFinding(f, p)
	return v.EffectiveStatus, v
}
