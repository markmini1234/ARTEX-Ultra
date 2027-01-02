// Package evidence implements the M3 structured evidence gate.
//
// A finding can only be promoted to "confirmed" when it carries verifiable
// evidence: raw HTTP request + response, reproduction steps, concrete
// incremental impact and a PoC with attack/control checks. Validation is pure
// (ValidateFinding), so callers can use it from the API, agents or CLI.
package evidence

import (
	"encoding/json"
	"os"
	"regexp"
	"strings"

	"github.com/Autumn-27/artex/ext/kernel"
)

// Requirements controls which evidence checks are mandatory.
type Requirements struct {
	RequireRawHTTP           bool `json:"require_raw_http"`
	RequireReproduction      bool `json:"require_reproduction"`
	RequireImpact            bool `json:"require_impact"`
	RequireIncrementalImpact bool `json:"require_incremental_impact"`
	RequirePoC               bool `json:"require_poc"`
	RequireControl           bool `json:"require_control"`
}

// DefaultRequirements is the POC-STRICT gate required for a confirmed finding.
func DefaultRequirements() Requirements {
	return Requirements{
		RequireRawHTTP:           true,
		RequireReproduction:      true,
		RequireImpact:            true,
		RequireIncrementalImpact: true,
		RequirePoC:               true,
		RequireControl:           true,
	}
}

// PoCRun is one arm of the PoC (attack or control). ExitCode is optional but
// if supplied the gate enforces attack=0 / control!=0.
type PoCRun struct {
	Script    string `json:"script,omitempty"`
	Command   string `json:"command,omitempty"`
	ExitCode  *int   `json:"exit_code,omitempty"`
	Output    string `json:"output,omitempty"`
	Marker    string `json:"marker,omitempty"`
	Confirmed *bool  `json:"confirmed,omitempty"`
}

func (r *PoCRun) command() string {
	if r == nil {
		return ""
	}
	if s := strings.TrimSpace(r.Script); s != "" {
		return s
	}
	return strings.TrimSpace(r.Command)
}

// PoCProof groups the attack and control checks.
type PoCProof struct {
	Attack  *PoCRun `json:"attack,omitempty"`
	Control *PoCRun `json:"control,omitempty"`
	Marker  string  `json:"marker,omitempty"`
}

// Finding is the structured evidence payload accepted by ValidateFinding.
type Finding struct {
	ID                int64     `json:"finding_id,omitempty"`
	TaskID            string    `json:"task_id,omitempty"`
	VulnClass         string    `json:"vulnclass,omitempty"`
	Name              string    `json:"name,omitempty"`
	Severity          string    `json:"severity,omitempty"`
	Summary           string    `json:"summary,omitempty"`
	Evidence          string    `json:"evidence,omitempty"`
	RawHTTPRequest    string    `json:"raw_http_request,omitempty"`
	RawHTTPResponse   string    `json:"raw_http_response,omitempty"`
	Reproduction      string    `json:"reproduction,omitempty"`
	ReproductionSteps []string  `json:"reproduction_steps,omitempty"`
	Curl              string    `json:"curl,omitempty"`
	Impact            string    `json:"impact,omitempty"`
	IncrementalImpact string    `json:"incremental_impact,omitempty"`
	PoC               *PoCProof `json:"poc,omitempty"`
	PoCAttack         *PoCRun   `json:"poc_attack,omitempty"`
	PoCControl        *PoCRun   `json:"poc_control,omitempty"`
	PoCScript         string    `json:"poc_script,omitempty"`
}

// Result is the deterministic validation output.
type Result struct {
	FindingID    int64           `json:"finding_id,omitempty"`
	Valid        bool            `json:"valid"`
	Gate         string          `json:"gate"` // confirmed | pending
	Status       string          `json:"suggested_status"`
	Errors       []string        `json:"errors"`
	Checks       map[string]bool `json:"checks"`
	Requirements Requirements    `json:"requirements"`
}

var (
	reqLineRe  = regexp.MustCompile(`^([A-Z]+)\s+(\S+)\s+HTTP/\d(?:\.\d)?\r?$`)
	respLineRe = regexp.MustCompile(`^HTTP/\d(?:\.\d)?\s+(\d{3})(?:\s+.*)?\r?$`)
)

// placeholders are strings that indicate an unfilled template rather than real
// captured evidence.
var placeholders = []string{
	"<id>", "<session>", "<token>", "<placeholder>", "<placeholder_id>",
	"placeholder", "redacted", "comece aqui", "replace_me", "your_token",
}

// ValidateFinding applies req (or DefaultRequirements when zero-valued) and
// returns a structured pass/fail report. It never mutates its input.
func ValidateFinding(f Finding, req Requirements) Result {
	if req == (Requirements{}) {
		req = DefaultRequirements()
	}
	res := Result{
		FindingID:    f.ID,
		Errors:       []string{},
		Checks:       map[string]bool{},
		Requirements: req,
	}
	addErr := func(msg string) { res.Errors = append(res.Errors, msg) }

	// Raw HTTP request/response.
	rawOK := true
	if strings.TrimSpace(f.RawHTTPRequest) == "" {
		rawOK = false
		addErr("raw_http_request is required")
	} else if !validateRawRequest(f.RawHTTPRequest) {
		rawOK = false
		addErr("raw_http_request must be a complete raw HTTP request (request line + headers + blank line)")
	}
	if strings.TrimSpace(f.RawHTTPResponse) == "" {
		rawOK = false
		addErr("raw_http_response is required")
	} else if !validateRawResponse(f.RawHTTPResponse) {
		rawOK = false
		addErr("raw_http_response must be a complete raw HTTP response (HTTP status line + headers + blank line)")
	}
	if rawOK && (containsPlaceholder(f.RawHTTPRequest) || containsPlaceholder(f.RawHTTPResponse)) {
		rawOK = false
		addErr("raw HTTP evidence contains placeholder/redacted marker")
	}
	if containsPlaceholder(f.Evidence) {
		addErr("evidence contains placeholder/redacted marker")
	}
	res.Checks["raw_http"] = rawOK
	if req.RequireRawHTTP && !rawOK {
		// error already recorded
	} else if req.RequireRawHTTP {
		res.Checks["raw_http_required"] = true
	}

	repro := strings.TrimSpace(f.Reproduction)
	if repro == "" && len(f.ReproductionSteps) > 0 {
		repro = strings.TrimSpace(strings.Join(f.ReproductionSteps, "\n"))
	}
	if repro == "" && strings.TrimSpace(f.Curl) != "" {
		repro = strings.TrimSpace(f.Curl)
	}
	reproOK := repro != ""
	res.Checks["reproduction"] = reproOK
	if req.RequireReproduction && !reproOK {
		addErr("reproduction (steps or curl) is required")
	}

	impactOK := strings.TrimSpace(f.Impact) != ""
	res.Checks["impact"] = impactOK
	if req.RequireImpact && !impactOK {
		addErr("impact is required")
	}
	incOK := strings.TrimSpace(f.IncrementalImpact) != ""
	res.Checks["incremental_impact"] = incOK
	if req.RequireIncrementalImpact && !incOK {
		addErr("incremental_impact is required")
	}

	attack, control, marker := normalizePoC(f)
	attackOK := validAttack(attack, marker)
	res.Checks["poc_attack"] = attackOK
	if req.RequirePoC && !attackOK {
		addErr("poc attack check is required (script/command + exit_code=0 or marker)")
	}
	controlOK := validControl(control, marker)
	res.Checks["poc_control"] = controlOK
	if req.RequireControl && !controlOK {
		addErr("poc control check is required (script/command + non-zero exit or missing marker)")
	}
	res.Checks["poc"] = attackOK && controlOK

	res.Valid = len(res.Errors) == 0
	if res.Valid {
		res.Gate = "confirmed"
		res.Status = "confirmed"
	} else {
		res.Gate = "pending"
		res.Status = "pending"
	}
	return res
}

func normalizePoC(f Finding) (attack, control *PoCRun, marker string) {
	if f.PoC != nil {
		attack = f.PoC.Attack
		control = f.PoC.Control
		marker = strings.TrimSpace(f.PoC.Marker)
	}
	if attack == nil {
		attack = f.PoCAttack
	}
	if control == nil {
		control = f.PoCControl
	}
	if attack != nil && strings.TrimSpace(attack.Marker) != "" && marker == "" {
		marker = strings.TrimSpace(attack.Marker)
	}
	if attack == nil && control == nil && strings.TrimSpace(f.PoCScript) != "" {
		// Legacy single-field PoC payload: accept "<attack>\n---CONTROL---\n<control>".
		parts := strings.SplitN(f.PoCScript, "---CONTROL---", 2)
		if len(parts) == 2 {
			yes, no := true, false
			attack = &PoCRun{Script: strings.TrimSpace(parts[0]), Confirmed: &yes}
			control = &PoCRun{Script: strings.TrimSpace(parts[1]), Confirmed: &no}
		}
	}
	return attack, control, marker
}

func validAttack(a *PoCRun, marker string) bool {
	if a == nil || a.command() == "" {
		return false
	}
	if a.ExitCode != nil && *a.ExitCode != 0 {
		return false
	}
	if marker != "" && !strings.Contains(a.Output, marker) && !strings.Contains(a.Output, "POC-CONFIRMED") {
		// If a marker was declared, it must appear in the attack output.
		return false
	}
	if a.ExitCode != nil && *a.ExitCode == 0 {
		return true
	}
	if a.Confirmed != nil {
		return *a.Confirmed
	}
	if a.ExitCode == nil && marker == "" && a.Confirmed == nil {
		return strings.TrimSpace(a.Output) != "" && strings.Contains(strings.ToUpper(a.Output), "POC-CONFIRMED")
	}
	return marker == "" || strings.Contains(a.Output, marker)
}

func validControl(c *PoCRun, marker string) bool {
	if c == nil || c.command() == "" {
		return false
	}
	if c.ExitCode != nil && *c.ExitCode == 0 {
		return false
	}
	if marker != "" && strings.Contains(c.Output, marker) {
		return false
	}
	if strings.Contains(c.Output, "POC-CONFIRMED") {
		return false
	}
	if c.ExitCode != nil && *c.ExitCode != 0 {
		return true
	}
	if c.Confirmed != nil {
		return !*c.Confirmed
	}
	// No exit code: require output that is present or explicit confirmed=false.
	return c.Confirmed != nil || strings.TrimSpace(c.Output) != ""
}

func validateRawRequest(s string) bool {
	normalized := strings.ReplaceAll(s, "\r\n", "\n")
	lines := strings.SplitN(normalized, "\n", 2)
	if len(lines) < 2 || !reqLineRe.MatchString(strings.TrimSuffix(lines[0], "\r")) {
		return false
	}
	if !strings.Contains(normalized, "\n\n") {
		return false
	}
	head := normalized[:strings.Index(normalized, "\n\n")]
	if !strings.Contains(head, ":") {
		return false
	}
	return true
}

func validateRawResponse(s string) bool {
	normalized := strings.ReplaceAll(s, "\r\n", "\n")
	lines := strings.SplitN(normalized, "\n", 2)
	if len(lines) < 2 || !respLineRe.MatchString(strings.TrimSuffix(lines[0], "\r")) {
		return false
	}
	if !strings.Contains(normalized, "\n\n") {
		return false
	}
	head := normalized[:strings.Index(normalized, "\n\n")]
	if !strings.Contains(head, ":") {
		return false
	}
	return true
}

func containsPlaceholder(s string) bool {
	if s == "" {
		return false
	}
	low := strings.ToLower(s)
	for _, p := range placeholders {
		if strings.Contains(low, p) {
			return true
		}
	}
	return false
}

func parseBool(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

// Enabled reports whether the evidence gate hook is active. Precedence:
// env ARTEX_EXT_EVIDENCE_ENABLED > setting ext.evidence.enabled > false.
func Enabled(settings kernel.SettingsStore, getenv func(string) string) bool {
	if getenv == nil {
		getenv = os.Getenv
	}
	if v := getenv("ARTEX_EXT_EVIDENCE_ENABLED"); strings.TrimSpace(v) != "" {
		return parseBool(v)
	}
	if settings == nil {
		return false
	}
	v, ok, err := settings.GetSetting("ext.evidence.enabled")
	if err != nil || !ok {
		return false
	}
	return parseBool(v)
}

// MarshalJSONResult is a small helper for CLI/API output.
func MarshalJSONResult(r Result) ([]byte, error) { return json.Marshal(r) }
