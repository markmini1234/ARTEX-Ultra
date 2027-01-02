package verify

import (
	"context"
	"fmt"
	"strings"
	"time"
)

// Result is the completion gate outcome.
type Result struct {
	Allowed           bool             `json:"allowed"`
	Blocked           bool             `json:"blocked"`
	Skipped           bool             `json:"skipped,omitempty"`
	Reason            string           `json:"reason,omitempty"`
	CoverageSatisfied bool             `json:"coverage_satisfied"`
	CoveragePct       float64          `json:"coverage_pct"`
	TotalCells        int              `json:"total_cells"`
	CoveredCells      int              `json:"covered_cells"`
	Missing           []CellKey        `json:"missing,omitempty"`
	Findings          []FindingVerdict `json:"findings,omitempty"`
	InvalidConfirmed  []int64          `json:"invalid_confirmed,omitempty"`
	Approval          *Approval        `json:"approval,omitempty"`
	Matrix            *Matrix          `json:"matrix,omitempty"`
	CheckedAt         time.Time        `json:"checked_at"`
}

// SummaryReason returns a compact human-readable block reason.
func (r Result) SummaryReason() string {
	if r.Allowed {
		return r.Reason
	}
	if r.Reason != "" {
		return r.Reason
	}
	return fmt.Sprintf("coverage %.1f%% (%d/%d cells), %d missing, %d invalid confirmed findings",
		r.CoveragePct, r.CoveredCells, r.TotalCells, len(r.Missing), len(r.InvalidConfirmed))
}

// Evaluate runs coverage + finding-evidence checks and the independent-validator
// override. It is pure and deterministic.
func Evaluate(input *CoverageInput, cov CoveragePolicy, ev EvidencePolicy) Result {
	now := time.Now().UTC()
	if input != nil && !input.Generated.IsZero() {
		now = input.Generated
	}
	res := Result{CheckedAt: now, Missing: []CellKey{}, Findings: []FindingVerdict{}, InvalidConfirmed: []int64{}}
	if input == nil {
		input = &CoverageInput{}
	}
	matrix := BuildMatrix(input, cov)
	res.Matrix = &matrix

	// Coverage.
	required := map[string]bool{}
	for _, a := range NormalizeAccounts(cov.RequireAccounts) {
		required[a] = true
	}
	if len(required) == 0 {
		for _, a := range matrix.Accounts {
			required[a] = true
		}
	}
	total, covered := 0, 0
	for _, c := range matrix.Cells {
		if len(required) > 0 && !required[c.Account] {
			continue
		}
		total++
		if c.Covered {
			covered++
		} else if len(res.Missing) < 200 {
			res.Missing = append(res.Missing, c.CellKey)
		}
	}
	res.TotalCells, res.CoveredCells = total, covered
	if total > 0 {
		res.CoveragePct = float64(covered) * 100 / float64(total)
	}
	switch {
	case !cov.RequireCoverage:
		res.CoverageSatisfied = true
	case total == 0:
		res.CoverageSatisfied = cov.AllowEmptyMatrix
	case cov.RequireFullCoverage:
		res.CoverageSatisfied = covered == total
	default:
		min := cov.MinCoveragePct
		if min <= 0 {
			min = 100
		}
		res.CoverageSatisfied = res.CoveragePct+1e-9 >= min
	}

	// Finding evidence gate.
	if ev.RequireFindingsEvidence {
		for _, f := range input.Findings {
			v := EvaluateFinding(f, ev)
			res.Findings = append(res.Findings, v)
			if v.Status == FindingStatusConfirmed && !v.OK {
				res.InvalidConfirmed = append(res.InvalidConfirmed, v.FindingID)
			}
		}
	}

	// Independent validator override.
	if input.Approval != nil {
		res.Approval = input.Approval
	}
	approved := false
	if a := input.Approval; a != nil && a.Approved && a.Independent {
		v := strings.ToLower(strings.TrimSpace(a.Validator))
		if a.Validator != "" && v != "worker" && v != "planner" && v != "seeder" {
			approved = true
		}
	}
	if approved {
		res.Allowed = true
		res.Blocked = false
		res.Reason = fmt.Sprintf("independent validator %q approved completion", input.Approval.Validator)
		return res
	}

	var reasons []string
	if !res.CoverageSatisfied {
		reasons = append(reasons, fmt.Sprintf("coverage incomplete: %.1f%% (%d/%d cells, %d missing)", res.CoveragePct, res.CoveredCells, res.TotalCells, len(res.Missing)))
	}
	if len(res.InvalidConfirmed) > 0 {
		reasons = append(reasons, fmt.Sprintf("%d confirmed finding(s) lack required evidence (ids=%v)", len(res.InvalidConfirmed), res.InvalidConfirmed))
	}
	res.Allowed = res.CoverageSatisfied && len(res.InvalidConfirmed) == 0
	res.Blocked = !res.Allowed
	if res.Allowed {
		res.Reason = "coverage satisfied and finding evidence valid"
	} else {
		res.Reason = strings.Join(reasons, "; ")
	}
	return res
}

// CheckFunc is the hook signature used by agent/server completion points.
type CheckFunc func(context.Context) error
