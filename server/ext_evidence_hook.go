package server

import (
	"net/http"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/ext/evidence"
	extkernel "github.com/Autumn-27/artex/ext/kernel"
)

// ARTEX-EXT(evidence): confirmation gate.
//
// When ext.evidence.enabled is on, transitioning a finding to "confirmed"
// requires a passing structured validation (raw HTTP request+response,
// reproducibility, impact and PoC attack/control). Otherwise the transition is
// rejected with 422 and the finding stays in its current (pending/draft) state.
// When the flag is off this hook returns immediately — default behavior is
// unchanged.
func (s *Server) extEvidenceGate(w http.ResponseWriter, r *http.Request, findingID int64) (blocked bool) {
	if s == nil || s.m == nil || s.m.pg == nil {
		return false
	}
	var settings extkernel.SettingsStore = s.m.pg
	if !evidence.Enabled(settings, nil) {
		return false
	}
	// Existing confirmed findings can still be edited (severity/name) when the
	// request repeats status=confirmed.
	var current string
	if err := s.m.pg.QueryRowContext(r.Context(), `SELECT COALESCE(status,'pending') FROM findings WHERE id=$1`, findingID).Scan(&current); err != nil {
		return false // let the normal handler produce 404/500
	}
	if current == db.FindingConfirmed {
		return false
	}
	store := evidence.NewSQLStore(s.m.pg.DB)
	rec, err := store.Latest(r.Context(), findingID)
	if err == nil && rec != nil && rec.Result.Valid && rec.Result.Gate == "confirmed" {
		return false
	}
	var res evidence.Result
	if rec != nil {
		res = rec.Result
	} else {
		f, ferr := s.m.pg.GetFinding(findingID)
		if ferr == nil && f != nil {
			res = evidence.ValidateFinding(
				evidence.FindingFromRowFields(f.ID, f.VulnClass, f.Name, f.Severity, f.Summary, f.Evidence),
				evidence.DefaultRequirements(),
			)
		} else {
			res = evidence.Result{
				FindingID:    findingID,
				Valid:        false,
				Gate:         "pending",
				Status:       "pending",
				Errors:       []string{"no evidence validation record found"},
				Checks:       map[string]bool{},
				Requirements: evidence.DefaultRequirements(),
			}
		}
	}
	if res.Valid {
		return false
	}
	writeJSON(w, http.StatusUnprocessableEntity, map[string]any{
		"error":      "finding cannot be confirmed: evidence gate failed; validate via POST /api/ext/evidence/validate",
		"finding_id": findingID,
		"gate":       "pending",
		"validation": res,
	})
	return true
}
