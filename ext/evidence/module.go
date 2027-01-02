package evidence

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync"

	"github.com/Autumn-27/artex/ext/kernel"
)

// ValidationRecord is a persisted validation result (ext_evidence_validations).
type ValidationRecord struct {
	ID        int64  `json:"id,omitempty"`
	FindingID int64  `json:"finding_id"`
	Result    Result `json:"result"`
	UpdatedAt string `json:"updated_at,omitempty"`
}

// ValidationStore persists validation results keyed by finding.
type ValidationStore interface {
	Save(ctx context.Context, rec ValidationRecord) error
	Latest(ctx context.Context, findingID int64) (*ValidationRecord, error)
}

// MemoryStore is an in-memory ValidationStore used by tests and standalone use.
type MemoryStore struct {
	mu   sync.RWMutex
	next int64
	recs []ValidationRecord
}

func NewMemoryStore() *MemoryStore { return &MemoryStore{} }

func (m *MemoryStore) Save(_ context.Context, rec ValidationRecord) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.next++
	rec.ID = m.next
	m.recs = append(m.recs, rec)
	return nil
}

func (m *MemoryStore) Latest(_ context.Context, findingID int64) (*ValidationRecord, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for i := len(m.recs) - 1; i >= 0; i-- {
		if m.recs[i].FindingID == findingID {
			r := m.recs[i]
			return &r, nil
		}
	}
	return nil, nil
}

// SQLStore persists results in ext_evidence_validations.
type SQLStore struct{ db *sql.DB }

func NewSQLStore(db *sql.DB) *SQLStore { return &SQLStore{db: db} }

func (s *SQLStore) Save(ctx context.Context, rec ValidationRecord) error {
	if s == nil || s.db == nil {
		return errors.New("evidence: database unavailable")
	}
	raw, _ := json.Marshal(rec.Result)
	var errs, checks []byte
	errs, _ = json.Marshal(rec.Result.Errors)
	checks, _ = json.Marshal(rec.Result.Checks)
	gate := rec.Result.Gate
	if gate == "" {
		gate = "pending"
	}
	return s.db.QueryRowContext(ctx, `
INSERT INTO ext_evidence_validations(finding_id, valid, gate, errors, checks, result)
VALUES ($1,$2,$3,$4::jsonb,$5::jsonb,$6::jsonb)
RETURNING id`, rec.FindingID, rec.Result.Valid, gate, string(errs), string(checks), string(raw)).Scan(&rec.ID)
}

func (s *SQLStore) Latest(ctx context.Context, findingID int64) (*ValidationRecord, error) {
	if s == nil || s.db == nil {
		return nil, errors.New("evidence: database unavailable")
	}
	var rec ValidationRecord
	var raw []byte
	err := s.db.QueryRowContext(ctx, `
SELECT id, finding_id, result FROM ext_evidence_validations
WHERE finding_id=$1 ORDER BY id DESC LIMIT 1`, findingID).Scan(&rec.ID, &rec.FindingID, &raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	_ = json.Unmarshal(raw, &rec.Result)
	return &rec, nil
}

// Module wires the evidence gate into the ext kernel.
type Module struct {
	mu       sync.RWMutex
	store    ValidationStore
	reqs     *Requirements
	settings kernel.SettingsStore
	db       *sql.DB
}

// NewModule creates the evidence module. Tests may pass a prepopulated store via
// WithStore.
func NewModule() *Module { return &Module{} }

func (m *Module) WithStore(s ValidationStore) *Module { m.store = s; return m }

func (m *Module) Name() string { return "evidence" }

func (m *Module) Init(_ context.Context, deps kernel.Deps) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.settings = deps.Settings
	m.db = deps.DB
	if m.store == nil && deps.DB != nil {
		m.store = NewSQLStore(deps.DB)
	}
	if m.store == nil {
		m.store = NewMemoryStore()
	}
	return nil
}

func (m *Module) Close() error { return nil }

func (m *Module) Store() ValidationStore {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.store
}

func (m *Module) Routes() []kernel.Route {
	return []kernel.Route{
		{Method: "GET", Pattern: "/api/ext/evidence/requirements", Handler: m.handleRequirements},
		{Method: "POST", Pattern: "/api/ext/evidence/validate", Handler: m.handleValidate},
	}
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func (m *Module) handleRequirements(w http.ResponseWriter, r *http.Request) {
	req := DefaultRequirements()
	m.mu.RLock()
	if m.reqs != nil {
		req = *m.reqs
	}
	m.mu.RUnlock()
	writeJSON(w, http.StatusOK, map[string]any{
		"requirements": req,
		"default":      DefaultRequirements(),
		"active":       Enabled(m.settings, nil),
		"statuses":     []string{"confirmed", "pending"},
	})
}

func (m *Module) handleValidate(w http.ResponseWriter, r *http.Request) {
	var raw json.RawMessage
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<20)).Decode(&raw); err != nil {
		writeJSON(w, 400, map[string]any{"error": "bad json: " + err.Error()})
		return
	}
	var wrapper struct {
		Finding      *Finding      `json:"finding"`
		Requirements *Requirements `json:"requirements"`
	}
	var finding Finding
	req := DefaultRequirements()
	if err := json.Unmarshal(raw, &wrapper); err == nil && wrapper.Finding != nil {
		finding = *wrapper.Finding
		if wrapper.Requirements != nil {
			req = *wrapper.Requirements
		}
	} else if err := json.Unmarshal(raw, &finding); err != nil {
		writeJSON(w, 400, map[string]any{"error": "bad finding: " + err.Error()})
		return
	} else {
		var probe map[string]json.RawMessage
		_ = json.Unmarshal(raw, &probe)
		if rj, ok := probe["requirements"]; ok && len(rj) > 0 {
			_ = json.Unmarshal(rj, &req)
		}
	}
	res := ValidateFinding(finding, req)
	persisted := false
	if finding.ID > 0 {
		if st := m.Store(); st != nil {
			if err := st.Save(r.Context(), ValidationRecord{FindingID: finding.ID, Result: res}); err == nil {
				persisted = true
			}
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"result":    res,
		"valid":     res.Valid,
		"gate":      res.Gate,
		"persisted": persisted,
	})
}

// LatestValidation returns the newest persisted validation for a finding.
func LatestValidation(ctx context.Context, settings kernel.SettingsStore, store ValidationStore, findingID int64) (*ValidationRecord, error) {
	if store == nil {
		return nil, nil
	}
	return store.Latest(ctx, findingID)
}

// FindingFromRowFields builds a Finding from the plain findings-table columns.
func FindingFromRowFields(id int64, vulnClass, name, severity, summary, evidence string) Finding {
	return Finding{
		ID:        id,
		VulnClass: strings.TrimSpace(vulnClass),
		Name:      strings.TrimSpace(name),
		Severity:  strings.TrimSpace(severity),
		Summary:   strings.TrimSpace(summary),
		Evidence:  evidence,
	}
}
