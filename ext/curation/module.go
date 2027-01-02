package curation

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"strconv"
	"sync"

	"github.com/Autumn-27/artex/ext/kernel"
)

// Module exposes the curation API and owns the SQL-backed store.
type Module struct {
	mu      sync.RWMutex
	store   Store
	db      *sql.DB
	service *Service
}

func NewModule() *Module { return &Module{} }

func (m *Module) WithStore(s Store) *Module {
	m.store = s
	return m
}

func (m *Module) Name() string { return "curation" }

func (m *Module) Init(_ context.Context, deps kernel.Deps) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.db = deps.DB
	if m.store == nil && deps.DB != nil {
		m.store = NewSQLStore(deps.DB)
	}
	if m.store == nil {
		m.store = NewMemoryStore()
	}
	m.service = NewService(m.store)
	return nil
}

func (m *Module) Close() error { return nil }

func (m *Module) Service() *Service {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.service
}

func (m *Module) Routes() []kernel.Route {
	return []kernel.Route{
		{Method: "GET", Pattern: "/api/ext/curation/duplicates", Handler: m.handleDuplicates},
		{Method: "GET", Pattern: "/api/ext/curation/report", Handler: m.handleReport},
		{Method: "POST", Pattern: "/api/ext/curation/merge", Handler: m.handleMerge},
		{Method: "POST", Pattern: "/api/ext/curation/findings", Handler: m.handleUpsert},
		{Method: "POST", Pattern: "/api/ext/curation/retests", Handler: m.handleRetest},
	}
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func taskIDFrom(r *http.Request) int64 {
	v := r.URL.Query().Get("task_id")
	if v == "" {
		return 0
	}
	id, _ := strconv.ParseInt(v, 10, 64)
	return id
}

func (m *Module) handleDuplicates(w http.ResponseWriter, r *http.Request) {
	svc := m.Service()
	if svc == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "curation module not initialized"})
		return
	}
	rep, err := svc.Report(r.Context(), taskIDFrom(r))
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"task_id":          rep.TaskID,
		"duplicate_groups": rep.DuplicateGroups,
		"duplicate_count":  rep.DuplicateCount,
	})
}

func (m *Module) handleReport(w http.ResponseWriter, r *http.Request) {
	svc := m.Service()
	if svc == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "curation module not initialized"})
		return
	}
	rep, err := svc.Report(r.Context(), taskIDFrom(r))
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, rep)
}

func (m *Module) handleMerge(w http.ResponseWriter, r *http.Request) {
	svc := m.Service()
	if svc == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "curation module not initialized"})
		return
	}
	var req struct {
		TaskID int64 `json:"task_id"`
		DryRun bool  `json:"dry_run"`
	}
	if r.Body != nil {
		_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req)
	}
	if req.TaskID == 0 {
		req.TaskID = taskIDFrom(r)
	}
	res, err := svc.MergeAndBackfill(r.Context(), req.TaskID, req.DryRun)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"result": res, "dry_run": req.DryRun})
}

func (m *Module) handleUpsert(w http.ResponseWriter, r *http.Request) {
	svc := m.Service()
	if svc == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "curation module not initialized"})
		return
	}
	var item FindingItem
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<20)).Decode(&item); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "bad json: " + err.Error()})
		return
	}
	out, err := svc.Upsert(r.Context(), item)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"finding": out, "fingerprint": out.Fingerprint()})
}

func (m *Module) handleRetest(w http.ResponseWriter, r *http.Request) {
	svc := m.Service()
	if svc == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "curation module not initialized"})
		return
	}
	var rec RetestRecord
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&rec); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "bad json: " + err.Error()})
		return
	}
	if err := svc.RecordRetest(r.Context(), rec); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}
