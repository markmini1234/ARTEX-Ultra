package intel

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"sync"

	"github.com/Autumn-27/artex/ext/kernel"
)

// Module exposes /api/ext/intel/{scan,candidates,patterns}.
type Module struct {
	mu       sync.RWMutex
	store    Store
	sink     NodeSink
	settings kernel.SettingsStore
	db       *sql.DB
}

func NewModule() *Module { return &Module{} }

func (m *Module) WithStore(s Store) *Module   { m.store = s; return m }
func (m *Module) WithSink(s NodeSink) *Module { m.sink = s; return m }

func (m *Module) Name() string { return "intel" }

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
	if m.sink == nil && deps.DB != nil {
		m.sink = NewSQLNodeSink(deps.DB)
	}
	return nil
}

func (m *Module) Close() error { return nil }

func (m *Module) Routes() []kernel.Route {
	return []kernel.Route{
		{Method: "POST", Pattern: "/api/ext/intel/scan", Handler: m.handleScan},
		{Method: "GET", Pattern: "/api/ext/intel/candidates", Handler: m.handleCandidates},
		{Method: "GET", Pattern: "/api/ext/intel/patterns", Handler: m.handlePatterns},
	}
}

func (m *Module) settingsStore() kernel.SettingsStore {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.settings
}

func (m *Module) getStore() Store {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.store
}

func (m *Module) getSink() NodeSink {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.sink
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

type scanRequest struct {
	TaskID        string    `json:"task_id,omitempty"`
	ExplorationID int64     `json:"exploration_id,omitempty"`
	Sources       []Source  `json:"sources"`
	Patterns      []Pattern `json:"patterns,omitempty"`
	InsertNodes   bool      `json:"insert_nodes,omitempty"`
}

func mergePatterns(base, extra []Pattern) []Pattern {
	out := append([]Pattern(nil), base...)
	idx := map[string]int{}
	for i, p := range out {
		idx[p.ID] = i
	}
	for _, p := range extra {
		if p.ID == "" || p.Regex == "" {
			continue
		}
		if i, ok := idx[p.ID]; ok {
			out[i] = p
		} else {
			idx[p.ID] = len(out)
			out = append(out, p)
		}
	}
	return out
}

func (m *Module) handleScan(w http.ResponseWriter, r *http.Request) {
	store := m.getStore()
	if store == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "intel module not initialized"})
		return
	}
	var req scanRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<20)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "bad json: " + err.Error()})
		return
	}
	if len(req.Sources) == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "sources is required"})
		return
	}
	for i := range req.Sources {
		if req.Sources[i].TaskID == "" {
			req.Sources[i].TaskID = req.TaskID
		}
	}
	patterns := LoadPatterns(m.settingsStore())
	if len(req.Patterns) > 0 {
		patterns = mergePatterns(patterns, req.Patterns)
	}
	miner, err := NewMiner(patterns)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	cands, err := miner.Scan(r.Context(), req.Sources)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	inserted, skipped, err := store.SaveCandidates(r.Context(), cands)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	var nodesCreated []int64
	nodeErrors := []string{}
	if req.InsertNodes {
		if sink := m.getSink(); sink != nil {
			for i := range inserted {
				id, err := sink.AddFact(r.Context(), inserted[i].TaskID, req.ExplorationID, inserted[i])
				if err != nil {
					nodeErrors = append(nodeErrors, err.Error())
					continue
				}
				inserted[i].NodeID = id
				nodesCreated = append(nodesCreated, id)
			}
		} else {
			nodeErrors = append(nodeErrors, "node sink unavailable")
		}
	}
	if k := kernel.Current(); k != nil {
		for _, c := range inserted {
			k.Publish(r.Context(), kernel.Event{
				Type:    "intel.candidate.created",
				TaskID:  c.TaskID,
				Payload: map[string]any{"candidate_id": c.ID, "key": c.Key, "pattern_id": c.PatternID, "category": c.Category, "severity": c.Severity, "source_kind": c.SourceKind, "source_id": c.SourceID, "node_id": c.NodeID},
			})
		}
	}
	if inserted == nil {
		inserted = []Candidate{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"candidates":    inserted,
		"found":         len(cands),
		"inserted":      len(inserted),
		"skipped":       skipped,
		"nodes_created": nodesCreated,
		"node_errors":   nodeErrors,
	})
}

func (m *Module) handleCandidates(w http.ResponseWriter, r *http.Request) {
	store := m.getStore()
	if store == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "intel module not initialized"})
		return
	}
	q := r.URL.Query()
	limit := 100
	if v := q.Get("limit"); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			limit = n
		}
	}
	items, err := store.ListCandidates(r.Context(), Filter{
		TaskID: strings.TrimSpace(q.Get("task_id")),
		Status: strings.TrimSpace(q.Get("status")),
		Limit:  limit,
	})
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	if items == nil {
		items = []Candidate{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"candidates": items, "count": len(items)})
}

func (m *Module) handlePatterns(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"patterns": LoadPatterns(m.settingsStore())})
}
