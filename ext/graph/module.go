package graph

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/ext/graph/budget"
	"github.com/Autumn-27/artex/ext/graph/seed"
	"github.com/Autumn-27/artex/ext/graph/verify"
	"github.com/Autumn-27/artex/ext/kernel"
)

// SettingsStore is the subset of the extension settings store used by the graph
// module (satisfied by kernel.Deps.Settings and db.DB).
type SettingsStore interface {
	GetSetting(key string) (value string, ok bool, err error)
}

// SurfaceLoader derives the surface map for an exploration/task.
type SurfaceLoader interface {
	LoadSurfaces(ctx context.Context, explorationID, taskID int64) ([]seed.Surface, error)
}

// Options allows injecting fakes for tests; production passes the zero value.
type Options struct {
	HintsStore    HintStore
	IntentDrops   IntentDropStore
	Gate          *verify.Gate
	SeedStore     seed.Store
	SurfaceLoader SurfaceLoader
	DB            *sql.DB
	Settings      SettingsStore
	Getenv        func(string) string
}

// Module adapts the graph protocol extension to the ext kernel. It owns the
// /api/ext/graph/* routes and installs the verified-completion gate singleton.
type Module struct {
	opts Options

	mu       sync.RWMutex
	hints    *HintsService
	intents  *IntentDropService
	gate     *verify.Gate
	seeder   *seed.Service
	surfaces SurfaceLoader
	db       *sql.DB
	settings SettingsStore
	getenv   func(string) string
}

// NewModule creates the graph module with optional injected options.
func NewModule(opts Options) *Module {
	m := &Module{opts: opts}
	if opts.HintsStore != nil {
		m.hints = &HintsService{Store: opts.HintsStore}
	}
	if opts.IntentDrops != nil {
		m.intents = &IntentDropService{Store: opts.IntentDrops}
	}
	if opts.Gate != nil {
		m.gate = opts.Gate
	}
	if opts.SeedStore != nil {
		m.seeder = seed.NewService(opts.SeedStore)
	}
	if opts.SurfaceLoader != nil {
		m.surfaces = opts.SurfaceLoader
	}
	m.db = opts.DB
	m.settings = opts.Settings
	m.getenv = opts.Getenv
	return m
}

// Name is the kernel module name (flag: ext.graph.enabled).
func (m *Module) Name() string { return "graph" }

// Init wires the PostgreSQL-backed stores and installs the completion gate.
func (m *Module) Init(_ context.Context, deps kernel.Deps) error {
	if deps.DB == nil && m.db == nil {
		return errors.New("graph: database handle is required")
	}
	m.mu.Lock()
	if m.db == nil {
		m.db = deps.DB
	}
	if m.settings == nil {
		m.settings = deps.Settings
	}
	if m.getenv == nil {
		m.getenv = deps.Getenv
	}
	if m.hints == nil {
		m.hints = &HintsService{Store: NewSQLHintStore(m.db)}
	}
	if m.intents == nil {
		m.intents = &IntentDropService{Store: NewSQLIntentDropStore(m.db)}
	}
	if m.gate == nil {
		getenv := m.getenv
		if getenv == nil {
			getenv = os.Getenv
		}
		m.gate = verify.NewGate(m.db, m.settings, getenv)
	}
	if m.seeder == nil {
		store := seed.NewSQLStore(m.db)
		m.seeder = seed.NewService(store)
		if m.surfaces == nil {
			m.surfaces = store
		}
	}
	gate := m.gate
	m.mu.Unlock()
	verify.SetDefaultGate(gate)
	if deps.Events != nil {
		deps.Events.Publish(context.Background(), kernel.Event{
			Type:    "graph.module.initialized",
			Payload: map[string]any{"verify_gate": true},
		})
	}
	return nil
}

// Close clears the process-wide gate if this module installed it.
func (m *Module) Close() error {
	m.mu.RLock()
	gate := m.gate
	m.mu.RUnlock()
	if gate != nil && verify.DefaultGate() == gate {
		verify.SetDefaultGate(nil)
	}
	return nil
}

// Gate exposes the verify gate (may be nil before Init).
func (m *Module) Gate() *verify.Gate {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.gate
}

// Hints exposes the hint service (may be nil before Init).
func (m *Module) Hints() *HintsService {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.hints
}

// Routes returns the graph HTTP routes mounted by the kernel/server hook.
func (m *Module) Routes() []kernel.Route {
	return []kernel.Route{
		{Method: "GET", Pattern: "/api/ext/graph/hints", Handler: m.handleListHints},
		{Method: "POST", Pattern: "/api/ext/graph/hints", Handler: m.handleCreateHint},
		{Method: "GET", Pattern: "/api/ext/graph/hints/{id}", Handler: m.handleGetHint},
		{Method: "PATCH", Pattern: "/api/ext/graph/hints/{id}", Handler: m.handleUpdateHint},
		{Method: "DELETE", Pattern: "/api/ext/graph/hints/{id}", Handler: m.handleDeleteHint},
		{Method: "POST", Pattern: "/api/ext/graph/intents/{id}/drop", Handler: m.handleDropIntent},
		{Method: "GET", Pattern: "/api/ext/graph/coverage", Handler: m.handleCoverage},
		{Method: "GET", Pattern: "/api/ext/graph/validations", Handler: m.handleGetValidation},
		{Method: "POST", Pattern: "/api/ext/graph/validations", Handler: m.handleSaveValidation},
		{Method: "POST", Pattern: "/api/ext/graph/seed", Handler: m.handleSeed},
		{Method: "GET", Pattern: "/api/ext/graph/budget", Handler: m.handleBudget},
	}
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]any{"error": msg})
}

func parseQueryInt64(r *http.Request, key string) int64 {
	v := strings.TrimSpace(r.URL.Query().Get(key))
	if v == "" {
		return 0
	}
	n, _ := strconv.ParseInt(v, 10, 64)
	return n
}

func parsePathInt64(r *http.Request) (int64, error) {
	id, err := strconv.ParseInt(strings.TrimSpace(r.PathValue("id")), 10, 64)
	if err != nil || id <= 0 {
		return 0, fmt.Errorf("invalid id")
	}
	return id, nil
}

// --- hints handlers --------------------------------------------------------

func (m *Module) handleListHints(w http.ResponseWriter, r *http.Request) {
	svc := m.Hints()
	if svc == nil {
		writeErr(w, http.StatusServiceUnavailable, "graph module not initialized")
		return
	}
	f := HintFilter{
		ExplorationID:  parseQueryInt64(r, "exploration_id"),
		TaskID:         parseQueryInt64(r, "task_id"),
		NodeID:         parseQueryInt64(r, "node_id"),
		IncludeDeleted: strings.EqualFold(r.URL.Query().Get("include_deleted"), "true") || r.URL.Query().Get("include_deleted") == "1",
		Limit:          int(parseQueryInt64(r, "limit")),
	}
	hints, err := svc.List(r.Context(), f)
	if err != nil {
		code := http.StatusBadRequest
		if errors.Is(err, ErrNotFound) {
			code = http.StatusNotFound
		}
		writeErr(w, code, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"hints": hints})
}

func (m *Module) handleGetHint(w http.ResponseWriter, r *http.Request) {
	svc := m.Hints()
	if svc == nil {
		writeErr(w, http.StatusServiceUnavailable, "graph module not initialized")
		return
	}
	id, err := parsePathInt64(r)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	h, err := svc.Get(r.Context(), id)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeErr(w, http.StatusNotFound, "hint not found")
			return
		}
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"hint": h})
}

func (m *Module) handleCreateHint(w http.ResponseWriter, r *http.Request) {
	svc := m.Hints()
	if svc == nil {
		writeErr(w, http.StatusServiceUnavailable, "graph module not initialized")
		return
	}
	var in HintInput
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		writeErr(w, http.StatusBadRequest, "bad json: "+err.Error())
		return
	}
	h, err := svc.Create(r.Context(), in)
	if err != nil {
		code := http.StatusBadRequest
		if errors.Is(err, ErrNotFound) {
			code = http.StatusNotFound
		}
		writeErr(w, code, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"hint": h})
}

func (m *Module) handleUpdateHint(w http.ResponseWriter, r *http.Request) {
	svc := m.Hints()
	if svc == nil {
		writeErr(w, http.StatusServiceUnavailable, "graph module not initialized")
		return
	}
	id, err := parsePathInt64(r)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	var p HintPatch
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	if err := json.NewDecoder(r.Body).Decode(&p); err != nil {
		writeErr(w, http.StatusBadRequest, "bad json: "+err.Error())
		return
	}
	h, err := svc.Update(r.Context(), id, p)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeErr(w, http.StatusNotFound, "hint not found")
			return
		}
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"hint": h})
}

func (m *Module) handleDeleteHint(w http.ResponseWriter, r *http.Request) {
	svc := m.Hints()
	if svc == nil {
		writeErr(w, http.StatusServiceUnavailable, "graph module not initialized")
		return
	}
	id, err := parsePathInt64(r)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := svc.Delete(r.Context(), id); err != nil {
		if errors.Is(err, ErrNotFound) {
			writeErr(w, http.StatusNotFound, "hint not found")
			return
		}
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true, "id": id})
}

// --- intent drop handler ---------------------------------------------------

func (m *Module) handleDropIntent(w http.ResponseWriter, r *http.Request) {
	m.mu.RLock()
	svc := m.intents
	m.mu.RUnlock()
	if svc == nil {
		writeErr(w, http.StatusServiceUnavailable, "graph module not initialized")
		return
	}
	id, err := parsePathInt64(r)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	var req struct {
		Reason        string `json:"reason"`
		Mode          string `json:"mode"`
		Actor         string `json:"actor"`
		ExplorationID int64  `json:"exploration_id"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil && err.Error() != "EOF" {
		writeErr(w, http.StatusBadRequest, "bad json: "+err.Error())
		return
	}
	res, err := svc.Drop(r.Context(), IntentDropInput{
		IntentID:      id,
		ExplorationID: req.ExplorationID,
		Reason:        req.Reason,
		Mode:          req.Mode,
		Actor:         req.Actor,
	})
	if err != nil {
		switch {
		case errors.Is(err, ErrNotFound):
			writeErr(w, http.StatusNotFound, "intent not found")
		case errors.Is(err, ErrConflict):
			writeErr(w, http.StatusConflict, err.Error())
		default:
			writeErr(w, http.StatusBadRequest, err.Error())
		}
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"intent": res})
}

// --- coverage/verification handlers ----------------------------------------

func (m *Module) handleCoverage(w http.ResponseWriter, r *http.Request) {
	gate := m.Gate()
	if gate == nil {
		writeErr(w, http.StatusServiceUnavailable, "graph module not initialized")
		return
	}
	taskID := parseQueryInt64(r, "task_id")
	expID := parseQueryInt64(r, "exploration_id")
	if taskID <= 0 && expID <= 0 {
		writeErr(w, http.StatusBadRequest, "task_id or exploration_id is required")
		return
	}
	matrix, result, err := gate.Coverage(r.Context(), taskID, expID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"matrix":   matrix,
		"result":   result,
		"enabled":  gate.Enabled(),
		"coverage": matrix,
	})
}

func (m *Module) handleGetValidation(w http.ResponseWriter, r *http.Request) {
	gate := m.Gate()
	if gate == nil {
		writeErr(w, http.StatusServiceUnavailable, "graph module not initialized")
		return
	}
	taskID := parseQueryInt64(r, "task_id")
	if taskID <= 0 {
		writeErr(w, http.StatusBadRequest, "task_id is required")
		return
	}
	a, err := gate.LoadApproval(r.Context(), taskID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"validation": a})
}

func (m *Module) handleSaveValidation(w http.ResponseWriter, r *http.Request) {
	gate := m.Gate()
	if gate == nil {
		writeErr(w, http.StatusServiceUnavailable, "graph module not initialized")
		return
	}
	var a verify.Approval
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	if err := json.NewDecoder(r.Body).Decode(&a); err != nil {
		writeErr(w, http.StatusBadRequest, "bad json: "+err.Error())
		return
	}
	saved, err := gate.SaveApproval(r.Context(), a)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"validation": saved})
}

// --- seed handler ----------------------------------------------------------

func (m *Module) handleSeed(w http.ResponseWriter, r *http.Request) {
	m.mu.RLock()
	seeder := m.seeder
	loader := m.surfaces
	db := m.db
	m.mu.RUnlock()
	if seeder == nil {
		writeErr(w, http.StatusServiceUnavailable, "graph module not initialized")
		return
	}
	var req seed.Request
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad json: "+err.Error())
		return
	}
	if req.ExplorationID <= 0 && req.TaskID > 0 && db != nil {
		_ = db.QueryRowContext(r.Context(), `SELECT exploration_id FROM tasks WHERE id=$1`, req.TaskID).Scan(&req.ExplorationID)
	}
	if req.ExplorationID <= 0 {
		writeErr(w, http.StatusBadRequest, "exploration_id or task_id is required")
		return
	}
	if len(req.Surfaces) == 0 && loader != nil {
		surfaces, err := loader.LoadSurfaces(r.Context(), req.ExplorationID, req.TaskID)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		req.Surfaces = surfaces
	}
	res, err := seeder.Run(r.Context(), req)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"result": res})
}

// --- budget handler --------------------------------------------------------

func (m *Module) handleBudget(w http.ResponseWriter, r *http.Request) {
	m.mu.RLock()
	db := m.db
	settings := m.settings
	getenv := m.getenv
	m.mu.RUnlock()
	if db == nil {
		writeErr(w, http.StatusServiceUnavailable, "graph module not initialized")
		return
	}
	taskID := parseQueryInt64(r, "task_id")
	if taskID <= 0 {
		writeErr(w, http.StatusBadRequest, "task_id is required")
		return
	}
	var timeoutSeconds int
	var firstRun, deadlineAt sql.NullTime
	if err := db.QueryRowContext(r.Context(), `
SELECT COALESCE(timeout_seconds,0), first_run_at, deadline_at FROM tasks WHERE id=$1`, taskID).
		Scan(&timeoutSeconds, &firstRun, &deadlineAt); err != nil {
		if err == sql.ErrNoRows {
			writeErr(w, http.StatusNotFound, "task not found")
			return
		}
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	cfg := budget.LoadConfig(settings, getenv)
	var firstUnix, deadlineUnix int64
	if firstRun.Valid {
		firstUnix = firstRun.Time.Unix()
	}
	if deadlineAt.Valid {
		deadlineUnix = deadlineAt.Time.Unix()
	}
	taskDl := budget.TaskDeadline(timeoutSeconds, firstUnix, deadlineUnix, cfg)
	intentDl := int64(0)
	if iid := parseQueryInt64(r, "intent_id"); iid > 0 {
		var created sql.NullTime
		var payload []byte
		if err := db.QueryRowContext(r.Context(), `
SELECT created_at, payload FROM exploration_nodes WHERE id=$1 AND kind='intent'`, iid).Scan(&created, &payload); err == nil {
			var ct time.Time
			if created.Valid {
				ct = created.Time
			}
			intentDl = budget.IntentDeadline(taskDl, ct, payload, cfg)
		}
	}
	status := budget.StatusFor(cfg, taskDl, intentDl, time.Now())
	writeJSON(w, http.StatusOK, map[string]any{"budget": status})
}
