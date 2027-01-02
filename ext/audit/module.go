package audit

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/ext/kernel"
)

// Options configures the audit module.
type Options struct{}

// Module implements the audit ext module.
type Module struct {
	opts Options

	mu    sync.RWMutex
	store Store
}

// NewModule creates the audit module.
func NewModule(opts Options) *Module { return &Module{opts: opts} }

func (m *Module) Name() string { return "audit" }

// Init is called when ext.kernel.enabled and ext.audit.enabled are true.
func (m *Module) Init(_ context.Context, deps kernel.Deps) error {
	if deps.DB == nil {
		return errors.New("audit: database handle is required")
	}
	m.mu.Lock()
	m.store = NewPostgresStore(deps.DB)
	m.mu.Unlock()
	if deps.Events != nil {
		deps.Events.Publish(context.Background(), kernel.Event{
			Type:    "audit.module.initialized",
			Payload: map[string]any{"readonly": true},
		})
	}
	return nil
}

// Routes returns the audit HTTP routes.
func (m *Module) Routes() []kernel.Route {
	return []kernel.Route{
		{Method: "GET", Pattern: "/api/ext/audit/export", Handler: m.handleExport},
		{Method: "GET", Pattern: "/api/ext/audit/timeline", Handler: m.handleTimeline},
		{Method: "GET", Pattern: "/api/ext/audit/diff", Handler: m.handleDiff},
		{Method: "GET", Pattern: "/api/ext/audit/replay", Handler: m.handleReplay},
		{Method: "GET", Pattern: "/api/ext/audit/sessions", Handler: m.handleSessions},
		{Method: "GET", Pattern: "/api/ext/audit/coverage", Handler: m.handleCoverage},
	}
}

func (m *Module) Close() error { return nil }

func (m *Module) getStore() Store {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.store
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]any{"error": msg})
}

func queryInt64(q map[string][]string, key string) int64 {
	vals := q[key]
	if len(vals) == 0 {
		return 0
	}
	n, _ := strconv.ParseInt(strings.TrimSpace(vals[0]), 10, 64)
	return n
}

func queryString(r *http.Request, key string) string {
	return strings.TrimSpace(r.URL.Query().Get(key))
}

func resolveSubject(r *http.Request, st Store) (taskID, expID int64, err error) {
	expID = queryInt64(r.URL.Query(), "exploration_id")
	taskID = queryInt64(r.URL.Query(), "task_id")
	if expID <= 0 && taskID <= 0 {
		return 0, 0, errors.New("task_id or exploration_id is required")
	}
	if expID <= 0 {
		expID, err = st.TaskExploration(r.Context(), taskID)
		if err != nil {
			return taskID, 0, err
		}
	}
	return taskID, expID, nil
}

func loadExport(r *http.Request, st Store, taskID, expID int64) (Export, error) {
	meta, nodes, edges, err := st.LoadGraph(r.Context(), expID)
	if err != nil {
		return Export{}, err
	}
	return BuildExport(taskID, meta, nodes, edges), nil
}

func (m *Module) handleExport(w http.ResponseWriter, r *http.Request) {
	st := m.getStore()
	if st == nil {
		writeErr(w, 503, "audit module not initialized")
		return
	}
	taskID, expID, err := resolveSubject(r, st)
	if errors.Is(err, sql.ErrNoRows) {
		writeErr(w, 404, "task not found")
		return
	}
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	exp, err := loadExport(r, st, taskID, expID)
	if errors.Is(err, sql.ErrNoRows) {
		writeErr(w, 404, "exploration not found")
		return
	}
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	format := strings.ToLower(queryString(r, "format"))
	if format == "" {
		format = "json"
	}
	switch format {
	case "json":
		writeJSON(w, 200, exp)
	case "dot", "graphviz":
		w.Header().Set("Content-Type", "text/vnd.graphviz; charset=utf-8")
		w.WriteHeader(200)
		_, _ = w.Write([]byte(FormatDOT(exp)))
	default:
		writeErr(w, 400, fmt.Sprintf("unsupported format %q (json|dot)", format))
	}
}

func (m *Module) handleTimeline(w http.ResponseWriter, r *http.Request) {
	st := m.getStore()
	if st == nil {
		writeErr(w, 503, "audit module not initialized")
		return
	}
	taskID, expID, err := resolveSubject(r, st)
	if errors.Is(err, sql.ErrNoRows) {
		writeErr(w, 404, "task not found")
		return
	}
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	exp, err := loadExport(r, st, taskID, expID)
	if errors.Is(err, sql.ErrNoRows) {
		writeErr(w, 404, "exploration not found")
		return
	}
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{
		"task_id":        exp.TaskID,
		"exploration_id": exp.ExplorationID,
		"goal":           exp.Goal,
		"status":         exp.Status,
		"stats":          exp.Stats,
		"timeline":       exp.Timeline,
	})
}

func parseDiffSide(r *http.Request, st Store, prefixes ...string) (taskID, expID int64, err error) {
	q := r.URL.Query()
	for _, p := range prefixes {
		expID = queryInt64(q, p+"exploration_id")
		taskID = queryInt64(q, p+"task_id")
		if expID > 0 || taskID > 0 {
			break
		}
	}
	if expID <= 0 && taskID <= 0 {
		return 0, 0, errors.New("missing exploration_id/task_id for side")
	}
	if expID <= 0 {
		expID, err = st.TaskExploration(r.Context(), taskID)
		if err != nil {
			return taskID, 0, err
		}
	}
	return taskID, expID, nil
}

func (m *Module) handleDiff(w http.ResponseWriter, r *http.Request) {
	st := m.getStore()
	if st == nil {
		writeErr(w, 503, "audit module not initialized")
		return
	}
	aTask, aExp, err := parseDiffSide(r, st, "a_", "from_", "left_")
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeErr(w, 404, "side A task not found")
			return
		}
		writeErr(w, 400, "side A: "+err.Error())
		return
	}
	bTask, bExp, err := parseDiffSide(r, st, "b_", "to_", "right_")
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeErr(w, 404, "side B task not found")
			return
		}
		writeErr(w, 400, "side B: "+err.Error())
		return
	}
	a, err := loadExport(r, st, aTask, aExp)
	if errors.Is(err, sql.ErrNoRows) {
		writeErr(w, 404, "side A exploration not found")
		return
	}
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	b, err := loadExport(r, st, bTask, bExp)
	if errors.Is(err, sql.ErrNoRows) {
		writeErr(w, 404, "side B exploration not found")
		return
	}
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, DiffGraphs(a, b))
}

func (m *Module) handleReplay(w http.ResponseWriter, r *http.Request) {
	st := m.getStore()
	if st == nil {
		writeErr(w, 503, "audit module not initialized")
		return
	}
	sessionID := queryString(r, "session_id")
	runID := queryInt64(r.URL.Query(), "run_id")
	if sessionID == "" && runID <= 0 {
		writeErr(w, 400, "session_id or run_id is required")
		return
	}
	rep, err := st.GetReplay(r.Context(), sessionID, runID)
	if errors.Is(err, sql.ErrNoRows) {
		writeErr(w, 404, "executor run not found")
		return
	}
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, rep)
}

func (m *Module) handleSessions(w http.ResponseWriter, r *http.Request) {
	st := m.getStore()
	if st == nil {
		writeErr(w, 503, "audit module not initialized")
		return
	}
	taskID := queryString(r, "task_id")
	sessions, err := st.ListActiveSessions(r.Context(), taskID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	intents, err := st.ListActiveIntents(r.Context(), taskID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if sessions == nil {
		sessions = []ActiveSession{}
	}
	if intents == nil {
		intents = []IntentRef{}
	}
	// Attach executor session ids to the matching intent id (string compare).
	byIntent := map[string]int{}
	for i := range intents {
		byIntent[strconv.FormatInt(intents[i].ID, 10)] = i
		byIntent["intent:"+strconv.FormatInt(intents[i].ID, 10)] = i
	}
	for _, s := range sessions {
		if s.IntentID == "" {
			continue
		}
		if idx, ok := byIntent[strings.TrimSpace(s.IntentID)]; ok {
			intents[idx].Sessions = append(intents[idx].Sessions, s.SessionID)
		}
	}
	writeJSON(w, 200, CooperativeView{
		GeneratedAt:    time.Now().UTC(),
		TaskID:         taskID,
		ActiveSessions: sessions,
		Intents:        intents,
	})
}

func (m *Module) handleCoverage(w http.ResponseWriter, r *http.Request) {
	st := m.getStore()
	if st == nil {
		writeErr(w, 503, "audit module not initialized")
		return
	}
	taskID := queryInt64(r.URL.Query(), "task_id")
	if taskID <= 0 {
		writeErr(w, 400, "task_id is required")
		return
	}
	rep, err := st.CoverageReport(r.Context(), taskID)
	if errors.Is(err, sql.ErrNoRows) {
		writeErr(w, 404, "task not found")
		return
	}
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, rep)
}
