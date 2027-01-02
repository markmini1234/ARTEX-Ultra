package executor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"

	"github.com/Autumn-27/artex/ext/kernel"
)

// Module adapts the executor subsystem to the ext kernel. It owns the
// ext_executor_* API routes; the kernel/server hooks mount them behind the
// existing auth middleware.
type Module struct {
	opts Options

	mu       sync.RWMutex
	store    *Store
	adapters *Registry
}

// NewModule creates the executor module. Options configure the built-in
// adapters (binary paths, runner, timeout, container).
func NewModule(opts Options) *Module {
	return &Module{opts: opts, adapters: DefaultRegistry(opts)}
}

func (m *Module) Name() string { return "executor" }

// Init is called by the kernel when ext.kernel.enabled and
// ext.executor.enabled are both true.
func (m *Module) Init(_ context.Context, deps kernel.Deps) error {
	if deps.DB == nil {
		return errors.New("executor: database handle is required")
	}
	m.mu.Lock()
	m.store = NewStore(deps.DB)
	if m.adapters == nil {
		m.adapters = DefaultRegistry(m.opts)
	}
	m.mu.Unlock()
	if deps.Events != nil {
		deps.Events.Publish(context.Background(), kernel.Event{
			Type:    "executor.module.initialized",
			Payload: map[string]any{"adapters": m.adapters.Names()},
		})
	}
	return nil
}

// Routes returns the executor HTTP routes contributed to the server.
func (m *Module) Routes() []kernel.Route {
	return []kernel.Route{
		{Method: "GET", Pattern: "/api/ext/executors/profiles", Handler: m.handleListProfiles},
		{Method: "POST", Pattern: "/api/ext/executors/profiles", Handler: m.handleUpsertProfile},
		{Method: "GET", Pattern: "/api/ext/executors/runs", Handler: m.handleListRuns},
		{Method: "GET", Pattern: "/api/ext/executors/adapters", Handler: m.handleListAdapters},
	}
}

func (m *Module) Close() error { return nil }

// Store exposes the underlying store (nil before Init).
func (m *Module) Store() *Store {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.store
}

// Adapters exposes the adapter registry.
func (m *Module) Adapters() *Registry {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.adapters
}

func extJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func extErr(w http.ResponseWriter, code int, msg string) {
	extJSON(w, code, map[string]any{"error": msg})
}

func (m *Module) handleListAdapters(w http.ResponseWriter, _ *http.Request) {
	reg := m.Adapters()
	if reg == nil {
		extJSON(w, 200, map[string]any{"adapters": AdapterNames()})
		return
	}
	extJSON(w, 200, map[string]any{"adapters": reg.Names()})
}

func (m *Module) handleListProfiles(w http.ResponseWriter, r *http.Request) {
	store := m.Store()
	if store == nil {
		extErr(w, 503, "executor module not initialized")
		return
	}
	profiles, err := store.ListProfiles(r.Context())
	if err != nil {
		extErr(w, 500, err.Error())
		return
	}
	extJSON(w, 200, map[string]any{
		"profiles": profiles,
		"adapters": m.Adapters().Names(),
	})
}

type profileRequest struct {
	Name    string          `json:"name"`
	Adapter string          `json:"adapter"`
	Enabled *bool           `json:"enabled"`
	Config  json.RawMessage `json:"config"`
}

func (m *Module) handleUpsertProfile(w http.ResponseWriter, r *http.Request) {
	var req profileRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	if err := dec.Decode(&req); err != nil {
		extErr(w, 400, "bad json: "+err.Error())
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	req.Adapter = strings.ToLower(strings.TrimSpace(req.Adapter))
	if req.Name == "" {
		extErr(w, 400, "name is required")
		return
	}
	if len(req.Name) > 128 {
		extErr(w, 400, "name too long")
		return
	}
	reg := m.Adapters()
	if reg == nil {
		extErr(w, 503, "executor module not initialized")
		return
	}
	if _, ok := reg.Get(req.Adapter); !ok {
		extErr(w, 400, fmt.Sprintf("unknown adapter %q (known: %s)", req.Adapter, strings.Join(reg.Names(), ", ")))
		return
	}
	store := m.Store()
	if store == nil {
		extErr(w, 503, "executor module not initialized")
		return
	}
	cfg := req.Config
	if len(cfg) == 0 || string(cfg) == "null" {
		cfg = json.RawMessage(`{}`)
	}
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	p, err := store.UpsertProfile(r.Context(), Profile{
		Name:    req.Name,
		Adapter: req.Adapter,
		Enabled: enabled,
		Config:  cfg,
	})
	if err != nil {
		extErr(w, 500, err.Error())
		return
	}
	if k := kernel.Current(); k != nil {
		k.Publish(r.Context(), kernel.Event{
			Type:    "executor.profile.upserted",
			Payload: map[string]any{"name": p.Name, "adapter": p.Adapter, "enabled": p.Enabled},
		})
	}
	extJSON(w, 200, map[string]any{"profile": p})
}

func (m *Module) handleListRuns(w http.ResponseWriter, r *http.Request) {
	store := m.Store()
	if store == nil {
		extErr(w, 503, "executor module not initialized")
		return
	}
	q := r.URL.Query()
	limit := 50
	if v := q.Get("limit"); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			limit = n
		}
	}
	runs, err := store.ListRuns(r.Context(), RunFilter{
		TaskID:    q.Get("task_id"),
		Profile:   q.Get("profile"),
		SessionID: q.Get("session_id"),
		Status:    q.Get("status"),
		Limit:     limit,
	})
	if err != nil {
		extErr(w, 500, err.Error())
		return
	}
	extJSON(w, 200, map[string]any{"runs": runs})
}
