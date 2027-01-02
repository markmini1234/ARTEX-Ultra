package browser

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"

	"github.com/Autumn-27/artex/ext/kernel"
)

// Module adapts the browser subsystem to the ext kernel. It owns the
// /api/ext/browser/* routes and is initialized only when ext.kernel.enabled
// and ext.browser.enabled are true.
type Module struct {
	opts Options

	mu    sync.RWMutex
	store ProfileStore
	mgr   *Manager
	deps  kernel.Deps
}

// NewModule creates the browser module.
func NewModule(opts Options) *Module { return &Module{opts: opts} }

func (m *Module) Name() string { return "browser" }

// Init applies ext/browser/schema.sql and starts the session manager.
func (m *Module) Init(ctx context.Context, deps kernel.Deps) error {
	m.deps = deps
	if deps.DB != nil {
		if err := EnsureSchema(ctx, deps.DB); err != nil {
			return fmt.Errorf("browser: apply schema: %w", err)
		}
	}
	opts := m.opts
	if opts.DataDir == "" {
		opts.DataDir = deps.DataDir
	}
	if opts.Getenv == nil {
		if deps.Getenv != nil {
			opts.Getenv = deps.Getenv
		}
	}
	if opts.ProxyResolver == nil && deps.DB != nil {
		db := deps.DB
		opts.ProxyResolver = func(ctx context.Context, ref string) (string, error) {
			// M5 proxy pool integration: resolve ext_proxies rows by name/label
			// when available; otherwise accept full proxy URLs.
			var endpoint string
			err := db.QueryRowContext(ctx,
				`SELECT endpoint FROM ext_proxies WHERE name=$1 OR label=$1 LIMIT 1`, ref,
			).Scan(&endpoint)
			if err == nil && strings.TrimSpace(endpoint) != "" {
				return strings.TrimSpace(endpoint), nil
			}
			return ResolveProxyURL(ref)
		}
	}
	if opts.EventSink == nil && deps.Events != nil {
		events := deps.Events
		opts.EventSink = func(eventType string, payload map[string]any) {
			taskID, _ := payload["task_id"].(string)
			sessionID, _ := payload["session_id"].(string)
			events.Publish(context.Background(), kernel.Event{
				Type:      eventType,
				TaskID:    taskID,
				SessionID: sessionID,
				Payload:   payload,
			})
		}
	}
	store := m.opts.Store
	if store == nil {
		if deps.DB == nil {
			return errors.New("browser: database handle is required")
		}
		store = NewStore(deps.DB)
	}
	opts.Store = store
	m.mu.Lock()
	m.store = store
	m.mgr = NewManager(opts, store)
	m.mu.Unlock()
	if deps.Events != nil {
		deps.Events.Publish(context.Background(), kernel.Event{
			Type:    "browser.module.initialized",
			Payload: map[string]any{"data_dir": opts.DataDir},
		})
	}
	return nil
}

// Routes returns the browser module's HTTP routes.
func (m *Module) Routes() []kernel.Route {
	return []kernel.Route{
		{Method: "GET", Pattern: "/api/ext/browser/profiles", Handler: m.handleListProfiles},
		{Method: "POST", Pattern: "/api/ext/browser/profiles", Handler: m.handleUpsertProfile},
		{Method: "GET", Pattern: "/api/ext/browser/profiles/{id}", Handler: m.handleGetProfile},
		{Method: "PUT", Pattern: "/api/ext/browser/profiles/{id}", Handler: m.handleUpdateProfile},
		{Method: "DELETE", Pattern: "/api/ext/browser/profiles/{id}", Handler: m.handleDeleteProfile},
		{Method: "GET", Pattern: "/api/ext/browser/binaries", Handler: m.handleListBinaries},
		{Method: "GET", Pattern: "/api/ext/browser/sessions", Handler: m.handleListSessions},
		{Method: "POST", Pattern: "/api/ext/browser/sessions", Handler: m.handleCreateSession},
		{Method: "GET", Pattern: "/api/ext/browser/sessions/{id}", Handler: m.handleGetSession},
		{Method: "DELETE", Pattern: "/api/ext/browser/sessions/{id}", Handler: m.handleCloseSession},
		{Method: "POST", Pattern: "/api/ext/browser/sessions/{id}/close", Handler: m.handleCloseSession},
		{Method: "POST", Pattern: "/api/ext/browser/sessions/{id}/navigate", Handler: m.handleNavigate},
		{Method: "POST", Pattern: "/api/ext/browser/sessions/{id}/evaluate", Handler: m.handleEvaluate},
		{Method: "GET", Pattern: "/api/ext/browser/sessions/{id}/snapshot", Handler: m.handleSnapshot},
		{Method: "POST", Pattern: "/api/ext/browser/sessions/{id}/snapshot", Handler: m.handleSnapshot},
		{Method: "GET", Pattern: "/api/ext/browser/sessions/{id}/screenshot", Handler: m.handleScreenshot},
		{Method: "POST", Pattern: "/api/ext/browser/sessions/{id}/screenshot", Handler: m.handleScreenshot},
		{Method: "POST", Pattern: "/api/ext/browser/sessions/{id}/intercept", Handler: m.handleIntercept},
		{Method: "GET", Pattern: "/api/ext/browser/tools", Handler: m.handleTools},
		{Method: "POST", Pattern: "/api/ext/browser/mcp", Handler: m.handleMCP},
	}
}

// Close shuts down all browser sessions.
func (m *Module) Close() error {
	m.mu.Lock()
	mgr := m.mgr
	m.mgr = nil
	m.mu.Unlock()
	if mgr != nil {
		return mgr.Close()
	}
	return nil
}

// Manager returns the session manager (nil before Init).
func (m *Module) Manager() *Manager {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.mgr
}

// Store returns the profile store (nil before Init).
func (m *Module) Store() ProfileStore {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.store
}

func (m *Module) getenv() func(string) string {
	if m.opts.Getenv != nil {
		return m.opts.Getenv
	}
	if m.deps.Getenv != nil {
		return m.deps.Getenv
	}
	return nil
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]any{"error": msg})
}

func (m *Module) handleListProfiles(w http.ResponseWriter, r *http.Request) {
	store := m.Store()
	if store == nil {
		writeErr(w, http.StatusServiceUnavailable, "browser module not initialized")
		return
	}
	profiles, err := store.ListProfiles(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"profiles": profiles})
}

func decodeJSONBody(w http.ResponseWriter, r *http.Request, v any, limit int64) []byte {
	if limit <= 0 {
		limit = 1 << 20
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, limit+1))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "read body: "+err.Error())
		return nil
	}
	if int64(len(body)) > limit {
		writeErr(w, http.StatusRequestEntityTooLarge, "body too large")
		return nil
	}
	if err := json.Unmarshal(body, v); err != nil {
		writeErr(w, http.StatusBadRequest, "bad json: "+err.Error())
		return nil
	}
	return body
}

func (m *Module) handleUpsertProfile(w http.ResponseWriter, r *http.Request) {
	store := m.Store()
	if store == nil {
		writeErr(w, http.StatusServiceUnavailable, "browser module not initialized")
		return
	}
	var p Profile
	body := decodeJSONBody(w, r, &p, 1<<20)
	if body == nil {
		return
	}
	// Default Enabled=true when the field is omitted.
	var raw map[string]json.RawMessage
	if json.Unmarshal(body, &raw) == nil {
		if _, ok := raw["enabled"]; !ok {
			p.Enabled = true
		}
	}
	p.ID = 0
	p.Normalize()
	if err := validateProfile(p); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	out, err := store.UpsertProfile(r.Context(), p)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	m.publishProfile(r.Context(), "browser.profile.upserted", out)
	writeJSON(w, http.StatusOK, map[string]any{"profile": out})
}

func (m *Module) handleGetProfile(w http.ResponseWriter, r *http.Request) {
	store := m.Store()
	if store == nil {
		writeErr(w, http.StatusServiceUnavailable, "browser module not initialized")
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid profile id")
		return
	}
	p, err := store.GetProfile(r.Context(), id)
	if errors.Is(err, ErrNotFound) {
		writeErr(w, http.StatusNotFound, "profile not found")
		return
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"profile": p})
}

func (m *Module) handleUpdateProfile(w http.ResponseWriter, r *http.Request) {
	store := m.Store()
	if store == nil {
		writeErr(w, http.StatusServiceUnavailable, "browser module not initialized")
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid profile id")
		return
	}
	existing, err := store.GetProfile(r.Context(), id)
	if errors.Is(err, ErrNotFound) {
		writeErr(w, http.StatusNotFound, "profile not found")
		return
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	var p Profile
	body := decodeJSONBody(w, r, &p, 1<<20)
	if body == nil {
		return
	}
	p.ID = id
	if strings.TrimSpace(p.Name) == "" {
		p.Name = existing.Name
	}
	var raw map[string]json.RawMessage
	if json.Unmarshal(body, &raw) == nil {
		if _, ok := raw["enabled"]; !ok {
			p.Enabled = existing.Enabled
		}
	}
	p.Normalize()
	if err := validateProfile(p); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	out, err := store.UpsertProfile(r.Context(), p)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeErr(w, http.StatusNotFound, "profile not found")
			return
		}
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	m.publishProfile(r.Context(), "browser.profile.upserted", out)
	writeJSON(w, http.StatusOK, map[string]any{"profile": out})
}

func (m *Module) handleDeleteProfile(w http.ResponseWriter, r *http.Request) {
	store := m.Store()
	if store == nil {
		writeErr(w, http.StatusServiceUnavailable, "browser module not initialized")
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid profile id")
		return
	}
	if err := store.DeleteProfile(r.Context(), id); err != nil {
		if errors.Is(err, ErrNotFound) {
			writeErr(w, http.StatusNotFound, "profile not found")
			return
		}
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true, "id": id})
}

func (m *Module) publishProfile(ctx context.Context, typ string, p Profile) {
	if k := kernel.Current(); k != nil {
		k.Publish(ctx, kernel.Event{
			Type:    typ,
			Payload: map[string]any{"id": p.ID, "name": p.Name, "enabled": p.Enabled},
		})
	}
}

func (m *Module) handleListBinaries(w http.ResponseWriter, r *http.Request) {
	store := m.Store()
	if store == nil {
		writeErr(w, http.StatusServiceUnavailable, "browser module not initialized")
		return
	}
	profiles, err := store.ListProfiles(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	getenv := m.getenv()
	binaries := ListBinaries(r.Context(), profiles, getenv)
	defaultPath, defaultStealth, defaultErr := ResolveBinary(nil, getenv)
	resp := map[string]any{
		"binaries": binaries,
		"env": map[string]any{
			BinaryEnvKey: envLookup(getenv, BinaryEnvKey),
		},
		"resolved": map[string]any{
			"path":    defaultPath,
			"stealth": defaultStealth,
		},
	}
	if defaultErr != nil {
		resp["resolved"].(map[string]any)["error"] = defaultErr.Error()
	}
	writeJSON(w, http.StatusOK, resp)
}

func (m *Module) manager() (*Manager, bool) {
	mgr := m.Manager()
	return mgr, mgr != nil
}

func (m *Module) handleListSessions(w http.ResponseWriter, r *http.Request) {
	mgr, ok := m.manager()
	if !ok {
		writeErr(w, http.StatusServiceUnavailable, "browser module not initialized")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"sessions": mgr.ListSessions(r.URL.Query().Get("task_id"))})
}

func (m *Module) handleCreateSession(w http.ResponseWriter, r *http.Request) {
	mgr, ok := m.manager()
	if !ok {
		writeErr(w, http.StatusServiceUnavailable, "browser module not initialized")
		return
	}
	var req CreateSessionRequest
	if decodeJSONBody(w, r, &req, 1<<20) == nil {
		return
	}
	s, err := mgr.CreateSession(r.Context(), req)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"session": s.Info()})
}

func (m *Module) handleGetSession(w http.ResponseWriter, r *http.Request) {
	mgr, ok := m.manager()
	if !ok {
		writeErr(w, http.StatusServiceUnavailable, "browser module not initialized")
		return
	}
	s, ok := mgr.GetSession(r.PathValue("id"))
	if !ok {
		writeErr(w, http.StatusNotFound, "session not found")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"session": s.Info()})
}

func (m *Module) handleCloseSession(w http.ResponseWriter, r *http.Request) {
	mgr, ok := m.manager()
	if !ok {
		writeErr(w, http.StatusServiceUnavailable, "browser module not initialized")
		return
	}
	id := r.PathValue("id")
	if err := mgr.CloseSession(id); err != nil {
		if errors.Is(err, ErrNotFound) {
			writeErr(w, http.StatusNotFound, "session not found")
			return
		}
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"closed": true, "id": id})
}

func (m *Module) sessionFor(w http.ResponseWriter, r *http.Request) (*Session, bool) {
	mgr, ok := m.manager()
	if !ok {
		writeErr(w, http.StatusServiceUnavailable, "browser module not initialized")
		return nil, false
	}
	s, ok := mgr.GetSession(r.PathValue("id"))
	if !ok {
		writeErr(w, http.StatusNotFound, "session not found")
		return nil, false
	}
	return s, true
}

func (m *Module) handleNavigate(w http.ResponseWriter, r *http.Request) {
	s, ok := m.sessionFor(w, r)
	if !ok {
		return
	}
	var req struct {
		URL string `json:"url"`
	}
	if decodeJSONBody(w, r, &req, 1<<20) == nil {
		return
	}
	res, err := s.Navigate(r.Context(), req.URL)
	if err != nil {
		writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"navigation": res})
}

func (m *Module) handleEvaluate(w http.ResponseWriter, r *http.Request) {
	s, ok := m.sessionFor(w, r)
	if !ok {
		return
	}
	var req struct {
		Expression string `json:"expression"`
	}
	if decodeJSONBody(w, r, &req, 1<<20) == nil {
		return
	}
	v, err := s.Evaluate(r.Context(), req.Expression)
	if err != nil {
		writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"value": v})
}

func (m *Module) handleSnapshot(w http.ResponseWriter, r *http.Request) {
	s, ok := m.sessionFor(w, r)
	if !ok {
		return
	}
	snap, err := s.Snapshot(r.Context())
	if err != nil {
		writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"snapshot": snap})
}

func (m *Module) handleScreenshot(w http.ResponseWriter, r *http.Request) {
	s, ok := m.sessionFor(w, r)
	if !ok {
		return
	}
	data, err := s.Screenshot(r.Context())
	if err != nil {
		writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"format":   "png",
		"encoding": "base64",
		"data":     base64.StdEncoding.EncodeToString(data),
		"bytes":    len(data),
	})
}

func (m *Module) handleIntercept(w http.ResponseWriter, r *http.Request) {
	s, ok := m.sessionFor(w, r)
	if !ok {
		return
	}
	var req struct {
		Rules []Rule `json:"rules"`
	}
	if decodeJSONBody(w, r, &req, 1<<20) == nil {
		return
	}
	if len(req.Rules) == 0 {
		if err := s.SetHook(r.Context(), nil); err != nil {
			writeErr(w, http.StatusBadGateway, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "rules": 0})
		return
	}
	hook, err := NewRuleHook(req.Rules)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "bad rule regex: "+err.Error())
		return
	}
	if err := s.SetHook(r.Context(), hook); err != nil {
		writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "rules": len(req.Rules)})
}
