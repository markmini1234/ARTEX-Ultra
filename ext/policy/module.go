package policy

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Autumn-27/artex/ext/kernel"
	"github.com/Autumn-27/artex/traffic"
)

const defaultProxyListen = "127.0.0.1:8790"

// Options configures the policy module. Listen/Upstream override env/settings;
// DisableListener is intended for tests/embedding where only the API is used.
type Options struct {
	Listen          string
	UpstreamRaw     string
	UpstreamURL     *url.URL
	DisableListener bool
}

// Module adapts the policy engine to the ext kernel.
type Module struct {
	opts Options

	mu       sync.RWMutex
	engine   *Engine
	proxy    *Proxy
	proxyURL string
	listener net.Listener
	server   *http.Server
}

var active atomic.Pointer[Module]

// NewModule creates the policy module.
func NewModule(opts Options) *Module { return &Module{opts: opts} }

func (m *Module) Name() string { return "policy" }

// Init is called by the kernel when ext.kernel.enabled and
// ext.policy.enabled are both true.
func (m *Module) Init(ctx context.Context, deps kernel.Deps) error {
	var store *Store
	if deps.DB != nil {
		store = NewStore(deps.DB)
	}
	eng := NewEngine(store, deps.Events)
	if store != nil {
		if err := eng.Load(ctx); err != nil {
			return err
		}
	}
	upRaw := m.resolveUpstream(deps)
	proxy, err := NewProxy(eng, ProxyOptions{
		UpstreamRaw: upRaw,
		UpstreamURL: m.opts.UpstreamURL,
	})
	if err != nil {
		return err
	}
	m.mu.Lock()
	m.engine = eng
	m.proxy = proxy
	m.mu.Unlock()

	listen := m.resolveListen(deps)
	if listen != "" && listen != "-" && listen != "off" {
		ln, err := net.Listen("tcp", listen)
		if err != nil {
			log.Printf("[ext.policy] proxy listen %s failed: %v (API-only mode)", listen, err)
		} else {
			srv := &http.Server{
				Handler:           proxy.Handler(),
				ReadHeaderTimeout: 10 * time.Second,
			}
			m.mu.Lock()
			m.listener = ln
			m.server = srv
			m.proxyURL = proxyURLForListener(ln.Addr().String())
			m.mu.Unlock()
			go func() {
				if err := srv.Serve(ln); err != nil && err != http.ErrServerClosed {
					log.Printf("[ext.policy] proxy stopped: %v", err)
				}
			}()
			log.Printf("[ext.policy] policy proxy listening on %s (upstream=%q)", m.proxyURL, upRaw)
		}
	}
	active.Store(m)
	if deps.Events != nil {
		deps.Events.Publish(ctx, kernel.Event{
			Type: "policy.module.initialized",
			Payload: RedactMap(map[string]any{
				"proxy_url": m.ProxyURL(), "upstream": upRaw,
			}),
		})
	}
	return nil
}

func (m *Module) resolveListen(deps kernel.Deps) string {
	if m.opts.DisableListener {
		return ""
	}
	if strings.TrimSpace(m.opts.Listen) != "" {
		return strings.TrimSpace(m.opts.Listen)
	}
	getenv := deps.Getenv
	if getenv == nil {
		getenv = os.Getenv
	}
	if v := strings.TrimSpace(getenv("ARTEX_EXT_POLICY_PROXY_LISTEN")); v != "" {
		return v
	}
	if deps.Settings != nil {
		if v, ok, err := deps.Settings.GetSetting("ext.policy.proxy_listen"); err == nil && ok {
			return strings.TrimSpace(v)
		}
	}
	return defaultProxyListen
}

func (m *Module) resolveUpstream(deps kernel.Deps) string {
	if m.opts.UpstreamRaw != "" || m.opts.UpstreamURL != nil {
		return m.opts.UpstreamRaw
	}
	raw := strings.TrimSpace(deps.ProxyAddr)
	if raw == "" {
		return ""
	}
	if strings.HasPrefix(raw, ":") {
		raw = "http://127.0.0.1" + raw
	} else if !strings.Contains(raw, "://") {
		raw = "http://" + raw
	}
	if _, err := traffic.ValidateProxyURL(raw); err != nil {
		log.Printf("[ext.policy] ignoring invalid upstream proxy %q: %v", raw, err)
		return ""
	}
	return raw
}

func proxyURLForListener(addr string) string {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return "http://" + addr
	}
	if host == "" || host == "0.0.0.0" || host == "::" || host == "[::]" {
		host = "127.0.0.1"
	}
	return "http://" + net.JoinHostPort(host, port)
}

// Close stops the proxy listener (if any) and clears the active hook pointer.
func (m *Module) Close() error {
	m.mu.Lock()
	srv := m.server
	m.server = nil
	m.listener = nil
	m.proxyURL = ""
	m.mu.Unlock()
	if cur := active.Load(); cur == m {
		active.CompareAndSwap(m, nil)
	}
	if srv != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		return srv.Shutdown(ctx)
	}
	return nil
}

// Engine returns the engine (nil before Init).
func (m *Module) Engine() *Engine {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.engine
}

// ProxyURL returns the listening policy proxy URL ("" when not listening).
func (m *Module) ProxyURL() string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.proxyURL
}

// Routes returns the policy HTTP routes.
func (m *Module) Routes() []kernel.Route {
	return []kernel.Route{
		{Method: "GET", Pattern: "/api/ext/policy/check", Handler: m.handleCheck},
		{Method: "POST", Pattern: "/api/ext/policy/check", Handler: m.handleCheck},
		{Method: "GET", Pattern: "/api/ext/policy/rules", Handler: m.handleRules},
		{Method: "POST", Pattern: "/api/ext/policy/rules", Handler: m.handleRules},
		{Method: "DELETE", Pattern: "/api/ext/policy/rules", Handler: m.handleRules},
		{Method: "GET", Pattern: "/api/ext/policy/limits", Handler: m.handleLimits},
		{Method: "POST", Pattern: "/api/ext/policy/limits", Handler: m.handleLimits},
		{Method: "DELETE", Pattern: "/api/ext/policy/limits", Handler: m.handleLimits},
		{Method: "GET", Pattern: "/api/ext/policy/caps", Handler: m.handleCaps},
		{Method: "POST", Pattern: "/api/ext/policy/caps", Handler: m.handleCaps},
		{Method: "DELETE", Pattern: "/api/ext/policy/caps", Handler: m.handleCaps},
		{Method: "GET", Pattern: "/api/ext/policy/events", Handler: m.handleEvents},
		{Method: "GET", Pattern: "/api/ext/policy/proxy", Handler: m.handleProxyInfo},
	}
}

func extJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func extErr(w http.ResponseWriter, code int, msg string) {
	extJSON(w, code, map[string]any{"error": msg})
}

func decodeJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	if err := dec.Decode(dst); err != nil {
		return fmt.Errorf("bad json: %w", err)
	}
	return nil
}

func (m *Module) currentEngine(w http.ResponseWriter) *Engine {
	eng := m.Engine()
	if eng == nil {
		extErr(w, 503, "policy module not initialized")
		return nil
	}
	return eng
}

func (m *Module) handleCheck(w http.ResponseWriter, r *http.Request) {
	eng := m.currentEngine(w)
	if eng == nil {
		return
	}
	var a Action
	if r.Method == http.MethodPost {
		if err := decodeJSON(w, r, &a); err != nil {
			extErr(w, 400, err.Error())
			return
		}
	} else {
		q := r.URL.Query()
		a = Action{
			TaskID:    q.Get("task_id"),
			CompanyID: q.Get("company_id"),
			Host:      q.Get("host"),
			URL:       q.Get("url"),
			Method:    q.Get("method"),
			Tool:      q.Get("tool"),
			Path:      q.Get("path"),
		}
		if v := q.Get("amount"); v != "" {
			if f, err := strconv.ParseFloat(v, 64); err == nil {
				a.Amount = f
				a.HasAmount = true
			}
		}
		if v := q.Get("destructive"); v == "1" || strings.EqualFold(v, "true") {
			a.Destructive = true
		}
		if v := q.Get("cross_tenant"); v == "1" || strings.EqualFold(v, "true") {
			a.CrossTenant = true
		}
	}
	dec := eng.Check(a)
	extJSON(w, 200, map[string]any{"decision": dec})
}

func (m *Module) handleRules(w http.ResponseWriter, r *http.Request) {
	eng := m.currentEngine(w)
	if eng == nil {
		return
	}
	switch r.Method {
	case http.MethodGet:
		extJSON(w, 200, map[string]any{"rules": eng.ListRules()})
	case http.MethodPost:
		var rule Rule
		if err := decodeJSON(w, r, &rule); err != nil {
			extErr(w, 400, err.Error())
			return
		}
		saved, err := eng.AddRule(r.Context(), rule)
		if err != nil {
			extErr(w, 400, err.Error())
			return
		}
		extJSON(w, 200, map[string]any{"rule": saved})
	case http.MethodDelete:
		id, err := idFromRequest(w, r)
		if err != nil {
			extErr(w, 400, err.Error())
			return
		}
		removed, err := eng.RemoveRule(r.Context(), id)
		if err != nil {
			extErr(w, 500, err.Error())
			return
		}
		if !removed {
			extErr(w, 404, "rule not found")
			return
		}
		extJSON(w, 200, map[string]any{"removed": true, "id": id})
	}
}

func (m *Module) handleLimits(w http.ResponseWriter, r *http.Request) {
	eng := m.currentEngine(w)
	if eng == nil {
		return
	}
	switch r.Method {
	case http.MethodGet:
		extJSON(w, 200, map[string]any{
			"limits":   eng.ListLimits(),
			"counters": eng.Counters(),
		})
	case http.MethodPost:
		var l Limit
		if err := decodeJSON(w, r, &l); err != nil {
			extErr(w, 400, err.Error())
			return
		}
		saved, err := eng.SetLimit(r.Context(), l)
		if err != nil {
			extErr(w, 400, err.Error())
			return
		}
		extJSON(w, 200, map[string]any{"limit": saved})
	case http.MethodDelete:
		id, err := idFromRequest(w, r)
		if err != nil {
			extErr(w, 400, err.Error())
			return
		}
		removed, err := eng.DeleteLimit(r.Context(), id)
		if err != nil {
			extErr(w, 500, err.Error())
			return
		}
		if !removed {
			extErr(w, 404, "limit not found")
			return
		}
		extJSON(w, 200, map[string]any{"removed": true, "id": id})
	}
}

type capRequest struct {
	ID            int64   `json:"id"`
	Scope         string  `json:"scope"`
	ScopeID       string  `json:"scope_id"`
	Name          string  `json:"name"`
	Metric        string  `json:"metric"`
	Threshold     float64 `json:"threshold"`
	WindowSeconds int     `json:"window_seconds"`
	Enabled       *bool   `json:"enabled"`
}

func (m *Module) handleCaps(w http.ResponseWriter, r *http.Request) {
	eng := m.currentEngine(w)
	if eng == nil {
		return
	}
	switch r.Method {
	case http.MethodGet:
		extJSON(w, 200, map[string]any{"caps": eng.ListCaps()})
	case http.MethodPost:
		var req capRequest
		if err := decodeJSON(w, r, &req); err != nil {
			extErr(w, 400, err.Error())
			return
		}
		enabled := true
		if req.Enabled != nil {
			enabled = *req.Enabled
		} else if req.ID > 0 {
			for _, existing := range eng.ListCaps() {
				if existing.ID == req.ID {
					enabled = existing.Enabled
					break
				}
			}
		}
		saved, err := eng.UpsertCap(r.Context(), CapRule{
			ID: req.ID, Scope: req.Scope, ScopeID: req.ScopeID, Name: req.Name,
			Metric: req.Metric, Threshold: req.Threshold, WindowSeconds: req.WindowSeconds, Enabled: enabled,
		})
		if err != nil {
			extErr(w, 400, err.Error())
			return
		}
		extJSON(w, 200, map[string]any{"cap": saved})
	case http.MethodDelete:
		id, err := idFromRequest(w, r)
		if err != nil {
			extErr(w, 400, err.Error())
			return
		}
		removed, err := eng.DeleteCap(r.Context(), id)
		if err != nil {
			extErr(w, 500, err.Error())
			return
		}
		if !removed {
			extErr(w, 404, "cap not found")
			return
		}
		extJSON(w, 200, map[string]any{"removed": true, "id": id})
	}
}

func (m *Module) handleEvents(w http.ResponseWriter, r *http.Request) {
	eng := m.currentEngine(w)
	if eng == nil {
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	events, err := eng.ListEvents(r.Context(), limit)
	if err != nil {
		extErr(w, 500, err.Error())
		return
	}
	if events == nil {
		events = []PolicyEvent{}
	}
	extJSON(w, 200, map[string]any{"events": events})
}

func (m *Module) handleProxyInfo(w http.ResponseWriter, r *http.Request) {
	m.mu.RLock()
	info := map[string]any{
		"enabled":   m.engine != nil,
		"proxy_url": m.proxyURL,
	}
	if m.proxy != nil && m.proxy.Upstream() != nil {
		info["upstream"] = RedactString(m.proxy.Upstream().String())
	}
	m.mu.RUnlock()
	extJSON(w, 200, info)
}

func idFromRequest(w http.ResponseWriter, r *http.Request) (int64, error) {
	if raw := strings.TrimSpace(r.URL.Query().Get("id")); raw != "" {
		id, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || id <= 0 {
			return 0, fmt.Errorf("invalid id")
		}
		return id, nil
	}
	var body struct {
		ID int64 `json:"id"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		return 0, fmt.Errorf("id is required")
	}
	if body.ID <= 0 {
		return 0, fmt.Errorf("invalid id")
	}
	return body.ID, nil
}

// EgressProxyURL returns the active policy proxy URL when the module is
// enabled and listening (used by the server ProxyAddr hook).
func EgressProxyURL() string {
	m := active.Load()
	if m == nil {
		return ""
	}
	return m.ProxyURL()
}

// ToolActionGuard returns the guard action callback for the active module, or
// nil when the policy module is disabled.
func ToolActionGuard() func(context.Context, string, []byte) (bool, string) {
	m := active.Load()
	if m == nil {
		return nil
	}
	eng := m.Engine()
	if eng == nil {
		return nil
	}
	return eng.GuardAction
}
