// Package kernel is the M0 extension kernel for ARTEX Ultra.
//
// It provides a module registry, feature-flagged configuration, an in-process
// event bus and a Deps struct shared with modules. Upstream core code touches
// this package only through the marked `// ARTEX-EXT(kernel)` hooks.
package kernel

import (
	"context"
	"database/sql"
	"fmt"
	"log"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
)

// Route is an HTTP route contributed by a module. Routes are mounted under
// the existing API auth middleware by the server hook.
type Route struct {
	Method  string
	Pattern string
	Handler http.HandlerFunc
}

// Module is implemented by every ext/<name> package.
type Module interface {
	Name() string
	Init(ctx context.Context, deps Deps) error
	Routes() []Route
	Close() error
}

// Deps carries the shared dependencies handed to every module.
type Deps struct {
	DB        *sql.DB
	Settings  SettingsStore
	Events    *Bus
	DataDir   string
	ProxyAddr string
	Version   string
	Logger    *log.Logger
	Getenv    func(string) string
}

func (d Deps) logger() *log.Logger {
	if d.Logger != nil {
		return d.Logger
	}
	return log.Default()
}

func (d Deps) getenv(key string) string {
	if d.Getenv != nil {
		return d.Getenv(key)
	}
	return os.Getenv(key)
}

// Kernel is the registry + runtime state for all extension modules.
type Kernel struct {
	cfg    Config
	deps   Deps
	events *Bus

	mu          sync.RWMutex
	order       []string
	modules     map[string]Module
	initialized map[string]bool
	routes      []Route
	closed      bool
}

// New creates a kernel with the resolved config and shared deps.
func New(cfg Config, deps Deps) *Kernel {
	events := deps.Events
	if events == nil {
		events = NewBus()
	}
	deps.Events = events
	k := &Kernel{
		cfg:         cfg,
		deps:        deps,
		events:      events,
		modules:     map[string]Module{},
		initialized: map[string]bool{},
	}
	if deps.DB != nil {
		events.SetPersister(func(ctx context.Context, ev Event) error {
			_, err := deps.DB.ExecContext(ctx, `
INSERT INTO ext_events(event_type, task_id, session_id, payload, created_at)
VALUES ($1, $2, $3, $4::jsonb, $5)`,
				ev.Type, ev.TaskID, ev.SessionID, string(marshalPayload(ev.Payload)), ev.Time)
			return err
		})
	}
	return k
}

// Config returns the active kernel config.
func (k *Kernel) Config() Config { return k.cfg }

// Enabled reports whether the kernel feature flag is on.
func (k *Kernel) Enabled() bool { return k != nil && k.cfg.Enabled }

// Deps returns the dependency bundle (with the kernel's event bus attached).
func (k *Kernel) Deps() Deps { return k.deps }

// Events returns the shared event bus.
func (k *Kernel) Events() *Bus {
	if k == nil {
		return nil
	}
	return k.events
}

// Register adds a module. Names must be unique.
func (k *Kernel) Register(m Module) error {
	if m == nil {
		return fmt.Errorf("kernel: nil module")
	}
	name := strings.ToLower(strings.TrimSpace(m.Name()))
	if name == "" {
		return fmt.Errorf("kernel: module with empty name")
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if _, exists := k.modules[name]; exists {
		return fmt.Errorf("kernel: module %q already registered", name)
	}
	k.modules[name] = m
	k.order = append(k.order, name)
	return nil
}

// Module returns a registered module by name.
func (k *Kernel) Module(name string) Module {
	k.mu.RLock()
	defer k.mu.RUnlock()
	return k.modules[strings.ToLower(name)]
}

// ModuleNames lists registered module names in registration order.
func (k *Kernel) ModuleNames() []string {
	k.mu.RLock()
	defer k.mu.RUnlock()
	out := append([]string(nil), k.order...)
	return out
}

// Init initializes every registered module whose flag is enabled. If the
// kernel itself is disabled, nothing is initialized (default-off contract).
func (k *Kernel) Init(ctx context.Context) error {
	if !k.cfg.Enabled {
		return nil
	}
	k.mu.RLock()
	order := append([]string(nil), k.order...)
	mods := make([]Module, 0, len(order))
	for _, n := range order {
		mods = append(mods, k.modules[n])
	}
	k.mu.RUnlock()
	for _, m := range mods {
		name := strings.ToLower(m.Name())
		if !k.cfg.ModuleEnabled(name) {
			continue
		}
		if err := m.Init(ctx, k.deps); err != nil {
			return fmt.Errorf("kernel: init module %s: %w", name, err)
		}
		var routes []Route
		for _, r := range m.Routes() {
			if r.Method == "" || r.Pattern == "" || r.Handler == nil {
				continue
			}
			routes = append(routes, r)
		}
		k.mu.Lock()
		k.initialized[name] = true
		k.routes = append(k.routes, routes...)
		k.mu.Unlock()
	}
	return nil
}

// InitializedModules lists modules successfully initialized by Init.
func (k *Kernel) InitializedModules() []string {
	if k == nil {
		return nil
	}
	k.mu.RLock()
	defer k.mu.RUnlock()
	out := []string{}
	for _, name := range k.order {
		if k.initialized[name] {
			out = append(out, name)
		}
	}
	return out
}

// Routes returns all routes contributed by initialized modules.
func (k *Kernel) Routes() []Route {
	if k == nil {
		return nil
	}
	k.mu.RLock()
	defer k.mu.RUnlock()
	return append([]Route(nil), k.routes...)
}

// Close shuts down initialized modules in reverse order and closes the bus.
func (k *Kernel) Close() error {
	if k == nil {
		return nil
	}
	k.mu.Lock()
	if k.closed {
		k.mu.Unlock()
		return nil
	}
	k.closed = true
	order := append([]string(nil), k.order...)
	mods := k.modules
	initialized := k.initialized
	k.mu.Unlock()

	var firstErr error
	for i := len(order) - 1; i >= 0; i-- {
		name := order[i]
		if !initialized[name] {
			continue
		}
		if err := mods[name].Close(); err != nil && firstErr == nil {
			firstErr = fmt.Errorf("kernel: close module %s: %w", name, err)
		}
	}
	k.events.Close()
	return firstErr
}

// Publish forwards an event to the shared bus.
func (k *Kernel) Publish(ctx context.Context, ev Event) Event {
	if k == nil || k.events == nil {
		return ev
	}
	return k.events.Publish(ctx, ev)
}

// Subscribe wraps the shared bus Subscribe.
func (k *Kernel) Subscribe(buffer int, types ...string) *Subscription {
	if k == nil || k.events == nil {
		return nil
	}
	return k.events.Subscribe(buffer, types...)
}

var current atomic.Pointer[Kernel]

// SetCurrent installs the process-wide kernel (nil clears it).
func SetCurrent(k *Kernel) { current.Store(k) }

// Current returns the process-wide kernel or nil when never bootstrapped.
func Current() *Kernel { return current.Load() }

// Bootstrap loads config, registers modules, initializes enabled ones and
// installs the process-wide kernel. It is safe to call once at startup.
func Bootstrap(ctx context.Context, deps Deps, modules ...Module) (*Kernel, error) {
	names := make([]string, 0, len(modules))
	for _, m := range modules {
		if m != nil {
			names = append(names, m.Name())
		}
	}
	getenv := deps.getenv
	cfg := LoadConfig(deps.Settings, getenv, names...)
	if cfg.DataDir == "" {
		cfg.DataDir = deps.DataDir
	}
	cfg.ProxyAddr = deps.ProxyAddr
	k := New(cfg, deps)
	// Deterministic registration order.
	sorted := append([]Module(nil), modules...)
	sort.SliceStable(sorted, func(i, j int) bool {
		return strings.ToLower(sorted[i].Name()) < strings.ToLower(sorted[j].Name())
	})
	for _, m := range sorted {
		if m == nil {
			continue
		}
		if err := k.Register(m); err != nil {
			return nil, err
		}
	}
	if err := k.Init(ctx); err != nil {
		_ = k.Close()
		return nil, err
	}
	SetCurrent(k)
	if cfg.Enabled {
		deps.logger().Printf("[ext] kernel enabled (modules: %v, max_concurrent_runs=%d)", k.ModuleNames(), cfg.MaxConcurrentRuns)
	} else {
		deps.logger().Printf("[ext] kernel disabled (set ext.kernel.enabled=true or ARTEX_EXT_ENABLED=true)")
	}
	return k, nil
}

// CloseCurrent closes and clears the process-wide kernel.
func CloseCurrent() error {
	k := current.Swap(nil)
	if k == nil {
		return nil
	}
	return k.Close()
}
