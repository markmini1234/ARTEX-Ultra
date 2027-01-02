package recon

import (
	"context"
	"errors"
	"log"
	"os"
	"sync"
	"time"

	extschema "github.com/Autumn-27/artex/ext"
	"github.com/Autumn-27/artex/ext/kernel"
	"github.com/Autumn-27/artex/ext/recon/tools"
)

// Options configures the recon module; zero values use production defaults.
type Options struct {
	Store        Store
	Registry     *tools.Registry
	Runner       tools.Runner
	Scope        ScopeChecker
	Sink         Sink
	TickInterval time.Duration
	GlobalCap    int
	PerTaskCap   int
	ToolTimeout  time.Duration
	Binaries     map[string]string
	Logger       *log.Logger
}

// Module adapts the recon engine to the ext kernel.
type Module struct {
	opts Options

	mu       sync.RWMutex
	store    Store
	engine   *Engine
	reactive *ReactiveLoop
	cancel   context.CancelFunc
	ready    bool
}

func NewModule(opts Options) *Module { return &Module{opts: opts} }

func (m *Module) Name() string { return "recon" }

func (m *Module) Init(ctx context.Context, deps kernel.Deps) error {
	if ctx == nil {
		ctx = context.Background()
	}
	store := m.opts.Store
	if store == nil {
		if deps.DB == nil {
			return errors.New("recon: store or database handle is required")
		}
		// ARTEX-EXT(recon): make sure our idempotent tables exist even if the
		// boot schema hook was skipped (e.g. relaxed/sqlite dev boot).
		if err := extschema.ApplySchema(ctx, deps.DB); err != nil {
			return err
		}
		store = NewSQLStore(deps.DB)
	}
	logger := m.opts.Logger
	if logger == nil {
		logger = deps.Logger
	}
	if logger == nil {
		logger = log.Default()
	}
	registry := m.opts.Registry
	if registry == nil {
		registry = tools.DefaultRegistry()
	}
	runner := m.opts.Runner
	if runner == nil {
		runner = tools.LocalRunner{}
	}
	scope := m.opts.Scope
	if scope == nil {
		if deps.DB != nil {
			scope = NewSQLScopeChecker(deps.DB)
		} else {
			scope = AllowAllScope{}
		}
	}
	sink := m.opts.Sink
	if sink == nil && deps.DB != nil {
		sink = NewSQLUpstreamSink(deps.DB)
	}
	getenv := deps.Getenv
	if getenv == nil {
		getenv = defaultGetenv
	}
	engine := NewEngine(EngineOptions{
		Store:        store,
		Registry:     registry,
		Runner:       runner,
		Scope:        scope,
		Sink:         sink,
		Settings:     deps.Settings,
		Events:       deps.Events,
		Getenv:       getenv,
		Logger:       logger,
		TickInterval: m.opts.TickInterval,
		GlobalCap:    m.opts.GlobalCap,
		PerTaskCap:   m.opts.PerTaskCap,
		WorkerID:     "recon-" + m.Name(),
		ToolTimeout:  m.opts.ToolTimeout,
		Binaries:     m.opts.Binaries,
	})
	reactive := NewReactiveLoop(store, deps.Events, deps.Settings, logger)
	loopCtx, cancel := context.WithCancel(context.Background())

	m.mu.Lock()
	m.store = store
	m.engine = engine
	m.reactive = reactive
	m.cancel = cancel
	m.ready = true
	m.mu.Unlock()

	if deps.Settings != nil {
		if v, ok, err := deps.Settings.GetSetting("ext.recon.paused"); err == nil && ok && (v == "true" || v == "1") {
			engine.Pause()
		}
	}
	engine.Start(loopCtx)
	reactive.Start(loopCtx)
	if deps.Events != nil {
		deps.Events.Publish(ctx, kernel.Event{
			Type: "recon.module.initialized",
			Payload: map[string]any{
				"tools":      registry.Names(),
				"global_cap": engine.globalCap,
				"reactive":   reactive.Config().Enabled,
			},
		})
	}
	return nil
}

func defaultGetenv(k string) string { return os.Getenv(k) }

func (m *Module) Routes() []kernel.Route {
	return []kernel.Route{
		{Method: "GET", Pattern: "/api/ext/recon/profiles", Handler: m.handleListProfiles},
		{Method: "POST", Pattern: "/api/ext/recon/profiles", Handler: m.handleUpsertProfile},
		{Method: "PUT", Pattern: "/api/ext/recon/profiles/{id}", Handler: m.handleUpdateProfile},
		{Method: "DELETE", Pattern: "/api/ext/recon/profiles/{id}", Handler: m.handleDeleteProfile},
		{Method: "GET", Pattern: "/api/ext/recon/wordlists", Handler: m.handleListWordlists},
		{Method: "POST", Pattern: "/api/ext/recon/wordlists", Handler: m.handleUpsertWordlist},
		{Method: "PUT", Pattern: "/api/ext/recon/wordlists/{id}", Handler: m.handleUpdateWordlist},
		{Method: "DELETE", Pattern: "/api/ext/recon/wordlists/{id}", Handler: m.handleDeleteWordlist},
		{Method: "GET", Pattern: "/api/ext/recon/proxies", Handler: m.handleListProxies},
		{Method: "POST", Pattern: "/api/ext/recon/proxies", Handler: m.handleUpsertProxy},
		{Method: "PATCH", Pattern: "/api/ext/recon/proxies/{id}", Handler: m.handleUpdateProxy},
		{Method: "DELETE", Pattern: "/api/ext/recon/proxies/{id}", Handler: m.handleDeleteProxy},
		{Method: "POST", Pattern: "/api/ext/recon/proxies/{id}/test", Handler: m.handleTestProxy},
		{Method: "GET", Pattern: "/api/ext/recon/jobs", Handler: m.handleListJobs},
		{Method: "POST", Pattern: "/api/ext/recon/jobs", Handler: m.handleEnqueueJob},
		{Method: "GET", Pattern: "/api/ext/recon/jobs/{id}", Handler: m.handleGetJob},
		{Method: "POST", Pattern: "/api/ext/recon/jobs/{id}/cancel", Handler: m.handleCancelJob},
		{Method: "POST", Pattern: "/api/ext/recon/jobs/{id}/retry", Handler: m.handleRetryJob},
		{Method: "GET", Pattern: "/api/ext/recon/runs", Handler: m.handleListRuns},
		{Method: "GET", Pattern: "/api/ext/recon/results", Handler: m.handleListResults},
		{Method: "GET", Pattern: "/api/ext/recon/stats", Handler: m.handleStats},
		{Method: "POST", Pattern: "/api/ext/recon/pause", Handler: m.handlePause},
		{Method: "POST", Pattern: "/api/ext/recon/resume", Handler: m.handleResume},
		{Method: "GET", Pattern: "/api/ext/recon/reactive", Handler: m.handleGetReactive},
		{Method: "POST", Pattern: "/api/ext/recon/reactive", Handler: m.handleSetReactive},
		{Method: "GET", Pattern: "/api/ext/recon/tools", Handler: m.handleListTools},
	}
}

func (m *Module) Close() error {
	m.mu.Lock()
	cancel := m.cancel
	reactive := m.reactive
	engine := m.engine
	m.cancel = nil
	m.ready = false
	m.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	if reactive != nil {
		reactive.Close()
	}
	if engine != nil {
		engine.Stop()
	}
	return nil
}

func (m *Module) Store() Store {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.store
}

func (m *Module) Engine() *Engine {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.engine
}

func (m *Module) Reactive() *ReactiveLoop {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.reactive
}
