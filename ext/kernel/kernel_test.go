package kernel

import (
	"context"
	"net/http"
	"sort"
	"sync"
	"testing"
)

type memSettings map[string]string

func (m memSettings) GetSetting(key string) (string, bool, error) {
	v, ok := m[key]
	return v, ok, nil
}
func (m memSettings) SetSetting(key, value string) error {
	m[key] = value
	return nil
}

type fakeModule struct {
	name     string
	initErr  error
	initCall int
	closed   int
	routes   []Route
}

func (f *fakeModule) Name() string { return f.name }
func (f *fakeModule) Init(_ context.Context, _ Deps) error {
	f.initCall++
	return f.initErr
}
func (f *fakeModule) Routes() []Route { return f.routes }
func (f *fakeModule) Close() error    { f.closed++; return nil }

func TestLoadConfigDefaultsOffAndEnvOverrides(t *testing.T) {
	cfg := LoadConfig(memSettings{}, func(string) string { return "" }, "executor")
	if cfg.Enabled || cfg.ModuleEnabled("executor") {
		t.Fatalf("expected all flags off by default: %+v", cfg)
	}
	env := map[string]string{"ARTEX_EXT_ENABLED": "true", "ARTEX_EXT_EXECUTOR_ENABLED": "1"}
	cfg = LoadConfig(memSettings{}, func(k string) string { return env[k] }, "executor")
	if !cfg.Enabled || !cfg.ModuleEnabled("executor") {
		t.Fatalf("env flags were not applied: %+v", cfg)
	}
	// Settings are used when env is absent.
	cfg = LoadConfig(memSettings{"ext.kernel.enabled": "true", "ext.executor.enabled": "true"}, func(string) string { return "" }, "executor")
	if !cfg.Enabled || !cfg.ModuleEnabled("executor") {
		t.Fatalf("settings flags were not applied: %+v", cfg)
	}
	// Env false overrides setting true.
	cfg = LoadConfig(memSettings{"ext.kernel.enabled": "true"}, func(k string) string {
		if k == "ARTEX_EXT_ENABLED" {
			return "false"
		}
		return ""
	})
	if cfg.Enabled {
		t.Fatal("env false should override setting true")
	}
}

func TestRegistryInitCloseAndModuleFlag(t *testing.T) {
	settings := memSettings{"ext.kernel.enabled": "true"}
	getenv := func(string) string { return "" }
	cfg := LoadConfig(settings, getenv, "alpha", "beta")
	a := &fakeModule{name: "alpha", routes: []Route{{Method: "GET", Pattern: "/api/ext/alpha", Handler: func(http.ResponseWriter, *http.Request) {}}}}
	b := &fakeModule{name: "beta"}
	deps := Deps{Settings: settings, Getenv: getenv}
	k := New(cfg, deps)
	if err := k.Register(a); err != nil {
		t.Fatal(err)
	}
	if err := k.Register(b); err != nil {
		t.Fatal(err)
	}
	if err := k.Register(a); err == nil {
		t.Fatal("duplicate register should fail")
	}
	// Only alpha enabled.
	settings["ext.alpha.enabled"] = "true"
	cfg = LoadConfig(settings, getenv, "alpha", "beta")
	k = New(cfg, deps)
	_ = k.Register(a)
	_ = k.Register(b)
	if err := k.Init(context.Background()); err != nil {
		t.Fatal(err)
	}
	if a.initCall != 1 {
		t.Fatalf("alpha should be initialized once, got %d", a.initCall)
	}
	if b.initCall != 0 {
		t.Fatalf("beta disabled should not be initialized, got %d", b.initCall)
	}
	if got := len(k.Routes()); got != 1 {
		t.Fatalf("expected 1 route, got %d", got)
	}
	if err := k.Close(); err != nil {
		t.Fatal(err)
	}
	if a.closed != 1 || b.closed != 0 {
		t.Fatalf("close counts alpha=%d beta=%d", a.closed, b.closed)
	}
}

func TestKernelDisabledSkipsAllModules(t *testing.T) {
	settings := memSettings{}
	cfg := LoadConfig(settings, func(string) string { return "" }, "alpha")
	a := &fakeModule{name: "alpha"}
	k := New(cfg, Deps{Settings: settings})
	k2 := k
	_ = k2.Register(a)
	if err := k2.Init(context.Background()); err != nil {
		t.Fatal(err)
	}
	if a.initCall != 0 {
		t.Fatal("disabled kernel must not initialize modules")
	}
}

func TestBusPubSubAndFiltering(t *testing.T) {
	bus := NewBus()
	defer bus.Close()
	all := bus.Subscribe(4)
	onlyFindings := bus.Subscribe(4, EventFindingCreated)
	defer all.Close()
	defer onlyFindings.Close()

	var wg sync.WaitGroup
	wg.Add(1)
	var got []string
	go func() {
		defer wg.Done()
		for i := 0; i < 2; i++ {
			got = append(got, (<-all.C).Type)
		}
	}()
	bus.Publish(context.Background(), Event{Type: EventNodeCreated, TaskID: "t1"})
	bus.Publish(context.Background(), Event{Type: EventFindingCreated, TaskID: "t1"})
	wg.Wait()
	sort.Strings(got)
	if len(got) != 2 || got[0] != EventFindingCreated || got[1] != EventNodeCreated {
		t.Fatalf("unexpected events: %v", got)
	}
	ev := <-onlyFindings.C
	if ev.Type != EventFindingCreated {
		t.Fatalf("filtered subscription got %q", ev.Type)
	}
	if ev.ID == 0 || ev.Time.IsZero() {
		t.Fatalf("event missing id/time: %+v", ev)
	}
}

func TestBusPersisterCalled(t *testing.T) {
	bus := NewBus()
	var persisted []Event
	bus.SetPersister(func(_ context.Context, ev Event) error {
		persisted = append(persisted, ev)
		return nil
	})
	bus.Publish(context.Background(), Event{Type: EventTaskStarted, TaskID: "t9"})
	bus.Close()
	if len(persisted) != 1 || persisted[0].Type != EventTaskStarted {
		t.Fatalf("persister not called correctly: %+v", persisted)
	}
}

func TestBootstrapAndCloseCurrent(t *testing.T) {
	settings := memSettings{"ext.kernel.enabled": "true", "ext.executor.enabled": "true"}
	env := map[string]string{}
	a := &fakeModule{name: "executor"}
	k, err := Bootstrap(context.Background(), Deps{
		Settings: settings,
		Getenv:   func(key string) string { return env[key] },
	}, a)
	if err != nil {
		t.Fatal(err)
	}
	if !k.Enabled() || a.initCall != 1 || Current() != k {
		t.Fatalf("bootstrap failed: enabled=%v init=%d current=%v", k.Enabled(), a.initCall, Current())
	}
	if err := CloseCurrent(); err != nil {
		t.Fatal(err)
	}
	if Current() != nil || a.closed != 1 {
		t.Fatalf("close current failed: current=%v closed=%d", Current(), a.closed)
	}
}
