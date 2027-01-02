package budget

import (
	"context"
	"errors"
	"testing"
	"time"
)

type memSettings map[string]string

func (m memSettings) GetSetting(key string) (string, bool, error) {
	v, ok := m[key]
	return v, ok, nil
}

func TestLoadConfigDefaultsOffAndEnvSettings(t *testing.T) {
	cfg := LoadConfig(memSettings{}, func(string) string { return "" })
	if cfg.Enabled || cfg.TaskBudget != 0 || cfg.IntentBudget != 0 {
		t.Fatalf("defaults should be off/zero: %+v", cfg)
	}
	env := map[string]string{
		"ARTEX_EXT_GRAPH_BUDGET_ENABLED":   "true",
		"ARTEX_TASK_BUDGET_SECONDS":        "3600",
		"ARTEX_TASK_BUDGET_INTENT_SECONDS": "300",
		"ARTEX_TASK_BUDGET_GRACE_SECONDS":  "45",
	}
	cfg = LoadConfig(memSettings{}, func(k string) string { return env[k] })
	if !cfg.Enabled || cfg.TaskBudget != time.Hour || cfg.IntentBudget != 5*time.Minute || cfg.Grace != 45*time.Second {
		t.Fatalf("env config not applied: %+v", cfg)
	}
	// Settings are used when env absent; env false overrides setting true.
	st := memSettings{
		"ext.graph.budget.enabled":        "true",
		"ext.graph.budget.intent_seconds": "120",
	}
	cfg = LoadConfig(st, func(string) string { return "" })
	if !cfg.Enabled || cfg.IntentBudget != 2*time.Minute {
		t.Fatalf("settings config not applied: %+v", cfg)
	}
	cfg = LoadConfig(st, func(k string) string {
		if k == "ARTEX_EXT_GRAPH_BUDGET_ENABLED" {
			return "false"
		}
		return ""
	})
	if cfg.Enabled {
		t.Fatal("env false must override setting true")
	}
}

func TestTaskDeadlineResolution(t *testing.T) {
	cfg := Config{TaskBudget: 20 * time.Minute}
	if got := TaskDeadline(600, 1000, 1700, cfg); got != 1700 {
		t.Fatalf("stamped deadline should win, got %d", got)
	}
	if got := TaskDeadline(600, 1000, 0, cfg); got != 1600 {
		t.Fatalf("timeout_seconds derivation: got %d", got)
	}
	if got := TaskDeadline(0, 1000, 0, cfg); got != 2200 {
		t.Fatalf("cfg task budget fallback: got %d", got)
	}
	if got := TaskDeadline(600, 0, 0, cfg); got != 0 {
		t.Fatalf("not started should have no deadline, got %d", got)
	}
	if got := TaskDeadline(0, 1000, 0, Config{}); got != 0 {
		t.Fatalf("no budget should be unlimited, got %d", got)
	}
}

func TestIntentDeadlineMinOfTaskPayloadAndBudget(t *testing.T) {
	created := time.Unix(1000, 0)
	cfg := Config{IntentBudget: 300 * time.Second}
	if got := IntentDeadline(5000, created, nil, cfg); got != 1300 {
		t.Fatalf("intent budget should bind: got %d", got)
	}
	if got := IntentDeadline(1200, created, nil, cfg); got != 1200 {
		t.Fatalf("task deadline should bind: got %d", got)
	}
	payload := []byte(`{"budget_seconds":60}`)
	if got := IntentDeadline(5000, created, payload, cfg); got != 1060 {
		t.Fatalf("payload budget override: got %d", got)
	}
	payload = []byte(`{"deadline_unix":1100}`)
	if got := IntentDeadline(5000, created, payload, cfg); got != 1100 {
		t.Fatalf("payload explicit deadline: got %d", got)
	}
	if got := IntentDeadline(1050, created, payload, cfg); got != 1050 {
		t.Fatalf("task deadline still binds payload: got %d", got)
	}
	if got := IntentDeadline(0, created, []byte(`{"budget_seconds":0}`), cfg); got != 0 {
		t.Fatalf("zero budget disables intent deadline: got %d", got)
	}
}

func TestEvaluateAndCompletionGuard(t *testing.T) {
	now := time.Unix(2000, 0)
	if d := Evaluate(1500, 0, now); !d.Expired || !d.TaskExpired || d.Remaining >= 0 {
		t.Fatalf("expected task expired: %+v", d)
	}
	if d := Evaluate(0, 2100, now); d.Expired || d.IntentExpired || d.Remaining != 100*time.Second {
		t.Fatalf("expected intent active: %+v", d)
	}
	// EffectiveDeadline takes the earlier non-zero.
	if got := EffectiveDeadline(1500, 1200); got != 1200 {
		t.Fatalf("effective deadline=%d", got)
	}
	if err := CompletionGuard(0, now, false); err != nil {
		t.Fatalf("no deadline should allow: %v", err)
	}
	if err := CompletionGuard(2001, now, false); err != nil {
		t.Fatalf("before deadline should allow: %v", err)
	}
	for _, dl := range []int64{2000, 1999} {
		if err := CompletionGuard(dl, now, false); !errors.Is(err, ErrDeadlineExceeded) {
			t.Fatalf("deadline %d should be exceeded, got %v", dl, err)
		}
	}
	if err := CompletionGuard(1999, now, true); err != nil {
		t.Fatalf("final round must bypass deadline guard: %v", err)
	}
}

func TestClampMaxDurationAndStatus(t *testing.T) {
	now := time.Unix(1000, 0)
	eff, clamped := ClampMaxDuration(1060, 30*time.Second, now)
	if eff != 30*time.Second || clamped {
		t.Fatalf("own budget should bind: eff=%v clamped=%v", eff, clamped)
	}
	eff, clamped = ClampMaxDuration(1020, 30*time.Second, now)
	if eff != 20*time.Second || !clamped {
		t.Fatalf("deadline should bind: eff=%v clamped=%v", eff, clamped)
	}
	eff, clamped = ClampMaxDuration(900, 30*time.Second, now)
	if eff != time.Second || !clamped {
		t.Fatalf("expired deadline should floor to 1s: eff=%v clamped=%v", eff, clamped)
	}
	cfg := Config{Enabled: true, Grace: 15 * time.Second}
	st := StatusFor(cfg, 1100, 1050, now)
	if !st.Enabled || st.TaskDeadlineUnix != 1100 || st.IntentDeadlineUnix != 1050 || st.RemainingSeconds != 50 || st.TaskExpired || st.IntentExpired || st.GraceSeconds != 15 {
		t.Fatalf("unexpected status: %+v", st)
	}
	// WithDeadline no-op/actual.
	ctx, cancel := WithDeadline(context.Background(), 0)
	if _, ok := ctx.Deadline(); ok {
		t.Fatal("zero deadline should not attach")
	}
	cancel()
	ctx, cancel = WithDeadline(context.Background(), 1001)
	defer cancel()
	if dl, ok := ctx.Deadline(); !ok || dl.Unix() != 1001 {
		t.Fatalf("deadline not attached: ok=%v dl=%v", ok, dl)
	}
}
