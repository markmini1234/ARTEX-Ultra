// Package budget provides deadline/time-budget helpers for M2. It deliberately
// mirrors the existing agent.TaskClock semantics (absolute unix-second deadlines,
// min(task deadline, per-run budget)) instead of introducing a parallel clock.
package budget

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

// SettingsStore is the subset of ext settings used to resolve budget config.
type SettingsStore interface {
	GetSetting(key string) (value string, ok bool, err error)
}

// Config is the resolved per-task/per-intent budget configuration.
type Config struct {
	Enabled      bool
	TaskBudget   time.Duration // optional cap when task.timeout_seconds is 0
	IntentBudget time.Duration // default per-intent wall-clock budget (0 = unlimited)
	Grace        time.Duration
}

func parseBool(v string) (bool, bool) {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes", "on":
		return true, true
	case "0", "false", "no", "off":
		return false, true
	default:
		return false, false
	}
}

func parseSeconds(v string) (time.Duration, bool) {
	if strings.TrimSpace(v) == "" {
		return 0, false
	}
	n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
	if err != nil || n < 0 {
		return 0, false
	}
	return time.Duration(n) * time.Second, true
}

// LoadConfig resolves budget settings. All features default OFF. Precedence:
// env > ext_settings > defaults. Existing ARTEX_TASK_BUDGET_* env names are
// honored as the task/intent budget source when present.
func LoadConfig(settings SettingsStore, getenv func(string) string) Config {
	if getenv == nil {
		getenv = os.Getenv
	}
	cfg := Config{}
	if b, ok := parseBool(getenv("ARTEX_EXT_GRAPH_BUDGET_ENABLED")); ok {
		cfg.Enabled = b
	} else if settings != nil {
		if v, ok, err := settings.GetSetting("ext.graph.budget.enabled"); err == nil && ok {
			if b, valid := parseBool(v); valid {
				cfg.Enabled = b
			}
		}
	}
	getDur := func(envKey, settingKey string) time.Duration {
		if d, ok := parseSeconds(getenv(envKey)); ok {
			return d
		}
		if settings != nil {
			if v, ok, err := settings.GetSetting(settingKey); err == nil && ok {
				if d, valid := parseSeconds(v); valid {
					return d
				}
			}
		}
		return 0
	}
	cfg.TaskBudget = getDur("ARTEX_TASK_BUDGET_SECONDS", "ext.graph.budget.task_seconds")
	cfg.IntentBudget = getDur("ARTEX_TASK_BUDGET_INTENT_SECONDS", "ext.graph.budget.intent_seconds")
	cfg.Grace = getDur("ARTEX_TASK_BUDGET_GRACE_SECONDS", "ext.graph.budget.grace_seconds")
	return cfg
}

// TaskDeadline resolves a task's absolute deadline (unix seconds, 0 = none).
// It reuses tasks.deadline_at when stamped; otherwise derives it from
// first_run_at + timeout_seconds (same contract as server stampFirstRun), then
// falls back to the configured task budget.
func TaskDeadline(timeoutSeconds int, firstRunAt, deadlineAt int64, cfg Config) int64 {
	if deadlineAt > 0 {
		return deadlineAt
	}
	if firstRunAt <= 0 {
		return 0
	}
	if timeoutSeconds > 0 {
		return firstRunAt + int64(timeoutSeconds)
	}
	if cfg.TaskBudget > 0 {
		return firstRunAt + int64(cfg.TaskBudget/time.Second)
	}
	return 0
}

// IntentBudgetFor parses optional per-intent budget overrides from the intent
// payload (`budget_seconds` or absolute `deadline_unix`), falling back to cfg.
func IntentBudgetFor(payload []byte, cfg Config) (budget time.Duration, deadlineUnix int64) {
	budget = cfg.IntentBudget
	if len(payload) > 0 {
		var p struct {
			BudgetSeconds *int64 `json:"budget_seconds"`
			DeadlineUnix  int64  `json:"deadline_unix"`
		}
		if json.Unmarshal(payload, &p) == nil {
			if p.DeadlineUnix > 0 {
				deadlineUnix = p.DeadlineUnix
			}
			if p.BudgetSeconds != nil && *p.BudgetSeconds >= 0 {
				budget = time.Duration(*p.BudgetSeconds) * time.Second
			}
		}
	}
	return budget, deadlineUnix
}

// IntentDeadline returns the effective absolute deadline for one intent: the
// minimum of the task deadline, an explicit payload deadline, and the intent's
// created_at + per-intent budget. 0 = unlimited.
func IntentDeadline(taskDeadlineUnix int64, intentCreated time.Time, payload []byte, cfg Config) int64 {
	b, explicit := IntentBudgetFor(payload, cfg)
	var dl int64
	if explicit > 0 {
		dl = explicit
	}
	if b > 0 && !intentCreated.IsZero() {
		cand := intentCreated.Unix() + int64(b/time.Second)
		if dl == 0 || cand < dl {
			dl = cand
		}
	}
	if taskDeadlineUnix > 0 && (dl == 0 || taskDeadlineUnix < dl) {
		dl = taskDeadlineUnix
	}
	return dl
}

// EffectiveDeadline returns the earlier of taskDeadline and intentDeadline.
func EffectiveDeadline(taskDeadline, intentDeadline int64) int64 {
	switch {
	case taskDeadline <= 0:
		return intentDeadline
	case intentDeadline <= 0:
		return taskDeadline
	case intentDeadline < taskDeadline:
		return intentDeadline
	default:
		return taskDeadline
	}
}

// Decision is the deadline evaluation at a point in time.
type Decision struct {
	DeadlineUnix  int64         `json:"deadline_unix"`
	Remaining     time.Duration `json:"remaining"`
	Expired       bool          `json:"expired"`
	TaskExpired   bool          `json:"task_expired"`
	IntentExpired bool          `json:"intent_expired"`
}

// Evaluate checks both task and intent deadlines at now.
func Evaluate(taskDeadline, intentDeadline int64, now time.Time) Decision {
	eff := EffectiveDeadline(taskDeadline, intentDeadline)
	d := Decision{DeadlineUnix: eff}
	if eff > 0 {
		if now.IsZero() {
			now = time.Now()
		}
		d.Remaining = time.Unix(eff, 0).Sub(now)
		d.Expired = !now.Before(time.Unix(eff, 0))
	}
	if taskDeadline > 0 {
		d.TaskExpired = !now.Before(time.Unix(taskDeadline, 0))
	}
	if intentDeadline > 0 {
		d.IntentExpired = !now.Before(time.Unix(intentDeadline, 0))
	}
	return d
}

// ErrDeadlineExceeded is returned by CompletionGuard when a non-final completion
// attempt happens after the task deadline.
var ErrDeadlineExceeded = errors.New("task deadline exceeded")

// CompletionGuard is the deadline-aware completion guard: a regular (non-final)
// completion is rejected once the task deadline has passed so the timeout
// coordinator's final round owns the terminal decision. Deadline 0 = no limit.
func CompletionGuard(taskDeadline int64, now time.Time, final bool) error {
	if taskDeadline <= 0 || final {
		return nil
	}
	if now.IsZero() {
		now = time.Now()
	}
	if !now.Before(time.Unix(taskDeadline, 0)) {
		return fmt.Errorf("%w at %s", ErrDeadlineExceeded, time.Unix(taskDeadline, 0).UTC().Format(time.RFC3339))
	}
	return nil
}

// ClampMaxDuration mirrors agent clampMaxDuration but with an injectable clock,
// so budget helpers and tests share the exact task-deadline clamp semantics.
func ClampMaxDuration(deadlineUnix int64, ownBudget time.Duration, now time.Time) (eff time.Duration, clamped bool) {
	if deadlineUnix <= 0 {
		return ownBudget, false
	}
	if now.IsZero() {
		now = time.Now()
	}
	remaining := time.Unix(deadlineUnix, 0).Sub(now)
	if remaining < time.Second {
		remaining = time.Second
	}
	clamped = ownBudget <= 0 || remaining <= ownBudget
	eff = remaining
	if ownBudget > 0 && ownBudget < remaining {
		eff = ownBudget
	}
	return eff, clamped
}

// WithDeadline attaches an absolute deadline to ctx when deadlineUnix > 0.
func WithDeadline(ctx context.Context, deadlineUnix int64) (context.Context, context.CancelFunc) {
	if deadlineUnix <= 0 {
		return ctx, func() {}
	}
	return context.WithDeadline(ctx, time.Unix(deadlineUnix, 0))
}

// Status describes remaining budget for API/UI.
type Status struct {
	Enabled            bool  `json:"enabled"`
	TaskDeadlineUnix   int64 `json:"task_deadline_unix,omitempty"`
	IntentDeadlineUnix int64 `json:"intent_deadline_unix,omitempty"`
	RemainingSeconds   int64 `json:"remaining_seconds,omitempty"`
	TaskExpired        bool  `json:"task_expired"`
	IntentExpired      bool  `json:"intent_expired"`
	GraceSeconds       int64 `json:"grace_seconds,omitempty"`
}

// StatusFor computes the API/monitoring view of budget state.
func StatusFor(cfg Config, taskDeadline, intentDeadline int64, now time.Time) Status {
	d := Evaluate(taskDeadline, intentDeadline, now)
	return Status{
		Enabled:            cfg.Enabled,
		TaskDeadlineUnix:   taskDeadline,
		IntentDeadlineUnix: intentDeadline,
		RemainingSeconds:   int64(d.Remaining / time.Second),
		TaskExpired:        d.TaskExpired,
		IntentExpired:      d.IntentExpired,
		GraceSeconds:       int64(cfg.Grace / time.Second),
	}
}
