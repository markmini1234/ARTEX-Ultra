package server

import (
	"context"
	"log"
	"strconv"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	extbudget "github.com/Autumn-27/artex/ext/graph/budget"
	"github.com/Autumn-27/artex/ext/graph/verify"
)

// ARTEX-EXT(graph): server-side glue for the M2 graph protocol hooks.
//
// extCompletionAllowed enforces the deadline-aware completion guard plus the
// feature-flagged verified-completion gate. When the gate is not enabled the
// verify hook returns Skipped=true and this is a cheap allow.
func (e *Engine) extCompletionAllowed(ctx context.Context, t *Task, final bool) bool {
	if t == nil {
		return true
	}
	if err := extbudget.CompletionGuard(e.taskDeadline(t), time.Now(), final); err != nil {
		log.Printf("[ext-graph] task %s completion blocked by deadline guard: %v", t.ID, err)
		e.emitActivity(t, db.Activity{Worker: "system", Kind: "text",
			Summary: "deadline-aware completion guard: " + err.Error()})
		return false
	}
	taskID, _ := strconv.ParseInt(t.ID, 10, 64)
	res, err := verify.CheckCompletion(ctx, taskID, t.ExpID)
	if err != nil {
		log.Printf("[ext-graph] task %s verified completion check error: %v", t.ID, err)
		if verify.DefaultGate() != nil && verify.DefaultGate().Enabled() {
			e.emitActivity(t, db.Activity{Worker: "system", Kind: "text",
				Summary: "verified completion gate error: " + err.Error()})
			return false
		}
		return true
	}
	if res.Skipped || res.Allowed {
		return true
	}
	log.Printf("[ext-graph] task %s completion blocked: %s", t.ID, res.SummaryReason())
	e.emitActivity(t, db.Activity{Worker: "system", Kind: "text",
		Summary: "verified completion blocked: " + res.SummaryReason()})
	return false
}

// ARTEX-EXT(graph): optional per-intent deadline clamp. Disabled by default
// (ext.graph.budget.enabled / ARTEX_EXT_GRAPH_BUDGET_ENABLED); when off this
// behaves exactly like clockCtx.
func (e *Engine) intentClockCtx(base context.Context, t *Task, intent *db.Node) context.Context {
	cfg := extbudget.LoadConfig(e.m.pg, nil)
	if !cfg.Enabled {
		return e.clockCtx(base, t, false)
	}
	dl := e.taskDeadline(t)
	var idl int64
	if intent != nil {
		idl = extbudget.IntentDeadline(dl, intent.CreatedAt, intent.Payload, cfg)
	}
	if dl <= 0 && idl <= 0 {
		return base
	}
	return agent.WithTaskClock(base, agent.TaskClock{DeadlineUnix: dl, IntentDeadlineUnix: idl})
}
