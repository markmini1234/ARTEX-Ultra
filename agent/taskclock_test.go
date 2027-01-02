package agent

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestTaskClockIntentDeadlineTakesEarlierDeadline(t *testing.T) {
	cases := []struct {
		name string
		tc   TaskClock
		want int64
	}{
		{"zero", TaskClock{}, 0},
		{"task only", TaskClock{DeadlineUnix: 500}, 500},
		{"intent only", TaskClock{IntentDeadlineUnix: 300}, 300},
		{"intent earlier", TaskClock{DeadlineUnix: 500, IntentDeadlineUnix: 300}, 300},
		{"task earlier", TaskClock{DeadlineUnix: 200, IntentDeadlineUnix: 300}, 200},
		{"equal", TaskClock{DeadlineUnix: 400, IntentDeadlineUnix: 400}, 400},
	}
	for _, tc := range cases {
		if got := tc.tc.effectiveDeadline(); got != tc.want {
			t.Fatalf("%s: effectiveDeadline=%d want %d", tc.name, got, tc.want)
		}
	}
	ctx := WithTaskClock(context.Background(), TaskClock{DeadlineUnix: 500, IntentDeadlineUnix: 300, Final: true})
	got := taskClockFrom(ctx)
	if got.effectiveDeadline() != 300 || !got.Final {
		t.Fatalf("TaskClock not preserved on ctx: %+v", got)
	}
	if z := taskClockFrom(context.Background()); z.effectiveDeadline() != 0 {
		t.Fatalf("missing clock should be zero: %+v", z)
	}
	// Disabled clamp semantics remain unchanged when no deadline is set.
	eff, clamped := clampMaxDuration(0, 0)
	if eff != 0 || clamped {
		t.Fatalf("no deadline should be unchanged: eff=%v clamped=%v", eff, clamped)
	}
}

func TestGoalMetBlockedByCompletionGate(t *testing.T) {
	ts := NewToolSet(nil, "")
	ts.completionGate = func(context.Context) error { return errors.New("coverage incomplete") }
	res, err := ts.goalMet().Call(context.Background(), json.RawMessage(`{"reason":"done"}`), nil)
	if err != nil {
		t.Fatalf("tool call returned transport error: %v", err)
	}
	if ts.GoalMet {
		t.Fatal("goal must not be marked met when the completion gate blocks")
	}
	if !strings.Contains(res.Flatten(), "coverage incomplete") {
		t.Fatalf("block reason not surfaced: %s", res.Flatten())
	}
	ts.completionGate = nil
	res, err = ts.goalMet().Call(context.Background(), json.RawMessage(`{"reason":"done"}`), nil)
	if err != nil || !ts.GoalMet || !strings.Contains(res.Flatten(), "acknowledged") {
		t.Fatalf("nil gate should allow completion: err=%v met=%v res=%s", err, ts.GoalMet, res.Flatten())
	}
}
