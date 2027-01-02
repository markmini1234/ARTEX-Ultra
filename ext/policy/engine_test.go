package policy

import (
	"context"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/ext/kernel"
)

func newTestEngine() (*Engine, *kernel.Bus) {
	bus := kernel.NewBus()
	return NewEngine(nil, bus), bus
}

func drainViolations(t *testing.T, sub *kernel.Subscription) []kernel.Event {
	t.Helper()
	var out []kernel.Event
	for {
		select {
		case ev, ok := <-sub.C:
			if !ok {
				return out
			}
			out = append(out, ev)
		default:
			return out
		}
	}
}

func TestScopeDenyByDefaultAndRules(t *testing.T) {
	e, _ := newTestEngine()
	ctx := context.Background()
	// Default deny.
	if dec := e.Check(Action{Host: "example.com"}); dec.Allowed {
		t.Fatal("empty allowlist must deny by default")
	}
	// Add global allow.
	r, err := e.AddRule(ctx, Rule{Kind: KindAllow, Value: "example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if r.ID == 0 {
		t.Fatal("expected assigned id")
	}
	if dec := e.Check(Action{Host: "example.com"}); !dec.Allowed {
		t.Fatalf("allowed host denied: %+v", dec)
	}
	if dec := e.Check(Action{URL: "https://evil.example/"}); dec.Allowed {
		t.Fatal("unlisted host allowed")
	}
	// Explicit deny overrides allow.
	if _, err := e.AddRule(ctx, Rule{Kind: KindDeny, Value: ".example.com"}); err != nil {
		t.Fatal(err)
	}
	if dec := e.Check(Action{Host: "example.com"}); dec.Allowed || dec.Kind != "scope" {
		t.Fatalf("deny rule should win: %+v", dec)
	}
	if _, err := e.RemoveRule(ctx, r.ID+1); err != nil {
		t.Fatal(err)
	}
	// Task allowlist narrows global allow.
	if _, err := e.AddRule(ctx, Rule{Scope: ScopeTask, ScopeID: "t1", Kind: KindAllow, Value: "api.example.com"}); err != nil {
		t.Fatal(err)
	}
	if dec := e.Check(Action{TaskID: "t1", Host: "example.com"}); dec.Allowed {
		t.Fatalf("task allowlist should narrow global: %+v", dec)
	}
	if dec := e.Check(Action{TaskID: "t1", Host: "api.example.com"}); !dec.Allowed || dec.Scope != ScopeTask {
		t.Fatalf("task host should be allowed: %+v", dec)
	}
	// Company allowlist narrows for another task.
	if _, err := e.AddRule(ctx, Rule{Scope: ScopeCompany, ScopeID: "c1", Kind: KindAllow, Value: "corp.example"}); err != nil {
		t.Fatal(err)
	}
	if dec := e.Check(Action{CompanyID: "c1", Host: "corp.example"}); !dec.Allowed {
		t.Fatalf("company host denied: %+v", dec)
	}
	if dec := e.Check(Action{CompanyID: "c2", Host: "corp.example"}); dec.Allowed {
		t.Fatal("company rule leaked to other company")
	}
}

func TestAuthorizeCapsAndRateAndEvents(t *testing.T) {
	e, bus := newTestEngine()
	ctx := context.Background()
	sub := bus.Subscribe(64, EventTypeViolation)
	defer sub.Close()
	for _, v := range []string{"allowed.example", "money.example"} {
		if _, err := e.AddRule(ctx, Rule{Kind: KindAllow, Value: v}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := e.UpsertCap(ctx, CapRule{Name: "destructive", Metric: MetricDestructive, Threshold: 2, WindowSeconds: 60, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.UpsertCap(ctx, CapRule{Name: "cross", Metric: MetricCrossTenantReads, Threshold: 1, WindowSeconds: 60, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.UpsertCap(ctx, CapRule{Name: "money", Metric: MetricMonetaryAmount, Threshold: 100, WindowSeconds: 60, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.UpsertCap(ctx, CapRule{Name: "reqhost", Metric: MetricRequestsPerHost, Threshold: 4, WindowSeconds: 60, Enabled: true}); err != nil {
		t.Fatal(err)
	}

	// Scope allow + normal GET is allowed.
	dec, rel := e.Authorize(ctx, Action{Host: "allowed.example", Method: "GET"})
	if !dec.Allowed {
		t.Fatalf("GET denied: %+v", dec)
	}
	rel()
	// Out-of-scope host denied with scope violation event.
	dec, _ = e.Authorize(ctx, Action{Host: "evil.example", Method: "GET"})
	if dec.Allowed || dec.Kind != "scope" {
		t.Fatalf("out-of-scope should be scope denied: %+v", dec)
	}

	// Destructive cap: two allowed, third denied.
	for i := 0; i < 2; i++ {
		dec, rel = e.Authorize(ctx, Action{Host: "allowed.example", Method: "DELETE"})
		if !dec.Allowed {
			t.Fatalf("destructive %d denied: %+v", i, dec)
		}
		rel()
	}
	dec, _ = e.Authorize(ctx, Action{Host: "allowed.example", Method: "DELETE"})
	if dec.Allowed || dec.Kind != "cap" || dec.CapName != "destructive" {
		t.Fatalf("third destructive should be cap denied: %+v", dec)
	}

	// Cross-tenant read cap.
	dec, rel = e.Authorize(ctx, Action{Host: "allowed.example", Method: "GET", CrossTenant: true})
	if !dec.Allowed {
		t.Fatalf("first cross-tenant read denied: %+v", dec)
	}
	rel()
	dec, _ = e.Authorize(ctx, Action{Host: "allowed.example", Method: "GET", CrossTenant: true})
	if dec.Allowed || dec.CapName != "cross" {
		t.Fatalf("second cross-tenant should be denied: %+v", dec)
	}

	// Monetary amount from nested args.
	dec, rel = e.Authorize(ctx, Action{Host: "money.example", Method: "POST", Args: map[string]any{"body": map[string]any{"amount": 60}}})
	if !dec.Allowed {
		t.Fatalf("first monetary allowed expected: %+v", dec)
	}
	rel()
	dec, _ = e.Authorize(ctx, Action{Host: "money.example", Method: "POST", Args: map[string]any{"amount": 50}})
	if dec.Allowed || dec.CapName != "money" || dec.Amount == 0 {
		t.Fatalf("second monetary should be denied: %+v", dec)
	}

	events := drainViolations(t, sub)
	if len(events) < 4 {
		t.Fatalf("expected violation events on event bus, got %d", len(events))
	}
	foundTypes := map[string]bool{}
	for _, ev := range events {
		if ev.Type != EventTypeViolation {
			t.Fatalf("unexpected event type %s", ev.Type)
		}
		if k, _ := ev.Payload["kind"].(string); k != "" {
			foundTypes[k] = true
		}
	}
	if !foundTypes["cap"] || !foundTypes["scope"] {
		t.Fatalf("expected cap and scope violation events, got %v", foundTypes)
	}
}

func TestRateLimitAndConcurrency(t *testing.T) {
	e, bus := newTestEngine()
	ctx := context.Background()
	sub := bus.Subscribe(64, EventTypeViolation)
	defer sub.Close()
	if _, err := e.AddRule(ctx, Rule{Kind: KindAllow, Value: "target.example"}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.SetLimit(ctx, Limit{Scope: ScopeTask, ScopeID: "t1", Target: "target.example", RatePerSec: 1, Burst: 1, MaxConcurrent: 1}); err != nil {
		t.Fatal(err)
	}
	// Task t1 gets burst 1.
	dec, rel := e.Authorize(ctx, Action{TaskID: "t1", Host: "target.example", Method: "GET"})
	if !dec.Allowed {
		t.Fatalf("first request denied: %+v", dec)
	}
	// Concurrency limit: second while first in-flight denied.
	dec2, _ := e.Authorize(ctx, Action{TaskID: "t1", Host: "target.example", Method: "GET"})
	if dec2.Allowed || dec2.Kind != "rate" {
		t.Fatalf("concurrent request should be rate-denied: %+v", dec2)
	}
	rel()
	// Token bucket exhausted (burst 1, no refill) -> denied.
	dec3, _ := e.Authorize(ctx, Action{TaskID: "t1", Host: "target.example", Method: "GET"})
	if dec3.Allowed || dec3.Kind != "rate" {
		t.Fatalf("second after release should be rate-denied: %+v", dec3)
	}
	// Task t2 not subject to t1 task limit.
	dec4, rel4 := e.Authorize(ctx, Action{TaskID: "t2", Host: "target.example", Method: "GET"})
	if !dec4.Allowed {
		t.Fatalf("other task should not match t1 limit: %+v", dec4)
	}
	rel4()
	// Counters exposed.
	snaps := e.Counters()
	if len(snaps) == 0 || snaps[0].Denied == 0 {
		t.Fatalf("expected counters with denied > 0, got %+v", snaps)
	}
	if evs := drainViolations(t, sub); len(evs) < 2 {
		t.Fatalf("expected rate violation events, got %d", len(evs))
	}
}

func TestGuardActionScopeAndCaps(t *testing.T) {
	e, _ := newTestEngine()
	ctx := context.Background()
	if _, err := e.AddRule(ctx, Rule{Kind: KindAllow, Value: "allowed.example"}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.UpsertCap(ctx, CapRule{Name: "destructive", Metric: MetricDestructive, Threshold: 1, WindowSeconds: 60, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	// Allowed web fetch.
	blocked, reason := e.GuardAction(ctx, "web_fetch", []byte(`{"url":"https://allowed.example/a"}`))
	if blocked {
		t.Fatalf("allowed tool action blocked: %s", reason)
	}
	// Out-of-scope URL in Bash command blocked.
	blocked, reason = e.GuardAction(ctx, "Bash", []byte(`{"command":"curl https://evil.example/"}`))
	if !blocked || !strings.Contains(reason, "evil.example") {
		t.Fatalf("out-of-scope bash should be blocked: blocked=%v reason=%q", blocked, reason)
	}
	// Destructive shell command cap: first allowed, second blocked.
	cmd := []byte(`{"command":"rm -rf /tmp/x"}`)
	if blocked, reason = e.GuardAction(ctx, "Bash", cmd); blocked {
		t.Fatalf("first destructive should be allowed: %s", reason)
	}
	if blocked, reason = e.GuardAction(ctx, "Bash", cmd); !blocked || !strings.Contains(reason, "destructive") {
		t.Fatalf("second destructive should be blocked: blocked=%v reason=%q", blocked, reason)
	}
}

func TestRedact(t *testing.T) {
	m := map[string]any{
		"authorization": "Bearer abcdefghijklmnop",
		"note":          "password=hunter2 and sk-ABCDEFGH12345678",
		"nested":        map[string]any{"api_key": "secret", "url": "postgres://user:pass@db/x"},
	}
	out := RedactMap(m)
	if out["authorization"] != "[redacted]" {
		t.Fatalf("auth not redacted: %v", out["authorization"])
	}
	s := out["note"].(string)
	if strings.Contains(s, "hunter2") || strings.Contains(s, "sk-ABCDEFGH") || !strings.Contains(s, "[redacted]") {
		t.Fatalf("note not scrubbed: %q", s)
	}
	nested := out["nested"].(map[string]any)
	if nested["api_key"] != "[redacted]" {
		t.Fatalf("nested key not redacted: %v", nested["api_key"])
	}
	if strings.Contains(nested["url"].(string), "pass@") {
		t.Fatalf("url secret not scrubbed: %q", nested["url"])
	}
	if s, ok := m["note"].(string); ok && strings.Contains(s, "[redacted]") {
		t.Fatal("RedactMap mutated input")
	}
}
