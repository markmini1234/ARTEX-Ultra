package policy

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/ext/kernel"
)

func newPolicyMux(t *testing.T, m *Module) (*http.ServeMux, *kernel.Bus) {
	t.Helper()
	bus := kernel.NewBus()
	if err := m.Init(context.Background(), kernel.Deps{Events: bus}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	mux := http.NewServeMux()
	for _, r := range m.Routes() {
		mux.HandleFunc(r.Method+" "+r.Pattern, r.Handler)
	}
	return mux, bus
}

func doJSON(t *testing.T, h http.Handler, method, path, body string) (int, map[string]any) {
	t.Helper()
	var r *http.Request
	if body == "" {
		r = httptest.NewRequest(method, path, nil)
	} else {
		r = httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	var out map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return w.Code, out
}

func TestModuleRoutesRulesCheckLimitsCaps(t *testing.T) {
	m := NewModule(Options{DisableListener: true})
	mux, _ := newPolicyMux(t, m)

	// Check before rules: deny by default.
	code, out := doJSON(t, mux, "POST", "/api/ext/policy/check", `{"host":"example.com"}`)
	if code != 200 {
		t.Fatalf("check code=%d body=%v", code, out)
	}
	dec := out["decision"].(map[string]any)
	if dec["allowed"] != false {
		t.Fatalf("expected deny by default: %v", dec)
	}

	// Add allow rule.
	code, out = doJSON(t, mux, "POST", "/api/ext/policy/rules", `{"kind":"allow","value":"example.com","note":"task scope"}`)
	if code != 200 {
		t.Fatalf("add rule code=%d body=%v", code, out)
	}
	rule := out["rule"].(map[string]any)
	ruleID := int64(rule["id"].(float64))

	// Check GET query now allowed.
	code, out = doJSON(t, mux, "GET", "/api/ext/policy/check?host=example.com", "")
	if code != 200 || out["decision"].(map[string]any)["allowed"] != true {
		t.Fatalf("expected allowed decision: code=%d out=%v", code, out)
	}
	// POST with args/amount still scope-checked.
	code, out = doJSON(t, mux, "POST", "/api/ext/policy/check", `{"url":"https://example.com/x","method":"GET"}`)
	if code != 200 || out["decision"].(map[string]any)["allowed"] != true {
		t.Fatalf("expected URL allowed: %v", out)
	}

	// Delete rule by id.
	code, out = doJSON(t, mux, "DELETE", "/api/ext/policy/rules?id="+itoa(ruleID), "")
	if code != 200 || out["removed"] != true {
		t.Fatalf("delete rule code=%d out=%v", code, out)
	}

	// Limits CRUD.
	code, out = doJSON(t, mux, "POST", "/api/ext/policy/limits", `{"scope":"task","scope_id":"t1","target":"example.com","rate_per_sec":2,"burst":2,"max_concurrent":1}`)
	if code != 200 {
		t.Fatalf("set limit code=%d out=%v", code, out)
	}
	code, out = doJSON(t, mux, "GET", "/api/ext/policy/limits", "")
	if code != 200 {
		t.Fatalf("list limits code=%d out=%v", code, out)
	}
	if fill, _ := out["limits"].([]any); len(fill) != 1 {
		t.Fatalf("limits=%v", out["limits"])
	}
	lim := out["limits"].([]any)[0].(map[string]any)
	code, out = doJSON(t, mux, "DELETE", "/api/ext/policy/limits?id="+itoa(int64(lim["id"].(float64))), "")
	if code != 200 || out["removed"] != true {
		t.Fatalf("delete limit code=%d out=%v", code, out)
	}

	// Caps CRUD.
	code, out = doJSON(t, mux, "POST", "/api/ext/policy/caps", `{"scope":"global","name":"mony","metric":"monetary_amount","threshold":100,"window_seconds":60}`)
	if code != 200 {
		t.Fatalf("set cap code=%d out=%v", code, out)
	}
	capObj := out["cap"].(map[string]any)
	if capObj["enabled"] != true {
		t.Fatalf("new cap should default enabled: %v", capObj)
	}
	code, out = doJSON(t, mux, "GET", "/api/ext/policy/caps", "")
	if code != 200 || len(out["caps"].([]any)) != 1 {
		t.Fatalf("list caps code=%d out=%v", code, out)
	}
	code, out = doJSON(t, mux, "DELETE", "/api/ext/policy/caps?id="+itoa(int64(capObj["id"].(float64))), "")
	if code != 200 || out["removed"] != true {
		t.Fatalf("delete cap code=%d out=%v", code, out)
	}
	// Events endpoint returns array even with no store.
	code, out = doJSON(t, mux, "GET", "/api/ext/policy/events", "")
	if code != 200 {
		t.Fatalf("events code=%d out=%v", code, out)
	}
}

func TestModuleStartsListenerAndHooks(t *testing.T) {
	m := NewModule(Options{Listen: "127.0.0.1:0"})
	if err := m.Init(context.Background(), kernel.Deps{Events: kernel.NewBus()}); err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	u := m.ProxyURL()
	if !strings.HasPrefix(u, "http://127.0.0.1:") {
		t.Fatalf("proxy URL=%q", u)
	}
	if EgressProxyURL() != u {
		t.Fatalf("EgressProxyURL=%q want %q", EgressProxyURL(), u)
	}
	if fn := ToolActionGuard(); fn == nil {
		t.Fatal("ToolActionGuard nil while module active")
	}
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	if EgressProxyURL() != "" || ToolActionGuard() != nil {
		t.Fatal("hooks not cleared after Close")
	}
}

func TestModuleInvalidCapAndRuleRejected(t *testing.T) {
	m := NewModule(Options{DisableListener: true})
	mux, _ := newPolicyMux(t, m)
	if code, _ := doJSON(t, mux, "POST", "/api/ext/policy/caps", `{"metric":"nope","threshold":1}`); code != 400 {
		t.Fatalf("invalid cap metric accepted: %d", code)
	}
	if code, _ := doJSON(t, mux, "POST", "/api/ext/policy/rules", `{"kind":"maybe","value":"example.com"}`); code != 400 {
		t.Fatalf("invalid rule kind accepted: %d", code)
	}
	if code, _ := doJSON(t, mux, "POST", "/api/ext/policy/limits", `{"scope":"task","target":"x.com"}`); code != 400 {
		t.Fatalf("task limit without scope_id accepted: %d", code)
	}
}

func itoa(v int64) string {
	return json.Number(strings.TrimSpace(jsonInt(v))).String()
}

func jsonInt(v int64) string {
	b, _ := json.Marshal(v)
	return string(b)
}
