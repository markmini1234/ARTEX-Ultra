package browser

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/ext/kernel"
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

func newModuleTestServer(t *testing.T) (*Module, *memSettings, *http.ServeMux) {
	t.Helper()
	script := writeSleepingBrowser(t, "")
	store := NewMemoryStore()
	stub := newStubCDP()
	settings := &memSettings{}
	mod := NewModule(Options{
		DataDir: t.TempDir(),
		Store:   store,
		Getenv:  func(string) string { return "" },
		CDPFactory: func(context.Context, string) (CDP, error) {
			return stub, nil
		},
	})
	if err := mod.Init(context.Background(), kernel.Deps{Settings: *settings}); err != nil {
		t.Fatalf("Init: %v", err)
	}
	t.Cleanup(func() { _ = mod.Close() })
	mux := http.NewServeMux()
	for _, r := range mod.Routes() {
		mux.HandleFunc(r.Method+" "+r.Pattern, r.Handler)
	}
	_ = script
	return mod, settings, mux
}

func doJSON(t *testing.T, mux http.Handler, method, path string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&buf).Encode(body); err != nil {
			t.Fatal(err)
		}
	}
	req := httptest.NewRequest(method, path, &buf)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	return rec
}

func decodeMap(t *testing.T, rec *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode response (%d) %q: %v", rec.Code, rec.Body.String(), err)
	}
	return out
}

func TestModuleProfilesBinariesSessionsAPI(t *testing.T) {
	_, _, mux := newModuleTestServer(t)
	script := writeSleepingBrowser(t, "")

	// Create profile (enabled omitted defaults true).
	rec := doJSON(t, mux, "POST", "/api/ext/browser/profiles", map[string]any{
		"name": "api-prof", "binary": script, "browser_type": "stealth",
		"user_agent": "UA-1", "viewport_width": 1024, "viewport_height": 768,
		"locale": "pt-BR", "timezone": "America/Sao_Paulo",
		"proxy_mode": "direct", "labels": []string{"api", "test"},
		"fingerprint": map[string]any{"canvas": true},
	})
	if rec.Code != 200 {
		t.Fatalf("create profile: %d %s", rec.Code, rec.Body.String())
	}
	created := decodeMap(t, rec)["profile"].(map[string]any)
	id := int64(created["id"].(float64))
	if created["enabled"] != true || created["viewport_width"].(float64) != 1024 {
		t.Fatalf("unexpected created profile: %+v", created)
	}

	// Validation: missing name -> 400.
	rec = doJSON(t, mux, "POST", "/api/ext/browser/profiles", map[string]any{"name": ""})
	if rec.Code != 400 {
		t.Fatalf("expected 400 for missing name, got %d", rec.Code)
	}
	// Proxy ref required for residential.
	rec = doJSON(t, mux, "POST", "/api/ext/browser/profiles", map[string]any{
		"name": "bad-proxy", "proxy_mode": "residential",
	})
	if rec.Code != 400 {
		t.Fatalf("expected 400 for missing proxy_ref, got %d %s", rec.Code, rec.Body.String())
	}

	// List + get.
	rec = doJSON(t, mux, "GET", "/api/ext/browser/profiles", nil)
	if rec.Code != 200 || len(decodeMap(t, rec)["profiles"].([]any)) != 1 {
		t.Fatalf("list profiles: %d %s", rec.Code, rec.Body.String())
	}
	rec = doJSON(t, mux, "GET", "/api/ext/browser/profiles/"+itoa64(id), nil)
	if rec.Code != 200 || decodeMap(t, rec)["profile"].(map[string]any)["name"] != "api-prof" {
		t.Fatalf("get profile: %d %s", rec.Code, rec.Body.String())
	}
	if rec = doJSON(t, mux, "GET", "/api/ext/browser/profiles/99999", nil); rec.Code != 404 {
		t.Fatalf("expected 404 for unknown profile, got %d", rec.Code)
	}

	// Update (PUT) keeps enabled and renames.
	rec = doJSON(t, mux, "PUT", "/api/ext/browser/profiles/"+itoa64(id), map[string]any{
		"name": "api-prof-2", "binary": script, "browser_type": "stealth",
		"user_agent": "UA-2", "viewport_width": 1280, "viewport_height": 720,
		"proxy_mode": "direct",
	})
	if rec.Code != 200 {
		t.Fatalf("update profile: %d %s", rec.Code, rec.Body.String())
	}
	upd := decodeMap(t, rec)["profile"].(map[string]any)
	if upd["name"] != "api-prof-2" || upd["user_agent"] != "UA-2" || upd["enabled"] != true {
		t.Fatalf("unexpected updated profile: %+v", upd)
	}

	// Binaries health includes the profile binary.
	rec = doJSON(t, mux, "GET", "/api/ext/browser/binaries", nil)
	if rec.Code != 200 {
		t.Fatalf("binaries: %d %s", rec.Code, rec.Body.String())
	}
	var foundProfile bool
	for _, b := range decodeMap(t, rec)["binaries"].([]any) {
		bm := b.(map[string]any)
		if bm["source"] == "profile" && bm["label"] == "api-prof-2" && bm["healthy"] == true {
			foundProfile = true
		}
	}
	if !foundProfile {
		t.Fatalf("binaries missing healthy profile entry: %s", rec.Body.String())
	}

	// Session create + operations.
	rec = doJSON(t, mux, "POST", "/api/ext/browser/sessions", map[string]any{
		"profile": "api-prof-2", "task_id": "task-api", "intent_id": "intent-api",
	})
	if rec.Code != 201 {
		t.Fatalf("create session: %d %s", rec.Code, rec.Body.String())
	}
	sess := decodeMap(t, rec)["session"].(map[string]any)
	sid := sess["id"].(string)
	if sess["status"] != "ready" || sess["profile"] != "api-prof-2" {
		t.Fatalf("unexpected session: %+v", sess)
	}
	if rec = doJSON(t, mux, "GET", "/api/ext/browser/sessions?task_id=task-api", nil); rec.Code != 200 {
		t.Fatalf("list sessions: %d", rec.Code)
	}
	rec = doJSON(t, mux, "POST", "/api/ext/browser/sessions/"+sid+"/navigate", map[string]any{"url": "https://example.com/"})
	if rec.Code != 200 {
		t.Fatalf("navigate: %d %s", rec.Code, rec.Body.String())
	}
	nav := decodeMap(t, rec)["navigation"].(map[string]any)
	if nav["title"] != "Example Domain" {
		t.Fatalf("unexpected navigation: %+v", nav)
	}
	rec = doJSON(t, mux, "POST", "/api/ext/browser/sessions/"+sid+"/evaluate", map[string]any{"expression": "1+1"})
	if rec.Code != 200 || decodeMap(t, rec)["value"].(float64) != 2 {
		t.Fatalf("evaluate: %d %s", rec.Code, rec.Body.String())
	}
	rec = doJSON(t, mux, "GET", "/api/ext/browser/sessions/"+sid+"/snapshot", nil)
	if rec.Code != 200 || decodeMap(t, rec)["snapshot"].(map[string]any)["text"] != "Hello world" {
		t.Fatalf("snapshot: %d %s", rec.Code, rec.Body.String())
	}
	rec = doJSON(t, mux, "GET", "/api/ext/browser/sessions/"+sid+"/screenshot", nil)
	if rec.Code != 200 || decodeMap(t, rec)["data"] != "UE5HREFUQQ==" {
		t.Fatalf("screenshot: %d %s", rec.Code, rec.Body.String())
	}
	rec = doJSON(t, mux, "POST", "/api/ext/browser/sessions/"+sid+"/intercept", map[string]any{
		"rules": []map[string]any{{"url_regex": "example\\.com", "action": "block"}},
	})
	if rec.Code != 200 || decodeMap(t, rec)["rules"].(float64) != 1 {
		t.Fatalf("intercept: %d %s", rec.Code, rec.Body.String())
	}

	// Tools bridge default OFF.
	if rec = doJSON(t, mux, "GET", "/api/ext/browser/tools", nil); rec.Code != 403 {
		t.Fatalf("tools should be disabled by default, got %d", rec.Code)
	}
	if rec = doJSON(t, mux, "POST", "/api/ext/browser/mcp", map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/list"}); rec.Code != 403 {
		t.Fatalf("mcp should be disabled by default, got %d", rec.Code)
	}

	// Close session.
	if rec = doJSON(t, mux, "DELETE", "/api/ext/browser/sessions/"+sid, nil); rec.Code != 200 {
		t.Fatalf("close session: %d %s", rec.Code, rec.Body.String())
	}
	if rec = doJSON(t, mux, "GET", "/api/ext/browser/sessions/"+sid, nil); rec.Code != 404 {
		t.Fatalf("closed session should be 404, got %d", rec.Code)
	}

	// Delete profile + 404 afterwards.
	if rec = doJSON(t, mux, "DELETE", "/api/ext/browser/profiles/"+itoa64(id), nil); rec.Code != 200 {
		t.Fatalf("delete profile: %d %s", rec.Code, rec.Body.String())
	}
	if rec = doJSON(t, mux, "DELETE", "/api/ext/browser/profiles/"+itoa64(id), nil); rec.Code != 404 {
		t.Fatalf("second delete should 404, got %d", rec.Code)
	}
}

func TestModuleMCPToolBridgeBehindFlag(t *testing.T) {
	_, settings, mux := newModuleTestServer(t)
	script := writeSleepingBrowser(t, "")
	rec := doJSON(t, mux, "POST", "/api/ext/browser/profiles", map[string]any{
		"name": "mcp-prof", "binary": script, "browser_type": "normal",
	})
	if rec.Code != 200 {
		t.Fatalf("create profile: %d %s", rec.Code, rec.Body.String())
	}
	(*settings)[toolsFlagKey] = "true"

	rec = doJSON(t, mux, "GET", "/api/ext/browser/tools", nil)
	if rec.Code != 200 {
		t.Fatalf("tools enabled: %d %s", rec.Code, rec.Body.String())
	}
	if len(decodeMap(t, rec)["tools"].([]any)) != 6 {
		t.Fatalf("unexpected tool list: %s", rec.Body.String())
	}

	rec = doJSON(t, mux, "POST", "/api/ext/browser/mcp", map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "initialize",
	})
	if rec.Code != 200 {
		t.Fatalf("initialize: %d %s", rec.Code, rec.Body.String())
	}
	initRes := decodeMap(t, rec)["result"].(map[string]any)
	if initRes["protocolVersion"] == "" {
		t.Fatalf("missing protocolVersion: %s", rec.Body.String())
	}

	rec = doJSON(t, mux, "POST", "/api/ext/browser/mcp", map[string]any{
		"jsonrpc": "2.0", "id": 2, "method": "tools/list",
	})
	if rec.Code != 200 || len(decodeMap(t, rec)["result"].(map[string]any)["tools"].([]any)) != 6 {
		t.Fatalf("tools/list: %d %s", rec.Code, rec.Body.String())
	}

	// tools/call browser_create_session
	rec = doJSON(t, mux, "POST", "/api/ext/browser/mcp", map[string]any{
		"jsonrpc": "2.0", "id": 3, "method": "tools/call",
		"params": map[string]any{
			"name":      "browser_create_session",
			"arguments": map[string]any{"profile": "mcp-prof", "task_id": "task-mcp"},
		},
	})
	if rec.Code != 200 {
		t.Fatalf("tools/call create: %d %s", rec.Code, rec.Body.String())
	}
	callRes := decodeMap(t, rec)["result"].(map[string]any)
	if callRes["isError"] == true {
		t.Fatalf("create session tool failed: %s", rec.Body.String())
	}
	text := callRes["content"].([]any)[0].(map[string]any)["text"].(string)
	var sinfo SessionInfo
	if err := json.Unmarshal([]byte(text), &sinfo); err != nil || sinfo.ID == "" {
		t.Fatalf("bad session tool payload %q: %v", text, err)
	}

	// tools/call browser_snapshot then browser_close.
	rec = doJSON(t, mux, "POST", "/api/ext/browser/mcp", map[string]any{
		"jsonrpc": "2.0", "id": 4, "method": "tools/call",
		"params": map[string]any{
			"name":      "browser_snapshot",
			"arguments": map[string]any{"session_id": sinfo.ID},
		},
	})
	if rec.Code != 200 || decodeMap(t, rec)["result"].(map[string]any)["isError"] == true {
		t.Fatalf("snapshot tool: %d %s", rec.Code, rec.Body.String())
	}
	rec = doJSON(t, mux, "POST", "/api/ext/browser/mcp", map[string]any{
		"jsonrpc": "2.0", "id": 5, "method": "tools/call",
		"params": map[string]any{
			"name":      "browser_close",
			"arguments": map[string]any{"session_id": sinfo.ID},
		},
	})
	if rec.Code != 200 || decodeMap(t, rec)["result"].(map[string]any)["isError"] == true {
		t.Fatalf("close tool: %d %s", rec.Code, rec.Body.String())
	}
	// Unknown method -> JSON-RPC error.
	rec = doJSON(t, mux, "POST", "/api/ext/browser/mcp", map[string]any{
		"jsonrpc": "2.0", "id": 6, "method": "no/such",
	})
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "-32601") {
		t.Fatalf("expected method-not-found, got %d %s", rec.Code, rec.Body.String())
	}
}

func itoa64(n int64) string {
	b, _ := json.Marshal(n)
	return string(b)
}
