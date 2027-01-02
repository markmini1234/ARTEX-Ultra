package redact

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

func (m memSettings) GetSetting(key string) (string, bool, error) { v, ok := m[key]; return v, ok, nil }
func (m memSettings) SetSetting(key, value string) error          { m[key] = value; return nil }

func TestBuiltinRedactionMasksSecrets(t *testing.T) {
	r, err := New(Config{Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name, in, secret string
	}{
		{"password kv", `{"username":"alice","password":"hunter2!"}`, "hunter2!"},
		{"password form", "user=alice&password=topsecret99", "topsecret99"},
		{"token query", "GET /cb?access_token=tok_abc123&x=1 HTTP/1.1", "tok_abc123"},
		{"cookie header", "Cookie: sid=abc123; theme=dark\r\nHost: x", "abc123"},
		{"set-cookie", "Set-Cookie: session=xyz987; HttpOnly", "xyz987"},
		{"authorization", "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijklmnop", "eyJhbGciOiJIUzI1NiJ9"},
		{"x-api-key", "X-API-Key: sk-live-1234567890", "sk-live-1234567890"},
		{"jwt blob", "token=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijklmnop", "eyJhbGciOiJIUzI1NiJ9"},
		{"url userinfo", "https://admin:supersecret@example.test/", "supersecret"},
		{"aws key", "key AKIAIOSFODNN7EXAMPLE end", "AKIAIOSFODNN7EXAMPLE"},
		{"private key", "-----BEGIN RSA PRIVATE KEY-----\nMIIE\n-----END RSA PRIVATE KEY-----", "MIIE"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out, matches := r.Redact(tc.in)
			if strings.Contains(out, tc.secret) {
				t.Fatalf("secret %q leaked in %q (matches=%v)", tc.secret, out, matches)
			}
			if !strings.Contains(out, "[REDACTED]") {
				t.Fatalf("expected [REDACTED] marker in %q", out)
			}
		})
	}
}

func TestAllowlistLiteralAndPatternPreserveValue(t *testing.T) {
	r, err := New(Config{Enabled: true, Allowlist: []string{"allowedtoken123"}, AllowlistPatterns: []string{`test-[\w]+`}})
	if err != nil {
		t.Fatal(err)
	}
	in := "password=allowedtoken123 other=test-visible"
	out, _ := r.Redact(in)
	if !strings.Contains(out, "allowedtoken123") || !strings.Contains(out, "test-visible") {
		t.Fatalf("allowlisted values were redacted: %q", out)
	}
	in2 := "password=notallowed999 other=test-visible"
	out2, _ := r.Redact(in2)
	if strings.Contains(out2, "notallowed999") {
		t.Fatalf("non-allowlisted secret leaked: %q", out2)
	}
	if !strings.Contains(out2, "test-visible") {
		t.Fatalf("pattern allowlist lost: %q", out2)
	}
}

func TestCustomRulesAndReplacement(t *testing.T) {
	r, err := New(Config{Enabled: true, Replacement: "***", Rules: []Rule{{Name: "custom", Pattern: `SECRET-[0-9]+`}}})
	if err != nil {
		t.Fatal(err)
	}
	out, matches := r.Redact("value SECRET-42 here")
	if out != "value *** here" || len(matches) != 1 || matches[0].Rule != "custom" {
		t.Fatalf("out=%q matches=%+v", out, matches)
	}
	if _, err := New(Config{Enabled: true, Rules: []Rule{{Name: "bad", Pattern: "("}}}); err == nil {
		t.Fatal("invalid regex must fail")
	}
	if _, err := New(Config{Enabled: true, AllowlistPatterns: []string{"["}}); err == nil {
		t.Fatal("invalid allowlist regex must fail")
	}
}

func TestRedactMapAndJSONMap(t *testing.T) {
	r, _ := New(Config{Enabled: true})
	in := map[string]any{
		"user":     "alice",
		"password": "hunter2",
		"nested":   map[string]any{"note": "Authorization: Bearer abcdefgh12345678", "token": "tok123"},
		"list":     []any{"api_key=supersecret1", 42.0},
	}
	out := r.RedactMap(in)
	if out["user"] != "alice" {
		t.Fatalf("user changed: %v", out["user"])
	}
	if out["password"] != "[REDACTED]" {
		t.Fatalf("password not masked: %v", out["password"])
	}
	nested := out["nested"].(map[string]any)
	if nested["token"] != "[REDACTED]" || strings.Contains(nested["note"].(string), "abcdefgh12345678") {
		t.Fatalf("nested not redacted: %v", nested)
	}
	list := out["list"].([]any)
	if strings.Contains(list[0].(string), "supersecret1") || list[1] != 42.0 {
		t.Fatalf("list not redacted: %v", list)
	}
	raw, _ := json.Marshal(map[string]any{"password": "hunter2", "msg": "token=abcdef1234"})
	redJSON, err := r.RedactJSONMap(raw)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(redJSON), "hunter2") || strings.Contains(string(redJSON), "abcdef1234") {
		t.Fatalf("json leaked: %s", redJSON)
	}
}

func TestMiddlewareRedactsTextResponseAndLeavesBinaryAlone(t *testing.T) {
	r, _ := New(Config{Enabled: true})
	handler := r.Middleware(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		switch req.URL.Path {
		case "/bin":
			w.Header().Set("Content-Type", "application/octet-stream")
			_, _ = w.Write([]byte("password=abc12345"))
		default:
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(201)
			_, _ = w.Write([]byte(`{"password":"hunter2"}`))
		}
	}))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest("GET", "/json", nil))
	if rec.Code != 201 || strings.Contains(rec.Body.String(), "hunter2") || !strings.Contains(rec.Body.String(), "[REDACTED]") {
		t.Fatalf("json middleware: %d %s", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest("GET", "/bin", nil))
	if !strings.Contains(rec.Body.String(), "password=abc12345") {
		t.Fatalf("binary response should pass through: %s", rec.Body.String())
	}
	// Disabled middleware is a pass-through.
	disabled, _ := New(Config{Enabled: false})
	h2 := disabled.Middleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("password=hunter2"))
	}))
	rec = httptest.NewRecorder()
	h2.ServeHTTP(rec, httptest.NewRequest("GET", "/", nil))
	if rec.Body.String() != "password=hunter2" {
		t.Fatalf("disabled redactor altered body: %q", rec.Body.String())
	}
}

func TestConfigSaveLoadAndModuleTestRoute(t *testing.T) {
	settings := memSettings{}
	cfg := Config{Enabled: true, Replacement: "***", Rules: []Rule{{Name: "r", Pattern: "foo[0-9]+"}}, Allowlist: []string{"foo1"}}
	if err := SaveConfig(settings, cfg); err != nil {
		t.Fatal(err)
	}
	loaded := LoadConfig(settings)
	if !loaded.Enabled || loaded.Replacement != "***" || len(loaded.Rules) != 1 || len(loaded.Allowlist) != 1 {
		t.Fatalf("loaded = %+v", loaded)
	}
	mod := NewModule()
	if err := mod.Init(context.Background(), kernel.Deps{Settings: settings}); err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(map[string]any{"text": "password=hunter2 foo7 foo1"})
	rec := httptest.NewRecorder()
	mod.handleTest(rec, httptest.NewRequest("POST", "/api/ext/redact/test", bytes.NewReader(body)))
	if rec.Code != 200 {
		t.Fatalf("test route: %d %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "hunter2") || strings.Contains(rec.Body.String(), "foo7") {
		t.Fatalf("test route leaked: %s", rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "foo1") {
		t.Fatalf("allowlist should preserve foo1: %s", rec.Body.String())
	}
	// PUT config rejects bad regex.
	bad, _ := json.Marshal(Config{Enabled: true, Rules: []Rule{{Name: "bad", Pattern: "("}}})
	rec = httptest.NewRecorder()
	mod.handlePutConfig(rec, httptest.NewRequest("PUT", "/api/ext/redact/config", bytes.NewReader(bad)))
	if rec.Code != 400 {
		t.Fatalf("bad config should 400, got %d", rec.Code)
	}
	// GET config.
	rec = httptest.NewRecorder()
	mod.handleGetConfig(rec, httptest.NewRequest("GET", "/api/ext/redact/config", nil))
	if rec.Code != 200 || !bytes.Contains(rec.Body.Bytes(), []byte(`"builtins"`)) {
		t.Fatalf("get config: %d %s", rec.Code, rec.Body.String())
	}
}
