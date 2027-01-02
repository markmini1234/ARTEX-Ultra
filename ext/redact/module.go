package redact

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"sync"

	"github.com/Autumn-27/artex/ext/kernel"
)

// Module exposes the redaction configuration and test endpoint under /api/ext/redact.
type Module struct {
	mu       sync.RWMutex
	settings kernel.SettingsStore
}

func NewModule() *Module { return &Module{} }

func (m *Module) Name() string { return "redact" }

func (m *Module) Init(_ context.Context, deps kernel.Deps) error {
	m.mu.Lock()
	m.settings = deps.Settings
	m.mu.Unlock()
	return nil
}

func (m *Module) Close() error { return nil }

func (m *Module) Routes() []kernel.Route {
	return []kernel.Route{
		{Method: "GET", Pattern: "/api/ext/redact/config", Handler: m.handleGetConfig},
		{Method: "PUT", Pattern: "/api/ext/redact/config", Handler: m.handlePutConfig},
		{Method: "POST", Pattern: "/api/ext/redact/test", Handler: m.handleTest},
	}
}

func (m *Module) settingsStore() kernel.SettingsStore {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.settings
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func (m *Module) handleGetConfig(w http.ResponseWriter, _ *http.Request) {
	cfg := LoadConfig(m.settingsStore())
	writeJSON(w, http.StatusOK, map[string]any{
		"config":     cfg,
		"builtins":   BuiltinRules(),
		"configured": cfg.Enabled,
	})
}

func (m *Module) handlePutConfig(w http.ResponseWriter, r *http.Request) {
	var cfg Config
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&cfg); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "bad json: " + err.Error()})
		return
	}
	if _, err := New(cfg); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	settings := m.settingsStore()
	if settings == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "settings store unavailable"})
		return
	}
	if err := SaveConfig(settings, cfg); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"config": cfg})
}

func (m *Module) handleTest(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Text   string  `json:"text"`
		Body   string  `json:"body,omitempty"`
		Config *Config `json:"config,omitempty"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<20)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "bad json: " + err.Error()})
		return
	}
	text := req.Text
	if text == "" {
		text = req.Body
	}
	cfg := LoadConfig(m.settingsStore())
	if req.Config != nil {
		cfg = *req.Config
	}
	// The test endpoint always runs the supplied/current patterns even when the
	// module flag is off, so operators can preview rules before enabling.
	cfg.Enabled = true
	red, err := New(cfg)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	out, matches := red.Redact(text)
	if matches == nil {
		matches = []Match{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"redacted": out,
		"matches":  matches,
		"count":    len(matches),
	})
}

// CurrentRedactor builds a redactor from current settings; nil settings yields
// a disabled no-op redactor.
func CurrentRedactor(settings kernel.SettingsStore) (*Redactor, error) {
	cfg := LoadConfig(settings)
	red, err := New(cfg)
	if err != nil {
		return nil, err
	}
	return red, nil
}

// RedactText is a convenience for one-off hooks: it returns text unchanged when
// no settings store or no rule applies.
func RedactText(settings kernel.SettingsStore, text string) string {
	cfg := LoadConfig(settings)
	if !cfg.Enabled || strings.TrimSpace(text) == "" {
		return text
	}
	red, err := New(cfg)
	if err != nil {
		return text
	}
	return red.RedactString(text)
}
