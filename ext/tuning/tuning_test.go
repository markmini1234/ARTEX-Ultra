package tuning

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http/httptest"
	"testing"

	"github.com/Autumn-27/artex/ext/kernel"
)

type memSettings map[string]string

func (m memSettings) GetSetting(key string) (string, bool, error) { v, ok := m[key]; return v, ok, nil }
func (m memSettings) SetSetting(key, value string) error          { m[key] = value; return nil }

func TestDefaultsNormalizeAndValidate(t *testing.T) {
	cfg := DefaultSummarizerConfig()
	if err := cfg.Validate(); err != nil {
		t.Fatalf("default config invalid: %v", err)
	}
	if cfg.TriggerBytes != DefaultTriggerBytes || cfg.RetainedHistoryBytes != DefaultRetainedHistoryBytes || cfg.Reasoning || cfg.ToolCallCap != DefaultToolCallCap {
		t.Fatalf("unexpected defaults: %+v", cfg)
	}
	zero := SummarizerConfig{}
	norm, err := zero.Normalize()
	if err != nil || norm != cfg {
		t.Fatalf("normalize zero = %+v err=%v", norm, err)
	}
	bad := []SummarizerConfig{
		{TriggerBytes: 1000, RetainedHistoryBytes: 100, ToolCallCap: 5},
		{TriggerBytes: 65536, RetainedHistoryBytes: 65536, ToolCallCap: 5},
		{TriggerBytes: 65536, RetainedHistoryBytes: 100, ToolCallCap: 0},
		{TriggerBytes: 65536, RetainedHistoryBytes: 100, ToolCallCap: 2000},
	}
	for _, c := range bad {
		if err := c.Validate(); err == nil {
			t.Fatalf("expected invalid config: %+v", c)
		}
	}
}

func TestShouldSummarizeThreshold(t *testing.T) {
	cfg := DefaultSummarizerConfig()
	if cfg.ShouldSummarize(cfg.TriggerBytes - 1) {
		t.Fatal("below trigger should not summarize")
	}
	if !cfg.ShouldSummarize(cfg.TriggerBytes) {
		t.Fatal("at trigger should summarize")
	}
}

func TestSaveLoadRoundTrip(t *testing.T) {
	settings := memSettings{}
	in := SummarizerConfig{TriggerBytes: 100000, RetainedHistoryBytes: 20000, Reasoning: true, ToolCallCap: 40}
	out, err := SaveConfig(settings, in)
	if err != nil || out != in {
		t.Fatalf("save: %+v err=%v", out, err)
	}
	loaded := LoadConfig(settings)
	if loaded != in {
		t.Fatalf("loaded %+v want %+v", loaded, in)
	}
	// Unset/invalid values fall back to defaults field-by-field.
	settings[keyTrigger] = "not-a-number"
	loaded = LoadConfig(settings)
	if loaded.TriggerBytes != DefaultTriggerBytes || loaded.RetainedHistoryBytes != in.RetainedHistoryBytes {
		t.Fatalf("fallback failed: %+v", loaded)
	}
	if _, err := SaveConfig(settings, SummarizerConfig{TriggerBytes: 1, RetainedHistoryBytes: 1, ToolCallCap: 1}); err == nil {
		t.Fatal("invalid save must fail")
	}
	if _, err := SaveConfig(nil, in); err == nil {
		t.Fatal("nil settings must fail")
	}
}

func TestEnvOverride(t *testing.T) {
	t.Setenv("ARTEX_EXT_TUNING_TRIGGER_BYTES", "131072")
	t.Setenv("ARTEX_EXT_TUNING_RETAINED_HISTORY_BYTES", "32768")
	t.Setenv("ARTEX_EXT_TUNING_TOOL_CALL_CAP", "50")
	t.Setenv("ARTEX_EXT_TUNING_REASONING", "true")
	cfg := EnvOverride(DefaultSummarizerConfig())
	if cfg.TriggerBytes != 131072 || cfg.RetainedHistoryBytes != 32768 || cfg.ToolCallCap != 50 || !cfg.Reasoning {
		t.Fatalf("env override failed: %+v", cfg)
	}
}

func TestModuleRoutesGetAndPut(t *testing.T) {
	settings := memSettings{}
	mod := NewModule()
	if err := mod.Init(context.Background(), kernel.Deps{Settings: settings}); err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	mod.handleGet(rec, httptest.NewRequest("GET", "/api/ext/tuning/summarizer", nil))
	if rec.Code != 200 || !bytes.Contains(rec.Body.Bytes(), []byte(`"trigger_bytes":65536`)) {
		t.Fatalf("get: %d %s", rec.Code, rec.Body.String())
	}
	body, _ := json.Marshal(SummarizerConfig{TriggerBytes: 80000, RetainedHistoryBytes: 12000, Reasoning: true, ToolCallCap: 10})
	rec = httptest.NewRecorder()
	mod.handlePut(rec, httptest.NewRequest("PUT", "/api/ext/tuning/summarizer", bytes.NewReader(body)))
	if rec.Code != 200 || !bytes.Contains(rec.Body.Bytes(), []byte(`"tool_call_cap":10`)) {
		t.Fatalf("put: %d %s", rec.Code, rec.Body.String())
	}
	bad, _ := json.Marshal(SummarizerConfig{TriggerBytes: 100, RetainedHistoryBytes: 50, ToolCallCap: 5})
	rec = httptest.NewRecorder()
	mod.handlePut(rec, httptest.NewRequest("PUT", "/api/ext/tuning/summarizer", bytes.NewReader(bad)))
	if rec.Code != 400 {
		t.Fatalf("bad put should 400, got %d", rec.Code)
	}
	rec = httptest.NewRecorder()
	mod.handleGet(rec, httptest.NewRequest("GET", "/api/ext/tuning/summarizer", nil))
	if !bytes.Contains(rec.Body.Bytes(), []byte(`"mapping_notes"`)) {
		t.Fatalf("mapping notes missing: %s", rec.Body.String())
	}
}
