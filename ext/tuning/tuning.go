// Package tuning exposes configurable context-summarization parameters.
//
// The stored/validated fields are:
//   - trigger_bytes: context size that triggers summarization
//   - retained_history_bytes: recent history kept verbatim after summarization
//   - reasoning: whether the summarizer may use model reasoning
//   - tool_call_cap: maximum tool calls retained/executed per summarized turn
//
// Integration note (ARTEX/norma): the upstream runtime currently hardcodes
// compaction thresholds in agent/provider.go (compaction.Config) and norma's
// noa compaction is toggled by the legacy setting "noa_compaction". This module
// stores and validates the desired parameters and publishes them via events;
// the marked hook point `// ARTEX-EXT(tuning)` in agent/provider.go documents
// where a resolver can map retained_history_bytes/tool_call_cap into
// compaction.Config.KeepRecent / agentcore options without changing the core.
package tuning

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync"

	"github.com/Autumn-27/artex/ext/kernel"
)

const (
	DefaultTriggerBytes         = 65536
	DefaultRetainedHistoryBytes = 16384
	DefaultReasoning            = false
	DefaultToolCallCap          = 25
)

// SummarizerConfig holds the tunable summarization parameters.
type SummarizerConfig struct {
	TriggerBytes         int  `json:"trigger_bytes"`
	RetainedHistoryBytes int  `json:"retained_history_bytes"`
	Reasoning            bool `json:"reasoning"`
	ToolCallCap          int  `json:"tool_call_cap"`
}

// DefaultSummarizerConfig returns defaults tuned for pentest transcripts:
// trigger at 64 KiB, retain 16 KiB, reasoning off (cheaper/faster summaries),
// and cap retained tool calls at 25.
func DefaultSummarizerConfig() SummarizerConfig {
	return SummarizerConfig{
		TriggerBytes:         DefaultTriggerBytes,
		RetainedHistoryBytes: DefaultRetainedHistoryBytes,
		Reasoning:            DefaultReasoning,
		ToolCallCap:          DefaultToolCallCap,
	}
}

// Validate checks bounds and cross-field constraints.
func (c SummarizerConfig) Validate() error {
	if c.TriggerBytes < 4096 {
		return fmt.Errorf("trigger_bytes must be >= 4096 (got %d)", c.TriggerBytes)
	}
	if c.TriggerBytes > 16<<20 {
		return fmt.Errorf("trigger_bytes must be <= %d (got %d)", 16<<20, c.TriggerBytes)
	}
	if c.RetainedHistoryBytes < 0 {
		return fmt.Errorf("retained_history_bytes must be >= 0")
	}
	if c.RetainedHistoryBytes >= c.TriggerBytes {
		return fmt.Errorf("retained_history_bytes (%d) must be smaller than trigger_bytes (%d)", c.RetainedHistoryBytes, c.TriggerBytes)
	}
	if c.ToolCallCap < 1 || c.ToolCallCap > 1000 {
		return fmt.Errorf("tool_call_cap must be between 1 and 1000 (got %d)", c.ToolCallCap)
	}
	return nil
}

// Normalize fills zero values with defaults, then validates.
func (c SummarizerConfig) Normalize() (SummarizerConfig, error) {
	if c.TriggerBytes == 0 {
		c.TriggerBytes = DefaultTriggerBytes
	}
	if c.RetainedHistoryBytes == 0 {
		c.RetainedHistoryBytes = DefaultRetainedHistoryBytes
	}
	if c.ToolCallCap == 0 {
		c.ToolCallCap = DefaultToolCallCap
	}
	if err := c.Validate(); err != nil {
		return c, err
	}
	return c, nil
}

// ShouldSummarize reports whether a context of the given byte size crosses the
// trigger threshold.
func (c SummarizerConfig) ShouldSummarize(currentBytes int) bool {
	return currentBytes >= c.TriggerBytes
}

// Settings keys.
const (
	keyTrigger  = "ext.tuning.summarizer.trigger_bytes"
	keyRetained = "ext.tuning.summarizer.retained_history_bytes"
	keyReason   = "ext.tuning.summarizer.reasoning"
	keyToolCap  = "ext.tuning.summarizer.tool_call_cap"
)

// LoadConfig reads settings, falling back to defaults per missing/invalid field.
func LoadConfig(settings kernel.SettingsStore) SummarizerConfig {
	cfg := DefaultSummarizerConfig()
	if settings == nil {
		return cfg
	}
	readInt := func(key string, cur int) int {
		v, ok, err := settings.GetSetting(key)
		if err != nil || !ok {
			return cur
		}
		var n int
		if _, err := fmt.Sscanf(strings.TrimSpace(v), "%d", &n); err == nil {
			return n
		}
		return cur
	}
	cfg.TriggerBytes = readInt(keyTrigger, cfg.TriggerBytes)
	cfg.RetainedHistoryBytes = readInt(keyRetained, cfg.RetainedHistoryBytes)
	cfg.ToolCallCap = readInt(keyToolCap, cfg.ToolCallCap)
	if v, ok, err := settings.GetSetting(keyReason); err == nil && ok {
		switch strings.ToLower(strings.TrimSpace(v)) {
		case "1", "true", "yes", "on":
			cfg.Reasoning = true
		case "0", "false", "no", "off":
			cfg.Reasoning = false
		}
	}
	return cfg
}

// SaveConfig validates and persists the config.
func SaveConfig(settings kernel.SettingsStore, cfg SummarizerConfig) (SummarizerConfig, error) {
	if settings == nil {
		return cfg, fmt.Errorf("tuning: settings store unavailable")
	}
	normalized, err := cfg.Normalize()
	if err != nil {
		return cfg, err
	}
	pairs := [][2]string{
		{keyTrigger, fmt.Sprintf("%d", normalized.TriggerBytes)},
		{keyRetained, fmt.Sprintf("%d", normalized.RetainedHistoryBytes)},
		{keyReason, fmt.Sprintf("%t", normalized.Reasoning)},
		{keyToolCap, fmt.Sprintf("%d", normalized.ToolCallCap)},
	}
	for _, kv := range pairs {
		if err := settings.SetSetting(kv[0], kv[1]); err != nil {
			return cfg, err
		}
	}
	return normalized, nil
}

// MappingNotes documents how fields correspond to existing runtime knobs.
func MappingNotes() map[string]string {
	return map[string]string{
		"trigger_bytes":          "maps to context threshold before summary (norma compaction autoThreshold in tokens is derived from ContextWindow; hook converts bytes ~= tokens*4)",
		"retained_history_bytes": "maps to recent un-summarized history; agent/provider.go compaction.Config.KeepRecent (messages) is the closest upstream knob",
		"reasoning":              "false maps to summarizer calls disabling model reasoning/thinking; upstream legacy toggle noa_compaction remains independent",
		"tool_call_cap":          "caps retained/executed tool calls per summarized turn; no direct upstream knob (apply in hook before agentcore options)",
	}
}

// Module exposes GET/PUT /api/ext/tuning/summarizer.
type Module struct {
	mu       sync.RWMutex
	settings kernel.SettingsStore
}

func NewModule() *Module { return &Module{} }

func (m *Module) Name() string { return "tuning" }

func (m *Module) Init(_ context.Context, deps kernel.Deps) error {
	m.mu.Lock()
	m.settings = deps.Settings
	m.mu.Unlock()
	return nil
}

func (m *Module) Close() error { return nil }

func (m *Module) Routes() []kernel.Route {
	return []kernel.Route{
		{Method: "GET", Pattern: "/api/ext/tuning/summarizer", Handler: m.handleGet},
		{Method: "PUT", Pattern: "/api/ext/tuning/summarizer", Handler: m.handlePut},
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

func (m *Module) handleGet(w http.ResponseWriter, _ *http.Request) {
	cfg := LoadConfig(m.settingsStore())
	writeJSON(w, http.StatusOK, map[string]any{
		"config":        cfg,
		"defaults":      DefaultSummarizerConfig(),
		"mapping_notes": MappingNotes(),
	})
}

func (m *Module) handlePut(w http.ResponseWriter, r *http.Request) {
	var in SummarizerConfig
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&in); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "bad json: " + err.Error()})
		return
	}
	settings := m.settingsStore()
	if settings == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "settings store unavailable"})
		return
	}
	out, err := SaveConfig(settings, in)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	if k := kernel.Current(); k != nil {
		k.Publish(r.Context(), kernel.Event{
			Type:    "tuning.summarizer.updated",
			Payload: map[string]any{"trigger_bytes": out.TriggerBytes, "retained_history_bytes": out.RetainedHistoryBytes, "reasoning": out.Reasoning, "tool_call_cap": out.ToolCallCap},
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"config": out})
}

// EnvOverride returns ARTEX_EXT_TUNING_SUMMARIZER_* overrides if present.
func EnvOverride(cfg SummarizerConfig) SummarizerConfig {
	if v := strings.TrimSpace(os.Getenv("ARTEX_EXT_TUNING_TRIGGER_BYTES")); v != "" {
		var n int
		if _, err := fmt.Sscanf(v, "%d", &n); err == nil && n > 0 {
			cfg.TriggerBytes = n
		}
	}
	if v := strings.TrimSpace(os.Getenv("ARTEX_EXT_TUNING_RETAINED_HISTORY_BYTES")); v != "" {
		var n int
		if _, err := fmt.Sscanf(v, "%d", &n); err == nil && n >= 0 {
			cfg.RetainedHistoryBytes = n
		}
	}
	if v := strings.TrimSpace(os.Getenv("ARTEX_EXT_TUNING_TOOL_CALL_CAP")); v != "" {
		var n int
		if _, err := fmt.Sscanf(v, "%d", &n); err == nil && n > 0 {
			cfg.ToolCallCap = n
		}
	}
	if v := strings.TrimSpace(os.Getenv("ARTEX_EXT_TUNING_REASONING")); v != "" {
		cfg.Reasoning = strings.EqualFold(v, "true") || v == "1" || strings.EqualFold(v, "on")
	}
	return cfg
}
