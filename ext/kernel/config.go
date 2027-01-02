package kernel

import (
	"os"
	"strconv"
	"strings"
	"time"
)

// SettingsStore is the subset of db.DB used by the kernel to read feature
// flags and limits. Kept as an interface so ext packages do not import db.
type SettingsStore interface {
	GetSetting(key string) (value string, ok bool, err error)
	SetSetting(key, value string) error
}

// Config is the kernel configuration loaded from settings/env. Every module
// and the kernel itself are OFF by default; rollback is flipping the flag.
type Config struct {
	Enabled           bool
	Modules           map[string]bool
	DataDir           string
	ProxyAddr         string
	MaxConcurrentRuns int
	EventRetention    time.Duration
}

// ModuleEnabled reports whether a named module was explicitly enabled.
func (c Config) ModuleEnabled(name string) bool {
	if !c.Enabled {
		return false
	}
	return c.Modules[strings.ToLower(name)]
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

func settingBool(settings SettingsStore, key string, def bool) bool {
	if settings == nil {
		return def
	}
	v, ok, err := settings.GetSetting(key)
	if err != nil || !ok {
		return def
	}
	if b, valid := parseBool(v); valid {
		return b
	}
	return def
}

func settingInt(settings SettingsStore, key string, def int) int {
	if settings == nil {
		return def
	}
	v, ok, err := settings.GetSetting(key)
	if err != nil || !ok {
		return def
	}
	n, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil || n < 0 {
		return def
	}
	return n
}

func envBool(getenv func(string) string, key string) (bool, bool) {
	if getenv == nil {
		return false, false
	}
	return parseBool(getenv(key))
}

func moduleEnvKey(name string) string {
	return "ARTEX_EXT_" + strings.ToUpper(strings.NewReplacer("-", "_", ".", "_").Replace(name)) + "_ENABLED"
}

func moduleSettingKey(name string) string {
	return "ext." + strings.ToLower(name) + ".enabled"
}

// LoadConfig resolves kernel + module flags. Precedence for each flag is
// env > ext_settings > default (false).
func LoadConfig(settings SettingsStore, getenv func(string) string, modules ...string) Config {
	if getenv == nil {
		getenv = os.Getenv
	}
	cfg := Config{
		Modules:           map[string]bool{},
		MaxConcurrentRuns: 2,
		EventRetention:    7 * 24 * time.Hour,
	}
	if b, ok := envBool(getenv, "ARTEX_EXT_ENABLED"); ok {
		cfg.Enabled = b
	} else {
		cfg.Enabled = settingBool(settings, "ext.kernel.enabled", false)
	}
	// Global limits remain configurable even while disabled.
	if n := settingInt(settings, "ext.kernel.max_concurrent_runs", 2); n > 0 {
		cfg.MaxConcurrentRuns = n
	}
	if v := getenv("ARTEX_EXT_MAX_CONCURRENT_RUNS"); v != "" {
		if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && n > 0 {
			cfg.MaxConcurrentRuns = n
		}
	}
	if v := getenv("ARTEX_EXT_EVENT_RETENTION_HOURS"); v != "" {
		if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && n > 0 {
			cfg.EventRetention = time.Duration(n) * time.Hour
		}
	}
	for _, name := range modules {
		name = strings.ToLower(name)
		var enabled bool
		if b, ok := envBool(getenv, moduleEnvKey(name)); ok {
			enabled = b
		} else {
			enabled = settingBool(settings, moduleSettingKey(name), false)
		}
		cfg.Modules[name] = enabled
	}
	return cfg
}
