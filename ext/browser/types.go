// Package browser implements the M6 native intercepting browser integration
// for ARTEX Ultra: persisted browser profiles, configurable normal/stealth
// binaries, a pragmatic Chrome DevTools Protocol (CDP) driver, request/response
// interception hooks, per-task session isolation and an agent-facing HTTP/MCP
// tool bridge. Everything is additive under /api/ext/browser/* and stays OFF
// until ext.kernel.enabled + ext.browser.enabled are flipped.
package browser

import "time"

// Profile is a persisted browser profile (table ext_browser_profiles).
type Profile struct {
	ID             int64          `json:"id"`
	Name           string         `json:"name"`
	Binary         string         `json:"binary,omitempty"`
	BrowserType    string         `json:"browser_type,omitempty"` // normal | stealth
	UserAgent      string         `json:"user_agent,omitempty"`
	ViewportWidth  int            `json:"viewport_width,omitempty"`
	ViewportHeight int            `json:"viewport_height,omitempty"`
	Locale         string         `json:"locale,omitempty"`
	Timezone       string         `json:"timezone,omitempty"`
	ProxyMode      string         `json:"proxy_mode,omitempty"` // direct | server | residential
	ProxyRef       string         `json:"proxy_ref,omitempty"`
	StealthFlags   []string       `json:"stealth_flags,omitempty"`
	Fingerprint    map[string]any `json:"fingerprint,omitempty"`
	StorageDir     string         `json:"storage_dir,omitempty"`
	CookieDir      string         `json:"cookie_dir,omitempty"`
	ExtraArgs      []string       `json:"extra_args,omitempty"`
	Labels         []string       `json:"labels,omitempty"`
	Enabled        bool           `json:"enabled"`
	CreatedAt      time.Time      `json:"created_at,omitempty"`
	UpdatedAt      time.Time      `json:"updated_at,omitempty"`
}

// Normalize applies defaults and canonicalises enum-like fields.
func (p *Profile) Normalize() {
	p.Name = trimSpace(p.Name)
	p.Binary = trimSpace(p.Binary)
	p.BrowserType = lowerTrim(p.BrowserType)
	if p.BrowserType == "" {
		p.BrowserType = "normal"
	}
	if p.BrowserType != "stealth" {
		p.BrowserType = "normal"
	}
	if p.ViewportWidth <= 0 {
		p.ViewportWidth = 1280
	}
	if p.ViewportHeight <= 0 {
		p.ViewportHeight = 800
	}
	p.ProxyMode = lowerTrim(p.ProxyMode)
	if p.ProxyMode == "" {
		p.ProxyMode = "direct"
	}
	switch p.ProxyMode {
	case "direct", "server", "residential":
	default:
		p.ProxyMode = "direct"
	}
	p.UserAgent = trimSpace(p.UserAgent)
	p.Locale = trimSpace(p.Locale)
	p.Timezone = trimSpace(p.Timezone)
	p.ProxyRef = trimSpace(p.ProxyRef)
	p.StorageDir = trimSpace(p.StorageDir)
	p.CookieDir = trimSpace(p.CookieDir)
	if p.Fingerprint == nil {
		p.Fingerprint = map[string]any{}
	}
	if p.StealthFlags == nil {
		p.StealthFlags = []string{}
	}
	if p.ExtraArgs == nil {
		p.ExtraArgs = []string{}
	}
	if p.Labels == nil {
		p.Labels = []string{}
	}
}

// BinaryInfo is the health/status snapshot of one browser binary candidate.
type BinaryInfo struct {
	Source  string `json:"source"` // env | profile | default
	Label   string `json:"label,omitempty"`
	Path    string `json:"path,omitempty"`
	Found   bool   `json:"found"`
	Healthy bool   `json:"healthy"`
	Version string `json:"version,omitempty"`
	Stealth bool   `json:"stealth"`
	Error   string `json:"error,omitempty"`
}

// NavigateResult is returned by Session.Navigate.
type NavigateResult struct {
	URL        string `json:"url"`
	Title      string `json:"title,omitempty"`
	ReadyState string `json:"ready_state,omitempty"`
	Error      string `json:"error,omitempty"`
}

// Snapshot is a lightweight page snapshot for agents.
type Snapshot struct {
	URL   string `json:"url"`
	Title string `json:"title"`
	Text  string `json:"text"`
	HTML  string `json:"html,omitempty"`
}

// SessionInfo is the JSON view of a live browser session.
type SessionInfo struct {
	ID          string    `json:"id"`
	ProfileID   int64     `json:"profile_id,omitempty"`
	Profile     string    `json:"profile"`
	TaskID      string    `json:"task_id,omitempty"`
	IntentID    string    `json:"intent_id,omitempty"`
	Status      string    `json:"status"`
	Binary      string    `json:"binary"`
	Stealth     bool      `json:"stealth"`
	DebugPort   int       `json:"debug_port,omitempty"`
	UserDataDir string    `json:"user_data_dir,omitempty"`
	URL         string    `json:"url,omitempty"`
	PID         int       `json:"pid,omitempty"`
	Error       string    `json:"error,omitempty"`
	CreatedAt   time.Time `json:"created_at"`
	LastUsedAt  time.Time `json:"last_used_at"`
}

// CreateSessionRequest is the API/tool request to launch a session.
type CreateSessionRequest struct {
	ProfileID      int64         `json:"profile_id,omitempty"`
	Profile        string        `json:"profile,omitempty"`
	TaskID         string        `json:"task_id,omitempty"`
	IntentID       string        `json:"intent_id,omitempty"`
	URL            string        `json:"url,omitempty"`
	TimeoutSeconds int           `json:"timeout_seconds,omitempty"`
	Hook           InterceptHook `json:"-"`
}
