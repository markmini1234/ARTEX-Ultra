// Package recon implements M5 heavy distributed reactive recon for ARTEX
// Ultra. It is isolated under ext/recon with its own ext_recon_* tables, API
// routes under /api/ext/recon/... and a single feature flag ext.recon.enabled
// (default off). Core hooks are marked // ARTEX-EXT(recon).
package recon

import (
	"encoding/json"
	"time"

	"github.com/Autumn-27/artex/ext/recon/tools"
)

// Job lifecycle states.
const (
	JobPending   = "pending"
	JobQueued    = "queued"
	JobRunning   = "running"
	JobDone      = "done"
	JobFailed    = "failed"
	JobCancelled = "cancelled"
)

// Job types (mirror tools kinds).
const (
	JobDNS              = tools.KindDNS
	JobProbe            = tools.KindProbe
	JobCrawl            = tools.KindCrawl
	JobContentDiscovery = tools.KindContentDiscovery
	JobVulnScan         = tools.KindVulnScan
	JobParamDiscovery   = tools.KindParamDiscovery
)

// Wordlist tiers.
const (
	TierLight   = "light"
	TierDefault = "default"
	TierDeep    = "deep"
	TierFull    = "full"
)

// Proxy classes.
const (
	ProxyResidential = "residential"
	ProxyServer      = "server"
	ProxyMobile      = "mobile"
	ProxyDirect      = "direct"
)

// Job is a durable recon job (table ext_recon_jobs).
type Job struct {
	ID             int64           `json:"id"`
	Type           string          `json:"job_type"`
	Target         string          `json:"target"`
	ProfileID      *int64          `json:"profile_id,omitempty"`
	Profile        string          `json:"profile,omitempty"`
	TaskID         string          `json:"task_id,omitempty"`
	CompanyID      int64           `json:"company_id,omitempty"`
	State          string          `json:"state"`
	Priority       int             `json:"priority"`
	Attempts       int             `json:"attempts"`
	MaxAttempts    int             `json:"max_attempts"`
	NextRun        time.Time       `json:"next_run"`
	DedupeKey      string          `json:"dedupe_key,omitempty"`
	Params         json.RawMessage `json:"params,omitempty"`
	Checkpoint     json.RawMessage `json:"checkpoint,omitempty"`
	BudgetRequests int             `json:"budget_requests,omitempty"`
	BudgetUsed     int             `json:"budget_used,omitempty"`
	Worker         string          `json:"worker,omitempty"`
	LeaseUntil     *time.Time      `json:"lease_until,omitempty"`
	LastError      string          `json:"last_error,omitempty"`
	Source         string          `json:"source,omitempty"`
	CreatedAt      time.Time       `json:"created_at"`
	UpdatedAt      time.Time       `json:"updated_at"`
	StartedAt      *time.Time      `json:"started_at,omitempty"`
	FinishedAt     *time.Time      `json:"finished_at,omitempty"`
}

// JobFilter narrows ListJobs.
type JobFilter struct {
	State     string
	Type      string
	TaskID    string
	CompanyID int64
	Target    string
	Limit     int
	Offset    int
}

// Run is one tool execution attempt (table ext_recon_runs).
type Run struct {
	ID         int64      `json:"id"`
	JobID      int64      `json:"job_id"`
	Attempt    int        `json:"attempt"`
	Tool       string     `json:"tool"`
	State      string     `json:"state"`
	ExitCode   int        `json:"exit_code"`
	ElapsedMS  int64      `json:"elapsed_ms"`
	ItemsCount int        `json:"items_count"`
	ProxyID    *int64     `json:"proxy_id,omitempty"`
	Error      string     `json:"error,omitempty"`
	Output     string     `json:"output,omitempty"`
	StartedAt  *time.Time `json:"started_at,omitempty"`
	FinishedAt *time.Time `json:"finished_at,omitempty"`
	CreatedAt  time.Time  `json:"created_at"`
}

// RunFilter narrows ListRuns.
type RunFilter struct {
	JobID int64
	State string
	Limit int
}

// Result is one deduplicated normalized discovery (table ext_recon_results).
type Result struct {
	ID        int64           `json:"id"`
	RunID     *int64          `json:"run_id,omitempty"`
	JobID     *int64          `json:"job_id,omitempty"`
	TaskID    string          `json:"task_id,omitempty"`
	CompanyID int64           `json:"company_id,omitempty"`
	Type      string          `json:"result_type"`
	Canonical string          `json:"canonical"`
	Target    string          `json:"target,omitempty"`
	Data      json.RawMessage `json:"data,omitempty"`
	CreatedAt time.Time       `json:"created_at"`
}

// ResultFilter narrows ListResults.
type ResultFilter struct {
	JobID     int64
	TaskID    string
	Type      string
	Target    string
	CompanyID int64
	Limit     int
	Offset    int
}

// Profile is a recon depth profile (table ext_recon_profiles).
type Profile struct {
	ID          int64           `json:"id"`
	Name        string          `json:"name"`
	Description string          `json:"description,omitempty"`
	ToolSet     json.RawMessage `json:"tool_set"`
	Tier        string          `json:"tier"`
	Concurrency int             `json:"concurrency"`
	RateLimit   int             `json:"rate_limit"`
	MaxDepth    int             `json:"max_depth"`
	WordlistID  *int64          `json:"wordlist_id,omitempty"`
	Config      json.RawMessage `json:"config,omitempty"`
	Enabled     bool            `json:"enabled"`
	CreatedAt   time.Time       `json:"created_at"`
	UpdatedAt   time.Time       `json:"updated_at"`
}

// Wordlist is a wordlist registry entry (table ext_recon_wordlists).
type Wordlist struct {
	ID          int64     `json:"id"`
	Name        string    `json:"name"`
	Kind        string    `json:"kind"`
	Path        string    `json:"path,omitempty"`
	URL         string    `json:"url,omitempty"`
	Tier        string    `json:"tier"`
	SHA256      string    `json:"sha256,omitempty"`
	SizeBytes   int64     `json:"size_bytes"`
	Description string    `json:"description,omitempty"`
	Enabled     bool      `json:"enabled"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// Proxy is a recon egress proxy (table ext_recon_proxies). AuthRef is a secret
// reference (e.g. env:NAME or file:/path); it is never serialized or logged.
type Proxy struct {
	ID             int64      `json:"id"`
	Label          string     `json:"label"`
	Class          string     `json:"class"`
	Endpoint       string     `json:"endpoint"`
	AuthRef        string     `json:"-"`
	Region         string     `json:"region,omitempty"`
	MaxConcurrency int        `json:"max_concurrency"`
	HealthScore    float64    `json:"health_score"`
	CooldownUntil  *time.Time `json:"cooldown_until,omitempty"`
	Enabled        bool       `json:"enabled"`
	LastCheckedAt  *time.Time `json:"last_checked_at,omitempty"`
	LastError      string     `json:"last_error,omitempty"`
	CreatedAt      time.Time  `json:"created_at"`
	UpdatedAt      time.Time  `json:"updated_at"`
}

// ProxyHealth is the outcome of a proxy health probe.
type ProxyHealth struct {
	OK          bool    `json:"ok"`
	LatencyMS   int64   `json:"latency_ms"`
	HealthScore float64 `json:"health_score"`
	Error       string  `json:"error,omitempty"`
}

// ToolSet maps job kind -> preferred tool name (or ordered list).
type ToolSet map[string]any

// ReactiveRule maps a kernel event to a delta recon job.
type ReactiveRule struct {
	Name       string `json:"name"`
	Event      string `json:"event"`
	JobType    string `json:"job_type"`
	TargetKind string `json:"target_kind"` // host, url, path, param
	Tier       string `json:"tier,omitempty"`
	Priority   int    `json:"priority,omitempty"`
	Enabled    bool   `json:"enabled"`
}

// ReactiveConfig is the reactive loop configuration.
type ReactiveConfig struct {
	Enabled        bool           `json:"enabled"`
	DefaultProfile string         `json:"default_profile,omitempty"`
	DefaultTier    string         `json:"default_tier,omitempty"`
	Rules          []ReactiveRule `json:"rules"`
}

// Stats is the scheduler/store overview returned by /stats.
type Stats struct {
	JobsByState     map[string]int `json:"jobs_by_state"`
	JobsByType      map[string]int `json:"jobs_by_type"`
	RunsTotal       int            `json:"runs_total"`
	ResultsTotal    int            `json:"results_total"`
	ProxiesTotal    int            `json:"proxies_total"`
	ProxiesHealthy  int            `json:"proxies_healthy"`
	ProfilesTotal   int            `json:"profiles_total"`
	WordlistsTotal  int            `json:"wordlists_total"`
	Running         int            `json:"running"`
	GlobalCap       int            `json:"global_cap"`
	Paused          bool           `json:"paused"`
	ReactiveEnabled bool           `json:"reactive_enabled"`
}

// NormalizedResult is the canonical form of one discovered item.
type NormalizedResult struct {
	Type      string         `json:"result_type"`
	Canonical string         `json:"canonical"`
	Data      map[string]any `json:"data"`
}
