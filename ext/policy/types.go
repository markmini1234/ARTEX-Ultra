// Package policy implements M4 hard platform controls: egress/scope allowlists
// with deny-by-default, per-target rate limiting, declarative action caps,
// audit events and secret redaction. Everything lives behind the kernel feature
// flag ext.policy.enabled (default OFF). Core integration points are marked
// // ARTEX-EXT(policy).
package policy

import "time"

// Scopes accepted by rules, limits and caps.
const (
	ScopeGlobal  = "global"
	ScopeCompany = "company"
	ScopeTask    = "task"
)

// Rule kinds.
const (
	KindAllow = "allow"
	KindDeny  = "deny"
)

// Cap metrics (declarative DSL vocabulary).
const (
	MetricRequests         = "requests"
	MetricRequestsPerHost  = "requests_per_host"
	MetricDestructive      = "destructive_mutations"
	MetricCrossTenantReads = "cross_tenant_reads"
	MetricMonetaryAmount   = "monetary_amount"
)

// EventTypeViolation is published on the ext kernel event bus and persisted in
// ext_policy_events whenever a request/action is blocked by policy.
const EventTypeViolation = "policy.violation"

// Rule is one allow/deny entry in the egress allowlist. Values follow the same
// syntax as traffic egress: exact host, .suffix (host + subdomains), CIDR, IP
// or "*".
type Rule struct {
	ID        int64     `json:"id"`
	Scope     string    `json:"scope"`
	ScopeID   string    `json:"scope_id,omitempty"`
	Kind      string    `json:"kind"`
	Value     string    `json:"value"`
	Note      string    `json:"note,omitempty"`
	CreatedAt time.Time `json:"created_at,omitempty"`
}

// Limit configures a per-target token bucket and concurrency ceiling. Target
// "*" applies to any host; an exact host entry is more specific. Scope
// task/company overrides global for the same target.
type Limit struct {
	ID            int64     `json:"id"`
	Scope         string    `json:"scope"`
	ScopeID       string    `json:"scope_id,omitempty"`
	Target        string    `json:"target"`
	RatePerSec    float64   `json:"rate_per_sec"`
	Burst         int       `json:"burst"`
	MaxConcurrent int       `json:"max_concurrent"`
	WindowSeconds int       `json:"window_seconds,omitempty"`
	CreatedAt     time.Time `json:"created_at,omitempty"`
	UpdatedAt     time.Time `json:"updated_at,omitempty"`
}

// CapRule is a declarative action cap.
type CapRule struct {
	ID            int64     `json:"id"`
	Scope         string    `json:"scope"`
	ScopeID       string    `json:"scope_id,omitempty"`
	Name          string    `json:"name"`
	Metric        string    `json:"metric"`
	Threshold     float64   `json:"threshold"`
	WindowSeconds int       `json:"window_seconds"`
	Enabled       bool      `json:"enabled"`
	CreatedAt     time.Time `json:"created_at,omitempty"`
	UpdatedAt     time.Time `json:"updated_at,omitempty"`
}

// PolicyEvent is one row of ext_policy_events.
type PolicyEvent struct {
	ID        int64          `json:"id,omitempty"`
	EventType string         `json:"event_type"`
	TaskID    string         `json:"task_id,omitempty"`
	CompanyID string         `json:"company_id,omitempty"`
	Target    string         `json:"target,omitempty"`
	Action    string         `json:"action,omitempty"`
	Decision  string         `json:"decision"`
	Reason    string         `json:"reason,omitempty"`
	Payload   map[string]any `json:"payload,omitempty"`
	CreatedAt time.Time      `json:"created_at,omitempty"`
}

// Action is the normalized request/action evaluated by the engine. It covers
// both proxy/HTTP egress and agent tool calls.
type Action struct {
	TaskID      string         `json:"task_id,omitempty"`
	CompanyID   string         `json:"company_id,omitempty"`
	ActorTenant string         `json:"actor_tenant,omitempty"`
	Host        string         `json:"host,omitempty"`
	URL         string         `json:"url,omitempty"`
	Method      string         `json:"method,omitempty"`
	Path        string         `json:"path,omitempty"`
	Tool        string         `json:"tool,omitempty"`
	Destructive bool           `json:"destructive,omitempty"`
	CrossTenant bool           `json:"cross_tenant,omitempty"`
	Amount      float64        `json:"amount,omitempty"`
	HasAmount   bool           `json:"has_amount,omitempty"`
	Args        map[string]any `json:"args,omitempty"`
}

// Decision is the verdict returned by Check/Authorize.
type Decision struct {
	Allowed     bool    `json:"allowed"`
	Reason      string  `json:"reason,omitempty"`
	Kind        string  `json:"kind,omitempty"` // scope | rate | cap
	Host        string  `json:"host,omitempty"`
	MatchedRule string  `json:"matched_rule,omitempty"`
	CapName     string  `json:"cap_name,omitempty"`
	CapID       int64   `json:"cap_id,omitempty"`
	LimitID     int64   `json:"limit_id,omitempty"`
	Scope       string  `json:"scope,omitempty"`
	Destructive bool    `json:"destructive,omitempty"`
	CrossTenant bool    `json:"cross_tenant,omitempty"`
	Amount      float64 `json:"amount,omitempty"`
}

// CounterSnapshot is a read-only counter view for operators/UI.
type CounterSnapshot struct {
	Scope         string  `json:"scope"`
	ScopeID       string  `json:"scope_id,omitempty"`
	Target        string  `json:"target"`
	InFlight      int64   `json:"in_flight"`
	Total         int64   `json:"total"`
	Allowed       int64   `json:"allowed"`
	Denied        int64   `json:"denied"`
	RatePerSec    float64 `json:"rate_per_sec,omitempty"`
	Burst         int     `json:"burst,omitempty"`
	MaxConcurrent int     `json:"max_concurrent,omitempty"`
}
