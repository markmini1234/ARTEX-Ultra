package policy

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/ext/kernel"
	"github.com/Autumn-27/artex/intercept"
)

// Engine is the in-process policy decision point shared by the proxy, API and
// tool guard. It is safe for concurrent use.
type Engine struct {
	mu    sync.Mutex
	store *Store
	bus   *kernel.Bus

	rules  []Rule
	limits []Limit
	caps   []CapRule

	nextRuleID  int64
	nextLimitID int64
	nextCapID   int64

	buckets     map[string]*bucket
	capCounters map[string]*capCounter
}

// NewEngine creates an in-memory engine. store and bus may be nil (unit tests
// or standalone use).
func NewEngine(store *Store, bus *kernel.Bus) *Engine {
	return &Engine{
		store:       store,
		bus:         bus,
		nextRuleID:  1,
		nextLimitID: 1,
		nextCapID:   1,
		buckets:     map[string]*bucket{},
		capCounters: map[string]*capCounter{},
	}
}

// Load loads persisted rules/limits/caps from the store.
func (e *Engine) Load(ctx context.Context) error {
	if e == nil || e.store == nil {
		return nil
	}
	rules, err := e.store.ListRules(ctx)
	if err != nil {
		return fmt.Errorf("policy: load rules: %w", err)
	}
	limits, err := e.store.ListLimits(ctx)
	if err != nil {
		return fmt.Errorf("policy: load limits: %w", err)
	}
	caps, err := e.store.ListCaps(ctx)
	if err != nil {
		return fmt.Errorf("policy: load caps: %w", err)
	}
	e.mu.Lock()
	e.rules = rules
	e.limits = limits
	e.caps = caps
	e.recomputeNextIDsLocked()
	e.mu.Unlock()
	return nil
}

func (e *Engine) recomputeNextIDsLocked() {
	for _, r := range e.rules {
		if r.ID >= e.nextRuleID {
			e.nextRuleID = r.ID + 1
		}
	}
	for _, l := range e.limits {
		if l.ID >= e.nextLimitID {
			e.nextLimitID = l.ID + 1
		}
	}
	for _, c := range e.caps {
		if c.ID >= e.nextCapID {
			e.nextCapID = c.ID + 1
		}
	}
}

func normalizeRule(r *Rule) error {
	r.Scope = normalizeScope(r.Scope)
	if r.Scope == "" {
		return fmt.Errorf("invalid scope %q", r.Scope)
	}
	r.ScopeID = strings.TrimSpace(r.ScopeID)
	if r.Scope == ScopeGlobal {
		r.ScopeID = ""
	}
	if r.Scope != ScopeGlobal && r.ScopeID == "" {
		return fmt.Errorf("scope_id is required for scope %s", r.Scope)
	}
	r.Kind = strings.ToLower(strings.TrimSpace(r.Kind))
	if r.Kind != KindAllow && r.Kind != KindDeny {
		return fmt.Errorf("kind must be allow or deny")
	}
	val, _, err := NormalizeScopeValue(r.Value)
	if err != nil {
		return err
	}
	r.Value = val
	r.Note = RedactString(strings.TrimSpace(r.Note))
	return nil
}

// AddRule validates and persists one allow/deny rule.
func (e *Engine) AddRule(ctx context.Context, r Rule) (Rule, error) {
	if err := normalizeRule(&r); err != nil {
		return Rule{}, err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, existing := range e.rules {
		if existing.Scope == r.Scope && existing.ScopeID == r.ScopeID && existing.Kind == r.Kind && existing.Value == r.Value {
			return existing, nil
		}
	}
	if e.store != nil {
		saved, err := e.store.InsertRule(ctx, r)
		if err != nil {
			return Rule{}, err
		}
		r = saved
	} else {
		r.ID = e.nextRuleID
		e.nextRuleID++
	}
	if r.CreatedAt.IsZero() {
		r.CreatedAt = time.Now().UTC()
	}
	e.rules = append(e.rules, r)
	e.publishBusAsync(ctx, r.Scope, r.ScopeID, "policy.rule.added", map[string]any{
		"rule_id": r.ID, "scope": r.Scope, "kind": r.Kind, "value": r.Value,
	})
	return r, nil
}

// RemoveRule deletes a rule by id.
func (e *Engine) RemoveRule(ctx context.Context, id int64) (bool, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	idx := -1
	for i := range e.rules {
		if e.rules[i].ID == id {
			idx = i
			break
		}
	}
	if idx < 0 {
		return false, nil
	}
	if e.store != nil {
		ok, err := e.store.DeleteRule(ctx, id)
		if err != nil {
			return false, err
		}
		if !ok {
			return false, nil
		}
	}
	e.rules = append(e.rules[:idx], e.rules[idx+1:]...)
	return true, nil
}

// ListRules returns a copy of configured rules.
func (e *Engine) ListRules() []Rule {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]Rule(nil), e.rules...)
}

func normalizeLimit(l *Limit) error {
	orig := l.Scope
	l.Scope = normalizeScope(l.Scope)
	if l.Scope == "" {
		return fmt.Errorf("invalid scope %q", orig)
	}
	l.ScopeID = strings.TrimSpace(l.ScopeID)
	if l.Scope == ScopeGlobal {
		l.ScopeID = ""
	}
	if l.Scope != ScopeGlobal && l.ScopeID == "" {
		return fmt.Errorf("scope_id is required for scope %s", l.Scope)
	}
	l.Target = normalizeTarget(l.Target)
	if l.Target == "" {
		l.Target = "*"
	}
	if l.RatePerSec < 0 {
		return fmt.Errorf("rate_per_sec must be >= 0")
	}
	if l.Burst < 0 || l.MaxConcurrent < 0 {
		return fmt.Errorf("burst/max_concurrent must be >= 0")
	}
	if l.RatePerSec > 0 && l.Burst == 0 {
		l.Burst = 1
	}
	if l.WindowSeconds <= 0 {
		l.WindowSeconds = 60
	}
	return nil
}

// SetLimit creates or updates a limit keyed by (scope, scope_id, target).
func (e *Engine) SetLimit(ctx context.Context, l Limit) (Limit, error) {
	if err := normalizeLimit(&l); err != nil {
		return Limit{}, err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	idx := -1
	for i := range e.limits {
		if e.limits[i].Scope == l.Scope && e.limits[i].ScopeID == l.ScopeID && e.limits[i].Target == l.Target {
			idx = i
			l.ID = e.limits[i].ID
			break
		}
	}
	if e.store != nil {
		saved, err := e.store.UpsertLimit(ctx, l)
		if err != nil {
			return Limit{}, err
		}
		l = saved
	} else if l.ID == 0 {
		l.ID = e.nextLimitID
		e.nextLimitID++
	}
	l.UpdatedAt = time.Now().UTC()
	if l.CreatedAt.IsZero() {
		l.CreatedAt = l.UpdatedAt
	}
	if idx >= 0 {
		l.CreatedAt = e.limits[idx].CreatedAt
		e.limits[idx] = l
	} else {
		e.limits = append(e.limits, l)
	}
	// Reset buckets for this limit so updated limits start clean.
	for k := range e.buckets {
		if strings.HasPrefix(k, l.Scope+"|"+l.ScopeID+"|"+l.Target+"|") {
			delete(e.buckets, k)
		}
	}
	e.publishBusAsync(ctx, l.Scope, l.ScopeID, "policy.limit.updated", map[string]any{
		"limit_id": l.ID, "target": l.Target, "rate_per_sec": l.RatePerSec, "burst": l.Burst, "max_concurrent": l.MaxConcurrent,
	})
	return l, nil
}

// DeleteLimit removes a limit by id.
func (e *Engine) DeleteLimit(ctx context.Context, id int64) (bool, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	idx := -1
	for i := range e.limits {
		if e.limits[i].ID == id {
			idx = i
			break
		}
	}
	if idx < 0 {
		return false, nil
	}
	gone := e.limits[idx]
	if e.store != nil {
		ok, err := e.store.DeleteLimit(ctx, id)
		if err != nil {
			return false, err
		}
		if !ok {
			return false, nil
		}
	}
	e.limits = append(e.limits[:idx], e.limits[idx+1:]...)
	prefix := gone.Scope + "|" + gone.ScopeID + "|" + gone.Target + "|"
	for k := range e.buckets {
		if strings.HasPrefix(k, prefix) {
			delete(e.buckets, k)
		}
	}
	return true, nil
}

// ListLimits returns a copy of configured limits.
func (e *Engine) ListLimits() []Limit {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]Limit(nil), e.limits...)
}

// Counters returns current per-target rate/concurrency counters.
func (e *Engine) Counters() []CounterSnapshot {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.countersLocked()
}

// UpsertCap creates or updates a declarative cap rule.
func (e *Engine) UpsertCap(ctx context.Context, c CapRule) (CapRule, error) {
	// Normalize requires validating original scope value before rewrite.
	if err := normalizeCapRule(&c); err != nil {
		return CapRule{}, err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	idx := -1
	if c.ID > 0 {
		for i := range e.caps {
			if e.caps[i].ID == c.ID {
				idx = i
				break
			}
		}
		if idx < 0 && e.store == nil {
			return CapRule{}, fmt.Errorf("cap %d not found", c.ID)
		}
	}
	if e.store != nil {
		saved, err := e.store.UpsertCap(ctx, c)
		if err != nil {
			return CapRule{}, err
		}
		c = saved
	} else if c.ID == 0 {
		c.ID = e.nextCapID
		e.nextCapID++
	}
	c.UpdatedAt = time.Now().UTC()
	if c.CreatedAt.IsZero() {
		c.CreatedAt = c.UpdatedAt
	}
	if idx >= 0 {
		c.CreatedAt = e.caps[idx].CreatedAt
		e.caps[idx] = c
	} else {
		e.caps = append(e.caps, c)
	}
	e.publishBusAsync(ctx, c.Scope, c.ScopeID, "policy.cap.updated", map[string]any{
		"cap_id": c.ID, "name": c.Name, "metric": c.Metric, "threshold": c.Threshold, "enabled": c.Enabled,
	})
	return c, nil
}

// DeleteCap removes a cap by id.
func (e *Engine) DeleteCap(ctx context.Context, id int64) (bool, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	idx := -1
	for i := range e.caps {
		if e.caps[i].ID == id {
			idx = i
			break
		}
	}
	if idx < 0 {
		return false, nil
	}
	if e.store != nil {
		ok, err := e.store.DeleteCap(ctx, id)
		if err != nil {
			return false, err
		}
		if !ok {
			return false, nil
		}
	}
	e.caps = append(e.caps[:idx], e.caps[idx+1:]...)
	return true, nil
}

// ListCaps returns a copy of configured caps.
func (e *Engine) ListCaps() []CapRule {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]CapRule(nil), e.caps...)
}

// ListEvents returns persisted policy audit events (empty when no store is
// configured).
func (e *Engine) ListEvents(ctx context.Context, limit int) ([]PolicyEvent, error) {
	if e.store == nil {
		return nil, nil
	}
	return e.store.ListEvents(ctx, limit)
}

// actionAmount/sum helpers live in caps.go.

var urlPattern = regexp.MustCompile(`https?://[^\s"'<>()]+`)
var destructiveCmdPattern = regexp.MustCompile(`(?i)(\brm\s+-[a-z]*[rf][a-z]*\b|\bdd\s+if=|\bmkfs\b|\btruncate\b|\bshutdown\b|\breboot\b|\bkill\s+-9\b|\bdrop\s+(table|database|schema)\b|\bdelete\s+from\b)`)

// NormalizeAction fills host/path/method, infers destructive/cross-tenant
// flags and extracts monetary amounts from args/URL query.
func NormalizeAction(a Action) Action {
	a.Method = strings.ToUpper(strings.TrimSpace(a.Method))
	a.TaskID = strings.TrimSpace(a.TaskID)
	a.CompanyID = strings.TrimSpace(a.CompanyID)
	a.ActorTenant = strings.TrimSpace(a.ActorTenant)
	if a.Host == "" && a.URL != "" {
		a.Host = NormalizeHost(a.URL)
	}
	if a.Host != "" {
		a.Host = NormalizeHost(a.Host)
		if a.Host == "" {
			a.Host = strings.TrimSpace(a.Host)
		}
	}
	if a.Path == "" && a.URL != "" {
		if u, err := url.Parse(a.URL); err == nil {
			a.Path = u.Path
			if a.Host == "" {
				a.Host = NormalizeHost(u.Hostname())
			}
			if !a.HasAmount && a.Amount == 0 {
				if amt, ok := queryAmount(u.Query()); ok {
					a.Amount, a.HasAmount = amt, true
				}
			}
		}
	}
	if a.Args != nil {
		if amt, ok := extractAmount(a.Args); ok && !a.HasAmount && a.Amount == 0 {
			a.Amount, a.HasAmount = amt, true
		}
		if !a.Destructive && argsDestructive(a.Args, a.Tool) {
			a.Destructive = true
		}
		if !a.CrossTenant && argsCrossTenant(a.Args, a.ActorTenant, a.CompanyID) {
			a.CrossTenant = true
		}
	}
	if !a.Destructive && (a.Method == "DELETE" || a.Method == "PURGE" || a.Method == "TRUNCATE") {
		a.Destructive = true
	}
	if a.Destructive && a.Method == "" {
		// tool-arg inferred destruction is still a destructive action
	}
	if a.Amount < 0 {
		a.Amount = -a.Amount
	}
	if a.HasAmount || a.Amount != 0 {
		a.HasAmount = true
	}
	return a
}

func queryAmount(q url.Values) (float64, bool) {
	for key := range amountKeys {
		if vals, ok := q[key]; ok && len(vals) > 0 {
			if f, ok := toFloat(vals[0]); ok {
				return f, true
			}
		}
	}
	return 0, false
}

func argsDestructive(args map[string]any, tool string) bool {
	var walk func(v any) bool
	walk = func(v any) bool {
		switch val := v.(type) {
		case string:
			if destructiveCmdPattern.MatchString(val) {
				return true
			}
			// curl -X DELETE / --request DELETE
			if strings.Contains(strings.ToUpper(val), "-X DELETE") || strings.Contains(strings.ToUpper(val), "--REQUEST DELETE") {
				return true
			}
		case map[string]any:
			for k, item := range val {
				lk := strings.ToLower(k)
				if lk == "destructive" || lk == "destructive_mutation" {
					if b, ok := item.(bool); ok && b {
						return true
					}
				}
				if lk == "method" {
					if s, ok := item.(string); ok {
						u := strings.ToUpper(s)
						if u == "DELETE" || u == "PURGE" || u == "TRUNCATE" {
							return true
						}
					}
				}
				if walk(item) {
					return true
				}
			}
		case []any:
			for _, item := range val {
				if walk(item) {
					return true
				}
			}
		}
		return false
	}
	return walk(args)
}

var tenantKeys = map[string]bool{
	"tenant_id": true, "tenant": true, "company_id": true, "org_id": true,
	"organization_id": true, "account_id": true, "customer_id": true,
}

func argsCrossTenant(args map[string]any, actor, company string) bool {
	ref := actor
	if ref == "" {
		ref = company
	}
	var walk func(v any) bool
	walk = func(v any) bool {
		switch val := v.(type) {
		case map[string]any:
			for k, item := range val {
				lk := strings.ToLower(k)
				if lk == "cross_tenant" {
					if b, ok := item.(bool); ok && b {
						return true
					}
				}
				if tenantKeys[lk] && ref != "" {
					if s := fmt.Sprint(item); s != "" && s != ref {
						return true
					}
				}
				if walk(item) {
					return true
				}
			}
		case []any:
			for _, item := range val {
				if walk(item) {
					return true
				}
			}
		}
		return false
	}
	return walk(args)
}

// Check evaluates scope (allowlist) for an action without touching counters.
func (e *Engine) Check(a Action) Decision {
	a = NormalizeAction(a)
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.checkScopeLocked(a)
}

func (e *Engine) checkScopeLocked(a Action) Decision {
	host := a.Host
	if host == "" {
		return Decision{Allowed: false, Kind: "scope", Reason: "missing target host", Scope: "deny-default"}
	}
	// Deny rules from every applicable scope win first.
	var denyEntries []string
	var globalAllow, companyAllow, taskAllow []string
	for i := range e.rules {
		r := &e.rules[i]
		if !scopeMatches(r.Scope, r.ScopeID, &a) {
			continue
		}
		if r.Kind == KindDeny {
			denyEntries = append(denyEntries, r.Value)
			continue
		}
		switch r.Scope {
		case ScopeTask:
			taskAllow = append(taskAllow, r.Value)
		case ScopeCompany:
			companyAllow = append(companyAllow, r.Value)
		default:
			globalAllow = append(globalAllow, r.Value)
		}
	}
	if len(denyEntries) > 0 && parseEntries(denyEntries).Allowed(host) {
		return Decision{
			Allowed: false, Kind: "scope", Host: host,
			Reason: fmt.Sprintf("host %s is denied by policy rule", host), Scope: "deny-rule",
		}
	}
	// Most-specific allowlist wins: task > company > global. This lets a task
	// or company scope narrow (not widen) the global allowlist.
	scope := ScopeGlobal
	allowEntries := globalAllow
	if len(companyAllow) > 0 {
		scope = ScopeCompany
		allowEntries = companyAllow
	}
	if len(taskAllow) > 0 {
		scope = ScopeTask
		allowEntries = taskAllow
	}
	if len(allowEntries) == 0 {
		return Decision{
			Allowed: false, Kind: "scope", Host: host,
			Reason: fmt.Sprintf("host %s not in allowlist (deny-by-default)", host), Scope: "deny-default",
		}
	}
	if parseEntries(allowEntries).Allowed(host) {
		return Decision{Allowed: true, Host: host, Scope: scope, MatchedRule: scope + " allowlist"}
	}
	return Decision{
		Allowed: false, Kind: "scope", Host: host,
		Reason: fmt.Sprintf("host %s not in %s allowlist (deny-by-default)", host, scope), Scope: scope,
	}
}

// Authorize enforces scope, action caps and rate/concurrency limits. On allow it
// returns a non-nil release func that MUST be called when the action completes
// (releases concurrency slot). On deny release is a no-op.
func (e *Engine) Authorize(ctx context.Context, a Action) (Decision, func()) {
	a = NormalizeAction(a)
	e.mu.Lock()
	dec := e.checkScopeLocked(a)
	if !dec.Allowed {
		scope := dec.Scope
		e.mu.Unlock()
		e.emitViolation(ctx, a, dec, "scope", map[string]any{"scope": scope})
		return dec, func() {}
	}
	capDec, ok, plan := e.planCapsLocked(&a, a.Host)
	if !ok {
		dec = capDec
		dec.Host = a.Host
		e.mu.Unlock()
		e.emitViolation(ctx, a, dec, "cap", nil)
		return dec, func() {}
	}
	var lim *Limit
	var b *bucket
	var key string
	if a.Host != "" {
		var rateReason string
		lim, b, rateReason = e.acquireRateLocked(&a, a.Host)
		if rateReason != "" {
			dec = Decision{Allowed: false, Kind: "rate", Host: a.Host, Reason: rateReason}
			if lim != nil {
				dec.LimitID = lim.ID
			}
			e.mu.Unlock()
			e.emitViolation(ctx, a, dec, "rate", map[string]any{
				"limit_id": dec.LimitID, "rate_per_sec": limitRate(lim), "burst": limitBurst(lim), "max_concurrent": limitConcurrency(lim),
			})
			return dec, func() {}
		}
		if lim != nil {
			key = limitBucketKey(lim, a.Host)
		}
	}
	e.commitCapPlanLocked(plan)
	dec = Decision{
		Allowed: true, Host: a.Host, Scope: "allowlist",
		Destructive: a.Destructive, CrossTenant: a.CrossTenant, Amount: a.Amount,
	}
	if lim != nil {
		dec.LimitID = lim.ID
	}
	e.mu.Unlock()

	release := func() {}
	if key != "" {
		var once sync.Once
		release = func() {
			once.Do(func() { e.releaseRate(key) })
		}
	}
	_ = b
	return dec, release
}

func limitRate(l *Limit) float64 {
	if l == nil {
		return 0
	}
	return l.RatePerSec
}
func limitBurst(l *Limit) int {
	if l == nil {
		return 0
	}
	return l.Burst
}
func limitConcurrency(l *Limit) int {
	if l == nil {
		return 0
	}
	return l.MaxConcurrent
}

// emitViolation persists (best-effort) and publishes one redacted audit event.
func (e *Engine) emitViolation(ctx context.Context, a Action, dec Decision, kind string, extra map[string]any) {
	if ctx == nil {
		ctx = context.Background()
	}
	payload := map[string]any{
		"kind": kind, "host": a.Host, "method": a.Method, "path": a.Path,
		"tool": a.Tool, "destructive": a.Destructive, "cross_tenant": a.CrossTenant,
		"amount": a.Amount, "reason": dec.Reason, "scope": dec.Scope,
		"matched_rule": dec.MatchedRule, "cap_name": dec.CapName, "cap_id": dec.CapID,
		"limit_id": dec.LimitID,
	}
	if len(extra) > 0 {
		for k, v := range extra {
			payload[k] = v
		}
	}
	if a.Args != nil {
		payload["args"] = RedactMap(a.Args)
	}
	payload = RedactMap(payload)
	action := a.Tool
	if action == "" {
		action = a.Method
	}
	ev := PolicyEvent{
		EventType: EventTypeViolation,
		TaskID:    a.TaskID,
		CompanyID: a.CompanyID,
		Target:    a.Host,
		Action:    action,
		Decision:  "block",
		Reason:    RedactString(dec.Reason),
		Payload:   payload,
		CreatedAt: time.Now().UTC(),
	}
	if e.store != nil {
		if saved, err := e.store.InsertEvent(ctx, ev); err == nil {
			ev.ID = saved.ID
		}
	}
	if e.bus != nil {
		e.bus.Publish(ctx, kernel.Event{
			Type:   EventTypeViolation,
			TaskID: a.TaskID,
			Payload: map[string]any{
				"kind": kind, "reason": ev.Reason, "target": ev.Target, "action": ev.Action,
				"decision": ev.Decision, "event_id": ev.ID, "policy_event": payload,
			},
		})
	}
}

func (e *Engine) publishBusAsync(ctx context.Context, scope, scopeID, typ string, payload map[string]any) {
	if e.bus == nil {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	e.bus.Publish(ctx, kernel.Event{
		Type:    typ,
		Payload: RedactMap(payload),
	})
}

// GuardAction is the tool-call enforcement helper used by the guard hook. It
// returns blocked=true with a human-readable reason when scope or caps reject
// the action. Tool input is parsed conservatively: if no target host can be
// extracted, scope allowlist is skipped but destructive/cross-tenant/monetary
// caps still apply.
func (e *Engine) GuardAction(ctx context.Context, tool string, input []byte) (bool, string) {
	if e == nil {
		return false, ""
	}
	taskID, _ := intercept.TaskInfo(ctx)
	args := map[string]any{}
	if len(input) > 0 {
		if err := json.Unmarshal(input, &args); err != nil {
			// Non-object input (e.g. raw string): keep command text for inference.
			args["raw"] = string(input)
		}
	}
	action := Action{TaskID: taskID, Tool: tool, Args: args}
	if v, ok := args["method"]; ok {
		if s, ok := v.(string); ok {
			action.Method = s
		}
	}
	if v, ok := args["url"]; ok {
		if s, ok := v.(string); ok {
			action.URL = s
		}
	}
	if action.URL == "" {
		for _, key := range []string{"uri", "endpoint", "link", "target"} {
			if v, ok := args[key]; ok {
				if s, ok := v.(string); ok && (strings.Contains(s, "://") || strings.Contains(s, ".")) {
					action.URL = s
					break
				}
			}
		}
	}
	if v, ok := args["host"]; ok {
		if s, ok := v.(string); ok {
			action.Host = s
		}
	}
	// Extract URLs from command strings / raw input as well.
	var urls []string
	var collect func(v any)
	collect = func(v any) {
		switch val := v.(type) {
		case string:
			urls = append(urls, urlPattern.FindAllString(val, -1)...)
		case map[string]any:
			for _, item := range val {
				collect(item)
			}
		case []any:
			for _, item := range val {
				collect(item)
			}
		}
	}
	collect(args)
	if action.Host == "" && len(urls) > 0 {
		action.URL = urls[0]
	}
	if action.URL != "" && action.Host == "" {
		action.Host = NormalizeHost(action.URL)
	}
	action = NormalizeAction(action)

	// Enforce every extracted host, not just the primary one.
	hosts := map[string]bool{}
	if action.Host != "" {
		hosts[action.Host] = true
	}
	for _, raw := range urls {
		if h := NormalizeHost(raw); h != "" {
			hosts[h] = true
		}
	}
	for h := range hosts {
		check := action
		check.Host = h
		if dec := e.Check(check); !dec.Allowed {
			// Emit violation outside lock via Authorize path equivalent.
			e.emitViolation(ctx, check, dec, "scope", map[string]any{"tool": tool})
			return true, dec.Reason
		}
	}
	if action.Host != "" {
		dec, release := e.Authorize(ctx, action)
		release()
		if !dec.Allowed {
			return true, dec.Reason
		}
		return false, ""
	}
	// No target host (e.g. destructive shell or monetary tool arg): enforce caps.
	e.mu.Lock()
	capDec, ok, plan := e.planCapsLocked(&action, "")
	if !ok {
		e.mu.Unlock()
		capDec.Host = action.Host
		e.emitViolation(ctx, action, capDec, "cap", map[string]any{"tool": tool})
		return true, capDec.Reason
	}
	e.commitCapPlanLocked(plan)
	e.mu.Unlock()
	return false, ""
}
