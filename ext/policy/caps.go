package policy

import (
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"
)

type capCounter struct {
	windowStart int64
	count       float64
}

func validCapMetric(metric string) bool {
	switch metric {
	case MetricRequests, MetricRequestsPerHost, MetricDestructive,
		MetricCrossTenantReads, MetricMonetaryAmount:
		return true
	}
	return false
}

func normalizeCapRule(c *CapRule) error {
	origScope := c.Scope
	c.Name = strings.TrimSpace(c.Name)
	c.Metric = strings.ToLower(strings.TrimSpace(c.Metric))
	c.Scope = normalizeScope(c.Scope)
	if c.Scope == "" {
		return fmt.Errorf("invalid scope %q", origScope)
	}
	c.ScopeID = strings.TrimSpace(c.ScopeID)
	if c.Scope == ScopeGlobal {
		c.ScopeID = ""
	}
	if c.Scope != ScopeGlobal && c.ScopeID == "" {
		return fmt.Errorf("scope_id is required for scope %s", c.Scope)
	}
	if !validCapMetric(c.Metric) {
		return fmt.Errorf("unknown cap metric %q", c.Metric)
	}
	if c.Threshold < 0 || math.IsNaN(c.Threshold) || math.IsInf(c.Threshold, 0) {
		return fmt.Errorf("threshold must be a non-negative number")
	}
	if c.WindowSeconds <= 0 {
		c.WindowSeconds = 60
	}
	if c.Name == "" {
		c.Name = c.Metric
	}
	return nil
}

func capApplies(rule *CapRule, a *Action) bool {
	if !rule.Enabled || !scopeMatches(rule.Scope, rule.ScopeID, a) {
		return false
	}
	switch rule.Metric {
	case MetricRequestsPerHost:
		return a.Host != ""
	case MetricDestructive:
		return a.Destructive
	case MetricCrossTenantReads:
		return a.CrossTenant && isReadAction(a)
	case MetricMonetaryAmount:
		return a.HasAmount || a.Amount != 0
	default:
		return true
	}
}

func isReadAction(a *Action) bool {
	if a.Destructive {
		return false
	}
	m := strings.ToUpper(strings.TrimSpace(a.Method))
	switch m {
	case "", "GET", "HEAD", "OPTIONS":
		return true
	}
	return false
}

type capUpdate struct {
	key    string
	addCnt float64
	addAmt float64
}

type capPlan struct {
	updates []capUpdate
}

// planCapsLocked evaluates every applicable cap. When all pass it returns the
// pending counter updates; the caller commits them only after rate acquisition
// succeeds, so a blocked action never consumes budget.
func (e *Engine) planCapsLocked(a *Action, host string) (Decision, bool, *capPlan) {
	now := time.Now().Unix()
	plan := &capPlan{}
	for i := range e.caps {
		rule := &e.caps[i]
		if !capApplies(rule, a) {
			continue
		}
		window := int64(rule.WindowSeconds)
		if window <= 0 {
			window = 60
		}
		period := now / window
		key := ruleKey(rule) + ":" + strconv.FormatInt(period, 10)
		if rule.Metric == MetricRequestsPerHost {
			key += ":" + host
		}
		cur := e.capCounters[key]
		var count float64
		if cur != nil {
			count = cur.count
		}
		switch rule.Metric {
		case MetricRequests, MetricRequestsPerHost:
			if count+1 > rule.Threshold {
				return Decision{
					Allowed: false, Kind: "cap", CapName: rule.Name, CapID: rule.ID,
					Reason: fmt.Sprintf("cap %q exceeded: %.0f requests > %.0f per %ds", rule.Name, count+1, rule.Threshold, window),
				}, false, plan
			}
			plan.updates = append(plan.updates, capUpdate{key: key, addCnt: 1})
		case MetricDestructive:
			if count+1 > rule.Threshold {
				return Decision{
					Allowed: false, Kind: "cap", CapName: rule.Name, CapID: rule.ID,
					Reason: fmt.Sprintf("cap %q exceeded: destructive mutation limit %.0f per %ds", rule.Name, rule.Threshold, window),
				}, false, plan
			}
			plan.updates = append(plan.updates, capUpdate{key: key, addCnt: 1})
		case MetricCrossTenantReads:
			if count+1 > rule.Threshold {
				return Decision{
					Allowed: false, Kind: "cap", CapName: rule.Name, CapID: rule.ID,
					Reason: fmt.Sprintf("cap %q exceeded: cross-tenant read limit %.0f per %ds", rule.Name, rule.Threshold, window),
				}, false, plan
			}
			plan.updates = append(plan.updates, capUpdate{key: key, addCnt: 1})
		case MetricMonetaryAmount:
			add := a.Amount
			if add < 0 {
				add = -add
			}
			if count+add > rule.Threshold {
				return Decision{
					Allowed: false, Kind: "cap", CapName: rule.Name, CapID: rule.ID,
					Amount: a.Amount,
					Reason: fmt.Sprintf("cap %q exceeded: amount %.2f + current %.2f > threshold %.2f", rule.Name, add, count, rule.Threshold),
				}, false, plan
			}
			plan.updates = append(plan.updates, capUpdate{key: key, addAmt: add})
		}
	}
	return Decision{}, true, plan
}

func (e *Engine) commitCapPlanLocked(plan *capPlan) {
	if plan == nil {
		return
	}
	for _, p := range plan.updates {
		cur := e.capCounters[p.key]
		if cur == nil {
			cur = &capCounter{}
			e.capCounters[p.key] = cur
		}
		cur.count += p.addCnt + p.addAmt
	}
	if len(e.capCounters) > 1024 {
		cutoff := time.Now().Unix() - 3600
		for k, c := range e.capCounters {
			if c.windowStart < cutoff {
				delete(e.capCounters, k)
			}
		}
	}
}

func ruleKey(r *CapRule) string {
	if r.ID != 0 {
		return "id:" + strconv.FormatInt(r.ID, 10)
	}
	return r.Scope + "|" + r.ScopeID + "|" + r.Name + "|" + r.Metric
}

func normalizeScope(scope string) string {
	switch strings.ToLower(strings.TrimSpace(scope)) {
	case "", ScopeGlobal:
		return ScopeGlobal
	case ScopeCompany:
		return ScopeCompany
	case ScopeTask:
		return ScopeTask
	default:
		return ""
	}
}

func scopeMatches(scope, scopeID string, a *Action) bool {
	switch normalizeScope(scope) {
	case ScopeGlobal:
		return true
	case ScopeCompany:
		return a.CompanyID != "" && a.CompanyID == scopeID
	case ScopeTask:
		return a.TaskID != "" && a.TaskID == scopeID
	default:
		return false
	}
}

var amountKeys = map[string]bool{
	"amount": true, "price": true, "total": true, "cost": true, "fee": true,
	"monetary_value": true, "payment_amount": true, "transfer_amount": true,
	"value": true, "quantity": false,
}

func extractAmount(args map[string]any) (float64, bool) {
	var sum float64
	found := false
	var walk func(v any)
	walk = func(v any) {
		switch val := v.(type) {
		case map[string]any:
			for k, item := range val {
				lk := strings.ToLower(strings.TrimSpace(k))
				if amountKeys[lk] {
					if f, ok := toFloat(item); ok {
						sum += math.Abs(f)
						found = true
						continue
					}
				}
				walk(item)
			}
		case []any:
			for _, item := range val {
				walk(item)
			}
		}
	}
	walk(args)
	return sum, found
}

func toFloat(v any) (float64, bool) {
	switch n := v.(type) {
	case float64:
		return n, true
	case float32:
		return float64(n), true
	case int:
		return float64(n), true
	case int64:
		return float64(n), true
	case int32:
		return float64(n), true
	case uint64:
		return float64(n), true
	case string:
		f, err := strconv.ParseFloat(strings.TrimSpace(n), 64)
		if err == nil {
			return f, true
		}
	}
	return 0, false
}
