package policy

import (
	"sort"
	"time"
)

type bucket struct {
	tokens   float64
	last     time.Time
	inflight int64
	total    int64
	allowed  int64
	denied   int64
}

func (e *Engine) selectLimit(a *Action, host string) *Limit {
	bestScore := -1
	var best *Limit
	for i := range e.limits {
		l := &e.limits[i]
		if !scopeMatches(l.Scope, l.ScopeID, a) {
			continue
		}
		target := normalizeTarget(l.Target)
		if target != "*" && target != host {
			continue
		}
		score := scopePriority(l.Scope) * 2
		if target != "*" {
			score += 1
		}
		if score > bestScore {
			bestScore = score
			best = l
		}
	}
	return best
}

func scopePriority(scope string) int {
	switch scope {
	case ScopeTask:
		return 3
	case ScopeCompany:
		return 2
	default:
		return 1
	}
}

func normalizeTarget(t string) string {
	t = normalizeSpaceLower(t)
	if t == "" || t == "*" {
		return "*"
	}
	if h := NormalizeHost(t); h != "" {
		return h
	}
	return t
}

func normalizeSpaceLower(s string) string {
	s = trimSpace(s)
	if s == "" {
		return ""
	}
	out := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		out = append(out, c)
	}
	return string(out)
}

func trimSpace(s string) string {
	start, end := 0, len(s)
	for start < end && (s[start] == ' ' || s[start] == '\t' || s[start] == '\n' || s[start] == '\r') {
		start++
	}
	for end > start && (s[end-1] == ' ' || s[end-1] == '\t' || s[end-1] == '\n' || s[end-1] == '\r') {
		end--
	}
	return s[start:end]
}

func limitBucketKey(l *Limit, host string) string {
	return l.Scope + "|" + l.ScopeID + "|" + l.Target + "|" + host
}

// acquireRate applies the most specific limit in one lock acquisition. Caller
// holds e.mu.
func (e *Engine) acquireRateLocked(a *Action, host string) (*Limit, *bucket, string) {
	l := e.selectLimit(a, host)
	if l == nil {
		return nil, nil, ""
	}
	key := limitBucketKey(l, host)
	b := e.buckets[key]
	if b == nil {
		b = &bucket{last: time.Now(), tokens: float64(l.Burst)}
		if l.RatePerSec > 0 && l.Burst <= 0 {
			b.tokens = 1
		}
		e.buckets[key] = b
	}
	b.total++
	now := time.Now()
	if l.RatePerSec > 0 || l.Burst > 0 {
		burst := float64(l.Burst)
		if burst <= 0 {
			burst = 1
		}
		if l.RatePerSec > 0 {
			elapsed := now.Sub(b.last).Seconds()
			if elapsed > 0 {
				b.tokens += elapsed * l.RatePerSec
				if b.tokens > burst {
					b.tokens = burst
				}
			}
		}
		b.last = now
		if b.tokens < 1 {
			b.denied++
			return l, b, "rate limit exceeded for target " + host
		}
	} else {
		b.last = now
	}
	if l.MaxConcurrent > 0 && b.inflight >= int64(l.MaxConcurrent) {
		b.denied++
		return l, b, "concurrency limit exceeded for target " + host
	}
	// Consume token only after concurrency check succeeds so a concurrency block
	// does not burn budget.
	if l.RatePerSec > 0 || l.Burst > 0 {
		b.tokens -= 1
	}
	b.inflight++
	b.allowed++
	return l, b, ""
}

func (e *Engine) releaseRate(key string) {
	e.mu.Lock()
	if b := e.buckets[key]; b != nil && b.inflight > 0 {
		b.inflight--
	}
	e.mu.Unlock()
}

func (e *Engine) countersLocked() []CounterSnapshot {
	out := make([]CounterSnapshot, 0, len(e.buckets))
	for key, b := range e.buckets {
		scope, scopeID, _, host := splitBucketKey(key)
		out = append(out, CounterSnapshot{
			Scope:    scope,
			ScopeID:  scopeID,
			Target:   host,
			InFlight: b.inflight,
			Total:    b.total,
			Allowed:  b.allowed,
			Denied:   b.denied,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Scope != out[j].Scope {
			return out[i].Scope < out[j].Scope
		}
		if out[i].ScopeID != out[j].ScopeID {
			return out[i].ScopeID < out[j].ScopeID
		}
		return out[i].Target < out[j].Target
	})
	return out
}

func splitBucketKey(key string) (scope, scopeID, target, host string) {
	parts := splitN(key, '|', 4)
	for len(parts) < 4 {
		parts = append(parts, "")
	}
	return parts[0], parts[1], parts[2], parts[3]
}

func splitN(s string, sep byte, n int) []string {
	var out []string
	start := 0
	for i := 0; i < len(s) && len(out) < n-1; i++ {
		if s[i] == sep {
			out = append(out, s[start:i])
			start = i + 1
		}
	}
	out = append(out, s[start:])
	return out
}
