package policy

import (
	"fmt"
	"sync"
	"time"
)

// Taint records that a task or conversation has consumed content flagged as
// untrusted. Subsequent calls carry that fact, so a trap planted in one page
// cannot be cashed in by a later, otherwise innocuous-looking command.
type Taint struct {
	mu     sync.Mutex
	until  map[string]time.Time
	reason map[string]string
	sticky map[string]bool
	limit  int
	ttl    time.Duration
	store  TaintStore
}

// TaintStore persists sticky provenance such as WebFetch target content. The
// process-local cache remains the fast path; the store makes the safety state
// survive restarts while the corresponding transcript can still be resumed.
type TaintStore interface {
	MarkUntrustedScope(scope, reason string) error
	GetUntrustedScope(scope string) (active bool, reason string, err error)
	ClearUntrustedScope(scope string) error
}

// NewTaint returns a tracker. A zero ttl or limit falls back to defaults.
func NewTaint(ttl time.Duration, limit int) *Taint {
	if ttl <= 0 {
		ttl = 15 * time.Minute
	}
	if limit <= 0 {
		limit = 64
	}
	return &Taint{
		until: map[string]time.Time{}, reason: map[string]string{},
		sticky: map[string]bool{}, ttl: ttl, limit: limit,
	}
}

// WithStore enables restart-safe storage for sticky taint entries.
func (t *Taint) WithStore(store TaintStore) *Taint {
	if t != nil {
		t.mu.Lock()
		t.store = store
		t.mu.Unlock()
	}
	return t
}

// Mark flags a scope until ttl from now. An empty scope is ignored. A temporary
// heuristic mark never downgrades sticky WebFetch provenance, including a sticky
// entry that has not yet been loaded into this process.
func (t *Taint) Mark(scope, reason string) {
	if t == nil || scope == "" {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.sticky[scope] {
		return
	}
	if t.store != nil {
		active, storedReason, err := t.store.GetUntrustedScope(scope)
		switch {
		case err != nil:
			t.rememberStickyLocked(scope, "untrusted-content provenance lookup failed: "+err.Error())
			return
		case active:
			t.rememberStickyLocked(scope, storedReason)
			return
		}
	}
	now := time.Now()
	if len(t.until) >= t.limit {
		for key, expiry := range t.until {
			if expiry.Before(now) {
				delete(t.until, key)
				if !t.sticky[key] {
					delete(t.reason, key)
				}
			}
		}
	}
	t.until[scope] = now.Add(t.ttl)
	t.reason[scope] = reason
}

// MarkPersistent persists a scope before making it sticky in memory. Callers can
// therefore fail closed when durable provenance cannot be reserved.
func (t *Taint) MarkPersistent(scope, reason string) error {
	if t == nil {
		return nil
	}
	if scope == "" {
		return fmt.Errorf("empty untrusted-content provenance scope")
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.store != nil {
		if err := t.store.MarkUntrustedScope(scope, reason); err != nil {
			return err
		}
	}
	t.rememberStickyLocked(scope, reason)
	return nil
}

// RememberPersistent updates the process cache after a WebFetch result. The
// durable reservation must already have happened in the pre-tool hook.
func (t *Taint) RememberPersistent(scope, reason string) {
	if t == nil || scope == "" {
		return
	}
	t.mu.Lock()
	t.rememberStickyLocked(scope, reason)
	t.mu.Unlock()
}

func (t *Taint) rememberStickyLocked(scope, reason string) {
	if !t.sticky[scope] && len(t.sticky) >= t.limit {
		// Evict only the process cache. The DB remains authoritative and reloads the
		// entry if its scope is resumed, bounding memory without weakening safety.
		for key := range t.sticky {
			delete(t.sticky, key)
			if _, temporary := t.until[key]; !temporary {
				delete(t.reason, key)
			}
			break
		}
	}
	t.sticky[scope] = true
	t.reason[scope] = reason
	delete(t.until, scope)
}

// Active reports whether the scope is currently tainted, and why. Store reads and
// Clear are serialized to prevent a concurrent lookup from resurrecting a scope
// after it was cleared.
func (t *Taint) Active(scope string) (bool, string) {
	if t == nil || scope == "" {
		return false, ""
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.sticky[scope] {
		return true, t.reason[scope]
	}
	if expiry, ok := t.until[scope]; ok {
		if !expiry.Before(time.Now()) {
			return true, t.reason[scope]
		}
		delete(t.until, scope)
		delete(t.reason, scope)
		// Do not return here: a temporary cache entry may have masked a durable
		// WebFetch mark loaded by another process.
	}
	if t.store == nil {
		return false, ""
	}
	active, reason, err := t.store.GetUntrustedScope(scope)
	if err != nil {
		return true, "untrusted-content provenance lookup failed: " + err.Error()
	}
	if active {
		t.rememberStickyLocked(scope, reason)
	}
	return active, reason
}

// Clear removes a scope's taint. WebFetch approval intentionally does not call it.
func (t *Taint) Clear(scope string) error {
	if t == nil || scope == "" {
		return nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.store != nil {
		if err := t.store.ClearUntrustedScope(scope); err != nil {
			return err
		}
	}
	delete(t.until, scope)
	delete(t.reason, scope)
	delete(t.sticky, scope)
	return nil
}
