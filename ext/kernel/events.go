package kernel

import (
	"context"
	"encoding/json"
	"sync"
	"sync/atomic"
	"time"
)

// Canonical internal event types (plan §1). Modules may define their own
// namespaced types (e.g. "executor.run.finished").
const (
	EventNodeCreated    = "node.created"
	EventNodeUpdated    = "node.updated"
	EventAssetCreated   = "asset.created"
	EventFindingCreated = "finding.created"
	EventHTTPRequest    = "http.request"
	EventTaskStarted    = "task.started"
	EventTaskStopped    = "task.stopped"
)

// Event is one graph/HTTP/task event published on the in-process bus and
// optionally persisted to ext_events.
type Event struct {
	ID        int64          `json:"id,omitempty"`
	Type      string         `json:"type"`
	TaskID    string         `json:"task_id,omitempty"`
	SessionID string         `json:"session_id,omitempty"`
	Payload   map[string]any `json:"payload,omitempty"`
	Time      time.Time      `json:"time"`
}

// Subscription receives matching events until Close is called.
type Subscription struct {
	C     <-chan Event
	ch    chan Event
	bus   *Bus
	types map[string]bool
	once  sync.Once
}

// Close removes the subscription and closes its channel.
func (s *Subscription) Close() {
	if s == nil {
		return
	}
	s.once.Do(func() { s.bus.remove(s) })
}

func (s *Subscription) matches(typ string) bool {
	if len(s.types) == 0 {
		return true
	}
	return s.types[typ]
}

// Bus is a small in-process pub/sub bus with optional persistence.
type Bus struct {
	mu      sync.RWMutex
	subs    map[*Subscription]struct{}
	closed  bool
	persist func(context.Context, Event) error
	nextID  atomic.Int64
}

// NewBus creates an in-memory event bus.
func NewBus() *Bus {
	return &Bus{subs: map[*Subscription]struct{}{}}
}

// SetPersister installs the optional ext_events writer.
func (b *Bus) SetPersister(fn func(context.Context, Event) error) {
	b.mu.Lock()
	b.persist = fn
	b.mu.Unlock()
}

// Subscribe registers for the given types (empty = all types).
func (b *Bus) Subscribe(buffer int, types ...string) *Subscription {
	if buffer <= 0 {
		buffer = 32
	}
	ch := make(chan Event, buffer)
	sub := &Subscription{ch: ch, C: ch, bus: b, types: map[string]bool{}}
	for _, t := range types {
		sub.types[t] = true
	}
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		close(ch)
		return sub
	}
	b.subs[sub] = struct{}{}
	b.mu.Unlock()
	return sub
}

func (b *Bus) remove(sub *Subscription) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if _, ok := b.subs[sub]; ok {
		delete(b.subs, sub)
		close(sub.ch)
	}
}

// Publish assigns an ID/time, persists best-effort, then fans out without
// blocking slow subscribers (their buffers drop events).
func (b *Bus) Publish(ctx context.Context, ev Event) Event {
	if ev.Time.IsZero() {
		ev.Time = time.Now().UTC()
	}
	if ev.ID == 0 {
		ev.ID = b.nextID.Add(1)
	}
	b.mu.RLock()
	persist := b.persist
	closed := b.closed
	if !closed {
		for sub := range b.subs {
			if !sub.matches(ev.Type) {
				continue
			}
			select {
			case sub.ch <- ev:
			default:
			}
		}
	}
	b.mu.RUnlock()
	if persist != nil {
		if ctx == nil {
			ctx = context.Background()
		}
		pctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		_ = persist(pctx, ev)
		cancel()
	}
	return ev
}

// Close closes every subscription; later Publish calls are still persisted
// but not fanned out.
func (b *Bus) Close() {
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return
	}
	b.closed = true
	for sub := range b.subs {
		close(sub.ch)
		delete(b.subs, sub)
	}
	b.mu.Unlock()
}

// marshalPayload keeps payload JSON valid for the jsonb column.
func marshalPayload(payload map[string]any) []byte {
	if len(payload) == 0 {
		return []byte("{}")
	}
	b, err := json.Marshal(payload)
	if err != nil {
		return []byte("{}")
	}
	return b
}
