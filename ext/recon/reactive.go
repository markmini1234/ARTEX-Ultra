package recon

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/ext/kernel"
)

const reactiveSettingKey = "ext.recon.reactive.config"

// DefaultReactiveConfig returns the built-in delta recon rules.
func DefaultReactiveConfig() ReactiveConfig {
	return ReactiveConfig{
		Enabled:        true,
		DefaultProfile: "default",
		DefaultTier:    TierDefault,
		Rules: []ReactiveRule{
			{Name: "asset-probe", Event: "asset.created", JobType: JobProbe, TargetKind: "host", Tier: TierLight, Priority: 6, Enabled: true},
			{Name: "asset-dns", Event: "asset.created", JobType: JobDNS, TargetKind: "host", Tier: TierDefault, Priority: 4, Enabled: true},
			{Name: "endpoint-probe", Event: "endpoint.created", JobType: JobProbe, TargetKind: "url", Tier: TierLight, Priority: 5, Enabled: true},
			{Name: "endpoint-content", Event: "endpoint.created", JobType: JobContentDiscovery, TargetKind: "url", Tier: TierDeep, Priority: 7, Enabled: true},
			{Name: "param-discovery", Event: "param.created", JobType: JobParamDiscovery, TargetKind: "param", Tier: TierDefault, Priority: 5, Enabled: true},
		},
	}
}

// ReactiveLoop subscribes to kernel graph events and enqueues delta jobs.
type ReactiveLoop struct {
	store    Store
	bus      *kernel.Bus
	settings kernel.SettingsStore
	logger   *log.Logger

	mu     sync.RWMutex
	cfg    ReactiveConfig
	sub    *kernel.Subscription
	cancel context.CancelFunc
	wg     sync.WaitGroup
	seen   map[string]time.Time
}

func NewReactiveLoop(store Store, bus *kernel.Bus, settings kernel.SettingsStore, logger *log.Logger) *ReactiveLoop {
	if logger == nil {
		logger = log.Default()
	}
	cfg := DefaultReactiveConfig()
	if settings != nil {
		if raw, ok, err := settings.GetSetting(reactiveSettingKey); err == nil && ok && strings.TrimSpace(raw) != "" {
			var loaded ReactiveConfig
			if json.Unmarshal([]byte(raw), &loaded) == nil {
				if len(loaded.Rules) == 0 {
					loaded.Rules = cfg.Rules
				}
				cfg = loaded
			}
		}
	}
	return &ReactiveLoop{store: store, bus: bus, settings: settings, logger: logger, cfg: cfg, seen: map[string]time.Time{}}
}

func (r *ReactiveLoop) Config() ReactiveConfig {
	r.mu.RLock()
	defer r.mu.RUnlock()
	cp := r.cfg
	cp.Rules = append([]ReactiveRule(nil), r.cfg.Rules...)
	return cp
}

func (r *ReactiveLoop) SetConfig(cfg ReactiveConfig) error {
	if cfg.DefaultTier == "" {
		cfg.DefaultTier = TierDefault
	}
	r.mu.Lock()
	r.cfg = cfg
	r.mu.Unlock()
	if r.settings != nil {
		b, err := json.Marshal(cfg)
		if err == nil {
			if err := r.settings.SetSetting(reactiveSettingKey, string(b)); err != nil {
				return err
			}
		}
	}
	return nil
}

// Start subscribes to the event bus and processes events until ctx ends.
func (r *ReactiveLoop) Start(ctx context.Context) {
	if r == nil || r.bus == nil {
		return
	}
	ctx, cancel := context.WithCancel(ctx)
	r.mu.Lock()
	r.cancel = cancel
	r.sub = r.bus.Subscribe(256, kernel.EventAssetCreated, "endpoint.created", "param.created")
	sub := r.sub
	r.mu.Unlock()
	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		for {
			select {
			case <-ctx.Done():
				return
			case ev, ok := <-sub.C:
				if !ok {
					return
				}
				r.handleEvent(ctx, ev)
			}
		}
	}()
}

// Close stops the reactive loop.
func (r *ReactiveLoop) Close() {
	if r == nil {
		return
	}
	r.mu.Lock()
	sub := r.sub
	cancel := r.cancel
	r.sub = nil
	r.cancel = nil
	r.mu.Unlock()
	if sub != nil {
		sub.Close()
	}
	if cancel != nil {
		cancel()
	}
	r.wg.Wait()
}

// HandleEvent enqueues delta jobs for one kernel event. Exported for tests and
// synchronous reactive injection.
func (r *ReactiveLoop) HandleEvent(ctx context.Context, ev kernel.Event) []Job {
	return r.handleEvent(ctx, ev)
}

func (r *ReactiveLoop) handleEvent(ctx context.Context, ev kernel.Event) []Job {
	cfg := r.Config()
	if !cfg.Enabled {
		return nil
	}
	var enqueued []Job
	for _, rule := range cfg.Rules {
		if !rule.Enabled || rule.Event != ev.Type {
			continue
		}
		target, extra, ok := extractReactiveTarget(rule.TargetKind, ev.Payload)
		if !ok {
			continue
		}
		if rule.JobType == JobDNS && looksLikeIP(target) {
			continue
		}
		if rule.JobType == JobContentDiscovery || rule.JobType == JobParamDiscovery {
			if strings.HasPrefix(ev.Type, "param.") {
				// ok
			}
		}
		tier := rule.Tier
		if tier == "" {
			tier = cfg.DefaultTier
		}
		taskID := ev.TaskID
		if taskID == "" {
			taskID = payloadString(ev.Payload, "task_id")
		}
		companyID := payloadInt64(ev.Payload, "company_id")
		profile := cfg.DefaultProfile
		if profile == "" {
			profile = "default"
		}
		params, _ := json.Marshal(map[string]any{
			"tier": tier, "reactive": true, "rule": rule.Name, "event": ev.Type,
		})
		dedupe := fmt.Sprintf("reactive:%s:%s:%s:%s:%d:%s", rule.Name, rule.JobType, target, taskID, companyID, extra)
		if r.isDuplicate(ctx, dedupe) {
			continue
		}
		job, created, err := r.store.EnqueueJob(ctx, Job{
			Type:        rule.JobType,
			Target:      target,
			Profile:     profile,
			TaskID:      taskID,
			CompanyID:   companyID,
			State:       JobPending,
			Priority:    rule.Priority,
			MaxAttempts: 3,
			NextRun:     time.Now().UTC(),
			DedupeKey:   dedupe,
			Params:      params,
			Source:      "reactive",
		})
		if err != nil {
			r.logger.Printf("[ext/recon] reactive enqueue failed: %v", err)
			continue
		}
		if created {
			enqueued = append(enqueued, job)
		}
	}
	return enqueued
}

func (r *ReactiveLoop) isDuplicate(ctx context.Context, key string) bool {
	now := time.Now()
	r.mu.Lock()
	for k, t := range r.seen {
		if now.Sub(t) > 10*time.Minute {
			delete(r.seen, k)
		}
	}
	if _, ok := r.seen[key]; ok {
		r.mu.Unlock()
		return true
	}
	r.seen[key] = now
	r.mu.Unlock()
	// Also check durable store dedupe.
	jobs, err := r.store.ListJobs(ctx, JobFilter{Limit: 1000})
	if err == nil {
		for _, j := range jobs {
			if j.DedupeKey == key {
				return true
			}
		}
	}
	return false
}

func extractReactiveTarget(kind string, payload map[string]any) (string, string, bool) {
	if len(payload) == 0 {
		return "", "", false
	}
	kind = strings.ToLower(strings.TrimSpace(kind))
	host := payloadString(payload, "host", "domain", "hostname", "target")
	rawURL := payloadString(payload, "url", "endpoint", "target", "value")
	pathVal := payloadString(payload, "path")
	param := payloadString(payload, "param", "parameter", "name")
	switch kind {
	case "host":
		if host == "" && rawURL != "" {
			host = NormalizeHost(rawURL)
		}
		host = NormalizeHost(host)
		if host == "" || strings.Contains(host, " ") {
			return "", "", false
		}
		return host, "", true
	case "url":
		if rawURL == "" {
			if host != "" && pathVal != "" {
				rawURL = "http://" + host + pathVal
			} else if host != "" {
				rawURL = "http://" + host
			}
		}
		if rawURL == "" {
			return "", "", false
		}
		if !strings.Contains(rawURL, "://") {
			rawURL = "http://" + rawURL
		}
		if _, err := url.Parse(rawURL); err != nil {
			return "", "", false
		}
		return strings.TrimRight(rawURL, "/"), "", true
	case "path":
		if pathVal == "" && rawURL != "" {
			if u, err := url.Parse(rawURL); err == nil {
				pathVal = u.Path
			}
		}
		if pathVal == "" || !strings.HasPrefix(pathVal, "/") {
			return "", "", false
		}
		return pathVal, "", true
	case "param":
		if param == "" {
			param = payloadString(payload, "value")
		}
		if param == "" {
			return "", "", false
		}
		targetURL := rawURL
		if targetURL == "" && host != "" {
			targetURL = "http://" + host
		}
		if targetURL == "" {
			return "", "", false
		}
		if !strings.Contains(targetURL, "://") {
			targetURL = "http://" + targetURL
		}
		return strings.TrimRight(targetURL, "/"), "param=" + param, true
	}
	return "", "", false
}

func payloadString(m map[string]any, keys ...string) string {
	for _, k := range keys {
		v, ok := m[k]
		if !ok || v == nil {
			continue
		}
		switch t := v.(type) {
		case string:
			if strings.TrimSpace(t) != "" {
				return strings.TrimSpace(t)
			}
		case fmt.Stringer:
			if s := strings.TrimSpace(t.String()); s != "" {
				return s
			}
		}
	}
	return ""
}

func payloadInt64(m map[string]any, key string) int64 {
	v, ok := m[key]
	if !ok {
		return 0
	}
	switch t := v.(type) {
	case float64:
		return int64(t)
	case int:
		return int64(t)
	case int64:
		return t
	case json.Number:
		n, _ := t.Int64()
		return n
	case string:
		n, _ := strconv.ParseInt(strings.TrimSpace(t), 10, 64)
		return n
	}
	return 0
}

func looksLikeIP(s string) bool {
	s = NormalizeHost(s)
	if s == "" {
		return false
	}
	for _, r := range s {
		if (r < '0' || r > '9') && r != '.' && r != ':' {
			return false
		}
	}
	return strings.Count(s, ".") == 3 || strings.Contains(s, ":")
}
