package recon

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/traffic"
)

// ErrNoProxy is returned when no proxy can serve a job and direct fallback is
// disabled for the profile.
var ErrNoProxy = errors.New("recon: no healthy proxy available")

// ValidateProxy checks class/endpoint/auth_ref without logging secrets.
func ValidateProxy(p Proxy) error {
	switch p.Class {
	case ProxyResidential, ProxyServer, ProxyMobile, ProxyDirect:
	case "":
		return fmt.Errorf("recon: proxy class is required")
	default:
		return fmt.Errorf("recon: invalid proxy class %q", p.Class)
	}
	if p.MaxConcurrency < 0 {
		return fmt.Errorf("recon: max_concurrency must be >= 0")
	}
	if p.AuthRef != "" && !strings.HasPrefix(p.AuthRef, "env:") && !strings.HasPrefix(p.AuthRef, "file:") {
		return fmt.Errorf("recon: auth_ref must use env: or file: prefix")
	}
	if p.Class == ProxyDirect {
		if p.Endpoint != "" && p.Endpoint != "direct://local" && p.Endpoint != "direct" {
			if _, err := traffic.ValidateProxyURL(p.Endpoint); err != nil {
				return fmt.Errorf("recon: %w", err)
			}
		}
		return nil
	}
	u, err := traffic.ValidateProxyURL(p.Endpoint)
	if err != nil {
		return fmt.Errorf("recon: %w", err)
	}
	if u.User != nil {
		return fmt.Errorf("recon: proxy endpoint must not embed credentials; use auth_ref")
	}
	return nil
}

// ResolveProxyAuth resolves an auth_ref (env:NAME or file:/path) to a
// user:password pair. It never logs or returns the ref itself.
func ResolveProxyAuth(authRef string, getenv func(string) string) (string, string, error) {
	authRef = strings.TrimSpace(authRef)
	if authRef == "" {
		return "", "", nil
	}
	var raw string
	switch {
	case strings.HasPrefix(authRef, "env:"):
		name := strings.TrimPrefix(authRef, "env:")
		if getenv == nil {
			getenv = os.Getenv
		}
		raw = strings.TrimSpace(getenv(name))
	case strings.HasPrefix(authRef, "file:"):
		p := strings.TrimPrefix(authRef, "file:")
		b, err := os.ReadFile(p)
		if err != nil {
			return "", "", fmt.Errorf("recon: cannot read proxy auth secret")
		}
		raw = strings.TrimSpace(string(b))
	default:
		return "", "", fmt.Errorf("recon: unsupported auth_ref")
	}
	if raw == "" {
		return "", "", fmt.Errorf("recon: proxy auth secret is empty")
	}
	if i := strings.Index(raw, ":"); i >= 0 {
		return raw[:i], raw[i+1:], nil
	}
	return raw, "", nil
}

// ResolveProxyURL returns the endpoint URL with auth injected at runtime.
func ResolveProxyURL(p Proxy, getenv func(string) string) (string, error) {
	if p.Class == ProxyDirect {
		return "", nil
	}
	u, err := url.Parse(strings.TrimSpace(p.Endpoint))
	if err != nil {
		return "", fmt.Errorf("recon: invalid proxy endpoint")
	}
	user, pass, err := ResolveProxyAuth(p.AuthRef, getenv)
	if err != nil {
		return "", err
	}
	if user != "" {
		if pass != "" {
			u.User = url.UserPassword(user, pass)
		} else {
			u.User = url.User(user)
		}
	}
	return u.String(), nil
}

// TestProxy performs a TCP probe of the proxy endpoint and, when probeURL is
// set, an HTTP request through the proxy. Direct proxies probe probeURL directly.
func TestProxy(ctx context.Context, p Proxy, probeURL string, getenv func(string) string, timeout time.Duration) ProxyHealth {
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	started := time.Now()
	fail := func(err error) ProxyHealth {
		msg := err.Error()
		// Never leak credentials in errors.
		if strings.Contains(msg, "@") {
			msg = "proxy connection failed"
		}
		return ProxyHealth{OK: false, LatencyMS: time.Since(started).Milliseconds(), HealthScore: 0, Error: msg}
	}
	var proxyURL *url.URL
	if p.Class != ProxyDirect {
		raw, err := ResolveProxyURL(p, getenv)
		if err != nil {
			return fail(err)
		}
		u, err := traffic.ValidateProxyURL(raw)
		if err != nil {
			return fail(err)
		}
		proxyURL = u
		host := u.Host
		if _, _, err := net.SplitHostPort(host); err != nil {
			host = net.JoinHostPort(host, "80")
		}
		d := net.Dialer{}
		conn, err := d.DialContext(ctx, "tcp", host)
		if err != nil {
			return fail(err)
		}
		_ = conn.Close()
	}
	if strings.TrimSpace(probeURL) != "" {
		tr := &http.Transport{}
		if proxyURL != nil {
			tr.Proxy = http.ProxyURL(proxyURL)
		}
		client := &http.Client{Transport: tr, Timeout: timeout}
		req, err := http.NewRequestWithContext(ctx, "GET", probeURL, nil)
		if err != nil {
			return fail(err)
		}
		resp, err := client.Do(req)
		if err != nil {
			return fail(err)
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1024))
		_ = resp.Body.Close()
		if resp.StatusCode >= 500 {
			return fail(fmt.Errorf("probe returned status %d", resp.StatusCode))
		}
	}
	score := p.HealthScore
	if score <= 0 {
		score = 1
	}
	if score < 1 {
		score = minFloat(1, score+0.1)
	}
	return ProxyHealth{OK: true, LatencyMS: time.Since(started).Milliseconds(), HealthScore: score}
}

// ProxyLease is one held proxy slot for a running job.
type ProxyLease struct {
	Proxy   *Proxy
	URL     string
	Direct  bool
	pool    *ProxyPool
	release sync.Once
}

// Release returns the proxy slot to the pool.
func (l *ProxyLease) Release() {
	if l == nil || l.pool == nil {
		return
	}
	l.release.Do(func() { l.pool.release(l.Proxy) })
}

// ProxyPool selects and rotates proxies with per-proxy concurrency limits.
type ProxyPool struct {
	store  Store
	getenv func(string) string
	mu     sync.Mutex
	active map[int64]int
	rr     uint64
}

func NewProxyPool(store Store, getenv func(string) string) *ProxyPool {
	if getenv == nil {
		getenv = os.Getenv
	}
	return &ProxyPool{store: store, getenv: getenv, active: map[int64]int{}}
}

func (p *ProxyPool) release(px *Proxy) {
	if px == nil {
		return
	}
	p.mu.Lock()
	if p.active[px.ID] > 0 {
		p.active[px.ID]--
	}
	p.mu.Unlock()
}

// Acquire selects a proxy for a job according to class preference, health and
// per-proxy concurrency. Rotates keyed by job ID.
func (p *ProxyPool) Acquire(ctx context.Context, job *Job, prof *Profile) (*ProxyLease, error) {
	proxies, err := p.store.ListProxies(ctx)
	if err != nil {
		return nil, err
	}
	classes, required := profileProxyClasses(prof)
	classRank := map[string]int{}
	for i, c := range classes {
		classRank[c] = i
	}
	now := time.Now().UTC()
	type cand struct {
		px   Proxy
		rank int
	}
	var cands []cand
	for _, px := range proxies {
		if !px.Enabled {
			continue
		}
		if px.CooldownUntil != nil && px.CooldownUntil.After(now) {
			continue
		}
		if px.HealthScore < 0.1 {
			continue
		}
		rank, ok := classRank[px.Class]
		if !ok {
			continue
		}
		cands = append(cands, cand{px: px, rank: rank})
	}
	sort.Slice(cands, func(i, j int) bool {
		if cands[i].rank != cands[j].rank {
			return cands[i].rank < cands[j].rank
		}
		if cands[i].px.HealthScore != cands[j].px.HealthScore {
			return cands[i].px.HealthScore > cands[j].px.HealthScore
		}
		return cands[i].px.ID < cands[j].px.ID
	})
	if len(cands) > 0 {
		key := uint64(job.ID)
		if job.ID == 0 {
			sum := sha256.Sum256([]byte(job.Target + job.Type))
			key = uint64(sum[0])<<8 | uint64(sum[1])
		}
		p.mu.Lock()
		p.rr++
		start := int((key + p.rr) % uint64(len(cands)))
		chosen := -1
		for off := 0; off < len(cands); off++ {
			c := cands[(start+off)%len(cands)]
			limit := c.px.MaxConcurrency
			if limit <= 0 {
				limit = 1
			}
			if p.active[c.px.ID] < limit {
				chosen = (start + off) % len(cands)
				p.active[c.px.ID]++
				break
			}
		}
		p.mu.Unlock()
		if chosen >= 0 {
			px := cands[chosen].px
			raw, err := ResolveProxyURL(px, p.getenv)
			if err != nil {
				p.release(&px)
				return nil, err
			}
			return &ProxyLease{Proxy: &px, URL: raw, pool: p}, nil
		}
	}
	if required {
		return nil, ErrNoProxy
	}
	direct := &Proxy{Class: ProxyDirect, Label: "direct", Enabled: true}
	return &ProxyLease{Proxy: direct, URL: "", Direct: true, pool: p}, nil
}

// ReportResult updates proxy health/cooldown after a run.
func (p *ProxyPool) ReportResult(ctx context.Context, px *Proxy, ok bool, errMsg string) {
	if px == nil || px.ID == 0 || px.Class == ProxyDirect {
		return
	}
	now := time.Now().UTC()
	if ok {
		score := minFloat(1, px.HealthScore+0.1)
		_ = p.store.UpdateProxyHealth(ctx, px.ID, score, nil, "", now)
		return
	}
	score := px.HealthScore * 0.5
	if score < 0 {
		score = 0
	}
	cd := now.Add(2 * time.Minute)
	_ = p.store.UpdateProxyHealth(ctx, px.ID, score, &cd, errMsg, now)
}

func profileProxyClasses(prof *Profile) ([]string, bool) {
	classes := []string{ProxyResidential, ProxyMobile, ProxyServer, ProxyDirect}
	required := false
	if prof == nil || len(prof.Config) == 0 {
		return classes, required
	}
	var cfg struct {
		ProxyClasses  []string `json:"proxy_classes"`
		ProxyRequired bool     `json:"proxy_required"`
	}
	if err := json.Unmarshal(prof.Config, &cfg); err != nil {
		return classes, required
	}
	required = cfg.ProxyRequired
	if len(cfg.ProxyClasses) > 0 {
		classes = cfg.ProxyClasses
	}
	return classes, required
}

func minFloat(a, b float64) float64 {
	if a < b {
		return a
	}
	return b
}

// ProxyPublicView returns a copy safe for API/log output (no auth_ref).
func ProxyPublicView(p Proxy) Proxy {
	p.AuthRef = ""
	return p
}

// authRefFingerprint returns a short non-reversible label for logs.
func authRefFingerprint(p Proxy) string {
	if p.AuthRef == "" {
		return ""
	}
	sum := sha256.Sum256([]byte("recon-auth-ref"))
	_ = sum
	if i := strings.Index(p.AuthRef, ":"); i >= 0 {
		return p.AuthRef[:i] + ":***"
	}
	return "***"
}

var _ = hex.EncodeToString
