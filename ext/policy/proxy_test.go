package policy

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func newPolicyProxyServer(t *testing.T, e *Engine, opts ProxyOptions) (*httptest.Server, *Proxy) {
	t.Helper()
	proxy, err := NewProxy(e, opts)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(proxy.Handler())
	t.Cleanup(srv.Close)
	return srv, proxy
}

func proxyClient(t *testing.T, proxyURL string) *http.Client {
	t.Helper()
	pu, err := url.Parse(proxyURL)
	if err != nil {
		t.Fatal(err)
	}
	tr := &http.Transport{
		Proxy:           http.ProxyURL(pu),
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, // test fake target
	}
	t.Cleanup(tr.CloseIdleConnections)
	return &http.Client{Transport: tr, Timeout: 5 * time.Second}
}

func TestProxyForwardAllowAndDeny(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, "target-ok")
	}))
	defer target.Close()
	targetHost := strings.TrimPrefix(target.URL, "http://")
	hostOnly := strings.Split(targetHost, ":")[0]

	e, bus := newTestEngine()
	ctx := context.Background()
	sub := bus.Subscribe(64, EventTypeViolation)
	defer sub.Close()
	proxySrv, _ := newPolicyProxyServer(t, e, ProxyOptions{})
	client := proxyClient(t, proxySrv.URL)

	// Deny-by-default blocks the target before it is reached.
	resp, err := client.Get(target.URL + "/x")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(string(body), "denied") && !strings.Contains(string(body), "allowlist") {
		t.Fatalf("expected 403 policy block, got %d %s", resp.StatusCode, body)
	}

	// Allow host; request succeeds and reaches fake target.
	if _, err := e.AddRule(ctx, Rule{Kind: KindAllow, Value: hostOnly}); err != nil {
		t.Fatal(err)
	}
	resp, err = client.Get(target.URL + "/ok")
	if err != nil {
		t.Fatal(err)
	}
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || string(body) != "target-ok" {
		t.Fatalf("allowed request failed: %d %q", resp.StatusCode, body)
	}
	events := drainViolations(t, sub)
	if len(events) != 1 {
		t.Fatalf("expected exactly 1 violation event, got %d", len(events))
	}
	if events[0].Payload["kind"] != "scope" {
		t.Fatalf("expected scope violation, got %+v", events[0].Payload)
	}
}

func TestProxyChainsToUpstreamProxy(t *testing.T) {
	var upstreamHits atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHits.Add(1)
		if !r.URL.IsAbs() {
			t.Errorf("upstream expected absolute proxy request URL, got %q", r.URL.String())
		}
		_, _ = fmt.Fprint(w, "via-upstream")
	}))
	defer upstream.Close()

	e, _ := newTestEngine()
	if _, err := e.AddRule(context.Background(), Rule{Kind: KindAllow, Value: "target.example"}); err != nil {
		t.Fatal(err)
	}
	proxySrv, proxy := newPolicyProxyServer(t, e, ProxyOptions{UpstreamRaw: upstream.URL})
	if proxy.Upstream() == nil || proxy.Upstream().Host == "" {
		t.Fatal("upstream not configured")
	}
	client := proxyClient(t, proxySrv.URL)
	resp, err := client.Get("http://target.example:8080/path")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 || string(body) != "via-upstream" {
		t.Fatalf("unexpected response %d %q", resp.StatusCode, body)
	}
	if upstreamHits.Load() != 1 {
		t.Fatalf("upstream hits=%d want 1", upstreamHits.Load())
	}
}

func TestProxyConnectDenied(t *testing.T) {
	e, _ := newTestEngine()
	proxySrv, _ := newPolicyProxyServer(t, e, ProxyOptions{})
	u, _ := url.Parse(proxySrv.URL)
	conn, err := net.DialTimeout("tcp", u.Host, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_, _ = fmt.Fprintf(conn, "CONNECT blocked.example:443 HTTP/1.1\r\nHost: blocked.example:443\r\n\r\n")
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 512)
	n, _ := conn.Read(buf)
	if !strings.Contains(string(buf[:n]), "403") {
		t.Fatalf("expected 403 CONNECT block, got %q", buf[:n])
	}
}

func TestProxyConnectAllowedTLS(t *testing.T) {
	target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, "tls-ok")
	}))
	defer target.Close()
	e, _ := newTestEngine()
	if _, err := e.AddRule(context.Background(), Rule{Kind: KindAllow, Value: "127.0.0.1"}); err != nil {
		t.Fatal(err)
	}
	proxySrv, _ := newPolicyProxyServer(t, e, ProxyOptions{})
	client := proxyClient(t, proxySrv.URL)
	resp, err := client.Get(target.URL + "/tls")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 || string(body) != "tls-ok" {
		t.Fatalf("TLS through CONNECT failed: %d %q", resp.StatusCode, body)
	}
}

func TestProxyRateLimitAndCaps(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, "ok")
	}))
	defer target.Close()
	e, _ := newTestEngine()
	ctx := context.Background()
	if _, err := e.AddRule(ctx, Rule{Kind: KindAllow, Value: "127.0.0.1"}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.SetLimit(ctx, Limit{Scope: ScopeGlobal, Target: "*", Burst: 1, MaxConcurrent: 10}); err != nil {
		t.Fatal(err)
	}
	proxySrv, _ := newPolicyProxyServer(t, e, ProxyOptions{})
	client := proxyClient(t, proxySrv.URL)
	resp, err := client.Get(target.URL + "/one")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("first request=%d", resp.StatusCode)
	}
	resp, err = client.Get(target.URL + "/two")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(string(body), "rate limit") {
		t.Fatalf("second request should be rate limited: %d %s", resp.StatusCode, body)
	}
	// Caps: delete denied when destructive threshold reached.
	if _, err := e.SetLimit(ctx, Limit{Scope: ScopeGlobal, Target: "*", RatePerSec: 1000, Burst: 1000}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.UpsertCap(ctx, CapRule{Name: "d", Metric: MetricDestructive, Threshold: 0, WindowSeconds: 60, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequest(http.MethodDelete, target.URL+"/obj", nil)
	resp, err = client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(string(body), "cap") {
		t.Fatalf("delete should be cap blocked: %d %s", resp.StatusCode, body)
	}
}

func TestProxyMonetaryCapFromJSONBody(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		_, _ = fmt.Fprint(w, "paid")
	}))
	defer target.Close()
	e, _ := newTestEngine()
	ctx := context.Background()
	if _, err := e.AddRule(ctx, Rule{Kind: KindAllow, Value: "127.0.0.1"}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.UpsertCap(ctx, CapRule{Name: "money", Metric: MetricMonetaryAmount, Threshold: 100, WindowSeconds: 60, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	proxySrv, _ := newPolicyProxyServer(t, e, ProxyOptions{})
	client := proxyClient(t, proxySrv.URL)
	resp, err := client.Post(target.URL+"/pay", "application/json", strings.NewReader(`{"amount":150}`))
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(string(body), "money") {
		t.Fatalf("monetary cap should block body amount: %d %s", resp.StatusCode, body)
	}
}
