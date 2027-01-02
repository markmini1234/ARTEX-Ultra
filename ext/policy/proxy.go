package policy

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/traffic"
	xproxy "golang.org/x/net/proxy"
)

// ProxyOptions configures the policy forward proxy. TaskID/CompanyID bind the
// proxy instance to one task/company scope (run one proxy or listener per task
// when per-task isolation is required); empty values fall back to the global
// allowlist.
type ProxyOptions struct {
	TaskID      string
	CompanyID   string
	UpstreamRaw string
	UpstreamURL *url.URL
}

// Proxy is an HTTP forward/CONNECT proxy enforcing the policy engine. It can be
// mounted as a standard net/http handler (httptest friendly) or listened to by
// the module.
type Proxy struct {
	engine    *Engine
	taskID    string
	company   string
	upstream  *url.URL
	transport *http.Transport
	dialer    *net.Dialer
	socks     xproxy.Dialer
}

// NewProxy builds a proxy handler. Upstream (optional) must be http/https/socks5
// and is validated with traffic.ValidateProxyURL semantics.
func NewProxy(engine *Engine, opts ProxyOptions) (*Proxy, error) {
	if engine == nil {
		return nil, fmt.Errorf("policy: proxy requires engine")
	}
	up := opts.UpstreamURL
	if up == nil && strings.TrimSpace(opts.UpstreamRaw) != "" {
		u, err := traffic.ValidateProxyURL(opts.UpstreamRaw)
		if err != nil {
			return nil, err
		}
		up = u
	}
	p := &Proxy{
		engine:   engine,
		taskID:   opts.TaskID,
		company:  opts.CompanyID,
		upstream: up,
		dialer:   &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second},
	}
	tr := &http.Transport{
		TLSHandshakeTimeout: 10 * time.Second,
		IdleConnTimeout:     60 * time.Second,
		DisableCompression:  true,
	}
	if up != nil {
		if up.Scheme == "socks5" {
			var auth *xproxy.Auth
			if up.User != nil {
				pw, _ := up.User.Password()
				auth = &xproxy.Auth{User: up.User.Username(), Password: pw}
			}
			sd, err := xproxy.SOCKS5("tcp", up.Host, auth, xproxy.Direct)
			if err != nil {
				return nil, fmt.Errorf("policy: socks5 upstream: %w", err)
			}
			p.socks = sd
			tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
				type result struct {
					c   net.Conn
					err error
				}
				ch := make(chan result, 1)
				go func() {
					c, err := sd.Dial(network, addr)
					ch <- result{c, err}
				}()
				select {
				case <-ctx.Done():
					return nil, ctx.Err()
				case r := <-ch:
					return r.c, r.err
				}
			}
		} else {
			upCopy := *up
			tr.Proxy = func(*http.Request) (*url.URL, error) { return &upCopy, nil }
		}
	}
	p.transport = tr
	return p, nil
}

// Handler returns the proxy as an http.Handler.
func (p *Proxy) Handler() http.Handler { return p }

// Upstream returns the configured upstream proxy URL, if any.
func (p *Proxy) Upstream() *url.URL {
	if p == nil {
		return nil
	}
	return p.upstream
}

func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		p.handleConnect(w, r)
		return
	}
	p.handleForward(w, r)
}

func (p *Proxy) handleForward(w http.ResponseWriter, r *http.Request) {
	target := r.URL
	if target == nil || target.Host == "" {
		host := r.Host
		if host == "" {
			writeProxyError(w, http.StatusBadRequest, "missing target host", "")
			return
		}
		scheme := "http"
		target = &url.URL{Scheme: scheme, Host: host, Path: r.URL.Path, RawQuery: r.URL.RawQuery}
	}
	if target.Scheme == "" {
		target.Scheme = "http"
	}
	if target.Scheme != "http" && target.Scheme != "https" {
		writeProxyError(w, http.StatusBadRequest, "unsupported scheme "+target.Scheme, target.Hostname())
		return
	}
	host := NormalizeHost(target.Hostname())
	if host == "" {
		host = target.Hostname()
	}
	action := Action{
		TaskID: p.taskID, CompanyID: p.company, Tool: "proxy",
		Method: r.Method, URL: target.String(), Host: host, Path: target.Path,
	}
	// Inspect small JSON bodies so monetary/cross-tenant caps see request values.
	if r.Body != nil && r.ContentLength > 0 && r.ContentLength <= 1<<20 && strings.Contains(strings.ToLower(r.Header.Get("Content-Type")), "json") {
		raw, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		r.Body = io.NopCloser(strings.NewReader(string(raw)))
		var args map[string]any
		if json.Unmarshal(raw, &args) == nil {
			action.Args = args
		}
	}
	dec, release := p.engine.Authorize(r.Context(), action)
	if !dec.Allowed {
		writeProxyError(w, http.StatusForbidden, dec.Reason, host)
		return
	}
	defer release()

	out := r.Clone(r.Context())
	out.URL = target
	out.RequestURI = ""
	out.Host = target.Host
	out.Header.Del("Proxy-Authorization")
	out.Header.Del("Proxy-Connection")
	out.Header.Del("Connection")
	resp, err := p.transport.RoundTrip(out)
	if err != nil {
		writeProxyError(w, http.StatusBadGateway, "upstream request failed: "+err.Error(), host)
		return
	}
	defer resp.Body.Close()
	for k, vals := range resp.Header {
		for _, v := range vals {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}

func (p *Proxy) handleConnect(w http.ResponseWriter, r *http.Request) {
	target := r.Host
	host := NormalizeHost(target)
	if host == "" {
		writeProxyError(w, http.StatusBadRequest, "invalid CONNECT target", target)
		return
	}
	action := Action{
		TaskID: p.taskID, CompanyID: p.company, Tool: "proxy",
		Method: http.MethodConnect, Host: host, URL: "https://" + target,
	}
	dec, release := p.engine.Authorize(r.Context(), action)
	if !dec.Allowed {
		writeProxyError(w, http.StatusForbidden, dec.Reason, host)
		return
	}
	upConn, err := p.dialTarget(r.Context(), target)
	if err != nil {
		release()
		writeProxyError(w, http.StatusBadGateway, "upstream connect failed: "+err.Error(), host)
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		upConn.Close()
		release()
		writeProxyError(w, http.StatusInternalServerError, "proxy does not support hijacking", host)
		return
	}
	clientConn, brw, err := hj.Hijack()
	if err != nil {
		upConn.Close()
		release()
		return
	}
	defer release()
	defer clientConn.Close()
	defer upConn.Close()
	if _, err := clientConn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
		return
	}
	client := net.Conn(clientConn)
	if brw != nil && brw.Reader != nil && brw.Reader.Buffered() > 0 {
		client = &bufferedConn{Conn: clientConn, r: brw.Reader}
	}
	relay(client, upConn)
}

func relay(a, b net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(a, b)
		if c, ok := a.(interface{ CloseWrite() error }); ok {
			_ = c.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(b, a)
		if c, ok := b.(interface{ CloseWrite() error }); ok {
			_ = c.CloseWrite()
		}
	}()
	wg.Wait()
}

// dialTarget opens a TCP tunnel to "host:port", either directly or via the
// configured upstream proxy (HTTP CONNECT or SOCKS5).
func (p *Proxy) dialTarget(ctx context.Context, target string) (net.Conn, error) {
	if p.upstream == nil {
		return p.dialer.DialContext(ctx, "tcp", target)
	}
	if p.upstream.Scheme == "socks5" {
		if p.socks == nil {
			return nil, fmt.Errorf("socks5 upstream not initialized")
		}
		type result struct {
			c   net.Conn
			err error
		}
		ch := make(chan result, 1)
		go func() {
			c, err := p.socks.Dial("tcp", target)
			ch <- result{c, err}
		}()
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case r := <-ch:
			return r.c, r.err
		}
	}
	conn, err := p.dialer.DialContext(ctx, "tcp", p.upstream.Host)
	if err != nil {
		return nil, err
	}
	req := "CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\n"
	if p.upstream.User != nil {
		pw, _ := p.upstream.User.Password()
		req += "Proxy-Authorization: Basic " + basicAuth(p.upstream.User.Username(), pw) + "\r\n"
	}
	req += "\r\n"
	if _, err := conn.Write([]byte(req)); err != nil {
		conn.Close()
		return nil, err
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		conn.Close()
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		conn.Close()
		return nil, fmt.Errorf("upstream CONNECT returned %s", resp.Status)
	}
	if br.Buffered() > 0 {
		return &bufferedConn{Conn: conn, r: br}, nil
	}
	return conn, nil
}

func basicAuth(user, pass string) string {
	req := &http.Request{Header: http.Header{}}
	req.SetBasicAuth(user, pass)
	return strings.TrimPrefix(req.Header.Get("Authorization"), "Basic ")
}

type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufferedConn) Read(b []byte) (int, error) {
	if c.r != nil {
		return c.r.Read(b)
	}
	return c.Conn.Read(b)
}

func writeProxyError(w http.ResponseWriter, code int, reason, host string) {
	body, _ := json.Marshal(map[string]any{
		"error":  "egress blocked by ARTEX platform policy",
		"host":   host,
		"reason": reason,
	})
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_, _ = w.Write(body)
}
