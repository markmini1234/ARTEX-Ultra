package browser

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/google/uuid"
)

// CleanupFunc / Options helpers.

// Options configures the browser module and session manager.
type Options struct {
	DataDir        string
	Getenv         func(string) string
	ProxyAddrFunc  func() string
	CACertFunc     func() string
	ProxyResolver  func(ctx context.Context, ref string) (string, error)
	CDPFactory     func(ctx context.Context, debugURL string) (CDP, error)
	Store          ProfileStore
	Hook           InterceptHook
	EventSink      func(eventType string, payload map[string]any)
	IdleTimeout    time.Duration
	SessionTimeout time.Duration
	LaunchTimeout  time.Duration
	CallTimeout    time.Duration
	MaxSessions    int
}

func (o *Options) withDefaults() Options {
	out := *o
	if out.Getenv == nil {
		out.Getenv = os.Getenv
	}
	if out.IdleTimeout <= 0 {
		out.IdleTimeout = 5 * time.Minute
	}
	if out.SessionTimeout <= 0 {
		out.SessionTimeout = 30 * time.Minute
	}
	if out.LaunchTimeout <= 0 {
		out.LaunchTimeout = 20 * time.Second
	}
	if out.CallTimeout <= 0 {
		out.CallTimeout = 30 * time.Second
	}
	if out.MaxSessions <= 0 {
		out.MaxSessions = 16
	}
	return out
}

// Manager owns live browser sessions and the profile store.
type Manager struct {
	opts  Options
	store ProfileStore
	sink  *PGStore // optional session log sink

	mu       sync.Mutex
	sessions map[string]*Session
	closed   bool
	stopCh   chan struct{}
	wg       sync.WaitGroup
}

// NewManager creates a session manager.
func NewManager(opts Options, store ProfileStore) *Manager {
	opts = opts.withDefaults()
	m := &Manager{
		opts:     opts,
		store:    store,
		sessions: map[string]*Session{},
		stopCh:   make(chan struct{}),
	}
	if pg, ok := store.(*PGStore); ok && pg != nil {
		m.sink = pg
	}
	m.wg.Add(1)
	go m.reapLoop()
	return m
}

// Options returns the resolved options.
func (m *Manager) Options() Options { return m.opts }

// Store returns the profile store.
func (m *Manager) Store() ProfileStore { return m.store }

func (m *Manager) publish(kind string, payload map[string]any) {
	if m.opts.EventSink != nil {
		m.opts.EventSink(kind, payload)
	}
}

func freePort() (int, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer ln.Close()
	addr, ok := ln.Addr().(*net.TCPAddr)
	if !ok {
		return 0, errors.New("browser: unexpected listener address")
	}
	return addr.Port, nil
}

// CreateSession launches an isolated browser process for the requested profile
// and connects the CDP driver. If URL is set the session navigates there.
func (m *Manager) CreateSession(ctx context.Context, req CreateSessionRequest) (*Session, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return nil, errors.New("browser: manager closed")
	}
	if len(m.sessions) >= m.opts.MaxSessions {
		m.mu.Unlock()
		return nil, fmt.Errorf("browser: max sessions (%d) reached", m.opts.MaxSessions)
	}
	m.mu.Unlock()

	profile, err := m.resolveProfile(ctx, req)
	if err != nil {
		return nil, err
	}
	if !profile.Enabled {
		return nil, fmt.Errorf("browser: profile %q is disabled", profile.Name)
	}
	binary, stealth, err := ResolveBinary(&profile, m.opts.Getenv)
	if err != nil {
		return nil, err
	}
	proxyURL, hasCA, err := m.resolveSessionProxy(ctx, profile)
	if err != nil {
		return nil, err
	}
	id := "br-" + uuid.NewString()
	scope := req.TaskID
	if strings.TrimSpace(scope) == "" {
		scope = "default"
	}
	persistent := profile.StorageDir != ""
	var userDataDir string
	if persistent {
		base := profile.StorageDir
		if !filepath.IsAbs(base) && m.opts.DataDir != "" {
			base = filepath.Join(m.opts.DataDir, base)
		}
		userDataDir = filepath.Join(base, sanitizeSegment(profile.Name), sanitizeSegment(scope))
	} else {
		base := m.opts.DataDir
		if base == "" {
			base = os.TempDir()
		}
		userDataDir = filepath.Join(base, "browser", "sessions", id)
	}
	if err := os.MkdirAll(userDataDir, 0o700); err != nil {
		return nil, fmt.Errorf("browser: create user-data-dir: %w", err)
	}
	cookieFile := ""
	if profile.CookieDir != "" {
		base := profile.CookieDir
		if !filepath.IsAbs(base) && m.opts.DataDir != "" {
			base = filepath.Join(m.opts.DataDir, base)
		}
		cookieFile = filepath.Join(base, sanitizeSegment(profile.Name)+"_"+sanitizeSegment(scope)+".json")
	}
	port, err := freePort()
	if err != nil {
		if !persistent {
			_ = os.RemoveAll(userDataDir)
		}
		return nil, err
	}
	headless := true
	if v, ok := profile.Fingerprint["headless"].(bool); ok {
		headless = v
	}
	noSandbox := parseBoolEnv(envLookup(m.opts.Getenv, "ARTEX_BROWSER_NO_SANDBOX"))
	if v, ok := profile.Fingerprint["no_sandbox"].(bool); ok {
		noSandbox = v
	}
	args := BuildArgs(profile, LaunchOptions{
		UserDataDir: userDataDir,
		DebugPort:   port,
		ProxyURL:    proxyURL,
		HasCACert:   hasCA,
		Headless:    headless,
		NoSandbox:   noSandbox,
	})
	cmd := exec.Command(binary, args...)
	cmd.Env = os.Environ()
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	var stderr bytes.Buffer
	cmd.Stdout = &stderr
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		if !persistent {
			_ = os.RemoveAll(userDataDir)
		}
		return nil, fmt.Errorf("browser: start %s: %w", binary, err)
	}

	limit := m.opts.SessionTimeout
	if req.TimeoutSeconds > 0 {
		limit = time.Duration(req.TimeoutSeconds) * time.Second
	}
	now := time.Now().UTC()
	s := &Session{
		id:           id,
		profile:      profile,
		profileID:    profile.ID,
		profileName:  profile.Name,
		taskID:       req.TaskID,
		intentID:     req.IntentID,
		binary:       binary,
		stealth:      stealth,
		debugPort:    port,
		userDataDir:  userDataDir,
		persistent:   persistent,
		cookieFile:   cookieFile,
		cmd:          cmd,
		done:         make(chan struct{}),
		hook:         req.Hook,
		callTimeout:  m.opts.CallTimeout,
		sessionLimit: limit,
		status:       "starting",
		createdAt:    now,
		lastUsedAt:   now,
	}
	if s.hook == nil {
		s.hook = m.opts.Hook
	}
	go func() {
		s.exitErr = cmd.Wait()
		close(s.done)
	}()

	launchCtx, cancel := context.WithTimeout(ctx, m.opts.LaunchTimeout)
	defer cancel()
	ready := false
	for !ready {
		select {
		case <-s.done:
			if !persistent {
				_ = os.RemoveAll(userDataDir)
			}
			msg := strings.TrimSpace(stderr.String())
			if msg != "" {
				msg = ": " + msg
			}
			return nil, fmt.Errorf("browser: process exited before CDP was ready%s", msg)
		default:
		}
		if m.opts.CDPFactory != nil {
			cdp, err := m.opts.CDPFactory(launchCtx, fmt.Sprintf("http://127.0.0.1:%d", port))
			if err != nil {
				s.Close()
				return nil, err
			}
			s.cdp = cdp
			ready = true
			break
		}
		cdp, err := ConnectCDP(launchCtx, fmt.Sprintf("http://127.0.0.1:%d", port))
		if err == nil {
			s.cdp = cdp
			ready = true
			break
		}
		if launchCtx.Err() != nil {
			s.Close()
			msg := strings.TrimSpace(stderr.String())
			if msg != "" {
				msg = ": " + msg
			}
			return nil, fmt.Errorf("browser: CDP not ready on port %d%s: %w", port, msg, err)
		}
		time.Sleep(150 * time.Millisecond)
	}
	s.cdp.OnEvent("Fetch.requestPaused", func(raw json.RawMessage) {
		s.handleFetchPaused(context.Background(), raw)
	})
	s.applyEmulation(launchCtx, profile)
	if s.hook != nil {
		if err := s.SetHook(launchCtx, s.hook); err != nil {
			// Interception is best-effort; surface as session error but keep driver up.
			s.setStatus("ready", "intercept: "+err.Error())
		}
	}
	s.setStatus("ready", "")

	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		_ = s.Close()
		return nil, errors.New("browser: manager closed")
	}
	m.sessions[id] = s
	m.mu.Unlock()
	if m.sink != nil {
		go m.sink.SaveSessionRecord(context.Background(), s.Info())
	}
	m.publish("browser.session.created", map[string]any{
		"session_id": id, "profile": profile.Name, "task_id": req.TaskID,
		"intent_id": req.IntentID, "binary": binary, "stealth": stealth,
	})

	if strings.TrimSpace(req.URL) != "" {
		if _, err := s.Navigate(ctx, req.URL); err != nil {
			// Keep the session alive so the caller can inspect/close it.
			s.setStatus("ready", "navigate: "+err.Error())
		}
	}
	return s, nil
}

func (m *Manager) resolveProfile(ctx context.Context, req CreateSessionRequest) (Profile, error) {
	if m.store == nil {
		return Profile{}, errors.New("browser: profile store not configured")
	}
	if req.ProfileID > 0 {
		return m.store.GetProfile(ctx, req.ProfileID)
	}
	if strings.TrimSpace(req.Profile) != "" {
		return m.store.GetProfileByName(ctx, strings.TrimSpace(req.Profile))
	}
	p := Profile{
		Name:           "default",
		BrowserType:    "normal",
		ViewportWidth:  1280,
		ViewportHeight: 800,
		ProxyMode:      "direct",
		Enabled:        true,
	}
	p.Normalize()
	return p, nil
}

func (m *Manager) resolveSessionProxy(ctx context.Context, p Profile) (string, bool, error) {
	if p.ProxyMode == "server" || p.ProxyMode == "residential" {
		if m.opts.ProxyResolver != nil {
			u, err := m.opts.ProxyResolver(ctx, p.ProxyRef)
			if err != nil {
				return "", false, err
			}
			return u, false, nil
		}
		u, err := ResolveProxyURL(p.ProxyRef)
		if err != nil {
			return "", false, err
		}
		return u, false, nil
	}
	// direct: route through ARTEX's recording proxy / global egress proxy when
	// one is available so captured traffic receives task labels upstream.
	if m.opts.ProxyAddrFunc != nil {
		addr := strings.TrimSpace(m.opts.ProxyAddrFunc())
		if addr != "" {
			if !strings.Contains(addr, "://") {
				addr = "http://" + addr
			}
			hasCA := false
			if m.opts.CACertFunc != nil {
				hasCA = strings.TrimSpace(m.opts.CACertFunc()) != ""
			}
			return addr, hasCA, nil
		}
	}
	return "", false, nil
}

// GetSession returns a live session by id.
func (m *Manager) GetSession(id string) (*Session, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.sessions[id]
	return s, ok
}

// ListSessions returns live sessions, optionally filtered by task id.
func (m *Manager) ListSessions(taskID string) []SessionInfo {
	m.mu.Lock()
	list := make([]*Session, 0, len(m.sessions))
	for _, s := range m.sessions {
		if taskID != "" && s.taskID != taskID {
			continue
		}
		list = append(list, s)
	}
	m.mu.Unlock()
	out := make([]SessionInfo, 0, len(list))
	for _, s := range list {
		out = append(out, s.Info())
	}
	return out
}

// CloseSession closes one session and removes it from the manager.
func (m *Manager) CloseSession(id string) error {
	m.mu.Lock()
	s, ok := m.sessions[id]
	if ok {
		delete(m.sessions, id)
	}
	m.mu.Unlock()
	if !ok {
		return ErrNotFound
	}
	err := s.Close()
	info := s.Info()
	info.Status = "closed"
	if err != nil {
		info.Error = err.Error()
	}
	if m.sink != nil {
		go m.sink.CloseSessionRecord(context.Background(), id, "closed", info.Error)
	}
	m.publish("browser.session.closed", map[string]any{"session_id": id, "task_id": s.taskID})
	return err
}

func (m *Manager) reapLoop() {
	defer m.wg.Done()
	interval := time.Minute
	if m.opts.IdleTimeout > 0 && m.opts.IdleTimeout/2 < interval {
		interval = m.opts.IdleTimeout / 2
	}
	if interval < 5*time.Second {
		interval = 5 * time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-m.stopCh:
			return
		case <-ticker.C:
			m.reapOnce()
		}
	}
}

func (m *Manager) reapOnce() {
	now := time.Now().UTC()
	m.mu.Lock()
	var stale []string
	for id, s := range m.sessions {
		s.stateMu.RLock()
		created := s.createdAt
		last := s.lastUsedAt
		limit := s.sessionLimit
		s.stateMu.RUnlock()
		if (m.opts.IdleTimeout > 0 && now.Sub(last) > m.opts.IdleTimeout) ||
			(limit > 0 && now.Sub(created) > limit) {
			stale = append(stale, id)
		}
	}
	m.mu.Unlock()
	for _, id := range stale {
		_ = m.CloseSession(id)
	}
}

// Close shuts down all sessions and stops the reaper.
func (m *Manager) Close() error {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return nil
	}
	m.closed = true
	close(m.stopCh)
	ids := make([]string, 0, len(m.sessions))
	for id := range m.sessions {
		ids = append(ids, id)
	}
	sessions := make([]*Session, 0, len(ids))
	for _, id := range ids {
		sessions = append(sessions, m.sessions[id])
		delete(m.sessions, id)
	}
	m.mu.Unlock()
	m.wg.Wait()
	var firstErr error
	for _, s := range sessions {
		if err := s.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
		if m.sink != nil {
			m.sink.CloseSessionRecord(context.Background(), s.id, "closed", "")
		}
	}
	return firstErr
}

// setSessionHook installs a hook from API-provided rules.
func (m *Manager) setSessionHook(ctx context.Context, id string, hook InterceptHook) error {
	s, ok := m.GetSession(id)
	if !ok {
		return ErrNotFound
	}
	return s.SetHook(ctx, hook)
}
