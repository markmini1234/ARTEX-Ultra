package browser

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Session is one isolated browser process + CDP connection.
type Session struct {
	id           string
	profile      Profile
	profileID    int64
	profileName  string
	taskID       string
	intentID     string
	binary       string
	stealth      bool
	debugPort    int
	userDataDir  string
	persistent   bool
	cookieFile   string
	cmd          *exec.Cmd
	done         chan struct{}
	exitErr      error
	cdp          CDP
	hook         InterceptHook
	hookEnabled  bool
	callTimeout  time.Duration
	sessionLimit time.Duration

	mu         sync.Mutex // serializes high-level operations
	stateMu    sync.RWMutex
	status     string
	currentURL string
	errMsg     string
	createdAt  time.Time
	lastUsedAt time.Time
	closed     bool
	closeOnce  sync.Once
}

func (s *Session) touch() {
	s.stateMu.Lock()
	s.lastUsedAt = time.Now().UTC()
	s.stateMu.Unlock()
}

func (s *Session) setStatus(status, errMsg string) {
	s.stateMu.Lock()
	s.status = status
	if errMsg != "" {
		s.errMsg = errMsg
	}
	s.lastUsedAt = time.Now().UTC()
	s.stateMu.Unlock()
}

// Info returns a snapshot of the session metadata.
func (s *Session) Info() SessionInfo {
	if s == nil {
		return SessionInfo{}
	}
	s.stateMu.RLock()
	defer s.stateMu.RUnlock()
	info := SessionInfo{
		ID:          s.id,
		ProfileID:   s.profileID,
		Profile:     s.profileName,
		TaskID:      s.taskID,
		IntentID:    s.intentID,
		Status:      s.status,
		Binary:      s.binary,
		Stealth:     s.stealth,
		DebugPort:   s.debugPort,
		UserDataDir: s.userDataDir,
		URL:         s.currentURL,
		Error:       s.errMsg,
		CreatedAt:   s.createdAt,
		LastUsedAt:  s.lastUsedAt,
	}
	if s.cmd != nil && s.cmd.Process != nil {
		info.PID = s.cmd.Process.Pid
	}
	return info
}

// ID returns the session identifier.
func (s *Session) ID() string { return s.id }

func (s *Session) call(ctx context.Context, method string, params any) (json.RawMessage, error) {
	if s.cdp == nil {
		return nil, errors.New("browser: session has no CDP connection")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if s.callTimeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, s.callTimeout)
		defer cancel()
	}
	s.touch()
	return s.cdp.Call(ctx, method, params)
}

func (s *Session) waitReady(ctx context.Context) (string, error) {
	deadline := time.Now().Add(10 * time.Second)
	for {
		val, err := s.evaluateRaw(ctx, "document.readyState")
		if err == nil {
			if str, ok := val.(string); ok {
				if str == "complete" || str == "interactive" {
					return str, nil
				}
			}
		}
		if time.Now().After(deadline) || ctx.Err() != nil {
			return "", errors.New("browser: timed out waiting for page readyState")
		}
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
}

// Navigate navigates the page and waits until document.readyState advances.
func (s *Session) Navigate(ctx context.Context, url string) (NavigateResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return NavigateResult{}, errors.New("browser: session closed")
	}
	url = strings.TrimSpace(url)
	if url == "" {
		return NavigateResult{}, errors.New("browser: url is required")
	}
	raw, err := s.call(ctx, "Page.navigate", map[string]any{"url": url})
	if err != nil {
		s.setStatus("ready", "navigate: "+err.Error())
		return NavigateResult{}, err
	}
	var nav struct {
		FrameID   string `json:"frameId"`
		ErrorText string `json:"errorText"`
	}
	_ = json.Unmarshal(raw, &nav)
	if nav.ErrorText != "" {
		s.setStatus("ready", "navigate: "+nav.ErrorText)
		return NavigateResult{URL: url, Error: nav.ErrorText}, fmt.Errorf("%s", nav.ErrorText)
	}
	ready, _ := s.waitReady(ctx)
	title := ""
	if v, err := s.evaluateRaw(ctx, "document.title"); err == nil {
		title, _ = v.(string)
	}
	cur := url
	if v, err := s.evaluateRaw(ctx, "location.href"); err == nil {
		if str, ok := v.(string); ok && str != "" {
			cur = str
		}
	}
	s.stateMu.Lock()
	s.currentURL = cur
	s.stateMu.Unlock()
	s.setStatus("ready", "")
	return NavigateResult{URL: cur, Title: title, ReadyState: ready}, nil
}

// Evaluate evaluates a JS expression in the page and returns its value.
func (s *Session) Evaluate(ctx context.Context, expression string) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, errors.New("browser: session closed")
	}
	return s.evaluateRaw(ctx, expression)
}

func (s *Session) evaluateRaw(ctx context.Context, expression string) (any, error) {
	if strings.TrimSpace(expression) == "" {
		return nil, errors.New("browser: empty expression")
	}
	raw, err := s.call(ctx, "Runtime.evaluate", map[string]any{
		"expression":    expression,
		"returnByValue": true,
		"awaitPromise":  true,
		"userGesture":   true,
	})
	if err != nil {
		return nil, err
	}
	var res struct {
		Result struct {
			Type  string          `json:"type"`
			Value json.RawMessage `json:"value"`
		} `json:"result"`
		ExceptionDetails *struct {
			Text      string `json:"text"`
			Exception *struct {
				Description string `json:"description"`
			} `json:"exception"`
		} `json:"exceptionDetails"`
	}
	if err := json.Unmarshal(raw, &res); err != nil {
		return nil, err
	}
	if res.ExceptionDetails != nil {
		msg := res.ExceptionDetails.Text
		if res.ExceptionDetails.Exception != nil && res.ExceptionDetails.Exception.Description != "" {
			msg = res.ExceptionDetails.Exception.Description
		}
		if msg == "" {
			msg = "javascript exception"
		}
		return nil, errors.New(msg)
	}
	if len(res.Result.Value) == 0 || string(res.Result.Value) == "null" {
		return nil, nil
	}
	var v any
	if err := json.Unmarshal(res.Result.Value, &v); err != nil {
		return string(res.Result.Value), nil
	}
	return v, nil
}

// Snapshot returns URL/title/text/html of the current page.
func (s *Session) Snapshot(ctx context.Context) (Snapshot, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return Snapshot{}, errors.New("browser: session closed")
	}
	const expr = `(() => ({
  url: location.href,
  title: document.title,
  text: document.body ? (document.body.innerText || "").slice(0, 200000) : "",
  html: document.documentElement ? document.documentElement.outerHTML.slice(0, 200000) : ""
}))()`
	v, err := s.evaluateRaw(ctx, expr)
	if err != nil {
		return Snapshot{}, err
	}
	m, ok := v.(map[string]any)
	if !ok {
		return Snapshot{}, fmt.Errorf("browser: unexpected snapshot value %T", v)
	}
	snap := Snapshot{}
	snap.URL, _ = m["url"].(string)
	snap.Title, _ = m["title"].(string)
	snap.Text, _ = m["text"].(string)
	snap.HTML, _ = m["html"].(string)
	return snap, nil
}

// Screenshot captures the current viewport as PNG bytes.
func (s *Session) Screenshot(ctx context.Context) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, errors.New("browser: session closed")
	}
	raw, err := s.call(ctx, "Page.captureScreenshot", map[string]any{"format": "png"})
	if err != nil {
		return nil, err
	}
	var res struct {
		Data string `json:"data"`
	}
	if err := json.Unmarshal(raw, &res); err != nil {
		return nil, err
	}
	if res.Data == "" {
		return nil, errors.New("browser: empty screenshot data")
	}
	data, err := base64.StdEncoding.DecodeString(res.Data)
	if err != nil {
		return nil, fmt.Errorf("browser: decode screenshot: %w", err)
	}
	return data, nil
}

// SetHook installs (or clears) a request/response interception hook. When a
// hook is installed the CDP Fetch domain is enabled for both request and
// response stages.
func (s *Session) SetHook(ctx context.Context, hook InterceptHook) error {
	s.stateMu.Lock()
	s.hook = hook
	s.stateMu.Unlock()
	if s.cdp == nil {
		return nil
	}
	if hook == nil {
		_, err := s.call(ctx, "Fetch.disable", nil)
		return err
	}
	_, err := s.call(ctx, "Fetch.enable", map[string]any{
		"patterns": []map[string]any{
			{"urlPattern": "*", "requestStage": "Request"},
			{"urlPattern": "*", "requestStage": "Response"},
		},
	})
	return err
}

func (s *Session) currentHook() InterceptHook {
	s.stateMu.RLock()
	defer s.stateMu.RUnlock()
	return s.hook
}

type pausedRequest struct {
	RequestID string `json:"requestId"`
	Request   struct {
		URL      string            `json:"url"`
		Method   string            `json:"method"`
		Headers  map[string]string `json:"headers"`
		PostData string            `json:"postData"`
	} `json:"request"`
	ResponseStatusCode int      `json:"responseStatusCode"`
	ResponseStatusText string   `json:"responseStatusText"`
	ResponseHeaders    []Header `json:"responseHeaders"`
	ResourceType       string   `json:"resourceType"`
}

func (s *Session) handleFetchPaused(ctx context.Context, raw json.RawMessage) {
	var ev pausedRequest
	if err := json.Unmarshal(raw, &ev); err != nil {
		return
	}
	hook := s.currentHook()
	if hook == nil {
		_, _ = s.call(ctx, "Fetch.continueRequest", map[string]any{"requestId": ev.RequestID})
		return
	}
	if ev.ResponseStatusCode == 0 {
		dec, err := hook.OnRequest(ctx, RequestEvent{
			SessionID:    s.id,
			TaskID:       s.taskID,
			RequestID:    ev.RequestID,
			URL:          ev.Request.URL,
			Method:       ev.Request.Method,
			Headers:      ev.Request.Headers,
			PostData:     ev.Request.PostData,
			ResourceType: ev.ResourceType,
			IsNavigation: ev.ResourceType == "Document",
		})
		if err != nil {
			dec = Decision{Action: ActionContinue}
		}
		s.applyRequestDecision(ctx, ev.RequestID, dec)
		return
	}
	dec, err := hook.OnResponse(ctx, ResponseEvent{
		SessionID:    s.id,
		TaskID:       s.taskID,
		RequestID:    ev.RequestID,
		URL:          ev.Request.URL,
		Method:       ev.Request.Method,
		Status:       ev.ResponseStatusCode,
		StatusText:   ev.ResponseStatusText,
		Headers:      headersToMap(ev.ResponseHeaders),
		ResourceType: ev.ResourceType,
	})
	if err != nil {
		dec = Decision{Action: ActionContinue}
	}
	s.applyResponseDecision(ctx, ev.RequestID, dec)
}

func (s *Session) applyRequestDecision(ctx context.Context, requestID string, dec Decision) {
	switch dec.Action {
	case ActionAbort:
		reason := dec.ErrorReason
		if reason == "" {
			reason = "BlockedByClient"
		}
		_, _ = s.call(ctx, "Fetch.failRequest", map[string]any{"requestId": requestID, "errorReason": reason})
	case ActionFulfill:
		status := dec.StatusCode
		if status == 0 {
			status = 200
		}
		headers := dec.ResponseHeaders
		if len(headers) == 0 {
			headers = []Header{{Name: "Content-Type", Value: "text/plain"}}
		}
		body := base64.StdEncoding.EncodeToString([]byte(dec.ResponseBody))
		_, _ = s.call(ctx, "Fetch.fulfillRequest", map[string]any{
			"requestId":       requestID,
			"responseCode":    status,
			"responseHeaders": headers,
			"body":            body,
		})
	default:
		params := map[string]any{"requestId": requestID}
		if dec.URL != "" {
			params["url"] = dec.URL
		}
		if dec.Method != "" {
			params["method"] = dec.Method
		}
		if len(dec.Headers) > 0 {
			params["headers"] = dec.Headers
		}
		if dec.PostData != "" {
			params["postData"] = base64.StdEncoding.EncodeToString([]byte(dec.PostData))
		}
		_, _ = s.call(ctx, "Fetch.continueRequest", params)
	}
}

func (s *Session) applyResponseDecision(ctx context.Context, requestID string, dec Decision) {
	switch dec.Action {
	case ActionAbort:
		reason := dec.ErrorReason
		if reason == "" {
			reason = "BlockedByClient"
		}
		_, _ = s.call(ctx, "Fetch.failRequest", map[string]any{"requestId": requestID, "errorReason": reason})
	case ActionFulfill:
		status := dec.StatusCode
		if status == 0 {
			status = 200
		}
		headers := dec.ResponseHeaders
		if len(headers) == 0 {
			headers = []Header{{Name: "Content-Type", Value: "text/plain"}}
		}
		body := base64.StdEncoding.EncodeToString([]byte(dec.ResponseBody))
		_, _ = s.call(ctx, "Fetch.fulfillRequest", map[string]any{
			"requestId":       requestID,
			"responseCode":    status,
			"responseHeaders": headers,
			"body":            body,
		})
	default:
		if dec.StatusCode != 0 || len(dec.ResponseHeaders) > 0 {
			params := map[string]any{"requestId": requestID}
			if dec.StatusCode != 0 {
				params["responseCode"] = dec.StatusCode
			}
			if len(dec.ResponseHeaders) > 0 {
				params["responseHeaders"] = dec.ResponseHeaders
			}
			_, _ = s.call(ctx, "Fetch.continueResponse", params)
			return
		}
		_, _ = s.call(ctx, "Fetch.continueRequest", map[string]any{"requestId": requestID})
	}
}

func headersToMap(in []Header) map[string]string {
	out := make(map[string]string, len(in))
	for _, h := range in {
		out[h.Name] = h.Value
	}
	return out
}

func (s *Session) applyEmulation(ctx context.Context, p Profile) {
	_, _ = s.call(ctx, "Page.enable", nil)
	_, _ = s.call(ctx, "Runtime.enable", nil)
	_, _ = s.call(ctx, "Network.enable", nil)
	if p.UserAgent != "" {
		_, _ = s.call(ctx, "Network.setUserAgentOverride", map[string]any{
			"userAgent":      p.UserAgent,
			"acceptLanguage": p.Locale,
			"platform":       "Linux x86_64",
		})
	}
	_, _ = s.call(ctx, "Emulation.setDeviceMetricsOverride", map[string]any{
		"width":             p.ViewportWidth,
		"height":            p.ViewportHeight,
		"deviceScaleFactor": 1,
		"mobile":            false,
	})
	if p.Locale != "" {
		_, _ = s.call(ctx, "Emulation.setLocaleOverride", map[string]any{"locale": p.Locale})
	}
	if p.Timezone != "" {
		_, _ = s.call(ctx, "Emulation.setTimezoneOverride", map[string]any{"timezoneId": p.Timezone})
	}
	if script := StealthScript(p); script != "" {
		_, _ = s.call(ctx, "Page.addScriptToEvaluateOnNewDocument", map[string]any{"source": script})
	}
	s.loadCookies(ctx)
}

func (s *Session) loadCookies(ctx context.Context) {
	if s.cookieFile == "" {
		return
	}
	data, err := os.ReadFile(s.cookieFile)
	if err != nil || len(data) == 0 {
		return
	}
	var cookies []json.RawMessage
	if err := json.Unmarshal(data, &cookies); err != nil || len(cookies) == 0 {
		return
	}
	_, _ = s.call(ctx, "Network.setCookies", map[string]any{"cookies": cookies})
}

func (s *Session) saveCookies(ctx context.Context) {
	if s.cookieFile == "" || s.cdp == nil {
		return
	}
	raw, err := s.call(ctx, "Network.getAllCookies", nil)
	if err != nil {
		return
	}
	var res struct {
		Cookies []json.RawMessage `json:"cookies"`
	}
	if err := json.Unmarshal(raw, &res); err != nil || res.Cookies == nil {
		return
	}
	data, err := json.Marshal(res.Cookies)
	if err != nil {
		return
	}
	if err := os.MkdirAll(filepath.Dir(s.cookieFile), 0o700); err != nil {
		return
	}
	_ = os.WriteFile(s.cookieFile, data, 0o600)
}

// Close persists cookies (when configured), stops the browser process group,
// closes CDP and removes ephemeral user-data directories.
func (s *Session) Close() error {
	if s == nil {
		return nil
	}
	var firstErr error
	s.closeOnce.Do(func() {
		s.stateMu.Lock()
		s.closed = true
		s.status = "closed"
		s.stateMu.Unlock()
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		s.saveCookies(ctx)
		if s.cdp != nil {
			if err := s.cdp.Close(); err != nil && firstErr == nil {
				firstErr = err
			}
		}
		if s.cmd != nil && s.cmd.Process != nil {
			// Kill the whole process group so Chrome helper processes die too.
			_ = syscall.Kill(-s.cmd.Process.Pid, syscall.SIGKILL)
			_ = s.cmd.Process.Kill()
			select {
			case <-s.done:
			case <-time.After(3 * time.Second):
			}
		}
		if !s.persistent && s.userDataDir != "" {
			_ = os.RemoveAll(s.userDataDir)
		}
	})
	return firstErr
}

// CmdPid returns the process pid (0 when not launched).
func (s *Session) CmdPid() int {
	if s == nil || s.cmd == nil || s.cmd.Process == nil {
		return 0
	}
	return s.cmd.Process.Pid
}

func pickFreePort() (int, error) {
	// Small helper using net.Listen in manager.go would create an import cycle
	// only if used there too; keep it local to avoid opening more than needed.
	return freePort()
}

func parseBoolEnv(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "1", "true", "yes", "on":
		return true
	default:
		return false
	}
}

func atoiOr(s string, def int) int {
	if n, err := strconv.Atoi(strings.TrimSpace(s)); err == nil {
		return n
	}
	return def
}
