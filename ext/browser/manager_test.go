package browser

import (
	"context"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func writeSleepingBrowser(t *testing.T, argvFile string) string {
	t.Helper()
	script := "#!/bin/sh\n" +
		"if [ \"$1\" = \"--version\" ]; then echo 'FakeChrome 1.2.3'; exit 0; fi\n" +
		"if [ -n \"" + argvFile + "\" ]; then printf '%s\\n' \"$@\" > '" + argvFile + "' 2>/dev/null || true; fi\n" +
		"sleep 30\n"
	return writeFakeBinary(t, script)
}

func TestManagerSessionLifecycleWithStubCDP(t *testing.T) {
	ctx := context.Background()
	argvFile := filepath.Join(t.TempDir(), "argv.txt")
	script := writeSleepingBrowser(t, argvFile)
	store := NewMemoryStore()
	prof, err := store.UpsertProfile(ctx, Profile{
		Name: "stealth-prof", Binary: script, BrowserType: "stealth",
		UserAgent: "Mozilla/5.0 Stealth", ViewportWidth: 1366, ViewportHeight: 768,
		Locale: "en-US", Timezone: "UTC", ProxyMode: "direct",
		Fingerprint: map[string]any{"canvas": true}, Enabled: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	cookieDir := t.TempDir()
	prof.CookieDir = cookieDir
	if _, err := store.UpsertProfile(ctx, prof); err != nil {
		t.Fatal(err)
	}
	stub := newStubCDP()
	opts := Options{
		DataDir:       t.TempDir(),
		Store:         store,
		Getenv:        func(string) string { return "" },
		ProxyAddrFunc: func() string { return "http://127.0.0.1:8788" },
		CACertFunc:    func() string { return "/tmp/ca.pem" },
		CDPFactory: func(ctx context.Context, debugURL string) (CDP, error) {
			return stub, nil
		},
		IdleTimeout:    time.Minute,
		SessionTimeout: time.Minute,
	}
	mgr := NewManager(opts, store)
	defer mgr.Close()

	s, err := mgr.CreateSession(ctx, CreateSessionRequest{Profile: "stealth-prof", TaskID: "task/1", IntentID: "intent-1"})
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	info := s.Info()
	if info.Status != "ready" || info.Profile != "stealth-prof" || !info.Stealth || info.PID == 0 {
		t.Fatalf("unexpected session info: %+v", info)
	}
	if _, err := os.Stat(info.UserDataDir); err != nil {
		t.Fatalf("ephemeral user-data-dir should exist while running: %v", err)
	}
	if !stub.hasCall("Fetch.enable") {
		// Hook is only enabled when configured; default Manager hook is nil.
	}
	if !stub.hasCall("Emulation.setDeviceMetricsOverride") || !stub.hasCall("Emulation.setTimezoneOverride") || !stub.hasCall("Page.addScriptToEvaluateOnNewDocument") {
		t.Fatalf("emulation/stealth calls missing: %+v", stub.Calls())
	}

	// Wait for the fake binary to write its argv.
	deadline := time.Now().Add(2 * time.Second)
	var argv string
	for time.Now().Before(deadline) {
		if b, err := os.ReadFile(argvFile); err == nil && len(b) > 0 {
			argv = string(b)
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	for _, want := range []string{
		"--headless=new", "--proxy-server=http://127.0.0.1:8788",
		"--disable-blink-features=AutomationControlled", "--user-data-dir=",
	} {
		if !strings.Contains(argv, want) {
			t.Fatalf("launched argv missing %q:\n%s", want, argv)
		}
	}

	nav, err := s.Navigate(ctx, "https://example.com/")
	if err != nil {
		t.Fatalf("Navigate: %v", err)
	}
	if nav.Title != "Example Domain" || nav.ReadyState != "complete" {
		t.Fatalf("unexpected navigation: %+v", nav)
	}
	v, err := s.Evaluate(ctx, "1+1")
	if err != nil || v != float64(2) {
		t.Fatalf("Evaluate = %v err=%v", v, err)
	}
	if _, err := s.Evaluate(ctx, "throw"); err == nil || !strings.Contains(err.Error(), "boom") {
		t.Fatalf("expected exception error, got %v", err)
	}
	snap, err := s.Snapshot(ctx)
	if err != nil || snap.Text != "Hello world" || snap.Title != "Example Domain" {
		t.Fatalf("Snapshot = %+v err=%v", snap, err)
	}
	png, err := s.Screenshot(ctx)
	if err != nil || string(png) != "PNGDATA" {
		t.Fatalf("Screenshot = %q err=%v", string(png), err)
	}

	// Interception hook: mock matching request -> Fetch.fulfillRequest.
	hook, err := NewRuleHook([]Rule{{
		URLRegex: "example\\.com/api", Phase: "request", Action: "mock",
		StatusCode: 201, ResponseBody: "mocked-body",
	}})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetHook(ctx, hook); err != nil {
		t.Fatalf("SetHook: %v", err)
	}
	if !stub.hasCall("Fetch.enable") {
		t.Fatal("SetHook should enable Fetch domain")
	}
	stub.Emit("Fetch.requestPaused", map[string]any{
		"requestId": "req-1",
		"request": map[string]any{
			"url": "https://example.com/api/users", "method": "GET",
			"headers": map[string]string{"X-Test": "1"},
		},
		"resourceType": "Fetch",
	})
	call := stub.waitCall(t, "Fetch.fulfillRequest")
	if got := int(call.Params["responseCode"].(float64)); got != 201 {
		t.Fatalf("fulfill responseCode = %d, params=%v", got, call.Params)
	}
	wantBody := base64.StdEncoding.EncodeToString([]byte("mocked-body"))
	if call.Params["body"] != wantBody {
		t.Fatalf("fulfill body = %v, want %s", call.Params["body"], wantBody)
	}
	// Non-matching request should continue unchanged.
	stub.Emit("Fetch.requestPaused", map[string]any{
		"requestId": "req-2",
		"request": map[string]any{
			"url": "https://other.example.org/", "method": "GET",
		},
		"resourceType": "Document",
	})
	cont := stub.waitCall(t, "Fetch.continueRequest")
	if cont.Params["requestId"] != "req-2" {
		t.Fatalf("continue requestId = %v", cont.Params["requestId"])
	}

	// Close saves cookies, kills the process and removes the ephemeral dir.
	pid := s.Info().PID
	if err := mgr.CloseSession(s.ID()); err != nil {
		t.Fatalf("CloseSession: %v", err)
	}
	if _, ok := mgr.GetSession(s.ID()); ok {
		t.Fatal("closed session still registered")
	}
	if !stub.hasCall("Network.getAllCookies") {
		t.Fatal("cookie save not attempted on close")
	}
	if _, err := os.Stat(filepath.Join(cookieDir, "stealth-prof_task_1.json")); err != nil {
		t.Fatalf("cookie file missing: %v", err)
	}
	if _, err := os.Stat(info.UserDataDir); !os.IsNotExist(err) {
		t.Fatalf("ephemeral user-data-dir should be removed, err=%v", err)
	}
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if err := syscall.Kill(pid, 0); err != nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err := syscall.Kill(pid, 0); err == nil {
		t.Fatalf("browser process %d still alive after close", pid)
	}
}

func TestManagerPersistentStorageAndReaper(t *testing.T) {
	ctx := context.Background()
	script := writeFakeBinary(t, "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo Fake 1; exit 0; fi\nsleep 30\n")
	store := NewMemoryStore()
	storage := t.TempDir()
	if _, err := store.UpsertProfile(ctx, Profile{
		Name: "persist", Binary: script, BrowserType: "normal",
		StorageDir: storage, ProxyMode: "direct", Enabled: true,
	}); err != nil {
		t.Fatal(err)
	}
	mgr := NewManager(Options{
		DataDir:    t.TempDir(),
		Store:      store,
		Getenv:     func(string) string { return "" },
		CDPFactory: func(context.Context, string) (CDP, error) { return newStubCDP(), nil },
	}, store)
	defer mgr.Close()
	s, err := mgr.CreateSession(ctx, CreateSessionRequest{Profile: "persist", TaskID: "task-9"})
	if err != nil {
		t.Fatal(err)
	}
	dir := s.Info().UserDataDir
	if !strings.Contains(dir, filepath.Join("persist", "task-9")) {
		t.Fatalf("persistent dir not scoped by profile/task: %s", dir)
	}
	// Session timeout reaping.
	s.stateMu.Lock()
	s.createdAt = time.Now().Add(-2 * time.Hour)
	s.stateMu.Unlock()
	mgr.reapOnce()
	if _, ok := mgr.GetSession(s.ID()); ok {
		t.Fatal("stale session should have been reaped")
	}
	if _, err := os.Stat(dir); err != nil {
		t.Fatalf("persistent user-data-dir should survive close: %v", err)
	}
}

func TestRuleHookDecisions(t *testing.T) {
	hook, err := NewRuleHook([]Rule{
		{URLRegex: "blocked\\.test", Phase: "request", Action: "block"},
		{URLRegex: "rewrite\\.test", Phase: "request", Action: "rewrite_url", RewriteURL: "https://new.test/", RewriteMethod: "POST", PostData: "x=1"},
		{URLRegex: "resp\\.test", Phase: "response", Action: "mock", StatusCode: 418, ResponseBody: "teapot"},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	d, _ := hook.OnRequest(ctx, RequestEvent{URL: "https://blocked.test/a", Method: "GET"})
	if d.Action != ActionAbort {
		t.Fatalf("block decision = %+v", d)
	}
	d, _ = hook.OnRequest(ctx, RequestEvent{URL: "https://rewrite.test/", Method: "GET"})
	if d.Action != ActionContinue || d.URL != "https://new.test/" || d.Method != "POST" || d.PostData != "x=1" {
		t.Fatalf("rewrite decision = %+v", d)
	}
	d, _ = hook.OnRequest(ctx, RequestEvent{URL: "https://resp.test/", Method: "GET"})
	if d.Action != ActionContinue {
		t.Fatalf("response rule should not fire in request phase: %+v", d)
	}
	d, _ = hook.OnResponse(ctx, ResponseEvent{URL: "https://resp.test/", Method: "GET", Status: 200})
	if d.Action != ActionFulfill || d.StatusCode != 418 || d.ResponseBody != "teapot" {
		t.Fatalf("response mock decision = %+v", d)
	}
	if _, err := NewRuleHook([]Rule{{URLRegex: "["}}); err == nil {
		t.Fatal("expected invalid regex error")
	}
}
