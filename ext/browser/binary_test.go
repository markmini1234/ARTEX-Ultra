package browser

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const fakeBrowserScript = `#!/bin/sh
if [ "$1" = "--version" ]; then
  echo "FakeChrome 123.0.4567.89"
  exit 0
fi
if [ -n "$FAKE_BROWSER_ARGV" ]; then
  printf '%s\n' "$@" > "$FAKE_BROWSER_ARGV"
fi
sleep 30
`

func writeFakeBinary(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "fake-browser.sh")
	if err := os.WriteFile(p, []byte(content), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestResolveBinaryPrecedenceAndProbe(t *testing.T) {
	script := writeFakeBinary(t, fakeBrowserScript)
	info := ProbeBinary(context.Background(), script, false, nil)
	if !info.Found || !info.Healthy || info.Version != "FakeChrome 123.0.4567.89" {
		t.Fatalf("unexpected probe: %+v", info)
	}
	// Profile binary beats env.
	env := func(k string) string {
		if k == BinaryEnvKey {
			return "/nonexistent/env-browser"
		}
		return ""
	}
	p := &Profile{Name: "p", Binary: script, BrowserType: "normal"}
	got, stealth, err := ResolveBinary(p, env)
	if err != nil || got != script || stealth {
		t.Fatalf("profile binary resolve = %q stealth=%v err=%v", got, stealth, err)
	}
	// Env used when profile has no binary.
	got, _, err = ResolveBinary(&Profile{Name: "p"}, func(k string) string {
		if k == BinaryEnvKey {
			return script
		}
		return ""
	})
	if err != nil || got != script {
		t.Fatalf("env binary resolve = %q err=%v", got, err)
	}
	// Stealth type triggers stealth flag.
	_, stealth, err = ResolveBinary(&Profile{Name: "p", Binary: script, BrowserType: "stealth"}, env)
	if err != nil || !stealth {
		t.Fatalf("stealth resolve = %v err=%v", stealth, err)
	}
	// Missing explicit binary errors.
	if _, _, err := ResolveBinary(&Profile{Name: "p", Binary: "/definitely/missing"}, env); err == nil {
		t.Fatal("expected error for missing binary")
	}
}

func TestBuildArgsNormalStealthAndProxy(t *testing.T) {
	p := Profile{
		Name:           "worker",
		BrowserType:    "normal",
		UserAgent:      "Mozilla/5.0 Test",
		ViewportWidth:  1440,
		ViewportHeight: 900,
		Locale:         "pt-BR",
		Timezone:       "America/Sao_Paulo",
		ProxyMode:      "direct",
		Enabled:        true,
	}
	p.Normalize()
	args := strings.Join(BuildArgs(p, LaunchOptions{
		UserDataDir: "/tmp/ud",
		DebugPort:   9222,
		ProxyURL:    "http://127.0.0.1:8788",
		HasCACert:   true,
		Headless:    true,
	}), " ")
	for _, want := range []string{
		"--headless=new",
		"--remote-debugging-port=9222",
		"--user-data-dir=/tmp/ud",
		"--window-size=1440,900",
		"--user-agent=Mozilla/5.0 Test",
		"--lang=pt-BR",
		"--proxy-server=http://127.0.0.1:8788",
		"--ignore-certificate-errors",
	} {
		if !strings.Contains(args, want) {
			t.Fatalf("normal args missing %q: %s", want, args)
		}
	}
	if strings.Contains(args, "AutomationControlled") {
		t.Fatalf("normal args should not include stealth flags: %s", args)
	}

	p.BrowserType = "stealth"
	p.StealthFlags = []string{"disable-infobars", "--foo-bar"}
	args = strings.Join(BuildArgs(p, LaunchOptions{UserDataDir: "/tmp/ud2", DebugPort: 9223, Headless: true}), " ")
	for _, want := range []string{
		"--disable-blink-features=AutomationControlled",
		"--disable-infobars",
		"--foo-bar",
	} {
		if !strings.Contains(args, want) {
			t.Fatalf("stealth args missing %q: %s", want, args)
		}
	}
	if script := StealthScript(p); !strings.Contains(script, "webdriver") || !strings.Contains(script, "HTMLCanvasElement") {
		t.Fatalf("stealth script missing fingerprint patches: %s", script)
	}
	// Stealth script disabled for normal profile without fingerprint options.
	if script := StealthScript(Profile{Name: "n", BrowserType: "normal", Fingerprint: map[string]any{}}); script != "" {
		t.Fatalf("normal profile should have empty stealth script, got %q", script)
	}
}

func TestListBinariesIncludesEnvDefaultsAndProfiles(t *testing.T) {
	script := writeFakeBinary(t, fakeBrowserScript)
	profiles := []Profile{{Name: "stealth-prof", Binary: script, BrowserType: "stealth"}}
	list := ListBinaries(context.Background(), profiles, func(k string) string {
		if k == BinaryEnvKey {
			return script
		}
		return ""
	})
	foundEnv, foundProfile := false, false
	for _, b := range list {
		if b.Source == "env" && b.Healthy && b.Version == "FakeChrome 123.0.4567.89" {
			foundEnv = true
		}
		if b.Source == "profile" && b.Label == "stealth-prof" && b.Healthy && b.Stealth {
			foundProfile = true
		}
	}
	if !foundEnv || !foundProfile {
		t.Fatalf("missing env/profile binary entries: %+v", list)
	}
}
