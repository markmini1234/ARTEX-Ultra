package browser

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// BinaryEnvKey overrides the browser binary globally.
const BinaryEnvKey = "ARTEX_BROWSER_BIN"

// DefaultBinaries is the search order for normal Chrome/Chromium binaries.
var DefaultBinaries = []string{
	"chromium",
	"chromium-browser",
	"google-chrome",
	"google-chrome-stable",
	"chrome",
	"google-chrome-beta",
	"microsoft-edge",
}

// StealthBinaries is the preferred search order for stealth builds.
var StealthBinaries = []string{
	"cloakbrowser",
	"cloakbrowser-stable",
	"patched-chromium",
	"undetected-chromium",
	"chromium",
	"google-chrome",
}

func envLookup(getenv func(string) string, key string) string {
	if getenv != nil {
		return strings.TrimSpace(getenv(key))
	}
	return strings.TrimSpace(os.Getenv(key))
}

// ResolveBinary picks the browser binary for a profile. Precedence:
// profile.Binary > ARTEX_BROWSER_BIN > built-in candidates.
func ResolveBinary(profile *Profile, getenv func(string) string) (path string, stealth bool, err error) {
	browserType := "normal"
	var binary string
	if profile != nil {
		browserType = profile.BrowserType
		binary = strings.TrimSpace(profile.Binary)
	}
	stealth = browserType == "stealth"
	if binary == "" {
		if v := envLookup(getenv, BinaryEnvKey); v != "" {
			return checkBinary(v, stealth)
		}
		candidates := DefaultBinaries
		if stealth {
			candidates = StealthBinaries
		}
		for _, c := range candidates {
			if p, _, e := checkBinary(c, stealth); e == nil {
				return p, isStealthBinary(p, stealth), nil
			}
		}
		return "", stealth, fmt.Errorf("browser: no browser binary found (set %s or profile.binary)", BinaryEnvKey)
	}
	p, _, e := checkBinary(binary, stealth)
	if e != nil {
		return "", stealth, e
	}
	return p, isStealthBinary(p, stealth), nil
}

func isStealthBinary(path string, requested bool) bool {
	if requested {
		return true
	}
	base := strings.ToLower(filepath.Base(path))
	for _, needle := range []string{"cloak", "stealth", "patched", "undetected"} {
		if strings.Contains(base, needle) {
			return true
		}
	}
	return false
}

func checkBinary(binary string, stealth bool) (string, bool, error) {
	path := binary
	if !strings.ContainsAny(binary, `/\`) {
		found, err := exec.LookPath(binary)
		if err != nil {
			return "", stealth, fmt.Errorf("browser: binary %q not found in PATH: %w", binary, err)
		}
		path = found
	}
	info, err := os.Stat(path)
	if err != nil {
		return "", stealth, fmt.Errorf("browser: binary %q: %w", binary, err)
	}
	if info.IsDir() {
		return "", stealth, fmt.Errorf("browser: binary %q is a directory", binary)
	}
	return path, stealth, nil
}

// ProbeBinary checks that the binary exists and runs `--version` within timeout.
func ProbeBinary(ctx context.Context, binary string, stealth bool, getenv func(string) string) BinaryInfo {
	info := BinaryInfo{Path: binary, Stealth: stealth}
	if binary == "" {
		info.Error = "empty binary"
		return info
	}
	resolved, _, err := checkBinary(binary, stealth)
	if err != nil {
		info.Error = err.Error()
		return info
	}
	info.Path = resolved
	info.Found = true
	info.Stealth = isStealthBinary(resolved, stealth)

	runCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(runCtx, resolved, "--version")
	cmd.WaitDelay = time.Second
	out, err := cmd.CombinedOutput()
	version := firstNonEmptyLine(string(out))
	if err != nil {
		info.Error = strings.TrimSpace(err.Error())
		if version != "" {
			info.Error += ": " + version
		}
		return info
	}
	info.Healthy = true
	info.Version = version
	return info
}

func firstNonEmptyLine(s string) string {
	for _, line := range strings.Split(s, "\n") {
		if line = strings.TrimSpace(line); line != "" {
			return line
		}
	}
	return ""
}

// ListBinaries reports health for the global env binary, default candidates
// and any binary configured on persisted profiles.
func ListBinaries(ctx context.Context, profiles []Profile, getenv func(string) string) []BinaryInfo {
	out := []BinaryInfo{}
	seen := map[string]bool{}
	add := func(info BinaryInfo) {
		key := info.Source + "|" + info.Label + "|" + info.Path + "|" + info.Error
		if seen[key] {
			return
		}
		seen[key] = true
		out = append(out, info)
	}
	if envBin := envLookup(getenv, BinaryEnvKey); envBin != "" {
		info := ProbeBinary(ctx, envBin, false, getenv)
		info.Source = "env"
		info.Label = BinaryEnvKey
		add(info)
	}
	for _, c := range DefaultBinaries {
		info := ProbeBinary(ctx, c, false, getenv)
		info.Source = "default"
		info.Label = c
		add(info)
	}
	for _, c := range StealthBinaries {
		if contains(DefaultBinaries, c) {
			continue
		}
		info := ProbeBinary(ctx, c, true, getenv)
		info.Source = "default"
		info.Label = c
		add(info)
	}
	for _, p := range profiles {
		if strings.TrimSpace(p.Binary) == "" {
			continue
		}
		info := ProbeBinary(ctx, p.Binary, p.BrowserType == "stealth", getenv)
		info.Source = "profile"
		info.Label = p.Name
		add(info)
	}
	return out
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

// LaunchOptions are resolved per-session parameters used to build browser argv.
type LaunchOptions struct {
	UserDataDir string
	DebugPort   int
	ProxyURL    string
	HasCACert   bool
	Headless    bool
	NoSandbox   bool
}

// BuildArgs builds the Chrome/Chromium command-line arguments for a profile.
func BuildArgs(profile Profile, opts LaunchOptions) []string {
	profile.Normalize()
	w, h := profile.ViewportWidth, profile.ViewportHeight
	args := []string{
		"--remote-debugging-address=127.0.0.1",
		fmt.Sprintf("--remote-debugging-port=%d", opts.DebugPort),
	}
	if opts.Headless {
		args = append(args, "--headless=new")
	}
	if opts.UserDataDir != "" {
		args = append(args, "--user-data-dir="+opts.UserDataDir)
	}
	args = append(args,
		"--no-first-run",
		"--no-default-browser-check",
		"--disable-dev-shm-usage",
		"--disable-gpu",
		"--disable-background-networking",
		"--disable-component-update",
		"--disable-default-apps",
		"--disable-extensions",
		"--disable-sync",
		"--metrics-recording-only",
		"--password-store=basic",
		"--use-mock-keychain",
		"--mute-audio",
		fmt.Sprintf("--window-size=%d,%d", w, h),
	)
	if profile.UserAgent != "" {
		args = append(args, "--user-agent="+profile.UserAgent)
	}
	if profile.Locale != "" {
		args = append(args, "--lang="+profile.Locale)
	}
	if opts.ProxyURL != "" {
		args = append(args, "--proxy-server="+opts.ProxyURL)
		// Keep CDP/loopback out of the proxy so the driver can talk to Chrome.
		args = append(args, "--proxy-bypass-list=localhost;127.0.0.1")
		if opts.HasCACert {
			// The ARTEX recording proxy re-signs TLS with its own CA; Chrome
			// cannot import a CA headlessly without NSS setup, so trust it here.
			args = append(args, "--ignore-certificate-errors")
		}
	}
	if opts.NoSandbox {
		args = append(args, "--no-sandbox")
	}
	if profile.BrowserType == "stealth" {
		args = append(args,
			"--disable-blink-features=AutomationControlled",
			"--disable-features=AutomationControlled,Translate,BackForwardCache",
			"--disable-infobars",
			"--disable-session-crashed-bubble",
			"--no-service-autorun",
			"--disable-search-engine-choice-screen",
		)
	}
	for _, f := range profile.StealthFlags {
		f = strings.TrimSpace(f)
		if f == "" {
			continue
		}
		if !strings.HasPrefix(f, "-") {
			f = "--" + f
		}
		args = append(args, f)
	}
	args = append(args, profile.ExtraArgs...)
	args = append(args, "about:blank")
	return args
}

// StealthScript returns JS injected at document start for stealth/normal
// profiles with fingerprint overrides enabled.
func StealthScript(profile Profile) string {
	if profile.BrowserType != "stealth" && len(profile.Fingerprint) == 0 {
		return ""
	}
	webdriver := true
	canvas := true
	webgl := true
	languages := true
	plugins := true
	if v, ok := profile.Fingerprint["webdriver"].(bool); ok {
		webdriver = v
	}
	if v, ok := profile.Fingerprint["canvas"].(bool); ok {
		canvas = v
	}
	if v, ok := profile.Fingerprint["webgl"].(bool); ok {
		webgl = v
	}
	if v, ok := profile.Fingerprint["languages"].(bool); ok {
		languages = v
	}
	if v, ok := profile.Fingerprint["plugins"].(bool); ok {
		plugins = v
	}
	var b strings.Builder
	b.WriteString("(() => {\n")
	if webdriver {
		b.WriteString("  try { Object.defineProperty(navigator, 'webdriver', {get: () => undefined}); } catch (e) {}\n")
	}
	if languages && profile.Locale != "" {
		fmt.Fprintf(&b, "  try { Object.defineProperty(navigator, 'languages', {get: () => [%q]}); } catch (e) {}\n", profile.Locale)
	}
	if plugins {
		b.WriteString("  try { Object.defineProperty(navigator, 'plugins', {get: () => [1,2,3,4,5]}); } catch (e) {}\n")
	}
	if canvas {
		b.WriteString(`  try {
    const toDataURL = HTMLCanvasElement.prototype.toDataURL;
    HTMLCanvasElement.prototype.toDataURL = function(...args) {
      const ctx = this.getContext('2d');
      if (ctx) { const img = ctx.getImageData(0, 0, 1, 1); img.data[0] = img.data[0] ^ 1; ctx.putImageData(img, 0, 0); }
      return toDataURL.apply(this, args);
    };
  } catch (e) {}
`)
	}
	if webgl {
		b.WriteString(`  try {
    const getParameter = WebGLRenderingContext.prototype.getParameter;
    WebGLRenderingContext.prototype.getParameter = function(p) {
      if (p === 37445) { return 'Google Inc.'; }
      if (p === 37446) { return 'ANGLE (Google, Vulkan 1.3.0)'; }
      return getParameter.apply(this, arguments);
    };
  } catch (e) {}
`)
	}
	b.WriteString("})();\n")
	return b.String()
}

// ResolveProxyURL validates a proxy reference that may be either a full URL
// (http/https/socks5) or a name to be resolved by a ProxyResolver.
func ResolveProxyURL(ref string) (string, error) {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return "", errors.New("browser: empty proxy ref")
	}
	if strings.HasPrefix(ref, "http://") || strings.HasPrefix(ref, "https://") || strings.HasPrefix(ref, "socks5://") {
		rest := ref[strings.Index(ref, "://")+3:]
		if rest == "" || strings.HasPrefix(rest, "/") {
			return "", fmt.Errorf("browser: invalid proxy url %q", ref)
		}
		return ref, nil
	}
	return "", fmt.Errorf("browser: proxy ref %q is not a URL and no resolver resolved it", ref)
}
