package executor

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const fakeCLI = `#!/bin/sh
if [ "$1" = "--version" ]; then
  echo "fake-harness 1.0.0"
  exit 0
fi
if [ -n "$ARTEX_EXT_STDIN_CAPTURE" ]; then
  cat > "$ARTEX_EXT_STDIN_CAPTURE"
fi
if [ -n "$ARTEX_EXT_ARGV_CAPTURE" ]; then
  printf '%s\n' "$@" > "$ARTEX_EXT_ARGV_CAPTURE"
fi
if [ -n "$ARTEX_EXT_HEALTH_FAIL" ]; then
  exit 1
fi
echo '{"type":"assistant","message":{"role":"assistant","content":[{"type":"text","text":"working on intent"}]}}'
echo '{"type":"submit","summary":"session done","facts":[{"kind":"endpoint","title":"/login","content":"POST /login exists"}],"intents":[{"title":"test IDOR","priority":7}],"findings":[{"title":"Reflected XSS","severity":"high","target":"example.com","endpoint":"/search"}]}'
`

func writeScript(t *testing.T, content string) string {
	t.Helper()
	dir := t.TempDir()
	p := filepath.Join(dir, "fake-cli.sh")
	if err := os.WriteFile(p, []byte(content), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestAllAdaptersRunWithFakeCLI(t *testing.T) {
	script := writeScript(t, fakeCLI)
	for _, name := range AdapterNames() {
		t.Run(name, func(t *testing.T) {
			adapter, err := NewAdapter(name, Options{Binary: script, Timeout: 5 * time.Second})
			if err != nil {
				t.Fatal(err)
			}
			if adapter.Name() != name {
				t.Fatalf("adapter name = %q, want %q", adapter.Name(), name)
			}
			work := t.TempDir()
			stdinCap := filepath.Join(work, "stdin.txt")
			argvCap := filepath.Join(work, "argv.txt")
			spec := SessionSpec{
				SessionID:     "sess-" + name,
				TaskID:        "task-1",
				IntentID:      "intent-1",
				Profile:       "profile-" + name,
				GraphSnapshot: "nodes:\n  - id: n1\n    secret_marker: GRAPH_SECRET_ABC\n",
				Brief:         "Check /login for auth bypass. BRIEF_SECRET_XYZ",
				Context:       "target example.com",
				Scope:         []string{"example.com", "*.example.com"},
				Proxy:         "http://127.0.0.1:8080",
				Timeout:       5 * time.Second,
				WorkDir:       work,
				Env: map[string]string{
					"ARTEX_EXT_STDIN_CAPTURE": stdinCap,
					"ARTEX_EXT_ARGV_CAPTURE":  argvCap,
				},
				Credentials: map[string]string{"api_token": "CRED_SECRET_123"},
				ExtraArgs:   []string{"--extra-flag"},
			}
			res, err := adapter.Run(context.Background(), spec)
			if err != nil {
				t.Fatalf("Run: %v (stderr=%s)", err, res.Stderr)
			}
			if res.SessionID != spec.SessionID || res.Adapter != name {
				t.Fatalf("unexpected result identity: %+v", res)
			}
			if res.ExitCode != 0 || res.TimedOut {
				t.Fatalf("exit=%d timedOut=%v", res.ExitCode, res.TimedOut)
			}
			if len(res.Facts) != 1 || res.Facts[0].Title != "/login" {
				t.Fatalf("facts = %+v", res.Facts)
			}
			if len(res.Intents) != 1 || res.Intents[0].Title != "test IDOR" || res.Intents[0].Priority != 7 {
				t.Fatalf("intents = %+v", res.Intents)
			}
			if len(res.Findings) != 1 || res.Findings[0].Severity != "high" || res.Findings[0].Endpoint != "/search" {
				t.Fatalf("findings = %+v", res.Findings)
			}
			if res.Summary != "session done" {
				t.Fatalf("summary = %q", res.Summary)
			}
			if len(res.Transcript) == 0 || !strings.Contains(res.Transcript[0].Content, "working on intent") {
				t.Fatalf("transcript = %+v", res.Transcript)
			}

			// Graph snapshot must be written to workdir and referenced by path.
			graphPath := filepath.Join(work, "graph.yaml")
			data, err := os.ReadFile(graphPath)
			if err != nil || !strings.Contains(string(data), "GRAPH_SECRET_ABC") {
				t.Fatalf("graph file missing content: err=%v data=%q", err, string(data))
			}
			if res.GraphFile != graphPath {
				t.Fatalf("result graph file = %q, want %q", res.GraphFile, graphPath)
			}

			// Stdin prompt contains brief/context and graph path, never creds.
			stdinBytes, err := os.ReadFile(stdinCap)
			if err != nil {
				t.Fatal(err)
			}
			stdin := string(stdinBytes)
			if !strings.Contains(stdin, "BRIEF_SECRET_XYZ") || !strings.Contains(stdin, "target example.com") {
				t.Fatalf("stdin missing brief/context: %s", stdin)
			}
			if !strings.Contains(stdin, graphPath) {
				t.Fatalf("stdin missing graph path: %s", stdin)
			}
			if strings.Contains(stdin, "CRED_SECRET_123") {
				t.Fatal("credentials leaked into prompt/stdin")
			}

			// Graph snapshot + brief never on argv; creds never on argv.
			argvBytes, err := os.ReadFile(argvCap)
			if err != nil {
				t.Fatal(err)
			}
			argv := string(argvBytes)
			for _, forbidden := range []string{"GRAPH_SECRET_ABC", "BRIEF_SECRET_XYZ", "CRED_SECRET_123"} {
				if strings.Contains(argv, forbidden) {
					t.Fatalf("secret/snapshot leaked into argv: %q in %s", forbidden, argv)
				}
			}
			if !strings.Contains(argv, "--extra-flag") {
				t.Fatalf("extra args not passed: %s", argv)
			}
		})
	}
}

func TestAdapterHealth(t *testing.T) {
	script := writeScript(t, fakeCLI)
	for _, name := range AdapterNames() {
		adapter, err := NewAdapter(name, Options{Binary: script})
		if err != nil {
			t.Fatal(err)
		}
		if err := adapter.Health(context.Background()); err != nil {
			t.Fatalf("%s health: %v", name, err)
		}
	}
	// Missing binary fails health.
	bad, _ := NewAdapter("codex", Options{Binary: "/nonexistent/artex-fake-cli"})
	if err := bad.Health(context.Background()); err == nil {
		t.Fatal("expected health failure for missing binary")
	}
}

func TestAdapterTimeout(t *testing.T) {
	script := writeScript(t, "#!/bin/sh\nsleep 5\n")
	adapter, err := NewAdapter("claudecode", Options{Binary: script, Timeout: 120 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	res, err := adapter.Run(context.Background(), SessionSpec{
		SessionID: "timeout-sess",
		Brief:     "hang",
		WorkDir:   t.TempDir(),
	})
	if !errors.Is(err, ErrTimeout) {
		t.Fatalf("expected ErrTimeout, got %v", err)
	}
	if !res.TimedOut {
		t.Fatal("result should be marked timed out")
	}
	if time.Since(start) > 3*time.Second {
		t.Fatalf("timeout took too long: %s", time.Since(start))
	}
}

func TestAdapterAlreadyCanceledContext(t *testing.T) {
	script := writeScript(t, fakeCLI)
	adapter, _ := NewAdapter("pi", Options{Binary: script})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := adapter.Run(ctx, SessionSpec{SessionID: "cancel", WorkDir: t.TempDir()})
	if err == nil {
		t.Fatal("expected error with canceled context")
	}
}

func TestParseOutputJSONL(t *testing.T) {
	raw := strings.Join([]string{
		`{"type":"system","subtype":"init","session_id":"remote-1"}`,
		`{"type":"assistant","message":{"role":"assistant","content":[{"type":"text","text":"hello"}]}}`,
		`{"type":"fact","title":"asset","content":"sub.example.com"}`,
		`{"type":"intent","title":"probe /admin","priority":3}`,
		`{"type":"finding","title":"SQLi","severity":"critical"}`,
		`{"type":"submit","summary":"ok","facts":[{"title":"f2"}],"intents":[{"title":"i2"}],"findings":[{"title":"x2"}]}`,
	}, "\n")
	out := ParseOutput([]byte(raw))
	if out.SessionID != "remote-1" {
		t.Fatalf("session id = %q", out.SessionID)
	}
	if len(out.Facts) != 2 || len(out.Intents) != 2 || len(out.Findings) != 2 {
		t.Fatalf("counts facts=%d intents=%d findings=%d", len(out.Facts), len(out.Intents), len(out.Findings))
	}
	if out.Summary != "ok" {
		t.Fatalf("summary = %q", out.Summary)
	}
	if len(out.Transcript) == 0 || out.Transcript[0].Content != "hello" {
		t.Fatalf("transcript = %+v", out.Transcript)
	}
}

func TestParseOutputSingleJSONAndPlainText(t *testing.T) {
	pretty := `{
  "type": "submit",
  "session_id": "s-json",
  "facts": [{"title": "one"}],
  "findings": [{"title": "two", "severity": "low"}]
}`
	out := ParseOutput([]byte(pretty))
	if out.SessionID != "s-json" || len(out.Facts) != 1 || len(out.Findings) != 1 {
		t.Fatalf("pretty json parse failed: %+v", out)
	}
	out = ParseOutput([]byte("plain line one\nplain line two\n"))
	if len(out.Transcript) != 2 || out.Transcript[0].Content != "plain line one" {
		t.Fatalf("plain text fallback failed: %+v", out)
	}
}

func TestDecodeSubmit(t *testing.T) {
	body := map[string]any{
		"type":       "submit",
		"session_id": "sess-42",
		"summary":    "done",
		"facts":      []any{map[string]any{"title": "fact1"}},
		"intents":    []any{map[string]any{"title": "intent1"}},
		"findings":   []any{map[string]any{"title": "finding1", "severity": "medium"}},
	}
	b, _ := json.Marshal(body)
	p, err := DecodeSubmit(b)
	if err != nil {
		t.Fatal(err)
	}
	if p.SessionID != "sess-42" || len(p.Facts) != 1 || len(p.Intents) != 1 || len(p.Findings) != 1 {
		t.Fatalf("unexpected payload: %+v", p)
	}
}

func TestContainerBuildCommandIsolation(t *testing.T) {
	cfg := ContainerConfig{
		Image:           "artex-ext-executor:test",
		NetworkMode:     "artex-egress",
		ContainerBinary: "/usr/local/bin/claude",
	}
	req := RunRequest{
		Binary: "/host/should/not/appear",
		Args:   []string{"-p", "--output-format", "stream-json"},
		Dir:    "/tmp/session-work",
		Env:    []string{"HTTP_PROXY=http://proxy:8080", "ARTEX_EXT_GRAPH_FILE=/work/graph.yaml", "SECRET_TOKEN=super-secret-value"},
	}
	bin, args := cfg.BuildCommand(req)
	if bin != "docker" {
		t.Fatalf("docker binary = %q", bin)
	}
	joined := strings.Join(args, " ")
	for _, want := range []string{
		"run", "--rm", "-i",
		"--network artex-egress",
		"--read-only",
		"--cap-drop ALL",
		"--security-opt no-new-privileges:true",
		"--tmpfs /tmp:rw,noexec,nosuid,size=64m",
		"--mount type=bind,source=/tmp/session-work,target=/work,rw",
		"-w /work",
		"artex-ext-executor:test",
		"/usr/local/bin/claude",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("docker args missing %q: %s", want, joined)
		}
	}
	if strings.Contains(joined, "docker.sock") {
		t.Fatalf("docker args must never mount docker.sock: %s", joined)
	}
	if strings.Contains(joined, "super-secret-value") {
		t.Fatalf("secret env value leaked to argv: %s", joined)
	}
	if !strings.Contains(joined, "-e HTTP_PROXY") || !strings.Contains(joined, "-e SECRET_TOKEN") {
		t.Fatalf("env keys not passed via -e KEY: %s", joined)
	}
	if strings.Contains(joined, "/host/should/not/appear") {
		t.Fatalf("host binary path leaked into container command: %s", joined)
	}
	// Default network is none and the execution path is a stub unless enabled.
	bin2, args2 := ContainerConfig{}.BuildCommand(req)
	if bin2 != "docker" || !strings.Contains(strings.Join(args2, " "), "--network none") {
		t.Fatalf("default network should be none: %v", args2)
	}
	if _, err := (ContainerConfig{}).Run(context.Background(), req); !errors.Is(err, ErrContainerExecutionDisabled) {
		t.Fatalf("expected stub error, got %v", err)
	}
}

func TestModuleHandlersValidation(t *testing.T) {
	m := NewModule(Options{})
	if got := len(m.Routes()); got != 4 {
		t.Fatalf("expected 4 routes, got %d", got)
	}
	// GET adapters works without DB.
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/api/ext/executors/adapters", nil)
	m.handleListAdapters(rec, req)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "claudecode") {
		t.Fatalf("adapters response: %d %s", rec.Code, rec.Body.String())
	}
	// POST validation errors.
	for _, tc := range []struct {
		body string
		code int
	}{
		{`{bad`, http.StatusBadRequest},
		{`{"adapter":"codex"}`, http.StatusBadRequest},
		{`{"name":"p1","adapter":"nope"}`, http.StatusBadRequest},
		{`{"name":"p1","adapter":"codex"}`, http.StatusServiceUnavailable},
	} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest("POST", "/api/ext/executors/profiles", strings.NewReader(tc.body))
		m.handleUpsertProfile(rec, req)
		if rec.Code != tc.code {
			t.Fatalf("body %s: code=%d want %d (%s)", tc.body, rec.Code, tc.code, rec.Body.String())
		}
	}
	// GET profiles without DB initialized -> 503.
	rec = httptest.NewRecorder()
	m.handleListProfiles(rec, httptest.NewRequest("GET", "/api/ext/executors/profiles", nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("profiles without store code=%d", rec.Code)
	}
}
