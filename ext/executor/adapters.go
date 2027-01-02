package executor

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// Adapter is the contract every external harness implements (CAIRN pattern).
type Adapter interface {
	Name() string
	Health(ctx context.Context) error
	Run(ctx context.Context, spec SessionSpec) (SessionResult, error)
}

// Options configures a CLI adapter. Zero value uses the upstream CLI defaults.
type Options struct {
	Binary     string
	Args       []string // nil = adapter default args
	ExtraArgs  []string
	HealthArgs []string // nil = {"--version"}
	Runner     Runner
	Timeout    time.Duration
	Container  *ContainerConfig
	Env        []string // extra KEY=VALUE env for every run
}

const defaultSessionTimeout = 10 * time.Minute

// AdapterNames lists the built-in adapters.
func AdapterNames() []string {
	return []string{"claudecode", "codex", "pi", "opencode"}
}

// NewAdapter constructs one built-in adapter by name.
func NewAdapter(name string, opts Options) (Adapter, error) {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "claudecode", "claude-code", "claude":
		return newCLIAdapter("claudecode", "ARTEX_EXT_CLAUDE_BIN", "claude",
			[]string{"-p", "--output-format", "stream-json", "--verbose", "--dangerously-skip-permissions"},
			nil, "--model", opts), nil
	case "codex":
		return newCLIAdapter("codex", "ARTEX_EXT_CODEX_BIN", "codex",
			[]string{"exec", "--json", "--skip-git-repo-check", "-"},
			nil, "-m", opts), nil
	case "pi":
		return newCLIAdapter("pi", "ARTEX_EXT_PI_BIN", "pi",
			[]string{"-p", "--mode", "json"},
			nil, "--model", opts), nil
	case "opencode":
		return newCLIAdapter("opencode", "ARTEX_EXT_OPENCODE_BIN", "opencode",
			[]string{"run", "--format", "json"},
			nil, "-m", opts), nil
	default:
		return nil, fmt.Errorf("executor: unknown adapter %q", name)
	}
}

// Registry maps adapter names to implementations.
type Registry struct {
	mu       sync.RWMutex
	adapters map[string]Adapter
}

// NewRegistry returns an empty adapter registry.
func NewRegistry() *Registry {
	return &Registry{adapters: map[string]Adapter{}}
}

// Register adds/replaces an adapter by lower-cased name.
func (r *Registry) Register(a Adapter) error {
	if a == nil {
		return errors.New("executor: nil adapter")
	}
	name := strings.ToLower(strings.TrimSpace(a.Name()))
	if name == "" {
		return errors.New("executor: adapter with empty name")
	}
	r.mu.Lock()
	r.adapters[name] = a
	r.mu.Unlock()
	return nil
}

// Get returns an adapter by name.
func (r *Registry) Get(name string) (Adapter, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	a, ok := r.adapters[strings.ToLower(strings.TrimSpace(name))]
	return a, ok
}

// Names lists registered adapter names sorted.
func (r *Registry) Names() []string {
	r.mu.RLock()
	out := make([]string, 0, len(r.adapters))
	for n := range r.adapters {
		out = append(out, n)
	}
	r.mu.RUnlock()
	sort.Strings(out)
	return out
}

// DefaultRegistry builds a registry with all built-in adapters.
func DefaultRegistry(opts Options) *Registry {
	r := NewRegistry()
	for _, name := range AdapterNames() {
		if a, err := NewAdapter(name, opts); err == nil {
			_ = r.Register(a)
		}
	}
	return r
}

type cliAdapter struct {
	name             string
	envBinaryKey     string
	defaultBinary    string
	defaultArgs      []string
	defaultHealth    []string
	modelFlag        string
	opts             Options
	runner           Runner
	timeout          time.Duration
	container        *ContainerConfig
	containerIsLocal bool
}

func newCLIAdapter(name, envKey, binary string, args, health []string, modelFlag string, opts Options) *cliAdapter {
	run := opts.Runner
	if run == nil {
		run = LocalRunner{}
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = defaultSessionTimeout
	}
	if opts.Args != nil {
		args = append([]string(nil), opts.Args...)
	} else {
		args = append([]string(nil), args...)
	}
	if opts.HealthArgs != nil {
		health = append([]string(nil), opts.HealthArgs...)
	} else if health == nil {
		health = []string{"--version"}
	}
	return &cliAdapter{
		name:          name,
		envBinaryKey:  envKey,
		defaultBinary: binary,
		defaultArgs:   args,
		defaultHealth: health,
		modelFlag:     modelFlag,
		opts:          opts,
		runner:        run,
		timeout:       timeout,
		container:     opts.Container,
	}
}

func (a *cliAdapter) Name() string { return a.name }

func (a *cliAdapter) resolveBinary() string {
	if a.opts.Binary != "" {
		return a.opts.Binary
	}
	if a.envBinaryKey != "" {
		if v := os.Getenv(a.envBinaryKey); v != "" {
			return v
		}
	}
	return a.defaultBinary
}

func newSessionID() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err == nil {
		return "ext-" + hex.EncodeToString(b[:])
	}
	return fmt.Sprintf("ext-%d", time.Now().UnixNano())
}

func (a *cliAdapter) Run(ctx context.Context, spec SessionSpec) (SessionResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if spec.SessionID == "" {
		spec.SessionID = newSessionID()
	}
	workDir := spec.WorkDir
	if workDir == "" {
		dir, err := os.MkdirTemp("", "artex-ext-"+spec.SessionID+"-")
		if err != nil {
			return SessionResult{SessionID: spec.SessionID, Adapter: a.name}, fmt.Errorf("executor: create workdir: %w", err)
		}
		workDir = dir
	} else if err := os.MkdirAll(workDir, 0o700); err != nil {
		return SessionResult{SessionID: spec.SessionID, Adapter: a.name}, fmt.Errorf("executor: workdir: %w", err)
	}

	// The graph snapshot ALWAYS goes to a file, never argv.
	graphFile := filepath.Join(workDir, "graph.yaml")
	graphContent := spec.GraphSnapshot
	if graphContent == "" {
		graphContent = "# empty graph snapshot\n"
	}
	if err := os.WriteFile(graphFile, []byte(graphContent), 0o600); err != nil {
		return SessionResult{SessionID: spec.SessionID, Adapter: a.name}, fmt.Errorf("executor: write graph snapshot: %w", err)
	}

	prompt := buildPrompt(spec, graphFile)
	briefFile := filepath.Join(workDir, "brief.md")
	_ = os.WriteFile(briefFile, []byte(prompt), 0o600)

	args := append([]string(nil), a.defaultArgs...)
	if spec.Model != "" && a.modelFlag != "" {
		args = append(args, a.modelFlag, spec.Model)
	}
	args = append(args, a.opts.ExtraArgs...)
	args = append(args, spec.ExtraArgs...)

	envList := buildEnv(a.name, spec, workDir, graphFile, briefFile, a.opts.Env)

	timeout := spec.Timeout
	if timeout <= 0 {
		timeout = a.timeout
	}
	req := RunRequest{
		Binary:  a.resolveBinary(),
		Args:    args,
		Dir:     workDir,
		Env:     envList,
		Stdin:   prompt,
		Timeout: timeout,
	}

	runner := a.runner
	if spec.UseContainer {
		if a.container == nil {
			return SessionResult{SessionID: spec.SessionID, Adapter: a.name, WorkDir: workDir, GraphFile: graphFile},
				errors.New("executor: container runner not configured for adapter " + a.name)
		}
		cfg := *a.container
		if cfg.ContainerBinary == "" {
			cfg.ContainerBinary = a.defaultBinary
		}
		runner = cfg
	}

	started := time.Now()
	out, runErr := runner.Run(ctx, req)
	elapsed := time.Since(started)

	parsed := ParseOutput(out.Stdout)
	res := SessionResult{
		SessionID:  spec.SessionID,
		Adapter:    a.name,
		Profile:    spec.Profile,
		TaskID:     spec.TaskID,
		IntentID:   spec.IntentID,
		WorkDir:    workDir,
		GraphFile:  graphFile,
		Facts:      parsed.Facts,
		Intents:    parsed.Intents,
		Findings:   parsed.Findings,
		Transcript: parsed.Transcript,
		Summary:    parsed.Summary,
		ExitCode:   out.ExitCode,
		ElapsedMS:  elapsed.Milliseconds(),
		RawOutput:  string(out.Stdout),
		Stderr:     string(out.Stderr),
	}
	if out.Elapsed > 0 {
		res.ElapsedMS = out.Elapsed.Milliseconds()
	}
	if errors.Is(runErr, ErrTimeout) || errors.Is(runErr, context.DeadlineExceeded) {
		res.TimedOut = true
	}
	if runErr != nil {
		res.Error = runErr.Error()
	}
	return res, runErr
}

func (a *cliAdapter) Health(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	bin := a.resolveBinary()
	out, err := a.runner.Run(ctx, RunRequest{
		Binary:  bin,
		Args:    append([]string(nil), a.defaultHealth...),
		Timeout: 5 * time.Second,
	})
	if err != nil {
		return fmt.Errorf("executor %s health: %w", a.name, err)
	}
	if out.ExitCode != 0 {
		return fmt.Errorf("executor %s health: exit %d: %s", a.name, out.ExitCode, strings.TrimSpace(string(out.Stderr)))
	}
	return nil
}

func buildPrompt(spec SessionSpec, graphFile string) string {
	var b strings.Builder
	b.WriteString("You are an external ARTEX Ultra executor session.\n")
	fmt.Fprintf(&b, "Session ID: %s\n", spec.SessionID)
	if spec.TaskID != "" {
		fmt.Fprintf(&b, "Task ID: %s\n", spec.TaskID)
	}
	if spec.IntentID != "" {
		fmt.Fprintf(&b, "Intent ID: %s\n", spec.IntentID)
	}
	if spec.Profile != "" {
		fmt.Fprintf(&b, "Profile: %s\n", spec.Profile)
	}
	if len(spec.Scope) > 0 {
		fmt.Fprintf(&b, "Scope (only test these targets): %s\n", strings.Join(spec.Scope, ", "))
	}
	if spec.Proxy != "" {
		fmt.Fprintf(&b, "Egress proxy: %s (also exported via HTTP_PROXY/HTTPS_PROXY/ALL_PROXY)\n", spec.Proxy)
	}
	fmt.Fprintf(&b, "Graph snapshot file (YAML, read it from disk; never expect it in argv): %s\n", graphFile)
	if spec.MaxTurns > 0 {
		fmt.Fprintf(&b, "Turn cap: %d\n", spec.MaxTurns)
	}
	if spec.MaxTokens > 0 {
		fmt.Fprintf(&b, "Token cap: %d\n", spec.MaxTokens)
	}
	b.WriteString("\n# Brief\n")
	b.WriteString(strings.TrimSpace(spec.Brief))
	b.WriteString("\n")
	if strings.TrimSpace(spec.Context) != "" {
		b.WriteString("\n# Context\n")
		b.WriteString(strings.TrimSpace(spec.Context))
		b.WriteString("\n")
	}
	b.WriteString(`
# Structured submit protocol
Emit one JSON object per line (JSONL), e.g.:
{"type":"submit","summary":"...","facts":[{"kind":"...","title":"...","content":"..."}],"intents":[{"title":"...","description":"..."}],"findings":[{"title":"...","severity":"...","target":"...","endpoint":"...","evidence":"...","repro":"..."}]}
Single-item lines {"type":"fact"|"intent"|"finding", ...} are also accepted.
`)
	return b.String()
}

func envKeyName(s string) string {
	var b strings.Builder
	for _, r := range strings.ToUpper(s) {
		switch {
		case r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
			b.WriteRune(r)
		default:
			b.WriteByte('_')
		}
	}
	return b.String()
}

func buildEnv(adapter string, spec SessionSpec, workDir, graphFile, briefFile string, extra []string) []string {
	kv := map[string]string{}
	for k, v := range spec.Env {
		kv[k] = v
	}
	kv["ARTEX_EXT_SESSION_ID"] = spec.SessionID
	kv["ARTEX_EXT_ADAPTER"] = adapter
	kv["ARTEX_EXT_WORK_DIR"] = workDir
	kv["ARTEX_EXT_GRAPH_FILE"] = graphFile
	kv["ARTEX_EXT_BRIEF_FILE"] = briefFile
	if spec.TaskID != "" {
		kv["ARTEX_EXT_TASK_ID"] = spec.TaskID
	}
	if spec.IntentID != "" {
		kv["ARTEX_EXT_INTENT_ID"] = spec.IntentID
	}
	if spec.Profile != "" {
		kv["ARTEX_EXT_PROFILE"] = spec.Profile
	}
	if spec.SubmitURL != "" {
		kv["ARTEX_EXT_SUBMIT_URL"] = spec.SubmitURL
	}
	if spec.SubmitToken != "" {
		kv["ARTEX_EXT_SUBMIT_TOKEN"] = spec.SubmitToken
	}
	if spec.Proxy != "" {
		for _, k := range []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"} {
			kv[k] = spec.Proxy
		}
	}
	for k, v := range spec.Credentials {
		kv["ARTEX_EXT_CRED_"+envKeyName(k)] = v
	}
	out := make([]string, 0, len(kv)+len(extra))
	for k, v := range kv {
		out = append(out, k+"="+v)
	}
	out = append(out, extra...)
	sort.Strings(out)
	return out
}
