// Package tools contains the pluggable CLI tool adapters used by the M5
// recon engine. Every adapter only builds argv (no shell) and parses output;
// execution happens in Runner via exec.CommandContext so tests can swap in
// fake scripts and tools that are not installed report ErrUnavailable cleanly.
package tools

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"sort"
	"strings"
	"sync"
	"time"
)

// Canonical job/tool kinds.
const (
	KindDNS              = "dns"
	KindProbe            = "probe"
	KindCrawl            = "crawl"
	KindContentDiscovery = "content_discovery"
	KindVulnScan         = "vuln_scan"
	KindParamDiscovery   = "param_discovery"
)

// ErrUnavailable is returned when neither the requested tool nor any fallback
// is installed (or configured via Spec.Binaries).
var ErrUnavailable = errors.New("recon tool unavailable")

// Item is one normalized-ish discovery emitted by a tool parser.
type Item struct {
	Kind          string         `json:"kind"` // host, subdomain, url, endpoint, param, finding
	Value         string         `json:"value"`
	URL           string         `json:"url,omitempty"`
	Host          string         `json:"host,omitempty"`
	Path          string         `json:"path,omitempty"`
	Method        string         `json:"method,omitempty"`
	Port          int            `json:"port,omitempty"`
	StatusCode    int            `json:"status_code,omitempty"`
	Title         string         `json:"title,omitempty"`
	Tech          []string       `json:"tech,omitempty"`
	Param         string         `json:"param,omitempty"`
	ParamLocation string         `json:"param_location,omitempty"`
	Source        string         `json:"source,omitempty"`
	Extra         map[string]any `json:"extra,omitempty"`
}

// Spec is the per-job input for command building and parsing.
type Spec struct {
	Target      string
	Profile     string
	Tier        string
	ProxyURL    string
	Wordlist    string
	OutDir      string // writable work directory
	Concurrency int
	RateLimit   int
	MaxDepth    int
	Timeout     time.Duration
	Env         map[string]string
	Binaries    map[string]string // tool name -> absolute path override (tests/fake tools)
	ExtraArgs   []string
	MaxOutput   int64
}

// Command is a concrete argv to run (no shell interpolation).
type Command struct {
	Binary     string
	Args       []string
	Stdin      []byte
	OutputFile string // optional file the tool writes JSON to
}

// Result is the outcome of one tool execution.
type Result struct {
	Tool     string
	Command  Command
	Items    []Item
	Stdout   []byte
	Stderr   []byte
	ExitCode int
	Elapsed  time.Duration
	Output   string
}

// Tool is implemented by every recon tool adapter.
type Tool interface {
	Name() string
	Kind() string
	DefaultBinary() string
	Build(spec Spec) (Command, error)
	Parse(spec Spec, output []byte) ([]Item, error)
}

// Binary returns the override for a tool name, if any.
func (s Spec) Binary(name string) string {
	if s.Binaries != nil {
		if b := strings.TrimSpace(s.Binaries[name]); b != "" {
			return b
		}
	}
	return ""
}

// Registry resolves job kinds to tool adapters.
type Registry struct {
	mu       sync.RWMutex
	tools    map[string]Tool
	fallback map[string][]string
}

// NewRegistry creates an empty registry.
func NewRegistry() *Registry {
	return &Registry{tools: map[string]Tool{}, fallback: map[string][]string{}}
}

// Register adds a tool; a chain optionally lists fallback tool names per kind.
func (r *Registry) Register(t Tool) error {
	if t == nil {
		return errors.New("tools: nil tool")
	}
	name := strings.ToLower(strings.TrimSpace(t.Name()))
	if name == "" {
		return errors.New("tools: tool with empty name")
	}
	r.mu.Lock()
	r.tools[name] = t
	r.mu.Unlock()
	return nil
}

// SetChain sets the ordered fallback chain for a kind.
func (r *Registry) SetChain(kind string, names ...string) {
	r.mu.Lock()
	r.fallback[strings.ToLower(kind)] = append([]string(nil), names...)
	r.mu.Unlock()
}

// Get returns a tool by name.
func (r *Registry) Get(name string) (Tool, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	t, ok := r.tools[strings.ToLower(strings.TrimSpace(name))]
	return t, ok
}

// Names lists registered tool names sorted.
func (r *Registry) Names() []string {
	r.mu.RLock()
	out := make([]string, 0, len(r.tools))
	for n := range r.tools {
		out = append(out, n)
	}
	r.mu.RUnlock()
	sort.Strings(out)
	return out
}

// Chain returns the ordered candidate tool names for a kind. If preferred is
// non-empty it is tried first. If the registry has no explicit chain, all
// tools registered for the kind are returned in name order.
func (r *Registry) Chain(kind, preferred string) []string {
	kind = strings.ToLower(strings.TrimSpace(kind))
	r.mu.RLock()
	defer r.mu.RUnlock()
	seen := map[string]bool{}
	var out []string
	add := func(n string) {
		n = strings.ToLower(strings.TrimSpace(n))
		if n == "" || seen[n] {
			return
		}
		if _, ok := r.tools[n]; !ok {
			return
		}
		seen[n] = true
		out = append(out, n)
	}
	add(preferred)
	for _, n := range r.fallback[kind] {
		add(n)
	}
	if len(out) == 0 {
		var names []string
		for n, t := range r.tools {
			if t.Kind() == kind {
				names = append(names, n)
			}
		}
		sort.Strings(names)
		for _, n := range names {
			add(n)
		}
	}
	return out
}

// Resolve picks the first available tool for kind, trying preferred first.
func (r *Registry) Resolve(kind, preferred string, spec Spec) (Tool, string, error) {
	chain := r.Chain(kind, preferred)
	if len(chain) == 0 {
		return nil, "", fmt.Errorf("%w: no adapters for kind %q", ErrUnavailable, kind)
	}
	var tried []string
	for _, name := range chain {
		t, _ := r.Get(name)
		bin := spec.Binary(name)
		if bin == "" {
			bin = t.DefaultBinary()
		}
		if p, err := LookPath(bin); err == nil && p != "" {
			return t, bin, nil
		}
		tried = append(tried, bin)
	}
	return nil, "", fmt.Errorf("%w: kind=%s binaries not found: %s", ErrUnavailable, kind, strings.Join(tried, ","))
}

// LookPath is a seam for tests.
var LookPath = exec.LookPath

// DefaultRegistry returns built-in adapters with their fallback chains.
func DefaultRegistry() *Registry {
	r := NewRegistry()
	for _, t := range []Tool{
		&SubfinderTool{}, &AmassTool{}, &DnsxTool{},
		&HttpxTool{},
		&KatanaTool{},
		&FfufTool{}, &FeroxbusterTool{}, &GobusterTool{},
		&NucleiTool{},
		&ArjunTool{}, &ParamFallbackTool{},
	} {
		_ = r.Register(t)
	}
	r.SetChain(KindDNS, "subfinder", "amass", "dnsx")
	r.SetChain(KindProbe, "httpx")
	r.SetChain(KindCrawl, "katana")
	r.SetChain(KindContentDiscovery, "ffuf", "feroxbuster", "gobuster")
	r.SetChain(KindVulnScan, "nuclei")
	r.SetChain(KindParamDiscovery, "arjun", "paramfallback")
	return r
}

// Runner executes commands with a context and timeout.
type Runner interface {
	Run(ctx context.Context, cmd Command, spec Spec) (Result, error)
}

// LocalRunner runs commands directly via exec.CommandContext.
type LocalRunner struct{}

// Run executes cmd, capturing bounded stdout/stderr.
func (LocalRunner) Run(ctx context.Context, cmd Command, spec Spec) (Result, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if strings.TrimSpace(cmd.Binary) == "" {
		return Result{ExitCode: -1}, errors.New("tools: empty binary")
	}
	runCtx := ctx
	if spec.Timeout > 0 {
		var cancel context.CancelFunc
		runCtx, cancel = context.WithTimeout(ctx, spec.Timeout)
		defer cancel()
	}
	c := exec.CommandContext(runCtx, cmd.Binary, cmd.Args...)
	if spec.OutDir != "" {
		c.Dir = spec.OutDir
	}
	env := os.Environ()
	if spec.ProxyURL != "" {
		env = append(env, "HTTP_PROXY="+spec.ProxyURL, "HTTPS_PROXY="+spec.ProxyURL,
			"http_proxy="+spec.ProxyURL, "https_proxy="+spec.ProxyURL, "ALL_PROXY="+spec.ProxyURL)
	}
	for k, v := range spec.Env {
		env = append(env, k+"="+v)
	}
	c.Env = env
	if len(cmd.Stdin) > 0 {
		c.Stdin = strings.NewReader(string(cmd.Stdin))
	}
	maxOut := spec.MaxOutput
	if maxOut <= 0 {
		maxOut = 8 << 20
	}
	stdout := &limitedBuffer{limit: maxOut}
	stderr := &limitedBuffer{limit: 1 << 20}
	c.Stdout = stdout
	c.Stderr = stderr
	c.WaitDelay = 2 * time.Second
	started := time.Now()
	err := c.Run()
	res := Result{
		Command:  cmd,
		Stdout:   stdout.Bytes(),
		Stderr:   stderr.Bytes(),
		Elapsed:  time.Since(started),
		ExitCode: 0,
	}
	if runCtx.Err() == context.DeadlineExceeded {
		res.ExitCode = -1
		return res, fmt.Errorf("tools: timeout after %s", spec.Timeout)
	}
	if ctx.Err() != nil {
		res.ExitCode = -1
		return res, ctx.Err()
	}
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			res.ExitCode = ee.ExitCode()
		} else {
			res.ExitCode = -1
		}
		return res, err
	}
	return res, nil
}

type limitedBuffer struct {
	buf   []byte
	limit int64
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	remaining := b.limit - int64(len(b.buf))
	if remaining > 0 {
		if int64(len(p)) > remaining {
			b.buf = append(b.buf, p[:remaining]...)
		} else {
			b.buf = append(b.buf, p...)
		}
	}
	return len(p), nil
}
func (b *limitedBuffer) Bytes() []byte { return b.buf }
