package tools

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

func itoa(n int) string { return strconv.Itoa(n) }

func readOutputFile(spec Spec, cmd Command, output []byte) []byte {
	if cmd.OutputFile != "" {
		if b, err := os.ReadFile(cmd.OutputFile); err == nil && len(b) > 0 {
			return b
		}
	}
	return output
}

// ---------------- DNS ----------------

type SubfinderTool struct{}

func (SubfinderTool) Name() string          { return "subfinder" }
func (SubfinderTool) Kind() string          { return KindDNS }
func (SubfinderTool) DefaultBinary() string { return "subfinder" }
func (SubfinderTool) Build(s Spec) (Command, error) {
	if strings.TrimSpace(s.Target) == "" {
		return Command{}, fmt.Errorf("subfinder: target required")
	}
	args := []string{"-d", s.Target, "-silent"}
	if s.Tier == "deep" || s.Tier == "full" {
		args = append(args, "-all", "-recursive")
	}
	if s.ProxyURL != "" {
		args = append(args, "-proxy", s.ProxyURL)
	}
	if s.RateLimit > 0 {
		args = append(args, "-rate-limit", itoa(s.RateLimit))
	}
	if s.Profile != "" {
		args = append(args, "-o", filepath.Join(s.OutDir, "subfinder.txt"))
	}
	args = append(args, s.ExtraArgs...)
	return Command{Binary: "subfinder", Args: args}, nil
}
func (SubfinderTool) Parse(s Spec, output []byte) ([]Item, error) {
	return parseHostLines(output, "subfinder"), nil
}

type AmassTool struct{}

func (AmassTool) Name() string          { return "amass" }
func (AmassTool) Kind() string          { return KindDNS }
func (AmassTool) DefaultBinary() string { return "amass" }
func (AmassTool) Build(s Spec) (Command, error) {
	if strings.TrimSpace(s.Target) == "" {
		return Command{}, fmt.Errorf("amass: target required")
	}
	args := []string{"enum", "-passive", "-d", s.Target, "-silent"}
	if s.RateLimit > 0 {
		args = append(args, "-timeout", strconv.Itoa(maxInt(1, s.RateLimit/10)))
	}
	args = append(args, s.ExtraArgs...)
	return Command{Binary: "amass", Args: args}, nil
}
func (AmassTool) Parse(s Spec, output []byte) ([]Item, error) {
	return parseHostLines(output, "amass"), nil
}

type DnsxTool struct{}

func (DnsxTool) Name() string          { return "dnsx" }
func (DnsxTool) Kind() string          { return KindDNS }
func (DnsxTool) DefaultBinary() string { return "dnsx" }
func (DnsxTool) Build(s Spec) (Command, error) {
	if strings.TrimSpace(s.Target) == "" {
		return Command{}, fmt.Errorf("dnsx: target required")
	}
	args := []string{"-silent", "-a", "-resp", "-json"}
	if s.ProxyURL != "" {
		args = append(args, "-proxy", s.ProxyURL)
	}
	if s.RateLimit > 0 {
		args = append(args, "-rate-limit", itoa(s.RateLimit))
	}
	if s.Concurrency > 0 {
		args = append(args, "-threads", itoa(s.Concurrency))
	}
	args = append(args, s.ExtraArgs...)
	return Command{Binary: "dnsx", Args: args, Stdin: []byte(s.Target + "\n")}, nil
}
func (DnsxTool) Parse(s Spec, output []byte) ([]Item, error) {
	var items []Item
	fallback := false
	for _, line := range splitLines(output) {
		var m map[string]any
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			fallback = true
			continue
		}
		host := firstString(m, "host", "input", "name")
		if host == "" {
			continue
		}
		it := Item{Kind: "subdomain", Value: host, Host: host, Source: "dnsx"}
		if a, ok := m["a"].([]any); ok && len(a) > 0 {
			if ip, ok := a[0].(string); ok {
				it.Extra = map[string]any{"ip": ip}
			}
		}
		if sc, ok := m["status_code"].(float64); ok {
			it.StatusCode = int(sc)
		}
		items = append(items, it)
	}
	if fallback && len(items) == 0 {
		return parseHostLines(output, "dnsx"), nil
	}
	return items, nil
}

func parseHostLines(output []byte, source string) []Item {
	var out []Item
	for _, line := range splitLines(output) {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "[") {
			continue
		}
		if i := strings.Index(line, " "); i > 0 {
			line = line[:i]
		}
		host := strings.TrimSuffix(strings.ToLower(line), ".")
		if !strings.Contains(host, ".") {
			continue
		}
		out = append(out, Item{Kind: "subdomain", Value: host, Host: host, Source: source})
	}
	return out
}

// ---------------- Probe ----------------

type HttpxTool struct{}

func (HttpxTool) Name() string          { return "httpx" }
func (HttpxTool) Kind() string          { return KindProbe }
func (HttpxTool) DefaultBinary() string { return "httpx" }
func (HttpxTool) Build(s Spec) (Command, error) {
	if strings.TrimSpace(s.Target) == "" {
		return Command{}, fmt.Errorf("httpx: target required")
	}
	args := []string{"-silent", "-json", "-u", s.Target,
		"-status-code", "-title", "-tech-detect", "-follow-redirects"}
	if s.ProxyURL != "" {
		args = append(args, "-http-proxy", s.ProxyURL)
	}
	if s.Concurrency > 0 {
		args = append(args, "-threads", itoa(s.Concurrency))
	}
	if s.RateLimit > 0 {
		args = append(args, "-rate-limit", itoa(s.RateLimit))
	}
	if s.MaxDepth > 0 {
		args = append(args, "-max-redirects", itoa(s.MaxDepth))
	}
	args = append(args, s.ExtraArgs...)
	return Command{Binary: "httpx", Args: args}, nil
}
func (HttpxTool) Parse(s Spec, output []byte) ([]Item, error) {
	var items []Item
	for _, line := range splitLines(output) {
		var m map[string]any
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			continue
		}
		u := firstString(m, "url", "final_url", "input")
		if u == "" {
			continue
		}
		it := Item{Kind: "url", Value: u, URL: u, Source: "httpx", Method: "GET"}
		it.Host = firstString(m, "host", "input")
		if sc, ok := m["status_code"].(float64); ok {
			it.StatusCode = int(sc)
		}
		it.Title = firstString(m, "title", "page_title")
		if tech, ok := m["tech"].([]any); ok {
			for _, t := range tech {
				if s, ok := t.(string); ok {
					it.Tech = append(it.Tech, s)
				}
			}
		}
		if port, ok := m["port"].(float64); ok {
			it.Port = int(port)
		}
		if it.Host == "" {
			if parsed, err := url.Parse(u); err == nil {
				it.Host = parsed.Hostname()
			}
		}
		items = append(items, it)
	}
	return items, nil
}

// ---------------- Crawl ----------------

type KatanaTool struct{}

func (KatanaTool) Name() string          { return "katana" }
func (KatanaTool) Kind() string          { return KindCrawl }
func (KatanaTool) DefaultBinary() string { return "katana" }
func (KatanaTool) Build(s Spec) (Command, error) {
	if strings.TrimSpace(s.Target) == "" {
		return Command{}, fmt.Errorf("katana: target required")
	}
	depth := s.MaxDepth
	if depth <= 0 {
		depth = 2
	}
	args := []string{"-u", s.Target, "-silent", "-jsonl", "-d", itoa(depth)}
	if s.Concurrency > 0 {
		args = append(args, "-c", itoa(s.Concurrency))
	}
	if s.RateLimit > 0 {
		args = append(args, "-rl", itoa(s.RateLimit))
	}
	if s.ProxyURL != "" {
		args = append(args, "-proxy", s.ProxyURL)
	}
	args = append(args, s.ExtraArgs...)
	return Command{Binary: "katana", Args: args}, nil
}
func (KatanaTool) Parse(s Spec, output []byte) ([]Item, error) {
	var items []Item
	for _, line := range splitLines(output) {
		var m map[string]any
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			if strings.HasPrefix(line, "http://") || strings.HasPrefix(line, "https://") {
				items = append(items, Item{Kind: "endpoint", Value: line, URL: line, Method: "GET", Source: "katana"})
			}
			continue
		}
		u := firstString(m, "endpoint", "url", "request_endpoint")
		if u == "" {
			if req, ok := m["request"].(map[string]any); ok {
				u = firstString(req, "endpoint", "url")
				if method := firstString(req, "method"); method != "" {
					items = append(items, Item{Kind: "endpoint", Value: u, URL: u, Method: method, Source: "katana"})
					continue
				}
			}
		}
		if u != "" {
			items = append(items, Item{Kind: "endpoint", Value: u, URL: u, Method: "GET", Source: "katana"})
		}
	}
	return items, nil
}

// ---------------- Content discovery ----------------

type FfufTool struct{}

func (FfufTool) Name() string          { return "ffuf" }
func (FfufTool) Kind() string          { return KindContentDiscovery }
func (FfufTool) DefaultBinary() string { return "ffuf" }
func (FfufTool) Build(s Spec) (Command, error) {
	if strings.TrimSpace(s.Target) == "" {
		return Command{}, fmt.Errorf("ffuf: target required")
	}
	if strings.TrimSpace(s.Wordlist) == "" {
		return Command{}, fmt.Errorf("ffuf: wordlist required")
	}
	u := s.Target
	if !strings.Contains(u, "FUZZ") {
		u = strings.TrimRight(u, "/") + "/FUZZ"
	}
	args := []string{"-u", u, "-w", s.Wordlist, "-json", "-silent",
		"-mc", "200,204,301,302,307,401,403,405,500"}
	if s.ProxyURL != "" {
		args = append(args, "-x", s.ProxyURL)
	}
	if s.Concurrency > 0 {
		args = append(args, "-t", itoa(s.Concurrency))
	}
	if s.RateLimit > 0 {
		args = append(args, "-rate", itoa(s.RateLimit))
	}
	if s.MaxDepth > 0 {
		args = append(args, "-recursion", "-recursion-depth", itoa(s.MaxDepth))
	}
	args = append(args, s.ExtraArgs...)
	return Command{Binary: "ffuf", Args: args}, nil
}
func (FfufTool) Parse(s Spec, output []byte) ([]Item, error) {
	var doc struct {
		Results []struct {
			URL    string            `json:"url"`
			Input  map[string]string `json:"input"`
			Status int               `json:"status"`
			Length int64             `json:"length"`
			Words  int               `json:"words"`
			Lines  int               `json:"lines"`
		} `json:"results"`
	}
	if err := json.Unmarshal(output, &doc); err != nil {
		// ffuf may emit leading non-JSON lines; try from first brace.
		if i := strings.IndexByte(string(output), '{'); i >= 0 {
			_ = json.Unmarshal(output[i:], &doc)
		}
	}
	var items []Item
	for _, r := range doc.Results {
		if r.URL == "" {
			continue
		}
		items = append(items, Item{
			Kind: "url", Value: r.URL, URL: r.URL, Method: "GET", Source: "ffuf",
			StatusCode: r.Status,
			Extra:      map[string]any{"length": r.Length, "words": r.Words, "lines": r.Lines},
		})
	}
	return items, nil
}

type FeroxbusterTool struct{}

func (FeroxbusterTool) Name() string          { return "feroxbuster" }
func (FeroxbusterTool) Kind() string          { return KindContentDiscovery }
func (FeroxbusterTool) DefaultBinary() string { return "feroxbuster" }
func (FeroxbusterTool) Build(s Spec) (Command, error) {
	if strings.TrimSpace(s.Target) == "" {
		return Command{}, fmt.Errorf("feroxbuster: target required")
	}
	if strings.TrimSpace(s.Wordlist) == "" {
		return Command{}, fmt.Errorf("feroxbuster: wordlist required")
	}
	args := []string{"-u", s.Target, "-w", s.Wordlist, "--json", "--silent"}
	if s.ProxyURL != "" {
		args = append(args, "--proxy", s.ProxyURL)
	}
	if s.Concurrency > 0 {
		args = append(args, "-t", itoa(s.Concurrency))
	}
	if s.RateLimit > 0 {
		args = append(args, "--rate-limit", itoa(s.RateLimit))
	}
	if s.MaxDepth > 0 {
		args = append(args, "--depth", itoa(s.MaxDepth))
	}
	args = append(args, s.ExtraArgs...)
	return Command{Binary: "feroxbuster", Args: args}, nil
}
func (FeroxbusterTool) Parse(s Spec, output []byte) ([]Item, error) {
	var items []Item
	for _, line := range splitLines(output) {
		var m map[string]any
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			continue
		}
		if t := firstString(m, "type"); t != "" && t != "response" {
			continue
		}
		u := firstString(m, "url")
		if u == "" {
			continue
		}
		it := Item{Kind: "url", Value: u, URL: u, Method: firstString(m, "method"), Source: "feroxbuster"}
		if it.Method == "" {
			it.Method = "GET"
		}
		if sc, ok := m["status"].(float64); ok {
			it.StatusCode = int(sc)
		}
		items = append(items, it)
	}
	return items, nil
}

type GobusterTool struct{}

func (GobusterTool) Name() string          { return "gobuster" }
func (GobusterTool) Kind() string          { return KindContentDiscovery }
func (GobusterTool) DefaultBinary() string { return "gobuster" }
func (GobusterTool) Build(s Spec) (Command, error) {
	if strings.TrimSpace(s.Target) == "" {
		return Command{}, fmt.Errorf("gobuster: target required")
	}
	if strings.TrimSpace(s.Wordlist) == "" {
		return Command{}, fmt.Errorf("gobuster: wordlist required")
	}
	args := []string{"dir", "-u", s.Target, "-w", s.Wordlist, "--no-error", "-q"}
	if s.ProxyURL != "" {
		args = append(args, "--proxy", s.ProxyURL)
	}
	if s.Concurrency > 0 {
		args = append(args, "-t", itoa(s.Concurrency))
	}
	if s.RateLimit > 0 {
		args = append(args, "--delay", delayForRate(s.RateLimit))
	}
	if s.MaxDepth > 0 {
		args = append(args, "--depth", itoa(s.MaxDepth))
	}
	args = append(args, s.ExtraArgs...)
	return Command{Binary: "gobuster", Args: args}, nil
}

var gobusterRe = regexp.MustCompile(`^(https?://\S+)\s+\(Status:\s*(\d+)\)`)

func (GobusterTool) Parse(s Spec, output []byte) ([]Item, error) {
	var items []Item
	for _, line := range splitLines(output) {
		m := gobusterRe.FindStringSubmatch(line)
		if len(m) < 3 {
			continue
		}
		sc, _ := strconv.Atoi(m[2])
		items = append(items, Item{Kind: "url", Value: m[1], URL: m[1], Method: "GET", StatusCode: sc, Source: "gobuster"})
	}
	return items, nil
}

// ---------------- Vuln scan ----------------

type NucleiTool struct{}

func (NucleiTool) Name() string          { return "nuclei" }
func (NucleiTool) Kind() string          { return KindVulnScan }
func (NucleiTool) DefaultBinary() string { return "nuclei" }
func (NucleiTool) Build(s Spec) (Command, error) {
	if strings.TrimSpace(s.Target) == "" {
		return Command{}, fmt.Errorf("nuclei: target required")
	}
	args := []string{"-u", s.Target, "-jsonl", "-silent"}
	if s.ProxyURL != "" {
		args = append(args, "-proxy", s.ProxyURL)
	}
	if s.Concurrency > 0 {
		args = append(args, "-c", itoa(s.Concurrency))
	}
	if s.RateLimit > 0 {
		args = append(args, "-rl", itoa(s.RateLimit))
	}
	if s.MaxDepth > 0 {
		args = append(args, "-d", itoa(s.MaxDepth))
	}
	if s.Tier == "light" {
		args = append(args, "-severity", "critical,high,medium")
	}
	args = append(args, s.ExtraArgs...)
	return Command{Binary: "nuclei", Args: args}, nil
}
func (NucleiTool) Parse(s Spec, output []byte) ([]Item, error) {
	var items []Item
	for _, line := range splitLines(output) {
		var m map[string]any
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			continue
		}
		u := firstString(m, "matched-at", "host")
		tmpl := firstString(m, "template-id", "templateID")
		if u == "" && tmpl == "" {
			continue
		}
		extra := map[string]any{"template_id": tmpl}
		if info, ok := m["info"].(map[string]any); ok {
			extra["name"] = firstString(info, "name")
			extra["severity"] = firstString(info, "severity")
		}
		items = append(items, Item{
			Kind: "finding", Value: tmpl, URL: u, Method: "GET", Source: "nuclei", Extra: extra,
		})
	}
	return items, nil
}

// ---------------- Param discovery ----------------

type ArjunTool struct{}

func (ArjunTool) Name() string          { return "arjun" }
func (ArjunTool) Kind() string          { return KindParamDiscovery }
func (ArjunTool) DefaultBinary() string { return "arjun" }
func (ArjunTool) Build(s Spec) (Command, error) {
	if strings.TrimSpace(s.Target) == "" {
		return Command{}, fmt.Errorf("arjun: target required")
	}
	out := filepath.Join(s.OutDir, fmt.Sprintf("arjun-%s.json", sanitizeName(s.Target)))
	args := []string{"-u", s.Target, "-m", "GET", "-oJ", out}
	if s.Wordlist != "" {
		args = append(args, "-w", s.Wordlist)
	}
	if s.ProxyURL != "" {
		args = append(args, "--proxy", s.ProxyURL)
	}
	if s.Concurrency > 0 {
		args = append(args, "-t", itoa(s.Concurrency))
	}
	if s.RateLimit > 0 {
		args = append(args, "--rate-limit", itoa(s.RateLimit))
	}
	args = append(args, s.ExtraArgs...)
	return Command{Binary: "arjun", Args: args, OutputFile: out}, nil
}
func (ArjunTool) Parse(s Spec, output []byte) ([]Item, error) {
	// Arjun writes JSON keyed by URL -> ["param1","param2"] (or nested).
	var doc map[string]any
	if err := json.Unmarshal(output, &doc); err != nil {
		return parseParamLines(output), nil
	}
	var items []Item
	for rawURL, v := range doc {
		switch t := v.(type) {
		case []any:
			for _, p := range t {
				if name, ok := p.(string); ok {
					items = append(items, Item{Kind: "param", Param: name, ParamLocation: "query", URL: rawURL, Value: rawURL + "?" + name, Source: "arjun"})
				}
			}
		case []string:
			for _, name := range t {
				items = append(items, Item{Kind: "param", Param: name, ParamLocation: "query", URL: rawURL, Value: rawURL + "?" + name, Source: "arjun"})
			}
		}
	}
	return items, nil
}

type ParamFallbackTool struct{}

func (ParamFallbackTool) Name() string          { return "paramfallback" }
func (ParamFallbackTool) Kind() string          { return KindParamDiscovery }
func (ParamFallbackTool) DefaultBinary() string { return "bash" }
func (ParamFallbackTool) Build(s Spec) (Command, error) {
	if strings.TrimSpace(s.Target) == "" {
		return Command{}, fmt.Errorf("paramfallback: target required")
	}
	if strings.TrimSpace(s.Wordlist) == "" {
		return Command{}, fmt.Errorf("paramfallback: wordlist required")
	}
	script := `set -eu
target="$1"; wl="$2"
[ -f "$wl" ] || exit 0
base=$(curl -s -o /dev/null -w '%{http_code}:%{size_download}' ${PROXY:+--proxy "$PROXY"} "$target" || true)
while IFS= read -r p; do
  case "$p" in ''|\#*) continue;; esac
  got=$(curl -s -o /dev/null -w '%{http_code}:%{size_download}' ${PROXY:+--proxy "$PROXY"} "$target?$p=1" || true)
  if [ "$got" != "$base" ]; then echo "$p"; fi
done < "$wl"
`
	args := []string{"-c", script, "paramfallback", s.Target, s.Wordlist}
	return Command{Binary: "bash", Args: args}, nil
}
func (ParamFallbackTool) Parse(s Spec, output []byte) ([]Item, error) {
	items := parseParamLines(output)
	for i := range items {
		items[i].URL = s.Target
		items[i].Source = "paramfallback"
	}
	return items, nil
}

func parseParamLines(output []byte) []Item {
	var items []Item
	for _, line := range splitLines(output) {
		line = strings.TrimSpace(line)
		if line == "" || !regexp.MustCompile(`^[A-Za-z0-9_.\-\[\]]+$`).MatchString(line) {
			continue
		}
		items = append(items, Item{Kind: "param", Param: line, ParamLocation: "query", Value: line})
	}
	return items
}

// ---------------- helpers ----------------

func splitLines(b []byte) []string {
	var lines []string
	sc := bufio.NewScanner(strings.NewReader(string(b)))
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for sc.Scan() {
		lines = append(lines, sc.Text())
	}
	return lines
}

func firstString(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if v, ok := m[k]; ok {
			if s, ok := v.(string); ok && strings.TrimSpace(s) != "" {
				return s
			}
		}
	}
	return ""
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func delayForRate(rate int) string {
	// gobuster --delay is a per-request duration.
	if rate <= 0 {
		return "0s"
	}
	ms := 1000 / rate
	if ms < 1 {
		ms = 1
	}
	return fmt.Sprintf("%dms", ms)
}

func sanitizeName(s string) string {
	r := strings.NewReplacer("://", "_", "/", "_", ":", "_", "?", "_", "&", "_", "=", "_")
	out := r.Replace(s)
	if len(out) > 120 {
		out = out[:120]
	}
	if out == "" {
		return "target"
	}
	return out
}

// ParseOutput provides a uniform helper to parse a completed tool result,
// including optional output files.
func ParseOutput(t Tool, spec Spec, res Result) ([]Item, error) {
	out := res.Stdout
	if res.Command.OutputFile != "" {
		if b, err := os.ReadFile(res.Command.OutputFile); err == nil && len(b) > 0 {
			out = b
		}
	}
	return t.Parse(spec, out)
}
