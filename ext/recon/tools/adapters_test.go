package tools

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestBuiltInCommandBuildersIncludeFlags(t *testing.T) {
	spec := Spec{
		Target: "https://example.com", Tier: "deep", ProxyURL: "http://127.0.0.1:8080",
		Wordlist: "/tmp/wl.txt", OutDir: t.TempDir(), Concurrency: 7, RateLimit: 11, MaxDepth: 3,
	}
	cases := []struct {
		tool Tool
		want []string
	}{
		{&SubfinderTool{}, []string{"-d", "example.com", "-proxy", "-rate-limit", "11", "-all"}},
		{&AmassTool{}, []string{"enum", "-passive", "-d", "example.com"}},
		{&DnsxTool{}, []string{"-a", "-resp", "-json", "-proxy", "-rate-limit"}},
		{&HttpxTool{}, []string{"-http-proxy", "-threads", "7", "-rate-limit", "11", "-max-redirects", "3"}},
		{&KatanaTool{}, []string{"-proxy", "-c", "7", "-rl", "11", "-d", "3"}},
		{&FfufTool{}, []string{"-x", "-w", "/tmp/wl.txt", "-t", "7", "-rate", "11", "-recursion-depth", "3"}},
		{&FeroxbusterTool{}, []string{"--proxy", "--rate-limit", "11", "--depth", "3"}},
		{&GobusterTool{}, []string{"--proxy", "--delay", "--depth", "3"}},
		{&NucleiTool{}, []string{"-proxy", "-c", "7", "-rl", "11", "-d", "3"}},
		{&ArjunTool{}, []string{"-oJ", "--proxy", "-t", "7", "--rate-limit", "11"}},
		{&ParamFallbackTool{}, []string{"-c"}},
	}
	for _, tc := range cases {
		t.Run(tc.tool.Name(), func(t *testing.T) {
			cmd, err := tc.tool.Build(spec)
			if err != nil {
				t.Fatal(err)
			}
			joined := cmd.Binary + " " + strings.Join(cmd.Args, " ")
			for _, w := range tc.want {
				if !strings.Contains(joined, w) {
					t.Errorf("argv %q missing %q", joined, w)
				}
			}
		})
	}
}

func TestParsers(t *testing.T) {
	spec := Spec{Target: "https://example.com"}
	if items, _ := (SubfinderTool{}).Parse(spec, []byte("a.example.com\nb.example.com\n# comment\n")); len(items) != 2 {
		t.Fatalf("subfinder items = %+v", items)
	}
	dnsx := `{"host":"x.example.com","a":["1.2.3.4"],"status_code":0}
{"host":"y.example.com"}
`
	if items, _ := (DnsxTool{}).Parse(spec, []byte(dnsx)); len(items) != 2 || items[0].Host != "x.example.com" {
		t.Fatalf("dnsx items = %+v", items)
	}
	httpx := `{"url":"https://a.example.com/login","host":"a.example.com","status_code":200,"title":"Login","tech":["nginx","go"],"port":443}
`
	items, _ := (HttpxTool{}).Parse(spec, []byte(httpx))
	if len(items) != 1 || items[0].StatusCode != 200 || items[0].Title != "Login" || len(items[0].Tech) != 2 {
		t.Fatalf("httpx items = %+v", items)
	}
	katana := `{"endpoint":"https://a.example.com/api/users","request":{"method":"POST","endpoint":"https://a.example.com/api/users"}}
`
	if items, _ := (KatanaTool{}).Parse(spec, []byte(katana)); len(items) == 0 || items[0].Method == "" {
		t.Fatalf("katana items = %+v", items)
	}
	ffuf := `{"results":[{"url":"https://a.example.com/admin","status":403,"length":12}]}`
	if items, _ := (FfufTool{}).Parse(spec, []byte(ffuf)); len(items) != 1 || items[0].StatusCode != 403 {
		t.Fatalf("ffuf items = %+v", items)
	}
	ferox := `{"type":"response","url":"https://a.example.com/robots.txt","status":200,"method":"GET"}
{"type":"configuration","url":""}
`
	if items, _ := (FeroxbusterTool{}).Parse(spec, []byte(ferox)); len(items) != 1 {
		t.Fatalf("ferox items = %+v", items)
	}
	gob := "https://a.example.com/.git (Status: 301) [Size: 0]\nnoise\n"
	if items, _ := (GobusterTool{}).Parse(spec, []byte(gob)); len(items) != 1 || items[0].StatusCode != 301 {
		t.Fatalf("gobuster items = %+v", items)
	}
	nuclei := `{"template-id":"cve-2024-1","matched-at":"https://a.example.com/x","info":{"name":"Test","severity":"high"}}
`
	nitems, _ := (NucleiTool{}).Parse(spec, []byte(nuclei))
	if len(nitems) != 1 || nitems[0].Kind != "finding" {
		t.Fatalf("nuclei items = %+v", nitems)
	}
	arjun := `{"https://a.example.com/search":["q","page"]}`
	if items, _ := (ArjunTool{}).Parse(spec, []byte(arjun)); len(items) != 2 {
		t.Fatalf("arjun items = %+v", items)
	}
	if items, _ := (ParamFallbackTool{}).Parse(spec, []byte("alpha\nbeta\n")); len(items) != 2 {
		t.Fatalf("param fallback items = %+v", items)
	}
}

func TestRegistryResolveUnavailableAndFakeToolRun(t *testing.T) {
	reg := NewRegistry()
	if err := reg.Register(&SubfinderTool{}); err != nil {
		t.Fatal(err)
	}
	reg.SetChain(KindDNS, "subfinder")
	_, _, err := reg.Resolve(KindDNS, "", Spec{Binaries: map[string]string{"subfinder": filepath.Join(t.TempDir(), "nope")}})
	if !errors.Is(err, ErrUnavailable) {
		t.Fatalf("expected ErrUnavailable, got %v", err)
	}
	// Fake executable script.
	dir := t.TempDir()
	script := filepath.Join(dir, "subfinder")
	if err := os.WriteFile(script, []byte("#!/bin/sh\necho fake.example.com\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	spec := Spec{Target: "example.com", Binaries: map[string]string{"subfinder": script}, OutDir: dir, Timeout: 5 * time.Second}
	tool, bin, err := reg.Resolve(KindDNS, "", spec)
	if err != nil || tool.Name() != "subfinder" || bin != script {
		t.Fatalf("resolve: tool=%v bin=%s err=%v", tool, bin, err)
	}
	cmd, err := tool.Build(spec)
	if err != nil {
		t.Fatal(err)
	}
	cmd.Binary = bin
	res, err := (LocalRunner{}).Run(context.Background(), cmd, spec)
	if err != nil {
		t.Fatal(err)
	}
	items, err := ParseOutput(tool, spec, res)
	if err != nil || len(items) != 1 || items[0].Host != "fake.example.com" {
		t.Fatalf("items=%+v err=%v", items, err)
	}
	again, _, err := reg.Resolve(KindDNS, "", Spec{Binaries: map[string]string{"subfinder": filepath.Join(dir, "missing")}})
	if err == nil || again != nil {
		t.Fatal("expected unavailable for missing binary")
	}
}
