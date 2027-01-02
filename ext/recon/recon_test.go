package recon

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/ext/kernel"
	"github.com/Autumn-27/artex/ext/recon/tools"
)

type memSettings map[string]string

func (m memSettings) GetSetting(k string) (string, bool, error) { v, ok := m[k]; return v, ok, nil }
func (m memSettings) SetSetting(k, v string) error              { m[k] = v; return nil }

func writeTool(t *testing.T, name, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestNormalizeDedupeCanonical(t *testing.T) {
	items := []tools.Item{
		{Kind: "subdomain", Host: "API.Example.COM.", Source: "test"},
		{Kind: "subdomain", Host: "api.example.com", Source: "test"},
		{Kind: "url", URL: "HTTPS://API.example.com:443/admin?b=2&a=1#frag", StatusCode: 200, Source: "httpx"},
		{Kind: "url", URL: "https://api.example.com/admin?a=1&b=2", StatusCode: 403, Source: "ffuf"},
		{Kind: "param", URL: "https://api.example.com/search", Param: "q", ParamLocation: "query"},
		{Kind: "param", URL: "https://api.example.com/search", Param: "q", ParamLocation: "query"},
	}
	out := Normalize("example.com", items)
	counts := map[string]int{}
	for _, r := range out {
		counts[r.Type]++
	}
	if counts["asset"] != 1 {
		t.Fatalf("expected one deduped asset, got %d: %+v", counts["asset"], out)
	}
	if counts["endpoint"] != 1 {
		t.Fatalf("expected one deduped endpoint, got %d: %+v", counts["endpoint"], out)
	}
	if counts["param"] != 1 {
		t.Fatalf("expected one deduped param, got %d: %+v", counts["param"], out)
	}
}

func TestMemoryStoreLifecycleAndDedupe(t *testing.T) {
	ctx := context.Background()
	st := NewMemoryStore()
	p, err := st.UpsertProfile(ctx, Profile{Name: "default", Tier: TierDeep, Concurrency: 2, MaxDepth: 3, Enabled: true})
	if err != nil || p.ID == 0 {
		t.Fatalf("profile: %+v err=%v", p, err)
	}
	job, created, err := st.EnqueueJob(ctx, Job{Type: JobDNS, Target: "example.com", DedupeKey: "k1"})
	if err != nil || !created || job.ID == 0 {
		t.Fatalf("enqueue: %+v created=%v err=%v", job, created, err)
	}
	dup, created, _ := st.EnqueueJob(ctx, Job{Type: JobDNS, Target: "example.com", DedupeKey: "k1"})
	if created || dup.ID != job.ID {
		t.Fatalf("dedupe failed: %+v created=%v", dup, created)
	}
	claimed, ok, err := st.ClaimJob(ctx, job.ID, "w1", time.Now().Add(time.Minute))
	if err != nil || !ok || claimed.State != JobRunning || claimed.Attempts != 1 {
		t.Fatalf("claim: %+v ok=%v err=%v", claimed, ok, err)
	}
	if _, ok, _ := st.ClaimJob(ctx, job.ID, "w2", time.Now().Add(time.Minute)); ok {
		t.Fatal("double claim should fail")
	}
	claimed.State = JobDone
	_ = st.SaveJob(ctx, claimed)
	if got, _ := st.GetJob(ctx, job.ID); got.State != JobDone {
		t.Fatalf("state=%s", got.State)
	}
	// Requeue stale
	stale, _, _ := st.EnqueueJob(ctx, Job{Type: JobProbe, Target: "https://example.com"})
	_, _, _ = st.ClaimJob(ctx, stale.ID, "w", time.Now().Add(-time.Second))
	if n, _ := st.RequeueStale(ctx, time.Now()); n != 1 {
		t.Fatalf("requeue stale = %d", n)
	}
	if got, _ := st.GetJob(ctx, stale.ID); got.State != JobQueued {
		t.Fatalf("stale state = %s", got.State)
	}
	// Result dedupe
	r1, n1, _ := st.InsertResult(ctx, Result{Type: "asset", Canonical: "host:a.example.com", TaskID: "t1"})
	r2, n2, _ := st.InsertResult(ctx, Result{Type: "asset", Canonical: "host:a.example.com", TaskID: "t1"})
	if !n1 || n2 || r1.ID != r2.ID {
		t.Fatalf("result dedupe: n1=%v n2=%v", n1, n2)
	}
}

func TestEngineRunsFakeDNSJobAndPublishesEvents(t *testing.T) {
	script := writeTool(t, "subfinder", "#!/bin/sh\necho sub.example.com\necho api.example.com\n")
	st := NewMemoryStore()
	ctx := context.Background()
	_, _ = st.UpsertProfile(ctx, Profile{
		Name: "default", Tier: TierDefault, Concurrency: 2, RateLimit: 10, MaxDepth: 2, Enabled: true,
		ToolSet: json.RawMessage(`{"dns":"subfinder"}`),
	})
	bus := kernel.NewBus()
	defer bus.Close()
	sub := bus.Subscribe(16, kernel.EventAssetCreated)
	eng := NewEngine(EngineOptions{
		Store: st, Events: bus, Scope: AllowAllScope{},
		Binaries:  map[string]string{"subfinder": script},
		GlobalCap: 2, PerTaskCap: 1, TickInterval: time.Hour,
	})
	job, _, err := st.EnqueueJob(ctx, Job{Type: JobDNS, Target: "example.com", Profile: "default", TaskID: "t1"})
	if err != nil {
		t.Fatal(err)
	}
	if n := eng.Dispatch(ctx); n != 1 {
		t.Fatalf("dispatch started %d", n)
	}
	eng.Wait()
	got, _ := st.GetJob(ctx, job.ID)
	if got.State != JobDone || got.Attempts != 1 {
		t.Fatalf("job state=%s attempts=%d last_error=%s", got.State, got.Attempts, got.LastError)
	}
	results, _ := st.ListResults(ctx, ResultFilter{JobID: job.ID})
	if len(results) != 2 {
		t.Fatalf("results = %d: %+v", len(results), results)
	}
	runs, _ := st.ListRuns(ctx, RunFilter{JobID: job.ID})
	if len(runs) != 1 || runs[0].State != "done" || runs[0].Tool != "subfinder" || runs[0].ItemsCount != 2 {
		t.Fatalf("runs = %+v", runs)
	}
	evCount := 0
	for {
		select {
		case ev := <-sub.C:
			if ev.Type == kernel.EventAssetCreated && ev.Payload["source"] == "recon" {
				evCount++
			}
		default:
			goto done
		}
	}
done:
	if evCount != 2 {
		t.Fatalf("asset.created events = %d", evCount)
	}
}

func TestEngineUnavailableToolAndRetryFail(t *testing.T) {
	st := NewMemoryStore()
	ctx := context.Background()
	reg := tools.NewRegistry()
	_ = reg.Register(&tools.SubfinderTool{})
	reg.SetChain(JobDNS, "subfinder")
	eng := NewEngine(EngineOptions{
		Store: st, Registry: reg, Scope: AllowAllScope{},
		Binaries:     map[string]string{"subfinder": filepath.Join(t.TempDir(), "missing")},
		TickInterval: time.Hour,
	})
	job, _, _ := st.EnqueueJob(ctx, Job{Type: JobDNS, Target: "example.com", Source: "api"})
	eng.Dispatch(ctx)
	eng.Wait()
	got, _ := st.GetJob(ctx, job.ID)
	if got.State != JobFailed || !strings.Contains(got.LastError, "unavailable") {
		t.Fatalf("unavailable job: state=%s err=%s", got.State, got.LastError)
	}
	runs, _ := st.ListRuns(ctx, RunFilter{JobID: job.ID})
	if len(runs) != 1 || runs[0].State != "unavailable" {
		t.Fatalf("unavailable run = %+v", runs)
	}

	// Failing tool with max_attempts=2 => queued with backoff.
	failScript := writeTool(t, "failtool", "#!/bin/sh\necho boom >&2\nexit 2\n")
	reg2 := tools.NewRegistry()
	_ = reg2.Register(&tools.SubfinderTool{})
	reg2.SetChain(JobDNS, "subfinder")
	eng2 := NewEngine(EngineOptions{
		Store: st, Registry: reg2, Scope: AllowAllScope{},
		Binaries: map[string]string{"subfinder": failScript}, TickInterval: time.Hour,
	})
	job2, _, _ := st.EnqueueJob(ctx, Job{Type: JobDNS, Target: "fail.example.com", MaxAttempts: 2})
	eng2.Dispatch(ctx)
	eng2.Wait()
	got2, _ := st.GetJob(ctx, job2.ID)
	if got2.State != JobQueued || got2.Attempts != 1 || !got2.NextRun.After(time.Now()) {
		t.Fatalf("retry job: %+v", got2)
	}
}

func TestEngineFairSharePerTask(t *testing.T) {
	script := writeTool(t, "subfinder", "#!/bin/sh\nsleep 0.2\necho a.example.com\n")
	st := NewMemoryStore()
	ctx := context.Background()
	eng := NewEngine(EngineOptions{
		Store: st, Scope: AllowAllScope{}, Binaries: map[string]string{"subfinder": script},
		GlobalCap: 2, PerTaskCap: 1, TickInterval: time.Hour,
	})
	for _, j := range []Job{
		{Type: JobDNS, Target: "a.example.com", TaskID: "A"},
		{Type: JobDNS, Target: "b.example.com", TaskID: "A"},
		{Type: JobDNS, Target: "c.example.com", TaskID: "B"},
	} {
		if _, _, err := st.EnqueueJob(ctx, j); err != nil {
			t.Fatal(err)
		}
	}
	if n := eng.Dispatch(ctx); n != 2 {
		t.Fatalf("fair-share dispatch started %d, want 2", n)
	}
	eng.Wait()
	jobs, _ := st.ListJobs(ctx, JobFilter{})
	done := 0
	for _, j := range jobs {
		if j.State == JobDone {
			done++
		}
	}
	if done != 2 {
		t.Fatalf("done after first dispatch = %d, jobs=%+v", done, jobs)
	}
}

type fakeSink struct {
	mu                       sync.Mutex
	assets, endpoints, facts int
}

func (f *fakeSink) UpsertAsset(context.Context, string, int64, NormalizedResult) error {
	f.mu.Lock()
	f.assets++
	f.mu.Unlock()
	return nil
}
func (f *fakeSink) UpsertEndpoint(context.Context, string, int64, NormalizedResult) error {
	f.mu.Lock()
	f.endpoints++
	f.mu.Unlock()
	return nil
}
func (f *fakeSink) AddFact(context.Context, string, int64, NormalizedResult) error {
	f.mu.Lock()
	f.facts++
	f.mu.Unlock()
	return nil
}

type denyScope struct{}

func (denyScope) Allowed(context.Context, string, string, int64) (bool, error) { return false, nil }

func TestEngineScopeGateAndUpstreamSinkBehindFlag(t *testing.T) {
	script := writeTool(t, "subfinder", "#!/bin/sh\necho sub.example.com\n")
	st := NewMemoryStore()
	ctx := context.Background()
	engDeny := NewEngine(EngineOptions{Store: st, Scope: denyScope{}, Binaries: map[string]string{"subfinder": script}, TickInterval: time.Hour})
	job, _, _ := st.EnqueueJob(ctx, Job{Type: JobDNS, Target: "example.com", CompanyID: 7})
	engDeny.Dispatch(ctx)
	engDeny.Wait()
	got, _ := st.GetJob(ctx, job.ID)
	if got.State != JobFailed || !strings.Contains(got.LastError, "out of scope") {
		t.Fatalf("scope job: state=%s err=%s", got.State, got.LastError)
	}

	sink := &fakeSink{}
	settings := memSettings{"ext.recon.upstream.enabled": "true"}
	eng := NewEngine(EngineOptions{Store: st, Scope: AllowAllScope{}, Sink: sink, Settings: settings,
		Binaries: map[string]string{"subfinder": script}, TickInterval: time.Hour})
	_, _, _ = st.EnqueueJob(ctx, Job{Type: JobDNS, Target: "example.com", TaskID: "42"})
	eng.Dispatch(ctx)
	eng.Wait()
	if sink.assets != 1 || sink.facts != 1 {
		t.Fatalf("sink calls assets=%d facts=%d", sink.assets, sink.facts)
	}

	// Flag off => no sink calls.
	sink2 := &fakeSink{}
	eng2 := NewEngine(EngineOptions{Store: st, Scope: AllowAllScope{}, Sink: sink2,
		Binaries: map[string]string{"subfinder": script}, TickInterval: time.Hour})
	job3, _, _ := st.EnqueueJob(ctx, Job{Type: JobDNS, Target: "other.example.com", TaskID: "42"})
	eng2.Dispatch(ctx)
	eng2.Wait()
	if sink2.assets != 0 {
		t.Fatalf("sink called while flag off: %d", sink2.assets)
	}
	_ = job3
}

func TestReactiveRulesDedupeAndConfig(t *testing.T) {
	st := NewMemoryStore()
	bus := kernel.NewBus()
	defer bus.Close()
	set := memSettings{}
	rl := NewReactiveLoop(st, bus, set, nil)
	ctx := context.Background()
	jobs := rl.HandleEvent(ctx, kernel.Event{
		Type: kernel.EventAssetCreated, TaskID: "t1",
		Payload: map[string]any{"host": "sub.example.com", "asset_type": "subdomain", "company_id": 3},
	})
	if len(jobs) != 2 {
		t.Fatalf("asset event enqueued %d jobs: %+v", len(jobs), jobs)
	}
	types := map[string]bool{}
	for _, j := range jobs {
		types[j.Type] = true
		if j.Source != "reactive" || j.CreatedAt.IsZero() {
			t.Fatalf("bad reactive job: %+v", j)
		}
	}
	if !types[JobProbe] || !types[JobDNS] {
		t.Fatalf("expected probe+dns jobs, got %v", types)
	}
	again := rl.HandleEvent(ctx, kernel.Event{
		Type: kernel.EventAssetCreated, TaskID: "t1",
		Payload: map[string]any{"host": "sub.example.com", "company_id": 3},
	})
	if len(again) != 0 {
		t.Fatalf("dedupe failed, enqueued %d", len(again))
	}
	epJobs := rl.HandleEvent(ctx, kernel.Event{
		Type: "endpoint.created", TaskID: "t1",
		Payload: map[string]any{"url": "https://sub.example.com/admin", "path": "/admin"},
	})
	if len(epJobs) != 2 {
		t.Fatalf("endpoint event jobs = %d: %+v", len(epJobs), epJobs)
	}
	foundDeep := false
	for _, j := range epJobs {
		if j.Type == JobContentDiscovery && strings.Contains(string(j.Params), `"tier":"deep"`) {
			foundDeep = true
		}
	}
	if !foundDeep {
		t.Fatalf("content_discovery job missing deep tier: %+v", epJobs)
	}
	pJobs := rl.HandleEvent(ctx, kernel.Event{
		Type: "param.created", TaskID: "t1",
		Payload: map[string]any{"url": "https://sub.example.com/search", "param": "q"},
	})
	if len(pJobs) != 1 || pJobs[0].Type != JobParamDiscovery {
		t.Fatalf("param event jobs = %+v", pJobs)
	}
	cfg := rl.Config()
	cfg.Enabled = false
	if err := rl.SetConfig(cfg); err != nil {
		t.Fatal(err)
	}
	if v, ok, _ := set.GetSetting(reactiveSettingKey); !ok || !strings.Contains(v, `"enabled":false`) {
		t.Fatalf("reactive config not persisted: %q ok=%v", v, ok)
	}
	if got := rl.HandleEvent(ctx, kernel.Event{Type: kernel.EventAssetCreated, Payload: map[string]any{"host": "x.example.com"}}); len(got) != 0 {
		t.Fatalf("disabled reactive enqueued %d", len(got))
	}
}

func TestProxyValidationHealthAndPoolSelection(t *testing.T) {
	// Fake HTTP proxy: responds 200 to any proxy request.
	proxySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		_, _ = w.Write([]byte("ok"))
	}))
	defer proxySrv.Close()
	probeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(204)
	}))
	defer probeSrv.Close()

	p := Proxy{Class: ProxyServer, Endpoint: proxySrv.URL, AuthRef: "env:TEST_PROXY_AUTH"}
	getenv := func(k string) string {
		if k == "TEST_PROXY_AUTH" {
			return "user:supersecret"
		}
		return ""
	}
	if err := ValidateProxy(p); err != nil {
		t.Fatal(err)
	}
	// Embedded creds must be rejected.
	if err := ValidateProxy(Proxy{Class: ProxyServer, Endpoint: "http://u:p@127.0.0.1:1"}); err == nil {
		t.Fatal("embedded creds should be rejected")
	}
	// AuthRef is never serialized.
	b, _ := json.Marshal(p)
	if strings.Contains(string(b), "supersecret") || strings.Contains(string(b), "TEST_PROXY_AUTH") {
		t.Fatalf("proxy JSON leaked auth_ref: %s", string(b))
	}
	ctx := context.Background()
	h := TestProxy(ctx, p, probeSrv.URL, getenv, 3*time.Second)
	if !h.OK || h.HealthScore <= 0 {
		t.Fatalf("proxy health failed: %+v", h)
	}
	direct := Proxy{Class: ProxyDirect}
	hd := TestProxy(ctx, direct, probeSrv.URL, getenv, 3*time.Second)
	if !hd.OK {
		t.Fatalf("direct health failed: %+v", hd)
	}
	// Unhealthy TCP endpoint fails cleanly.
	bad := Proxy{Class: ProxyServer, Endpoint: "http://127.0.0.1:1"}
	if hb := TestProxy(ctx, bad, "", getenv, 300*time.Millisecond); hb.OK {
		t.Fatalf("closed port should fail: %+v", hb)
	}

	st := NewMemoryStore()
	_, _ = st.UpsertProxy(ctx, Proxy{Label: "res", Class: ProxyResidential, Endpoint: proxySrv.URL, MaxConcurrency: 1, HealthScore: 0.9, Enabled: true})
	_, _ = st.UpsertProxy(ctx, Proxy{Label: "srv", Class: ProxyServer, Endpoint: proxySrv.URL, MaxConcurrency: 1, HealthScore: 0.9, Enabled: true})
	pool := NewProxyPool(st, getenv)
	prof := &Profile{Name: "p", Config: json.RawMessage(`{"proxy_classes":["residential"],"proxy_required":true}`)}
	lease, err := pool.Acquire(ctx, &Job{ID: 5, Target: "x"}, prof)
	if err != nil || lease.Proxy.Class != ProxyResidential {
		t.Fatalf("acquire: lease=%+v err=%v", lease, err)
	}
	if _, err := pool.Acquire(ctx, &Job{ID: 6, Target: "x"}, prof); !errors.Is(err, ErrNoProxy) {
		t.Fatalf("expected ErrNoProxy when concurrency exhausted, got %v", err)
	}
	lease.Release()
	if lease2, err := pool.Acquire(ctx, &Job{ID: 7, Target: "x"}, prof); err != nil {
		t.Fatalf("acquire after release: %v", err)
	} else {
		lease2.Release()
	}
	// Default profile falls back to direct when no matching class.
	leaseD, err := pool.Acquire(ctx, &Job{ID: 8}, &Profile{Name: "d", Config: json.RawMessage(`{"proxy_classes":["direct"]}`)})
	if err != nil || !leaseD.Direct {
		t.Fatalf("expected direct fallback: %+v err=%v", leaseD, err)
	}
	leaseD.Release()
}

func TestModuleAPIProfilesWordlistsProxiesJobsReactive(t *testing.T) {
	script := writeTool(t, "subfinder", "#!/bin/sh\necho api.example.com\n")
	st := NewMemoryStore()
	bus := kernel.NewBus()
	defer bus.Close()
	set := memSettings{}
	mod := NewModule(Options{
		Store: st, Scope: AllowAllScope{}, Binaries: map[string]string{"subfinder": script},
		TickInterval: 20 * time.Millisecond, GlobalCap: 2, PerTaskCap: 1,
	})
	if err := mod.Init(context.Background(), kernel.Deps{Events: bus, Settings: set, Getenv: func(k string) string {
		if k == "HUSH_SECRET" {
			return "u:p"
		}
		return ""
	}}); err != nil {
		t.Fatal(err)
	}
	defer mod.Close()

	mux := http.NewServeMux()
	for _, r := range mod.Routes() {
		mux.HandleFunc(r.Method+" "+r.Pattern, r.Handler)
	}
	do := func(method, path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec
	}
	// Profile CRUD.
	rec := do("POST", "/api/ext/recon/profiles", `{"name":"default","tier":"deep","concurrency":2,"rate_limit":20,"max_depth":3,"tool_set":{"dns":"subfinder"}}`)
	if rec.Code != 200 {
		t.Fatalf("create profile: %d %s", rec.Code, rec.Body.String())
	}
	// Wordlist metadata.
	wlPath := filepath.Join(t.TempDir(), "words.txt")
	_ = os.WriteFile(wlPath, []byte("admin\nlogin\n"), 0o644)
	rec = do("POST", "/api/ext/recon/wordlists", `{"name":"small","kind":"dir","path":"`+wlPath+`","tier":"deep"}`)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"size_bytes":12`) || !strings.Contains(rec.Body.String(), `"sha256":"`) {
		t.Fatalf("create wordlist: %d %s", rec.Code, rec.Body.String())
	}
	// Proxy create omits auth_ref in output; test endpoint uses fake proxy.
	proxySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) }))
	defer proxySrv.Close()
	rec = do("POST", "/api/ext/recon/proxies", `{"label":"p1","class":"server","endpoint":"`+proxySrv.URL+`","auth_ref":"env:HUSH_SECRET","max_concurrency":1}`)
	if rec.Code != 200 || strings.Contains(rec.Body.String(), "HUSH_SECRET") || strings.Contains(rec.Body.String(), "auth_ref") {
		t.Fatalf("create proxy leaked secret: %d %s", rec.Code, rec.Body.String())
	}
	var pr struct {
		Proxy Proxy `json:"proxy"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &pr)
	rec = do("POST", "/api/ext/recon/proxies/1/test", `{"url":"http://probe.invalid/"}`)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"ok":true`) {
		t.Fatalf("proxy test: %d %s", rec.Code, rec.Body.String())
	}
	rec = do("GET", "/api/ext/recon/proxies", "")
	if rec.Code != 200 || strings.Contains(rec.Body.String(), "auth_ref") || strings.Contains(rec.Body.String(), "HUSH_SECRET") {
		t.Fatalf("list proxies leaked secret: %s", rec.Body.String())
	}
	// Enqueue a job and wait for scheduler completion.
	rec = do("POST", "/api/ext/recon/jobs", `{"job_type":"dns","target":"example.com","profile":"default","task_id":"t9","dedupe_key":"api-job"}`)
	if rec.Code != 201 {
		t.Fatalf("enqueue: %d %s", rec.Code, rec.Body.String())
	}
	var jr struct {
		Job Job `json:"job"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &jr)
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		g, _ := st.GetJob(context.Background(), jr.Job.ID)
		if g.State == JobDone || g.State == JobFailed {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	g, _ := st.GetJob(context.Background(), jr.Job.ID)
	if g.State != JobDone {
		t.Fatalf("job not done: %+v", g)
	}
	rec = do("GET", "/api/ext/recon/jobs/"+strconvItoa(jr.Job.ID), "")
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"results"`) {
		t.Fatalf("get job: %d %s", rec.Code, rec.Body.String())
	}
	rec = do("GET", "/api/ext/recon/results?result_type=asset&task_id=t9", "")
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "host:api.example.com") {
		t.Fatalf("list results: %d %s", rec.Code, rec.Body.String())
	}
	rec = do("GET", "/api/ext/recon/stats", "")
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"jobs_by_state"`) {
		t.Fatalf("stats: %d %s", rec.Code, rec.Body.String())
	}
	rec = do("POST", "/api/ext/recon/pause", "")
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"paused":true`) {
		t.Fatalf("pause: %d %s", rec.Code, rec.Body.String())
	}
	rec = do("POST", "/api/ext/recon/resume", "")
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"paused":false`) {
		t.Fatalf("resume: %d %s", rec.Code, rec.Body.String())
	}
	rec = do("GET", "/api/ext/recon/reactive", "")
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"rules"`) {
		t.Fatalf("get reactive: %d %s", rec.Code, rec.Body.String())
	}
	rec = do("POST", "/api/ext/recon/reactive", `{"enabled":true,"default_profile":"default","default_tier":"light","rules":[{"name":"r","event":"asset.created","job_type":"probe","target_kind":"host","enabled":true}]}`)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"default_tier":"light"`) {
		t.Fatalf("set reactive: %d %s", rec.Code, rec.Body.String())
	}
	// Cancel/retry endpoints on a fresh pending job after pausing? Enqueue with unknown type rejected.
	rec = do("POST", "/api/ext/recon/jobs", `{"job_type":"bogus","target":"x"}`)
	if rec.Code != 400 {
		t.Fatalf("invalid job type should 400, got %d", rec.Code)
	}
}

func strconvItoa(n int64) string {
	b, _ := json.Marshal(n)
	return string(b)
}
