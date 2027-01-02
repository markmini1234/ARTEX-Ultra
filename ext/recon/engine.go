package recon

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/ext/kernel"
	"github.com/Autumn-27/artex/ext/recon/tools"
)

// Sink receives normalized discoveries for optional upstream insertion into
// assets/exploration_nodes. It is only called when ext.recon.upstream.enabled
// is true.
type Sink interface {
	UpsertAsset(ctx context.Context, taskID string, companyID int64, r NormalizedResult) error
	UpsertEndpoint(ctx context.Context, taskID string, companyID int64, r NormalizedResult) error
	AddFact(ctx context.Context, taskID string, companyID int64, r NormalizedResult) error
}

// EngineOptions configures the scheduler/engine.
type EngineOptions struct {
	Store          Store
	Registry       *tools.Registry
	Runner         tools.Runner
	Scope          ScopeChecker
	Sink           Sink
	Settings       kernel.SettingsStore
	Events         *kernel.Bus
	Getenv         func(string) string
	Logger         *log.Logger
	TickInterval   time.Duration
	GlobalCap      int
	PerTaskCap     int
	WorkerID       string
	ToolTimeout    time.Duration
	Binaries       map[string]string
	MaxOutputBytes int64
}

type runningJob struct {
	cancel context.CancelFunc
	task   string
}

// Engine is the durable recon scheduler/worker pool.
type Engine struct {
	store       Store
	registry    *tools.Registry
	runner      tools.Runner
	scope       ScopeChecker
	sink        Sink
	settings    kernel.SettingsStore
	events      *kernel.Bus
	getenv      func(string) string
	logger      *log.Logger
	tick        time.Duration
	globalCap   int
	perTaskCap  int
	workerID    string
	toolTimeout time.Duration
	binaries    map[string]string
	maxOutput   int64
	pool        *ProxyPool

	mu        sync.RWMutex
	paused    bool
	started   bool
	cancel    context.CancelFunc
	kick      chan struct{}
	running   map[int64]*runningJob
	byTask    map[string]int
	wg        sync.WaitGroup
	startedAt time.Time
}

func NewEngine(opts EngineOptions) *Engine {
	if opts.Store == nil {
		opts.Store = NewMemoryStore()
	}
	if opts.Registry == nil {
		opts.Registry = tools.DefaultRegistry()
	}
	if opts.Runner == nil {
		opts.Runner = tools.LocalRunner{}
	}
	if opts.Scope == nil {
		opts.Scope = AllowAllScope{}
	}
	if opts.Getenv == nil {
		opts.Getenv = os.Getenv
	}
	if opts.Logger == nil {
		opts.Logger = log.Default()
	}
	if opts.TickInterval <= 0 {
		opts.TickInterval = time.Second
	}
	if opts.GlobalCap <= 0 {
		opts.GlobalCap = 4
	}
	if opts.PerTaskCap <= 0 {
		opts.PerTaskCap = 1
	}
	if opts.WorkerID == "" {
		opts.WorkerID = "recon-local"
	}
	if opts.ToolTimeout <= 0 {
		opts.ToolTimeout = 5 * time.Minute
	}
	if opts.MaxOutputBytes <= 0 {
		opts.MaxOutputBytes = 8192
	}
	return &Engine{
		store:       opts.Store,
		registry:    opts.Registry,
		runner:      opts.Runner,
		scope:       opts.Scope,
		sink:        opts.Sink,
		settings:    opts.Settings,
		events:      opts.Events,
		getenv:      opts.Getenv,
		logger:      opts.Logger,
		tick:        opts.TickInterval,
		globalCap:   opts.GlobalCap,
		perTaskCap:  opts.PerTaskCap,
		workerID:    opts.WorkerID,
		toolTimeout: opts.ToolTimeout,
		binaries:    opts.Binaries,
		maxOutput:   opts.MaxOutputBytes,
		pool:        NewProxyPool(opts.Store, opts.Getenv),
		kick:        make(chan struct{}, 1),
		running:     map[int64]*runningJob{},
		byTask:      map[string]int{},
	}
}

// Start launches the background scheduler loop.
func (e *Engine) Start(ctx context.Context) {
	if e == nil {
		return
	}
	e.mu.Lock()
	if e.started {
		e.mu.Unlock()
		return
	}
	ctx, cancel := context.WithCancel(ctx)
	e.cancel = cancel
	e.started = true
	e.startedAt = time.Now().UTC()
	e.mu.Unlock()
	e.wg.Add(1)
	go func() {
		defer e.wg.Done()
		ticker := time.NewTicker(e.tick)
		defer ticker.Stop()
		e.loopOnce(ctx)
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				e.loopOnce(ctx)
			case <-e.kick:
				e.loopOnce(ctx)
			}
		}
	}()
}

// Kick wakes the scheduler loop immediately.
func (e *Engine) Kick() {
	if e == nil {
		return
	}
	select {
	case e.kick <- struct{}{}:
	default:
	}
}

// Stop cancels the loop and running jobs, then waits for workers.
func (e *Engine) Stop() {
	if e == nil {
		return
	}
	e.mu.Lock()
	cancel := e.cancel
	e.cancel = nil
	e.started = false
	for _, rj := range e.running {
		rj.cancel()
	}
	e.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	e.wg.Wait()
}

// Close is an alias for Stop.
func (e *Engine) Close() error { e.Stop(); return nil }

func (e *Engine) loopOnce(ctx context.Context) {
	if ctx.Err() != nil {
		return
	}
	e.mu.RLock()
	paused := e.paused
	e.mu.RUnlock()
	if paused {
		return
	}
	_, _ = e.store.RequeueStale(ctx, time.Now().UTC())
	e.Dispatch(ctx)
}

// Dispatch claims runnable jobs up to the global cap using fair-share across
// task/company buckets and launches them. It returns the number started.
func (e *Engine) Dispatch(ctx context.Context) int {
	if ctx.Err() != nil {
		return 0
	}
	started := 0
	for {
		e.mu.RLock()
		cur := len(e.running)
		paused := e.paused
		e.mu.RUnlock()
		if paused || cur >= e.globalCap {
			return started
		}
		jobs, err := e.store.ListRunnable(ctx, time.Now().UTC(), 500)
		if err != nil || len(jobs) == 0 {
			return started
		}
		job, ok := e.pickFairShare(jobs)
		if !ok {
			return started
		}
		lease := time.Now().UTC().Add(10 * time.Minute)
		claimed, claimedOK, err := e.store.ClaimJob(ctx, job.ID, e.workerID, lease)
		if err != nil || !claimedOK {
			// Try remaining candidates next iteration; avoid infinite loop.
			if err != nil {
				e.logger.Printf("[ext/recon] claim job %d: %v", job.ID, err)
				return started
			}
			// Mark skipped by checking again: claim failed because state changed.
			continue
		}
		e.launch(ctx, claimed)
		started++
	}
}

func (e *Engine) pickFairShare(jobs []Job) (Job, bool) {
	e.mu.RLock()
	byTask := make(map[string]int, len(e.byTask))
	for k, v := range e.byTask {
		byTask[k] = v
	}
	e.mu.RUnlock()
	best := -1
	bestKeyCount := 0
	for i, j := range jobs {
		key := bucketKey(j)
		cnt := byTask[key]
		if cnt >= e.perTaskCap {
			continue
		}
		if best < 0 || cnt < bestKeyCount ||
			(cnt == bestKeyCount && (j.Priority > jobs[best].Priority ||
				(j.Priority == jobs[best].Priority && j.ID < jobs[best].ID))) {
			best = i
			bestKeyCount = cnt
		}
	}
	if best < 0 {
		return Job{}, false
	}
	return jobs[best], true
}

func bucketKey(j Job) string {
	if j.TaskID != "" {
		return "task:" + j.TaskID
	}
	if j.CompanyID > 0 {
		return fmt.Sprintf("company:%d", j.CompanyID)
	}
	return "global"
}

func (e *Engine) launch(parent context.Context, job Job) {
	jobCtx, cancel := context.WithCancel(parent)
	key := bucketKey(job)
	e.mu.Lock()
	e.running[job.ID] = &runningJob{cancel: cancel, task: key}
	e.byTask[key]++
	e.mu.Unlock()
	e.wg.Add(1)
	go func() {
		defer e.wg.Done()
		defer cancel()
		defer func() {
			e.mu.Lock()
			delete(e.running, job.ID)
			if e.byTask[key] > 0 {
				e.byTask[key]--
			}
			e.mu.Unlock()
		}()
		e.runJob(jobCtx, job)
	}()
}

// Wait blocks until all currently launched jobs finish (test helper).
func (e *Engine) Wait() { e.wg.Wait() }

// Pause stops dispatching new jobs; running jobs finish normally.
func (e *Engine) Pause() {
	e.mu.Lock()
	e.paused = true
	e.mu.Unlock()
	if e.settings != nil {
		_ = e.settings.SetSetting("ext.recon.paused", "true")
	}
}

// Resume re-enables job dispatching.
func (e *Engine) Resume() {
	e.mu.Lock()
	e.paused = false
	e.mu.Unlock()
	if e.settings != nil {
		_ = e.settings.SetSetting("ext.recon.paused", "false")
	}
	e.Kick()
}

// Paused reports the scheduler pause state.
func (e *Engine) Paused() bool {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.paused
}

// CancelJob cancels a job and any in-flight execution context.
func (e *Engine) CancelJob(ctx context.Context, id int64) (bool, error) {
	ok, err := e.store.CancelJob(ctx, id, time.Now().UTC())
	if err != nil || !ok {
		return ok, err
	}
	e.mu.RLock()
	rj := e.running[id]
	e.mu.RUnlock()
	if rj != nil {
		rj.cancel()
	}
	return true, nil
}

func (e *Engine) runJob(ctx context.Context, job Job) {
	started := time.Now().UTC()
	run := Run{JobID: job.ID, Attempt: job.Attempts, StartedAt: &started, State: "running"}
	prof, profErr := e.resolveProfile(ctx, job)
	if profErr != nil && !errors.Is(profErr, ErrNotFound) {
		e.failJob(ctx, job, run, "", "profile", profErr, false)
		return
	}
	if profErr != nil {
		prof = Profile{Name: "default", Tier: TierDefault, Concurrency: 4, RateLimit: 50, MaxDepth: 2, Enabled: true}
	}
	tier := profileTier(prof, job)
	prof.Tier = tier

	// Scope gate.
	allowed, err := e.scope.Allowed(ctx, job.Target, job.TaskID, job.CompanyID)
	if err != nil {
		e.failJob(ctx, job, run, "", "scope", err, false)
		return
	}
	if !allowed {
		e.failJob(ctx, job, run, "", "scope", fmt.Errorf("target %q out of scope", job.Target), false)
		return
	}

	lease, err := e.pool.Acquire(ctx, &job, &prof)
	if err != nil {
		e.failJob(ctx, job, run, "", "proxy", err, true)
		return
	}
	defer lease.Release()

	spec, err := e.buildSpec(ctx, job, prof, lease)
	if err != nil {
		e.failJob(ctx, job, run, "", "spec", err, true)
		return
	}
	defer os.RemoveAll(spec.OutDir)
	preferred := preferredTool(prof, job.Type)
	tool, bin, err := e.registry.Resolve(job.Type, preferred, spec)
	if err != nil {
		// Unavailable tool: terminal failed with a clean run record, no retry spam.
		e.recordRun(ctx, &run, "unavailable", toolName(preferred, job.Type), 0, 0, 0, err.Error(), "")
		e.markJobFailed(ctx, job, "unavailable: "+err.Error(), started)
		e.publish(ctx, kernel.Event{Type: "recon.job.unavailable", TaskID: job.TaskID, Payload: map[string]any{"job_id": job.ID, "job_type": job.Type, "error": err.Error()}})
		return
	}
	// Registry.Resolve validated availability via LookPath; make sure command
	// uses the resolved binary (override or found path).
	if spec.Binaries == nil {
		spec.Binaries = map[string]string{}
	}
	spec.Binaries[tool.Name()] = bin
	cmd, err := tool.Build(spec)
	if err != nil {
		e.failJob(ctx, job, run, tool.Name(), "build", err, true)
		return
	}
	cmd.Binary = bin
	run.Tool = tool.Name()
	if lease.Proxy != nil && lease.Proxy.ID > 0 {
		id := lease.Proxy.ID
		run.ProxyID = &id
	}
	created, err := e.store.CreateRun(ctx, run)
	if err != nil {
		e.failJob(ctx, job, run, tool.Name(), "run-record", err, false)
		return
	}
	run = created
	if run.StartedAt == nil {
		run.StartedAt = &started
	}

	res, runErr := e.runner.Run(ctx, cmd, spec)
	finished := time.Now().UTC()
	run.ElapsedMS = res.Elapsed.Milliseconds()
	run.ExitCode = res.ExitCode
	run.FinishedAt = &finished

	if ctx.Err() != nil {
		// Shutdown or API cancellation while running.
		latest, gerr := e.store.GetJob(context.Background(), job.ID)
		if gerr == nil && latest.State == JobCancelled {
			run.State = "cancelled"
			run.Error = "cancelled"
			e.finishRun(context.Background(), run, res)
			return
		}
		run.State = "cancelled"
		run.Error = "interrupted"
		e.finishRun(context.Background(), run, res)
		e.requeueInterrupted(job)
		return
	}
	if runErr != nil {
		errText := runErr.Error()
		if len(res.Stderr) > 0 {
			errText += ": " + strings.TrimSpace(string(res.Stderr))
		}
		e.finishRun(ctx, run, res)
		e.pool.ReportResult(ctx, lease.Proxy, false, runErr.Error())
		e.retryOrFail(ctx, job, tool.Name(), runErr, errText)
		return
	}
	items, err := tools.ParseOutput(tool, spec, res)
	if err != nil {
		e.finishRun(ctx, run, res)
		e.retryOrFail(ctx, job, tool.Name(), err, "parse: "+err.Error())
		return
	}
	normalized := Normalize(job.Target, items)
	run.State = "done"
	run.ItemsCount = len(normalized)
	e.finishRun(ctx, run, res)
	e.pool.ReportResult(ctx, lease.Proxy, true, "")

	// Persist normalized results + publish events + optional upstream insert.
	jobID := job.ID
	runID := run.ID
	checkpoint := map[string]any{
		"run_id": run.ID, "tool": tool.Name(), "raw_items": len(items),
		"normalized": len(normalized), "resumed": true, "completed_at": finished,
	}
	inserted := 0
	for _, nr := range normalized {
		data, _ := json.Marshal(nr.Data)
		row := Result{
			RunID: &runID, JobID: &jobID, TaskID: job.TaskID, CompanyID: job.CompanyID,
			Type: nr.Type, Canonical: nr.Canonical, Target: job.Target, Data: data,
		}
		_, isNew, err := e.store.InsertResult(ctx, row)
		if err != nil {
			e.logger.Printf("[ext/recon] insert result job=%d: %v", job.ID, err)
			continue
		}
		if !isNew {
			continue
		}
		inserted++
		e.publishResult(ctx, job, row, nr)
		e.maybeUpstream(ctx, job, nr)
	}
	checkpoint["inserted"] = inserted
	cpBytes, _ := json.Marshal(checkpoint)

	// Re-read the job so a concurrent cancel is honored.
	latest, err := e.store.GetJob(ctx, job.ID)
	if err == nil && latest.State == JobCancelled {
		return
	}
	job.State = JobDone
	job.FinishedAt = &finished
	job.LeaseUntil = nil
	job.Worker = ""
	job.LastError = ""
	job.Checkpoint = cpBytes
	job.BudgetUsed += len(items)
	if err := e.store.SaveJob(ctx, job); err != nil {
		e.logger.Printf("[ext/recon] save done job %d: %v", job.ID, err)
	}
	e.publish(ctx, kernel.Event{
		Type: "recon.job.done", TaskID: job.TaskID,
		Payload: map[string]any{"job_id": job.ID, "job_type": job.Type, "tool": tool.Name(), "results": inserted, "run_id": run.ID},
	})
}

func (e *Engine) buildSpec(ctx context.Context, job Job, prof Profile, lease *ProxyLease) (tools.Spec, error) {
	outDir, err := os.MkdirTemp("", "artex-recon-*")
	if err != nil {
		return tools.Spec{}, err
	}
	spec := tools.Spec{
		Target:      job.Target,
		Profile:     prof.Name,
		Tier:        prof.Tier,
		ProxyURL:    lease.URL,
		OutDir:      outDir,
		Concurrency: prof.Concurrency,
		RateLimit:   prof.RateLimit,
		MaxDepth:    prof.MaxDepth,
		Timeout:     e.toolTimeout,
		Binaries:    map[string]string{},
		MaxOutput:   e.maxOutput,
	}
	for k, v := range e.binaries {
		spec.Binaries[k] = v
	}
	if spec.RateLimit < 0 {
		spec.RateLimit = 0
	}
	if spec.Concurrency <= 0 {
		spec.Concurrency = 4
	}
	if spec.MaxDepth <= 0 {
		spec.MaxDepth = 2
	}
	if lease.URL != "" {
		spec.Env = map[string]string{"PROXY": lease.URL}
	}
	// Profile config overrides: timeout_seconds, binaries, extra_args.
	if len(prof.Config) > 0 {
		var cfg struct {
			TimeoutSeconds int               `json:"timeout_seconds"`
			Binaries       map[string]string `json:"binaries"`
		}
		if json.Unmarshal(prof.Config, &cfg) == nil {
			if cfg.TimeoutSeconds > 0 {
				spec.Timeout = time.Duration(cfg.TimeoutSeconds) * time.Second
			}
			for k, v := range cfg.Binaries {
				spec.Binaries[k] = v
			}
		}
	}
	// Wordlist resolution for content discovery / param discovery.
	if job.Type == JobContentDiscovery || job.Type == JobParamDiscovery {
		wl, err := e.resolveWordlist(ctx, prof, job)
		if err != nil {
			os.RemoveAll(outDir)
			return tools.Spec{}, err
		}
		spec.Wordlist = wl
	}
	// Job param overrides (max_depth, wordlist path).
	if len(job.Params) > 0 {
		var params struct {
			MaxDepth int    `json:"max_depth"`
			Wordlist string `json:"wordlist"`
			Tier     string `json:"tier"`
		}
		if json.Unmarshal(job.Params, &params) == nil {
			if params.MaxDepth > 0 {
				spec.MaxDepth = params.MaxDepth
			}
			if params.Wordlist != "" {
				spec.Wordlist = params.Wordlist
			}
		}
	}
	return spec, nil
}

func (e *Engine) resolveWordlist(ctx context.Context, prof Profile, job Job) (string, error) {
	if prof.WordlistID != nil {
		w, err := e.store.GetWordlist(ctx, *prof.WordlistID)
		if err == nil && w.Path != "" {
			return w.Path, nil
		}
	}
	if len(job.Params) > 0 {
		var params struct {
			Wordlist string `json:"wordlist"`
		}
		if json.Unmarshal(job.Params, &params) == nil && params.Wordlist != "" {
			return params.Wordlist, nil
		}
	}
	wls, err := e.store.ListWordlists(ctx)
	if err != nil {
		return "", err
	}
	kind := "dir"
	if job.Type == JobParamDiscovery {
		kind = "param"
	}
	for _, w := range wls {
		if w.Enabled && w.Path != "" && w.Tier == prof.Tier && (w.Kind == kind || w.Kind == "" || w.Kind == "default") {
			return w.Path, nil
		}
	}
	for _, w := range wls {
		if w.Enabled && w.Path != "" && w.Kind == kind {
			return w.Path, nil
		}
	}
	return "", fmt.Errorf("recon: no wordlist configured for %s tier %q", job.Type, prof.Tier)
}

func (e *Engine) resolveProfile(ctx context.Context, job Job) (Profile, error) {
	if job.ProfileID != nil {
		return e.store.GetProfile(ctx, *job.ProfileID)
	}
	if job.Profile != "" {
		p, err := e.store.GetProfileByName(ctx, job.Profile)
		if err == nil {
			return p, nil
		}
		if !errors.Is(err, ErrNotFound) {
			return Profile{}, err
		}
	}
	return Profile{}, ErrNotFound
}

func profileTier(prof Profile, job Job) string {
	tier := prof.Tier
	if len(job.Params) > 0 {
		var params struct {
			Tier string `json:"tier"`
		}
		if json.Unmarshal(job.Params, &params) == nil && params.Tier != "" {
			tier = params.Tier
		}
	}
	if tier == "" {
		tier = TierDefault
	}
	return tier
}

func preferredTool(prof Profile, jobType string) string {
	if len(prof.ToolSet) == 0 {
		return ""
	}
	var ts map[string]any
	if err := json.Unmarshal(prof.ToolSet, &ts); err != nil {
		return ""
	}
	v, ok := ts[jobType]
	if !ok {
		return ""
	}
	switch t := v.(type) {
	case string:
		return t
	case []any:
		if len(t) > 0 {
			if s, ok := t[0].(string); ok {
				return s
			}
		}
	}
	return ""
}

func toolName(preferred, kind string) string {
	if preferred != "" {
		return preferred
	}
	return kind
}

func (e *Engine) finishRun(ctx context.Context, run Run, res tools.Result) {
	out := string(res.Stdout)
	if len(out) > int(e.maxOutput) {
		out = out[:int(e.maxOutput)]
	}
	if res.Command.OutputFile != "" && out == "" {
		if b, err := os.ReadFile(res.Command.OutputFile); err == nil {
			if len(b) > int(e.maxOutput) {
				out = string(b[:int(e.maxOutput)])
			} else {
				out = string(b)
			}
		}
	}
	run.Output = out
	if err := e.store.FinishRun(ctx, run); err != nil {
		e.logger.Printf("[ext/recon] finish run %d: %v", run.ID, err)
	}
	if res.Command.OutputFile != "" {
		_ = os.Remove(res.Command.OutputFile)
	}
	if res.Command.Binary != "" && res.Command.Args != nil {
		// cleanup temp workdir if the output file lived there
		if dir := outputDir(res.Command.OutputFile); dir != "" {
			_ = os.RemoveAll(dir)
		}
	}
}

func outputDir(file string) string {
	if file == "" {
		return ""
	}
	base := strings.Split(file, string(os.PathSeparator))
	last := base[len(base)-1]
	if strings.HasPrefix(last, "arjun-") {
		for i := len(base) - 1; i >= 0; i-- {
			if base[i] == "" || strings.HasPrefix(base[i], "artex-recon-") {
				return strings.Join(base[:i+1], string(os.PathSeparator))
			}
		}
	}
	return ""
}

func (e *Engine) recordRun(ctx context.Context, run *Run, state, tool string, exitCode int, elapsedMS int64, items int, errText, output string) {
	now := time.Now().UTC()
	if run.StartedAt == nil {
		run.StartedAt = &now
	}
	run.State = state
	run.Tool = tool
	run.ExitCode = exitCode
	run.ElapsedMS = elapsedMS
	run.ItemsCount = items
	run.Error = errText
	run.Output = output
	run.FinishedAt = &now
	if run.ID == 0 {
		created, err := e.store.CreateRun(ctx, *run)
		if err != nil {
			e.logger.Printf("[ext/recon] create run: %v", err)
			return
		}
		*run = created
	}
	if err := e.store.FinishRun(ctx, *run); err != nil {
		e.logger.Printf("[ext/recon] finish run: %v", err)
	}
}

func (e *Engine) failJob(ctx context.Context, job Job, run Run, tool, stage string, cause error, retry bool) {
	why := stage + ": " + cause.Error()
	now := time.Now().UTC()
	e.recordRun(ctx, &run, "failed", tool, -1, 0, 0, why, "")
	if retry {
		e.retryOrFail(ctx, job, tool, cause, why)
		return
	}
	e.markJobFailed(ctx, job, why, now)
	e.publish(ctx, kernel.Event{Type: "recon.job.failed", TaskID: job.TaskID, Payload: map[string]any{"job_id": job.ID, "job_type": job.Type, "error": why}})
}

func (e *Engine) retryOrFail(ctx context.Context, job Job, tool string, cause error, errText string) {
	now := time.Now().UTC()
	job.LastError = errText
	job.LeaseUntil = nil
	job.Worker = ""
	if job.Attempts < job.MaxAttempts {
		job.State = JobQueued
		job.NextRun = now.Add(backoff(job.Attempts))
		job.FinishedAt = nil
	} else {
		job.State = JobFailed
		job.FinishedAt = &now
	}
	if err := e.store.SaveJob(ctx, job); err != nil {
		e.logger.Printf("[ext/recon] save retry job %d: %v", job.ID, err)
	}
	e.publish(ctx, kernel.Event{Type: "recon.job.failed", TaskID: job.TaskID,
		Payload: map[string]any{"job_id": job.ID, "job_type": job.Type, "tool": tool, "error": errText, "state": job.State, "attempts": job.Attempts}})
}

func (e *Engine) markJobFailed(ctx context.Context, job Job, errText string, now time.Time) {
	job.State = JobFailed
	job.LastError = errText
	job.FinishedAt = &now
	job.LeaseUntil = nil
	job.Worker = ""
	if err := e.store.SaveJob(ctx, job); err != nil {
		e.logger.Printf("[ext/recon] save failed job %d: %v", job.ID, err)
	}
	e.publish(ctx, kernel.Event{Type: "recon.job.failed", TaskID: job.TaskID,
		Payload: map[string]any{"job_id": job.ID, "job_type": job.Type, "error": errText}})
}

func (e *Engine) requeueInterrupted(job Job) {
	ctx := context.Background()
	latest, err := e.store.GetJob(ctx, job.ID)
	if err == nil && latest.State == JobCancelled {
		return
	}
	job.State = JobQueued
	job.NextRun = time.Now().UTC()
	job.LeaseUntil = nil
	job.Worker = ""
	_ = e.store.SaveJob(ctx, job)
}

func backoff(attempt int) time.Duration {
	if attempt < 1 {
		attempt = 1
	}
	d := time.Duration(1<<min(attempt-1, 8)) * time.Second
	if d > 5*time.Minute {
		d = 5 * time.Minute
	}
	return d
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func (e *Engine) upstreamEnabled() bool {
	if e.settings == nil {
		return false
	}
	v, ok, err := e.settings.GetSetting("ext.recon.upstream.enabled")
	if err != nil || !ok {
		return false
	}
	v = strings.ToLower(strings.TrimSpace(v))
	return v == "1" || v == "true" || v == "yes" || v == "on"
}

func (e *Engine) maybeUpstream(ctx context.Context, job Job, nr NormalizedResult) {
	if e.sink == nil || !e.upstreamEnabled() {
		return
	}
	var err error
	switch nr.Type {
	case "asset":
		err = e.sink.UpsertAsset(ctx, job.TaskID, job.CompanyID, nr)
	case "endpoint", "param":
		err = e.sink.UpsertEndpoint(ctx, job.TaskID, job.CompanyID, nr)
	}
	if err == nil && job.TaskID != "" {
		_ = e.sink.AddFact(ctx, job.TaskID, job.CompanyID, nr)
	}
	if err != nil {
		e.logger.Printf("[ext/recon] upstream insert job=%d type=%s: %v", job.ID, nr.Type, err)
	}
}

func (e *Engine) publish(ctx context.Context, ev kernel.Event) {
	if e.events != nil {
		e.events.Publish(ctx, ev)
	}
}

func (e *Engine) publishResult(ctx context.Context, job Job, row Result, nr NormalizedResult) {
	evType := ""
	switch nr.Type {
	case "asset":
		evType = kernel.EventAssetCreated
	case "endpoint":
		evType = "endpoint.created"
	case "param":
		evType = "param.created"
	case "finding":
		evType = kernel.EventFindingCreated
	default:
		return
	}
	payload := map[string]any{}
	for k, v := range nr.Data {
		payload[k] = v
	}
	payload["target"] = job.Target
	payload["canonical"] = nr.Canonical
	payload["result_type"] = nr.Type
	payload["source"] = "recon"
	payload["job_id"] = job.ID
	payload["job_type"] = job.Type
	if job.CompanyID > 0 {
		payload["company_id"] = job.CompanyID
	}
	if job.TaskID != "" {
		payload["task_id"] = job.TaskID
	}
	e.publish(ctx, kernel.Event{Type: evType, TaskID: job.TaskID, Payload: payload})
}

// Stats returns an overview for the API.
func (e *Engine) Stats(ctx context.Context, reactive *ReactiveLoop) (Stats, error) {
	st := Stats{GlobalCap: e.globalCap, Paused: e.Paused()}
	var err error
	st.JobsByState, err = e.store.CountJobs(ctx)
	if err != nil {
		return st, err
	}
	st.JobsByType, err = e.store.CountJobsByType(ctx)
	if err != nil {
		return st, err
	}
	st.Running = st.JobsByState[JobRunning]
	e.mu.RLock()
	if n := len(e.running); n > st.Running {
		st.Running = n
	}
	e.mu.RUnlock()
	st.RunsTotal, _ = e.store.CountRuns(ctx)
	st.ResultsTotal, _ = e.store.CountResults(ctx)
	if profiles, err := e.store.ListProfiles(ctx); err == nil {
		st.ProfilesTotal = len(profiles)
	}
	if wls, err := e.store.ListWordlists(ctx); err == nil {
		st.WordlistsTotal = len(wls)
	}
	if proxies, err := e.store.ListProxies(ctx); err == nil {
		st.ProxiesTotal = len(proxies)
		now := time.Now().UTC()
		for _, p := range proxies {
			if p.Enabled && p.HealthScore >= 0.1 && (p.CooldownUntil == nil || !p.CooldownUntil.After(now)) {
				st.ProxiesHealthy++
			}
		}
	}
	if reactive != nil {
		st.ReactiveEnabled = reactive.Config().Enabled
	}
	return st, nil
}

// sortJobs is a small helper used by tests/diagnostics.
func sortJobs(jobs []Job) {
	sort.Slice(jobs, func(i, j int) bool { return jobs[i].ID < jobs[j].ID })
}
