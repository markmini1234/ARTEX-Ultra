package recon

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/ext/kernel"
	"github.com/Autumn-27/artex/ext/recon/tools"
)

func reconJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func reconErr(w http.ResponseWriter, code int, msg string) {
	reconJSON(w, code, map[string]any{"error": msg})
}

func decodeJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	return dec.Decode(dst)
}

func (m *Module) readyStore(w http.ResponseWriter) (Store, *Engine, *ReactiveLoop, bool) {
	m.mu.RLock()
	store, engine, reactive, ready := m.store, m.engine, m.reactive, m.ready
	m.mu.RUnlock()
	if !ready || store == nil || engine == nil {
		reconErr(w, 503, "recon module not initialized")
		return nil, nil, nil, false
	}
	return store, engine, reactive, true
}

func parsePathID(r *http.Request) (int64, error) {
	return strconv.ParseInt(strings.TrimSpace(r.PathValue("id")), 10, 64)
}

func validTier(t string) bool {
	switch t {
	case TierLight, TierDefault, TierDeep, TierFull:
		return true
	}
	return false
}

func validJobType(t string) bool {
	switch t {
	case JobDNS, JobProbe, JobCrawl, JobContentDiscovery, JobVulnScan, JobParamDiscovery:
		return true
	}
	return false
}

func validProxyClass(c string) bool {
	switch c {
	case ProxyResidential, ProxyServer, ProxyMobile, ProxyDirect:
		return true
	}
	return false
}

// ---------- profiles ----------

func (m *Module) handleListProfiles(w http.ResponseWriter, r *http.Request) {
	store, _, _, ok := m.readyStore(w)
	if !ok {
		return
	}
	profiles, err := store.ListProfiles(r.Context())
	if err != nil {
		reconErr(w, 500, err.Error())
		return
	}
	reconJSON(w, 200, map[string]any{"profiles": profiles})
}

type profileReq struct {
	Name        string          `json:"name"`
	Description string          `json:"description"`
	ToolSet     json.RawMessage `json:"tool_set"`
	Tier        string          `json:"tier"`
	Concurrency int             `json:"concurrency"`
	RateLimit   *int            `json:"rate_limit"`
	MaxDepth    int             `json:"max_depth"`
	WordlistID  *int64          `json:"wordlist_id"`
	Config      json.RawMessage `json:"config"`
	Enabled     *bool           `json:"enabled"`
}

func (m *Module) handleUpsertProfile(w http.ResponseWriter, r *http.Request) {
	store, _, _, ok := m.readyStore(w)
	if !ok {
		return
	}
	var req profileReq
	if err := decodeJSON(w, r, &req); err != nil {
		reconErr(w, 400, "bad json: "+err.Error())
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	if req.Name == "" {
		reconErr(w, 400, "name is required")
		return
	}
	if req.Tier == "" {
		req.Tier = TierDefault
	}
	if !validTier(req.Tier) {
		reconErr(w, 400, "invalid tier")
		return
	}
	p := Profile{
		Name: req.Name, Description: req.Description, ToolSet: req.ToolSet,
		Tier: req.Tier, Concurrency: req.Concurrency, MaxDepth: req.MaxDepth,
		WordlistID: req.WordlistID, Config: req.Config, Enabled: true,
	}
	if req.RateLimit != nil {
		p.RateLimit = *req.RateLimit
	} else {
		p.RateLimit = 50
	}
	if p.Concurrency <= 0 {
		p.Concurrency = 4
	}
	if p.MaxDepth <= 0 {
		p.MaxDepth = 2
	}
	if req.Enabled != nil {
		p.Enabled = *req.Enabled
	}
	if len(p.ToolSet) == 0 {
		p.ToolSet = json.RawMessage(`{}`)
	}
	if len(p.Config) == 0 {
		p.Config = json.RawMessage(`{}`)
	}
	saved, err := store.UpsertProfile(r.Context(), p)
	if err != nil {
		reconErr(w, 500, err.Error())
		return
	}
	m.publish(r.Context(), "recon.profile.upserted", map[string]any{"id": saved.ID, "name": saved.Name})
	reconJSON(w, 200, map[string]any{"profile": saved})
}

func (m *Module) handleUpdateProfile(w http.ResponseWriter, r *http.Request) {
	store, _, _, ok := m.readyStore(w)
	if !ok {
		return
	}
	id, err := parsePathID(r)
	if err != nil || id <= 0 {
		reconErr(w, 400, "invalid id")
		return
	}
	ex, err := store.GetProfile(r.Context(), id)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			reconErr(w, 404, "profile not found")
			return
		}
		reconErr(w, 500, err.Error())
		return
	}
	var req profileReq
	if err := decodeJSON(w, r, &req); err != nil {
		reconErr(w, 400, "bad json: "+err.Error())
		return
	}
	if req.Name != "" {
		ex.Name = strings.TrimSpace(req.Name)
	}
	if req.Description != "" {
		ex.Description = req.Description
	}
	if req.Tier != "" {
		if !validTier(req.Tier) {
			reconErr(w, 400, "invalid tier")
			return
		}
		ex.Tier = req.Tier
	}
	if req.Concurrency > 0 {
		ex.Concurrency = req.Concurrency
	}
	if req.RateLimit != nil {
		ex.RateLimit = *req.RateLimit
	}
	if req.MaxDepth > 0 {
		ex.MaxDepth = req.MaxDepth
	}
	if req.WordlistID != nil {
		ex.WordlistID = req.WordlistID
	}
	if len(req.ToolSet) > 0 {
		ex.ToolSet = req.ToolSet
	}
	if len(req.Config) > 0 {
		ex.Config = req.Config
	}
	if req.Enabled != nil {
		ex.Enabled = *req.Enabled
	}
	saved, err := store.UpsertProfile(r.Context(), ex)
	if err != nil {
		reconErr(w, 500, err.Error())
		return
	}
	reconJSON(w, 200, map[string]any{"profile": saved})
}

func (m *Module) handleDeleteProfile(w http.ResponseWriter, r *http.Request) {
	store, _, _, ok := m.readyStore(w)
	if !ok {
		return
	}
	id, err := parsePathID(r)
	if err != nil || id <= 0 {
		reconErr(w, 400, "invalid id")
		return
	}
	if err := store.DeleteProfile(r.Context(), id); err != nil {
		reconErr(w, 500, err.Error())
		return
	}
	reconJSON(w, 200, map[string]any{"deleted": true})
}

// ---------- wordlists ----------

// ComputeWordlistMeta computes size and SHA256 for a local wordlist path.
func ComputeWordlistMeta(path string) (int64, string, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, "", err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return 0, "", err
	}
	return n, hex.EncodeToString(h.Sum(nil)), nil
}

func (m *Module) handleListWordlists(w http.ResponseWriter, r *http.Request) {
	store, _, _, ok := m.readyStore(w)
	if !ok {
		return
	}
	wls, err := store.ListWordlists(r.Context())
	if err != nil {
		reconErr(w, 500, err.Error())
		return
	}
	reconJSON(w, 200, map[string]any{"wordlists": wls})
}

type wordlistReq struct {
	Name        string `json:"name"`
	Kind        string `json:"kind"`
	Path        string `json:"path"`
	URL         string `json:"url"`
	Tier        string `json:"tier"`
	Description string `json:"description"`
	Enabled     *bool  `json:"enabled"`
	Compute     *bool  `json:"compute_metadata"`
}

func (m *Module) handleUpsertWordlist(w http.ResponseWriter, r *http.Request) {
	store, _, _, ok := m.readyStore(w)
	if !ok {
		return
	}
	var req wordlistReq
	if err := decodeJSON(w, r, &req); err != nil {
		reconErr(w, 400, "bad json: "+err.Error())
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	if req.Name == "" {
		reconErr(w, 400, "name is required")
		return
	}
	if req.Tier == "" {
		req.Tier = TierDefault
	}
	if !validTier(req.Tier) {
		reconErr(w, 400, "invalid tier")
		return
	}
	if req.Kind == "" {
		req.Kind = "dir"
	}
	wl := Wordlist{Name: req.Name, Kind: req.Kind, Path: req.Path, URL: req.URL, Tier: req.Tier, Description: req.Description, Enabled: true}
	if req.Enabled != nil {
		wl.Enabled = *req.Enabled
	}
	if req.Path != "" {
		if size, hash, err := ComputeWordlistMeta(req.Path); err == nil {
			wl.SizeBytes = size
			wl.SHA256 = hash
		}
	}
	saved, err := store.UpsertWordlist(r.Context(), wl)
	if err != nil {
		reconErr(w, 500, err.Error())
		return
	}
	reconJSON(w, 200, map[string]any{"wordlist": saved})
}

func (m *Module) handleUpdateWordlist(w http.ResponseWriter, r *http.Request) {
	store, _, _, ok := m.readyStore(w)
	if !ok {
		return
	}
	id, err := parsePathID(r)
	if err != nil || id <= 0 {
		reconErr(w, 400, "invalid id")
		return
	}
	ex, err := store.GetWordlist(r.Context(), id)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			reconErr(w, 404, "wordlist not found")
			return
		}
		reconErr(w, 500, err.Error())
		return
	}
	var req wordlistReq
	if err := decodeJSON(w, r, &req); err != nil {
		reconErr(w, 400, "bad json: "+err.Error())
		return
	}
	if req.Name != "" {
		ex.Name = strings.TrimSpace(req.Name)
	}
	if req.Kind != "" {
		ex.Kind = req.Kind
	}
	if req.Path != "" {
		ex.Path = req.Path
		if size, hash, err := ComputeWordlistMeta(ex.Path); err == nil {
			ex.SizeBytes = size
			ex.SHA256 = hash
		}
	}
	if req.URL != "" {
		ex.URL = req.URL
	}
	if req.Tier != "" {
		if !validTier(req.Tier) {
			reconErr(w, 400, "invalid tier")
			return
		}
		ex.Tier = req.Tier
	}
	if req.Description != "" {
		ex.Description = req.Description
	}
	if req.Enabled != nil {
		ex.Enabled = *req.Enabled
	}
	saved, err := store.UpsertWordlist(r.Context(), ex)
	if err != nil {
		reconErr(w, 500, err.Error())
		return
	}
	reconJSON(w, 200, map[string]any{"wordlist": saved})
}

func (m *Module) handleDeleteWordlist(w http.ResponseWriter, r *http.Request) {
	store, _, _, ok := m.readyStore(w)
	if !ok {
		return
	}
	id, err := parsePathID(r)
	if err != nil || id <= 0 {
		reconErr(w, 400, "invalid id")
		return
	}
	if err := store.DeleteWordlist(r.Context(), id); err != nil {
		reconErr(w, 500, err.Error())
		return
	}
	reconJSON(w, 200, map[string]any{"deleted": true})
}

// ---------- proxies ----------

func (m *Module) handleListProxies(w http.ResponseWriter, r *http.Request) {
	store, _, _, ok := m.readyStore(w)
	if !ok {
		return
	}
	proxies, err := store.ListProxies(r.Context())
	if err != nil {
		reconErr(w, 500, err.Error())
		return
	}
	views := make([]Proxy, 0, len(proxies))
	for _, p := range proxies {
		views = append(views, ProxyPublicView(p))
	}
	reconJSON(w, 200, map[string]any{"proxies": views})
}

type proxyReq struct {
	Label          string  `json:"label"`
	Class          string  `json:"class"`
	Endpoint       string  `json:"endpoint"`
	AuthRef        *string `json:"auth_ref"`
	Region         string  `json:"region"`
	MaxConcurrency int     `json:"max_concurrency"`
	HealthScore    float64 `json:"health_score"`
	Enabled        *bool   `json:"enabled"`
}

func (m *Module) handleUpsertProxy(w http.ResponseWriter, r *http.Request) {
	store, _, _, ok := m.readyStore(w)
	if !ok {
		return
	}
	var req proxyReq
	if err := decodeJSON(w, r, &req); err != nil {
		reconErr(w, 400, "bad json: "+err.Error())
		return
	}
	p := Proxy{
		Label: strings.TrimSpace(req.Label), Class: strings.ToLower(strings.TrimSpace(req.Class)),
		Endpoint: strings.TrimSpace(req.Endpoint), Region: req.Region,
		MaxConcurrency: req.MaxConcurrency, HealthScore: req.HealthScore, Enabled: true,
	}
	if req.AuthRef != nil {
		p.AuthRef = strings.TrimSpace(*req.AuthRef)
	}
	if req.Enabled != nil {
		p.Enabled = *req.Enabled
	}
	if p.Class == "" {
		p.Class = ProxyServer
	}
	if !validProxyClass(p.Class) {
		reconErr(w, 400, "invalid proxy class")
		return
	}
	if p.MaxConcurrency <= 0 {
		p.MaxConcurrency = 1
	}
	if p.HealthScore <= 0 {
		p.HealthScore = 1.0
	}
	if err := ValidateProxy(p); err != nil {
		reconErr(w, 400, err.Error())
		return
	}
	saved, err := store.UpsertProxy(r.Context(), p)
	if err != nil {
		reconErr(w, 500, err.Error())
		return
	}
	m.publish(r.Context(), "recon.proxy.upserted", map[string]any{"id": saved.ID, "class": saved.Class})
	reconJSON(w, 200, map[string]any{"proxy": ProxyPublicView(saved)})
}

func (m *Module) handleUpdateProxy(w http.ResponseWriter, r *http.Request) {
	store, _, _, ok := m.readyStore(w)
	if !ok {
		return
	}
	id, err := parsePathID(r)
	if err != nil || id <= 0 {
		reconErr(w, 400, "invalid id")
		return
	}
	ex, err := store.GetProxy(r.Context(), id)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			reconErr(w, 404, "proxy not found")
			return
		}
		reconErr(w, 500, err.Error())
		return
	}
	var req proxyReq
	if err := decodeJSON(w, r, &req); err != nil {
		reconErr(w, 400, "bad json: "+err.Error())
		return
	}
	if req.Label != "" {
		ex.Label = req.Label
	}
	if req.Class != "" {
		req.Class = strings.ToLower(strings.TrimSpace(req.Class))
		if !validProxyClass(req.Class) {
			reconErr(w, 400, "invalid proxy class")
			return
		}
		ex.Class = req.Class
	}
	if req.Endpoint != "" {
		ex.Endpoint = strings.TrimSpace(req.Endpoint)
	}
	if req.AuthRef != nil {
		ex.AuthRef = strings.TrimSpace(*req.AuthRef)
	}
	if req.Region != "" {
		ex.Region = req.Region
	}
	if req.MaxConcurrency > 0 {
		ex.MaxConcurrency = req.MaxConcurrency
	}
	if req.HealthScore > 0 {
		ex.HealthScore = req.HealthScore
	}
	if req.Enabled != nil {
		ex.Enabled = *req.Enabled
	}
	if err := ValidateProxy(ex); err != nil {
		reconErr(w, 400, err.Error())
		return
	}
	saved, err := store.UpsertProxy(r.Context(), ex)
	if err != nil {
		reconErr(w, 500, err.Error())
		return
	}
	reconJSON(w, 200, map[string]any{"proxy": ProxyPublicView(saved)})
}

func (m *Module) handleDeleteProxy(w http.ResponseWriter, r *http.Request) {
	store, _, _, ok := m.readyStore(w)
	if !ok {
		return
	}
	id, err := parsePathID(r)
	if err != nil || id <= 0 {
		reconErr(w, 400, "invalid id")
		return
	}
	if err := store.DeleteProxy(r.Context(), id); err != nil {
		reconErr(w, 500, err.Error())
		return
	}
	reconJSON(w, 200, map[string]any{"deleted": true})
}

func (m *Module) handleTestProxy(w http.ResponseWriter, r *http.Request) {
	store, _, _, ok := m.readyStore(w)
	if !ok {
		return
	}
	id, err := parsePathID(r)
	if err != nil || id <= 0 {
		reconErr(w, 400, "invalid id")
		return
	}
	p, err := store.GetProxy(r.Context(), id)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			reconErr(w, 404, "proxy not found")
			return
		}
		reconErr(w, 500, err.Error())
		return
	}
	var req struct {
		URL     string `json:"url"`
		Timeout int    `json:"timeout_seconds"`
	}
	_ = decodeJSON(w, r, &req)
	probeURL := req.URL
	if probeURL == "" {
		probeURL = r.URL.Query().Get("url")
	}
	timeout := 5 * time.Second
	if req.Timeout > 0 {
		timeout = time.Duration(req.Timeout) * time.Second
	}
	getenv := m.getenv()
	health := TestProxy(r.Context(), p, probeURL, getenv, timeout)
	now := time.Now().UTC()
	var cd *time.Time
	if health.OK {
		_ = store.UpdateProxyHealth(r.Context(), id, health.HealthScore, nil, "", now)
	} else {
		t := now.Add(2 * time.Minute)
		cd = &t
		_ = store.UpdateProxyHealth(r.Context(), id, p.HealthScore*0.5, cd, health.Error, now)
	}
	m.publish(r.Context(), "recon.proxy.tested", map[string]any{"id": id, "ok": health.OK})
	reconJSON(w, 200, map[string]any{"health": health, "proxy": ProxyPublicView(p)})
}

func (m *Module) getenv() func(string) string {
	m.mu.RLock()
	eng := m.engine
	m.mu.RUnlock()
	if eng != nil && eng.getenv != nil {
		return eng.getenv
	}
	return os.Getenv
}

// ---------- jobs ----------

type enqueueReq struct {
	JobType        string          `json:"job_type"`
	Target         string          `json:"target"`
	Profile        string          `json:"profile"`
	ProfileID      *int64          `json:"profile_id"`
	TaskID         string          `json:"task_id"`
	CompanyID      int64           `json:"company_id"`
	Priority       int             `json:"priority"`
	MaxAttempts    int             `json:"max_attempts"`
	DedupeKey      string          `json:"dedupe_key"`
	Params         json.RawMessage `json:"params"`
	BudgetRequests int             `json:"budget_requests"`
}

func (m *Module) handleEnqueueJob(w http.ResponseWriter, r *http.Request) {
	store, engine, _, ok := m.readyStore(w)
	if !ok {
		return
	}
	var req enqueueReq
	if err := decodeJSON(w, r, &req); err != nil {
		reconErr(w, 400, "bad json: "+err.Error())
		return
	}
	req.JobType = strings.ToLower(strings.TrimSpace(req.JobType))
	if !validJobType(req.JobType) {
		reconErr(w, 400, "invalid job_type")
		return
	}
	req.Target = strings.TrimSpace(req.Target)
	if req.Target == "" {
		reconErr(w, 400, "target is required")
		return
	}
	if req.MaxAttempts <= 0 {
		req.MaxAttempts = 3
	}
	params := req.Params
	if len(params) == 0 {
		params = json.RawMessage(`{}`)
	}
	job, created, err := store.EnqueueJob(r.Context(), Job{
		Type: req.JobType, Target: req.Target, Profile: strings.TrimSpace(req.Profile),
		ProfileID: req.ProfileID, TaskID: strings.TrimSpace(req.TaskID), CompanyID: req.CompanyID,
		State: JobPending, Priority: req.Priority, MaxAttempts: req.MaxAttempts,
		NextRun: time.Now().UTC(), DedupeKey: strings.TrimSpace(req.DedupeKey),
		Params: params, BudgetRequests: req.BudgetRequests, Source: "api",
	})
	if err != nil {
		reconErr(w, 500, err.Error())
		return
	}
	if created {
		engine.Kick()
		m.publish(r.Context(), "recon.job.enqueued", map[string]any{"job_id": job.ID, "job_type": job.Type, "target": job.Target})
	}
	code := 200
	if created {
		code = 201
	}
	reconJSON(w, code, map[string]any{"job": job, "created": created})
}

func (m *Module) handleListJobs(w http.ResponseWriter, r *http.Request) {
	store, _, _, ok := m.readyStore(w)
	if !ok {
		return
	}
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	offset, _ := strconv.Atoi(q.Get("offset"))
	companyID, _ := strconv.ParseInt(q.Get("company_id"), 10, 64)
	jobs, err := store.ListJobs(r.Context(), JobFilter{
		State: q.Get("state"), Type: q.Get("job_type"), TaskID: q.Get("task_id"),
		CompanyID: companyID, Target: q.Get("target"), Limit: limit, Offset: offset,
	})
	if err != nil {
		reconErr(w, 500, err.Error())
		return
	}
	reconJSON(w, 200, map[string]any{"jobs": jobs})
}

func (m *Module) handleGetJob(w http.ResponseWriter, r *http.Request) {
	store, _, _, ok := m.readyStore(w)
	if !ok {
		return
	}
	id, err := parsePathID(r)
	if err != nil || id <= 0 {
		reconErr(w, 400, "invalid id")
		return
	}
	job, err := store.GetJob(r.Context(), id)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			reconErr(w, 404, "job not found")
			return
		}
		reconErr(w, 500, err.Error())
		return
	}
	runs, _ := store.ListRuns(r.Context(), RunFilter{JobID: id, Limit: 20})
	results, _ := store.ListResults(r.Context(), ResultFilter{JobID: id, Limit: 100})
	reconJSON(w, 200, map[string]any{"job": job, "runs": runs, "results": results})
}

func (m *Module) handleCancelJob(w http.ResponseWriter, r *http.Request) {
	store, engine, _, ok := m.readyStore(w)
	if !ok {
		return
	}
	id, err := parsePathID(r)
	if err != nil || id <= 0 {
		reconErr(w, 400, "invalid id")
		return
	}
	okCancel, err := engine.CancelJob(r.Context(), id)
	if err != nil {
		reconErr(w, 500, err.Error())
		return
	}
	if !okCancel {
		reconErr(w, 409, "job is not cancellable")
		return
	}
	job, _ := store.GetJob(r.Context(), id)
	reconJSON(w, 200, map[string]any{"cancelled": true, "job": job})
}

func (m *Module) handleRetryJob(w http.ResponseWriter, r *http.Request) {
	store, engine, _, ok := m.readyStore(w)
	if !ok {
		return
	}
	id, err := parsePathID(r)
	if err != nil || id <= 0 {
		reconErr(w, 400, "invalid id")
		return
	}
	retried, err := store.RetryJob(r.Context(), id, time.Now().UTC())
	if err != nil {
		reconErr(w, 500, err.Error())
		return
	}
	if !retried {
		reconErr(w, 409, "job cannot be retried in its current state")
		return
	}
	engine.Kick()
	job, _ := store.GetJob(r.Context(), id)
	reconJSON(w, 200, map[string]any{"retried": true, "job": job})
}

func (m *Module) handleListRuns(w http.ResponseWriter, r *http.Request) {
	store, _, _, ok := m.readyStore(w)
	if !ok {
		return
	}
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	jobID, _ := strconv.ParseInt(q.Get("job_id"), 10, 64)
	runs, err := store.ListRuns(r.Context(), RunFilter{JobID: jobID, State: q.Get("state"), Limit: limit})
	if err != nil {
		reconErr(w, 500, err.Error())
		return
	}
	reconJSON(w, 200, map[string]any{"runs": runs})
}

func (m *Module) handleListResults(w http.ResponseWriter, r *http.Request) {
	store, _, _, ok := m.readyStore(w)
	if !ok {
		return
	}
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	offset, _ := strconv.Atoi(q.Get("offset"))
	jobID, _ := strconv.ParseInt(q.Get("job_id"), 10, 64)
	companyID, _ := strconv.ParseInt(q.Get("company_id"), 10, 64)
	results, err := store.ListResults(r.Context(), ResultFilter{
		JobID: jobID, TaskID: q.Get("task_id"), Type: q.Get("result_type"),
		Target: q.Get("target"), CompanyID: companyID, Limit: limit, Offset: offset,
	})
	if err != nil {
		reconErr(w, 500, err.Error())
		return
	}
	reconJSON(w, 200, map[string]any{"results": results})
}

func (m *Module) handleStats(w http.ResponseWriter, r *http.Request) {
	_, engine, reactive, ok := m.readyStore(w)
	if !ok {
		return
	}
	st, err := engine.Stats(r.Context(), reactive)
	if err != nil {
		reconErr(w, 500, err.Error())
		return
	}
	reconJSON(w, 200, st)
}

func (m *Module) handlePause(w http.ResponseWriter, r *http.Request) {
	_, engine, _, ok := m.readyStore(w)
	if !ok {
		return
	}
	engine.Pause()
	m.publish(r.Context(), "recon.scheduler.paused", map[string]any{})
	reconJSON(w, 200, map[string]any{"paused": true})
}

func (m *Module) handleResume(w http.ResponseWriter, r *http.Request) {
	_, engine, _, ok := m.readyStore(w)
	if !ok {
		return
	}
	engine.Resume()
	m.publish(r.Context(), "recon.scheduler.resumed", map[string]any{})
	reconJSON(w, 200, map[string]any{"paused": false})
}

func (m *Module) handleGetReactive(w http.ResponseWriter, r *http.Request) {
	_, _, reactive, ok := m.readyStore(w)
	if !ok {
		return
	}
	reconJSON(w, 200, map[string]any{"config": reactive.Config()})
}

func (m *Module) handleSetReactive(w http.ResponseWriter, r *http.Request) {
	_, _, reactive, ok := m.readyStore(w)
	if !ok {
		return
	}
	var cfg ReactiveConfig
	if err := decodeJSON(w, r, &cfg); err != nil {
		reconErr(w, 400, "bad json: "+err.Error())
		return
	}
	for _, rule := range cfg.Rules {
		if !validJobType(rule.JobType) {
			reconErr(w, 400, fmt.Sprintf("invalid rule job_type %q", rule.JobType))
			return
		}
	}
	if len(cfg.Rules) == 0 {
		cfg.Rules = DefaultReactiveConfig().Rules
	}
	if cfg.DefaultTier == "" {
		cfg.DefaultTier = TierDefault
	}
	if err := reactive.SetConfig(cfg); err != nil {
		reconErr(w, 500, err.Error())
		return
	}
	reconJSON(w, 200, map[string]any{"config": reactive.Config()})
}

func (m *Module) handleListTools(w http.ResponseWriter, r *http.Request) {
	m.mu.RLock()
	eng := m.engine
	m.mu.RUnlock()
	if eng == nil {
		reconErr(w, 503, "recon module not initialized")
		return
	}
	type toolInfo struct {
		Name      string `json:"name"`
		Kind      string `json:"kind"`
		Binary    string `json:"binary"`
		Available bool   `json:"available"`
	}
	var out []toolInfo
	for _, name := range eng.registry.Names() {
		t, _ := eng.registry.Get(name)
		bin := t.DefaultBinary()
		if b := eng.binaries[name]; b != "" {
			bin = b
		}
		_, err := tools.LookPath(bin)
		out = append(out, toolInfo{Name: name, Kind: t.Kind(), Binary: bin, Available: err == nil})
	}
	reconJSON(w, 200, map[string]any{"tools": out})
}

func (m *Module) publish(ctx context.Context, typ string, payload map[string]any) {
	m.mu.RLock()
	eng := m.engine
	m.mu.RUnlock()
	if eng == nil || eng.events == nil {
		return
	}
	_ = kernel.EventAssetCreated // keep kernel import used for future event constants
	eng.events.Publish(ctx, kernel.Event{Type: typ, Payload: payload})
}
