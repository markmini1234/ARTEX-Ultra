package recon

import (
	"context"
	"sort"
	"sync"
	"time"
)

// MemoryStore is an in-memory Store used by tests and standalone embeddings.
type MemoryStore struct {
	mu        sync.RWMutex
	profiles  map[int64]Profile
	wordlists map[int64]Wordlist
	proxies   map[int64]Proxy
	jobs      map[int64]Job
	runs      map[int64]Run
	results   map[int64]Result
	next      map[string]int64
}

func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		profiles:  map[int64]Profile{},
		wordlists: map[int64]Wordlist{},
		proxies:   map[int64]Proxy{},
		jobs:      map[int64]Job{},
		runs:      map[int64]Run{},
		results:   map[int64]Result{},
		next:      map[string]int64{},
	}
}

func (m *MemoryStore) id(kind string) int64 {
	m.next[kind]++
	return m.next[kind]
}

func (m *MemoryStore) ListProfiles(context.Context) ([]Profile, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]Profile, 0, len(m.profiles))
	for _, p := range m.profiles {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func (m *MemoryStore) GetProfile(_ context.Context, id int64) (Profile, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	p, ok := m.profiles[id]
	if !ok {
		return Profile{}, ErrNotFound
	}
	return p, nil
}

func (m *MemoryStore) GetProfileByName(_ context.Context, name string) (Profile, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, p := range m.profiles {
		if p.Name == name {
			return p, nil
		}
	}
	return Profile{}, ErrNotFound
}

func (m *MemoryStore) UpsertProfile(_ context.Context, p Profile) (Profile, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if p.Tier == "" {
		p.Tier = TierDefault
	}
	if p.Concurrency <= 0 {
		p.Concurrency = 4
	}
	if p.MaxDepth <= 0 {
		p.MaxDepth = 2
	}
	now := time.Now().UTC()
	if p.ID == 0 {
		for id, ex := range m.profiles {
			if ex.Name == p.Name {
				p.ID = id
				break
			}
		}
	}
	if p.ID == 0 {
		p.ID = m.id("profile")
		p.CreatedAt = now
	} else if ex, ok := m.profiles[p.ID]; ok {
		p.CreatedAt = ex.CreatedAt
	} else {
		p.CreatedAt = now
	}
	p.UpdatedAt = now
	m.profiles[p.ID] = p
	return p, nil
}

func (m *MemoryStore) DeleteProfile(_ context.Context, id int64) error {
	m.mu.Lock()
	delete(m.profiles, id)
	m.mu.Unlock()
	return nil
}

func (m *MemoryStore) ListWordlists(context.Context) ([]Wordlist, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]Wordlist, 0, len(m.wordlists))
	for _, w := range m.wordlists {
		out = append(out, w)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func (m *MemoryStore) GetWordlist(_ context.Context, id int64) (Wordlist, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	w, ok := m.wordlists[id]
	if !ok {
		return Wordlist{}, ErrNotFound
	}
	return w, nil
}

func (m *MemoryStore) UpsertWordlist(_ context.Context, w Wordlist) (Wordlist, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if w.Kind == "" {
		w.Kind = "dir"
	}
	if w.Tier == "" {
		w.Tier = TierDefault
	}
	now := time.Now().UTC()
	if w.ID == 0 {
		for id, ex := range m.wordlists {
			if ex.Name == w.Name {
				w.ID = id
				break
			}
		}
	}
	if w.ID == 0 {
		w.ID = m.id("wordlist")
		w.CreatedAt = now
	} else if ex, ok := m.wordlists[w.ID]; ok {
		w.CreatedAt = ex.CreatedAt
	} else {
		w.CreatedAt = now
	}
	w.UpdatedAt = now
	m.wordlists[w.ID] = w
	return w, nil
}

func (m *MemoryStore) DeleteWordlist(_ context.Context, id int64) error {
	m.mu.Lock()
	delete(m.wordlists, id)
	m.mu.Unlock()
	return nil
}

func (m *MemoryStore) ListProxies(context.Context) ([]Proxy, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]Proxy, 0, len(m.proxies))
	for _, p := range m.proxies {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func (m *MemoryStore) GetProxy(_ context.Context, id int64) (Proxy, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	p, ok := m.proxies[id]
	if !ok {
		return Proxy{}, ErrNotFound
	}
	return p, nil
}

func (m *MemoryStore) UpsertProxy(_ context.Context, p Proxy) (Proxy, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if p.Class == "" {
		p.Class = ProxyServer
	}
	if p.MaxConcurrency <= 0 {
		p.MaxConcurrency = 1
	}
	if p.HealthScore == 0 {
		p.HealthScore = 1.0
	}
	now := time.Now().UTC()
	if p.ID == 0 {
		p.ID = m.id("proxy")
		p.CreatedAt = now
	} else if ex, ok := m.proxies[p.ID]; ok {
		p.CreatedAt = ex.CreatedAt
	} else {
		p.CreatedAt = now
	}
	p.UpdatedAt = now
	m.proxies[p.ID] = p
	return p, nil
}

func (m *MemoryStore) DeleteProxy(_ context.Context, id int64) error {
	m.mu.Lock()
	delete(m.proxies, id)
	m.mu.Unlock()
	return nil
}

func (m *MemoryStore) UpdateProxyHealth(_ context.Context, id int64, score float64, cooldownUntil *time.Time, lastError string, checkedAt time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.proxies[id]
	if !ok {
		return ErrNotFound
	}
	p.HealthScore = score
	p.CooldownUntil = cooldownUntil
	p.LastError = lastError
	t := checkedAt
	p.LastCheckedAt = &t
	p.UpdatedAt = time.Now().UTC()
	m.proxies[id] = p
	return nil
}

func (m *MemoryStore) EnqueueJob(_ context.Context, j Job) (Job, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now().UTC()
	if j.State == "" {
		j.State = JobPending
	}
	if j.MaxAttempts <= 0 {
		j.MaxAttempts = 3
	}
	if j.NextRun.IsZero() {
		j.NextRun = now
	}
	if j.DedupeKey != "" {
		for _, ex := range m.jobs {
			if ex.DedupeKey == j.DedupeKey {
				return ex, false, nil
			}
		}
	}
	j.ID = m.id("job")
	j.CreatedAt = now
	j.UpdatedAt = now
	m.jobs[j.ID] = j
	return j, true, nil
}

func (m *MemoryStore) GetJob(_ context.Context, id int64) (Job, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	j, ok := m.jobs[id]
	if !ok {
		return Job{}, ErrNotFound
	}
	return j, nil
}

func (m *MemoryStore) ListJobs(_ context.Context, f JobFilter) ([]Job, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	limit := f.Limit
	if limit <= 0 {
		limit = 100
	}
	var out []Job
	for _, j := range m.jobs {
		if f.State != "" && j.State != f.State {
			continue
		}
		if f.Type != "" && j.Type != f.Type {
			continue
		}
		if f.TaskID != "" && j.TaskID != f.TaskID {
			continue
		}
		if f.CompanyID != 0 && j.CompanyID != f.CompanyID {
			continue
		}
		if f.Target != "" && j.Target != f.Target {
			continue
		}
		out = append(out, j)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Priority != out[j].Priority {
			return out[i].Priority > out[j].Priority
		}
		return out[i].ID > out[j].ID
	})
	if f.Offset >= len(out) {
		return []Job{}, nil
	}
	out = out[f.Offset:]
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (m *MemoryStore) ListRunnable(_ context.Context, now time.Time, limit int) ([]Job, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if limit <= 0 {
		limit = 100
	}
	var out []Job
	for _, j := range m.jobs {
		if (j.State == JobPending || j.State == JobQueued) && !j.NextRun.After(now) {
			out = append(out, j)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Priority != out[j].Priority {
			return out[i].Priority > out[j].Priority
		}
		if !out[i].NextRun.Equal(out[j].NextRun) {
			return out[i].NextRun.Before(out[j].NextRun)
		}
		return out[i].ID < out[j].ID
	})
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (m *MemoryStore) ClaimJob(_ context.Context, id int64, worker string, leaseUntil time.Time) (Job, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	j, ok := m.jobs[id]
	if !ok || (j.State != JobPending && j.State != JobQueued) {
		return Job{}, false, nil
	}
	now := time.Now().UTC()
	j.State = JobRunning
	j.Worker = worker
	j.LeaseUntil = &leaseUntil
	j.Attempts++
	if j.StartedAt == nil {
		j.StartedAt = &now
	}
	j.UpdatedAt = now
	m.jobs[id] = j
	return j, true, nil
}

func (m *MemoryStore) SaveJob(_ context.Context, j Job) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.jobs[j.ID]; !ok {
		return ErrNotFound
	}
	j.UpdatedAt = time.Now().UTC()
	m.jobs[j.ID] = j
	return nil
}

func (m *MemoryStore) CancelJob(_ context.Context, id int64, now time.Time) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	j, ok := m.jobs[id]
	if !ok || (j.State != JobPending && j.State != JobQueued && j.State != JobRunning) {
		return false, nil
	}
	j.State = JobCancelled
	j.FinishedAt = &now
	j.LeaseUntil = nil
	j.UpdatedAt = now
	m.jobs[id] = j
	return true, nil
}

func (m *MemoryStore) RetryJob(_ context.Context, id int64, now time.Time) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	j, ok := m.jobs[id]
	if !ok || (j.State != JobFailed && j.State != JobCancelled && j.State != JobDone) {
		return false, nil
	}
	j.State = JobQueued
	j.NextRun = now
	j.LastError = ""
	j.FinishedAt = nil
	j.LeaseUntil = nil
	j.UpdatedAt = now
	m.jobs[id] = j
	return true, nil
}

func (m *MemoryStore) RequeueStale(_ context.Context, now time.Time) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var n int64
	for id, j := range m.jobs {
		if j.State == JobRunning && (j.LeaseUntil == nil || j.LeaseUntil.Before(now)) {
			j.State = JobQueued
			j.Worker = ""
			j.LeaseUntil = nil
			j.NextRun = now
			j.UpdatedAt = now
			m.jobs[id] = j
			n++
		}
	}
	return n, nil
}

func (m *MemoryStore) CountJobs(context.Context) (map[string]int, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := map[string]int{}
	for _, j := range m.jobs {
		out[j.State]++
	}
	return out, nil
}

func (m *MemoryStore) CountJobsByType(context.Context) (map[string]int, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := map[string]int{}
	for _, j := range m.jobs {
		out[j.Type]++
	}
	return out, nil
}

func (m *MemoryStore) CreateRun(_ context.Context, r Run) (Run, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if r.State == "" {
		r.State = "running"
	}
	r.ID = m.id("run")
	r.CreatedAt = time.Now().UTC()
	m.runs[r.ID] = r
	return r, nil
}

func (m *MemoryStore) FinishRun(_ context.Context, r Run) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	ex, ok := m.runs[r.ID]
	if !ok {
		return ErrNotFound
	}
	ex.State = r.State
	ex.ExitCode = r.ExitCode
	ex.ElapsedMS = r.ElapsedMS
	ex.ItemsCount = r.ItemsCount
	ex.Error = r.Error
	ex.Output = r.Output
	ex.FinishedAt = r.FinishedAt
	m.runs[r.ID] = ex
	return nil
}

func (m *MemoryStore) ListRuns(_ context.Context, f RunFilter) ([]Run, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	limit := f.Limit
	if limit <= 0 {
		limit = 100
	}
	var out []Run
	for _, r := range m.runs {
		if f.JobID != 0 && r.JobID != f.JobID {
			continue
		}
		if f.State != "" && r.State != f.State {
			continue
		}
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID > out[j].ID })
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (m *MemoryStore) CountRuns(context.Context) (int, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return len(m.runs), nil
}

func (m *MemoryStore) InsertResult(_ context.Context, r Result) (Result, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, ex := range m.results {
		if ex.Type == r.Type && ex.Canonical == r.Canonical && ex.TaskID == r.TaskID && ex.CompanyID == r.CompanyID {
			return ex, false, nil
		}
	}
	r.ID = m.id("result")
	r.CreatedAt = time.Now().UTC()
	m.results[r.ID] = r
	return r, true, nil
}

func (m *MemoryStore) ListResults(_ context.Context, f ResultFilter) ([]Result, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	limit := f.Limit
	if limit <= 0 {
		limit = 100
	}
	var out []Result
	for _, r := range m.results {
		if f.JobID != 0 && (r.JobID == nil || *r.JobID != f.JobID) {
			continue
		}
		if f.TaskID != "" && r.TaskID != f.TaskID {
			continue
		}
		if f.Type != "" && r.Type != f.Type {
			continue
		}
		if f.Target != "" && r.Target != f.Target {
			continue
		}
		if f.CompanyID != 0 && r.CompanyID != f.CompanyID {
			continue
		}
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID > out[j].ID })
	if f.Offset >= len(out) {
		return []Result{}, nil
	}
	out = out[f.Offset:]
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (m *MemoryStore) CountResults(context.Context) (int, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return len(m.results), nil
}
