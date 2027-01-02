package recon

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// ErrNotFound is returned when a recon record does not exist.
var ErrNotFound = errors.New("recon: not found")

// Store is the persistence contract used by the scheduler, reactive loop and
// API. SQLStore is the production PostgreSQL implementation; MemoryStore is
// used by tests and lightweight embeddings.
type Store interface {
	ListProfiles(ctx context.Context) ([]Profile, error)
	GetProfile(ctx context.Context, id int64) (Profile, error)
	GetProfileByName(ctx context.Context, name string) (Profile, error)
	UpsertProfile(ctx context.Context, p Profile) (Profile, error)
	DeleteProfile(ctx context.Context, id int64) error

	ListWordlists(ctx context.Context) ([]Wordlist, error)
	GetWordlist(ctx context.Context, id int64) (Wordlist, error)
	UpsertWordlist(ctx context.Context, w Wordlist) (Wordlist, error)
	DeleteWordlist(ctx context.Context, id int64) error

	ListProxies(ctx context.Context) ([]Proxy, error)
	GetProxy(ctx context.Context, id int64) (Proxy, error)
	UpsertProxy(ctx context.Context, p Proxy) (Proxy, error)
	DeleteProxy(ctx context.Context, id int64) error
	UpdateProxyHealth(ctx context.Context, id int64, score float64, cooldownUntil *time.Time, lastError string, checkedAt time.Time) error

	EnqueueJob(ctx context.Context, j Job) (Job, bool, error)
	GetJob(ctx context.Context, id int64) (Job, error)
	ListJobs(ctx context.Context, f JobFilter) ([]Job, error)
	ListRunnable(ctx context.Context, now time.Time, limit int) ([]Job, error)
	ClaimJob(ctx context.Context, id int64, worker string, leaseUntil time.Time) (Job, bool, error)
	SaveJob(ctx context.Context, j Job) error
	CancelJob(ctx context.Context, id int64, now time.Time) (bool, error)
	RetryJob(ctx context.Context, id int64, now time.Time) (bool, error)
	RequeueStale(ctx context.Context, now time.Time) (int64, error)
	CountJobs(ctx context.Context) (map[string]int, error)
	CountJobsByType(ctx context.Context) (map[string]int, error)

	CreateRun(ctx context.Context, r Run) (Run, error)
	FinishRun(ctx context.Context, r Run) error
	ListRuns(ctx context.Context, f RunFilter) ([]Run, error)
	CountRuns(ctx context.Context) (int, error)

	InsertResult(ctx context.Context, r Result) (Result, bool, error)
	ListResults(ctx context.Context, f ResultFilter) ([]Result, error)
	CountResults(ctx context.Context) (int, error)
}

// SQLStore is the PostgreSQL Store implementation.
type SQLStore struct{ db *sql.DB }

func NewSQLStore(db *sql.DB) *SQLStore { return &SQLStore{db: db} }

const profileCols = `id, name, description, tool_set, tier, concurrency, rate_limit, max_depth, wordlist_id, config, enabled, created_at, updated_at`
const wordlistCols = `id, name, kind, path, url, tier, sha256, size_bytes, description, enabled, created_at, updated_at`
const proxyCols = `id, label, class, endpoint, auth_ref, region, max_concurrency, health_score, cooldown_until, enabled, last_checked_at, last_error, created_at, updated_at`
const jobCols = `id, job_type, target, profile_id, profile, task_id, company_id, state, priority, attempts, max_attempts, next_run, dedupe_key, params, checkpoint, budget_requests, budget_used, worker, lease_until, last_error, source, created_at, updated_at, started_at, finished_at`
const runCols = `id, job_id, attempt, tool, state, exit_code, elapsed_ms, items_count, proxy_id, error, output, started_at, finished_at, created_at`
const resultCols = `id, run_id, job_id, task_id, company_id, result_type, canonical, target, data, created_at`

type scanner interface{ Scan(dest ...any) error }

func scanProfile(s scanner) (Profile, error) {
	var p Profile
	var ts, cfg []byte
	var wl sql.NullInt64
	err := s.Scan(&p.ID, &p.Name, &p.Description, &ts, &p.Tier, &p.Concurrency, &p.RateLimit, &p.MaxDepth, &wl, &cfg, &p.Enabled, &p.CreatedAt, &p.UpdatedAt)
	if err != nil {
		return p, err
	}
	p.ToolSet = cleanJSON(ts)
	p.Config = cleanJSON(cfg)
	if wl.Valid {
		v := wl.Int64
		p.WordlistID = &v
	}
	return p, nil
}

func scanWordlist(s scanner) (Wordlist, error) {
	var w Wordlist
	err := s.Scan(&w.ID, &w.Name, &w.Kind, &w.Path, &w.URL, &w.Tier, &w.SHA256, &w.SizeBytes, &w.Description, &w.Enabled, &w.CreatedAt, &w.UpdatedAt)
	return w, err
}

func scanProxy(s scanner) (Proxy, error) {
	var p Proxy
	var cd, lc sql.NullTime
	err := s.Scan(&p.ID, &p.Label, &p.Class, &p.Endpoint, &p.AuthRef, &p.Region, &p.MaxConcurrency, &p.HealthScore, &cd, &p.Enabled, &lc, &p.LastError, &p.CreatedAt, &p.UpdatedAt)
	if err != nil {
		return p, err
	}
	if cd.Valid {
		t := cd.Time
		p.CooldownUntil = &t
	}
	if lc.Valid {
		t := lc.Time
		p.LastCheckedAt = &t
	}
	return p, nil
}

func scanJob(s scanner) (Job, error) {
	var j Job
	var pid sql.NullInt64
	var params, cp []byte
	var lease, started, finished sql.NullTime
	err := s.Scan(&j.ID, &j.Type, &j.Target, &pid, &j.Profile, &j.TaskID, &j.CompanyID, &j.State, &j.Priority, &j.Attempts, &j.MaxAttempts, &j.NextRun, &j.DedupeKey, &params, &cp, &j.BudgetRequests, &j.BudgetUsed, &j.Worker, &lease, &j.LastError, &j.Source, &j.CreatedAt, &j.UpdatedAt, &started, &finished)
	if err != nil {
		return j, err
	}
	j.Params = cleanJSON(params)
	j.Checkpoint = cleanJSON(cp)
	if pid.Valid {
		v := pid.Int64
		j.ProfileID = &v
	}
	if lease.Valid {
		t := lease.Time
		j.LeaseUntil = &t
	}
	if started.Valid {
		t := started.Time
		j.StartedAt = &t
	}
	if finished.Valid {
		t := finished.Time
		j.FinishedAt = &t
	}
	return j, nil
}

func scanRun(s scanner) (Run, error) {
	var r Run
	var pid sql.NullInt64
	var started, finished sql.NullTime
	err := s.Scan(&r.ID, &r.JobID, &r.Attempt, &r.Tool, &r.State, &r.ExitCode, &r.ElapsedMS, &r.ItemsCount, &pid, &r.Error, &r.Output, &started, &finished, &r.CreatedAt)
	if err != nil {
		return r, err
	}
	if pid.Valid {
		v := pid.Int64
		r.ProxyID = &v
	}
	if started.Valid {
		t := started.Time
		r.StartedAt = &t
	}
	if finished.Valid {
		t := finished.Time
		r.FinishedAt = &t
	}
	return r, nil
}

func scanResult(s scanner) (Result, error) {
	var r Result
	var rid, jid sql.NullInt64
	var data []byte
	err := s.Scan(&r.ID, &rid, &jid, &r.TaskID, &r.CompanyID, &r.Type, &r.Canonical, &r.Target, &data, &r.CreatedAt)
	if err != nil {
		return r, err
	}
	if rid.Valid {
		v := rid.Int64
		r.RunID = &v
	}
	if jid.Valid {
		v := jid.Int64
		r.JobID = &v
	}
	r.Data = cleanJSON(data)
	return r, nil
}

func cleanJSON(b []byte) json.RawMessage {
	if len(b) == 0 {
		return json.RawMessage(`{}`)
	}
	return json.RawMessage(append([]byte(nil), b...))
}

func jsonOrEmpty(b json.RawMessage) string {
	if len(b) == 0 {
		return "{}"
	}
	return string(b)
}

func (s *SQLStore) ListProfiles(ctx context.Context) ([]Profile, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+profileCols+` FROM ext_recon_profiles ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Profile{}
	for rows.Next() {
		p, err := scanProfile(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func (s *SQLStore) GetProfile(ctx context.Context, id int64) (Profile, error) {
	p, err := scanProfile(s.db.QueryRowContext(ctx, `SELECT `+profileCols+` FROM ext_recon_profiles WHERE id=$1`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return Profile{}, ErrNotFound
	}
	return p, err
}

func (s *SQLStore) GetProfileByName(ctx context.Context, name string) (Profile, error) {
	p, err := scanProfile(s.db.QueryRowContext(ctx, `SELECT `+profileCols+` FROM ext_recon_profiles WHERE name=$1`, name))
	if errors.Is(err, sql.ErrNoRows) {
		return Profile{}, ErrNotFound
	}
	return p, err
}

func (s *SQLStore) UpsertProfile(ctx context.Context, p Profile) (Profile, error) {
	if p.Name == "" {
		return Profile{}, fmt.Errorf("recon: profile name required")
	}
	if p.Tier == "" {
		p.Tier = TierDefault
	}
	if p.Concurrency <= 0 {
		p.Concurrency = 4
	}
	if p.MaxDepth <= 0 {
		p.MaxDepth = 2
	}
	row := s.db.QueryRowContext(ctx, `
INSERT INTO ext_recon_profiles(name, description, tool_set, tier, concurrency, rate_limit, max_depth, wordlist_id, config, enabled)
VALUES ($1,$2,$3::jsonb,$4,$5,$6,$7,$8,$9::jsonb,$10)
ON CONFLICT (name) DO UPDATE SET
  description=EXCLUDED.description, tool_set=EXCLUDED.tool_set, tier=EXCLUDED.tier,
  concurrency=EXCLUDED.concurrency, rate_limit=EXCLUDED.rate_limit, max_depth=EXCLUDED.max_depth,
  wordlist_id=EXCLUDED.wordlist_id, config=EXCLUDED.config, enabled=EXCLUDED.enabled, updated_at=now()
RETURNING `+profileCols,
		p.Name, p.Description, jsonOrEmpty(p.ToolSet), p.Tier, p.Concurrency, p.RateLimit, p.MaxDepth,
		nullableInt64(p.WordlistID), jsonOrEmpty(p.Config), p.Enabled)
	return scanProfile(row)
}

func nullableInt64(p *int64) any {
	if p == nil {
		return nil
	}
	return *p
}

func (s *SQLStore) DeleteProfile(ctx context.Context, id int64) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM ext_recon_profiles WHERE id=$1`, id)
	return err
}

func (s *SQLStore) ListWordlists(ctx context.Context) ([]Wordlist, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+wordlistCols+` FROM ext_recon_wordlists ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Wordlist{}
	for rows.Next() {
		w, err := scanWordlist(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, w)
	}
	return out, rows.Err()
}

func (s *SQLStore) GetWordlist(ctx context.Context, id int64) (Wordlist, error) {
	w, err := scanWordlist(s.db.QueryRowContext(ctx, `SELECT `+wordlistCols+` FROM ext_recon_wordlists WHERE id=$1`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return Wordlist{}, ErrNotFound
	}
	return w, err
}

func (s *SQLStore) UpsertWordlist(ctx context.Context, w Wordlist) (Wordlist, error) {
	if w.Name == "" {
		return Wordlist{}, fmt.Errorf("recon: wordlist name required")
	}
	if w.Kind == "" {
		w.Kind = "dir"
	}
	if w.Tier == "" {
		w.Tier = TierDefault
	}
	row := s.db.QueryRowContext(ctx, `
INSERT INTO ext_recon_wordlists(name, kind, path, url, tier, sha256, size_bytes, description, enabled)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
ON CONFLICT (name) DO UPDATE SET
  kind=EXCLUDED.kind, path=EXCLUDED.path, url=EXCLUDED.url, tier=EXCLUDED.tier,
  sha256=EXCLUDED.sha256, size_bytes=EXCLUDED.size_bytes, description=EXCLUDED.description,
  enabled=EXCLUDED.enabled, updated_at=now()
RETURNING `+wordlistCols,
		w.Name, w.Kind, w.Path, w.URL, w.Tier, w.SHA256, w.SizeBytes, w.Description, w.Enabled)
	return scanWordlist(row)
}

func (s *SQLStore) DeleteWordlist(ctx context.Context, id int64) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM ext_recon_wordlists WHERE id=$1`, id)
	return err
}

func (s *SQLStore) ListProxies(ctx context.Context) ([]Proxy, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+proxyCols+` FROM ext_recon_proxies ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Proxy{}
	for rows.Next() {
		p, err := scanProxy(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func (s *SQLStore) GetProxy(ctx context.Context, id int64) (Proxy, error) {
	p, err := scanProxy(s.db.QueryRowContext(ctx, `SELECT `+proxyCols+` FROM ext_recon_proxies WHERE id=$1`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return Proxy{}, ErrNotFound
	}
	return p, err
}

func (s *SQLStore) UpsertProxy(ctx context.Context, p Proxy) (Proxy, error) {
	if p.ID > 0 {
		row := s.db.QueryRowContext(ctx, `
UPDATE ext_recon_proxies SET label=$2, class=$3, endpoint=$4, auth_ref=$5, region=$6,
  max_concurrency=$7, health_score=$8, cooldown_until=$9, enabled=$10, last_error=$11, updated_at=now()
WHERE id=$1 RETURNING `+proxyCols,
			p.ID, p.Label, p.Class, p.Endpoint, p.AuthRef, p.Region, p.MaxConcurrency, p.HealthScore, p.CooldownUntil, p.Enabled, p.LastError)
		out, err := scanProxy(row)
		if errors.Is(err, sql.ErrNoRows) {
			return Proxy{}, ErrNotFound
		}
		return out, err
	}
	row := s.db.QueryRowContext(ctx, `
INSERT INTO ext_recon_proxies(label, class, endpoint, auth_ref, region, max_concurrency, health_score, cooldown_until, enabled, last_error)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) RETURNING `+proxyCols,
		p.Label, p.Class, p.Endpoint, p.AuthRef, p.Region, p.MaxConcurrency, p.HealthScore, p.CooldownUntil, p.Enabled, p.LastError)
	return scanProxy(row)
}

func (s *SQLStore) DeleteProxy(ctx context.Context, id int64) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM ext_recon_proxies WHERE id=$1`, id)
	return err
}

func (s *SQLStore) UpdateProxyHealth(ctx context.Context, id int64, score float64, cooldownUntil *time.Time, lastError string, checkedAt time.Time) error {
	_, err := s.db.ExecContext(ctx, `
UPDATE ext_recon_proxies SET health_score=$2, cooldown_until=$3, last_error=$4, last_checked_at=$5, updated_at=now()
WHERE id=$1`, id, score, cooldownUntil, lastError, checkedAt)
	return err
}

func (s *SQLStore) EnqueueJob(ctx context.Context, j Job) (Job, bool, error) {
	if j.State == "" {
		j.State = JobPending
	}
	if j.MaxAttempts <= 0 {
		j.MaxAttempts = 3
	}
	if j.NextRun.IsZero() {
		j.NextRun = time.Now().UTC()
	}
	if j.DedupeKey != "" {
		if existing, err := scanJob(s.db.QueryRowContext(ctx, `SELECT `+jobCols+` FROM ext_recon_jobs WHERE dedupe_key=$1`, j.DedupeKey)); err == nil {
			return existing, false, nil
		} else if !errors.Is(err, sql.ErrNoRows) {
			return Job{}, false, err
		}
	}
	row := s.db.QueryRowContext(ctx, `
INSERT INTO ext_recon_jobs(job_type, target, profile_id, profile, task_id, company_id, state, priority, max_attempts, next_run, dedupe_key, params, checkpoint, budget_requests, source)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12::jsonb,$13::jsonb,$14,$15)
RETURNING `+jobCols,
		j.Type, j.Target, nullableInt64(j.ProfileID), j.Profile, j.TaskID, j.CompanyID, j.State, j.Priority,
		j.MaxAttempts, j.NextRun, j.DedupeKey, jsonOrEmpty(j.Params), jsonOrEmpty(j.Checkpoint), j.BudgetRequests, j.Source)
	out, err := scanJob(row)
	return out, true, err
}

func (s *SQLStore) GetJob(ctx context.Context, id int64) (Job, error) {
	j, err := scanJob(s.db.QueryRowContext(ctx, `SELECT `+jobCols+` FROM ext_recon_jobs WHERE id=$1`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return Job{}, ErrNotFound
	}
	return j, err
}

func (s *SQLStore) ListJobs(ctx context.Context, f JobFilter) ([]Job, error) {
	limit := f.Limit
	if limit <= 0 {
		limit = 100
	}
	if limit > 1000 {
		limit = 1000
	}
	rows, err := s.db.QueryContext(ctx, `
SELECT `+jobCols+` FROM ext_recon_jobs
WHERE ($1='' OR state=$1) AND ($2='' OR job_type=$2) AND ($3='' OR task_id=$3)
  AND ($4=0 OR company_id=$4) AND ($5='' OR target=$5)
ORDER BY priority DESC, id DESC LIMIT $6 OFFSET $7`,
		f.State, f.Type, f.TaskID, f.CompanyID, f.Target, limit, f.Offset)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Job{}
	for rows.Next() {
		j, err := scanJob(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, j)
	}
	return out, rows.Err()
}

func (s *SQLStore) ListRunnable(ctx context.Context, now time.Time, limit int) ([]Job, error) {
	if limit <= 0 {
		limit = 100
	}
	rows, err := s.db.QueryContext(ctx, `
SELECT `+jobCols+` FROM ext_recon_jobs
WHERE state IN ('pending','queued') AND next_run <= $1
ORDER BY priority DESC, next_run ASC, id ASC LIMIT $2`, now, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Job{}
	for rows.Next() {
		j, err := scanJob(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, j)
	}
	return out, rows.Err()
}

func (s *SQLStore) ClaimJob(ctx context.Context, id int64, worker string, leaseUntil time.Time) (Job, bool, error) {
	row := s.db.QueryRowContext(ctx, `
UPDATE ext_recon_jobs
SET state='running', worker=$2, lease_until=$3, attempts=attempts+1,
    started_at=COALESCE(started_at, now()), updated_at=now()
WHERE id=$1 AND state IN ('pending','queued')
RETURNING `+jobCols, id, worker, leaseUntil)
	j, err := scanJob(row)
	if errors.Is(err, sql.ErrNoRows) {
		return Job{}, false, nil
	}
	if err != nil {
		return Job{}, false, err
	}
	return j, true, nil
}

func (s *SQLStore) SaveJob(ctx context.Context, j Job) error {
	_, err := s.db.ExecContext(ctx, `
UPDATE ext_recon_jobs SET
  state=$2, priority=$3, attempts=$4, max_attempts=$5, next_run=$6, params=$7::jsonb,
  checkpoint=$8::jsonb, budget_used=$9, worker=$10, lease_until=$11, last_error=$12,
  started_at=$13, finished_at=$14, updated_at=now()
WHERE id=$1`,
		j.ID, j.State, j.Priority, j.Attempts, j.MaxAttempts, j.NextRun, jsonOrEmpty(j.Params),
		jsonOrEmpty(j.Checkpoint), j.BudgetUsed, j.Worker, j.LeaseUntil, j.LastError, j.StartedAt, j.FinishedAt)
	return err
}

func (s *SQLStore) CancelJob(ctx context.Context, id int64, now time.Time) (bool, error) {
	res, err := s.db.ExecContext(ctx, `
UPDATE ext_recon_jobs SET state='cancelled', finished_at=$2, lease_until=NULL, updated_at=now()
WHERE id=$1 AND state IN ('pending','queued','running')`, id, now)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

func (s *SQLStore) RetryJob(ctx context.Context, id int64, now time.Time) (bool, error) {
	res, err := s.db.ExecContext(ctx, `
UPDATE ext_recon_jobs SET state='queued', next_run=$2, last_error='', finished_at=NULL, lease_until=NULL, updated_at=now()
WHERE id=$1 AND state IN ('failed','cancelled','done')`, id, now)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

func (s *SQLStore) RequeueStale(ctx context.Context, now time.Time) (int64, error) {
	res, err := s.db.ExecContext(ctx, `
UPDATE ext_recon_jobs SET state='queued', worker='', lease_until=NULL, next_run=$1, updated_at=now()
WHERE state='running' AND (lease_until IS NULL OR lease_until < $1)`, now)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

func (s *SQLStore) CountJobs(ctx context.Context) (map[string]int, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT state, COUNT(*) FROM ext_recon_jobs GROUP BY state`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var st string
		var n int
		if err := rows.Scan(&st, &n); err != nil {
			return nil, err
		}
		out[st] = n
	}
	return out, rows.Err()
}

func (s *SQLStore) CountJobsByType(ctx context.Context) (map[string]int, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT job_type, COUNT(*) FROM ext_recon_jobs GROUP BY job_type`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var t string
		var n int
		if err := rows.Scan(&t, &n); err != nil {
			return nil, err
		}
		out[t] = n
	}
	return out, rows.Err()
}

func (s *SQLStore) CreateRun(ctx context.Context, r Run) (Run, error) {
	if r.State == "" {
		r.State = "running"
	}
	row := s.db.QueryRowContext(ctx, `
INSERT INTO ext_recon_runs(job_id, attempt, tool, state, proxy_id, started_at)
VALUES ($1,$2,$3,$4,$5,$6) RETURNING `+runCols,
		r.JobID, r.Attempt, r.Tool, r.State, nullableInt64(r.ProxyID), r.StartedAt)
	return scanRun(row)
}

func (s *SQLStore) FinishRun(ctx context.Context, r Run) error {
	_, err := s.db.ExecContext(ctx, `
UPDATE ext_recon_runs SET state=$2, exit_code=$3, elapsed_ms=$4, items_count=$5,
  error=$6, output=$7, finished_at=$8 WHERE id=$1`,
		r.ID, r.State, r.ExitCode, r.ElapsedMS, r.ItemsCount, r.Error, r.Output, r.FinishedAt)
	return err
}

func (s *SQLStore) ListRuns(ctx context.Context, f RunFilter) ([]Run, error) {
	limit := f.Limit
	if limit <= 0 {
		limit = 100
	}
	rows, err := s.db.QueryContext(ctx, `
SELECT `+runCols+` FROM ext_recon_runs
WHERE ($1=0 OR job_id=$1) AND ($2='' OR state=$2)
ORDER BY id DESC LIMIT $3`, f.JobID, f.State, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Run{}
	for rows.Next() {
		r, err := scanRun(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *SQLStore) CountRuns(ctx context.Context) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM ext_recon_runs`).Scan(&n)
	return n, err
}

func (s *SQLStore) InsertResult(ctx context.Context, r Result) (Result, bool, error) {
	row := s.db.QueryRowContext(ctx, `
INSERT INTO ext_recon_results(run_id, job_id, task_id, company_id, result_type, canonical, target, data)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8::jsonb)
ON CONFLICT DO NOTHING
RETURNING `+resultCols,
		nullableInt64(r.RunID), nullableInt64(r.JobID), r.TaskID, r.CompanyID, r.Type, r.Canonical, r.Target, jsonOrEmpty(r.Data))
	out, err := scanResult(row)
	if errors.Is(err, sql.ErrNoRows) {
		return Result{}, false, nil
	}
	if err != nil {
		return Result{}, false, err
	}
	return out, true, nil
}

func (s *SQLStore) ListResults(ctx context.Context, f ResultFilter) ([]Result, error) {
	limit := f.Limit
	if limit <= 0 {
		limit = 100
	}
	if limit > 1000 {
		limit = 1000
	}
	rows, err := s.db.QueryContext(ctx, `
SELECT `+resultCols+` FROM ext_recon_results
WHERE ($1=0 OR job_id=$1) AND ($2='' OR task_id=$2) AND ($3='' OR result_type=$3)
  AND ($4='' OR target=$4) AND ($5=0 OR company_id=$5)
ORDER BY id DESC LIMIT $6 OFFSET $7`,
		f.JobID, f.TaskID, f.Type, f.Target, f.CompanyID, limit, f.Offset)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Result{}
	for rows.Next() {
		r, err := scanResult(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *SQLStore) CountResults(ctx context.Context) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM ext_recon_results`).Scan(&n)
	return n, err
}
