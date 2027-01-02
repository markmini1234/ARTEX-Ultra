package executor

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"time"
)

// Profile is a persisted executor profile (table ext_executor_profiles).
type Profile struct {
	ID        int64           `json:"id"`
	Name      string          `json:"name"`
	Adapter   string          `json:"adapter"`
	Enabled   bool            `json:"enabled"`
	Config    json.RawMessage `json:"config"`
	CreatedAt time.Time       `json:"created_at"`
	UpdatedAt time.Time       `json:"updated_at"`
}

// RunRecord is a persisted executor run summary (table ext_executor_runs).
type RunRecord struct {
	ID         int64           `json:"id"`
	SessionID  string          `json:"session_id"`
	ProfileID  *int64          `json:"profile_id,omitempty"`
	Profile    string          `json:"profile,omitempty"`
	TaskID     string          `json:"task_id,omitempty"`
	IntentID   string          `json:"intent_id,omitempty"`
	Adapter    string          `json:"adapter,omitempty"`
	Status     string          `json:"status"`
	ExitCode   int             `json:"exit_code"`
	ElapsedMS  int64           `json:"elapsed_ms"`
	Spec       json.RawMessage `json:"spec,omitempty"`
	Result     json.RawMessage `json:"result,omitempty"`
	Error      string          `json:"error,omitempty"`
	StartedAt  *time.Time      `json:"started_at,omitempty"`
	FinishedAt *time.Time      `json:"finished_at,omitempty"`
	CreatedAt  time.Time       `json:"created_at"`
}

// RunMessage is one transcript summary row (table ext_executor_messages).
type RunMessage struct {
	ID        int64     `json:"id"`
	RunID     *int64    `json:"run_id,omitempty"`
	SessionID string    `json:"session_id"`
	Seq       int       `json:"seq"`
	Role      string    `json:"role"`
	Kind      string    `json:"kind,omitempty"`
	Content   string    `json:"content"`
	CreatedAt time.Time `json:"created_at"`
}

// RunFilter narrows ListRuns.
type RunFilter struct {
	TaskID    string
	Profile   string
	SessionID string
	Status    string
	Limit     int
}

// Store is a thin PostgreSQL layer over the ext_executor_* tables.
type Store struct {
	db *sql.DB
}

// NewStore wraps an open *sql.DB (ext/schema.sql must have been applied).
func NewStore(db *sql.DB) *Store { return &Store{db: db} }

// ListProfiles returns profiles ordered by name.
func (s *Store) ListProfiles(ctx context.Context) ([]Profile, error) {
	if s == nil || s.db == nil {
		return nil, fmt.Errorf("executor: store not configured")
	}
	rows, err := s.db.QueryContext(ctx, `
SELECT id, name, adapter, enabled, config, created_at, updated_at
FROM ext_executor_profiles ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Profile{}
	for rows.Next() {
		var p Profile
		var cfg []byte
		if err := rows.Scan(&p.ID, &p.Name, &p.Adapter, &p.Enabled, &cfg, &p.CreatedAt, &p.UpdatedAt); err != nil {
			return nil, err
		}
		if len(cfg) == 0 {
			cfg = []byte("{}")
		}
		p.Config = json.RawMessage(cfg)
		out = append(out, p)
	}
	return out, rows.Err()
}

// UpsertProfile creates or updates a profile keyed by name.
func (s *Store) UpsertProfile(ctx context.Context, p Profile) (Profile, error) {
	if s == nil || s.db == nil {
		return Profile{}, fmt.Errorf("executor: store not configured")
	}
	cfg := []byte(p.Config)
	if len(cfg) == 0 {
		cfg = []byte("{}")
	}
	err := s.db.QueryRowContext(ctx, `
INSERT INTO ext_executor_profiles(name, adapter, enabled, config)
VALUES ($1, $2, $3, $4::jsonb)
ON CONFLICT (name) DO UPDATE
  SET adapter = EXCLUDED.adapter, enabled = EXCLUDED.enabled,
      config = EXCLUDED.config, updated_at = now()
RETURNING id, name, adapter, enabled, config, created_at, updated_at`,
		p.Name, p.Adapter, p.Enabled, string(cfg),
	).Scan(&p.ID, &p.Name, &p.Adapter, &p.Enabled, &p.Config, &p.CreatedAt, &p.UpdatedAt)
	return p, err
}

// GetProfileByName fetches one profile.
func (s *Store) GetProfileByName(ctx context.Context, name string) (Profile, error) {
	if s == nil || s.db == nil {
		return Profile{}, fmt.Errorf("executor: store not configured")
	}
	var p Profile
	var cfg []byte
	err := s.db.QueryRowContext(ctx, `
SELECT id, name, adapter, enabled, config, created_at, updated_at
FROM ext_executor_profiles WHERE name=$1`, name).
		Scan(&p.ID, &p.Name, &p.Adapter, &p.Enabled, &cfg, &p.CreatedAt, &p.UpdatedAt)
	if err == sql.ErrNoRows {
		return Profile{}, err
	}
	if err != nil {
		return Profile{}, err
	}
	if len(cfg) == 0 {
		cfg = []byte("{}")
	}
	p.Config = json.RawMessage(cfg)
	return p, nil
}

// ListRuns returns recent runs matching the filter.
func (s *Store) ListRuns(ctx context.Context, f RunFilter) ([]RunRecord, error) {
	if s == nil || s.db == nil {
		return nil, fmt.Errorf("executor: store not configured")
	}
	limit := f.Limit
	if limit <= 0 {
		limit = 50
	}
	if limit > 500 {
		limit = 500
	}
	rows, err := s.db.QueryContext(ctx, `
SELECT id, session_id, profile_id, profile, task_id, intent_id, adapter, status,
       exit_code, elapsed_ms, spec, result, error, started_at, finished_at, created_at
FROM ext_executor_runs
WHERE ($1 = '' OR task_id = $1)
  AND ($2 = '' OR profile = $2)
  AND ($3 = '' OR session_id = $3)
  AND ($4 = '' OR status = $4)
ORDER BY created_at DESC
LIMIT $5`, f.TaskID, f.Profile, f.SessionID, f.Status, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []RunRecord{}
	for rows.Next() {
		var r RunRecord
		var profileID sql.NullInt64
		var spec, result []byte
		var started, finished sql.NullTime
		if err := rows.Scan(&r.ID, &r.SessionID, &profileID, &r.Profile, &r.TaskID, &r.IntentID,
			&r.Adapter, &r.Status, &r.ExitCode, &r.ElapsedMS, &spec, &result, &r.Error,
			&started, &finished, &r.CreatedAt); err != nil {
			return nil, err
		}
		if profileID.Valid {
			v := profileID.Int64
			r.ProfileID = &v
		}
		if len(spec) > 0 {
			r.Spec = json.RawMessage(spec)
		}
		if len(result) > 0 {
			r.Result = json.RawMessage(result)
		}
		if started.Valid {
			t := started.Time
			r.StartedAt = &t
		}
		if finished.Valid {
			t := finished.Time
			r.FinishedAt = &t
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// RecordRun inserts or updates a run by session_id (idempotent submit/result).
func (s *Store) RecordRun(ctx context.Context, r RunRecord) (RunRecord, error) {
	if s == nil || s.db == nil {
		return RunRecord{}, fmt.Errorf("executor: store not configured")
	}
	spec := []byte(r.Spec)
	if len(spec) == 0 {
		spec = []byte("{}")
	}
	result := []byte(r.Result)
	if len(result) == 0 {
		result = []byte("{}")
	}
	var profileID any
	if r.ProfileID != nil {
		profileID = *r.ProfileID
	}
	status := r.Status
	if status == "" {
		status = "finished"
	}
	err := s.db.QueryRowContext(ctx, `
INSERT INTO ext_executor_runs
  (session_id, profile_id, profile, task_id, intent_id, adapter, status, exit_code, elapsed_ms,
   spec, result, error, started_at, finished_at)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10::jsonb,$11::jsonb,$12,$13,$14)
ON CONFLICT (session_id) DO UPDATE SET
  profile_id = EXCLUDED.profile_id, profile = EXCLUDED.profile, task_id = EXCLUDED.task_id,
  intent_id = EXCLUDED.intent_id, adapter = EXCLUDED.adapter, status = EXCLUDED.status,
  exit_code = EXCLUDED.exit_code, elapsed_ms = EXCLUDED.elapsed_ms, spec = EXCLUDED.spec,
  result = EXCLUDED.result, error = EXCLUDED.error, started_at = EXCLUDED.started_at,
  finished_at = EXCLUDED.finished_at
RETURNING id, created_at`,
		r.SessionID, profileID, r.Profile, r.TaskID, r.IntentID, r.Adapter, status,
		r.ExitCode, r.ElapsedMS, string(spec), string(result), r.Error, r.StartedAt, r.FinishedAt,
	).Scan(&r.ID, &r.CreatedAt)
	return r, err
}

// AppendMessage stores one transcript summary line.
func (s *Store) AppendMessage(ctx context.Context, m RunMessage) error {
	if s == nil || s.db == nil {
		return fmt.Errorf("executor: store not configured")
	}
	_, err := s.db.ExecContext(ctx, `
INSERT INTO ext_executor_messages(run_id, session_id, seq, role, kind, content)
VALUES ($1,$2,$3,$4,$5,$6)`, m.RunID, m.SessionID, m.Seq, m.Role, m.Kind, m.Content)
	return err
}
