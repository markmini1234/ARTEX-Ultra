package policy

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"time"
)

// Store is the PostgreSQL persistence layer over ext_policy_* tables.
type Store struct {
	db *sql.DB
}

// NewStore wraps an open *sql.DB (ext/schema.sql must have been applied).
func NewStore(db *sql.DB) *Store { return &Store{db: db} }

// DB exposes the underlying handle (nil when unconfigured).
func (s *Store) DB() *sql.DB {
	if s == nil {
		return nil
	}
	return s.db
}

func (s *Store) ListRules(ctx context.Context) ([]Rule, error) {
	if s == nil || s.db == nil {
		return nil, fmt.Errorf("policy: store not configured")
	}
	rows, err := s.db.QueryContext(ctx, `
SELECT id, scope, scope_id, kind, value, note, created_at
FROM ext_policy_rules ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Rule{}
	for rows.Next() {
		var r Rule
		if err := rows.Scan(&r.ID, &r.Scope, &r.ScopeID, &r.Kind, &r.Value, &r.Note, &r.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) InsertRule(ctx context.Context, r Rule) (Rule, error) {
	if s == nil || s.db == nil {
		return Rule{}, fmt.Errorf("policy: store not configured")
	}
	err := s.db.QueryRowContext(ctx, `
INSERT INTO ext_policy_rules(scope, scope_id, kind, value, note)
VALUES ($1, $2, $3, $4, $5)
ON CONFLICT (scope, scope_id, kind, value) DO UPDATE SET note = EXCLUDED.note
RETURNING id, created_at`,
		r.Scope, r.ScopeID, r.Kind, r.Value, r.Note,
	).Scan(&r.ID, &r.CreatedAt)
	return r, err
}

func (s *Store) DeleteRule(ctx context.Context, id int64) (bool, error) {
	if s == nil || s.db == nil {
		return false, fmt.Errorf("policy: store not configured")
	}
	res, err := s.db.ExecContext(ctx, `DELETE FROM ext_policy_rules WHERE id=$1`, id)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

func (s *Store) ListLimits(ctx context.Context) ([]Limit, error) {
	if s == nil || s.db == nil {
		return nil, fmt.Errorf("policy: store not configured")
	}
	rows, err := s.db.QueryContext(ctx, `
SELECT id, scope, scope_id, target, rate_per_sec, burst, max_concurrent, window_seconds, created_at, updated_at
FROM ext_policy_limits ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Limit{}
	for rows.Next() {
		var l Limit
		if err := rows.Scan(&l.ID, &l.Scope, &l.ScopeID, &l.Target, &l.RatePerSec, &l.Burst, &l.MaxConcurrent, &l.WindowSeconds, &l.CreatedAt, &l.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, l)
	}
	return out, rows.Err()
}

func (s *Store) UpsertLimit(ctx context.Context, l Limit) (Limit, error) {
	if s == nil || s.db == nil {
		return Limit{}, fmt.Errorf("policy: store not configured")
	}
	err := s.db.QueryRowContext(ctx, `
INSERT INTO ext_policy_limits(scope, scope_id, target, rate_per_sec, burst, max_concurrent, window_seconds)
VALUES ($1, $2, $3, $4, $5, $6, $7)
ON CONFLICT (scope, scope_id, target) DO UPDATE SET
  rate_per_sec = EXCLUDED.rate_per_sec,
  burst = EXCLUDED.burst,
  max_concurrent = EXCLUDED.max_concurrent,
  window_seconds = EXCLUDED.window_seconds,
  updated_at = now()
RETURNING id, created_at, updated_at`,
		l.Scope, l.ScopeID, l.Target, l.RatePerSec, l.Burst, l.MaxConcurrent, l.WindowSeconds,
	).Scan(&l.ID, &l.CreatedAt, &l.UpdatedAt)
	return l, err
}

func (s *Store) DeleteLimit(ctx context.Context, id int64) (bool, error) {
	if s == nil || s.db == nil {
		return false, fmt.Errorf("policy: store not configured")
	}
	res, err := s.db.ExecContext(ctx, `DELETE FROM ext_policy_limits WHERE id=$1`, id)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

func (s *Store) ListCaps(ctx context.Context) ([]CapRule, error) {
	if s == nil || s.db == nil {
		return nil, fmt.Errorf("policy: store not configured")
	}
	rows, err := s.db.QueryContext(ctx, `
SELECT id, scope, scope_id, name, metric, threshold, window_seconds, enabled, created_at, updated_at
FROM ext_policy_caps ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []CapRule{}
	for rows.Next() {
		var c CapRule
		if err := rows.Scan(&c.ID, &c.Scope, &c.ScopeID, &c.Name, &c.Metric, &c.Threshold, &c.WindowSeconds, &c.Enabled, &c.CreatedAt, &c.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (s *Store) UpsertCap(ctx context.Context, c CapRule) (CapRule, error) {
	if s == nil || s.db == nil {
		return CapRule{}, fmt.Errorf("policy: store not configured")
	}
	if c.ID > 0 {
		err := s.db.QueryRowContext(ctx, `
UPDATE ext_policy_caps SET
  scope=$1, scope_id=$2, name=$3, metric=$4, threshold=$5, window_seconds=$6, enabled=$7, updated_at=now()
WHERE id=$8
RETURNING id, created_at, updated_at`,
			c.Scope, c.ScopeID, c.Name, c.Metric, c.Threshold, c.WindowSeconds, c.Enabled, c.ID,
		).Scan(&c.ID, &c.CreatedAt, &c.UpdatedAt)
		if err == sql.ErrNoRows {
			return CapRule{}, fmt.Errorf("cap %d not found", c.ID)
		}
		return c, err
	}
	err := s.db.QueryRowContext(ctx, `
INSERT INTO ext_policy_caps(scope, scope_id, name, metric, threshold, window_seconds, enabled)
VALUES ($1, $2, $3, $4, $5, $6, $7)
RETURNING id, created_at, updated_at`,
		c.Scope, c.ScopeID, c.Name, c.Metric, c.Threshold, c.WindowSeconds, c.Enabled,
	).Scan(&c.ID, &c.CreatedAt, &c.UpdatedAt)
	return c, err
}

func (s *Store) DeleteCap(ctx context.Context, id int64) (bool, error) {
	if s == nil || s.db == nil {
		return false, fmt.Errorf("policy: store not configured")
	}
	res, err := s.db.ExecContext(ctx, `DELETE FROM ext_policy_caps WHERE id=$1`, id)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

func (s *Store) InsertEvent(ctx context.Context, ev PolicyEvent) (PolicyEvent, error) {
	if s == nil || s.db == nil {
		return ev, fmt.Errorf("policy: store not configured")
	}
	payload := ev.Payload
	if payload == nil {
		payload = map[string]any{}
	}
	raw, err := json.Marshal(RedactMap(payload))
	if err != nil {
		raw = []byte("{}")
	}
	if ev.CreatedAt.IsZero() {
		ev.CreatedAt = time.Now().UTC()
	}
	err = s.db.QueryRowContext(ctx, `
INSERT INTO ext_policy_events(event_type, task_id, company_id, target, action, decision, reason, payload, created_at)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8::jsonb, $9)
RETURNING id, created_at`,
		ev.EventType, ev.TaskID, ev.CompanyID, ev.Target, ev.Action, ev.Decision, ev.Reason, string(raw), ev.CreatedAt,
	).Scan(&ev.ID, &ev.CreatedAt)
	return ev, err
}

func (s *Store) ListEvents(ctx context.Context, limit int) ([]PolicyEvent, error) {
	if s == nil || s.db == nil {
		return nil, fmt.Errorf("policy: store not configured")
	}
	if limit <= 0 {
		limit = 100
	}
	if limit > 1000 {
		limit = 1000
	}
	rows, err := s.db.QueryContext(ctx, `
SELECT id, event_type, task_id, company_id, target, action, decision, reason, payload, created_at
FROM ext_policy_events ORDER BY id DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []PolicyEvent{}
	for rows.Next() {
		var ev PolicyEvent
		var raw []byte
		if err := rows.Scan(&ev.ID, &ev.EventType, &ev.TaskID, &ev.CompanyID, &ev.Target, &ev.Action, &ev.Decision, &ev.Reason, &raw, &ev.CreatedAt); err != nil {
			return nil, err
		}
		if len(raw) > 0 {
			_ = json.Unmarshal(raw, &ev.Payload)
		}
		out = append(out, ev)
	}
	return out, rows.Err()
}
