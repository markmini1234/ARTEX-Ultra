package browser

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"
)

// ErrNotFound is returned when a profile/session does not exist.
var ErrNotFound = errors.New("browser: not found")

// ProfileStore persists browser profiles. PGStore is the production
// implementation; MemoryStore is used by tests and fake setups.
type ProfileStore interface {
	ListProfiles(ctx context.Context) ([]Profile, error)
	GetProfile(ctx context.Context, id int64) (Profile, error)
	GetProfileByName(ctx context.Context, name string) (Profile, error)
	UpsertProfile(ctx context.Context, p Profile) (Profile, error)
	DeleteProfile(ctx context.Context, id int64) error
}

// PGStore is a thin PostgreSQL layer over ext_browser_profiles (and the
// optional best-effort session log table).
type PGStore struct {
	db *sql.DB
}

// NewStore wraps an open *sql.DB (ext/browser/schema.sql must have been applied).
func NewStore(db *sql.DB) *PGStore { return &PGStore{db: db} }

func (s *PGStore) ListProfiles(ctx context.Context) ([]Profile, error) {
	if s == nil || s.db == nil {
		return nil, errors.New("browser: store not configured")
	}
	rows, err := s.db.QueryContext(ctx, `
SELECT id, name, binary, browser_type, user_agent, viewport_width, viewport_height,
       locale, timezone, proxy_mode, proxy_ref, stealth_flags, fingerprint,
       storage_dir, cookie_dir, extra_args, labels, enabled, created_at, updated_at
FROM ext_browser_profiles ORDER BY name`)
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

func (s *PGStore) GetProfile(ctx context.Context, id int64) (Profile, error) {
	if s == nil || s.db == nil {
		return Profile{}, errors.New("browser: store not configured")
	}
	row := s.db.QueryRowContext(ctx, `
SELECT id, name, binary, browser_type, user_agent, viewport_width, viewport_height,
       locale, timezone, proxy_mode, proxy_ref, stealth_flags, fingerprint,
       storage_dir, cookie_dir, extra_args, labels, enabled, created_at, updated_at
FROM ext_browser_profiles WHERE id=$1`, id)
	p, err := scanProfile(row)
	if errors.Is(err, sql.ErrNoRows) {
		return Profile{}, ErrNotFound
	}
	return p, err
}

func (s *PGStore) GetProfileByName(ctx context.Context, name string) (Profile, error) {
	if s == nil || s.db == nil {
		return Profile{}, errors.New("browser: store not configured")
	}
	row := s.db.QueryRowContext(ctx, `
SELECT id, name, binary, browser_type, user_agent, viewport_width, viewport_height,
       locale, timezone, proxy_mode, proxy_ref, stealth_flags, fingerprint,
       storage_dir, cookie_dir, extra_args, labels, enabled, created_at, updated_at
FROM ext_browser_profiles WHERE name=$1`, name)
	p, err := scanProfile(row)
	if errors.Is(err, sql.ErrNoRows) {
		return Profile{}, ErrNotFound
	}
	return p, err
}

func (s *PGStore) UpsertProfile(ctx context.Context, p Profile) (Profile, error) {
	if s == nil || s.db == nil {
		return Profile{}, errors.New("browser: store not configured")
	}
	p.Normalize()
	stealth, _ := json.Marshal(p.StealthFlags)
	fp, _ := json.Marshal(p.Fingerprint)
	extra, _ := json.Marshal(p.ExtraArgs)
	labels, _ := json.Marshal(p.Labels)
	const cols = `id, name, binary, browser_type, user_agent, viewport_width, viewport_height,
          locale, timezone, proxy_mode, proxy_ref, stealth_flags, fingerprint,
          storage_dir, cookie_dir, extra_args, labels, enabled, created_at, updated_at`
	if p.ID > 0 {
		row := s.db.QueryRowContext(ctx, `
UPDATE ext_browser_profiles SET
  name=$2, binary=$3, browser_type=$4, user_agent=$5,
  viewport_width=$6, viewport_height=$7, locale=$8, timezone=$9,
  proxy_mode=$10, proxy_ref=$11, stealth_flags=$12::jsonb, fingerprint=$13::jsonb,
  storage_dir=$14, cookie_dir=$15, extra_args=$16::jsonb, labels=$17::jsonb,
  enabled=$18, updated_at=now()
WHERE id=$1
RETURNING `+cols,
			p.ID, p.Name, p.Binary, p.BrowserType, p.UserAgent, p.ViewportWidth, p.ViewportHeight,
			p.Locale, p.Timezone, p.ProxyMode, p.ProxyRef, string(stealth), string(fp),
			p.StorageDir, p.CookieDir, string(extra), string(labels), p.Enabled,
		)
		out, err := scanProfile(row)
		if errors.Is(err, sql.ErrNoRows) {
			return Profile{}, ErrNotFound
		}
		return out, err
	}
	row := s.db.QueryRowContext(ctx, `
INSERT INTO ext_browser_profiles
  (name, binary, browser_type, user_agent, viewport_width, viewport_height,
   locale, timezone, proxy_mode, proxy_ref, stealth_flags, fingerprint,
   storage_dir, cookie_dir, extra_args, labels, enabled)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11::jsonb,$12::jsonb,$13,$14,$15::jsonb,$16::jsonb,$17)
ON CONFLICT (name) DO UPDATE SET
  binary=EXCLUDED.binary, browser_type=EXCLUDED.browser_type,
  user_agent=EXCLUDED.user_agent, viewport_width=EXCLUDED.viewport_width,
  viewport_height=EXCLUDED.viewport_height, locale=EXCLUDED.locale,
  timezone=EXCLUDED.timezone, proxy_mode=EXCLUDED.proxy_mode,
  proxy_ref=EXCLUDED.proxy_ref, stealth_flags=EXCLUDED.stealth_flags,
  fingerprint=EXCLUDED.fingerprint, storage_dir=EXCLUDED.storage_dir,
  cookie_dir=EXCLUDED.cookie_dir, extra_args=EXCLUDED.extra_args,
  labels=EXCLUDED.labels, enabled=EXCLUDED.enabled, updated_at=now()
RETURNING `+cols,
		p.Name, p.Binary, p.BrowserType, p.UserAgent, p.ViewportWidth, p.ViewportHeight,
		p.Locale, p.Timezone, p.ProxyMode, p.ProxyRef, string(stealth), string(fp),
		p.StorageDir, p.CookieDir, string(extra), string(labels), p.Enabled,
	)
	return scanProfile(row)
}

func (s *PGStore) DeleteProfile(ctx context.Context, id int64) error {
	if s == nil || s.db == nil {
		return errors.New("browser: store not configured")
	}
	res, err := s.db.ExecContext(ctx, `DELETE FROM ext_browser_profiles WHERE id=$1`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// SaveSessionRecord persists a session row best-effort into ext_browser_sessions.
func (s *PGStore) SaveSessionRecord(ctx context.Context, info SessionInfo) {
	if s == nil || s.db == nil {
		return
	}
	_, _ = s.db.ExecContext(ctx, `
INSERT INTO ext_browser_sessions
  (id, profile_id, profile, task_id, intent_id, status, binary, debug_port,
   user_data_dir, url, pid, error, last_used_at)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)
ON CONFLICT (id) DO UPDATE SET
  status=EXCLUDED.status, binary=EXCLUDED.binary, debug_port=EXCLUDED.debug_port,
  user_data_dir=EXCLUDED.user_data_dir, url=EXCLUDED.url, pid=EXCLUDED.pid,
  error=EXCLUDED.error, last_used_at=EXCLUDED.last_used_at`,
		info.ID, nullInt(info.ProfileID), info.Profile, info.TaskID, info.IntentID,
		info.Status, info.Binary, info.DebugPort, info.UserDataDir, info.URL,
		info.PID, info.Error, info.LastUsedAt)
}

// CloseSessionRecord marks a persisted session closed.
func (s *PGStore) CloseSessionRecord(ctx context.Context, id, status, errMsg string) {
	if s == nil || s.db == nil {
		return
	}
	_, _ = s.db.ExecContext(ctx, `
UPDATE ext_browser_sessions
SET status=$2, error=$3, closed_at=now(), last_used_at=now()
WHERE id=$1`, id, status, errMsg)
}

type rowScanner interface {
	Scan(dest ...any) error
}

func scanProfile(row rowScanner) (Profile, error) {
	var p Profile
	var stealth, fp, extra, labels []byte
	err := row.Scan(
		&p.ID, &p.Name, &p.Binary, &p.BrowserType, &p.UserAgent,
		&p.ViewportWidth, &p.ViewportHeight, &p.Locale, &p.Timezone,
		&p.ProxyMode, &p.ProxyRef, &stealth, &fp, &p.StorageDir, &p.CookieDir,
		&extra, &labels, &p.Enabled, &p.CreatedAt, &p.UpdatedAt,
	)
	if err != nil {
		return Profile{}, err
	}
	if len(stealth) > 0 {
		_ = json.Unmarshal(stealth, &p.StealthFlags)
	}
	if len(fp) > 0 {
		_ = json.Unmarshal(fp, &p.Fingerprint)
	}
	if len(extra) > 0 {
		_ = json.Unmarshal(extra, &p.ExtraArgs)
	}
	if len(labels) > 0 {
		_ = json.Unmarshal(labels, &p.Labels)
	}
	p.Normalize()
	return p, nil
}

func nullInt(v int64) any {
	if v == 0 {
		return nil
	}
	return v
}

// MemoryStore is an in-process ProfileStore for tests and fake setups.
type MemoryStore struct {
	mu       sync.RWMutex
	nextID   int64
	profiles map[int64]Profile
}

// NewMemoryStore returns an empty in-memory profile store.
func NewMemoryStore() *MemoryStore {
	return &MemoryStore{profiles: map[int64]Profile{}}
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
	p.Normalize()
	if p.Name == "" {
		return Profile{}, errors.New("browser: profile name is required")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now().UTC()
	// Update by id when supplied (PUT /profiles/{id}).
	if p.ID > 0 {
		existing, ok := m.profiles[p.ID]
		if !ok {
			return Profile{}, ErrNotFound
		}
		for id, other := range m.profiles {
			if id != p.ID && other.Name == p.Name {
				return Profile{}, fmt.Errorf("browser: profile name %q already exists", p.Name)
			}
		}
		p.CreatedAt = existing.CreatedAt
		p.UpdatedAt = now
		m.profiles[p.ID] = p
		return p, nil
	}
	// Match by name first (PG ON CONFLICT(name) semantics).
	for id, existing := range m.profiles {
		if existing.Name == p.Name {
			p.ID = id
			p.CreatedAt = existing.CreatedAt
			p.UpdatedAt = now
			m.profiles[id] = p
			return p, nil
		}
	}
	m.nextID++
	p.ID = m.nextID
	p.CreatedAt = now
	p.UpdatedAt = now
	m.profiles[p.ID] = p
	return p, nil
}

func (m *MemoryStore) DeleteProfile(_ context.Context, id int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.profiles[id]; !ok {
		return ErrNotFound
	}
	delete(m.profiles, id)
	return nil
}

func trimSpace(s string) string { return strings.TrimSpace(s) }
func lowerTrim(s string) string { return strings.ToLower(strings.TrimSpace(s)) }

func sanitizeSegment(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return "default"
	}
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_', r == '.':
			b.WriteRune(r)
		default:
			b.WriteByte('_')
		}
	}
	out := strings.Trim(b.String(), "._")
	if out == "" {
		return "default"
	}
	if len(out) > 64 {
		out = out[:64]
	}
	return out
}

func validateProfile(p Profile) error {
	if p.Name == "" {
		return fmt.Errorf("browser: name is required")
	}
	if len(p.Name) > 128 {
		return fmt.Errorf("browser: name too long")
	}
	if p.BrowserType != "normal" && p.BrowserType != "stealth" {
		return fmt.Errorf("browser: browser_type must be normal or stealth")
	}
	switch p.ProxyMode {
	case "direct", "server", "residential":
	default:
		return fmt.Errorf("browser: proxy_mode must be direct, server or residential")
	}
	if (p.ProxyMode == "server" || p.ProxyMode == "residential") && p.ProxyRef == "" {
		return fmt.Errorf("browser: proxy_ref is required for proxy_mode=%s", p.ProxyMode)
	}
	if p.ViewportWidth <= 0 || p.ViewportWidth > 8192 || p.ViewportHeight <= 0 || p.ViewportHeight > 8192 {
		return fmt.Errorf("browser: invalid viewport")
	}
	return nil
}
