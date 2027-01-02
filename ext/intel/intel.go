// Package intel is the "observed but unreported" miner. It scans task
// transcripts, captured HTTP traffic evidence and finding text for configurable
// signals (5xx stack traces, cross-tenant identifiers, tokens in URLs, auth
// bypass indicators, exposed secrets, SQL errors) and produces candidate facts
// for the planner/curation pipeline.
package intel

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/ext/kernel"
	"github.com/Autumn-27/artex/ext/redact"
)

// Pattern is one configurable detection rule.
type Pattern struct {
	ID         string `json:"id"`
	Name       string `json:"name,omitempty"`
	Category   string `json:"category,omitempty"`
	Signal     string `json:"signal,omitempty"`
	Severity   string `json:"severity,omitempty"`
	Regex      string `json:"regex"`
	Suggestion string `json:"suggestion,omitempty"`
}

// BuiltinPatterns returns the default observed-but-unreported signals.
func BuiltinPatterns() []Pattern {
	return []Pattern{
		{
			ID: "http_500_stacktrace", Name: "5xx response with stack trace", Category: "error_disclosure",
			Signal: "500 response exposing stack trace or internal exception", Severity: "high",
			Regex:      `(?is)(?:HTTP/\d(?:\.\d)?\s+5\d\d|\bstatus(?:_code)?\s*[:=]\s*5\d\d).{0,1000}?(?:Traceback \(most recent call last\)|panic:|goroutine \d+ \[|Exception in thread|stack trace:|at [A-Za-z0-9_.$]+\([A-Za-z0-9_.$]+\.java:\d+\))`,
			Suggestion: "Validate error disclosure: capture raw HTTP request/response and assess information leakage; report if stack trace exposes internals.",
		},
		{
			ID: "sql_error_disclosure", Name: "SQL error message", Category: "error_disclosure",
			Signal: "database error message disclosed", Severity: "high",
			Regex:      `(?i)(SQL syntax.*MySQL|ORA-\d{5}|PostgreSQL.*ERROR|unterminated quoted string|syntax error at or near|mysql_fetch_|You have an error in your SQL syntax)`,
			Suggestion: "Confirm SQL error disclosure with a raw HTTP exchange and check for deeper injection impact.",
		},
		{
			ID: "cross_tenant_data", Name: "Cross-tenant identifiers", Category: "tenant_isolation",
			Signal: "responses/transcript containing multiple tenant/account identifiers", Severity: "critical",
			Regex:      `(?is)(?:tenant|organization|org|company|account)[_-]?id\s*[:=]\s*["']?[A-Za-z0-9_-]{2,}.{0,1000}?(?:tenant|organization|org|company|account)[_-]?id\s*[:=]\s*["']?[A-Za-z0-9_-]{2,}`,
			Suggestion: "Check cross-tenant data exposure using two owned accounts (A/B); bind request/response evidence.",
		},
		{
			ID: "token_in_url", Name: "Secret token in URL", Category: "credential_leak",
			Signal: "credential/token present in URL query string", Severity: "high",
			Regex:      `(?i)[?&](?:access_token|refresh_token|token|api[_-]?key|apikey|key|secret|sig|signature|auth|password|jwt|session)=[^&#\s"'<>]{4,}`,
			Suggestion: "Verify token leakage in URLs, logs or Referer; assess whether token grants account access.",
		},
		{
			ID: "auth_bypass_status", Name: "Denied then allowed status", Category: "auth_bypass",
			Signal: "401/403 followed by 200 OK in same capture", Severity: "high",
			Regex:      `(?is)(?:401 Unauthorized|403 Forbidden|Access Denied).{0,1000}?(?:HTTP/\d(?:\.\d)?\s+200|\b200 OK\b)`,
			Suggestion: "Retest the authorization decision on the same route with/without session and capture raw HTTP proof.",
		},
		{
			ID: "auth_bypass_phrase", Name: "Auth bypass indicator phrase", Category: "auth_bypass",
			Signal: "text indicating bypassed authentication/authorization", Severity: "high",
			Regex:      `(?i)(?:bypass(?:ed)?\s+(?:auth|authentication|authorization)|access\s+granted\s+without\s+authentication|admin\s+panel\s+accessible\s+without|privilege\s+escalat\w*|role\s*[:=]\s*["']?admin["']?)`,
			Suggestion: "Reproduce the auth bypass with two own accounts and confirm incremental impact.",
		},
		{
			ID: "jwt_exposed", Name: "JWT token exposed", Category: "credential_leak",
			Signal: "JWT token present in text", Severity: "high",
			Regex:      `\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b`,
			Suggestion: "Determine whether the token is valid and grants access; capture evidence and scope.",
		},
		{
			ID: "private_key_exposed", Name: "Private key exposed", Category: "credential_leak",
			Signal: "private key material present in text", Severity: "critical",
			Regex:      `(?s)-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----`,
			Suggestion: "Treat as critical secret exposure; verify source and revocation impact.",
		},
	}
}

// Source is one text blob to scan.
type Source struct {
	Kind     string            `json:"kind"` // transcript | traffic | finding | other
	ID       string            `json:"id,omitempty"`
	TaskID   string            `json:"task_id,omitempty"`
	Text     string            `json:"text"`
	Metadata map[string]string `json:"metadata,omitempty"`
}

// Candidate is a mined observed-but-unreported signal.
type Candidate struct {
	ID         int64     `json:"id,omitempty"`
	Key        string    `json:"key"`
	TaskID     string    `json:"task_id,omitempty"`
	PatternID  string    `json:"pattern_id"`
	Category   string    `json:"category,omitempty"`
	Severity   string    `json:"severity,omitempty"`
	Signal     string    `json:"signal,omitempty"`
	Excerpt    string    `json:"excerpt"`
	SourceKind string    `json:"source_kind"`
	SourceID   string    `json:"source_id,omitempty"`
	Offset     int       `json:"offset"`
	Suggestion string    `json:"suggestion,omitempty"`
	Status     string    `json:"status"`
	CreatedAt  time.Time `json:"created_at,omitempty"`
	NodeID     int64     `json:"node_id,omitempty"`
}

type compiledPattern struct {
	pattern Pattern
	re      *regexp.Regexp
}

// Miner scans sources with compiled patterns.
type Miner struct {
	patterns []compiledPattern
}

// NewMiner compiles patterns (BuiltinPatterns when empty).
func NewMiner(patterns []Pattern) (*Miner, error) {
	if len(patterns) == 0 {
		patterns = BuiltinPatterns()
	}
	m := &Miner{}
	seen := map[string]bool{}
	for _, p := range patterns {
		p.ID = strings.TrimSpace(p.ID)
		if p.ID == "" {
			return nil, errors.New("intel: pattern id is required")
		}
		if seen[p.ID] {
			return nil, fmt.Errorf("intel: duplicate pattern id %q", p.ID)
		}
		seen[p.ID] = true
		if strings.TrimSpace(p.Regex) == "" {
			return nil, fmt.Errorf("intel: pattern %q has empty regex", p.ID)
		}
		re, err := regexp.Compile(p.Regex)
		if err != nil {
			return nil, fmt.Errorf("intel: pattern %q: %w", p.ID, err)
		}
		m.patterns = append(m.patterns, compiledPattern{pattern: p, re: re})
	}
	return m, nil
}

// Patterns returns the compiled pattern definitions.
func (m *Miner) Patterns() []Pattern {
	out := make([]Pattern, 0, len(m.patterns))
	for _, p := range m.patterns {
		out = append(out, p.pattern)
	}
	return out
}

var excerptRedactor = sync.OnceValue(func() *redact.Redactor {
	r, _ := redact.New(redact.Config{Enabled: true})
	return r
})

func makeExcerpt(text string, start, end int) string {
	const pad = 80
	s := start - pad
	if s < 0 {
		s = 0
	}
	e := end + pad
	if e > len(text) {
		e = len(text)
	}
	ex := strings.TrimSpace(text[s:e])
	ex = strings.Join(strings.Fields(ex), " ")
	if r := excerptRedactor(); r != nil {
		ex = r.RedactString(ex)
	}
	if len(ex) > 300 {
		ex = ex[:300] + "…"
	}
	return ex
}

func candidateKey(taskID, patternID, sourceKind, sourceID, matched string) string {
	sum := sha256.Sum256([]byte(taskID + "\x00" + patternID + "\x00" + sourceKind + "\x00" + sourceID + "\x00" + matched))
	return "intel:" + hex.EncodeToString(sum[:])
}

// Scan finds signal candidates in sources. Duplicate candidates (same key
// within this scan) are collapsed.
func (m *Miner) Scan(ctx context.Context, sources []Source) ([]Candidate, error) {
	if m == nil {
		return nil, errors.New("intel: nil miner")
	}
	out := []Candidate{}
	seen := map[string]bool{}
	for _, src := range sources {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if strings.TrimSpace(src.Text) == "" {
			continue
		}
		kind := strings.TrimSpace(src.Kind)
		if kind == "" {
			kind = "other"
		}
		for _, cp := range m.patterns {
			locs := cp.re.FindAllStringIndex(src.Text, -1)
			for _, loc := range locs {
				if len(loc) != 2 || loc[1] <= loc[0] {
					continue
				}
				matched := src.Text[loc[0]:loc[1]]
				// Keep the key bounded for very large matches.
				keyMatched := matched
				if len(keyMatched) > 512 {
					keyMatched = keyMatched[:512]
				}
				key := candidateKey(src.TaskID, cp.pattern.ID, kind, src.ID, keyMatched)
				if seen[key] {
					continue
				}
				seen[key] = true
				cand := Candidate{
					Key:        key,
					TaskID:     src.TaskID,
					PatternID:  cp.pattern.ID,
					Category:   cp.pattern.Category,
					Severity:   cp.pattern.Severity,
					Signal:     cp.pattern.Signal,
					Excerpt:    makeExcerpt(src.Text, loc[0], loc[1]),
					SourceKind: kind,
					SourceID:   src.ID,
					Offset:     loc[0],
					Suggestion: cp.pattern.Suggestion,
					Status:     "candidate",
					CreatedAt:  time.Now().UTC(),
				}
				out = append(out, cand)
			}
		}
	}
	return out, nil
}

// Store persists intel candidates.
type Store interface {
	SaveCandidates(ctx context.Context, candidates []Candidate) (inserted []Candidate, skipped int, err error)
	ListCandidates(ctx context.Context, filter Filter) ([]Candidate, error)
}

// Filter narrows candidate listings.
type Filter struct {
	TaskID string
	Status string
	Limit  int
}

// MemoryStore is an in-memory candidate store for tests/standalone.
type MemoryStore struct {
	mu     sync.RWMutex
	nextID int64
	seen   map[string]bool
	items  []Candidate
}

func NewMemoryStore() *MemoryStore {
	return &MemoryStore{seen: map[string]bool{}}
}

func (m *MemoryStore) SaveCandidates(_ context.Context, candidates []Candidate) ([]Candidate, int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	inserted := []Candidate{}
	skipped := 0
	for _, c := range candidates {
		if m.seen[c.Key] {
			skipped++
			continue
		}
		m.seen[c.Key] = true
		m.nextID++
		c.ID = m.nextID
		if c.CreatedAt.IsZero() {
			c.CreatedAt = time.Now().UTC()
		}
		m.items = append(m.items, c)
		inserted = append(inserted, c)
	}
	return inserted, skipped, nil
}

func (m *MemoryStore) ListCandidates(_ context.Context, f Filter) ([]Candidate, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	limit := f.Limit
	if limit <= 0 {
		limit = 100
	}
	out := []Candidate{}
	for _, c := range m.items {
		if f.TaskID != "" && c.TaskID != f.TaskID {
			continue
		}
		if f.Status != "" && c.Status != f.Status {
			continue
		}
		out = append(out, c)
	}
	if len(out) > limit {
		out = out[len(out)-limit:]
	}
	return out, nil
}

// SQLStore persists candidates in ext_intel_candidates.
type SQLStore struct{ db *sql.DB }

func NewSQLStore(db *sql.DB) *SQLStore { return &SQLStore{db: db} }

func (s *SQLStore) SaveCandidates(ctx context.Context, candidates []Candidate) ([]Candidate, int, error) {
	if s == nil || s.db == nil {
		return nil, 0, errors.New("intel: database unavailable")
	}
	inserted := []Candidate{}
	skipped := 0
	for _, c := range candidates {
		var id int64
		err := s.db.QueryRowContext(ctx, `
INSERT INTO ext_intel_candidates(candidate_key, task_id, pattern_id, category, severity, signal, excerpt, source_kind, source_id, "offset", suggestion, status)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)
ON CONFLICT (candidate_key) DO NOTHING
RETURNING id`, c.Key, c.TaskID, c.PatternID, c.Category, c.Severity, c.Signal, c.Excerpt, c.SourceKind, c.SourceID, c.Offset, c.Suggestion, c.Status).Scan(&id)
		if errors.Is(err, sql.ErrNoRows) {
			skipped++
			continue
		}
		if err != nil {
			return inserted, skipped, err
		}
		c.ID = id
		inserted = append(inserted, c)
	}
	return inserted, skipped, nil
}

func (s *SQLStore) ListCandidates(ctx context.Context, f Filter) ([]Candidate, error) {
	if s == nil || s.db == nil {
		return nil, errors.New("intel: database unavailable")
	}
	limit := f.Limit
	if limit <= 0 {
		limit = 100
	}
	rows, err := s.db.QueryContext(ctx, `
SELECT id, candidate_key, task_id, pattern_id, category, severity, signal, excerpt,
       source_kind, source_id, "offset", suggestion, status, created_at
FROM ext_intel_candidates
WHERE ($1 = '' OR task_id = $1) AND ($2 = '' OR status = $2)
ORDER BY id DESC LIMIT $3`, f.TaskID, f.Status, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Candidate{}
	for rows.Next() {
		var c Candidate
		if err := rows.Scan(&c.ID, &c.Key, &c.TaskID, &c.PatternID, &c.Category, &c.Severity, &c.Signal,
			&c.Excerpt, &c.SourceKind, &c.SourceID, &c.Offset, &c.Suggestion, &c.Status, &c.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// NodeSink inserts a candidate as an exploration fact node.
type NodeSink interface {
	AddFact(ctx context.Context, taskID string, explorationID int64, c Candidate) (int64, error)
}

// SQLNodeSink inserts exploration_nodes(kind='fact', state='confirmed').
type SQLNodeSink struct{ db *sql.DB }

func NewSQLNodeSink(db *sql.DB) *SQLNodeSink { return &SQLNodeSink{db: db} }

func (s *SQLNodeSink) AddFact(ctx context.Context, taskID string, explorationID int64, c Candidate) (int64, error) {
	if s == nil || s.db == nil {
		return 0, errors.New("intel: database unavailable")
	}
	if explorationID == 0 && taskID != "" {
		_ = s.db.QueryRowContext(ctx, `SELECT exploration_id FROM tasks WHERE id=$1`, taskID).Scan(&explorationID)
	}
	if explorationID == 0 {
		return 0, errors.New("intel: task/exploration not found for node insertion")
	}
	payload, _ := json.Marshal(map[string]any{
		"summary":     c.Signal,
		"signal":      c.Signal,
		"pattern_id":  c.PatternID,
		"category":    c.Category,
		"severity":    c.Severity,
		"source_kind": c.SourceKind,
		"source_id":   c.SourceID,
		"excerpt":     c.Excerpt,
		"suggestion":  c.Suggestion,
		"candidate":   c.Key,
		"poc_evidence": map[string]any{
			"observed_but_unreported": true,
		},
	})
	var id int64
	err := s.db.QueryRowContext(ctx, `
INSERT INTO exploration_nodes(exploration_id, kind, payload, priority, state, origin)
VALUES ($1, 'fact', $2::jsonb, 8, 'confirmed', 'ext/intel')
RETURNING id`, explorationID, string(payload)).Scan(&id)
	return id, err
}

// LoadPatterns merges built-in patterns with custom ext.intel.patterns settings.
// Custom patterns with the same ID replace the built-in one.
func LoadPatterns(settings kernel.SettingsStore) []Pattern {
	patterns := BuiltinPatterns()
	if settings == nil {
		return patterns
	}
	if v, ok, _ := settings.GetSetting("ext.intel.patterns"); ok && strings.TrimSpace(v) != "" {
		var custom []Pattern
		if json.Unmarshal([]byte(v), &custom) == nil {
			byID := map[string]int{}
			for i, p := range patterns {
				byID[p.ID] = i
			}
			for _, p := range custom {
				if p.ID == "" || p.Regex == "" {
					continue
				}
				if idx, exists := byID[p.ID]; exists {
					patterns[idx] = p
				} else {
					byID[p.ID] = len(patterns)
					patterns = append(patterns, p)
				}
			}
		}
	}
	return patterns
}
