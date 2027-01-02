// Package curation implements fingerprint-based deduplication/merge,
// missing-evidence backfill detection and retest tracking for findings.
//
// The exported Service is usable directly from a CLI, tests or the HTTP module.
package curation

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"
)

// FindingItem is the normalized curation view of a finding.
type FindingItem struct {
	ID                int64    `json:"id"`
	TaskID            int64    `json:"task_id"`
	Route             string   `json:"route,omitempty"`
	Method            string   `json:"method,omitempty"`
	VulnClass         string   `json:"vulnclass,omitempty"`
	Params            []string `json:"params,omitempty"`
	AuthContext       string   `json:"auth_context,omitempty"`
	StoredFingerprint string   `json:"fingerprint,omitempty"`
	Status            string   `json:"status,omitempty"`
	Severity          string   `json:"severity,omitempty"`
	Name              string   `json:"name,omitempty"`
	Summary           string   `json:"summary,omitempty"`
	Evidence          string   `json:"evidence,omitempty"`
	RawHTTPRequest    string   `json:"raw_http_request,omitempty"`
	RawHTTPResponse   string   `json:"raw_http_response,omitempty"`
	Report            string   `json:"report,omitempty"`
	MergedInto        int64    `json:"merged_into,omitempty"`
}

// RetestRecord is one retest outcome for a finding.
type RetestRecord struct {
	ID        int64     `json:"id,omitempty"`
	FindingID int64     `json:"finding_id"`
	Status    string    `json:"status"`
	Verdict   string    `json:"verdict"`
	Notes     string    `json:"notes,omitempty"`
	RunID     string    `json:"run_id,omitempty"`
	CreatedAt time.Time `json:"created_at"`
}

// CanonicalKey returns the normalized fingerprint input
// route|vulnclass|sorted-params|auth_context.
func (f FindingItem) CanonicalKey() string {
	route := normalizeRoute(f.Route, &f.Params)
	class := strings.ToLower(strings.TrimSpace(f.VulnClass))
	params := normalizeParams(f.Params)
	auth := strings.ToLower(strings.TrimSpace(f.AuthContext))
	if auth == "" || auth == "anon" {
		auth = "anonymous"
	}
	return route + "|" + class + "|" + strings.Join(params, ",") + "|" + auth
}

// Fingerprint returns the stable SHA-256 fingerprint for a finding.
func (f FindingItem) Fingerprint() string {
	sum := sha256.Sum256([]byte(f.CanonicalKey()))
	return "sha256:" + hex.EncodeToString(sum[:])
}

func normalizeRoute(raw string, extraParams *[]string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err == nil && (u.Scheme != "" || u.Host != "") {
		host := strings.ToLower(u.Host)
		path := strings.ToLower(u.EscapedPath())
		if path == "" {
			path = "/"
		}
		path = strings.TrimSuffix(path, "/")
		if path == "" {
			path = "/"
		}
		if u.RawQuery != "" && extraParams != nil {
			for k := range u.Query() {
				*extraParams = append(*extraParams, k)
			}
		}
		return strings.ToLower(u.Scheme) + "://" + host + path
	}
	// Route/path input (possibly with query string).
	if i := strings.IndexByte(raw, '?'); i >= 0 {
		if extraParams != nil {
			q, _ := url.ParseQuery(raw[i+1:])
			for k := range q {
				*extraParams = append(*extraParams, k)
			}
		}
		raw = raw[:i]
	}
	if i := strings.IndexByte(raw, '#'); i >= 0 {
		raw = raw[:i]
	}
	raw = strings.TrimSuffix(strings.TrimSpace(raw), "/")
	if raw == "" {
		raw = "/"
	}
	return strings.ToLower(raw)
}

func normalizeParams(params []string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, p := range params {
		p = strings.ToLower(strings.TrimSpace(p))
		if p == "" || seen[p] {
			continue
		}
		seen[p] = true
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

// DuplicateGroup groups findings sharing a fingerprint.
type DuplicateGroup struct {
	Fingerprint  string        `json:"fingerprint"`
	Canonical    string        `json:"canonical"`
	PrimaryID    int64         `json:"primary_id"`
	Primary      *FindingItem  `json:"primary,omitempty"`
	DuplicateIDs []int64       `json:"duplicate_ids"`
	Members      []FindingItem `json:"members,omitempty"`
	Count        int           `json:"count"`
	Reason       string        `json:"reason"`
}

// FindDuplicates groups items by fingerprint and returns only groups with more
// than one member. Results are deterministic (ordered by fingerprint).
func FindDuplicates(items []FindingItem) []DuplicateGroup {
	groups := map[string][]FindingItem{}
	for _, item := range items {
		if item.MergedInto != 0 {
			continue
		}
		fp := item.Fingerprint()
		groups[fp] = append(groups[fp], item)
	}
	keys := make([]string, 0, len(groups))
	for k, members := range groups {
		if len(members) > 1 {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	out := make([]DuplicateGroup, 0, len(keys))
	for _, fp := range keys {
		members := groups[fp]
		sort.Slice(members, func(i, j int) bool { return members[i].ID < members[j].ID })
		primary := ChoosePrimary(members)
		dupIDs := []int64{}
		for _, m := range members {
			if m.ID != primary.ID {
				dupIDs = append(dupIDs, m.ID)
			}
		}
		sort.Slice(dupIDs, func(i, j int) bool { return dupIDs[i] < dupIDs[j] })
		p := primary
		out = append(out, DuplicateGroup{
			Fingerprint:  fp,
			Canonical:    primary.CanonicalKey(),
			PrimaryID:    primary.ID,
			Primary:      &p,
			DuplicateIDs: dupIDs,
			Members:      members,
			Count:        len(members),
			Reason:       "same route+class+params+auth context",
		})
	}
	return out
}

// ChoosePrimary picks the best canonical finding deterministically.
func ChoosePrimary(items []FindingItem) FindingItem {
	best := items[0]
	bestScore := itemScore(best)
	for _, item := range items[1:] {
		sc := itemScore(item)
		if sc > bestScore || (sc == bestScore && item.ID < best.ID) {
			best = item
			bestScore = sc
		}
	}
	return best
}

func itemScore(f FindingItem) int {
	score := 0
	switch strings.ToLower(f.Status) {
	case "confirmed":
		score += 100
	case "resolved", "fixed":
		score += 80
	case "in_progress":
		score += 40
	}
	if strings.TrimSpace(f.Evidence) != "" {
		score += 20
	}
	if strings.TrimSpace(f.RawHTTPRequest) != "" && strings.TrimSpace(f.RawHTTPResponse) != "" {
		score += 30
	}
	if strings.TrimSpace(f.Report) != "" {
		score += 10
	}
	switch strings.ToLower(f.Severity) {
	case "critical":
		score += 8
	case "high":
		score += 6
	case "medium":
		score += 4
	case "low":
		score += 2
	}
	return score
}

// BackfillCandidate describes a primary finding that can receive missing
// evidence from a duplicate.
type BackfillCandidate struct {
	PrimaryID int64    `json:"primary_id"`
	SourceID  int64    `json:"source_id"`
	Missing   []string `json:"missing"`
}

// DetectMissingEvidence returns IDs of items lacking evidence text or raw HTTP.
func DetectMissingEvidence(items []FindingItem) []int64 {
	out := []int64{}
	for _, item := range items {
		if item.MergedInto != 0 {
			continue
		}
		if strings.TrimSpace(item.Evidence) == "" ||
			strings.TrimSpace(item.RawHTTPRequest) == "" ||
			strings.TrimSpace(item.RawHTTPResponse) == "" {
			out = append(out, item.ID)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

// BackfillCandidates computes which duplicate can fill which missing evidence.
func BackfillCandidates(groups []DuplicateGroup) []BackfillCandidate {
	out := []BackfillCandidate{}
	for _, g := range groups {
		primary := g.Primary
		if primary == nil {
			continue
		}
		var missing []string
		if strings.TrimSpace(primary.Evidence) == "" {
			missing = append(missing, "evidence")
		}
		if strings.TrimSpace(primary.RawHTTPRequest) == "" || strings.TrimSpace(primary.RawHTTPResponse) == "" {
			missing = append(missing, "http")
		}
		if strings.TrimSpace(primary.Report) == "" {
			missing = append(missing, "report")
		}
		if len(missing) == 0 {
			continue
		}
		var sourceID int64
		for _, m := range g.Members {
			if m.ID == primary.ID {
				continue
			}
			if len(missing) == 1 && missing[0] == "evidence" && strings.TrimSpace(m.Evidence) == "" {
				continue
			}
			if strings.TrimSpace(m.Evidence) != "" || (strings.TrimSpace(m.RawHTTPRequest) != "" && strings.TrimSpace(m.RawHTTPResponse) != "") {
				sourceID = m.ID
				break
			}
		}
		if sourceID == 0 {
			continue
		}
		out = append(out, BackfillCandidate{PrimaryID: primary.ID, SourceID: sourceID, Missing: missing})
	}
	return out
}

// RetestSummary reports retest state for one finding.
type RetestSummary struct {
	FindingID   int64      `json:"finding_id"`
	Count       int        `json:"count"`
	LastVerdict string     `json:"last_verdict,omitempty"`
	LastStatus  string     `json:"last_status,omitempty"`
	LastAt      *time.Time `json:"last_at,omitempty"`
	Due         bool       `json:"due"`
	Reason      string     `json:"reason,omitempty"`
}

// Report is the curation overview for a task (or all tasks when taskID=0).
type Report struct {
	TaskID             int64               `json:"task_id,omitempty"`
	TotalFindings      int                 `json:"total_findings"`
	DuplicateGroups    []DuplicateGroup    `json:"duplicate_groups"`
	DuplicateCount     int                 `json:"duplicate_count"`
	MissingEvidence    []int64             `json:"missing_evidence"`
	BackfillCandidates []BackfillCandidate `json:"backfill_candidates"`
	Retests            []RetestSummary     `json:"retests"`
	RetestDue          []int64             `json:"retest_due"`
	GeneratedAt        time.Time           `json:"generated_at"`
}

// Store abstracts persistence for tests and PostgreSQL.
type Store interface {
	List(ctx context.Context, taskID int64) ([]FindingItem, error)
	Get(ctx context.Context, id int64) (*FindingItem, error)
	Update(ctx context.Context, item FindingItem) error
	MarkDuplicate(ctx context.Context, duplicateID, primaryID int64) error
	RecordRetest(ctx context.Context, rec RetestRecord) error
	ListRetests(ctx context.Context, findingIDs []int64) ([]RetestRecord, error)
}

// MemoryStore is an in-memory Store for tests and small standalone runs.
type MemoryStore struct {
	mu         sync.RWMutex
	items      map[int64]FindingItem
	retests    []RetestRecord
	nextRetest int64
}

func NewMemoryStore() *MemoryStore {
	return &MemoryStore{items: map[int64]FindingItem{}}
}

func (m *MemoryStore) Add(item FindingItem) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.items[item.ID] = cloneItem(item)
}

func cloneItem(f FindingItem) FindingItem {
	f.Params = append([]string(nil), f.Params...)
	return f
}

func (m *MemoryStore) List(_ context.Context, taskID int64) ([]FindingItem, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := []FindingItem{}
	for _, it := range m.items {
		if taskID != 0 && it.TaskID != taskID {
			continue
		}
		out = append(out, cloneItem(it))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func (m *MemoryStore) Get(_ context.Context, id int64) (*FindingItem, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	it, ok := m.items[id]
	if !ok {
		return nil, nil
	}
	c := cloneItem(it)
	return &c, nil
}

func (m *MemoryStore) Update(_ context.Context, item FindingItem) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.items[item.ID]; !ok {
		return fmt.Errorf("curation: finding %d not found", item.ID)
	}
	m.items[item.ID] = cloneItem(item)
	return nil
}

func (m *MemoryStore) MarkDuplicate(_ context.Context, duplicateID, primaryID int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	it, ok := m.items[duplicateID]
	if !ok {
		return fmt.Errorf("curation: finding %d not found", duplicateID)
	}
	it.Status = "duplicate"
	it.MergedInto = primaryID
	m.items[duplicateID] = it
	return nil
}

func (m *MemoryStore) RecordRetest(_ context.Context, rec RetestRecord) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.nextRetest++
	rec.ID = m.nextRetest
	if rec.CreatedAt.IsZero() {
		rec.CreatedAt = time.Now().UTC()
	}
	m.retests = append(m.retests, rec)
	return nil
}

func (m *MemoryStore) ListRetests(_ context.Context, ids []int64) ([]RetestRecord, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	want := map[int64]bool{}
	for _, id := range ids {
		want[id] = true
	}
	out := []RetestRecord{}
	for _, r := range m.retests {
		if len(want) == 0 || want[r.FindingID] {
			out = append(out, r)
		}
	}
	return out, nil
}

// SQLStore persists curation metadata in ext_curation_* and reads findings.
type SQLStore struct{ db *sql.DB }

func NewSQLStore(db *sql.DB) *SQLStore { return &SQLStore{db: db} }

func (s *SQLStore) ensure() error {
	if s == nil || s.db == nil {
		return errors.New("curation: database unavailable")
	}
	return nil
}

func (s *SQLStore) List(ctx context.Context, taskID int64) ([]FindingItem, error) {
	if err := s.ensure(); err != nil {
		return nil, err
	}
	rows, err := s.db.QueryContext(ctx, `
SELECT f.id, COALESCE(f.task_id,0), f.vulnclass, COALESCE(f.name,''), f.severity,
       f.summary, f.evidence, COALESCE(f.status,'pending'), COALESCE(f.report,''),
       COALESCE(c.route,''), COALESCE(c.method,''), COALESCE(c.params,'[]'::jsonb),
       COALESCE(c.auth_context,''), COALESCE(c.raw_http_request,''), COALESCE(c.raw_http_response,''),
       COALESCE(c.merged_into,0)
FROM findings f
LEFT JOIN ext_curation_fingerprints c ON c.finding_id = f.id
WHERE ($1 = 0 OR f.task_id = $1)
ORDER BY f.id`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []FindingItem{}
	for rows.Next() {
		var it FindingItem
		var params []byte
		if err := rows.Scan(&it.ID, &it.TaskID, &it.VulnClass, &it.Name, &it.Severity,
			&it.Summary, &it.Evidence, &it.Status, &it.Report,
			&it.Route, &it.Method, &params, &it.AuthContext, &it.RawHTTPRequest, &it.RawHTTPResponse, &it.MergedInto); err != nil {
			return nil, err
		}
		_ = json.Unmarshal(params, &it.Params)
		it.StoredFingerprint = it.Fingerprint()
		out = append(out, it)
	}
	return out, rows.Err()
}

func (s *SQLStore) Get(ctx context.Context, id int64) (*FindingItem, error) {
	items, err := s.List(ctx, 0)
	if err != nil {
		return nil, err
	}
	for i := range items {
		if items[i].ID == id {
			it := items[i]
			return &it, nil
		}
	}
	return nil, nil
}

func (s *SQLStore) Update(ctx context.Context, item FindingItem) error {
	if err := s.ensure(); err != nil {
		return err
	}
	params, _ := json.Marshal(normalizeParams(item.Params))
	fp := item.Fingerprint()
	if _, err := s.db.ExecContext(ctx, `
INSERT INTO ext_curation_fingerprints(finding_id, task_id, route, method, vulnclass, params, auth_context, fingerprint, merged_into, raw_http_request, raw_http_response, updated_at)
VALUES ($1,$2,$3,$4,$5,$6::jsonb,$7,$8,NULLIF($9,0),$10,$11,now())
ON CONFLICT (finding_id) DO UPDATE SET
  task_id=EXCLUDED.task_id, route=EXCLUDED.route, method=EXCLUDED.method,
  vulnclass=EXCLUDED.vulnclass, params=EXCLUDED.params, auth_context=EXCLUDED.auth_context,
  fingerprint=EXCLUDED.fingerprint, merged_into=EXCLUDED.merged_into,
  raw_http_request=EXCLUDED.raw_http_request, raw_http_response=EXCLUDED.raw_http_response,
  updated_at=now()`,
		item.ID, item.TaskID, item.Route, item.Method, item.VulnClass, string(params), item.AuthContext, fp, item.MergedInto,
		item.RawHTTPRequest, item.RawHTTPResponse); err != nil {
		return err
	}
	if item.Evidence != "" || item.Report != "" || item.Status != "" {
		if _, err := s.db.ExecContext(ctx, `
UPDATE findings SET
  evidence = CASE WHEN $2 <> '' THEN $2 ELSE evidence END,
  report = CASE WHEN $3 <> '' THEN $3 ELSE report END,
  status = CASE WHEN $4 <> '' THEN $4 ELSE status END
WHERE id = $1`, item.ID, item.Evidence, item.Report, item.Status); err != nil {
			return err
		}
	}
	return nil
}

func (s *SQLStore) MarkDuplicate(ctx context.Context, duplicateID, primaryID int64) error {
	if err := s.ensure(); err != nil {
		return err
	}
	if _, err := s.db.ExecContext(ctx, `UPDATE findings SET status='duplicate' WHERE id=$1`, duplicateID); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, `UPDATE ext_curation_fingerprints SET merged_into=$2, updated_at=now() WHERE finding_id=$1`, duplicateID, primaryID)
	return err
}

func (s *SQLStore) RecordRetest(ctx context.Context, rec RetestRecord) error {
	if err := s.ensure(); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, `
INSERT INTO ext_curation_retests(finding_id, status, verdict, notes, run_id, created_at)
VALUES ($1,$2,$3,$4,$5,COALESCE($6, now()))`, rec.FindingID, rec.Status, rec.Verdict, rec.Notes, rec.RunID, rec.CreatedAt)
	return err
}

func (s *SQLStore) ListRetests(ctx context.Context, ids []int64) ([]RetestRecord, error) {
	if err := s.ensure(); err != nil {
		return nil, err
	}
	rows, err := s.db.QueryContext(ctx, `
SELECT id, finding_id, status, verdict, notes, run_id, created_at
FROM ext_curation_retests ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	want := map[int64]bool{}
	for _, id := range ids {
		want[id] = true
	}
	out := []RetestRecord{}
	for rows.Next() {
		var r RetestRecord
		if err := rows.Scan(&r.ID, &r.FindingID, &r.Status, &r.Verdict, &r.Notes, &r.RunID, &r.CreatedAt); err != nil {
			return nil, err
		}
		if len(want) == 0 || want[r.FindingID] {
			out = append(out, r)
		}
	}
	return out, rows.Err()
}

// Service coordinates curation operations over a Store.
type Service struct {
	Store        Store
	Now          func() time.Time
	RetestMaxAge time.Duration
}

// NewService creates a curation service with a 14-day retest freshness window.
func NewService(store Store) *Service {
	return &Service{Store: store, Now: func() time.Time { return time.Now().UTC() }, RetestMaxAge: 14 * 24 * time.Hour}
}

func (s *Service) now() time.Time {
	if s != nil && s.Now != nil {
		return s.Now()
	}
	return time.Now().UTC()
}
func (s *Service) maxAge() time.Duration {
	if s != nil && s.RetestMaxAge > 0 {
		return s.RetestMaxAge
	}
	return 14 * 24 * time.Hour
}

// Report builds the duplicate/missing-evidence/retest report.
func (s *Service) Report(ctx context.Context, taskID int64) (Report, error) {
	if s == nil || s.Store == nil {
		return Report{}, errors.New("curation: service store unavailable")
	}
	items, err := s.Store.List(ctx, taskID)
	if err != nil {
		return Report{}, err
	}
	rep := Report{
		TaskID:          taskID,
		TotalFindings:   len(items),
		DuplicateGroups: FindDuplicates(items),
		MissingEvidence: DetectMissingEvidence(items),
		Retests:         []RetestSummary{},
		RetestDue:       []int64{},
		GeneratedAt:     s.now(),
	}
	rep.BackfillCandidates = BackfillCandidates(rep.DuplicateGroups)
	for _, g := range rep.DuplicateGroups {
		rep.DuplicateCount += len(g.DuplicateIDs)
	}
	ids := make([]int64, 0, len(items))
	statusByID := map[int64]string{}
	for _, it := range items {
		ids = append(ids, it.ID)
		statusByID[it.ID] = strings.ToLower(it.Status)
	}
	recs, err := s.Store.ListRetests(ctx, ids)
	if err != nil {
		return Report{}, err
	}
	byFinding := map[int64][]RetestRecord{}
	for _, r := range recs {
		byFinding[r.FindingID] = append(byFinding[r.FindingID], r)
	}
	for _, it := range items {
		rs := byFinding[it.ID]
		sum := RetestSummary{FindingID: it.ID}
		if len(rs) > 0 {
			sort.Slice(rs, func(i, j int) bool {
				if rs[i].CreatedAt.Equal(rs[j].CreatedAt) {
					return rs[i].ID < rs[j].ID
				}
				return rs[i].CreatedAt.Before(rs[j].CreatedAt)
			})
			last := rs[len(rs)-1]
			sum.Count = len(rs)
			sum.LastVerdict = last.Verdict
			sum.LastStatus = last.Status
			t := last.CreatedAt
			sum.LastAt = &t
		}
		if statusByID[it.ID] == "confirmed" {
			if sum.Count == 0 {
				sum.Due = true
				sum.Reason = "confirmed finding has never been retested"
			} else if sum.LastAt != nil && s.now().Sub(*sum.LastAt) > s.maxAge() {
				sum.Due = true
				sum.Reason = "last retest older than freshness window"
			}
		}
		if sum.Count > 0 {
			rep.Retests = append(rep.Retests, sum)
		}
		if sum.Due {
			rep.RetestDue = append(rep.RetestDue, it.ID)
		}
	}
	sort.Slice(rep.Retests, func(i, j int) bool { return rep.Retests[i].FindingID < rep.Retests[j].FindingID })
	sort.Slice(rep.RetestDue, func(i, j int) bool { return rep.RetestDue[i] < rep.RetestDue[j] })
	return rep, nil
}

// MergeResult summarizes MergeAndBackfill work.
type MergeResult struct {
	TaskID               int64   `json:"task_id,omitempty"`
	PrimaryIDs           []int64 `json:"primary_ids"`
	MergedDuplicateIDs   []int64 `json:"merged_duplicate_ids"`
	BackfilledPrimaryIDs []int64 `json:"backfilled_primary_ids"`
	Groups               int     `json:"groups"`
}

// MergeAndBackfill deduplicates findings by fingerprint, marks duplicates as
// duplicate (pointing at primary), and copies missing evidence/report from
// duplicates onto the primary when available.
func (s *Service) MergeAndBackfill(ctx context.Context, taskID int64, dryRun bool) (MergeResult, error) {
	if s == nil || s.Store == nil {
		return MergeResult{}, errors.New("curation: service store unavailable")
	}
	items, err := s.Store.List(ctx, taskID)
	if err != nil {
		return MergeResult{}, err
	}
	groups := FindDuplicates(items)
	res := MergeResult{TaskID: taskID, PrimaryIDs: []int64{}, MergedDuplicateIDs: []int64{}, BackfilledPrimaryIDs: []int64{}, Groups: len(groups)}
	for _, g := range groups {
		if g.Primary == nil {
			continue
		}
		primary := *g.Primary
		res.PrimaryIDs = append(res.PrimaryIDs, primary.ID)
		backfilled := false
		for _, m := range g.Members {
			if m.ID == primary.ID {
				continue
			}
			if strings.TrimSpace(primary.Evidence) == "" && strings.TrimSpace(m.Evidence) != "" {
				primary.Evidence = m.Evidence
				backfilled = true
			}
			if (strings.TrimSpace(primary.RawHTTPRequest) == "" || strings.TrimSpace(primary.RawHTTPResponse) == "") &&
				strings.TrimSpace(m.RawHTTPRequest) != "" && strings.TrimSpace(m.RawHTTPResponse) != "" {
				primary.RawHTTPRequest = m.RawHTTPRequest
				primary.RawHTTPResponse = m.RawHTTPResponse
				backfilled = true
			}
			if strings.TrimSpace(primary.Report) == "" && strings.TrimSpace(m.Report) != "" {
				primary.Report = m.Report
				backfilled = true
			}
			if !dryRun {
				if err := s.Store.MarkDuplicate(ctx, m.ID, primary.ID); err != nil {
					return res, err
				}
			}
			res.MergedDuplicateIDs = append(res.MergedDuplicateIDs, m.ID)
		}
		if backfilled {
			res.BackfilledPrimaryIDs = append(res.BackfilledPrimaryIDs, primary.ID)
			if !dryRun {
				if err := s.Store.Update(ctx, primary); err != nil {
					return res, err
				}
			}
		}
	}
	sort.Slice(res.PrimaryIDs, func(i, j int) bool { return res.PrimaryIDs[i] < res.PrimaryIDs[j] })
	sort.Slice(res.MergedDuplicateIDs, func(i, j int) bool { return res.MergedDuplicateIDs[i] < res.MergedDuplicateIDs[j] })
	sort.Slice(res.BackfilledPrimaryIDs, func(i, j int) bool { return res.BackfilledPrimaryIDs[i] < res.BackfilledPrimaryIDs[j] })
	return res, nil
}

// RecordRetest records a retest outcome and points the finding at the latest
// verdict (retest tracking).
func (s *Service) RecordRetest(ctx context.Context, rec RetestRecord) error {
	if s == nil || s.Store == nil {
		return errors.New("curation: service store unavailable")
	}
	if rec.FindingID <= 0 {
		return errors.New("curation: finding_id is required")
	}
	if rec.Status == "" {
		rec.Status = "completed"
	}
	if rec.CreatedAt.IsZero() {
		rec.CreatedAt = s.now()
	}
	return s.Store.RecordRetest(ctx, rec)
}

// Upsert registers/updates a finding's curation metadata (route/class/params/auth).
func (s *Service) Upsert(ctx context.Context, item FindingItem) (FindingItem, error) {
	if s == nil || s.Store == nil {
		return item, errors.New("curation: service store unavailable")
	}
	if item.ID <= 0 {
		return item, errors.New("curation: finding id is required")
	}
	item.Params = normalizeParams(item.Params)
	item.StoredFingerprint = item.Fingerprint()
	if err := s.Store.Update(ctx, item); err != nil {
		return item, err
	}
	return item, nil
}
