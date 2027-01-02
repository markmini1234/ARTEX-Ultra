// Package seed implements the deterministic intent seeder for M2: it expands a
// surface map (assets/endpoints/routes) × weakness families into prioritized
// intents, idempotently deduped against existing exploration nodes.
package seed

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"
)

// Surface is one target surface to cover.
type Surface struct {
	Key     string `json:"key"`
	Kind    string `json:"kind"` // asset | endpoint | route
	Label   string `json:"label"`
	AssetID int64  `json:"asset_id,omitempty"`
	URL     string `json:"url,omitempty"`
	Method  string `json:"method,omitempty"`
	Path    string `json:"path,omitempty"`
	Target  string `json:"target,omitempty"`
}

// Family is one deterministic weakness family/template.
type Family struct {
	Key        string   `json:"key"`
	Label      string   `json:"label"`
	OWASP      string   `json:"owasp"`
	Priority   int      `json:"priority"`
	Summary    string   `json:"summary"`              // format: surface label
	Applicable []string `json:"applicable,omitempty"` // surface kinds (empty=all)
	Classes    []string `json:"classes,omitempty"`
}

// DefaultFamilies returns the deterministic weakness-family catalog. Order is
// part of the contract (stable tie-breaking).
func DefaultFamilies() []Family {
	return []Family{
		{Key: "authz", Label: "Access control / IDOR", OWASP: "A01:2021 Broken Access Control", Priority: 90,
			Summary: "Test access control and IDOR/BOLA on %s across accounts A and B (objects, roles, tenant boundaries)", Classes: []string{"authz"}},
		{Key: "injection", Label: "Injection / code execution", OWASP: "A03:2021 Injection", Priority: 85,
			Summary: "Test injection and code-execution vectors (SQLi/NoSQL/command/template) on %s", Classes: []string{"injection"}},
		{Key: "auth", Label: "Authentication & session", OWASP: "A07:2021 Identification and Authentication Failures", Priority: 80,
			Summary: "Test authentication, session and credential handling on %s (login, JWT/cookies, reset, MFA, account A vs B)", Classes: []string{"auth"}},
		{Key: "ssrf", Label: "SSRF / outbound request", OWASP: "A10:2021 Server-Side Request Forgery", Priority: 75,
			Summary: "Test SSRF and URL-fetch parameters on %s (callback/OOB, metadata, internal services)", Classes: []string{"ssrf"}},
		{Key: "file", Label: "File handling / deserialization", OWASP: "A05:2021 Security Misconfiguration", Priority: 72,
			Summary: "Test file upload/download, path traversal/LFI, XXE and deserialization on %s", Classes: []string{"file"}},
		{Key: "xss", Label: "Cross-site scripting", OWASP: "A03:2021 Injection", Priority: 65,
			Summary: "Test reflected/stored/DOM XSS on %s with context-aware payloads and account A vs B", Applicable: []string{"asset", "endpoint", "route"}, Classes: []string{"xss"}},
		{Key: "logic", Label: "Business logic / race", OWASP: "A04:2021 Insecure Design", Priority: 60,
			Summary: "Test business-logic, state-machine, replay and race conditions on %s", Classes: []string{"logic"}},
		{Key: "exposure", Label: "Information exposure / misconfig", OWASP: "A05:2021 Security Misconfiguration", Priority: 55,
			Summary: "Test information disclosure, security misconfiguration and cache/CORS/host-header issues on %s", Classes: []string{"exposure"}},
		{Key: "service", Label: "Service surface / known vulns", OWASP: "A06:2021 Vulnerable and Outdated Components", Priority: 50,
			Summary: "Fingerprint and test known vulnerabilities on exposed services of %s (versions/CVEs/default creds)", Applicable: []string{"asset", "endpoint"}, Classes: []string{"service"}},
	}
}

// ExistingNode is a minimal view of an existing exploration node for dedupe.
type ExistingNode struct {
	ID      int64
	Kind    string
	State   string
	Summary string
	SeedKey string
}

// Store is the persistence seam (SQL in production, fakes in tests).
type Store interface {
	LoadExistingIntents(ctx context.Context, explorationID int64) ([]ExistingNode, error)
	InsertSeedIntent(ctx context.Context, explorationID int64, rec IntentRecord) (nodeID int64, inserted bool, existingID int64, err error)
}

// IntentRecord is one generated intent to persist.
type IntentRecord struct {
	Key          string   `json:"seed_key"`
	Family       string   `json:"family"`
	OWASP        string   `json:"owasp"`
	SurfaceKey   string   `json:"surface_key"`
	SurfaceKind  string   `json:"surface_kind"`
	SurfaceLabel string   `json:"surface_label"`
	Summary      string   `json:"summary"`
	Priority     int      `json:"priority"`
	AssetIDs     []int64  `json:"asset_ids,omitempty"`
	Classes      []string `json:"classes,omitempty"`
}

// Request configures one seed run.
type Request struct {
	ExplorationID int64     `json:"exploration_id"`
	TaskID        int64     `json:"task_id,omitempty"`
	Surfaces      []Surface `json:"surfaces,omitempty"`
	Families      []string  `json:"families,omitempty"`
	DryRun        bool      `json:"dry_run,omitempty"`
	Origin        string    `json:"origin,omitempty"`
}

// SeededIntent is one created/skipped intent in the result.
type SeededIntent struct {
	Key            string  `json:"seed_key"`
	Family         string  `json:"family"`
	Surface        string  `json:"surface_key"`
	Summary        string  `json:"summary"`
	Priority       int     `json:"priority"`
	AssetIDs       []int64 `json:"asset_ids,omitempty"`
	AssetID        int64   `json:"asset_id,omitempty"`
	Created        bool    `json:"created"`
	Deduped        bool    `json:"deduped"`
	NodeID         int64   `json:"node_id,omitempty"`
	ExistingNodeID int64   `json:"existing_node_id,omitempty"`
	Reason         string  `json:"reason,omitempty"`
}

// Result is the seed run outcome.
type Result struct {
	ExplorationID int64          `json:"exploration_id"`
	DryRun        bool           `json:"dry_run"`
	Created       []SeededIntent `json:"created"`
	Skipped       []SeededIntent `json:"skipped"`
	CreatedCount  int            `json:"created_count"`
	SkippedCount  int            `json:"skipped_count"`
	TotalPlanned  int            `json:"total_planned"`
}

// SeedKey returns the deterministic dedupe key for family × surface.
func SeedKey(family, surfaceKey string) string {
	h := sha256.Sum256([]byte(strings.ToLower(strings.TrimSpace(family)) + "|" + strings.TrimSpace(surfaceKey)))
	return "seed:" + hex.EncodeToString(h[:12])
}

// NormalizeSurfaces dedupes and fills keys/targets deterministically.
func NormalizeSurfaces(in []Surface) []Surface {
	seen := map[string]bool{}
	out := make([]Surface, 0, len(in))
	for _, s := range in {
		s.Kind = strings.ToLower(strings.TrimSpace(s.Kind))
		if s.Kind == "" {
			s.Kind = "asset"
		}
		s.Key = strings.TrimSpace(s.Key)
		if s.Key == "" {
			switch {
			case s.Kind == "route" && strings.TrimSpace(s.Path) != "":
				s.Key = fmt.Sprintf("route:%s:%s", strings.ToUpper(strings.TrimSpace(s.Method)), strings.TrimSpace(s.Path))
			case strings.TrimSpace(s.URL) != "":
				s.Key = fmt.Sprintf("%s:%s", s.Kind, strings.TrimSpace(s.URL))
			case s.AssetID > 0:
				s.Key = fmt.Sprintf("asset:%d", s.AssetID)
			default:
				s.Key = strings.TrimSpace(s.Label)
			}
		}
		if s.Key == "" {
			continue
		}
		if s.Label == "" {
			s.Label = s.Target
		}
		if s.Label == "" {
			s.Label = s.Key
		}
		if s.Target == "" {
			s.Target = s.Label
		}
		if seen[s.Key] {
			continue
		}
		seen[s.Key] = true
		out = append(out, s)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out
}

func selectFamilies(keys []string) []Family {
	all := DefaultFamilies()
	if len(keys) == 0 {
		return all
	}
	want := map[string]bool{}
	for _, k := range keys {
		want[strings.ToLower(strings.TrimSpace(k))] = true
	}
	var out []Family
	for _, f := range all {
		if want[f.Key] {
			out = append(out, f)
		}
	}
	return out
}

func familyApplies(f Family, s Surface) bool {
	if len(f.Applicable) == 0 {
		return true
	}
	for _, k := range f.Applicable {
		if strings.EqualFold(k, s.Kind) {
			return true
		}
	}
	return false
}

func surfacePriorityBump(s Surface) int {
	switch s.Kind {
	case "route":
		return 10
	case "endpoint":
		return 5
	default:
		return 0
	}
}

// Plan computes the deterministic intent list without touching storage.
func Plan(req Request) []IntentRecord {
	families := selectFamilies(req.Families)
	surfaces := NormalizeSurfaces(req.Surfaces)
	out := make([]IntentRecord, 0, len(families)*len(surfaces))
	for _, s := range surfaces {
		for _, f := range families {
			if !familyApplies(f, s) {
				continue
			}
			label := s.Target
			if strings.TrimSpace(label) == "" {
				label = s.Label
			}
			if strings.TrimSpace(label) == "" {
				label = s.Key
			}
			rec := IntentRecord{
				Key:          SeedKey(f.Key, s.Key),
				Family:       f.Key,
				OWASP:        f.OWASP,
				SurfaceKey:   s.Key,
				SurfaceKind:  s.Kind,
				SurfaceLabel: label,
				Summary:      fmt.Sprintf(f.Summary, label),
				Priority:     f.Priority + surfacePriorityBump(s),
				Classes:      append([]string(nil), f.Classes...),
			}
			if s.AssetID > 0 {
				rec.AssetIDs = []int64{s.AssetID}
			}
			out = append(out, rec)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Priority != out[j].Priority {
			return out[i].Priority > out[j].Priority
		}
		if out[i].SurfaceKey != out[j].SurfaceKey {
			return out[i].SurfaceKey < out[j].SurfaceKey
		}
		return out[i].Family < out[j].Family
	})
	return out
}

// Service applies deterministic seeding against a Store.
type Service struct {
	Store Store
	Now   func() time.Time
}

// NewService constructs a seeder service.
func NewService(store Store) *Service { return &Service{Store: store, Now: time.Now} }

// Run plans and (unless DryRun) persists intents, deduping against existing
// exploration nodes (seed_key and exact summary) and the seed ledger.
func (s *Service) Run(ctx context.Context, req Request) (Result, error) {
	res := Result{ExplorationID: req.ExplorationID, DryRun: req.DryRun}
	if req.ExplorationID <= 0 {
		return res, fmt.Errorf("seed: exploration_id is required")
	}
	if s.Store == nil {
		return res, fmt.Errorf("seed: store not configured")
	}
	planned := Plan(req)
	res.TotalPlanned = len(planned)
	existing, err := s.Store.LoadExistingIntents(ctx, req.ExplorationID)
	if err != nil {
		return res, err
	}
	byKey := map[string]ExistingNode{}
	bySummary := map[string]ExistingNode{}
	for _, n := range existing {
		if n.Kind != "" && n.Kind != "intent" {
			continue
		}
		if n.SeedKey != "" {
			byKey[n.SeedKey] = n
		}
		if n.Summary != "" {
			bySummary[normalizeSummary(n.Summary)] = n
		}
	}
	// seen tracks keys planned in this batch (surface×family is already unique,
	// but duplicate families/keys in future inputs stay safe).
	seen := map[string]bool{}
	for _, rec := range planned {
		item := SeededIntent{
			Key: rec.Key, Family: rec.Family, Surface: rec.SurfaceKey,
			Summary: rec.Summary, Priority: rec.Priority,
			AssetIDs: rec.AssetIDs, AssetID: firstAsset(rec.AssetIDs),
		}
		if seen[rec.Key] {
			item.Deduped = true
			item.Reason = "duplicate in seed batch"
			res.Skipped = append(res.Skipped, item)
			continue
		}
		seen[rec.Key] = true
		if ex, ok := byKey[rec.Key]; ok {
			item.Deduped = true
			item.ExistingNodeID = ex.ID
			item.NodeID = ex.ID
			item.Reason = "existing seed_key node"
			res.Skipped = append(res.Skipped, item)
			continue
		}
		if ex, ok := bySummary[normalizeSummary(rec.Summary)]; ok {
			item.Deduped = true
			item.ExistingNodeID = ex.ID
			item.NodeID = ex.ID
			item.Reason = "existing intent with same summary"
			res.Skipped = append(res.Skipped, item)
			continue
		}
		if req.DryRun {
			item.Created = true
			item.Reason = "planned (dry run)"
			res.Created = append(res.Created, item)
			continue
		}
		nodeID, inserted, existingID, err := s.Store.InsertSeedIntent(ctx, req.ExplorationID, rec)
		if err != nil {
			return res, err
		}
		if !inserted {
			item.Deduped = true
			item.ExistingNodeID = existingID
			item.NodeID = existingID
			item.Reason = "deduped during insert (race or summary match)"
			res.Skipped = append(res.Skipped, item)
			continue
		}
		item.Created = true
		item.NodeID = nodeID
		res.Created = append(res.Created, item)
	}
	res.CreatedCount = len(res.Created)
	res.SkippedCount = len(res.Skipped)
	return res, nil
}

func normalizeSummary(s string) string {
	return strings.Join(strings.Fields(strings.ToLower(s)), " ")
}

func firstAsset(ids []int64) int64 {
	if len(ids) > 0 {
		return ids[0]
	}
	return 0
}

// Payload builds the intent node payload for a record.
func (r IntentRecord) Payload() map[string]any {
	p := map[string]any{
		"summary":      r.Summary,
		"seed_key":     r.Key,
		"family":       r.Family,
		"owasp":        r.OWASP,
		"surface_key":  r.SurfaceKey,
		"surface_kind": r.SurfaceKind,
		"source":       "seeder",
	}
	if len(r.AssetIDs) > 0 {
		p["asset_ids"] = r.AssetIDs
	}
	if len(r.Classes) > 0 {
		p["classes"] = r.Classes
	}
	return p
}

// MarshalPayload is a helper for SQL/fake stores.
func (r IntentRecord) MarshalPayload() []byte {
	b, _ := json.Marshal(r.Payload())
	return b
}
