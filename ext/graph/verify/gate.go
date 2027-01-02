package verify

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// SettingsStore is the subset of the extension settings store the gate reads.
type SettingsStore interface {
	GetSetting(key string) (value string, ok bool, err error)
}

// Gate evaluates task completion against a coverage matrix loaded from the
// existing PostgreSQL graph plus optional independent validations.
type Gate struct {
	DB             *sql.DB
	Settings       SettingsStore
	Getenv         func(string) string
	Now            func() time.Time
	CoveragePolicy CoveragePolicy
	EvidencePolicy EvidencePolicy
	// LoadFunc optionally overrides SQL loading (used by tests/embedders).
	LoadFunc func(ctx context.Context, taskID, explorationID int64) (*CoverageInput, error)
}

// NewGate constructs a gate with strict default policies.
func NewGate(db *sql.DB, settings SettingsStore, getenv func(string) string) *Gate {
	return &Gate{
		DB:             db,
		Settings:       settings,
		Getenv:         getenv,
		Now:            time.Now,
		CoveragePolicy: DefaultCoveragePolicy(),
		EvidencePolicy: DefaultEvidencePolicy(),
	}
}

func parseBoolSetting(v string) (bool, bool) {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes", "on":
		return true, true
	case "0", "false", "no", "off":
		return false, true
	default:
		return false, false
	}
}

// Enabled reports whether the verified-completion gate flag is on. Precedence:
// env ARTEX_EXT_GRAPH_VERIFY_ENABLED > ext_settings ext.graph.verify.enabled >
// default false. The gate is OFF unless explicitly enabled.
func (g *Gate) Enabled() bool {
	if g == nil {
		return false
	}
	getenv := g.Getenv
	if getenv == nil {
		getenv = os.Getenv
	}
	if b, ok := parseBoolSetting(getenv("ARTEX_EXT_GRAPH_VERIFY_ENABLED")); ok {
		return b
	}
	if g.Settings != nil {
		if v, ok, err := g.Settings.GetSetting("ext.graph.verify.enabled"); err == nil && ok {
			if b, valid := parseBoolSetting(v); valid {
				return b
			}
		}
	}
	return false
}

func (g *Gate) now() time.Time {
	if g != nil && g.Now != nil {
		return g.Now().UTC()
	}
	return time.Now().UTC()
}

// LoadApproval returns the latest completion validation for taskID, or nil.
func (g *Gate) LoadApproval(ctx context.Context, taskID int64) (*Approval, error) {
	if g == nil || g.DB == nil || taskID <= 0 {
		return nil, nil
	}
	var a Approval
	err := g.DB.QueryRowContext(ctx, `
SELECT id, task_id, scope, approved, validator, independent, reason, created_at
FROM ext_graph_validations
WHERE task_id=$1 AND scope='completion'
ORDER BY created_at DESC, id DESC
LIMIT 1`, taskID).Scan(&a.ID, &a.TaskID, &a.Scope, &a.Approved, &a.Validator, &a.Independent, &a.Reason, &a.CreatedAt)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &a, nil
}

// SaveApproval inserts a completion validation row.
func (g *Gate) SaveApproval(ctx context.Context, a Approval) (Approval, error) {
	if g == nil || g.DB == nil {
		return Approval{}, fmt.Errorf("verify: database handle unavailable")
	}
	if a.TaskID <= 0 {
		return Approval{}, fmt.Errorf("verify: task_id is required")
	}
	if strings.TrimSpace(a.Validator) == "" {
		return Approval{}, fmt.Errorf("verify: validator is required")
	}
	if a.Scope == "" {
		a.Scope = "completion"
	}
	err := g.DB.QueryRowContext(ctx, `
INSERT INTO ext_graph_validations(task_id, scope, approved, validator, independent, reason)
VALUES ($1,$2,$3,$4,$5,$6)
RETURNING id, created_at`, a.TaskID, a.Scope, a.Approved, a.Validator, a.Independent, a.Reason).
		Scan(&a.ID, &a.CreatedAt)
	return a, err
}

// LoadInput materializes the coverage input for one task from PostgreSQL:
// in-scope/anchor assets (assets + endpoint surfaces), explicit ext_graph_routes,
// fact/finding hits, findings with structured evidence, and the latest approval.
func (g *Gate) LoadInput(ctx context.Context, taskID, explorationID int64) (*CoverageInput, error) {
	if g == nil {
		return nil, fmt.Errorf("verify: gate unavailable")
	}
	if g.LoadFunc != nil {
		return g.LoadFunc(ctx, taskID, explorationID)
	}
	if g.DB == nil {
		return nil, fmt.Errorf("verify: database handle unavailable")
	}
	if explorationID <= 0 && taskID > 0 {
		if err := g.DB.QueryRowContext(ctx, `SELECT exploration_id FROM tasks WHERE id=$1`, taskID).Scan(&explorationID); err != nil && err != sql.ErrNoRows {
			return nil, err
		}
	}
	in := &CoverageInput{
		TaskID:    taskID,
		Accounts:  NormalizeAccounts(nil),
		Classes:   DefaultClasses(),
		Generated: g.now(),
	}
	// Surfaces from assets (anchored to this exploration or matched by task scope).
	if explorationID > 0 {
		rows, err := g.DB.QueryContext(ctx, `
WITH target AS (
  SELECT DISTINCT a.id, a.type,
         COALESCE(a.url, a.domain, a.ip, a.app_name, a.root_domain, '') AS label,
         COALESCE(a.url, '') AS url
  FROM assets a
  WHERE a.id IN (
        SELECT ea.asset_id FROM exploration_anchors ea
        JOIN exploration_nodes en ON en.id = ea.node_id
        WHERE en.exploration_id = $1)
     OR a.id IN (
        SELECT a2.id FROM assets a2
        JOIN task_scope ts ON ts.task_id = $2 AND (
          (ts.kind='company' AND a2.company_id = ts.company_id)
       OR (ts.kind='root_domain' AND a2.root_domain = ts.domain)
       OR (ts.kind='subdomain' AND a2.domain = ts.domain)
       OR (ts.kind IN ('ip','cidr') AND ts.net >>= try_inet(a2.ip))
       OR (ts.kind='icp' AND lower(regexp_replace(COALESCE(a2.icp,''), '[[:space:]]+', '', 'g')) = ts.value)
       OR (ts.kind='keyword' AND (a2.domain ILIKE '%'||ts.value||'%' OR COALESCE(a2.app_name,'') ILIKE '%'||ts.value||'%'))
        ))
  ORDER BY a.id
  LIMIT 2000
)
SELECT id, type, label, url FROM target`, explorationID, taskID)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var id int64
			var typ, label, rawURL string
			if err := rows.Scan(&id, &typ, &label, &rawURL); err != nil {
				rows.Close()
				return nil, err
			}
			kind := "asset"
			if typ == "endpoint" {
				kind = "endpoint"
			}
			surf := Surface{Key: fmt.Sprintf("asset:%d", id), Kind: kind, Label: label, AssetID: id, URL: rawURL, Target: label}
			in.Surfaces = append(in.Surfaces, surf)
			if typ == "endpoint" {
				in.Surfaces = append(in.Surfaces, Surface{
					Key: fmt.Sprintf("endpoint:%d", id), Kind: "endpoint", Label: label,
					AssetID: id, URL: rawURL, Path: urlPath(rawURL), Target: rawURL,
				})
			}
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return nil, err
		}
		// Explicit routes registered for this exploration.
		rrows, err := g.DB.QueryContext(ctx, `
SELECT COALESCE(asset_id,0), method, path, label FROM ext_graph_routes
WHERE exploration_id=$1 ORDER BY id LIMIT 2000`, explorationID)
		if err == nil {
			for rrows.Next() {
				var aid int64
				var method, path, label string
				if err := rrows.Scan(&aid, &method, &path, &label); err != nil {
					break
				}
				key := fmt.Sprintf("route:%s:%s", strings.ToUpper(method), path)
				in.Surfaces = append(in.Surfaces, Surface{
					Key: key, Kind: "route", Label: label, AssetID: aid, Method: strings.ToUpper(method), Path: path,
					Target: method + " " + path,
				})
			}
			rrows.Close()
		}
	}
	// Map asset id -> surface keys so anchored facts cover asset and endpoint rows.
	keysByAsset := map[int64][]string{}
	for _, s := range in.Surfaces {
		if s.AssetID > 0 && s.Kind != "route" {
			keysByAsset[s.AssetID] = append(keysByAsset[s.AssetID], s.Key)
		}
	}
	if explorationID > 0 {
		// Facts/findings anchored to assets become coverage hits.
		rows, err := g.DB.QueryContext(ctx, `
SELECT en.id, en.kind, en.payload, COALESCE(f.id,0), COALESCE(f.vulnclass,''),
       COALESCE(f.name,''), COALESCE(f.summary,''), COALESCE(ea.asset_id,0)
FROM exploration_nodes en
LEFT JOIN findings f ON f.node_id = en.id
LEFT JOIN exploration_anchors ea ON ea.node_id = en.id
WHERE en.exploration_id=$1 AND en.kind IN ('fact','finding') AND en.state NOT IN ('dismissed')
ORDER BY en.id`, explorationID)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var nodeID, findingID, assetID int64
			var kind string
			var payload []byte
			var vulnClass, name, fSummary string
			if err := rows.Scan(&nodeID, &kind, &payload, &findingID, &vulnClass, &name, &fSummary, &assetID); err != nil {
				rows.Close()
				return nil, err
			}
			var p map[string]any
			_ = json.Unmarshal(payload, &p)
			text := strings.Join([]string{
				strField(p, "summary"), strField(p, "detail"), strField(p, "evidence"),
				vulnClass, name, fSummary,
			}, "\n")
			account := strField(p, "account")
			if account == "" {
				account = "*"
			}
			summary := strField(p, "summary")
			if summary == "" {
				summary = fSummary
			}
			classes := matchClasses(text, in.Classes)
			if len(classes) == 0 || assetID <= 0 {
				continue
			}
			for _, key := range keysByAsset[assetID] {
				for _, cl := range classes {
					if acc := account; acc == "*" {
						in.Hits = append(in.Hits, CoverageHit{SurfaceKey: key, ClassKey: cl, Account: "*", NodeID: nodeID, FindingID: findingID, Summary: summary})
					} else {
						in.Hits = append(in.Hits, CoverageHit{SurfaceKey: key, ClassKey: cl, Account: acc, NodeID: nodeID, FindingID: findingID, Summary: summary})
					}
				}
			}
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return nil, err
		}
		// Findings + structured evidence for the evidence gate.
		frows, err := g.DB.QueryContext(ctx, `
SELECT f.id, f.task_id, COALESCE(f.vulnclass,''), COALESCE(f.name,''), COALESCE(f.status,'pending'),
       COALESCE(f.summary,''), COALESCE(f.evidence,''),
       COALESCE(e.raw_http_request,''), COALESCE(e.raw_http_response,''), COALESCE(e.impact,''),
       COALESCE(e.poc_attack,''), COALESCE(e.poc_control,''), COALESCE(e.poc_attack_runs,0),
       COALESCE(e.poc_control_runs,0), COALESCE(e.poc_script,''), COALESCE(e.reproduction_steps,'')
FROM findings f
LEFT JOIN ext_graph_finding_evidence e ON e.finding_id = f.id
WHERE f.task_id=$1 OR f.node_id IN (SELECT id FROM exploration_nodes WHERE exploration_id=$2)
ORDER BY f.id LIMIT 1000`, taskID, explorationID)
		if err != nil {
			return nil, err
		}
		for frows.Next() {
			var f FindingEvidence
			var tid sql.NullInt64
			if err := frows.Scan(&f.ID, &tid, &f.VulnClass, &f.Title, &f.Status, &f.Summary, &f.Evidence,
				&f.RawHTTPRequest, &f.RawHTTPResponse, &f.Impact, &f.PoCAttack, &f.PoCControl,
				&f.PoCAttackRuns, &f.PoCControlRuns, &f.PoCScript, &f.ReproductionSteps); err != nil {
				frows.Close()
				return nil, err
			}
			if tid.Valid {
				f.TaskID = tid.Int64
			}
			in.Findings = append(in.Findings, f)
		}
		frows.Close()
		if err := frows.Err(); err != nil {
			return nil, err
		}
	}
	if a, err := g.LoadApproval(ctx, taskID); err != nil {
		return nil, err
	} else if a != nil {
		in.Approval = a
	}
	return in, nil
}

func strField(p map[string]any, key string) string {
	if p == nil {
		return ""
	}
	if v, ok := p[key].(string); ok {
		return v
	}
	return ""
}

func urlPath(raw string) string {
	if i := strings.Index(raw, "://"); i >= 0 {
		rest := raw[i+3:]
		if j := strings.IndexByte(rest, '/'); j >= 0 {
			raw = rest[j:]
		} else {
			return "/"
		}
	}
	if i := strings.IndexByte(raw, '?'); i >= 0 {
		raw = raw[:i]
	}
	if raw == "" {
		return "/"
	}
	return raw
}

func matchClasses(text string, classes []WeaknessClass) []string {
	low := strings.ToLower(text)
	if strings.TrimSpace(low) == "" {
		return nil
	}
	var out []string
	for _, cl := range classes {
		matched := false
		if cl.Key != "" && strings.Contains(low, strings.ToLower(cl.Key)) {
			matched = true
		}
		if !matched {
			for _, a := range cl.Aliases {
				if a != "" && strings.Contains(low, strings.ToLower(a)) {
					matched = true
					break
				}
			}
		}
		if matched {
			out = append(out, cl.Key)
		}
	}
	return out
}

// Check evaluates the gate for one task (regardless of the feature flag).
func (g *Gate) Check(ctx context.Context, taskID, explorationID int64) (Result, error) {
	if g == nil {
		return Result{Allowed: true, Skipped: true, Reason: "gate not initialized", CheckedAt: time.Now().UTC()}, nil
	}
	in, err := g.LoadInput(ctx, taskID, explorationID)
	if err != nil {
		return Result{}, err
	}
	return Evaluate(in, g.CoveragePolicy, g.EvidencePolicy), nil
}

// Coverage returns the materialized matrix and checker result for a task.
func (g *Gate) Coverage(ctx context.Context, taskID, explorationID int64) (Matrix, Result, error) {
	res, err := g.Check(ctx, taskID, explorationID)
	if err != nil {
		return Matrix{}, Result{}, err
	}
	if res.Matrix != nil {
		return *res.Matrix, res, nil
	}
	return Matrix{}, res, nil
}

// --- process-wide gate used by the marked core hooks -----------------------

var defaultGate atomic.Pointer[Gate]

// SetDefaultGate installs (or clears, with nil) the process-wide completion gate.
func SetDefaultGate(g *Gate) { defaultGate.Store(g) }

// DefaultGate returns the installed process-wide gate or nil.
func DefaultGate() *Gate { return defaultGate.Load() }

// CheckCompletion is the hook entry point. When the gate is not installed or its
// feature flag is off it allows completion with Skipped=true (default-off contract).
func CheckCompletion(ctx context.Context, taskID, explorationID int64) (Result, error) {
	g := defaultGate.Load()
	if g == nil || !g.Enabled() {
		return Result{Allowed: true, Skipped: true, Reason: "verified completion gate disabled", CheckedAt: time.Now().UTC()}, nil
	}
	return g.Check(ctx, taskID, explorationID)
}

// CompletionGateFunc returns the closure wired into planner goal tools. When the
// gate is disabled it is a no-op returning nil.
func CompletionGateFunc(taskID, explorationID int64) func(context.Context) error {
	return func(ctx context.Context) error {
		res, err := CheckCompletion(ctx, taskID, explorationID)
		if err != nil {
			return fmt.Errorf("verified completion gate error: %w", err)
		}
		if !res.Allowed {
			return fmt.Errorf("verified completion blocked: %s", res.SummaryReason())
		}
		return nil
	}
}

// ParseAccounts parses a comma-separated account list setting.
func ParseAccounts(v string) []string {
	var out []string
	for _, p := range strings.Split(v, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return NormalizeAccounts(out)
}

// ParseIntSetting is a small helper for gate settings.
func ParseIntSetting(v string, def int) int {
	if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && n >= 0 {
		return n
	}
	return def
}
