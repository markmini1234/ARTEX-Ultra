package openhack

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"
)

// ImportOptions controls the OpenHack -> ARTEX PostgreSQL importer.
type ImportOptions struct {
	// CompanyPrefix is prepended to the company nkey/display name. Empty uses
	// "openhack".
	CompanyPrefix string
	// DryRun plans the import without writing to PostgreSQL.
	DryRun bool
	// Now overrides timestamps (tests).
	Now time.Time
}

// EngagementImportResult summarizes one engagement import.
type EngagementImportResult struct {
	EngagementID     string   `json:"engagement_id"`
	EngagementName   string   `json:"engagement_name"`
	Target           string   `json:"target"`
	CompanyNKey      string   `json:"company_nkey"`
	CompanyID        int64    `json:"company_id,omitempty"`
	TaskID           int64    `json:"task_id,omitempty"`
	ExplorationID    int64    `json:"exploration_id,omitempty"`
	OriginNodeID     int64    `json:"origin_node_id,omitempty"`
	CreatedCompany   bool     `json:"created_company"`
	CreatedTask      bool     `json:"created_task"`
	UniqueFindings   int      `json:"unique_findings"`
	FindingsImported int      `json:"findings_imported"`
	FindingsUpdated  int      `json:"findings_updated"`
	FindingsValid    int      `json:"findings_valid"`
	FindingsWeak     int      `json:"findings_weak"`
	FindingsRejected int      `json:"findings_rejected"`
	FindingsUnproven int      `json:"findings_unproven"`
	Duplicates       int      `json:"duplicates"`
	RecordsStored    int      `json:"records_stored"`
	AssetsCreated    int      `json:"assets_created"`
	AssetsReused     int      `json:"assets_reused"`
	ScopeRulesAdded  int      `json:"scope_rules_added"`
	FactsCreated     int      `json:"facts_created"`
	DigestsCreated   int      `json:"digests_created"`
	Warnings         []string `json:"warnings,omitempty"`
}

// ImportTotals aggregates all engagements.
type ImportTotals struct {
	Engagements      int `json:"engagements"`
	UniqueFindings   int `json:"unique_findings"`
	FindingsImported int `json:"findings_imported"`
	FindingsUpdated  int `json:"findings_updated"`
	Duplicates       int `json:"duplicates"`
	RecordsStored    int `json:"records_stored"`
	AssetsCreated    int `json:"assets_created"`
	AssetsReused     int `json:"assets_reused"`
	ScopeRulesAdded  int `json:"scope_rules_added"`
	FactsCreated     int `json:"facts_created"`
	DigestsCreated   int `json:"digests_created"`
}

// ImportResult is returned by ImportPaths / ImportDataset.
type ImportResult struct {
	Schema        string                   `json:"schema"`
	GeneratedAt   time.Time                `json:"generated_at"`
	DryRun        bool                     `json:"dry_run"`
	CompanyPrefix string                   `json:"company_prefix"`
	Engagements   []EngagementImportResult `json:"engagements"`
	Totals        ImportTotals             `json:"totals"`
	Warnings      []string                 `json:"warnings,omitempty"`
}

// ImportPaths loads OpenHack paths and imports them.
func ImportPaths(ctx context.Context, db *sql.DB, paths []string, opts ImportOptions) (*ImportResult, error) {
	ds, err := LoadPaths(paths...)
	if err != nil {
		return nil, err
	}
	return ImportDataset(ctx, db, ds, opts)
}

// ImportDataset triages and imports a loaded dataset. A single PostgreSQL
// transaction wraps all engagements so a failure leaves ARTEX unchanged.
// Existing rows are reused via ext_interop_* external keys (idempotent).
func ImportDataset(ctx context.Context, db *sql.DB, ds *Dataset, opts ImportOptions) (*ImportResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if !opts.DryRun && db == nil {
		return nil, errors.New("openhack import: database handle is required (use DryRun for triage-only)")
	}
	now := opts.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	prefix := strings.TrimSpace(opts.CompanyPrefix)
	if prefix == "" {
		prefix = "openhack"
	}
	report := Triage(ds)
	engByKey := map[string]*EngagementData{}
	if ds != nil {
		for _, e := range ds.Engagements {
			engByKey[e.Key] = e
		}
	}
	res := &ImportResult{
		Schema:        "artex.interop.openhack.import.v1",
		GeneratedAt:   now,
		DryRun:        opts.DryRun,
		CompanyPrefix: prefix,
		Warnings:      append([]string(nil), report.Warnings...),
	}
	if opts.DryRun {
		for _, es := range report.Engagements {
			er := dryRunEngagement(es, prefix)
			res.Engagements = append(res.Engagements, er)
			res.Totals.Engagements++
			res.Totals.UniqueFindings += er.UniqueFindings
			res.Totals.FindingsImported += er.FindingsImported
			res.Totals.Duplicates += er.Duplicates
			res.Totals.RecordsStored += er.RecordsStored
			res.Totals.ScopeRulesAdded += er.ScopeRulesAdded
		}
		return res, nil
	}

	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck
	for _, es := range report.Engagements {
		eng := engByKey[es.EngagementID]
		if eng == nil {
			// Should not happen, but keep the import resilient.
			eng = &EngagementData{Key: es.EngagementID, Info: EngagementInfo{ID: es.EngagementID, Name: es.Name, TargetURL: es.TargetURL, Scope: es.Scope}}
		}
		er, err := importEngagementTx(ctx, tx, eng, es, prefix, now)
		if err != nil {
			return nil, fmt.Errorf("openhack import %s: %w", es.EngagementID, err)
		}
		res.Engagements = append(res.Engagements, er)
		res.Totals.Engagements++
		res.Totals.UniqueFindings += er.UniqueFindings
		res.Totals.FindingsImported += er.FindingsImported
		res.Totals.FindingsUpdated += er.FindingsUpdated
		res.Totals.Duplicates += er.Duplicates
		res.Totals.RecordsStored += er.RecordsStored
		res.Totals.AssetsCreated += er.AssetsCreated
		res.Totals.AssetsReused += er.AssetsReused
		res.Totals.ScopeRulesAdded += er.ScopeRulesAdded
		res.Totals.FactsCreated += er.FactsCreated
		res.Totals.DigestsCreated += er.DigestsCreated
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return res, nil
}

func dryRunEngagement(es EngagementSummary, prefix string) EngagementImportResult {
	er := EngagementImportResult{
		EngagementID:   es.EngagementID,
		EngagementName: es.Name,
		Target:         es.TargetURL,
		CompanyNKey:    CompanyNKey(prefix, EngagementInfo{ID: es.EngagementID, Name: es.Name, TargetURL: es.TargetURL}),
		Duplicates:     es.Duplicates,
		Warnings:       append([]string(nil), es.Warnings...),
	}
	for _, f := range es.Findings {
		if f.Status == StatusDuplicate {
			continue
		}
		er.UniqueFindings++
		er.FindingsImported++
		switch f.Status {
		case StatusValid:
			er.FindingsValid++
		case StatusWeakEvidence:
			er.FindingsWeak++
		case StatusRejected:
			er.FindingsRejected++
		case StatusUnproven:
			er.FindingsUnproven++
		}
	}
	er.RecordsStored = len(es.Findings)
	// Count unique scope rules.
	seen := map[string]bool{}
	for _, raw := range es.Scope {
		if r, ok := normalizeScopeEntry(raw); ok && !seen[r.key()] {
			seen[r.key()] = true
			er.ScopeRulesAdded++
		}
	}
	return er
}

// CompanyNKey returns the deterministic slug used to reuse/create the ARTEX
// company for an engagement.
func CompanyNKey(prefix string, info EngagementInfo) string {
	prefix = strings.TrimSpace(prefix)
	if prefix == "" {
		prefix = "openhack"
	}
	base := firstStr(info.Name, info.ID, info.TargetURL, "engagement")
	return Slug(prefix + "-" + base)
}

func importEngagementTx(ctx context.Context, tx *sql.Tx, eng *EngagementData, es EngagementSummary, prefix string, now time.Time) (EngagementImportResult, error) {
	er := EngagementImportResult{
		EngagementID:   eng.Key,
		EngagementName: firstStr(eng.Info.Name, eng.Key),
		Target:         firstStr(eng.Info.TargetURL, es.TargetURL),
		CompanyNKey:    CompanyNKey(prefix, eng.Info),
		Warnings:       append([]string(nil), es.Warnings...),
	}
	scopeRules := uniqueScopeRules(eng.Info.Scope)

	// 1) Company (reuse by nkey).
	companyName := er.EngagementName
	if p := strings.TrimSpace(prefix); p != "" {
		companyName = p + " - " + er.EngagementName
	}
	companyID, createdCompany, err := ensureCompanyTx(ctx, tx, companyName, er.CompanyNKey)
	if err != nil {
		return er, err
	}
	er.CompanyID = companyID
	er.CreatedCompany = createdCompany

	// 2) Company scope domains/IPs.
	for _, r := range scopeRules {
		inserted, err := insertCompanyScopeTx(ctx, tx, companyID, r)
		if err != nil {
			return er, err
		}
		if inserted {
			er.ScopeRulesAdded++
		}
	}

	// 3) Completed historical task + exploration + origin fact (reuse if mapped).
	taskID, expID, originID, createdTask, err := ensureHistoryTaskTx(ctx, tx, eng, companyID, now)
	if err != nil {
		return er, err
	}
	er.TaskID, er.ExplorationID, er.OriginNodeID, er.CreatedTask = taskID, expID, originID, createdTask

	// 4) Run ledger row early (records/findings reference it).
	var runID int64
	if err := tx.QueryRowContext(ctx, `
INSERT INTO ext_interop_runs(source, direction, external_id, engagement_key, target, status, company_id, task_id, exploration_id, summary)
VALUES ('openhack', 'import', $1, $1, $2, 'running', $3, $4, $5, '{}'::jsonb)
ON CONFLICT (source, direction, external_id) DO UPDATE SET
    engagement_key = EXCLUDED.engagement_key,
    target = EXCLUDED.target,
    status = 'running',
    company_id = EXCLUDED.company_id,
    task_id = EXCLUDED.task_id,
    exploration_id = EXCLUDED.exploration_id,
    updated_at = now()
RETURNING id`, eng.Key, er.Target, companyID, taskID, expID).Scan(&runID); err != nil {
		return er, err
	}

	// 5) Assets from engagement scope (root domains/subdomains) and target host.
	assetCache := map[string]int64{}
	trackAsset := func(id int64, created bool) int64 {
		if created {
			er.AssetsCreated++
		} else {
			er.AssetsReused++
		}
		assetCache[fmt.Sprintf("a:%d", id)] = id
		return id
	}
	rootHosts := []string{}
	if h := hostFromEndpoint(er.Target); h != "" {
		rootHosts = append(rootHosts, h)
	}
	for _, r := range scopeRules {
		if r.kind == "domain" {
			rootHosts = append(rootHosts, r.domain)
		}
	}
	sort.Strings(rootHosts)
	for _, h := range rootHosts {
		if h == "" || net.ParseIP(h) != nil {
			continue
		}
		root := rootDomainFor(h)
		if root == "" {
			continue
		}
		id, created, err := ensureRootAssetTx(ctx, tx, root, companyID, taskID)
		if err != nil {
			return er, err
		}
		trackAsset(id, created)
		if h != root && !strings.HasPrefix(h, "*.") {
			sid, screated, err := ensureSubdomainAssetTx(ctx, tx, h, root, companyID, taskID)
			if err != nil {
				return er, err
			}
			trackAsset(sid, screated)
		}
	}

	// 6) Records for every occurrence (including duplicates/rejected/unproven).
	for _, f := range es.Findings {
		extKey := fmt.Sprintf("%s:%s:%s", f.Run, f.SourceList, f.FindingID)
		payload := map[string]any{
			"finding": f.Raw,
			"triage": map[string]any{
				"key": f.Key, "source_list": f.SourceList, "status": f.Status,
				"status_reason": f.StatusReason, "fingerprint": f.Fingerprint,
				"duplicate_of": f.DuplicateOf, "evidence": f.Evidence,
				"run": f.Run, "finding_id": f.FindingID,
			},
		}
		rawPayload, _ := json.Marshal(payload)
		if _, err := tx.ExecContext(ctx, `
INSERT INTO ext_interop_records(run_id, source, engagement_key, record_type, external_key, fingerprint, target, endpoint, vulnclass, severity, status, payload)
VALUES ($1, 'openhack', $2, $3, $4, $5, $6, $7, $8, $9, $10, $11::jsonb)
ON CONFLICT (source, engagement_key, record_type, external_key) DO UPDATE SET
    run_id = EXCLUDED.run_id,
    fingerprint = EXCLUDED.fingerprint,
    target = EXCLUDED.target,
    endpoint = EXCLUDED.endpoint,
    vulnclass = EXCLUDED.vulnclass,
    severity = EXCLUDED.severity,
    status = EXCLUDED.status,
    payload = EXCLUDED.payload,
    updated_at = now()`,
			runID, eng.Key, f.SourceList, extKey, f.Fingerprint, f.Target, f.Endpoint,
			f.VulnClass, f.NormalizedSeverity, f.Status, string(rawPayload)); err != nil {
			return er, err
		}
		er.RecordsStored++
	}

	// 7) Unique findings -> exploration finding nodes + findings rows + mapping.
	for _, f := range es.Findings {
		if f.Status == StatusDuplicate {
			er.Duplicates++
			continue
		}
		er.UniqueFindings++
		switch f.Status {
		case StatusValid:
			er.FindingsValid++
		case StatusWeakEvidence:
			er.FindingsWeak++
		case StatusRejected:
			er.FindingsRejected++
		case StatusUnproven:
			er.FindingsUnproven++
		}
		// Assets for the finding endpoint/host.
		assetIDs, err := ensureFindingAssetsTx(ctx, tx, f, er.Target, companyID, taskID, trackAsset)
		if err != nil {
			return er, err
		}
		findingID, nodeID, created, err := upsertFindingTx(ctx, tx, eng.Key, runID, taskID, expID, originID, f, assetIDs, er.Target, now)
		if err != nil {
			return er, err
		}
		if created {
			er.FindingsImported++
		} else {
			er.FindingsUpdated++
		}
		_ = findingID
		_ = nodeID
		// Fact node for rejected/unproven canonical findings.
		if f.Status == StatusRejected || f.Status == StatusUnproven {
			createdFact, err := ensureDismissedFactTx(ctx, tx, expID, originID, f, now)
			if err != nil {
				return er, err
			}
			if createdFact {
				er.FactsCreated++
			}
		}
	}

	// 8) Digest node summarizing run metadata.
	createdDigest, err := ensureRunDigestTx(ctx, tx, expID, originID, eng, es, now)
	if err != nil {
		return er, err
	}
	if createdDigest {
		er.DigestsCreated++
	}

	// 9) Finalize run ledger row with summary.
	summary := map[string]any{
		"engagement_name": er.EngagementName, "target": er.Target,
		"company_id": companyID, "task_id": taskID, "exploration_id": expID,
		"unique_findings": er.UniqueFindings, "findings_imported": er.FindingsImported,
		"findings_updated": er.FindingsUpdated, "duplicates": er.Duplicates,
		"records_stored": er.RecordsStored, "assets_created": er.AssetsCreated,
		"assets_reused": er.AssetsReused, "scope_rules_added": er.ScopeRulesAdded,
		"facts_created": er.FactsCreated, "digests_created": er.DigestsCreated,
		"runs": len(es.Runs),
	}
	summaryRaw, _ := json.Marshal(summary)
	if _, err := tx.ExecContext(ctx, `
UPDATE ext_interop_runs SET status='completed', summary=$2::jsonb, updated_at=now() WHERE id=$1`,
		runID, string(summaryRaw)); err != nil {
		return er, err
	}
	return er, nil
}

func ensureCompanyTx(ctx context.Context, tx *sql.Tx, name, nkey string) (int64, bool, error) {
	res, err := tx.ExecContext(ctx, `
INSERT INTO companies(name, nkey) VALUES ($1, $2)
ON CONFLICT (nkey) DO NOTHING`, name, nkey)
	if err != nil {
		return 0, false, err
	}
	n, _ := res.RowsAffected()
	var id int64
	if err := tx.QueryRowContext(ctx, `SELECT id FROM companies WHERE nkey=$1`, nkey).Scan(&id); err != nil {
		return 0, false, err
	}
	return id, n > 0, nil
}

type scopeRule struct {
	kind   string
	domain string
	net    string
	value  string
	raw    string
}

func (r scopeRule) key() string {
	return r.kind + "|" + r.domain + "|" + r.net + "|" + r.value
}

func normalizeScopeEntry(raw string) (scopeRule, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return scopeRule{}, false
	}
	v := raw
	if strings.Contains(v, "://") {
		if u, err := url.Parse(v); err == nil {
			v = u.Host
		}
	}
	v = strings.TrimPrefix(v, "*.")
	v = strings.TrimPrefix(v, ".")
	// Strip path, query, fragment.
	if i := strings.IndexAny(v, "/?#"); i >= 0 {
		v = v[:i]
	}
	// Strip port.
	if h, _, err := net.SplitHostPort(v); err == nil {
		v = h
	} else if strings.Count(v, ":") == 1 {
		if idx := strings.LastIndex(v, ":"); idx > 0 {
			v = v[:idx]
		}
	}
	v = strings.ToLower(strings.TrimSuffix(v, "."))
	if v == "" {
		return scopeRule{}, false
	}
	if _, network, err := net.ParseCIDR(v); err == nil {
		netStr := network.String()
		// A bare IP becomes /32 or /128 in ParseCIDR? ParseCIDR requires slash,
		// so this branch is a real CIDR.
		return scopeRule{kind: "cidr", net: netStr, raw: raw}, true
	}
	if ip := net.ParseIP(v); ip != nil {
		return scopeRule{kind: "ip", net: ip.String(), raw: raw}, true
	}
	return scopeRule{kind: "domain", domain: v, raw: raw}, true
}

func uniqueScopeRules(raws []string) []scopeRule {
	seen := map[string]bool{}
	var out []scopeRule
	for _, raw := range raws {
		r, ok := normalizeScopeEntry(raw)
		if !ok || seen[r.key()] {
			continue
		}
		seen[r.key()] = true
		out = append(out, r)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].key() < out[j].key() })
	return out
}

func insertCompanyScopeTx(ctx context.Context, tx *sql.Tx, companyID int64, r scopeRule) (bool, error) {
	var res sql.Result
	var err error
	switch r.kind {
	case "domain":
		res, err = tx.ExecContext(ctx, `
INSERT INTO company_scope(company_id, kind, domain, raw, reason)
VALUES ($1, 'domain', $2, $3, 'openhack import')
ON CONFLICT DO NOTHING`, companyID, r.domain, r.raw)
	case "ip", "cidr":
		res, err = tx.ExecContext(ctx, `
INSERT INTO company_scope(company_id, kind, net, raw, reason)
VALUES ($1, $2, $3::cidr, $4, 'openhack import')
ON CONFLICT DO NOTHING`, companyID, r.kind, r.net, r.raw)
	case "icp", "keyword":
		res, err = tx.ExecContext(ctx, `
INSERT INTO company_scope(company_id, kind, value, raw, reason)
VALUES ($1, $2, $3, $4, 'openhack import')
ON CONFLICT DO NOTHING`, companyID, r.kind, r.value, r.raw)
	default:
		return false, nil
	}
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

func ensureHistoryTaskTx(ctx context.Context, tx *sql.Tx, eng *EngagementData, companyID int64, now time.Time) (taskID, expID, originID int64, created bool, err error) {
	// Reuse an existing imported task if still alive.
	var existingTask, existingExp int64
	runErr := tx.QueryRowContext(ctx, `
SELECT COALESCE(task_id,0), COALESCE(exploration_id,0)
FROM ext_interop_runs
WHERE source='openhack' AND direction='import' AND external_id=$1`, eng.Key).Scan(&existingTask, &existingExp)
	if runErr != nil && !errors.Is(runErr, sql.ErrNoRows) {
		return 0, 0, 0, false, runErr
	}
	if existingTask > 0 {
		var expFromTask int64
		qerr := tx.QueryRowContext(ctx, `SELECT exploration_id FROM tasks WHERE id=$1 AND deleted_at IS NULL`, existingTask).Scan(&expFromTask)
		if qerr == nil {
			taskID = existingTask
			expID = expFromTask
			// Ensure origin fact node exists.
			oerr := tx.QueryRowContext(ctx, `
SELECT id FROM exploration_nodes WHERE exploration_id=$1 AND kind='fact' AND state='origin' ORDER BY id LIMIT 1`, expID).Scan(&originID)
			if errors.Is(oerr, sql.ErrNoRows) {
				originID, err = createOriginFactTx(ctx, tx, expID, eng, now)
				if err != nil {
					return 0, 0, 0, false, err
				}
			} else if oerr != nil {
				return 0, 0, 0, false, oerr
			}
			// Ensure company task_scope link.
			if _, err := tx.ExecContext(ctx, `
INSERT INTO task_scope(task_id, kind, company_id, source, reason)
SELECT $1, 'company', $2, 'manual', 'openhack import'
WHERE NOT EXISTS (SELECT 1 FROM task_scope WHERE task_id=$1 AND kind='company' AND company_id=$2)`, taskID, companyID); err != nil {
				return 0, 0, 0, false, err
			}
			return taskID, expID, originID, false, nil
		}
		// mapped task was deleted -> recreate.
	}
	name := "OpenHack triage — " + firstStr(eng.Info.Name, eng.Key)
	description := strings.TrimSpace(eng.Info.Description)
	if description == "" {
		description = fmt.Sprintf("OpenHack engagement %s targeting %s", eng.Key, firstStr(eng.Info.TargetURL, "unknown target"))
	}
	goal := fmt.Sprintf("Import and triage historical OpenHack findings for %s (engagement %s)", firstStr(eng.Info.TargetURL, firstStr(eng.Info.Name, eng.Key)), eng.Key)
	if err := tx.QueryRowContext(ctx, `
INSERT INTO explorations(description, goal, status, created_at, updated_at)
VALUES ($1, $2, 'achieved', $3, $3) RETURNING id`, description, goal, now).Scan(&expID); err != nil {
		return 0, 0, 0, false, err
	}
	originID, err = createOriginFactTx(ctx, tx, expID, eng, now)
	if err != nil {
		return 0, 0, 0, false, err
	}
	if err := tx.QueryRowContext(ctx, `
INSERT INTO tasks(name, description, goal, exploration_id, status, paused, queued, coverage_enabled, completed_at, first_run_at, timeout_seconds, plan_heartbeat_seconds, created_at, updated_at)
VALUES ($1, $2, $3, $4, 'done', true, false, false, $5, $5, 0, 600, $5, $5)
RETURNING id`, name, description, goal, expID, now).Scan(&taskID); err != nil {
		return 0, 0, 0, false, err
	}
	if _, err := tx.ExecContext(ctx, `
INSERT INTO task_scope(task_id, kind, company_id, source, reason)
SELECT $1, 'company', $2, 'manual', 'openhack import'
WHERE NOT EXISTS (SELECT 1 FROM task_scope WHERE task_id=$1 AND kind='company' AND company_id=$2)`, taskID, companyID); err != nil {
		return 0, 0, 0, false, err
	}
	return taskID, expID, originID, true, nil
}

func createOriginFactTx(ctx context.Context, tx *sql.Tx, expID int64, eng *EngagementData, now time.Time) (int64, error) {
	payload := map[string]any{
		"summary":       "OpenHack historical triage — " + firstStr(eng.Info.Name, eng.Key),
		"description":   firstStr(eng.Info.Description, eng.Info.TargetURL),
		"goal":          "Triage imported OpenHack engagement " + eng.Key,
		"source":        "openhack",
		"engagement_id": eng.Key,
		"target":        eng.Info.TargetURL,
		"scope":         eng.Info.Scope,
		"authorized_by": eng.Info.AuthorizedBy,
	}
	raw, _ := json.Marshal(payload)
	var id int64
	err := tx.QueryRowContext(ctx, `
INSERT INTO exploration_nodes(exploration_id, kind, payload, priority, state, origin, created_at, updated_at, completed_at)
VALUES ($1, 'fact', $2::jsonb, 0, 'origin', 'system', $3, $3, $3) RETURNING id`,
		expID, string(raw), now).Scan(&id)
	return id, err
}

var knownSecondLevel = map[string]bool{
	"co.uk": true, "org.uk": true, "ac.uk": true, "gov.uk": true,
	"com.br": true, "net.br": true, "org.br": true, "gov.br": true,
	"com.au": true, "net.au": true, "org.au": true,
	"co.jp": true, "ne.jp": true, "or.jp": true,
	"com.mx": true, "com.ar": true, "com.co": true, "com.pe": true,
	"co.in": true, "co.za": true, "com.pt": true, "com.fr": true,
	"com.de": true, "com.es": true, "com.cn": true, "com.hk": true,
	"com.sg": true, "com.tr": true, "co.id": true, "com.my": true,
}

func rootDomainFor(host string) string {
	host = strings.ToLower(strings.TrimSpace(host))
	host = strings.TrimPrefix(host, "*.")
	host = strings.Trim(host, ".")
	if host == "" || net.ParseIP(host) != nil {
		return ""
	}
	parts := strings.Split(host, ".")
	if len(parts) <= 2 {
		return host
	}
	last2 := parts[len(parts)-2] + "." + parts[len(parts)-1]
	if knownSecondLevel[last2] && len(parts) >= 3 {
		return parts[len(parts)-3] + "." + last2
	}
	return last2
}

func ensureRootAssetTx(ctx context.Context, tx *sql.Tx, domain string, companyID, taskID int64) (int64, bool, error) {
	domain = strings.ToLower(strings.TrimSpace(domain))
	if domain == "" {
		return 0, false, nil
	}
	res, err := tx.ExecContext(ctx, `
INSERT INTO assets(type, domain, root_domain, company_id, company_source, task_ids, last_seen)
VALUES ('root_domain', $1, $1, $2, 'explicit', ARRAY[$3]::bigint[], now())
ON CONFLICT DO NOTHING`, domain, companyID, taskID)
	if err != nil {
		return 0, false, err
	}
	n, _ := res.RowsAffected()
	var id int64
	if err := tx.QueryRowContext(ctx, `SELECT id FROM assets WHERE type='root_domain' AND domain=$1`, domain).Scan(&id); err != nil {
		return 0, false, err
	}
	if _, err := tx.ExecContext(ctx, `
UPDATE assets SET
    task_ids = CASE WHEN $1 = ANY(task_ids) THEN task_ids ELSE array_append(task_ids, $1) END,
    company_id = COALESCE(company_id, $2)
WHERE id=$3`, taskID, companyID, id); err != nil {
		return 0, false, err
	}
	return id, n > 0, nil
}

func ensureSubdomainAssetTx(ctx context.Context, tx *sql.Tx, host, root string, companyID, taskID int64) (int64, bool, error) {
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" || net.ParseIP(host) != nil {
		return 0, false, nil
	}
	res, err := tx.ExecContext(ctx, `
INSERT INTO assets(type, domain, root_domain, company_id, company_source, task_ids, last_seen)
VALUES ('subdomain', $1, $2, $3, 'explicit', ARRAY[$4]::bigint[], now())
ON CONFLICT DO NOTHING`, host, root, companyID, taskID)
	if err != nil {
		return 0, false, err
	}
	n, _ := res.RowsAffected()
	var id int64
	if err := tx.QueryRowContext(ctx, `
SELECT id FROM assets WHERE type='subdomain' AND domain=$1 AND COALESCE(record_type,'')='' ORDER BY id LIMIT 1`, host).Scan(&id); err != nil {
		return 0, false, err
	}
	if _, err := tx.ExecContext(ctx, `
UPDATE assets SET
    task_ids = CASE WHEN $1 = ANY(task_ids) THEN task_ids ELSE array_append(task_ids, $1) END,
    company_id = COALESCE(company_id, $2)
WHERE id=$3`, taskID, companyID, id); err != nil {
		return 0, false, err
	}
	return id, n > 0, nil
}

var requestMethodRe = regexp.MustCompile(`(?m)^\s*(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|TRACE|CONNECT)\s+\S+\s+HTTP/`)

func findingEndpointParts(f TriagedFinding, targetURL string) (endpointURL, method, host, root string) {
	ep := strings.TrimSpace(f.Endpoint)
	if ep == "" {
		return "", "", "", ""
	}
	if strings.HasPrefix(ep, "/") {
		if u, err := url.Parse(targetURL); err == nil && u.Scheme != "" && u.Host != "" {
			ep = u.Scheme + "://" + u.Host + ep
		}
	}
	if !strings.Contains(ep, "://") && strings.Contains(ep, ".") {
		ep = "https://" + ep
	}
	endpointURL = NormalizeEndpoint(ep)
	host = firstStr(hostFromEndpoint(endpointURL), f.Host)
	root = rootDomainFor(host)
	method = "GET"
	if m := requestMethodRe.FindStringSubmatch(f.RequestEvidence); len(m) > 1 {
		method = strings.ToUpper(m[1])
	}
	return endpointURL, method, host, root
}

func ensureFindingAssetsTx(ctx context.Context, tx *sql.Tx, f TriagedFinding, target string, companyID, taskID int64, track func(int64, bool) int64) ([]int64, error) {
	ids := []int64{}
	endpointURL, method, host, root := findingEndpointParts(f, target)
	if root != "" {
		id, created, err := ensureRootAssetTx(ctx, tx, root, companyID, taskID)
		if err != nil {
			return nil, err
		}
		track(id, created)
		ids = append(ids, id)
	}
	if host != "" && host != root && root != "" {
		id, created, err := ensureSubdomainAssetTx(ctx, tx, host, root, companyID, taskID)
		if err != nil {
			return nil, err
		}
		if id > 0 {
			track(id, created)
			ids = append(ids, id)
		}
	}
	if endpointURL != "" && strings.Contains(endpointURL, "://") {
		res, err := tx.ExecContext(ctx, `
INSERT INTO assets(type, url, method, domain, root_domain, company_id, company_source, task_ids, extra, last_seen)
VALUES ('endpoint', $1, $2, $3, $4, $5, 'explicit', ARRAY[$6]::bigint[], '{"source":"openhack"}'::jsonb, now())
ON CONFLICT DO NOTHING`, endpointURL, method, host, root, companyID, taskID)
		if err != nil {
			return nil, err
		}
		n, _ := res.RowsAffected()
		var id int64
		if err := tx.QueryRowContext(ctx, `
SELECT id FROM assets WHERE type='endpoint' AND url=$1 AND method=$2 LIMIT 1`, endpointURL, method).Scan(&id); err != nil {
			return nil, err
		}
		if _, err := tx.ExecContext(ctx, `
UPDATE assets SET
    task_ids = CASE WHEN $1 = ANY(task_ids) THEN task_ids ELSE array_append(task_ids, $1) END,
    company_id = COALESCE(company_id, $2)
WHERE id=$3`, taskID, companyID, id); err != nil {
			return nil, err
		}
		track(id, n > 0)
		ids = append(ids, id)
	}
	// deterministic unique ids
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	out := ids[:0]
	var last int64
	for _, id := range ids {
		if id == 0 || id == last {
			continue
		}
		out = append(out, id)
		last = id
	}
	return out, nil
}

func upsertFindingTx(ctx context.Context, tx *sql.Tx, engKey string, runID, taskID, expID, originID int64, f TriagedFinding, assetIDs []int64, target string, now time.Time) (findingID, nodeID int64, created bool, err error) {
	state := "dismissed"
	if f.Status == StatusValid {
		state = "confirmed"
	}
	assetJSON, _ := json.Marshal(assetIDs)
	reportMD := ValidFindingMarkdown(f)
	summary := firstStr(f.Title, f.Impact)
	evidence := fmt.Sprintf("OpenHack %s (%s) %s %s", f.Status, f.SourceList, f.FindingID, f.Endpoint)

	// Find existing mapping.
	var mapID int64
	var existingFinding, existingNode sql.NullInt64
	mapErr := tx.QueryRowContext(ctx, `
SELECT id, artex_finding_id, artex_node_id
FROM ext_interop_findings
WHERE source='openhack' AND engagement_key=$1 AND fingerprint=$2`, engKey, f.Fingerprint).Scan(&mapID, &existingFinding, &existingNode)
	if mapErr != nil && !errors.Is(mapErr, sql.ErrNoRows) {
		return 0, 0, false, mapErr
	}
	if mapErr == nil && existingFinding.Valid && existingFinding.Int64 > 0 {
		// Verify the ARTEX finding still exists.
		var nodeFromFinding sql.NullInt64
		qerr := tx.QueryRowContext(ctx, `SELECT node_id FROM findings WHERE id=$1`, existingFinding.Int64).Scan(&nodeFromFinding)
		if qerr == nil && nodeFromFinding.Valid && nodeFromFinding.Int64 > 0 {
			findingID = existingFinding.Int64
			nodeID = nodeFromFinding.Int64
			if _, err := tx.ExecContext(ctx, `
UPDATE exploration_nodes SET state=$1, payload=$2::jsonb, updated_at=now(), completed_at=now() WHERE id=$3`,
				state, findingPayloadJSON(f), nodeID); err != nil {
				return 0, 0, false, err
			}
			if _, err := tx.ExecContext(ctx, `
UPDATE findings SET vulnclass=$1, name=$2, severity=$3, summary=$4, evidence=$5, worker='openhack',
    asset_ids=$6::jsonb, status='pending', report=$7 WHERE id=$8`,
				firstStr(f.VulnClass, f.Title), firstStr(f.Title, f.VulnClass), ArtexSeverity(f.NormalizedSeverity),
				summary, evidence, string(assetJSON), reportMD, findingID); err != nil {
				return 0, 0, false, err
			}
			if _, err := tx.ExecContext(ctx, `
UPDATE ext_interop_findings SET run_id=$1, external_key=$2, artex_task_id=$3, artex_exploration_id=$4,
    artex_node_id=$5, target=$6, endpoint=$7, vulnclass=$8, severity=$9, title=$10,
    triage_status=$11, duplicate_count=$12, updated_at=now() WHERE id=$13`,
				runID, f.Key, taskID, expID, nodeID, target, f.Endpoint, f.VulnClass,
				f.NormalizedSeverity, f.Title, f.Status, f.DuplicateCount, mapID); err != nil {
				return 0, 0, false, err
			}
			if err := anchorAndLinkTx(ctx, tx, expID, originID, nodeID, assetIDs); err != nil {
				return 0, 0, false, err
			}
			return findingID, nodeID, false, nil
		}
	}

	// Create node.
	priority := severityRank(f.NormalizedSeverity)
	if err := tx.QueryRowContext(ctx, `
INSERT INTO exploration_nodes(exploration_id, kind, payload, priority, state, origin, created_at, updated_at, completed_at)
VALUES ($1, 'finding', $2::jsonb, $3, $4, 'openhack', $5, $5, $5) RETURNING id`,
		expID, findingPayloadJSON(f), priority, state, now).Scan(&nodeID); err != nil {
		return 0, 0, false, err
	}
	// Create finding.
	if err := tx.QueryRowContext(ctx, `
INSERT INTO findings(task_id, node_id, vulnclass, name, severity, summary, evidence, worker, asset_ids, status, report, created_at)
VALUES ($1, $2, $3, $4, $5, $6, $7, 'openhack', $8::jsonb, 'pending', $9, $10)
RETURNING id`,
		taskID, nodeID, firstStr(f.VulnClass, f.Title), firstStr(f.Title, f.VulnClass),
		ArtexSeverity(f.NormalizedSeverity), summary, evidence, string(assetJSON), reportMD, now).Scan(&findingID); err != nil {
		return 0, 0, false, err
	}
	if err := anchorAndLinkTx(ctx, tx, expID, originID, nodeID, assetIDs); err != nil {
		return 0, 0, false, err
	}
	if mapErr == nil {
		if _, err := tx.ExecContext(ctx, `
UPDATE ext_interop_findings SET run_id=$1, external_key=$2, artex_finding_id=$3, artex_task_id=$4,
    artex_exploration_id=$5, artex_node_id=$6, target=$7, endpoint=$8, vulnclass=$9, severity=$10,
    title=$11, triage_status=$12, duplicate_count=$13, updated_at=now() WHERE id=$14`,
			runID, f.Key, findingID, taskID, expID, nodeID, target, f.Endpoint,
			f.VulnClass, f.NormalizedSeverity, f.Title, f.Status, f.DuplicateCount, mapID); err != nil {
			return 0, 0, false, err
		}
	} else {
		if _, err := tx.ExecContext(ctx, `
INSERT INTO ext_interop_findings(run_id, source, engagement_key, fingerprint, external_key,
    artex_finding_id, artex_task_id, artex_exploration_id, artex_node_id, target, endpoint,
    vulnclass, severity, title, triage_status, duplicate_count)
VALUES ($1, 'openhack', $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)`,
			runID, engKey, f.Fingerprint, f.Key, findingID, taskID, expID, nodeID,
			target, f.Endpoint, f.VulnClass, f.NormalizedSeverity, f.Title, f.Status, f.DuplicateCount); err != nil {
			return 0, 0, false, err
		}
	}
	return findingID, nodeID, true, nil
}

func findingPayloadJSON(f TriagedFinding) string {
	payload := map[string]any{
		"title":             firstStr(f.Title, f.VulnClass),
		"summary":           firstStr(f.Impact, f.Title),
		"vulnclass":         f.VulnClass,
		"severity":          f.NormalizedSeverity,
		"evidence":          f.Endpoint,
		"source":            "openhack",
		"external_key":      f.Key,
		"finding_id":        f.FindingID,
		"fingerprint":       f.Fingerprint,
		"triage_status":     f.Status,
		"status_reason":     f.StatusReason,
		"endpoint":          f.Endpoint,
		"run":               f.Run,
		"cwe":               f.CWE,
		"evidence_complete": f.Evidence.Complete,
		"evidence_score":    f.Evidence.Score,
	}
	raw, _ := json.Marshal(payload)
	return string(raw)
}

func anchorAndLinkTx(ctx context.Context, tx *sql.Tx, expID, originID, nodeID int64, assetIDs []int64) error {
	for _, aid := range assetIDs {
		if aid <= 0 {
			continue
		}
		if _, err := tx.ExecContext(ctx, `
INSERT INTO exploration_anchors(node_id, asset_id) VALUES ($1, $2) ON CONFLICT DO NOTHING`, nodeID, aid); err != nil {
			return err
		}
	}
	if originID > 0 && originID != nodeID {
		if _, err := tx.ExecContext(ctx, `
INSERT INTO exploration_edges(exploration_id, src_id, rel, dst_id)
VALUES ($1, $2, 'yields', $3) ON CONFLICT DO NOTHING`, expID, originID, nodeID); err != nil {
			return err
		}
	}
	return nil
}

func ensureDismissedFactTx(ctx context.Context, tx *sql.Tx, expID, originID int64, f TriagedFinding, now time.Time) (bool, error) {
	externalKey := "fact:" + f.Fingerprint
	var existing int64
	err := tx.QueryRowContext(ctx, `
SELECT id FROM exploration_nodes
WHERE exploration_id=$1 AND kind='fact' AND state='dismissed' AND payload->>'external_key'=$2
LIMIT 1`, expID, externalKey).Scan(&existing)
	if err == nil {
		return false, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return false, err
	}
	reason := firstStr(f.ValidationReason, f.PoCReason, f.StatusReason, f.Impact)
	payload := map[string]any{
		"title":         f.Title,
		"summary":       fmt.Sprintf("OpenHack %s finding: %s (%s) at %s", f.Status, f.Title, f.VulnClass, f.Endpoint),
		"source":        "openhack",
		"external_key":  externalKey,
		"fingerprint":   f.Fingerprint,
		"triage_status": f.Status,
		"reason":        reason,
		"endpoint":      f.Endpoint,
		"run":           f.Run,
	}
	raw, _ := json.Marshal(payload)
	var id int64
	if err := tx.QueryRowContext(ctx, `
INSERT INTO exploration_nodes(exploration_id, kind, payload, priority, state, origin, created_at, updated_at, completed_at)
VALUES ($1, 'fact', $2::jsonb, 0, 'dismissed', 'openhack', $3, $3, $3) RETURNING id`,
		expID, string(raw), now).Scan(&id); err != nil {
		return false, err
	}
	if originID > 0 {
		if _, err := tx.ExecContext(ctx, `
INSERT INTO exploration_edges(exploration_id, src_id, rel, dst_id)
VALUES ($1, $2, 'yields', $3) ON CONFLICT DO NOTHING`, expID, originID, id); err != nil {
			return false, err
		}
	}
	return true, nil
}

func ensureRunDigestTx(ctx context.Context, tx *sql.Tx, expID, originID int64, eng *EngagementData, es EngagementSummary, now time.Time) (bool, error) {
	externalKey := "run-metadata:" + eng.Key
	var existing int64
	err := tx.QueryRowContext(ctx, `
SELECT id FROM exploration_nodes
WHERE exploration_id=$1 AND kind='digest' AND state='active' AND payload->>'external_key'=$2
LIMIT 1`, expID, externalKey).Scan(&existing)
	if err == nil {
		return false, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return false, err
	}
	runs := []map[string]any{}
	for _, r := range es.Runs {
		runs = append(runs, map[string]any{
			"run": r.Run, "path": r.Path, "started_at": r.StartedAt, "finished_at": r.FinishedAt,
			"state": r.State, "model": r.Model, "raw_counts": r.RawCounts,
			"artifacts": r.Artifacts,
		})
	}
	payload := map[string]any{
		"title":         "OpenHack run metadata — " + firstStr(eng.Info.Name, eng.Key),
		"summary":       fmt.Sprintf("OpenHack engagement %s: %d runs, %d occurrences", eng.Key, len(es.Runs), es.Statuses.Total),
		"source":        "openhack",
		"external_key":  externalKey,
		"engagement_id": eng.Key,
		"target":        eng.Info.TargetURL,
		"scope":         eng.Info.Scope,
		"counts":        es.Statuses,
		"runs":          runs,
	}
	raw, _ := json.Marshal(payload)
	var id int64
	if err := tx.QueryRowContext(ctx, `
INSERT INTO exploration_nodes(exploration_id, kind, payload, priority, state, origin, created_at, updated_at)
VALUES ($1, 'digest', $2::jsonb, 0, 'active', 'openhack', $3, $3) RETURNING id`,
		expID, string(raw), now).Scan(&id); err != nil {
		return false, err
	}
	if originID > 0 {
		if _, err := tx.ExecContext(ctx, `
INSERT INTO exploration_edges(exploration_id, src_id, rel, dst_id)
VALUES ($1, $2, 'yields', $3) ON CONFLICT DO NOTHING`, expID, originID, id); err != nil {
			return false, err
		}
	}
	return true, nil
}
