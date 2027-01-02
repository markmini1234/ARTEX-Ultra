// Package pente provides a read-only context reader over the pente
// intelligence SQLite replica, an exporter from ARTEX PostgreSQL findings and
// dead-ends into pente-compatible JSON/NDJSON/SQLite, and small pente CLI
// bridge helpers.
package pente

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

// ProtectedReplicaPaths are databases that must never be opened for writing.
var ProtectedReplicaPaths = []string{
	"/home/ubuntu/pente/intel/replica/pente_intelligence.db",
}

// IsProtectedPath reports whether path points at a protected pente replica
// (by canonical path or by same file inode).
func IsProtectedPath(path string) bool {
	if strings.TrimSpace(path) == "" {
		return false
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		abs = path
	}
	protected := append([]string(nil), ProtectedReplicaPaths...)
	if env := strings.TrimSpace(os.Getenv("ARTEX_INTEROP_PENTE_PROTECTED_DB")); env != "" {
		protected = append(protected, env)
	}
	if real, err := filepath.EvalSymlinks(abs); err == nil {
		abs = real
	}
	var pathInfo os.FileInfo
	if st, err := os.Stat(abs); err == nil {
		pathInfo = st
	}
	for _, p := range protected {
		if strings.TrimSpace(p) == "" {
			continue
		}
		pabs, err := filepath.Abs(p)
		if err != nil {
			pabs = p
		}
		if real, err := filepath.EvalSymlinks(pabs); err == nil {
			pabs = real
		}
		if abs == pabs || filepath.Base(abs) == "pente_intelligence.db" && strings.Contains(abs, string(filepath.Separator)+"replica"+string(filepath.Separator)) {
			return true
		}
		if pathInfo != nil {
			if pinfo, err := os.Stat(pabs); err == nil && os.SameFile(pathInfo, pinfo) {
				return true
			}
		}
	}
	return false
}

// OpenReadOnly opens a pente SQLite database without write access.
func OpenReadOnly(path string) (*Reader, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return nil, fmt.Errorf("pente: database path is required")
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		abs = path
	}
	if _, err := os.Stat(abs); err != nil {
		return nil, fmt.Errorf("pente: stat %s: %w", abs, err)
	}
	u := url.URL{Scheme: "file", Path: abs, RawQuery: "mode=ro"}
	db, err := sql.Open("sqlite", u.String())
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if err := db.Ping(); err != nil {
		db.Close()
		return nil, fmt.Errorf("pente: open %s read-only: %w", abs, err)
	}
	r := &Reader{db: db, path: abs, tables: map[string]map[string]bool{}}
	if err := r.introspect(); err != nil {
		db.Close()
		return nil, err
	}
	return r, nil
}

// Reader is a read-only view over a pente SQLite database.
type Reader struct {
	db     *sql.DB
	path   string
	tables map[string]map[string]bool
}

// Path returns the database path.
func (r *Reader) Path() string { return r.path }

// Close closes the database handle.
func (r *Reader) Close() error {
	if r == nil || r.db == nil {
		return nil
	}
	return r.db.Close()
}

func (r *Reader) introspect() error {
	rows, err := r.db.Query(`SELECT name FROM sqlite_master WHERE type IN ('table','view')`)
	if err != nil {
		return fmt.Errorf("pente: introspect tables: %w", err)
	}
	var names []string
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			rows.Close()
			return err
		}
		names = append(names, n)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, name := range names {
		cols := map[string]bool{}
		q := `PRAGMA table_info("` + strings.ReplaceAll(name, `"`, `""`) + `")`
		crows, err := r.db.Query(q)
		if err != nil {
			// Tolerate virtual tables / views with odd PRAGMA behavior.
			continue
		}
		for crows.Next() {
			var cid int
			var cname, ctype string
			var notnull, pk int
			var dflt sql.NullString
			if err := crows.Scan(&cid, &cname, &ctype, &notnull, &dflt, &pk); err != nil {
				break
			}
			cols[strings.ToLower(cname)] = true
		}
		crows.Close()
		r.tables[strings.ToLower(name)] = cols
	}
	return nil
}

// Tables returns the discovered tables (lowercased names).
func (r *Reader) Tables() []string {
	out := make([]string, 0, len(r.tables))
	for t := range r.tables {
		out = append(out, t)
	}
	sort.Strings(out)
	return out
}

func (r *Reader) hasTable(table string) bool {
	_, ok := r.tables[strings.ToLower(table)]
	return ok
}

func (r *Reader) hasCol(table, col string) bool {
	cols, ok := r.tables[strings.ToLower(table)]
	if !ok {
		return false
	}
	return cols[strings.ToLower(col)]
}

// ContextOptions controls the pente context query.
type ContextOptions struct {
	Limit int
}

// Counts aggregates pente records for a target.
type Counts struct {
	Assets             int            `json:"assets"`
	Subdomains         int            `json:"subdomains"`
	Findings           int            `json:"findings"`
	DeadEnds           int            `json:"dead_ends"`
	EndpointTests      int            `json:"endpoint_tests"`
	ReconEndpoints     int            `json:"recon_endpoints"`
	PocEvidence        int            `json:"poc_evidence"`
	FindingsByStatus   map[string]int `json:"findings_by_status,omitempty"`
	FindingsBySeverity map[string]int `json:"findings_by_severity,omitempty"`
	AssetsByKind       map[string]int `json:"assets_by_kind,omitempty"`
}

type AssetSummary struct {
	ID         int64  `json:"id"`
	Kind       string `json:"kind,omitempty"`
	Domain     string `json:"domain,omitempty"`
	URL        string `json:"url,omitempty"`
	Path       string `json:"path,omitempty"`
	Method     string `json:"method,omitempty"`
	StatusCode *int   `json:"status_code,omitempty"`
	Title      string `json:"title,omitempty"`
	TechStack  string `json:"tech_stack,omitempty"`
	WAF        string `json:"waf,omitempty"`
	FirstSeen  string `json:"first_seen,omitempty"`
	LastSeen   string `json:"last_seen,omitempty"`
}

type SubdomainSummary struct {
	ID          int64  `json:"id"`
	Subdomain   string `json:"subdomain"`
	IPAddresses string `json:"ip_addresses,omitempty"`
	CNAME       string `json:"cname,omitempty"`
	Ports       string `json:"ports,omitempty"`
	HTTPStatus  *int   `json:"http_status,omitempty"`
	Title       string `json:"title,omitempty"`
	TechStack   string `json:"tech_stack,omitempty"`
	WAFProvider string `json:"waf_provider,omitempty"`
	IsLive      *int   `json:"is_live,omitempty"`
}

type FindingSummary struct {
	ID            int64    `json:"id"`
	ProgramID     *int64   `json:"program_id,omitempty"`
	Target        string   `json:"target"`
	Title         string   `json:"title"`
	VulnType      string   `json:"vuln_type"`
	Severity      string   `json:"severity,omitempty"`
	Status        string   `json:"status,omitempty"`
	Endpoint      string   `json:"endpoint,omitempty"`
	Method        string   `json:"method,omitempty"`
	CVSSScore     *float64 `json:"cvss_score,omitempty"`
	ImpactSummary string   `json:"impact_summary,omitempty"`
	TriageVerdict string   `json:"triage_verdict,omitempty"`
	GateClass     string   `json:"gate_class,omitempty"`
	CreatedAt     string   `json:"created_at,omitempty"`
	UpdatedAt     string   `json:"updated_at,omitempty"`
}

type DeadEndSummary struct {
	ID              int64  `json:"id"`
	Target          string `json:"target"`
	VectorAttempted string `json:"vector_attempted"`
	Endpoint        string `json:"endpoint,omitempty"`
	FailureReason   string `json:"failure_reason"`
	WhyKilled       string `json:"why_killed,omitempty"`
	AgentName       string `json:"agent_name,omitempty"`
	CreatedAt       string `json:"created_at,omitempty"`
}

type EndpointTestSummary struct {
	ID           int64  `json:"id"`
	Target       string `json:"target"`
	Subdomain    string `json:"subdomain,omitempty"`
	Path         string `json:"path"`
	Method       string `json:"method,omitempty"`
	Depth        *int   `json:"depth,omitempty"`
	Status       string `json:"status,omitempty"`
	Vector       string `json:"vector,omitempty"`
	FailureClass string `json:"failure_class,omitempty"`
	Note         string `json:"note,omitempty"`
	CreatedAt    string `json:"created_at,omitempty"`
}

type ReconEndpointSummary struct {
	ID           int64  `json:"id"`
	Subdomain    string `json:"subdomain,omitempty"`
	Path         string `json:"path,omitempty"`
	Method       string `json:"method,omitempty"`
	AuthRequired string `json:"auth_required,omitempty"`
	Parameters   string `json:"parameters,omitempty"`
	DiscoveredBy string `json:"discovered_by,omitempty"`
	TestStatus   string `json:"test_status,omitempty"`
	TestDepth    *int   `json:"test_depth,omitempty"`
	LastTestedAt string `json:"last_tested_at,omitempty"`
}

// Context is the structured pente context for one target.
type Context struct {
	Schema         string                 `json:"schema"`
	DBPath         string                 `json:"db_path"`
	Target         string                 `json:"target"`
	GeneratedAt    time.Time              `json:"generated_at"`
	Tables         []string               `json:"tables"`
	MissingTables  []string               `json:"missing_tables,omitempty"`
	MatchedTargets []string               `json:"matched_targets,omitempty"`
	ProgramIDs     []int64                `json:"program_ids,omitempty"`
	Counts         Counts                 `json:"counts"`
	Assets         []AssetSummary         `json:"assets,omitempty"`
	Subdomains     []SubdomainSummary     `json:"subdomains,omitempty"`
	Findings       []FindingSummary       `json:"findings,omitempty"`
	DeadEnds       []DeadEndSummary       `json:"dead_ends,omitempty"`
	EndpointTests  []EndpointTestSummary  `json:"endpoint_tests,omitempty"`
	ReconEndpoints []ReconEndpointSummary `json:"recon_endpoints,omitempty"`
	Notes          []string               `json:"notes,omitempty"`
}

// TargetCandidates derives plausible pente target handles from a domain,
// program handle or arbitrary target string.
func TargetCandidates(target string) []string {
	raw := strings.ToLower(strings.TrimSpace(target))
	if raw == "" {
		return nil
	}
	set := map[string]bool{}
	add := func(s string) {
		s = strings.ToLower(strings.TrimSpace(s))
		s = strings.TrimPrefix(s, "*.")
		s = strings.Trim(s, ".")
		if s != "" {
			set[s] = true
		}
	}
	add(raw)
	host := raw
	if strings.Contains(host, "://") {
		if u, err := url.Parse(host); err == nil {
			host = u.Hostname()
		}
	} else if i := strings.IndexAny(host, "/?#"); i >= 0 {
		host = host[:i]
	}
	add(host)
	trimmedHost := strings.TrimPrefix(host, "www.")
	add(trimmedHost)
	if root := simpleRootDomain(trimmedHost); root != "" {
		add(root)
		if i := strings.IndexByte(root, '.'); i > 0 {
			add(root[:i])
		}
	}
	// Strip common platform prefixes from pente handles: h1-hostinger, oh-pente-x.
	for _, pref := range []string{"h1-", "h2-", "bc-", "bugcrowd-", "bugbounty-", "intigriti-", "openhack-", "oh-pente-", "pente-"} {
		if strings.HasPrefix(raw, pref) {
			rest := strings.TrimPrefix(raw, pref)
			add(rest)
			if i := strings.IndexByte(rest, '-'); i > 0 {
				add(rest[:i])
			}
		}
	}
	if parts := strings.Split(raw, "-"); len(parts) > 1 {
		add(parts[len(parts)-1])
	}
	out := make([]string, 0, len(set))
	for s := range set {
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

func simpleRootDomain(host string) string {
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" {
		return ""
	}
	parts := strings.Split(host, ".")
	if len(parts) <= 2 {
		return host
	}
	last2 := parts[len(parts)-2] + "." + parts[len(parts)-1]
	second := map[string]bool{
		"co.uk": true, "org.uk": true, "com.br": true, "org.br": true, "net.br": true,
		"com.au": true, "co.jp": true, "com.mx": true, "com.ar": true, "co.in": true,
		"co.za": true, "com.pt": true, "com.cn": true, "com.tr": true, "co.id": true,
	}
	if second[last2] && len(parts) >= 3 {
		return parts[len(parts)-3] + "." + last2
	}
	return last2
}

func (r *Reader) resolvePrograms(ctx context.Context, candidates []string) ([]int64, []string, []string, error) {
	var ids []int64
	var notes []string
	if !r.hasTable("programs") || len(candidates) == 0 {
		return nil, nil, notes, nil
	}
	cols := r.tables["programs"]
	hasHandle := cols["handle"]
	hasDomain := cols["target_domain"]
	hasID := cols["id"]
	if !hasID || (!hasHandle && !hasDomain) {
		return nil, nil, notes, nil
	}
	var conds []string
	var args []any
	for _, c := range candidates {
		if hasHandle {
			conds = append(conds, "handle = ?")
			args = append(args, c)
			if len(c) >= 4 {
				conds = append(conds, "handle LIKE ?")
				args = append(args, "%-"+c)
			}
		}
		if hasDomain {
			conds = append(conds, "target_domain = ?")
			args = append(args, c)
		}
	}
	if len(conds) == 0 {
		return nil, nil, notes, nil
	}
	sel := "id"
	if hasHandle {
		sel += ", COALESCE(handle,'')"
	} else {
		sel += ", ''"
	}
	q := "SELECT " + sel + " FROM programs WHERE " + strings.Join(conds, " OR ")
	rows, err := r.db.QueryContext(ctx, q, args...)
	if err != nil {
		notes = append(notes, "programs query failed: "+err.Error())
		return nil, nil, notes, nil
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		var handle string
		if err := rows.Scan(&id, &handle); err != nil {
			break
		}
		ids = append(ids, id)
		_ = handle
	}
	return uniqueInt64(ids), candidates, notes, nil
}

func uniqueInt64(ids []int64) []int64 {
	seen := map[int64]bool{}
	var out []int64
	for _, id := range ids {
		if !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

func uniqueStrings(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		s = strings.ToLower(strings.TrimSpace(s))
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}

func placeholders(n int) string {
	if n <= 0 {
		return ""
	}
	parts := make([]string, n)
	for i := range parts {
		parts[i] = "?"
	}
	return strings.Join(parts, ",")
}

func (r *Reader) targetWhere(table string, candidates []string, programIDs []int64, extraCols ...string) (string, []any) {
	var conds []string
	var args []any
	if len(candidates) > 0 {
		if r.hasCol(table, "target") {
			conds = append(conds, "target IN ("+placeholders(len(candidates))+")")
			for _, c := range candidates {
				args = append(args, c)
			}
		}
		for _, col := range extraCols {
			if !r.hasCol(table, col) {
				continue
			}
			conds = append(conds, col+" IN ("+placeholders(len(candidates))+")")
			for _, c := range candidates {
				args = append(args, c)
			}
			// Suffix match for subdomains, only for plausible domain candidates
			// (longer than 4 chars) to keep the scan bounded.
			for _, c := range candidates {
				if len(c) >= 4 && strings.Contains(c, ".") {
					conds = append(conds, col+" LIKE ?")
					args = append(args, "%."+c)
				}
			}
		}
	}
	if len(programIDs) > 0 && r.hasCol(table, "program_id") {
		conds = append(conds, "program_id IN ("+placeholders(len(programIDs))+")")
		for _, id := range programIDs {
			args = append(args, id)
		}
	}
	if len(conds) == 0 {
		return "1=0", nil
	}
	return "(" + strings.Join(conds, " OR ") + ")", args
}

// Context returns structured pente intelligence for target.
func (r *Reader) Context(ctx context.Context, target string, opts ContextOptions) (*Context, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if opts.Limit <= 0 {
		opts.Limit = 20
	}
	if opts.Limit > 200 {
		opts.Limit = 200
	}
	candidates := TargetCandidates(target)
	programIDs, candidates, notes, err := r.resolvePrograms(ctx, candidates)
	if err != nil {
		return nil, err
	}
	candidates = uniqueStrings(candidates)
	out := &Context{
		Schema:         "artex.interop.pente.context.v1",
		DBPath:         r.path,
		Target:         target,
		GeneratedAt:    time.Now().UTC(),
		Tables:         r.Tables(),
		ProgramIDs:     programIDs,
		MatchedTargets: candidates,
		Notes:          notes,
		Counts: Counts{
			FindingsByStatus:   map[string]int{},
			FindingsBySeverity: map[string]int{},
			AssetsByKind:       map[string]int{},
		},
	}
	required := []string{"findings", "dead_ends", "endpoint_tests", "recon_endpoints", "assets", "recon_subdomains"}
	for _, t := range required {
		if !r.hasTable(t) {
			out.MissingTables = append(out.MissingTables, t)
		}
	}
	if err := r.loadContext(ctx, out, candidates, programIDs, opts.Limit); err != nil {
		return nil, err
	}
	return out, nil
}

func (r *Reader) loadContext(ctx context.Context, out *Context, candidates []string, programIDs []int64, limit int) error {
	// Findings
	if r.hasTable("findings") {
		where, args := r.targetWhere("findings", candidates, programIDs)
		if where != "1=0" {
			if err := r.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM findings WHERE "+where, args...).Scan(&out.Counts.Findings); err != nil {
				out.Notes = append(out.Notes, "findings count: "+err.Error())
			}
			if r.hasCol("findings", "status") {
				out.Counts.FindingsByStatus = r.groupCount(ctx, "findings", "status", where, args)
			}
			if r.hasCol("findings", "severity") {
				out.Counts.FindingsBySeverity = r.groupCount(ctx, "findings", "severity", where, args)
			}
			cols := []string{"id", "program_id", "target", "title", "vuln_type", "severity", "status", "endpoint", "method", "cvss_score", "impact_summary", "triage_verdict", "gate_class", "created_at", "updated_at"}
			sel := r.selectExprs("findings", cols)
			order := "id DESC"
			if r.hasCol("findings", "severity") {
				order = "CASE lower(COALESCE(severity,'')) WHEN 'critical' THEN 5 WHEN 'high' THEN 4 WHEN 'medium' THEN 3 WHEN 'low' THEN 2 ELSE 1 END DESC, id DESC"
			}
			q := "SELECT " + sel + " FROM findings WHERE " + where + " ORDER BY " + order + " LIMIT ?"
			qargs := append(append([]any{}, args...), limit)
			rows, err := r.db.QueryContext(ctx, q, qargs...)
			if err == nil {
				for rows.Next() {
					var f FindingSummary
					var programID sql.NullInt64
					var cvss sql.NullFloat64
					var sev, status, endpoint, method, impact, verdict, gate, created, updated sql.NullString
					if err := rows.Scan(&f.ID, &programID, &f.Target, &f.Title, &f.VulnType, &sev, &status, &endpoint, &method, &cvss, &impact, &verdict, &gate, &created, &updated); err != nil {
						out.Notes = append(out.Notes, "findings scan: "+err.Error())
						break
					}
					if programID.Valid {
						v := programID.Int64
						f.ProgramID = &v
					}
					if cvss.Valid {
						v := cvss.Float64
						f.CVSSScore = &v
					}
					f.Severity, f.Status, f.Endpoint, f.Method = sev.String, status.String, endpoint.String, method.String
					f.ImpactSummary, f.TriageVerdict, f.GateClass = impact.String, verdict.String, gate.String
					f.CreatedAt, f.UpdatedAt = created.String, updated.String
					out.Findings = append(out.Findings, f)
				}
				rows.Close()
			} else {
				out.Notes = append(out.Notes, "findings query: "+err.Error())
			}
		}
	}

	// Dead ends
	if r.hasTable("dead_ends") {
		where, args := r.targetWhere("dead_ends", candidates, programIDs)
		if where != "1=0" {
			_ = r.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM dead_ends WHERE "+where, args...).Scan(&out.Counts.DeadEnds)
			cols := []string{"id", "target", "vector_attempted", "endpoint", "failure_reason", "why_killed", "agent_name", "created_at"}
			q := "SELECT " + r.selectExprs("dead_ends", cols) + " FROM dead_ends WHERE " + where + " ORDER BY id DESC LIMIT ?"
			qargs := append(append([]any{}, args...), limit)
			rows, err := r.db.QueryContext(ctx, q, qargs...)
			if err == nil {
				for rows.Next() {
					var d DeadEndSummary
					var endpoint, why, agent, created sql.NullString
					if err := rows.Scan(&d.ID, &d.Target, &d.VectorAttempted, &endpoint, &d.FailureReason, &why, &agent, &created); err != nil {
						out.Notes = append(out.Notes, "dead_ends scan: "+err.Error())
						break
					}
					d.Endpoint, d.WhyKilled, d.AgentName, d.CreatedAt = endpoint.String, why.String, agent.String, created.String
					out.DeadEnds = append(out.DeadEnds, d)
				}
				rows.Close()
			} else {
				out.Notes = append(out.Notes, "dead_ends query: "+err.Error())
			}
		}
	}

	// Endpoint tests
	if r.hasTable("endpoint_tests") {
		where, args := r.targetWhere("endpoint_tests", candidates, programIDs)
		if where != "1=0" {
			_ = r.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM endpoint_tests WHERE "+where, args...).Scan(&out.Counts.EndpointTests)
			cols := []string{"id", "target", "subdomain", "path", "method", "depth", "status", "vector", "failure_class", "note", "created_at"}
			q := "SELECT " + r.selectExprs("endpoint_tests", cols) + " FROM endpoint_tests WHERE " + where + " ORDER BY id DESC LIMIT ?"
			qargs := append(append([]any{}, args...), limit)
			rows, err := r.db.QueryContext(ctx, q, qargs...)
			if err == nil {
				for rows.Next() {
					var e EndpointTestSummary
					var sub, method, status, vector, failure, note, created sql.NullString
					var depth sql.NullInt64
					if err := rows.Scan(&e.ID, &e.Target, &sub, &e.Path, &method, &depth, &status, &vector, &failure, &note, &created); err != nil {
						out.Notes = append(out.Notes, "endpoint_tests scan: "+err.Error())
						break
					}
					if depth.Valid {
						v := int(depth.Int64)
						e.Depth = &v
					}
					e.Subdomain, e.Method, e.Status = sub.String, method.String, status.String
					e.Vector, e.FailureClass, e.Note, e.CreatedAt = vector.String, failure.String, note.String, created.String
					out.EndpointTests = append(out.EndpointTests, e)
				}
				rows.Close()
			} else {
				out.Notes = append(out.Notes, "endpoint_tests query: "+err.Error())
			}
		}
	}

	// Recon endpoints (matched by subdomain/program)
	if r.hasTable("recon_endpoints") {
		var conds []string
		var args []any
		if r.hasCol("recon_endpoints", "program_id") && len(programIDs) > 0 {
			conds = append(conds, "program_id IN ("+placeholders(len(programIDs))+")")
			for _, id := range programIDs {
				args = append(args, id)
			}
		}
		if r.hasCol("recon_endpoints", "subdomain") && len(candidates) > 0 {
			conds = append(conds, "subdomain IN ("+placeholders(len(candidates))+")")
			for _, c := range candidates {
				args = append(args, c)
			}
			for _, c := range candidates {
				if len(c) >= 4 && strings.Contains(c, ".") {
					conds = append(conds, "subdomain LIKE ?")
					args = append(args, "%."+c)
				}
			}
		}
		if len(conds) > 0 {
			where := "(" + strings.Join(conds, " OR ") + ")"
			_ = r.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM recon_endpoints WHERE "+where, args...).Scan(&out.Counts.ReconEndpoints)
			cols := []string{"id", "subdomain", "path", "method", "auth_required", "parameters", "discovered_by", "test_status", "test_depth", "last_tested_at"}
			q := "SELECT " + r.selectExprs("recon_endpoints", cols) + " FROM recon_endpoints WHERE " + where + " ORDER BY id DESC LIMIT ?"
			qargs := append(append([]any{}, args...), limit)
			rows, err := r.db.QueryContext(ctx, q, qargs...)
			if err == nil {
				for rows.Next() {
					var e ReconEndpointSummary
					var sub, path, method, auth, params, disc, status, last sql.NullString
					var depth sql.NullInt64
					if err := rows.Scan(&e.ID, &sub, &path, &method, &auth, &params, &disc, &status, &depth, &last); err != nil {
						out.Notes = append(out.Notes, "recon_endpoints scan: "+err.Error())
						break
					}
					if depth.Valid {
						v := int(depth.Int64)
						e.TestDepth = &v
					}
					e.Subdomain, e.Path, e.Method = sub.String, path.String, method.String
					e.AuthRequired, e.Parameters, e.DiscoveredBy = auth.String, params.String, disc.String
					e.TestStatus, e.LastTestedAt = status.String, last.String
					out.ReconEndpoints = append(out.ReconEndpoints, e)
				}
				rows.Close()
			} else {
				out.Notes = append(out.Notes, "recon_endpoints query: "+err.Error())
			}
		}
	}

	// Assets
	if r.hasTable("assets") {
		where, args := r.targetWhere("assets", candidates, programIDs, "domain")
		if where != "1=0" {
			_ = r.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM assets WHERE "+where, args...).Scan(&out.Counts.Assets)
			if r.hasCol("assets", "kind") {
				out.Counts.AssetsByKind = r.groupCount(ctx, "assets", "kind", where, args)
			}
			cols := []string{"id", "kind", "domain", "url", "path", "method", "status_code", "title", "tech_stack", "waf", "first_seen", "last_seen"}
			q := "SELECT " + r.selectExprs("assets", cols) + " FROM assets WHERE " + where + " ORDER BY id DESC LIMIT ?"
			qargs := append(append([]any{}, args...), limit)
			rows, err := r.db.QueryContext(ctx, q, qargs...)
			if err == nil {
				for rows.Next() {
					var a AssetSummary
					var status sql.NullInt64
					var kind, domain, urlStr, path, method, title, tech, waf, first, last sql.NullString
					if err := rows.Scan(&a.ID, &kind, &domain, &urlStr, &path, &method, &status, &title, &tech, &waf, &first, &last); err != nil {
						out.Notes = append(out.Notes, "assets scan: "+err.Error())
						break
					}
					if status.Valid {
						v := int(status.Int64)
						a.StatusCode = &v
					}
					a.Kind, a.Domain, a.URL, a.Path, a.Method = kind.String, domain.String, urlStr.String, path.String, method.String
					a.Title, a.TechStack, a.WAF, a.FirstSeen, a.LastSeen = title.String, tech.String, waf.String, first.String, last.String
					out.Assets = append(out.Assets, a)
				}
				rows.Close()
			} else {
				out.Notes = append(out.Notes, "assets query: "+err.Error())
			}
		}
	}

	// Recon subdomains
	if r.hasTable("recon_subdomains") {
		where, args := r.targetWhere("recon_subdomains", candidates, programIDs, "subdomain")
		if where != "1=0" {
			_ = r.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM recon_subdomains WHERE "+where, args...).Scan(&out.Counts.Subdomains)
			cols := []string{"id", "subdomain", "ip_addresses", "cname", "ports", "http_status", "title", "tech_stack", "waf_provider", "is_live"}
			q := "SELECT " + r.selectExprs("recon_subdomains", cols) + " FROM recon_subdomains WHERE " + where + " ORDER BY id DESC LIMIT ?"
			qargs := append(append([]any{}, args...), limit)
			rows, err := r.db.QueryContext(ctx, q, qargs...)
			if err == nil {
				for rows.Next() {
					var s SubdomainSummary
					var status, live sql.NullInt64
					var ip, cname, ports, title, tech, waf sql.NullString
					if err := rows.Scan(&s.ID, &s.Subdomain, &ip, &cname, &ports, &status, &title, &tech, &waf, &live); err != nil {
						out.Notes = append(out.Notes, "recon_subdomains scan: "+err.Error())
						break
					}
					if status.Valid {
						v := int(status.Int64)
						s.HTTPStatus = &v
					}
					if live.Valid {
						v := int(live.Int64)
						s.IsLive = &v
					}
					s.IPAddresses, s.CNAME, s.Ports = ip.String, cname.String, ports.String
					s.Title, s.TechStack, s.WAFProvider = title.String, tech.String, waf.String
					out.Subdomains = append(out.Subdomains, s)
				}
				rows.Close()
			} else {
				out.Notes = append(out.Notes, "recon_subdomains query: "+err.Error())
			}
		}
	}

	// PoC evidence count joined to matched findings.
	if r.hasTable("poc_evidence") && r.hasTable("findings") && r.hasCol("poc_evidence", "finding_id") {
		where, args := r.targetWhere("findings", candidates, programIDs)
		if where != "1=0" {
			q := "SELECT COUNT(*) FROM poc_evidence WHERE finding_id IN (SELECT id FROM findings WHERE " + where + ")"
			_ = r.db.QueryRowContext(ctx, q, args...).Scan(&out.Counts.PocEvidence)
		}
	}
	return nil
}

func (r *Reader) selectExprs(table string, cols []string) string {
	parts := make([]string, len(cols))
	for i, c := range cols {
		if r.hasCol(table, c) {
			parts[i] = "COALESCE(" + quoteIdent(c) + ", '')"
			// Numeric NULL columns need special handling; caller scans into Null*
			// sql types and COALESCE to '' may coerce. Use raw column for numeric/
			// nullable columns to avoid type coercion errors.
			switch c {
			case "id", "program_id", "depth", "test_depth", "status_code", "http_status", "is_live", "cvss_score":
				parts[i] = quoteIdent(c)
			}
		} else {
			parts[i] = "''"
			switch c {
			case "id", "program_id", "depth", "test_depth", "status_code", "http_status", "is_live":
				parts[i] = "NULL"
			case "cvss_score":
				parts[i] = "NULL"
			}
		}
	}
	return strings.Join(parts, ", ")
}

func quoteIdent(s string) string {
	return `"` + strings.ReplaceAll(s, `"`, `""`) + `"`
}

func (r *Reader) groupCount(ctx context.Context, table, col, where string, args []any) map[string]int {
	out := map[string]int{}
	q := "SELECT COALESCE(" + quoteIdent(col) + ", ''), COUNT(*) FROM " + table + " WHERE " + where + " GROUP BY " + quoteIdent(col)
	rows, err := r.db.QueryContext(ctx, q, args...)
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var k string
		var n int
		if err := rows.Scan(&k, &n); err != nil {
			break
		}
		out[k] = n
	}
	return out
}

// RenderMarkdown renders a compact prompt-friendly summary of the context.
func (c *Context) RenderMarkdown() string {
	var b strings.Builder
	fmt.Fprintf(&b, "# pente context: %s\n\n", c.Target)
	fmt.Fprintf(&b, "- DB: `%s`\n", c.DBPath)
	fmt.Fprintf(&b, "- Matched targets: %s\n", strings.Join(c.MatchedTargets, ", "))
	fmt.Fprintf(&b, "- Counts: assets=%d subdomains=%d findings=%d dead_ends=%d endpoint_tests=%d recon_endpoints=%d poc_evidence=%d\n",
		c.Counts.Assets, c.Counts.Subdomains, c.Counts.Findings, c.Counts.DeadEnds,
		c.Counts.EndpointTests, c.Counts.ReconEndpoints, c.Counts.PocEvidence)
	if len(c.Counts.FindingsByStatus) > 0 {
		b.WriteString("- Findings by status: " + formatCounts(c.Counts.FindingsByStatus) + "\n")
	}
	if len(c.Counts.FindingsBySeverity) > 0 {
		b.WriteString("- Findings by severity: " + formatCounts(c.Counts.FindingsBySeverity) + "\n")
	}
	if len(c.Findings) > 0 {
		b.WriteString("\n## Findings (top/recent)\n\n")
		for _, f := range c.Findings {
			fmt.Fprintf(&b, "- [%s/%s] %s — `%s` (%s)\n", f.Severity, f.Status, f.Title, f.Endpoint, f.VulnType)
		}
	}
	if len(c.DeadEnds) > 0 {
		b.WriteString("\n## Dead ends (recent)\n\n")
		for _, d := range c.DeadEnds {
			fmt.Fprintf(&b, "- %s at `%s`: %s\n", d.VectorAttempted, d.Endpoint, d.FailureReason)
		}
	}
	if len(c.Subdomains) > 0 {
		b.WriteString("\n## Subdomains (recent)\n\n")
		for _, s := range c.Subdomains {
			fmt.Fprintf(&b, "- %s %s\n", s.Subdomain, s.TechStack)
		}
	}
	if len(c.Notes) > 0 {
		b.WriteString("\n## Notes\n\n")
		for _, n := range c.Notes {
			fmt.Fprintf(&b, "- %s\n", n)
		}
	}
	return b.String()
}

func formatCounts(m map[string]int) string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%s=%d", k, m[k]))
	}
	return strings.Join(parts, ", ")
}

// StatusInfo describes availability and basic counts of a pente DB path.
type StatusInfo struct {
	Schema         string          `json:"schema"`
	CheckedAt      time.Time       `json:"checked_at"`
	Available      bool            `json:"available"`
	DBPath         string          `json:"db_path"`
	ReadOnly       bool            `json:"read_only"`
	Protected      bool            `json:"protected"`
	Tables         []string        `json:"tables,omitempty"`
	EvidenceTables map[string]bool `json:"evidence_tables,omitempty"`
	Counts         map[string]int  `json:"counts,omitempty"`
	Error          string          `json:"error,omitempty"`
}

// Status checks a pente SQLite path without modifying it.
func Status(ctx context.Context, dbPath string) *StatusInfo {
	st := &StatusInfo{
		Schema:    "artex.interop.pente.status.v1",
		CheckedAt: time.Now().UTC(),
		DBPath:    dbPath,
		ReadOnly:  true,
		Protected: IsProtectedPath(dbPath),
	}
	if strings.TrimSpace(dbPath) == "" {
		st.Error = "pente db path is not configured"
		return st
	}
	reader, err := OpenReadOnly(dbPath)
	if err != nil {
		st.Error = err.Error()
		return st
	}
	defer reader.Close()
	st.Available = true
	st.Tables = reader.Tables()
	st.EvidenceTables = map[string]bool{}
	for _, t := range []string{"programs", "findings", "dead_ends", "endpoint_tests", "recon_endpoints", "assets", "site_routes", "poc_evidence", "recon_subdomains"} {
		st.EvidenceTables[t] = reader.hasTable(t)
	}
	st.Counts = map[string]int{}
	if ctx == nil {
		ctx = context.Background()
	}
	for _, t := range []string{"findings", "dead_ends", "assets", "endpoint_tests", "recon_endpoints"} {
		if !reader.hasTable(t) {
			continue
		}
		var n int
		if err := reader.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM "+quoteIdent(t)).Scan(&n); err == nil {
			st.Counts[t] = n
		}
	}
	return st
}

// JSON is a small helper used by CLI/API.
func (c *Context) JSON() ([]byte, error) { return json.MarshalIndent(c, "", "  ") }
