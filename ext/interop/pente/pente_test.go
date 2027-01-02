package pente

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const fakePenteSchema = `
CREATE TABLE programs (id INTEGER PRIMARY KEY, handle TEXT UNIQUE, platform TEXT, target_domain TEXT);
CREATE TABLE findings (
  id INTEGER PRIMARY KEY AUTOINCREMENT, program_id INTEGER, target TEXT NOT NULL, title TEXT NOT NULL,
  vuln_type TEXT NOT NULL, cvss_score REAL, severity TEXT, status TEXT, endpoint TEXT, method TEXT DEFAULT 'GET',
  impact_summary TEXT, prerequisite_gates TEXT, triage_verdict TEXT, created_at TIMESTAMP, updated_at TIMESTAMP,
  observed_code TEXT, observed_bytes INTEGER, verified_at TEXT, verify_status TEXT, embedded_at TIMESTAMP,
  uuid TEXT, node_id INTEGER, gate_class TEXT
);
CREATE UNIQUE INDEX uq_findings_uuid ON findings(uuid) WHERE uuid IS NOT NULL;
CREATE TABLE dead_ends (
  id INTEGER PRIMARY KEY AUTOINCREMENT, program_id INTEGER, target TEXT NOT NULL, vector_attempted TEXT NOT NULL,
  endpoint TEXT, test_payloads TEXT, failure_reason TEXT NOT NULL, why_killed TEXT, agent_name TEXT,
  created_at TIMESTAMP, embedded_at TIMESTAMP, uuid TEXT, updated_at TEXT
);
CREATE UNIQUE INDEX uq_dead_ends_uuid ON dead_ends(uuid) WHERE uuid IS NOT NULL;
CREATE TABLE endpoint_tests (
  id INTEGER PRIMARY KEY AUTOINCREMENT, program_id INTEGER, target TEXT NOT NULL, subdomain TEXT, path TEXT NOT NULL,
  method TEXT DEFAULT 'GET', depth INTEGER, status TEXT, vector TEXT, failure_class TEXT, note TEXT, agent TEXT,
  source TEXT, created_at TIMESTAMP, uuid TEXT, updated_at TEXT
);
CREATE TABLE recon_endpoints (
  id INTEGER PRIMARY KEY AUTOINCREMENT, program_id INTEGER, subdomain TEXT, path TEXT, method TEXT DEFAULT 'GET',
  auth_required TEXT, parameters TEXT, response_snippet TEXT, discovered_by TEXT, created_at TIMESTAMP,
  test_depth INTEGER DEFAULT 0, test_status TEXT DEFAULT 'untested', tested_by TEXT, last_tested_at TIMESTAMP,
  test_notes TEXT, uuid TEXT, updated_at TEXT, UNIQUE(subdomain,path,method)
);
CREATE TABLE assets (
  id INTEGER PRIMARY KEY AUTOINCREMENT, uuid TEXT NOT NULL UNIQUE, program_id INTEGER, kind TEXT NOT NULL,
  dedup_key TEXT NOT NULL, domain TEXT, ip TEXT, port INTEGER, url TEXT, path TEXT, method TEXT DEFAULT 'GET',
  params TEXT, tech_stack TEXT, waf TEXT, status_code INTEGER, title TEXT, extra TEXT NOT NULL DEFAULT '{}',
  first_seen TIMESTAMP, last_seen TIMESTAMP, updated_at TEXT
);
CREATE TABLE recon_subdomains (
  id INTEGER PRIMARY KEY AUTOINCREMENT, program_id INTEGER, subdomain TEXT UNIQUE NOT NULL, ip_addresses TEXT,
  cname TEXT, ports TEXT, http_status INTEGER, title TEXT, tech_stack TEXT, waf_provider TEXT,
  is_live INTEGER DEFAULT 1, last_scanned_at TIMESTAMP, uuid TEXT, updated_at TEXT
);
CREATE TABLE poc_evidence (
  id INTEGER PRIMARY KEY AUTOINCREMENT, finding_id INTEGER, raw_http_request TEXT, raw_http_response TEXT,
  oob_token TEXT, oob_interaction_logs TEXT, reproduction_steps TEXT, screenshot_path TEXT, curl_command TEXT,
  created_at TIMESTAMP, uuid TEXT, updated_at TEXT
);
`

func setupFakePente(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "pente_test.db")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(fakePenteSchema); err != nil {
		t.Fatalf("schema: %v", err)
	}
	stmts := []string{
		`INSERT INTO programs(id,handle,platform,target_domain) VALUES (10,'h1-hostinger','hackerone','hostinger.com')`,
		`INSERT INTO programs(id,handle,platform,target_domain) VALUES (11,'other','hackerone','example.org')`,
		`INSERT INTO findings(id,program_id,target,title,vuln_type,severity,status,endpoint,method,impact_summary,created_at) VALUES (1,10,'hostinger','BOLA whois','BOLA/IDOR','High','verified','https://api.hostinger.com/whois/1','GET','cross-account PII','2026-12-20 10:00:00')`,
		`INSERT INTO findings(id,program_id,target,title,vuln_type,severity,status,endpoint,method,created_at) VALUES (2,10,'hostinger','Missing headers','misconfiguration','Low','candidate','https://hostinger.com/','GET','2026-12-21 10:00:00')`,
		`INSERT INTO findings(id,program_id,target,title,vuln_type,severity,status,created_at) VALUES (3,11,'example.org','Other bug','xss','Medium','candidate','2026-12-22 10:00:00')`,
		`INSERT INTO dead_ends(id,program_id,target,vector_attempted,endpoint,failure_reason,agent_name,created_at) VALUES (1,10,'hostinger','ssrf','https://hpanel.hostinger.com/api?url=','auth expired','lane-a','2026-12-20 11:00:00')`,
		`INSERT INTO endpoint_tests(id,program_id,target,subdomain,path,method,depth,status,vector,failure_class,note,created_at) VALUES (1,10,'hostinger','hpanel.hostinger.com','/api','GET',1,'tested','ssrf','auth','401','2026-12-20 12:00:00')`,
		`INSERT INTO assets(id,uuid,program_id,kind,dedup_key,domain,url,path,method,status_code,title,tech_stack) VALUES (1,'u1',10,'endpoint','ep1','hpanel.hostinger.com','https://hpanel.hostinger.com/api','/api','GET',401,'HPanel API','nginx')`,
		`INSERT INTO assets(id,uuid,program_id,kind,dedup_key,domain,url,path,method,status_code,title,tech_stack) VALUES (2,'u2',10,'subdomain','sd1','api.hostinger.com','','','',200,'API','cloudflare')`,
		`INSERT INTO recon_subdomains(id,program_id,subdomain,ip_addresses,http_status,title,tech_stack,is_live) VALUES (1,10,'api.hostinger.com','1.2.3.4',200,'API','cloudflare',1)`,
		`INSERT INTO recon_endpoints(id,program_id,subdomain,path,method,auth_required,parameters,discovered_by,test_status) VALUES (1,10,'hpanel.hostinger.com','/api','GET','yes','url','crawl','tested')`,
		`INSERT INTO poc_evidence(id,finding_id,raw_http_request,curl_command) VALUES (1,1,'GET /whois/1 HTTP/1.1','curl -s https://api.hostinger.com/whois/1')`,
	}
	for _, s := range stmts {
		if _, err := db.Exec(s); err != nil {
			t.Fatalf("seed: %v\n%s", err, s)
		}
	}
	return path
}

func TestReaderContext(t *testing.T) {
	path := setupFakePente(t)
	r, err := OpenReadOnly(path)
	if err != nil {
		t.Fatalf("OpenReadOnly: %v", err)
	}
	defer r.Close()
	ctx, err := r.Context(context.Background(), "hostinger.com", ContextOptions{Limit: 10})
	if err != nil {
		t.Fatalf("Context: %v", err)
	}
	if len(ctx.ProgramIDs) != 1 || ctx.ProgramIDs[0] != 10 {
		t.Fatalf("program ids = %v", ctx.ProgramIDs)
	}
	c := ctx.Counts
	if c.Findings != 2 || c.DeadEnds != 1 || c.EndpointTests != 1 || c.Assets != 2 ||
		c.Subdomains != 1 || c.ReconEndpoints != 1 || c.PocEvidence != 1 {
		t.Fatalf("counts = %+v", c)
	}
	if len(ctx.Findings) != 2 || ctx.Findings[0].Title != "BOLA whois" {
		t.Fatalf("findings = %+v", ctx.Findings)
	}
	if ctx.FindingsBySeverityForTest()["High"] != 1 {
		t.Fatalf("severity counts = %+v", ctx.Counts.FindingsBySeverity)
	}
	if len(ctx.DeadEnds) != 1 || ctx.DeadEnds[0].VectorAttempted != "ssrf" {
		t.Fatalf("dead ends = %+v", ctx.DeadEnds)
	}
	if len(ctx.Assets) != 2 || len(ctx.ReconEndpoints) != 1 {
		t.Fatalf("assets/recon = %+v / %+v", ctx.Assets, ctx.ReconEndpoints)
	}
	md := ctx.RenderMarkdown()
	if !strings.Contains(md, "pente context: hostinger.com") || !strings.Contains(md, "BOLA whois") {
		t.Fatalf("markdown = %s", md)
	}
	// Read-only handle must reject writes.
	if _, err := r.db.Exec(`INSERT INTO programs(handle) VALUES ('x')`); err == nil {
		t.Fatal("expected read-only write failure")
	}
}

func (c *Context) FindingsBySeverityForTest() map[string]int { return c.Counts.FindingsBySeverity }

func TestStatusAndProtection(t *testing.T) {
	path := setupFakePente(t)
	st := Status(context.Background(), path)
	if !st.Available || st.Error != "" {
		t.Fatalf("status = %+v", st)
	}
	if st.Counts["findings"] != 3 || st.Counts["dead_ends"] != 1 || !st.EvidenceTables["poc_evidence"] {
		t.Fatalf("status counts = %+v tables=%v", st.Counts, st.EvidenceTables)
	}
	if !IsProtectedPath("/home/ubuntu/pente/intel/replica/pente_intelligence.db") {
		t.Fatal("default replica path must be protected")
	}
	if IsProtectedPath(path) {
		t.Fatal("temp pente path should not be protected")
	}
	t.Setenv("ARTEX_INTEROP_PENTE_PROTECTED_DB", path)
	if !IsProtectedPath(path) {
		t.Fatal("env-protected path must be protected")
	}
	if _, _, err := WriteSQLite(context.Background(), path, &ExportBundle{}); err == nil || !strings.Contains(err.Error(), "protected") {
		t.Fatalf("WriteSQLite protected error = %v", err)
	}
}

func TestWriteSQLiteExportIdempotent(t *testing.T) {
	path := setupFakePente(t)
	bundle := &ExportBundle{
		Schema: "artex.interop.pente.export.v1",
		Target: "hostinger.com",
		Findings: []PenteFinding{{
			UUID: FindingUUID(77), SourceID: 77, Target: "hostinger.com",
			Title: "Exported XSS", VulnType: "xss", Severity: "High", Status: "verified",
			Endpoint: "https://hostinger.com/x?q=1", Method: "GET",
			ImpactSummary: "script execution", TriageVerdict: "confirmed", CreatedAt: "2026-12-30 01:00:00",
		}},
		DeadEnds: []PenteDeadEnd{{
			UUID: DeadEndUUID(88), SourceID: 88, Target: "hostinger.com",
			VectorAttempted: "open redirect", Endpoint: "https://hostinger.com/r",
			FailureReason: "blocked at auth", AgentName: "worker-a", CreatedAt: "2026-12-30 01:00:00",
		}},
	}
	ctx := context.Background()
	nf, nd, err := WriteSQLite(ctx, path, bundle)
	if err != nil {
		t.Fatalf("WriteSQLite: %v", err)
	}
	if nf != 1 || nd != 1 {
		t.Fatalf("written = %d/%d", nf, nd)
	}
	// Second write updates instead of duplicating.
	bundle.Findings[0].Title = "Exported XSS updated"
	nf2, nd2, err := WriteSQLite(ctx, path, bundle)
	if err != nil || nf2 != 1 || nd2 != 1 {
		t.Fatalf("second WriteSQLite: %v %d/%d", err, nf2, nd2)
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var count int
	var title string
	if err := db.QueryRow(`SELECT COUNT(*) FROM findings WHERE uuid=?`, FindingUUID(77)).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("finding rows = %d, want 1", count)
	}
	if err := db.QueryRow(`SELECT title FROM findings WHERE uuid=?`, FindingUUID(77)).Scan(&title); err != nil {
		t.Fatal(err)
	}
	if title != "Exported XSS updated" {
		t.Fatalf("title = %q", title)
	}
	if err := db.QueryRow(`SELECT COUNT(*) FROM dead_ends WHERE uuid=?`, DeadEndUUID(88)).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("dead_end rows = %d, want 1", count)
	}
	// NDJSON round-trip.
	raw, err := NDJSONBytes(bundle)
	if err != nil {
		t.Fatal(err)
	}
	lines := bytes.Split(bytes.TrimSpace(raw), []byte("\n"))
	if len(lines) != 2 {
		t.Fatalf("ndjson lines = %d", len(lines))
	}
	var rec map[string]any
	if err := json.Unmarshal(lines[0], &rec); err != nil || rec["record_type"] != "finding" {
		t.Fatalf("ndjson line = %v err=%v", rec, err)
	}
}

func TestWriteSQLiteRefusesMissingOrNonPente(t *testing.T) {
	if _, _, err := WriteSQLite(context.Background(), filepath.Join(t.TempDir(), "missing.db"), &ExportBundle{}); err == nil {
		t.Fatal("expected missing db error")
	}
	path := filepath.Join(t.TempDir(), "notpente.db")
	db, _ := sql.Open("sqlite", path)
	_, _ = db.Exec(`CREATE TABLE foo(id INTEGER)`)
	db.Close()
	if _, _, err := WriteSQLite(context.Background(), path, &ExportBundle{}); err == nil || !strings.Contains(err.Error(), "not a pente database") {
		t.Fatalf("expected not-pente error, got %v", err)
	}
}

func TestExportHelpers(t *testing.T) {
	if normalizeSeverityToPente("critical") != "Critical" || normalizeSeverityToPente("info") != "Informational" {
		t.Fatal("severity mapping")
	}
	if normalizeStatusToPente("confirmed") != "verified" || normalizeStatusToPente("false_positive") != "rejected" {
		t.Fatal("status mapping")
	}
	report := "# T\n\n- **Endpoint:** `https://x.test/a`\n\n## Impact\n\ndata\n\n## Steps to reproduce\n\n1. do it\n\n## Request\n\n```http\nGET /a HTTP/1.1\nHost: x.test\n\n```\n\n## Response\n\n```http\nHTTP/1.1 200 OK\n\n```\n\n## Proof of Concept\n\nscript\n"
	if got := extractReportField(report, "Endpoint"); got != "https://x.test/a" {
		t.Fatalf("endpoint = %q", got)
	}
	if got := extractRequestMethod(report); got != "GET" {
		t.Fatalf("method = %q", got)
	}
	if got := extractReportBlock(report, "Request"); got != "GET /a HTTP/1.1\nHost: x.test" {
		t.Fatalf("request block = %q", got)
	}
	if got := extractReportSection(report, "Steps to reproduce"); !strings.Contains(got, "do it") {
		t.Fatalf("steps = %q", got)
	}
}

func TestCLIHelpersParseJSONL(t *testing.T) {
	data := []byte("log line\n{\"id\":1,\"title\":\"a\"}\n\n{\"id\":2}\n")
	rows, err := ParseJSONLines(data)
	if err != nil {
		t.Fatalf("ParseJSONLines: %v", err)
	}
	if len(rows) != 2 || rows[0]["title"] != "a" {
		t.Fatalf("rows = %v", rows)
	}
	doc, err := ParseJSONDocument([]byte(`{"ok":true}`))
	if err != nil {
		t.Fatalf("ParseJSONDocument: %v", err)
	}
	m, ok := doc.(map[string]any)
	if !ok || m["ok"] != true {
		t.Fatalf("doc = %v", doc)
	}
}

func TestReadOnlyDoesNotCreateWAL(t *testing.T) {
	path := setupFakePente(t)
	before, _ := os.Stat(path)
	r, err := OpenReadOnly(path)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = r.Context(context.Background(), "hostinger", ContextOptions{Limit: 5})
	r.Close()
	after, _ := os.Stat(path)
	if before.Size() != after.Size() || before.ModTime() != after.ModTime() {
		// SQLite read-only should not modify the file. (WAL files are checked too.)
		t.Fatalf("read-only open modified db: size %d->%d mtime %v->%v", before.Size(), after.Size(), before.ModTime(), after.ModTime())
	}
	if _, err := os.Stat(path + "-wal"); err == nil {
		t.Fatal("read-only open created WAL")
	}
}

var _ = time.Now
