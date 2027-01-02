package interop

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/ext/kernel"
	_ "modernc.org/sqlite"
)

func createFakePenteSQLite(t *testing.T, path string) {
	t.Helper()
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	schema := `
CREATE TABLE programs (id INTEGER PRIMARY KEY, handle TEXT, target_domain TEXT);
CREATE TABLE findings (id INTEGER PRIMARY KEY, program_id INTEGER, target TEXT, title TEXT, vuln_type TEXT, severity TEXT, status TEXT, endpoint TEXT, method TEXT, impact_summary TEXT, created_at TIMESTAMP);
CREATE TABLE dead_ends (id INTEGER PRIMARY KEY, program_id INTEGER, target TEXT, vector_attempted TEXT, endpoint TEXT, failure_reason TEXT, created_at TIMESTAMP);
CREATE TABLE assets (id INTEGER PRIMARY KEY, program_id INTEGER, kind TEXT, domain TEXT, url TEXT, path TEXT, method TEXT, status_code INTEGER, title TEXT, tech_stack TEXT, first_seen TIMESTAMP, last_seen TIMESTAMP);
CREATE TABLE endpoint_tests (id INTEGER PRIMARY KEY, program_id INTEGER, target TEXT, subdomain TEXT, path TEXT, method TEXT, depth INTEGER, status TEXT, vector TEXT, failure_class TEXT, note TEXT, created_at TIMESTAMP);
CREATE TABLE recon_endpoints (id INTEGER PRIMARY KEY, program_id INTEGER, subdomain TEXT, path TEXT, method TEXT, auth_required TEXT, parameters TEXT, discovered_by TEXT, test_status TEXT, test_depth INTEGER, last_tested_at TIMESTAMP);
CREATE TABLE recon_subdomains (id INTEGER PRIMARY KEY, program_id INTEGER, subdomain TEXT, ip_addresses TEXT, cname TEXT, ports TEXT, http_status INTEGER, title TEXT, tech_stack TEXT, waf_provider TEXT, is_live INTEGER);
CREATE TABLE poc_evidence (id INTEGER PRIMARY KEY, finding_id INTEGER, raw_http_request TEXT, raw_http_response TEXT, curl_command TEXT);
INSERT INTO programs(id,handle,target_domain) VALUES (1,'example','example.com');
INSERT INTO findings(id,program_id,target,title,vuln_type,severity,status,endpoint,method,created_at) VALUES (1,1,'example.com','Test XSS','xss','High','verified','https://example.com/a','GET','2026-12-30 01:00:00');
INSERT INTO dead_ends(id,program_id,target,vector_attempted,endpoint,failure_reason) VALUES (1,1,'example.com','ssrf','https://example.com/a','auth');
`
	if _, err := db.Exec(schema); err != nil {
		t.Fatalf("fake pente schema: %v", err)
	}
}

func newTestMux(m *Module) *http.ServeMux {
	mux := http.NewServeMux()
	for _, r := range m.Routes() {
		mux.HandleFunc(r.Method+" "+r.Pattern, r.Handler)
	}
	return mux
}

func TestModuleRoutesAndTriage(t *testing.T) {
	m := NewModule(Options{})
	if err := m.Init(context.Background(), kernel.Deps{}); err != nil {
		t.Fatalf("Init: %v", err)
	}
	defer m.Close()
	patterns := map[string]bool{}
	for _, r := range m.Routes() {
		patterns[r.Method+" "+r.Pattern] = true
	}
	for _, want := range []string{
		"GET /api/ext/interop/openhack/triage",
		"POST /api/ext/interop/openhack/triage",
		"GET /api/ext/interop/openhack/scan",
		"POST /api/ext/interop/openhack/scan",
		"POST /api/ext/interop/openhack/import",
		"POST /api/ext/interop/pente/export",
		"GET /api/ext/interop/pente/status",
	} {
		if !patterns[want] {
			t.Errorf("missing route %s", want)
		}
	}
	if !patterns["GET /api/ext/interop/pente/context"] || !patterns["POST /api/ext/interop/pente/context"] {
		t.Errorf("missing pente context routes")
	}
	mux := newTestMux(m)
	dir := filepath.Join("openhack", "testdata", "hostinger")
	req := httptest.NewRequest("POST", "/api/ext/interop/openhack/triage", strings.NewReader(`{"dir":"`+dir+`"}`))
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, req)
	if rr.Code != 200 {
		t.Fatalf("triage status = %d body=%s", rr.Code, rr.Body.String())
	}
	var report map[string]any
	if err := json.Unmarshal(rr.Body.Bytes(), &report); err != nil {
		t.Fatalf("triage json: %v", err)
	}
	if report["schema"] != "artex.interop.openhack.triage.v1" {
		t.Fatalf("triag schema = %v", report["schema"])
	}
	// Markdown triage.
	req = httptest.NewRequest("GET", "/api/ext/interop/openhack/triage?dir="+dir+"&format=markdown", nil)
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, req)
	if rr.Code != 200 || !strings.Contains(rr.Body.String(), "OpenHack Triage Report") {
		t.Fatalf("markdown triage = %d %s", rr.Code, rr.Body.String()[:min(200, rr.Body.Len())])
	}
	// Scan.
	req = httptest.NewRequest("GET", "/api/ext/interop/openhack/scan?dir="+dir, nil)
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, req)
	if rr.Code != 200 || !strings.Contains(rr.Body.String(), "artex.interop.openhack.scan.v1") {
		t.Fatalf("scan = %d %s", rr.Code, rr.Body.String())
	}
	// Import dry-run works without a DB.
	req = httptest.NewRequest("POST", "/api/ext/interop/openhack/import", strings.NewReader(`{"dir":"`+dir+`","dry_run":true}`))
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, req)
	if rr.Code != 200 || !strings.Contains(rr.Body.String(), `"dry_run":true`) {
		t.Fatalf("dry-run import = %d %s", rr.Code, rr.Body.String())
	}
	// Import without DB and without dry-run -> 503.
	req = httptest.NewRequest("POST", "/api/ext/interop/openhack/import", strings.NewReader(`{"dir":"`+dir+`"}`))
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, req)
	if rr.Code != http.StatusServiceUnavailable {
		t.Fatalf("import no db = %d", rr.Code)
	}
	// Pente status with no configured path still returns structured response.
	req = httptest.NewRequest("GET", "/api/ext/interop/pente/status", nil)
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, req)
	if rr.Code != 200 || !strings.Contains(rr.Body.String(), `"available":false`) {
		t.Fatalf("pente status = %d %s", rr.Code, rr.Body.String())
	}
}

func TestPenteContextRouteWithFakeDB(t *testing.T) {
	// Build a tiny SQLite pente DB via the pente package's read-only guard path.
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "pente.db")
	createFakePenteSQLite(t, dbPath)

	m := NewModule(Options{PenteDB: dbPath})
	if err := m.Init(context.Background(), kernel.Deps{}); err != nil {
		t.Fatalf("Init: %v", err)
	}
	mux := newTestMux(m)
	req := httptest.NewRequest("GET", "/api/ext/interop/pente/context?target=example.com", nil)
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, req)
	if rr.Code != 200 {
		t.Fatalf("context = %d %s", rr.Code, rr.Body.String())
	}
	var ctxResp map[string]any
	if err := json.Unmarshal(rr.Body.Bytes(), &ctxResp); err != nil {
		t.Fatalf("context json: %v", err)
	}
	if ctxResp["schema"] != "artex.interop.pente.context.v1" {
		t.Fatalf("context schema = %v", ctxResp["schema"])
	}
	// Missing target -> 400.
	req = httptest.NewRequest("POST", "/api/ext/interop/pente/context", bytes.NewReader([]byte(`{}`)))
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, req)
	if rr.Code != 400 {
		t.Fatalf("missing target = %d", rr.Code)
	}
	// Status shows available.
	req = httptest.NewRequest("GET", "/api/ext/interop/pente/status", nil)
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, req)
	if rr.Code != 200 || !strings.Contains(rr.Body.String(), `"available":true`) {
		t.Fatalf("status = %d %s", rr.Code, rr.Body.String())
	}
}

func TestPenteExportRouteNoDB(t *testing.T) {
	m := NewModule(Options{})
	if err := m.Init(context.Background(), kernel.Deps{}); err != nil {
		t.Fatalf("Init: %v", err)
	}
	mux := newTestMux(m)
	req := httptest.NewRequest("POST", "/api/ext/interop/pente/export", strings.NewReader(`{"target":"x"}`))
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, req)
	if rr.Code != http.StatusServiceUnavailable {
		t.Fatalf("export no db = %d", rr.Code)
	}
}
