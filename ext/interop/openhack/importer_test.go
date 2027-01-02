package openhack

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"sync"
	"testing"
	"time"
)

// --- minimal recording fake database/sql driver -------------------------

type recordedCall struct {
	Kind  string
	Query string
	Args  []any
}

type fakeDBState struct {
	mu    sync.Mutex
	calls []recordedCall
	next  int64
}

func (s *fakeDBState) reset() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls = nil
	s.next = 1000
}
func (s *fakeDBState) alloc() int64 {
	s.next++
	return s.next
}
func (s *fakeDBState) record(kind, q string, args []any) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls = append(s.calls, recordedCall{Kind: kind, Query: q, Args: append([]any(nil), args...)})
}
func (s *fakeDBState) snapshot() []recordedCall {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]recordedCall(nil), s.calls...)
}

var (
	globalFake   = &fakeDBState{}
	registerOnce sync.Once
)

type fakeDriver struct{}
type fakeConn struct{}
type fakeTx struct{}
type fakeResult int64
type fakeRows struct {
	cols []string
	vals [][]driver.Value
	idx  int
}

func (r *fakeRows) Columns() []string { return r.cols }
func (r *fakeRows) Close() error      { return nil }
func (r *fakeRows) Next(dest []driver.Value) error {
	if r.idx >= len(r.vals) {
		return io.EOF
	}
	row := r.vals[r.idx]
	r.idx++
	for i := range dest {
		if i < len(row) {
			dest[i] = row[i]
		} else {
			dest[i] = nil
		}
	}
	return nil
}

func (fakeDriver) Open(string) (driver.Conn, error) { return &fakeConn{}, nil }
func (*fakeConn) Prepare(string) (driver.Stmt, error) {
	return nil, fmt.Errorf("fake: Prepare not implemented")
}
func (*fakeConn) Close() error                    { return nil }
func (*fakeConn) Begin() (driver.Tx, error)       { return &fakeTx{}, nil }
func (*fakeTx) Commit() error                     { return nil }
func (*fakeTx) Rollback() error                   { return nil }
func (r fakeResult) LastInsertId() (int64, error) { return 0, nil }
func (r fakeResult) RowsAffected() (int64, error) { return int64(r), nil }

func namedArgs(args []driver.NamedValue) []any {
	out := make([]any, len(args))
	for i, a := range args {
		out[i] = a.Value
	}
	return out
}

func (*fakeConn) ExecContext(_ context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	globalFake.record("exec", query, namedArgs(args))
	return fakeResult(1), nil
}

func (*fakeConn) QueryContext(_ context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	globalFake.record("query", query, namedArgs(args))
	q := strings.ToLower(strings.Join(strings.Fields(query), " "))
	empty := func(cols ...string) driver.Rows {
		if len(cols) == 0 {
			cols = []string{"id"}
		}
		return &fakeRows{cols: cols}
	}
	one := func(v driver.Value, cols ...string) driver.Rows {
		if len(cols) == 0 {
			cols = []string{"id"}
		}
		return &fakeRows{cols: cols, vals: [][]driver.Value{{v}}}
	}
	switch {
	case strings.Contains(q, "from ext_interop_runs") && strings.Contains(q, "select coalesce(task_id,0)"):
		return empty("task_id", "exploration_id"), nil
	case strings.Contains(q, "from ext_interop_findings") && strings.HasPrefix(q, "select id, artex_finding_id"):
		return empty("id", "artex_finding_id", "artex_node_id"), nil
	case strings.Contains(q, "from exploration_nodes") && strings.HasPrefix(q, "select id from exploration_nodes"):
		return empty("id"), nil
	case strings.HasPrefix(q, "select id from companies"):
		return one(int64(42)), nil
	case strings.Contains(q, "returning id"):
		id := globalFake.alloc()
		return one(id), nil
	case strings.Contains(q, "select id from assets"):
		return one(globalFake.alloc()), nil
	}
	return empty(), nil
}

func openFakeDB(t *testing.T) *sql.DB {
	t.Helper()
	registerOnce.Do(func() { sql.Register("interopfake", fakeDriver{}) })
	globalFake.reset()
	db, err := sql.Open("interopfake", "")
	if err != nil {
		t.Fatalf("open fake db: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

func hasArg(calls []recordedCall, kindSubstr, argSubstr string) bool {
	for _, c := range calls {
		if kindSubstr != "" && !strings.Contains(c.Kind, kindSubstr) {
			continue
		}
		if strings.Contains(c.Query, argSubstr) {
			return true
		}
	}
	return false
}

func argsContain(args []any, want string) bool {
	for _, a := range args {
		s := fmt.Sprint(a)
		if s == want || strings.Contains(s, want) {
			return true
		}
	}
	return false
}

func TestImportDatasetSQLArgs(t *testing.T) {
	ds, err := LoadPaths("testdata/hostinger")
	if err != nil {
		t.Fatalf("LoadPaths: %v", err)
	}
	db := openFakeDB(t)
	now := time.Date(2026, 12, 30, 3, 0, 0, 0, time.UTC)
	res, err := ImportDataset(context.Background(), db, ds, ImportOptions{
		CompanyPrefix: "openhack",
		Now:           now,
	})
	if err != nil {
		t.Fatalf("ImportDataset: %v", err)
	}
	if len(res.Engagements) != 1 {
		t.Fatalf("engagements = %d", len(res.Engagements))
	}
	er := res.Engagements[0]
	// 5 unique findings, 2 duplicates, 7 occurrence records.
	if er.UniqueFindings != 5 || er.FindingsImported != 5 || er.Duplicates != 2 || er.RecordsStored != 7 {
		t.Fatalf("import result = %+v", er)
	}
	if er.FindingsValid != 1 || er.FindingsWeak != 2 || er.FindingsRejected != 1 || er.FindingsUnproven != 1 {
		t.Fatalf("status counts = %+v", er)
	}
	if er.CompanyID != 42 || er.TaskID == 0 || er.ExplorationID == 0 {
		t.Fatalf("ids not wired: %+v", er)
	}
	if er.ScopeRulesAdded != 2 || er.FactsCreated != 2 || er.DigestsCreated != 1 {
		t.Fatalf("aux counts = %+v", er)
	}

	calls := globalFake.snapshot()
	if len(calls) < 20 {
		t.Fatalf("expected many SQL calls, got %d", len(calls))
	}
	// Company insert must be parameterized with the slug nkey.
	foundCompany := false
	for _, c := range calls {
		if strings.Contains(c.Query, "INSERT INTO companies") {
			if !argsContain(c.Args, "openhack-oh-pente-hostinger") || !argsContain(c.Args, "openhack - OH-pente-hostinger") {
				t.Fatalf("company args = %#v", c.Args)
			}
			foundCompany = true
		}
	}
	if !foundCompany {
		t.Fatal("company insert not seen")
	}
	// Company scope domains must be bound args (hostinger.com, www.hostinger.com).
	foundDomain := map[string]bool{}
	for _, c := range calls {
		if strings.Contains(c.Query, "INSERT INTO company_scope") {
			if argsContain(c.Args, "hostinger.com") {
				foundDomain["hostinger.com"] = true
			}
			if argsContain(c.Args, "www.hostinger.com") {
				foundDomain["www.hostinger.com"] = true
			}
		}
	}
	if !foundDomain["hostinger.com"] || !foundDomain["www.hostinger.com"] {
		t.Fatalf("scope domains missing in args: %v", foundDomain)
	}
	// Historical task insert must pass done/paused/completed semantics via SQL literals
	// and task name as a bound arg.
	foundTask := false
	for _, c := range calls {
		if strings.Contains(c.Query, "INSERT INTO tasks") {
			if !strings.Contains(c.Query, "'done'") || !strings.Contains(c.Query, "true") || !strings.Contains(c.Query, "false") {
				t.Fatalf("task insert lacks historical flags: %s", c.Query)
			}
			if !argsContain(c.Args, "OpenHack triage — OH-pente-hostinger") {
				t.Fatalf("task args = %#v", c.Args)
			}
			foundTask = true
		}
	}
	if !foundTask {
		t.Fatal("task insert not seen")
	}
	// Findings insert: worker openhack, status pending, report markdown with raw evidence.
	foundFinding := false
	findingRows := 0
	sawRawHTTP := false
	for _, c := range calls {
		if strings.Contains(c.Query, "INSERT INTO findings") {
			findingRows++
			if !strings.Contains(c.Query, "'openhack'") || !strings.Contains(c.Query, "'pending'") {
				t.Fatalf("finding insert lacks worker/status literals: %s", c.Query)
			}
			joined := fmt.Sprint(c.Args)
			if !strings.Contains(joined, "## Request") || !strings.Contains(joined, "## Response") {
				t.Fatalf("finding report args missing raw evidence sections: %#v", c.Args)
			}
			if strings.Contains(joined, "GET / HTTP/1.1") {
				sawRawHTTP = true
			}
			if len(c.Args) < 10 {
				t.Fatalf("finding args too few: %#v", c.Args)
			}
			foundFinding = true
		}
	}
	if !foundFinding || findingRows != 5 || !sawRawHTTP {
		t.Fatalf("finding inserts = %d, want 5 (sawRawHTTP=%v)", findingRows, sawRawHTTP)
	}
	// Mapping insert uses fingerprint and node/finding ids.
	foundMap := false
	for _, c := range calls {
		if strings.Contains(c.Query, "INSERT INTO ext_interop_findings") {
			if len(c.Args) < 15 {
				t.Fatalf("mapping args = %#v", c.Args)
			}
			foundMap = true
		}
	}
	if !foundMap {
		t.Fatal("ext_interop_findings insert not seen")
	}
	// Records stored for all occurrences including duplicates.
	recordExecs := 0
	for _, c := range calls {
		if strings.Contains(c.Query, "INSERT INTO ext_interop_records") {
			recordExecs++
		}
	}
	if recordExecs != 7 {
		t.Fatalf("record upserts = %d, want 7", recordExecs)
	}
	// Node states confirmed for valid and dismissed otherwise.
	confirmed, dismissed := 0, 0
	for _, c := range calls {
		if strings.Contains(c.Query, "INSERT INTO exploration_nodes") && strings.Contains(c.Query, "'finding'") {
			if argsContain(c.Args, "confirmed") {
				confirmed++
			}
			if argsContain(c.Args, "dismissed") {
				dismissed++
			}
		}
	}
	if confirmed != 1 || dismissed != 4 {
		t.Fatalf("finding node states confirmed=%d dismissed=%d, want 1/4", confirmed, dismissed)
	}
	// Verify no interpolated placeholders in important SQL strings.
	for _, c := range calls {
		if strings.Contains(c.Query, "hostinger.com") || strings.Contains(c.Query, "GET / HTTP/1.1") {
			t.Fatalf("value appears interpolated into SQL instead of args: %s", c.Query)
		}
	}
}

func TestFindingPayloadJSONAndMarkdown(t *testing.T) {
	ds, err := LoadPaths("testdata/hostinger")
	if err != nil {
		t.Fatalf("LoadPaths: %v", err)
	}
	rep := Triage(ds)
	var f TriagedFinding
	for _, es := range rep.Engagements {
		for _, x := range es.Findings {
			if x.Status == StatusValid {
				f = x
			}
		}
	}
	if f.Fingerprint == "" {
		t.Fatal("no valid finding in fixture")
	}
	var payload map[string]any
	if err := json.Unmarshal([]byte(findingPayloadJSON(f)), &payload); err != nil {
		t.Fatalf("findingPayloadJSON invalid: %v", err)
	}
	if payload["source"] != "openhack" || payload["triage_status"] != "valid" {
		t.Fatalf("payload = %v", payload)
	}
	md := ValidFindingMarkdown(f)
	for _, want := range []string{"## Request", "## Response", "## Steps to reproduce", "## Impact", "## Proof of Concept"} {
		if !strings.Contains(md, want) {
			t.Fatalf("finding markdown missing %q", want)
		}
	}
}

func TestImportRequiresDBUnlessDryRun(t *testing.T) {
	ds, _ := LoadPaths("testdata/hostinger")
	if _, err := ImportDataset(context.Background(), nil, ds, ImportOptions{}); err == nil {
		t.Fatal("expected error without DB and without DryRun")
	}
}

var _ io.Reader = (*strings.Reader)(nil)
