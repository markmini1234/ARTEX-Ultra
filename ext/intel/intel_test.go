package intel

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/ext/kernel"
)

type memSettings map[string]string

func (m memSettings) GetSetting(key string) (string, bool, error) { v, ok := m[key]; return v, ok, nil }
func (m memSettings) SetSetting(key, value string) error          { m[key] = value; return nil }

func TestBuiltinPatternsDetectSignals(t *testing.T) {
	miner, err := NewMiner(nil)
	if err != nil {
		t.Fatal(err)
	}
	sources := []Source{
		{Kind: "traffic", ID: "t1", TaskID: "task1", Text: "HTTP/1.1 500 Internal Server Error\r\n\r\nTraceback (most recent call last):\n  File app.py line 1\nValueError: boom"},
		{Kind: "transcript", ID: "tr1", TaskID: "task1", Text: "response body includes tenant_id=acme and later tenant_id=globex inside same export"},
		{Kind: "traffic", ID: "t2", TaskID: "task1", Text: "GET /api/items?access_token=supersecrettoken123 HTTP/1.1"},
		{Kind: "transcript", ID: "tr2", TaskID: "task1", Text: "First request HTTP/1.1 403 Forbidden, retry -> HTTP/1.1 200 OK with admin panel"},
		{Kind: "finding", ID: "f1", TaskID: "task1", Text: "leaked token eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijklmnop"},
		{Kind: "transcript", ID: "tr3", TaskID: "task1", Text: "ORA-01756: quoted string not properly terminated"},
	}
	cands, err := miner.Scan(context.Background(), sources)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, c := range cands {
		got[c.PatternID] = true
		if strings.Contains(c.Excerpt, "supersecrettoken123") {
			t.Fatalf("candidate excerpt leaked raw token: %q", c.Excerpt)
		}
	}
	for _, want := range []string{"http_500_stacktrace", "cross_tenant_data", "token_in_url", "auth_bypass_status", "jwt_exposed", "sql_error_disclosure"} {
		if !got[want] {
			t.Errorf("pattern %s not detected; got %v", want, got)
		}
	}
}

func TestScanDedupesIdenticalCandidates(t *testing.T) {
	miner, err := NewMiner([]Pattern{{ID: "p", Regex: `SECRET-[0-9]+`, Severity: "high"}})
	if err != nil {
		t.Fatal(err)
	}
	src := Source{Kind: "transcript", ID: "s1", TaskID: "t", Text: "SECRET-1 and SECRET-1"}
	cands, err := miner.Scan(context.Background(), []Source{src})
	if err != nil {
		t.Fatal(err)
	}
	if len(cands) != 1 {
		t.Fatalf("expected 1 deduped candidate, got %d", len(cands))
	}
}

func TestInvalidPatternsRejected(t *testing.T) {
	if _, err := NewMiner([]Pattern{{ID: "x", Regex: "("}}); err == nil {
		t.Fatal("invalid regex must fail")
	}
	if _, err := NewMiner([]Pattern{{ID: "", Regex: "a"}}); err == nil {
		t.Fatal("empty id must fail")
	}
	if _, err := NewMiner([]Pattern{{ID: "x", Regex: "a"}, {ID: "x", Regex: "b"}}); err == nil {
		t.Fatal("duplicate id must fail")
	}
}

func TestLoadPatternsAppliesCustomAndReplacesBuiltin(t *testing.T) {
	settings := memSettings{
		"ext.intel.patterns": `[{"id":"token_in_url","regex":"(?i)leak=[a-z]+","severity":"low"},{"id":"custom_signal","regex":"CUSTOM-[0-9]+","severity":"medium"}]`,
	}
	pats := LoadPatterns(settings)
	found := map[string]Pattern{}
	for _, p := range pats {
		found[p.ID] = p
	}
	if found["token_in_url"].Severity != "low" || found["token_in_url"].Regex != "(?i)leak=[a-z]+" {
		t.Fatalf("builtin not replaced: %+v", found["token_in_url"])
	}
	if found["custom_signal"].Regex != "CUSTOM-[0-9]+" {
		t.Fatalf("custom not appended: %+v", found["custom_signal"])
	}
}

type fakeSink struct {
	calls int
	task  string
	id    int64
}

func (f *fakeSink) AddFact(_ context.Context, taskID string, _ int64, c Candidate) (int64, error) {
	f.calls++
	f.task = taskID
	f.id++
	return f.id, nil
}

func TestModuleScanCandidatesAndNodeInsertion(t *testing.T) {
	store := NewMemoryStore()
	sink := &fakeSink{}
	mod := NewModule().WithStore(store).WithSink(sink)
	if err := mod.Init(context.Background(), kernel.Deps{Settings: memSettings{}, Events: kernel.NewBus()}); err != nil {
		t.Fatal(err)
	}
	reqBody, _ := json.Marshal(scanRequest{
		TaskID:      "task9",
		Sources:     []Source{{Kind: "traffic", ID: "t1", Text: "GET /x?token=abcdef123 HTTP/1.1"}},
		InsertNodes: true,
	})
	rec := httptest.NewRecorder()
	mod.handleScan(rec, httptest.NewRequest("POST", "/api/ext/intel/scan", bytes.NewReader(reqBody)))
	if rec.Code != 200 {
		t.Fatalf("scan %d %s", rec.Code, rec.Body.String())
	}
	if sink.calls != 1 || sink.task != "task9" {
		t.Fatalf("sink calls=%d task=%s", sink.calls, sink.task)
	}
	// Repeat scan is idempotent at store level.
	rec = httptest.NewRecorder()
	mod.handleScan(rec, httptest.NewRequest("POST", "/api/ext/intel/scan", bytes.NewReader(reqBody)))
	if rec.Code != 200 || !bytes.Contains(rec.Body.Bytes(), []byte(`"skipped":1`)) {
		t.Fatalf("rescan: %s", rec.Body.String())
	}
	rec = httptest.NewRecorder()
	mod.handleCandidates(rec, httptest.NewRequest("GET", "/api/ext/intel/candidates?task_id=task9", nil))
	if rec.Code != 200 || !bytes.Contains(rec.Body.Bytes(), []byte(`"count":1`)) {
		t.Fatalf("candidates: %d %s", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	mod.handlePatterns(rec, httptest.NewRequest("GET", "/api/ext/intel/patterns", nil))
	if rec.Code != 200 || !bytes.Contains(rec.Body.Bytes(), []byte(`"http_500_stacktrace"`)) {
		t.Fatalf("patterns: %d %s", rec.Code, rec.Body.String())
	}
	// Empty sources rejected.
	rec = httptest.NewRecorder()
	mod.handleScan(rec, httptest.NewRequest("POST", "/api/ext/intel/scan", bytes.NewReader([]byte(`{"task_id":"x"}`))))
	if rec.Code != 400 {
		t.Fatalf("expected 400, got %d", rec.Code)
	}
}
