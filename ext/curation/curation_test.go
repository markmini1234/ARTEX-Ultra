package curation

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Autumn-27/artex/ext/kernel"
)

func sampleFindings() []FindingItem {
	return []FindingItem{
		{
			ID: 1, TaskID: 7, Route: "https://App.Example.test/api/Users/9/?b=2&a=1", Method: "GET",
			VulnClass: "IDOR", Params: []string{"b", "a"}, AuthContext: "UserA",
			Status: "pending", Severity: "low", Summary: "first", Evidence: "",
		},
		{
			ID: 2, TaskID: 7, Route: "https://app.example.test/api/users/9", Method: "GET",
			VulnClass: "idor", Params: []string{"a", "b"}, AuthContext: "usera",
			Status: "confirmed", Severity: "high", Summary: "better",
			Evidence: "raw proof", RawHTTPRequest: "GET /x HTTP/1.1\r\n\r\n", RawHTTPResponse: "HTTP/1.1 200 OK\r\n\r\nok",
		},
		{
			ID: 3, TaskID: 7, Route: "https://app.example.test/api/orders/1", Method: "GET",
			VulnClass: "IDOR", Params: []string{"a", "b"}, AuthContext: "usera",
			Status: "pending", Severity: "medium", Summary: "different route",
		},
		{
			ID: 4, TaskID: 7, Route: "https://app.example.test/api/users/9", Method: "GET",
			VulnClass: "IDOR", Params: []string{"a", "b"}, AuthContext: "userb",
			Status: "pending", Severity: "medium", Summary: "different auth context",
		},
	}
}

func TestFingerprintNormalizesParamsRouteAndAuth(t *testing.T) {
	a := FindingItem{Route: "https://App.Example.test/api/Users/9/?b=2&a=1", VulnClass: "IDOR", Params: []string{"b", "a"}, AuthContext: "UserA"}
	b := FindingItem{Route: "https://app.example.test/api/users/9", VulnClass: "idor", Params: []string{"A", "b"}, AuthContext: "usera"}
	if a.Fingerprint() != b.Fingerprint() {
		t.Fatalf("fingerprints differ:\na=%s %s\nb=%s %s", a.Fingerprint(), a.CanonicalKey(), b.Fingerprint(), b.CanonicalKey())
	}
	c := b
	c.AuthContext = "userb"
	if a.Fingerprint() == c.Fingerprint() {
		t.Fatal("auth context must affect fingerprint")
	}
	d := b
	d.Params = []string{"a"}
	if b.Fingerprint() == d.Fingerprint() {
		t.Fatal("params must affect fingerprint")
	}
	e := b
	e.VulnClass = "XSS"
	if b.Fingerprint() == e.Fingerprint() {
		t.Fatal("class must affect fingerprint")
	}
}

func TestFindDuplicatesAndChoosePrimary(t *testing.T) {
	groups := FindDuplicates(sampleFindings())
	if len(groups) != 1 {
		t.Fatalf("expected 1 duplicate group, got %d: %+v", len(groups), groups)
	}
	g := groups[0]
	if g.PrimaryID != 2 {
		t.Fatalf("primary should be 2 (confirmed with evidence), got %d", g.PrimaryID)
	}
	if len(g.DuplicateIDs) != 1 || g.DuplicateIDs[0] != 1 {
		t.Fatalf("duplicates = %v", g.DuplicateIDs)
	}
}

func TestReportMissingEvidenceAndBackfill(t *testing.T) {
	store := NewMemoryStore()
	for _, f := range sampleFindings() {
		store.Add(f)
	}
	svc := NewService(store)
	svc.Now = func() time.Time { return time.Date(2026, 12, 30, 0, 0, 0, 0, time.UTC) }

	rep, err := svc.Report(context.Background(), 7)
	if err != nil {
		t.Fatal(err)
	}
	if rep.TotalFindings != 4 || rep.DuplicateCount != 1 || len(rep.DuplicateGroups) != 1 {
		t.Fatalf("unexpected report: %+v", rep)
	}
	// 1,3,4 lack evidence; 2 is complete.
	if len(rep.MissingEvidence) != 3 {
		t.Fatalf("missing evidence = %v", rep.MissingEvidence)
	}
	if len(rep.BackfillCandidates) != 0 {
		// primary 2 already has evidence/http; nothing to backfill onto primary
		t.Fatalf("unexpected backfill candidates: %+v", rep.BackfillCandidates)
	}

	// Make primary 2 missing its report and duplicate 1 has report -> backfill.
	store.Add(FindingItem{ID: 5, TaskID: 7, Route: "https://app.example.test/api/x", VulnClass: "SSRF", AuthContext: "anon", Status: "confirmed", Evidence: "proof", Report: "report body"})
	store.Add(FindingItem{ID: 6, TaskID: 7, Route: "https://app.example.test/api/x", VulnClass: "ssrf", AuthContext: "anonymous", Status: "pending", Severity: "critical"})
	res, err := svc.MergeAndBackfill(context.Background(), 7, false)
	if err != nil {
		t.Fatal(err)
	}
	if res.Groups != 2 {
		t.Fatalf("expected 2 groups, got %+v", res)
	}
	primary5, _ := store.Get(context.Background(), 5)
	if primary5 == nil || primary5.Report != "report body" {
		t.Fatalf("primary report should survive; got %+v", primary5)
	}
	dup6, _ := store.Get(context.Background(), 6)
	if dup6.Status != "duplicate" || dup6.MergedInto != 5 {
		t.Fatalf("duplicate not merged: %+v", dup6)
	}
	dup1, _ := store.Get(context.Background(), 1)
	if dup1.Status != "duplicate" || dup1.MergedInto != 2 {
		t.Fatalf("dup1 not merged: %+v", dup1)
	}
}

func TestMergeDoesNotModifyOnDryRun(t *testing.T) {
	store := NewMemoryStore()
	for _, f := range sampleFindings() {
		store.Add(f)
	}
	svc := NewService(store)
	res, err := svc.MergeAndBackfill(context.Background(), 7, true)
	if err != nil || len(res.MergedDuplicateIDs) != 1 {
		t.Fatalf("dry run result=%+v err=%v", res, err)
	}
	dup, _ := store.Get(context.Background(), 1)
	if dup.Status == "duplicate" {
		t.Fatal("dry run must not mutate store")
	}
}

func TestRetestTrackingAndDue(t *testing.T) {
	store := NewMemoryStore()
	now := time.Date(2026, 12, 30, 0, 0, 0, 0, time.UTC)
	store.Add(FindingItem{ID: 10, TaskID: 1, Route: "/a", VulnClass: "SQLI", AuthContext: "anon", Status: "confirmed", Evidence: "proof", RawHTTPRequest: "GET /a HTTP/1.1\r\n\r\n", RawHTTPResponse: "HTTP/1.1 200 OK\r\n\r\n"})
	store.Add(FindingItem{ID: 11, TaskID: 1, Route: "/b", VulnClass: "XSS", AuthContext: "anon", Status: "confirmed", Evidence: "proof", RawHTTPRequest: "GET /b HTTP/1.1\r\n\r\n", RawHTTPResponse: "HTTP/1.1 200 OK\r\n\r\n"})
	svc := NewService(store)
	svc.Now = func() time.Time { return now }

	if err := svc.RecordRetest(context.Background(), RetestRecord{FindingID: 10, Verdict: "reproduced", Status: "completed", CreatedAt: now.Add(-48 * time.Hour)}); err != nil {
		t.Fatal(err)
	}
	rep, err := svc.Report(context.Background(), 1)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Retests) != 1 || rep.Retests[0].LastVerdict != "reproduced" || rep.Retests[0].Count != 1 {
		t.Fatalf("retests = %+v", rep.Retests)
	}
	// Finding 11 never retested -> due; 10 fresh -> not due.
	if len(rep.RetestDue) != 1 || rep.RetestDue[0] != 11 {
		t.Fatalf("retest due = %v", rep.RetestDue)
	}
	// Advance clock beyond freshness: both due.
	svc.Now = func() time.Time { return now.Add(30 * 24 * time.Hour) }
	rep, _ = svc.Report(context.Background(), 1)
	if len(rep.RetestDue) != 2 {
		t.Fatalf("both should be due now: %v", rep.RetestDue)
	}
	if err := svc.RecordRetest(context.Background(), RetestRecord{FindingID: 0}); err == nil {
		t.Fatal("finding_id=0 must be rejected")
	}
}

func TestModuleRoutesWithMemoryStore(t *testing.T) {
	store := NewMemoryStore()
	for _, f := range sampleFindings() {
		store.Add(f)
	}
	mod := NewModule().WithStore(store)
	if err := mod.Init(context.Background(), kernel.Deps{}); err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	mod.handleReport(rec, httptest.NewRequest("GET", "/api/ext/curation/report?task_id=7", nil))
	if rec.Code != 200 || !bytes.Contains(rec.Body.Bytes(), []byte(`"duplicate_groups"`)) {
		t.Fatalf("report route: %d %s", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	mod.handleDuplicates(rec, httptest.NewRequest("GET", "/api/ext/curation/duplicates?task_id=7", nil))
	if rec.Code != 200 || !bytes.Contains(rec.Body.Bytes(), []byte(`"duplicate_count":1`)) {
		t.Fatalf("duplicates route: %d %s", rec.Code, rec.Body.String())
	}
	body, _ := json.Marshal(map[string]any{"task_id": 7, "dry_run": true})
	rec = httptest.NewRecorder()
	mod.handleMerge(rec, httptest.NewRequest("POST", "/api/ext/curation/merge", bytes.NewReader(body)))
	if rec.Code != 200 || !bytes.Contains(rec.Body.Bytes(), []byte(`"groups":1`)) {
		t.Fatalf("merge route: %d %s", rec.Code, rec.Body.String())
	}
	// Upsert + retest routes. SQL requires the finding row to already exist; the
	// memory fake mirrors that contract.
	store.Add(FindingItem{ID: 20, TaskID: 9, Route: "/z", VulnClass: "SSRF", AuthContext: "anon"})
	item, _ := json.Marshal(FindingItem{ID: 20, TaskID: 9, Route: "/z", VulnClass: "SSRF", AuthContext: "anon", Evidence: "p", RawHTTPRequest: "GET /z HTTP/1.1\r\n\r\n", RawHTTPResponse: "HTTP/1.1 200 OK\r\n\r\n"})
	rec = httptest.NewRecorder()
	mod.handleUpsert(rec, httptest.NewRequest("POST", "/api/ext/curation/findings", bytes.NewReader(item)))
	if rec.Code != 200 || !bytes.Contains(rec.Body.Bytes(), []byte(`"fingerprint"`)) {
		t.Fatalf("upsert route: %d %s", rec.Code, rec.Body.String())
	}
	ret, _ := json.Marshal(RetestRecord{FindingID: 20, Verdict: "fixed"})
	rec = httptest.NewRecorder()
	mod.handleRetest(rec, httptest.NewRequest("POST", "/api/ext/curation/retests", bytes.NewReader(ret)))
	if rec.Code != 200 {
		t.Fatalf("retest route: %d %s", rec.Code, rec.Body.String())
	}
}
