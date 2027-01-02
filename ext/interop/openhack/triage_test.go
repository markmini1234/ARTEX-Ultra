package openhack

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestLoadAndTriageFixture(t *testing.T) {
	ds, err := LoadPaths("testdata/hostinger")
	if err != nil {
		t.Fatalf("LoadPaths: %v", err)
	}
	if len(ds.Engagements) != 1 {
		t.Fatalf("engagements = %d, want 1", len(ds.Engagements))
	}
	eng := ds.Engagements[0]
	if eng.Info.Name != "OH-pente-hostinger" {
		t.Fatalf("engagement name = %q", eng.Info.Name)
	}
	// Corrupt run is skipped with a warning; both valid runs load.
	if len(eng.Runs) != 2 {
		t.Fatalf("runs = %d, want 2 (corrupt tolerated)", len(eng.Runs))
	}
	if len(ds.Warnings) == 0 {
		t.Fatal("expected warning for corrupt run")
	}
	// Optional artifacts for run-a.
	var runA *Run
	for _, r := range eng.Runs {
		if r.Name == "run-a" {
			runA = r
		}
	}
	if runA == nil {
		t.Fatal("run-a not loaded")
	}
	if runA.Artifacts.GraphNodes != 5 || runA.Artifacts.GraphEdges != 3 || runA.Artifacts.GraphAssets != 4 {
		t.Fatalf("graph artifacts = %+v", runA.Artifacts)
	}
	if runA.Artifacts.EventsCount != 8 {
		t.Fatalf("events count = %d, want 8", runA.Artifacts.EventsCount)
	}
	if runA.Artifacts.ReportMD == "" || runA.Artifacts.RoutesMD == "" {
		t.Fatal("report.md/routes.md not loaded")
	}

	report := Triage(ds)
	if report.Totals.Total != 7 {
		t.Fatalf("total occurrences = %d, want 7: %+v", report.Totals.Total, report.Totals)
	}
	if report.Totals.Valid != 1 || report.Totals.WeakEvidence != 2 ||
		report.Totals.Rejected != 1 || report.Totals.Unproven != 1 || report.Totals.Duplicate != 2 {
		t.Fatalf("status counts = %+v", report.Totals)
	}
	es := report.Engagements[0]
	if es.Unique != 5 || es.Duplicates != 2 {
		t.Fatalf("unique=%d duplicates=%d, want 5/2", es.Unique, es.Duplicates)
	}

	byKey := map[string]TriagedFinding{}
	for _, f := range es.Findings {
		byKey[f.Key] = f
	}
	// run-a F002 is the canonical valid finding; run-b F102 is duplicate.
	canonical := byKey[eng.Key+"/run-a/findings/F002"]
	if canonical.Status != StatusValid || !canonical.Evidence.Complete || canonical.Evidence.Score != 6 {
		t.Fatalf("canonical F002 = status=%s complete=%v score=%d issues=%v",
			canonical.Status, canonical.Evidence.Complete, canonical.Evidence.Score, canonical.Evidence.Issues)
	}
	if canonical.DuplicateCount != 1 || len(canonical.Runs) != 2 {
		t.Fatalf("canonical duplicate metadata = count=%d runs=%v", canonical.DuplicateCount, canonical.Runs)
	}
	dup := byKey[eng.Key+"/run-b/findings/F102"]
	if dup.Status != StatusDuplicate || dup.DuplicateOf != canonical.Key {
		t.Fatalf("duplicate F102 = %+v", dup)
	}
	// Weak with placeholder.
	weak := byKey[eng.Key+"/run-b/findings/F103"]
	if weak.Status != StatusWeakEvidence || weak.Evidence.Complete || weak.Evidence.PlaceholderFree {
		t.Fatalf("weak F103 = status=%s evidence=%+v", weak.Status, weak.Evidence)
	}
	if len(weak.Evidence.Placeholders) == 0 || !strings.Contains(strings.Join(weak.Evidence.Placeholders, ","), "PLACEHOLDER") {
		t.Fatalf("placeholder not detected: %v", weak.Evidence.Placeholders)
	}
	// Weak because PoC is missing despite clean raw evidence.
	weak2 := byKey[eng.Key+"/run-b/findings/F104"]
	if weak2.Status != StatusWeakEvidence || weak2.Evidence.PoC || weak2.NormalizedSeverity != "high" {
		t.Fatalf("weak F104 = status=%s ev=%+v", weak2.Status, weak2.Evidence)
	}
	// Rejected and unproven mappings.
	rej := byKey[eng.Key+"/run-b/rejected/F200"]
	if rej.Status != StatusRejected {
		t.Fatalf("rejected F200 status = %s", rej.Status)
	}
	// F101 (run-b unproven) dedupes with run-a F001 unproven; canonical is run-a.
	unproven := byKey[eng.Key+"/run-a/unproven/F001"]
	if unproven.Status != StatusUnproven {
		t.Fatalf("unproven F001 status = %s", unproven.Status)
	}
	unprovenDup := byKey[eng.Key+"/run-b/unproven/F101"]
	if unprovenDup.Status != StatusDuplicate || unprovenDup.DuplicateOf != unproven.Key {
		t.Fatalf("unproven duplicate F101 = %+v", unprovenDup)
	}

	md := report.RenderMarkdown()
	for _, want := range []string{"OpenHack Triage Report", "OH-pente-hostinger", "Top deduped findings"} {
		if !strings.Contains(md, want) {
			t.Fatalf("markdown missing %q", want)
		}
	}
	scan := SummarizeDataset(ds)
	if scan.Totals["engagements"] != 1 || scan.Totals["runs"] != 2 {
		t.Fatalf("scan totals = %+v", scan.Totals)
	}
}

func TestNormalizationAndFingerprint(t *testing.T) {
	cases := map[string]string{
		"Critical": "critical", "moderate": "medium", "Informational": "info", "": "low", "weird": "low",
	}
	for in, want := range cases {
		if got := NormalizeSeverity(in); got != want {
			t.Errorf("NormalizeSeverity(%q) = %q, want %q", in, got, want)
		}
	}
	if got := ArtexSeverity("informational"); got != "low" {
		t.Errorf("ArtexSeverity(info) = %q", got)
	}
	if got := NormalizeVulnClass("  SQL Injection (CWE-89)!! "); got != "sql injection" {
		t.Errorf("NormalizeVulnClass = %q", got)
	}
	if got := NormalizeEndpoint("HTTPS://Example.COM:443/a/b/?x=1#frag"); got != "https://example.com/a/b?x=1" {
		t.Errorf("NormalizeEndpoint = %q", got)
	}
	a := Fingerprint("eng", "https://example.com/a", "sql injection")
	b := Fingerprint("eng", "https://example.com/a", "sql injection")
	c := Fingerprint("eng", "https://example.com/b", "sql injection")
	if a != b || a == c || !strings.HasPrefix(a, "sha256:") {
		t.Fatalf("fingerprint mismatch: %q %q %q", a, b, c)
	}
	if got := Slug("OH-pente Hostinger / 2026"); got != "oh-pente-hostinger-2026" {
		t.Errorf("Slug = %q", got)
	}
	info := EngagementInfo{ID: "abc", Name: "OH-pente-hostinger"}
	if got := CompanyNKey("", info); got != "openhack-oh-pente-hostinger" {
		t.Errorf("CompanyNKey default = %q", got)
	}
	if got := CompanyNKey("h1", info); got != "h1-oh-pente-hostinger" {
		t.Errorf("CompanyNKey h1 = %q", got)
	}
}

func TestDryRunImportPlan(t *testing.T) {
	ds, err := LoadPaths("testdata/hostinger")
	if err != nil {
		t.Fatalf("LoadPaths: %v", err)
	}
	res, err := ImportDataset(context.Background(), nil, ds, ImportOptions{
		CompanyPrefix: "openhack",
		DryRun:        true,
		Now:           time.Date(2026, 12, 30, 3, 0, 0, 0, time.UTC),
	})
	if err != nil {
		t.Fatalf("dry-run: %v", err)
	}
	if !res.DryRun || len(res.Engagements) != 1 {
		t.Fatalf("dry-run result = %+v", res)
	}
	e := res.Engagements[0]
	if e.UniqueFindings != 5 || e.FindingsImported != 5 || e.Duplicates != 2 || e.RecordsStored != 7 {
		t.Fatalf("dry-run engagement = %+v", e)
	}
	if e.FindingsValid != 1 || e.FindingsWeak != 2 || e.FindingsRejected != 1 || e.FindingsUnproven != 1 {
		t.Fatalf("dry-run status counts = %+v", e)
	}
	if e.ScopeRulesAdded != 2 { // hostinger.com dedupes *.hostinger.com
		t.Fatalf("scope rules = %d, want 2", e.ScopeRulesAdded)
	}
	if e.CompanyNKey != "openhack-oh-pente-hostinger" {
		t.Fatalf("company nkey = %q", e.CompanyNKey)
	}
}

func TestAssessEvidenceRejectsPlaceholdersAndIncomplete(t *testing.T) {
	f := RawFinding{
		Title: "SQLi", Steps: []string{"send request"},
		RequestEvidence:  "GET /?id=1 HTTP/1.1\nHost: x",
		ResponseEvidence: "HTTP/1.1 200 OK\n\n<id>",
		Impact:           "data leak",
		PoC:              PoCInfo{Present: true, Status: "proven", Script: "print('POC-CONFIRMED')"},
	}
	ev := AssessEvidence(f)
	if ev.Complete || ev.PlaceholderFree {
		t.Fatalf("expected placeholder failure, got %+v", ev)
	}
	f.ResponseEvidence = "HTTP/1.1 200 OK\n\nok"
	ev = AssessEvidence(f)
	if !ev.Complete || ev.Score != 6 {
		t.Fatalf("expected complete evidence, got %+v", ev)
	}
	f.Steps = nil
	if AssessEvidence(f).Complete {
		t.Fatal("missing steps should be incomplete")
	}
}
