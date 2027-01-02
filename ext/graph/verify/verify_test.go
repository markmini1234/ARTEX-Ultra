package verify

import (
	"context"
	"strings"
	"testing"
	"time"
)

type memSettings map[string]string

func (m memSettings) GetSetting(key string) (string, bool, error) {
	v, ok := m[key]
	return v, ok, nil
}

func sampleValidFinding() FindingEvidence {
	return FindingEvidence{
		ID: 1, VulnClass: "authz", Title: "IDOR", Status: FindingStatusConfirmed,
		RawHTTPRequest:  "GET /api/orders/2 HTTP/1.1\r\nHost: app.example.com\r\n\r\n",
		RawHTTPResponse: "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"id\":2,\"owner\":\"B\"}",
		Impact:          "Account A can read account B private order data (cross-tenant read)",
		PoCAttack:       "python3 poc.py attack --account A --id 2",
		PoCControl:      "python3 poc.py control --account B --id 2",
		PoCAttackRuns:   2, PoCControlRuns: 2,
		ReproductionSteps: "1. login as A 2. GET /api/orders/2 3. observe B's data",
	}
}

func TestBuildMatrixAccountsAndHits(t *testing.T) {
	classes := []WeaknessClass{{Key: "authz", Label: "Authz"}, {Key: "xss", Label: "XSS"}}
	surfaces := []Surface{
		{Key: "asset:1", Kind: "asset", Label: "app", AssetID: 1},
		{Key: "route:GET:/x", Kind: "route", Method: "GET", Path: "/x"},
		{Key: "asset:1", Kind: "asset", Label: "dup"},
	}
	in := &CoverageInput{
		TaskID:   9,
		Accounts: []string{"A", "B"},
		Classes:  classes,
		Surfaces: surfaces,
		Hits: []CoverageHit{
			{SurfaceKey: "asset:1", ClassKey: "authz", Account: "A", NodeID: 10},
			{SurfaceKey: "route:GET:/x", ClassKey: "xss", Account: "*", FindingID: 20},
		},
	}
	m := BuildMatrix(in, DefaultCoveragePolicy())
	if len(m.Accounts) != 2 || len(m.Surfaces) != 2 || len(m.Classes) != 2 {
		t.Fatalf("matrix shape wrong: %+v", m)
	}
	if len(m.Cells) != 2*2*2 {
		t.Fatalf("expected 8 cells, got %d", len(m.Cells))
	}
	covered := map[CellKey]bool{}
	for _, c := range m.Cells {
		covered[c.CellKey] = c.Covered
	}
	if !covered[CellKey{"asset:1", "authz", "A"}] || covered[CellKey{"asset:1", "authz", "B"}] {
		t.Fatal("account A hit should not cover account B")
	}
	if !covered[CellKey{"route:GET:/x", "xss", "A"}] || !covered[CellKey{"route:GET:/x", "xss", "B"}] {
		t.Fatal("wildcard hit should cover both accounts")
	}
}

func TestEvaluateCoverageSatisfiedAndBlocks(t *testing.T) {
	classes := []WeaknessClass{{Key: "authz", Label: "Authz"}}
	surfaces := []Surface{{Key: "asset:1", Kind: "asset", Label: "app", AssetID: 1}}
	policy := CoveragePolicy{RequireCoverage: true, RequireFullCoverage: true, RequireAccounts: []string{"A", "B"}}
	ev := EvidencePolicy{RequireFindingsEvidence: true}

	// Partial coverage (only A covered) blocks.
	in := &CoverageInput{
		TaskID: 1, Classes: classes, Surfaces: surfaces,
		Hits: []CoverageHit{{SurfaceKey: "asset:1", ClassKey: "authz", Account: "A", NodeID: 1}},
	}
	res := Evaluate(in, policy, ev)
	if res.Allowed || !res.Blocked || res.CoverageSatisfied {
		t.Fatalf("partial coverage must block: %+v", res)
	}
	if res.CoveredCells != 1 || res.TotalCells != 2 || len(res.Missing) != 1 || res.Missing[0].Account != "B" {
		t.Fatalf("num= %+v", res)
	}
	// Both accounts covered passes.
	in.Hits = append(in.Hits, CoverageHit{SurfaceKey: "asset:1", ClassKey: "authz", Account: "B", NodeID: 2})
	res = Evaluate(in, policy, ev)
	if !res.Allowed || res.Blocked || !res.CoverageSatisfied || res.CoveragePct != 100 {
		t.Fatalf("full coverage should pass: %+v", res)
	}
	// Empty matrix blocks by default but AllowEmptyMatrix allows.
	empty := Evaluate(&CoverageInput{TaskID: 1, Classes: classes}, policy, ev)
	if empty.Allowed {
		t.Fatal("empty matrix must block by default")
	}
	policyAllowEmpty := policy
	policyAllowEmpty.AllowEmptyMatrix = true
	policyAllowEmpty.RequireCoverage = false
	if res := Evaluate(&CoverageInput{TaskID: 1}, policyAllowEmpty, ev); !res.Allowed {
		t.Fatal("AllowEmptyMatrix + RequireCoverage=false should allow")
	}
	// Threshold mode.
	thr := CoveragePolicy{RequireCoverage: true, RequireFullCoverage: false, MinCoveragePct: 50, RequireAccounts: []string{"A", "B"}}
	partial := &CoverageInput{TaskID: 1, Classes: classes, Surfaces: surfaces,
		Hits: []CoverageHit{{SurfaceKey: "asset:1", ClassKey: "authz", Account: "A", NodeID: 1}}}
	if res := Evaluate(partial, thr, ev); !res.Allowed {
		t.Fatalf("50%% threshold should pass partial: %+v", res)
	}
}

func TestEvaluateIndependentValidatorOverride(t *testing.T) {
	classes := []WeaknessClass{{Key: "authz", Label: "Authz"}}
	policy := CoveragePolicy{RequireCoverage: true, RequireFullCoverage: true, RequireAccounts: []string{"A", "B"}}
	in := &CoverageInput{TaskID: 5, Classes: classes, Surfaces: []Surface{{Key: "asset:1", Kind: "asset"}}}
	// Independent named validator overrides incomplete coverage.
	in.Approval = &Approval{Approved: true, Independent: true, Validator: "operator#1", Reason: "manual review"}
	res := Evaluate(in, policy, EvidencePolicy{RequireFindingsEvidence: true})
	if !res.Allowed || !strings.Contains(res.Reason, "operator#1") {
		t.Fatalf("independent approval should allow: %+v", res)
	}
	// Worker/planner/not-independent approvals do NOT override.
	for _, a := range []*Approval{
		{Approved: true, Independent: true, Validator: "worker"},
		{Approved: true, Independent: true, Validator: "planner"},
		{Approved: true, Independent: false, Validator: "auditor"},
		{Approved: false, Independent: true, Validator: "auditor"},
	} {
		in.Approval = a
		if res := Evaluate(in, policy, EvidencePolicy{RequireFindingsEvidence: true}); res.Allowed {
			t.Fatalf("approval %+v must not override", a)
		}
	}
}

func TestEvidenceValidatorStrictAndAllowConfig(t *testing.T) {
	p := DefaultEvidencePolicy()
	f := sampleValidFinding()
	if v := EvaluateFinding(f, p); !v.OK || v.EffectiveStatus != FindingStatusConfirmed {
		t.Fatalf("valid finding rejected: %+v", v)
	}
	cases := []struct {
		name   string
		mutate func(*FindingEvidence)
		field  string
	}{
		{"missing request", func(f *FindingEvidence) { f.RawHTTPRequest = "" }, "raw_http"},
		{"missing response", func(f *FindingEvidence) { f.RawHTTPResponse = "" }, "raw_http"},
		{"malformed request", func(f *FindingEvidence) { f.RawHTTPRequest = "GET /" }, "raw_http"},
		{"missing impact", func(f *FindingEvidence) { f.Impact = ""; f.Evidence = "" }, "impact"},
		{"short impact", func(f *FindingEvidence) { f.Impact = "x" }, "impact"},
		{"missing attack", func(f *FindingEvidence) { f.PoCAttack = ""; f.PoCScript = "" }, "poc_attack"},
		{"missing control", func(f *FindingEvidence) { f.PoCControl = "" }, "poc_control"},
		{"single run attack", func(f *FindingEvidence) { f.PoCAttackRuns = 1 }, "poc_attack_runs"},
		{"single run control", func(f *FindingEvidence) { f.PoCControlRuns = 1 }, "poc_control_runs"},
		{"missing repro", func(f *FindingEvidence) { f.ReproductionSteps = ""; f.PoCScript = "" }, "reproduction_steps"},
		{"placeholder", func(f *FindingEvidence) { f.RawHTTPRequest = "GET <id> HTTP/1.1\r\n" }, "raw_http_request"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f2 := sampleValidFinding()
			tc.mutate(&f2)
			v := EvaluateFinding(f2, p)
			if v.OK || v.EffectiveStatus != FindingStatusPending {
				t.Fatalf("expected downgrade to pending: %+v", v)
			}
			found := false
			for _, m := range v.Missing {
				if m == tc.field {
					found = true
				}
			}
			if !found {
				t.Fatalf("missing field %q not reported: %v", tc.field, v.Missing)
			}
		})
	}
	// Allow config: non-HTTP class exempt from raw HTTP/PoC/control/double run.
	pAllow := DefaultEvidencePolicy()
	pAllow.AllowClassesWithoutRawHTTP = []string{"logic"}
	pAllow.AllowClassesWithoutPoC = []string{"logic"}
	pAllow.AllowClassesWithoutControl = []string{"logic"}
	pAllow.AllowClassesWithoutDoubleRun = []string{"logic"}
	f2 := FindingEvidence{ID: 2, VulnClass: "logic", Status: FindingStatusConfirmed, Impact: "coupon can be replayed for unlimited discount", Evidence: "race condition replay proof", ReproductionSteps: "1. replay request twice"}
	if v := EvaluateFinding(f2, pAllow); !v.OK {
		t.Fatalf("allow config should exempt logic class: %+v", v)
	}
	// GateFindingStatus reports downgrade.
	eff, v := GateFindingStatus(sampleValidFinding(), FindingStatusConfirmed, p)
	if !v.OK || eff != FindingStatusConfirmed {
		t.Fatalf("valid gate status: %s %+v", eff, v)
	}
	f3 := sampleValidFinding()
	f3.PoCControl = ""
	eff, v = GateFindingStatus(f3, FindingStatusConfirmed, p)
	if v.OK || eff != FindingStatusPending {
		t.Fatalf("invalid confirmed should downgrade: %s %+v", eff, v)
	}
}

func TestEvaluateBlocksInvalidConfirmedFinding(t *testing.T) {
	classes := []WeaknessClass{{Key: "authz", Label: "Authz"}}
	surfaces := []Surface{{Key: "asset:1", Kind: "asset"}}
	cov := CoveragePolicy{RequireCoverage: true, RequireFullCoverage: true, RequireAccounts: []string{"A", "B"}}
	hits := []CoverageHit{
		{SurfaceKey: "asset:1", ClassKey: "authz", Account: "A", NodeID: 1},
		{SurfaceKey: "asset:1", ClassKey: "authz", Account: "B", NodeID: 2},
	}
	bad := FindingEvidence{ID: 7, Status: FindingStatusConfirmed, VulnClass: "authz", Summary: "no evidence"}
	res := Evaluate(&CoverageInput{TaskID: 1, Classes: classes, Surfaces: surfaces, Hits: hits, Findings: []FindingEvidence{bad}}, cov, DefaultEvidencePolicy())
	if res.Allowed || len(res.InvalidConfirmed) != 1 || res.InvalidConfirmed[0] != 7 {
		t.Fatalf("invalid confirmed finding must block: %+v", res)
	}
	// Pending finding without evidence does not block completion.
	bad.Status = FindingStatusPending
	res = Evaluate(&CoverageInput{TaskID: 1, Classes: classes, Surfaces: surfaces, Hits: hits, Findings: []FindingEvidence{bad}}, cov, DefaultEvidencePolicy())
	if !res.Allowed || len(res.InvalidConfirmed) != 0 {
		t.Fatalf("pending finding must not block: %+v", res)
	}
	// Valid confirmed finding passes.
	good := sampleValidFinding()
	res = Evaluate(&CoverageInput{TaskID: 1, Classes: classes, Surfaces: surfaces, Hits: hits, Findings: []FindingEvidence{good}}, cov, DefaultEvidencePolicy())
	if !res.Allowed || len(res.Findings) != 1 || !res.Findings[0].OK {
		t.Fatalf("valid finding should pass: %+v", res)
	}
}

func TestGateFeatureFlagDefaultOff(t *testing.T) {
	g := NewGate(nil, memSettings{}, func(string) string { return "" })
	if g.Enabled() {
		t.Fatal("gate must default off")
	}
	on := NewGate(nil, memSettings{"ext.graph.verify.enabled": "true"}, func(string) string { return "" })
	if !on.Enabled() {
		t.Fatal("setting should enable gate")
	}
	envOff := NewGate(nil, memSettings{"ext.graph.verify.enabled": "true"}, func(k string) string {
		if k == "ARTEX_EXT_GRAPH_VERIFY_ENABLED" {
			return "false"
		}
		return ""
	})
	if envOff.Enabled() {
		t.Fatal("env false must override setting true")
	}
	envOn := NewGate(nil, memSettings{}, func(k string) string {
		if k == "ARTEX_EXT_GRAPH_VERIFY_ENABLED" {
			return "on"
		}
		return ""
	})
	if !envOn.Enabled() {
		t.Fatal("env on should enable gate")
	}
	// Global helper is a no-op when no gate installed.
	SetDefaultGate(nil)
	res, err := CheckCompletion(context.Background(), 1, 1)
	if err != nil || !res.Allowed || !res.Skipped {
		t.Fatalf("no gate should allow+skip: %+v err=%v", res, err)
	}
	// Disabled gate installed still allows+skips (feature flag default off).
	SetDefaultGate(NewGate(nil, memSettings{}, func(string) string { return "" }))
	defer SetDefaultGate(nil)
	res, err = CheckCompletion(context.Background(), 1, 1)
	if err != nil || !res.Allowed || !res.Skipped {
		t.Fatalf("disabled gate should allow+skip: %+v err=%v", res, err)
	}
	if err := CompletionGateFunc(1, 1)(context.Background()); err != nil {
		t.Fatalf("disabled gate closure should be nil: %v", err)
	}
	if got := ParseAccounts(" b, A,a , "); len(got) != 2 || got[0] != "A" || got[1] != "B" {
		t.Fatalf("ParseAccounts: %v", got)
	}
	if got := ParseIntSetting("42", 7); got != 42 {
		t.Fatalf("ParseIntSetting: %d", got)
	}
	if got := ParseIntSetting("bad", 7); got != 7 {
		t.Fatalf("ParseIntSetting default: %d", got)
	}
	// Result summary reason fallback.
	r := Result{Allowed: false, CoveragePct: 50, CoveredCells: 1, TotalCells: 2, Missing: []CellKey{{Account: "B"}}}
	if !strings.Contains(r.SummaryReason(), "coverage 50.0%") {
		t.Fatalf("unexpected summary: %s", r.SummaryReason())
	}
	_ = time.Now()
}
