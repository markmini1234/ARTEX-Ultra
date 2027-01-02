package evidence

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Autumn-27/artex/ext/kernel"
)

type memSettings map[string]string

func (m memSettings) GetSetting(key string) (string, bool, error) { v, ok := m[key]; return v, ok, nil }
func (m memSettings) SetSetting(key, value string) error          { m[key] = value; return nil }

func validFinding() Finding {
	zero := 0
	one := 1
	return Finding{
		ID:                42,
		VulnClass:         "IDOR",
		Name:              "Cross-account invoice read",
		Severity:          "high",
		Summary:           "Account A reads account B invoice",
		RawHTTPRequest:    "GET /api/invoices/2 HTTP/1.1\r\nHost: app.example.test\r\nCookie: session=abc\r\n\r\n",
		RawHTTPResponse:   "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"id\":2,\"amount\":100}",
		Reproduction:      "Login as account A, call GET /api/invoices/2 with A's session.",
		Impact:            "Disclosure of another customer's invoice.",
		IncrementalImpact: "A cannot access invoice 2 through any legitimate UI/API path; attacker only needs a normal account.",
		PoC: &PoCProof{
			Attack:  &PoCRun{Script: "curl ...", ExitCode: &zero, Output: "POC-CONFIRMED"},
			Control: &PoCRun{Script: "curl ... /invoices/1", ExitCode: &one, Output: "own invoice only"},
		},
	}
}

func TestValidateFindingPassesCompleteEvidence(t *testing.T) {
	res := ValidateFinding(validFinding(), Requirements{})
	if !res.Valid || res.Gate != "confirmed" || res.Status != "confirmed" {
		t.Fatalf("expected pass, got %+v", res)
	}
	for _, k := range []string{"raw_http", "reproduction", "impact", "incremental_impact", "poc_attack", "poc_control"} {
		if !res.Checks[k] {
			t.Fatalf("check %s not true: %+v", k, res.Checks)
		}
	}
}

func TestValidateFindingRejectsMissingRawHTTP(t *testing.T) {
	f := validFinding()
	f.RawHTTPRequest = ""
	f.RawHTTPResponse = ""
	res := ValidateFinding(f, Requirements{})
	if res.Valid || res.Gate != "pending" {
		t.Fatalf("expected fail, got %+v", res)
	}
	if res.Checks["raw_http"] {
		t.Fatal("raw_http should be false")
	}
	found := false
	for _, e := range res.Errors {
		if e == "raw_http_request is required" {
			found = true
		}
	}
	if !found {
		t.Fatalf("errors = %v", res.Errors)
	}
}

func TestValidateFindingRejectsPlaceholdersAndMalformedHTTP(t *testing.T) {
	f := validFinding()
	f.RawHTTPResponse = "HTTP/1.1 200 OK\n\n<redacted>"
	res := ValidateFinding(f, Requirements{})
	if res.Valid || res.Checks["raw_http"] {
		t.Fatalf("placeholder/malformed response should fail: %+v", res)
	}
	f = validFinding()
	f.Evidence = "PLACEHOLDER evidence"
	res = ValidateFinding(f, Requirements{})
	if res.Valid {
		t.Fatal("placeholder in evidence must fail")
	}
}

func TestValidateFindingRejectsBadPoCControlAndAttack(t *testing.T) {
	f := validFinding()
	zero := 0
	f.PoC.Control.ExitCode = &zero // control must not exit 0
	if res := ValidateFinding(f, Requirements{}); res.Valid {
		t.Fatal("control exit 0 must fail")
	}
	f = validFinding()
	one := 1
	f.PoC.Attack.ExitCode = &one
	if res := ValidateFinding(f, Requirements{}); res.Valid {
		t.Fatal("attack non-zero exit must fail")
	}
	f = validFinding()
	f.PoC = nil
	if res := ValidateFinding(f, Requirements{}); res.Valid {
		t.Fatal("missing PoC must fail when required")
	}
	// Optional PoC requirement allows a finding without PoC.
	res := ValidateFinding(f, Requirements{
		RequireRawHTTP: true, RequireReproduction: true, RequireImpact: true, RequireIncrementalImpact: true,
	})
	if !res.Valid {
		t.Fatalf("non-PoC requirements should pass: %+v", res)
	}
}

func TestValidateFindingLegacyPoCScriptSplit(t *testing.T) {
	f := validFinding()
	f.PoC = nil
	f.PoCScript = "curl attack\n---CONTROL---\ncurl control"
	res := ValidateFinding(f, DefaultRequirements())
	if !res.Valid {
		t.Fatalf("split PoC script should validate if attack/control present: %+v", res.Errors)
	}
}

func TestEnabledPrecedenceDefaultOff(t *testing.T) {
	if Enabled(memSettings{}, func(string) string { return "" }) {
		t.Fatal("evidence gate must default off")
	}
	if !Enabled(memSettings{"ext.evidence.enabled": "true"}, func(string) string { return "" }) {
		t.Fatal("setting true should enable")
	}
	env := func(k string) string {
		if k == "ARTEX_EXT_EVIDENCE_ENABLED" {
			return "false"
		}
		return ""
	}
	if Enabled(memSettings{"ext.evidence.enabled": "true"}, env) {
		t.Fatal("env false must override setting true")
	}
}

func TestModuleRoutesValidateAndRequirements(t *testing.T) {
	store := NewMemoryStore()
	mod := NewModule().WithStore(store)
	if err := mod.Init(context.Background(), kernel.Deps{Settings: memSettings{}, Events: kernel.NewBus()}); err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(validFinding())
	req := httptest.NewRequest("POST", "/api/ext/evidence/validate", bytes.NewReader(body))
	rec := httptest.NewRecorder()
	mod.handleValidate(rec, req)
	if rec.Code != 200 {
		t.Fatalf("code=%d body=%s", rec.Code, rec.Body.String())
	}
	var out struct {
		Valid     bool `json:"valid"`
		Persisted bool `json:"persisted"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if !out.Valid || !out.Persisted {
		t.Fatalf("unexpected validate response: %s", rec.Body.String())
	}
	rec2, err := store.Latest(context.Background(), 42)
	if err != nil || rec2 == nil || !rec2.Result.Valid {
		t.Fatalf("validation not persisted: %+v %v", rec2, err)
	}

	recReq := httptest.NewRecorder()
	mod.handleRequirements(recReq, httptest.NewRequest("GET", "/api/ext/evidence/requirements", nil))
	if recReq.Code != 200 || !bytes.Contains(recReq.Body.Bytes(), []byte(`"require_raw_http":true`)) {
		t.Fatalf("requirements response: %d %s", recReq.Code, recReq.Body.String())
	}
}

func TestModuleRoutesInvalidJSON(t *testing.T) {
	mod := NewModule().WithStore(NewMemoryStore())
	_ = mod.Init(context.Background(), kernel.Deps{Settings: memSettings{}})
	rec := httptest.NewRecorder()
	mod.handleValidate(rec, httptest.NewRequest("POST", "/api/ext/evidence/validate", bytes.NewReader([]byte("{bad"))))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d", rec.Code)
	}
}
