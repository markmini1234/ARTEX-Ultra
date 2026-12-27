package server

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/security/policy"
	"github.com/Autumn-27/artex/traffic"
)

func TestTrafficDTOsPreserveWAFAssessment(t *testing.T) {
	assessment := &policy.WAFAssessment{
		Vendor:       "cloudflare",
		VendorName:   "Cloudflare",
		Confidence:   0.99,
		Interception: policy.WAFInterceptChallenge,
		Signals: []policy.WAFSignal{
			{ID: "waf_intercept_status", Evidence: "HTTP 403 interception response", Weight: 0.15},
		},
		PolicyVersion: policy.WAFPolicyVersion,
	}
	out := trafficDTOs([]traffic.ExchangeMeta{{
		ID: "exchange-1", Host: "example.test", URL: "https://example.test/", Status: 403,
		WAF: assessment,
	}})
	if len(out) != 1 || out[0].WAF == nil || out[0].WAF.Vendor != "cloudflare" {
		t.Fatalf("traffic DTO dropped WAF assessment: %+v", out)
	}
	raw, err := json.Marshal(out[0])
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"vendor_name":"Cloudflare"`) ||
		!strings.Contains(string(raw), `"policy_version":"`+policy.WAFPolicyVersion+`"`) {
		t.Fatalf("WAF assessment missing from API JSON: %s", raw)
	}
}
