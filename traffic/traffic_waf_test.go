package traffic

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/Autumn-27/artex/security/policy"
	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
)

func TestRecordPersistsPassiveWAFAssessment(t *testing.T) {
	tr, _ := openTraffic(t)
	blocked := newFlow("waf.example", "GET", "/login", nil, []byte("Just a moment..."), func(f *mproxy.Flow) {
		f.Response.StatusCode = http.StatusForbidden
		f.Response.Header.Set("Server", "cloudflare")
		f.Response.Header.Set("Cf-Ray", "abc-SIN")
		f.Response.Header.Set("Cf-Mitigated", "challenge")
	})
	tr.record(blocked)

	rows, total, err := tr.Page(PageQuery{Host: "waf.example", RespMin: -1, RespMax: -1}, 0, 10)
	if err != nil {
		t.Fatal(err)
	}
	if total != 1 || len(rows) != 1 || rows[0].WAF == nil {
		t.Fatalf("WAF assessment missing from traffic page: total=%d rows=%+v", total, rows)
	}
	if rows[0].WAF.Vendor != "cloudflare" || rows[0].WAF.Interception != policy.WAFInterceptChallenge ||
		rows[0].WAF.PolicyVersion != policy.WAFPolicyVersion {
		t.Fatalf("unexpected WAF assessment: %+v", rows[0].WAF)
	}
	toolRows, err := tr.query("waf.example", "", "", 0, 3)
	if err != nil {
		t.Fatal(err)
	}
	if len(toolRows) != 1 || toolRows[0].WAF == nil || toolRows[0].WAF.Vendor != "cloudflare" {
		t.Fatalf("traffic_search path dropped WAF assessment: %+v", toolRows)
	}

	var raw string
	if err := tr.DB().QueryRow(`SELECT assessment FROM exchange_waf WHERE exchange_id=?`, rows[0].ID).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	var stored policy.WAFAssessment
	if err := json.Unmarshal([]byte(raw), &stored); err != nil {
		t.Fatal(err)
	}
	if stored.Vendor != "cloudflare" || len(stored.Signals) == 0 {
		t.Fatalf("stored assessment is incomplete: %+v", stored)
	}

	ordinary := newFlow("ordinary.example", "GET", "/private", nil, []byte(`{"error":"forbidden"}`), func(f *mproxy.Flow) {
		f.Response.StatusCode = http.StatusForbidden
		f.Response.Header.Set("Server", "nginx")
	})
	tr.record(ordinary)
	rows, total, err = tr.Page(PageQuery{Host: "ordinary.example", RespMin: -1, RespMax: -1}, 0, 10)
	if err != nil {
		t.Fatal(err)
	}
	if total != 1 || len(rows) != 1 || rows[0].WAF != nil {
		t.Fatalf("ordinary 403 was classified as WAF: total=%d rows=%+v", total, rows)
	}

	if _, err := tr.DeleteHost("waf.example"); err != nil {
		t.Fatal(err)
	}
	var remaining int
	if err := tr.DB().QueryRow(`SELECT count(*) FROM exchange_waf`).Scan(&remaining); err != nil {
		t.Fatal(err)
	}
	if remaining != 0 {
		t.Fatalf("exchange_waf has %d rows after deleting the traffic", remaining)
	}
}
