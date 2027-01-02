package policy

import "testing"

func TestNormalizeScopeValueAndMatcher(t *testing.T) {
	m := parseEntries([]string{"example.com, .corp.example, 10.0.0.0/8, 203.0.113.7, https://api.other.test/x"})
	for _, host := range []string{"example.com", "EXAMPLE.com", "a.corp.example", "corp.example", "10.2.3.4", "10.2.3.4:8080", "203.0.113.7", "api.other.test"} {
		if !m.Allowed(host) {
			t.Errorf("host %q should be allowed", host)
		}
	}
	for _, host := range []string{"evil.com", "evilcorp.example", "11.2.3.4", "203.0.113.8", ""} {
		if m.Allowed(host) {
			t.Errorf("host %q should be denied", host)
		}
	}
	if _, _, err := NormalizeScopeValue("not a host"); err == nil {
		t.Fatal("expected invalid scope error")
	}
	if _, _, err := NormalizeScopeValue("0.0.0.0/0"); err == nil {
		t.Fatal("expected overly broad CIDR rejected")
	}
}

func TestNormalizeHost(t *testing.T) {
	cases := map[string]string{
		"https://Example.COM:8443/path": "example.com",
		"example.com:443":               "example.com",
		"203.0.113.7:8080":              "203.0.113.7",
		"[2001:db8::1]:443":             "2001:db8::1",
		"":                              "",
		"bad host":                      "",
	}
	for in, want := range cases {
		if got := NormalizeHost(in); got != want {
			t.Errorf("NormalizeHost(%q)=%q want %q", in, got, want)
		}
	}
}
