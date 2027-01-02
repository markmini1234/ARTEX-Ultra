package policy

import (
	"fmt"
	"net"
	"net/url"
	"strings"
)

// matcher decides whether a host is covered by a set of scope entries. It
// mirrors traffic's egress matcher syntax so operator expectations stay aligned.
type matcher struct {
	allowAll bool
	exact    map[string]bool
	suffixes []string
	nets     []*net.IPNet
}

func parseEntries(entries []string) *matcher {
	m := &matcher{exact: map[string]bool{}}
	for _, raw := range entries {
		for _, item := range splitEntries(raw) {
			norm, kind, err := NormalizeScopeValue(item)
			if err != nil {
				continue
			}
			switch kind {
			case "*":
				m.allowAll = true
			case "cidr":
				if _, n, err := net.ParseCIDR(norm); err == nil {
					m.nets = append(m.nets, n)
				}
			case "suffix":
				m.suffixes = append(m.suffixes, strings.ToLower(norm))
			default:
				m.exact[strings.ToLower(norm)] = true
			}
		}
	}
	return m
}

func splitEntries(raw string) []string {
	return strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == '\n' || r == ';' || r == ' ' || r == '\t'
	})
}

// NormalizeScopeValue validates and canonicalizes one allowlist entry.
// Accepted forms: "*", exact host, ".example.com" / "*.example.com" suffix,
// CIDR, single IP, or a URL (host is extracted).
func NormalizeScopeValue(raw string) (value, kind string, err error) {
	v := strings.TrimSpace(raw)
	if v == "" {
		return "", "", fmt.Errorf("empty scope value")
	}
	if v == "*" {
		return "*", "*", nil
	}
	if strings.Contains(v, "://") {
		u, err := url.Parse(v)
		if err != nil || u.Hostname() == "" {
			return "", "", fmt.Errorf("invalid url scope %q", raw)
		}
		v = u.Hostname()
	}
	// CIDR.
	if strings.Contains(v, "/") {
		_, n, err := net.ParseCIDR(v)
		if err != nil {
			return "", "", fmt.Errorf("invalid CIDR %q: %w", raw, err)
		}
		ones, bits := n.Mask.Size()
		if bits == 32 && ones < 8 {
			return "", "", fmt.Errorf("CIDR %q too broad", raw)
		}
		if bits == 128 && ones < 16 {
			return "", "", fmt.Errorf("CIDR %q too broad", raw)
		}
		return n.String(), "cidr", nil
	}
	if strings.HasPrefix(v, "*.") {
		v = v[1:] // normalize to .suffix
	}
	if strings.HasPrefix(v, ".") {
		host := strings.TrimPrefix(v, ".")
		if !validHostname(host) {
			return "", "", fmt.Errorf("invalid hostname suffix %q", raw)
		}
		return "." + strings.ToLower(host), "suffix", nil
	}
	// Strip a port if present for IPv4/host:port.
	if host, _, splitErr := net.SplitHostPort(v); splitErr == nil {
		v = host
	}
	v = strings.TrimSuffix(strings.TrimSpace(v), ".")
	v = strings.Trim(v, "[]")
	if ip := net.ParseIP(v); ip != nil {
		return ip.String(), "ip", nil
	}
	if !validHostname(v) {
		return "", "", fmt.Errorf("invalid hostname %q", raw)
	}
	return strings.ToLower(v), "host", nil
}

func validHostname(h string) bool {
	if h == "" || len(h) > 253 {
		return false
	}
	labels := strings.Split(strings.ToLower(h), ".")
	if len(labels) < 2 {
		return false
	}
	for _, label := range labels {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, r := range label {
			if !((r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-') {
				return false
			}
		}
	}
	return true
}

// NormalizeHost extracts and canonicalizes a host from a host:port, IP or URL.
// Returns "" when the host is missing or malformed.
func NormalizeHost(raw string) string {
	h := strings.TrimSpace(raw)
	if h == "" {
		return ""
	}
	if strings.Contains(h, "://") {
		u, err := url.Parse(h)
		if err != nil || u.Hostname() == "" {
			return ""
		}
		h = u.Hostname()
	}
	if ip := net.ParseIP(strings.Trim(h, "[]")); ip != nil {
		return ip.String()
	}
	if host, _, err := net.SplitHostPort(h); err == nil {
		h = host
	}
	h = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(h)), ".")
	h = strings.Trim(h, "[]")
	if h == "" || strings.ContainsAny(h, " /\\@?#") {
		return ""
	}
	if ip := net.ParseIP(h); ip != nil {
		return ip.String()
	}
	if !validHostname(h) {
		// Reject single-label names except localhost? Targets are always FQDN/IP;
		// still allow "localhost" so local tool tests work explicitly.
		if h != "localhost" {
			return ""
		}
	}
	return h
}

// Allowed reports whether host matches the matcher.
func (m *matcher) Allowed(host string) bool {
	if m == nil {
		return false
	}
	if m.allowAll {
		return true
	}
	h := NormalizeHost(host)
	if h == "" {
		return false
	}
	if ip := net.ParseIP(h); ip != nil {
		if m.exact[ip.String()] {
			return true
		}
		for _, n := range m.nets {
			if n.Contains(ip) {
				return true
			}
		}
		return false
	}
	if m.exact[h] {
		return true
	}
	for _, suf := range m.suffixes {
		if h == strings.TrimPrefix(suf, ".") || strings.HasSuffix(h, suf) {
			return true
		}
	}
	return false
}
