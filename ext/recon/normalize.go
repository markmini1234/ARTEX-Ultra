package recon

import (
	"net"
	"net/url"
	"path"
	"sort"
	"strings"

	"github.com/Autumn-27/artex/ext/recon/tools"
	"golang.org/x/net/publicsuffix"
)

// Normalize canonicalizes and deduplicates tool items into result rows.
func Normalize(target string, items []tools.Item) []NormalizedResult {
	seen := map[string]bool{}
	var out []NormalizedResult
	add := func(r NormalizedResult) {
		key := r.Type + "|" + r.Canonical
		if seen[key] {
			return
		}
		seen[key] = true
		out = append(out, r)
	}
	for _, it := range items {
		switch strings.ToLower(strings.TrimSpace(it.Kind)) {
		case "host", "subdomain", "domain":
			host := NormalizeHost(it.Host)
			if host == "" {
				host = NormalizeHost(it.Value)
			}
			if host == "" {
				continue
			}
			assetType := "subdomain"
			if root, err := publicsuffix.EffectiveTLDPlusOne(host); err == nil {
				if host == root {
					assetType = "root_domain"
				}
			} else if net.ParseIP(host) != nil {
				assetType = "ip"
			}
			data := map[string]any{"asset_type": assetType, "domain": host, "source": it.Source}
			add(NormalizedResult{Type: "asset", Canonical: "host:" + host, Data: data})
		case "url", "endpoint", "service":
			raw := it.URL
			if raw == "" {
				raw = it.Value
			}
			nu, host, p, ok := normalizeURL(raw)
			if !ok {
				continue
			}
			method := strings.ToUpper(strings.TrimSpace(it.Method))
			if method == "" {
				method = "GET"
			}
			data := map[string]any{
				"asset_type": "endpoint", "method": method, "url": nu,
				"host": host, "path": p, "source": it.Source,
			}
			if it.StatusCode > 0 {
				data["status_code"] = it.StatusCode
			}
			if it.Title != "" {
				data["title"] = it.Title
			}
			if len(it.Tech) > 0 {
				data["technologies"] = it.Tech
			}
			if it.Port > 0 {
				data["port"] = it.Port
			}
			for k, v := range it.Extra {
				if _, exists := data[k]; !exists {
					data[k] = v
				}
			}
			add(NormalizedResult{Type: "endpoint", Canonical: method + " " + nu, Data: data})
			// Also record the host as an asset so reactive rules can pick it up.
			if host != "" {
				assetType := "subdomain"
				if root, err := publicsuffix.EffectiveTLDPlusOne(host); err == nil && host == root {
					assetType = "root_domain"
				} else if net.ParseIP(host) != nil {
					assetType = "ip"
				}
				add(NormalizedResult{Type: "asset", Canonical: "host:" + host, Data: map[string]any{
					"asset_type": assetType, "domain": host, "source": it.Source,
				}})
			}
		case "param", "parameter":
			name := strings.TrimSpace(it.Param)
			if name == "" {
				name = strings.TrimSpace(it.Value)
			}
			if name == "" {
				continue
			}
			loc := strings.ToLower(strings.TrimSpace(it.ParamLocation))
			if loc == "" {
				loc = "query"
			}
			rawURL := it.URL
			if rawURL == "" {
				rawURL = target
			}
			nu, host, p, _ := normalizeURL(rawURL)
			ep := strings.ToUpper(it.Method)
			if ep == "" {
				ep = "GET"
			}
			canon := "param:" + loc + ":" + name + ":" + ep + " " + nu
			data := map[string]any{
				"asset_type": "param", "param": name, "location": loc,
				"url": nu, "host": host, "path": p, "method": ep, "source": it.Source,
			}
			add(NormalizedResult{Type: "param", Canonical: canon, Data: data})
		case "finding", "vuln", "vulnerability":
			u := it.URL
			if u == "" {
				u = target
			}
			nu, host, p, _ := normalizeURL(u)
			tmpl := it.Value
			if it.Extra != nil {
				if v, ok := it.Extra["template_id"].(string); ok && v != "" {
					tmpl = v
				}
			}
			if tmpl == "" {
				continue
			}
			data := map[string]any{
				"asset_type": "finding", "template": tmpl, "url": nu, "host": host,
				"path": p, "source": it.Source,
			}
			for k, v := range it.Extra {
				data[k] = v
			}
			add(NormalizedResult{Type: "finding", Canonical: "finding:" + tmpl + ":" + nu, Data: data})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Type != out[j].Type {
			return out[i].Type < out[j].Type
		}
		return out[i].Canonical < out[j].Canonical
	})
	return out
}

// NormalizeHost lower-cases, trims trailing dot and strips scheme/path.
func NormalizeHost(h string) string {
	h = strings.TrimSpace(strings.ToLower(h))
	if strings.Contains(h, "://") {
		if u, err := url.Parse(h); err == nil {
			h = u.Hostname()
		}
	}
	if i := strings.IndexAny(h, "/?"); i >= 0 {
		h = h[:i]
	}
	if host, _, err := net.SplitHostPort(h); err == nil {
		h = host
	}
	h = strings.TrimSuffix(h, ".")
	return h
}

func normalizeURL(raw string) (string, string, string, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", "", "", false
	}
	if !strings.Contains(raw, "://") {
		raw = "http://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "", "", "", false
	}
	u.Scheme = strings.ToLower(u.Scheme)
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return "", "", "", false
	}
	port := u.Port()
	if (u.Scheme == "http" && port == "80") || (u.Scheme == "https" && port == "443") {
		port = ""
	}
	u.Host = host
	if port != "" {
		u.Host = net.JoinHostPort(host, port)
	}
	u.Fragment = ""
	p := u.Path
	if p == "" {
		p = "/"
	} else {
		p = path.Clean("/" + p)
		if strings.HasSuffix(u.Path, "/") && p != "/" {
			p += "/"
		}
	}
	u.Path = p
	if u.RawQuery != "" {
		q, err := url.ParseQuery(u.RawQuery)
		if err == nil {
			u.RawQuery = q.Encode()
		}
	}
	return u.String(), host, p, true
}
