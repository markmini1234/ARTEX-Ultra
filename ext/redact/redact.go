// Package redact implements configurable secret redaction for transcripts,
// artifacts, notifications and exports. It is deliberately dependency-free so
// hooks can call it from anywhere; settings and the HTTP test endpoint are
// wired through ext/kernel in module.go.
package redact

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"regexp"
	"strings"

	"github.com/Autumn-27/artex/ext/kernel"
)

const DefaultReplacement = "[REDACTED]"

// Rule is one configurable redaction pattern. Replacement uses Go regexp
// expand syntax (e.g. "${1}[REDACTED]") and defaults to the config replacement.
type Rule struct {
	Name        string `json:"name"`
	Pattern     string `json:"pattern"`
	Replacement string `json:"replacement,omitempty"`
	Category    string `json:"category,omitempty"`
}

// Config controls redaction. Rules are appended to the built-in patterns unless
// DisableBuiltins is set.
type Config struct {
	Enabled           bool     `json:"enabled"`
	Replacement       string   `json:"replacement,omitempty"`
	Rules             []Rule   `json:"rules,omitempty"`
	DisableBuiltins   bool     `json:"disable_builtins,omitempty"`
	Allowlist         []string `json:"allowlist,omitempty"`
	AllowlistPatterns []string `json:"allowlist_patterns,omitempty"`
}

// Match describes one redacted span.
type Match struct {
	Rule        string `json:"rule"`
	Category    string `json:"category,omitempty"`
	Start       int    `json:"start"`
	End         int    `json:"end"`
	Replacement string `json:"replacement"`
}

// BuiltinRules returns fresh copies of the default secret patterns.
func BuiltinRules() []Rule {
	return []Rule{
		{Name: "private_key_block", Category: "key", Pattern: `(?s)-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----`},
		{Name: "aws_access_key", Category: "key", Pattern: `\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`},
		{Name: "jwt", Category: "token", Pattern: `\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b`},
		{Name: "bearer_token", Category: "token", Pattern: `(?i)\b(bearer\s+)([A-Za-z0-9._~+/=-]{8,})`, Replacement: "${1}[REDACTED]"},
		{Name: "auth_header", Category: "header", Pattern: `(?im)^(authorization|proxy-authorization|x-api-key|x-auth-token)(\s*:\s*)([^\r\n]+)`, Replacement: "${1}${2}[REDACTED]"},
		{Name: "cookie_header", Category: "cookie", Pattern: `(?im)^(cookie|set-cookie)(\s*:\s*)([^\r\n]+)`, Replacement: "${1}${2}[REDACTED]"},
		{Name: "url_userinfo", Category: "password", Pattern: `(?i)(https?://)([^/\s:@]+):([^/\s@]+)@`, Replacement: "${1}${2}:[REDACTED]@"},
		{Name: "query_secret", Category: "token", Pattern: `(?i)([?&](?:access_token|refresh_token|token|api[_-]?key|apikey|key|secret|sig|signature|auth|password)=)([^&#\s"']{3,})`, Replacement: "${1}[REDACTED]"},
		{Name: "key_value_secret", Category: "secret", Pattern: `(?i)(["']?(?:password|passwd|pwd|passphrase|secret|client_secret|api[_-]?key|apikey|access_token|refresh_token|id_token|token|session[_-]?id)["']?\s*[:=]\s*["']?)([^"'\s&,;}\r\n]{3,})`, Replacement: "${1}[REDACTED]"},
	}
}

// Redactor is a compiled, concurrency-safe redaction engine.
type Redactor struct {
	cfg         Config
	rules       []compiledRule
	allowLit    []string
	allowRe     []*regexp.Regexp
	replacement string
	enabled     bool
}

type compiledRule struct {
	rule Rule
	re   *regexp.Regexp
	repl string
}

// New compiles cfg. Invalid custom patterns return an error.
func New(cfg Config) (*Redactor, error) {
	r := &Redactor{cfg: cfg, enabled: cfg.Enabled}
	r.replacement = strings.TrimSpace(cfg.Replacement)
	if r.replacement == "" {
		r.replacement = DefaultReplacement
	}
	rules := []Rule{}
	if !cfg.DisableBuiltins {
		rules = append(rules, BuiltinRules()...)
	}
	rules = append(rules, cfg.Rules...)
	for _, rule := range rules {
		if strings.TrimSpace(rule.Pattern) == "" {
			continue
		}
		re, err := regexp.Compile(rule.Pattern)
		if err != nil {
			return nil, fmt.Errorf("redact: invalid rule %q: %w", rule.Name, err)
		}
		repl := rule.Replacement
		if repl == "" {
			repl = r.replacement
		}
		// Skip overlapping duplicate names only if identical pattern.
		r.rules = append(r.rules, compiledRule{rule: rule, re: re, repl: repl})
	}
	for _, lit := range cfg.Allowlist {
		if lit = strings.TrimSpace(lit); lit != "" {
			r.allowLit = append(r.allowLit, lit)
		}
	}
	for _, pat := range cfg.AllowlistPatterns {
		if strings.TrimSpace(pat) == "" {
			continue
		}
		re, err := regexp.Compile(pat)
		if err != nil {
			return nil, fmt.Errorf("redact: invalid allowlist pattern %q: %w", pat, err)
		}
		r.allowRe = append(r.allowRe, re)
	}
	return r, nil
}

func (r *Redactor) Enabled() bool { return r != nil && r.enabled }
func (r *Redactor) Config() Config {
	if r == nil {
		return Config{}
	}
	return r.cfg
}

func (r *Redactor) allowed(text string) bool {
	for _, lit := range r.allowLit {
		if text == lit || strings.Contains(text, lit) {
			return true
		}
	}
	for _, re := range r.allowRe {
		if re.MatchString(text) {
			return true
		}
	}
	return false
}

// Redact masks all sensitive spans in text and returns the redacted string and
// the matches that were applied.
func (r *Redactor) Redact(text string) (string, []Match) {
	if r == nil || text == "" || len(r.rules) == 0 {
		return text, nil
	}
	type span struct {
		start, end  int
		replacement string
		match       Match
	}
	var spans []span
	for _, rule := range r.rules {
		locs := rule.re.FindAllStringSubmatchIndex(text, -1)
		for _, loc := range locs {
			if len(loc) < 2 {
				continue
			}
			start, end := loc[0], loc[1]
			if start < 0 || end > len(text) || end <= start {
				continue
			}
			orig := text[start:end]
			if r.allowed(orig) {
				continue
			}
			expanded := string(rule.re.ExpandString(nil, rule.repl, text, loc))
			// Bench: a replacement over the whole text isn't needed; ExpandString
			// gives exactly the replacement for this submatch.
			spans = append(spans, span{
				start: start, end: end, replacement: expanded,
				match: Match{Rule: rule.rule.Name, Category: rule.rule.Category, Start: start, End: end, Replacement: expanded},
			})
		}
	}
	if len(spans) == 0 {
		return text, nil
	}
	// Resolve overlaps: earliest start wins, then longest span. This keeps output
	// deterministic so a narrow rule cannot corrupt a wider one.
	sortSpans := func() {
		for i := 1; i < len(spans); i++ {
			for j := i; j > 0; j-- {
				a, b := spans[j-1], spans[j]
				if a.start < b.start || (a.start == b.start && a.end >= b.end) {
					break
				}
				spans[j-1], spans[j] = spans[j], spans[j-1]
			}
		}
	}
	sortSpans()
	var b strings.Builder
	var matches []Match
	cursor := 0
	lastEnd := -1
	for _, sp := range spans {
		if sp.start < cursor || sp.start == lastEnd {
			continue
		}
		if sp.end <= cursor {
			continue
		}
		b.WriteString(text[cursor:sp.start])
		b.WriteString(sp.replacement)
		cursor = sp.end
		lastEnd = sp.start
		m := sp.match
		m.Start = sp.start
		m.End = sp.end
		matches = append(matches, m)
	}
	b.WriteString(text[cursor:])
	return b.String(), matches
}

// RedactString is a convenience wrapper returning only the redacted text.
func (r *Redactor) RedactString(text string) string {
	out, _ := r.Redact(text)
	return out
}

// RedactBytes redacts a text blob.
func (r *Redactor) RedactBytes(data []byte) []byte {
	out, _ := r.Redact(string(data))
	return []byte(out)
}

// RedactMap recursively redacts string values in a map. Sensitive keys are
// masked wholesale regardless of value type.
func (r *Redactor) RedactMap(in map[string]any) map[string]any {
	if r == nil || in == nil {
		return in
	}
	out := make(map[string]any, len(in))
	for k, v := range in {
		if isSecretKey(k) {
			if _, ok := v.(string); ok {
				out[k] = r.replacement
			} else {
				out[k] = r.replacement
			}
			continue
		}
		out[k] = r.redactAny(v)
	}
	return out
}

func (r *Redactor) redactAny(v any) any {
	switch x := v.(type) {
	case string:
		return r.RedactString(x)
	case []any:
		out := make([]any, len(x))
		for i, item := range x {
			out[i] = r.redactAny(item)
		}
		return out
	case map[string]any:
		return r.RedactMap(x)
	default:
		return v
	}
}

func isSecretKey(k string) bool {
	switch strings.ToLower(strings.TrimSpace(k)) {
	case "password", "passwd", "pwd", "secret", "token", "access_token", "refresh_token",
		"api_key", "apikey", "authorization", "cookie", "set-cookie", "client_secret":
		return true
	}
	return false
}

// RedactJSONMap decodes a JSON object, redacts it and returns the re-encoded
// JSON. Non-object input is returned as a redacted string blob.
func (r *Redactor) RedactJSONMap(raw []byte) ([]byte, error) {
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		return r.RedactBytes(raw), nil
	}
	return json.Marshal(r.RedactMap(m))
}

// RedactNotification masks a notification text body (HTML/markdown/plain).
func (r *Redactor) RedactNotification(body string) string { return r.RedactString(body) }

// HookTranscriptLine is the transcript write/export hook helper.
func (r *Redactor) HookTranscriptLine(line []byte) []byte {
	if !r.Enabled() {
		return line
	}
	return r.RedactBytes(line)
}

// HookExport is the artifact/report export hook helper.
func (r *Redactor) HookExport(content string) string {
	if !r.Enabled() {
		return content
	}
	return r.RedactString(content)
}

// Middleware redacts text/json response bodies when the redactor is enabled.
func (r *Redactor) Middleware(next http.Handler) http.Handler {
	if r == nil || !r.Enabled() {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		rec := &bufferedResponse{header: make(http.Header), status: http.StatusOK}
		next.ServeHTTP(rec, req)
		ct := rec.header.Get("Content-Type")
		body := rec.buf.Bytes()
		if r.isTextContentType(ct) && len(body) > 0 {
			body = r.RedactBytes(body)
		}
		for k, vals := range rec.header {
			for _, v := range vals {
				w.Header().Add(k, v)
			}
		}
		w.Header().Set("Content-Length", fmt.Sprintf("%d", len(body)))
		w.WriteHeader(rec.status)
		_, _ = w.Write(body)
	})
}

func (r *Redactor) isTextContentType(ct string) bool {
	ct = strings.ToLower(ct)
	if ct == "" {
		return true
	}
	for _, token := range []string{"json", "text/", "xml", "javascript", "x-www-form-urlencoded"} {
		if strings.Contains(ct, token) {
			return true
		}
	}
	return false
}

type bufferedResponse struct {
	header http.Header
	status int
	buf    bytes.Buffer
	wrote  bool
}

func (b *bufferedResponse) Header() http.Header { return b.header }
func (b *bufferedResponse) WriteHeader(code int) {
	if !b.wrote {
		b.status = code
		b.wrote = true
	}
}
func (b *bufferedResponse) Write(p []byte) (int, error) {
	if !b.wrote {
		b.wrote = true
	}
	return b.buf.Write(p)
}

// LoadConfig reads redaction settings from ext_settings.
func LoadConfig(settings kernel.SettingsStore) Config {
	cfg := Config{}
	if settings == nil {
		return cfg
	}
	get := func(k string) string {
		v, _, _ := settings.GetSetting(k)
		return v
	}
	switch strings.ToLower(strings.TrimSpace(get("ext.redact.enabled"))) {
	case "1", "true", "yes", "on":
		cfg.Enabled = true
	}
	if v := get("ext.redact.replacement"); strings.TrimSpace(v) != "" {
		cfg.Replacement = v
	}
	if v := get("ext.redact.rules"); strings.TrimSpace(v) != "" {
		_ = json.Unmarshal([]byte(v), &cfg.Rules)
	}
	if v := get("ext.redact.allowlist"); strings.TrimSpace(v) != "" {
		_ = json.Unmarshal([]byte(v), &cfg.Allowlist)
	}
	if v := get("ext.redact.allowlist_patterns"); strings.TrimSpace(v) != "" {
		_ = json.Unmarshal([]byte(v), &cfg.AllowlistPatterns)
	}
	if v := get("ext.redact.disable_builtins"); strings.TrimSpace(v) != "" {
		cfg.DisableBuiltins = parseBool(v)
	}
	return cfg
}

// SaveConfig validates and persists redaction settings.
func SaveConfig(settings kernel.SettingsStore, cfg Config) error {
	if settings == nil {
		return fmt.Errorf("redact: settings store unavailable")
	}
	if _, err := New(cfg); err != nil {
		return err
	}
	rules, _ := json.Marshal(cfg.Rules)
	allow, _ := json.Marshal(cfg.Allowlist)
	allowPat, _ := json.Marshal(cfg.AllowlistPatterns)
	if err := settings.SetSetting("ext.redact.rules", string(rules)); err != nil {
		return err
	}
	if err := settings.SetSetting("ext.redact.allowlist", string(allow)); err != nil {
		return err
	}
	if err := settings.SetSetting("ext.redact.allowlist_patterns", string(allowPat)); err != nil {
		return err
	}
	if err := settings.SetSetting("ext.redact.replacement", cfg.Replacement); err != nil {
		return err
	}
	if err := settings.SetSetting("ext.redact.disable_builtins", fmt.Sprintf("%t", cfg.DisableBuiltins)); err != nil {
		return err
	}
	return settings.SetSetting("ext.redact.enabled", fmt.Sprintf("%t", cfg.Enabled))
}

// EnabledFromEnvOrSettings resolves the module feature flag default OFF.
func EnabledFromEnvOrSettings(settings kernel.SettingsStore) bool {
	if v := os.Getenv("ARTEX_EXT_REDACT_ENABLED"); strings.TrimSpace(v) != "" {
		return parseBool(v)
	}
	return LoadConfig(settings).Enabled
}

func parseBool(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}
