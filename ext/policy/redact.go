package policy

import (
	"encoding/json"
	"regexp"
	"strings"
)

// Sensitive key fragments for map redaction. Kept local to ext/policy so M3's
// ext/redact worktree stays untouched.
var sensitiveKeyFragments = []string{
	"authorization", "proxy-authorization", "cookie", "password", "passwd",
	"secret", "token", "api_key", "apikey", "x-api-key", "access_key",
	"private_key", "session_id", "credential", "dsn", "connection_string",
}

var secretValuePatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)\bbearer\s+[a-z0-9._~+/=\-]{8,}`),
	regexp.MustCompile(`(?i)\bbasic\s+[a-z0-9+/=]{8,}`),
	regexp.MustCompile(`(?i)\bsk-[a-z0-9_\-]{8,}`),
	regexp.MustCompile(`(?i)\b(?:gh[pousr]_|github_pat_)[a-z0-9_]{8,}`),
	regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`),
	regexp.MustCompile(`\beyJ[a-zA-Z0-9_\-]{8,}\.[a-zA-Z0-9_\-]{8,}\.[a-zA-Z0-9_\-]{4,}\b`),
	regexp.MustCompile(`(?i)((?:postgres|postgresql|mysql|mongodb|redis|amqp|https?)://[^\s:/@]+:)[^\s@]+@`),
	regexp.MustCompile(`(?i)\b(?:password|passwd|secret|token|api[_-]?key)\s*[=:]\s*["']?[^\s"',;]+`),
	regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----`),
}

// RedactString masks secret-like substrings in one string.
func RedactString(s string) string {
	for _, re := range secretValuePatterns {
		s = re.ReplaceAllStringFunc(s, func(match string) string {
			// Preserve URL user prefix for readability, mask password.
			if strings.Contains(match, "://") {
				if i := strings.LastIndex(match, ":"); i > 0 {
					return match[:i+1] + "[redacted]@"
				}
			}
			if idx := strings.IndexAny(match, " =:"); idx > 0 {
				return match[:idx+1] + "[redacted]"
			}
			return "[redacted]"
		})
	}
	return s
}

// RedactMap returns a copy of m with sensitive keys masked and string values
// scrubbed. It never mutates the caller's map.
func RedactMap(m map[string]any) map[string]any {
	if m == nil {
		return nil
	}
	out := make(map[string]any, len(m))
	for k, v := range m {
		if isSensitiveKey(k) {
			out[k] = "[redacted]"
			continue
		}
		out[k] = Redact(v)
	}
	return out
}

// Redact recursively scrubs strings, maps and slices for logs/events.
func Redact(v any) any {
	switch val := v.(type) {
	case string:
		return RedactString(val)
	case []byte:
		return RedactString(string(val))
	case map[string]any:
		return RedactMap(val)
	case []any:
		out := make([]any, len(val))
		for i, item := range val {
			out[i] = Redact(item)
		}
		return out
	case []string:
		out := make([]string, len(val))
		for i, item := range val {
			out[i] = RedactString(item)
		}
		return out
	default:
		return v
	}
}

// RedactJSON scrubs a JSON document, falling back to string scrubbing for
// invalid JSON.
func RedactJSON(raw []byte) []byte {
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		return []byte(RedactString(string(raw)))
	}
	b, err := json.Marshal(Redact(v))
	if err != nil {
		return []byte(`"[redacted]"`)
	}
	return b
}

func isSensitiveKey(k string) bool {
	lower := strings.ToLower(k)
	for _, frag := range sensitiveKeyFragments {
		if strings.Contains(lower, frag) {
			return true
		}
	}
	return false
}
