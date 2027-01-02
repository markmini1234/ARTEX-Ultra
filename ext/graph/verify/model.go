// Package verify implements the M2 verified-completion gate: a coverage matrix
// (assets/endpoints/routes × weakness classes/OWASP × accounts A/B), a finding
// evidence requirement checker, and a completion checker that blocks task/goal
// completion unless coverage is satisfied or an independent validator approves.
package verify

import (
	"fmt"
	"sort"
	"strings"
	"time"
)

// Approval is an independent validator's completion approval (table
// ext_graph_validations). It overrides an incomplete coverage matrix only when
// Approved && Independent && Validator is not a worker/planner identity.
type Approval struct {
	ID          int64     `json:"id,omitempty"`
	TaskID      int64     `json:"task_id"`
	Scope       string    `json:"scope"`
	Approved    bool      `json:"approved"`
	Validator   string    `json:"validator"`
	Independent bool      `json:"independent"`
	Reason      string    `json:"reason,omitempty"`
	CreatedAt   time.Time `json:"created_at,omitempty"`
}

// WeaknessClass is one column of the coverage matrix.
type WeaknessClass struct {
	Key     string   `json:"key"`
	Label   string   `json:"label"`
	OWASP   string   `json:"owasp"`
	Aliases []string `json:"aliases,omitempty"`
}

// Surface is one row of the coverage matrix: an asset, an endpoint or a route.
type Surface struct {
	Key     string `json:"key"`
	Kind    string `json:"kind"` // asset | endpoint | route
	Label   string `json:"label"`
	AssetID int64  `json:"asset_id,omitempty"`
	URL     string `json:"url,omitempty"`
	Method  string `json:"method,omitempty"`
	Path    string `json:"path,omitempty"`
	Target  string `json:"target,omitempty"`
}

// CellKey identifies one matrix cell.
type CellKey struct {
	SurfaceKey string `json:"surface_key"`
	ClassKey   string `json:"class_key"`
	Account    string `json:"account"`
}

// Cell is one surface × class × account coverage cell.
type Cell struct {
	CellKey
	SurfaceKind string   `json:"surface_kind,omitempty"`
	Covered     bool     `json:"covered"`
	NodeIDs     []int64  `json:"node_ids,omitempty"`
	FindingIDs  []int64  `json:"finding_ids,omitempty"`
	Evidence    []string `json:"evidence,omitempty"`
}

// Matrix is the materialized coverage matrix.
type Matrix struct {
	TaskID   int64           `json:"task_id"`
	Accounts []string        `json:"accounts"`
	Classes  []WeaknessClass `json:"classes"`
	Surfaces []Surface       `json:"surfaces"`
	Cells    []Cell          `json:"cells"`
}

// CoverageHit is one observed fact/finding that covers a surface/class/account.
// Account "*" covers every required account (legacy facts without account metadata).
type CoverageHit struct {
	SurfaceKey string `json:"surface_key"`
	ClassKey   string `json:"class_key"`
	Account    string `json:"account"`
	NodeID     int64  `json:"node_id,omitempty"`
	FindingID  int64  `json:"finding_id,omitempty"`
	Summary    string `json:"summary,omitempty"`
}

// CoverageInput is all data the checker needs for one task.
type CoverageInput struct {
	TaskID    int64             `json:"task_id"`
	Accounts  []string          `json:"accounts,omitempty"`
	Classes   []WeaknessClass   `json:"classes,omitempty"`
	Surfaces  []Surface         `json:"surfaces,omitempty"`
	Hits      []CoverageHit     `json:"hits,omitempty"`
	Findings  []FindingEvidence `json:"findings,omitempty"`
	Approval  *Approval         `json:"approval,omitempty"`
	Generated time.Time         `json:"generated,omitempty"`
}

// CoveragePolicy controls when the coverage matrix counts as satisfied.
type CoveragePolicy struct {
	RequireCoverage     bool     `json:"require_coverage"`
	RequireFullCoverage bool     `json:"require_full_coverage"`
	MinCoveragePct      float64  `json:"min_coverage_pct"`
	RequireAccounts     []string `json:"require_accounts,omitempty"`
	AllowEmptyMatrix    bool     `json:"allow_empty_matrix"`
}

// DefaultCoveragePolicy is strict: every cell for accounts A and B must be covered.
func DefaultCoveragePolicy() CoveragePolicy {
	return CoveragePolicy{
		RequireCoverage:     true,
		RequireFullCoverage: true,
		MinCoveragePct:      100,
		RequireAccounts:     []string{"A", "B"},
		AllowEmptyMatrix:    false,
	}
}

// DefaultClasses is the weakness-family column set used by the matrix. It mirrors
// the core asset class-coverage dimensions and adds OWASP Top 10 mappings.
func DefaultClasses() []WeaknessClass {
	return []WeaknessClass{
		{Key: "auth", Label: "Authentication & Session", OWASP: "A07:2021 Identification and Authentication Failures", Aliases: []string{"auth", "login", "session", "jwt", "token", "oauth", "sso", "credential", "password", "cookie", "认证", "登录", "会话", "密码", "凭据"}},
		{Key: "authz", Label: "Access Control & IDOR", OWASP: "A01:2021 Broken Access Control", Aliases: []string{"authz", "idor", "bola", "bfla", "access control", "privilege", "rbac", "tenant", "越权", "访问控制", "权限", "未授权"}},
		{Key: "injection", Label: "Injection & Code Execution", OWASP: "A03:2021 Injection", Aliases: []string{"injection", "sqli", "sql injection", "nosql", "command injection", "rce", "ssti", "ldap", "xpath", "crlf", "注入", "代码执行", "命令注入", "模板注入"}},
		{Key: "xss", Label: "Cross-Site Scripting", OWASP: "A03:2021 Injection", Aliases: []string{"xss", "cross-site scripting", "跨站脚本", "跨站"}},
		{Key: "ssrf", Label: "Server-Side Request Forgery", OWASP: "A10:2021 Server-Side Request Forgery", Aliases: []string{"ssrf", "server-side request forgery", "云元数据", "服务端请求伪造", "169.254.169.254"}},
		{Key: "file", Label: "File Handling & Deserialization", OWASP: "A05:2021 Security Misconfiguration", Aliases: []string{"upload", "download", "path traversal", "lfi", "rfi", "xxe", "deserialization", "unserialize", "上传", "下载", "路径穿越", "文件包含", "反序列化"}},
		{Key: "logic", Label: "Business Logic & Race", OWASP: "A04:2021 Insecure Design", Aliases: []string{"business logic", "logic", "race", "mass assignment", "replay", "coupon", "order", "业务逻辑", "逻辑漏洞", "竞态", "并发", "重放", "越权测试"}},
		{Key: "exposure", Label: "Information Exposure & Config", OWASP: "A05:2021 Security Misconfiguration", Aliases: []string{"disclosure", "leak", "backup", ".git", ".env", "swagger", "actuator", "debug", "cors", "open redirect", "cache", "stack trace", "信息泄露", "敏感信息", "泄露", "配置错误", "目录遍历", "备份", "错误页", "堆栈"}},
		{Key: "service", Label: "Service Surface & Known Vulns", OWASP: "A06:2021 Vulnerable and Outdated Components", Aliases: []string{"port", "nmap", "banner", "version", "cve", "redis", "mongodb", "mysql", "ftp", "smb", "rdp", "ssh", "docker", "kubernetes", "端口", "服务识别", "版本", "弱口令"}},
	}
}

// NormalizeAccounts canonicalizes account labels (A/B upper-cased, deduplicated).
func NormalizeAccounts(in []string) []string {
	if len(in) == 0 {
		return []string{"A", "B"}
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, a := range in {
		a = strings.ToUpper(strings.TrimSpace(a))
		if a == "" || seen[a] {
			continue
		}
		seen[a] = true
		out = append(out, a)
	}
	if len(out) == 0 {
		return []string{"A", "B"}
	}
	sort.Strings(out)
	return out
}

// BuildMatrix materializes surfaces × classes × accounts and applies hits.
func BuildMatrix(in *CoverageInput, policy CoveragePolicy) Matrix {
	m := Matrix{}
	if in == nil {
		return m
	}
	m.TaskID = in.TaskID
	accounts := NormalizeAccounts(in.Accounts)
	if len(policy.RequireAccounts) > 0 {
		// Keep the union so extra visibility is preserved while required accounts
		// always get cells.
		req := NormalizeAccounts(policy.RequireAccounts)
		seen := map[string]bool{}
		for _, a := range accounts {
			seen[a] = true
		}
		for _, a := range req {
			if !seen[a] {
				accounts = append(accounts, a)
				seen[a] = true
			}
		}
		sort.Strings(accounts)
	}
	m.Accounts = accounts
	if len(in.Classes) > 0 {
		m.Classes = in.Classes
	} else {
		m.Classes = DefaultClasses()
	}
	// Dedupe surfaces by key preserving order.
	sseen := map[string]bool{}
	for _, s := range in.Surfaces {
		s.Key = strings.TrimSpace(s.Key)
		if s.Key == "" {
			s.Key = surfaceFallbackKey(s)
		}
		if s.Key == "" || sseen[s.Key] {
			continue
		}
		if s.Kind == "" {
			s.Kind = "asset"
		}
		sseen[s.Key] = true
		m.Surfaces = append(m.Surfaces, s)
	}
	// Index hits by cell key.
	type hitAgg struct {
		nodeIDs    []int64
		findingIDs []int64
		evidence   []string
	}
	hits := map[CellKey]*hitAgg{}
	addHit := func(k CellKey, h CoverageHit) {
		agg := hits[k]
		if agg == nil {
			agg = &hitAgg{}
			hits[k] = agg
		}
		if h.NodeID > 0 {
			agg.nodeIDs = appendUniqueInt64(agg.nodeIDs, h.NodeID)
		}
		if h.FindingID > 0 {
			agg.findingIDs = appendUniqueInt64(agg.findingIDs, h.FindingID)
		}
		if strings.TrimSpace(h.Summary) != "" && len(agg.evidence) < 4 {
			agg.evidence = append(agg.evidence, strings.TrimSpace(h.Summary))
		}
	}
	for _, h := range in.Hits {
		account := strings.ToUpper(strings.TrimSpace(h.Account))
		if account == "" {
			account = "*"
		}
		if account == "*" {
			for _, a := range accounts {
				addHit(CellKey{SurfaceKey: h.SurfaceKey, ClassKey: h.ClassKey, Account: a}, h)
			}
		} else {
			addHit(CellKey{SurfaceKey: h.SurfaceKey, ClassKey: h.ClassKey, Account: account}, h)
		}
	}
	for _, s := range m.Surfaces {
		for _, c := range m.Classes {
			for _, a := range accounts {
				k := CellKey{SurfaceKey: s.Key, ClassKey: c.Key, Account: a}
				cell := Cell{CellKey: k, SurfaceKind: s.Kind}
				if agg := hits[k]; agg != nil {
					cell.Covered = len(agg.nodeIDs) > 0 || len(agg.findingIDs) > 0
					cell.NodeIDs = agg.nodeIDs
					cell.FindingIDs = agg.findingIDs
					cell.Evidence = agg.evidence
				}
				m.Cells = append(m.Cells, cell)
			}
		}
	}
	return m
}

func surfaceFallbackKey(s Surface) string {
	switch {
	case strings.TrimSpace(s.URL) != "":
		return fmt.Sprintf("%s:%s", defaultKind(s.Kind), strings.TrimSpace(s.URL))
	case strings.TrimSpace(s.Path) != "":
		return fmt.Sprintf("route:%s:%s", strings.ToUpper(strings.TrimSpace(s.Method)), strings.TrimSpace(s.Path))
	case s.AssetID > 0:
		return fmt.Sprintf("asset:%d", s.AssetID)
	default:
		return strings.TrimSpace(s.Label)
	}
}

func defaultKind(kind string) string {
	if kind == "" {
		return "asset"
	}
	return kind
}

func appendUniqueInt64(in []int64, v int64) []int64 {
	for _, x := range in {
		if x == v {
			return in
		}
	}
	return append(in, v)
}
