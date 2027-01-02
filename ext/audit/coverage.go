package audit

import (
	"context"
	"database/sql"
	"sort"
	"strings"
	"time"
)

// The CTEs below mirror the upstream db/task_assets_context.go coverage
// queries. They are kept local to ext/audit so this module has no dependency
// on other worktrees' unmounted packages or on the db package's concrete type.
const directTaskContextCTE = `
context_tasks AS (
  SELECT t.id AS task_id, t.exploration_id
  FROM tasks t
  WHERE t.id=$1 AND t.deleted_at IS NULL
  UNION ALL
  SELECT source.id, source.exploration_id
  FROM task_relations relation
  JOIN tasks source ON source.id=relation.source_task_id AND source.deleted_at IS NULL
  WHERE relation.task_id=$1
)`

const contextCoverageCTE = directTaskContextCTE + `,
target AS (
  SELECT DISTINCT a.id, a.type,
         COALESCE(a.url, a.domain, a.ip, a.app_name, a.root_domain, '') AS label
  FROM assets a
  JOIN task_scope ts ON (
       (ts.kind='company'     AND a.company_id = ts.company_id)
    OR (ts.kind='root_domain' AND a.root_domain = ts.domain)
    OR (ts.kind='subdomain'   AND a.domain = ts.domain)
    OR (ts.kind IN ('ip','cidr') AND ts.net >>= try_inet(a.ip))
    OR (ts.kind='icp' AND (
         lower(regexp_replace(COALESCE(a.icp,''), '[[:space:]]+', '', 'g')) = ts.value
         OR lower(regexp_replace(COALESCE(a.app_icp,''), '[[:space:]]+', '', 'g')) = ts.value
       ))
  )
  JOIN context_tasks ctx ON ctx.task_id=ts.task_id
	UNION
	SELECT a.id, a.type,
	       COALESCE(a.url, a.domain, a.ip, a.app_name, a.root_domain, '') AS label
	FROM assets a
	JOIN exploration_anchors ea ON ea.asset_id=a.id
	JOIN exploration_nodes en ON en.id=ea.node_id
	JOIN context_tasks ctx ON ctx.exploration_id=en.exploration_id
),
tested AS (
  SELECT DISTINCT ea.asset_id
  FROM exploration_anchors ea
  JOIN exploration_nodes en ON en.id=ea.node_id AND en.kind='fact'
  JOIN context_tasks ctx ON ctx.exploration_id=en.exploration_id
)`

type testDimension struct {
	key     string
	label   string
	aliases []string
}

var (
	dimAuth = testDimension{key: "auth", label: "Authentication & Session", aliases: []string{
		"认证", "登录", "会话", "session", "jwt", "token", "oauth", "sso",
		"弱口令", "默认口令", "默认密码", "密码", "credential", "凭据",
		"2fa", "mfa", "验证码", "captcha", "爆破", "brute", "锁定", "注册",
		"找回密码", "reset password", "cookie", "cookies", "sessions", "tokens",
	}}
	dimAuthz = testDimension{key: "authz", label: "Access Control & IDOR", aliases: []string{
		"越权", "idor", "bola", "bfla", "访问控制", "权限校验", "未授权访问",
		"privilege", "提权", "横向", "rbac", "租户", "tenant",
	}}
	dimInjection = testDimension{key: "injection", label: "Injection & Code Execution", aliases: []string{
		"注入", "sqli", "sql injection", "nosql", "命令注入", "command injection",
		"代码执行", "rce", "ssti", "模板注入", "ldap", "xpath", "表达式注入",
		"ognl", "spel", "crlf", "header injection", "log4j",
	}}
	dimXSS = testDimension{key: "xss", label: "Cross-Site Scripting", aliases: []string{
		"xss", "跨站脚本", "跨站", "<script",
	}}
	dimSSRF = testDimension{key: "ssrf", label: "Server-Side Request Forgery", aliases: []string{
		"ssrf", "服务端请求伪造", "请求伪造", "云元数据", "元数据", "169.254.169.254",
	}}
	dimFile = testDimension{key: "file", label: "File & Deserialization", aliases: []string{
		"上传", "upload", "下载", "download", "路径穿越", "目录穿越", "path traversal",
		"lfi", "rfi", "文件包含", "xxe", "外部实体", "任意文件", "文件读取", "文件写入",
		"反序列化", "deserialization", "unserialize",
	}}
	dimLogic = testDimension{key: "logic", label: "Business Logic & Race", aliases: []string{
		"业务逻辑", "逻辑漏洞", "竞态", "race", "条件竞争", "批量赋值", "mass assignment",
		"支付", "订单", "优惠券", "重放", "replay", "限购", "并发",
	}}
	dimExposure = testDimension{key: "exposure", label: "Information Exposure & Misconfig", aliases: []string{
		"信息泄露", "敏感信息", "泄露", "disclosure", "备份", "backup", ".git", ".env",
		"swagger", "actuator", "debug", "调试", "目录遍历", "目录扫描", "robots",
		"源码", "配置错误", "cors", "跨域", "host header", "缓存", "cache",
		"open redirect", "重定向", "默认页面", "错误页", "stack trace", "堆栈",
	}}
	dimService = testDimension{key: "service", label: "Service Surface & Known CVEs", aliases: []string{
		"端口", "端口扫描", "nmap", "服务识别", "banner", "版本", "cve",
		"弱口令", "默认口令", "未授权访问", "redis", "mongodb", "mysql", "ftp",
		"smb", "rdp", "ssh", "docker", "kubernetes", "k8s", "nacos",
		"rabbitmq", "elasticsearch", "jenkins", "tomcat",
	}}
)

var dimByKey = map[string]testDimension{
	"auth": dimAuth, "authz": dimAuthz, "injection": dimInjection,
	"xss": dimXSS, "ssrf": dimSSRF, "file": dimFile,
	"logic": dimLogic, "exposure": dimExposure, "service": dimService,
}

func pickDimensions(keys ...string) []testDimension {
	out := make([]testDimension, 0, len(keys))
	for _, key := range keys {
		out = append(out, dimByKey[key])
	}
	return out
}

func dimensionsForAsset(assetType, rawURL, serviceType string) []testDimension {
	switch {
	case assetType == "endpoint":
		return pickDimensions("authz", "injection", "xss", "ssrf", "file", "logic")
	case rawURL != "" || serviceType == "http" || serviceType == "https":
		return pickDimensions("auth", "authz", "injection", "xss", "ssrf", "file", "logic", "exposure")
	case assetType == "app":
		return pickDimensions("auth", "authz", "logic", "exposure")
	default:
		return pickDimensions("service", "exposure")
	}
}

func isASCIINameByte(b byte) bool {
	return b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9'
}

func mentionsDimension(text, alias string) bool {
	for offset := 0; ; {
		i := strings.Index(text[offset:], alias)
		if i < 0 {
			return false
		}
		i += offset
		startOK := alias[0] >= 0x80 || i == 0 || !isASCIINameByte(text[i-1])
		end := i + len(alias)
		endOK := true
		if alias[len(alias)-1] < 0x80 {
			endOK = end >= len(text) || !isASCIINameByte(text[end])
		}
		if startOK && endOK {
			return true
		}
		offset = i + 1
	}
}

func testedDimensions(text string, dims []testDimension) []string {
	text = strings.ToLower(text)
	tested := make([]string, 0, len(dims))
	for _, dim := range dims {
		for _, alias := range dim.aliases {
			if mentionsDimension(text, alias) {
				tested = append(tested, dim.key)
				break
			}
		}
	}
	return tested
}

const classCoverageAssetCap = 10

type classAssetAgg struct {
	id          int64
	typ         string
	label       string
	rawURL      string
	serviceType string
	text        strings.Builder
}

// CoverageReport computes the asset + weakness-class + findings coverage view
// for one task (including its direct source tasks, same CTE as upstream).
func (s *PostgresStore) CoverageReport(ctx context.Context, taskID int64) (CoverageReport, error) {
	rep := CoverageReport{
		GeneratedAt: time.Now().UTC(),
		TaskID:      taskID,
		Enabled:     true,
		ByType:      []CoverageByType{},
		Untested:    []CoverageAsset{},
		Findings: FindingsSummary{
			ByStatus:   map[string]int{},
			BySeverity: map[string]int{},
		},
	}
	if taskID <= 0 {
		return rep, sql.ErrNoRows
	}
	var expID int64
	if err := s.db.QueryRowContext(ctx, `SELECT exploration_id, COALESCE(coverage_enabled,true) FROM tasks WHERE id=$1`, taskID).
		Scan(&expID, &rep.Enabled); err != nil {
		return rep, err
	}
	rep.ExplorationID = expID
	if !rep.Enabled {
		return rep, nil
	}

	if err := s.db.QueryRowContext(ctx, `WITH `+directTaskContextCTE+`
SELECT count(*) FROM task_scope ts JOIN context_tasks ctx ON ctx.task_id=ts.task_id`, taskID).Scan(&rep.ScopeRows); err != nil {
		return rep, err
	}
	rows, err := s.db.QueryContext(ctx, `WITH `+contextCoverageCTE+`
SELECT target.type, count(*) AS total,
       count(*) FILTER (WHERE target.id IN (SELECT asset_id FROM tested)) AS tested
FROM target GROUP BY target.type ORDER BY target.type`, taskID)
	if err != nil {
		return rep, err
	}
	for rows.Next() {
		var bt CoverageByType
		if err := rows.Scan(&bt.Type, &bt.Total, &bt.Tested); err != nil {
			rows.Close()
			return rep, err
		}
		rep.ByType = append(rep.ByType, bt)
		rep.Denominator += bt.Total
		rep.Tested += bt.Tested
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return rep, err
	}
	rows.Close()
	if rep.Denominator > 0 {
		p := float64(rep.Tested) / float64(rep.Denominator)
		rep.Pct = &p
	}

	urows, err := s.db.QueryContext(ctx, `WITH `+contextCoverageCTE+`
SELECT target.id, target.type, target.label FROM target
WHERE target.id NOT IN (SELECT asset_id FROM tested)
ORDER BY target.id LIMIT 20`, taskID)
	if err != nil {
		return rep, err
	}
	for urows.Next() {
		var a CoverageAsset
		if err := urows.Scan(&a.ID, &a.Type, &a.Label); err != nil {
			urows.Close()
			return rep, err
		}
		rep.Untested = append(rep.Untested, a)
	}
	if err := urows.Err(); err != nil {
		urows.Close()
		return rep, err
	}
	urows.Close()

	classes, err := s.classCoverage(ctx, taskID)
	if err != nil {
		return rep, err
	}
	rep.Classes = classes

	frows, err := s.db.QueryContext(ctx, `
SELECT status, severity, count(*) FROM findings
WHERE task_id=$1 GROUP BY status, severity`, taskID)
	if err != nil {
		return rep, err
	}
	for frows.Next() {
		var status, severity string
		var n int
		if err := frows.Scan(&status, &severity, &n); err != nil {
			frows.Close()
			return rep, err
		}
		rep.Findings.Total += n
		rep.Findings.ByStatus[status] += n
		rep.Findings.BySeverity[severity] += n
	}
	if err := frows.Err(); err != nil {
		frows.Close()
		return rep, err
	}
	frows.Close()
	return rep, nil
}

func (s *PostgresStore) classCoverage(ctx context.Context, taskID int64) (*ClassCoverage, error) {
	out := &ClassCoverage{Dimensions: []ClassDimensionCoverage{}, Assets: []AssetClassCoverage{}}
	rows, err := s.db.QueryContext(ctx, `WITH `+contextCoverageCTE+`
SELECT t.id, t.type, t.label, COALESCE(a.url,''), COALESCE(a.service_type,''),
       COALESCE(left(f.vulnclass,120),''), COALESCE(left(f.name,300),''), COALESCE(left(f.summary,1200),''),
       COALESCE(left(en.payload->>'summary', 600), '')
FROM target t
JOIN assets a ON a.id = t.id
LEFT JOIN exploration_anchors ea ON ea.asset_id = t.id
LEFT JOIN exploration_nodes en ON en.id = ea.node_id
     AND en.exploration_id IN (SELECT exploration_id FROM context_tasks)
LEFT JOIN findings f ON f.node_id = ea.node_id
ORDER BY t.id`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	aggs := map[int64]*classAssetAgg{}
	var order []int64
	for rows.Next() {
		var id int64
		var typ, label, rawURL, serviceType, vulnClass, name, summary, factSummary string
		if err := rows.Scan(&id, &typ, &label, &rawURL, &serviceType, &vulnClass, &name, &summary, &factSummary); err != nil {
			return nil, err
		}
		agg := aggs[id]
		if agg == nil {
			agg = &classAssetAgg{id: id, typ: typ, label: label, rawURL: rawURL, serviceType: serviceType}
			aggs[id] = agg
			order = append(order, id)
		}
		for _, part := range []string{vulnClass, name, summary, factSummary} {
			if part != "" {
				agg.text.WriteString(part)
				agg.text.WriteByte('\n')
			}
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	dimTotals := map[string]*ClassDimensionCoverage{}
	dimOrder := []string{}
	candidates := []AssetClassCoverage{}
	for _, id := range order {
		agg := aggs[id]
		dims := dimensionsForAsset(agg.typ, agg.rawURL, agg.serviceType)
		if len(dims) == 0 {
			continue
		}
		out.AssetsTotal++
		tested := testedDimensions(agg.text.String(), dims)
		testedSet := map[string]bool{}
		for _, key := range tested {
			testedSet[key] = true
		}
		for _, dim := range dims {
			total := dimTotals[dim.key]
			if total == nil {
				total = &ClassDimensionCoverage{Key: dim.key, Label: dim.label}
				dimTotals[dim.key] = total
				dimOrder = append(dimOrder, dim.key)
			}
			total.Total++
			if testedSet[dim.key] {
				total.Tested++
			}
		}
		missing := make([]string, 0, len(dims))
		for _, dim := range dims {
			if !testedSet[dim.key] {
				missing = append(missing, dim.key)
			}
		}
		if len(missing) > 0 {
			candidates = append(candidates, AssetClassCoverage{
				AssetID: agg.id, Label: agg.label, Type: agg.typ, Tested: tested, Missing: missing,
			})
		}
	}
	sort.SliceStable(candidates, func(i, j int) bool {
		left, right := aggs[candidates[i].AssetID], aggs[candidates[j].AssetID]
		leftHostOnly := left.typ != "endpoint" && left.rawURL == "" && left.serviceType != "http" && left.serviceType != "https"
		rightHostOnly := right.typ != "endpoint" && right.rawURL == "" && right.serviceType != "http" && right.serviceType != "https"
		if leftHostOnly != rightHostOnly {
			return !leftHostOnly
		}
		if len(candidates[i].Missing) != len(candidates[j].Missing) {
			return len(candidates[i].Missing) > len(candidates[j].Missing)
		}
		return candidates[i].AssetID < candidates[j].AssetID
	})
	out.AssetsWithGaps = len(candidates)
	if len(candidates) > classCoverageAssetCap {
		candidates = candidates[:classCoverageAssetCap]
		out.Truncated = true
	}
	out.Assets = candidates
	for _, key := range dimOrder {
		out.Dimensions = append(out.Dimensions, *dimTotals[key])
	}
	sort.SliceStable(out.Dimensions, func(i, j int) bool {
		return out.Dimensions[i].Key < out.Dimensions[j].Key
	})
	return out, nil
}
