package db

import (
	"sort"
	"strings"
)

// TestDimension is one problem domain a pentest should exercise on an asset.
// Keys are stable identifiers; labels are shown in the planner/worker context.
type TestDimension struct {
	Key   string `json:"key"`
	Label string `json:"label"`
}

// ClassDimensionCoverage is the aggregate across in-scope assets: how many
// assets the dimension applies to, and how many have a fact/finding that names it.
type ClassDimensionCoverage struct {
	Key    string `json:"key"`
	Label  string `json:"label"`
	Total  int    `json:"total"`
	Tested int    `json:"tested"`
}

// AssetClassCoverage is one asset's problem-domain ledger. Tested means a fact
// or finding anchored to this asset mentions the dimension (a negative result
// counts); Missing is the remaining applicable set.
type AssetClassCoverage struct {
	AssetID int64    `json:"asset_id"`
	Label   string   `json:"label"`
	Type    string   `json:"type"`
	Tested  []string `json:"tested"`
	Missing []string `json:"missing"`
}

// ClassCoverage is the per-asset problem-domain matrix. It is a reference
// figure for planning, not a claim that a missing dimension is vulnerable.
type ClassCoverage struct {
	Dimensions     []ClassDimensionCoverage `json:"dimensions"`
	Assets         []AssetClassCoverage     `json:"assets"`
	AssetsTotal    int                      `json:"assets_total"`
	AssetsWithGaps int                      `json:"assets_with_gaps"`
	Truncated      bool                     `json:"truncated"`
}

type testDimension struct {
	key     string
	label   string
	aliases []string
}

// Aliases are matched case-insensitively against the asset's fact/finding text.
// ASCII aliases are matched on word boundaries so "rce" does not hit "source".
var (
	dimAuth = testDimension{key: "auth", label: "认证与会话", aliases: []string{
		"认证", "登录", "会话", "session", "jwt", "token", "oauth", "sso",
		"弱口令", "默认口令", "默认密码", "密码", "credential", "凭据",
		"2fa", "mfa", "验证码", "captcha", "爆破", "brute", "锁定", "注册",
		"找回密码", "reset password", "cookie", "cookies", "sessions", "tokens",
	}}
	dimAuthz = testDimension{key: "authz", label: "访问控制与越权", aliases: []string{
		"越权", "idor", "bola", "bfla", "访问控制", "权限校验", "未授权访问",
		"privilege", "提权", "横向", "rbac", "租户", "tenant",
	}}
	dimInjection = testDimension{key: "injection", label: "注入与代码执行", aliases: []string{
		"注入", "sqli", "sql injection", "nosql", "命令注入", "command injection",
		"代码执行", "rce", "ssti", "模板注入", "ldap", "xpath", "表达式注入",
		"ognl", "spel", "crlf", "header injection", "log4j",
	}}
	dimXSS = testDimension{key: "xss", label: "跨站脚本", aliases: []string{
		"xss", "跨站脚本", "跨站", "<script",
	}}
	dimSSRF = testDimension{key: "ssrf", label: "服务端请求伪造", aliases: []string{
		"ssrf", "服务端请求伪造", "请求伪造", "云元数据", "元数据", "169.254.169.254",
	}}
	dimFile = testDimension{key: "file", label: "文件与反序列化", aliases: []string{
		"上传", "upload", "下载", "download", "路径穿越", "目录穿越", "path traversal",
		"lfi", "rfi", "文件包含", "xxe", "外部实体", "任意文件", "文件读取", "文件写入",
		"反序列化", "deserialization", "unserialize",
	}}
	dimLogic = testDimension{key: "logic", label: "业务逻辑与竞态", aliases: []string{
		"业务逻辑", "逻辑漏洞", "竞态", "race", "条件竞争", "批量赋值", "mass assignment",
		"支付", "订单", "优惠券", "重放", "replay", "限购", "并发",
	}}
	dimExposure = testDimension{key: "exposure", label: "信息暴露与配置", aliases: []string{
		"信息泄露", "敏感信息", "泄露", "disclosure", "备份", "backup", ".git", ".env",
		"swagger", "actuator", "debug", "调试", "目录遍历", "目录扫描", "robots",
		"源码", "配置错误", "cors", "跨域", "host header", "缓存", "cache",
		"open redirect", "重定向", "默认页面", "错误页", "stack trace", "堆栈",
	}}
	dimService = testDimension{key: "service", label: "服务面与已知漏洞", aliases: []string{
		"端口", "端口扫描", "nmap", "服务识别", "banner", "版本", "cve",
		"弱口令", "默认口令", "未授权访问", "redis", "mongodb", "mysql", "ftp",
		"smb", "rdp", "ssh", "docker", "kubernetes", "k8s", "nacos",
		"rabbitmq", "elasticsearch", "jenkins", "tomcat",
	}}
)

var dimByKey = map[string]testDimension{
	dimAuth.key: dimAuth, dimAuthz.key: dimAuthz, dimInjection.key: dimInjection,
	dimXSS.key: dimXSS, dimSSRF.key: dimSSRF, dimFile.key: dimFile,
	dimLogic.key: dimLogic, dimExposure.key: dimExposure, dimService.key: dimService,
}

func pickDimensions(keys ...string) []testDimension {
	out := make([]testDimension, 0, len(keys))
	for _, key := range keys {
		out = append(out, dimByKey[key])
	}
	return out
}

// dimensionsForAsset decides which problem domains a given asset should cover.
// HTTP-facing assets get the full web set; host-only assets get the service and
// exposure checks; apps get identity/business-logic checks.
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

// mentionsDimension reports whether text names the dimension. Word boundaries
// apply only to ASCII aliases; Chinese aliases are plain substrings.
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

func isASCIINameByte(b byte) bool {
	return b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9'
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

// TaskClassCoverage computes the problem-domain matrix for the current task and
// its direct source tasks. It reuses the same scope/target CTEs as asset
// coverage, so the denominator is the same set the operator sees.
func (s *AssetStore) TaskClassCoverage(taskID int64) (*ClassCoverage, error) {
	out := &ClassCoverage{Dimensions: []ClassDimensionCoverage{}, Assets: []AssetClassCoverage{}}
	if taskID <= 0 {
		return out, nil
	}
	rows, err := s.db.Query(`WITH `+contextCoverageCTE+`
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

	// Prefer HTTP-facing assets before host-only ones, then the widest gap.
	sort.SliceStable(candidates, func(i, j int) bool {
		left, right := aggs[candidates[i].AssetID], aggs[candidates[j].AssetID]
		leftHostOnly, rightHostOnly := isHostOnly(left), isHostOnly(right)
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

func isHostOnly(agg *classAssetAgg) bool {
	return agg.typ != "endpoint" && agg.rawURL == "" && agg.serviceType != "http" && agg.serviceType != "https"
}
