// Package guard implements the safety boundary layer (docs §11): an audit log,
// user-configured intercept-rule evaluation, and Observer/G5 failure attribution.
// Every tool call passes through the PreToolUse hook before executing.
// (The RoE authorization-scope mechanism was removed; a replacement may be added
// later.) Destructive/exfil gating is no longer hard-coded here — it lives in the
// DB intercept rules (seeded as ordinary [内置] rules, so users can disable or
// delete them), evaluated via applyIntercept.
package guard

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/security/audit"
	"github.com/Autumn-27/artex/security/policy"
	"github.com/Autumn-27/norma/hook"
)

// AuditEntry records one gated tool call.
type AuditEntry struct {
	TS      int64  `json:"ts"`
	Tool    string `json:"tool"`
	Action  string `json:"action"` // allow|block
	Reason  string `json:"reason,omitempty"`
	Command string `json:"command,omitempty"`
}

// Guard enforces the side-effect policy via agent-core hooks.
type Guard struct {
	mu          sync.Mutex
	audit       []AuditEntry
	attrib      map[string]int // failure attribution counts (Observer / G5)
	reg         *hook.Registry
	interceptor *intercept.Interceptor // optional; nil disables user-configured rules
	risk        RiskAssessor           // optional; nil disables §2.4 risk assessment
	toolCatalog toolCatalog            // optional; classifies custom/deferred execution
	events      *audit.Recorder        // optional; nil disables C03 behaviour events
	taint       *policy.Taint          // optional; shared untrusted-content tracker
	// egressEnforce / egressAllowsAll mirror the outbound policy so a tool that
	// bypasses the proxy choke point can be refused instead of silently leaking.
	egressEnforce   atomic.Bool
	egressAllowsAll atomic.Bool
	// emergencyStop freezes every tool call (the kill switch). Checked first so a
	// running task cannot slip a call through while the operator is stopping it.
	emergencyStop   atomic.Bool
	emergencyStopFn func() bool
	// onQuarantine pauses the whole task when a Critical assessment fires. nil =
	// no quarantine handler (the call is still blocked, the task keeps running).
	onQuarantine func(taskID, reason string)
}

// New creates a Guard without user-configured intercept rules (used for pentest
// tasks where the Interceptor is not yet available).
func New() *Guard { return newGuard(nil) }

// NewWithInterceptor creates a Guard with user-configured intercept rules.
func NewWithInterceptor(ic *intercept.Interceptor) *Guard { return newGuard(ic) }

func newGuard(ic *intercept.Interceptor) *Guard {
	g := &Guard{attrib: map[string]int{}, interceptor: ic}
	g.reg = hook.NewRegistry().
		On(hook.PreToolUse, g.preToolUse).
		On(hook.PostToolUse, g.postToolUse)
	return g
}

// RiskAssessor is the §2.4 risk engine as the guard sees it. It is an interface
// so tests can supply a stub without a database.
type RiskAssessor interface {
	Assess(ctx context.Context, tool string, input []byte) *policy.Assessment
}

// WithRisk wires the §2.4 risk evaluator into the guard chain.
func (g *Guard) WithRisk(r RiskAssessor) *Guard {
	g.risk = r
	return g
}

// WithToolCatalog lets the guard classify custom command/script tools by their
// stored capability rather than their arbitrary model-visible name.
func (g *Guard) WithToolCatalog(c toolCatalog) *Guard {
	g.toolCatalog = c
	return g
}

// WithQuarantine installs the handler that pauses a task on a Critical verdict.
func (g *Guard) WithQuarantine(fn func(taskID, reason string)) *Guard {
	g.onQuarantine = fn
	return g
}

// WithAudit wires the C03 behaviour-event recorder into the guard.
func (g *Guard) WithAudit(r *audit.Recorder) *Guard {
	g.events = r
	return g
}

// WithTaint shares the untrusted-content tracker with the guard so a flagged tool
// result taints the task and escalates later calls.
func (g *Guard) WithTaint(t *policy.Taint) *Guard {
	g.taint = t
	return g
}

// WithEgressPolicy mirrors the proxy policy onto the guard. When enforcing and the
// allowlist is not `*`, tools that do not go through the proxy are refused.
func (g *Guard) WithEgressPolicy(enforce, allowsAll bool) *Guard {
	g.egressEnforce.Store(enforce)
	g.egressAllowsAll.Store(allowsAll)
	return g
}

// WithEmergencyStop mirrors the operator kill switch. When set, every tool call
// is refused until the switch is cleared; the guard re-reads it per call so no
// restart is needed.
func (g *Guard) WithEmergencyStop(stop bool) *Guard {
	g.emergencyStop.Store(stop)
	return g
}

// WithEmergencyStopFunc reads the kill switch live, so a long-running task's
// existing guard sees the operator's change on its next call instead of
// requiring the task to be rebuilt.
func (g *Guard) WithEmergencyStopFunc(fn func() bool) *Guard {
	g.emergencyStopFn = fn
	return g
}

// Hooks returns the hook registry to attach to an agent session.
func (g *Guard) Hooks() *hook.Registry { return g.reg }

func (g *Guard) preToolUse(ctx context.Context, ev hook.Event) hook.Result {
	stopped := g.emergencyStop.Load()
	if g.emergencyStopFn != nil {
		stopped = g.emergencyStopFn()
	}
	if stopped {
		g.emitEvent(ctx, audit.TypeToolBlocked, audit.SeverityCritical, ev.ToolName, map[string]any{
			"reason": "emergency stop is active",
		})
		return g.block(ev.ToolName,
			systemBlockMessage("紧急停止已启用：所有工具调用被冻结，需管理员解除后才能继续。"), "")
	}
	originalName := ev.ToolName
	originalInput := append([]byte(nil), ev.Input...)
	// Correlate once against the model-emitted outer call before policy rewrites
	// names or inputs. Approval rows store the effective plan separately, while
	// completion remains bound to the original tool-use ID.
	ctx = intercept.WithCall(ctx, originalName, originalInput)
	call, resolveErr := g.resolveToolCall(ctx, ev.ToolName, ev.Input)
	if resolveErr != nil {
		g.emitEvent(ctx, audit.TypeToolBlocked, audit.SeverityHigh, ev.ToolName, map[string]any{
			"reason": "tool capability resolution failed: " + resolveErr.Error(),
		})
		return g.block(ev.ToolName,
			systemBlockMessage("无法确认工具的实际执行能力，已按故障关闭策略拒绝调用"), "")
	}
	ev.ToolName, ev.Input = call.PolicyName, call.PolicyInput
	var updatedInput []byte
	if call.ExecutesProcess && call.CatalogKnown && len(call.ResolvedInput) > 0 {
		updatedInput = call.ResolvedInput
	}
	if call.UntrustedFetch && g.taint != nil {
		scope := provenanceScope(ctx)
		if scope == "" {
			return g.block(originalName,
				systemBlockMessage("WebFetch 缺少稳定的任务或会话来源范围，无法安全跟踪其不受信任内容"), "")
		}
	}
	// Extract the shell-command surface for the audit log: Bash + the interactive-shell
	// tools (shell_open's command, shell_send's text). Destructive/exfil gating is no
	// longer hard-coded here — it now lives in the DB intercept rules, evaluated by
	// applyIntercept below. Other tools record an empty command.
	var cmd string
	switch ev.ToolName {
	case "Bash", "Monitor", "shell_open":
		var in struct {
			Command string `json:"command"`
		}
		_ = json.Unmarshal(ev.Input, &in)
		cmd = in.Command
	case "shell_send":
		var in struct {
			Text string `json:"text"`
		}
		_ = json.Unmarshal(ev.Input, &in)
		cmd = in.Text
	}
	g.record(ev.ToolName, "allow", "", cmd)
	g.emitEvent(ctx, audit.TypeToolRequested, audit.SeverityInfo, ev.ToolName, map[string]any{
		"command": truncate(cmd, 200),
	})
	// A target response is attacker-controlled even when it does not resemble a
	// classic prompt injection. Once WebFetch has returned content for this task,
	// each shell/process call needs explicit human approval. Keep the taint active
	// after approval so one approved command cannot silently authorize later calls.
	if g.taint != nil && call.ExecutesProcess {
		scope := provenanceScope(ctx)
		if scope == "" {
			return g.block(ev.ToolName,
				systemBlockMessage("进程执行缺少稳定的任务或会话来源范围，无法安全评估不受信任内容"), cmd)
		}
		if active, reason := g.taint.Active(scope); active {
			if g.interceptor == nil {
				g.emitEvent(ctx, audit.TypeToolBlocked, audit.SeverityHigh, ev.ToolName, map[string]any{
					"reason":     "execution after untrusted WebFetch output requires human approval: " + reason,
					"outer_tool": originalName,
				})
				return g.block(ev.ToolName,
					systemBlockMessage("处理不受信任的 WebFetch 内容后，Shell 执行需要人工审批"), cmd)
			}
			dec := intercept.Decision{
				Action:  "ask",
				Message: "处理不受信任的 WebFetch 内容后，执行工具 " + call.Name + " 需要人工审批：" + reason + "\n实际执行内容：" + truncate(cmd, 1000),
			}
			if !g.interceptor.HandleAsk(ctx, intercept.ConvIDFromContext(ctx), dec, originalName, call.PolicyInput) {
				g.emitEvent(ctx, audit.TypeToolBlocked, audit.SeverityHigh, ev.ToolName, map[string]any{
					"reason":     "execution after untrusted WebFetch output was not approved: " + reason,
					"outer_tool": originalName,
				})
				return g.block(ev.ToolName,
					systemBlockMessage("人工审批未通过（用户拒绝或审批超时）"), cmd)
			}
			// The shared taint remains active for later calls. Mark only this
			// invocation as approved so the risk evaluator does not re-block it
			// solely for the same taint; command-specific risk signals still run.
			ctx = withUntrustedExecutionApproval(ctx)
		}
	}
	// Sticky WebFetch provenance is enforced by the capability-aware process gate
	// above. Suppress only that duplicate risk signal for every later call; the
	// evaluator still considers command content, targets, IOCs and runtime policy.
	ctx = withUntrustedExecutionApproval(ctx)
	// web_search uses its own egress path, not the recording proxy, so the
	// allowlist cannot see it. Refuse it while enforcing rather than leave a
	// silent hole in "no unlisted host".
	if ev.ToolName == "web_search" && g.egressEnforce.Load() && !g.egressAllowsAll.Load() {
		res := g.block(ev.ToolName,
			systemBlockMessage("出站白名单强制生效时，联网搜索会绕过记录代理，已拒绝；请把搜索端点加入白名单或改为 WebFetch。"), "")
		g.emitEvent(ctx, audit.TypeToolBlocked, audit.SeverityMedium, ev.ToolName, map[string]any{
			"reason": "web_search bypasses the egress allowlist",
		})
		return res
	}
	// The allowlist only sees HTTP(S) through the recording proxy. Tools that
	// dial their own sockets bypass it entirely, so in enforce mode they are
	// refused rather than silently leaving the guarded path.
	if ev.ToolName == "Bash" && g.egressEnforce.Load() && !g.egressAllowsAll.Load() && usesNonProxyEgress(cmd) {
		g.emitEvent(ctx, audit.TypeToolBlocked, audit.SeverityHigh, ev.ToolName, map[string]any{
			"reason": "non-HTTP egress bypasses the allowlist",
		})
		return g.block(ev.ToolName,
			systemBlockMessage("出站白名单强制生效时，nc/ssh/dig 等非 HTTP 工具会绕过记录代理，已拒绝。"), "")
	}
	if res, decided := g.assessRisk(ctx, ev); decided {
		if res.Decision == "block" {
			g.emitEvent(ctx, audit.TypeToolBlocked, audit.SeverityHigh, ev.ToolName, map[string]any{
				"reason": truncate(res.Message, 300),
			})
		} else {
			if blocked, ok := g.reserveUntrustedFetch(ctx, call, originalName); ok {
				return blocked
			}
			res.UpdatedInput = updatedInput
		}
		return res
	}
	res := g.applyIntercept(ctx, ev)
	if res.Decision == "block" {
		g.emitEvent(ctx, audit.TypeToolBlocked, audit.SeverityMedium, ev.ToolName, map[string]any{
			"reason": truncate(res.Message, 300),
		})
	} else {
		if blocked, ok := g.reserveUntrustedFetch(ctx, call, originalName); ok {
			return blocked
		}
		res.UpdatedInput = updatedInput
		g.emitEvent(ctx, audit.TypeToolAllowed, audit.SeverityInfo, ev.ToolName, nil)
	}
	return res
}

// reserveUntrustedFetch durably marks an allowed fetch immediately before the
// hook returns control to the tool handler. Policy/intercept denials return first,
// so a fetch that never executes cannot leave sticky provenance behind.
func (g *Guard) reserveUntrustedFetch(ctx context.Context, call effectiveToolCall, originalName string) (hook.Result, bool) {
	if !call.UntrustedFetch || g.taint == nil {
		return hook.Result{}, false
	}
	scope := provenanceScope(ctx)
	if scope == "" {
		return g.block(originalName,
			systemBlockMessage("WebFetch 缺少稳定的任务或会话来源范围，无法安全跟踪其不受信任内容"), ""), true
	}
	// Reserve before the handler can return target content to model context. If
	// persistence is unavailable, fail closed instead of creating a restart gap.
	if err := g.taint.MarkPersistent(scope, "WebFetch target content is untrusted"); err != nil {
		g.emitEvent(ctx, audit.TypeToolBlocked, audit.SeverityHigh, originalName, map[string]any{
			"reason": "failed to persist WebFetch provenance: " + err.Error(),
		})
		return g.block(originalName,
			systemBlockMessage("无法持久化 WebFetch 的不受信任来源状态，已按故障关闭策略拒绝调用"), ""), true
	}
	return hook.Result{}, false
}

// emitEvent records one guard-side behaviour event. It is a no-op when no
// recorder is wired, so the guard stays usable in tests without a database.
func (g *Guard) emitEvent(ctx context.Context, typ audit.EventType, sev audit.Severity, tool string, attrs map[string]any) {
	if g.events == nil {
		return
	}
	if attrs == nil {
		attrs = map[string]any{}
	}
	attrs["tool"] = tool
	taskID, agentName := taskContext(ctx)
	traceID := audit.TraceFrom(ctx)
	if traceID == "" {
		traceID = audit.NewTraceID()
	}
	g.events.Emit(ctx, &audit.Event{
		TraceID: traceID, TaskID: taskID, Agent: agentName,
		Type: typ, Severity: sev, Attributes: attrs,
	})
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

// digestBytes returns a short content hash so a timeline can reference a tool
// result without storing the result itself.
func digestBytes(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:8])
}

// assessRisk runs the §2.4 assessment and turns its verdict into a hook result.
// It reports decided=false when the risk engine is off or has no opinion, so the
// existing rule/judge path runs unchanged.
func (g *Guard) assessRisk(ctx context.Context, ev hook.Event) (hook.Result, bool) {
	if g.risk == nil {
		return hook.Result{}, false
	}
	a := g.risk.Assess(ctx, ev.ToolName, ev.Input)
	if a == nil {
		return hook.Result{}, false
	}
	switch a.Recommended {
	case "block", "quarantine":
		if a.Recommended == "quarantine" {
			if taskID, _ := taskContext(ctx); taskID != "" && g.onQuarantine != nil {
				g.onQuarantine(taskID, a.Reason)
			}
		}
		return g.block(ev.ToolName, systemBlockMessage("风险评估判定为 "+a.Level.String()+"："+a.Reason), ""), true
	case "pause":
		// A High verdict stops the call and hands it to a human through the same
		// approval queue the intercept layer already uses.
		if g.interceptor == nil {
			return g.block(ev.ToolName, systemBlockMessage("高风险操作需要人工审批："+a.Reason), ""), true
		}
		dec := intercept.Decision{
			Action:  "ask",
			Message: "风险评估判定为 high：" + a.Reason,
		}
		if !g.interceptor.HandleAsk(ctx, intercept.ConvIDFromContext(ctx), dec, ev.ToolName, ev.Input) {
			return g.block(ev.ToolName, systemBlockMessage("人工审批未通过（用户拒绝或审批超时）"), ""), true
		}
		return hook.Result{}, true
	case "restrict":
		// Medium: allow only tools known to be read-only. An unfamiliar tool (a
		// third-party MCP write, a plugin call) is treated as a side effect, because
		// guessing "probably harmless" is exactly the mistake this gate exists to
		// prevent.
		call, err := g.resolveToolCall(ctx, ev.ToolName, ev.Input)
		if err != nil || call.ExecutesProcess || (call.CatalogKnown && call.Kind != "builtin") || !isReadOnlyTool(call.PolicyName) {
			return g.block(ev.ToolName, systemBlockMessage("风险评估判定为 medium，仅允许只读操作："+a.Reason), ""), true
		}
	}
	return hook.Result{}, false
}

// readOnlyTools is the conservative allowlist used by a `restrict` verdict.
var readOnlyTools = map[string]bool{
	"Read": true, "LS": true, "Glob": true, "Grep": true,
	"WebFetch": true, "web_search": true,
	"list_assets": true, "list_findings": true, "list_facts": true,
	"list_companies": true, "graph_overview": true, "get_worker_output": true,
}

func isReadOnlyTool(tool string) bool {
	if readOnlyTools[tool] {
		return true
	}
	// Tools named list_/get_/search_ are read-only by convention in this codebase.
	for _, prefix := range []string{"list_", "get_", "search_"} {
		if strings.HasPrefix(tool, prefix) {
			return true
		}
	}
	return false
}

func isSideEffectTool(tool string) bool {
	switch tool {
	case "Write", "Edit", "MultiEdit", "Bash", "Monitor", "shell_open", "shell_send":
		return true
	}
	return false
}

type untrustedExecutionApprovalKey struct{}

func withUntrustedExecutionApproval(ctx context.Context) context.Context {
	return context.WithValue(ctx, untrustedExecutionApprovalKey{}, true)
}

func untrustedExecutionApproved(ctx context.Context) bool {
	approved, _ := ctx.Value(untrustedExecutionApprovalKey{}).(bool)
	return approved
}

// applyIntercept evaluates user-configured intercept rules against the tool call.
// Both rules and the fallback judge receive the complete tool input.
func (g *Guard) applyIntercept(ctx context.Context, ev hook.Event) hook.Result {
	if g.interceptor == nil {
		return hook.Result{}
	}
	if !g.interceptor.IsToolEnabled(ev.ToolName) {
		return hook.Result{}
	}
	dec, matched := g.interceptor.Match(ev.ToolName, ev.Input)
	if !matched {
		// No rule matched. Ask the LLM fallback judge (if enabled); when it is off
		// or unwired, keep current behavior and allow.
		d, judged := g.interceptor.Judge(ctx, ev.ToolName, ev.Input)
		if !judged {
			return hook.Result{}
		}
		dec = d
	}
	switch dec.Action {
	case "deny":
		// 观测:deny 命中不阻塞审批,直接记一条 denied（历史/任务拦截页可见）。
		g.interceptor.Log(ctx, intercept.ConvIDFromContext(ctx), dec, ev.ToolName, ev.Input, "denied")
		return g.block(ev.ToolName, systemBlockMessage(dec.Message), "")
	case "allow":
		// Record explicit rule and model approvals so review details remain auditable.
		g.interceptor.Log(ctx, intercept.ConvIDFromContext(ctx), dec, ev.ToolName, ev.Input, "allowed")
		return hook.Result{}
	case "ask":
		// F14 두뇌 보존 판단: 아래 두 차단 사유와 systemBlockMessage 프레이밍은 번역하지
		// 않고 중국어 원문을 유지한다. 이 문자열은 g.block → hook.Result.Message 로 에이전트
		// 에게 돌아가는 tool_result(펜테스트 에이전트가 차단을 표적 방어로 오인해 우회를
		// 시도하지 않도록 유도하는 의도적 조종 문구, BRIEF 段[A] 성능 보존 대상)이다. 더구나
		// ask 차단 경로는 deny 경로와 달리 Interceptor.Log 를 타지 않아, g.block → g.record 가
		// 같은 프레이밍 전문을 감사 로그(GET /api/audit → entries[].reason)에도 그대로 싣는다.
		// 즉 하나의 문자열이 에이전트 입력과 표시를 겸한다(F16 동형). 표시만 한국어로 떼어내려면
		// g.block 이 두 문자열을 나르도록 구조를 바꿔야 하는데 고위험·저가치라 보류한다.
		//
		// If the worker context is already cancelled (task stopped / killed), block
		// immediately without creating a pending record — avoids orphaned DB entries
		// and makes execOne complete fast, reducing the race against drainSynthetic.
		if ctx.Err() != nil {
			return g.block(ev.ToolName, systemBlockMessage("工作已取消，平台安全管控阻止执行"), "")
		}
		convID := intercept.ConvIDFromContext(ctx)
		if !g.interceptor.HandleAsk(ctx, convID, dec, ev.ToolName, ev.Input) {
			return g.block(ev.ToolName, systemBlockMessage("人工审批未通过（用户拒绝或审批超时）"), "")
		}
		return hook.Result{}
	}
	return hook.Result{}
}

// systemBlockMessage frames an intercept block as an ARTEX platform-governance
// decision so the agent does not mistake it for a target-side defense.
//
// The bare reasons ("禁止执行此工具" / "用户拒绝") read exactly like a WAF/403 on
// the target, so a pentest agent's instinct is to bypass them — rewrite the
// command, swap the payload, re-encode, retry. That is both futile (the platform
// blocks the class of action, not one string) and wrong (it's a policy decision,
// not an obstacle to defeat). This prefix states plainly that the block comes
// from the platform, is not the target's protection, and that the operation is
// forbidden — so the agent pivots to another approach instead of evading it.
// Audit/history rows keep the raw reason (see Interceptor.Log); only the
// model-facing tool_result carries this framing.
func systemBlockMessage(reason string) string {
	return "【ARTEX 平台管控·非目标防御】此调用被平台拦截。" +
		"原因：" + reason + "。此操作被禁止。"
}

var reBlocked = regexp.MustCompile(`(?i)\b(403|forbidden|waf|blocked|rate.?limit|429|captcha|denied)\b`)

// postToolUse is the Observer failure-attribution hook (G5): it classifies tool
// results into blocked / error / ok so the planner can change strategy instead
// of giving up at a WAF.
func (g *Guard) postToolUse(ctx context.Context, ev hook.Event) hook.Result {
	call, resolveErr := g.resolveToolCall(ctx, ev.ToolName, ev.Input)
	if resolveErr == nil {
		ev.ToolName, ev.Input = call.PolicyName, call.PolicyInput
	}
	g.emitEvent(ctx, audit.TypeToolCompleted, audit.SeverityInfo, ev.ToolName, map[string]any{
		"error":      ev.IsError,
		"result_len": len(ev.Result),
		"result_sha": digestBytes(ev.Result),
	})
	// WebFetch always returns attacker-controlled target content. Its durable taint
	// was reserved before execution; this post hook refreshes the in-process reason.
	// Other tool results retain the narrower prompt-injection scan.
	if len(ev.Result) > 0 {
		untrustedFetch := resolveErr == nil && call.UntrustedFetch
		if resolveErr != nil && isStaticWebFetchName(ev.ToolName) {
			// The call already passed pre-resolution. A later catalog outage must not
			// discard provenance for a built-in WebFetch alias.
			untrustedFetch = true
		}
		if untrustedFetch {
			scope := provenanceScope(ctx)
			if g.taint != nil {
				g.taint.RememberPersistent(scope, "WebFetch returned attacker-controlled target content")
			}
			g.emitEvent(ctx, audit.TypeToolUntrusted, audit.SeverityHigh, ev.ToolName, map[string]any{
				"reason":  "untrusted content: WebFetch target response",
				"signals": []string{"webfetch_target_content"},
			})
		} else if scan := policy.ScanContent(string(ev.Result)); len(scan.Signals) > 0 {
			scope := provenanceScope(ctx)
			if g.taint != nil {
				g.taint.Mark(scope, scan.Reason)
			}
			sev := audit.SeverityMedium
			if scan.Level >= policy.LevelHigh {
				sev = audit.SeverityHigh
			}
			ids := make([]string, 0, len(scan.Signals))
			for _, s := range scan.Signals {
				ids = append(ids, s.ID)
			}
			g.emitEvent(ctx, audit.TypeToolUntrusted, sev, ev.ToolName, map[string]any{
				"reason":  "untrusted content: " + scan.Reason,
				"signals": ids,
			})
		}
	}
	if ev.ToolName != "Bash" {
		return hook.Result{}
	}
	class := "ok"
	switch {
	case reBlocked.Match(ev.Result):
		class = "blocked"
	case ev.IsError:
		class = "error"
	}
	g.mu.Lock()
	g.attrib[class]++
	g.mu.Unlock()
	return hook.Result{}
}

// Attributions returns failure-attribution counts (Observer / G5).
func (g *Guard) Attributions() map[string]int {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := make(map[string]int, len(g.attrib))
	for k, v := range g.attrib {
		out[k] = v
	}
	return out
}

func (g *Guard) block(tool, reason, cmd string) hook.Result {
	g.record(tool, "block", reason, cmd)
	return hook.Result{Decision: "block", Message: reason}
}

func (g *Guard) record(tool, action, reason, cmd string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.audit = append(g.audit, AuditEntry{TS: time.Now().Unix(), Tool: tool, Action: action, Reason: reason, Command: cmd})
	if len(g.audit) > 2000 {
		g.audit = g.audit[len(g.audit)-2000:]
	}
}

// Audit returns a snapshot of recent gated calls (most recent last).
func (g *Guard) Audit() []AuditEntry {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := make([]AuditEntry, len(g.audit))
	copy(out, g.audit)
	return out
}

// nonProxyEgressRe matches commands that open their own sockets instead of
// going through HTTP_PROXY. It is deliberately narrow: the point is to stop the
// obvious bypass, not to pretend Bash can be fully inspected.
var nonProxyEgressRe = regexp.MustCompile(`(?i)(?:^|[;&|]\s*)(?:sudo\s+)?(nc|ncat|netcat|socat|ssh|scp|sftp|telnet|dig|nslookup|host)\b`)

func usesNonProxyEgress(command string) bool {
	return nonProxyEgressRe.MatchString(strings.TrimSpace(command))
}
