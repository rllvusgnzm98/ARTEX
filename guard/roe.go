package guard

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/url"
	"os"
	"strings"

	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/norma/hook"
)

// interfaceAddrsFn enumerates host network interface addresses for local/VPN
// NIC auto-exemption. Swappable in tests for deterministic verification.
var interfaceAddrsFn = net.InterfaceAddrs

// LocalExemptHosts returns deduplicated, normalized local/VPN interface IPs
// (non-loopback unicast addresses from net.InterfaceAddrs) plus the host part
// of ARTEX_CALLBACK_ADDR and any caller-supplied extra hosts/host:port strings.
func LocalExemptHosts(extra ...string) []string {
	seen := map[string]bool{}
	var out []string
	add := func(raw string) {
		h := extractExemptHost(raw)
		if h == "" || seen[h] {
			return
		}
		seen[h] = true
		out = append(out, h)
	}
	if addrs, err := interfaceAddrsFn(); err == nil {
		for _, a := range addrs {
			var ip net.IP
			switch v := a.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}
			if ip == nil || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
				continue
			}
			if v4 := ip.To4(); v4 != nil {
				add(v4.String())
			} else {
				add(ip.String())
			}
		}
	}
	add(os.Getenv("ARTEX_CALLBACK_ADDR"))
	for _, raw := range extra {
		add(raw)
	}
	return out
}

func extractExemptHost(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if strings.Contains(raw, "://") {
		if u, err := url.Parse(raw); err == nil && u.Hostname() != "" {
			raw = u.Hostname()
		}
	}
	h := normalizeHost(raw)
	if h == "" || h == "*" {
		return ""
	}
	if ip := net.ParseIP(h); ip != nil {
		if ip.IsUnspecified() || ip.IsMulticast() {
			return ""
		}
		if v4 := ip.To4(); v4 != nil {
			return v4.String()
		}
		return ip.String()
	}
	return h
}

// RoEConfig wires the RoE authorization-scope check (F5 / AUDIT-REPORT H2) into
// the PreToolUse chain. All fields are optional; a nil Scope disables the check
// entirely (保持现状语义).
type RoEConfig struct {
	// Mode returns the enforcement mode from settings 键 roe_enforcement:
	// "off" | "warn" | "strict". 空/未知值按 warn(默认)。
	Mode func() string
	// ModeForTask optionally refines Mode per task (engagement profile/policy may
	// tighten but never loosen the global setting). nil falls back to Mode.
	ModeForTask func(taskID int64) string
	// Scope returns the task's registered scope rules; server 装配时从
	// db task_scope 拉取。空列表且 err==nil = 未登记/空范围 → Unknown → 放行
	// (warn 与 strict 都是既定语义)。err!=nil 表示 ListTaskScope 读失败,
	// 不得当成空范围:strict 拒绝放行,warn 放行但审计须标明读失败。
	Scope func(taskID int64) ([]ScopeRule, error)
	// TaskIDOf extracts the task id from the hook ctx (server 注入
	// agent.RunInfoFrom;guard 不反向依赖 agent 包)。nil → 0 → Unknown。
	TaskIDOf func(ctx context.Context) int64
	// ExemptHosts optionally returns additional operator/local hosts (e.g.
	// config callback_addr / own_infra_hosts) exempted alongside local NIC IPs
	// and ARTEX_CALLBACK_ADDR unless explicitly excluded by a scope rule.
	ExemptHosts func() []string
}

// SetRoE installs the RoE scope check. Zero RoEConfig disables it.
func (g *Guard) SetRoE(cfg RoEConfig) {
	g.mu.Lock()
	g.roe = cfg
	g.mu.Unlock()
}

// roeMode normalizes the configured mode; 默认 warn。
func (c RoEConfig) mode(taskID int64) string {
	raw := ""
	if c.ModeForTask != nil {
		raw = c.ModeForTask(taskID)
	} else if c.Mode != nil {
		raw = c.Mode()
	}
	if raw == "" {
		return "warn"
	}
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "off":
		return "off"
	case "strict":
		return "strict"
	default:
		return "warn"
	}
}

// checkRoE is the PreToolUse RoE scope gate: extract interaction targets from
// the tool call and compare them against the task's registered scope. Returns
// stop=true with a hook.Result when the call is gated (strict ask / block).
// In / Unknown / no-target all pass through.
func (g *Guard) checkRoE(ctx context.Context, ev hook.Event, cmd string) (hook.Result, bool) {
	g.mu.Lock()
	cfg := g.roe
	g.mu.Unlock()
	if cfg.Scope == nil {
		return hook.Result{}, false
	}
	var taskID int64
	if cfg.TaskIDOf != nil {
		taskID = cfg.TaskIDOf(ctx)
	}
	mode := cfg.mode(taskID)
	if mode == "off" {
		return hook.Result{}, false
	}
	if taskID <= 0 {
		return hook.Result{}, false // 非任务运行(chat 等),无范围可查 → Unknown → 放行
	}
	hosts := roeHosts(ev.ToolName, ev.Input, cmd)
	if len(hosts) == 0 {
		return hook.Result{}, false // 提取不出目标 = 无目标,不拦截(保守取向)
	}
	rules, err := cfg.Scope(taskID)
	if err != nil {
		return g.roeScopeLoadFailure(ev, cmd, mode, taskID, err)
	}
	matcher := NewScopeMatcher(rules)
	var extraExempt []string
	if cfg.ExemptHosts != nil {
		extraExempt = cfg.ExemptHosts()
	}
	matcher.AddExemptHosts(LocalExemptHosts(extraExempt...))
	var out []string
	unknown := false
	for _, h := range hosts {
		switch matcher.Check(h) {
		case ScopeOut:
			out = append(out, h)
		case ScopeUnknown:
			unknown = true
		}
	}
	if len(out) == 0 {
		return hook.Result{}, false // In 或 Unknown → 放行
	}
	// warn-once 去重(strict 每次都拦,不走这里):同一 (taskID, host) 首次才写
	// 日志与审计,后续静默放行。任务 Guard 每任务一个,但 chatGuard 进程级共享,
	// 因此 key 仍带 taskID。warned 集合随 Guard 生命周期,不持久化;
	// 设上限兜底,防止共享 chatGuard 无限增长(超限后该 host 重新告警一次,
	// 语义上是「收敛」而非「只报一次」的硬保证,可接受)。
	if mode != "strict" {
		g.mu.Lock()
		if g.roeWarned == nil {
			g.roeWarned = map[roeWarnKey]bool{}
		}
		var fresh []string
		for _, h := range out {
			key := roeWarnKey{taskID: taskID, host: h}
			if g.roeWarned[key] {
				continue
			}
			if len(g.roeWarned) < 4096 {
				g.roeWarned[key] = true
			}
			fresh = append(fresh, h)
		}
		g.mu.Unlock()
		out = fresh
		if len(out) == 0 {
			return hook.Result{}, false // 全是重复越界目标:静默放行
		}
	}
	if unknown {
		// 部分目标出了已登记范围、部分无规则可依 —— 按 Out 处理已有的违规即可。
		log.Printf("[guard][roe] task %d 部分目标无范围规则可依: %v", taskID, hosts)
	}
	reason := roeMessage(out, rules)
	if mode == "strict" {
		return g.roeAsk(ctx, ev, reason)
	}
	// warn:放行,但写 guard 审计 + 日志。
	g.record(ev.ToolName, "allow", reason, cmd)
	log.Printf("[guard][roe] task %d 范围外目标(warn 放行): %s", taskID, reason)
	return hook.Result{}, false
}

// roeScopeLoadFailure 区分「范围读失败」与「未登记/空范围」。
// strict 不得 fail-open(不得当成空范围放行);warn 放行但审计写明读失败。
func (g *Guard) roeScopeLoadFailure(ev hook.Event, cmd, mode string, taskID int64, err error) (hook.Result, bool) {
	reason := roeScopeLoadFailureReason(mode)
	log.Printf("[guard][roe] task %d 范围读取失败(%s): %v", taskID, mode, err)
	if mode == "strict" {
		return g.block(ev.ToolName, systemBlockMessage(reason), cmd), true
	}
	g.record(ev.ToolName, "allow", reason, cmd)
	return hook.Result{}, false
}

func roeScopeLoadFailureReason(mode string) string {
	if mode == "strict" {
		return "RoE 任务范围读取失败，strict 下拒绝放行（非未登记范围）"
	}
	return "RoE 任务范围读取失败，warn 下放行（非未登记范围）"
}

// roeAsk routes a strict-mode out-of-scope call through the same human-approval
// machinery as intercept ask rules; without an interceptor it hard-blocks.
func (g *Guard) roeAsk(ctx context.Context, ev hook.Event, reason string) (hook.Result, bool) {
	if g.interceptor == nil {
		return g.block(ev.ToolName, systemBlockMessage(reason), ""), true
	}
	if ctx.Err() != nil {
		return g.block(ev.ToolName, systemBlockMessage("工作已取消，平台安全管控阻止执行"), ""), true
	}
	dec := intercept.Decision{Action: "ask", RuleName: "内置 RoE 范围强制", Message: reason}
	convID := intercept.ConvIDFromContext(ctx)
	if !g.interceptor.HandleAsk(ctx, convID, dec, ev.ToolName, ev.Input) {
		return g.block(ev.ToolName, systemBlockMessage("RoE 范围外目标，人工审批未通过（用户拒绝或审批超时）"), ""), true
	}
	// 审批通过只豁免 RoE 这一道,其余拦截规则照常评估(不借 RoE 审批绕过 deny 规则)。
	g.interceptor.Log(ctx, convID, dec, ev.ToolName, ev.Input, "allowed")
	return hook.Result{}, false
}

// roeMessage builds the human/agent-facing justification for an out-of-scope
// verdict: 命中的 host、登记的范围规则、如何关闭/降级。
func roeMessage(out []string, rules []ScopeRule) string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "RoE 授权范围检查:目标 %s 不在本任务已登记范围内", strings.Join(out, ", "))
	if len(rules) > 0 {
		parts := make([]string, 0, len(rules))
		for _, r := range rules {
			parts = append(parts, r.Kind+"="+r.Value)
		}
		fmt.Fprintf(&sb, "（登记范围: %s）", strings.Join(parts, ", "))
	}
	sb.WriteString("。如需放行:把目标加入任务范围(add_task_scope),或在系统设置把 roe_enforcement 改为 warn(仅告警)/off(关闭)。")
	return sb.String()
}

// roeHosts returns the interaction targets of a tool call: ExtractHosts over
// the shell surface for Bash 类工具 (Bash/shell_open/shell_send/Monitor),
// URL host for WebFetch。
func roeHosts(toolName string, input []byte, cmd string) []string {
	if cmd == "" {
		switch toolName {
		case "Bash", "shell_open", "Monitor":
			var in struct {
				Command string `json:"command"`
			}
			if json.Unmarshal(input, &in) == nil {
				cmd = in.Command
			}
		case "shell_send":
			var in struct {
				Text string `json:"text"`
			}
			if json.Unmarshal(input, &in) == nil {
				cmd = in.Text
			}
		}
	}
	if cmd != "" {
		return ExtractHosts(cmd)
	}
	if toolName == "WebFetch" {
		var in struct {
			URL string `json:"url"`
		}
		if json.Unmarshal(input, &in) == nil && in.URL != "" {
			if u, err := url.Parse(in.URL); err == nil && u.Hostname() != "" {
				return []string{u.Hostname()}
			}
		}
	}
	return nil
}
