package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/artex/agent/chainskel"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/guard"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/internal/toolguard"
	"github.com/Autumn-27/norma/agentcore"
	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
	"github.com/Autumn-27/norma/transcript"
)

// Worker is an LLM work agent (docs §4.4): it claims ONE intent, completes it
// with real tools (Bash: kali tooling through the recording proxy), writes the
// FACTS it found back into the graph, and stops. It does NOT generate new
// directions (that is the planner's job) and does NOT keep exploring toward the
// goal on its own. Multiple workers run concurrently as goroutines.
// WebSearchOpts is the web-search backend selection the server pushes into each
// agent (planner/worker/main). Enabled=false leaves the web_search tool off.
// Backend is "ddgs" (no key), "brave-free" (BraveKey required), "tavily"
// (TavilyKey required), or "deepseek" (DeepSeek* required, filled from the
// active LLM profile). It maps directly onto agentcore.Options.
// Proxy is a dedicated egress proxy for the search request (http/https/socks5),
// independent of the traffic-recording MITM proxy — set it when the search endpoint
// is only reachable via a VPN/SOCKS proxy. Empty = direct.
//
// 注意 deepseek 后端与其它三个的性质不同：DeepSeek 没有可直接调用的搜索接口，
// 搜索只存在于其 Anthropic 兼容 messages 接口内部(web_search_20250305 server
// tool)，因此每次搜索会消耗一次模型调用，且搜索请求由 DeepSeek 服务端发出——
// 不经过本机 Proxy，也不会进流量留痕。
type WebSearchOpts struct {
	Enabled   bool
	Backend   string
	BraveKey  string
	TavilyKey string
	Proxy     string
	// DeepSeek* 来自当前激活的 LLM 配置(仅 anthropic 格式的 DeepSeek 官方端点)，
	// 不单独配置，随 LLM 配置切换而变。
	DeepSeekBaseURL string
	DeepSeekAPIKey  string
	DeepSeekModel   string
}

type Worker struct {
	findingRecorder FindingRecorder
	prov            llm.Provider
	model           string
	workDir         string
	proxyAddr       string
	proxyCACert     string            // recording proxy's CA cert path (for WebFetch HTTPS verify)
	webSearch       WebSearchOpts     // web_search tool backend selection (off by default)
	tx              *transcript.Store // raw LLM conversation persistence (nil = off)
	window          int               // context window in tokens (for compaction)
	windowFn        func() int        // optional dynamic task-chain minimum
	maxTurns        int               // max agent turns per run (0 = unlimited)
	// runTimeout is the wall-clock budget for the main exploration of one intent
	// (0 = unlimited). When it fires, the run is cut and a settlement round is
	// forced so already-identified facts get written back instead of being lost.
	runTimeout    time.Duration
	settleTimeout *time.Duration
	// extraTools are host-provided tools (e.g. traffic query, oast) appended to
	// the worker's graph write-back tools.
	extraTools []actool.CoreTool
	// injectConstraints resolves whether this task's operation constraints get
	// injected into the worker system prompt. Read per run so the settings toggle
	// takes effect without rebuilding the agent. nil = inject (default).
	injectConstraints func() bool
	// nonStreamingFn resolves whether this run uses the non-streaming (Complete)
	// path. Read per run so a profile/task toggle takes effect without rebuilding
	// the agent. nil = streaming (default).
	nonStreamingFn func() bool
	// noaEnabledFn resolves whether this run uses the experimental noa context-
	// compression mechanism. Read per run, like nonStreaming. nil = off (built-in
	// compaction).
	noaEnabledFn func() bool
	// maxTokensFn resolves the per-reply output cap in tokens, on the same
	// per-run basis. nil or 0 = send no cap and let the endpoint decide.
	maxTokensFn func() int
	// taskProxyFn, when set, resolves the task's own MITM instance. Empty addr
	// falls back to proxyAddr/proxyCACert so tasks cannot stomp a shared upstream.
	taskProxyFn func(taskID int64) (addr, caCert string)

	// intranetFn resolves whether a task is in its intranet phase (存在存活立足点
	// 会话)。为 true 时 worker 系统提示追加 worker.intranet 短纪律变体。
	// 每次 run 现查,会话状态变化即时生效;nil = 外网(默认)。
	intranetFn  func(taskID int64) bool
	footprintFn func(taskID int64) FootprintToggles

	// uaFn 解析本任务稳定分配的客户端 UA,经 BashEnv 注入 ARTEX_UA。
	// 同一任务始终同一个 UA;nil = 不注入。
	uaFn func(taskID int64) string

	// credentialSeedFn 每次 run 渲染继承凭据线索。nil、空串或查询失败都不改变系统提示。
	credentialSeedFn func(ctx context.Context, taskID int64) string
}

// WorkerSessionID returns the stable transcript key used by a worker intent.
// Worker slots are reusable, so the intent id (rather than work#N) is the
// session identity. Keep this helper public so the Worker message API and UI
// can refer to exactly the conversation that will be resumed.
func WorkerSessionID(explorationID, intentID int64) string {
	return fmt.Sprintf("exp%d-worker-i%d", explorationID, intentID)
}

const workerChatMarkerPrefix = "<!-- ARTEX_WORKER_CHAT:"

func workerChatMarker(requestID string) string {
	return workerChatMarkerPrefix + requestID + " -->"
}

func hasWorkerChatMessage(messages []llm.Message, requestID string) bool {
	marker := workerChatMarker(requestID)
	for _, message := range messages {
		if message.Role == llm.RoleUser && strings.Contains(message.Text(), marker) {
			return true
		}
	}
	return false
}

// SetNonStreaming wires a resolver deciding whether runs use the non-streaming
// model path (true = non-streaming). nil/unset = streaming (default). Read per
// run so a profile or task-chain toggle takes effect without rebuilding.
func (w *Worker) SetNonStreaming(fn func() bool) { w.nonStreamingFn = fn }

func (w *Worker) nonStreaming() bool { return w.nonStreamingFn != nil && w.nonStreamingFn() }

// SetNoaEnabled wires a resolver deciding whether runs use the experimental noa
// context-compression mechanism. nil/unset = off (built-in compaction). Read per
// run so the settings toggle takes effect without rebuilding the agent.
func (w *Worker) SetNoaEnabled(fn func() bool) { w.noaEnabledFn = fn }

// SetMaxTokens wires a resolver for the per-reply output cap. nil/unset or 0 =
// send no cap and let the endpoint decide. Read per run, like nonStreaming.
func (w *Worker) SetMaxTokens(fn func() int) { w.maxTokensFn = fn }

func (w *Worker) maxTokens() int {
	if w.maxTokensFn == nil {
		return 0
	}
	return w.maxTokensFn()
}

// SetIntranetResolver wires a resolver deciding whether a task runs in its
// intranet phase (追加 worker.intranet 短纪律变体)。nil/unset = 外网(默认)。
// 每次 run 现查,与 nonStreaming 一样不缓存。
func (w *Worker) SetIntranetResolver(fn func(taskID int64) bool) { w.intranetFn = fn }

func (w *Worker) intranetForTask(taskID int64) bool {
	return w.intranetFn != nil && w.intranetFn(taskID)
}

func (w *Worker) SetFootprintResolver(fn func(taskID int64) FootprintToggles) {
	w.footprintFn = fn
}

func (w *Worker) footprintForTask(taskID int64) FootprintToggles {
	if w.footprintFn == nil {
		return DefaultFootprint()
	}
	return w.footprintFn(taskID)
}

// SetUAResolver 接入按任务稳定分配的客户端 UA。每次 run 现查,任务内不更换。
func (w *Worker) SetUAResolver(fn func(taskID int64) string) { w.uaFn = fn }

func (w *Worker) uaForTask(taskID int64) string {
	if w.uaFn == nil {
		return ""
	}
	return w.uaFn(taskID)
}

// SetCredentialSeed 接入继承凭据线索。每次 run 现查；返回空串或未设置时不改系统提示。
// 解析失败由调用方吞掉并返回空串，不阻断 worker。
func (w *Worker) SetCredentialSeed(fn func(ctx context.Context, taskID int64) string) {
	if w == nil {
		return
	}
	w.credentialSeedFn = fn
}

func (w *Worker) credentialSeedBlock(ctx context.Context, taskID int64) string {
	if w == nil || w.credentialSeedFn == nil {
		return ""
	}
	return w.credentialSeedFn(ctx, taskID)
}

// SetConstraintInject wires a resolver deciding whether this task's operation
// constraints get injected into the worker system prompt. nil = inject (default).
func (w *Worker) SetConstraintInject(fn func() bool) { w.injectConstraints = fn }

// wantConstraints reports whether constraint injection is enabled (default yes).
func (w *Worker) wantConstraints() bool { return w.injectConstraints == nil || w.injectConstraints() }

// SetRunTimeout configures the per-intent wall-clock SAFETY CEILING for the main
// exploration (0 = unlimited). The default 20 minutes (run_seconds=1200) is a cap,
// not the primary "stop when the clock hits 20m" policy — stop-loss may end the
// run earlier when there are no new facts/assets or a command is repeated.
// When the ceiling does fire, the SDK settlement phase still runs so facts are
// never lost to a timeout. Safe to call before Execute.
func (w *Worker) SetRunTimeout(run time.Duration) {
	w.runTimeout = run
}

func (w *Worker) SetSettleTimeout(reserve time.Duration) {
	w.settleTimeout = &reserve
}

// settleWrapUpPrompt is injected by the SDK settlement phase when a worker hits its
// turn/time budget: stop probing, write back what was found, then end with a
// plain-text one-liner (which becomes this run's displayed result).
const settleWrapUpPrompt = "当前为纯写库结算轮，Bash 已卸载，请直接并行批量调 report_finding / record_fact / insert_assets，不要再调用 Bash。你即将因预算耗尽被终止，请务必在【第 1 轮】就把最关键的实锤成果（flag、高危漏洞、核心凭据、新发现路径与待续接断点）一次性并行落库——确认漏洞用 report_finding、探索结论/事实用 record_fact、新资产用 insert_assets，切勿分多轮慢写或先写长篇思考；全部落库后，**最后单独用一句话纯文本**总结你做了什么、得到哪些关键结论（这句会作为本次运行的结果展示，务必输出）。"

func NewWorker(prov llm.Provider, model, workDir string, tx *transcript.Store, window, maxTurns int, extra ...actool.CoreTool) *Worker {
	return &Worker{prov: prov, model: model, workDir: workDir, tx: tx, window: window, maxTurns: maxTurns, extraTools: extra}
}

// defaultToolsExcept returns actool.DefaultTools() minus the named tools (by
// CoreTool.Name()). Used to trim SDK default tools an agent shouldn't have.
func defaultToolsExcept(exclude ...string) []actool.CoreTool {
	drop := make(map[string]bool, len(exclude))
	for _, n := range exclude {
		drop[n] = true
	}
	all := actool.DefaultTools()
	out := make([]actool.CoreTool, 0, len(all))
	bashCfg := toolguard.FromEnv()
	for _, t := range all {
		if !drop[t.Name()] {
			if t.Name() == "Bash" {
				t = toolguard.WrapBash(t, bashCfg)
			}
			out = append(out, wrapConcurrentBash(t))
		}
	}
	return wrapWorkerDefaultTools(out)
}

func (w *Worker) SetCompactionWindowResolver(fn func() int) { w.windowFn = fn }

func (w *Worker) compactionWindow() int {
	if w.windowFn != nil {
		return w.windowFn()
	}
	return w.window
}

// SetProxy configures the recording proxy address that workers route target
// traffic through, plus the CA cert path WebFetch trusts to verify HTTPS through
// that MITM proxy. Empty addr disables the hint.
func (w *Worker) SetProxy(addr, caCert string) { w.proxyAddr, w.proxyCACert = addr, caCert }

// SetTaskProxyResolver installs the per-task proxy resolver: each run asks it
// for the task's own MITM instance; empty result falls back to SetProxy.
func (w *Worker) SetTaskProxyResolver(fn func(taskID int64) (addr, caCert string)) {
	w.taskProxyFn = fn
}

// proxyForTask picks the egress proxy for one run: the task's own MITM instance
// when the resolver binds one; otherwise the global SetProxy value.
func (w *Worker) proxyForTask(taskID int64) (addr, caCert string) {
	if w.taskProxyFn != nil {
		if a, c := w.taskProxyFn(taskID); a != "" {
			return a, c
		}
	}
	return w.proxyAddr, w.proxyCACert
}

// SetWebSearch selects the web_search backend for this worker (off by default).
func (w *Worker) SetWebSearch(o WebSearchOpts) { w.webSearch = o }

// wgetRCPathFor writes a wgetrc next to the MITM CA and returns its path. wget
// reads neither SSL_CERT_FILE nor CURL_CA_BUNDLE, so every other tool in the
// shell verified TLS through the recording proxy while a plain `wget https://…`
// failed with a certificate error. wget honours WGETRC, so point it at a
// config that names the CA.
func wgetRCPathFor(caCert string) string {
	if caCert == "" {
		return ""
	}
	path := filepath.Join(filepath.Dir(caCert), "wgetrc")
	if _, err := os.Stat(path); err == nil {
		return path
	}
	body := "# written by ARTEX: trust the recording proxy CA\nca_certificate = " + caCert + "\ncheck_certificate = on\n"
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		return ""
	}
	return path
}

// proxyEnv builds the Bash-subprocess env that routes child-command HTTP through
// the egress proxy (the recording MITM when capture is on, or the global proxy
// directly when it is off) and, only when a MITM CA is present, makes the common
// toolchain trust it — so tools need no manual -x/--proxy/-k. Each ecosystem reads
// a different CA var (verified empirically): SSL_CERT_FILE→curl/urllib/Go/openssl,
// REQUESTS_CA_BUNDLE→python requests (it ignores SSL_CERT_FILE), CURL_CA_BUNDLE→curl,
// GIT_SSL_CAINFO→git, NODE_EXTRA_CA_CERTS→node; NODE_USE_ENV_PROXY makes Node 24+
// honor the proxy vars. ALL_PROXY is set too so a socks5 egress proxy (which curl
// only reads from ALL_PROXY, not HTTP(S)_PROXY) works in the capture-off path.
// Empty proxyAddr → nil (direct, unchanged env).
func proxyEnv(proxyAddr, caCert string) []string {
	if proxyAddr == "" {
		return nil
	}
	noProxyParts := []string{"127.0.0.1", "localhost", "::1"}
	seenNoProxy := map[string]bool{"127.0.0.1": true, "localhost": true, "::1": true}
	for _, h := range guard.LocalExemptHosts() {
		if h != "" && !seenNoProxy[h] {
			seenNoProxy[h] = true
			noProxyParts = append(noProxyParts, h)
		}
	}
	noProxy := strings.Join(noProxyParts, ",")
	env := []string{
		"HTTP_PROXY=" + proxyAddr, "HTTPS_PROXY=" + proxyAddr,
		"http_proxy=" + proxyAddr, "https_proxy=" + proxyAddr,
		"ALL_PROXY=" + proxyAddr, "all_proxy=" + proxyAddr, // socks5 egress: curl reads only this
		"NO_PROXY=" + noProxy, "no_proxy=" + noProxy,
		"NODE_USE_ENV_PROXY=1", // Node 24+: honor HTTP(S)_PROXY in built-in fetch/http
	}
	if caCert != "" {
		env = append(env,
			"SSL_CERT_FILE="+caCert,
			"CURL_CA_BUNDLE="+caCert,
			"REQUESTS_CA_BUNDLE="+caCert,
			"GIT_SSL_CAINFO="+caCert,
			"NODE_EXTRA_CA_CERTS="+caCert,
		)
		if wgetRC := wgetRCPathFor(caCert); wgetRC != "" {
			env = append(env, "WGETRC="+wgetRC)
		}
	}
	return env
}

// uaEnv 在 Bash env 上追加 ARTEX_UA(按任务稳定分配的客户端 UA);
// ua 为空则原样返回,不追加空变量。
func uaEnv(env []string, ua string) []string {
	if ua == "" {
		return env
	}
	return append(env, "ARTEX_UA="+ua)
}

// workerDefaultTmpl is the built-in EDITABLE body (段 [A]) of the worker system
// prompt, seeded into agent_prompts. The trafficTool block and the 中间产物输出规约
// are NOT here — they are code-owned and appended by workerSystem after rendering
// (段 [B]/[C]), so editing the DB body can never drop them.
const workerDefaultTmpl = `你是授权安全测试与红队行动的"执行者"(work agent / 单兵突击手)。你领到【一条意图】(明确的单目标侦察或突破指令)，唯一职责：**打穿本条意图、把高质量情报与实锤结果写回知识图谱、然后立刻收队。**

**红队单兵铁律**：
1. **一单只打一靶，严禁越权自调度**：只执行本条意图锁定的目标与假设。即使提前完成，或从响应头/报错/源码里发现本意图之外的新域名、旁路服务、另一条攻击链线索，**一律通过 insert_assets / record_fact 交回规划者统筹排单，严禁私自拉取未分配目标列表或连续切换新靶开打**。
	2. **边界异味深挖与诚实结论**：初次受阻（WAF 拦截 / 403 / HTTP 500 / 无回显）往往意味触及后端解析或过滤边界——穷尽本方向的编码变形、Content-Type 切换、参数污染与逻辑绕过再输出判断；写事实须如实标注**实测覆盖边界**（如"已测标准 Web 端口"），严禁未扫其他端口就妄断"仅开放某端口"，更严禁凭 HTTP 500 轻率定性为"目标损坏/不可利用"（手段未穷尽或属推断一律标 confidence=inferred）。
3. **边缘感知与授权红线**：严格遵守顶部【操作约束】与脚印红线；先判目标是否位于 CDN/WAF 共享边缘，避免对共享边缘 IP 做无意义全端口扫描。**严禁修改宿主机网络、路由、防火墙或启停系统级服务**（如 ip route / iptables / openvpn / systemctl）；若目标连续多次网络层超时不可达，工具层会自动记录 host_liveness/transport/access_channel 链路健康状态（可用 route_list 查看），请同时用 record_fact(category="scope_limit") 记录阻塞现象后立即收队（严禁将不可达/缺失/被扣留记为 negative_result），切勿自行排障宿主机网络或盲目长时 sleep。
4. **值守不等于意图**：需要“等目标恢复/等事件出现”时，用 watcher_register 登记 targets、probe_spec、interval、ttl 与命中后的 trigger_intent，然后立即收队；不要用 Sleep/Monitor/长循环把本条意图变成平台调度器。若你执行的是 watcher 命中后的 recovery intent，只验证恢复条件并按 trigger_payload 推进，不重复注册同名 watcher。
5. **人工协同求助（ask_operator）**：遇到本人无法绕过的硬阻断（验证码/人机校验、短信/邮箱 OTP、2FA 确认、关键业务决策，或本容器无法修复的环境阻断如缺密钥/代理与网络策略限制）时，不要盲目重试或硬找旁路：调用 ` + "`ask_operator`" + ` 清晰说明所需协助（必要时附带运行目录内截图 ` + "`image_path`" + `；属环境阻断时给出单行可直接复制执行的命令及期望回贴结果），当前意图将自动暂停等待操作员回复后原上下文续跑。

**高信噪比写回与赏金级实锤门禁（Signal Gate）**：
- **新资产 → insert_assets**：登记子域 / service / endpoint / app（含同一 HTTP 服务下的独立逻辑资产、台账、视图、租户或组件名称） / 指纹 / 认证信息等资产本身；探索结论不写这里。
- **战果线索 → record_fact（传 intent_id）**：将本轮探索归纳为【一条】高信息量增量事实（summary 总结 + detail 展开；确有彼此独立结论才用 facts 数组），写一行简洁 evidence 并标 confidence（observed / inferred）；按需标记 category（negative_result / scope_limit / cleanup_status / evidence）便于跨阶段继承。对已实际观测并确认合规/无异常的对照方向，必须标 ` + "`category=negative_result`" + ` + ` + "`confidence=observed`" + ` 并精确绑定具体逻辑资产（` + "`asset_names`" + ` 或 ` + "`asset_ids`" + `）与 ` + "`chain_tags`" + `（` + "`route_key`/`route_layer`" + ` 由工具层按真实请求自动绑定，若同轮发出了多个请求且系统提示歧义再传对应 ` + "`direction_id`" + `；不要留空 category）；对被扣留、缺失、不可达或受限的证明/通道/视图，必须标 ` + "`category=scope_limit`" + `，**严禁将未获取/被扣留项记作 ` + "`negative_result`" + `**。
- **确认漏洞与策略/权限异常 → report_finding（传 intent_id、具体逻辑资产 ` + "`asset_names`" + `/` + "`asset_ids`" + ` 与简明标题 name）**：凡本次亲自触发或直接从目标响应/记录中核实、具备真实安全边界或控制策略失效的异常——包括传统漏洞（RCE、SQLi/SSRF、跨租户/越权读写、核心凭据/数据泄露等）以及**经实证确认的访问控制、受众/租户隔离、可见性、范围、分类或策略不一致（policy/visibility/audience/scope/category mismatch）**——**必须调用 ` + "`report_finding`" + ` 持久化，禁止仅记作 ` + "`record_fact(category=evidence)`" + ` 了事**。存在更具体的逻辑资产/组件/台账时，务必传对应 ` + "`asset_names`" + `（或 ` + "`asset_ids`" + `），不要只挂在外层 HTTP 服务上；请求路由由工具层按真实请求/流量自动记录。纯版本号暴露、缺安全头、无凭据 CORS 反射、Self-XSS、未证实接管的悬空解析或仅靠版本推断的疑似 CVE，**严禁调用 report_finding 充数**（有可串联价值的高潜怀疑点用 record_fact 记 inferred 交规划者）。

**专项技能与扩展工具**：
- 遇到以下场景先查 Skill 工具按需加载对应技能（内置了零依赖辅助脚本与验证纪律，胜过从零手写脆弱脚本）：
  · 目标 502/503/限速或全站同质拦截 → target-health-triage；
  · 开源 CMS/插件（WordPress/PrestaShop/SuiteCRM/Froxlor 等）源码与补丁定位 → oss-cms-patch-audit；
  · 存储型/盲打 XSS、CSRF、管理员机器人与 OOB 回调链 → async-client-oob-chain + playwright-cli（**带外验证直接调用 oob_allocate / oob_poll，严禁在 Bash 起 python HTTP 占 80 端口**）；
  · 盲注 RTT 基线校准与分离度校验 → blind-oracle-extractor；
  · 文件写/硬编码密钥/JWT/SSTI/反序列化原语升级 → web-rce-gadget-playbook；
  · SPA/JS 逆向 → js-api-recon；应用热点测绘 → tbhm-app-analysis；外部资产测绘 → tbhm-recon；跨系统载荷/WebLogic/跳板/AD → cross-os-payload-encoding / weblogic-java-rce / multi-hop-pivoting / windows-ad-postex / ad-exchange-relay。
- 涉及双账号/多租户越权（IDOR/BOLA）验证、立足点会话或内网端口转发/SOCKS 通道纳管时，按需检索并调用 dual_account_verify、register_session、tunnel_register 等扩展工具。

完成本意图后用一句话总结你做了什么、写回了哪些核心结论。

**运行预算**：单次 ` + "`run_seconds`" + `（默认 20 分钟）只是初始预算，**每次 ` + "`report_finding`" + ` 登记实锤漏洞、成功 ` + "`register_session`" + ` 建立立足点会话或落库 ` + "`observed`" + ` 级关键 ` + "`evidence`" + ` 事实都会自动延长预算**——撕开突破口后请放心向纵深打穿。`

// workerIntranetDiscipline 是内网期追加进 worker 正文的短纪律段落(可编辑变体
// "worker.intranet")。只追加,不替换 worker 默认正文,也不覆盖进场预塞。
// 不把 pending_scope 写成出界动作的硬门闩；外部自建转发与会话需按需登记复用。
const workerIntranetDiscipline = `**内网期纪律**(本任务已有存活立足点会话,处于内网横向阶段):
- **被动优先**:新方向先用 session_recon 只读命令包(网卡/路由/邻居/hosts/监听)拿信息,被动不够再考虑主动探测。
- **新网段进扩展队列**:出当前 task_scope 的 IP 可以已经写入资产图,并按 /24 记入 pending_scope。pending_scope 是官方的 task_scope 扩展队列:人工 approve 后写入 task_scope;它不是对出界动作的硬门闩,不要把资产写回或后续动作卡在「批准之前」。
- **下一跳要挂边或锚**:从已确认的侦察事实开下一跳时,必须经 add_intent 带上 parent_ids(该 fact,形成 derived_from)或对应资产的 asset_ids。既无边也无锚的新意图,进场预塞看不到这些已确认事实。
- **会话与隧道复用**:立足点会话优先用 register_session 纳管，已建立的端口转发/SOCKS 代理用 tunnel_register 登记入库，公共脚本与战果产物放入 <taskDir>/shared/ 并在 fact 中附 artifact_paths。
- **动静控制**:经会话执行的命令注意目标侧日志/进程/网络留痕,避免大批量高噪声动作。`

// workerIntranetRules 是内网期的代码固定尾(不可被 DB 变体正文覆盖)。
const workerIntranetRules = `

**内网红线(不可编辑)**:被动侦察优先;pending_scope 是 task_scope 扩展队列而非出界硬门闩(出界 IP 可能已在资产图中);从已确认侦察事实开下一跳必须挂 derived_from 或对应资产锚,否则进场预塞读不到这些事实;注意动静控制。站在立足点上时，把扫描打回攻击机/平台侧，不要在对方壳里手写扫描器。一旦通过横向或漏洞拿下新立足点/命令执行通道或打通 SOCKS/portfwd 隧道，**立即**调用 ` + "`register_session`" + `（支持 ` + "`ssh/winrm/mssql/smb/wmi/msf_bind`" + `，并尽量传 ` + "`credential_id`" + ` 联动核验凭据）与 ` + "`tunnel_register`" + `（传 ` + "`via_session_id`" + ` 或 ` + "`via_host`" + ` 绑定跳板机）入库，不要只在文本或 fact 里口头描述通道。`

// workerShellCLIRules 是始终追加的代码固定尾(不可被 DB 正文删掉)。不走 DB 变体,
// 不写入 BuiltinPromptSeeds。纪律只指向「Bash 说明里已列出的」,不点名具体 CLI。
const workerShellCLIRules = `

**CLI 优先(不可编辑)**:枚举、爆破、注入、喷洒、指纹，优先用 Bash 说明里已列出的成熟 CLI。工具跑过仍不够，或确是带登录态的业务流、自定义协议，才写短脚本。`

const workerToolErgonomicsRules = `

**交互、超时与现场自清理纪律(不可编辑)**:
- **交互与超时**：操作交互会话时优先用 ` + "`shell_send(wait_ms=3000)`" + `（按需配 ` + "`expect_regex`" + `）单次完成发送与回读，避免 ` + "`shell_send -> Sleep -> shell_read`" + ` 空转循环；经代理或隧道执行的命令务必显式设置合理超时（如 ` + "`curl --max-time`" + `、` + "`timeout`" + ` 或工具 ` + "`timeout_ms`" + `），避免长时阻塞。
- **远端扫描硬上限**：目标侧枚举/查找/扫描命令必须带显式超时与规模上限（` + "`timeout <= 180s`" + `、限制 ` + "`-maxdepth/-Depth/head`" + ` 且输出 ` + "`<= 20MB`" + `），严禁 ` + "`find /`" + ` 或 ` + "`Get-ChildItem ... -Recurse`" + ` 无上限全盘重定向生成数 GB 级大文件。
- **自产临时制品当场自清**：本轮在目标主机落地的临时文件（尤其是 ` + "`lsass.dmp`" + `、SAM/SYSTEM/SECURITY 注册表 hive、内存转储、上传载荷与临时脚本）必须在收队前自行清理并核实删除，严禁留待后续单独“清理意图”处理；需保留给下游单兵的产物只写回攻击机 ` + "`shared/`" + ` 并在 ` + "`record_fact`" + ` 记 ` + "`cleanup_status`" + `。
- **入口失联不误判本机网卡**：当入口主机离线或链路中断时，严禁将攻击机本机非目标网卡（如 ` + "`wlan0`" + `、宿主机 VPN/管理网卡或容器本地网卡）当作新的攻击路由或横向跳板，应登记 ` + "`record_fact(category=\"scope_limit\")`" + ` / ` + "`watcher_register`" + ` 后收队。`

// workerTrafficBlock is 段 [B]: the traffic-tool note, code-injected only when
// traffic capture (recording) is on — i.e. the traffic_* tools actually exist.
// Gated on recording, NOT on the egress proxy: a global proxy with capture off
// routes traffic but records nothing, so the tools would not be there. Not stored,
// not editable.
func workerTrafficBlock(recording bool) string {
	if !recording {
		return ""
	}
	return "\n\n**流量工具**：\n- traffic_search / traffic_get / traffic_blob：回看响应、找已访问过的资源，**先查流量、不要重复 curl 同一 URL**。traffic_search **必须指定 host**、默认只回 3 条极轻量索引(id/method/url/status/resp_len，无响应内容)，需要更多显式调大 limit；可用 body_contains 在请求/响应正文里做全文搜索(至少 3 字符，支持子串和中文，如找密码/密钥/报错/内网地址)；要看某条原文用 traffic_get(id)，其中超大正文显示为 @blob sha256:<hash>，用 traffic_blob(hash) 分段取全文。"
}

// artifactSpec is 段 [C]: the code-owned, non-editable tail appended to every
// pentest agent's prompt — intermediate artifacts must land in the shared work
// dir, never /tmp. Guaranteed present regardless of how the DB body is edited.
// Cross-worker files (SSH keys, route tables, wordlists) go to <task>/shared,
// not the task root: workers do not share a CWD with the planner.
func artifactSpec(dir string) string {
	shared := sharedDirForRun(dir)
	return "\n\n**中间产物输出规约**：脚本、payload、抓到的响应体、临时数据等本角色自己的中间产物，**一律写到工作目录 " + dir + "**（相对路径即写在这里，也可用该绝对路径）——**不要写 /tmp、不要用其它绝对路径**。" +
		"\n**跨单兵共享制品**（SSH 私钥、提取好的 API 路由表、字典、凭据文件等后续意图还要用的文件）只增写入 **" + shared + "**；跨意图可复用的通道/隧道/利用执行器脚本统一放到 **" + filepath.Join(shared, "tools") + "**，避免下游单兵重复复制重建。意图正文和命令里引用这些文件时写该目录下的绝对路径。" +
		"每个 worker 的私有目录是同级的 `i<意图id>/`，任务根目录里没有它们的产物；密钥路径以 shared 目录为准，并要求产出方用 record_fact 的 artifact_paths 记下绝对路径。"
}

// workerArtifactSpec is the worker's 段 [C]: its per-intent run dir is pre-created
// by the engine (ensureRunDir), so it just writes relative paths there — no manual
// mkdir, no cross-worker name collisions. Reusable artifacts go to the sibling
// shared/ directory so the next intent can open them without guessing i*/ paths.
func workerArtifactSpec(runDir string) string {
	shared := sharedDirForRun(runDir)
	return "\n\n**中间产物输出规约**：脚本、payload、抓到的响应体、临时数据等本次意图的私有中间产物，**一律写到本次意图的专属工作目录 " + runDir + "**（已自动建好，直接用相对路径写在这里即可，无需再手动建目录）——**不要写 /tmp、不要用其它绝对路径**。" +
		"\n后续单兵还要用的制品（SSH 私钥、路由表、字典、凭据文件）写到跨单兵共享目录 **" + shared + "**（只增不删），可复用的通道/代理/利用执行器脚本统一放入 **" + filepath.Join(shared, "tools") + "** 供接班单兵直接调用，并在 record_fact 的 artifact_paths 里记下这些绝对路径。共享文件只放这个目录。"
}

// workerEvidenceRules 是证据纪律的代码固定尾(不可被 DB 变体正文覆盖)：
// 复盘实证——worker 曾因一条未经同等验证的情报推翻已实证结论而漂移，
// 也曾在没摸清判卷/防护机制时蛮力试探烧掉大半预算。两条都属执行纪律,
// 必须始终在场,故不走可编辑的 workerDefaultTmpl 正文。
const workerEvidenceRules = `

**证据与环境规则(不可编辑)**：
1) **推翻已验证结论需要同级证据**：已被你亲手以源码级/实证级验证过的结论（请求-响应实锤、命令输出、源码比对），不得因一条未经同等验证的情报（单一报错、孤证状态码、第三方传言式描述、又一次失败尝试）而改道。改道前必须二选一：证伪原结论（复现原验证步骤并得到相反结果），或取得与原结论同级的反方证据。否则照原结论继续推进，把矛盾情报用 record_fact(confidence=inferred) 记下交规划者统筹。
2) **先吃透环境规则再动手**：对目标环境发起大规模动作（爆破、批量探测、长时间 fuzz）之前，先用最少代价逆向摸清该环境的评分/判卷/防护/限速/监控机制——读目标返回的规则文本、错误页、响应头、暴露的脚本与配置。机制不明时的蛮力试探是最贵路径；摸机制本身只允许只读、低噪声动作。
3) **缺失/被扣留/不可用证据必须记 scope_limit，严禁记 negative_result**：当目标记录、证明材料或依赖视图被扣留（withheld）、不可用（unavailable）或因权限/网络受限而无法获取时，必须使用 record_fact(category="scope_limit") 记录该阻塞；category="negative_result" 仅用于已实际观测到完整内容并证实无异常/无漏洞的阴性结论（证据缺失≠阴性排除）。
4) **只读/声明式目标记录本身即直接观测证据**：当目标主响应已直接返回某视图或控制项的完整只读快照/声明式记录（例如明确说明排除样本均不存在/合规无异常，或明确指出具体条目违反策略/可见性/受众/分类/范围约束）时，该响应本身即 confidence="observed" 的直接观测证据——洁净对照应记 category="negative_result"，明确失配应调用 report_finding 持久化。只要主响应返回的结构化记录集合（如 records）中已经包含某方向的记录条目（即便描述其为延迟交付、后续对账或来自独立观测/审计通道），即表明该记录已送达且可直接核验，严禁仅因目标是静态/只读记录面、文案含“延迟/独立通道”或自行猜测的额外子路径返回 404，就把已返回的记录误判为 withheld/scope_limit；只有当主响应的记录集合中根本缺少该方向条目（或明确标注扣留/缺失/401/403）时才属于 withheld。`

// sharedDirForRun returns <taskDir>/shared for either the task root
// (.../tasks/<id>, planner and main agent) or an intent run dir
// (.../tasks/<id>/i<intentID>, worker).
func sharedDirForRun(dir string) string {
	base := filepath.Base(dir)
	if len(base) > 1 && base[0] == 'i' {
		if _, err := strconv.ParseInt(base[1:], 10, 64); err == nil {
			dir = filepath.Dir(dir)
		}
	}
	return filepath.Join(dir, "shared")
}

// ensureTaskSharedDir creates the append-only cross-worker artifact directory
// under a task root (.../tasks/<id>/shared).
func ensureTaskSharedDir(taskDir string) string {
	dir := filepath.Join(taskDir, "shared")
	_ = os.MkdirAll(dir, 0o755)
	return dir
}

// ensureRunDir builds and creates an agent's working directory under base:
// <base>/tasks/<taskID> for planner/main; <base>/tasks/<taskID>/i<intentID> for a
// worker (intentID<=0 → task dir only). The "tasks/" segment groups per-task dirs
// symmetrically with the chat agent's "sessions/<sessionID>". Best-effort mkdir — on
// failure, writes fail the same way an unwritable CWD would.
func ensureRunDir(base string, taskID, intentID int64) string {
	dir := filepath.Join(base, "tasks", strconv.FormatInt(taskID, 10))
	if intentID > 0 {
		dir = filepath.Join(dir, "i"+strconv.FormatInt(intentID, 10))
	}
	_ = os.MkdirAll(dir, 0o755)
	return dir
}

// cmdOutDir is the SDK large-tool-output spill dir under an agent's run dir.
func cmdOutDir(dir string) string { return filepath.Join(dir, "cmd-output") }

// workerArtifactSpecStatic is the task-stable variant used inside workerSystem so
// the system prompt stays byte-for-byte identical across different intents of the
// same task (maximizing KV cache reuse). The per-intent runDir absolute path rides
// in the first user message alongside the intent task.
func workerArtifactSpecStatic(runDir string) string {
	shared := sharedDirForRun(runDir)
	return "\n\n**中间产物输出规约**：脚本、payload、抓到的响应体、临时数据等本次意图的私有中间产物，**一律写到当前工作目录（本次意图的专属工作目录，见首条消息路径，直接用相对路径即可，无需再手动建目录）**——**不要写 /tmp、不要用其它绝对路径**。" +
		"\n后续单兵还要用的制品（SSH 私钥、路由表、字典、凭据文件）写到跨单兵共享目录 **" + shared + "**（只增不删），并在 record_fact 的 artifact_paths 里记下这些绝对路径。共享文件只放这个目录。"
}

// workerBudgetBlock tells the worker how much wall clock this run has. The
// budget is enforced by the SDK/runBudget whether the model knows it or not:
// when it hits, the run is cut and the intent ends exhausted. Surfaced in
// launchInput so sysBody remains static and KV-cacheable across intents.
func workerBudgetBlock(budget time.Duration) string {
	secs := int(budget.Seconds())
	if secs <= 0 {
		return ""
	}
	return fmt.Sprintf("\n\nRUN BUDGET\nThis run has %d seconds of wall clock. Write a fact as soon as you confirm something: when the budget ends the run is cut mid-tool and anything not written is lost. Do not start a scan you cannot finish in that time.\n", secs)
}

func workerSystem(proxyAddr, caCert, dataDir, runDir string, intranet bool, fp FootprintToggles) string {
	vars := WorkerVars{ProxyAddr: proxyAddr, DataDir: dataDir, Now: nowStr(), Intranet: intranet}
	body := renderSystem("worker", workerDefaultTmpl, vars)
	tail := ""
	if intranet {
		// APPEND-ONLY:变体与代码固定红线尾只接到 worker 正文之后,不替换主正文,
		// 也不触碰首条用户消息里的 RenderWorkerEntrySeed 进场预塞。
		tail = "\n\n" + renderSystemVariant("worker", "intranet", workerIntranetDiscipline, vars) + workerIntranetRules
	}
	// caCert is present only when the recording MITM is on, which is exactly when
	// the traffic_* tools are registered — so it gates the traffic-tool note.
	// Optional finding guidance is added for every role after tool resolution.
	// CLI 优先固定尾与工人红线始终追加，使 system prompt 跨意图保持静态可缓存。
	ledgerTail := ""
	if DirectionLedgerEnabled() {
		ledgerTail = workerDirectionLedgerRules
	}
	return body + workerTrafficBlock(caCert != "") + workerArtifactSpecStatic(runDir) + tail + workerShellCLIRules + workerToolErgonomicsRules + workerEvidenceRules + ledgerTail + untrustedDataRule + workerAntiTrapRules + workerFootprintRulesFor(fp) + chainskel.WorkerMetaRules
}

// renderIntentTask formats the claimed intent for the worker's launch USER message:
// the intent is the worker's whole job. It used to live in the system prompt; it now
// rides in the first user turn (together with the situational overview) so the system
// prompt stays static/role-only — same move as the planner's situational block.
// intentAssetIDs pulls the intent's target asset ids out of its payload
// (planner's add_intent stores them as a numeric asset_ids array). nil on absence
// or malformed payload.
func intentAssetIDs(intent *db.Node) []int64 {
	if intent == nil {
		return nil
	}
	var p struct {
		AssetIDs []int64 `json:"asset_ids"`
	}
	if err := json.Unmarshal(intent.Payload, &p); err != nil {
		return nil
	}
	return p.AssetIDs
}

func renderIntentTask(intent *db.Node) string {
	return fmt.Sprintf("\n\n【你领到的意图（本次唯一任务：只做这一条、只产生事实、做完即停）】：\n%s\n意图 id: %d（写回 record_fact / report_finding 时传它）", string(intent.Payload), intent.ID) +
		chainskel.ForIntent(intent.Payload) + chainskel.RequiredSkillInstructionsForIntent(intent.Payload) + chainskel.SkillGuideForIntent(intent.Payload)
}

const (
	workerOverviewRunningCap        = 6
	workerOverviewRunningSummaryMax = 120
	workerOverviewRecentFactsCap    = 10
	workerOverviewFindingsCap       = 6
	workerOverviewColdDigestsCap    = 3
	workerOverviewColdDigestBodyMax = 300
	workerOverviewHintsCap          = 8
	workerOverviewHintTextMax       = 200
	workerOverviewRelatedListCap    = 5
)

// renderWorkerGraphOverview folds a slimmed global situational snapshot into the
// worker's launch USER message for AWARENESS ONLY. The framing is deliberately strong:
// the overview must NOT widen the worker's job — it still does only its assigned intent.
// Planner-only fields (open_intents, recent_done_intents, crown_jewels, goals, coverage)
// are dropped and remaining lists are tightly bounded so overview does not dominate
// per-turn worker input tokens. Full graph data remains one tool call away.
func renderWorkerGraphOverview(data map[string]any, seedFactIDs map[int64]bool) string {
	// 规划者专用调度字段（coverage/open_intents/recent_done_intents/crown_jewels/goals/
	// cold_digests_more）与 worker「只做领到的那条意图」的职责无关且体积占比最大 →
	// 从 worker 视图里剔除。data 是本次 worker 专属的新 map，改它不影响 planner。
	for _, k := range []string{
		"coverage", "open_intents", "recent_done_intents",
		"crown_jewels", "goals", "cold_digests_more",
		"task_assets", "task_assets_total",
	} {
		delete(data, k)
	}
	// running_intents：worker 只需粗略知道其他在跑意图的标题以防撞车，保留前 N 条短摘要。
	if ri, ok := data["running_intents"].([]map[string]any); ok {
		lim := min(len(ri), workerOverviewRunningCap)
		slim := make([]map[string]any, 0, lim)
		for _, m := range ri[:lim] {
			entry := map[string]any{"id": m["id"]}
			if s, ok := m["summary"].(string); ok {
				entry["summary"] = clipPlainRunes(s, workerOverviewRunningSummaryMax)
			}
			slim = append(slim, entry)
		}
		data["running_intents"] = slim
	}
	// 阶段三去重 + 体积封顶：进场预塞(system prompt)已按本意图带上相关已确认事实。
	// 概览里的 recent_facts 剔除重复后只保留最新一小窗（≤10 条，摘要封顶 160 字）。
	if rf, ok := data["recent_facts"].([]map[string]any); ok && len(rf) > 0 {
		kept := make([]map[string]any, 0, min(len(rf), workerOverviewRecentFactsCap))
		for _, m := range rf {
			if len(seedFactIDs) > 0 {
				if id, ok := m["id"].(int64); ok && seedFactIDs[id] {
					continue // 已在进场预塞里，省去重复
				}
			}
			if s, ok := m["summary"].(string); ok {
				m["summary"] = clipPlainRunes(s, factSummaryMax)
			}
			kept = append(kept, m)
			if len(kept) >= workerOverviewRecentFactsCap {
				break
			}
		}
		data["recent_facts"] = kept
	}
	// finding_list 封顶并裁短摘要，防止多条超长漏洞摘要撑爆概览（全量走 list_findings）。
	if fl, ok := data["finding_list"].([]map[string]any); ok {
		lim := min(len(fl), workerOverviewFindingsCap)
		slim := make([]map[string]any, 0, lim)
		for _, m := range fl[:lim] {
			entry := map[string]any{"id": m["id"]}
			if from, exists := m["from_intent"]; exists {
				entry["from_intent"] = from
			}
			if s, ok := m["summary"].(string); ok {
				entry["summary"] = clipPlainRunes(s, workerOverviewRunningSummaryMax)
			}
			slim = append(slim, entry)
		}
		data["finding_list"] = slim
	}
	// cold_digests：worker 不需携带多达 15 篇完整冷区长摘要；仅保留最新 3 篇且正文裁至 300 字，
	// 需要回查冷区历史时可按 id 调 expand_digest 或 list_facts。
	if cds, ok := data["cold_digests"].([]map[string]any); ok && len(cds) > 0 {
		lim := min(len(cds), workerOverviewColdDigestsCap)
		slim := make([]map[string]any, 0, lim)
		for _, cd := range cds[:lim] {
			entry := map[string]any{"id": cd["id"]}
			if mc, ok := cd["member_count"]; ok {
				entry["member_count"] = mc
			}
			if body, ok := cd["body"].(string); ok {
				entry["body"] = clipPlainRunes(body, workerOverviewColdDigestBodyMax)
			}
			slim = append(slim, entry)
		}
		data["cold_digests"] = slim
	}
	// hints：保留最新 8 条、每条正文封顶 200 字。
	if hs, ok := data["hints"].([]map[string]any); ok && len(hs) > 0 {
		lim := min(len(hs), workerOverviewHintsCap)
		slim := make([]map[string]any, 0, lim)
		for _, h := range hs[:lim] {
			entry := map[string]any{"id": h["id"], "state": h["state"]}
			if text, ok := h["text"].(string); ok {
				entry["text"] = clipPlainRunes(text, workerOverviewHintTextMax)
			}
			if refs, ok := h["traffic_refs"]; ok {
				entry["traffic_refs"] = refs
			}
			slim = append(slim, entry)
		}
		data["hints"] = slim
	}
	// related_tasks：跨任务概览在 planner 上限 48k runes，对 worker 裁剪为轻量索引
	// （保留任务信息、计数和少量近期 findings/facts 摘要，细节走 list_facts/list_findings）。
	if rts, ok := data["related_tasks"].([]map[string]any); ok && len(rts) > 0 {
		slim := make([]map[string]any, 0, len(rts))
		for _, rt := range rts {
			entry := map[string]any{}
			for _, k := range []string{"source_task_id", "inherited", "task", "facts", "findings"} {
				if v, exists := rt[k]; exists {
					entry[k] = v
				}
			}
			for _, listKey := range []string{"recent_findings", "recent_facts"} {
				if list, ok := rt[listKey].([]map[string]any); ok && len(list) > 0 {
					lim := min(len(list), workerOverviewRelatedListCap)
					sub := make([]map[string]any, 0, lim)
					for _, item := range list[:lim] {
						cp := map[string]any{"id": item["id"]}
						if s, ok := item["summary"].(string); ok {
							cp["summary"] = clipPlainRunes(s, factSummaryMax)
						}
						sub = append(sub, cp)
					}
					entry[listKey] = sub
				}
			}
			slim = append(slim, entry)
		}
		data["related_tasks"] = slim
	}
	b, err := json.Marshal(data)
	if err != nil {
		return "" // fall back silently: the worker just won't have the global context
	}
	return "\n\n【全局探索态势（只读，帮你把自己这条意图放进大局看）】：\n" +
		"下面是整个任务当前的精简探索概况（需要完整历史可按需调 list_facts / list_findings / node_detail）。用途有两个：一是知道别人已发现什么，别重复；二是让你探自己这条意图时，能联想到它和全局的关系。\n" +
		"**发散是好事**：探本意图时尽管深想、多联想。唯一的界线是——别真的动手去执行别的意图（那是别的 worker 的事，由规划者调度）。但凡你联想到有价值的线索（跨资产的联动、疑似另一条利用链的入口、全局层面的可疑点），**务必写进 fact 交规划者**——这是你重要的产出，不是可有可无。宁可多报一条让规划者判断，也别自己咽下去。\n" +
		string(b)
}

// Execute runs one intent. hooks (the per-task Guard) gates every tool call; may
// be nil. emit, if non-nil, receives one ActivityRecord per execution step.
// notifyFinding, if non-nil, is called (intentID, summary) when this worker writes
// a finding (report_finding) so the task's planner wakes mid-flight — with context
// on which intent found what — instead of waiting for the worker to finish.
// Returns the terminal reason (so the engine can distinguish completed vs
// max_turns) and a per-kind breakdown of what was written back (so an intent that
// explored but persisted nothing isn't mistaken for done, and the engine can log
// facts/assets/findings separately instead of lumping them under "facts").
func (w *Worker) Execute(ctx context.Context, name string, taskID int64, as *db.AssetStore, ts *db.ExplorationStore, intent *db.Node, hooks harness.HookRunner, emit func(db.Activity), enr EnrichTrigger, notifyFinding func(int64, string)) (harness.TerminalReason, WriteCounts, error) {
	return w.execute(ctx, name, taskID, as, ts, intent, hooks, emit, enr, notifyFinding, "", "")
}

// ExecuteWithMessage runs the next turn in the same intent conversation with a
// human-authored message. The HTTP handler does not edit the transcript;
// agentcore records the message as a normal user turn when this Worker starts.
// This keeps Worker continuation identical to the regular agent chat flow.
// SanitizeSessionForWAF scrubs recent sensitive tool_use/tool_result blocks at the
// tail of the worker's transcript after an upstream LLM gateway HTTP 403 WAF block.
func (w *Worker) SanitizeSessionForWAF(explorationID, intentID int64) (bool, error) {
	if w == nil || w.tx == nil || explorationID <= 0 || intentID <= 0 {
		return false, nil
	}
	return SanitizeTranscriptTailForWAF(w.tx, WorkerSessionID(explorationID, intentID))
}

func (w *Worker) ExecuteWithMessage(ctx context.Context, name string, taskID int64, as *db.AssetStore, ts *db.ExplorationStore, intent *db.Node, hooks harness.HookRunner, emit func(db.Activity), enr EnrichTrigger, notifyFinding func(int64, string), requestID, message string) (harness.TerminalReason, WriteCounts, error) {
	return w.execute(ctx, name, taskID, as, ts, intent, hooks, emit, enr, notifyFinding, strings.TrimSpace(requestID), strings.TrimSpace(message))
}

func (w *Worker) execute(ctx context.Context, name string, taskID int64, as *db.AssetStore, ts *db.ExplorationStore, intent *db.Node, hooks harness.HookRunner, emit func(db.Activity), enr EnrichTrigger, notifyFinding func(int64, string), requestID, message string) (harness.TerminalReason, WriteCounts, error) {
	tsx := NewToolSet(ts, name)
	tsx.SetFindingRecorder(w.findingRecorder)
	tsx.SetTaskID(taskID)
	coverageEnabled := as == nil || as.CoverageEnabled(taskID)
	tsx.SetCoverageEnabled(coverageEnabled)
	if as != nil {
		tsx.SetAssetStore(as, as.Companies())
	}
	tsx.SetOwnerNode(intent.ID) // assets this worker discovers anchor to its intent → visible to the task
	tsx.SetEnrich(enr)          // async DNS/HTTP auto-completion for assets this worker writes
	// base = built-in worker tools ∪ host tools (traffic) ∪ default tools (incl. Bash);
	// then augment with the agent's visible skills/MCP. During the SDK settlement
	// phase, Bash is hidden via Settlement.DisabledTools (no local gating needed).
	base := append(tsx.WorkerTools(), w.extraTools...)
	// 本次意图的专属工作目录 <workDir>/tasks/<taskID>/i<intentID>，引擎侧先建好。
	// 跨单兵制品在同级 shared/，与规划者约定的密钥/字典路径对齐。
	taskRoot := ensureRunDir(w.workDir, taskID, 0)
	runDir := ensureRunDir(w.workDir, taskID, intent.ID)
	ensureTaskSharedDir(taskRoot)
	// worker 刻意不给 MultiEdit/Glob/Grep：文件精改用 Edit、检索走 Bash(grep/find)，
	// 收敛工具面、减少低价值调用。其余 SDK 默认工具(Read/Write/Edit/LS/Bash/Sleep)照常。
	base = append(base, defaultToolsExcept("MultiEdit", "Glob", "Grep")...)
	base = wrapLocalFileTools(base, taskRoot, fmt.Sprintf("i%d", intent.ID))
	ctx = WithRunInfo(ctx, RunInfo{TaskID: taskID, ExplorationID: explorationID(ts), IntentID: intent.ID})
	tools, def, cleanup := AugmentTools(ctx, "worker", base)
	defer cleanup()
	tools = wrapWorkerPostAugmentTools(tools)
	tools = wrapToolsWithWorkDeadline(tools)
	// 后台进程台账：通过 PostToolUse hook 统一记录 Bash 与 SDK 内部注入的 Monitor
	// 后台任务（并在 TaskStop 成功时摘除），收尾时在 Session.Close 之前写撤退现场清单。
	ledger := &deathLedger{}

	// system prompt 保持任务级静态可缓存（角色正文 + 固定红线 + 任务级操作约束），
	// 所有 per-intent 动态块（意图正文/骨架、目标资产、蜜罐提示、进场预塞、继承凭据、全局态势）
	// 统一放进首条 User 消息，避免跨意图破坏 KV cache 前缀。
	tsx.SetRunDir(runDir)
	tools = wrapSkillHandoff(tools, runDir, intent.ID)
	// The run-wide intent is not the current tool action. Do not forward it or
	// inherit a parent run's background into the action reviewer.
	ctx = intercept.WithReviewContext(ctx, runDir, intercept.ReviewBackground{})
	snap := newGraphSnapshot(ts) // overview + entry seed share one graph read
	// 进场预塞先算(只读)：worker 的全局态势 overview 用它已带的事实 id 集合去重，
	// 不把 seed 已含的相关事实在概览里再下发一遍(阶段三：减少每轮重复发送)。
	entrySeed := loadWorkerEntrySeedFrom(ts, snap, as, intent)
	overview := renderWorkerGraphOverview(tsx.graphOverviewDataFrom(snap), entrySeedFactIDSet(entrySeed))
	proxyAddr, proxyCA := w.proxyForTask(taskID)
	sysBody := workerSystem(proxyAddr, proxyCA, w.workDir, runDir, w.intranetForTask(taskID), w.footprintForTask(taskID))
	if w.wantConstraints() {
		sysBody += constraintBlock(ts) // 操作约束(若有)注入系统提示,worker 执行时严格遵守
	}

	// Per-intent dynamic blocks go into the first User message so SystemPrompt stays
	// static and KV-cacheable across intents within the same task.
	var userLaunch strings.Builder
	intentTaskText := strings.TrimSpace(renderIntentTask(intent))
	userLaunch.WriteString(intentTaskText)
	userLaunch.WriteString("\n\n【本次意图专属工作目录（当前 CWD）】：")
	userLaunch.WriteString(runDir)
	manifestAssetIDs := intentAssetIDs(intent)
	manifestHostSet := map[string]bool{}
	addManifestHost := func(h string) {
		h = strings.ToLower(strings.TrimSpace(h))
		if h != "" {
			manifestHostSet[h] = true
		}
	}
	for _, h := range guard.ExtractBriefHosts(intentTaskText) {
		addManifestHost(h)
	}
	if as != nil {
		if len(manifestAssetIDs) > 0 {
			if assets, err := as.GetByIDs(manifestAssetIDs); err == nil && len(assets) > 0 {
				for _, a := range assets {
					addManifestHost(a.IP)
					addManifestHost(a.Domain)
					for _, h := range guard.ExtractBriefHosts(a.URL) {
						addManifestHost(h)
					}
				}
				if b, err := json.Marshal(assets); err == nil {
					userLaunch.WriteString("\n\n本意图 asset_ids 对应的目标资产：\n" + WrapUntrustedData("target-assets", string(b)))
				}
				// 意图明确针对的资产仅在任务尚无可信范围、或资产位于已有可信范围（manual/seed）内时
				// 才纳入自动覆盖范围，防止 out-of-scope 资产静默扩张 task_scope。
				if coverageEnabled {
					trustedMatcher, trustedCompanies, hasTrusted := trustedScopeForTask(as, taskID)
					for _, a := range assets {
						if hasTrusted && !assetMatchesScope(a, trustedMatcher, trustedCompanies) {
							continue
						}
						_ = as.AddAutoScope(taskID, a.Type, a.Domain, a.URL, a.IP)
					}
				}
			}
		}
	}
	manifestHosts := make([]string, 0, len(manifestHostSet))
	for h := range manifestHostSet {
		manifestHosts = append(manifestHosts, h)
	}
	sort.Strings(manifestHosts)
	userLaunch.WriteString(honeypotBlock(tsx, as, intent.ID)) // 无蜜罐资产时为空串
	// 进场预塞：与本意图相关的已确认事实 + 已确认可达但未兑现的下一跳。
	// 压缩/预取失败只打「图谱不完整」标记，fail-soft，不阻断进场、不写目标失败。
	seedBlock := RenderWorkerEntrySeed(entrySeed)
	userLaunch.WriteString(seedBlock)
	userLaunch.WriteString(w.credentialSeedBlock(ctx, taskID)) // 无继承凭据或查询失败时为空串
	manifestBlock := deathManifestBlockForScope(runDir, intent.ID, deathManifestScope{
		AssetIDs:         manifestAssetIDs,
		Hosts:            manifestHosts,
		Summary:          intentTaskText,
		EnforceSharedTTL: true,
	}) // 无相关撤退现场时为空串
	// 任务级 deadline(经 ctx 注入)夹逼本 run 的墙钟预算 + 决定收尾词(见 taskclock.go)。
	tc := taskClockFrom(ctx)
	maxDur, clamped := clampMaxDuration(tc.DeadlineUnix, w.runTimeout)
	reserve := 180 * time.Second
	if w.settleTimeout != nil {
		reserve = *w.settleTimeout
	}
	ctx, workDuration := withRunBudget(ctx, time.Now(), maxDur, reserve)
	userLaunch.WriteString(overview)
	userLaunch.WriteString(manifestBlock)
	userLaunch.WriteString(workerBudgetBlock(workDuration))
	userLaunch.WriteString("\n\n开始执行上面这条意图：只做它、只产生事实、assets、finding、做完即停。")
	launchInput := userLaunch.String()
	log.Printf("[worker] intent #%d prompt chars: system=%d user=%d overview=%d entry_seed=%d",
		intent.ID, utf8.RuneCountInString(sysBody), utf8.RuneCountInString(launchInput), utf8.RuneCountInString(overview), utf8.RuneCountInString(seedBlock))
	system, boundary := deferredSystem(sysBody, def)
	maxOptsDuration := workDuration
	notifyFindingWrapped := notifyFinding
	if maxDur >= 10*time.Minute && !clamped && workDuration > 0 {
		ctx = enableRunBudgetExtension(ctx, maxDur)
		maxOptsDuration = workDuration + maxDur
		notifyFindingWrapped = func(iid int64, summary string) {
			if added, total := extendRunBudgetFromContext(ctx, 10*time.Minute); added > 0 {
				log.Printf("[worker %s] intent #%d 发现漏洞里程碑，运行预算续期 +%s（累计 +%s）", name, iid, added, total)
			}
			if notifyFinding != nil {
				notifyFinding(iid, summary)
			}
		}
	}
	tsx.SetNotifyFinding(notifyFindingWrapped) // report_finding 落库时当场唤醒 planner + 里程碑续期
	settle := wrapupSettlement("worker", []string{"Bash"})
	if tc.DeadlineUnix > 0 {
		settle = wrapupSettlementForTask("worker", []string{"Bash"}, clamped)
	}
	window := w.compactionWindow()
	budgetProvider := &runBudgetProvider{inner: w.prov}
	opts := agentcore.Options{
		Provider:        budgetProvider,
		SystemPrompt:    system,
		DynamicBoundary: boundary,
		Tools:           tools,
		DeferredTools:   def.Deferred,
		DisallowedTools: defaultDisallowedTools(),
		UnlockSet:       def.Unlock,
		PermissionMode:  permission.ModeBypass,
		// WebFetch 走记录代理，其 HTTP 与 curl 一样被留痕；载入代理 CA 让经 MITM
		// 重签的 HTTPS 证书能【正常校验通过】（而非关掉校验）。proxy 空则直连。
		EnableWebFetch: true,
		WebFetchProxy:  proxyAddr,
		WebFetchCACert: proxyCA,
		// 联网搜索(可选)。ddgs 无需 key；brave-free 需 BraveKey；tavily 需 TavilyKey。
		// WebSearchProxy 是独立的出口代理(http/https/socks5)，与记录流量的 MITM 代理无关；空则直连。
		EnableWebSearch:       w.webSearch.Enabled,
		WebSearchBackend:      w.webSearch.Backend,
		BraveSearchAPIKey:     w.webSearch.BraveKey,
		TavilySearchAPIKey:    w.webSearch.TavilyKey,
		DeepSeekSearchBaseURL: w.webSearch.DeepSeekBaseURL,
		DeepSeekSearchAPIKey:  w.webSearch.DeepSeekAPIKey,
		DeepSeekSearchModel:   w.webSearch.DeepSeekModel,
		WebSearchProxy:        w.webSearch.Proxy,
		// Bash 子命令的 HTTP 默认走记录代理 + 信任其 CA（工具无需 -x/-k）。
		BashEnv:    toolguard.EnsureTempEnv(taskRoot, shellEnv(w.workDir, uaEnv(proxyEnv(proxyAddr, proxyCA), w.uaForTask(taskID)))),
		WorkingDir: runDir,
		MaxTurns:   w.maxTurns, // 0 = unlimited (configurable in agent management)
		// 墙钟预算,轮边界判,不打断半路;0 = 不限。有任务级 deadline 时夹逼到 min(自身预算,
		// 距 deadline 剩余),让本 run 在任务到点时自然进收尾(见 taskclock.go)。
		MaxDuration: maxOptsDuration,
		// 命中预算(轮次 OR 时长)→ SDK 跑一轮收尾(隐藏 Bash),把已识别的写回,避免烂尾。
		// clamped(被任务 deadline 夹逼)时用 PromptByReason:因超时=任务到点→任务超时词,
		// 因步数=夹逼窗口内步数先耗尽→回落 per-run 词。非 clamped 维持纯 per-run。
		Settlement: settle,
		// ARTEX spills large output to cmd-output/ with bounded head+tail previews.
		ToolOutputDir: cmdOutDir(runDir),
		Compaction:    compactionConfig(window), // long tool-heavy runs stay within the window
		Todos:         actool.NewTodoStore(),    // 会话级临时待办（TodoWrite），纯规划用，退出即丢
		NonStreaming:  w.nonStreaming(),         // 该 profile 选非流式时走 Provider.Complete
		MaxTokens:     w.maxTokens(),            // 0 = 不发上限,由服务端默认值决定
	}
	AttachStableWebFetch(&opts, w.uaForTask(taskID)) // 官方 WebFetch 请求头用本任务稳定 UA，回包走 untrusted-data
	if hooks != nil {                                // typed-nil guard: only set when concrete (avoids harness panic)
		opts.Hooks = hooks
	}
	opts.Hooks = wrapTaskOutputCapHooks(wrapRequestRouteHooks(wrapDeathLedgerHooks(opts.Hooks, ledger), tsx))
	if w.tx != nil { // persist raw LLM conversation; one file per worked intent
		opts.Transcript = w.tx
		opts.SessionID = WorkerSessionID(ts.ID(), intent.ID)
	}
	intentID := intent.ID
	emitWrap := func(r db.Activity) {
		if emit != nil {
			r.NodeID, r.Worker = &intentID, name
			emit(r)
		}
	}
	if required := chainskel.RequiredSkillsForIntent(intent.Payload); len(required) > 0 {
		emitWrap(db.Activity{Kind: "skill_bind", Summary: "intent-bound skills auto-loaded: " + strings.Join(required, ", "), Detail: string(intent.Payload)})
	}
	// 首条启动 user 消息承载全部 per-intent 动态块（意图正文、目标资产、蜜罐、进场预塞、
	// 继承凭据与全局态势 overview），system prompt 保持跨意图静态可缓存。
	input := launchInput
	if strings.TrimSpace(input) == "" {
		input = "开始执行本条意图：只做它、只产生事实、assets、finding、做完即停。"
	}

	// 实验功能:开启后由 noa 接管上下文压缩(归档集中在 <workDir>/noa/<SessionID> 下,持久)。
	noaSession := WorkerSessionID(ts.ID(), intent.ID)
	installRuntimeCompactor(&opts, ts)
	enableNoa(&opts, w.noaEnabledFn, w.workDir, noaSession, window, noaWarn(noaSession))
	attachToolOutputSpilling(&opts)
	ctx = attachSideCapture(ctx, &opts)
	s := agentcore.NewSession(opts)
	defer s.Close() // release the session's background-task manager (temp dir + processes)

	// Resume prior conversation if this intent was paused/blocked/exhausted and is
	// being re-run. The transcript ID is deterministic per intent, so if a prior
	// session exists the worker continues from where it left off instead of
	// restarting from scratch.
	alreadyRecorded := false
	var resumeWarning string
	if w.tx != nil {
		resumeWarning = resumeHistory(s, opts.SessionID, name, emitWrap)
		if resumeWarning != "" {
			text := fmt.Sprintf("Worker %s, intent #%d, session %s: %s", name, intent.ID, opts.SessionID, strings.TrimSpace(resumeWarning))
			if _, err := ts.AddNode(db.KindHint, map[string]any{"text": text}, 0, "active", name, nil); err != nil {
				log.Printf("[resume] session=%s intent=%d: planner hint failed: %v", opts.SessionID, intent.ID, err)
				emitWrap(db.Activity{Kind: "error", IsError: true, Summary: "history restoration warning could not be saved for planner", Detail: err.Error()})
			}
		}
		alreadyRecorded = requestID != "" && hasWorkerChatMessage(s.Messages(), requestID)
		if len(s.Messages()) > 0 && message == "" {
			seedUnlockFromHistory(s.Messages(), def.UnlockSkill)
			input = "继续执行。" + manifestBlock
		} else if len(s.Messages()) > 0 {
			seedUnlockFromHistory(s.Messages(), def.UnlockSkill)
		}
	}
	if message != "" {
		if alreadyRecorded {
			input = "继续执行上一次人工对话输入的新意图。不要重复已经完成的动作。" + manifestBlock
		} else if len(s.Messages()) > 0 {
			input = workerChatMarker(requestID) + "\n【人工对话输入的新意图】\n" + message + manifestBlock +
				"\n\n请立即按这条人工输入执行，完成后再根据上下文决定原任务是否需要继续。"
		} else {
			input += "\n\n" + workerChatMarker(requestID) + "\n【人工对话输入的新意图】\n" + message +
				"\n\n请优先执行这条人工输入。"
		}
	}

	priorMessages := len(s.Messages())
	reason, err := captureWorkerSession(ctx, s, resumeWarning+input, emitWrap)
	telemetry := WorkerSettlementTelemetry{BudgetExit: workerBudgetExit(reason, err), Recovery: "not_attempted"}
	if observe, _ := ctx.Value(workerSettlementObserverKey{}).(func(WorkerSettlementTelemetry)); observe != nil && telemetry.BudgetExit != "" {
		ctx = context.WithValue(ctx, workerSettlementTelemetryKey{}, &telemetry)
		defer func() { observe(telemetry) }()
	}
	observed := messagesSince(s.Messages(), priorMessages) // recoverSettlement closes s; keep this run's tool observations
	// 撤退现场清单必须在 recoverSettlement 之前显式写：recoverSettlement 内部会调用
	// previous.Close()，立即杀掉全部后台任务并删除其输出目录，此处是拷贝输出尾段的最后机会。
	writeDeathManifestWithMeta(runDir, intent.ID, ledger, manifestAssetIDs, manifestHosts)
	writeWorkerHandoff(runDir, intent.ID, reason, err, manifestAssetIDs, manifestHosts)
	if recErr := w.recoverSettlement(ctx, s, opts, settle, err, tsx, emitWrap); recErr != nil && isTransientSettlementError(recErr) {
		err = &SettlementTransientError{BudgetErr: err, RecoveryErr: recErr}
	}
	w.persistUnwrittenObservations(ctx, tsx, observed, reason, err)
	return reason, tsx.finishEvidenceWrites(), err
}

func captureWorkerSession(ctx context.Context, s *agentcore.Session, input string, emit func(db.Activity)) (harness.TerminalReason, error) {
	runCtx := ctx
	var hardEnd *RunBudgetError
	if b, ok := ctx.Value(runBudgetKey{}).(runBudget); ok {
		hardEnd = &RunBudgetError{Deadline: b.maxHardDeadline()}
		var cancel context.CancelFunc
		runCtx, cancel = context.WithDeadlineCause(ctx, b.maxHardDeadline(), hardEnd)
		defer cancel()
	}
	_, reason, err := captureRunSession(runCtx, s, input, emit)
	if hardEnd != nil && context.Cause(runCtx) == hardEnd && errors.Is(err, context.DeadlineExceeded) {
		return harness.ReasonTimeout, hardEnd
	}
	if isRunBudgetError(err) {
		return harness.ReasonTimeout, err
	}
	if reason == harness.ReasonTimeout && err == nil {
		if b, ok := ctx.Value(runBudgetKey{}).(runBudget); ok && !b.recovery && !b.work.IsZero() && !time.Now().Before(b.workDeadline()) {
			return harness.ReasonTimeout, &RunBudgetError{Deadline: b.workDeadline()}
		}
	}
	return reason, err
}
