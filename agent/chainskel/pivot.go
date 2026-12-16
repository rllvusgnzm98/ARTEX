package chainskel

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/norma/skill"
)

// pivotMarker 是骨架行里"转向"条目的字段标记(9 类骨架统一为
// "- 场景:...|判据:...|转向:..." 的蒸馏格式)。
const pivotMarker = "转向:"

// PivotHints 从类别骨架中抽出"转向"类条目,拼成停滞干预消息里的类别化转向
// 建议段:tags 优先(规整+合法性过滤,至多 MaxTagsPerIntent 个),空时回退
// summary 关键词匹配(Match);每个命中类别取前 max 条"转向:"后的内容。
// 无匹配类别、骨架缺失、或骨架里抽不到转向条目时返回 ""(调用方用通用措辞)。
func PivotHints(tags []string, summary string, max int) string {
	if max <= 0 {
		return ""
	}
	var cats []string
	for _, t := range NormalizeChainTags(tags) {
		if Valid(t) {
			cats = append(cats, t)
		}
		if len(cats) >= MaxTagsPerIntent {
			break
		}
	}
	if len(cats) == 0 {
		cats = Match(summary)
	}
	if len(cats) == 0 {
		return ""
	}
	var lines []string
	for _, c := range cats {
		sk, ok := Skeleton(c)
		if !ok {
			continue // 骨架缺失:静默跳过
		}
		n := 0
		for _, line := range strings.Split(sk, "\n") {
			idx := strings.Index(line, pivotMarker)
			if idx < 0 {
				continue
			}
			hint := strings.TrimSpace(line[idx+len(pivotMarker):])
			if hint == "" {
				continue
			}
			lines = append(lines, "["+c+"] "+hint)
			n++
			if n >= max {
				break
			}
		}
	}
	if len(lines) == 0 {
		return ""
	}
	return "同类场景的可选转向路径(摘自反问决策链骨架,按本意图攻击面选取,逐条评估是否适用):\n- " +
		strings.Join(lines, "\n- ")
}

// PivotHintsForIntent 是 PivotHints 的意图 payload 入口(server/engine 接线用):
// 从 payload 解出 chain_tags/summary 后走同一逻辑;payload 解析失败返回 ""。
func PivotHintsForIntent(payload json.RawMessage, max int) string {
	var p struct {
		Summary   string   `json:"summary"`
		ChainTags []string `json:"chain_tags"`
	}
	if err := json.Unmarshal(payload, &p); err != nil {
		return ""
	}
	return PivotHints(p.ChainTags, p.Summary, max)
}

var categorySkillHints = map[string]string{
	"web":      "target-health-triage / objective-evidence-triage / oss-cms-patch-audit / async-client-oob-chain / blind-oracle-extractor / web-rce-gadget-playbook / weblogic-java-rce / js-api-recon / tbhm-app-analysis / playwright-cli（带外回连用 oob_allocate/oob_poll）",
	"audit":    "oss-cms-patch-audit / web-rce-gadget-playbook / js-api-recon",
	"patch":    "oss-cms-patch-audit",
	"identity": "async-client-oob-chain / web-rce-gadget-playbook / playwright-cli",
	"recon":    "tbhm-recon / js-api-recon / tbhm-app-analysis / target-health-triage",
	"ad":       "windows-ad-postex / postex-lateral-evidence / ad-exchange-relay / cross-os-payload-encoding",
	"pivot":    "multi-hop-pivoting / tunnel-recovery / postex-lateral-evidence / cross-os-payload-encoding",
	"priv":     "web-rce-gadget-playbook / windows-ad-postex / opsec-safe-postex / cross-os-payload-encoding",
}

const internalReconSkillHint = "windows-ad-postex / multi-hop-pivoting / cross-os-payload-encoding"

// isInternalHostRecon detects LAN / single-IP / Windows / AD host-recon intents
// where external enterprise domain/ASN/SPA recon skills (tbhm-recon, js-api-recon)
// would be irrelevant noise.
func isInternalHostRecon(summary string) bool {
	lower := strings.ToLower(summary)
	for _, ext := range []string{"子域", "subdomain", "dmarc", "asn", "webpack", "vite", "spa", "前端", "js 路由", "企业资产"} {
		if strings.Contains(lower, ext) {
			return false
		}
	}
	hasHostProto := false
	for _, hostKw := range []string{"全端口", "smb", "winrm", "rdp", "netbios", "内网", "跳板", "域控", "域成员", "windows server"} {
		if strings.Contains(lower, hostKw) {
			if hostKw != "内网" && hostKw != "跳板" {
				hasHostProto = true
			}
			if !isPureHTTPPathScan(lower) {
				return true
			}
		}
	}
	if isPureHTTPPathScan(lower) && !hasHostProto {
		return false
	}
	for _, lan := range []string{"192.168.", "10.", "172.16.", "172.17.", "172.18.", "172.19.", "172.2", "172.30.", "172.31."} {
		if strings.Contains(lower, lan) {
			return true
		}
	}
	return false
}

func isPureHTTPPathScan(lower string) bool {
	return hasAnyKeyword(lower, "目录扫描", "路径扫描", "路径枚举", "敏感路径", "目录爆破", "path scan", "http 扫描", "http路径", "dirsearch", "gobuster", "ffuf", "feroxbuster")
}

// stripCandidateWordlists removes parenthetical candidate wordlists/examples
// (e.g. "(root/ubuntu/admin/ctf/user/weblogic/tomcat/redis/mysql)") and
// standalone slash-delimited enumeration lists outside URLs so incidental
// dictionary tokens never trigger skill bindings like weblogic-java-rce.
func stripCandidateWordlists(summary string) string {
	if summary == "" {
		return ""
	}
	var out strings.Builder
	out.Grow(len(summary))
	runes := []rune(summary)
	for i := 0; i < len(runes); {
		open := runes[i]
		var closeCh rune
		switch open {
		case '(':
			closeCh = ')'
		case '（':
			closeCh = '）'
		}
		if closeCh != 0 {
			depth := 1
			j := i + 1
			for j < len(runes) && depth > 0 {
				if runes[j] == open {
					depth++
				} else if runes[j] == closeCh {
					depth--
				}
				j++
			}
			if depth == 0 {
				inner := string(runes[i+1 : j-1])
				if isCandidateParenthetical(inner) {
					out.WriteByte(' ')
					i = j
					continue
				}
			}
		}
		out.WriteRune(runes[i])
		i++
	}
	// Second pass: drop standalone slash-delimited candidate wordlists (>=4 tokens,
	// not URLs or rooted filesystem paths).
	fields := strings.Fields(out.String())
	for idx, tok := range fields {
		trimmed := strings.Trim(tok, ",，。;；:：\"'`[]【】")
		if isStandaloneSlashWordlist(trimmed) {
			fields[idx] = " "
		}
	}
	return strings.Join(fields, " ")
}

func isCandidateParenthetical(inner string) bool {
	s := strings.TrimSpace(inner)
	if s == "" {
		return false
	}
	lower := strings.ToLower(s)
	slashParts := countNonEmptySplit(lower, "/")
	if slashParts >= 3 {
		return true
	}
	commaParts := countMultiSepParts(lower, ",", "，", "、", ";", "；")
	if commaParts >= 3 {
		return true
	}
	pathTokens := 0
	for _, f := range strings.Fields(lower) {
		if strings.HasPrefix(f, "/") && len(f) > 1 {
			pathTokens++
		}
	}
	if pathTokens >= 3 {
		return true
	}
	for _, prefix := range []string{"如", "例如", "比如", "含", "包括", "候选", "常见", "字典", "示例", "e.g.", "e.g ", "eg:", "eg ", "such as ", "like "} {
		if strings.HasPrefix(lower, prefix) {
			if slashParts >= 2 || commaParts >= 2 || pathTokens >= 2 || len(strings.Fields(lower)) >= 3 {
				return true
			}
		}
	}
	return false
}

func countNonEmptySplit(s, sep string) int {
	n := 0
	for _, p := range strings.Split(s, sep) {
		if strings.TrimSpace(p) != "" {
			n++
		}
	}
	return n
}

func countMultiSepParts(s string, seps ...string) int {
	parts := []string{s}
	for _, sep := range seps {
		var next []string
		for _, p := range parts {
			next = append(next, strings.Split(p, sep)...)
		}
		parts = next
	}
	n := 0
	for _, p := range parts {
		if strings.TrimSpace(p) != "" {
			n++
		}
	}
	return n
}

func isStandaloneSlashWordlist(tok string) bool {
	if tok == "" || strings.Contains(tok, "://") || strings.HasPrefix(tok, "/") {
		return false
	}
	return countNonEmptySplit(tok, "/") >= 4
}

func hasAnyKeyword(lower string, kws ...string) bool {
	for _, kw := range kws {
		if matchesKeyword(lower, kw) {
			return true
		}
	}
	return false
}

func shouldBindWindowsADPostex(lower string, tagSet map[string]bool, execMode string) bool {
	if tagSet["ad"] {
		return true
	}
	hasLinuxSignal := hasAnyKeyword(lower,
		"linux", "ubuntu", "centos", "debian", "alpine", "openssh", "ssh",
		"redis", "laravel", "php", "nginx", "apache", "systemd", "/etc/passwd", "/etc/shadow",
	)
	hasHTTPScanSignal := hasAnyKeyword(lower,
		"目录扫描", "路径扫描", "路径枚举", "敏感路径", "目录爆破", "path scan",
		"http 扫描", "http路径", "dirsearch", "gobuster", "ffuf", "feroxbuster",
	) || (matchesKeyword(lower, "iis") && hasAnyKeyword(lower, "http", "path", "目录", "路径", "扫描", "探测", "web"))
	hasNonADOnlyTags := len(tagSet) > 0 && !tagSet["ad"] && !tagSet["pivot"] && !tagSet["priv"]

	// Strong AD / Windows execution protocols, tools, and attack primitives.
	if hasAnyKeyword(lower,
		"zerologon", "dcsync", "kerberos", "kerberoast", "as-rep",
		"ntds", "ntds.dit", "bloodhound", "sharphound", "active directory", "adcs",
		"printnightmare", "spoolss", "ms17-010", "eternalblue",
		"xp_cmdshell", "impacket-", "wmiexec", "smbexec", "psexec", "atexec",
		"secretsdump", "evil-winrm", "crackmapexec", "netexec", "rubeus", "mimikatz", "lsass",
		"黄金票据", "白银票据", "密码喷洒",
	) {
		return true
	}
	// SMB / WinRM bind when not a pure recon port-scan or HTTP path scan.
	if hasAnyKeyword(lower, "smb", "winrm") {
		if execMode != "recon" && !tagSet["recon"] && !hasHTTPScanSignal {
			return true
		}
	}
	// AD role / domain concepts only bind when the intent actually targets AD/Windows,
	// not when mentioned as a downstream goal on a Linux/HTTP-scan/recon intent.
	if hasAnyKeyword(lower, "域控", "域渗透", "域成员", "活动目录", "域管理员", "domain admin", "domain controller") {
		if !hasLinuxSignal && !hasHTTPScanSignal && !hasNonADOnlyTags && execMode != "recon" {
			return true
		}
	}
	if execMode == "post_exploitation" && !hasLinuxSignal && !hasHTTPScanSignal {
		if hasAnyKeyword(lower, "windows", "win10", "win2016", "win2019", "win2022", "powershell", "wmi") {
			return true
		}
	}
	return false
}

// prioritySkillsForSummary returns high-confidence skill names directly anchored
// by concrete tech/protocol/scenario keywords in the intent summary.
func prioritySkillsForSummary(summary string) []string {
	return prioritySkillsForIntent(summary, nil, "")
}

// prioritySkillsForIntent returns high-confidence skill names anchored by
// concrete tech/protocol/scenario signals in the intent payload, honoring
// chain_tags, execution_mode, and target OS/protocol context while stripping
// parenthetical/slash-delimited candidate wordlists.
func prioritySkillsForIntent(summary string, chainTags []string, executionMode string) []string {
	cleaned := stripCandidateWordlists(summary)
	lower := strings.ToLower(cleaned)
	tagSet := make(map[string]bool, len(chainTags))
	for _, t := range NormalizeChainTags(chainTags) {
		tagSet[t] = true
	}
	execMode := strings.ToLower(strings.TrimSpace(executionMode))

	var out []string
	seen := map[string]bool{}
	add := func(name string) {
		if !seen[name] {
			seen[name] = true
			out = append(out, name)
		}
	}
	hasAny := func(kws ...string) bool {
		return hasAnyKeyword(lower, kws...)
	}
	if hasAny("weblogic", "wls-wsat", "xmldecoder", "cve-2017-10271", ":7001", "iiop", "serializedsystemini") {
		add("weblogic-java-rce")
	}
	if hasAny("portproxy", "socks", "socks4", "socks5", "chisel", "rcsocks", "跳板", "多跳", "隧道", "内网横向", "双网卡") {
		add("multi-hop-pivoting")
	}
	if shouldBindWindowsADPostex(lower, tagSet, execMode) {
		add("windows-ad-postex")
	}
	if hasAny("exchange", "owa", "petitpotam", "coercer", "ntlm relay", "efsrpc", "强制认证") {
		add("ad-exchange-relay")
	}
	if hasAny("powershell", "gbk", "utf-16", "magic_quotes", "escapeshellcmd", "cmd /c", "base64") {
		add("cross-os-payload-encoding")
	}
	if hasAny("目标证明", "目标达成", "证据链", "prove_goal", "objective", "report_ready") {
		add("objective-evidence-triage")
	}
	if hasAny("横向", "lateral", "dcsync", "域控", "credential", "凭据", "smb", "winrm") {
		add("postex-lateral-evidence")
	}
	if hasAny("tunnel", "隧道", "链路", "route", "chisel", "socks", "socks4", "socks5", "frp", "proxychains") {
		add("tunnel-recovery")
	}
	if hasAny(".net", "dotnet", "clr", "reactor", "necrobit", "dump", "named pipe", "ipc", "保护壳", "混淆") {
		add("protected-binary-re")
	}
	if hasAny("生产环境", "敏感环境", "敏感操作", "敏感业务", "opsec", "持久化", "清理", "cleanup", "蓝队") {
		add("opsec-safe-postex")
	}
	// Gateway skills that teach the deferred js_*/caido_* custom tools. Without
	// these routes the skill never auto-loads and the deferred tools stay
	// undiscoverable — bare names in the block are not enough for the model to
	// know when to reach for them.
	if hasAny("js", "javascript", "前端", "spa", "webpack", "vite", "chunk", "source map", "sourcemap", "懒加载", "api端点", "api 端点", "接口提取", "端点提取") {
		add("js-api-recon")
	}
	if hasAny("子域", "subdomain", "资产测绘", "外网资产", "外部资产", "asn", "dmarc", "组织测绘", "企业测绘", "域名收集") {
		add("tbhm-recon")
	}
	if hasAny("应用分析", "热点测绘", "heat map", "heatmap", "内容发现", "目录扫描", "指纹审计", "架构分析", "patch audit") {
		add("tbhm-app-analysis")
	}
	if hasAny("浏览器交互", "动态渲染", "spa渲染", "前端加密", "滑块", "captcha", "浏览器点击", "dom xss验证") {
		add("playwright-cli")
	}
	// hunt-* map（skill_map 思路的确定性表）：漏洞类别/端点指纹关键词 → 对应
	// hunt 技能。按声明顺序扫描，取全部命中；调用方截断到每意图上限。
	for _, m := range huntSkillKeywordMap {
		for _, kw := range m.keywords {
			if strings.Contains(lower, kw) {
				add(m.skill)
				break
			}
		}
	}
	return out
}

// huntSkillKeywordMap is the deterministic endpoint/param-class → hunt-*
// binding table (the skill_map pattern from Claude-BugHunter adapted to our
// keyword routing). Each entry: {skill, trigger keywords in intent summary}.
var huntSkillKeywordMap = []struct {
	skill    string
	keywords []string
}{
	{"hunt-ssrf", []string{"ssrf", "url fetch", "webhook", "link preview", "metadata", "169.254", "url拉取", "服务端请求伪造"}},
	{"hunt-idor", []string{"idor", "bola", "越权", "水平越权", "对象id", "user_id", "account_id"}},
	{"hunt-xss", []string{"xss", "跨站脚本", "stored xss", "dom xss", "反射型"}},
	{"hunt-sqli", []string{"sqli", "sql injection", "sql注入", "union select", "布尔盲注", "时间盲注"}},
	{"hunt-xxe", []string{"xxe", "xml实体", "xml external entity"}},
	{"hunt-ssti", []string{"ssti", "模板注入", "template injection", "{{7*7}}", "freemarker", "jinja2"}},
	{"hunt-rce", []string{"rce", "远程代码执行", "remote code execution", "命令执行", "spel"}},
	{"hunt-deserialization", []string{"deserialization", "反序列化", "ysoserial", "shiro", "pickle", "unserialize", "jndi"}},
	{"hunt-jwt-crypto", []string{"jwt", "json web token", "alg:none", "kid注入"}},
	{"hunt-oauth", []string{"oauth", "oidc", "redirect_uri", "sso回调"}},
	{"hunt-saml", []string{"saml", "xsw", "断言", "sso"}},
	{"hunt-http-smuggling", []string{"smuggling", "请求走私", "cl.te", "te.cl", "h2.cl", "desync"}},
	{"hunt-file-upload", []string{"file upload", "文件上传", "webshell上传", "附件上传"}},
	{"hunt-open-redirect", []string{"open redirect", "开放重定向", "url跳转", "重定向绕过"}},
	{"hunt-cors", []string{"cors", "跨域资源共享", "access-control-allow-origin"}},
	{"hunt-csrf", []string{"csrf", "跨站请求伪造"}},
	{"hunt-race-condition", []string{"race condition", "竞态", "toctou", "并发请求"}},
	{"hunt-host-header", []string{"host header", "host头", "x-forwarded-host", "密码重置投毒"}},
	{"hunt-cache-poison", []string{"cache poison", "缓存投毒", "缓存欺骗", "web cache"}},
	{"hunt-graphql", []string{"graphql", "introspection", "gql"}},
	{"hunt-websocket", []string{"websocket", "ws://", "wss://", "cswsh"}},
	{"hunt-auth-bypass", []string{"auth bypass", "认证绕过", "未授权访问", "越权访问"}},
	{"hunt-mfa-bypass", []string{"mfa", "2fa", "双因子", "otp绕过"}},
	{"hunt-ato", []string{"account takeover", "ato", "账户接管", "账号接管"}},
	{"hunt-business-logic", []string{"business logic", "业务逻辑", "价格篡改", "数量篡改", "越权转账"}},
	{"hunt-source-leak", []string{".git", "源码泄漏", "source leak", ".env", "actuator", "swagger", "备份文件"}},
	{"hunt-subdomain", []string{"subdomain takeover", "子域接管", "cname悬空", "子域枚举"}},
	{"hunt-dom", []string{"dom clobbering", "postmessage", "prototype pollution", "原型链污染"}},
	{"hunt-nosqli", []string{"nosql", "mongo", "$ne", "$regex", "nosql注入"}},
	{"triage-validation", []string{"上报", "report finding", "triage", "提交漏洞"}},
	{"evidence-hygiene", []string{"证据", "evidence", "回调归因", "oob归因"}},
}

// RequiredSkillsForIntent returns high-confidence skills that must be loaded for
// an intent. These are intent-level bindings, not merely suggestions.
func RequiredSkillsForIntent(payload json.RawMessage) []string {
	var p struct {
		Summary       string   `json:"summary"`
		ChainTags     []string `json:"chain_tags"`
		ExecutionMode string   `json:"execution_mode"`
	}
	if len(payload) == 0 || json.Unmarshal(payload, &p) != nil {
		return nil
	}
	return prioritySkillsForIntent(p.Summary, p.ChainTags, p.ExecutionMode)
}

// RequiredSkillInstructionsForIntent loads and injects required skill bodies so
// a matching intent actually starts with the relevant playbook, not merely a
// hint that it exists. Missing skills fail soft and are listed as unavailable.
func RequiredSkillInstructionsForIntent(payload json.RawMessage) string {
	names := RequiredSkillsForIntent(payload)
	if len(names) == 0 {
		return ""
	}
	allowed, _ := resolveWorkerSkillCatalog()
	reg, err := skill.LoadDir(resolveReadOnlySkillDir())
	var b strings.Builder
	b.WriteString("\n\n【自动绑定技能（已按意图关键词加载，必须先遵循其纪律）】")
	for _, name := range names {
		if allowed != nil && !allowed[name] {
			continue // disabled/unbound skills must not leak into the worker prompt
		}
		b.WriteString("\n- ")
		b.WriteString(name)
		sk, ok := skill.Skill{}, false
		if err == nil {
			sk, ok = reg.Get(name)
		}
		if !ok || strings.TrimSpace(sk.Instructions) == "" {
			b.WriteString("：技能目录中不可用")
			continue
		}
		body := strings.TrimSpace(sk.Instructions)
		if utf8.RuneCountInString(body) > 12000 {
			body = string([]rune(body)[:12000]) + "\n…(技能正文已截断)"
		}
		b.WriteString("\n")
		b.WriteString(body)
	}
	return b.String()
}

// skillDescriptionTrunc 是注入提示里单条技能描述的长度上限（字符）：
// 描述只为路由决策服务，保持紧凑（80 字符内）防止首条消息膨胀。
const skillDescriptionTrunc = 80

// SkillCatalogResolver 由 server 层在启动时注入：复用 skillDirCache 并按 DB 的
// agent_visibility 过滤出对指定 agentKey 可见的技能集合及其描述，避免每次派单扫盘，
// 也避免向 worker 推荐已在 UI 关闭/解绑的技能。nil 时退化为只读本地缓存扫描。
var SkillCatalogResolver func(agentKey string) (allowed map[string]bool, descs map[string]string)

var fallbackSkillCache struct {
	mu    sync.Mutex
	dir   string
	sig   string
	descs map[string]string
}

func resolveReadOnlySkillDir() string {
	if v := strings.TrimSpace(os.Getenv("ARTEX_SKILL_DIR")); v != "" {
		return v
	}
	if v := strings.TrimSpace(config.Load().SkillDir); v != "" {
		return v
	}
	return filepath.Join(config.BaseDir(), "skills")
}

func formatSkillDescription(raw string) string {
	desc := strings.Join(strings.Fields(raw), " ")
	if desc == "" {
		return ""
	}
	runes := []rune(desc)
	if len(runes) > skillDescriptionTrunc {
		return string(runes[:skillDescriptionTrunc]) + "…"
	}
	return desc
}

func skillDirSig(dir string) (string, bool) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return "", false
	}
	var b strings.Builder
	for _, e := range entries {
		var p string
		switch {
		case e.IsDir():
			p = filepath.Join(dir, e.Name(), "SKILL.md")
		case strings.HasSuffix(e.Name(), ".md"):
			p = filepath.Join(dir, e.Name())
		default:
			continue
		}
		fi, err := os.Stat(p)
		if err != nil {
			continue
		}
		fmt.Fprintf(&b, "%s|%d|%d\n", p, fi.Size(), fi.ModTime().UnixNano())
	}
	return b.String(), true
}

// resolveWorkerSkillCatalog 返回对 worker 可见的技能集合（nil 表示不做可见性剔除）
// 以及 name → 截断单行描述。
func resolveWorkerSkillCatalog() (map[string]bool, map[string]string) {
	if SkillCatalogResolver != nil {
		allowed, rawDescs := SkillCatalogResolver("worker")
		descs := make(map[string]string, len(rawDescs))
		for k, v := range rawDescs {
			if d := formatSkillDescription(v); d != "" {
				descs[k] = d
			}
		}
		return allowed, descs
	}
	dir := resolveReadOnlySkillDir()
	sig, ok := skillDirSig(dir)
	if !ok {
		return nil, nil
	}
	fallbackSkillCache.mu.Lock()
	defer fallbackSkillCache.mu.Unlock()
	if fallbackSkillCache.dir == dir && fallbackSkillCache.sig == sig {
		return nil, fallbackSkillCache.descs
	}
	reg, err := skill.LoadDir(dir)
	if err != nil {
		return nil, nil
	}
	out := make(map[string]string)
	for _, sk := range reg.List() {
		if d := formatSkillDescription(sk.Description); d != "" {
			out[sk.Name] = d
		}
	}
	fallbackSkillCache.dir, fallbackSkillCache.sig, fallbackSkillCache.descs = dir, sig, out
	return nil, out
}

// withSkillDescriptions 把 "a / b / c（备注）" 形式的技能清单行按可见性过滤并改写成
// "a — 描述； b — 描述； c — 描述（备注）"。allowed 非 nil 时仅保留对 worker 可见的技能；
// 查不到描述的可见技能降级为裸名；全部被禁用时返回空串（若有尾注则仅保留尾注）。
func withSkillDescriptions(hint string, allowed map[string]bool, descs map[string]string) string {
	names := strings.Split(hint, " / ")
	if len(names) == 0 {
		return hint
	}
	var out []string
	var pendingSuffix string
	hasDesc := false
	for _, raw := range names {
		name, suffix := strings.TrimSpace(raw), ""
		if i := strings.Index(raw, "（"); i >= 0 {
			name, suffix = strings.TrimSpace(raw[:i]), raw[i:]
		}
		if allowed != nil && !allowed[name] {
			if suffix != "" {
				pendingSuffix += suffix
			}
			continue
		}
		if d, ok := descs[name]; ok {
			hasDesc = true
			out = append(out, name+" — "+d+suffix)
		} else {
			out = append(out, name+suffix)
		}
	}
	if len(out) == 0 {
		return strings.TrimSpace(pendingSuffix)
	}
	if pendingSuffix != "" {
		out[len(out)-1] += pendingSuffix
	}
	if hasDesc {
		return strings.Join(out, "； ")
	}
	return strings.Join(out, " / ")
}

func RefsGuideForIntent(_ json.RawMessage) string { return "" }

// SkillGuideForIntent emits a concise skill & managed-OOB routing hint keyed off
// the intent's chain_tags (or summary fallback) plus high-confidence keyword matches.
// Returns "" when neither category nor keyword matches.
func SkillGuideForIntent(payload json.RawMessage) string {
	var p struct {
		Summary       string   `json:"summary"`
		ChainTags     []string `json:"chain_tags"`
		ExecutionMode string   `json:"execution_mode"`
	}
	if len(payload) == 0 || json.Unmarshal(payload, &p) != nil {
		return ""
	}
	var cats []string
	for _, t := range NormalizeChainTags(p.ChainTags) {
		if Valid(t) {
			cats = append(cats, t)
		}
		if len(cats) >= MaxTagsPerIntent {
			break
		}
	}
	if len(cats) == 0 {
		cats = Match(p.Summary)
	}
	priority := prioritySkillsForIntent(p.Summary, p.ChainTags, p.ExecutionMode)
	if len(cats) == 0 && len(priority) == 0 {
		return ""
	}
	allowed, descs := resolveWorkerSkillCatalog()
	var lines []string
	if len(priority) > 0 {
		if rendered := withSkillDescriptions(strings.Join(priority, " / "), allowed, descs); rendered != "" {
			lines = append(lines, "[高匹配] 动手前先调 Skill 加载: "+rendered)
		}
	}
	for _, cat := range cats {
		hint, ok := categorySkillHints[cat]
		if !ok || hint == "" {
			continue
		}
		if cat == "recon" && isInternalHostRecon(p.Summary) {
			hint = internalReconSkillHint
		}
		if rendered := withSkillDescriptions(hint, allowed, descs); rendered != "" {
			lines = append(lines, "["+cat+"] 优先按需调 Skill 加载: "+rendered)
		}
	}
	if len(lines) == 0 {
		return ""
	}
	return "\n\n【可用专项技能与受管工具提示（遇到对应场景先调 Skill 加载再手写脚本）】:\n- " + strings.Join(lines, "\n- ")
}
