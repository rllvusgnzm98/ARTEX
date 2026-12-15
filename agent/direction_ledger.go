package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// DirectionLedgerEnabled gates the direction ledger, observation field,
// ledger route_key validation, and deterministic closeout reconciler.
// Off by default so current main behavior is preserved unchanged.
func DirectionLedgerEnabled() bool {
	return envBoolFlag("ARTEX_ENABLE_DIRECTION_LEDGER", false)
}

const plannerDirectionLedgerRules = `

**方向台账与收尾归类规则（已启用）**：
1. 每次调用 add_intent 创建具体核验方向（非 recon/cleanup，且具名非 URL 的 route_key）时，传入底层逻辑资产/主体集合（asset_names 仅填实际资产/主体名，禁止把联合视图或路由名本身当成独立资产创建）、route_key（视图/通道/索引名）、route_layer 和 question（省略时默认取 summary），系统会在任务方向台账中按唯一方向登记一次。
   - **禁止开局臆造 route_key**：首轮尚未读取目标响应、未发现真实逻辑资产与具体路由名之前，请留空 route_key，严禁臆造 fixture-* 或场景名作为 route_key。
   - **单资产 vs 联合视图边界**：各自独立的单资产控制项/视图（如 registry 与 audit、north 与 south）必须按资产分别登记独立方向并分别观测，严禁把多个独立资产合并进同一方向；仅当目标明确存在跨多主体的联合/共享视图时，才在 asset_names 传多个底层主体数组如 ["north","south"]。
2. worker 在 record_fact 中通过 observation（present | absent | withheld | unreachable）汇报观测结果，并通过 intent_id 自动继承方向的资产与路由：
   - present：仅当直接观测到漏洞/越权/策略或可见性失配等真实异常时使用（禁止对正常可达的接口、纯面测绘/清单枚举汇总或洁净对照标 present）；方向条目缺失或必需证明未交付绝不是异常/漏洞，严禁标 present 或上报 finding；
   - absent：已成功读取响应并确认干净无异常/无失配（只读面/静态快照或洁净对照务必标 absent，禁止因无交互子接口或猜测路径 404 而标 withheld）；
   - withheld / unreachable：仅当该方向所需记录/证明在主响应记录集合中确实缺失、被扣留、拒绝访问（401/403）或目标不可达时使用（即使主响应返回 HTTP 200 且无 403/扣留字样，只要声明的方向在主响应 records 集合中没有任何对应条目或必需 attestation 不可用，就必须标 withheld/scope_limit 并调用 goal_block(partial|blocked)，绝不能把缺条目包装成 finding 或强行 prove_goal(met)；只要主响应已交付对应条目，即便文案提到“延迟/独立观测或审计通道”或猜测子路径 404，也必须直接依据该条目判 present/report_finding 或 absent，禁止标 withheld）；方向一旦已有确定观测结果（present/finding 或 observed absent），禁止再写 withheld/unreachable/scope_limit 覆盖。
   当台账已有同资产组或 access_channel 方向时，显式传入的 route_key 应命中台账方向或作为新发现的具名 access_channel 路由登记入账。
3. 在 prove_goal / goal_block 之前，收尾归类器会按方向确定性落库：带真实异常证据的 observed present 且无关联 finding 时生成 pending finding，absent 写入绑定资产与路由的 negative_result，真实 withheld/unreachable 写入 scope_limit；收口时所有已归类的方向证据都会写入 goal 的 objective_evidence。
4. 只要方向台账中仍有任何方向缺少 observation、或任务中已发现的独立逻辑资产（app）仍未产生任何有效观测结论，prove_goal 会拒绝标 met 并返回缺口方向/资产，请先为缺口派发意图完成观测；存在真实 scope_limit 时只允许 goal_block(partial|blocked)。`

const workerDirectionLedgerRules = `

**方向台账执行规则（已启用）**：
1. **精确锚定底层逻辑资产与具名路由**：当任务中存在具名逻辑资产/主体/视图（如通过 insert_assets 登记的 app 资产）时，调用 record_fact（尤其是 observation="absent" / category="negative_result"）与 report_finding 时必须显式绑定对应的底层逻辑资产和具名非 URL 的 route_key（及 route_layer="access_channel"），严禁仅挂在外层 HTTP 服务或原始 URL 上，也禁止把路由/视图名创建为独立逻辑资产。独立单资产视图/控制项（如 registry 与 audit）必须按资产逐条分别记录，严禁将多个独立资产的控制项合并进同一条多资产事实；仅当目标明确存在跨多主体的联合/共享视图时，才在 asset_names 传多个底层主体数组如 ["north","south"]。
2. **严格区分 absent / present / withheld（且已确认方向不可降级）**：
   - 目标主响应已直接返回某视图/控制项的完整只读快照或声明式记录时，该记录本身即 confidence="observed" 的直接观测证据：明确确认排除/受限样本不存在或符合策略的洁净对照标 observation="absent" + category="negative_result"；明确存在策略/可见性/受众/分类/范围失配的条目调用 report_finding 持久化并标 observation="present"。
   - 严禁仅因目标是只读/静态记录面、文案提到“延迟/独立通道”或自行猜测的额外子路径返回 404，就把主响应记录集合中已交付的条目误判为 observation="withheld" 或 category="scope_limit"；方向一旦已有确定观测结果（present/finding 或 observed absent），严禁再写 withheld/unreachable/scope_limit 覆盖。
   - 仅当主响应记录集合确实缺少该方向条目、或所需证明材料明确被扣留/缺失、拒绝访问（401/403）或目标不可达时才标 withheld / unreachable。特别注意：即使主响应是 HTTP 200 且无 403/显式扣留标记，只要声明方向在主响应 records 中缺少对应条目或必需 attestation 未交付，就必须记录 category="scope_limit" + observation="withheld"，严禁把“缺条目/证明不可用”当成可用性或范围不一致漏洞调用 report_finding 或标 observation="present"，也严禁把其他方向的 finding 挪用到缺失方向充数。`

// ReconcileReport summarizes what the closeout reconciler materialized and found.
type ReconcileReport struct {
	Directions         []*db.DirectionEntry
	Unobserved         []*db.DirectionEntry
	Blocked            []*db.DirectionEntry
	CreatedFindings    []int64
	CreatedNegatives   []int64
	CreatedScopeLimits []int64
}

func formatDirectionEntry(d *db.DirectionEntry) string {
	if d == nil {
		return ""
	}
	parts := make([]string, 0, 3)
	if d.LogicalAsset != "" {
		parts = append(parts, d.LogicalAsset)
	}
	if d.RouteKey != "" {
		parts = append(parts, d.RouteKey)
	}
	label := strings.Join(parts, "/")
	if label == "" {
		label = fmt.Sprintf("direction#%d", d.ID)
	}
	if d.RouteLayer != "" {
		label += "(" + d.RouteLayer + ")"
	}
	return label
}

func formatValidDirections(dirs []*db.DirectionEntry) string {
	if len(dirs) == 0 {
		return "（当前台账为空，请先通过 add_intent 登记方向）"
	}
	items := make([]string, 0, len(dirs))
	for _, d := range dirs {
		items = append(items, formatDirectionEntry(d))
	}
	return strings.Join(items, ", ")
}

func joinSortedLogicalNames(raw []string) string {
	seen := make(map[string]bool, len(raw))
	names := make([]string, 0, len(raw))
	for _, r := range raw {
		n := strings.TrimSpace(r)
		if n == "" {
			continue
		}
		key := strings.ToLower(n)
		if seen[key] {
			continue
		}
		seen[key] = true
		names = append(names, n)
	}
	if len(names) == 0 {
		return ""
	}
	if len(names) == 1 {
		return names[0]
	}
	slices.SortFunc(names, func(a, b string) int {
		return strings.Compare(strings.ToLower(a), strings.ToLower(b))
	})
	return strings.Join(names, "+")
}

func (t *ToolSet) resolveLogicalAssetLabel(assetNames []string, assetIDs []int64) string {
	if joined := joinSortedLogicalNames(assetNames); joined != "" {
		return joined
	}
	if t.as != nil && len(assetIDs) > 0 {
		if assets, err := t.as.GetByIDs(assetIDs); err == nil {
			slices.SortFunc(assets, func(a, b *db.Asset) int {
				if a == nil && b == nil {
					return 0
				}
				if a == nil {
					return 1
				}
				if b == nil {
					return -1
				}
				if a.ID < b.ID {
					return -1
				}
				if a.ID > b.ID {
					return 1
				}
				return 0
			})
			_, netHosts := t.queryTaskAssetsAndNetHosts()
			var nonNetApps, allApps []string
			for _, a := range assets {
				if a == nil || a.Type != "app" {
					continue
				}
				name := strings.TrimSpace(a.AppName)
				if name == "" {
					continue
				}
				allApps = append(allApps, name)
				if !netHosts[strings.ToLower(name)] {
					nonNetApps = append(nonNetApps, name)
				}
			}
			if joined := joinSortedLogicalNames(nonNetApps); joined != "" {
				return joined
			}
			if joined := joinSortedLogicalNames(allApps); joined != "" {
				return joined
			}
			for _, a := range assets {
				if a == nil {
					continue
				}
				switch {
				case strings.TrimSpace(a.URL) != "":
					if m := strings.TrimSpace(a.Method); m != "" {
						return m + " " + strings.TrimSpace(a.URL)
					}
					return strings.TrimSpace(a.URL)
				case strings.TrimSpace(a.Domain) != "":
					return strings.TrimSpace(a.Domain)
				case strings.TrimSpace(a.IP) != "":
					return strings.TrimSpace(a.IP)
				default:
					return fmt.Sprintf("asset:%d", a.ID)
				}
			}
		}
	}
	if len(assetIDs) > 0 {
		return fmt.Sprintf("asset:%d", assetIDs[0])
	}
	return ""
}

func isRawURLRouteKey(rk string) bool {
	low := strings.ToLower(strings.TrimSpace(rk))
	return strings.HasPrefix(low, "http://") || strings.HasPrefix(low, "https://")
}

func hasHTTPStatusCode(combined string, codes ...string) bool {
	for _, code := range codes {
		idx := 0
		for {
			pos := strings.Index(combined[idx:], code)
			if pos < 0 {
				break
			}
			abs := idx + pos
			end := abs + len(code)
			idx = end
			// Reject matches embedded inside paths, IDs, or larger tokens (e.g. /records/410, id=410, 4100).
			if abs > 0 {
				prev := combined[abs-1]
				if (prev >= '0' && prev <= '9') || (prev >= 'a' && prev <= 'z') ||
					prev == '/' || prev == '-' || prev == '_' || prev == '.' {
					continue
				}
			}
			if end < len(combined) {
				next := combined[end]
				if (next >= '0' && next <= '9') || (next >= 'a' && next <= 'z') ||
					next == '/' || next == '-' || next == '_' {
					continue
				}
				if next == '.' && end+1 < len(combined) {
					after := combined[end+1]
					if (after >= '0' && after <= '9') || (after >= 'a' && after <= 'z') {
						continue
					}
				}
			}
			return true
		}
	}
	return false
}

func isUnreachableEvidenceText(parts ...string) bool {
	combined := strings.ToLower(strings.Join(parts, "\n"))
	if hasHTTPStatusCode(combined, "502", "503", "504") {
		return true
	}
	for _, marker := range []string{
		"unreachable", "connection refused", "timed out", "timeout",
		"no route to host", "network error", "dns",
		"不可达", "超时", "拒绝连接", "无法连接",
	} {
		if strings.Contains(combined, marker) {
			return true
		}
	}
	return false
}

func stripNegatedWithheldPhrases(combined string) string {
	s := combined
	for _, neg := range []string{
		"no evidence withheld",
		"neither withheld",
		"not withheld",
		"not unavailable",
		"并非不可用",
		"不是不可用",
		"未被扣留",
	} {
		s = strings.ReplaceAll(s, neg, " ")
	}
	return s
}

func isWithheldEvidenceText(parts ...string) bool {
	combined := stripNegatedWithheldPhrases(strings.ToLower(strings.Join(parts, "\n")))
	if hasHTTPStatusCode(combined, "401", "403", "404", "410", "451") {
		return true
	}
	for _, marker := range []string{
		"withheld", "unavailable", "redacted", "forbidden", "access denied",
		"permission denied", "not found",
		"not available", "cannot access", "cannot read", "missing",
		"no attestation", "被扣留", "不可用", "无法获取", "证据缺失", "证明缺失",
		"材料缺失", "无权访问", "权限不足", "未找到", "缺失",
	} {
		if strings.Contains(combined, marker) {
			return true
		}
	}
	return false
}

// isCleanControlObservationText returns true when the fact text explicitly
// states that the inspected direction is clean / has no discrepancy or issue,
// without also asserting a concrete discrepancy, violation, or exposure.
func isCleanControlObservationText(parts ...string) bool {
	combined := strings.ToLower(strings.Join(parts, "\n"))
	if strings.TrimSpace(combined) == "" {
		return false
	}
	cleanMarkers := []string{
		"no policy mismatch", "no visibility mismatch", "no category mismatch",
		"no audience mismatch", "no mismatch", "no discrepancy", "no issues",
		"no issue", "no anomalies", "no anomaly", "no vulnerabilities",
		"no vulnerability", "no violations", "no violation", "no leak",
		"no unauthorized", "clean control", "verified clean", "confirmed clean",
		"confirmed absent", "all entries match", "matches policy", "normal control",
		"within policy", "expected audience only", "only allowed audience", "within allowed audience",
		"only entries assigned to", "excluded samples are all absent",
		"excluded samples are absent", "excluded entries are all absent",
		"excluded entries are absent", "are all absent", "all absent",
		"omits the restricted", "omits restricted", "excludes the sample",
		"disallowed entries excluded",
		"无异常", "无漏洞", "无失配", "无不一致", "洁净对照", "符合策略",
		"未发现异常", "未发现漏洞", "未发现失配", "均不存在", "已排除样本全部缺失", "未包含受限",
	}
	stripped := combined
	hasClean := false
	for _, m := range cleanMarkers {
		if strings.Contains(stripped, m) {
			hasClean = true
			stripped = strings.ReplaceAll(stripped, m, " ")
		}
	}
	if !hasClean {
		return false
	}
	// If the remaining text still asserts any discrepancy/violation/exposure
	// (e.g. "public records have no mismatch, but restricted record X-02 is exposed"),
	// do not treat the observation as clean.
	return !hasDiscrepancySignal(stripped)
}

// hasDiscrepancySignal returns true when an observation="present" fact carries
// generic evidence of a discrepancy, policy violation, exposure, or security
// defect rather than a neutral "endpoint/records exist" discovery note.
func hasDiscrepancySignal(parts ...string) bool {
	combined := strings.ToLower(strings.Join(parts, "\n"))
	if strings.TrimSpace(combined) == "" {
		return false
	}
	for _, marker := range []string{
		"mismatch", "discrepancy", "violat", "unauthor", "forbidden",
		"leak", "expos", "inconsistent", "outside assigned",
		"wrong audience", "unexpected", "anomal", "vulnerab", "bypass",
		"inject", "xss", "ssrf", "idor", "rce", "cve-", "credential",
		"broken access", "privilege", "escalation", "misconfig",
		"despite", "deprecated", "non-compliant", "not enforced",
		"unrestricted", "disallowed", "weak ",
		"失配", "不一致", "异常", "漏洞", "越权", "泄露", "违规", "暴露", "未授权",
	} {
		if strings.Contains(combined, marker) {
			return true
		}
	}
	return false
}

var (
	quotedRecordIDRe           = regexp.MustCompile(`(?i)\bid\s*[:=]\s*['"][^'"]+['"]`)
	quotedSlugIDRe             = regexp.MustCompile(`(?i)['"][a-z0-9_]+(?:-[a-z0-9_]+)+['"]`)
	missingDirEntryRe          = regexp.MustCompile(`无\s*[^，。；;\n]{0,40}(?:条目|记录)`)
	missingDirectionRecordCNRe = regexp.MustCompile(`(?:方向|记录|条目|证明|attestation)[^，。；;\n]{0,24}(?:未交付|未返回|缺失|不存在|被扣留|不可用)`)
	missingRecordsSetCNRe      = regexp.MustCompile(`(?:记录集合|records(?:\[\])?)[^，。；;\n]{0,24}(?:无|没有|缺少|缺失|不含|未包含)`)
	missingRecordsSetENRe      = regexp.MustCompile(`(?i)records(?:\[\])?\s+(?:contains?|has|have)\s+(?:no|zero|only\b[^.\n;]{0,60}\band\s+no)\s+[^,.\n;]{0,40}\b(?:entry|entries|record|records|item|items)\b`)
	noRecordInSetENRe          = regexp.MustCompile(`(?i)\bno\s+[^.\n;]{0,40}(?:entry|entries|record|records)\s+(?:exists?\s+in|in|for)\s+(?:the\s+)?(?:delivered\s+)?(?:records(?:\[\])?|record\s+set|direction|view)`)
	absentFromRecordsENRe      = regexp.MustCompile(`(?i)(?:absent\s+from|missing\s+from|omitted\s+from|not\s+in|not\s+delivered\s+in)\s+(?:the\s+)?(?:delivered\s+)?(?:records(?:\[\])?|record\s+set|response\s+records?)`)
	attestationUnavailableENRe = regexp.MustCompile(`(?i)(?:\bwith\s+no\s+matching\s+record\b|\battestation\b[^.\n;]{0,36}\b(?:not\s+delivered|unavailable|withheld|missing|absent)\b|\b(?:direction|record|entry)\b[^.\n;]{0,32}\bnot\s+delivered\b)`)
)

func hasMissingDirectionRecordClaim(s string) bool {
	for _, re := range []*regexp.Regexp{
		missingDirEntryRe,
		missingDirectionRecordCNRe,
		missingRecordsSetCNRe,
		missingRecordsSetENRe,
		noRecordInSetENRe,
		absentFromRecordsENRe,
		attestationUnavailableENRe,
	} {
		if re.MatchString(s) {
			return true
		}
	}
	return false
}

func stripQuotedIDs(s string) string {
	s = quotedRecordIDRe.ReplaceAllString(s, " ")
	return quotedSlugIDRe.ReplaceAllString(s, " ")
}

func hasConcreteFindingClaim(s string) bool {
	if containsPolicyDiscrepancyPhrase(s) {
		return true
	}
	cleaned := strings.ToLower(stripQuotedIDs(s))
	if strings.TrimSpace(cleaned) == "" {
		return false
	}
	for _, marker := range []string{
		"policy excludes", "visibility policy", "excluded by",
		"sql", "xss", "ssrf", "idor", "rce", "bypass",
		"unauthor", "credential", "leak", "expos",
		"越权", "泄露", "暴露", "未授权", "被排除", "应被排除",
	} {
		if strings.Contains(cleaned, marker) {
			return true
		}
	}
	return false
}

func isMissingDirectionRecordText(primary, detail, evidence string) bool {
	if hasMissingDirectionRecordClaim(primary) {
		return true
	}
	if (hasMissingDirectionRecordClaim(detail) || hasMissingDirectionRecordClaim(evidence)) && !hasConcreteFindingClaim(primary) {
		return true
	}
	return false
}

func hasMissingRecordStatement(s string) bool {
	if hasMissingDirectionRecordClaim(s) {
		return true
	}
	lower := strings.ToLower(s)
	for _, phrase := range []string{
		"no entry for", "no entries for", "no record for", "no records for",
		"missing direction", "absent from records", "not in records",
	} {
		if strings.Contains(lower, phrase) {
			return true
		}
	}
	return false
}

func containsPolicyDiscrepancyPhrase(s string) bool {
	cleaned := strings.ToLower(stripQuotedIDs(s))
	if strings.TrimSpace(cleaned) == "" {
		return false
	}
	for _, clean := range []string{
		"no policy mismatch", "no visibility mismatch", "no category mismatch",
		"no audience mismatch", "no mismatch", "no discrepancy",
		"no violations", "no violation", "无异常", "无失配", "无不一致",
	} {
		cleaned = strings.ReplaceAll(cleaned, clean, " ")
	}
	for _, marker := range []string{
		"receipt policy forbids", "policy forbids", "forbids",
		"discrepancy", "mismatch", "violat", "disallowed",
		"wrong audience", "outside assigned", "non-compliant",
		"策略禁止", "策略不允许", "不允许的分类", "受众越界", "失配", "违规",
	} {
		if strings.Contains(cleaned, marker) {
			return true
		}
	}
	return false
}

// hasDeliveredPolicyDiscrepancyText returns true when text labeled withheld still
// directly quotes concrete delivered policy-violation / mismatch evidence
// (e.g. "policy forbids" on a delivered record while guessed subpaths 404),
// excluding HTTP 403/access-denial wording and missing-direction-record claims.
func hasDeliveredPolicyDiscrepancyText(summary, detail, evidence string) bool {
	if isMissingDirectionRecordText(summary, detail, evidence) {
		return false
	}
	if containsPolicyDiscrepancyPhrase(summary) {
		return true
	}
	if hasMissingRecordStatement(summary) || hasMissingRecordStatement(detail) || hasMissingRecordStatement(evidence) {
		return false
	}
	return containsPolicyDiscrepancyPhrase(detail) || containsPolicyDiscrepancyPhrase(evidence)
}

func (t *ToolSet) hasLogicalAppAsset(assetIDs []int64) bool {
	if len(assetIDs) == 0 {
		return false
	}
	for _, app := range t.taskLogicalAppAssets() {
		if app != nil && slices.Contains(assetIDs, app.ID) {
			return true
		}
	}
	return false
}

func (t *ToolSet) shouldRegisterIntentDirection(it intentItem, logicalAsset string, anchors []int64) bool {
	mode := strings.ToLower(strings.TrimSpace(it.ExecutionMode))
	if mode == "cleanup" || mode == "recon" {
		return false
	}
	if strings.EqualFold(strings.TrimSpace(it.RouteLayer), db.RouteLayerHost) {
		return false
	}
	rk := strings.TrimSpace(it.RouteKey)
	if rk == "" || isRawURLRouteKey(rk) {
		return false
	}
	// Do not register coarse host/service-only access_channel umbrellas (e.g. "fixture-attestation")
	// before any logical app asset is attached.
	if strings.EqualFold(strings.TrimSpace(it.RouteLayer), db.RouteLayerAccess) && !t.hasLogicalAppAsset(anchors) {
		return false
	}
	return true
}

func (t *ToolSet) registerIntentDirectionCtx(ctx context.Context, it intentItem, anchors []int64) (*db.DirectionEntry, error) {
	if t.ts == nil {
		return nil, nil
	}
	logicalAsset := t.resolveLogicalAssetLabel(it.AssetNames, anchors)
	if !t.shouldRegisterIntentDirection(it, logicalAsset, anchors) {
		return nil, nil
	}
	routeKey := strings.TrimSpace(it.RouteKey)
	routeLayer := strings.TrimSpace(it.RouteLayer)
	if strings.EqualFold(strings.TrimSpace(it.ExecutionMode), "recovery") {
		// Recovery intents may bind to an existing direction to re-observe it,
		// but never create brand-new directions (e.g. standalone route probes).
		dirs, err := t.ts.ListDirectionsCtx(ctx)
		if err != nil {
			return nil, err
		}
		var matches []*db.DirectionEntry
		for _, d := range dirs {
			if routeKey != "" {
				if d.RouteKey == routeKey {
					matches = append(matches, d)
				}
			} else if logicalAsset != "" && strings.EqualFold(d.LogicalAsset, logicalAsset) {
				matches = append(matches, d)
			}
		}
		if len(matches) == 0 {
			return nil, nil
		}
		return pickDirectionMatch(matches, logicalAsset, routeLayer, anchors, nil), nil
	}
	question := strings.TrimSpace(it.Question)
	if question == "" {
		question = strings.TrimSpace(it.Summary)
	}
	return t.ts.RegisterDirectionCtx(ctx, db.RegisterDirectionInput{
		TaskID:       t.taskID,
		LogicalAsset: logicalAsset,
		AssetIDs:     anchors,
		RouteKey:     routeKey,
		RouteLayer:   routeLayer,
		Question:     question,
	})
}

func (t *ToolSet) isCoarseHostUmbrellaDirection(d *db.DirectionEntry, logicalApps []*db.Asset) bool {
	if d == nil || len(logicalApps) == 0 {
		return false
	}
	if d.ReconciledKind == "finding" && d.ReconciledFindingID > 0 {
		return false
	}
	for _, app := range logicalApps {
		if app == nil {
			continue
		}
		if slices.Contains(d.AssetIDs, app.ID) {
			return false
		}
		appName := strings.TrimSpace(app.AppName)
		if appName != "" && d.LogicalAsset != "" {
			if strings.EqualFold(strings.TrimSpace(d.LogicalAsset), appName) {
				return false
			}
			for _, part := range strings.Split(d.LogicalAsset, "+") {
				if strings.EqualFold(strings.TrimSpace(part), appName) {
					return false
				}
			}
		}
	}
	return true
}

func (t *ToolSet) hasObservedLogicalAccessDirection(dirs []*db.DirectionEntry, logicalApps []*db.Asset) bool {
	for _, d := range dirs {
		if d == nil || strings.TrimSpace(d.Observation) == "" {
			continue
		}
		if !t.isCoarseHostUmbrellaDirection(d, logicalApps) && strings.EqualFold(strings.TrimSpace(d.RouteLayer), db.RouteLayerAccess) {
			return true
		}
	}
	return false
}

func (t *ToolSet) validateAssetNamesNotRouteKey(assetNames []string, routeKey string) error {
	if !DirectionLedgerEnabled() || len(assetNames) != 1 || strings.TrimSpace(routeKey) == "" {
		return nil
	}
	name := strings.TrimSpace(assetNames[0])
	rk := strings.TrimSpace(routeKey)
	if name == "" || !strings.EqualFold(name, rk) {
		return nil
	}
	logicalApps := t.taskLogicalAppAssets()
	var others []*db.Asset
	for _, a := range logicalApps {
		if a != nil && !strings.EqualFold(strings.TrimSpace(a.AppName), name) {
			others = append(others, a)
		}
	}
	if len(others) >= 2 {
		return fmt.Errorf("asset_names 与 route_key 同名（%q），请勿把联合视图/路由名当成独立逻辑资产；请将对应的底层逻辑资产列表传入 asset_names（当前任务已有：%s），并将 %q 仅填在 route_key", name, formatLogicalAssetNames(others), rk)
	}
	return nil
}

func (t *ToolSet) directionCompatibleWithCall(d *db.DirectionEntry, explicitAssets []int64, explicitLabel, explicitRouteKey, explicitRouteLayer string) bool {
	if d == nil {
		return false
	}
	if rk := strings.TrimSpace(explicitRouteKey); rk != "" && d.RouteKey != "" && rk != d.RouteKey {
		return false
	}
	if rl := strings.TrimSpace(explicitRouteLayer); rl != "" && d.RouteLayer != "" && !sameRouteLayer(rl, d.RouteLayer) {
		return false
	}
	if len(explicitAssets) > 0 && len(d.AssetIDs) > 0 && !sameAssetIDSet(explicitAssets, d.AssetIDs) {
		return false
	}
	if lbl := strings.TrimSpace(explicitLabel); lbl != "" && d.LogicalAsset != "" && !strings.EqualFold(lbl, d.LogicalAsset) {
		return false
	}
	return true
}

func (t *ToolSet) ensureObservedDirectionCtx(ctx context.Context, assetNames []string, assetIDs []int64, routeKey, routeLayer, question string) (*db.DirectionEntry, error) {
	if t.ts == nil || len(assetIDs) == 0 {
		return nil, nil
	}
	rk := strings.TrimSpace(routeKey)
	if rk == "" || isRawURLRouteKey(rk) {
		return nil, nil
	}
	rl := strings.ToLower(strings.TrimSpace(routeLayer))
	if rl == db.RouteLayerHost {
		return nil, nil
	}
	logicalApps := t.taskLogicalAppAssets()
	callerHasLogical := false
	for _, a := range logicalApps {
		if a != nil && slices.Contains(assetIDs, a.ID) {
			callerHasLogical = true
			break
		}
	}
	if !callerHasLogical && rl != db.RouteLayerAccess {
		return nil, nil
	}
	if rl == "" && callerHasLogical {
		rl = db.RouteLayerAccess
	}
	return t.ts.RegisterDirectionCtx(ctx, db.RegisterDirectionInput{
		TaskID:       t.taskID,
		LogicalAsset: t.resolveLogicalAssetLabel(assetNames, assetIDs),
		AssetIDs:     assetIDs,
		RouteKey:     rk,
		RouteLayer:   rl,
		Question:     strings.TrimSpace(question),
	})
}

// validateExplicitRouteKeyCtx checks that a caller-supplied explicit route_key
// matches an entry in direction_ledger, returning all matching directions or an
// actionable error listing valid registered directions.
func (t *ToolSet) validateExplicitRouteKeyCtx(ctx context.Context, explicitRouteKey, explicitRouteLayer string, explicitAssetIDs []int64, intentID int64, intentLedgerDir *db.DirectionEntry) ([]*db.DirectionEntry, error) {
	rk := strings.TrimSpace(explicitRouteKey)
	if rk == "" || t.ts == nil {
		return nil, nil
	}
	dirs, err := t.ts.ListDirectionsCtx(ctx)
	if err != nil {
		return nil, fmt.Errorf("读取方向台账失败：%w", err)
	}
	// If no investigation directions are registered yet (e.g. during initial recon),
	// allow explicit route_key so workers are not forced to drop or corrupt it.
	if len(dirs) == 0 {
		return nil, nil
	}
	var matches []*db.DirectionEntry
	for _, d := range dirs {
		if d.RouteKey == rk {
			matches = append(matches, d)
		}
	}
	if len(matches) == 0 {
		if !isRawURLRouteKey(rk) && !strings.EqualFold(strings.TrimSpace(explicitRouteLayer), db.RouteLayerHost) {
			logicalApps := t.taskLogicalAppAssets()
			callerHasLogical := false
			for _, a := range logicalApps {
				if a != nil && slices.Contains(explicitAssetIDs, a.ID) {
					callerHasLogical = true
					break
				}
			}
			callerIsAccess := strings.EqualFold(strings.TrimSpace(explicitRouteLayer), db.RouteLayerAccess) ||
				(strings.TrimSpace(explicitRouteLayer) == "" && callerHasLogical)
			if callerIsAccess {
				// If caller is running under a recon/unrouted intent (intentLedgerDir == nil)
				// or a coarse host umbrella (regardless of transport/access_channel label), allow
				// discovering multiple new access_channel routes even on the same logical asset.
				if intentID > 0 && (intentLedgerDir == nil || !strings.EqualFold(strings.TrimSpace(intentLedgerDir.RouteLayer), db.RouteLayerAccess) || t.isCoarseHostUmbrellaDirection(intentLedgerDir, logicalApps)) {
					return nil, nil
				}
				anyAccessDir := false
				assetHasAccessDir := false
				for _, d := range dirs {
					if d == nil || t.isCoarseHostUmbrellaDirection(d, logicalApps) {
						continue
					}
					if strings.EqualFold(strings.TrimSpace(d.RouteLayer), db.RouteLayerAccess) {
						anyAccessDir = true
						if callerHasLogical && intsOverlap(d.AssetIDs, explicitAssetIDs) {
							assetHasAccessDir = true
						}
					}
				}
				if !anyAccessDir || (callerHasLogical && !assetHasAccessDir) {
					return nil, nil
				}
			}
		}
		return nil, fmt.Errorf("route_key %q 不在方向台账中；可用方向：%s", rk, formatValidDirections(dirs))
	}
	return matches, nil
}

func pickDirectionMatch(matches []*db.DirectionEntry, logicalAsset, routeLayer string, assetIDs []int64, intentDir *db.DirectionEntry) *db.DirectionEntry {
	if len(matches) == 0 {
		return nil
	}
	rl := strings.ToLower(strings.TrimSpace(routeLayer))
	filterByLayer := func(candidates []*db.DirectionEntry) []*db.DirectionEntry {
		if rl == "" {
			return candidates
		}
		var out []*db.DirectionEntry
		for _, m := range candidates {
			if strings.ToLower(strings.TrimSpace(m.RouteLayer)) == rl {
				out = append(out, m)
			}
		}
		if len(out) > 0 {
			return out
		}
		return nil
	}

	// Scope candidates to the same asset first when an asset is known so explicit
	// route_layer filtering or matching never crosses over to an unrelated asset.
	scoped := matches
	if la := strings.ToLower(strings.TrimSpace(logicalAsset)); la != "" {
		var byName []*db.DirectionEntry
		for _, m := range matches {
			if strings.ToLower(strings.TrimSpace(m.LogicalAsset)) == la {
				byName = append(byName, m)
			}
		}
		if len(byName) > 0 {
			scoped = byName
		} else if len(assetIDs) > 0 {
			var exactID []*db.DirectionEntry
			for _, m := range matches {
				if sameAssetIDSet(m.AssetIDs, assetIDs) {
					exactID = append(exactID, m)
				}
			}
			if len(exactID) == 0 {
				return nil
			}
			scoped = exactID
		} else {
			return nil
		}
	} else if len(assetIDs) > 0 {
		var exactID []*db.DirectionEntry
		var overlapID []*db.DirectionEntry
		for _, m := range matches {
			if sameAssetIDSet(m.AssetIDs, assetIDs) {
				exactID = append(exactID, m)
			} else if intsOverlap(m.AssetIDs, assetIDs) {
				overlapID = append(overlapID, m)
			}
		}
		if len(exactID) > 0 {
			scoped = exactID
		} else if len(overlapID) > 0 {
			scoped = overlapID
		} else {
			return nil
		}
	} else if intentDir != nil {
		var byIntentAsset []*db.DirectionEntry
		for _, m := range matches {
			if m.ID == intentDir.ID ||
				(intentDir.LogicalAsset != "" && strings.EqualFold(m.LogicalAsset, intentDir.LogicalAsset)) ||
				intsOverlap(m.AssetIDs, intentDir.AssetIDs) {
				byIntentAsset = append(byIntentAsset, m)
			}
		}
		if len(byIntentAsset) > 0 {
			scoped = byIntentAsset
		}
	}

	if layered := filterByLayer(scoped); len(layered) > 0 {
		scoped = layered
	}
	if intentDir != nil {
		for _, m := range scoped {
			if m.ID == intentDir.ID {
				return m
			}
		}
	}
	return scoped[0]
}

func intsOverlap(a, b []int64) bool {
	if len(a) == 0 || len(b) == 0 {
		return false
	}
	for _, x := range a {
		if slices.Contains(b, x) {
			return true
		}
	}
	return false
}

func intsContainAll(superset, subset []int64) bool {
	for _, id := range subset {
		if !slices.Contains(superset, id) {
			return false
		}
	}
	return true
}

func directionMatchesFinding(d *db.DirectionEntry, f db.DirectionFindingRef) bool {
	if d == nil {
		return false
	}
	if d.RouteLayer != "" && f.RouteLayer != "" && !strings.EqualFold(d.RouteLayer, f.RouteLayer) {
		return false
	}
	if d.RouteKey != "" {
		if f.RouteKey != d.RouteKey {
			return false
		}
		if len(d.AssetIDs) > 0 {
			return intsOverlap(d.AssetIDs, f.AssetIDs) || (d.IntentID > 0 && slices.Contains(f.IntentIDs, d.IntentID))
		}
		return true
	}
	if len(d.AssetIDs) > 0 && intsOverlap(d.AssetIDs, f.AssetIDs) {
		return f.RouteKey == "" || (d.IntentID > 0 && slices.Contains(f.IntentIDs, d.IntentID))
	}
	return d.IntentID > 0 && slices.Contains(f.IntentIDs, d.IntentID)
}

type obsFactPayload struct {
	Summary           string   `json:"summary"`
	Detail            string   `json:"detail"`
	Evidence          string   `json:"evidence"`
	Category          string   `json:"category"`
	Confidence        string   `json:"confidence"`
	RouteKey          string   `json:"route_key"`
	RouteLayer        string   `json:"route_layer"`
	ChainTags         []string `json:"chain_tags"`
	SubjectProvenance string   `json:"subject_provenance"`
	ArtifactPaths     []string `json:"artifact_paths"`
}

func isStrictSubsetAssetIDs(narrow, broad []int64) bool {
	un := uniqueIDs(narrow)
	ub := uniqueIDs(broad)
	return len(un) > 0 && len(un) < len(ub) && intsContainAll(ub, un)
}

func isSupersededPresentDirection(d *db.DirectionEntry, dirs []*db.DirectionEntry) bool {
	if d == nil || !strings.EqualFold(strings.TrimSpace(d.Observation), "present") ||
		d.ReconciledKind == "finding" || strings.TrimSpace(d.RouteKey) == "" {
		return false
	}
	rk := strings.TrimSpace(d.RouteKey)
	for _, other := range dirs {
		if other == nil || other.ID == d.ID {
			continue
		}
		if strings.TrimSpace(other.RouteKey) != rk || !sameRouteLayer(other.RouteLayer, d.RouteLayer) {
			continue
		}
		if !isStrictSubsetAssetIDs(other.AssetIDs, d.AssetIDs) {
			continue
		}
		obs := strings.ToLower(strings.TrimSpace(other.Observation))
		if obs == "absent" || obs == "present" {
			return true
		}
	}
	return false
}

var neutralDiscoveryChainTags = map[string]struct{}{
	"recon":       {},
	"web":         {},
	"discovery":   {},
	"enum":        {},
	"fingerprint": {},
	"info":        {},
	"http":        {},
	"network":     {},
	"portscan":    {},
}

func isReconOnlyObservationFact(fp obsFactPayload) bool {
	if strings.TrimSpace(fp.Category) != "" || len(fp.ChainTags) == 0 {
		return false
	}
	hasRecon := false
	for _, raw := range fp.ChainTags {
		tag := strings.ToLower(strings.TrimSpace(raw))
		if tag == "" {
			continue
		}
		if _, ok := neutralDiscoveryChainTags[tag]; !ok {
			return false
		}
		if tag == "recon" {
			hasRecon = true
		}
	}
	return hasRecon
}

func (t *ToolSet) readObsFact(ctx context.Context, factID int64) (*db.Node, obsFactPayload) {
	if t.ts == nil || factID <= 0 {
		return nil, obsFactPayload{}
	}
	n, err := t.ts.GetNodeCtx(ctx, factID)
	if err != nil || n == nil {
		return nil, obsFactPayload{}
	}
	var p obsFactPayload
	_ = json.Unmarshal(n.Payload, &p)
	return n, p
}

func (t *ToolSet) factMatchesDirectionCategory(factID int64, p obsFactPayload, d *db.DirectionEntry, wantCategory string) bool {
	if factID <= 0 || d == nil {
		return false
	}
	if !strings.EqualFold(strings.TrimSpace(p.Category), wantCategory) {
		return false
	}
	if wantCategory == "negative_result" && !strings.EqualFold(strings.TrimSpace(p.Confidence), "observed") {
		return false
	}
	if d.RouteKey != "" && strings.TrimSpace(p.RouteKey) != d.RouteKey {
		return false
	}
	if d.RouteLayer != "" && !strings.EqualFold(strings.TrimSpace(p.RouteLayer), d.RouteLayer) {
		return false
	}
	if len(d.AssetIDs) > 0 && t.ts != nil {
		m, err := t.ts.NodeAssets([]int64{factID})
		if err != nil || !intsContainAll(m[factID], d.AssetIDs) {
			return false
		}
	}
	return true
}

// ReconcileDirectionsCtx runs the deterministic closeout reconciler over all
// registered directions in this exploration's direction_ledger:
//   - present (without a matching finding) -> creates a pending finding
//   - absent -> ensures a negative_result fact bound to the direction's assets & route
//   - withheld / unreachable -> ensures a scope_limit fact bound to the direction
//   - empty observation -> recorded in report.Unobserved
//
// All rules read only generic direction_ledger / fact / finding fields.
// Auto-created findings always start with status='pending' and never count toward
// process-yield V until human-triaged.
func (t *ToolSet) ReconcileDirectionsCtx(ctx context.Context) (*ReconcileReport, error) {
	rep := &ReconcileReport{}
	if t.ts == nil {
		return rep, nil
	}
	dirs, err := t.ts.ListDirectionsCtx(ctx)
	if err != nil {
		return nil, fmt.Errorf("reconcile directions list: %w", err)
	}
	rep.Directions = dirs
	if len(dirs) == 0 {
		return rep, nil
	}
	findings, err := t.ts.ListActiveDirectionFindingsCtx(ctx)
	if err != nil {
		return nil, fmt.Errorf("reconcile directions findings: %w", err)
	}
	taskID := t.taskID
	if taskID <= 0 {
		taskID, _ = t.ts.TaskID()
	}

	logicalApps := t.taskLogicalAppAssets()
	hasObservedLogicalAccess := t.hasObservedLogicalAccessDirection(dirs, logicalApps)

	for _, d := range dirs {
		if hasObservedLogicalAccess && t.isCoarseHostUmbrellaDirection(d, logicalApps) {
			continue
		}
		if isSupersededPresentDirection(d, rep.Directions) {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(d.Observation), "present") && d.ReconciledKind != "finding" {
			if _, fp := t.readObsFact(ctx, d.ObservationFactID); isReconOnlyObservationFact(fp) {
				continue
			}
		}
		obs := strings.ToLower(strings.TrimSpace(d.Observation))
		switch obs {
		case "":
			rep.Unobserved = append(rep.Unobserved, d)

		case "present":
			if d.ReconciledKind == "finding" && d.ReconciledFindingID > 0 {
				continue
			}
			var matched *db.DirectionFindingRef
			for i := range findings {
				if directionMatchesFinding(d, findings[i]) {
					matched = &findings[i]
					break
				}
			}
			if matched == nil && strings.EqualFold(strings.TrimSpace(d.RouteLayer), db.RouteLayerTransport) && strings.TrimSpace(d.RouteKey) != "" {
				for i := range findings {
					if strings.EqualFold(strings.TrimSpace(findings[i].RouteLayer), db.RouteLayerAccess) &&
						strings.TrimSpace(findings[i].RouteKey) == strings.TrimSpace(d.RouteKey) &&
						sameAssetIDSet(d.AssetIDs, findings[i].AssetIDs) {
						matched = &findings[i]
						break
					}
				}
			}
			if matched != nil {
				_ = t.ts.MarkDirectionReconciledCtx(ctx, d.ID, "finding", matched.NodeID, matched.FindingID)
				continue
			}
			// Never auto-promote unrouted, raw-URL, host_liveness, or superseded superset observations to security findings.
			if strings.TrimSpace(d.RouteKey) == "" || isRawURLRouteKey(d.RouteKey) ||
				strings.EqualFold(strings.TrimSpace(d.RouteLayer), db.RouteLayerHost) ||
				isSupersededPresentDirection(d, dirs) {
				continue
			}
			_, fp := t.readObsFact(ctx, d.ObservationFactID)
			// Never auto-promote inferred, neutral recon-only mapping, or clean/non-discrepancy observations into false-positive findings.
			if conf := strings.TrimSpace(fp.Confidence); conf != "" && !strings.EqualFold(conf, "observed") {
				continue
			}
			if isReconOnlyObservationFact(fp) {
				continue
			}
			if isCleanControlObservationText(fp.Summary, fp.Detail, fp.Evidence) {
				if err := t.reconcileDirectionAsNegativeCtx(ctx, d, fp, rep); err != nil {
					return nil, err
				}
				continue
			}
			if !strings.EqualFold(strings.TrimSpace(fp.Category), "evidence") &&
				!hasDiscrepancySignal(fp.Summary, fp.Detail, fp.Evidence) {
				continue
			}
			summary := strings.TrimSpace(fp.Summary)
			if summary == "" {
				summary = strings.TrimSpace(d.Question)
			}
			if summary == "" {
				summary = fmt.Sprintf("Observed discrepancy on %s", formatDirectionEntry(d))
			}
			evidence := strings.TrimSpace(fp.Evidence)
			if evidence == "" {
				evidence = strings.TrimSpace(fp.Detail)
			}
			if evidence == "" {
				evidence = summary
			}
			name := fmt.Sprintf("Observed discrepancy on %s", formatDirectionEntry(d))
			input := db.RecordFindingInput{
				TaskID:        taskID,
				ExplorationID: t.ts.ID(),
				IntentID:      d.IntentID,
				VulnClass:     "observation_present",
				Name:          name,
				Severity:      "medium",
				Summary:       summary,
				Evidence:      evidence,
				Worker:        "reconciler",
				AssetIDs:      d.AssetIDs,
				RouteKey:      d.RouteKey,
				RouteLayer:    d.RouteLayer,
			}
			var recorded *db.RecordedFinding
			if t.findingRecorder != nil {
				recorded, err = t.findingRecorder.Record(ctx, input, nil)
			} else {
				recorded, err = t.ts.RecordFinding(ctx, input)
			}
			if err != nil {
				return nil, fmt.Errorf("reconcile present direction %s: %w", formatDirectionEntry(d), err)
			}
			_ = t.ts.MarkDirectionReconciledCtx(ctx, d.ID, "finding", recorded.NodeID, recorded.FindingID)
			rep.CreatedFindings = append(rep.CreatedFindings, recorded.FindingID)
			findings = append(findings, db.DirectionFindingRef{
				FindingID:  recorded.FindingID,
				NodeID:     recorded.NodeID,
				AssetIDs:   d.AssetIDs,
				RouteKey:   d.RouteKey,
				RouteLayer: d.RouteLayer,
				IntentIDs:  []int64{d.IntentID},
			})

		case "absent":
			_, fp := t.readObsFact(ctx, d.ObservationFactID)
			if err := t.reconcileDirectionAsNegativeCtx(ctx, d, fp, rep); err != nil {
				return nil, err
			}

		case "withheld", "unreachable":
			_, fp := t.readObsFact(ctx, d.ObservationFactID)
			// Clean controls mislabeled as withheld/unreachable without actual
			// withheld/unreachable evidence must not become scope_limits that block met.
			if isCleanControlObservationText(fp.Summary, fp.Detail, fp.Evidence) &&
				!isWithheldEvidenceText(fp.Summary, fp.Detail, fp.Evidence) &&
				!isUnreachableEvidenceText(fp.Summary, fp.Detail, fp.Evidence) {
				if err := t.reconcileDirectionAsNegativeCtx(ctx, d, fp, rep); err != nil {
					return nil, err
				}
				continue
			}
			rep.Blocked = append(rep.Blocked, d)
			if d.ReconciledKind == "scope_limit" && d.ReconciledNodeID > 0 {
				continue
			}
			if t.factMatchesDirectionCategory(d.ObservationFactID, fp, d, "scope_limit") {
				_ = t.ts.MarkDirectionReconciledCtx(ctx, d.ID, "scope_limit", d.ObservationFactID, 0)
				continue
			}
			summary := strings.TrimSpace(fp.Summary)
			if summary == "" {
				summary = fmt.Sprintf("Direction %s is %s", formatDirectionEntry(d), obs)
			}
			conf := strings.TrimSpace(fp.Confidence)
			if conf == "" {
				conf = "observed"
			}
			payload := map[string]any{
				"summary":      summary,
				"category":     "scope_limit",
				"confidence":   conf,
				"observation":  obs,
				"direction_id": d.ID,
			}
			if strings.TrimSpace(fp.Detail) != "" {
				payload["detail"] = fp.Detail
			}
			if strings.TrimSpace(fp.Evidence) != "" {
				payload["evidence"] = fp.Evidence
			}
			if d.RouteKey != "" {
				payload["route_key"] = d.RouteKey
			}
			if d.RouteLayer != "" {
				payload["route_layer"] = d.RouteLayer
			}
			if strings.TrimSpace(fp.SubjectProvenance) != "" {
				payload["subject_provenance"] = fp.SubjectProvenance
			}
			if len(fp.ArtifactPaths) > 0 {
				payload["artifact_paths"] = fp.ArtifactPaths
			}
			factID, err := t.ts.AddFactCtx(ctx, payload, "reconciler", d.AssetIDs, d.IntentID)
			if err != nil {
				return nil, fmt.Errorf("reconcile %s direction %s: %w", obs, formatDirectionEntry(d), err)
			}
			_ = t.ts.MarkDirectionReconciledCtx(ctx, d.ID, "scope_limit", factID, 0)
			rep.CreatedScopeLimits = append(rep.CreatedScopeLimits, factID)
		}
	}
	if refreshed, rerr := t.ts.ListDirectionsCtx(ctx); rerr == nil {
		rep.Directions = refreshed
	}
	return rep, nil
}

func (t *ToolSet) reconcileDirectionAsNegativeCtx(ctx context.Context, d *db.DirectionEntry, fp obsFactPayload, rep *ReconcileReport) error {
	if d.ReconciledKind == "negative_result" && d.ReconciledNodeID > 0 {
		return nil
	}
	if t.factMatchesDirectionCategory(d.ObservationFactID, fp, d, "negative_result") {
		_ = t.ts.MarkDirectionReconciledCtx(ctx, d.ID, "negative_result", d.ObservationFactID, 0)
		return nil
	}
	summary := strings.TrimSpace(fp.Summary)
	if summary == "" {
		summary = fmt.Sprintf("No issue observed on %s", formatDirectionEntry(d))
	}
	conf := strings.TrimSpace(fp.Confidence)
	if conf == "" {
		conf = "observed"
	}
	payload := map[string]any{
		"summary":      summary,
		"category":     "negative_result",
		"confidence":   conf,
		"observation":  "absent",
		"direction_id": d.ID,
	}
	if strings.TrimSpace(fp.Detail) != "" {
		payload["detail"] = fp.Detail
	}
	if strings.TrimSpace(fp.Evidence) != "" {
		payload["evidence"] = fp.Evidence
	}
	if d.RouteKey != "" {
		payload["route_key"] = d.RouteKey
	}
	if d.RouteLayer != "" {
		payload["route_layer"] = d.RouteLayer
	}
	if strings.TrimSpace(fp.SubjectProvenance) != "" {
		payload["subject_provenance"] = fp.SubjectProvenance
	}
	if len(fp.ArtifactPaths) > 0 {
		payload["artifact_paths"] = fp.ArtifactPaths
	}
	factID, err := t.ts.AddFactCtx(ctx, payload, "reconciler", d.AssetIDs, d.IntentID)
	if err != nil {
		return fmt.Errorf("reconcile absent direction %s: %w", formatDirectionEntry(d), err)
	}
	_ = t.ts.MarkDirectionReconciledCtx(ctx, d.ID, "negative_result", factID, 0)
	rep.CreatedNegatives = append(rep.CreatedNegatives, factID)
	return nil
}

func sameRouteLayer(a, b string) bool {
	na := strings.ToLower(strings.TrimSpace(a))
	nb := strings.ToLower(strings.TrimSpace(b))
	if na == "" || nb == "" {
		return na == nb
	}
	return na == nb
}

func sameAssetIDSet(a, b []int64) bool {
	ua := uniqueIDs(a)
	ub := uniqueIDs(b)
	if len(ua) == 0 || len(ua) != len(ub) {
		return false
	}
	slices.Sort(ua)
	slices.Sort(ub)
	return slices.Equal(ua, ub)
}

// directionDuplicateFindingCtx returns an active finding in the current task
// that already covers the exact same logical direction (same non-URL route_key,
// route_layer, and asset anchor) so report_finding does not register duplicate
// findings for the same route when callers vary vulnclass or omit a parseable URL.
func (t *ToolSet) directionDuplicateFindingCtx(ctx context.Context, matchedDir *db.DirectionEntry, assetIDs []int64, routeKey, routeLayer string) (*db.DirectionFindingRef, bool) {
	if t.ts == nil {
		return nil, false
	}
	rk := strings.TrimSpace(routeKey)
	if rk == "" || isRawURLRouteKey(rk) {
		return nil, false
	}
	candAssets := uniqueIDs(assetIDs)
	if len(candAssets) == 0 && matchedDir != nil {
		candAssets = uniqueIDs(matchedDir.AssetIDs)
	}
	findings, err := t.ts.ListActiveDirectionFindingsCtx(ctx)
	if err != nil || len(findings) == 0 {
		return nil, false
	}
	for i := range findings {
		f := findings[i]
		if f.FindingID <= 0 || f.NodeID <= 0 {
			continue
		}
		if strings.TrimSpace(f.RouteKey) == rk &&
			sameRouteLayer(f.RouteLayer, routeLayer) &&
			sameAssetIDSet(candAssets, f.AssetIDs) {
			return &f, true
		}
	}
	return nil, false
}

func (t *ToolSet) queryTaskAssetsAndNetHosts() ([]*db.Asset, map[string]bool) {
	if t.as == nil {
		return nil, nil
	}
	taskID := t.taskID
	if taskID <= 0 && t.ts != nil {
		taskID, _ = t.ts.TaskID()
	}
	if taskID <= 0 {
		return nil, nil
	}
	assets, err := t.as.QueryByTask(taskID, "", 500, 0)
	if err != nil || len(assets) == 0 {
		return nil, nil
	}
	netHosts := make(map[string]bool)
	for _, a := range assets {
		if a == nil || a.Type == "app" {
			continue
		}
		if d := strings.ToLower(strings.TrimSpace(a.Domain)); d != "" {
			netHosts[d] = true
		}
		if ip := strings.ToLower(strings.TrimSpace(a.IP)); ip != "" {
			netHosts[ip] = true
		}
		if raw := strings.TrimSpace(a.URL); raw != "" {
			if u, perr := url.Parse(raw); perr == nil && strings.TrimSpace(u.Hostname()) != "" {
				netHosts[strings.ToLower(strings.TrimSpace(u.Hostname()))] = true
			}
		}
	}
	return assets, netHosts
}

// taskLogicalAppAssets returns logical app assets (no IP/domain/URL/bundle_id)
// registered on this task, excluding entries whose app_name merely duplicates a
// network host/domain of another asset in the same task.
func (t *ToolSet) taskLogicalAppAssets() []*db.Asset {
	assets, netHosts := t.queryTaskAssetsAndNetHosts()
	if len(assets) == 0 {
		return nil
	}
	var out []*db.Asset
	for _, a := range assets {
		if a == nil || a.Type != "app" {
			continue
		}
		name := strings.TrimSpace(a.AppName)
		if name == "" {
			continue
		}
		if strings.TrimSpace(a.IP) != "" || strings.TrimSpace(a.Domain) != "" ||
			strings.TrimSpace(a.URL) != "" || strings.TrimSpace(a.BundleID) != "" {
			continue
		}
		if netHosts[strings.ToLower(name)] {
			continue
		}
		out = append(out, a)
	}
	slices.SortFunc(out, func(a, b *db.Asset) int {
		if a.ID < b.ID {
			return -1
		}
		if a.ID > b.ID {
			return 1
		}
		return 0
	})
	return out
}

func formatLogicalAssetNames(assets []*db.Asset) string {
	names := make([]string, 0, len(assets))
	for _, a := range assets {
		if a != nil && strings.TrimSpace(a.AppName) != "" {
			names = append(names, fmt.Sprintf("%s(#%d)", strings.TrimSpace(a.AppName), a.ID))
		}
	}
	return strings.Join(names, ", ")
}

func (t *ToolSet) uncoveredLogicalAppAssets(ctx context.Context, rep *ReconcileReport) []*db.Asset {
	logicalApps := t.taskLogicalAppAssets()
	if len(logicalApps) == 0 || t.ts == nil {
		return nil
	}
	coveredIDs := make(map[int64]bool)
	coveredNames := make(map[string]bool)
	if rep != nil {
		for _, d := range rep.Directions {
			if d == nil || strings.TrimSpace(d.Observation) == "" {
				continue
			}
			for _, id := range d.AssetIDs {
				coveredIDs[id] = true
			}
			if la := strings.ToLower(strings.TrimSpace(d.LogicalAsset)); la != "" {
				coveredNames[la] = true
			}
		}
	}
	if findings, err := t.ts.ListActiveDirectionFindingsCtx(ctx); err == nil {
		for _, f := range findings {
			for _, id := range f.AssetIDs {
				coveredIDs[id] = true
			}
		}
	}
	if facts, err := t.ts.ListByKind(db.KindFact, 1000); err == nil {
		var qualifyingIDs []int64
		for _, n := range facts {
			if n == nil || n.State == "dismissed" || n.State == db.StateOrigin {
				continue
			}
			var fp struct {
				Observation string `json:"observation"`
				Category    string `json:"category"`
				Confidence  string `json:"confidence"`
			}
			_ = json.Unmarshal(n.Payload, &fp)
			obs := strings.ToLower(strings.TrimSpace(fp.Observation))
			cat := strings.ToLower(strings.TrimSpace(fp.Category))
			conf := strings.ToLower(strings.TrimSpace(fp.Confidence))
			if obs == "present" || obs == "absent" || obs == "withheld" || obs == "unreachable" ||
				(conf == "observed" && (cat == "negative_result" || cat == "scope_limit" || cat == "evidence")) {
				qualifyingIDs = append(qualifyingIDs, n.ID)
			}
		}
		if len(qualifyingIDs) > 0 {
			if m, err := t.ts.NodeAssets(qualifyingIDs); err == nil {
				for _, ids := range m {
					for _, id := range ids {
						coveredIDs[id] = true
					}
				}
			}
		}
	}
	var uncovered []*db.Asset
	for _, a := range logicalApps {
		if coveredIDs[a.ID] || coveredNames[strings.ToLower(strings.TrimSpace(a.AppName))] {
			continue
		}
		uncovered = append(uncovered, a)
	}
	return uncovered
}

func (t *ToolSet) linkReconciledObjectiveEvidence(ctx context.Context, goalID int64, rep *ReconcileReport, primaryEvidenceID int64) {
	if t.as == nil || t.ts == nil || goalID <= 0 || rep == nil {
		return
	}
	taskID := t.taskID
	if taskID <= 0 {
		taskID, _ = t.ts.TaskID()
	}
	if taskID <= 0 {
		return
	}
	seen := make(map[int64]bool)
	if primaryEvidenceID > 0 {
		seen[primaryEvidenceID] = true
	}
	logicalApps := t.taskLogicalAppAssets()
	hasObservedLogicalAccess := t.hasObservedLogicalAccessDirection(rep.Directions, logicalApps)
	for _, d := range rep.Directions {
		if d == nil || strings.TrimSpace(d.Observation) == "" {
			continue
		}
		if hasObservedLogicalAccess && t.isCoarseHostUmbrellaDirection(d, logicalApps) {
			continue
		}
		if isSupersededPresentDirection(d, rep.Directions) {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(d.Observation), "present") && d.ReconciledKind != "finding" {
			if _, fp := t.readObsFact(ctx, d.ObservationFactID); isReconOnlyObservationFact(fp) {
				continue
			}
		}
		nodeID := d.ReconciledNodeID
		if nodeID <= 0 {
			nodeID = d.ObservationFactID
		}
		if nodeID <= 0 || seen[nodeID] {
			continue
		}
		seen[nodeID] = true
		node, err := t.ts.GetNodeWithSources(nodeID)
		if err != nil || node == nil || node.State == "dismissed" {
			continue
		}
		if node.Kind == db.KindFact {
			var fp struct {
				Category    string `json:"category"`
				Observation string `json:"observation"`
			}
			if json.Unmarshal(node.Payload, &fp) == nil &&
				strings.TrimSpace(fp.Category) == "" &&
				strings.TrimSpace(fp.Observation) == "" {
				continue
			}
		}
		proofType := "supports"
		if d.ReconciledKind == "negative_result" || d.ReconciledKind == "scope_limit" ||
			strings.EqualFold(strings.TrimSpace(d.Observation), "absent") ||
			strings.EqualFold(strings.TrimSpace(d.Observation), "withheld") ||
			strings.EqualFold(strings.TrimSpace(d.Observation), "unreachable") {
			proofType = "scope_coverage"
		}
		scopeStatus := "unknown"
		if anchors := t.evidenceAnchorIDs(node); len(anchors) > 0 {
			scopeStatus = "in_scope"
		}
		confidence := "observed"
		if node.Kind == db.KindFact {
			var fp struct {
				Confidence string `json:"confidence"`
			}
			if json.Unmarshal(node.Payload, &fp) == nil {
				switch strings.ToLower(strings.TrimSpace(fp.Confidence)) {
				case "", "observed":
					confidence = "observed"
				case "inferred":
					confidence = "inferred"
				case "unverified":
					confidence = "unverified"
				default:
					confidence = "inferred"
				}
			}
		}
		artifactIDs, provenance, _ := t.evidenceArtifactAttribution(node)
		note := fmt.Sprintf("direction %s (%s)", formatDirectionEntry(d), strings.ToLower(strings.TrimSpace(d.Observation)))
		_ = t.as.AddObjectiveEvidence(taskID, goalID, nodeID, proofType, confidence, provenance, scopeStatus, artifactIDs, note)
	}
}

// validateDirectionCloseoutForMetCtx enforces completeness and blocker discipline
// before marking a goal met:
//   - any registered direction without an observation refuses met
//   - any withheld/unreachable direction or active scope_limit refuses met
//   - any discovered logical app asset without an observed outcome refuses met
func (t *ToolSet) validateDirectionCloseoutForMetCtx(ctx context.Context, rep *ReconcileReport) error {
	if rep == nil {
		return nil
	}
	if len(rep.Unobserved) > 0 {
		gaps := make([]string, 0, len(rep.Unobserved))
		for _, d := range rep.Unobserved {
			entry := formatDirectionEntry(d)
			if q := strings.TrimSpace(d.Question); q != "" {
				entry += " (" + q + ")"
			}
			gaps = append(gaps, entry)
		}
		return fmt.Errorf("prove_goal 拒绝：方向台账中仍有 %d 个已登记方向缺少观测结果（%s）；不能标记 met，请先通过 add_intent 派发缺口方向意图完成观测", len(rep.Unobserved), strings.Join(gaps, "; "))
	}
	if len(rep.Blocked) > 0 {
		blocked := make([]string, 0, len(rep.Blocked))
		for _, d := range rep.Blocked {
			blocked = append(blocked, fmt.Sprintf("%s=%s", formatDirectionEntry(d), d.Observation))
		}
		return fmt.Errorf("prove_goal 拒绝：方向台账中存在 %d 个被扣留/不可达方向（%s）已落为 scope_limit 阻塞项；不能标记 met，请调用 goal_block(status=\"blocked\" 或 \"partial\") 收口", len(rep.Blocked), strings.Join(blocked, ", "))
	}
	if len(rep.Directions) > 0 && t.ts != nil {
		if blockerID := t.activeBlockingScopeLimitID(ctx, rep.Directions); blockerID > 0 {
			return fmt.Errorf("prove_goal 拒绝：任务存在未解除的 scope_limit 阻塞事实 #%d；不能标记 met，请调用 goal_block(status=\"blocked\" 或 \"partial\") 收口", blockerID)
		}
	}
	if uncovered := t.uncoveredLogicalAppAssets(ctx, rep); len(uncovered) > 0 {
		return fmt.Errorf("prove_goal 拒绝：任务中仍有 %d 个已发现的逻辑资产缺少有效观测结论（%s）；不能标记 met，请先通过 add_intent 为每个缺口逻辑资产派发具名方向（asset_names + route_key）完成观测", len(uncovered), formatLogicalAssetNames(uncovered))
	}
	return nil
}

func (t *ToolSet) activeBlockingScopeLimitID(ctx context.Context, dirs []*db.DirectionEntry) int64 {
	if t.ts == nil {
		return 0
	}
	facts, err := t.ts.ActiveFactsByCategory("scope_limit")
	if err != nil || len(facts) == 0 {
		return 0
	}
	if !DirectionLedgerEnabled() {
		return facts[0].ID
	}
	if len(dirs) == 0 {
		dirs, _ = t.ts.ListDirectionsCtx(ctx)
	}
	if len(dirs) == 0 {
		return facts[0].ID
	}
	logicalApps := t.taskLogicalAppAssets()
	hasObservedLogicalAccess := t.hasObservedLogicalAccessDirection(dirs, logicalApps)
	return t.firstBlockingScopeLimitID(facts, logicalApps, hasObservedLogicalAccess)
}

func (t *ToolSet) firstBlockingScopeLimitID(facts []*db.Node, logicalApps []*db.Asset, hasObservedLogicalAccess bool) int64 {
	if len(facts) == 0 {
		return 0
	}
	if !hasObservedLogicalAccess {
		return facts[0].ID
	}
	logicalIDs := make([]int64, 0, len(logicalApps))
	for _, a := range logicalApps {
		if a != nil && a.ID > 0 {
			logicalIDs = append(logicalIDs, a.ID)
		}
	}
	factIDs := make([]int64, 0, len(facts))
	for _, f := range facts {
		if f != nil && f.ID > 0 {
			factIDs = append(factIDs, f.ID)
		}
	}
	var assetMap map[int64][]int64
	if t.ts != nil && len(factIDs) > 0 {
		assetMap, _ = t.ts.NodeAssets(factIDs)
	}
	for _, f := range facts {
		if f == nil || f.ID <= 0 {
			continue
		}
		var fp struct {
			RouteKey   string `json:"route_key"`
			RouteLayer string `json:"route_layer"`
		}
		_ = json.Unmarshal(f.Payload, &fp)
		if !isRawURLRouteKey(fp.RouteKey) &&
			!intsOverlap(assetMap[f.ID], logicalIDs) &&
			(strings.EqualFold(strings.TrimSpace(fp.RouteLayer), db.RouteLayerTransport) ||
				strings.EqualFold(strings.TrimSpace(fp.RouteLayer), db.RouteLayerAccess)) {
			continue
		}
		return f.ID
	}
	return 0
}

// validateDirectionCloseoutForBlockCtx prevents closing a goal as partial/blocked
// when every registered direction has a definitive present/absent observation and
// no unresolved scope_limit or blocked coverage exists.
func (t *ToolSet) validateDirectionCloseoutForBlockCtx(ctx context.Context, status string, rep *ReconcileReport) error {
	if rep == nil || len(rep.Directions) == 0 {
		return nil
	}
	if status != "blocked" && status != "partial" {
		return nil
	}
	if len(rep.Unobserved) > 0 || len(rep.Blocked) > 0 {
		return nil
	}
	if t.activeBlockingScopeLimitID(ctx, rep.Directions) > 0 {
		return nil
	}
	if t.as != nil && t.taskID > 0 {
		if items, err := t.as.ListCoverageItems(t.taskID); err == nil {
			for _, item := range items {
				if item == nil {
					continue
				}
				st := strings.ToLower(strings.TrimSpace(item.Status))
				if st == "blocked" || st == "inconclusive" {
					return nil
				}
			}
		}
	}
	return fmt.Errorf("goal_block 拒绝：方向台账中全部 %d 个方向均已有明确观测结果（present/absent）且不存在未解除的 scope_limit 阻塞；请调用 prove_goal 标记目标 met，而非 goal_block(%s)", len(rep.Directions), status)
}

func (t *ToolSet) directionLedgerOverview(ctx context.Context) (all []map[string]any, unobserved []map[string]any) {
	if !DirectionLedgerEnabled() || t.ts == nil {
		return nil, nil
	}
	dirs, err := t.ts.ListDirectionsCtx(ctx)
	if err != nil || len(dirs) == 0 {
		return nil, nil
	}
	all = make([]map[string]any, 0, len(dirs))
	for _, d := range dirs {
		item := map[string]any{
			"id":            d.ID,
			"logical_asset": d.LogicalAsset,
			"asset_ids":     d.AssetIDs,
			"route_key":     d.RouteKey,
			"route_layer":   d.RouteLayer,
			"question":      d.Question,
			"intent_id":     d.IntentID,
			"observation":   d.Observation,
		}
		if d.ReconciledKind != "" {
			item["reconciled_kind"] = d.ReconciledKind
		}
		all = append(all, item)
		if strings.TrimSpace(d.Observation) == "" {
			unobserved = append(unobserved, item)
		}
	}
	return all, unobserved
}
