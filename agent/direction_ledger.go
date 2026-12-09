package agent

import (
	"context"
	"encoding/json"
	"fmt"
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
1. 每次调用 add_intent 创建具体核验方向（非 recon/cleanup，且具名非 URL 的 route_key）时，传入 logical asset（asset_names 或 asset_ids）、route_key、route_layer 和 question（省略时默认取 summary），系统会在任务方向台账中按唯一方向登记一次。
2. worker 在 record_fact 中通过 observation（present | absent | withheld | unreachable）汇报观测结果，并通过 intent_id 自动继承方向的资产与路由：
   - present：仅当直接观测到漏洞/越权/策略或可见性失配等真实异常时使用（禁止对正常可达的接口或洁净对照标 present）；
   - absent：已成功读取响应并确认干净无异常/无失配（只读面或洁净对照务必标 absent，禁止标 present 或 withheld）；
   - withheld / unreachable：仅当证据确实被扣留/拒绝访问/缺失或目标不可达导致无法核验时使用。
   当台账已有登记方向时，显式传入的 route_key 必须命中台账中已登记的方向，否则会被拒绝并返回可用方向列表。
3. 在 prove_goal / goal_block 之前，收尾归类器会按方向确定性落库：带真实异常证据的 observed present 且无关联 finding 时生成 pending finding，absent 写入绑定资产与路由的 negative_result，真实 withheld/unreachable 写入 scope_limit。
4. 只要方向台账中仍有任何方向缺少 observation，prove_goal 会拒绝标 met 并返回缺口方向，请先为缺口方向派发意图完成观测；存在真实 scope_limit 时只允许 goal_block(partial|blocked)。`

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

func (t *ToolSet) resolveLogicalAssetLabel(assetNames []string, assetIDs []int64) string {
	for _, raw := range assetNames {
		if name := strings.TrimSpace(raw); name != "" {
			return name
		}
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
			for _, a := range assets {
				if a != nil && a.Type == "app" && strings.TrimSpace(a.AppName) != "" {
					return strings.TrimSpace(a.AppName)
				}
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

func isWithheldEvidenceText(parts ...string) bool {
	combined := strings.ToLower(strings.Join(parts, "\n"))
	if hasHTTPStatusCode(combined, "401", "403", "404", "410", "451") {
		return true
	}
	for _, marker := range []string{
		"withheld", "unavailable", "redacted", "forbidden", "access denied",
		"permission denied", "not found",
		"not available", "cannot access", "cannot read", "missing", "omitted",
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
		"no unauthorized", "clean control", "verified clean", "all entries match",
		"matches policy", "normal control", "within policy", "expected audience only",
		"无异常", "无漏洞", "无失配", "无不一致", "洁净对照", "符合策略",
		"未发现异常", "未发现漏洞", "未发现失配",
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

func (t *ToolSet) shouldRegisterIntentDirection(it intentItem, logicalAsset string) bool {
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
	return true
}

func (t *ToolSet) registerIntentDirectionCtx(ctx context.Context, it intentItem, anchors []int64) (*db.DirectionEntry, error) {
	if t.ts == nil {
		return nil, nil
	}
	logicalAsset := t.resolveLogicalAssetLabel(it.AssetNames, anchors)
	if !t.shouldRegisterIntentDirection(it, logicalAsset) {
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

// validateExplicitRouteKeyCtx checks that a caller-supplied explicit route_key
// matches an entry in direction_ledger, returning all matching directions or an
// actionable error listing valid registered directions.
func (t *ToolSet) validateExplicitRouteKeyCtx(ctx context.Context, explicitRouteKey string) ([]*db.DirectionEntry, error) {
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
	// route_layer filtering never crosses over to an unrelated asset.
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
		}
	} else if len(assetIDs) > 0 {
		var byID []*db.DirectionEntry
		for _, m := range matches {
			if intsOverlap(m.AssetIDs, assetIDs) {
				byID = append(byID, m)
			}
		}
		if len(byID) > 0 {
			scoped = byID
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
	Summary           string `json:"summary"`
	Detail            string `json:"detail"`
	Evidence          string `json:"evidence"`
	Category          string `json:"category"`
	Confidence        string `json:"confidence"`
	RouteKey          string `json:"route_key"`
	RouteLayer        string `json:"route_layer"`
	SubjectProvenance string `json:"subject_provenance"`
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

	for _, d := range dirs {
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
			if matched != nil {
				_ = t.ts.MarkDirectionReconciledCtx(ctx, d.ID, "finding", matched.NodeID, matched.FindingID)
				continue
			}
			// Never auto-promote unrouted, raw-URL, or host_liveness observations to security findings.
			if strings.TrimSpace(d.RouteKey) == "" || isRawURLRouteKey(d.RouteKey) ||
				strings.EqualFold(strings.TrimSpace(d.RouteLayer), db.RouteLayerHost) {
				continue
			}
			_, fp := t.readObsFact(ctx, d.ObservationFactID)
			// Never auto-promote inferred or clean/non-discrepancy observations into false-positive findings.
			if conf := strings.TrimSpace(fp.Confidence); conf != "" && !strings.EqualFold(conf, "observed") {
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
			factID, err := t.ts.AddFactCtx(ctx, payload, "reconciler", d.AssetIDs, d.IntentID)
			if err != nil {
				return nil, fmt.Errorf("reconcile %s direction %s: %w", obs, formatDirectionEntry(d), err)
			}
			_ = t.ts.MarkDirectionReconciledCtx(ctx, d.ID, "scope_limit", factID, 0)
			rep.CreatedScopeLimits = append(rep.CreatedScopeLimits, factID)
		}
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
	factID, err := t.ts.AddFactCtx(ctx, payload, "reconciler", d.AssetIDs, d.IntentID)
	if err != nil {
		return fmt.Errorf("reconcile absent direction %s: %w", formatDirectionEntry(d), err)
	}
	_ = t.ts.MarkDirectionReconciledCtx(ctx, d.ID, "negative_result", factID, 0)
	rep.CreatedNegatives = append(rep.CreatedNegatives, factID)
	return nil
}

// validateDirectionCloseoutForMetCtx enforces completeness and blocker discipline
// before marking a goal met:
//   - any registered direction without an observation refuses met
//   - any withheld/unreachable direction or active scope_limit refuses met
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
		if facts, err := t.ts.ActiveFactsByCategory("scope_limit"); err == nil && len(facts) > 0 {
			return fmt.Errorf("prove_goal 拒绝：任务存在未解除的 scope_limit 阻塞事实 #%d；不能标记 met，请调用 goal_block(status=\"blocked\" 或 \"partial\") 收口", facts[0].ID)
		}
	}
	return nil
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
	if t.ts != nil {
		if facts, err := t.ts.ActiveFactsByCategory("scope_limit"); err == nil && len(facts) > 0 {
			return nil
		}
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
