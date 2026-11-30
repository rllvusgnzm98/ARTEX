package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	actool "github.com/Autumn-27/norma/tool"
)

// h1ScopeImport pulls a public HackerOne program's structured scope into
// task_scope. source='hackerone' is authoritative (official program data, not
// agent-discovered intel) — this is deliberately planner/main-only so workers
// cannot widen the authorization edge themselves.
func (t *ToolSet) h1ScopeImport() actool.CoreTool {
	return t.writeExpTool("h1_scope_import", "从 HackerOne 公开 program 拉取官方 structured scope 写入 task_scope（eligible_for_submission=false 的条目写成 exclude_*）。官方授权边界，比 agent 自动扩 scope 权威；导入前先看 dry_run。", obj(map[string]any{
		"program": str("HackerOne program handle，如 gitlab、security"),
		"dry_run": map[string]any{"type": "boolean", "description": "只返回将导入的条目不写库"},
	}, "program"), func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
		if err := t.needAssets("h1_scope_import"); err != nil {
			return actool.Errorf(err.Error()), nil
		}
		var a struct {
			Program string `json:"program"`
			DryRun  bool   `json:"dry_run"`
		}
		_ = json.Unmarshal(in, &a)
		if strings.TrimSpace(a.Program) == "" {
			return actool.Errorf("program 必填"), nil
		}
		scope, err := newH1Client().ProgramScope(ctx, a.Program, true)
		if err != nil {
			return actool.Errorf(err.Error()), nil
		}
		type entry struct {
			Kind  string `json:"kind"`
			Value string `json:"value"`
			Note  string `json:"note,omitempty"`
		}
		var toApply, skipped []entry
		collect := func(assets []H1ScopeAsset, excluded bool) {
			for _, asset := range assets {
				kind, value := h1AssetToScope(asset.AssetType, asset.AssetIdentifier, excluded)
				if kind == "" {
					skipped = append(skipped, entry{Kind: asset.AssetType, Value: asset.AssetIdentifier, Note: "task_scope 无法表达的资产类别"})
					continue
				}
				toApply = append(toApply, entry{Kind: kind, Value: value, Note: strings.TrimSpace(asset.Instruction)})
			}
		}
		collect(scope.InScope, false)
		collect(scope.OutOfScope, true)
		if a.DryRun {
			return jsonResult(map[string]any{
				"program": scope.Program, "name": scope.Name, "dry_run": true,
				"scope_total": scope.Total, "would_import": toApply, "skipped": skipped,
				"policy_excerpt": truncateRunes(scope.Policy, 500),
			})
		}
		reason := "hackerone:" + scope.Program
		applied, failed := 0, 0
		var errs []string
		for _, e := range toApply {
			if _, err := t.as.AddAgentScopeCtx(ctx, t.taskID, e.Kind, e.Value, reason, "hackerone"); err != nil {
				failed++
				errs = append(errs, fmt.Sprintf("%s:%s: %v", e.Kind, e.Value, err))
				continue
			}
			applied++
		}
		return jsonResult(map[string]any{
			"program": scope.Program, "name": scope.Name, "applied": applied, "failed": failed,
			"errors": errs, "skipped": skipped, "scope_total": scope.Total,
			"policy_excerpt": truncateRunes(scope.Policy, 500),
			"note":           "已按官方 scope 写入 task_scope(source=hackerone)；target-facing intent 的授权闸即刻生效",
		})
	})
}

// h1ReportSearch is a keyless disclosed-report lookup for dedup and technique
// reference before filing a finding.
func (t *ToolSet) h1ReportSearch() actool.CoreTool {
	return t.readExpTool("h1_report_search", "搜索 HackerOne 已披露报告（免 key）：上报 finding 前查重，或按技术词找同类已确认 pattern 做证据参考。支持 AND/OR 与 program=handle 过滤。", obj(map[string]any{
		"query":   str("检索词，支持 AND/OR，如 oauth AND redirect_uri"),
		"program": str("可选：program handle，服务端按 team_handle 过滤"),
		"limit":   intp("返回条数，默认 10，最大 50"),
	}), func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
		var a struct {
			Query   string `json:"query"`
			Program string `json:"program"`
			Limit   int    `json:"limit"`
		}
		_ = json.Unmarshal(in, &a)
		if a.Limit <= 0 {
			a.Limit = 10
		}
		res, err := newH1Client().SearchReports(ctx, a.Query, a.Program, a.Limit)
		if err != nil {
			return actool.Errorf(err.Error()), nil
		}
		return jsonResult(res)
	})
}

func truncateRunes(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "…"
}
