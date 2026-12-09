package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

func (t *ToolSet) needAssets(name string) error {
	if t.as == nil {
		return fmt.Errorf("%s 需要任务资产库上下文：当前 agent 未绑定 AssetStore", name)
	}
	return nil
}

func (t *ToolSet) routeProbe() actool.CoreTool {
	return t.writeExpTool("route_probe", "登记一次链路健康观测。layer 区分 host_liveness（目标是否存活）/transport（端到端传输）/access_channel（shell、webshell、隧道入口）。worker 实测后必须调用：ok=true 标 healthy；ok=false 记 degraded，连续 3 次自动 dead。host/transport dead 禁止再派 target-facing intent。", obj(map[string]any{
		"route_key": str("可选；缺省由 transport/src_host/dst_host/dst_port/tunnel_id 归一生成"),
		"layer":     str("host_liveness|transport|access_channel，默认 transport"),
		"src_host":  str("链路入口 host/listener，可选"),
		"dst_host":  str("目的 host，必填"),
		"dst_port":  intp("目的端口，可选"),
		"transport": str("tcp/http/smb/socks/ssh/rdp/named_pipe 等，默认 tcp"),
		"tunnel_id": intp("关联 tunnels.id，可选"),
		"ok":        map[string]any{"type": "boolean", "description": "端到端是否真实可用"},
		"error":     str("失败摘要，可选"),
		"node_id":   intp("支撑本次结论的 fact/finding 节点，可选"),
		"intent_id": intp("产生本证据的 intent，缺省用当前 owner intent"),
	}, "dst_host", "ok"), func(_ context.Context, in json.RawMessage) (actool.Result, error) {
		if err := t.needAssets("route_probe"); err != nil {
			return actool.Errorf(err.Error()), nil
		}
		var a struct {
			RouteKey  string `json:"route_key"`
			Layer     string `json:"layer"`
			SrcHost   string `json:"src_host"`
			DstHost   string `json:"dst_host"`
			DstPort   int    `json:"dst_port"`
			Transport string `json:"transport"`
			TunnelID  int64  `json:"tunnel_id"`
			OK        bool   `json:"ok"`
			Error     string `json:"error"`
			NodeID    int64  `json:"node_id"`
			IntentID  int64  `json:"intent_id"`
		}
		_ = json.Unmarshal(in, &a)
		if strings.TrimSpace(a.DstHost) == "" {
			return actool.Errorf("dst_host 必填"), nil
		}
		if a.RouteKey == "" {
			a.RouteKey = db.RouteKey(a.Transport, a.SrcHost, a.DstHost, a.DstPort, a.TunnelID)
		}
		var tun *int64
		if a.TunnelID > 0 {
			tun = &a.TunnelID
		}
		var node, intent *int64
		if a.NodeID > 0 {
			node = &a.NodeID
		}
		if a.IntentID > 0 {
			intent = &a.IntentID
		} else if t.ownerNode > 0 {
			intent = &t.ownerNode
		}
		r, err := t.as.RecordRouteResult(t.taskID, a.RouteKey, a.Layer, a.SrcHost, a.DstHost, a.DstPort, a.Transport, tun, a.OK, a.Error, node, intent)
		if err != nil {
			return actool.Errorf(err.Error()), nil
		}
		return jsonResult(r)
	})
}

func (t *ToolSet) routeList() actool.CoreTool {
	return t.readExpTool("route_list", "读取本任务链路健康台账，按 layer 区分主机存活/传输链路/接入通道（healthy/degraded/dead/recovery/unknown、连续失败数、最近证据）。", obj(map[string]any{}), func(context.Context, json.RawMessage) (actool.Result, error) {
		if err := t.needAssets("route_list"); err != nil {
			return actool.Errorf(err.Error()), nil
		}
		rows, err := t.as.ListRouteHealth(t.taskID)
		if err != nil {
			return actool.Errorf(err.Error()), nil
		}
		return jsonResult(map[string]any{"routes": rows})
	})
}

func (t *ToolSet) routeRecover() actool.CoreTool {
	return t.writeExpTool("route_recovery", "把指定 layer 的 dead/degraded 链路标为 recovery 并消耗一次恢复尝试；达到 max_attempts 自动回到 dead。只允许恢复明确的那一层。", obj(map[string]any{
		"route_key":        str("要恢复的 route_key"),
		"layer":            str("host_liveness|transport|access_channel，默认 transport"),
		"max_attempts":     intp("最大恢复尝试，默认3"),
		"cooldown_seconds": intp("恢复冷却秒数，默认300"),
	}, "route_key"), func(_ context.Context, in json.RawMessage) (actool.Result, error) {
		if err := t.needAssets("route_recovery"); err != nil {
			return actool.Errorf(err.Error()), nil
		}
		var a struct {
			RouteKey        string `json:"route_key"`
			Layer           string `json:"layer"`
			MaxAttempts     int    `json:"max_attempts"`
			CooldownSeconds int    `json:"cooldown_seconds"`
		}
		_ = json.Unmarshal(in, &a)
		r, err := t.as.MarkRouteRecovery(t.taskID, a.RouteKey, a.Layer, a.MaxAttempts, time.Duration(a.CooldownSeconds)*time.Second)
		if err != nil {
			return actool.Errorf(err.Error()), nil
		}
		if r == nil {
			return actool.Errorf("route_key 不存在"), nil
		}
		return jsonResult(r)
	})
}

func (t *ToolSet) watcherRegister() actool.CoreTool {
	return t.writeExpTool("watcher_register", "登记平台级 watcher 台账：等待目标恢复/事件出现是资源，不是让 worker sleep。worker/脚本只负责按 probe_spec 探测并用 watcher_update 回报；命中后 watcher_update(trigger=true) 会一次性创建 trigger intent。", obj(map[string]any{
		"watcher_key":      str("唯一键，缺省由 name 归一"),
		"name":             str("watcher 名称"),
		"targets":          map[string]any{"type": "array", "description": "目标/事件列表，建议结构化字符串或对象"},
		"probe_spec":       map[string]any{"type": "object", "description": "平台/脚本应执行的探测规格，如 protocol、ports、route_key、tunnel_id"},
		"interval_seconds": intp("探测间隔，默认600"),
		"ttl_seconds":      intp("有效期秒数；0 表示不过期"),
		"trigger_intent":   map[string]any{"type": "object", "description": "命中后要创建的 intent，字段同 add_intent 单条；execution_mode 缺省 recovery"},
	}, "name"), func(_ context.Context, in json.RawMessage) (actool.Result, error) {
		if err := t.needAssets("watcher_register"); err != nil {
			return actool.Errorf(err.Error()), nil
		}
		var a struct {
			WatcherKey      string          `json:"watcher_key"`
			Name            string          `json:"name"`
			Targets         json.RawMessage `json:"targets"`
			ProbeSpec       json.RawMessage `json:"probe_spec"`
			IntervalSeconds int             `json:"interval_seconds"`
			TTLSeconds      int             `json:"ttl_seconds"`
			TriggerIntent   json.RawMessage `json:"trigger_intent"`
		}
		_ = json.Unmarshal(in, &a)
		var owner *int64
		if t.ownerNode > 0 {
			owner = &t.ownerNode
		}
		if len(a.TriggerIntent) > 0 {
			var it intentItem
			if err := json.Unmarshal(a.TriggerIntent, &it); err != nil {
				return actool.Errorf(fmt.Sprintf("trigger_intent JSON 无效：%v", err)), nil
			}
			if strings.TrimSpace(it.ExecutionMode) == "" {
				it.ExecutionMode = "recovery"
			}
			mode, err := normalizeIntentExecutionMode(it.ExecutionMode)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if _, err := db.NormalizeRouteLayer(it.RouteLayer); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if targetFacingIntentMode(mode) && len(pidList(it.AssetIDs)) == 0 {
				return actool.Errorf("target-facing trigger_intent 必须绑定 asset_ids，不能让 worker 自选目标"), nil
			}
			if targetFacingIntentMode(mode) && len(pidList(it.AssetIDs)) > 0 {
				decisions, err := t.as.CheckAssetsAuthorized(t.taskID, pidList(it.AssetIDs))
				if err != nil {
					return actool.Errorf(fmt.Sprintf("watcher trigger 授权校验失败：%v", err)), nil
				}
				for _, d := range decisions {
					if d.Decision != "authorized" {
						return actool.Errorf(fmt.Sprintf("watcher trigger asset #%d 未授权（%s）", d.AssetID, d.Reason)), nil
					}
				}
			}
			it.ExecutionMode = mode
			if strings.TrimSpace(it.Summary) == "" {
				it.Summary = "watcher 命中：" + strings.TrimSpace(a.Name)
			}
			a.TriggerIntent, _ = json.Marshal(it)
		}
		w, err := t.as.UpsertTaskWatcher(t.taskID, a.WatcherKey, a.Name, a.Targets, a.ProbeSpec, a.TriggerIntent, a.IntervalSeconds, a.TTLSeconds, owner)
		if err != nil {
			return actool.Errorf(err.Error()), nil
		}
		return jsonResult(w)
	})
}

func (t *ToolSet) watcherUpdate() actool.CoreTool {
	return t.writeExpTool("watcher_update", "更新 watcher 探测状态；trigger=true 时平台按 trigger_action 原子创建一条 trigger intent，避免多个 worker 重复接力值守。", obj(map[string]any{
		"watcher_id":          intp("watcher id；watcher_key 二选一"),
		"watcher_key":         str("watcher_key；watcher_id 二选一"),
		"status":              str("active|paused|expired|disabled|error，可选"),
		"result":              str("本轮探测结果摘要"),
		"next_run_in_seconds": intp("下一次探测相对当前秒数"),
		"trigger":             map[string]any{"type": "boolean", "description": "本轮命中并触发 trigger intent"},
		"trigger_intent":      map[string]any{"type": "object", "description": "可选覆盖注册时的 trigger intent"},
		"trigger_payload":     map[string]any{"type": "object", "description": "触发证据/命中详情"},
	}), func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
		if err := t.needAssets("watcher_update"); err != nil {
			return actool.Errorf(err.Error()), nil
		}
		var a struct {
			WatcherID        int64           `json:"watcher_id"`
			WatcherKey       string          `json:"watcher_key"`
			Status           string          `json:"status"`
			Result           string          `json:"result"`
			NextRunInSeconds int             `json:"next_run_in_seconds"`
			Trigger          bool            `json:"trigger"`
			TriggerIntent    json.RawMessage `json:"trigger_intent"`
			TriggerPayload   json.RawMessage `json:"trigger_payload"`
		}
		_ = json.Unmarshal(in, &a)
		var w *db.TaskWatcher
		var err error
		if a.WatcherID > 0 {
			w, err = t.as.GetTaskWatcher(t.taskID, a.WatcherID)
		} else if strings.TrimSpace(a.WatcherKey) != "" {
			w, err = t.as.GetTaskWatcherByKey(t.taskID, a.WatcherKey)
		} else {
			return actool.Errorf("watcher_id 或 watcher_key 必填"), nil
		}
		if err != nil {
			return actool.Errorf(err.Error()), nil
		}
		if w == nil {
			return actool.Errorf("watcher 不存在"), nil
		}
		if a.Trigger && t.ts == nil {
			return actool.Errorf("watcher_update(trigger) 需要任务探索上下文"), nil
		}
		if !a.Trigger {
			if a.Status == db.WatcherTriggered || a.Status == db.WatcherTriggering {
				return actool.Errorf("triggered/triggering 只能通过 trigger=true 的原子触发链路写入"), nil
			}
			var next *time.Time
			if a.NextRunInSeconds > 0 {
				at := time.Now().Add(time.Duration(a.NextRunInSeconds) * time.Second)
				next = &at
			}
			updated, err := t.as.UpdateTaskWatcher(t.taskID, w.ID, a.Status, a.Result, next)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(updated)
		}

		payload := a.TriggerPayload
		if len(payload) == 0 {
			payload, _ = json.Marshal(map[string]any{"watcher_id": w.ID, "watcher_key": w.WatcherKey, "result": a.Result, "targets": w.Targets})
		}
		claim, ok, err := t.as.BeginWatcherTrigger(t.taskID, w.ID, payload)
		if err != nil {
			return actool.Errorf(err.Error()), nil
		}
		if !ok {
			return actool.Errorf("watcher 已触发或不在 active 状态，不能重复创建 trigger intent"), nil
		}
		action := a.TriggerIntent
		if len(action) == 0 {
			action = claim.TriggerAction
		}
		it := intentItem{ExecutionMode: "recovery", Priority: 5}
		if len(action) > 0 {
			if err := json.Unmarshal(action, &it); err != nil {
				_ = t.as.AbortWatcherTrigger(t.taskID, w.ID)
				return actool.Errorf(fmt.Sprintf("trigger_intent JSON 无效：%v", err)), nil
			}
		}
		if strings.TrimSpace(it.Summary) == "" {
			it.Summary = "watcher 命中：" + w.Name
		}
		if strings.TrimSpace(it.ExecutionMode) == "" {
			it.ExecutionMode = "recovery"
		}
		intentID, err := t.addOneIntentCtx(ctx, it)
		if err != nil {
			_ = t.as.AbortWatcherTrigger(t.taskID, w.ID)
			return actool.Errorf(fmt.Sprintf("watcher 命中但 trigger intent 创建失败：%v", err)), nil
		}
		triggered, err := t.as.FinishWatcherTrigger(t.taskID, w.ID, intentID, payload)
		if err != nil {
			return actool.Errorf(err.Error()), nil
		}
		return jsonResult(map[string]any{"watcher": triggered, "trigger_intent_id": intentID})
	})
}

func (t *ToolSet) watcherList() actool.CoreTool {
	return t.readExpTool("watcher_list", "读取本任务平台级 watcher 台账：active/paused/triggering/triggered/expired/disabled/error、下次运行、触发 intent。", obj(map[string]any{}), func(context.Context, json.RawMessage) (actool.Result, error) {
		if err := t.needAssets("watcher_list"); err != nil {
			return actool.Errorf(err.Error()), nil
		}
		rows, err := t.as.ListTaskWatchers(t.taskID)
		if err != nil {
			return actool.Errorf(err.Error()), nil
		}
		return jsonResult(map[string]any{"watchers": rows})
	})
}

func (t *ToolSet) artifactRegister() actool.CoreTool {
	return t.writeExpTool("artifact_register", "登记一个文件/监听器/隧道/dump/loot/脚本等制品的来源。origin 必须区分 target_native / worker_created / platform_created / unknown；worker_created 不能作为目标原生证据。", obj(map[string]any{
		"artifact_key":    str("唯一键；缺省按 host+path 或 sha256 归一"),
		"origin":          str("target_native|worker_created|platform_created|unknown"),
		"kind":            str("file/script/listener/tunnel/dump/loot/persistence/scheduled_task/service/other"),
		"path":            str("本机/任务目录路径"),
		"host":            str("所在 host"),
		"remote_path":     str("目标侧路径，可选"),
		"sha256":          str("sha256，可选"),
		"size_bytes":      intp("大小，可选"),
		"producer_intent": intp("产生它的 intent，缺省当前 intent"),
		"source_tool":     str("来源工具，可选"),
		"cleanup_state":   str("unknown|none|pending|removed|failed"),
		"sensitivity":     str("normal|sensitive|credential|loot"),
		"metadata":        map[string]any{"type": "object", "description": "补充元数据"},
	}, "origin"), func(_ context.Context, in json.RawMessage) (actool.Result, error) {
		if err := t.needAssets("artifact_register"); err != nil {
			return actool.Errorf(err.Error()), nil
		}
		var a struct {
			ArtifactKey    string          `json:"artifact_key"`
			Origin         string          `json:"origin"`
			Kind           string          `json:"kind"`
			Path           string          `json:"path"`
			Host           string          `json:"host"`
			RemotePath     string          `json:"remote_path"`
			SHA256         string          `json:"sha256"`
			SizeBytes      int64           `json:"size_bytes"`
			ProducerIntent int64           `json:"producer_intent"`
			SourceTool     string          `json:"source_tool"`
			CleanupState   string          `json:"cleanup_state"`
			Sensitivity    string          `json:"sensitivity"`
			Metadata       json.RawMessage `json:"metadata"`
		}
		_ = json.Unmarshal(in, &a)
		var producer *int64
		if a.ProducerIntent > 0 {
			producer = &a.ProducerIntent
		} else if t.ownerNode > 0 {
			producer = &t.ownerNode
		}
		r, err := t.as.UpsertArtifact(t.taskID, a.ArtifactKey, a.Origin, a.Kind, a.Path, a.Host, a.RemotePath, a.SHA256, a.SizeBytes, producer, a.SourceTool, a.CleanupState, a.Sensitivity, a.Metadata)
		if err != nil {
			return actool.Errorf(err.Error()), nil
		}
		return jsonResult(r)
	})
}

func (t *ToolSet) artifactOrigin() actool.CoreTool {
	return t.readExpTool("artifact_origin", "按路径/artifact_key 查询制品来源；在把文件当成目标原生机制或 objective 证据前必须先查。", obj(map[string]any{"path": str("path/remote_path/artifact_key")}, "path"), func(_ context.Context, in json.RawMessage) (actool.Result, error) {
		if err := t.needAssets("artifact_origin"); err != nil {
			return actool.Errorf(err.Error()), nil
		}
		var a struct {
			Path string `json:"path"`
		}
		_ = json.Unmarshal(in, &a)
		r, err := t.as.ArtifactByPath(t.taskID, a.Path)
		if err != nil {
			return actool.Errorf(err.Error()), nil
		}
		return jsonResult(map[string]any{"artifact": r, "origin": map[bool]string{true: "unregistered"}[r == nil]})
	})
}

func (t *ToolSet) artifactCleanup() actool.CoreTool {
	return t.writeExpTool("artifact_cleanup", "更新制品清理生命周期：cleanup_state + cleanup_method + verified + residual_risk。任务收尾必须对每个 worker_created 痕迹执行。", obj(map[string]any{
		"artifact_key":  str("artifact_register 返回的 artifact_key"),
		"cleanup_state": str("unknown|none|pending|removed|failed"),
		"verified":      map[string]any{"type": "boolean", "description": "是否已验证痕迹消失"},
		"method":        str("清理方法/命令摘要"),
		"residual_risk": str("残留风险说明"),
	}, "artifact_key", "cleanup_state"), func(_ context.Context, in json.RawMessage) (actool.Result, error) {
		if err := t.needAssets("artifact_cleanup"); err != nil {
			return actool.Errorf(err.Error()), nil
		}
		var a struct {
			ArtifactKey  string `json:"artifact_key"`
			CleanupState string `json:"cleanup_state"`
			Verified     bool   `json:"verified"`
			Method       string `json:"method"`
			ResidualRisk string `json:"residual_risk"`
		}
		_ = json.Unmarshal(in, &a)
		r, err := t.as.MarkArtifactCleanup(t.taskID, a.ArtifactKey, a.CleanupState, a.Verified, a.Method, a.ResidualRisk)
		if err != nil {
			return actool.Errorf(err.Error()), nil
		}
		if r == nil {
			return actool.Errorf("artifact_key 不存在"), nil
		}
		return jsonResult(r)
	})
}

func (t *ToolSet) artifactList() actool.CoreTool {
	return t.readExpTool("artifact_list", "列出任务制品来源台账，可按 origin 过滤。", obj(map[string]any{"origin": str("可选 origin")}), func(_ context.Context, in json.RawMessage) (actool.Result, error) {
		if err := t.needAssets("artifact_list"); err != nil {
			return actool.Errorf(err.Error()), nil
		}
		var a struct {
			Origin string `json:"origin"`
		}
		_ = json.Unmarshal(in, &a)
		rows, err := t.as.ListArtifacts(t.taskID, a.Origin)
		if err != nil {
			return actool.Errorf(err.Error()), nil
		}
		return jsonResult(map[string]any{"artifacts": rows})
	})
}

func (t *ToolSet) handoffUpdate() actool.CoreTool {
	list := func(desc string) map[string]any {
		return map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": desc}
	}
	return t.writeExpTool("handoff_update", "更新本条意图的结构化交接 handoff.json。每次确认/排除/受阻/得到下一步都及时增量写入；结算时必须补齐 tested/confirmed/excluded/inconclusive/blocked_by/artifact_refs/route_state/next_best_step/risk_notes。", obj(map[string]any{
		"tested":              list("已测试项"),
		"confirmed":           list("已确认结论"),
		"excluded":            list("已排除项"),
		"inconclusive":        list("未完成/不确定项"),
		"blocked_by":          list("阻塞原因"),
		"artifact_refs":       list("相关 artifact/path/hash"),
		"next_best_step":      list("后继最便宜下一步"),
		"route_state":         list("链路状态"),
		"risk_notes":          list("风险/清理/OPSEC 提示"),
		"cleanup_items":       list("待清理/已清理痕迹：artifact/path/host/method/verified"),
		"unresolved_blockers": list("仍阻塞报告闭合的事项"),
		"skill_results":       list("技能使用结果：loaded/success/failed + 结论"),
		"report_ready":        map[string]any{"type": "boolean", "description": "本意图证据是否已可进入最终报告"},
	}), func(_ context.Context, in json.RawMessage) (actool.Result, error) {
		if t.runDir == "" || t.ownerNode <= 0 {
			return actool.Errorf("handoff_update 仅在 worker 意图执行目录内可用"), nil
		}
		var p workerHandoffPatch
		if err := json.Unmarshal(in, &p); err != nil {
			return actool.Errorf(fmt.Sprintf("handoff_update JSON 无效: %v", err)), nil
		}
		writeWorkerHandoffPatch(t.runDir, t.ownerNode, func(h *workerHandoff) {
			h.Tested = mergeHandoffList(h.Tested, p.Tested)
			h.Confirmed = mergeHandoffList(h.Confirmed, p.Confirmed)
			h.Excluded = mergeHandoffList(h.Excluded, p.Excluded)
			h.Inconclusive = mergeHandoffList(h.Inconclusive, p.Inconclusive)
			h.BlockedBy = mergeHandoffList(h.BlockedBy, p.BlockedBy)
			h.ArtifactRefs = mergeHandoffList(h.ArtifactRefs, p.ArtifactRefs)
			h.NextBestStep = mergeHandoffList(h.NextBestStep, p.NextBestStep)
			h.RouteState = mergeHandoffList(h.RouteState, p.RouteState)
			h.RiskNotes = mergeHandoffList(h.RiskNotes, p.RiskNotes)
			h.CleanupItems = mergeHandoffList(h.CleanupItems, p.CleanupItems)
			h.Unresolved = mergeHandoffList(h.Unresolved, p.Unresolved)
			h.SkillResults = mergeHandoffList(h.SkillResults, p.SkillResults)
			if p.ReportReady != nil {
				h.ReportReady = *p.ReportReady
			}
		})
		return jsonResult(map[string]any{"ok": true, "handoff": filepath.Join(t.runDir, "handoff.json")})
	})
}

func (t *ToolSet) coverageUpdate() actool.CoreTool {
	return t.writeExpTool("coverage_update", "更新覆盖矩阵。dimension 是测试维度/面，subject_key 是资产/服务/数据面/技术项归一键，method 是方法或变换层；status 区分 tested negative/positive、inconclusive、blocked、out_of_scope、stale。", obj(map[string]any{
		"dimension":     str("external_surface/auth_surface/service_surface/postex_privilege/credential_material/lateral_path/persistence/sensitive_data/monitoring/cleanup/ctf_flag_surface 等"),
		"subject_key":   str("归一主体键，如 asset:12、host:10.0.0.8、smb://10.0.0.8:445、db:app.users"),
		"status":        str("untested|negative|inconclusive|blocked|confirmed|out_of_scope|not_attempted_due_to_risk|stale"),
		"method":        str("方法/变换层，如 tcp_connect、banner、auth_check、config_read、memory_scan、明文搜索；同 subject+method 去重"),
		"artifact_hash": str("对应语料/制品 hash，可选"),
		"node_id":       intp("证据节点，可选"),
		"notes":         str("备注，可选"),
	}, "dimension", "subject_key", "status"), func(_ context.Context, in json.RawMessage) (actool.Result, error) {
		if err := t.needAssets("coverage_update"); err != nil {
			return actool.Errorf(err.Error()), nil
		}
		var a struct {
			Dimension    string `json:"dimension"`
			SubjectKey   string `json:"subject_key"`
			Status       string `json:"status"`
			Method       string `json:"method"`
			ArtifactHash string `json:"artifact_hash"`
			NodeID       int64  `json:"node_id"`
			Notes        string `json:"notes"`
		}
		_ = json.Unmarshal(in, &a)
		var node, intent *int64
		if a.NodeID > 0 {
			node = &a.NodeID
		}
		if t.ownerNode > 0 {
			intent = &t.ownerNode
		}
		r, err := t.as.UpsertCoverageItem(t.taskID, a.Dimension, a.SubjectKey, a.Status, a.Method, a.ArtifactHash, intent, node, a.Notes)
		if err != nil {
			return actool.Errorf(err.Error()), nil
		}
		return jsonResult(r)
	})
}

func (t *ToolSet) coverageList() actool.CoreTool {
	return t.readExpTool("coverage_list", "读取覆盖矩阵：用于派单前去重，区分未测、真实负结果、受阻与需复验。", obj(map[string]any{}), func(context.Context, json.RawMessage) (actool.Result, error) {
		if err := t.needAssets("coverage_list"); err != nil {
			return actool.Errorf(err.Error()), nil
		}
		rows, err := t.as.ListCoverageItems(t.taskID)
		if err != nil {
			return actool.Errorf(err.Error()), nil
		}
		return jsonResult(map[string]any{"coverage": rows})
	})
}

// coverage_seed plants a profile's untested coverage dimensions for a subject
// so the planner sees the full attack surface instead of remembering it ad-hoc.
func (t *ToolSet) coverageSeed() actool.CoreTool {
	return t.writeExpTool("coverage_seed", "按资产类别给覆盖矩阵播种 untested 维度（profile 模板源自 PortSwigger/MITRE 方法论，可用 scripts/cybersec_extract.py 从语料扩充）。新资产类别出现时先播种再派单，避免靠记忆漏面。", obj(map[string]any{
		"profile":     str("web_app|windows_host|ad_dc|linux_host|network_service|iot_embedded|generic；留空则按 text 分类"),
		"subject_key": str("归一主体键，如 asset:12、host:10.0.0.8、url:https://x"),
		"text":        str("可选：资产指纹/备注文本，用于自动分类 profile"),
	}, "subject_key"), func(_ context.Context, in json.RawMessage) (actool.Result, error) {
		if err := t.needAssets("coverage_seed"); err != nil {
			return actool.Errorf(err.Error()), nil
		}
		var a struct {
			Profile    string `json:"profile"`
			SubjectKey string `json:"subject_key"`
			Text       string `json:"text"`
		}
		_ = json.Unmarshal(in, &a)
		if strings.TrimSpace(a.SubjectKey) == "" {
			return actool.Errorf("subject_key 必填"), nil
		}
		profile := strings.ToLower(strings.TrimSpace(a.Profile))
		if profile == "" {
			if guessed := ClassifyCoverageProfile(a.Text + " " + a.SubjectKey); len(guessed) > 0 {
				profile = guessed[0]
			} else {
				profile = ProfileGeneric
			}
		}
		seeds := CoverageSeedsFor(profile)
		var intent *int64
		if t.ownerNode > 0 {
			intent = &t.ownerNode
		}
		seeded := 0
		for _, s := range seeds {
			if _, err := t.as.UpsertCoverageItem(t.taskID, s.Dimension, a.SubjectKey, "untested", s.Method, "", intent, nil, "seeded:"+profile); err != nil {
				return actool.Errorf(fmt.Sprintf("seed %s 失败: %v", s.Dimension, err)), nil
			}
			seeded++
		}
		return jsonResult(map[string]any{"profile": profile, "subject_key": a.SubjectKey, "seeded": seeded, "dimensions": seeds})
	})
}

func (t *ToolSet) hypothesisOpen() actool.CoreTool {
	return t.writeExpTool("hypothesis_open", "登记一条可证伪假设：必须有 statement、falsifier、cheapest_next_test、expected_yield 与成本预算；未解释 artifact 不能直接升格为唯一高价值路径。", obj(map[string]any{
		"statement":          str("假设陈述"),
		"falsifier":          str("什么结果会证伪它"),
		"cheapest_next_test": str("最便宜下一测"),
		"expected_yield":     str("预期收益"),
		"cost_budget_tokens": intp("成本预算 token"),
	}, "statement"), func(_ context.Context, in json.RawMessage) (actool.Result, error) {
		if err := t.needAssets("hypothesis_open"); err != nil {
			return actool.Errorf(err.Error()), nil
		}
		var a struct {
			Statement        string `json:"statement"`
			Falsifier        string `json:"falsifier"`
			CheapestNextTest string `json:"cheapest_next_test"`
			ExpectedYield    string `json:"expected_yield"`
			Budget           int    `json:"cost_budget_tokens"`
		}
		_ = json.Unmarshal(in, &a)
		var owner *int64
		if t.ownerNode > 0 {
			owner = &t.ownerNode
		}
		r, err := t.as.CreateHypothesis(t.taskID, a.Statement, a.Falsifier, a.CheapestNextTest, a.ExpectedYield, a.Budget, owner)
		if err != nil {
			return actool.Errorf(err.Error()), nil
		}
		return jsonResult(r)
	})
}

func (t *ToolSet) hypothesisUpdate() actool.CoreTool {
	return t.writeExpTool("hypothesis_update", "给假设追加证据/成本/状态；open 假设超出成本预算自动 blocked。", obj(map[string]any{
		"id":                 intp("hypothesis id"),
		"status":             str("open|supported|weakened|disproved|blocked|closed"),
		"falsifier":          str("更新证伪器，可选"),
		"cheapest_next_test": str("更新最便宜下一测，可选"),
		"expected_yield":     str("更新收益，可选"),
		"evidence_for":       map[string]any{"type": "array", "items": map[string]any{"type": "object"}},
		"evidence_against":   map[string]any{"type": "array", "items": map[string]any{"type": "object"}},
		"add_cost_tokens":    intp("本次追加成本"),
	}, "id"), func(_ context.Context, in json.RawMessage) (actool.Result, error) {
		if err := t.needAssets("hypothesis_update"); err != nil {
			return actool.Errorf(err.Error()), nil
		}
		var a struct {
			ID               int64           `json:"id"`
			Status           string          `json:"status"`
			Falsifier        string          `json:"falsifier"`
			CheapestNextTest string          `json:"cheapest_next_test"`
			ExpectedYield    string          `json:"expected_yield"`
			EvidenceFor      json.RawMessage `json:"evidence_for"`
			EvidenceAgainst  json.RawMessage `json:"evidence_against"`
			AddCost          int             `json:"add_cost_tokens"`
		}
		_ = json.Unmarshal(in, &a)
		r, err := t.as.UpdateHypothesis(t.taskID, a.ID, a.Status, a.Falsifier, a.CheapestNextTest, a.ExpectedYield, a.EvidenceFor, a.EvidenceAgainst, a.AddCost)
		if err != nil {
			return actool.Errorf(err.Error()), nil
		}
		if r == nil {
			return actool.Errorf("hypothesis 不存在"), nil
		}
		return jsonResult(r)
	})
}

func (t *ToolSet) hypothesisList() actool.CoreTool {
	return t.readExpTool("hypothesis_list", "读取假设账本：statement、证据、证伪器、下一测、成本消耗与状态。", obj(map[string]any{}), func(context.Context, json.RawMessage) (actool.Result, error) {
		if err := t.needAssets("hypothesis_list"); err != nil {
			return actool.Errorf(err.Error()), nil
		}
		rows, err := t.as.ListHypotheses(t.taskID)
		if err != nil {
			return actool.Errorf(err.Error()), nil
		}
		return jsonResult(map[string]any{"hypotheses": rows})
	})
}

func (t *ToolSet) objectiveEvidenceList() actool.CoreTool {
	return t.readExpTool("objective_evidence_list", "导出任务目标证据链：goal->evidence->proof_type/confidence/provenance/scope/artifact_ids；用于 report_ready 与最终报告。", obj(map[string]any{"goal_node_id": intp("可选：只导出某个目标")}), func(_ context.Context, in json.RawMessage) (actool.Result, error) {
		if err := t.needAssets("objective_evidence_list"); err != nil {
			return actool.Errorf(err.Error()), nil
		}
		var a struct {
			GoalNodeID int64 `json:"goal_node_id"`
		}
		_ = json.Unmarshal(in, &a)
		rows, err := t.as.ListObjectiveEvidence(t.taskID, a.GoalNodeID)
		if err != nil {
			return actool.Errorf(err.Error()), nil
		}
		return jsonResult(map[string]any{"objective_evidence": rows})
	})
}

func (t *ToolSet) goalBlock() actool.CoreTool {
	return t.writeExpTool("goal_block", "把因真实外部阻塞或关键证据缺失/被扣留（withheld/unavailable）而无法完整判定的目标收进 blocked/partial/abandoned 终态，并写入 unresolved_blockers、required_external_condition、safe_next_action 与 report_ready 摘要。仅在目标缺席/证据被扣留或不可用/授权不足/预算熔断时使用；若目标全部预期视图与观测记录均已可用并核验完成（即使目标是静态/只读面或无活体利用接口的测试夹具），严禁用 partial 替代 met，请调用 prove_goal。", obj(map[string]any{
		"goal_id":                     idp("目标节点 id"),
		"status":                      str("blocked|partial|abandoned，默认 blocked"),
		"reason":                      str("收口原因，必填"),
		"unresolved_blockers":         map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "blocked/partial 终态必填：至少一条具体的未解除阻塞（如被扣留的证明材料、不可达主机、待批授权）"},
		"required_external_condition": str("继续推进需要的外部条件，例如目标主机恢复/授权批准/补充被扣留材料"),
		"safe_next_action":            str("条件满足后的安全下一动作"),
		"supporting_evidence_ids":     map[string]any{"type": "array", "items": map[string]any{"type": "integer"}},
		"report_ready":                map[string]any{"type": "boolean", "description": "当前证据是否足以写进报告"},
		"report_summary":              str("可直接进报告的结论摘要"),
	}, "goal_id", "reason"), func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
		if t.ts == nil {
			return actool.Errorf("goal_block 需要任务探索上下文"), nil
		}
		var a struct {
			GoalID                    int64    `json:"goal_id"`
			Status                    string   `json:"status"`
			Reason                    string   `json:"reason"`
			UnresolvedBlockers        []string `json:"unresolved_blockers"`
			RequiredExternalCondition string   `json:"required_external_condition"`
			SafeNextAction            string   `json:"safe_next_action"`
			SupportingEvidenceIDs     []int64  `json:"supporting_evidence_ids"`
			ReportReady               bool     `json:"report_ready"`
			ReportSummary             string   `json:"report_summary"`
		}
		_ = json.Unmarshal(in, &a)
		status := strings.ToLower(strings.TrimSpace(a.Status))
		if status == "" {
			status = "blocked"
		}
		if status != "blocked" && status != "partial" && status != "abandoned" {
			return actool.Errorf("status 必须是 blocked|partial|abandoned"), nil
		}
		if strings.TrimSpace(a.Reason) == "" {
			return actool.Errorf("reason 必填"), nil
		}
		blockers := make([]string, 0, len(a.UnresolvedBlockers))
		for _, b := range a.UnresolvedBlockers {
			if s := strings.TrimSpace(b); s != "" {
				blockers = append(blockers, s)
			}
		}
		if (status == "blocked" || status == "partial") && len(blockers) == 0 {
			return actool.Errorf(fmt.Sprintf("%s 终态必须给出至少一条非空 unresolved_blockers（仅当存在真实外部阻塞或关键证据缺失/被扣留/不可用时才用 goal_block；若目标视图均已可用并核验完成，即使目标为静态/只读面无活体利用接口，也应调用 prove_goal 标 met）", status)), nil
		}
		goal, err := t.ts.GetNodeCtx(ctx, a.GoalID)
		if err != nil {
			return actool.Errorf(err.Error()), nil
		}
		if goal == nil || goal.Kind != db.KindGoal {
			return actool.Errorf("goal_id 必须是本任务的 goal 节点"), nil
		}
		switch goal.State {
		case "met", "blocked", "partial", "abandoned", "dismissed":
			return actool.Errorf(fmt.Sprintf("goal %d 已处于终态 %s，不能重复收口；如需修正请联系任务负责人", a.GoalID, goal.State)), nil
		}
		var reconcileRep *ReconcileReport
		if DirectionLedgerEnabled() {
			rep, rerr := t.ReconcileDirectionsCtx(ctx)
			if rerr != nil {
				return actool.Errorf(rerr.Error()), nil
			}
			if cerr := t.validateDirectionCloseoutForBlockCtx(ctx, status, rep); cerr != nil {
				return actool.Errorf(cerr.Error()), nil
			}
			reconcileRep = rep
		}
		patch := map[string]any{
			"terminal_reason":             strings.TrimSpace(a.Reason),
			"unresolved_blockers":         blockers,
			"required_external_condition": strings.TrimSpace(a.RequiredExternalCondition),
			"safe_next_action":            strings.TrimSpace(a.SafeNextAction),
			"supporting_evidence_ids":     a.SupportingEvidenceIDs,
			"report_ready":                a.ReportReady,
			"report_summary":              strings.TrimSpace(a.ReportSummary),
			"closed_at":                   time.Now().UTC().Format(time.RFC3339),
		}
		updated, err := t.ts.CloseOpenGoalCtx(ctx, a.GoalID, status, patch)
		if err != nil {
			return actool.Errorf(err.Error()), nil
		}
		if DirectionLedgerEnabled() && reconcileRep != nil {
			t.linkReconciledObjectiveEvidence(ctx, a.GoalID, reconcileRep, 0)
		}
		return jsonResult(updated)
	})
}

func (t *ToolSet) objectiveEvidenceUpdate() actool.CoreTool {
	return t.writeExpTool("objective_evidence_update", "把某条 fact/finding 绑定到 goal 的结构化目标证据账本；prove_goal 前必须先沉淀可归因证据。", obj(map[string]any{
		"goal_node_id":     intp("goal 节点 id"),
		"evidence_node_id": intp("fact/finding 证据节点 id"),
		"proof_type":       str("proof_of_access|proof_of_control|proof_of_impact|data_access|code_execution|domain_control|scope_coverage|persistence|report_ready|ctf_flag|supports"),
		"confidence":       str("observed|inferred|unverified"),
		"provenance":       str("target_native|worker_created|platform_created|unknown"),
		"scope_status":     str("in_scope|out_of_scope|unknown|excluded"),
		"artifact_ids":     map[string]any{"type": "array", "items": map[string]any{"type": "integer"}},
		"note":             str("证据说明"),
	}, "goal_node_id", "evidence_node_id"), func(_ context.Context, in json.RawMessage) (actool.Result, error) {
		if err := t.needAssets("objective_evidence_update"); err != nil {
			return actool.Errorf(err.Error()), nil
		}
		var a struct {
			GoalNodeID     int64   `json:"goal_node_id"`
			EvidenceNodeID int64   `json:"evidence_node_id"`
			ProofType      string  `json:"proof_type"`
			Confidence     string  `json:"confidence"`
			Provenance     string  `json:"provenance"`
			ScopeStatus    string  `json:"scope_status"`
			ArtifactIDs    []int64 `json:"artifact_ids"`
			Note           string  `json:"note"`
		}
		_ = json.Unmarshal(in, &a)
		if a.Confidence == "unverified" || a.Confidence == "inferred" {
			return actool.Errorf("objective evidence 至少需要 observed confidence"), nil
		}
		if a.Provenance == "worker_created" || a.Provenance == "platform_created" || a.Provenance == "unknown" {
			return actool.Errorf(fmt.Sprintf("objective evidence 必须归因到 target_native；%s 不能作为目标完成证据", a.Provenance)), nil
		}
		if err := t.as.AddObjectiveEvidence(t.taskID, a.GoalNodeID, a.EvidenceNodeID, a.ProofType, a.Confidence, a.Provenance, a.ScopeStatus, a.ArtifactIDs, a.Note); err != nil {
			return actool.Errorf(err.Error()), nil
		}
		return jsonResult(map[string]any{"ok": true})
	})
}

// engagementPolicyUpdate lets planner/main re-tune the task's RoE policy at
// runtime — profile swap and/or overrides patch. The dispatch gate re-reads
// TaskPolicy per intent, so the change applies to the very next dispatch;
// lowering a budget below the used count simply stops new target work, which
// is exactly the fail-closed semantics we want.
func (t *ToolSet) engagementPolicyUpdate() actool.CoreTool {
	return t.writeExpTool("engagement_policy_update", "运行时调整任务交战策略：换 engagement_profile 和/或按 key 合并 policy_overrides（如 max_target_intents、cost_budget_tokens）。调低到已用量以下即停止新派 target-facing。仅 planner/main 可用。", obj(map[string]any{
		"profile":          str("可选：generic|ctf_lab|internal_redteam|hackerone|prod_sensitive"),
		"policy_overrides": map[string]any{"type": "object", "description": "按 key 合并进现有 overrides，例如 {\"max_target_intents\": 24}"},
	}), func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
		if err := t.needAssets("engagement_policy_update"); err != nil {
			return actool.Errorf(err.Error()), nil
		}
		var a struct {
			Profile         string          `json:"profile"`
			PolicyOverrides json.RawMessage `json:"policy_overrides"`
		}
		_ = json.Unmarshal(in, &a)
		if strings.TrimSpace(a.Profile) == "" && len(a.PolicyOverrides) == 0 {
			return actool.Errorf("profile 或 policy_overrides 至少给一个"), nil
		}
		_, curOverrides, err := t.as.TaskEngagement(t.taskID)
		if err != nil {
			return actool.Errorf(err.Error()), nil
		}
		merged, err := db.MergePolicyOverrides(curOverrides, a.PolicyOverrides)
		if err != nil {
			return actool.Errorf(err.Error()), nil
		}
		resolved, err := t.as.UpdateTaskEngagement(t.taskID, strings.TrimSpace(a.Profile), merged)
		if err != nil {
			return actool.Errorf(err.Error()), nil
		}
		used, _ := t.as.CountTargetFacingIntents(t.taskID)
		note := "已生效，下次派单起按新策略校验"
		if resolved.MaxTargetIntents > 0 && used >= resolved.MaxTargetIntents {
			note = fmt.Sprintf("已生效；当前已用 %d 个 target-facing 意图 ≥ 新上限 %d，新的 target-facing 意图将被拒，只能派 offline/analysis/cleanup/recovery", used, resolved.MaxTargetIntents)
		}
		return jsonResult(map[string]any{
			"resolved": resolved, "target_intents_used": used, "note": note,
		})
	})
}

// policyChangeRequest lets planner/main ask the operator for an RoE change
// (max_target_intents 扩额、profile 调整、scope 外动作放行等)。AI 只提建议值和
// 理由，操作者在对话卡片里接受/拒绝/自定义——批准前不生效，批准后按 decided
// patch 合并进任务 policy_overrides。
func (t *ToolSet) policyChangeRequest() actool.CoreTool {
	return t.writeExpTool("policy_change_request", "向操作者发起策略变更批准：给出 proposed（policy_overrides patch）与 recommended（展示用建议值）和 reason。批准前不生效；遇到 budget/scope 硬顶时用它来申请扩额而不是死等。", obj(map[string]any{
		"proposed":    map[string]any{"type": "object", "description": "policy_overrides patch，例如 {\"max_target_intents\": 24}"},
		"recommended": map[string]any{"type": "object", "description": "对话卡片展示的建议值，通常与 proposed 同形"},
		"reason":      str("为什么要这个变更（给操作者看）"),
	}, "proposed", "reason"), func(_ context.Context, in json.RawMessage) (actool.Result, error) {
		if err := t.needAssets("policy_change_request"); err != nil {
			return actool.Errorf(err.Error()), nil
		}
		var a struct {
			Proposed    json.RawMessage `json:"proposed"`
			Recommended json.RawMessage `json:"recommended"`
			Reason      string          `json:"reason"`
		}
		_ = json.Unmarshal(in, &a)
		if strings.TrimSpace(a.Reason) == "" {
			return actool.Errorf("reason 必填"), nil
		}
		// proposed 必须先过白名单校验，非法键当场拒，不进队列
		if _, err := db.ResolveEngagementPolicy("generic", a.Proposed); err != nil {
			return actool.Errorf(fmt.Sprintf("proposed 非法: %v", err)), nil
		}
		rec, err := t.as.CreatePolicyChangeRequest(t.taskID, "agent", strings.TrimSpace(a.Reason), a.Proposed, a.Recommended)
		if err != nil {
			return actool.Errorf(err.Error()), nil
		}
		// 对话流里弹一张待审批卡，操作者不用盯列表也能看到提议
		if t.emitSys != nil {
			detail, _ := json.Marshal(map[string]any{
				"request_id": rec.ID, "kind": "policy_change", "status": rec.Status,
				"proposed":    json.RawMessage(rec.Proposed),
				"recommended": json.RawMessage(rec.Recommended),
				"reason":      rec.Reason,
				"list_api":    fmt.Sprintf("/api/tasks/%d/policy-requests", t.taskID),
				"decide_api":  fmt.Sprintf("/api/policy-requests/%d/decide", rec.ID),
			})
			t.emitSys(t.taskID, "system", "policy_request", fmt.Sprintf("AI 提议策略变更(请求 #%d): %s", rec.ID, func() string {
				r := rec.Reason
				if len(r) > 80 {
					r = r[:80] + "…"
				}
				return r
			}()), string(detail))
		}
		return jsonResult(map[string]any{
			"request_id": rec.ID, "status": rec.Status,
			"note": "已提交操作者审批；批准前策略不变，可继续派 offline/analysis 意图或等待",
		})
	})
}
