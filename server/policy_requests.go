// policy_requests.go：策略变更批准通道的服务端。
// AI(planner/main)通过 policy_change_request 工具把提议落进
// policy_change_requests；这里负责：GET 列表、POST decide、活动卡通知，
// 以及批准/自定义后把 decided patch 合并进任务 policy_overrides。
package server

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"

	"github.com/Autumn-27/artex/db"
)

// notifyPolicyRequest 往任务活动流写一张待审批卡：带请求 id 与 list/decide API，
// 前端据此渲染 接受/拒绝/自定义 按钮。
func (s *Server) notifyPolicyRequest(taskID int64, rec *db.PolicyChangeRequest) {
	if s.m == nil || s.engine == nil || rec == nil {
		return
	}
	t, ok := s.m.Task(strconv.FormatInt(taskID, 10))
	if !ok {
		return
	}
	detail, _ := json.Marshal(map[string]any{
		"request_id":   rec.ID,
		"kind":         "policy_change",
		"proposed":     json.RawMessage(rec.Proposed),
		"recommended":  json.RawMessage(rec.Recommended),
		"reason":       rec.Reason,
		"list_api":     fmt.Sprintf("/api/tasks/%d/policy-requests", taskID),
		"decide_api":   fmt.Sprintf("/api/policy-requests/%d/decide", rec.ID),
		"status":       rec.Status,
		"require_auth": true,
	})
	s.engine.emitActivity(t, db.Activity{
		Worker: "system", Kind: "policy_request",
		Summary: fmt.Sprintf("AI 提议策略变更(请求 #%d): %s", rec.ID, preview(rec.Reason, 80)),
		Detail:  string(detail),
	})
}

// GET /api/tasks/{id}/policy-requests?all=1 — 待审批列表（默认只 pending）。
func (s *Server) policyRequestList(w http.ResponseWriter, r *http.Request) {
	if s.m == nil || s.m.Assets() == nil {
		writeErr(w, 503, "asset store 未启用")
		return
	}
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	taskID, _ := strconv.ParseInt(t.ID, 10, 64)
	items, err := s.m.Assets().ListPolicyChangeRequests(taskID, r.URL.Query().Get("all") == "1")
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"items": items})
}

// POST /api/policy-requests/{id}/decide
// body: {"action":"approve"|"reject"|"custom","by":"operator","overrides":{...}}
// approve：采用 proposed patch；custom：采用 body.overrides；reject：只置状态。
// 生效路径与 engagement_policy_update 一致：合并进 tasks.policy_overrides。
func (s *Server) policyRequestDecide(w http.ResponseWriter, r *http.Request) {
	if s.m == nil || s.m.Assets() == nil {
		writeErr(w, 503, "asset store 未启用")
		return
	}
	as := s.m.Assets()
	id, err := pathID(r, "id")
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	var body struct {
		Action    string          `json:"action"`
		By        string          `json:"by"`
		Overrides json.RawMessage `json:"overrides"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, 400, "invalid JSON")
		return
	}
	if body.Action != "approve" && body.Action != "reject" && body.Action != "custom" {
		writeErr(w, 400, "action 必须是 approve/reject/custom")
		return
	}
	row, err := as.GetPolicyChangeRequest(id)
	if errors.Is(err, sql.ErrNoRows) {
		writeErr(w, 404, "policy_change_request 不存在")
		return
	}
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if row.Status != "pending" {
		writeErr(w, 409, "条目已处置(status="+row.Status+"),冲突决定不予受理")
		return
	}
	by := body.By
	if by == "" {
		by = "operator"
	}
	var appliedPatch json.RawMessage
	status := "rejected"
	switch body.Action {
	case "approve":
		appliedPatch = row.Proposed
		status = "approved"
	case "custom":
		if len(body.Overrides) == 0 {
			writeErr(w, 400, "custom 必须带 overrides")
			return
		}
		appliedPatch = body.Overrides
		status = "custom"
	}
	if len(appliedPatch) > 0 {
		// custom patch 也要过白名单，不能借批准通道塞非法键
		if _, err := as.UpdateTaskEngagement(row.TaskID, "", appliedPatch); err != nil {
			writeErr(w, 400, "合并进 policy_overrides 失败: "+err.Error())
			return
		}
	}
	row, err = as.DecidePolicyChangeRequest(id, status, by, appliedPatch)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	// 处置结果回写活动流，对话里能看到「已批准/已拒绝/自定义值」闭环
	if s.engine != nil {
		if t, ok := s.m.Task(strconv.FormatInt(row.TaskID, 10)); ok {
			label := map[string]string{"approved": "已批准", "rejected": "已拒绝", "custom": "已按自定义值批准"}[status]
			detail, _ := json.Marshal(map[string]any{
				"request_id": row.ID, "kind": "policy_change", "status": row.Status,
				"decided_value": json.RawMessage(row.DecidedValue), "decided_by": by,
			})
			s.engine.emitActivity(t, db.Activity{
				Worker: "system", Kind: "policy_request",
				Summary: fmt.Sprintf("策略变更请求 #%d %s（by %s）", row.ID, label, by),
				Detail:  string(detail),
			})
		}
	}
	writeJSON(w, 200, row)
}

// POST /api/tasks/{id}/policy-requests — 人也可以主动发起（比如让 AI 评估建议值），
// 主要用于测试/脚本；常规路径是 AI 工具侧创建。
func (s *Server) policyRequestCreate(w http.ResponseWriter, r *http.Request) {
	if s.m == nil || s.m.Assets() == nil {
		writeErr(w, 503, "asset store 未启用")
		return
	}
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	var body struct {
		Reason      string          `json:"reason"`
		Proposed    json.RawMessage `json:"proposed"`
		Recommended json.RawMessage `json:"recommended"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, 400, "invalid JSON")
		return
	}
	if body.Reason == "" {
		writeErr(w, 400, "reason 必填")
		return
	}
	if _, err := db.ResolveEngagementPolicy("generic", body.Proposed); err != nil {
		writeErr(w, 400, "proposed 非法: "+err.Error())
		return
	}
	taskID, _ := strconv.ParseInt(t.ID, 10, 64)
	rec, err := s.m.Assets().CreatePolicyChangeRequest(taskID, "operator", body.Reason, body.Proposed, body.Recommended)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	s.notifyPolicyRequest(taskID, rec)
	writeJSON(w, 201, rec)
}

// emitSysActivity 是 agent ToolSet.emitSys 的引擎侧实现：按 taskID 解出 Task，
// 往该任务的对话活动流写一条 system 卡（用于 AI 工具发起的人审请求等）。
func (s *Server) emitSysActivity(taskID int64, worker, kind, summary, detail string) {
	if s.m == nil || s.engine == nil || taskID <= 0 {
		return
	}
	t, ok := s.m.Task(strconv.FormatInt(taskID, 10))
	if !ok {
		return
	}
	if worker == "" {
		worker = "system"
	}
	if kind == "" {
		kind = "text"
	}
	s.engine.emitActivity(t, db.Activity{Worker: worker, Kind: kind, Summary: summary, Detail: detail})
}

// GET /api/policy-requests/{id} — 单条（对话卡片刷新后取当前状态用）。
func (s *Server) policyRequestGet(w http.ResponseWriter, r *http.Request) {
	if s.m == nil || s.m.Assets() == nil {
		writeErr(w, 503, "asset store 未启用")
		return
	}
	id, err := pathID(r, "id")
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	row, err := s.m.Assets().GetPolicyChangeRequest(id)
	if errors.Is(err, sql.ErrNoRows) {
		writeErr(w, 404, "policy_change_request 不存在")
		return
	}
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, row)
}
