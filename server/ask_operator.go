package server

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

const askOperatorMaxImage = 10 << 20

var (
	askOperatorImageExt = map[string]bool{
		".png":  true,
		".jpg":  true,
		".jpeg": true,
		".webp": true,
		".gif":  true,
	}
	askOperatorImageMIME = map[string]string{
		".png":  "image/png",
		".jpg":  "image/jpeg",
		".jpeg": "image/jpeg",
		".webp": "image/webp",
		".gif":  "image/gif",
	}
	askOperatorGoalDomainRE = regexp.MustCompile(`(?i)\b[a-z0-9][a-z0-9-]{1,61}\.[a-z]{2,}(:[0-9]+)?(/\S*)?\b`)
	askOperatorURLRE        = regexp.MustCompile(`(?i)\b[a-z][a-z0-9+.\-]*://[^\s"'<>` + "`" + `]+`)
	askOperatorBracketRE    = regexp.MustCompile(`\[([0-9A-Fa-f:.]+)\](?::\d{1,5})?`)
	askOperatorIPv4RE       = regexp.MustCompile(`\b\d{1,3}(?:\.\d{1,3}){3}(?:/\d{1,2}|:\d{1,5})?\b`)
	askOperatorHostPortRE   = regexp.MustCompile(`(?i)\b(?:localhost|[a-z0-9](?:[a-z0-9\-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9\-]*[a-z0-9])?)*\.[a-z]{2,}):\d{1,5}\b`)
)

// registerAskOperatorRoutes mounts task-scoped human-in-the-loop question APIs.
// All routes live under /api/tasks/ so requireAuth enforces JWT authentication.
func (s *Server) registerAskOperatorRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/tasks/{id}/operator-questions", s.listOperatorQuestions)
	mux.HandleFunc("POST /api/tasks/{id}/operator-questions/{qid}/answer", s.answerOperatorQuestion)
	mux.HandleFunc("POST /api/tasks/{id}/operator-questions/{qid}/dismiss", s.dismissOperatorQuestion)
	mux.HandleFunc("GET /api/tasks/{id}/operator-questions/{qid}/attachment", s.getOperatorQuestionAttachment)
}

// toolAskOperator lets a worker formally request operator input (captcha, OTP,
// 2FA, a decision, or an environmental handoff): the question and an optional
// screenshot are persisted in operator_questions and emitted to the intent's
// transcript as a user-role turn with an attachment card, and the intent pauses.
// The operator replies through either the task-detail operator-question card or
// the existing message-to-worker flow, resuming the run with the answer.
func (s *Server) toolAskOperator() actool.CoreTool {
	return wrTool("ask_operator",
		"向操作员请求无法自行获取的人工输入（如验证码、短信/邮箱 OTP、2FA 确认、关键决策或仅操作员可执行的操作）。问题及可选截图会登记到任务的人工求助队列并出现在本意图会话中，同时暂停本意图；操作员回复后将以答复内容恢复原上下文继续执行。仅在真正受阻时精准提问。When the block is environmental (a sandboxed or filtered network path, a missing binary or key, a proxy or TLS failure this runtime cannot fix), do not retry or work around it: include in the question the exact single command the operator should run in their own terminal, as one copy-pastable line, plus what to paste back, then wait.",
		map[string]any{
			"type": "object",
			"properties": map[string]any{
				"question": map[string]any{
					"type":        "string",
					"description": "向操作员提出的具体问题（如「请输入发送到 x@y 的 6 位验证码」「请识别附件截图中的验证码」）。如属环境阻断，给出操作员在本机终端可单行直接复制运行的命令（copy-pastable）以及需要贴回的输出内容。",
				},
				"image_path": map[string]any{
					"type":        "string",
					"description": "可选：当前运行目录内的截图文件路径（png/jpg/jpeg/webp/gif，最大 10MB）。相对路径从运行目录解析，绝对路径也必须位于运行目录内；将安全复制到任务 uploads 目录展示给操作员。",
				},
			},
			"required": []any{"question"},
		},
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var req struct {
				Question  string `json:"question"`
				ImagePath string `json:"image_path"`
			}
			_ = json.Unmarshal(in, &req)
			q := strings.TrimSpace(req.Question)
			if q == "" {
				return actool.Errorf("Error: question is required"), nil
			}
			ri := agent.RunInfoFrom(ctx)
			if ri.TaskID == 0 || ri.IntentID == 0 {
				return actool.Errorf("Error: ask_operator can only be used inside a worker intent run"), nil
			}
			taskID := strconv.FormatInt(ri.TaskID, 10)
			t := s.m.ResolveTask(taskID)
			if t == nil {
				return actool.Errorf("Error: task not found"), nil
			}
			att, err := stageAskOperatorImage(s.m.dir, ri.TaskID, ri.IntentID, req.ImagePath)
			if err != nil {
				return actool.Errorf("Error: " + err.Error()), nil
			}
			derived := targetDerivedHosts(q, goalTargets(t.Goal))
			text := "OPERATOR INPUT REQUESTED: " + q + " (this intent is pausing; reply here to resume it with your answer)"
			var browserHolder string
			if s.browser != nil {
				// Point the operator directly at the shared browser when this worker
				// was actively driving it (e.g. CAPTCHA / SSO / 2FA handoff).
				browserHolder, _ = browserRunHolder(ri, "worker")
				if s.browser.UsedRecentlyBy(browserHolder) {
					text += " — 页面已在共享浏览器中打开：前往「功能 → 浏览器」点击「接管」处理，完成后点击「交还控制」"
				}
			}
			if s.m != nil && s.m.pg != nil {
				rec := &db.OperatorQuestion{
					TaskID:             ri.TaskID,
					IntentID:           ri.IntentID,
					Question:           q,
					TargetDerivedHosts: derived,
				}
				if len(att) > 0 {
					rec.AttachmentName = att[0].Name
					rec.AttachmentPath = att[0].Path
					rec.AttachmentSize = att[0].Size
				}
				if _, err := s.m.pg.CreateOperatorQuestion(context.Background(), rec); err != nil {
					return actool.Errorf("Error: failed to persist operator question: " + err.Error()), nil
				}
			}
			if s.browser != nil && browserHolder != "" {
				// Record the handoff so this run's CAPTCHA gate clears once resumed and
				// hold the shared browser lease so other runs cannot navigate away.
				s.browser.NoteAsk(browserHolder)
			}
			act := askOperatorActivity(text, att, derived)
			node := ri.IntentID
			act.NodeID = &node
			s.engine.emitActivity(t, act)
			// Request a non-blocking pause on the detached context: the worker is
			// currently inside this tool call, so RequestWorkPause cancels workCtx
			// with AbortOperatorHandoff without waiting for runWorkerStep to unwind.
			if _, err := s.applyIntentControl(context.Background(), t, ri.IntentID, "pause_handoff", firstLine(q, 120), ""); err != nil {
				return actool.Errorf("Error: question delivered but pausing the intent failed: " + err.Error()), nil
			}
			return actool.Text("Question delivered to the operator. This intent is pausing now: finish your current step, record everything you already know as facts, and stop. The operator's reply will resume this run and arrive as your next input."), nil
		})
}

// seedAskOperatorBinding ensures ask_operator is bound to worker and pentest on
// upgraded databases (one-time migration; respects later admin changes).
func (s *Server) seedAskOperatorBinding() {
	const flag = "tools_ask_operator_v1"
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	defer func() { _ = s.m.pg.SetSetting(flag, "true") }()
	t := s.toolAskOperator()
	schema, _ := json.Marshal(t.InputSchema())
	bindings := json.RawMessage(`["worker","pentest"]`)
	if err := s.m.pg.SeedTool(t.Name(), t.Description(), schema, bindings); err != nil {
		log.Printf("[tools] seed ask_operator failed: %v", err)
		return
	}
	if _, err := s.m.pg.Exec(`
UPDATE tools
SET agents = (
  SELECT jsonb_agg(DISTINCT elem)
  FROM jsonb_array_elements_text(COALESCE(agents, '[]'::jsonb) || '["worker","pentest"]'::jsonb) AS elem
), updated_at = now()
WHERE key = 'ask_operator' AND (agents IS NULL OR agents = '[]'::jsonb OR agents = '["auto"]'::jsonb)`); err != nil {
		log.Printf("[tools] rebind ask_operator failed: %v", err)
	}
}

func (s *Server) operatorSubject(r *http.Request) string {
	if r != nil {
		if tok := extractToken(r); tok != "" {
			if claims, ok := s.authenticate(tok); ok && claims != nil && strings.TrimSpace(claims.Subject) != "" {
				return strings.TrimSpace(claims.Subject)
			}
		}
	}
	return "operator"
}

func parseTaskAndQuestionID(w http.ResponseWriter, r *http.Request) (int64, int64, bool) {
	taskID, err := strconv.ParseInt(strings.TrimSpace(r.PathValue("id")), 10, 64)
	if err != nil || taskID <= 0 {
		writeErr(w, http.StatusBadRequest, "bad task id")
		return 0, 0, false
	}
	qid, err := strconv.ParseInt(strings.TrimSpace(r.PathValue("qid")), 10, 64)
	if err != nil || qid <= 0 {
		writeErr(w, http.StatusBadRequest, "bad question id")
		return 0, 0, false
	}
	return taskID, qid, true
}

func (s *Server) listOperatorQuestions(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	idStr := strings.TrimSpace(r.PathValue("id"))
	if _, ok := s.m.Task(idStr); !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	taskID, err := strconv.ParseInt(idStr, 10, 64)
	if err != nil || taskID <= 0 {
		writeErr(w, http.StatusBadRequest, "bad task id")
		return
	}
	items, err := pg.ListOperatorQuestions(r.Context(), taskID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"questions": items})
}

func (s *Server) answerOperatorQuestion(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	t, ok := s.m.Task(strings.TrimSpace(r.PathValue("id")))
	if !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	taskID, qid, valid := parseTaskAndQuestionID(w, r)
	if !valid {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxWorkerMessageBytes)
	var req struct {
		Answer    string `json:"answer"`
		RequestID string `json:"request_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			writeErr(w, http.StatusRequestEntityTooLarge, "请求体过大")
			return
		}
		writeErr(w, http.StatusBadRequest, "bad json: "+err.Error())
		return
	}
	answer := strings.TrimSpace(req.Answer)
	if answer == "" {
		writeErr(w, http.StatusBadRequest, "回复内容不能为空")
		return
	}
	if len([]rune(answer)) > 4000 {
		writeErr(w, http.StatusBadRequest, "回复内容不能超过 4000 个字符")
		return
	}
	requestID := strings.TrimSpace(req.RequestID)
	if requestID == "" {
		requestID = fmt.Sprintf("op-q-%d", qid)
	}
	if !validWorkerMessageRequestID(requestID) {
		writeErr(w, http.StatusBadRequest, "request_id 必须是 1-128 位字母、数字、-、_、. 或 :")
		return
	}

	q, err := pg.GetOperatorQuestion(r.Context(), taskID, qid)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if q == nil {
		writeErr(w, http.StatusNotFound, "operator question not found")
		return
	}
	if q.Status != "pending" {
		writeErr(w, http.StatusConflict, "该问题已处理，无法重复提交")
		return
	}

	if s.engine.IsDeleting(t.ID) {
		writeErr(w, http.StatusConflict, "任务正在删除，无法提交人工回复")
		return
	}
	lifecycle := t.lifecycleSnapshot()
	switch {
	case lifecycle.Paused || s.engine.IsPaused(t.ID):
		writeErr(w, http.StatusConflict, "任务已暂停，请先恢复任务再提交回复")
		return
	case lifecycle.Queued:
		writeErr(w, http.StatusConflict, "排队中的任务无法提交回复")
		return
	case isTerminalStatus(lifecycle.Status):
		writeErr(w, http.StatusConflict, "终态任务无法提交回复")
		return
	case s.engine.isSettling(t.ID):
		writeErr(w, http.StatusConflict, "任务正在收尾，无法提交回复")
		return
	}

	resumed := false
	intentState := ""
	if t.Store != nil && q.IntentID > 0 {
		node, nerr := t.Store.GetNode(q.IntentID)
		if nerr != nil {
			writeErr(w, http.StatusInternalServerError, nerr.Error())
			return
		}
		if node != nil && node.Kind == db.KindIntent {
			intentState = node.State
			if node.State == "paused" {
				agentMessage, ok := s.prepareChatMentionMessage(w, answer)
				if !ok {
					return
				}
				if err := s.engine.runDetachedIntent(s.ctx, t, q.IntentID, requestID, answer, agentMessage); err != nil {
					if errors.Is(err, db.ErrIntentStateConflict) {
						writeErr(w, http.StatusConflict, err.Error())
					} else {
						writeErr(w, http.StatusInternalServerError, err.Error())
					}
					return
				}
				resumed = true
				intentState = "running"
			}
		}
	}

	updated, err := pg.AnswerOperatorQuestion(r.Context(), taskID, qid, answer, s.operatorSubject(r))
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if updated == nil {
		writeErr(w, http.StatusConflict, "该问题已被其他请求处理")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"question":     updated,
		"resumed":      resumed,
		"intent_state": intentState,
	})
}

func (s *Server) dismissOperatorQuestion(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	if _, ok := s.m.Task(strings.TrimSpace(r.PathValue("id"))); !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	taskID, qid, valid := parseTaskAndQuestionID(w, r)
	if !valid {
		return
	}
	q, err := pg.GetOperatorQuestion(r.Context(), taskID, qid)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if q == nil {
		writeErr(w, http.StatusNotFound, "operator question not found")
		return
	}
	if q.Status != "pending" {
		writeErr(w, http.StatusConflict, "该问题已处理")
		return
	}
	updated, err := pg.DismissOperatorQuestion(r.Context(), taskID, qid, s.operatorSubject(r))
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if updated == nil {
		writeErr(w, http.StatusConflict, "该问题已被其他请求处理")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"question": updated})
}

func (s *Server) getOperatorQuestionAttachment(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	if _, ok := s.m.Task(strings.TrimSpace(r.PathValue("id"))); !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	taskID, qid, valid := parseTaskAndQuestionID(w, r)
	if !valid {
		return
	}
	q, err := pg.GetOperatorQuestion(r.Context(), taskID, qid)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if q == nil || strings.TrimSpace(q.AttachmentPath) == "" {
		writeErr(w, http.StatusNotFound, "attachment not found")
		return
	}
	attPath := filepath.ToSlash(strings.TrimSpace(q.AttachmentPath))
	if !strings.HasPrefix(attPath, "uploads/") {
		writeErr(w, http.StatusNotFound, "attachment not found")
		return
	}
	name := strings.TrimPrefix(attPath, "uploads/")
	if name == "" || strings.Contains(name, "/") || strings.Contains(name, "\\") || name == "." || name == ".." {
		writeErr(w, http.StatusNotFound, "attachment not found")
		return
	}
	ext := strings.ToLower(filepath.Ext(name))
	mimeType, ok := askOperatorImageMIME[ext]
	if !ok {
		writeErr(w, http.StatusNotFound, "attachment not found")
		return
	}

	dataRoot, err := os.OpenRoot(s.m.dir)
	if err != nil {
		writeErr(w, http.StatusNotFound, "attachment not found")
		return
	}
	defer dataRoot.Close()
	taskRoot, err := dataRoot.OpenRoot(filepath.Join("tasks", strconv.FormatInt(taskID, 10)))
	if err != nil {
		writeErr(w, http.StatusNotFound, "attachment not found")
		return
	}
	defer taskRoot.Close()
	uploadsInfo, err := taskRoot.Lstat("uploads")
	if err != nil || uploadsInfo.Mode()&os.ModeSymlink != 0 || !uploadsInfo.IsDir() {
		writeErr(w, http.StatusNotFound, "attachment not found")
		return
	}
	uploadsRoot, err := taskRoot.OpenRoot("uploads")
	if err != nil {
		writeErr(w, http.StatusNotFound, "attachment not found")
		return
	}
	defer uploadsRoot.Close()
	st, err := uploadsRoot.Lstat(name)
	if err != nil || st.Mode()&os.ModeSymlink != 0 || !st.Mode().IsRegular() {
		writeErr(w, http.StatusNotFound, "attachment not found")
		return
	}
	f, err := uploadsRoot.Open(name)
	if err != nil {
		writeErr(w, http.StatusNotFound, "attachment not found")
		return
	}
	defer f.Close()
	fst, err := f.Stat()
	if err != nil || !os.SameFile(st, fst) {
		writeErr(w, http.StatusNotFound, "attachment not found")
		return
	}

	w.Header().Set("Content-Type", mimeType)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "private, max-age=300")
	w.Header().Set("Content-Disposition", fmt.Sprintf("inline; filename=%q", name))
	w.WriteHeader(http.StatusOK)
	_, _ = io.Copy(w, io.LimitReader(f, askOperatorMaxImage))
}

type askOperatorTarget struct {
	Host string
}

func blankSpan(b []byte, start, end int) {
	for i := start; i < end; i++ {
		b[i] = ' '
	}
}

func normalizeAskOperatorHost(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if h, _, err := net.SplitHostPort(raw); err == nil {
		raw = h
	}
	raw = strings.Trim(raw, "[]")
	if addr, err := netip.ParseAddr(raw); err == nil {
		return addr.Unmap().String()
	}
	if pfx, err := netip.ParsePrefix(raw); err == nil {
		return pfx.Addr().Unmap().String()
	}
	return strings.ToLower(strings.Trim(raw, ".-"))
}

// commandTargets extracts normalized host identifiers from free text using
// command-string rules: URLs with a scheme, bracketed IPv6, IPv4 / IPv4:port /
// CIDR, and host:port. Bare domain names are excluded so filenames like x.py do
// not false-positive.
func commandTargets(s string) []askOperatorTarget {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	b := []byte(s)
	var out []askOperatorTarget
	seen := map[string]bool{}
	add := func(host string) {
		h := normalizeAskOperatorHost(host)
		if h == "" || seen[h] {
			return
		}
		seen[h] = true
		out = append(out, askOperatorTarget{Host: h})
	}

	for _, loc := range askOperatorURLRE.FindAllIndex(b, -1) {
		raw := string(b[loc[0]:loc[1]])
		if u, err := url.Parse(raw); err == nil && u.Host != "" {
			add(u.Hostname())
		}
		blankSpan(b, loc[0], loc[1])
	}
	for _, m := range askOperatorBracketRE.FindAllSubmatchIndex(b, -1) {
		add(string(b[m[2]:m[3]]))
		blankSpan(b, m[0], m[1])
	}
	for _, loc := range askOperatorIPv4RE.FindAllIndex(b, -1) {
		raw := string(b[loc[0]:loc[1]])
		if strings.Contains(raw, "/") {
			if pfx, err := netip.ParsePrefix(raw); err == nil {
				add(pfx.Addr().String())
				blankSpan(b, loc[0], loc[1])
			}
			continue
		}
		host := raw
		if h, _, err := net.SplitHostPort(raw); err == nil {
			host = h
		}
		if addr, err := netip.ParseAddr(host); err == nil {
			add(addr.String())
			blankSpan(b, loc[0], loc[1])
		}
	}
	for _, loc := range askOperatorHostPortRE.FindAllIndex(b, -1) {
		raw := string(b[loc[0]:loc[1]])
		if h, _, err := net.SplitHostPort(raw); err == nil {
			add(h)
		}
		blankSpan(b, loc[0], loc[1])
	}
	return out
}

// goalTargets returns the goal targets a question is compared against: the
// commandTargets of the goal plus bare host names (askOperatorGoalDomainRE),
// which commandTargets does not read. Each match is widened to its whole dotted
// name, stripped of port/path, and lowercased.
func goalTargets(goal string) []askOperatorTarget {
	out := commandTargets(goal)
	end := 0
	for _, m := range askOperatorGoalDomainRE.FindAllStringIndex(goal, -1) {
		if m[0] < end {
			continue // inside a name already taken
		}
		start := m[0]
		for start > 0 && isHostByte(goal[start-1]) {
			start--
		}
		end = m[0]
		for end < len(goal) && isHostByte(goal[end]) {
			end++
		}
		if h := strings.ToLower(strings.Trim(goal[start:end], ".-")); h != "" {
			out = append(out, askOperatorTarget{Host: h})
		}
	}
	return out
}

func isHostByte(c byte) bool {
	return c == '.' || c == '-' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

// targetDerivedHosts returns the hosts an ask_operator question names that are
// not among the goal targets, without duplicates, in order of appearance (audit
// F12). Such a host came from somewhere other than the operator's goal, most
// likely from target content the worker read. Hosts are compared without the
// port. An empty goal list makes every named host count.
func targetDerivedHosts(question string, goal []askOperatorTarget) []string {
	inGoal := map[string]bool{}
	for _, g := range goal {
		inGoal[g.Host] = true
	}
	var out []string
	seen := map[string]bool{}
	for _, t := range commandTargets(question) {
		if !inGoal[t.Host] && !seen[t.Host] {
			seen[t.Host] = true
			out = append(out, t.Host)
		}
	}
	return out
}

// askOperatorActivity builds the transcript turn of a request. derived lists the
// hosts of targetDerivedHosts: when there are any, they are stored as a field of
// the Detail payload for the operator UI, which tags the request with them.
func askOperatorActivity(text string, att []chatAttachment, derived []string) db.Activity {
	a := userActivityWithAttachments("worker", text, att)
	if len(derived) > 0 {
		if att == nil {
			att = []chatAttachment{} // the UI reads the JSON form only with an attachments array
		}
		blob, _ := json.Marshal(map[string]any{"text": text, "attachments": att, "target_derived_hosts": derived})
		a.Detail = string(blob)
	}
	return a
}

// askOperatorImageRel maps image_path onto a path relative to the task root.
// Relative paths resolve from runName, the run directory of the agent that asks
// (i<intentID>, or main). An absolute path must be inside that run directory.
// ".." segments, paths outside the run directory and non-images are refused.
func askOperatorImageRel(taskDir, runName, src string) (string, error) {
	src = strings.TrimSpace(src)
	ext := strings.ToLower(filepath.Ext(src))
	if !askOperatorImageExt[ext] {
		return "", fmt.Errorf("image_path must be a png/jpg/jpeg/webp/gif file, got %q", filepath.Base(src))
	}
	if slices.Contains(strings.Split(filepath.ToSlash(src), "/"), "..") {
		return "", fmt.Errorf("image_path must stay inside the run directory")
	}
	var rel string
	if filepath.IsAbs(src) {
		r, err := filepath.Rel(taskDir, filepath.Clean(src))
		if err != nil {
			return "", fmt.Errorf("image_path must stay inside the run directory")
		}
		rel = r
	} else {
		rel = filepath.Join(runName, src)
	}
	if !filepath.IsLocal(rel) || (rel != runName && !strings.HasPrefix(rel, runName+string(filepath.Separator))) {
		return "", fmt.Errorf("image_path must stay inside the run directory")
	}
	return rel, nil
}

// askOperatorRejectSymlinks refuses a symlink in any component of rel below the
// task root. os.Root follows links that stay inside the root, so a link from the
// run directory to a sibling would otherwise be read.
func askOperatorRejectSymlinks(root *os.Root, rel string) error {
	parts := strings.Split(rel, string(filepath.Separator))
	prefix := parts[0]
	for i, part := range parts {
		if i > 0 {
			prefix = filepath.Join(prefix, part)
		}
		info, err := root.Lstat(prefix)
		if err != nil {
			return fmt.Errorf("image not readable")
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("image_path must stay inside the run directory")
		}
		if i < len(parts)-1 && !info.IsDir() {
			return fmt.Errorf("image not readable")
		}
	}
	return nil
}

// openAskOperatorImage opens rel under the task root and requires the opened file
// to be the regular file lst describes. The root refuses a path outside the task
// and a symlink that leaves it; Lstat does not follow the last component.
func openAskOperatorImage(root *os.Root, rel string, lst os.FileInfo) (*os.File, error) {
	if !lst.Mode().IsRegular() {
		return nil, fmt.Errorf("image_path must be a regular file")
	}
	f, err := root.Open(rel)
	if err != nil {
		return nil, fmt.Errorf("image not readable")
	}
	if st, err := f.Stat(); err != nil || !os.SameFile(lst, st) {
		f.Close()
		return nil, fmt.Errorf("image changed while it was read")
	}
	return f, nil
}

// askOperatorUploadsRoot returns tasks/<id>/uploads as a root anchored at the
// task directory. A symlink or anything else that is not a directory is refused:
// the copy would be written through it.
func askOperatorUploadsRoot(taskRoot *os.Root) (*os.Root, error) {
	if err := taskRoot.Mkdir("uploads", 0o755); err != nil && !errors.Is(err, fs.ErrExist) {
		return nil, err
	}
	fi, err := taskRoot.Lstat("uploads")
	if err != nil || fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
		return nil, fmt.Errorf("the task uploads directory is not a directory")
	}
	uploads, err := taskRoot.OpenRoot("uploads")
	if err != nil {
		return nil, fmt.Errorf("the task uploads directory is not a directory")
	}
	return uploads, nil
}

// askOperatorStageTries bounds the names tried for one staged copy.
const askOperatorStageTries = 5

// askOperatorStageName returns the file name of a staged copy. It cannot be
// predicted, so it cannot be prepared in uploads/ ahead of the copy. A variable for
// the tests.
var askOperatorStageName = func(ext string) string {
	var b [4]byte
	_, _ = rand.Read(b[:])
	return fmt.Sprintf("ask-operator-%d-%x%s", time.Now().UnixNano(), b, ext)
}

// stageAskOperatorImage copies the referenced image into the task's uploads dir
// (tasks/<id>/uploads, where the transcript attachment card resolves) and returns
// the attachment descriptor. The image is read from the run directory of the agent
// that asks: tasks/<id>/i<intentID> for a worker, tasks/<id>/main without an intent.
// The copy is a new file, mode 0640: an existing name is never opened or replaced.
// Empty src returns no attachment.
func stageAskOperatorImage(dataDir string, taskID, intentID int64, src string) ([]chatAttachment, error) {
	src = strings.TrimSpace(src)
	if src == "" {
		return nil, nil
	}
	taskRel := filepath.Join("tasks", strconv.FormatInt(taskID, 10))
	runName := "main"
	if intentID > 0 {
		runName = "i" + strconv.FormatInt(intentID, 10)
	}
	// Every lookup is anchored at the task directory: a run directory or an
	// intermediate directory swapped for a symlink cannot leave the task.
	dataRoot, err := os.OpenRoot(dataDir)
	if err != nil {
		return nil, fmt.Errorf("image not readable")
	}
	defer dataRoot.Close()
	taskRoot, err := dataRoot.OpenRoot(taskRel)
	if err != nil {
		return nil, fmt.Errorf("image not readable")
	}
	defer taskRoot.Close()
	runInfo, err := taskRoot.Lstat(runName)
	if err != nil || runInfo.Mode()&os.ModeSymlink != 0 || !runInfo.IsDir() {
		return nil, fmt.Errorf("image_path must stay inside the run directory")
	}
	rel, err := askOperatorImageRel(filepath.Join(dataDir, taskRel), runName, src)
	if err != nil {
		return nil, err
	}
	if err := askOperatorRejectSymlinks(taskRoot, rel); err != nil {
		return nil, err
	}
	st, err := taskRoot.Lstat(rel)
	if err != nil || !st.Mode().IsRegular() {
		return nil, fmt.Errorf("image not readable")
	}
	if st.Size() > askOperatorMaxImage {
		return nil, fmt.Errorf("image too large (%s, max 10MB)", humanBytes(st.Size()))
	}
	in, err := openAskOperatorImage(taskRoot, rel, st)
	if err != nil {
		return nil, err
	}
	defer in.Close()
	uploads, err := askOperatorUploadsRoot(taskRoot)
	if err != nil {
		return nil, err
	}
	defer uploads.Close()
	ext := strings.ToLower(filepath.Ext(rel))
	var name string
	var out *os.File
	for try := 1; ; try++ {
		name = askOperatorStageName(ext)
		out, err = uploads.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o640)
		if err == nil {
			break
		}
		if !errors.Is(err, fs.ErrExist) || try == askOperatorStageTries {
			return nil, err
		}
	}
	committed := false
	defer func() {
		if !committed {
			_ = out.Close()
			_ = uploads.Remove(name)
		}
	}()
	n, err := io.Copy(out, io.LimitReader(in, askOperatorMaxImage+1))
	if err != nil {
		return nil, err
	}
	if n > askOperatorMaxImage {
		return nil, fmt.Errorf("image too large (%s, max 10MB)", humanBytes(n))
	}
	if err := out.Close(); err != nil {
		return nil, err
	}
	committed = true
	return []chatAttachment{{Name: name, Path: "uploads/" + name, Size: n}}, nil
}
