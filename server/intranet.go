// intranet.go 是内网页的人工操作 API：会话台账、探活、目录列举与读写、只读拓扑。
// 全部挂在 /api 下 requireAuth 之后(JWT)。本刀不包含隧道、凭据、移交。
package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/session"
	"github.com/golang-jwt/jwt/v5"
)

// auditIntranet 打人工操作审计日志:操作者(JWT subject)/来源地址/动作明细。
// 人工 exec/write/teardown/delete 必走这里;失败也记(结果含在明细里)。
// operatorName 从当前请求的 JWT 取 subject。有钥匙环时按 kid 选键，轮换后的令牌仍能记操作者。
func (s *Server) operatorName(r *http.Request) string {
	if s != nil && s.useKeyRing() {
		claims, ok := s.jwtRing.verify(extractToken(r))
		if !ok || claims == nil || claims.Subject == "" {
			return "unknown"
		}
		return claims.Subject
	}
	var key []byte
	if s != nil {
		key = s.jwtKey
	}
	return intranetOperator(r, key)
}

func intranetOperator(r *http.Request, key []byte) string {
	tok := extractToken(r)
	if tok == "" || len(key) == 0 {
		return "unknown"
	}
	claims := jwt.RegisteredClaims{}
	t, err := jwt.ParseWithClaims(tok, &claims, func(t *jwt.Token) (any, error) {
		if _, ok := t.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, fmt.Errorf("unexpected signing method")
		}
		return key, nil
	})
	if err != nil || t == nil || !t.Valid || claims.Subject == "" {
		return "unknown"
	}
	return claims.Subject
}

func (s *Server) auditIntranet(r *http.Request, format string, args ...any) {
	op := s.operatorName(r)
	log.Printf("[intranet] op=%s remote=%s %s", op, r.RemoteAddr, fmt.Sprintf(format, args...))
}

// intranetSessionsReady 是路由级前置:会话子系统(DB/注册表)未就绪时写 503。
func (s *Server) intranetSessionsReady(w http.ResponseWriter) bool {
	if s.sessStore == nil || s.sessReg == nil {
		writeErr(w, 503, "会话子系统未就绪(DB 未连接)")
		return false
	}
	return true
}

func pathID(r *http.Request, name string) (int64, error) {
	id, err := strconv.ParseInt(r.PathValue(name), 10, 64)
	if err != nil || id <= 0 {
		return 0, fmt.Errorf("非法 %s: %q", name, r.PathValue(name))
	}
	return id, nil
}

// sessionItem 是台账行的 Web 投影:不含 secret(连接密码/加密密钥不出 server)。
func sessionItem(rec *db.SessionRecord) map[string]any {
	item := map[string]any{
		"id": rec.ID, "kind": rec.Kind, "url": rec.URL, "lang": rec.Lang,
		"host_asset_id": rec.HostAssetID, "status": rec.Status,
		"last_beat": rec.LastBeat, "created_at": rec.CreatedAt,
		"created_by_task": rec.CreatedByTask, "created_by_intent": rec.CreatedByIntent,
	}
	// platform 在 secret JSON 里(探测指纹);解析失败只缺字段,不影响列表。
	var sec session.Secret
	if err := json.Unmarshal(rec.Secret, &sec); err == nil && sec.Platform != "" {
		item["platform"] = sec.Platform
	}
	if isLogicalSessionKind(rec.Kind) {
		var meta struct {
			Host     string `json:"host"`
			Port     int    `json:"port"`
			Username string `json:"username"`
			Method   string `json:"method"`
			Notes    string `json:"notes"`
		}
		if err := json.Unmarshal(rec.Secret, &meta); err == nil {
			if meta.Host != "" {
				item["host"] = meta.Host
			}
			if meta.Port > 0 {
				item["port"] = meta.Port
			}
			if meta.Username != "" {
				item["username"] = meta.Username
			}
			if meta.Method != "" {
				item["method"] = meta.Method
			}
			if meta.Notes != "" {
				item["notes"] = meta.Notes
			}
		}
	}
	return item
}

// GET /api/sessions?task_id= — 会话台账全量(含 dead,前端自行过滤);
// 传 task_id 时只留本任务创建的会话(与拓扑同口径),不传保持全局视图。
func (s *Server) intranetListSessions(w http.ResponseWriter, r *http.Request) {
	if !s.intranetSessionsReady(w) {
		return
	}
	taskID, ok := parseTaskIDQuery(w, r)
	if !ok {
		return
	}
	recs, err := s.sessStore.List(r.Context(), "")
	if err != nil {
		writeErr(w, 500, "会话台账读取失败: "+err.Error())
		return
	}
	if taskID > 0 {
		filtered := recs[:0]
		for _, rec := range recs {
			if rec.CreatedByTask == taskID {
				filtered = append(filtered, rec)
			}
		}
		recs = filtered
	}
	items := []map[string]any{}
	for _, rec := range recs {
		items = append(items, sessionItem(rec))
	}
	writeJSON(w, 200, map[string]any{"items": items})
}

// GET /api/sessions/{id} — 单条详情。
func (s *Server) intranetGetSession(w http.ResponseWriter, r *http.Request) {
	if !s.intranetSessionsReady(w) {
		return
	}
	id, err := pathID(r, "id")
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	rec, err := s.sessStore.Get(r.Context(), id)
	if err != nil {
		writeErr(w, 500, "会话读取失败: "+err.Error())
		return
	}
	if rec == nil {
		writeErr(w, 404, fmt.Sprintf("会话 %d 不存在", id))
		return
	}
	writeJSON(w, 200, sessionItem(rec))
}

// lookupLiveSession 取注册表活会话;查无/已死返回带语义错误(人工通道文案)。
func (s *Server) lookupLiveSession(id int64) (session.Session, error) {
	sess, ok := s.sessReg.Get(id)
	if !ok {
		return nil, fmt.Errorf("会话 %d 不在注册表(未登记/已删除/进程重启后恢复失败)", id)
	}
	return sess, nil
}

// POST /api/sessions/{id}/exec {command, timeout?} → {stdout,stderr,ms,timed_out}。
// 人工执行:审计日志必记(操作者/会话/命令/耗时/结果)。
func (s *Server) intranetExec(w http.ResponseWriter, r *http.Request) {
	if !s.intranetSessionsReady(w) {
		return
	}
	id, err := pathID(r, "id")
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	var a struct {
		Command string `json:"command"`
		Timeout int    `json:"timeout"`
	}
	if err := json.NewDecoder(r.Body).Decode(&a); err != nil {
		writeErr(w, 400, "请求体 JSON 解析失败: "+err.Error())
		return
	}
	a.Command = strings.TrimSpace(a.Command)
	if a.Command == "" {
		writeErr(w, 400, "command 必填")
		return
	}
	if a.Timeout <= 0 {
		a.Timeout = 15
	}
	if a.Timeout > 300 {
		a.Timeout = 300 // 人工通道上限,防页面挂死长命令
	}
	sess, err := s.lookupLiveSession(id)
	if err != nil {
		writeErr(w, 404, err.Error())
		return
	}
	start := time.Now()
	stdout, stderr, execErr := sess.Exec(r.Context(), a.Command, time.Duration(a.Timeout)*time.Second)
	ms := time.Since(start).Milliseconds()
	s.sessStore.Touch(r.Context(), id)
	// 驱动内部用 context.WithTimeout 实现超时,错误文本含 "deadline exceeded"。
	timedOut := execErr != nil && (errors.Is(r.Context().Err(), context.DeadlineExceeded) ||
		strings.Contains(execErr.Error(), "deadline exceeded"))
	if execErr != nil && !timedOut {
		s.auditIntranet(r, "exec session=%d cmd=%q ms=%d 失败: %v", id, a.Command, ms, execErr)
		writeErr(w, 502, "执行失败: "+execErr.Error())
		return
	}
	s.auditIntranet(r, "exec session=%d cmd=%q ms=%d timed_out=%v stdout=%dB",
		id, a.Command, ms, timedOut, len(stdout))
	out := map[string]any{
		"stdout": truncateOutput(stdout), "stderr": truncateOutput(stderr),
		"ms": ms, "timed_out": timedOut,
	}
	if timedOut {
		out["error"] = "执行超时: " + execErr.Error()
	}
	if len(stdout) > maxSessionToolOutput || len(stderr) > maxSessionToolOutput {
		out["truncated"] = true
	}
	writeJSON(w, 200, out)
}

// sessionProbeTimeout 是人工探活(Test 探针)的统一超时。
const sessionProbeTimeout = 10 * time.Second

// POST /api/sessions/{id}/probe — 人工触发探活:对会话执行无害 Test() 探针
// (10s 超时)。成功 → status=alive + 刷新 last_beat;失败 → 诚实标 dead
// (治理「靶场已停、台账仍显示存活」的假存活)。返回 {alive, ms, error?}。
func (s *Server) intranetProbeSession(w http.ResponseWriter, r *http.Request) {
	if !s.intranetSessionsReady(w) {
		return
	}
	id, err := pathID(r, "id")
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	sess, err := s.lookupLiveSession(id)
	if err != nil {
		writeErr(w, 404, err.Error())
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), sessionProbeTimeout)
	defer cancel()
	start := time.Now()
	probeErr := sess.Test(ctx)
	ms := time.Since(start).Milliseconds()
	if probeErr != nil {
		// 标 dead 用独立短 ctx:探活 ctx 可能已随超时取消,标死必须落库。
		dctx, dcancel := context.WithTimeout(context.Background(), 5*time.Second)
		uerr := s.sessStore.UpdateStatus(dctx, id, db.SessionDead)
		dcancel()
		if uerr != nil {
			writeErr(w, 500, "探活失败且状态落库失败: "+uerr.Error())
			return
		}
		s.auditIntranet(r, "probe session=%d ms=%d dead: %v", id, ms, probeErr)
		writeJSON(w, 200, map[string]any{"alive": false, "ms": ms, "error": probeErr.Error()})
		return
	}
	// 探活成功:状态归 alive(可从 dead 复活)并刷新心跳。
	dctx, dcancel := context.WithTimeout(context.Background(), 5*time.Second)
	uerr := s.sessStore.UpdateStatus(dctx, id, db.SessionAlive)
	dcancel()
	if uerr != nil {
		writeErr(w, 500, "状态落库失败: "+uerr.Error())
		return
	}
	s.sessStore.Touch(r.Context(), id)
	s.auditIntranet(r, "probe session=%d ms=%d alive", id, ms)
	writeJSON(w, 200, map[string]any{"alive": true, "ms": ms})
}

// shellQuote 复用 customtool.go 的同款实现(单引号包裹,' → '\'')。

type dirEntry struct {
	Name  string `json:"name"`
	IsDir bool   `json:"is_dir"`
	Size  int64  `json:"size"`
}

// parseLsLa 把 `ls -la` 输出解析为条目列表(纯函数,可测)。
// 跳过 total 行、. / ..、无法识别的行;symlink 的 "name -> target" 只留 name。
func parseLsLa(out string) []dirEntry {
	entries := []dirEntry{}
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimRight(line, "\r")
		if line == "" || strings.HasPrefix(line, "total ") {
			continue
		}
		fields := strings.Fields(line)
		// perms links owner group size mon day time/year name...
		if len(fields) < 9 {
			continue
		}
		perms := fields[0]
		if len(perms) != 10 || !strings.ContainsRune("-dlbcps", rune(perms[0])) {
			continue
		}
		size, err := strconv.ParseInt(fields[4], 10, 64)
		if err != nil {
			continue
		}
		name := strings.Join(fields[8:], " ")
		if i := strings.Index(name, " -> "); perms[0] == 'l' && i >= 0 {
			name = name[:i]
		}
		if name == "." || name == ".." || name == "" {
			continue
		}
		entries = append(entries, dirEntry{Name: name, IsDir: perms[0] == 'd', Size: size})
	}
	return entries
}

// POST /api/sessions/{id}/list {path} → {entries:[{name,is_dir,size}]}。
// 驱动无 ListDir 抽象,统一走 `ls -la` 经 Exec 解析(Windows 马会报驱动错误)。
func (s *Server) intranetListDir(w http.ResponseWriter, r *http.Request) {
	if !s.intranetSessionsReady(w) {
		return
	}
	id, err := pathID(r, "id")
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	var a struct {
		Path string `json:"path"`
	}
	if err := json.NewDecoder(r.Body).Decode(&a); err != nil {
		writeErr(w, 400, "请求体 JSON 解析失败: "+err.Error())
		return
	}
	a.Path = strings.TrimSpace(a.Path)
	if a.Path == "" {
		writeErr(w, 400, "path 必填")
		return
	}
	sess, err := s.lookupLiveSession(id)
	if err != nil {
		writeErr(w, 404, err.Error())
		return
	}
	stdout, _, err := sess.Exec(r.Context(), "ls -la "+shellQuote(a.Path), 15*time.Second)
	s.sessStore.Touch(r.Context(), id)
	if err != nil {
		writeErr(w, 502, "列目录失败: "+err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"entries": parseLsLa(stdout)})
}

// POST /api/sessions/{id}/read {path} → {content?|content_base64?, truncated}。
func (s *Server) intranetReadFile(w http.ResponseWriter, r *http.Request) {
	if !s.intranetSessionsReady(w) {
		return
	}
	id, err := pathID(r, "id")
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	var a struct {
		Path string `json:"path"`
	}
	if err := json.NewDecoder(r.Body).Decode(&a); err != nil {
		writeErr(w, 400, "请求体 JSON 解析失败: "+err.Error())
		return
	}
	a.Path = strings.TrimSpace(a.Path)
	if a.Path == "" {
		writeErr(w, 400, "path 必填")
		return
	}
	sess, err := s.lookupLiveSession(id)
	if err != nil {
		writeErr(w, 404, err.Error())
		return
	}
	data, err := sess.ReadFile(r.Context(), a.Path)
	s.sessStore.Touch(r.Context(), id)
	if err != nil {
		writeErr(w, 502, "读取失败: "+err.Error())
		return
	}
	s.auditIntranet(r, "read session=%d path=%q size=%dB", id, a.Path, len(data))
	out := map[string]any{"size": len(data)}
	truncated := false
	if len(data) > maxSessionToolOutput {
		data = data[:maxSessionToolOutput]
		truncated = true
	}
	if utf8.Valid(data) {
		out["content"] = string(data)
	} else {
		out["content_base64"] = base64.StdEncoding.EncodeToString(data)
	}
	if truncated {
		out["truncated"] = true
	}
	writeJSON(w, 200, out)
}

// POST /api/sessions/{id}/write {path, content_base64} → {ok, bytes}。
// 高危写操作:无论成败都记审计日志。
func (s *Server) intranetWriteFile(w http.ResponseWriter, r *http.Request) {
	if !s.intranetSessionsReady(w) {
		return
	}
	id, err := pathID(r, "id")
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	var a struct {
		Path          string `json:"path"`
		ContentBase64 string `json:"content_base64"`
	}
	if err := json.NewDecoder(r.Body).Decode(&a); err != nil {
		writeErr(w, 400, "请求体 JSON 解析失败: "+err.Error())
		return
	}
	a.Path = strings.TrimSpace(a.Path)
	if a.Path == "" {
		writeErr(w, 400, "path 必填")
		return
	}
	data, err := base64.StdEncoding.DecodeString(a.ContentBase64)
	if err != nil {
		writeErr(w, 400, "content_base64 解码失败: "+err.Error())
		return
	}
	sess, err := s.lookupLiveSession(id)
	if err != nil {
		writeErr(w, 404, err.Error())
		return
	}
	if err := sess.WriteFile(r.Context(), a.Path, data); err != nil {
		s.auditIntranet(r, "write session=%d path=%q bytes=%d 失败: %v", id, a.Path, len(data), err)
		writeErr(w, 502, "写入失败: "+err.Error())
		return
	}
	s.sessStore.Touch(r.Context(), id)
	s.auditIntranet(r, "write session=%d path=%q bytes=%d 成功", id, a.Path, len(data))
	writeJSON(w, 200, map[string]any{"ok": true, "bytes": len(data)})
}

// DELETE /api/sessions/{id} — 关闭并从注册表/DB 移除(幂等:已不存在也 ok)。
func (s *Server) intranetDeleteSession(w http.ResponseWriter, r *http.Request) {
	if !s.intranetSessionsReady(w) {
		return
	}
	id, err := pathID(r, "id")
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	inReg := s.sessReg.Remove(id) // Remove 内部关闭会话
	if err := s.sessStore.Delete(r.Context(), id); err != nil {
		writeErr(w, 500, "会话删除失败: "+err.Error())
		return
	}
	s.auditIntranet(r, "delete session=%d in_registry=%v", id, inReg)
	writeJSON(w, 200, map[string]any{"ok": true, "id": id, "was_live": inReg})
}

// GET /api/tunnels?task_id= 由 intranetListTunnels 实现（本刀已接线）。
// legacy stub:
// GET /api/tunnels?task_id= — 台账全量(含 stopped,全字段);
// 传 task_id 时只留本任务的隧道,不传保持全局视图(兼容旧前端)。
// 注意:deploy_params 含隧道 auth token(平台自造一次性令牌),仅 JWT 后可见。

// topoTunnel 是拓扑组装可选的隧道边。台账未就绪或查找失败时调用方传 nil。
type topoTunnel struct {
	ID           int64
	Kind         string
	Adapter      string
	ListenHost   string
	ListenPort   int
	TargetHost   string
	TargetPort   int
	ViaSessionID int64
	State        string
}

type topoSessionRef struct {
	ID       int64  `json:"id"`
	Kind     string `json:"kind"`
	URL      string `json:"url"`
	Lang     string `json:"lang,omitempty"`
	Status   string `json:"status"`
	Username string `json:"username,omitempty"`
	LastBeat string `json:"last_beat,omitempty"`
}

type topoFindingRef struct {
	ID        int64  `json:"id"`
	Name      string `json:"name"`
	VulnClass string `json:"vulnclass"`
	Severity  string `json:"severity"`
	Status    string `json:"status"`
	RouteKey  string `json:"route_key,omitempty"`
}

type topoCredRef struct {
	ID       int64  `json:"id"`
	Username string `json:"username"`
	CredType string `json:"cred_type"`
	Domain   string `json:"domain,omitempty"`
	Verified bool   `json:"verified"`
	Source   string `json:"source,omitempty"`
}

type topoRouteRef struct {
	RouteKey            string `json:"route_key"`
	Layer               string `json:"layer"`
	Status              string `json:"status"`
	ConsecutiveFailures int    `json:"consecutive_failures"`
}

type topoFactRef struct {
	ID       int64  `json:"id"`
	Summary  string `json:"summary"`
	Category string `json:"category,omitempty"`
	State    string `json:"state,omitempty"`
}

type topoSummary struct {
	TotalHosts         int      `json:"total_hosts"`
	ControlledHosts    int      `json:"controlled_hosts"`
	ControlledSessions int      `json:"controlled_sessions"`
	ControlledRCE      int      `json:"controlled_rce"`
	ControlledCreds    int      `json:"controlled_creds"`
	AliveSessions      int      `json:"alive_sessions"`
	AliveTunnels       int      `json:"alive_tunnels"`
	Segments           int      `json:"segments"`
	MultiNicBridges    int      `json:"multi_nic_bridges"`
	BlockedNodes       int      `json:"blocked_nodes"`
	CrownJewels        int      `json:"crown_jewels"`
	ADDomains          []string `json:"ad_domains,omitempty"`
}

type topoNode struct {
	ID               string           `json:"id"` // asset-<id> | sess-<sessionID> | pf-<id> | platform
	IP               string           `json:"ip"`
	Hostname         string           `json:"hostname,omitempty"`
	Segment          string           `json:"segment"`
	HasSession       bool             `json:"has_session"`
	AliveSessions    int              `json:"alive_sessions"`
	Services         []map[string]any `json:"services"`
	IsCallback       bool             `json:"is_callback"`
	ControlStatus    string           `json:"control_status,omitempty"`
	ControlSummary   string           `json:"control_summary,omitempty"`
	ControlLevel     string           `json:"control_level,omitempty"`
	ControlMethod    string           `json:"control_method,omitempty"`
	DeviceType       string           `json:"device_type,omitempty"`
	DeviceRole       string           `json:"device_role,omitempty"`
	OSFamily         string           `json:"os_family,omitempty"`
	OSVersion        string           `json:"os_version,omitempty"`
	NICIPs           []string         `json:"nic_ips,omitempty"`
	ExtraSegments    []string         `json:"extra_segments,omitempty"`
	IsBridge         bool             `json:"is_bridge,omitempty"`
	ADDomain         string           `json:"ad_domain,omitempty"`
	ADRole           string           `json:"ad_role,omitempty"`
	CrownJewel       bool             `json:"crown_jewel,omitempty"`
	CrownJewelNote   string           `json:"crown_jewel_note,omitempty"`
	HealthFlag       string           `json:"health_flag,omitempty"`
	HealthNote       string           `json:"health_note,omitempty"`
	Technologies     []string         `json:"technologies,omitempty"`
	FactCount        int              `json:"fact_count,omitempty"`
	Facts            []topoFactRef    `json:"facts,omitempty"`
	HopDepth         int              `json:"hop_depth,omitempty"`
	FindingsCount    int              `json:"findings_count,omitempty"`
	CriticalCount    int              `json:"critical_count,omitempty"`
	CredentialsCount int              `json:"credentials_count,omitempty"`
	Sessions         []topoSessionRef `json:"sessions,omitempty"`
	Findings         []topoFindingRef `json:"findings,omitempty"`
	Credentials      []topoCredRef    `json:"credentials,omitempty"`
	Routes           []topoRouteRef   `json:"routes,omitempty"`
}

type topoEdge struct {
	ID            int64  `json:"id"`
	Kind          string `json:"kind"`
	From          string `json:"from"`
	To            string `json:"to"`
	State         string `json:"state"`
	Label         string `json:"label,omitempty"`
	Protocol      string `json:"protocol,omitempty"`
	BlockedReason string `json:"blocked_reason,omitempty"`
	TunnelID      int64  `json:"tunnel_id,omitempty"`
}

type topoSegment struct {
	Name            string `json:"name"`
	ColorKey        string `json:"color_key"`
	Role            string `json:"role,omitempty"`
	MinHop          int    `json:"min_hop"`
	HostCount       int    `json:"host_count"`
	ControlledCount int    `json:"controlled_count"`
	ADDomain        string `json:"ad_domain,omitempty"`
}

func segmentOf(ip, cSegment string) string {
	if cSegment != "" {
		return cSegment
	}
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return ""
	}
	if v4 := parsed.To4(); v4 != nil {
		return (&net.IPNet{IP: v4.Mask(net.CIDRMask(24, 32)), Mask: net.CIDRMask(24, 32)}).String()
	}
	return (&net.IPNet{IP: parsed.Mask(net.CIDRMask(48, 128)), Mask: net.CIDRMask(48, 128)}).String()
}

// buildTopology 纯组装:ip 资产 + 会话主机去重为 nodes。tunnels 为追加边，不得丢掉资产或会话。
func buildTopology(assets []*db.Asset, recs []*db.SessionRecord, tunnels []topoTunnel, callbackHost string) map[string]any {
	nodes := map[string]*topoNode{}
	for _, a := range assets {
		if a == nil || a.IP == "" {
			continue
		}
		n := nodes[a.IP]
		if n == nil {
			n = &topoNode{ID: fmt.Sprintf("asset-%d", a.ID), IP: a.IP, Services: []map[string]any{}}
			nodes[a.IP] = n
		}
		for _, p := range a.OpenPorts {
			if port, ok := p["port"].(float64); ok && port > 0 {
				svc := map[string]any{"port": int(port)}
				if s, ok := p["service"].(string); ok && s != "" {
					svc["service"] = s
				}
				n.Services = append(n.Services, svc)
			}
		}
	}
	assetIP := map[int64]string{}
	for _, a := range assets {
		if a != nil && a.IP != "" {
			assetIP[a.ID] = a.IP
		}
	}
	sessionHost := map[int64]string{}
	for _, rec := range recs {
		host := sessionRecordHost(rec)
		ip := assetIP[rec.HostAssetID]
		if ip == "" {
			ip = host
		}
		if ip == "" {
			continue
		}
		sessionHost[rec.ID] = ip
		n := nodes[ip]
		if n == nil {
			n = &topoNode{ID: fmt.Sprintf("sess-%d", rec.ID), IP: ip, Services: []map[string]any{}}
			nodes[ip] = n
		}
		n.HasSession = true
		if rec.Status == db.SessionAlive {
			n.AliveSessions++
		}
	}
	nodeIDByIP := map[string]string{}
	for ip, n := range nodes {
		nodeIDByIP[ip] = n.ID
	}
	edges := []topoEdge{}
	for _, t := range tunnels {
		to := ""
		if t.Kind == "portfwd" && t.TargetHost != "" {
			if id, ok := nodeIDByIP[t.TargetHost]; ok {
				to = id
			} else {
				addr := net.JoinHostPort(t.TargetHost, strconv.Itoa(t.TargetPort))
				n := nodes[addr]
				if n == nil {
					n = &topoNode{ID: fmt.Sprintf("pf-%d", t.ID), IP: addr, Services: []map[string]any{}}
					nodes[addr] = n
					nodeIDByIP[addr] = n.ID
				}
				to = n.ID
			}
		} else if h := sessionHost[t.ViaSessionID]; h != "" {
			to = nodeIDByIP[h]
		}
		if to == "" {
			continue
		}
		edges = append(edges, topoEdge{ID: t.ID, Kind: t.Kind, From: "platform", To: to, State: t.State})
	}
	nodeList := make([]*topoNode, 0, len(nodes))
	segSet := map[string]bool{}
	for _, n := range nodes {
		n.Segment = segmentOf(n.IP, assetCSegment(assets, n.IP))
		if callbackHost != "" && n.IP == callbackHost {
			n.IsCallback = true
		}
		if n.Segment != "" {
			segSet[n.Segment] = true
		}
		nodeList = append(nodeList, n)
	}
	sort.Slice(nodeList, func(i, j int) bool { return nodeList[i].IP < nodeList[j].IP })
	if len(edges) > 0 {
		ip := callbackHost
		if ip == "" {
			ip = "平台自身"
		}
		nodeList = append(nodeList, &topoNode{ID: "platform", IP: ip, IsCallback: true, Services: []map[string]any{}})
	}
	segs := make([]string, 0, len(segSet))
	for s := range segSet {
		segs = append(segs, s)
	}
	sort.Strings(segs)
	segList := make([]topoSegment, 0, len(segs))
	for i, name := range segs {
		segList = append(segList, topoSegment{Name: name, ColorKey: fmt.Sprintf("seg-%d", i)})
	}
	return map[string]any{"nodes": nodeList, "edges": edges, "segments": segList}
}

func assetCSegment(assets []*db.Asset, ip string) string {
	for _, a := range assets {
		if a != nil && a.IP == ip {
			return a.CSegment
		}
	}
	return ""
}

func parseTaskIDQuery(w http.ResponseWriter, r *http.Request) (int64, bool) {
	v := strings.TrimSpace(r.URL.Query().Get("task_id"))
	if v == "" {
		return 0, true
	}
	id, err := strconv.ParseInt(v, 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, 400, "非法 task_id: "+v)
		return 0, false
	}
	return id, true
}

func filterSessionsByTask(recs []*db.SessionRecord, taskID int64) []*db.SessionRecord {
	if taskID <= 0 {
		return recs
	}
	filtered := recs[:0]
	for _, rec := range recs {
		if rec.CreatedByTask == taskID {
			filtered = append(filtered, rec)
		}
	}
	return filtered
}

// GET /api/intranet/topology?task_id= — 纯组装,只读。先画资产 + 会话。
func (s *Server) intranetTopology(w http.ResponseWriter, r *http.Request) {
	if s.m == nil || s.m.pg == nil || s.sessStore == nil {
		writeErr(w, 503, "拓扑数据未就绪(DB 未连接)")
		return
	}
	taskID, ok := parseTaskIDQuery(w, r)
	if !ok {
		return
	}
	var assets []*db.Asset
	var err error
	if taskID > 0 {
		assets, err = s.m.pg.Assets().QueryByTask(taskID, "ip", 5000, 0)
	} else {
		assets, err = s.m.pg.Assets().QueryByType("ip", 5000, 0)
	}
	if err != nil {
		writeErr(w, 500, "资产读取失败: "+err.Error())
		return
	}
	var allAssets []*db.Asset
	if taskID > 0 {
		allAssets, err = s.m.pg.Assets().QueryByTask(taskID, "", 5000, 0)
		if err != nil {
			allAssets = assets
		}
	} else {
		allAssets = assets
	}
	recs, err := s.sessStore.List(r.Context(), "")
	if err != nil {
		writeErr(w, 500, "会话台账读取失败: "+err.Error())
		return
	}
	recs = filterSessionsByTask(recs, taskID)

	var lister tunnelLiveLister
	switch {
	case s.tunnelLive != nil:
		lister = s.tunnelLive
	case s.tunnels != nil && s.tunnels.store != nil:
		lister = s.tunnels.store
	case s.m != nil && s.m.pg != nil:
		lister = db.NewTunnelStore(s.m.pg)
	}
	tuns := collectTopoTunnels(r.Context(), lister, taskID)

	var findings []*db.DBFinding
	var creds []*db.CredentialRecord
	var routes []*db.RouteHealth
	var expNodes []*db.Node
	if taskID > 0 {
		if fs, _, ferr := s.m.pg.ListFindingsPage(db.FindingFilter{TaskID: strconv.FormatInt(taskID, 10)}, 1, 500); ferr == nil {
			findings = fs
		}
		if s.credStore != nil {
			if cl, cerr := s.credStore.ListByTask(r.Context(), taskID); cerr == nil {
				creds = cl.Items
			}
		}
		if rs, rerr := s.m.pg.Assets().ListRouteHealth(taskID); rerr == nil {
			routes = rs
		}
		if taskRow, terr := s.m.pg.GetTask(taskID); terr == nil && taskRow != nil && taskRow.ExplorationID > 0 {
			if ns, nerr := s.m.pg.Exploration(taskRow.ExplorationID).Nodes(2000); nerr == nil {
				expNodes = ns
			}
		}
	}

	writeJSON(w, 200, buildRichTopology(topoBuildInput{
		IPAssets:     assets,
		AllAssets:    allAssets,
		Sessions:     recs,
		Tunnels:      tuns,
		Findings:     findings,
		Credentials:  creds,
		Routes:       routes,
		Nodes:        expNodes,
		CallbackHost: callbackHostForTopo(),
		TaskScoped:   taskID > 0,
	}))
}

type topoBuildInput struct {
	IPAssets     []*db.Asset
	AllAssets    []*db.Asset
	Sessions     []*db.SessionRecord
	Tunnels      []topoTunnel
	Findings     []*db.DBFinding
	Credentials  []*db.CredentialRecord
	Routes       []*db.RouteHealth
	Nodes        []*db.Node
	CallbackHost string
	TaskScoped   bool
}

var reTopoIPv4 = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)

func validTopoIPv4(s string) bool {
	s = strings.TrimSpace(s)
	ip := net.ParseIP(s)
	if ip == nil {
		return false
	}
	v4 := ip.To4()
	if v4 == nil {
		return true
	}
	return s != "0.0.0.0" && s != "255.255.255.255" && !ip.IsLoopback()
}

func extractTopoIPv4s(text, excludeIP string) []string {
	if text == "" {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	for _, m := range reTopoIPv4.FindAllString(text, -1) {
		if m == excludeIP || !validTopoIPv4(m) || seen[m] {
			continue
		}
		seen[m] = true
		out = append(out, m)
	}
	return out
}

func extractHostFromRouteKey(rk string) string {
	rk = strings.TrimSpace(rk)
	if rk == "" {
		return ""
	}
	if sp := strings.IndexByte(rk, ' '); sp > 0 && strings.EqualFold(rk[:sp], rk[:sp]) {
		method := strings.ToUpper(rk[:sp])
		switch method {
		case "GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS":
			rest := strings.TrimSpace(rk[sp+1:])
			if slash := strings.IndexByte(rest, '/'); slash >= 0 {
				rest = rest[:slash]
			}
			if h, _, err := net.SplitHostPort(rest); err == nil {
				return strings.ToLower(strings.TrimSpace(h))
			}
			return strings.ToLower(strings.TrimSpace(rest))
		}
	}
	if u, err := url.Parse(rk); err == nil && u.Hostname() != "" {
		return strings.ToLower(strings.TrimSpace(u.Hostname()))
	}
	if h, _, err := net.SplitHostPort(rk); err == nil {
		return strings.ToLower(strings.TrimSpace(h))
	}
	return ""
}

func sessionMetaUsername(rec *db.SessionRecord) string {
	if rec == nil || len(rec.Secret) == 0 {
		return ""
	}
	var meta struct {
		Username string `json:"username"`
		Notes    string `json:"notes"`
	}
	if json.Unmarshal(rec.Secret, &meta) == nil {
		return strings.TrimSpace(meta.Username)
	}
	return ""
}

func appendUniqueTopoService(n *topoNode, port int, svcName string) {
	if n == nil || port <= 0 {
		return
	}
	svcName = strings.TrimSpace(svcName)
	for _, existing := range n.Services {
		if ep, ok := existing["port"].(int); ok && ep == port {
			if svcName != "" {
				if es, _ := existing["service"].(string); es == "" {
					existing["service"] = svcName
				}
			}
			return
		}
	}
	svc := map[string]any{"port": port}
	if svcName != "" {
		svc["service"] = svcName
	}
	n.Services = append(n.Services, svc)
}

func isCompromiseFinding(f *db.DBFinding) (isRCE bool, level string) {
	if f == nil {
		return false, ""
	}
	blob := strings.ToLower(strings.Join([]string{f.VulnClass, f.Name, f.Summary, f.Evidence}, " "))
	for _, kw := range []string{"domain admin", "domain-compromise", "全域沦陷", "ntds", "krbtgt", "(da)", "域管"} {
		if strings.Contains(blob, kw) {
			return true, "domain_admin"
		}
	}
	if strings.Contains(blob, "nt authority\\system") || strings.Contains(blob, "system 权限") || strings.Contains(blob, "以 system") {
		level = "system"
	} else if strings.Contains(blob, "root 权限") || strings.Contains(blob, "root 立足") || strings.Contains(blob, "sudo 权限") || strings.Contains(blob, "完全控制") {
		level = "root"
	}
	if strings.EqualFold(f.Severity, db.SeverityCritical) {
		return true, level
	}
	for _, kw := range []string{"rce", "命令执行", "xp_cmdshell", "webshell", "公钥注入", "写入 ssh 公钥", "getshell", "完全控制", "remote code execution", "weak-credential"} {
		if strings.Contains(blob, kw) {
			return true, level
		}
	}
	return false, ""
}

func inferSessionLevel(rec *db.SessionRecord) string {
	if rec == nil {
		return ""
	}
	user := strings.ToLower(sessionMetaUsername(rec))
	if user == "root" {
		return "root"
	}
	if user == "system" || user == "nt authority\\system" {
		return "system"
	}
	if user == "administrator" || user == "dbadmin" {
		return "admin"
	}
	if strings.Contains(strings.ToLower(rec.URL), "root@") {
		return "root"
	}
	if user != "" {
		return "user"
	}
	return ""
}

func tunnelEdgeLabel(t topoTunnel) string {
	kind := strings.ToLower(strings.TrimSpace(t.Kind))
	switch kind {
	case "portfwd":
		if t.ListenPort > 0 && t.TargetPort > 0 {
			return fmt.Sprintf("转发 :%d→:%d", t.ListenPort, t.TargetPort)
		}
		if t.TargetPort > 0 {
			return fmt.Sprintf("转发 :%d", t.TargetPort)
		}
		return "端口转发"
	case "socks":
		if t.ListenPort > 0 {
			return fmt.Sprintf("SOCKS5 :%d", t.ListenPort)
		}
		return "SOCKS5"
	default:
		if t.ListenPort > 0 {
			return fmt.Sprintf("%s :%d", t.Kind, t.ListenPort)
		}
		return t.Kind
	}
}

func parseTunnelTargetNet(target string) *net.IPNet {
	target = strings.TrimSpace(target)
	if target == "" {
		return nil
	}
	if _, ipnet, err := net.ParseCIDR(target); err == nil {
		return ipnet
	}
	if ip := net.ParseIP(target); ip != nil {
		mask := net.CIDRMask(32, 32)
		if ip.To4() == nil {
			mask = net.CIDRMask(128, 128)
		}
		return &net.IPNet{IP: ip, Mask: mask}
	}
	return nil
}

func controlStatusRank(status string) int {
	switch status {
	case "platform":
		return 6
	case "controlled_session":
		return 5
	case "controlled_rce":
		return 4
	case "controlled_cred":
		return 3
	case "discovered":
		return 2
	case "unreachable":
		return 1
	default:
		return 0
	}
}

func betterEdgeState(a, b string) string {
	rank := func(s string) int {
		switch s {
		case db.TunnelAlive, "healthy":
			return 4
		case "discovered":
			return 3
		case "degraded":
			return 2
		case db.TunnelStopped, "error", "dead":
			return 1
		default:
			return 0
		}
	}
	if rank(b) > rank(a) {
		return b
	}
	return a
}

// buildRichTopology assembles the full task-level multi-hop topology and controlled-device classification.
func buildRichTopology(in topoBuildInput) map[string]any {
	nodes := map[string]*topoNode{}
	assetIP := map[int64]string{}
	assetObj := map[int64]*db.Asset{}
	cSegs := map[string]string{}

	ensureNode := func(ip, preferredID string) *topoNode {
		ip = strings.TrimSpace(ip)
		if ip == "" {
			return nil
		}
		if n, ok := nodes[ip]; ok {
			return n
		}
		n := &topoNode{ID: preferredID, IP: ip, Services: []map[string]any{}}
		nodes[ip] = n
		return n
	}

	evMap := map[string]*hostEnrichEvidence{}
	seenAssets := map[int64]bool{}

	ingestAsset := func(a *db.Asset) {
		if a == nil {
			return
		}
		assetObj[a.ID] = a
		if a.IP != "" {
			assetIP[a.ID] = a.IP
			if a.CSegment != "" && cSegs[a.IP] == "" {
				cSegs[a.IP] = a.CSegment
			}
			n := ensureNode(a.IP, fmt.Sprintf("asset-%d", a.ID))
			if n != nil {
				if n.Hostname == "" {
					if a.Domain != "" && net.ParseIP(a.Domain) == nil {
						n.Hostname = a.Domain
					} else {
						for _, bd := range a.BoundDomains {
							if bd != "" && bd != a.IP && net.ParseIP(bd) == nil {
								n.Hostname = bd
								break
							}
						}
					}
				}
				if a.Port != nil && *a.Port > 0 {
					svcName := a.ServiceName
					if svcName == "" {
						svcName = a.ServiceType
					}
					appendUniqueTopoService(n, *a.Port, svcName)
				}
				for _, p := range a.OpenPorts {
					if port, ok := p["port"].(float64); ok && port > 0 {
						s, _ := p["service"].(string)
						appendUniqueTopoService(n, int(port), s)
					}
				}
			}
			if !seenAssets[a.ID] {
				seenAssets[a.ID] = true
				ingestAssetMetadata(evMap, assetIP, nodes, a)
			}
		}
	}

	for _, a := range in.IPAssets {
		ingestAsset(a)
	}
	for _, a := range in.AllAssets {
		ingestAsset(a)
	}

	// Merge sessions (only public metadata; never expose passwords/secrets).
	sessionHost := map[int64]string{}
	for _, rec := range in.Sessions {
		if rec == nil {
			continue
		}
		host := sessionRecordHost(rec)
		ip := assetIP[rec.HostAssetID]
		if ip == "" {
			ip = host
		}
		if ip == "" {
			continue
		}
		sessionHost[rec.ID] = ip
		n := ensureNode(ip, fmt.Sprintf("sess-%d", rec.ID))
		if n == nil {
			continue
		}
		n.HasSession = true
		if rec.Status == db.SessionAlive {
			n.AliveSessions++
		}
		var meta logicalSessionSecret
		if len(rec.Secret) > 0 {
			_ = json.Unmarshal(rec.Secret, &meta)
		}
		ev := ensureEvidence(evMap, ip)
		if meta.Notes != "" {
			ev.sessionNotes = append(ev.sessionNotes, meta.Notes)
		}
		if meta.Method != "" {
			ev.sessionNotes = append(ev.sessionNotes, meta.Method)
		}
		if meta.OS != "" && ev.explicitOS == "" {
			ev.explicitOS = meta.OS
		}
		if meta.DeviceType != "" && ev.explicitDeviceType == "" {
			ev.explicitDeviceType = strings.ToLower(meta.DeviceType)
		}
		if meta.Hostname != "" && n.Hostname == "" {
			n.Hostname = meta.Hostname
		}
		if meta.Privilege != "" && ev.explicitPrivilege == "" {
			ev.explicitPrivilege = strings.ToLower(meta.Privilege)
		}
		if meta.ControlMethod != "" && ev.explicitCtrlMethod == "" {
			ev.explicitCtrlMethod = meta.ControlMethod
		}
		n.Sessions = append(n.Sessions, topoSessionRef{
			ID:       rec.ID,
			Kind:     rec.Kind,
			URL:      rec.URL,
			Lang:     rec.Lang,
			Status:   rec.Status,
			Username: sessionMetaUsername(rec),
			LastBeat: rec.LastBeat.UTC().Format(time.RFC3339),
		})
	}

	// Attach findings and remember co-anchored finding IPs for lateral inference.
	var coAnchoredSets [][]string
	for _, f := range in.Findings {
		if f == nil {
			continue
		}
		if f.Status == db.FindingFalsePositive || f.Status == db.FindingIgnored || f.Status == db.FindingDuplicate {
			continue
		}
		matchedIPs := map[string]bool{}
		for _, aid := range f.AssetIDs {
			if ip := assetIP[aid]; ip != "" {
				matchedIPs[ip] = true
			}
		}
		if len(matchedIPs) == 0 {
			if rh := extractHostFromRouteKey(f.RouteKey); rh != "" && validTopoIPv4(rh) {
				matchedIPs[rh] = true
			}
		}
		if len(matchedIPs) == 0 {
			for _, ip := range extractTopoIPv4s(f.Name+" "+f.Summary, in.CallbackHost) {
				matchedIPs[ip] = true
			}
		}
		if len(matchedIPs) == 0 {
			continue
		}
		fName := strings.TrimSpace(f.Name)
		if fName == "" {
			fName = f.VulnClass
		}
		fRef := topoFindingRef{
			ID:        f.ID,
			Name:      fName,
			VulnClass: f.VulnClass,
			Severity:  f.Severity,
			Status:    f.Status,
			RouteKey:  f.RouteKey,
		}
		var group []string
		for ip := range matchedIPs {
			n := nodes[ip]
			if n == nil {
				n = ensureNode(ip, "host-"+ip)
			}
			if n == nil {
				continue
			}
			ev := ensureEvidence(evMap, ip)
			ev.findingBlobs = append(ev.findingBlobs, fName+" "+f.VulnClass+" "+f.Summary)
			n.Findings = append(n.Findings, fRef)
			n.FindingsCount++
			if strings.EqualFold(f.Severity, db.SeverityCritical) {
				n.CriticalCount++
			}
			group = append(group, ip)
		}
		if len(group) > 1 {
			sort.Strings(group)
			coAnchoredSets = append(coAnchoredSets, group)
		}
	}

	// Attach credentials (strictly redacted metadata).
	for _, c := range in.Credentials {
		if c == nil {
			continue
		}
		matchedIPs := map[string]bool{}
		if c.HostAssetID > 0 {
			if ip := assetIP[c.HostAssetID]; ip != "" {
				matchedIPs[ip] = true
			}
		}
		if len(matchedIPs) == 0 {
			for _, ip := range extractTopoIPv4s(c.Source, in.CallbackHost) {
				matchedIPs[ip] = true
			}
		}
		credRef := topoCredRef{
			ID:       c.ID,
			Username: c.Username,
			CredType: c.CredType,
			Domain:   c.Domain,
			Verified: c.Verified,
			Source:   c.Source,
		}
		for ip := range matchedIPs {
			if n := nodes[ip]; n != nil {
				n.Credentials = append(n.Credentials, credRef)
				n.CredentialsCount++
			}
		}
	}

	// Attach route health records by destination IP/host.
	for _, r := range in.Routes {
		if r == nil {
			continue
		}
		dst := strings.TrimSpace(r.DstHost)
		if n := nodes[dst]; n != nil {
			n.Routes = append(n.Routes, topoRouteRef{
				RouteKey:            r.RouteKey,
				Layer:               r.Layer,
				Status:              r.Status,
				ConsecutiveFailures: r.ConsecutiveFailures,
			})
		}
	}

	// Ingest exploration facts/goals and merge high-confidence multi-NIC dual-homed hosts.
	ingestExplorationNodes(evMap, nodes, assetIP, in.Nodes, in.CallbackHost)
	ipAlias := mergeMultiNICHosts(nodes, evMap, assetIP, sessionHost, cSegs)
	for i := range coAnchoredSets {
		dedup := map[string]bool{}
		var remapped []string
		for _, ip := range coAnchoredSets[i] {
			if mapped := ipAlias[ip]; mapped != "" {
				ip = mapped
			}
			if !dedup[ip] {
				dedup[ip] = true
				remapped = append(remapped, ip)
			}
		}
		sort.Strings(remapped)
		coAnchoredSets[i] = remapped
	}

	// Classify controlled status, OS, device type, control method & segments per node.
	segSet := map[string]bool{}
	for _, n := range nodes {
		n.Segment = segmentOf(n.IP, cSegs[n.IP])
		if n.Segment != "" {
			segSet[n.Segment] = true
		}
		sort.Slice(n.Services, func(i, j int) bool {
			pi, _ := n.Services[i]["port"].(int)
			pj, _ := n.Services[j]["port"].(int)
			return pi < pj
		})
		ev := evMap[n.IP]
		if ev != nil {
			if len(ev.technologies) > 0 {
				n.Technologies = ev.technologies
			}
			if len(ev.facts) > 0 {
				n.FactCount = len(ev.facts)
				if len(ev.facts) > 8 {
					n.Facts = ev.facts[:8]
				} else {
					n.Facts = ev.facts
				}
			}
			if len(ev.nicIPs) > 0 {
				sort.Strings(ev.nicIPs)
				n.NICIPs = ev.nicIPs
				extSegs := map[string]bool{}
				for _, nic := range n.NICIPs {
					if s := segmentOf(nic, cSegs[nic]); s != "" && s != n.Segment {
						extSegs[s] = true
						segSet[s] = true
					}
				}
				for s := range extSegs {
					n.ExtraSegments = append(n.ExtraSegments, s)
				}
				sort.Strings(n.ExtraSegments)
				if len(n.ExtraSegments) > 0 {
					n.IsBridge = true
				}
			}
			if ev.crownJewel {
				n.CrownJewel = true
				n.CrownJewelNote = ev.crownJewelNote
			}
			if ev.healthFlag != "" {
				n.HealthFlag = ev.healthFlag
				n.HealthNote = ev.healthNote
			}
		}

		if in.CallbackHost != "" && n.IP == in.CallbackHost {
			n.IsCallback = true
			n.ControlStatus = "platform"
			n.ControlSummary = "回连/控制平台"
			n.DeviceType = "platform"
			n.DeviceRole = "攻击控制平台"
			n.ControlMethod = "C2 / 代理调度中心"
			continue
		}
		if n.AliveSessions > 0 {
			n.ControlStatus = "controlled_session"
			kinds := map[string]bool{}
			bestLevel := ""
			if ev != nil && ev.explicitPrivilege != "" {
				bestLevel = ev.explicitPrivilege
			}
			for _, sref := range n.Sessions {
				if sref.Status == db.SessionAlive {
					kinds[sref.Kind] = true
				}
			}
			for _, rec := range in.Sessions {
				if rec != nil && rec.Status == db.SessionAlive && sessionHost[rec.ID] == n.IP {
					lvl := inferSessionLevel(rec)
					if lvl == "root" || lvl == "system" || (bestLevel == "" && lvl != "") {
						bestLevel = lvl
					}
				}
			}
			var kList []string
			for k := range kinds {
				kList = append(kList, k)
			}
			sort.Strings(kList)
			n.ControlLevel = bestLevel
			n.ControlSummary = fmt.Sprintf("存活会话 %d (%s)", n.AliveSessions, strings.Join(kList, "/"))
		} else {
			var rceName, rceLevel string
			for _, f := range in.Findings {
				if f == nil || f.Status == db.FindingFalsePositive || f.Status == db.FindingIgnored || f.Status == db.FindingDuplicate {
					continue
				}
				attached := false
				for _, nf := range n.Findings {
					if nf.ID == f.ID {
						attached = true
						break
					}
				}
				if !attached {
					continue
				}
				if isRCE, lvl := isCompromiseFinding(f); isRCE {
					if rceName == "" || lvl == "domain_admin" {
						rceName = strings.TrimSpace(f.Name)
						if rceName == "" {
							rceName = f.VulnClass
						}
					}
					if lvl == "domain_admin" || (rceLevel == "" && lvl != "") {
						rceLevel = lvl
					}
				}
			}
			if rceName != "" {
				n.ControlStatus = "controlled_rce"
				n.ControlLevel = rceLevel
				n.ControlSummary = rceName
			} else {
				var verCred *topoCredRef
				for i := range n.Credentials {
					if n.Credentials[i].Verified {
						verCred = &n.Credentials[i]
						break
					}
				}
				if verCred != nil {
					n.ControlStatus = "controlled_cred"
					u := verCred.Username
					if verCred.Domain != "" {
						u = verCred.Domain + "\\" + u
					}
					n.ControlSummary = "已验证凭据: " + u
				} else if len(n.Services) == 0 && len(n.Findings) == 0 && !n.HasSession && len(n.Routes) > 0 {
					allBad := true
					for _, rt := range n.Routes {
						if rt.Status == "healthy" {
							allBad = false
							break
						}
					}
					if allBad {
						n.ControlStatus = "unreachable"
						n.ControlSummary = "路由不可达 / 已下线"
					} else {
						n.ControlStatus = "discovered"
					}
				} else {
					n.ControlStatus = "discovered"
				}
			}
		}

		// Populate degraded health flag from failing routes if not already marked blocked/offline.
		if n.HealthFlag == "" && len(n.Routes) > 0 {
			for _, rt := range n.Routes {
				if rt.Status != "healthy" && rt.ConsecutiveFailures > 0 {
					n.HealthFlag = "degraded"
					n.HealthNote = fmt.Sprintf("连续失败 %d 次 (%s)", rt.ConsecutiveFailures, rt.RouteKey)
					break
				}
			}
		}
		if n.ControlStatus == "unreachable" && n.HealthFlag == "" {
			n.HealthFlag = "blocked"
			n.HealthNote = n.ControlSummary
		}

		osFam, osVer := inferOS(n, ev)
		n.OSFamily = osFam
		n.OSVersion = osVer
		devType, devRole := inferDeviceTypeAndRole(n, ev, osFam, osVer)
		n.DeviceType = devType
		n.DeviceRole = devRole
		n.ControlMethod = inferControlMethod(n, ev, in.Findings)
		n.ADDomain, n.ADRole = inferADDomainAndRole(n, ev, osFam)
	}

	// Build multi-hop edges.
	nodeIDByIP := map[string]string{}
	ipByNodeID := map[string]string{}
	nodeByID := map[string]*topoNode{}
	for ip, n := range nodes {
		nodeIDByIP[ip] = n.ID
		ipByNodeID[n.ID] = ip
		nodeByID[n.ID] = n
	}
	for aliasIP, canonIP := range ipAlias {
		if aliasIP != canonIP && nodeIDByIP[canonIP] != "" {
			nodeIDByIP[aliasIP] = nodeIDByIP[canonIP]
		}
	}

	type edgeKey struct{ from, to string }
	edgeMap := map[edgeKey]topoEdge{}
	edgeOrder := []edgeKey{}
	nextSynthID := int64(-1)
	addEdge := func(from, to, kind, state, label string, tunnelID int64) {
		if from == "" || to == "" || from == to {
			return
		}
		k := edgeKey{from: from, to: to}
		if ex, ok := edgeMap[k]; ok {
			ex.State = betterEdgeState(ex.State, state)
			if label != "" && !strings.Contains(ex.Label, label) {
				if ex.Label == "" {
					ex.Label = label
				} else if ex.Kind == kind || kind == "pivot" || kind == "portfwd" {
					ex.Label = ex.Label + " / " + label
				}
			}
			if kind == "pivot" {
				ex.Kind = kind
			}
			if ex.TunnelID == 0 && tunnelID > 0 {
				ex.TunnelID = tunnelID
			}
			edgeMap[k] = ex
			return
		}
		id := tunnelID
		if id <= 0 {
			id = nextSynthID
			nextSynthID--
		}
		edgeMap[k] = topoEdge{ID: id, Kind: kind, From: from, To: to, State: state, Label: label, TunnelID: tunnelID}
		edgeOrder = append(edgeOrder, k)
	}

	hasIncoming := map[string]bool{}
	markReached := func(toNodeID string) {
		if toNodeID != "" && toNodeID != "platform" {
			hasIncoming[toNodeID] = true
		}
	}

	// Sort tunnels deterministically by ID.
	sortedTunnels := append([]topoTunnel(nil), in.Tunnels...)
	sort.Slice(sortedTunnels, func(i, j int) bool { return sortedTunnels[i].ID < sortedTunnels[j].ID })

	aliveTunnels := 0
	for _, t := range sortedTunnels {
		if t.State == db.TunnelAlive {
			aliveTunnels++
		}
		jumpIP := sessionHost[t.ViaSessionID]
		jumpID := nodeIDByIP[jumpIP]
		if t.Kind == "portfwd" && t.TargetHost != "" {
			toID := nodeIDByIP[t.TargetHost]
			if toID == "" {
				addr := net.JoinHostPort(t.TargetHost, strconv.Itoa(t.TargetPort))
				pf := ensureNode(addr, fmt.Sprintf("pf-%d", t.ID))
				if pf != nil {
					pf.Segment = segmentOf(t.TargetHost, cSegs[t.TargetHost])
					if pf.Segment != "" {
						segSet[pf.Segment] = true
					}
					pf.ControlStatus = "discovered"
					pf.DeviceType = "server"
					pf.DeviceRole = "端口映射目标"
					pf.OSFamily = "unknown"
					pf.ControlMethod = "端口转发暴露"
					nodeIDByIP[addr] = pf.ID
					ipByNodeID[pf.ID] = pf.IP
					nodeByID[pf.ID] = pf
					toID = pf.ID
				}
			}
			fromID := jumpID
			if fromID == "" {
				fromID = "platform"
			}
			addEdge(fromID, toID, "portfwd", t.State, tunnelEdgeLabel(t), t.ID)
			markReached(toID)
		} else if t.Kind == "socks" && jumpID != "" {
			if jn := nodeByID[jumpID]; jn != nil {
				jn.IsBridge = true
			}
			if cidr := parseTunnelTargetNet(t.TargetHost); cidr != nil {
				for ip, hn := range nodes {
					if hn.ID == jumpID {
						continue
					}
					matched := false
					if parsed := net.ParseIP(ip); parsed != nil && cidr.Contains(parsed) {
						matched = true
					} else {
						for _, nic := range hn.NICIPs {
							if np := net.ParseIP(nic); np != nil && cidr.Contains(np) {
								matched = true
								break
							}
						}
					}
					if !matched {
						continue
					}
					st := t.State
					if hn.ControlStatus == "unreachable" && st == db.TunnelAlive {
						st = "degraded"
					}
					addEdge(jumpID, hn.ID, "pivot", st, tunnelEdgeLabel(t), t.ID)
					markReached(hn.ID)
				}
			}
		}
	}

	// Connect unreached tunnel jump hosts from platform.
	for _, t := range sortedTunnels {
		jumpIP := sessionHost[t.ViaSessionID]
		jumpID := nodeIDByIP[jumpIP]
		if jumpID != "" && !hasIncoming[jumpID] {
			addEdge("platform", jumpID, t.Kind, t.State, tunnelEdgeLabel(t), t.ID)
			markReached(jumpID)
		}
	}

	// Connect unreached nodes via co-anchored lateral findings (from controlled host -> unreached host).
	for _, group := range coAnchoredSets {
		var anchor *topoNode
		for _, ip := range group {
			cand := nodes[ip]
			if cand == nil || !hasIncoming[cand.ID] {
				continue
			}
			if anchor == nil || controlStatusRank(cand.ControlStatus) > controlStatusRank(anchor.ControlStatus) {
				anchor = cand
			}
		}
		if anchor == nil {
			for _, ip := range group {
				cand := nodes[ip]
				if cand != nil && (anchor == nil || controlStatusRank(cand.ControlStatus) > controlStatusRank(anchor.ControlStatus)) {
					anchor = cand
				}
			}
		}
		if anchor == nil {
			continue
		}
		for _, ip := range group {
			target := nodes[ip]
			if target == nil || target.ID == anchor.ID || hasIncoming[target.ID] {
				continue
			}
			if !hasIncoming[anchor.ID] {
				st := "alive"
				if anchor.ControlStatus == "discovered" {
					st = "discovered"
				}
				addEdge("platform", anchor.ID, "direct", st, "直连/探测", 0)
				markReached(anchor.ID)
			}
			addEdge(anchor.ID, target.ID, "lateral", "alive", "内网横向", 0)
			markReached(target.ID)
		}
	}

	// Connect unreached hosts within the same /24 segment (including bridged secondary segments) to an already-reached segment anchor.
	segAnchors := map[string]*topoNode{}
	registerSegAnchor := func(seg string, n *topoNode) {
		if seg == "" || n == nil {
			return
		}
		cur := segAnchors[seg]
		if cur == nil || controlStatusRank(n.ControlStatus) > controlStatusRank(cur.ControlStatus) {
			segAnchors[seg] = n
		}
	}
	for _, n := range nodes {
		if !hasIncoming[n.ID] {
			continue
		}
		registerSegAnchor(n.Segment, n)
		for _, extSeg := range n.ExtraSegments {
			registerSegAnchor(extSeg, n)
		}
	}
	// Deterministic iteration over nodes sorted by IP.
	sortedIPs := make([]string, 0, len(nodes))
	for ip := range nodes {
		sortedIPs = append(sortedIPs, ip)
	}
	sort.Strings(sortedIPs)
	for _, ip := range sortedIPs {
		n := nodes[ip]
		if n == nil || hasIncoming[n.ID] || n.Segment == "" {
			continue
		}
		if anchor := segAnchors[n.Segment]; anchor != nil && anchor.ID != n.ID {
			st := "discovered"
			if n.ControlStatus == "unreachable" {
				st = "degraded"
			}
			addEdge(anchor.ID, n.ID, "segment", st, "同网段", 0)
			markReached(n.ID)
		}
	}

	// Any remaining unreached hosts connect from platform.
	for _, ip := range sortedIPs {
		n := nodes[ip]
		if n == nil || n.IsCallback || hasIncoming[n.ID] {
			continue
		}
		st := "discovered"
		switch n.ControlStatus {
		case "controlled_session", "controlled_rce", "controlled_cred":
			st = "alive"
		case "unreachable":
			st = "degraded"
		}
		addEdge("platform", n.ID, "direct", st, "直连", 0)
		markReached(n.ID)
	}

	edges := make([]topoEdge, 0, len(edgeOrder))
	adj := map[string][]string{}
	for _, k := range edgeOrder {
		e := edgeMap[k]
		toNode := nodeByID[e.To]
		e.Protocol = inferEdgeProtocol(e.Kind, e.Label, toNode)
		if e.State != "alive" && e.State != "healthy" && e.State != "discovered" && toNode != nil && toNode.HealthNote != "" {
			e.BlockedReason = toNode.HealthNote
		}
		edges = append(edges, e)
		adj[e.From] = append(adj[e.From], e.To)
	}

	// Compute BFS hop depth from platform.
	hops := map[string]int{"platform": 0}
	queue := []string{"platform"}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		for _, nxt := range adj[cur] {
			if _, seen := hops[nxt]; !seen {
				hops[nxt] = hops[cur] + 1
				queue = append(queue, nxt)
			}
		}
	}

	nodeList := make([]*topoNode, 0, len(nodes)+1)
	var summary topoSummary
	adDomainSet := map[string]bool{}
	for _, ip := range sortedIPs {
		n := nodes[ip]
		if d, ok := hops[n.ID]; ok {
			n.HopDepth = d
		} else {
			n.HopDepth = 1
		}
		summary.TotalHosts++
		summary.AliveSessions += n.AliveSessions
		if n.IsBridge {
			summary.MultiNicBridges++
		}
		if n.HealthFlag == "blocked" || n.HealthFlag == "offline" || n.ControlStatus == "unreachable" {
			summary.BlockedNodes++
		}
		if n.CrownJewel {
			summary.CrownJewels++
		}
		if n.ADDomain != "" {
			adDomainSet[n.ADDomain] = true
		}
		switch n.ControlStatus {
		case "controlled_session":
			summary.ControlledSessions++
			summary.ControlledHosts++
		case "controlled_rce":
			summary.ControlledRCE++
			summary.ControlledHosts++
		case "controlled_cred":
			summary.ControlledCreds++
			summary.ControlledHosts++
		}
		nodeList = append(nodeList, n)
	}
	for d := range adDomainSet {
		summary.ADDomains = append(summary.ADDomains, d)
	}
	sort.Strings(summary.ADDomains)
	if len(edges) > 0 || (in.TaskScoped && len(nodeList) > 0) {
		cbIP := in.CallbackHost
		if cbIP == "" {
			cbIP = "平台自身"
		}
		nodeList = append(nodeList, &topoNode{
			ID:             "platform",
			IP:             cbIP,
			IsCallback:     true,
			ControlStatus:  "platform",
			ControlSummary: "攻击机 / 平台调度中心",
			ControlMethod:  "C2 / 代理调度中心",
			DeviceType:     "platform",
			DeviceRole:     "攻击控制平台",
			OSFamily:       "linux",
			OSVersion:      "ARTEX Engine",
			HopDepth:       0,
			Services:       []map[string]any{},
		})
	}

	segs := make([]string, 0, len(segSet))
	for s := range segSet {
		segs = append(segs, s)
	}
	segMinHop := map[string]int{}
	segHostCount := map[string]int{}
	segCtrlCount := map[string]int{}
	segBridge := map[string]bool{}
	segADDomain := map[string]string{}
	for _, n := range nodeList {
		if n.IsCallback || n.Segment == "" {
			continue
		}
		segHostCount[n.Segment]++
		if n.ControlStatus == "controlled_session" || n.ControlStatus == "controlled_rce" || n.ControlStatus == "controlled_cred" {
			segCtrlCount[n.Segment]++
		}
		if n.IsBridge {
			segBridge[n.Segment] = true
		}
		if n.ADDomain != "" && segADDomain[n.Segment] == "" {
			segADDomain[n.Segment] = n.ADDomain
		}
		if cur, ok := segMinHop[n.Segment]; !ok || n.HopDepth < cur {
			segMinHop[n.Segment] = n.HopDepth
		}
	}
	sort.Slice(segs, func(i, j int) bool {
		hi, hj := segMinHop[segs[i]], segMinHop[segs[j]]
		if hi == 0 {
			hi = 999
		}
		if hj == 0 {
			hj = 999
		}
		if hi != hj {
			return hi < hj
		}
		return segs[i] < segs[j]
	})
	segList := make([]topoSegment, 0, len(segs))
	for i, name := range segs {
		mh := segMinHop[name]
		if mh <= 0 {
			mh = 1
		}
		adDom := segADDomain[name]
		segList = append(segList, topoSegment{
			Name:            name,
			ColorKey:        fmt.Sprintf("seg-%d", i),
			Role:            inferSegmentRole(mh, adDom != "", segBridge[name]),
			MinHop:          mh,
			HostCount:       segHostCount[name],
			ControlledCount: segCtrlCount[name],
			ADDomain:        adDom,
		})
	}
	summary.AliveTunnels = aliveTunnels
	summary.Segments = len(segList)

	return map[string]any{
		"nodes":      nodeList,
		"edges":      edges,
		"segments":   segList,
		"summary":    summary,
		"updated_at": time.Now().UTC().Format(time.RFC3339),
	}
}

func sessionRecordHost(rec *db.SessionRecord) string {
	if rec == nil {
		return ""
	}
	if u, err := url.Parse(rec.URL); err == nil && u.Hostname() != "" {
		return u.Hostname()
	}
	var meta struct {
		Host string `json:"host"`
	}
	if json.Unmarshal(rec.Secret, &meta) == nil && strings.TrimSpace(meta.Host) != "" {
		return strings.TrimSpace(meta.Host)
	}
	if h, _, err := net.SplitHostPort(strings.TrimSpace(rec.URL)); err == nil && h != "" {
		return h
	}
	if raw := strings.TrimSpace(rec.URL); raw != "" && !strings.Contains(raw, "://") {
		return raw
	}
	return ""
}

// taskIntranet 判定任务是否处于内网期(worker.intranet 短纪律变体的开关):
// 存在该任务创建的存活立足点会话（含逻辑会话）或 DB 已登记的活跃隧道。
// worker 每次 run 现查,会话/隧道状态变化即时生效; 读取失败按外网处理(不误切变体)。
func (s *Server) taskIntranet(taskID int64) bool {
	if taskID <= 0 {
		return false
	}
	ctx := context.Background()
	if s != nil && s.ctx != nil {
		ctx = s.ctx
	}
	if s != nil && s.sessStore != nil {
		recs, err := s.sessStore.List(ctx, db.SessionAlive)
		if hasLiveTaskSession(recs, err, taskID) {
			return true
		}
	}
	// 隧道台账：优先 s.tunnelLive，未接线时回落 s.tunnels.store 或 DB TunnelStore（nil-safe）。
	if s != nil {
		var lister tunnelLiveLister
		switch {
		case s.tunnelLive != nil:
			lister = s.tunnelLive
		case s.tunnels != nil && s.tunnels.store != nil:
			lister = s.tunnels.store
		case s.m != nil && s.m.pg != nil:
			lister = db.NewTunnelStore(s.m.pg)
		}
		if lister != nil {
			recs, err := lister.ListByTask(ctx, taskID)
			if hasLiveTaskTunnel(recs, err) {
				return true
			}
		}
	}
	return false
}

// tunnelLiveLister 是内网变体/拓扑用的最小台账读口（*tunnelRuntime / *db.TunnelStore 满足）。
type tunnelLiveLister interface {
	ListByTask(ctx context.Context, taskID int64) ([]*db.TunnelRecord, error)
}

// hasLiveTaskTunnel 查找失败或无存活隧道一律视为外网。
func hasLiveTaskTunnel(recs []*db.TunnelRecord, err error) bool {
	if err != nil {
		return false
	}
	for _, r := range recs {
		if r != nil && r.State == db.TunnelAlive {
			return true
		}
	}
	return false
}

// hasLiveTaskSession 把「查找失败 / 非法 task / 无存活会话」一律视为外网。
// 同时覆盖 HTTP 会话与逻辑会话（winrm/ssh/msf_bind）。
func hasLiveTaskSession(recs []*db.SessionRecord, err error, taskID int64) bool {
	if err != nil || taskID <= 0 {
		return false
	}
	for _, r := range recs {
		if r != nil && r.CreatedByTask == taskID && (r.Status == "" || r.Status == db.SessionAlive) {
			return true
		}
	}
	return false
}
