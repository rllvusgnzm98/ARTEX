package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/session"
)

func TestParseLsLa(t *testing.T) {
	out := `total 48
drwxr-xr-x  5 root root 4096 Sep 12 10:00 .
drwxr-xr-x 22 root root 4096 Sep  1 08:00 ..
-rw-r--r--  1 root root  220 Sep 10  2023 .bash_logout
-rw-r--r--  1 root root 3771 Sep 10  2023 .bashrc
drwxr-xr-x  2 root root 4096 Aug 30 11:11 my dir
lrwxrwxrwx  1 root root   11 Sep 12 09:59 link -> /etc/passwd
-rw-------  1 www-data www-data 123456 Sep 12 12:00 dump.sql
not a valid line at all
`
	entries := parseLsLa(out)
	if len(entries) != 5 {
		t.Fatalf("期望 5 条,实得 %d: %+v", len(entries), entries)
	}
	byName := map[string]dirEntry{}
	for _, e := range entries {
		byName[e.Name] = e
	}
	if e, ok := byName[".bashrc"]; !ok || e.IsDir || e.Size != 3771 {
		t.Errorf(".bashrc 解析错误: %+v", e)
	}
	if e, ok := byName["my dir"]; !ok || !e.IsDir || e.Size != 4096 {
		t.Errorf("带空格目录解析错误: %+v", e)
	}
	if e, ok := byName["link"]; !ok || e.IsDir || e.Size != 11 {
		t.Errorf("symlink 应去掉 -> target 且非目录: %+v", e)
	}
	if e, ok := byName["dump.sql"]; !ok || e.IsDir || e.Size != 123456 {
		t.Errorf("dump.sql 解析错误: %+v", e)
	}
	if _, ok := byName["."]; ok {
		t.Error(". 应被跳过")
	}
	if _, ok := byName[".."]; ok {
		t.Error(".. 应被跳过")
	}
}

func TestParseLsLaEmpty(t *testing.T) {
	if got := parseLsLa(""); len(got) != 0 {
		t.Fatalf("空输出应得空列表: %+v", got)
	}
	if got := parseLsLa("total 0\n"); len(got) != 0 {
		t.Fatalf("仅 total 行应得空列表: %+v", got)
	}
}

func TestSegmentOf(t *testing.T) {
	if got := segmentOf("10.0.0.5", "192.168.1.0/24"); got != "192.168.1.0/24" {
		t.Errorf("c_segment 优先: %s", got)
	}
	if got := segmentOf("10.0.0.5", ""); got != "10.0.0.0/24" {
		t.Errorf("IPv4 /24 推导: %s", got)
	}
	if got := segmentOf("not-an-ip", ""); got != "" {
		t.Errorf("非法 IP 应空: %q", got)
	}
}

func TestBuildTopology(t *testing.T) {
	assets := []*db.Asset{
		{ID: 1, IP: "10.0.0.5", CSegment: "10.0.0.0/24",
			OpenPorts: []map[string]any{{"port": float64(22), "service": "ssh"}, {"port": float64(80)}}},
		{ID: 2, IP: "10.0.1.7"},
	}
	recs := []*db.SessionRecord{
		{ID: 11, HostAssetID: 1, URL: "http://10.0.0.5/s.php", Status: db.SessionAlive, CreatedByTask: 3},
		{ID: 12, URL: "http://10.0.9.9:8080/s.jsp", Status: db.SessionAlive, CreatedByTask: 3},
		{ID: 13, HostAssetID: 2, URL: "http://10.0.1.7/x.php", Status: db.SessionDead, CreatedByTask: 3},
	}
	topo := buildTopology(assets, recs, nil, "")

	nodes := topo["nodes"].([]*topoNode)
	// 2 资产 + 1 合成 sess（无资产关联的 10.0.9.9）；无隧道时不造 platform 节点。
	if len(nodes) != 3 {
		t.Fatalf("节点数应为 3: %d", len(nodes))
	}
	byID := map[string]*topoNode{}
	for _, n := range nodes {
		byID[n.ID] = n
	}
	n5 := byID["asset-1"]
	if n5 == nil || !n5.HasSession || n5.AliveSessions != 1 {
		t.Errorf("10.0.0.5 节点错误: %+v", n5)
	}
	if len(n5.Services) != 2 {
		t.Errorf("services 应 2 条: %+v", n5.Services)
	}
	n7 := byID["asset-2"]
	if n7 == nil || !n7.HasSession || n7.AliveSessions != 0 {
		t.Errorf("dead 会话主机应 has_session=true 但 alive=0: %+v", n7)
	}
	n9 := byID["sess-12"]
	if n9 == nil || n9.IP != "10.0.9.9" || n9.Segment != "10.0.9.0/24" {
		t.Errorf("合成节点错误: %+v", n9)
	}
	if _, ok := byID["platform"]; ok {
		t.Errorf("无隧道时不应出现 platform 节点")
	}
	if edges := topo["edges"].([]topoEdge); len(edges) != 0 {
		t.Errorf("无隧道时边应为空: %+v", edges)
	}
	segs := topo["segments"].([]topoSegment)
	if len(segs) != 3 {
		t.Fatalf("网段数应 3: %+v", segs)
	}
	if segs[0].Name != "10.0.0.0/24" {
		t.Errorf("网段排序错误: %+v", segs)
	}
	if _, err := json.Marshal(topo); err != nil {
		t.Fatalf("拓扑 JSON 序列化失败: %v", err)
	}
}

func TestBuildTopologyEmpty(t *testing.T) {
	topo := buildTopology(nil, nil, nil, "")
	if len(topo["nodes"].([]*topoNode)) != 0 ||
		len(topo["edges"].([]topoEdge)) != 0 ||
		len(topo["segments"].([]topoSegment)) != 0 {
		t.Fatalf("空输入应得空拓扑: %+v", topo)
	}
}

func TestBuildTopologyTaskFilter(t *testing.T) {
	assetsA := []*db.Asset{{ID: 1, IP: "10.20.0.1", CSegment: "10.20.0.0/24"}}
	assetsB := []*db.Asset{{ID: 2, IP: "10.21.0.1", CSegment: "10.21.0.0/24"}}
	recs := []*db.SessionRecord{
		{ID: 1, HostAssetID: 1, URL: "http://10.20.0.1/a.php", Status: db.SessionAlive, CreatedByTask: 100},
		{ID: 2, HostAssetID: 2, URL: "http://10.21.0.1/b.php", Status: db.SessionAlive, CreatedByTask: 200},
	}
	topoA := buildTopology(assetsA, filterSessionsByTask(recs, 100), nil, "")
	nodes := topoA["nodes"].([]*topoNode)
	if len(nodes) != 1 || nodes[0].IP != "10.20.0.1" || !nodes[0].HasSession {
		t.Fatalf("task 100 拓扑应只有 10.20.0.1: %+v", nodes)
	}
	topoB := buildTopology(assetsB, filterSessionsByTask(recs, 200), nil, "")
	nodes = topoB["nodes"].([]*topoNode)
	if len(nodes) != 1 || nodes[0].IP != "10.21.0.1" {
		t.Fatalf("task 200 拓扑应只有 10.21.0.1: %+v", nodes)
	}
}

func openIntranetTestDB(t *testing.T) *db.DB {
	t.Helper()
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skipf("no database config (%v) — skipping", err)
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { pg.Close() })
	return pg
}

func doListItems(t *testing.T, h http.HandlerFunc, url string) []any {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, url, nil)
	w := httptest.NewRecorder()
	h(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("GET %s 状态码 = %d, body = %q", url, w.Code, w.Body.String())
	}
	var body map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatalf("响应 JSON 解析失败: %v (%q)", err, w.Body.String())
	}
	items, _ := body["items"].([]any)
	return items
}

func expectBadTaskID(t *testing.T, h http.HandlerFunc, url string) {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, url, nil)
	w := httptest.NewRecorder()
	h(w, req)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("GET %s 非法 task_id 应 400: %d", url, w.Code)
	}
}

func TestIntranetListSessionsTaskFilter(t *testing.T) {
	pg := openIntranetTestDB(t)
	store := db.NewSessionStore(pg, []byte("intranet-test-master-key"))
	s := &Server{sessStore: store, sessReg: session.NewRegistry()}
	ctx := context.Background()
	mk := func(taskID int64) int64 {
		t.Helper()
		id, err := store.Create(ctx, &db.SessionRecord{
			Kind: "http_php", URL: "http://10.199.0.1/s.php", Lang: "php",
			Status: db.SessionAlive, CreatedByTask: taskID,
		})
		if err != nil {
			t.Fatalf("会话落库失败: %v", err)
		}
		t.Cleanup(func() { _ = store.Delete(context.Background(), id) })
		return id
	}
	id1 := mk(980001)
	mk(980002)

	items := doListItems(t, s.intranetListSessions, "/api/sessions?task_id=980001")
	if len(items) != 1 {
		t.Fatalf("task_id=980001 应只留 1 条: %d", len(items))
	}
	it, _ := items[0].(map[string]any)
	if it["id"].(float64) != float64(id1) || it["created_by_task"].(float64) != 980001 {
		t.Errorf("会话过滤结果错误: %+v", it)
	}
	if all := doListItems(t, s.intranetListSessions, "/api/sessions"); len(all) < 2 {
		t.Fatalf("全局视图应至少 2 条: %d", len(all))
	}
	expectBadTaskID(t, s.intranetListSessions, "/api/sessions?task_id=abc")
}

func TestBuildTopologyAppendsTunnelNodes(t *testing.T) {
	assets := []*db.Asset{{ID: 1, IP: "10.0.0.5", CSegment: "10.0.0.0/24"}}
	recs := []*db.SessionRecord{
		{ID: 11, HostAssetID: 1, URL: "http://10.0.0.5/s.php", Status: db.SessionAlive, CreatedByTask: 3},
	}
	tuns := []topoTunnel{{
		ID: 77, Kind: "socks", ViaSessionID: 11, State: db.TunnelAlive,
	}}
	topo := buildTopology(assets, recs, tuns, "203.0.113.1")
	nodes := topo["nodes"].([]*topoNode)
	byID := map[string]*topoNode{}
	for _, n := range nodes {
		byID[n.ID] = n
	}
	if byID["asset-1"] == nil || !byID["asset-1"].HasSession {
		t.Fatalf("追加隧道后不得丢掉资产/会话节点: %+v", nodes)
	}
	if byID["platform"] == nil {
		t.Fatal("有隧道边时应出现 platform 节点")
	}
	edges := topo["edges"].([]topoEdge)
	if len(edges) != 1 || edges[0].From != "platform" || edges[0].To != "asset-1" || edges[0].Kind != "socks" {
		t.Fatalf("隧道边不符合预期: %+v", edges)
	}
}

func intPtr(v int) *int { return &v }

func TestBuildRichTopologyMultiHopAndControlStatus(t *testing.T) {
	assets := []*db.Asset{
		{ID: 1, Type: "ip", IP: "192.168.111.20", CSegment: "192.168.111.0/24"},
		{ID: 2, Type: "ip", IP: "192.168.52.20", CSegment: "192.168.52.0/24"},
		{ID: 3, Type: "ip", IP: "192.168.52.2", CSegment: "192.168.52.0/24"},
		{ID: 4, Type: "ip", IP: "192.168.93.128", CSegment: "192.168.93.0/24"},
		{ID: 5, Type: "ip", IP: "192.168.3.144", Domain: "owa2013.rootkit.org", CSegment: "192.168.3.0/24"},
		{ID: 6, Type: "ip", IP: "192.168.3.74", CSegment: "192.168.3.0/24"},
		{ID: 7, Type: "service", IP: "192.168.93.128", Port: intPtr(1433), ServiceName: "mssql"},
	}
	recs := []*db.SessionRecord{
		{
			ID: 130, Kind: "ssh", HostAssetID: 1, URL: "ssh://192.168.111.20:22",
			Secret: json.RawMessage(`{"username":"root"}`), Status: db.SessionAlive, CreatedByTask: 1631,
		},
		{
			ID: 131, Kind: "ssh", HostAssetID: 2, URL: "ssh://192.168.52.20:22",
			Secret: json.RawMessage(`{"username":"ubuntu"}`), Status: db.SessionAlive, CreatedByTask: 1631,
		},
	}
	tuns := []topoTunnel{
		{ID: 36, Kind: "socks", ListenHost: "127.0.0.1", ListenPort: 10808, TargetHost: "192.168.52.0/24", ViaSessionID: 130, State: db.TunnelAlive},
		{ID: 37, Kind: "socks", ListenHost: "127.0.0.1", ListenPort: 10809, TargetHost: "192.168.93.0/24", ViaSessionID: 131, State: db.TunnelAlive},
		{ID: 38, Kind: "portfwd", ListenHost: "127.0.0.1", ListenPort: 18000, TargetHost: "192.168.52.20", TargetPort: 8000, ViaSessionID: 130, State: db.TunnelAlive},
	}
	findings := []*db.DBFinding{
		{
			ID: 941, VulnClass: "RCE / weak service credentials", Name: "MSSQL sa weak password enables xp_cmdshell RCE as Domain Admin",
			Severity: db.SeverityCritical, Status: db.FindingPending, AssetIDs: []int64{4}, RouteKey: "mssql://192.168.93.128:1433",
		},
		{
			ID: 943, VulnClass: "domain-compromise", Name: "rootkit.org 全域沦陷：DC OWA2013 ntdsutil dump",
			Severity: db.SeverityCritical, Status: db.FindingPending, AssetIDs: []int64{4, 5},
		},
	}
	creds := []*db.CredentialRecord{
		{ID: 398, HostAssetID: 4, Username: "sa", CredType: "password", Secret: "SUPER_SECRET_PASSWORD_MUST_NOT_LEAK", Source: "mssql://192.168.93.128:1433", Verified: false},
	}
	routes := []*db.RouteHealth{
		{DstHost: "192.168.52.2", RouteKey: "host://192.168.52.2", Layer: db.RouteLayerHost, Status: "degraded", ConsecutiveFailures: 2},
	}

	topo := buildRichTopology(topoBuildInput{
		IPAssets:     assets[:6],
		AllAssets:    assets,
		Sessions:     recs,
		Tunnels:      tuns,
		Findings:     findings,
		Credentials:  creds,
		Routes:       routes,
		CallbackHost: "192.168.111.25",
		TaskScoped:   true,
	})

	raw, err := json.Marshal(topo)
	if err != nil {
		t.Fatalf("marshal failed: %v", err)
	}
	if strings.Contains(string(raw), "SUPER_SECRET_PASSWORD_MUST_NOT_LEAK") {
		t.Fatalf("topology leaked credential secret: %s", raw)
	}

	nodes := topo["nodes"].([]*topoNode)
	byIP := map[string]*topoNode{}
	for _, n := range nodes {
		byIP[n.IP] = n
	}

	if byIP["192.168.111.20"].ControlStatus != "controlled_session" || byIP["192.168.111.20"].HopDepth != 1 || byIP["192.168.111.20"].ControlLevel != "root" {
		t.Fatalf("gateway node mismatch: %+v", byIP["192.168.111.20"])
	}
	if byIP["192.168.52.20"].ControlStatus != "controlled_session" || byIP["192.168.52.20"].HopDepth != 2 {
		t.Fatalf("52.20 node mismatch (want hop 2 controlled_session): %+v", byIP["192.168.52.20"])
	}
	if byIP["192.168.93.128"].ControlStatus != "controlled_rce" || byIP["192.168.93.128"].HopDepth != 3 || byIP["192.168.93.128"].ControlLevel != "domain_admin" {
		t.Fatalf("93.128 node mismatch: %+v", byIP["192.168.93.128"])
	}
	if len(byIP["192.168.93.128"].Services) != 1 || byIP["192.168.93.128"].Services[0]["port"] != 1433 {
		t.Fatalf("expected service port 1433 merged onto 93.128: %+v", byIP["192.168.93.128"].Services)
	}
	if byIP["192.168.3.144"].ControlStatus != "controlled_rce" || byIP["192.168.3.144"].HopDepth != 4 || byIP["192.168.3.144"].Hostname != "owa2013.rootkit.org" {
		t.Fatalf("DC 3.144 node mismatch: %+v", byIP["192.168.3.144"])
	}
	if byIP["192.168.3.74"].ControlStatus != "discovered" || byIP["192.168.3.74"].HopDepth != 5 {
		t.Fatalf("3.74 node mismatch: %+v", byIP["192.168.3.74"])
	}
	if byIP["192.168.52.2"].ControlStatus != "unreachable" {
		t.Fatalf("52.2 should be unreachable, got: %+v", byIP["192.168.52.2"])
	}

	edges := topo["edges"].([]topoEdge)
	for _, e := range edges {
		if e.From == "platform" && e.To == "asset-2" {
			t.Fatalf("should NOT create shortcut edge platform -> 52.20 when reached via 111.20 pivot: %+v", e)
		}
	}

	sum := topo["summary"].(topoSummary)
	if sum.ControlledHosts != 4 || sum.ControlledSessions != 2 || sum.ControlledRCE != 2 || sum.AliveTunnels != 3 || sum.TotalHosts != 6 {
		t.Fatalf("unexpected summary: %+v", sum)
	}
}

func TestBuildRichTopologyEnrichmentAndMultiNIC(t *testing.T) {
	assets := []*db.Asset{
		{ID: 1, Type: "ip", IP: "192.168.111.20", CSegment: "192.168.111.0/24", Extra: map[string]any{"os": "Ubuntu 18.04", "device_type": "server"}},
		{ID: 2, Type: "ip", IP: "192.168.52.10", CSegment: "192.168.52.0/24"},
		{ID: 3, Type: "ip", IP: "192.168.93.128", CSegment: "192.168.93.0/24", Extra: map[string]any{"nic_ips": []string{"192.168.3.73"}}, OpenPorts: []map[string]any{{"port": float64(1433), "service": "mssql"}}},
		{ID: 4, Type: "ip", IP: "192.168.3.73", CSegment: "192.168.3.0/24"},
		{ID: 5, Type: "ip", IP: "192.168.3.144", Domain: "owa2013.rootkit.org", CSegment: "192.168.3.0/24", CrownJewel: true, CrownJewelNote: "域控核心", OpenPorts: []map[string]any{{"port": float64(88), "service": "kerberos"}, {"port": float64(389), "service": "ldap"}}},
		{ID: 6, Type: "ip", IP: "192.168.3.74", Domain: "DESKTOP-WIN10", CSegment: "192.168.3.0/24"},
		{ID: 7, Type: "ip", IP: "192.168.52.254", CSegment: "192.168.52.0/24", Extra: map[string]any{"os": "OpenWrt", "device_type": "router"}},
		{ID: 8, Type: "ip", IP: "10.0.8.8", CSegment: "10.0.8.0/24", BundleID: "com.acme.payapp", Extra: map[string]any{"os": "Android 13"}},
		{ID: 9, Type: "ip", IP: "10.0.8.9", CSegment: "10.0.8.0/24", OpenPorts: []map[string]any{{"port": float64(554), "service": "rtsp"}}},
		{ID: 10, Type: "ip", IP: "10.0.8.10", CSegment: "10.0.8.0/24"},
		{ID: 11, Type: "ip", IP: "10.0.8.11", CSegment: "10.0.8.0/24", Extra: map[string]any{"os": "Alpine Linux", "device_type": "container"}},
		{ID: 12, Type: "ip", IP: "10.0.8.12", CSegment: "10.0.8.0/24"},
	}
	recs := []*db.SessionRecord{
		{
			ID: 130, Kind: "ssh", HostAssetID: 1, URL: "ssh://192.168.111.20:22",
			Secret: json.RawMessage(`{"username":"root","notes":"SSH 公钥认证登录"}`), Status: db.SessionAlive, CreatedByTask: 1631,
		},
		{
			ID: 132, Kind: "http_php", HostAssetID: 10, URL: "http://10.0.8.10/shell.php", Lang: "php",
			Secret: json.RawMessage(`{"secret":"MUST_NOT_LEAK_HTTP_KEY"}`), Status: db.SessionAlive, CreatedByTask: 1631,
		},
	}
	tuns := []topoTunnel{
		{ID: 36, Kind: "socks", ListenPort: 10808, TargetHost: "192.168.52.0/24", ViaSessionID: 130, State: db.TunnelAlive},
	}
	findings := []*db.DBFinding{
		{
			ID: 941, VulnClass: "RCE", Name: "MSSQL xp_cmdshell RCE (Domain Admin)",
			Summary: "Windows Server 2012 R2", Severity: db.SeverityCritical, Status: db.FindingPending,
			AssetIDs: []int64{3}, RouteKey: "mssql://192.168.93.128:1433",
		},
		{
			ID: 943, VulnClass: "domain-compromise", Name: "rootkit.org 全域沦陷：DC OWA2013 ntdsutil dump",
			Summary: "Windows Server 2012 R2", Severity: db.SeverityCritical, Status: db.FindingPending,
			AssetIDs: []int64{3, 5},
		},
	}
	creds := []*db.CredentialRecord{
		{ID: 398, HostAssetID: 3, Username: "Administrator", Domain: "rootkit.org", CredType: "password", Secret: "TOP_SECRET_CRED_VALUE", Verified: true},
	}
	expNodes := []*db.Node{
		{
			ID: 1, Kind: db.KindFact, State: "confirmed", Anchors: []int64{1, 2},
			Payload: json.RawMessage(`{"summary":"双网卡主机 ens33=192.168.111.20 ens38=192.168.52.10"}`),
		},
		{
			ID: 2, Kind: db.KindFact, State: "confirmed", Anchors: []int64{6},
			Payload: json.RawMessage(`{"summary":"Windows 10 办公终端当前处于关机/离线状态，需 Wake-on-Lan (WoL) 唤醒","category":"scope_limit"}`),
		},
		{
			ID: 3, Kind: db.KindFact, State: "confirmed", Anchors: []int64{12},
			Payload: json.RawMessage(`{"summary":"10.0.8.12 存在防火墙拦截，探测阻断","category":"scope_limit"}`),
		},
		{
			ID: 4, Kind: db.KindGoal, State: "pending",
			Payload: json.RawMessage(`{"summary":"获取 192.168.3.74 flag"}`),
		},
	}

	topo := buildRichTopology(topoBuildInput{
		IPAssets:     assets,
		AllAssets:    assets,
		Sessions:     recs,
		Tunnels:      tuns,
		Findings:     findings,
		Credentials:  creds,
		Nodes:        expNodes,
		CallbackHost: "192.168.111.25",
		TaskScoped:   true,
	})

	raw, err := json.Marshal(topo)
	if err != nil {
		t.Fatalf("marshal failed: %v", err)
	}
	if strings.Contains(string(raw), "TOP_SECRET_CRED_VALUE") || strings.Contains(string(raw), "MUST_NOT_LEAK_HTTP_KEY") {
		t.Fatalf("topology leaked raw secret: %s", raw)
	}

	nodes := topo["nodes"].([]*topoNode)
	byIP := map[string]*topoNode{}
	for _, n := range nodes {
		byIP[n.IP] = n
	}

	// Dual-NIC hosts 52.10 -> merged into 111.20, 3.73 -> merged into 93.128.
	if byIP["192.168.52.10"] != nil || byIP["192.168.3.73"] != nil {
		t.Fatalf("expected secondary NIC nodes to be merged into primary bridge nodes")
	}
	gw := byIP["192.168.111.20"]
	if gw == nil || !gw.IsBridge || len(gw.NICIPs) != 1 || gw.NICIPs[0] != "192.168.52.10" {
		t.Fatalf("111.20 multi-nic merge mismatch: %+v", gw)
	}
	if gw.DeviceType != "server" || gw.OSFamily != "ubuntu" || gw.OSVersion != "Ubuntu 18.04" || gw.ControlMethod != "SSH 公钥认证" {
		t.Fatalf("111.20 enrichment mismatch: %+v", gw)
	}

	pivotDB := byIP["192.168.93.128"]
	if pivotDB == nil || !pivotDB.IsBridge || len(pivotDB.NICIPs) != 1 || pivotDB.NICIPs[0] != "192.168.3.73" {
		t.Fatalf("93.128 multi-nic merge mismatch: %+v", pivotDB)
	}
	if pivotDB.OSFamily != "windows" || !strings.Contains(pivotDB.ControlMethod, "xp_cmdshell") && !strings.Contains(pivotDB.ControlMethod, "NTDS") {
		t.Fatalf("93.128 OS/control mismatch: %+v", pivotDB)
	}

	if dc := byIP["192.168.3.144"]; dc == nil || dc.DeviceType != "dc" || dc.ADDomain != "rootkit.org" || dc.ADRole != "dc" || !dc.CrownJewel {
		t.Fatalf("DC enrichment mismatch: %+v", dc)
	}
	if pc := byIP["192.168.3.74"]; pc == nil || pc.DeviceType != "pc" || pc.OSFamily != "windows" || pc.HealthFlag != "offline" || !pc.CrownJewel {
		t.Fatalf("PC enrichment mismatch: %+v", pc)
	}
	if rt := byIP["192.168.52.254"]; rt == nil || rt.DeviceType != "router" || rt.OSFamily != "network_os" {
		t.Fatalf("router enrichment mismatch: %+v", rt)
	}
	if mob := byIP["10.0.8.8"]; mob == nil || mob.DeviceType != "mobile" || mob.OSFamily != "android" {
		t.Fatalf("mobile enrichment mismatch: %+v", mob)
	}
	if iot := byIP["10.0.8.9"]; iot == nil || iot.DeviceType != "iot" {
		t.Fatalf("iot enrichment mismatch: %+v", iot)
	}
	if sh := byIP["10.0.8.10"]; sh == nil || sh.ControlMethod != "PHP Webshell" {
		t.Fatalf("webshell control_method mismatch: %+v", sh)
	}
	if ctr := byIP["10.0.8.11"]; ctr == nil || ctr.DeviceType != "container" || ctr.OSFamily != "alpine" {
		t.Fatalf("container enrichment mismatch: %+v", ctr)
	}
	if blk := byIP["10.0.8.12"]; blk == nil || blk.HealthFlag != "blocked" {
		t.Fatalf("blocked node mismatch: %+v", blk)
	}

	// Ensure no self-loops after multi-NIC merging.
	for _, e := range topo["edges"].([]topoEdge) {
		if e.From == e.To {
			t.Fatalf("self-loop edge created after NIC merge: %+v", e)
		}
	}

	sum := topo["summary"].(topoSummary)
	if sum.MultiNicBridges < 2 || sum.CrownJewels < 2 || sum.BlockedNodes < 2 {
		t.Fatalf("unexpected enriched summary: %+v", sum)
	}
}
