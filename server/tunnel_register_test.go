package server

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

func TestTunnelRegisterWiredAndSeeded(t *testing.T) {
	pg := openIntranetTestDB(t)
	s := &Server{
		m:       &Manager{pg: pg},
		tunnels: &tunnelRuntime{store: db.NewTunnelStore(pg)},
	}
	toolMap := names(s.tunnelTools())
	regTool, ok := toolMap["tunnel_register"]
	if !ok {
		t.Fatal("tunnelTools() must include tunnel_register")
	}
	s.seedTunnelTools()
	row, err := pg.GetTool("tunnel_register")
	if err != nil || row == nil {
		t.Fatalf("seedTunnelTools did not persist tunnel_register: %v", err)
	}
	if row.Description != regTool.Description() {
		t.Fatalf("seeded description mismatch: %q vs %q", row.Description, regTool.Description())
	}
	hasWorker := false
	for _, a := range row.Agents {
		if a == "worker" {
			hasWorker = true
			break
		}
	}
	if !hasWorker {
		t.Fatalf("tunnel_register should be bound to worker by default, got %v", row.Agents)
	}
}

func TestTunnelRegisterSocksAndPortfwdDedup(t *testing.T) {
	pg := openIntranetTestDB(t)
	taskA, err := pg.CreateTask("tunnel register A", "verify dedup", nil, 0, 0)
	if err != nil {
		t.Fatalf("CreateTask A: %v", err)
	}
	taskB, err := pg.CreateTask("tunnel register B", "verify task isolation", nil, 0, 0)
	if err != nil {
		t.Fatalf("CreateTask B: %v", err)
	}
	store := db.NewTunnelStore(pg)
	t.Cleanup(func() {
		for _, tid := range []int64{taskA.ID, taskB.ID} {
			recs, _ := store.ListByTask(context.Background(), tid)
			for _, r := range recs {
				_ = store.Delete(context.Background(), r.ID)
			}
			_ = pg.DeleteTask(tid)
		}
	})

	s := &Server{
		m:       &Manager{pg: pg},
		tunnels: &tunnelRuntime{store: store},
	}
	regTool := s.tunnelRegisterTool()
	listTool := s.tunnelListTool()
	ctxA := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: taskA.ID})
	ctxB := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: taskB.ID})

	// 1. Register SOCKS5 proxy for task A.
	in1, _ := json.Marshal(map[string]any{
		"listen_addr": "127.0.0.1:10808",
		"protocol":    "socks5",
		"notes":       "ssh -D 10808 jumpbox",
	})
	res1, err := regTool.Call(ctxA, in1, &actool.ToolContext{})
	if err != nil || res1.IsError {
		t.Fatalf("register socks failed: err=%v body=%s", err, res1.Flatten())
	}
	out1 := toolResultJSON(t, res1)
	id1 := int64(out1["tunnel_id"].(float64))
	if out1["kind"] != "socks" || out1["state"] != db.TunnelAlive || out1["deduplicated"] != false {
		t.Fatalf("unexpected first register result: %+v", out1)
	}

	// 2. Re-register same (task_id, listen_addr, target_addr) using scheme prefix -> deduplicates & updates.
	in2, _ := json.Marshal(map[string]any{
		"listen_addr": "socks5://127.0.0.1:10808",
		"protocol":    "socks5",
		"state":       "stopped",
		"notes":       "updated socks note",
	})
	res2, err := regTool.Call(ctxA, in2, &actool.ToolContext{})
	if err != nil || res2.IsError {
		t.Fatalf("re-register socks failed: err=%v body=%s", err, res2.Flatten())
	}
	out2 := toolResultJSON(t, res2)
	if int64(out2["tunnel_id"].(float64)) != id1 || out2["deduplicated"] != true || out2["updated"] != true {
		t.Fatalf("expected dedup update on tunnel_id=%d, got %+v", id1, out2)
	}
	rec1, err := store.Get(context.Background(), id1)
	if err != nil || rec1 == nil || rec1.State != db.TunnelStopped {
		t.Fatalf("expected updated state=stopped, got %+v err=%v", rec1, err)
	}
	if !strings.Contains(string(rec1.DeployParams), "updated socks note") {
		t.Fatalf("expected updated notes in deploy_params: %s", string(rec1.DeployParams))
	}

	// 3. Register portfwd for task A + deduplicate it.
	in3, _ := json.Marshal(map[string]any{
		"listen_addr": "127.0.0.1:18443",
		"target_addr": "10.10.20.5:8443",
		"protocol":    "chisel",
		"notes":       "internal admin panel",
	})
	res3, err := regTool.Call(ctxA, in3, &actool.ToolContext{})
	if err != nil || res3.IsError {
		t.Fatalf("register portfwd failed: err=%v body=%s", err, res3.Flatten())
	}
	out3 := toolResultJSON(t, res3)
	id3 := int64(out3["tunnel_id"].(float64))
	if out3["kind"] != "portfwd" || out3["target_addr"] != "10.10.20.5:8443" {
		t.Fatalf("unexpected portfwd result: %+v", out3)
	}
	res3Dup, err := regTool.Call(ctxA, in3, &actool.ToolContext{})
	if err != nil || res3Dup.IsError {
		t.Fatalf("dedup portfwd failed: err=%v body=%s", err, res3Dup.Flatten())
	}
	out3Dup := toolResultJSON(t, res3Dup)
	if int64(out3Dup["tunnel_id"].(float64)) != id3 || out3Dup["deduplicated"] != true {
		t.Fatalf("expected portfwd dedup on %d, got %+v", id3, out3Dup)
	}

	// 4. Same listen_addr/target_addr under task B creates a distinct row.
	resB, err := regTool.Call(ctxB, in3, &actool.ToolContext{})
	if err != nil || resB.IsError {
		t.Fatalf("register task B failed: err=%v body=%s", err, resB.Flatten())
	}
	outB := toolResultJSON(t, resB)
	if int64(outB["tunnel_id"].(float64)) == id3 || outB["deduplicated"] != false {
		t.Fatalf("different task_id must not dedup with task A: %+v", outB)
	}

	// Verify task A has exactly 2 rows and tunnel_list exposes them.
	recsA, err := store.ListByTask(context.Background(), taskA.ID)
	if err != nil || len(recsA) != 2 {
		t.Fatalf("task A tunnel count = %d, want 2 (err=%v)", len(recsA), err)
	}
	listRes, err := listTool.Call(ctxA, []byte(`{}`), &actool.ToolContext{})
	if err != nil || listRes.IsError {
		t.Fatalf("tunnel_list failed: err=%v body=%s", err, listRes.Flatten())
	}
	listOut := toolResultJSON(t, listRes)
	if int(listOut["count"].(float64)) != 2 {
		t.Fatalf("tunnel_list count=%v, want 2", listOut["count"])
	}
}

func TestTunnelRegisterAutoResolvesViaSessionID(t *testing.T) {
	pg := openIntranetTestDB(t)
	taskA, err := pg.CreateTask("tunnel via_session auto A", "resolve from listen_addr and via_host", nil, 0, 0)
	if err != nil {
		t.Fatalf("CreateTask A: %v", err)
	}
	taskB, err := pg.CreateTask("tunnel via_session auto B", "cross-task isolation", nil, 0, 0)
	if err != nil {
		t.Fatalf("CreateTask B: %v", err)
	}
	tStore := db.NewTunnelStore(pg)
	sStore := db.NewSessionStore(pg, []byte("tunnel-via-session-test-master!"))
	t.Cleanup(func() {
		for _, tid := range []int64{taskA.ID, taskB.ID} {
			recs, _ := tStore.ListByTask(context.Background(), tid)
			for _, r := range recs {
				_ = tStore.Delete(context.Background(), r.ID)
			}
			_, _ = pg.Exec(`DELETE FROM sessions WHERE created_by_task=$1`, tid)
			_ = pg.DeleteTask(tid)
		}
		_, _ = pg.Exec(`DELETE FROM assets WHERE ip IN ('192.168.111.23','192.168.111.24')`)
	})

	s := &Server{
		m:         &Manager{pg: pg, assets: pg.Assets()},
		tunnels:   &tunnelRuntime{store: tStore},
		sessStore: sStore,
	}
	regTool := s.tunnelRegisterTool()

	// Verify schema includes via_host.
	props, _ := regTool.InputSchema()["properties"].(map[string]any)
	if _, ok := props["via_host"].(map[string]any); !ok {
		t.Fatalf("tunnel_register schema must define via_host: %#v", props)
	}

	ctx := context.Background()
	jumpAssetID, err := pg.Assets().UpsertIP(db.UpsertIPReq{IP: "192.168.111.24", TaskID: taskA.ID})
	if err != nil {
		t.Fatalf("UpsertIP: %v", err)
	}

	// Alive session on 192.168.111.23 in task A (matched via sessionRecordHost).
	sessJumpA, err := sStore.Create(ctx, &db.SessionRecord{
		Kind: "ssh", URL: "ssh://192.168.111.23:22", Lang: "ssh",
		Status: db.SessionAlive, CreatedByTask: taskA.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	// Alive session on 192.168.111.24 in task A (matched via HostAssetID IP lookup).
	sessAssetA, err := sStore.Create(ctx, &db.SessionRecord{
		Kind: "http_phpcmd", HostAssetID: jumpAssetID, URL: "http://jump-web.internal/s.php", Lang: "phpcmd",
		Status: db.SessionAlive, CreatedByTask: taskA.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	// Dead session and foreign-task session on 192.168.111.99 must never match.
	_, err = sStore.Create(ctx, &db.SessionRecord{
		Kind: "ssh", URL: "ssh://192.168.111.99:22", Lang: "ssh",
		Status: db.SessionDead, CreatedByTask: taskA.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = sStore.Create(ctx, &db.SessionRecord{
		Kind: "ssh", URL: "ssh://192.168.111.99:22", Lang: "ssh",
		Status: db.SessionAlive, CreatedByTask: taskB.ID,
	})
	if err != nil {
		t.Fatal(err)
	}

	ctxA := agent.WithRunInfo(ctx, agent.RunInfo{TaskID: taskA.ID})

	// 1. Remote non-loopback listen_addr (e.g. ew ssocksd on 192.168.111.23:1090) auto-resolves via_session_id.
	in1, _ := json.Marshal(map[string]any{
		"listen_addr": "192.168.111.23:1090",
		"protocol":    "socks5",
		"notes":       "ew ssocksd on jump host",
	})
	res1, err := regTool.Call(ctxA, in1, &actool.ToolContext{})
	if err != nil || res1.IsError {
		t.Fatalf("remote listen_addr register failed: err=%v body=%s", err, res1.Flatten())
	}
	out1 := toolResultJSON(t, res1)
	if got := int64(out1["via_session_id"].(float64)); got != sessJumpA {
		t.Fatalf("out1[via_session_id]=%d, want %d", got, sessJumpA)
	}
	rec1, err := tStore.Get(ctx, int64(out1["tunnel_id"].(float64)))
	if err != nil || rec1 == nil || rec1.ViaSessionID != sessJumpA {
		t.Fatalf("stored rec1.ViaSessionID=%+v, want %d (err=%v)", rec1, sessJumpA, err)
	}

	// 2. Loopback listen_addr with explicit via_host resolves via HostAssetID IP lookup.
	in2, _ := json.Marshal(map[string]any{
		"listen_addr": "127.0.0.1:10888",
		"protocol":    "socks5",
		"via_host":    "192.168.111.24",
	})
	res2, err := regTool.Call(ctxA, in2, &actool.ToolContext{})
	if err != nil || res2.IsError {
		t.Fatalf("via_host register failed: err=%v body=%s", err, res2.Flatten())
	}
	out2 := toolResultJSON(t, res2)
	if got := int64(out2["via_session_id"].(float64)); got != sessAssetA {
		t.Fatalf("out2[via_session_id]=%d, want %d", got, sessAssetA)
	}
	rec2, err := tStore.Get(ctx, int64(out2["tunnel_id"].(float64)))
	if err != nil || rec2 == nil || rec2.ViaSessionID != sessAssetA {
		t.Fatalf("stored rec2.ViaSessionID=%+v, want %d (err=%v)", rec2, sessAssetA, err)
	}

	// 3. Dead or foreign-task sessions must not be matched.
	in3, _ := json.Marshal(map[string]any{
		"listen_addr": "127.0.0.1:10999",
		"protocol":    "socks5",
		"via_host":    "192.168.111.99",
	})
	res3, err := regTool.Call(ctxA, in3, &actool.ToolContext{})
	if err != nil || res3.IsError {
		t.Fatalf("dead/foreign via_host register failed: err=%v body=%s", err, res3.Flatten())
	}
	out3 := toolResultJSON(t, res3)
	if out3["via_session_id"] != nil {
		t.Fatalf("dead/foreign session must not resolve via_session_id: %#v", out3)
	}
}
