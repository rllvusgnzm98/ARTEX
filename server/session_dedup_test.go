package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/session"
	actool "github.com/Autumn-27/norma/tool"
)

func TestSessionURLNormalization(t *testing.T) {
	cases := []struct {
		name string
		a    string
		b    string
		same bool
	}{
		{
			name: "http default port and case",
			a:    "HTTP://Example.COM:80/shell.php",
			b:    "http://example.com/shell.php",
			same: true,
		},
		{
			name: "https default port and trailing slash",
			a:    "https://Example.COM:443/",
			b:    "https://example.com",
			same: true,
		},
		{
			name: "ssh default port and trailing slash",
			a:    "ssh://192.168.52.20:22",
			b:    "SSH://192.168.52.20/",
			same: true,
		},
		{
			name: "ssh custom port differs from default",
			a:    "ssh://192.168.52.20:2222",
			b:    "ssh://192.168.52.20:22",
			same: false,
		},
		{
			name: "winrm default port 5985",
			a:    "winrm://10.10.10.20:5985",
			b:    "winrm://10.10.10.20",
			same: true,
		},
		{
			name: "winrm 5986 differs from 5985",
			a:    "winrm://10.10.10.20:5986",
			b:    "winrm://10.10.10.20:5985",
			same: false,
		},
		{
			name: "http query string preserved",
			a:    "http://10.0.0.1/s.php?k=1",
			b:    "http://10.0.0.1/s.php?k=2",
			same: false,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			na := normalizeSessionURL(tc.a)
			nb := normalizeSessionURL(tc.b)
			if (na == nb) != tc.same {
				t.Fatalf("normalizeSessionURL(%q)=%q, normalizeSessionURL(%q)=%q, want same=%v", tc.a, na, tc.b, nb, tc.same)
			}
		})
	}
}

func TestSessionDedupMatching(t *testing.T) {
	sshSecret, _ := json.Marshal(logicalSessionSecret{
		Kind: "ssh", URL: "ssh://192.168.52.20:22", Host: "192.168.52.20", Port: 22, Username: "ops",
	})
	emptyUserSecret, _ := json.Marshal(logicalSessionSecret{
		Kind: "ssh", URL: "ssh://192.168.52.21:22", Host: "192.168.52.21", Port: 22,
	})
	recs := []*db.SessionRecord{
		{
			ID: 10, Kind: "ssh", URL: "ssh://192.168.52.20:22",
			HostAssetID: 501, Secret: sshSecret, Status: db.SessionDead, CreatedByTask: 100,
		},
		{
			ID: 11, Kind: "ssh", URL: "ssh://192.168.52.20:22",
			HostAssetID: 501, Secret: sshSecret, Status: db.SessionAlive, CreatedByTask: 200,
		},
		{
			ID: 12, Kind: "ssh", URL: "ssh://192.168.52.20:22",
			HostAssetID: 501, Secret: sshSecret, Status: db.SessionAlive, CreatedByTask: 100,
		},
		{
			ID: 13, Kind: "ssh", URL: "ssh://192.168.52.21:22",
			HostAssetID: 502, Secret: emptyUserSecret, Status: db.SessionAlive, CreatedByTask: 100,
		},
		{
			ID: 14, Kind: "http_phpcmd", URL: "http://10.0.0.5:80/shell.php",
			Status: db.SessionAlive, CreatedByTask: 100,
		},
	}

	// Exact normalized URL match ignores dead (#10) and foreign task (#11), selects #12.
	got := findReusableSession(recs, 100, "ssh", "SSH://192.168.52.20/", 0, "")
	if got == nil || got.ID != 12 {
		t.Fatalf("expected #12 by normalized url, got %+v", got)
	}

	// Logical match by (kind, host_asset_id, username) when URL differs (e.g. userinfo/port).
	got = findReusableSession(recs, 100, "ssh", "ssh://ops@192.168.52.20:2222", 501, "OPS")
	if got == nil || got.ID != 12 {
		t.Fatalf("expected #12 by kind+host_asset_id+username, got %+v", got)
	}

	// Different kind does not match.
	if got := findReusableSession(recs, 100, "winrm", "winrm://192.168.52.20:5985", 501, "ops"); got != nil {
		t.Fatalf("different kind should not match, got %+v", got)
	}

	// Empty username on different non-default port must not falsely collide via host_asset_id.
	if got := findReusableSession(recs, 100, "ssh", "ssh://192.168.52.21:2222", 502, ""); got != nil {
		t.Fatalf("empty username with different port should not collide, got %+v", got)
	}

	// TaskID <= 0 never dedups.
	if got := findReusableSession(recs, 0, "ssh", "ssh://192.168.52.20:22", 501, "ops"); got != nil {
		t.Fatalf("taskID=0 should not match, got %+v", got)
	}

	// HTTP normalized URL match.
	got = findReusableSession(recs, 100, "http_phpcmd", "http://10.0.0.5/shell.php", 0, "")
	if got == nil || got.ID != 14 {
		t.Fatalf("expected #14 for HTTP normalized url, got %+v", got)
	}
}

func TestSessionLogicalDedupAndCredentialVerify(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { m.Close() })

	parent, err := m.CreateTaskWithOptions("sess dedup parent", "fixture", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	child, err := m.CreateTaskWithOptions("sess dedup child", "fixture", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	other, err := m.CreateTaskWithOptions("sess dedup other", "fixture", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	parentID := mustTaskID(t, parent.ID)
	childID := mustTaskID(t, child.ID)
	otherID := mustTaskID(t, other.ID)
	t.Cleanup(func() {
		for _, tid := range []int64{childID, parentID, otherID} {
			_, _ = m.PG().Exec(`DELETE FROM sessions WHERE created_by_task=$1`, tid)
		}
		_, _ = m.PG().Exec(`DELETE FROM assets WHERE ip='192.168.52.20'`)
		_ = m.PG().DeleteTask(childID)
		_ = m.PG().DeleteTask(parentID)
		_ = m.PG().DeleteTask(otherID)
	})
	if _, err := m.Assets().AddAgentScope(childID, "cidr", "192.168.52.0/24", "lab scope", "manual"); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Assets().AddAgentScope(otherID, "cidr", "192.168.52.0/24", "lab scope", "manual"); err != nil {
		t.Fatal(err)
	}

	cs := db.NewCredentialStore(m.PG(), []byte("session-dedup-test-master-key!!"))
	ownID, err := cs.Create(context.Background(), &db.CredentialRecord{
		TaskID: childID, Username: "ops", CredType: db.CredPassword,
		Secret: "fixture-ssh-pass", Source: "192.168.52.20 ssh",
	})
	if err != nil {
		t.Fatal(err)
	}
	inheritedID, err := cs.Create(context.Background(), &db.CredentialRecord{
		TaskID: parentID, Username: "ops", CredType: db.CredSSHKey,
		Secret: "fixture-ssh-key", Source: "192.168.52.20 ssh key",
	})
	if err != nil {
		t.Fatal(err)
	}
	foreignID, err := cs.Create(context.Background(), &db.CredentialRecord{
		TaskID: otherID, Username: "ops", CredType: db.CredPassword,
		Secret: "fixture-foreign-pass", Source: "192.168.52.20 ssh",
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = cs.Delete(context.Background(), ownID)
		_ = cs.Delete(context.Background(), inheritedID)
		_ = cs.Delete(context.Background(), foreignID)
	})
	if err := cs.Inherit(context.Background(), db.CredentialInheritance{
		ChildTaskID: childID, SourceTaskID: parentID, CredentialID: inheritedID,
		ScopeBasis: db.InheritManual, Score: 10, Reason: "fixture",
	}); err != nil {
		t.Fatal(err)
	}

	ss := db.NewSessionStore(m.PG(), []byte("session-dedup-test-master-key!!"))
	s := &Server{
		m: m, credStore: cs, sessStore: ss, sessReg: session.NewRegistry(), ctx: context.Background(),
	}
	childCtx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: childID})
	otherCtx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: otherID})
	tool := s.registerSessionTool()

	call := func(ctx context.Context, payload map[string]any) map[string]any {
		t.Helper()
		raw, _ := json.Marshal(payload)
		res, cerr := tool.Call(ctx, raw, &actool.ToolContext{})
		if cerr != nil {
			t.Fatalf("Call: %v", cerr)
		}
		if res.IsError {
			t.Fatalf("unexpected tool error: %s", res.Flatten())
		}
		return toolResultJSON(t, res)
	}

	// 1. Initial SSH registration with own credential_id verifies credential.
	out1 := call(childCtx, map[string]any{
		"kind":          "ssh",
		"host":          "192.168.52.20",
		"port":          22,
		"username":      "ops",
		"password":      "fixture-ssh-pass",
		"credential_id": ownID,
	})
	if out1["reused"] != nil {
		t.Fatalf("first registration should not set reused=true: %#v", out1)
	}
	if out1["credential_verified"] != true {
		t.Fatalf("logical ssh registration with own credential_id should verify credential: %#v", out1)
	}
	sid1 := int64(out1["session_id"].(float64))
	ownCred, _ := cs.Get(context.Background(), ownID)
	if ownCred == nil || !ownCred.Verified {
		t.Fatalf("own credential should be verified=true: %+v", ownCred)
	}

	// Backdate last_beat so we can verify Touch updates heartbeat on reuse.
	oldBeat := time.Now().Add(-1 * time.Hour)
	if _, uerr := m.PG().Exec(`UPDATE sessions SET last_beat=$2 WHERE id=$1`, sid1, oldBeat); uerr != nil {
		t.Fatal(uerr)
	}

	// 2. Duplicate registration by normalized URL reuses sid1, touches heartbeat, verifies inherited credential.
	out2 := call(childCtx, map[string]any{
		"kind":          "ssh",
		"url":           "SSH://192.168.52.20/",
		"credential_id": inheritedID,
	})
	if int64(out2["session_id"].(float64)) != sid1 || out2["reused"] != true {
		t.Fatalf("expected reuse of session %d, got %#v", sid1, out2)
	}
	if out2["credential_verified"] != true {
		t.Fatalf("reused ssh session with inherited credential_id should verify credential: %#v", out2)
	}
	inhCred, _ := cs.Get(context.Background(), inheritedID)
	if inhCred == nil || !inhCred.Verified {
		t.Fatalf("inherited credential should be verified=true: %+v", inhCred)
	}
	rec1, _ := ss.Get(context.Background(), sid1)
	if rec1 == nil || !rec1.LastBeat.After(oldBeat.Add(30*time.Minute)) {
		t.Fatalf("expected Touch to advance last_beat, got %+v (old=%v)", rec1, oldBeat)
	}

	// 3. Duplicate registration by (kind, host_asset_id, username) with foreign credential_id:
	// reuses sid1 and attaches non-fatal warning without marking foreign credential verified.
	out3 := call(childCtx, map[string]any{
		"kind":          "ssh",
		"url":           "ssh://ops@192.168.52.20:2222",
		"username":      "ops",
		"credential_id": foreignID,
	})
	if int64(out3["session_id"].(float64)) != sid1 || out3["reused"] != true {
		t.Fatalf("expected reuse by kind+host_asset_id+username, got %#v", out3)
	}
	if warn, _ := out3["credential_warning"].(string); !strings.Contains(warn, "不属于本任务") {
		t.Fatalf("expected non-fatal foreign credential warning, got %#v", out3)
	}
	forCred, _ := cs.Get(context.Background(), foreignID)
	if forCred == nil || forCred.Verified {
		t.Fatalf("foreign credential must stay unverified: %+v", forCred)
	}

	// Verify only 1 session row exists for childID.
	var childCount int
	if err := m.PG().QueryRow(`SELECT count(*) FROM sessions WHERE created_by_task=$1`, childID).Scan(&childCount); err != nil {
		t.Fatal(err)
	}
	if childCount != 1 {
		t.Fatalf("expected 1 session row for task %d, got %d", childID, childCount)
	}

	// 4. Different task does NOT reuse childID's session.
	outOther := call(otherCtx, map[string]any{
		"kind":     "ssh",
		"host":     "192.168.52.20",
		"port":     22,
		"username": "ops",
	})
	if int64(outOther["session_id"].(float64)) == sid1 || outOther["reused"] != nil {
		t.Fatalf("other task must create its own session, got %#v", outOther)
	}

	// 5. Marking sid1 dead allows creating a fresh session in childID.
	if err := ss.UpdateStatus(context.Background(), sid1, db.SessionDead); err != nil {
		t.Fatal(err)
	}
	out4 := call(childCtx, map[string]any{
		"kind":     "ssh",
		"host":     "192.168.52.20",
		"port":     22,
		"username": "ops",
	})
	if int64(out4["session_id"].(float64)) == sid1 || out4["reused"] != nil {
		t.Fatalf("dead session must not be reused, got %#v", out4)
	}
}

func TestSessionHTTPDedup(t *testing.T) {
	pg := openIntranetTestDB(t)
	task, err := pg.CreateTask("http session dedup test", "verify http dedup", nil, 0, 0)
	if err != nil {
		t.Fatalf("CreateTask: %v", err)
	}
	t.Cleanup(func() {
		_, _ = pg.Exec(`DELETE FROM sessions WHERE created_by_task=$1`, task.ID)
		_ = pg.DeleteTask(task.ID)
	})

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		cmdVal := r.Form.Get("cmd")
		cmdVal = strings.TrimPrefix(cmdVal, "echo ")
		cmdVal = strings.TrimSuffix(strings.TrimSpace(cmdVal), "2>&1")
		cmdVal = strings.TrimSpace(cmdVal)
		cmdVal = strings.ReplaceAll(cmdVal, "$((40+2))", "42")
		_, _ = w.Write([]byte(cmdVal))
	}))
	t.Cleanup(srv.Close)

	store := db.NewSessionStore(pg, []byte("http-dedup-test-master-key!!!!"))
	s := &Server{
		m:         &Manager{pg: pg, assets: pg.Assets()},
		sessStore: store,
		sessReg:   session.NewRegistry(),
		ctx:       context.Background(),
	}
	ctx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: task.ID})
	tool := s.registerSessionTool()

	in, _ := json.Marshal(map[string]any{
		"url":      srv.URL + "/shell.php",
		"password": "cmd",
		"lang":     "phpcmd",
	})
	res1, err := tool.Call(ctx, in, &actool.ToolContext{})
	if err != nil || res1.IsError {
		t.Fatalf("first HTTP register failed: err=%v res=%s", err, res1.Flatten())
	}
	out1 := toolResultJSON(t, res1)
	id1 := int64(out1["session_id"].(float64))
	t.Cleanup(func() { s.sessReg.Remove(id1) })
	if out1["reused"] != nil {
		t.Fatalf("first HTTP registration should not set reused: %#v", out1)
	}

	res2, err := tool.Call(ctx, in, &actool.ToolContext{})
	if err != nil || res2.IsError {
		t.Fatalf("second HTTP register failed: err=%v res=%s", err, res2.Flatten())
	}
	out2 := toolResultJSON(t, res2)
	if int64(out2["session_id"].(float64)) != id1 || out2["reused"] != true {
		t.Fatalf("expected HTTP session %d reuse, got %#v", id1, out2)
	}

	var count int
	if err := pg.QueryRow(`SELECT count(*) FROM sessions WHERE created_by_task=$1`, task.ID).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("expected 1 HTTP session row for task %d, got %d", task.ID, count)
	}
}
