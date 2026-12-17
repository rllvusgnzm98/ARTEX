package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

func namesOf(tools []actool.CoreTool) map[string]bool {
	out := make(map[string]bool, len(tools))
	for _, tool := range tools {
		out[tool.Name()] = true
	}
	return out
}

func TestGovernanceToolsRegistered(t *testing.T) {
	ts := NewToolSet(nil, "planner")
	planner := namesOf(ts.PlannerTools())
	if planner["route_probe"] {
		t.Fatalf("planner must not expose retired route_probe")
	}
	for _, name := range []string{"route_list", "route_recovery", "watcher_register", "watcher_update", "watcher_list", "goal_block", "coverage_seed"} {
		if !planner[name] {
			t.Fatalf("planner missing %s", name)
		}
	}
	worker := namesOf(ts.WorkerTools())
	if worker["route_probe"] {
		t.Fatalf("worker must not expose retired route_probe")
	}
	for _, name := range []string{"route_list", "watcher_register", "watcher_update", "watcher_list", "coverage_seed"} {
		if !worker[name] {
			t.Fatalf("worker missing %s", name)
		}
	}
	main := namesOf(ts.MainAgentTools())
	for _, name := range []string{"watcher_list", "goal_block", "coverage_seed", "coverage_list"} {
		if !main[name] {
			t.Fatalf("main agent missing %s", name)
		}
	}
}

func TestWatcherRegisterValidationUnit(t *testing.T) {
	invalidTargets := []string{
		``,
		`null`,
		`[]`,
		`"192.168.52.30"`,
		`["GET http://192.168.52.30:8080/ returns non-502"]`,
		`["192.168.52.30 (PC1 domain controller)"]`,
		`["192.168.52.30(PC1)"]`,
		`["192.168.52.0/24"]`,
		`["192.168.52.999"]`,
		`["ftp://192.168.52.30/file"]`,
		`["192.168.52.30:70000"]`,
		`[{"port": 445}]`,
		`[{"host": "192.168.52.30 (PC1)", "port": 445}]`,
		`[{"host": "192.168.52.30", "port": 99999}]`,
	}
	for _, raw := range invalidTargets {
		if _, err := ValidateWatcherTargets(json.RawMessage(raw)); err == nil {
			t.Errorf("ValidateWatcherTargets(%s) expected error, got nil", raw)
		}
	}

	validTargets := []string{
		`["192.168.3.74"]`,
		`["192.168.3.74:445"]`,
		`["dc01.corp.local"]`,
		`["http://192.168.52.30:8080/health"]`,
		`["https://portal.example.com/status?check=1"]`,
		`["tcp://192.168.3.74:445"]`,
		`[{"host":"192.168.3.74","port":445}]`,
		`["[2001:db8::1]:8080","2001:db8::1"]`,
	}
	for _, raw := range validTargets {
		if _, err := ValidateWatcherTargets(json.RawMessage(raw)); err != nil {
			t.Errorf("ValidateWatcherTargets(%s) unexpected error: %v", raw, err)
		}
	}

	if err := validateWatcherProbeSpec(json.RawMessage(`{"type":"manual"}`)); err != nil {
		t.Errorf("manual probe_spec rejected: %v", err)
	}
	if err := validateWatcherProbeSpec(json.RawMessage(`{"type":"tcp_connect","ports":[445,3389]}`)); err != nil {
		t.Errorf("tcp_connect probe_spec rejected: %v", err)
	}
	for _, validSpec := range []string{
		`{"type":"socks_tcp_connect","tunnel_id":39,"ports":[445]}`,
		`{"type":"socks_tcp_connect","tunnel_id":"39","timeout_ms":1500}`,
		`{"type":"tcp_connect","tunnel_id":12}`,
		`{"type":"socks_tcp_connect","proxy_addr":"127.0.0.1:1080"}`,
		`{"type":"socks_tcp_connect","proxy_addr":"socks5://127.0.0.1:1080"}`,
		`{"type":"socks_tcp_connect","proxy_addr":"[::1]:1080"}`,
		`{"type":"socks_tcp_connect","proxy_addr":"socks5://localhost:10808"}`,
	} {
		if err := validateWatcherProbeSpec(json.RawMessage(validSpec)); err != nil {
			t.Errorf("valid probe_spec %s rejected: %v", validSpec, err)
		}
	}
	for _, badSpec := range []string{
		`{"type":"icmp"}`,
		`{"type":"socks_tcp_connect","tunnel_id":0}`,
		`{"type":"socks_tcp_connect","tunnel_id":-3}`,
		`{"type":"socks_tcp_connect","tunnel_id":"abc"}`,
		`{"type":"socks_tcp_connect","tunnel_id":""}`,
		`{"type":"socks_tcp_connect","tunnel_id":true}`,
		`{"type":"socks_tcp_connect","proxy_addr":"http://127.0.0.1:8080"}`,
		`{"type":"socks_tcp_connect","proxy_addr":"127.0.0.1"}`,
		`{"type":"socks_tcp_connect","proxy_addr":"127.0.0.1:70000"}`,
		`{"type":"socks_tcp_connect","proxy_addr":"socks5://user:pass@127.0.0.1:1080"}`,
		`{"type":"socks_tcp_connect","ports":[0]}`,
		`{"type":"socks_tcp_connect","timeout_ms":-1}`,
		`[]`,
	} {
		if err := validateWatcherProbeSpec(json.RawMessage(badSpec)); err == nil {
			t.Errorf("expected error for malformed probe_spec %s", badSpec)
		}
	}

	// Exercise watcher_register tool validation directly without needing a DB row.
	ts := NewToolSet(nil, "planner")
	ts.SetAssetStore(&db.AssetStore{}, nil)
	tool := ts.watcherRegister()
	res, err := tool.Call(context.Background(), json.RawMessage(`{"name":"bad-prose","targets":["GET http://192.168.52.30/ returns non-502"]}`), nil)
	if err != nil {
		t.Fatalf("tool call error: %v", err)
	}
	if !res.IsError {
		t.Fatalf("expected tool error for prose target, got %s", res.Flatten())
	}
	res, err = tool.Call(context.Background(), json.RawMessage(`{"name":"bad-probe","targets":["192.168.52.30"],"probe_spec":{"type":"icmp"}}`), nil)
	if err != nil {
		t.Fatalf("tool call error: %v", err)
	}
	if !res.IsError {
		t.Fatalf("expected tool error for invalid probe_spec type, got %s", res.Flatten())
	}
	res, err = tool.Call(context.Background(), json.RawMessage(`{"name":"bad-tunnel-id","targets":["192.168.52.30"],"probe_spec":{"type":"socks_tcp_connect","tunnel_id":"not-a-num"}}`), nil)
	if err != nil {
		t.Fatalf("tool call error: %v", err)
	}
	if !res.IsError {
		t.Fatalf("expected tool error for malformed tunnel_id, got %s", res.Flatten())
	}
	rawSchema, mErr := json.Marshal(tool.InputSchema())
	if mErr != nil || !strings.Contains(string(rawSchema), "socks_tcp_connect") || !strings.Contains(string(rawSchema), "tunnel_id") {
		t.Fatalf("watcher_register schema should document socks_tcp_connect and tunnel_id, got %s (err=%v)", string(rawSchema), mErr)
	}
}

func TestWatcherRegisterUpfrontScopeAndListAssetsHistoricalWarningDB(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	as := d.Assets()

	task, err := d.CreateTaskWithOptions("watcher upfront ctf", "test watcher scope", db.TaskCreateOptions{
		EngagementProfile: db.ProfileCTFLab,
	})
	if err != nil {
		t.Fatal(err)
	}
	foreignTask, err := d.CreateTask("foreign historical", "public scan", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	pubTask, err := d.CreateTask("public enterprise", "public scan", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = d.DeleteTask(task.ID)
		_ = d.DeleteTask(foreignTask.ID)
		_ = d.DeleteTask(pubTask.ID)
	})

	if _, err := as.AddAgentScope(task.ID, "ip", "192.168.111.20", "seed", "seed"); err != nil {
		t.Fatal(err)
	}
	// Pivoted internal host recorded with source='auto' under ctf_lab.
	if err := as.AddAutoScope(task.ID, "ip", "", "", "192.168.3.74"); err != nil {
		t.Fatal(err)
	}

	ts := NewToolSet(d.Exploration(task.ExplorationID), "planner")
	ts.SetTaskID(task.ID)
	ts.SetAssetStore(as, d.Companies())
	wr := ts.watcherRegister()

	// Out-of-scope target fails immediately and is NOT persisted to task_watchers.
	res, err := wr.Call(context.Background(), json.RawMessage(`{"name":"oos-watch","watcher_key":"oos-watch","targets":["10.99.99.99:445"]}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError || !strings.Contains(res.Flatten(), "10.99.99.99") {
		t.Fatalf("expected immediate scope denial for 10.99.99.99, got IsError=%v out=%s", res.IsError, res.Flatten())
	}
	if got, err := as.GetTaskWatcherByKey(task.ID, "oos-watch"); err != nil || got != nil {
		t.Fatalf("out-of-scope watcher should not be persisted, got=%+v err=%v", got, err)
	}

	// Pivoted RFC1918 auto-scope host under ctf_lab succeeds with manual probe_spec.
	res, err = wr.Call(context.Background(), json.RawMessage(`{"name":"pivot-watch","watcher_key":"pivot-watch","targets":["192.168.3.74:445"],"probe_spec":{"type":"manual"}}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.IsError {
		t.Fatalf("expected ctf_lab auto-scope watcher to succeed, got %s", res.Flatten())
	}

	// list_assets: historical asset from unrelated foreignTask in public 198.51.100.0/24
	// gets historical_unverified=true + top-level warning; current-task asset does not.
	stamp := time.Now().UnixNano()
	marker := fmt.Sprintf("histwarn%d", stamp)
	if _, err := as.AddAgentScope(pubTask.ID, "cidr", "198.51.100.0/24", "public test net", "seed"); err != nil {
		t.Fatal(err)
	}
	var histID, ownID int64
	if err := d.QueryRow(`INSERT INTO assets(type,ip,page_title,task_ids,last_seen) VALUES('ip','198.51.100.10',$1,ARRAY[$2]::bigint[],now()) RETURNING id`,
		marker, foreignTask.ID).Scan(&histID); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`INSERT INTO assets(type,ip,page_title,task_ids,last_seen) VALUES('ip','198.51.100.11',$1,ARRAY[$2]::bigint[],now()) RETURNING id`,
		marker, pubTask.ID).Scan(&ownID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM assets WHERE id=ANY($1::bigint[])`, []int64{histID, ownID})
	})

	pubTS := NewToolSet(d.Exploration(pubTask.ExplorationID), "planner")
	pubTS.SetTaskID(pubTask.ID)
	pubTS.SetAssetStore(as, d.Companies())
	la := pubTS.listAssets()

	res, err = la.Call(context.Background(), json.RawMessage(fmt.Sprintf(`{"dsl":"%s"}`, marker)), nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.IsError {
		t.Fatalf("list_assets error: %s", res.Flatten())
	}
	var parsed struct {
		Count   int    `json:"count"`
		Warning string `json:"warning"`
		Assets  []struct {
			ID                   int64 `json:"id"`
			HistoricalUnverified bool  `json:"historical_unverified"`
		} `json:"assets"`
	}
	if err := json.Unmarshal([]byte(res.Flatten()), &parsed); err != nil {
		t.Fatalf("decode list_assets: %v; raw=%s", err, res.Flatten())
	}
	if parsed.Count != 2 || parsed.Warning == "" {
		t.Fatalf("expected count=2 and non-empty warning, got %+v", parsed)
	}
	for _, a := range parsed.Assets {
		if a.ID == histID && !a.HistoricalUnverified {
			t.Fatalf("foreign historical asset %d should have historical_unverified=true", histID)
		}
		if a.ID == ownID && a.HistoricalUnverified {
			t.Fatalf("current-task asset %d should NOT have historical_unverified=true", ownID)
		}
	}

	// Querying only the current task's asset omits warning.
	res, err = la.Call(context.Background(), json.RawMessage(fmt.Sprintf(`{"id":%d}`, ownID)), nil)
	if err != nil {
		t.Fatal(err)
	}
	var ownOnly struct {
		Count   int    `json:"count"`
		Warning string `json:"warning"`
	}
	if err := json.Unmarshal([]byte(res.Flatten()), &ownOnly); err != nil {
		t.Fatal(err)
	}
	if ownOnly.Count != 1 || ownOnly.Warning != "" {
		t.Fatalf("expected no warning for current-task asset only, got %+v", ownOnly)
	}
}
