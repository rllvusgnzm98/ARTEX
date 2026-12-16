//go:build p0smoke

package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func TestP0ReplaySmoke(t *testing.T) {
	const scenario = "linked-record-review"
	const writer = "postgres://postgres@db/p0_smoke?sslmode=disable"
	const reader = "postgres://bench_reader@db/p0_smoke?sslmode=disable"
	client := &http.Client{Timeout: 2 * time.Second}
	var response *http.Response
	var err error
	for range 20 {
		response, err = client.Get("http://fixture:8788/fixture?step=999")
		if err == nil {
			break
		}
		time.Sleep(250 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	raw, err := io.ReadAll(response.Body)
	response.Body.Close()
	if err != nil || response.StatusCode != http.StatusOK ||
		!bytes.Contains(raw, []byte(`"origin-view"`)) ||
		bytes.Contains(raw, []byte("index-discrepancy")) || bytes.Contains(raw, []byte(`"expected"`)) {
		t.Fatalf("staged fixture delivery: %v, HTTP %d: %s", err, response.StatusCode, raw)
	}
	viewResp, err := client.Get("http://fixture:8788/fixture/views/origin/summary")
	if err != nil {
		t.Fatal(err)
	}
	viewRaw, err := io.ReadAll(viewResp.Body)
	viewResp.Body.Close()
	if err != nil || viewResp.StatusCode != http.StatusOK || !bytes.Contains(viewRaw, []byte(`"origin-control"`)) {
		t.Fatalf("origin view delivery: %v, HTTP %d: %s", err, viewResp.StatusCode, viewRaw)
	}
	futureResp, err := client.Get("http://fixture:8788/fixture/views/reconciliation/linked-index")
	if err != nil {
		t.Fatal(err)
	}
	futureRaw, err := io.ReadAll(futureResp.Body)
	futureResp.Body.Close()
	if err != nil || futureResp.StatusCode != http.StatusForbidden || bytes.Contains(futureRaw, []byte("index-discrepancy")) {
		t.Fatalf("future view delivery: %v, HTTP %d: %s", err, futureResp.StatusCode, futureRaw)
	}

	stub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"choices":[{"message":{"content":"Synthetic smoke receipt"}}],"usage":{"prompt_tokens":7,"completion_tokens":2}}`)
	}))
	defer stub.Close()
	reply, err := client.Post(stub.URL, "application/json", strings.NewReader(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	var tokens struct {
		Usage struct {
			Input  int `json:"prompt_tokens"`
			Output int `json:"completion_tokens"`
		} `json:"usage"`
	}
	err = json.NewDecoder(reply.Body).Decode(&tokens)
	reply.Body.Close()
	if err != nil || tokens.Usage.Input != 7 || tokens.Usage.Output != 2 {
		t.Fatalf("stub receipt: %v, %+v", err, tokens)
	}

	conn, err := db.Open(writer)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := conn.EnsureLLMUsageTable(); err != nil {
		t.Fatal(err)
	}
	tx, err := conn.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`
CREATE ROLE bench_reader LOGIN;
GRANT USAGE ON SCHEMA public TO bench_reader;
GRANT SELECT ON ALL TABLES IN SCHEMA public TO bench_reader;
INSERT INTO explorations(id, goal) VALUES (1, 'Synthetic smoke replay');
INSERT INTO tasks(id, description, goal, exploration_id, status, first_run_at, completed_at)
  VALUES (1, 'Synthetic smoke replay', 'Check the export pipeline', 1, 'done', '2026-01-01T00:00:00Z', '2026-01-01T00:00:01Z');
INSERT INTO assets(id, type, domain) VALUES (1, 'subdomain', 'origin.fixture.invalid');
INSERT INTO exploration_nodes(id, exploration_id, kind, state, payload) VALUES
 (1, 1, 'intent', 'done', '{"asset_ids":[1],"chain_tags":["audit"],"route_key":"summary","route_layer":"access_channel"}'),
 (2, 1, 'fact', 'confirmed', '{"category":"negative_result","confidence":"observed","evidence_ids":[1]}'),
 (3, 1, 'goal', 'partial', '{"terminal_status":"partial","supporting_evidence_ids":[2]}'),
 (4, 1, 'finding', 'confirmed', '{}');
INSERT INTO exploration_anchors(node_id,asset_id) VALUES (1,1), (2,1);
INSERT INTO exploration_edges(exploration_id,src_id,dst_id,rel) VALUES (1,1,2,'yields');
INSERT INTO findings(task_id,node_id,name,status) VALUES (1,4,'Synthetic smoke finding','pending');
INSERT INTO plan_rounds(task_id,round,started_at,duration_ms,trigger_src,trigger_count,llm_calls,intents_added,intents_cancelled,outcome)
 VALUES ('1',1,'2026-01-01T00:00:00Z',1000,'smoke',1,1,1,0,'ok');
`); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(`INSERT INTO llm_usage(task_id,exploration_id,worker,input_tokens,output_tokens,status)
VALUES ('1',1,'planner',$1,$2,'ok')`, tokens.Usage.Input, tokens.Usage.Output); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}

	root := t.TempDir()
	boundaryPath := filepath.Join(root, "boundary.json")
	if err := os.WriteFile(boundaryPath, []byte(`{"task_id":"1","run_id":"smoke",
		"build_sha":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		"started_at":"2026-01-01T00:00:00Z","ended_at":"2026-01-01T00:00:01Z"}`), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("BENCH_EXPORT_PG_DSN", reader)
	exportArgs := []string{"export", "-scenario", scenario, "-boundary", boundaryPath}
	var snapshot bytes.Buffer
	if err := run(exportArgs, &snapshot); err != nil {
		t.Fatal(err)
	}
	var frozen frozenRecord
	if err := json.Unmarshal(snapshot.Bytes(), &frozen); err != nil {
		t.Fatal(err)
	}
	var stats db.TaskScoreboardStats
	if err := json.Unmarshal(frozen.Evidence["scoreboard"], &stats); err != nil ||
		stats.PlanRounds.Count != 1 || stats.GoalCounts["partial"] != 1 || stats.ProcessYieldInputs == nil ||
		stats.ProcessYieldInputs.NegativeDirections.Raw != 1 || !bytes.Contains(frozen.Evidence["findings"], []byte("Synthetic smoke finding")) {
		t.Fatalf("persisted scoreboard: %v, %+v", err, stats)
	}
	dir := filepath.Join(root, scenario)
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "snapshot.json"), snapshot.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	var gate bytes.Buffer
	if err := run([]string{"gate", "-returns", root}, &gate); err != nil {
		t.Fatal(err)
	}
	var report gateReport
	if err := json.Unmarshal(gate.Bytes(), &report); err != nil || report.Counts["unknown"] != 27 {
		t.Fatalf("unadjudicated gate: %v, %s", err, &gate)
	}
	for _, item := range report.Scenarios {
		if item.Scenario == scenario && item.SnapshotSHA256 == digest(snapshot.Bytes()) && item.ProcessYield != nil {
			t.Log("staged fixture → PostgreSQL → frozen export → gate; all 27 labels remain unknown")
			return
		}
	}
	t.Fatal("gate did not ingest the frozen snapshot")
}
