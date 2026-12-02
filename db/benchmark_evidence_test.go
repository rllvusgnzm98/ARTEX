package db

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

func TestReadBenchmarkEvidencePG(t *testing.T) {
	conn, err := sql.Open("pgx", testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	ctx := t.Context()
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	exec := func(query string) {
		t.Helper()
		if _, err := tx.ExecContext(ctx, query); err != nil {
			t.Fatal(err)
		}
	}
	exec("CREATE SCHEMA benchmark_evidence_test; SET LOCAL search_path TO benchmark_evidence_test")
	exec(schemaSQL)
	exec(llmUsageSchema)
	exec(`
INSERT INTO explorations(id, goal) VALUES (1, 'bench');
INSERT INTO tasks(id, description, goal, exploration_id, status) VALUES (1, 'bench', 'bench', 1, 'done');
INSERT INTO exploration_nodes(id, exploration_id, kind, state, payload) VALUES
 (1, 1, 'intent', 'done', '{"asset_ids":[12],"chain_tags":["audit"],"route_key":"fixture","route_layer":"access_channel","execution_mode":"analysis"}'),
 (2, 1, 'fact', 'confirmed', '{"category":"negative_result","confidence":"observed","evidence":"text not exported"}'),
 (3, 1, 'finding', 'confirmed', '{}'),
 (4, 1, 'goal', 'partial', '{"terminal_status":"partial","supporting_evidence_ids":[2,3]}');
INSERT INTO exploration_edges(exploration_id, src_id, dst_id, rel) VALUES (1, 1, 2, 'yields'), (1, 1, 3, 'yields');
INSERT INTO findings(task_id, node_id, name, evidence) VALUES (1, 3, 'synthetic', 'text not exported');
`)
	evidence, err := readBenchmarkEvidence(ctx, tx, 1)
	if err != nil {
		t.Fatal(err)
	}
	if len(evidence) != 5 {
		t.Fatalf("unexpected evidence: %v", evidence)
	}
	for key, want := range map[string][]string{
		"task":     {`"done"`},
		"nodes":    {`"negative_result"`, `"observed"`, `"route_key": "fixture"`, `"terminal_status": "partial"`, `"has_evidence_text": true`},
		"edges":    {`"yields"`},
		"findings": {`"pending"`, `"synthetic"`},
	} {
		for _, part := range want {
			if !bytes.Contains(evidence[key], []byte(part)) {
				t.Errorf("evidence %s missing %s: %s", key, part, evidence[key])
			}
		}
		if bytes.Contains(evidence[key], []byte("text not exported")) {
			t.Errorf("evidence %s retained free-text evidence", key)
		}
	}
	var nodes []struct {
		ID                    int64   `json:"id"`
		SupportingEvidenceIDs []int64 `json:"supporting_evidence_ids"`
	}
	if err := json.Unmarshal(evidence["nodes"], &nodes); err != nil {
		t.Fatal(err)
	}
	if len(nodes) != 4 || nodes[3].ID != 4 || !slices.Equal(nodes[3].SupportingEvidenceIDs, []int64{2, 3}) {
		t.Fatalf("partial goal lost supporting evidence references: %s", evidence["nodes"])
	}
	var stats TaskScoreboardStats
	if err := json.Unmarshal(evidence["scoreboard"], &stats); err != nil {
		t.Fatal(err)
	}
	if stats.TaskID != "1" || stats.FindingCounts["confirmed"] != 1 || stats.GoalCounts["partial"] != 1 {
		t.Fatalf("unexpected scoreboard row: %+v", stats)
	}
	exec(`
INSERT INTO explorations(id, goal) VALUES (2, 'unrelated');
INSERT INTO tasks(id, description, goal, exploration_id) VALUES (2, 'unrelated', 'unrelated', 2);
`)
	if _, err := readBenchmarkEvidence(ctx, tx, 1); err == nil || !strings.Contains(err.Error(), "sole task") {
		t.Fatalf("expected multi-task rejection, got %v", err)
	}
}
