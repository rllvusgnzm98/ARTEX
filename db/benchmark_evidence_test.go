package db

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"reflect"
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
INSERT INTO assets(id, type, domain, root_domain, ip, port, url, service_type, service_name, method)
 VALUES (12, 'endpoint', 'fixture.example', 'example', '192.0.2.1', 80, 'http://fixture.example/records', 'http', 'records', 'GET');
INSERT INTO assets(id, type, app_name, bundle_id) VALUES (11, 'app', 'Fixture', 'example.fixture');
INSERT INTO asset_collections(id, name, nkey, query) VALUES
 (21, 'Fixture A', 'fixture-a', 'text not exported'),
 (22, 'Fixture B', 'fixture-b', 'text not exported'),
 (23, 'Not scoped', 'not-scoped', 'text not exported');
INSERT INTO asset_collection_members(collection_id, asset_id) VALUES (22, 11), (21, 12), (23, 11), (21, 11);
INSERT INTO task_scope(id, task_id, kind, net, source, reason)
 VALUES (2, 1, 'cidr', '192.0.2.0/24', 'manual', 'text not exported');
INSERT INTO task_scope(id, task_id, kind, domain, source) VALUES (1, 1, 'subdomain', 'fixture.example', 'seed');
INSERT INTO task_scope(id, task_id, kind, collection_id, source) VALUES
 (4, 1, 'collection', 22, 'seed'), (3, 1, 'collection', 21, 'manual');
INSERT INTO exploration_nodes(id, exploration_id, kind, state, payload) VALUES
 (1, 1, 'intent', 'done', '{"asset_ids":[12],"chain_tags":["audit"],"route_key":"fixture","route_layer":"access_channel","execution_mode":"analysis"}'),
 (2, 1, 'fact', 'confirmed', '{"category":"negative_result","confidence":"observed","evidence":"text not exported","subject_provenance":"target_native","invalidates_finding_ids":[3]}'),
 (3, 1, 'finding', 'confirmed', '{}'),
 (4, 1, 'goal', 'partial', '{"terminal_status":"partial","supporting_evidence_ids":[2,3],"unresolved_blockers":["missing attestation"],"required_external_condition":"attestation available","report_ready":false,"terminal_reason":"text not exported","report_summary":"text not exported"}'),
 (5, 1, 'digest', 'active', '{}');
INSERT INTO exploration_anchors(node_id, asset_id) VALUES (1, 12), (2, 12);
INSERT INTO exploration_edges(exploration_id, src_id, dst_id, rel)
 VALUES (1, 1, 2, 'yields'), (1, 1, 3, 'yields'), (1, 4, 1, 'spawns'), (1, 5, 2, 'covers');
INSERT INTO objective_evidence(id, task_id, goal_node_id, evidence_node_id, proof_type, confidence, provenance, scope_status, artifact_ids, note)
 VALUES
 (2, 1, 4, 3, 'supports', 'observed', 'target_native', 'in_scope', '[8]', 'text not exported'),
 (1, 1, 4, 2, 'supports', 'observed', 'target_native', 'in_scope', '[7]', 'text not exported'),
 (3, 999, 9, 9, 'supports', 'observed', 'unknown', 'unknown', '[]', 'not this task');
INSERT INTO findings(task_id, node_id, name, evidence) VALUES (1, 3, 'synthetic', 'text not exported');
`)
	evidence, err := readBenchmarkEvidence(ctx, tx, 1)
	if err != nil {
		t.Fatal(err)
	}
	if len(evidence) != 9 {
		t.Errorf("got %d evidence sections, want 9", len(evidence))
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
	}
	for key, data := range evidence {
		if bytes.Contains(data, []byte("text not exported")) {
			t.Errorf("evidence %s retained free-text evidence", key)
		}
	}
	assertJSON := func(key, expected string) {
		t.Helper()
		var got, want any
		if err := json.Unmarshal(evidence[key], &got); err != nil {
			t.Fatalf("%s: %v", key, err)
		}
		if err := json.Unmarshal([]byte(expected), &want); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("unexpected %s: %s", key, evidence[key])
		}
	}
	assertJSON("assets", `[
 {"id":11,"type":"app","domain":null,"root_domain":null,"ip":null,"port":null,"app_name":"Fixture","bundle_id":"example.fixture","url":null,"service_type":null,"service_name":null,"method":null},
 {"id":12,"type":"endpoint","domain":"fixture.example","root_domain":"example","ip":"192.0.2.1","port":80,"app_name":null,"bundle_id":null,"url":"http://fixture.example/records","service_type":"http","service_name":"records","method":"GET"}
]`)
	assertJSON("task_scope", `[
 {"id":1,"kind":"subdomain","company_id":null,"collection_id":null,"domain":"fixture.example","net":null,"value":null,"source":"seed"},
 {"id":2,"kind":"cidr","company_id":null,"collection_id":null,"domain":null,"net":"192.0.2.0/24","value":null,"source":"manual"},
 {"id":3,"kind":"collection","company_id":null,"collection_id":21,"domain":null,"net":null,"value":null,"source":"manual"},
 {"id":4,"kind":"collection","company_id":null,"collection_id":22,"domain":null,"net":null,"value":null,"source":"seed"}
]`)
	assertJSON("asset_collection_members", `[
 {"collection_id":21,"asset_id":11},{"collection_id":21,"asset_id":12},{"collection_id":22,"asset_id":11}
]`)
	assertJSON("objective_evidence", `[
 {"id":1,"goal_node_id":4,"evidence_node_id":2,"proof_type":"supports","confidence":"observed","provenance":"target_native","scope_status":"in_scope","artifact_ids":[7]},
 {"id":2,"goal_node_id":4,"evidence_node_id":3,"proof_type":"supports","confidence":"observed","provenance":"target_native","scope_status":"in_scope","artifact_ids":[8]}
]`)
	assertJSON("edges", `[
 {"src_id":1,"dst_id":2,"rel":"yields"},{"src_id":1,"dst_id":3,"rel":"yields"},
 {"src_id":4,"dst_id":1,"rel":"spawns"},{"src_id":5,"dst_id":2,"rel":"covers"}
]`)
	var nodes []struct {
		ID                    int64    `json:"id"`
		SupportingEvidenceIDs []int64  `json:"supporting_evidence_ids"`
		InvalidatesFindingIDs []int64  `json:"invalidates_finding_ids"`
		SubjectProvenance     string   `json:"subject_provenance"`
		UnresolvedBlockers    []string `json:"unresolved_blockers"`
		ExternalCondition     string   `json:"required_external_condition"`
		ReportReady           *bool    `json:"report_ready"`
		HasTerminalReason     bool     `json:"has_terminal_reason"`
		HasReportSummary      bool     `json:"has_report_summary"`
	}
	if err := json.Unmarshal(evidence["nodes"], &nodes); err != nil {
		t.Fatal(err)
	}
	if len(nodes) != 4 || nodes[3].ID != 4 || !slices.Equal(nodes[3].SupportingEvidenceIDs, []int64{2, 3}) {
		t.Fatalf("partial goal lost supporting evidence references: %s", evidence["nodes"])
	}
	fact, goal := nodes[1], nodes[3]
	if fact.SubjectProvenance != "target_native" || !slices.Equal(fact.InvalidatesFindingIDs, []int64{3}) {
		t.Errorf("missing fact provenance or invalidation: %+v", fact)
	}
	if !slices.Equal(goal.UnresolvedBlockers, []string{"missing attestation"}) || goal.ExternalCondition != "attestation available" ||
		goal.ReportReady == nil || *goal.ReportReady || !goal.HasTerminalReason || !goal.HasReportSummary {
		t.Errorf("missing goal disposition: %+v", goal)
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
