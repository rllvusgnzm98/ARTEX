package db

import (
	"encoding/json"
	"slices"
	"testing"
)

func TestRecordFindingInheritsIntentAssetAndRoute(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()

	task, err := d.CreateTask("finding route inherit", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.DeleteTask(task.ID) }()

	logicalAsset, err := d.Assets().UpsertIP(UpsertIPReq{TaskID: task.ID, IP: "198.51.100.11"})
	if err != nil {
		t.Fatal(err)
	}
	extraAnchor, err := d.Assets().UpsertIP(UpsertIPReq{TaskID: task.ID, IP: "198.51.100.12"})
	if err != nil {
		t.Fatal(err)
	}
	es := d.Exploration(task.ExplorationID)
	intentID, err := es.AddIntentCtx(t.Context(), map[string]any{
		"summary":     "inspect archive index",
		"asset_ids":   []int64{logicalAsset},
		"chain_tags":  []string{"audit"},
		"route_key":   "index",
		"route_layer": "ACCESS_CHANNEL",
	}, 5, []int64{logicalAsset, extraAnchor}, "planner")
	if err != nil {
		t.Fatal(err)
	}

	// Omitting asset_ids/route_key/route_layer inherits the intent's declared asset_ids and route metadata.
	rec, err := es.RecordFinding(t.Context(), RecordFindingInput{
		TaskID:        task.ID,
		ExplorationID: task.ExplorationID,
		IntentID:      intentID,
		VulnClass:     "IDOR",
		Name:          "Archive audience mismatch",
		Severity:      "high",
		Summary:       "archive index leaks private records",
		Evidence:      "GET /records?view=index -> 200",
		Worker:        "w1",
	})
	if err != nil {
		t.Fatalf("RecordFinding: %v", err)
	}

	got, err := d.GetFinding(rec.FindingID)
	if err != nil {
		t.Fatalf("GetFinding: %v", err)
	}
	if !slices.Equal(got.AssetIDs, []int64{logicalAsset}) {
		t.Fatalf("GetFinding.AssetIDs = %v, want [%d]", got.AssetIDs, logicalAsset)
	}
	if got.RouteKey != "index" || got.RouteLayer != "access_channel" {
		t.Fatalf("GetFinding route = (%q, %q), want (%q, %q)", got.RouteKey, got.RouteLayer, "index", "access_channel")
	}

	meta, err := d.FindingMetaByNodeID(task.ID)
	if err != nil {
		t.Fatalf("FindingMetaByNodeID: %v", err)
	}
	if m := meta[rec.NodeID]; m.RouteKey != "index" || m.RouteLayer != "access_channel" || !slices.Equal(m.AssetIDs, []int64{logicalAsset}) {
		t.Fatalf("FindingMetaByNodeID = %+v", m)
	}

	exported, err := d.ListFindingsForExport(FindingFilter{}, []int64{rec.FindingID})
	if err != nil {
		t.Fatalf("ListFindingsForExport: %v", err)
	}
	if len(exported) != 1 || exported[0].RouteKey != "index" || exported[0].RouteLayer != "access_channel" {
		t.Fatalf("ListFindingsForExport = %+v", exported)
	}

	dedupMeta, err := es.FindingDedupMetadata([]int64{rec.FindingID})
	if err != nil {
		t.Fatalf("FindingDedupMetadata: %v", err)
	}
	if dm := dedupMeta[rec.FindingID]; dm.RouteKey != "index" || !slices.Equal(dm.AssetIDs, []int64{logicalAsset}) {
		t.Fatalf("FindingDedupMetadata = %+v", dm)
	}
}

func TestRecordFindingDistinctRouteKeysNotDeduplicated(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()

	task, err := d.CreateTask("finding route dedup", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.DeleteTask(task.ID) }()

	assetID, err := d.Assets().UpsertIP(UpsertIPReq{TaskID: task.ID, IP: "198.51.100.21"})
	if err != nil {
		t.Fatal(err)
	}
	es := d.Exploration(task.ExplorationID)
	i1, err := es.AddIntentCtx(t.Context(), map[string]any{
		"summary": "check summary route", "asset_ids": []int64{assetID}, "route_key": "summary", "route_layer": "access_channel",
	}, 5, []int64{assetID}, "planner")
	if err != nil {
		t.Fatal(err)
	}
	i2, err := es.AddIntentCtx(t.Context(), map[string]any{
		"summary": "check index route", "asset_ids": []int64{assetID}, "route_key": "index", "route_layer": "access_channel",
	}, 5, []int64{assetID}, "planner")
	if err != nil {
		t.Fatal(err)
	}

	first, err := es.RecordFinding(t.Context(), RecordFindingInput{
		TaskID: task.ID, ExplorationID: task.ExplorationID, IntentID: i1,
		VulnClass: "IDOR", Name: "Audience mismatch", Severity: "high",
		Summary: "discrepancy on /records", Evidence: "GET /records -> 200", Worker: "w1",
	})
	if err != nil {
		t.Fatalf("first RecordFinding: %v", err)
	}
	second, err := es.RecordFinding(t.Context(), RecordFindingInput{
		TaskID: task.ID, ExplorationID: task.ExplorationID, IntentID: i2,
		VulnClass: "IDOR", Name: "Audience mismatch", Severity: "high",
		Summary: "discrepancy on /records", Evidence: "GET /records -> 200", Worker: "w2",
	})
	if err != nil {
		t.Fatalf("second RecordFinding: %v", err)
	}
	if second.FindingID == first.FindingID {
		t.Fatalf("distinct route_key findings must not deduplicate, both got id %d", first.FindingID)
	}

	// Same route_key still deduplicates.
	dup, err := es.RecordFinding(t.Context(), RecordFindingInput{
		TaskID: task.ID, ExplorationID: task.ExplorationID, IntentID: i2,
		VulnClass: "IDOR", Name: "Audience mismatch", Severity: "high",
		Summary: "discrepancy on /records", Evidence: "GET /records -> 200", Worker: "w3",
	})
	if err != nil {
		t.Fatalf("dup RecordFinding: %v", err)
	}
	if dup.FindingID != second.FindingID {
		t.Fatalf("same route_key should deduplicate to %d, got %d", second.FindingID, dup.FindingID)
	}
}

func TestInsertArchiveRowsLegacyFindingsDefaultsRouteColumns(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()

	tx, err := d.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()

	var taskID int64
	var expID int64
	if err := tx.QueryRow(`INSERT INTO explorations(goal) VALUES ('legacy restore') RETURNING id`).Scan(&expID); err != nil {
		t.Fatal(err)
	}
	if err := tx.QueryRow(`INSERT INTO tasks(description, goal, exploration_id) VALUES ('legacy', 'legacy', $1) RETURNING id`, expID).Scan(&taskID); err != nil {
		t.Fatal(err)
	}

	raw, err := json.Marshal([]map[string]any{{
		"id":                      999001,
		"task_id":                 taskID,
		"vulnclass":               "IDOR",
		"name":                    "Legacy finding",
		"severity":                "high",
		"summary":                 "restored from pre-route archive",
		"evidence":                "poc",
		"worker":                  "w1",
		"asset_ids":               []int64{},
		"status":                  "pending",
		"report":                  "",
		"created_at":              "2026-01-01T00:00:00Z",
		"evidence_version":        0,
		"report_evidence_version": 0,
	}})
	if err != nil {
		t.Fatal(err)
	}
	if err := insertArchiveRows(tx, "findings", raw); err != nil {
		t.Fatalf("insertArchiveRows legacy findings failed: %v", err)
	}
	var rk, rl string
	if err := tx.QueryRow(`SELECT route_key, route_layer FROM findings WHERE id=999001`).Scan(&rk, &rl); err != nil {
		t.Fatal(err)
	}
	if rk != "" || rl != "" {
		t.Fatalf("legacy restored route = (%q, %q), want empty strings", rk, rl)
	}
}

func TestFindingFingerprintRouteKeySemantics(t *testing.T) {
	// Without a parseable endpoint/param, a shared route_key must not synthesize a fingerprint.
	if fp := FindingFingerprint(RecordFindingInput{
		VulnClass: "IDOR", Name: "Broad mismatch", Summary: "unparseable summary", Evidence: "no path here",
		AssetIDs: []int64{42}, RouteKey: "index",
	}); fp != "" {
		t.Fatalf("expected empty fingerprint without endpoint, got %q", fp)
	}

	// Route keys differing only in case must produce distinct fingerprints.
	fpLower := FindingFingerprint(RecordFindingInput{
		VulnClass: "IDOR", Name: "Mismatch", Summary: "GET /records", Evidence: "200",
		AssetIDs: []int64{42}, RouteKey: "index",
	})
	fpUpper := FindingFingerprint(RecordFindingInput{
		VulnClass: "IDOR", Name: "Mismatch", Summary: "GET /records", Evidence: "200",
		AssetIDs: []int64{42}, RouteKey: "Index",
	})
	if fpLower == "" || fpUpper == "" || fpLower == fpUpper {
		t.Fatalf("expected distinct non-empty fingerprints for case-distinct route keys, got %q and %q", fpLower, fpUpper)
	}
}
