package agent

import (
	"context"
	"encoding/json"
	"slices"
	"strconv"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestReportFindingToolInheritsIntentAssetAndRoute(t *testing.T) {
	d, store := retentionStore(t)
	task, err := d.CreateTask("tool route anchoring", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.DeleteTask(task.ID) }()
	store = d.Exploration(task.ExplorationID)

	logicalAsset := mkAsset(t, d, "archive.route.test")
	transportAsset := mkAsset(t, d, "http.route.test")
	intentID, err := store.AddIntentCtx(context.Background(), map[string]any{
		"summary":     "audit archive index",
		"asset_ids":   []int64{logicalAsset},
		"chain_tags":  []string{"audit"},
		"route_key":   "index",
		"route_layer": "access_channel",
	}, 5, []int64{logicalAsset, transportAsset}, "planner")
	if err != nil {
		t.Fatal(err)
	}

	ts := NewToolSet(store, "worker")
	ts.taskID = task.ID
	tool := ts.addFinding()
	raw, _ := json.Marshal(map[string]any{
		"vulnclass": "IDOR",
		"name":      "Archive audience mismatch",
		"severity":  "high",
		"summary":   "archive index leaks restricted records",
		"evidence":  "GET /archive/index -> 200",
		"intent_id": intentID,
	})
	res, err := tool.Call(context.Background(), raw, nil)
	if err != nil || res.IsError {
		t.Fatalf("report_finding failed: err=%v res=%+v", err, res)
	}

	taskIDStr := strconv.FormatInt(task.ID, 10)
	findings, err := d.ListFindingsForExport(db.FindingFilter{TaskID: taskIDStr}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 1 {
		t.Fatalf("findings count = %d, want 1", len(findings))
	}
	f := findings[0]
	if !slices.Equal(f.AssetIDs, []int64{logicalAsset}) {
		t.Fatalf("finding AssetIDs = %v, want [%d]", f.AssetIDs, logicalAsset)
	}
	if f.RouteKey != "index" || f.RouteLayer != "access_channel" {
		t.Fatalf("finding route = (%q, %q), want (%q, %q)", f.RouteKey, f.RouteLayer, "index", "access_channel")
	}

	// Distinct route_key on the same logical asset is NOT deduplicated by report_finding.
	raw2, _ := json.Marshal(map[string]any{
		"vulnclass":   "IDOR",
		"name":        "Archive audience mismatch",
		"severity":    "high",
		"summary":     "archive summary leaks restricted records",
		"evidence":    "GET /archive/index -> 200",
		"intent_id":   intentID,
		"asset_ids":   []int64{logicalAsset},
		"route_key":   "summary",
		"route_layer": "access_channel",
	})
	res2, err := tool.Call(context.Background(), raw2, nil)
	if err != nil || res2.IsError {
		t.Fatalf("second report_finding failed: err=%v res=%+v", err, res2)
	}
	findings, err = d.ListFindingsForExport(db.FindingFilter{TaskID: taskIDStr}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 2 {
		t.Fatalf("distinct route_key findings count = %d, want 2", len(findings))
	}
}

func TestRecordFactNegativeResultInheritsStructuredDirection(t *testing.T) {
	d, store := retentionStore(t)
	logicalAsset := mkAsset(t, d, "current.negative.test")
	extraAsset := mkAsset(t, d, "extra.negative.test")
	intentID, err := store.AddIntentCtx(context.Background(), map[string]any{
		"summary":     "check current summary",
		"asset_ids":   []int64{logicalAsset},
		"chain_tags":  []string{"audit"},
		"route_key":   "summary",
		"route_layer": "access_channel",
	}, 5, []int64{logicalAsset, extraAsset}, "planner")
	if err != nil {
		t.Fatal(err)
	}

	ts := NewToolSet(store, "worker")
	factID, err := ts.recordOneFactCtx(context.Background(), factItem{
		Summary:    "current summary matches expected audience",
		Category:   "negative_result",
		Confidence: "observed",
		Evidence:   "GET /current/summary -> 200 control ok",
		IntentID:   mustJSON(intentID),
	}, 0)
	if err != nil {
		t.Fatalf("recordOneFactCtx: %v", err)
	}

	node, err := store.GetNodeCtx(context.Background(), factID)
	if err != nil || node == nil {
		t.Fatalf("GetNodeCtx: %v", err)
	}
	var payload struct {
		Category   string   `json:"category"`
		RouteKey   string   `json:"route_key"`
		RouteLayer string   `json:"route_layer"`
		ChainTags  []string `json:"chain_tags"`
	}
	if err := json.Unmarshal(node.Payload, &payload); err != nil {
		t.Fatal(err)
	}
	if payload.Category != "negative_result" || payload.RouteKey != "summary" || payload.RouteLayer != "access_channel" || !slices.Equal(payload.ChainTags, []string{"audit"}) {
		t.Fatalf("unexpected negative fact payload: %+v", payload)
	}
	anchors, err := store.NodeAssets([]int64{factID})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(anchors[factID], []int64{logicalAsset}) {
		t.Fatalf("negative fact anchors = %v, want [%d]", anchors[factID], logicalAsset)
	}

	// Verify DirectionNegativeRecheck recognizes this inherited negative writeback.
	prior, hasNeg, err := store.DirectionNegativeRecheck([]int64{logicalAsset}, []string{"audit"}, "summary", "access_channel")
	if err != nil {
		t.Fatalf("DirectionNegativeRecheck: %v", err)
	}
	if prior != 1 || !hasNeg {
		t.Fatalf("DirectionNegativeRecheck = (prior=%d, hasNeg=%v), want (1, true)", prior, hasNeg)
	}

	// Overriding route_key on a negative_result fact must not count against the yielding intent's original direction.
	otherAsset := mkAsset(t, d, "override.negative.test")
	intent2, err := store.AddIntentCtx(context.Background(), map[string]any{
		"summary":     "check summary route",
		"asset_ids":   []int64{otherAsset},
		"chain_tags":  []string{"audit"},
		"route_key":   "summary",
		"route_layer": "access_channel",
	}, 5, []int64{otherAsset}, "planner")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ts.recordOneFactCtx(context.Background(), factItem{
		Summary:    "index route negative",
		Category:   "negative_result",
		Confidence: "observed",
		Evidence:   "GET /index -> 200 ok",
		IntentID:   mustJSON(intent2),
		RouteKey:   "index",
	}, 0); err != nil {
		t.Fatalf("recordOneFactCtx override: %v", err)
	}
	prior2, hasNeg2, err := store.DirectionNegativeRecheck([]int64{otherAsset}, []string{"audit"}, "summary", "access_channel")
	if err != nil {
		t.Fatalf("DirectionNegativeRecheck override: %v", err)
	}
	if prior2 != 1 || hasNeg2 {
		t.Fatalf("DirectionNegativeRecheck override = (prior=%d, hasNeg=%v), want (1, false)", prior2, hasNeg2)
	}
}
