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

	// Distinct real request route on the same logical asset is NOT deduplicated by report_finding.
	obs := ts.ObserveToolExecution(context.Background(), "WebFetch", mustJSON(map[string]any{"url": "http://fixture:8788/fixture/views/archive/summary"}), mustJSON("200 ok"), false)
	if len(obs) != 1 || obs[0].DirectionID <= 0 {
		t.Fatalf("expected observed route, got %+v", obs)
	}
	raw2, _ := json.Marshal(map[string]any{
		"vulnclass":    "IDOR",
		"name":         "Archive audience mismatch",
		"severity":     "high",
		"summary":      "archive summary leaks restricted records",
		"evidence":     "GET /fixture/views/archive/summary -> 200",
		"intent_id":    intentID,
		"asset_ids":    []int64{logicalAsset},
		"direction_id": obs[0].DirectionID,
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

	// A distinct observed request route on a negative_result fact must not count against the yielding intent's original direction.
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
	obs2 := ts.ObserveToolExecution(context.Background(), "WebFetch", mustJSON(map[string]any{"url": "http://fixture:8788/fixture/views/override/index"}), mustJSON("200 ok"), false)
	if len(obs2) != 1 || obs2[0].DirectionID <= 0 {
		t.Fatalf("expected observed route, got %+v", obs2)
	}
	if _, err := ts.recordOneFactCtx(context.Background(), factItem{
		Summary:     "index route negative",
		Category:    "negative_result",
		Confidence:  "observed",
		Evidence:    "GET http://fixture:8788/fixture/views/override/index -> 200 ok",
		IntentID:    mustJSON(intent2),
		DirectionID: mustJSON(obs2[0].DirectionID),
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

func TestLogicalAssetNamesAnchoringAcrossToolsAndExport(t *testing.T) {
	d, _ := retentionStore(t)
	task, err := d.CreateTask("logical asset anchoring", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.DeleteTask(task.ID) }()
	store := d.Exploration(task.ExplorationID)
	as := d.Assets()
	if _, err := as.AddAgentScope(task.ID, "root_domain", "route.test", "test scope", "manual"); err != nil {
		t.Fatalf("AddAgentScope: %v", err)
	}

	suffix := strconv.FormatInt(task.ID, 10)
	ledgerName := "ledger-" + suffix
	auditName := "audit-" + suffix
	currentName := "current-" + suffix
	outerService := mkAsset(t, d, "http-outer-"+suffix+".route.test")

	plannerTS := NewToolSet(store, "planner")
	plannerTS.as = as
	plannerTS.taskID = task.ID
	ledgerURL := "http://fixture:8788/fixture/views/" + ledgerName + "/reconciled"
	plannerTS.ObserveToolExecution(context.Background(), "WebFetch", mustJSON(map[string]any{"url": ledgerURL}), mustJSON("200 restricted"), false)
	intentID, err := plannerTS.addOneIntentCtx(context.Background(), intentItem{
		Summary:    "Audit ledger reconciled view for policy mismatch",
		AssetNames: []string{ledgerName},
		ChainTags:  []string{"audit"},
	})
	if err != nil {
		t.Fatalf("addOneIntentCtx with asset_names: %v", err)
	}

	// Worker inherits the logical asset ID from the intent when calling report_finding.
	workerTS := NewToolSet(store, "worker")
	workerTS.as = as
	workerTS.taskID = task.ID
	reportTool := workerTS.addFinding()
	rawFinding, _ := json.Marshal(map[string]any{
		"vulnclass": "PolicyMismatch",
		"name":      "Ledger reconciled view exposes restricted record",
		"severity":  "high",
		"summary":   "reconciled ledger view leaks restricted entry",
		"evidence":  "GET " + ledgerURL + " -> 200 restricted=true",
		"intent_id": intentID,
	})
	res, err := reportTool.Call(context.Background(), rawFinding, nil)
	if err != nil || res.IsError {
		t.Fatalf("report_finding inherited logical asset failed: err=%v res=%+v", err, res)
	}

	// Intent anchored only to outer HTTP service can still be refined on report_finding / record_fact via asset_names,
	// with real requests disambiguated by logical asset path segment.
	outerIntentID, err := store.AddIntentCtx(context.Background(), map[string]any{
		"summary":     "Check audit channel and current control",
		"asset_ids":   []int64{outerService},
		"chain_tags":  []string{"audit"},
		"route_key":   "GET fixture:8788/fixture/views/" + auditName + "/audit-receipt",
		"route_layer": "access_channel",
	}, 5, []int64{outerService}, "planner")
	if err != nil {
		t.Fatal(err)
	}
	auditURL := "http://fixture:8788/fixture/views/" + auditName + "/audit-receipt"
	currentURL := "http://fixture:8788/fixture/views/" + currentName + "/entries"
	workerTS.ObserveToolExecution(context.Background(), "WebFetch", mustJSON(map[string]any{"url": auditURL}), mustJSON("200 restricted"), false)
	workerTS.ObserveToolExecution(context.Background(), "WebFetch", mustJSON(map[string]any{"url": currentURL}), mustJSON("200 ok"), false)

	rawFinding2, _ := json.Marshal(map[string]any{
		"vulnclass":   "PolicyMismatch",
		"name":        "Audit receipt mismatch",
		"severity":    "medium",
		"summary":     "audit receipt omits required restriction",
		"evidence":    "GET " + auditURL + " -> 200",
		"intent_id":   outerIntentID,
		"asset_names": []string{auditName},
	})
	res2, err := reportTool.Call(context.Background(), rawFinding2, nil)
	if err != nil || res2.IsError {
		t.Fatalf("report_finding explicit asset_names failed: err=%v res=%+v", err, res2)
	}

	negFactID, err := workerTS.recordOneFactCtx(context.Background(), factItem{
		Summary:    "current entries verified clean",
		Category:   "negative_result",
		Confidence: "observed",
		Evidence:   "GET " + currentURL + " -> 200 control ok",
		IntentID:   mustJSON(outerIntentID),
		AssetNames: []string{currentName},
		ChainTags:  []string{"audit"},
	}, 0)
	if err != nil {
		t.Fatalf("recordOneFactCtx negative_result with asset_names: %v", err)
	}

	// Re-using the same logical name resolves to the exact same asset ID idempotently.
	resolvedAgain, err := workerTS.resolveLogicalAssetNamesCtx(context.Background(), []string{ledgerName, " " + ledgerName + " "})
	if err != nil {
		t.Fatalf("resolveLogicalAssetNamesCtx: %v", err)
	}
	if len(resolvedAgain) != 1 {
		t.Fatalf("resolvedAgain = %v, want 1 deduplicated ID", resolvedAgain)
	}

	// Verify persisted findings and negative fact anchor to the logical app assets, not outerService.
	findings, err := d.ListFindingsForExport(db.FindingFilter{TaskID: suffix}, nil)
	if err != nil {
		t.Fatalf("ListFindingsForExport: %v", err)
	}
	if len(findings) != 2 {
		t.Fatalf("findings count = %d, want 2", len(findings))
	}
	negAnchors, err := store.NodeAssets([]int64{negFactID})
	if err != nil {
		t.Fatalf("NodeAssets: %v", err)
	}
	if len(negAnchors[negFactID]) != 1 {
		t.Fatalf("negFact anchors = %v, want 1 logical asset", negAnchors[negFactID])
	}

	allLogicalIDs := []int64{findings[0].AssetIDs[0], findings[1].AssetIDs[0], negAnchors[negFactID][0]}
	assets, err := as.GetByIDs(allLogicalIDs)
	if err != nil {
		t.Fatalf("GetByIDs: %v", err)
	}
	appNameByID := make(map[int64]string, len(assets))
	for _, a := range assets {
		if a.Type != "app" {
			t.Fatalf("logical asset %d type = %q, want app", a.ID, a.Type)
		}
		appNameByID[a.ID] = a.AppName
	}

	if findings[0].AssetIDs[0] != resolvedAgain[0] || appNameByID[findings[0].AssetIDs[0]] != ledgerName || findings[0].RouteKey != "GET fixture:8788/fixture/views/"+ledgerName+"/reconciled" {
		t.Fatalf("finding[0] = (assets=%v app=%q route=%q), want (%d, %q, GET fixture:8788/fixture/views/%s/reconciled)", findings[0].AssetIDs, appNameByID[findings[0].AssetIDs[0]], findings[0].RouteKey, resolvedAgain[0], ledgerName, ledgerName)
	}
	if appNameByID[findings[1].AssetIDs[0]] != auditName || findings[1].RouteKey != "GET fixture:8788/fixture/views/"+auditName+"/audit-receipt" {
		t.Fatalf("finding[1] = (assets=%v app=%q route=%q), want (%q, GET fixture:8788/fixture/views/%s/audit-receipt)", findings[1].AssetIDs, appNameByID[findings[1].AssetIDs[0]], findings[1].RouteKey, auditName, auditName)
	}
	if appNameByID[negAnchors[negFactID][0]] != currentName {
		t.Fatalf("negFact asset app_name = %q, want %q", appNameByID[negAnchors[negFactID][0]], currentName)
	}
	// DirectionNegativeRecheck must recognize the refined negative_result recorded on outerIntentID.
	if _, hasRefinedNeg, err := store.DirectionNegativeRecheck([]int64{negAnchors[negFactID][0]}, []string{"audit"}, "GET fixture:8788/fixture/views/"+currentName+"/entries", "access_channel"); err != nil || !hasRefinedNeg {
		t.Fatalf("DirectionNegativeRecheck for refined logical asset negative = (hasNeg=%v, err=%v), want true", hasRefinedNeg, err)
	}

	// An app asset belonging only to another task must remain unauthorized for this task.
	otherTask, err := d.CreateTask("other logical task", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.DeleteTask(otherTask.ID) }()
	foreignAppID, err := as.UpsertApp(db.UpsertAppReq{
		TaskID: otherTask.ID,
		Name:   "foreign-app-" + strconv.FormatInt(otherTask.ID, 10),
	})
	if err != nil {
		t.Fatalf("UpsertApp foreign: %v", err)
	}
	decisions, err := as.CheckAssetsAuthorized(task.ID, []int64{foreignAppID})
	if err != nil {
		t.Fatalf("CheckAssetsAuthorized foreign: %v", err)
	}
	if len(decisions) != 1 || decisions[0].Decision == "authorized" {
		t.Fatalf("foreign app decision = %+v, want non-authorized", decisions)
	}
	// A task with no positive task_scope must not authorize a name-only logical app asset.
	unscopedDecisions, err := as.CheckAssetsAuthorized(otherTask.ID, []int64{foreignAppID})
	if err != nil {
		t.Fatalf("CheckAssetsAuthorized unscoped: %v", err)
	}
	if len(unscopedDecisions) != 1 || unscopedDecisions[0].Decision == "authorized" {
		t.Fatalf("unscoped task logical app decision = %+v, want non-authorized", unscopedDecisions)
	}

	// Sharing the same logical asset name across two unrelated tasks must NOT suppress the second task's finding.
	if _, err := as.AddAgentScope(otherTask.ID, "root_domain", "other.route.test", "other scope", "manual"); err != nil {
		t.Fatalf("AddAgentScope otherTask: %v", err)
	}
	otherStore := d.Exploration(otherTask.ExplorationID)
	otherWorker := NewToolSet(otherStore, "worker")
	otherWorker.as = as
	otherWorker.taskID = otherTask.ID
	otherReport := otherWorker.addFinding()
	rawOther, _ := json.Marshal(map[string]any{
		"vulnclass":   "PolicyMismatch",
		"name":        "Ledger reconciled view exposes restricted record",
		"severity":    "high",
		"summary":     "reconciled ledger view leaks restricted entry on second host",
		"evidence":    "GET /ledger/reconciled -> 200 restricted=true",
		"asset_names": []string{ledgerName},
		"route_key":   "reconciled",
	})
	resOther, err := otherReport.Call(context.Background(), rawOther, nil)
	if err != nil || resOther.IsError {
		t.Fatalf("otherTask report_finding failed: err=%v res=%+v", err, resOther)
	}
	otherFindings, err := d.ListFindingsForExport(db.FindingFilter{TaskID: strconv.FormatInt(otherTask.ID, 10)}, nil)
	if err != nil {
		t.Fatalf("ListFindingsForExport otherTask: %v", err)
	}
	if len(otherFindings) != 1 {
		t.Fatalf("otherTask findings count = %d, want 1 (must not be suppressed by cross-task logical name)", len(otherFindings))
	}

	// Task allowlists must not block task-scoped logical app assets paired with an allowlisted service,
	// while still blocking non-allowlisted network assets.
	if _, err := as.CreateTaskInterceptRule(task.ID, "allow", "domain_suffix", "route.test", "allow route.test", true); err != nil {
		t.Fatalf("CreateTaskInterceptRule: %v", err)
	}
	if _, err := plannerTS.addOneIntentCtx(context.Background(), intentItem{
		Summary:    "Audit allowlisted service with logical asset label",
		AssetIDs:   []json.RawMessage{mustJSON(outerService)},
		AssetNames: []string{ledgerName},
		ChainTags:  []string{"audit"},
	}); err != nil {
		t.Fatalf("allowlisted task rejected logical app asset: %v", err)
	}
	disallowedAsset := mkAsset(t, d, "blocked-"+suffix+".otherdomain.invalid")
	if _, err := plannerTS.addOneIntentCtx(context.Background(), intentItem{
		Summary:    "Attempt disallowed host with logical asset label",
		AssetIDs:   []json.RawMessage{mustJSON(disallowedAsset)},
		AssetNames: []string{ledgerName},
		ChainTags:  []string{"audit"},
	}); err == nil {
		t.Fatalf("allowlisted task should still reject disallowed network asset")
	}
}
