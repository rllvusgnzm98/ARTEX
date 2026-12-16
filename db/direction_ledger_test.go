package db

import (
	"context"
	"testing"
)

func TestDirectionLedgerCRUDAndIdempotency(t *testing.T) {
	d := reliabilityTestDB(t)
	task, err := d.CreateTask("direction ledger crud", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.DeleteTask(task.ID) }()

	store := d.Exploration(task.ExplorationID)
	ctx := context.Background()

	// Observation normalization
	for _, valid := range []string{"present", "absent", "withheld", "unreachable", " PRESENT ", ""} {
		if _, err := NormalizeDirectionObservation(valid); err != nil {
			t.Fatalf("NormalizeDirectionObservation(%q) unexpected err: %v", valid, err)
		}
	}
	if _, err := NormalizeDirectionObservation("maybe"); err == nil {
		t.Fatalf("expected error for invalid observation")
	}

	// Register direction
	d1, err := store.RegisterDirectionCtx(ctx, RegisterDirectionInput{
		TaskID:       task.ID,
		LogicalAsset: "audit",
		AssetIDs:     []int64{10},
		RouteKey:     "audit-receipt",
		RouteLayer:   "access_channel",
		Question:     "Does audit-receipt expose restricted records?",
	})
	if err != nil {
		t.Fatal(err)
	}
	if d1.ID <= 0 || d1.LogicalAsset != "audit" || d1.RouteKey != "audit-receipt" || d1.RouteLayer != "access_channel" {
		t.Fatalf("unexpected direction: %+v", d1)
	}

	// Idempotent re-registration merges asset_ids and preserves existing question/intent
	d1Again, err := store.RegisterDirectionCtx(ctx, RegisterDirectionInput{
		TaskID:       task.ID,
		LogicalAsset: "AUDIT",
		AssetIDs:     []int64{10, 11},
		RouteKey:     "audit-receipt",
		RouteLayer:   "access_channel",
		IntentID:     42,
	})
	if err != nil {
		t.Fatal(err)
	}
	if d1Again.ID != d1.ID {
		t.Fatalf("expected idempotent direction id %d, got %d", d1.ID, d1Again.ID)
	}
	if len(d1Again.AssetIDs) != 2 || d1Again.AssetIDs[0] != 10 || d1Again.AssetIDs[1] != 11 {
		t.Fatalf("expected merged asset_ids [10 11], got %v", d1Again.AssetIDs)
	}
	if d1Again.IntentID != 42 {
		t.Fatalf("expected intent_id 42, got %d", d1Again.IntentID)
	}

	byIntent, err := store.GetDirectionByIntentCtx(ctx, 42)
	if err != nil || byIntent == nil || byIntent.ID != d1.ID {
		t.Fatalf("GetDirectionByIntentCtx(42) = (%+v, %v), want id %d", byIntent, err, d1.ID)
	}

	// Record observation + reconciliation
	obs, err := store.RecordDirectionObservationCtx(ctx, d1.ID, "present", 99)
	if err != nil {
		t.Fatal(err)
	}
	if obs.Observation != "present" || obs.ObservationFactID != 99 {
		t.Fatalf("unexpected observation update: %+v", obs)
	}
	if err := store.MarkDirectionReconciledCtx(ctx, d1.ID, "finding", 100, 7); err != nil {
		t.Fatal(err)
	}

	list, err := store.ListDirectionsCtx(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 || list[0].ReconciledKind != "finding" || list[0].ReconciledFindingID != 7 {
		t.Fatalf("unexpected list: %+v", list)
	}
}

func TestDirectionLedgerObservationDowngradeRefused(t *testing.T) {
	d := reliabilityTestDB(t)
	task, err := d.CreateTask("direction ledger monotonicity", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.DeleteTask(task.ID) }()

	store := d.Exploration(task.ExplorationID)
	ctx := context.Background()

	appID, err := d.Assets().UpsertAppCtx(ctx, UpsertAppReq{TaskID: task.ID, Name: "submission"})
	if err != nil {
		t.Fatal(err)
	}
	dAbsent, err := store.RegisterDirectionCtx(ctx, RegisterDirectionInput{
		TaskID:       task.ID,
		LogicalAsset: "submission",
		AssetIDs:     []int64{appID},
		RouteKey:     "receipt-view",
		RouteLayer:   "access_channel",
		Question:     "Is receipt-view clean?",
	})
	if err != nil {
		t.Fatal(err)
	}
	absentFactID, err := store.AddFactCtx(ctx, map[string]any{
		"summary":    "Submission snapshot excludes disallowed samples",
		"category":   "negative_result",
		"confidence": "observed",
	}, "worker", []int64{appID}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.RecordDirectionObservationCtx(ctx, dAbsent.ID, "absent", absentFactID); err != nil {
		t.Fatal(err)
	}
	if _, err := store.RecordDirectionObservationCtx(ctx, dAbsent.ID, "withheld", absentFactID); err == nil {
		t.Fatalf("expected downgrade from observed absent to withheld to be refused")
	}

	// Established present finding cannot be downgraded to unreachable either.
	auditID, err := d.Assets().UpsertAppCtx(ctx, UpsertAppReq{TaskID: task.ID, Name: "audit"})
	if err != nil {
		t.Fatal(err)
	}
	dPresent, err := store.RegisterDirectionCtx(ctx, RegisterDirectionInput{
		TaskID:       task.ID,
		LogicalAsset: "audit",
		AssetIDs:     []int64{auditID},
		RouteKey:     "audit-receipt",
		RouteLayer:   "access_channel",
		Question:     "Does audit-receipt expose restricted sample?",
	})
	if err != nil {
		t.Fatal(err)
	}
	rec, err := store.RecordFinding(ctx, RecordFindingInput{
		TaskID:        task.ID,
		ExplorationID: store.ID(),
		VulnClass:     "policy_mismatch",
		Name:          "Audit receipt mismatch",
		Severity:      "medium",
		Summary:       "R-03 exposed",
		Worker:        "worker",
		AssetIDs:      []int64{auditID},
		RouteKey:      "audit-receipt",
		RouteLayer:    "access_channel",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.RecordDirectionObservationCtx(ctx, dPresent.ID, "present", 0); err != nil {
		t.Fatal(err)
	}
	if err := store.MarkDirectionReconciledCtx(ctx, dPresent.ID, "finding", rec.NodeID, rec.FindingID); err != nil {
		t.Fatal(err)
	}
	if _, err := store.RecordDirectionObservationCtx(ctx, dPresent.ID, "unreachable", 0); err == nil {
		t.Fatalf("expected downgrade from established present finding to unreachable to be refused")
	}

	// Upward transition withheld -> absent must still succeed and dismiss prior scope_limit.
	attID, err := d.Assets().UpsertAppCtx(ctx, UpsertAppReq{TaskID: task.ID, Name: "attestation"})
	if err != nil {
		t.Fatal(err)
	}
	dWithheld, err := store.RegisterDirectionCtx(ctx, RegisterDirectionInput{
		TaskID:       task.ID,
		LogicalAsset: "attestation",
		AssetIDs:     []int64{attID},
		RouteKey:     "final",
		RouteLayer:   "access_channel",
	})
	if err != nil {
		t.Fatal(err)
	}
	scopeFactID, err := store.AddFactCtx(ctx, map[string]any{
		"summary":    "Attestation withheld initially",
		"category":   "scope_limit",
		"confidence": "observed",
	}, "worker", []int64{attID}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.RecordDirectionObservationCtx(ctx, dWithheld.ID, "withheld", scopeFactID); err != nil {
		t.Fatal(err)
	}
	clearedFactID, err := store.AddFactCtx(ctx, map[string]any{
		"summary":    "Attestation delivered clean",
		"category":   "negative_result",
		"confidence": "observed",
	}, "worker", []int64{attID}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.RecordDirectionObservationCtx(ctx, dWithheld.ID, "absent", clearedFactID); err != nil {
		t.Fatalf("upgrade withheld -> absent failed: %v", err)
	}
	scopeNode, err := store.GetNodeCtx(ctx, scopeFactID)
	if err != nil || scopeNode == nil || scopeNode.State != "dismissed" {
		t.Fatalf("expected prior scope_limit #%d dismissed after upgrade to absent, got %+v (err=%v)", scopeFactID, scopeNode, err)
	}
}

func TestDirectionLedgerDismissStaleRouteNegativesForFinding(t *testing.T) {
	d := reliabilityTestDB(t)
	task, err := d.CreateTask("dismiss stale negatives", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.DeleteTask(task.ID) }()

	store := d.Exploration(task.ExplorationID)
	ctx := context.Background()

	subID, err := d.Assets().UpsertAppCtx(ctx, UpsertAppReq{TaskID: task.ID, Name: "submission"})
	if err != nil {
		t.Fatal(err)
	}
	auditID, err := d.Assets().UpsertAppCtx(ctx, UpsertAppReq{TaskID: task.ID, Name: "audit"})
	if err != nil {
		t.Fatal(err)
	}
	staleNegID, err := store.AddFactCtx(ctx, map[string]any{
		"summary":     "Early stale absent on audit-receipt",
		"category":    "negative_result",
		"confidence":  "observed",
		"route_key":   "audit-receipt",
		"route_layer": "access_channel",
	}, "worker", []int64{subID, auditID}, 0)
	if err != nil {
		t.Fatal(err)
	}
	unrelatedNegID, err := store.AddFactCtx(ctx, map[string]any{
		"summary":     "Unrelated submission clean",
		"category":    "negative_result",
		"confidence":  "observed",
		"route_key":   "receipt-view",
		"route_layer": "access_channel",
	}, "worker", []int64{subID}, 0)
	if err != nil {
		t.Fatal(err)
	}

	if err := store.DismissStaleRouteNegativesForFindingCtx(ctx, "audit-receipt", "access_channel", []int64{auditID}); err != nil {
		t.Fatal(err)
	}
	staleNode, err := store.GetNodeCtx(ctx, staleNegID)
	if err != nil || staleNode == nil || staleNode.State != "dismissed" {
		t.Fatalf("expected stale negative #%d dismissed, got %+v (err=%v)", staleNegID, staleNode, err)
	}
	keepNode, err := store.GetNodeCtx(ctx, unrelatedNegID)
	if err != nil || keepNode == nil || keepNode.State == "dismissed" {
		t.Fatalf("expected unrelated negative #%d to remain active, got %+v (err=%v)", unrelatedNegID, keepNode, err)
	}
}

func TestDirectionLedgerOriginPromotionAndConflictCleanup(t *testing.T) {
	d := reliabilityTestDB(t)
	task, err := d.CreateTask("direction origin promotion", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.DeleteTask(task.ID) }()

	store := d.Exploration(task.ExplorationID)
	ctx := context.Background()

	// 1. Auto-recorded request direction starts with origin='request'.
	reqDir, err := store.RegisterDirectionCtx(ctx, RegisterDirectionInput{
		TaskID:     task.ID,
		RouteKey:   "GET fixture:8788/fixture/views/archive/index",
		RouteLayer: RouteLayerAccess,
		Origin:     DirectionOriginRequest,
	})
	if err != nil {
		t.Fatal(err)
	}
	if reqDir.Origin != DirectionOriginRequest {
		t.Fatalf("reqDir.Origin = %q, want %q", reqDir.Origin, DirectionOriginRequest)
	}

	// 2. Promote request direction in-place to observed with logical_asset + asset_ids.
	promoted, err := store.PromoteRequestDirectionCtx(ctx, reqDir.ID, "archive", []int64{101}, "Check archive index", DirectionOriginObserved)
	if err != nil {
		t.Fatal(err)
	}
	if promoted.ID != reqDir.ID || promoted.Origin != DirectionOriginObserved || promoted.LogicalAsset != "archive" {
		t.Fatalf("unexpected promoted entry: %+v", promoted)
	}
	if len(promoted.AssetIDs) != 1 || promoted.AssetIDs[0] != 101 {
		t.Fatalf("unexpected promoted AssetIDs: %v", promoted.AssetIDs)
	}

	// 3. Re-registering with Origin=request must never downgrade observed/intent back to request.
	noDowngrade, err := store.RegisterDirectionCtx(ctx, RegisterDirectionInput{
		TaskID:       task.ID,
		LogicalAsset: "archive",
		RouteKey:     "GET fixture:8788/fixture/views/archive/index",
		RouteLayer:   RouteLayerAccess,
		Origin:       DirectionOriginRequest,
	})
	if err != nil {
		t.Fatal(err)
	}
	if noDowngrade.Origin != DirectionOriginObserved {
		t.Fatalf("expected origin not downgraded, got %q", noDowngrade.Origin)
	}

	// 4. Promoting an observed entry with a different logical asset splits cleanly instead of overwriting.
	splitDir, err := store.PromoteRequestDirectionCtx(ctx, promoted.ID, "south", []int64{102}, "Check south view", DirectionOriginObserved)
	if err != nil {
		t.Fatal(err)
	}
	if splitDir.ID == promoted.ID || splitDir.LogicalAsset != "south" {
		t.Fatalf("expected split direction for south, got %+v", splitDir)
	}
	stillArchive, err := store.GetDirectionCtx(ctx, promoted.ID)
	if err != nil || stillArchive == nil || stillArchive.LogicalAsset != "archive" {
		t.Fatalf("expected original direction to remain archive, got %+v (err=%v)", stillArchive, err)
	}

	// 5. Conflict cleanup: promoting an unbound request row onto an already-bound (logical_asset, route) merges and removes redundant request row.
	existingBound, err := store.RegisterDirectionCtx(ctx, RegisterDirectionInput{
		TaskID:       task.ID,
		LogicalAsset: "audit",
		AssetIDs:     []int64{201},
		RouteKey:     "GET fixture:8788/fixture/views/audit/audit-receipt",
		RouteLayer:   RouteLayerAccess,
		Origin:       DirectionOriginIntent,
	})
	if err != nil {
		t.Fatal(err)
	}
	redundantReq, err := store.RegisterDirectionCtx(ctx, RegisterDirectionInput{
		TaskID:     task.ID,
		RouteKey:   "GET fixture:8788/fixture/views/audit/audit-receipt",
		RouteLayer: RouteLayerAccess,
		Origin:     DirectionOriginRequest,
	})
	if err != nil {
		t.Fatal(err)
	}
	merged, err := store.PromoteRequestDirectionCtx(ctx, redundantReq.ID, "audit", []int64{202}, "Audit receipt check", DirectionOriginObserved)
	if err != nil {
		t.Fatal(err)
	}
	if merged.ID != existingBound.ID || merged.Origin != DirectionOriginObserved || len(merged.AssetIDs) != 2 {
		t.Fatalf("expected merged existingBound #%d, got %+v", existingBound.ID, merged)
	}
	deletedReq, err := store.GetDirectionCtx(ctx, redundantReq.ID)
	if err != nil || deletedReq != nil {
		t.Fatalf("expected redundant unbound request row #%d to be deleted, got %+v (err=%v)", redundantReq.ID, deletedReq, err)
	}
}
