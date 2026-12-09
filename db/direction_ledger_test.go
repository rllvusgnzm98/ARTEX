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
