package db

import (
	"fmt"
	"testing"
)

func TestIntentDirectionRepeatsStructured(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	expID, err := d.CreateExploration("structured repeats", "goal")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM explorations WHERE id=$1`, expID) })
	store := d.Exploration(expID)
	addAsset := func(suffix string) int64 {
		t.Helper()
		name := fmt.Sprintf("structured-repeats-%d-%s", expID, suffix)
		var id int64
		if err := d.QueryRow(`INSERT INTO assets(type,app_name,bundle_id) VALUES('app',$1,$1) RETURNING id`, name).Scan(&id); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM assets WHERE id=$1`, id) })
		return id
	}
	addIntentWithMode := func(summary string, assets []int64, tags []string, key, layer, state, mode string) int64 {
		t.Helper()
		id, err := store.AddNode(KindIntent, map[string]any{
			"summary": summary, "asset_ids": assets, "chain_tags": tags, "route_key": key, "route_layer": layer,
			"execution_mode": mode,
		}, 1, state, "planner", nil)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	addIntent := func(summary string, assets []int64, tags []string, key, layer string) int64 {
		t.Helper()
		return addIntentWithMode(summary, assets, tags, key, layer, "open", "")
	}
	addNegative := func(intent int64, anchors []int64, evidence string, ids []int64, confidence string) {
		t.Helper()
		if _, err := store.AddFactCtx(t.Context(), map[string]any{
			"category": "negative_result", "evidence": evidence, "evidence_ids": ids, "confidence": confidence,
		}, "worker", anchors, intent); err != nil {
			t.Fatal(err)
		}
	}
	a, b := addAsset("first"), addAsset("second")
	targets, tags := []int64{a, b}, []string{"first", "second"}
	deleted := addIntentWithMode("deleted", targets, tags, "route", "transport", "deleted", "target")
	addNegative(deleted, targets, "evidence from deleted intent", nil, "observed")
	for _, mode := range []string{"cleanup", "recovery", "offline", "analysis"} {
		addIntentWithMode("non-target mode "+mode, targets, tags, "route", "transport", "open", "\t"+mode+" ")
	}
	first := addIntent("original", targets, tags, "route", "transport")
	addNegative(first, targets, "evidenced but inferred", nil, "\tInFeRrEd\u00a0")
	addNegative(first, targets, "\t\u00a0", []int64{}, "observed")
	addNegative(first, []int64{a}, "subset only", nil, "observed")
	addIntentWithMode("repeat before qualifying evidence", []int64{b, a, b}, tags, "\troute\u00a0", "\nTRANSPORT ", "open", "\tRECON\u00a0")
	addNegative(first, []int64{b, a}, "", []int64{1}, "observed")
	addIntent("repeat after evidence", targets, tags, "route", "transport")
	addIntent("different tag order", targets, []string{"second", "first"}, "route", "transport")
	addIntent("different route", targets, tags, "Route", "transport")
	addIntent("different layer", targets, tags, "route", "host_liveness")
	addIntent("different set", []int64{a}, tags, "route", "transport")
	addIntent("no direction", nil, tags, "route", "transport")
	addIntent("still no direction", nil, tags, "route", "transport")
	got, err := store.IntentDirectionRepeatsStructured(t.Context())
	want := DirectionRepeatStats{Eligible: 7, Total: 2, AfterNegative: 1, NoPriorNegative: 1}
	if err != nil || got != want {
		t.Fatalf("structured repeats=%+v want %+v err=%v", got, want, err)
	}
	addIntent("another original", targets, tags, "another route", "transport")
	analysis := addIntentWithMode("analysis of another route", targets, tags, "another route", "transport", "open", "analysis")
	addNegative(analysis, targets, "full direction ruled out", nil, "")
	addIntent("another repeat", targets, tags, "another route", "transport")
	got, err = store.IntentDirectionRepeatsStructured(t.Context())
	want = DirectionRepeatStats{Eligible: 9, Total: 3, AfterNegative: 2, NoPriorNegative: 1}
	if err != nil || got != want {
		t.Fatalf("structured repeats with evidence from analysis=%+v want %+v err=%v", got, want, err)
	}
	legacy, err := store.IntentDirectionRepeats(t.Context())
	if err != nil || legacy != (DirectionRepeatStats{Eligible: 17}) {
		t.Fatalf("legacy repeats=%+v err=%v", legacy, err)
	}
}
