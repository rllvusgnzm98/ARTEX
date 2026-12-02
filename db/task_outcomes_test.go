package db

import "testing"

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
	addIntent := func(summary string, assets []int64, tags []string, key, layer string) int64 {
		t.Helper()
		id, err := store.AddIntent(map[string]any{
			"summary": summary, "asset_ids": assets, "chain_tags": tags, "route_key": key, "route_layer": layer,
		}, 1, nil, "planner")
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	targets, tags := []int64{101, 102}, []string{"first", "second"}
	first := addIntent("original", targets, tags, "route", "transport")
	addIntent("repeat before evidence", []int64{102, 101, 102}, tags, "\troute\u00a0", "\nTRANSPORT ")
	if _, err := store.AddFactCtx(t.Context(), map[string]any{"category": "negative_result"}, "worker", nil, first); err != nil {
		t.Fatal(err)
	}
	addIntent("repeat after evidence", targets, tags, "route", "transport")
	addIntent("different tag order", targets, []string{"second", "first"}, "route", "transport")
	addIntent("different route", targets, tags, "Route", "transport")
	addIntent("different layer", targets, tags, "route", "host_liveness")
	addIntent("different set", []int64{101}, tags, "route", "transport")
	addIntent("no direction", nil, tags, "route", "transport")
	addIntent("still no direction", nil, tags, "route", "transport")
	got, err := store.IntentDirectionRepeatsStructured(t.Context())
	want := DirectionRepeatStats{Total: 2, AfterNegative: 1, NoPriorNegative: 1}
	if err != nil || got != want {
		t.Fatalf("structured repeats=%+v want %+v err=%v", got, want, err)
	}
	legacy, err := store.IntentDirectionRepeats(t.Context())
	if err != nil || legacy != (DirectionRepeatStats{}) {
		t.Fatalf("legacy repeats=%+v err=%v", legacy, err)
	}
}
