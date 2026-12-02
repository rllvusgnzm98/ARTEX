package db

import (
	"encoding/json"
	"reflect"
	"testing"
)

func TestUpdateGoalPayloadPreservesDisposition(t *testing.T) {
	d := reliabilityTestDB(t)
	task := newReliabilityTask(t, d, t.Name())
	store := d.Exploration(task.ExplorationID)
	for _, state := range []string{"blocked", "partial"} {
		t.Run(state, func(t *testing.T) {
			id, err := store.AddGoal(map[string]any{"text": "original", "vulnclass": "original", "other": true}, "test")
			if err != nil {
				t.Fatal(err)
			}
			closed, err := store.CloseOpenGoalCtx(t.Context(), id, state, map[string]any{
				"terminal_reason": "needs attestation", "unresolved_blockers": []string{"attestation"},
			})
			if err != nil {
				t.Fatal(err)
			}
			var want map[string]any
			if err := json.Unmarshal(closed.Payload, &want); err != nil {
				t.Fatal(err)
			}
			if err := store.UpdateGoalPayload(id, "edited", ""); err != nil {
				t.Fatal(err)
			}
			want["text"] = "edited"
			delete(want, "vulnclass")
			saved, err := store.GetNode(id)
			if err != nil || saved == nil {
				t.Fatalf("read edited goal: %v", err)
			}
			var got map[string]any
			if err := json.Unmarshal(saved.Payload, &got); err != nil {
				t.Fatal(err)
			}
			if saved.State != state || !reflect.DeepEqual(got, want) {
				t.Fatalf("edited goal state/payload=%s/%v, want %s/%v", saved.State, got, state, want)
			}
		})
	}
}
