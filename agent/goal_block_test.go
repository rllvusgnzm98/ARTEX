package agent

import (
	"encoding/json"
	"fmt"
	"maps"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestGoalBlockPersistsDispositionPG(t *testing.T) {
	d, store := retentionStore(t)
	tool := NewToolSet(store, "planner").goalBlock()
	for _, state := range []string{"blocked", "partial"} {
		t.Run(state, func(t *testing.T) {
			id, err := store.AddGoal(map[string]any{"text": "test goal"}, "test")
			if err != nil {
				t.Fatal(err)
			}
			status := state
			if state == "blocked" {
				status = "" // Exercise the default with a valid blocker.
			}
			input := json.RawMessage(fmt.Sprintf(`{"goal_id":%d,"status":%q,"reason":"missing evidence","unresolved_blockers":["attestation"]}`, id, status))
			result, err := tool.Call(t.Context(), input, nil)
			if err != nil || result.IsError {
				t.Fatalf("goal_block failed: %s (%v)", result.Flatten(), err)
			}
			var returned db.Node
			if err := json.Unmarshal([]byte(result.Flatten()), &returned); err != nil {
				t.Fatal(err)
			}
			saved, err := store.GetNodeCtx(t.Context(), id)
			if err != nil || saved == nil {
				t.Fatalf("load goal %d: %v", id, err)
			}
			for _, node := range []db.Node{returned, *saved} {
				var payload map[string]any
				if err := json.Unmarshal(node.Payload, &payload); err != nil {
					t.Fatal(err)
				}
				if node.State != state || payload["terminal_status"] != state ||
					payload["text"] != "test goal" || payload["terminal_reason"] != "missing evidence" {
					t.Fatalf("unexpected goal state %q or payload %s", node.State, node.Payload)
				}
			}
			var completed bool
			if err := d.QueryRow(`SELECT completed_at IS NOT NULL FROM exploration_nodes WHERE id=$1`, id).Scan(&completed); err != nil || !completed {
				t.Fatalf("goal completed_at set=%v (err=%v)", completed, err)
			}
			again, err := tool.Call(t.Context(), input, nil)
			if err != nil || !again.IsError {
				t.Fatalf("re-closing a terminal goal should give a tool error: %s (%v)", again.Flatten(), err)
			}
		})
	}
	counts, err := store.GoalCountsByState(t.Context())
	if err != nil || !maps.Equal(counts, map[string]int{"blocked": 1, "partial": 1}) {
		t.Fatalf("goal counts=%v (err=%v)", counts, err)
	}
}

func TestGoalTransitionsClearBlockDetailsPG(t *testing.T) {
	d, store := retentionStore(t)
	ts := NewToolSet(store, "planner")
	for _, state := range []string{"met", "open"} {
		t.Run(state, func(t *testing.T) {
			id, err := store.AddGoal(map[string]any{"text": "test goal", "vulnclass": "test class"}, "test")
			if err != nil {
				t.Fatal(err)
			}
			input := json.RawMessage(fmt.Sprintf(`{"goal_id":%d,"status":"partial","reason":"missing evidence","unresolved_blockers":["attestation"],"report_ready":true}`, id))
			blocked, err := ts.goalBlock().Call(t.Context(), input, nil)
			if err != nil || blocked.IsError {
				t.Fatalf("goal_block failed: %s (%v)", blocked.Flatten(), err)
			}
			switch state {
			case "met":
				ev, err := store.AddFactCtx(t.Context(), map[string]any{"confidence": "observed"}, "test", nil, 0)
				if err != nil {
					t.Fatal(err)
				}
				input := json.RawMessage(fmt.Sprintf(`{"goal_id":%d,"evidence_id":%d,"reason":"evidence arrived"}`, id, ev))
				result, err := ts.proveGoal().Call(t.Context(), input, nil)
				if err != nil || result.IsError {
					t.Fatalf("prove_goal failed: %s (%v)", result.Flatten(), err)
				}
			case "open":
				reopened, err := store.ReopenLatestGoal()
				if err != nil || reopened != id {
					t.Fatalf("reopened goal=%d, want %d (err=%v)", reopened, id, err)
				}
			}
			node, err := store.GetNode(id)
			if err != nil || node == nil {
				t.Fatalf("read transitioned goal: %v", err)
			}
			var payload map[string]any
			if err := json.Unmarshal(node.Payload, &payload); err != nil {
				t.Fatal(err)
			}
			if node.State != state || !maps.Equal(payload, map[string]any{"text": "test goal", "vulnclass": "test class"}) {
				t.Fatalf("unexpected goal state %q or payload %s", node.State, node.Payload)
			}
			var completed bool
			if err := d.QueryRow(`SELECT completed_at IS NOT NULL FROM exploration_nodes WHERE id=$1`, id).Scan(&completed); err != nil || completed != (state == "met") {
				t.Fatalf("goal %s completed_at set=%v (err=%v)", state, completed, err)
			}
		})
	}
}
