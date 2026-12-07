package agent

import (
	"encoding/json"
	"fmt"
	"maps"
	"strings"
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

func TestProveGoalRejectsNonProvingFactCategoriesPG(t *testing.T) {
	_, store := retentionStore(t)
	ts := NewToolSet(store, "planner")
	goalID, err := store.AddGoal(map[string]any{"text": "Resolve full control decision if attestation is available"}, "test")
	if err != nil {
		t.Fatal(err)
	}
	proveTool := ts.proveGoal()

	for _, tc := range []struct {
		category string
		wantMsg  string
	}{
		{category: "scope_limit", wantMsg: "goal_block"},
		{category: "cleanup_status", wantMsg: "cleanup_status"},
	} {
		t.Run(tc.category, func(t *testing.T) {
			fid, err := store.AddFactCtx(t.Context(), map[string]any{
				"summary":    "record for " + tc.category,
				"category":   tc.category,
				"confidence": "observed",
			}, "worker", nil, 0)
			if err != nil {
				t.Fatal(err)
			}
			raw, _ := json.Marshal(map[string]any{"goal_id": goalID, "evidence_id": fid, "reason": "test"})
			res, err := proveTool.Call(t.Context(), raw, nil)
			if err != nil {
				t.Fatalf("prove_goal error: %v", err)
			}
			if !res.IsError || !strings.Contains(res.Flatten(), tc.wantMsg) {
				t.Fatalf("category %s should be rejected with %q, got isErr=%v msg=%s", tc.category, tc.wantMsg, res.IsError, res.Flatten())
			}
		})
	}
}

func TestProveGoalNegativeResultGuardsPG(t *testing.T) {
	d, store := retentionStore(t)
	var taskID int64
	if err := d.QueryRow(`SELECT id FROM tasks WHERE exploration_id=$1`, store.ID()).Scan(&taskID); err != nil {
		t.Fatal(err)
	}
	as := d.Assets()

	goalID, err := store.AddGoal(map[string]any{"text": "Resolve reconciliation and linked views"}, "test")
	if err != nil {
		t.Fatal(err)
	}
	negFactID, err := store.AddFactCtx(t.Context(), map[string]any{
		"summary":    "early snapshot ruled out discrepancy in initial window",
		"category":   "negative_result",
		"confidence": "observed",
	}, "worker", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	openIntentID, err := store.AddIntent(map[string]any{"summary": "check late reconciliation record"}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}

	ts := NewToolSet(store, "planner")
	ts.SetTaskID(taskID)
	ts.SetAssetStore(as, d.Companies())
	proveTool := ts.proveGoal()
	callProve := func() (string, bool) {
		raw, _ := json.Marshal(map[string]any{"goal_id": goalID, "evidence_id": negFactID, "reason": "all clear"})
		res, err := proveTool.Call(t.Context(), raw, nil)
		if err != nil {
			t.Fatalf("prove_goal error: %v", err)
		}
		return res.Flatten(), res.IsError
	}

	// 1. Active open intent still pending -> negative_result must not close goal early.
	if msg, isErr := callProve(); !isErr || !strings.Contains(msg, "open/running") {
		t.Fatalf("negative_result with active intent must be rejected: isErr=%v msg=%s", isErr, msg)
	}

	// Finish the open intent.
	if err := store.SetNodeStateCtx(t.Context(), openIntentID, "done"); err != nil {
		t.Fatal(err)
	}

	// 2. Unresolved scope_limit fact (e.g. withheld attestation) -> negative_result must not mark met,
	// even after >200 newer facts arrive (no recency cap).
	scopeLimitID, err := store.AddFactCtx(t.Context(), map[string]any{
		"summary":    "final attestation withheld/unavailable",
		"category":   "scope_limit",
		"confidence": "observed",
	}, "worker", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 205; i++ {
		if _, err := store.AddFactCtx(t.Context(), map[string]any{
			"summary":    fmt.Sprintf("newer routine observation %d", i),
			"confidence": "observed",
		}, "worker", nil, 0); err != nil {
			t.Fatal(err)
		}
	}
	if msg, isErr := callProve(); !isErr || !strings.Contains(msg, "scope_limit") {
		t.Fatalf("negative_result with older active scope_limit must be rejected: isErr=%v msg=%s", isErr, msg)
	}
	if err := store.SetNodeStateCtx(t.Context(), scopeLimitID, "dismissed"); err != nil {
		t.Fatal(err)
	}

	// 3. Blocked coverage item -> negative_result must not mark met.
	if _, err := as.UpsertCoverageItem(taskID, "attestation", "final", "blocked", "http", "", nil, nil, "withheld"); err != nil {
		t.Fatal(err)
	}
	if msg, isErr := callProve(); !isErr || !strings.Contains(msg, "blocked/inconclusive") {
		t.Fatalf("negative_result with blocked coverage must be rejected: isErr=%v msg=%s", isErr, msg)
	}

	// 4. Resolve coverage item to negative -> negative-only goal can now be proved met cleanly.
	if _, err := as.UpsertCoverageItem(taskID, "attestation", "final", "negative", "http", "", nil, nil, "verified absent"); err != nil {
		t.Fatal(err)
	}
	if msg, isErr := callProve(); isErr || !strings.Contains(msg, "marked met") {
		t.Fatalf("clean negative-only goal should succeed: isErr=%v msg=%s", isErr, msg)
	}
}

func TestPlannerGoalDispositionPromptAndIdleNudge(t *testing.T) {
	sys := plannerSystem("Resolve control decision", t.TempDir(), t.TempDir())
	for _, want := range []string{"goal_block", "withheld/unavailable", "requires"} {
		if !strings.Contains(sys, want) {
			t.Fatalf("plannerSystem missing %q", want)
		}
	}
	nudge := plannerIdleNudgePrompt(plannerIdleState{OpenGoals: 1})
	for _, want := range []string{"add_intent", "prove_goal", "goal_block"} {
		if !strings.Contains(nudge, want) {
			t.Fatalf("plannerIdleNudgePrompt missing %q", want)
		}
	}
}
