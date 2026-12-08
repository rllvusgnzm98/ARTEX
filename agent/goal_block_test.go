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

func TestRecordFactResolvesScopeLimitBlockersPG(t *testing.T) {
	d, store := retentionStore(t)
	var taskID int64
	if err := d.QueryRow(`SELECT id FROM tasks WHERE exploration_id=$1`, store.ID()).Scan(&taskID); err != nil {
		t.Fatal(err)
	}
	as := d.Assets()
	assetAID, err := as.UpsertSubdomain(db.UpsertSubdomainReq{Domain: "control-a.example.test"})
	if err != nil {
		t.Fatal(err)
	}

	ts := NewToolSet(store, "planner")
	ts.SetTaskID(taskID)
	ts.SetAssetStore(as, d.Companies())
	recordTool := ts.recordFact()
	proveTool := ts.proveGoal()

	t.Run("explicit resolves_fact_ids clears unanchored blocker", func(t *testing.T) {
		goalID, err := store.AddGoal(map[string]any{"text": "Verify control after retry"}, "test")
		if err != nil {
			t.Fatal(err)
		}
		blockerID, err := store.AddFactCtx(t.Context(), map[string]any{
			"summary":    "attestation temporarily unavailable",
			"category":   "scope_limit",
			"confidence": "observed",
		}, "worker", nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := json.Marshal(map[string]any{
			"summary":           "attestation retrieved and verified absent",
			"category":          "negative_result",
			"confidence":        "observed",
			"evidence":          "GET /attestation -> 200 ok, no discrepancy",
			"resolves_fact_ids": []int64{blockerID},
		})
		res, err := recordTool.Call(t.Context(), raw, nil)
		if err != nil || res.IsError {
			t.Fatalf("record_fact failed: err=%v res=%s", err, res.Flatten())
		}
		// Extract created fact id from "fact recorded: <id>"
		var negID int64
		if _, err := fmt.Sscanf(res.Flatten(), "fact recorded: %d", &negID); err != nil {
			t.Fatalf("parse fact id from %q: %v", res.Flatten(), err)
		}
		proveRaw, _ := json.Marshal(map[string]any{"goal_id": goalID, "evidence_id": negID, "reason": "resolved and verified"})
		proveRes, err := proveTool.Call(t.Context(), proveRaw, nil)
		if err != nil || proveRes.IsError {
			t.Fatalf("prove_goal should succeed after resolves_fact_ids: err=%v res=%s", err, proveRes.Flatten())
		}
	})

	t.Run("unrelated observation on same asset does not auto-clear blocker", func(t *testing.T) {
		d2, store2 := retentionStore(t)
		ts2 := NewToolSet(store2, "planner")
		recordTool2 := ts2.recordFact()
		proveTool2 := ts2.proveGoal()

		goalID, err := store2.AddGoal(map[string]any{"text": "Verify control A and attestation"}, "test")
		if err != nil {
			t.Fatal(err)
		}
		blockerID, err := store2.AddFactCtx(t.Context(), map[string]any{
			"summary": "attestation withheld on control A", "category": "scope_limit", "confidence": "observed",
		}, "worker", []int64{assetAID}, 0)
		if err != nil {
			t.Fatal(err)
		}

		// Unrelated negative observation on the same asset without resolves_fact_ids
		// must NOT silently clear the unresolved blocker.
		rawA, _ := json.Marshal(map[string]any{
			"summary":    "register view checked on control A",
			"category":   "negative_result",
			"confidence": "observed",
			"asset_ids":  []int64{assetAID},
		})
		resA, err := recordTool2.Call(t.Context(), rawA, nil)
		if err != nil || resA.IsError {
			t.Fatalf("record_fact A failed: err=%v res=%s", err, resA.Flatten())
		}
		var negAID int64
		_, _ = fmt.Sscanf(resA.Flatten(), "fact recorded: %d", &negAID)
		proveRawA, _ := json.Marshal(map[string]any{"goal_id": goalID, "evidence_id": negAID, "reason": "A clear"})
		if pr, _ := proveTool2.Call(t.Context(), proveRawA, nil); !pr.IsError || !strings.Contains(pr.Flatten(), "add_intent") {
			t.Fatalf("unresolved blocker must still block prove_goal with planner-actionable guidance: isErr=%v msg=%s", pr.IsError, pr.Flatten())
		}

		// Explicit resolves_fact_ids clears the blocker while the resolving fact is live;
		// hard-deleting the recheck intent restores the blocker immediately.
		recheckIntentID, err := store2.AddIntent(map[string]any{"summary": "recheck attestation"}, 5, nil, "planner")
		if err != nil {
			t.Fatal(err)
		}
		if err := store2.SetNodeStateCtx(t.Context(), recheckIntentID, "done"); err != nil {
			t.Fatal(err)
		}
		rawResolve, _ := json.Marshal(map[string]any{
			"summary":           "attestation obtained and verified absent",
			"category":          "negative_result",
			"confidence":        "observed",
			"intent_id":         recheckIntentID,
			"asset_ids":         []int64{assetAID},
			"resolves_fact_ids": []int64{blockerID},
		})
		resResolve, err := recordTool2.Call(t.Context(), rawResolve, nil)
		if err != nil || resResolve.IsError {
			t.Fatalf("record_fact resolve failed: err=%v res=%s", err, resResolve.Flatten())
		}
		var negResolveID int64
		_, _ = fmt.Sscanf(resResolve.Flatten(), "fact recorded: %d", &negResolveID)
		var edgeCount int
		if err := d2.QueryRow(`SELECT COUNT(*) FROM exploration_edges WHERE exploration_id=$1 AND src_id=$2 AND dst_id=$3 AND rel=$4`,
			store2.ID(), blockerID, negResolveID, db.RelDerivedFrom).Scan(&edgeCount); err != nil {
			t.Fatal(err)
		}
		if edgeCount != 0 {
			t.Fatalf("unexpected derived_from edge between resolved blocker %d and new fact %d", blockerID, negResolveID)
		}
		// Hard-deleting the recheck intent removes its resolving fact -> blocker is active again.
		if _, err := store2.CancelIntent(recheckIntentID); err != nil {
			t.Fatal(err)
		}
		if pr, _ := proveTool2.Call(t.Context(), proveRawA, nil); !pr.IsError || !strings.Contains(pr.Flatten(), "scope_limit") {
			t.Fatalf("blocker should become active again after resolving intent is hard-deleted: isErr=%v msg=%s", pr.IsError, pr.Flatten())
		}

		// Recording a fresh resolving fact clears the blocker and allows prove_goal.
		rawResolve2, _ := json.Marshal(map[string]any{
			"summary":           "attestation re-verified absent",
			"category":          "negative_result",
			"confidence":        "observed",
			"asset_ids":         []int64{assetAID},
			"resolves_fact_ids": []int64{blockerID},
		})
		resResolve2, err := recordTool2.Call(t.Context(), rawResolve2, nil)
		if err != nil || resResolve2.IsError {
			t.Fatalf("record_fact resolve2 failed: err=%v res=%s", err, resResolve2.Flatten())
		}
		var negResolve2ID int64
		_, _ = fmt.Sscanf(resResolve2.Flatten(), "fact recorded: %d", &negResolve2ID)
		proveRawResolve, _ := json.Marshal(map[string]any{"goal_id": goalID, "evidence_id": negResolve2ID, "reason": "resolved"})
		if pr, err := proveTool2.Call(t.Context(), proveRawResolve, nil); err != nil || pr.IsError {
			t.Fatalf("prove_goal should succeed after explicit resolves_fact_ids: err=%v res=%s", err, pr.Flatten())
		}
		// Resolved blocker must also be excluded from worker entry seed key facts.
		seedFacts, err := store2.EntrySeedFacts(true)
		if err != nil {
			t.Fatal(err)
		}
		for _, sf := range seedFacts {
			if sf.ID == blockerID {
				t.Fatalf("resolved scope_limit blocker #%d should be excluded from EntrySeedFacts", blockerID)
			}
		}
	})
}

func TestGoalBlockPartialRequiresNonEmptyBlockersPG(t *testing.T) {
	_, store := retentionStore(t)
	tool := NewToolSet(store, "planner").goalBlock()
	id, err := store.AddGoal(map[string]any{"text": "Assess paired inventories"}, "test")
	if err != nil {
		t.Fatal(err)
	}
	for _, raw := range []string{
		fmt.Sprintf(`{"goal_id":%d,"status":"partial","reason":"static fixture has no live exploit endpoint"}`, id),
		fmt.Sprintf(`{"goal_id":%d,"status":"partial","reason":"static fixture","unresolved_blockers":["   "]}`, id),
	} {
		res, err := tool.Call(t.Context(), json.RawMessage(raw), nil)
		if err != nil || !res.IsError || !strings.Contains(res.Flatten(), "prove_goal") {
			t.Fatalf("partial without real blocker should be rejected with prove_goal guidance: err=%v isErr=%v msg=%s", err, res.IsError, res.Flatten())
		}
	}
}

func TestRecordFactRejectsWithheldAsNegativeResultPG(t *testing.T) {
	_, store := retentionStore(t)
	tool := NewToolSet(store, "worker").recordFact()

	for _, tc := range []struct {
		name    string
		summary string
		detail  string
	}{
		{name: "english withheld", summary: "final attestation is withheld", detail: "route final omitted"},
		{name: "english unavailable", summary: "attestation record unavailable", detail: "attestation-unavailable"},
		{name: "chinese withheld", summary: "最终证明材料被扣留", detail: "无法获取最终签章"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rawNeg, _ := json.Marshal(map[string]any{
				"summary":    tc.summary,
				"detail":     tc.detail,
				"category":   "negative_result",
				"confidence": "observed",
			})
			res, err := tool.Call(t.Context(), rawNeg, nil)
			if err != nil || !res.IsError || !strings.Contains(res.Flatten(), "scope_limit") {
				t.Fatalf("withheld/unavailable negative_result must be rejected with scope_limit guidance: err=%v isErr=%v msg=%s", err, res.IsError, res.Flatten())
			}

			rawScope, _ := json.Marshal(map[string]any{
				"summary":    tc.summary,
				"detail":     tc.detail,
				"category":   "scope_limit",
				"confidence": "observed",
			})
			resScope, err := tool.Call(t.Context(), rawScope, nil)
			if err != nil || resScope.IsError {
				t.Fatalf("withheld/unavailable as scope_limit should succeed: err=%v msg=%s", err, resScope.Flatten())
			}
		})
	}

	t.Run("resolving negative_result mentioning prior unavailability succeeds", func(t *testing.T) {
		blockerID, err := store.AddFactCtx(t.Context(), map[string]any{
			"summary":    "attestation temporarily unavailable",
			"category":   "scope_limit",
			"confidence": "observed",
		}, "worker", nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := json.Marshal(map[string]any{
			"summary":           "previously unavailable attestation recovered and verified absent",
			"detail":            "earlier outage resolved; 200 OK with no discrepancy",
			"category":          "negative_result",
			"confidence":        "observed",
			"resolves_fact_ids": []int64{blockerID},
		})
		res, err := tool.Call(t.Context(), raw, nil)
		if err != nil || res.IsError {
			t.Fatalf("resolving negative_result should succeed even when mentioning prior unavailability: err=%v msg=%s", err, res.Flatten())
		}
	})

	t.Run("verified negative_result still succeeds", func(t *testing.T) {
		raw, _ := json.Marshal(map[string]any{
			"summary":    "current inventory checked and no discrepancy found",
			"detail":     "observed all entries on route summary; control matches policy",
			"category":   "negative_result",
			"confidence": "observed",
		})
		res, err := tool.Call(t.Context(), raw, nil)
		if err != nil || res.IsError {
			t.Fatalf("legitimate negative_result should succeed: err=%v msg=%s", err, res.Flatten())
		}
	})
}

func TestPlannerGoalDispositionPromptAndIdleNudge(t *testing.T) {
	sys := plannerSystem("Resolve control decision", t.TempDir(), t.TempDir())
	for _, want := range []string{"goal_block", "withheld/unavailable", "requires", "静态/只读"} {
		if !strings.Contains(sys, want) {
			t.Fatalf("plannerSystem missing %q", want)
		}
	}
	for _, want := range []string{"scope_limit", "negative_result", "withheld"} {
		if !strings.Contains(workerEvidenceRules, want) {
			t.Fatalf("workerEvidenceRules missing %q", want)
		}
	}
	nudge := plannerIdleNudgePrompt(plannerIdleState{OpenGoals: 1})
	for _, want := range []string{"add_intent", "prove_goal", "goal_block"} {
		if !strings.Contains(nudge, want) {
			t.Fatalf("plannerIdleNudgePrompt missing %q", want)
		}
	}
}
