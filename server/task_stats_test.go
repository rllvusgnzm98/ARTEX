package server

import (
	"context"
	"encoding/json"
	"math"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strconv"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func TestTaskStatsHandlerPG(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	task, err := m.CreateTask("stats handler", "", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	other, err := m.CreateTask("stats other task", "", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		for _, id := range []string{task.ID, other.ID} {
			_, _ = m.pg.Exec(`DELETE FROM llm_usage WHERE task_id=$1`, id)
			_, _ = m.pg.Exec(`DELETE FROM plan_rounds WHERE task_id=$1`, id)
			numericID, _ := strconv.ParseInt(id, 10, 64)
			_ = m.pg.DeleteTask(numericID)
		}
	})
	s := &Server{m: m, engine: NewEngine(m), jwtKey: []byte("task-stats-handler-test-signing-key")}
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	h := s.Handler()
	request := func(ctx context.Context, id string, authenticated bool) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "/api/tasks/"+id+"/stats", nil).WithContext(ctx)
		if authenticated {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	if rec := request(t.Context(), task.ID, false); rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated status=%d body=%s", rec.Code, rec.Body.String())
	}
	if rec := request(t.Context(), "999999999999999", true); rec.Code != http.StatusNotFound {
		t.Fatalf("missing task status=%d body=%s", rec.Code, rec.Body.String())
	}
	decodeStats := func(id string) taskStatsResponse {
		t.Helper()
		rec := request(t.Context(), id, true)
		if rec.Code != http.StatusOK {
			t.Fatalf("stats status=%d body=%s", rec.Code, rec.Body.String())
		}
		var result taskStatsResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &result); err != nil {
			t.Fatal(err)
		}
		return result
	}
	empty := decodeStats(task.ID)
	if empty.WorkerTerminations.Total != 0 || empty.WorkerTerminations.ByClass == nil ||
		empty.RunBudget.Total != 0 || empty.RunBudget.ByExit == nil || empty.RunBudget.ByRecovery == nil ||
		empty.DirectionRepeats != (db.DirectionRepeatStats{}) {
		t.Fatalf("unstable empty baseline: %+v", empty)
	}
	if empty.FindingCounts == nil || len(empty.FindingCounts) != 0 ||
		empty.GoalCounts == nil || len(empty.GoalCounts) != 0 || empty.DirectionRepeatsStructured != (db.DirectionRepeatStats{}) {
		t.Fatalf("unstable empty scoreboard stats: %+v", empty)
	}
	if empty.IntentCounts == nil || len(empty.IntentCounts) != 0 || empty.PlanRounds.Count != 0 ||
		empty.PlanRounds.DurationMSSum != 0 || empty.PlanRounds.DurationMSAvg != 0 || empty.PlanRounds.LLMCalls != 0 ||
		len(empty.PlanRounds.Outcomes) != 3 || empty.LLMUsage.ByWorker == nil || len(empty.LLMUsage.ByWorker) != 0 ||
		empty.LLMUsage.WorkerCallsWithIntentID != 0 || empty.LLMUsage.WorkerCallsWithoutIntentID != 0 {
		t.Fatalf("unstable empty response: %+v", empty)
	}
	addAsset := func(suffix string) int64 {
		t.Helper()
		var id int64
		name := "task-stats-" + task.ID + "-" + suffix
		if err := m.pg.QueryRow(`INSERT INTO assets(type,app_name,bundle_id) VALUES('app',$1,$1) RETURNING id`, name).Scan(&id); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = m.pg.Exec(`DELETE FROM assets WHERE id=$1`, id) })
		return id
	}
	target, secondTarget, discovered := addAsset("target"), addAsset("second-target"), addAsset("discovered")
	addIntent := func(store *db.ExplorationStore, summary, state string, targets ...int64) int64 {
		t.Helper()
		payload := map[string]any{"summary": summary, "asset_ids": targets}
		id, err := store.AddNode("intent", payload, 1, state, "planner", targets)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	addIntent(other.Store, "stats fixture", "open", target, secondTarget)
	first := addIntent(task.Store, " Stats\tFixture ", "open", target, secondTarget)
	addIntent(task.Store, "stats fixture", "open", secondTarget, target)
	if _, err := task.Store.AddFactCtx(t.Context(), map[string]any{"category": "negative_result", "evidence": "observed negative"}, "worker", []int64{target, secondTarget}, first); err != nil {
		t.Fatal(err)
	}
	addIntent(task.Store, "STATS fixture", "stopped", target, secondTarget)
	addIntent(task.Store, "stats\nfixture", "done", target, secondTarget)
	if err := task.Store.Anchor(first, discovered); err != nil {
		t.Fatal(err)
	}
	for _, item := range []struct {
		store       *db.ExplorationStore
		kind, state string
	}{
		{task.Store, db.KindFinding, "confirmed"},
		{task.Store, db.KindFinding, "dismissed"},
		{other.Store, db.KindFinding, "confirmed"},
		{task.Store, db.KindGoal, "open"},
		{task.Store, db.KindGoal, "met"},
		{task.Store, db.KindGoal, "blocked"},
		{task.Store, db.KindGoal, "partial"},
		{other.Store, db.KindGoal, "abandoned"},
	} {
		if _, err := item.store.AddNode(item.kind, nil, 0, item.state, "test", nil); err != nil {
			t.Fatal(err)
		}
	}
	appendActivity := func(store *db.ExplorationStore, kind, metadata string) {
		t.Helper()
		if _, err := store.AppendActivity(db.Activity{Kind: kind, Metadata: json.RawMessage(metadata)}); err != nil {
			t.Fatal(err)
		}
	}
	appendActivity(task.Store, "termination", `{"outcome_class":"executed","reason":"completed","budget_exits":[]}`)
	appendActivity(task.Store, "termination", `{"outcome_class":"persistence_failed","reason":"evidence_write","budget_exits":[
		{"budget_exit":"call_timeout","recovery":"succeeded","partial_progress_saved":true},
		{"budget_exit":"run_budget","recovery":"transient_failure","partial_progress_saved":false},
		{"budget_exit":"timeout","recovery":"not_attempted","partial_progress_saved":false}]}`)
	appendActivity(task.Store, "termination", `{"outcome_class":"budget_exhausted","reason":"timeout"}`)
	appendActivity(task.Store, "termination", `{"outcome_class":"settlement_transient","reason":"settlement_llm_outage"}`)
	appendActivity(task.Store, "tool_result", `{"outcome_class":"ignored","reason":"max_turns"}`)
	appendActivity(other.Store, "termination", `{"outcome_class":"budget_exhausted","reason":"max_turns"}`)
	for i, outcome := range []string{"ok", "error", "met"} {
		if err := m.pg.InsertPlanRound(t.Context(), db.PlanRound{TaskID: task.ID, Round: int64(i + 1), StartedAt: time.Now(),
			DurationMS: int64((i + 1) * 100), LLMCalls: int64(i + 2), Outcome: outcome}); err != nil {
			t.Fatal(err)
		}
	}
	if err := m.pg.InsertPlanRound(t.Context(), db.PlanRound{TaskID: other.ID, Round: 1, StartedAt: time.Now(), DurationMS: 9000, LLMCalls: 90, Outcome: "met"}); err != nil {
		t.Fatal(err)
	}
	for i, latency := range []int{10, 30, 50} {
		status := "ok"
		intentID := int64(i + 1)
		if i == 2 {
			status, intentID = "error", 0
		}
		if err := m.pg.InsertLLMUsage(&db.LLMUsage{TaskID: task.ID, Worker: "worker", IntentID: intentID,
			LatencyMs: latency, InputTokens: (i + 1) * 100, OutputTokens: (i + 1) * 10, CacheRead: (i + 1) * 5, CacheWrite: i + 1, Status: status}); err != nil {
			t.Fatal(err)
		}
	}
	for _, usage := range []*db.LLMUsage{
		{TaskID: task.ID, Worker: "planner", InputTokens: 7, LatencyMs: 100, Status: "ok"},
		{TaskID: task.ID, Status: "error"},
		{TaskID: other.ID, Worker: "worker", InputTokens: 9999, LatencyMs: 9000, Status: "error"},
	} {
		if err := m.pg.InsertLLMUsage(usage); err != nil {
			t.Fatal(err)
		}
	}
	got := decodeStats(task.ID)
	if p := got.ProcessYield; p.Inputs == nil || p.Inputs.ResolvedFindings != 0 ||
		p.Yield == nil || p.Progress == nil || p.ModelSideStallShare == nil || *p.ModelSideStallShare != 0.2 ||
		p.PathExhaustionShare == nil || *p.PathExhaustionShare != 0.2 {
		t.Fatalf("unexpected process stats: %+v", p)
	}
	wantTerminations := db.WorkerTerminationStats{Total: 4, ByClass: map[string]map[string]int{
		"executed": {"completed": 1}, "persistence_failed": {"evidence_write": 1},
		"budget_exhausted": {"timeout": 1}, "settlement_transient": {"settlement_llm_outage": 1},
	}}
	wantBudget := db.RunBudgetStats{Total: 5, FallbackSaved: 1,
		ByExit:     map[string]int{"call_timeout": 1, "run_budget": 1, "timeout": 1, "unknown": 2},
		ByRecovery: map[string]int{"succeeded": 1, "transient_failure": 2, "not_attempted": 1, "unknown": 1},
	}
	if !reflect.DeepEqual(got.WorkerTerminations, wantTerminations) || !reflect.DeepEqual(got.RunBudget, wantBudget) ||
		got.DirectionRepeats != (db.DirectionRepeatStats{Eligible: 4, Total: 3, AfterNegative: 2, NoPriorNegative: 1}) {
		t.Fatalf("worker terminations=%+v run budget=%+v direction repeats=%+v", got.WorkerTerminations, got.RunBudget, got.DirectionRepeats)
	}
	if len(got.IntentCounts) != 3 || got.IntentCounts["open"] != 2 || got.IntentCounts["stopped"] != 1 || got.IntentCounts["done"] != 1 {
		t.Fatalf("intent counts=%v", got.IntentCounts)
	}
	if !reflect.DeepEqual(got.FindingCounts, map[string]int{"confirmed": 1, "dismissed": 1}) ||
		!reflect.DeepEqual(got.GoalCounts, map[string]int{"open": 1, "met": 1, "blocked": 1, "partial": 1}) ||
		got.DirectionRepeatsStructured != got.DirectionRepeats {
		t.Fatalf("finding counts=%v goal counts=%v structured direction repeats=%+v",
			got.FindingCounts, got.GoalCounts, got.DirectionRepeatsStructured)
	}
	rounds := got.PlanRounds
	if rounds.Count != 3 || rounds.DurationMSSum != 600 || rounds.DurationMSAvg != 200 || rounds.LLMCalls != 9 ||
		rounds.Outcomes["ok"] != 1 || rounds.Outcomes["error"] != 1 || rounds.Outcomes["met"] != 1 {
		t.Fatalf("round summary=%+v", rounds)
	}
	usage := got.LLMUsage
	if len(usage.ByWorker) != 3 || usage.WorkerCallsWithIntentID != 2 || usage.WorkerCallsWithoutIntentID != 1 {
		t.Fatalf("usage summary=%+v", usage)
	}
	worker := usage.ByWorker[2]
	if worker.Worker != "worker" || worker.Calls != 3 || worker.Errors != 1 || worker.InputTokens != 600 || worker.OutputTokens != 60 ||
		worker.CacheReadTokens != 30 || worker.CacheWriteTokens != 6 || worker.LatencyP50MS != 30 || math.Abs(worker.LatencyP95MS-48) > 0.001 {
		t.Fatalf("worker summary=%+v", worker)
	}
	if planner := usage.ByWorker[1]; planner.Worker != "planner" || planner.Calls != 1 || planner.Errors != 0 || planner.InputTokens != 7 || planner.LatencyP50MS != 100 || planner.LatencyP95MS != 100 {
		t.Fatalf("planner summary=%+v", planner)
	}
	addIntent(task.Store, "same direction, different wording", "done", target, secondTarget)
	reworded := decodeStats(task.ID)
	wantLegacy := got.DirectionRepeats
	wantLegacy.Eligible++
	if reworded.DirectionRepeats != wantLegacy ||
		reworded.DirectionRepeatsStructured != (db.DirectionRepeatStats{Eligible: 5, Total: 4, AfterNegative: 3, NoPriorNegative: 1}) {
		t.Fatalf("reworded intent: legacy repeats=%+v structured repeats=%+v", reworded.DirectionRepeats, reworded.DirectionRepeatsStructured)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if rec := request(ctx, task.ID, true); rec.Code != http.StatusInternalServerError {
		t.Fatalf("cancelled query status=%d body=%s", rec.Code, rec.Body.String())
	}
}
