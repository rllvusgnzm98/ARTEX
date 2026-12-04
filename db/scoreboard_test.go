package db

import (
	"strconv"
	"testing"
)

func TestReadTaskScoreboardStats(t *testing.T) {
	dsn := testDSN(t)
	d, err := Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	task, err := d.CreateTaskWithOptions("scoreboard", "", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	taskID := strconv.FormatInt(task.ID, 10)
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM llm_usage WHERE task_id=$1`, taskID)
		_ = d.DeleteTask(task.ID)
	})
	store := d.Exploration(task.ExplorationID)
	intent, err := store.AddIntent(map[string]any{"summary": "first intent", "asset_ids": []int64{123}}, 1, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddIntent(map[string]any{"summary": "reworded", "asset_ids": []int64{123}}, 1, nil, "planner"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddIntent(map[string]any{"summary": "assetless"}, 1, nil, "planner"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddNode(KindFinding, nil, 0, "dismissed", "test", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddGoal(map[string]any{"text": "test"}, "human"); err != nil {
		t.Fatal(err)
	}
	for _, state := range []string{"blocked", "partial"} {
		if _, err := store.AddNode(KindGoal, nil, 0, state, "test", nil); err != nil {
			t.Fatal(err)
		}
	}
	for _, usage := range []LLMUsage{
		{TaskID: taskID, Worker: "worker", IntentID: intent, InputTokens: 10, Status: "ok"},
		{TaskID: taskID, Worker: "planner", InputTokens: 20, Status: "ok"},
	} {
		if err := d.InsertLLMUsage(&usage); err != nil {
			t.Fatal(err)
		}
	}
	got, err := ReadTaskScoreboardStats(t.Context(), dsn, []int64{task.ID})
	if err != nil || len(got) != 1 {
		t.Fatalf("stats=%+v err=%v", got, err)
	}
	stats := got[0]
	if stats.TaskID != taskID || stats.IntentCounts["open"] != 3 || stats.FindingCounts["dismissed"] != 1 ||
		stats.GoalCounts["open"] != 1 || stats.GoalCounts["blocked"] != 1 || stats.GoalCounts["partial"] != 1 ||
		stats.DirectionRepeats != (DirectionRepeatStats{Eligible: 3}) ||
		stats.DirectionRepeatsStructured != (DirectionRepeatStats{Eligible: 2, Total: 1, NoPriorNegative: 1}) {
		t.Fatalf("unexpected task stats: %+v", stats)
	}
	if len(stats.CostByLane) != 2 || len(stats.CostByIntent) != 1 || stats.CostByIntent[0].TotalTokens() != 10 ||
		stats.LLMUsage.WorkerCallsWithIntentID != 1 {
		t.Fatalf("unexpected task cost stats: %+v", stats)
	}
	var markedID int64
	if err := d.QueryRow(`INSERT INTO findings(task_id,status) VALUES ($1,'confirmed') RETURNING id`, task.ID).Scan(&markedID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM findings WHERE id=$1`, markedID) })
	filtered, err := ReadTaskScoreboardStatsWithExclusions(t.Context(), dsn, []int64{task.ID}, []int64{markedID})
	if err != nil {
		t.Fatal(err)
	}
	inputs := filtered[0].ProcessYieldInputs
	if inputs.TriagedFindings != 0 || inputs.ExcludedBenchmarkFindings == nil || *inputs.ExcludedBenchmarkFindings != 1 {
		t.Fatalf("unexpected filtered scoreboard: %+v", inputs)
	}
	unfiltered, err := d.ReadTaskStats(t.Context(), task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if p := unfiltered.ProcessYieldInputs; p.TriagedFindings != 1 || p.ExcludedBenchmarkFindings != nil {
		t.Fatalf("task stats must remain unfiltered: %+v", p)
	}
}
