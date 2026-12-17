package agent

import (
	"context"
	"encoding/json"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

var goalAddedRe = regexp.MustCompile(`goal added: (\d+)`)

func goalIDsOf(t *testing.T, body string) []int64 {
	t.Helper()
	if m := goalAddedRe.FindStringSubmatch(body); m != nil {
		v, _ := strconv.ParseInt(m[1], 10, 64)
		return []int64{v}
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(body), &m); err != nil {
		t.Fatalf("unexpected set_goals result %q: %v", body, err)
	}
	list, _ := m["ids"].([]any)
	out := make([]int64, 0, len(list))
	for _, v := range list {
		if f, ok := v.(float64); ok {
			out = append(out, int64(f))
		}
	}
	return out
}

// The decomposer used to return meta text ("decomposition finished") and the
// operator objective copied back, because the rules against it lived in the
// editable prompt body on one deployment and nowhere else. They are code-owned
// now: editing the prompt cannot drop them.
func TestGoalsPromptCarriesTheQualityRules(t *testing.T) {
	t.Cleanup(func() { PromptOverride = nil })
	PromptOverride = func(string) (string, bool) {
		return "custom editable goals body", true
	}
	rules := []string{
		"HARD RULES",
		"decomposition itself",
		"OUTCOME with a checkable condition",
		"Never echo the operator objective",
		"入口与角色分开写",
	}
	for _, withScope := range []bool{false, true} {
		sys := goalsPrompt("/tmp", withScope)
		for _, want := range rules {
			if !strings.Contains(sys, want) {
				t.Fatalf("scope=%v: prompt is missing %q", withScope, want)
			}
		}
	}
}

// The scope tail must only appear when there is a store and a task to write to:
// the prompt must never name a tool that was not wired.
func TestGoalsPromptOmitsScopeTailWithoutAStore(t *testing.T) {
	if strings.Contains(goalsPrompt("/tmp", false), "add_task_scope") {
		t.Fatal("scope tail added without an asset store")
	}
	if !strings.Contains(goalsPrompt("/tmp", true), "add_task_scope") {
		t.Fatal("scope tail missing with an asset store")
	}
}

// set_goals is called by the goals agent, and the same objective comes back on a
// retry or twice inside one batch. Non-dismissed/non-abandoned matches reuse the
// existing node ID, whereas an abandoned goal is not reused.
func TestSetGoalsIsIdempotent(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("goals idempotent", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	store := d.Exploration(task.ExplorationID)
	tools := NewToolSet(store, "planner")
	tools.SetTaskID(task.ID)
	tool := tools.setGoals()

	call := func(in string) []int64 {
		t.Helper()
		res, err := tool.Call(context.Background(), json.RawMessage(in), nil)
		if err != nil {
			t.Fatalf("set_goals: %v", err)
		}
		return goalIDsOf(t, res.Flatten())
	}

	first := call(`{"text":"document the exposed services with evidence"}`)
	// Same goal again, different spacing and case: a retry, not a new goal.
	second := call(`{"text":"  Document the   exposed services WITH evidence "}`)
	if len(first) != 1 || len(second) != 1 {
		t.Fatalf("expected one id per call, got %v and %v", first, second)
	}
	if first[0] != second[0] {
		t.Fatalf("retry created a new goal: %d then %d", first[0], second[0])
	}

	batch := call(`{"goals":[{"text":"verify the TLS configuration"},{"text":"Verify the TLS configuration"}]}`)
	if len(batch) != 2 || batch[0] == 0 || batch[0] != batch[1] {
		t.Fatalf("duplicate inside a batch was not collapsed: %v", batch)
	}

	// An abandoned goal must NOT be reused as an active duplicate.
	if err := store.SetNodeStateCtx(context.Background(), batch[0], "abandoned"); err != nil {
		t.Fatal(err)
	}
	recreated := call(`{"text":"verify the TLS configuration"}`)
	if len(recreated) != 1 || recreated[0] == 0 || recreated[0] == batch[0] {
		t.Fatalf("abandoned goal was reused instead of creating a new one: %v vs %d", recreated, batch[0])
	}

	goals, err := store.ListByKind(db.KindGoal, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(goals) != 3 {
		t.Fatalf("expected 3 goal nodes (1 active + 1 abandoned + 1 recreated), got %d", len(goals))
	}
}

func TestSetGoalsRejectsTheOperatorObjectiveVerbatim(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("echo guard", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	store := d.Exploration(task.ExplorationID)
	tools := NewToolSet(store, "goals")
	tools.SetTaskID(task.ID)
	const objective = "Take control of market.example.net control plane and reach billing"
	const desc = "complete takeover"
	tools.operatorGoal = objective
	tools.operatorDesc = desc
	tool := tools.setGoals()

	call := func(in string) string {
		t.Helper()
		res, err := tool.Call(context.Background(), json.RawMessage(in), nil)
		if err != nil {
			t.Fatalf("set_goals: %v", err)
		}
		return res.Flatten()
	}

	out := call(`{"text":"` + objective + `"}`)
	if !strings.Contains(out, "copied back") {
		t.Fatalf("verbatim objective was accepted as a goal: %s", out)
	}
	out = call(`{"text":"  take CONTROL of market.example.net   control plane and reach billing "}`)
	if !strings.Contains(out, "copied back") {
		t.Fatalf("objective with different spacing/case was accepted: %s", out)
	}
	out = call(`{"text":"  COMPLETE   takeover "}`)
	if !strings.Contains(out, "copied back") {
		t.Fatalf("verbatim description was accepted as a goal: %s", out)
	}

	goals, err := store.ListByKind(db.KindGoal, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(goals) != 0 {
		t.Fatalf("rejected goals were stored anyway: %d", len(goals))
	}

	// A rewritten, checkable outcome is accepted.
	out = call(`{"text":"document which admin endpoints answer without a session, with request and response evidence"}`)
	if strings.Contains(out, "copied back") {
		t.Fatalf("a real goal was rejected: %s", out)
	}
	goals, err = store.ListByKind(db.KindGoal, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(goals) != 1 {
		t.Fatalf("expected one stored goal, got %d", len(goals))
	}
}
