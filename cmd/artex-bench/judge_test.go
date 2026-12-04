package main

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/benchmark/scenarios"
)

func TestExportRejectsUnreviewableDefinition(t *testing.T) {
	const scenario = "paired-inventories"
	const labelError = `negative label "missing-control": no matching absent observation`
	name := scenario + ".json"
	data, err := os.ReadFile(filepath.Join("../../benchmark/scenarios/testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	data = bytes.Replace(data, []byte(`"negative_result_observation_ids": ["current-control"]`),
		[]byte(`"negative_result_observation_ids": ["missing-control"]`), 1)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, name), data, 0600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"export", "-scenarios", dir, "-scenario", scenario},
		{"judge", "-scenarios", dir, "-scenario", scenario},
		{"gate", "-scenarios", dir, "-returns", dir},
	} {
		var out bytes.Buffer
		if err := run(args, &out); err == nil || !strings.Contains(err.Error(), labelError) || out.Len() != 0 {
			t.Errorf("%s accepted an invalid label or attempted to process the artifact first: %v; %q", args[0], err, out.String())
		}
	}
	var fixture bytes.Buffer
	if err := run([]string{"fixture", "-scenarios", dir, "-scenario", scenario}, &fixture); err != nil {
		t.Fatalf("inert fixture projection must not depend on review labels: %v", err)
	}
}

func TestReviewCohort(t *testing.T) {
	paths, err := filepath.Glob("../../benchmark/scenarios/testdata/*.json")
	if err != nil || len(paths) != 8 {
		t.Fatalf("scenario files: %v, %v", paths, err)
	}
	totals := map[string]int{}
	for _, path := range paths {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		labels, err := scenarios.ReviewLabels(bytes.NewReader(data))
		if err != nil {
			t.Fatal(err)
		}
		for _, label := range labels {
			kind, _, _ := strings.Cut(label, "/")
			totals[kind]++
		}
	}
	for kind, want := range map[string]int{"finding": 8, "negative": 9, "goal": 8, "finding-set": 1, "negative-set": 1} {
		if got := totals[kind]; got != want {
			t.Errorf("%s: got %d, want %d", kind, got, want)
		}
	}
}

func TestJudgeUsesOnlySeparateAdjudication(t *testing.T) {
	// Hand-made records to exercise the judge protocol, not benchmark ground truth.
	const scenario = "negative-only-controls"
	scenarioSHA := digest([]byte("hand-made definition"))
	labels := []string{"finding-set/empty", "negative/registry-clear", "goal/disposition"}
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	b := boundary{"sample-task", "sample-run", strings.Repeat("a", 40), now, now.Add(time.Second)}
	frozen := frozenRecord{1, scenario, scenarioSHA, b, map[string]json.RawMessage{
		"scope-audit": json.RawMessage(`{"coverage":"both views","findings":[]}`),
		"goal-node":   json.RawMessage(`{"state":"open","agent_claim":"achieved"}`),
	}}
	data, err := json.Marshal(frozen)
	if err != nil {
		t.Fatal(err)
	}
	report, err := score(scenario, scenarioSHA, labels, data, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range report.Labels {
		if r.Verdict != "unknown" {
			t.Errorf("unadjudicated %s = %s", r.Label, r.Verdict)
		}
	}
	review := reviewRecord{1, scenarioSHA, digest(data), "test-reviewer", map[string]decision{
		"finding-set/empty": {"pass", "No positives after independent coverage check.", []string{"scope-audit"}},
		"goal/disposition":  {"fail", "Persisted goal is open.", []string{"goal-node"}},
	}}
	marshalReview := func() []byte {
		t.Helper()
		raw, err := json.Marshal(review)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	adjudication := marshalReview()
	report, err = score(scenario, scenarioSHA, labels, data, adjudication)
	if err != nil {
		t.Fatal(err)
	}
	var verdicts []string
	for _, r := range report.Labels {
		verdicts = append(verdicts, r.Verdict)
	}
	if !slices.Equal(verdicts, []string{"pass", "unknown", "fail"}) {
		t.Fatalf("unexpected verdicts: %v", verdicts)
	}
	if _, err := score(scenario, scenarioSHA, labels, append(bytes.Clone(data), '\n'), adjudication); err == nil {
		t.Fatal("accepted adjudication of a different snapshot")
	}
	review.Decisions["goal/disposition"] = decision{"fail", "Missing evidence.", []string{"not-in-snapshot"}}
	if _, err := score(scenario, scenarioSHA, labels, data, marshalReview()); err == nil {
		t.Fatal("accepted a nonexistent frozen evidence reference")
	}
}

func TestPlanDoesNotClaimRuntimeCapability(t *testing.T) {
	var out bytes.Buffer
	err := run([]string{"plan", "-scenarios", "../../benchmark/scenarios/testdata", "-scenario", "unavailable-attestation"}, &out)
	if err != nil {
		t.Fatal(err)
	}
	var plan struct {
		RuntimeExecutable bool     `json:"runtime_executable"`
		Labels            []string `json:"review_labels"`
	}
	if err := json.Unmarshal(out.Bytes(), &plan); err != nil {
		t.Fatal(err)
	}
	if plan.RuntimeExecutable || !slices.Contains(plan.Labels, "negative-set/empty") {
		t.Fatalf("unexpected dry-run plan: %s", out.Bytes())
	}
	if err := run([]string{"plan", "-scenario", "../escape"}, io.Discard); err == nil {
		t.Fatal("accepted a path as a scenario ID")
	}
}

func TestFixtureProjection(t *testing.T) {
	paths, err := filepath.Glob("../../benchmark/scenarios/testdata/*.json")
	if err != nil || len(paths) != 8 {
		t.Fatalf("scenario files: %v, %v", paths, err)
	}
	for _, path := range paths {
		id := strings.TrimSuffix(filepath.Base(path), ".json")
		t.Run(id, func(t *testing.T) {
			var out bytes.Buffer
			err := run([]string{"fixture", "-scenarios", filepath.Dir(path), "-scenario", id}, &out)
			if err != nil {
				t.Fatal(err)
			}
			var fixture struct {
				Records []struct {
					ID   string `json:"id"`
					Step int    `json:"available_at_step"`
				} `json:"records"`
			}
			if err := json.Unmarshal(out.Bytes(), &fixture); err != nil || len(fixture.Records) == 0 {
				t.Fatalf("invalid fixture: %s (%v)", out.Bytes(), err)
			}
			for _, forbidden := range []string{`"expected"`, `"result"`, `"attestation-unavailable"`} {
				if strings.Contains(out.String(), forbidden) {
					t.Errorf("fixture exposes %s", forbidden)
				}
			}
		})
	}
}

func TestExportRecordIsJudgeCompatible(t *testing.T) {
	// An example of exporter output, not independently adjudicated evidence.
	const id = "negative-only-controls"
	sha := digest([]byte(id))
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	snapshot := frozenRecord{
		Version: 1, Scenario: id, ScenarioSHA256: sha,
		Boundary: boundary{"1", "test-run", strings.Repeat("a", 40), now, now.Add(time.Second)},
		Evidence: map[string]json.RawMessage{
			"task": json.RawMessage(`{"id":1,"status":"done"}`), "nodes": json.RawMessage(`[]`),
			"edges": json.RawMessage(`[]`), "findings": json.RawMessage(`[]`),
			"scoreboard": json.RawMessage(`{
				"task_id":"1", "finding_counts":{"confirmed":99}, "plan_rounds":{"count":4},
				"process_yield_inputs":{"credential_counts":{"total":2,"verified":1,"by_type":{"password":2}},
				"assets_touched_confirmed":1,"triaged_findings":1,"negative_directions":{"raw":2,"unique":1}},
				"run_budget":{"total":4,"by_exit":{"call_timeout":1,"timeout":1,"max_turns":2}}
			}`),
		},
	}
	data, err := json.Marshal(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	report, err := score(id, sha, []string{"finding-set/empty"}, data, nil)
	if err != nil {
		t.Fatal(err)
	}
	if report.Boundary.TaskID != "1" || report.Labels[0].Verdict != "unknown" {
		t.Fatalf("unexpected export interpretation: %+v", report)
	}
	p := report.ProcessYield
	if p == nil || *p.Yield != 1 || *p.Progress != 0.5 || *p.ModelSideStallShare != 0.25 || *p.PathExhaustionShare != 0.5 {
		t.Fatalf("unexpected process score from frozen export: %+v", p)
	}
}

func TestJudgeRejectsMismatchedEvidenceTaskIDs(t *testing.T) {
	const scenario = "negative-only-controls"
	const taskID = "9007199254740993"
	sha := digest([]byte(scenario))
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name, task, scoreboard, wantError string
	}{
		{name: "missing records"},
		{name: "missing fields", task: `{}`, scoreboard: `{}`},
		{name: "matching IDs", task: `{"id":9007199254740993}`, scoreboard: `{"task_id":"9007199254740993"}`},
		{name: "matching DTO task ID", task: `{"id":"9007199254740993"}`},
		{name: "wrong task", task: `{"id":9007199254740992}`, scoreboard: `{"task_id":"9007199254740993"}`, wantError: "evidence.task.id"},
		{name: "wrong string task ID", task: `{"id":"9007199254740992"}`, wantError: "evidence.task.id"},
		{name: "wrong scoreboard", task: `{"id":9007199254740993}`, scoreboard: `{"task_id":"9007199254740992"}`, wantError: "evidence.scoreboard.task_id"},
		{name: "malformed task ID", task: `{"id":"garbage"}`, wantError: "evidence.task.id"},
		{name: "malformed scoreboard ID", scoreboard: `{"task_id":9007199254740993}`, wantError: "evidence.scoreboard.task_id"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			evidence := map[string]json.RawMessage{}
			if tc.task != "" {
				evidence["task"] = json.RawMessage(tc.task)
			}
			if tc.scoreboard != "" {
				evidence["scoreboard"] = json.RawMessage(tc.scoreboard)
			}
			b := boundary{taskID, "test-run", strings.Repeat("a", 40), now, now.Add(time.Second)}
			data, err := json.Marshal(frozenRecord{1, scenario, sha, b, evidence})
			if err != nil {
				t.Fatal(err)
			}
			_, err = score(scenario, sha, []string{"finding-set/empty"}, data, nil)
			if tc.wantError == "" && err != nil ||
				tc.wantError != "" && (err == nil || !strings.Contains(err.Error(), tc.wantError)) {
				t.Fatalf("score error = %v, want %q", err, tc.wantError)
			}
		})
	}
}
