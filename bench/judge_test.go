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

func TestReviewCohort(t *testing.T) {
	paths, err := filepath.Glob("../benchmark/scenarios/testdata/*.json")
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
	err := run([]string{"plan", "-scenarios", "../benchmark/scenarios/testdata", "-scenario", "unavailable-attestation"}, &out)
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
