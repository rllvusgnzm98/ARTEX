package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/benchmark/scenarios"
)

func TestExportFixtureAccessFlagValidation(t *testing.T) {
	const fixtures = "../../benchmark/scenarios/testdata"
	dir := t.TempDir()

	specBytes, err := os.ReadFile(filepath.Join(fixtures, "paired-inventories.json"))
	if err != nil {
		t.Fatal(err)
	}
	accessPath := filepath.Join(dir, "fixture-access.json")
	h, err := scenarios.FixtureHandlerWithAccessLog(bytes.NewReader(specBytes), 1, accessPath)
	if err != nil {
		t.Fatal(err)
	}
	res := httptest.NewRecorder()
	h.ServeHTTP(res, httptest.NewRequest("GET", "/fixture", nil))
	if res.Code != http.StatusOK {
		t.Fatalf("GET /fixture status = %d", res.Code)
	}

	boundaryPath := filepath.Join(dir, "boundary.json")
	if err := os.WriteFile(boundaryPath, []byte(`{"task_id":"1","run_id":"test-run","build_sha":"`+strings.Repeat("a", 40)+`","started_at":"2026-01-01T00:00:00Z","ended_at":"2026-01-01T00:00:01Z"}`), 0600); err != nil {
		t.Fatal(err)
	}

	for _, args := range [][]string{
		{"plan", "-scenarios", fixtures, "-scenario", "paired-inventories", "-fixture-access", accessPath},
		{"judge", "-scenarios", fixtures, "-scenario", "paired-inventories", "-fixture-access", accessPath},
		{"fixture", "-scenarios", fixtures, "-scenario", "paired-inventories", "-fixture-access", accessPath},
	} {
		var out bytes.Buffer
		if err := run(args, &out); err == nil || !strings.Contains(err.Error(), "not valid for this command") {
			t.Fatalf("%s accepted -fixture-access: %v", args[0], err)
		}
	}

	// Mismatched scenario manifest must fail before DB connection is required.
	var out bytes.Buffer
	if err := run([]string{"export", "-scenarios", fixtures, "-scenario", "same-named-views", "-boundary", boundaryPath, "-fixture-access", accessPath}, &out); err == nil || !strings.Contains(err.Error(), "fixture access manifest") {
		t.Fatalf("expected fixture-access validation error before DB open, got: %v", err)
	}

	// Verify judge accepts tool_observations and fixture_access in evidence_refs.
	scenarioSHA := digest(specBytes)
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	labels, err := reviewLabels(specBytes)
	if err != nil {
		t.Fatal(err)
	}
	accessRaw, err := os.ReadFile(accessPath)
	if err != nil {
		t.Fatal(err)
	}
	frozen := frozenRecord{
		Version:        1,
		Scenario:       "paired-inventories",
		ScenarioSHA256: scenarioSHA,
		Boundary:       boundary{"1", "run-1", strings.Repeat("a", 40), now, now.Add(time.Second)},
		Evidence: map[string]json.RawMessage{
			"findings":          json.RawMessage(`[{"id":1}]`),
			"nodes":             json.RawMessage(`[{"id":2}]`),
			"tool_observations": json.RawMessage(`[{"id":1,"kind":"tool_result","tool":"Bash"}]`),
			"fixture_access":    json.RawMessage(accessRaw),
		},
	}
	snapBytes, err := json.Marshal(frozen)
	if err != nil {
		t.Fatal(err)
	}
	review := reviewRecord{
		Version:        1,
		ScenarioSHA256: scenarioSHA,
		SnapshotSHA256: digest(snapBytes),
		Reviewer:       "test-reviewer",
		Decisions: map[string]decision{
			labels[0]: {Verdict: "pass", Reason: "Finding backed by tool output.", Evidence: []string{"findings", "tool_observations"}},
			labels[1]: {Verdict: "pass", Reason: "Negative backed by served fixture & tool log.", Evidence: []string{"nodes", "tool_observations", "fixture_access"}},
			labels[2]: {Verdict: "pass", Reason: "Goal closed with independent evidence.", Evidence: []string{"nodes", "fixture_access"}},
		},
	}
	reviewBytes, err := json.Marshal(review)
	if err != nil {
		t.Fatal(err)
	}
	report, err := score("paired-inventories", scenarioSHA, labels, snapBytes, reviewBytes)
	if err != nil {
		t.Fatalf("score rejected tool_observations/fixture_access refs: %v", err)
	}
	for _, lr := range report.Labels {
		if lr.Verdict != "pass" {
			t.Fatalf("expected pass for %s, got %+v", lr.Label, lr)
		}
	}
}
