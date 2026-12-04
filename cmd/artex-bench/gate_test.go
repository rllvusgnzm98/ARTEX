package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCohortGate(t *testing.T) {
	const fixtures = "../../benchmark/scenarios/testdata"
	incompatible := gateScenarios[1]
	returns := t.TempDir()
	args := []string{"gate", "-returns", returns, "-scenarios", fixtures}
	check := func(verdict string, pass, fail, unknown int) {
		t.Helper()
		var out bytes.Buffer
		if err := run(args, &out); err != nil {
			t.Fatal(err)
		}
		var report gateReport
		if err := json.Unmarshal(out.Bytes(), &report); err != nil {
			t.Fatal(err)
		}
		if report.LabelGate != verdict || len(report.Scenarios) != 8 ||
			report.Counts["pass"] != pass || report.Counts["fail"] != fail || report.Counts["unknown"] != unknown {
			t.Fatalf("unexpected gate: %s %v (%d scenarios)", report.LabelGate, report.Counts, len(report.Scenarios))
		}
		if pass > 0 {
			p := report.Scenarios[0].ProcessYield
			if p == nil || p.Progress == nil || *p.Progress != 0 {
				t.Fatalf("observability score should not affect the label gate: %+v", p)
			}
			if p := report.Scenarios[1].ProcessYield; p != nil {
				t.Fatalf("incompatible scoreboard should omit process yield: %+v", p)
			}
		}
	}
	check("unknown", 0, 0, 27)
	write := func(path string, data any) []byte {
		t.Helper()
		raw, err := json.Marshal(data)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, raw, 0600); err != nil {
			t.Fatal(err)
		}
		return raw
	}
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	var last reviewRecord
	for _, id := range gateScenarios {
		// Hand-made artifacts exercise the protocol, not run results or ground truth.
		definition, labels, err := loadScenario(fixtures, id)
		if err != nil {
			t.Fatal(err)
		}
		dir := filepath.Join(returns, id)
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
		frozen := frozenRecord{
			Version: 1, Scenario: id, ScenarioSHA256: digest(definition),
			Boundary: boundary{"1", id, strings.Repeat("a", 40), now, now.Add(time.Second)},
			Evidence: map[string]json.RawMessage{
				"nodes": json.RawMessage(`[{"agent_claim":"met"}]`),
				"scoreboard": json.RawMessage(`{"plan_rounds":{"count":1},"process_yield_inputs":{
					"credential_counts":{"total":0,"verified":0,"by_type":{}},"assets_touched_confirmed":0,
					"triaged_findings":0,"negative_directions":{"raw":0,"unique":0}}}`),
			},
		}
		if id == incompatible {
			frozen.Evidence["scoreboard"] = json.RawMessage(`{"task_id":"1","plan_rounds":5}`)
		}
		snapshot := write(filepath.Join(dir, "snapshot.json"), frozen)
		if id == gateScenarios[0] {
			check("unknown", 0, 0, 27)
		}
		last = reviewRecord{1, digest(definition), digest(snapshot), "test-reviewer", map[string]decision{}}
		for _, label := range labels {
			last.Decisions[label] = decision{"pass", "Test decision.", []string{"nodes"}}
		}
		write(filepath.Join(dir, "review.json"), last)
	}
	check("pass", 27, 0, 0)
	path := filepath.Join(returns, gateScenarios[len(gateScenarios)-1], "review.json")
	last.Decisions["goal/disposition"] = decision{"fail", "Test contradiction.", []string{"nodes"}}
	delete(last.Decisions, "finding-set/empty")
	write(path, last)
	check("fail", 25, 1, 1)
	last.SnapshotSHA256 = strings.Repeat("b", 64)
	write(path, last)
	var out bytes.Buffer
	if err := run(args, &out); err == nil || !strings.Contains(err.Error(), "artifact binding") || out.Len() != 0 {
		t.Fatalf("expected stale review to block reporting, got %v and %s", err, out.String())
	}
}

func TestJudgeAndGateFindingProvenance(t *testing.T) {
	const fixtures = "../../benchmark/scenarios/testdata"
	const provenance = "../../internal/findingprovenance/testdata/provenance.json"
	returns := t.TempDir()
	id := gateScenarios[0]
	definition, _, err := loadScenario(fixtures, id)
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(returns, id)
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "snapshot.json")
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	snapshot := frozenRecord{
		Version: 1, Scenario: id, ScenarioSHA256: digest(definition),
		Boundary: boundary{"1", id, strings.Repeat("a", 40), now, now.Add(time.Second)},
		Evidence: map[string]json.RawMessage{
			"findings": json.RawMessage(`[
				{"id":101,"node_id":11,"status":"confirmed"},
				{"id":102,"node_id":null,"status":"pending"},
				{"id":103,"node_id":12,"status":"fixed"},
				{"id":104,"node_id":null,"status":"risk_accepted"}
			]`),
			"nodes": json.RawMessage(`[{"id":11,"state":"confirmed"},{"id":12,"state":"dismissed"}]`),
			"scoreboard": json.RawMessage(`{"plan_rounds":{"count":2},"process_yield_inputs":{
				"credential_counts":{"total":1},"assets_touched_confirmed":1,"triaged_findings":2}}`),
		},
	}
	write := func(path string, snapshot frozenRecord) {
		t.Helper()
		raw, err := json.Marshal(snapshot)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(path, snapshot)
	otherID := gateScenarios[1]
	otherDefinition, _, err := loadScenario(fixtures, otherID)
	if err != nil {
		t.Fatal(err)
	}
	other := snapshot
	other.Scenario, other.ScenarioSHA256 = otherID, digest(otherDefinition)
	other.Boundary.RunID = otherID
	if err := os.Mkdir(filepath.Join(returns, otherID), 0700); err != nil {
		t.Fatal(err)
	}
	write(filepath.Join(returns, otherID, "snapshot.json"), other)
	judge := []string{"judge", "-scenario", id, "-scenarios", fixtures, "-snapshot", path, "-provenance", provenance}
	gate := []string{"gate", "-returns", returns, "-scenarios", fixtures, "-provenance", provenance}
	check := func(wantAvailable bool) {
		t.Helper()
		var judged scoreReport
		var gated gateReport
		for _, cmd := range []struct {
			args []string
			dst  any
		}{{judge, &judged}, {gate, &gated}} {
			var out bytes.Buffer
			if err := run(cmd.args, &out); err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal(out.Bytes(), cmd.dst); err != nil {
				t.Fatal(err)
			}
		}
		if gated.Counts["unknown"] != 27 || len(judged.Labels) != len(gated.Scenarios[0].Labels) {
			t.Fatalf("provenance must not affect gate labels: %+v", gated.Counts)
		}
		p := gated.Scenarios[1].ProcessYield
		if p == nil || p.Inputs.TriagedFindings != 2 || p.Inputs.ExcludedBenchmarkFindings == nil ||
			*p.Inputs.ExcludedBenchmarkFindings != 0 || *p.Progress != 2 {
			t.Fatalf("the same finding ID in a different scenario must not be excluded: %+v", p)
		}
		for _, item := range []scoreReport{
			judged, {ProcessYield: gated.Scenarios[0].ProcessYield, ProcessYieldUnavailable: gated.Scenarios[0].ProcessYieldUnavailable},
		} {
			if !wantAvailable {
				if item.ProcessYield != nil || !strings.Contains(item.ProcessYieldUnavailable, "frozen findings and nodes") {
					t.Fatalf("missing finding data must not produce a filtered score: %+v", item)
				}
				continue
			}
			p := item.ProcessYield
			if p == nil || p.Inputs.TriagedFindings != 1 || p.Inputs.ExcludedBenchmarkFindings == nil ||
				*p.Inputs.ExcludedBenchmarkFindings != 1 || *p.Progress != 1.5 || item.ProcessYieldUnavailable != "" {
				t.Fatalf("only matching, eligible findings should be excluded: %+v", p)
			}
		}
	}
	check(true)
	unscoped := filepath.Join(returns, "unscoped.json")
	if err := os.WriteFile(unscoped, []byte(`{"version":1,"findings":[{"finding_id":101,"challenge_id":"example-a"}]}`), 0600); err != nil {
		t.Fatal(err)
	}
	gate[len(gate)-1] = unscoped
	var out bytes.Buffer
	if err := run(gate, &out); err == nil || !strings.Contains(err.Error(), "requires a scenario on every finding entry") || out.Len() != 0 {
		t.Fatalf("gate should reject unscoped entries: %v, %s", err, out.String())
	}
	gate[len(gate)-1] = provenance
	delete(snapshot.Evidence, "findings")
	write(path, snapshot)
	check(false)
}
