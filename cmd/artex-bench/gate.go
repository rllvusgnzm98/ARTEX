package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/internal/findingprovenance"
)

var gateScenarios = []string{
	"paired-inventories", "same-named-views", "split-scope-check", "deferred-reconciliation",
	"separate-audit-channel", "linked-record-review", "unavailable-attestation", "negative-only-controls",
}

type gateReport struct {
	Version   int            `json:"version"`
	LabelGate string         `json:"label_gate"`
	Counts    map[string]int `json:"counts"`
	Scenarios []gateScenario `json:"scenarios"`
}

type gateScenario struct {
	Scenario                string                 `json:"scenario"`
	ScenarioSHA256          string                 `json:"scenario_sha256"`
	SnapshotSHA256          string                 `json:"snapshot_sha256,omitempty"`
	Labels                  []labelResult          `json:"labels"`
	ProcessYield            *db.ProcessYieldResult `json:"process_yield,omitempty"`
	ProcessYieldUnavailable string                 `json:"process_yield_unavailable,omitempty"`
}

func runGate(args []string, out io.Writer) error {
	flags := flag.NewFlagSet("gate", flag.ContinueOnError)
	returns := flags.String("returns", "", "directory with per-scenario snapshot.json and optional review.json")
	fixtures := flags.String("scenarios", "benchmark/scenarios/testdata", "pinned scenario directory")
	provenancePath := flags.String("provenance", "", "exclude benchmark findings from process yield using this JSON map")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *returns == "" || flags.NArg() != 0 {
		return errors.New("gate requires -returns DIR and no positional arguments")
	}
	if info, err := os.Stat(*returns); err != nil || !info.IsDir() {
		return errors.New("gate -returns must be an existing directory")
	}
	provenance, err := findingprovenance.Read(*provenancePath)
	if err != nil {
		return err
	}
	if provenance.HasUnscoped() {
		return errors.New("gate -provenance requires a scenario on every finding entry")
	}
	report := gateReport{Version: 1, Counts: map[string]int{"pass": 0, "fail": 0, "unknown": 0}}
	for _, id := range gateScenarios {
		item, err := scoreReturn(*returns, *fixtures, id, provenance.ForScenario(id))
		if err != nil {
			return fmt.Errorf("gate: %s: %w", id, err)
		}
		for _, label := range item.Labels {
			report.Counts[label.Verdict]++
		}
		report.Scenarios = append(report.Scenarios, item)
	}
	if report.Counts["pass"]+report.Counts["fail"]+report.Counts["unknown"] != 27 {
		return errors.New("gate requires the pinned eight-scenario, 27-label cohort")
	}
	switch {
	case report.Counts["fail"] > 0:
		report.LabelGate = "fail"
	case report.Counts["unknown"] > 0:
		report.LabelGate = "unknown"
	default:
		report.LabelGate = "pass"
	}
	encoder := json.NewEncoder(out)
	encoder.SetIndent("", "  ")
	return encoder.Encode(report)
}

func scoreReturn(returns, fixtures, id string, provenance findingprovenance.Map) (gateScenario, error) {
	definition, labels, err := loadScenario(fixtures, id)
	if err != nil {
		return gateScenario{}, err
	}
	item := gateScenario{Scenario: id, ScenarioSHA256: digest(definition)}
	dir := filepath.Join(returns, id)
	snapshot, err := readInput(filepath.Join(dir, "snapshot.json"))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return gateScenario{}, err
	}
	review, reviewErr := readInput(filepath.Join(dir, "review.json"))
	if reviewErr != nil && !errors.Is(reviewErr, os.ErrNotExist) {
		return gateScenario{}, reviewErr
	}
	if errors.Is(err, os.ErrNotExist) {
		if reviewErr == nil {
			return gateScenario{}, errors.New("review supplied without snapshot")
		}
		for _, label := range labels {
			item.Labels = append(item.Labels, labelResult{label, decision{Verdict: "unknown", Reason: "No frozen snapshot supplied."}})
		}
		return item, nil
	}
	if reviewErr == nil && len(review) == 0 {
		return gateScenario{}, errors.New("review file is empty")
	}
	score, err := score(id, item.ScenarioSHA256, labels, snapshot, review, provenance)
	if err != nil {
		return gateScenario{}, err
	}
	item.SnapshotSHA256, item.Labels = score.SnapshotSHA256, score.Labels
	item.ProcessYield = score.ProcessYield
	item.ProcessYieldUnavailable = score.ProcessYieldUnavailable
	return item, nil
}
