package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"strconv"
	"time"

	"github.com/Autumn-27/artex/benchmark/scenarios"
	"github.com/Autumn-27/artex/db"
)

func exportSnapshot(scenario, scenarioSHA, boundaryPath, isolationProbePath, fixtureAccessPath string, out *json.Encoder) error {
	if boundaryPath == "" {
		return errors.New("export requires -boundary")
	}
	raw, err := readInput(boundaryPath)
	if err != nil {
		return err
	}
	var b boundary
	if err := decodeRecord(raw, &b); err != nil {
		return err
	}
	taskID, err := strconv.ParseInt(b.TaskID, 10, 64)
	if err != nil || taskID <= 0 || strconv.FormatInt(taskID, 10) != b.TaskID || !b.valid() {
		return errors.New("export requires valid boundary metadata and a numeric task ID")
	}
	var probeRaw []byte
	if isolationProbePath != "" {
		probeRaw, err = readInput(isolationProbePath)
		if err != nil {
			return err
		}
		if err := validateIsolationProbe(probeRaw); err != nil {
			return err
		}
	}
	var accessRaw []byte
	if fixtureAccessPath != "" {
		accessRaw, err = readInput(fixtureAccessPath)
		if err != nil {
			return err
		}
		if err := scenarios.ValidateFixtureAccessManifest(accessRaw, scenario); err != nil {
			return err
		}
	}
	dsn := os.Getenv("BENCH_EXPORT_PG_DSN")
	if dsn == "" {
		return errors.New("export requires BENCH_EXPORT_PG_DSN pointing to a dedicated benchmark database with a read-only role")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	evidence, err := db.ReadBenchmarkEvidence(ctx, dsn, taskID)
	if err != nil {
		return err
	}
	if len(probeRaw) > 0 {
		if evidence == nil {
			evidence = make(map[string]json.RawMessage, 1)
		}
		evidence["isolation_probe"] = json.RawMessage(probeRaw)
	}
	if len(accessRaw) > 0 {
		if evidence == nil {
			evidence = make(map[string]json.RawMessage, 1)
		}
		evidence["fixture_access"] = json.RawMessage(accessRaw)
	}
	return out.Encode(frozenRecord{Version: 1, Scenario: scenario, ScenarioSHA256: scenarioSHA, Boundary: b, Evidence: evidence})
}
