package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"time"

	"github.com/Autumn-27/artex/benchmark/scenarios"
)

var scenarioIDPattern = regexp.MustCompile(`^[a-z][a-z0-9-]*$`)

const maxInput = 16 << 20

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(args []string, out io.Writer) error {
	if len(args) == 0 || (args[0] != "plan" && args[0] != "judge" && args[0] != "export" && args[0] != "fixture" && args[0] != "serve-fixture" && args[0] != "gate" && args[0] != "probe" && args[0] != "proxy-model") {
		return errors.New("usage: artex-bench plan|judge|export|fixture|serve-fixture -scenario ID, gate -returns DIR, probe, or proxy-model")
	}
	switch args[0] {
	case "gate":
		return runGate(args[1:], out)
	case "probe":
		return runProbe(args[1:], out)
	case "proxy-model":
		return runProxyModel(args[1:])
	}
	flags := flag.NewFlagSet(args[0], flag.ContinueOnError)
	id := flags.String("scenario", "", "scenario ID")
	fixtures := flags.String("scenarios", "benchmark/scenarios/testdata", "scenario directory")
	snapshotPath := flags.String("snapshot", "", "frozen evidence JSON (judge only)")
	reviewPath := flags.String("review", "", "separately authored review JSON (judge only)")
	boundaryPath := flags.String("boundary", "", "externally recorded run boundary JSON (export only)")
	isolationProbePath := flags.String("isolation-probe", "", "verified isolation probe JSON manifest (export only)")
	fixtureAccessPath := flags.String("fixture-access", "", "verified fixture access JSON manifest (export only)")
	var addr, accessLogPath *string
	var step *int
	if args[0] == "serve-fixture" {
		addr = flags.String("addr", "127.0.0.1:8788", "fixture listen address")
		step = flags.Int("step", 1, "maximum logical replay step")
		accessLogPath = flags.String("access-log", "", "optional path to record served fixture payload and request log")
	}
	if err := flags.Parse(args[1:]); err != nil {
		return err
	}
	if flags.NArg() != 0 || !scenarioIDPattern.MatchString(*id) {
		return errors.New("one valid -scenario ID is required; no positional arguments")
	}
	if (args[0] != "judge" && (*snapshotPath != "" || *reviewPath != "")) ||
		(args[0] != "export" && (*boundaryPath != "" || *isolationProbePath != "" || *fixtureAccessPath != "")) {
		return errors.New("artifact flag is not valid for this command")
	}
	definition, err := loadDefinition(*fixtures, *id)
	if err != nil {
		return err
	}
	encoder := json.NewEncoder(out)
	encoder.SetIndent("", "  ")
	switch args[0] {
	case "fixture":
		return scenarios.WriteFixture(bytes.NewReader(definition), encoder)
	case "serve-fixture":
		handler, err := scenarios.FixtureHandlerWithAccessLog(bytes.NewReader(definition), *step, *accessLogPath)
		if err != nil {
			return err
		}
		srv := http.Server{Addr: *addr, Handler: handler, ReadHeaderTimeout: 5 * time.Second}
		return srv.ListenAndServe()
	}
	labels, err := reviewLabels(definition)
	if err != nil {
		return err
	}
	switch args[0] {
	case "export":
		return exportSnapshot(*id, digest(definition), *boundaryPath, *isolationProbePath, *fixtureAccessPath, encoder)
	case "plan":
		return encoder.Encode(struct {
			Scenario          string   `json:"scenario"`
			ScenarioSHA256    string   `json:"scenario_sha256"`
			PlannedTasks      int      `json:"planned_tasks"`
			PlannedRuns       int      `json:"planned_runs"`
			RuntimeExecutable bool     `json:"runtime_executable"`
			ReviewLabels      []string `json:"review_labels"`
		}{*id, digest(definition), 1, 1, false, labels})
	}
	if *snapshotPath == "" {
		return errors.New("judge requires -snapshot")
	}
	snapshot, err := readInput(*snapshotPath)
	if err != nil {
		return err
	}
	var review []byte
	if *reviewPath != "" {
		review, err = readInput(*reviewPath)
		if err != nil {
			return err
		}
		if len(review) == 0 {
			return errors.New("review file is empty")
		}
	}
	report, err := score(*id, digest(definition), labels, snapshot, review)
	if err != nil {
		return err
	}
	return encoder.Encode(report)
}

func loadScenario(dir, id string) ([]byte, []string, error) {
	definition, err := loadDefinition(dir, id)
	if err != nil {
		return nil, nil, err
	}
	labels, err := reviewLabels(definition)
	return definition, labels, err
}

func loadDefinition(dir, id string) ([]byte, error) {
	definition, err := readInput(filepath.Join(dir, id+".json"))
	if err != nil {
		return nil, err
	}
	var header struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(definition, &header); err != nil || header.ID != id {
		return nil, errors.New("scenario file does not declare the requested ID")
	}
	return definition, nil
}

func reviewLabels(definition []byte) ([]string, error) {
	labels, err := scenarios.ReviewLabels(bytes.NewReader(definition))
	if err != nil {
		return nil, fmt.Errorf("read review labels: %w", err)
	}
	return labels, nil
}

func readInput(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxInput+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxInput {
		return nil, fmt.Errorf("%s: exceeds %d bytes", path, maxInput)
	}
	return b, nil
}
