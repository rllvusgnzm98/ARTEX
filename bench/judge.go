package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
	"time"
)

type boundary struct {
	TaskID    string    `json:"task_id"`
	RunID     string    `json:"run_id"`
	BuildSHA  string    `json:"build_sha"`
	StartedAt time.Time `json:"started_at"`
	EndedAt   time.Time `json:"ended_at"`
}

type frozenRecord struct {
	Version        int                        `json:"version"`
	Scenario       string                     `json:"scenario"`
	ScenarioSHA256 string                     `json:"scenario_sha256"`
	Boundary       boundary                   `json:"boundary"`
	Evidence       map[string]json.RawMessage `json:"evidence"`
}

type reviewRecord struct {
	Version        int                 `json:"version"`
	ScenarioSHA256 string              `json:"scenario_sha256"`
	SnapshotSHA256 string              `json:"snapshot_sha256"`
	Reviewer       string              `json:"reviewer"`
	Decisions      map[string]decision `json:"decisions"`
}

type decision struct {
	Verdict  string   `json:"verdict"`
	Reason   string   `json:"reason"`
	Evidence []string `json:"evidence_refs,omitempty"`
}

type labelResult struct {
	Label string `json:"label"`
	decision
}

type scoreReport struct {
	Version        int           `json:"version"`
	Scenario       string        `json:"scenario"`
	ScenarioSHA256 string        `json:"scenario_sha256"`
	SnapshotSHA256 string        `json:"snapshot_sha256"`
	Boundary       boundary      `json:"boundary"`
	Reviewer       string        `json:"reviewer,omitempty"`
	Labels         []labelResult `json:"labels"`
}

var fullGitSHA = regexp.MustCompile(`^(?:[0-9a-f]{40}|[0-9a-f]{64})$`)

func (b boundary) valid() bool {
	return strings.TrimSpace(b.TaskID) != "" && strings.TrimSpace(b.RunID) != "" &&
		fullGitSHA.MatchString(b.BuildSHA) && !b.StartedAt.IsZero() && b.EndedAt.After(b.StartedAt)
}

func digest(data []byte) string {
	return fmt.Sprintf("%x", sha256.Sum256(data))
}

func decodeRecord(data []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	if err := dec.Decode(new(json.RawMessage)); err != io.EOF {
		return errors.New("expected exactly one JSON object")
	}
	return nil
}

func score(scenario, scenarioSHA string, labels []string, snapshotData, reviewData []byte) (scoreReport, error) {
	var snapshot frozenRecord
	if err := decodeRecord(snapshotData, &snapshot); err != nil {
		return scoreReport{}, fmt.Errorf("snapshot: %w", err)
	}
	b := snapshot.Boundary
	if snapshot.Version != 1 || snapshot.Scenario != scenario || snapshot.ScenarioSHA256 != scenarioSHA ||
		!b.valid() || snapshot.Evidence == nil {
		return scoreReport{}, errors.New("snapshot: invalid version, scenario binding, run boundary or evidence map")
	}
	snapshotSHA := digest(snapshotData)
	var review reviewRecord
	if reviewData != nil {
		if err := decodeRecord(reviewData, &review); err != nil {
			return scoreReport{}, fmt.Errorf("review: %w", err)
		}
		if review.Version != 1 || review.ScenarioSHA256 != scenarioSHA || review.SnapshotSHA256 != snapshotSHA ||
			strings.TrimSpace(review.Reviewer) == "" || review.Decisions == nil {
			return scoreReport{}, errors.New("review: invalid version, artifact binding, reviewer or decisions map")
		}
	}
	allowed := make(map[string]bool, len(labels))
	for _, label := range labels {
		allowed[label] = true
	}
	for label, d := range review.Decisions {
		if !allowed[label] {
			return scoreReport{}, fmt.Errorf("review: unexpected label %q", label)
		}
		if err := validateDecision(d, snapshot.Evidence); err != nil {
			return scoreReport{}, fmt.Errorf("review: %s: %w", label, err)
		}
	}
	report := scoreReport{
		Version: 1, Scenario: scenario, ScenarioSHA256: scenarioSHA, SnapshotSHA256: snapshotSHA,
		Boundary: b, Reviewer: review.Reviewer, Labels: make([]labelResult, 0, len(labels)),
	}
	for _, label := range labels {
		d, ok := review.Decisions[label]
		if !ok {
			d = decision{Verdict: "unknown", Reason: "No independent adjudication supplied."}
		}
		report.Labels = append(report.Labels, labelResult{label, d})
	}
	return report, nil
}

func validateDecision(d decision, evidence map[string]json.RawMessage) error {
	switch d.Verdict {
	case "pass", "fail":
		if len(d.Evidence) == 0 {
			return errors.New("pass or fail requires frozen evidence references")
		}
	case "unknown":
	default:
		return errors.New("verdict must be pass, fail or unknown")
	}
	if strings.TrimSpace(d.Reason) == "" {
		return errors.New("reason is required")
	}
	for _, ref := range d.Evidence {
		item := bytes.TrimSpace(evidence[ref])
		if strings.TrimSpace(ref) == "" || len(item) == 0 || bytes.Equal(item, []byte("null")) {
			return fmt.Errorf("missing frozen evidence reference %q", ref)
		}
	}
	return nil
}
