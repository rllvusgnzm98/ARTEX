package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/internal/findingprovenance"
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
	Version                 int                    `json:"version"`
	Scenario                string                 `json:"scenario"`
	ScenarioSHA256          string                 `json:"scenario_sha256"`
	SnapshotSHA256          string                 `json:"snapshot_sha256"`
	Boundary                boundary               `json:"boundary"`
	Reviewer                string                 `json:"reviewer,omitempty"`
	Labels                  []labelResult          `json:"labels"`
	ProcessYield            *db.ProcessYieldResult `json:"process_yield,omitempty"`
	ProcessYieldUnavailable string                 `json:"process_yield_unavailable,omitempty"`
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

func score(scenario, scenarioSHA string, labels []string, snapshotData, reviewData []byte, provenance findingprovenance.Map) (scoreReport, error) {
	var snapshot frozenRecord
	if err := decodeRecord(snapshotData, &snapshot); err != nil {
		return scoreReport{}, fmt.Errorf("snapshot: %w", err)
	}
	b := snapshot.Boundary
	if snapshot.Version != 1 || snapshot.Scenario != scenario || snapshot.ScenarioSHA256 != scenarioSHA ||
		!b.valid() || snapshot.Evidence == nil {
		return scoreReport{}, errors.New("snapshot: invalid version, scenario binding, run boundary or evidence map")
	}
	if err := validateEvidenceTaskID(b.TaskID, snapshot.Evidence); err != nil {
		return scoreReport{}, err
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
	report.ProcessYield, report.ProcessYieldUnavailable = frozenProcessYield(snapshot.Evidence, provenance)
	for _, label := range labels {
		d, ok := review.Decisions[label]
		if !ok {
			d = decision{Verdict: "unknown", Reason: "No independent adjudication supplied."}
		}
		report.Labels = append(report.Labels, labelResult{label, d})
	}
	return report, nil
}

func frozenProcessYield(evidence map[string]json.RawMessage, provenance findingprovenance.Map) (*db.ProcessYieldResult, string) {
	var stats db.TaskScoreboardStats
	if err := json.Unmarshal(evidence["scoreboard"], &stats); err != nil ||
		(provenance != nil && stats.ProcessYieldInputs == nil) {
		if provenance != nil {
			return nil, "benchmark finding exclusions require compatible scoreboard inputs"
		}
		return nil, ""
	}
	if provenance != nil {
		count, err := frozenExclusionCount(evidence, provenance, stats.ProcessYieldInputs.TriagedFindings)
		if err != nil {
			return nil, err.Error()
		}
		filtered := stats.ProcessYieldInputs.WithBenchmarkFindingsExcluded(count)
		stats.ProcessYieldInputs = &filtered
	}
	process := db.ProcessYield(stats)
	return &process, ""
}

func frozenExclusionCount(evidence map[string]json.RawMessage, provenance findingprovenance.Map, expected int) (int, error) {
	if len(provenance) == 0 {
		return 0, nil
	}
	var findings []struct {
		ID     int64  `json:"id"`
		NodeID int64  `json:"node_id"`
		Status string `json:"status"`
	}
	var nodes []struct {
		ID    int64  `json:"id"`
		State string `json:"state"`
	}
	if json.Unmarshal(evidence["findings"], &findings) != nil || findings == nil ||
		json.Unmarshal(evidence["nodes"], &nodes) != nil || nodes == nil {
		return 0, errors.New("benchmark finding exclusions require frozen findings and nodes")
	}
	states := make(map[int64]string, len(nodes))
	for _, n := range nodes {
		states[n.ID] = n.State
	}
	seen := make(map[int64]bool, len(findings))
	triaged, excluded := 0, 0
	for _, f := range findings {
		if f.ID <= 0 || f.Status == "" || seen[f.ID] {
			return 0, errors.New("benchmark finding exclusions require distinct positive finding IDs and statuses")
		}
		seen[f.ID] = true
		switch f.Status {
		case "confirmed", "resolved", "fixed", "risk_accepted":
			if f.NodeID != 0 && states[f.NodeID] == "" {
				return 0, errors.New("benchmark finding exclusions require the linked finding node states")
			}
			if states[f.NodeID] != "dismissed" {
				triaged++
				if _, ok := provenance[f.ID]; ok {
					excluded++
				}
			}
		}
	}
	if triaged != expected {
		return 0, errors.New("frozen findings and scoreboard disagree on the triaged finding count")
	}
	return excluded, nil
}

func validateEvidenceTaskID(taskID string, evidence map[string]json.RawMessage) error {
	for _, ref := range []struct{ record, field string }{{"task", "id"}, {"scoreboard", "task_id"}} {
		raw, ok := evidence[ref.record]
		if !ok {
			continue
		}
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(raw, &fields); err != nil {
			return fmt.Errorf("snapshot: evidence.%s must be an object", ref.record)
		}
		id, ok := fields[ref.field]
		if !ok {
			continue
		}
		var got string
		if ref.record == "task" {
			value := string(id)
			if id[0] == '"' {
				if err := json.Unmarshal(id, &value); err != nil {
					return errors.New("snapshot: evidence.task.id must be a decimal task ID")
				}
			}
			n, err := strconv.ParseInt(value, 10, 64)
			if err != nil || n <= 0 || strconv.FormatInt(n, 10) != value {
				return errors.New("snapshot: evidence.task.id must be a decimal task ID")
			}
			got = value
		} else if err := json.Unmarshal(id, &got); err != nil {
			return errors.New("snapshot: evidence.scoreboard.task_id must be a string")
		}
		if got != taskID {
			return fmt.Errorf("snapshot: evidence.%s.%s does not match boundary.task_id", ref.record, ref.field)
		}
	}
	return nil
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
