package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

var updateGolden = flag.Bool("update", false, "regenerate scoreboard test snapshots")

func TestRunProvenanceRequiresFindingIDs(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := run(t.Context(), []string{"-provenance", "map.json", "-from-json", "aggregates.jsonl"}, &stdout, &stderr)
	if code != 2 || !strings.Contains(stderr.String(), "aggregates do not contain finding IDs") || stdout.Len() != 0 {
		t.Fatalf("exit = %d; stdout = %q; stderr = %q", code, stdout.String(), stderr.String())
	}
}

func TestRunFromJSON(t *testing.T) {
	t.Setenv("ARTEX_PG_DSN", "not a connection string")
	first, second := scoreboardFixture(), scoreboardFixture()
	second.TaskID = "43"
	stats := []db.TaskScoreboardStats{first, second}
	path := filepath.Join(t.TempDir(), "aggregates.jsonl")
	var rows bytes.Buffer
	encoder := json.NewEncoder(&rows)
	for _, task := range stats {
		if err := encoder.Encode(task); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(path, rows.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	for _, format := range []string{"json", "md"} {
		t.Run(format, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			if code := run(t.Context(), []string{"-from-json", path, "-format", format}, &stdout, &stderr); code != 0 || stderr.Len() != 0 {
				t.Fatalf("exit %d, stderr: %s", code, &stderr)
			}
			want, err := renderScorecard(buildScorecard(stats), format)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(stdout.Bytes(), want) {
				t.Fatalf("offline %s differs from rendering the same aggregates", format)
			}
		})
	}
}

func TestRunFromJSONMissingCounts(t *testing.T) {
	path := filepath.Join(t.TempDir(), "aggregates.jsonl")
	rows := `{"task_id":"42","cost_by_lane":[{"input_tokens":100}]}
{"task_id":"43","cost_by_lane":[{"input_tokens":100}],"finding_counts":{},"goal_counts":{}}
`
	if err := os.WriteFile(path, []byte(rows), 0600); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	if code := run(t.Context(), []string{"-from-json", path}, &stdout, &stderr); code != 0 {
		t.Fatalf("exit %d, stderr: %s", code, &stderr)
	}
	var card scorecard
	if err := json.Unmarshal(stdout.Bytes(), &card); err != nil {
		t.Fatal(err)
	}
	if len(card.Tasks) != 2 {
		t.Fatalf("got %d tasks, want 2", len(card.Tasks))
	}
	missing, empty := card.Tasks[0], card.Tasks[1]
	if missing.FindingsPerMeteredToken != (ratio{Denominator: 100}) || missing.FindingCounts != nil || missing.GoalCounts != nil {
		t.Fatalf("missing counts should be unknown: %+v", missing)
	}
	r := empty.FindingsPerMeteredToken
	if r.Numerator != 0 || r.Denominator != 100 || r.Value == nil || *r.Value != 0 ||
		empty.FindingCounts == nil || len(empty.FindingCounts) != 0 || empty.GoalCounts == nil || len(empty.GoalCounts) != 0 {
		t.Fatalf("empty counts should be known zero: %+v", empty)
	}
}

func TestRunFromJSONMissingAttributionAndBudgetExitBuckets(t *testing.T) {
	path := filepath.Join(t.TempDir(), "aggregates.jsonl")
	rows := `{"task_id":"42","cost_by_lane":[{"calls":4,"input_tokens":100}],"run_budget":{"total":2}}
{"task_id":"43","cost_by_lane":[{"calls":4,"input_tokens":100}],"cost_by_intent":[],"run_budget":{"total":2,"by_exit":{}}}
`
	if err := os.WriteFile(path, []byte(rows), 0600); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	if code := run(t.Context(), []string{"-from-json", path}, &stdout, &stderr); code != 0 {
		t.Fatalf("exit %d, stderr: %s", code, &stderr)
	}
	var card scorecard
	if err := json.Unmarshal(stdout.Bytes(), &card); err != nil {
		t.Fatal(err)
	}
	if len(card.Tasks) != 2 {
		t.Fatalf("got %d tasks, want 2", len(card.Tasks))
	}
	missing, empty := card.Tasks[0], card.Tasks[1]
	for _, tc := range []struct {
		label          string
		missing, empty ratio
		denominator    int64
	}{
		{"Intent token attribution share", missing.IntentTokenAttributionShare, empty.IntentTokenAttributionShare, 100},
		{"Intent call attribution share", missing.IntentCallAttributionShare, empty.IntentCallAttributionShare, 4},
		{"Budget timeout share", missing.BudgetTimeoutShare, empty.BudgetTimeoutShare, 2},
		{"Unknown budget exit share", missing.UnknownBudgetExitShare, empty.UnknownBudgetExitShare, 2},
	} {
		if tc.missing != (ratio{Denominator: tc.denominator}) {
			t.Errorf("%s: missing data should be unavailable: %+v", tc.label, tc.missing)
		}
		if r := tc.empty; r.Numerator != 0 || r.Denominator != tc.denominator || r.Value == nil || *r.Value != 0 {
			t.Errorf("%s: present empty data should be zero: %+v", tc.label, r)
		}
	}
	stdout.Reset()
	if code := run(t.Context(), []string{"-format", "md", "-from-json", path}, &stdout, &stderr); code != 0 {
		t.Fatalf("exit %d, stderr: %s", code, &stderr)
	}
	for _, row := range []string{
		"| Intent token attribution share | 0 | 100 | ",
		"| Intent call attribution share | 0 | 4 | ",
		"| Budget timeout share | 0 | 2 | ",
		"| Unknown budget exit share | 0 | 2 | ",
	} {
		for _, value := range []string{"n/a", "0"} {
			if want := row + value + " |"; !strings.Contains(stdout.String(), want) {
				t.Errorf("Markdown missing row %q", want)
			}
		}
	}
}

func scoreboardFixture() db.TaskScoreboardStats {
	return db.TaskScoreboardStats{
		TaskID:                     "42",
		IntentCounts:               map[string]int{"done": 4},
		FindingCounts:              map[string]int{"confirmed": 2, "dismissed": 3},
		GoalCounts:                 map[string]int{"met": 1},
		PlanRounds:                 db.PlanRoundsSummary{Count: 1, Outcomes: map[string]int64{"ok": 1}},
		LLMUsage:                   db.TaskLLMStats{ByWorker: []db.WorkerLLMStats{{Worker: "worker", Calls: 4, InputTokens: 100}}, WorkerCallsWithIntentID: 3, WorkerCallsWithoutIntentID: 1},
		WorkerTerminations:         db.WorkerTerminationStats{Total: 1, ByClass: map[string]map[string]int{"unknown": {"unknown": 1}}},
		RunBudget:                  db.RunBudgetStats{Total: 4, ByExit: map[string]int{"call_timeout": 1, "max_turns": 1, "unknown": 2}},
		DirectionRepeats:           db.DirectionRepeatStats{Eligible: 4, Total: 1, NoPriorNegative: 1},
		DirectionRepeatsStructured: db.DirectionRepeatStats{Eligible: 3, Total: 2, AfterNegative: 1, NoPriorNegative: 1},
		CostByLane:                 []db.LaneCost{{Lane: "work#1", Calls: 4, InputTokens: 100}},
		CostByIntent:               []db.IntentCost{{IntentID: 9, Calls: 3, InputTokens: 25, LastCallAt: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}},
		ProcessYieldInputs: &db.ProcessYieldInputs{
			CredentialCounts:       db.CredentialCounts{ByType: map[string]int{"password": 2}, Total: 2, Verified: 1},
			AssetsTouchedConfirmed: 1, TriagedFindings: 1,
			NegativeDirections: db.NegativeDirectionCounts{Raw: 2, Unique: 1},
		},
	}
}

func TestScorecardRatios(t *testing.T) {
	got := buildScorecard([]db.TaskScoreboardStats{scoreboardFixture()}).Tasks[0]
	if p := got.ProcessYield; p.Yield == nil || *p.Yield != 4 || p.Progress == nil || *p.Progress != 2 {
		t.Fatalf("unexpected process scores: %+v", p)
	}
	for _, tc := range []struct {
		name  string
		got   ratio
		n, d  int64
		value float64
	}{
		{"non-dismissed findings", got.FindingsPerMeteredToken, 2, 100, 0.02},
		{"structured repeats", got.StructuredRepeatRate, 2, 3, 2.0 / 3},
		{"after-negative repeats", got.AfterNegativeRepeatShare, 1, 2, 0.5},
		{"budget timeouts", got.BudgetTimeoutShare, 1, 4, 0.25},
		{"unknown budget exits", got.UnknownBudgetExitShare, 2, 4, 0.5},
		{"token attribution", got.IntentTokenAttributionShare, 25, 100, 0.25},
		{"call attribution", got.IntentCallAttributionShare, 3, 4, 0.75},
	} {
		if tc.got.Numerator != tc.n || tc.got.Denominator != tc.d || tc.got.Value == nil || *tc.got.Value != tc.value {
			t.Errorf("%s: ratio=%+v, want %d/%d (%g)", tc.name, tc.got, tc.n, tc.d, tc.value)
		}
	}
}

func TestScorecardIntentsWithoutAssets(t *testing.T) {
	task := db.TaskScoreboardStats{
		TaskID:           "42",
		IntentCounts:     map[string]int{"done": 4},
		DirectionRepeats: db.DirectionRepeatStats{Eligible: 4},
	}
	score := buildScorecard([]db.TaskScoreboardStats{task}).Tasks[0]
	if score.StructuredRepeatRate != (ratio{}) || score.AfterNegativeRepeatShare != (ratio{}) {
		t.Fatalf("assetless intents must leave both structured ratios unavailable: %+v %+v", score.StructuredRepeatRate, score.AfterNegativeRepeatShare)
	}
}

func TestScorecardZeroDenominators(t *testing.T) {
	card := buildScorecard([]db.TaskScoreboardStats{{TaskID: "42", FindingCounts: map[string]int{"confirmed": 1}}})
	for _, format := range []struct {
		name, unavailable string
		count             int
	}{
		{"json", `"value": null`, 7},
		{"md", "| n/a |", 12},
	} {
		out, err := renderScorecard(card, format.name)
		if err != nil || strings.Count(string(out), format.unavailable) != format.count {
			t.Fatalf("%s: expected %d unavailable metrics: %v\n%s", format.name, format.count, err, out)
		}
	}
	if got := card.Tasks[0].FindingsPerMeteredToken; got.Numerator != 1 || got.Denominator != 0 || got.Value != nil {
		t.Fatalf("nonzero findings with no token usage: %+v", got)
	}
}

func TestScorecardGoalDispositions(t *testing.T) {
	task := scoreboardFixture()
	task.GoalCounts = map[string]int{"met": 1, "blocked": 2, "partial": 3}
	card := buildScorecard([]db.TaskScoreboardStats{task})
	for _, format := range []string{"json", "md"} {
		t.Run(format, func(t *testing.T) {
			out, err := renderScorecard(card, format)
			if err != nil {
				t.Fatal(err)
			}
			var got taskScore
			if format == "md" {
				_, raw, found := strings.Cut(string(out), "### Raw counts and usage\n\n```json\n")
				if !found {
					t.Fatal("missing Markdown raw counts block")
				}
				block, _, found := strings.Cut(raw, "\n```")
				if !found {
					t.Fatal("unclosed Markdown raw counts block")
				}
				err = json.Unmarshal([]byte(block), &got)
			} else {
				var decoded scorecard
				if err = json.Unmarshal(out, &decoded); err == nil {
					if len(decoded.Tasks) != 1 {
						t.Fatalf("got %d rendered tasks, want 1", len(decoded.Tasks))
					}
					got = decoded.Tasks[0]
				}
			}
			if err != nil || !maps.Equal(got.GoalCounts, task.GoalCounts) {
				t.Fatalf("goal counts=%v, want %v (err=%v)", got.GoalCounts, task.GoalCounts, err)
			}
		})
	}
}

func TestScorecardGolden(t *testing.T) {
	card := buildScorecard([]db.TaskScoreboardStats{scoreboardFixture()})
	for _, format := range []string{"json", "md"} {
		t.Run(format, func(t *testing.T) {
			got, err := renderScorecard(card, format)
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join("testdata", "scorecard."+format)
			if *updateGolden {
				if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, got, 0644); err != nil {
					t.Fatal(err)
				}
			}
			want, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, want) {
				t.Errorf("output differs from %s:\n%s", path, got)
			}
		})
	}
}
