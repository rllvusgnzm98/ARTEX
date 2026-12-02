package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

var updateGolden = flag.Bool("update", false, "regenerate scoreboard test snapshots")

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
	}
}

func TestScorecardRatios(t *testing.T) {
	got := buildScorecard([]db.TaskScoreboardStats{scoreboardFixture()}).Tasks[0]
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
	}{
		{"json", `"value": null`},
		{"md", "| n/a |"},
	} {
		out, err := renderScorecard(card, format.name)
		if err != nil || strings.Count(string(out), format.unavailable) != 7 {
			t.Fatalf("%s: expected all seven ratios to be unavailable: %v\n%s", format.name, err, out)
		}
	}
	if got := card.Tasks[0].FindingsPerMeteredToken; got.Numerator != 1 || got.Denominator != 0 || got.Value != nil {
		t.Fatalf("nonzero findings with no token usage: %+v", got)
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
