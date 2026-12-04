package main

import (
	"bytes"
	"cmp"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
)

const findingsBasis = "Non-dismissed findings are a bookkeeping proxy, not verified correctness."

type scorecard struct {
	SchemaVersion int         `json:"schema_version"`
	FindingsBasis string      `json:"findings_basis"`
	Tasks         []taskScore `json:"tasks"`
}

type taskScore struct {
	db.TaskScoreboardStats
	FindingsPerMeteredToken     ratio                 `json:"findings_per_metered_token"`
	StructuredRepeatRate        ratio                 `json:"structured_repeat_rate"`
	AfterNegativeRepeatShare    ratio                 `json:"after_negative_repeat_share"`
	BudgetTimeoutShare          ratio                 `json:"budget_timeout_share"`
	UnknownBudgetExitShare      ratio                 `json:"unknown_budget_exit_share"`
	IntentTokenAttributionShare ratio                 `json:"intent_token_attribution_share"`
	IntentCallAttributionShare  ratio                 `json:"intent_call_attribution_share"`
	ProcessYield                db.ProcessYieldResult `json:"process_yield"`
}

type ratio struct {
	Numerator   int64    `json:"numerator"`
	Denominator int64    `json:"denominator"`
	Value       *float64 `json:"value"`
}

func newRatio(numerator, denominator int64) ratio {
	r := ratio{Numerator: numerator, Denominator: denominator}
	if denominator != 0 {
		value := float64(numerator) / float64(denominator)
		r.Value = &value
	}
	return r
}

func ratioWithKnownNumerator(numerator, denominator int64, known bool) ratio {
	if !known {
		return ratio{Denominator: denominator}
	}
	return newRatio(numerator, denominator)
}

func buildScorecard(stats []db.TaskScoreboardStats) scorecard {
	card := scorecard{SchemaVersion: 2, FindingsBasis: findingsBasis, Tasks: make([]taskScore, 0, len(stats))}
	for _, task := range stats {
		var findings, tokens, calls, attributedTokens, attributedCalls int64
		for state, count := range task.FindingCounts {
			if state != "dismissed" {
				findings += int64(count)
			}
		}
		for _, lane := range task.CostByLane {
			tokens += int64(lane.TotalTokens())
			calls += int64(lane.Calls)
		}
		task.CostByIntent = slices.Clone(task.CostByIntent)
		slices.SortFunc(task.CostByIntent, func(a, b db.IntentCost) int {
			if order := b.LastCallAt.Compare(a.LastCallAt); order != 0 {
				return order
			}
			return cmp.Compare(a.IntentID, b.IntentID)
		})
		for _, intent := range task.CostByIntent {
			attributedTokens += int64(intent.TotalTokens())
			attributedCalls += int64(intent.Calls)
		}
		exits := task.RunBudget.ByExit
		timeouts := int64(exits["run_budget"]) + int64(exits["call_timeout"]) + int64(exits["timeout"])
		budgetExits := int64(task.RunBudget.Total)
		repeats := task.DirectionRepeatsStructured
		card.Tasks = append(card.Tasks, taskScore{
			TaskScoreboardStats:         task,
			FindingsPerMeteredToken:     ratioWithKnownNumerator(findings, tokens, task.FindingCounts != nil),
			StructuredRepeatRate:        newRatio(int64(repeats.Total), int64(repeats.Eligible)),
			AfterNegativeRepeatShare:    newRatio(int64(repeats.AfterNegative), int64(repeats.Total)),
			BudgetTimeoutShare:          ratioWithKnownNumerator(timeouts, budgetExits, exits != nil),
			UnknownBudgetExitShare:      ratioWithKnownNumerator(int64(exits["unknown"]), budgetExits, exits != nil),
			IntentTokenAttributionShare: ratioWithKnownNumerator(attributedTokens, tokens, task.CostByIntent != nil),
			IntentCallAttributionShare:  ratioWithKnownNumerator(attributedCalls, calls, task.CostByIntent != nil),
			ProcessYield:                db.ProcessYield(task),
		})
	}
	return card
}

func renderScorecard(card scorecard, format string) ([]byte, error) {
	switch format {
	case "json":
		var b bytes.Buffer
		enc := json.NewEncoder(&b)
		enc.SetIndent("", "  ")
		err := enc.Encode(card)
		return b.Bytes(), err
	case "md":
		return renderMarkdown(card)
	default:
		return nil, fmt.Errorf("unsupported output format %q", format)
	}
}

func renderMarkdown(card scorecard) ([]byte, error) {
	var b strings.Builder
	fmt.Fprintf(&b, "# ARTEX scoreboard (schema v%d)\n\n%s\n\n", card.SchemaVersion, card.FindingsBasis)
	b.WriteString("Metered tokens are input + output + cache read + cache write, not currency. Structured repeats are divided by eligible intents (non-deleted, target-facing, with declared assets). The after-negative share is divided by structured repeats. Budget timeouts include run-budget, call, and recorded generic timeouts; unknown exits remain in the denominator.\n")
	for _, task := range card.Tasks {
		fmt.Fprintf(&b, "\n## Task %s\n\n| Metric | Numerator | Denominator | Value |\n| --- | ---: | ---: | ---: |\n", task.TaskID)
		for _, row := range []struct {
			label string
			ratio ratio
		}{
			{"Non-dismissed findings per metered token", task.FindingsPerMeteredToken},
			{"Structured repeat rate", task.StructuredRepeatRate},
			{"After-negative repeat share", task.AfterNegativeRepeatShare},
			{"Budget timeout share", task.BudgetTimeoutShare},
			{"Unknown budget exit share", task.UnknownBudgetExitShare},
			{"Intent token attribution share", task.IntentTokenAttributionShare},
			{"Intent call attribution share", task.IntentCallAttributionShare},
		} {
			fmt.Fprintf(&b, "| %s | %d | %d | %s |\n", row.label, row.ratio.Numerator, row.ratio.Denominator, metricValue(row.ratio.Value))
		}
		p := task.ProcessYield
		for _, row := range []struct {
			label string
			value *float64
		}{
			{"Process yield", p.Yield},
			{"Process progress", p.Progress},
			{"Model-side stall share", p.ModelSideStallShare},
			{"Path exhaustion share", p.PathExhaustionShare},
			{"Unclassified exit share", p.UnknownExitShare},
		} {
			fmt.Fprintf(&b, "| %s | — | — | %s |\n", row.label, metricValue(row.value))
		}
		raw, err := json.MarshalIndent(task.TaskScoreboardStats, "", "  ")
		if err != nil {
			return nil, err
		}
		fmt.Fprintf(&b, "\n### Raw counts and usage\n\n%sjson\n%s\n%s\n", "```", raw, "```")
	}
	return []byte(b.String()), nil
}

func metricValue(value *float64) string {
	if value == nil {
		return "n/a"
	}
	return strconv.FormatFloat(*value, 'g', 6, 64)
}
