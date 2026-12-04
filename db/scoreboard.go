package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strconv"
)

type TaskScoreboardStats struct {
	TaskID                     string                 `json:"task_id"`
	IntentCounts               map[string]int         `json:"intent_counts"`
	FindingCounts              map[string]int         `json:"finding_counts"`
	GoalCounts                 map[string]int         `json:"goal_counts"`
	PlanRounds                 PlanRoundsSummary      `json:"plan_rounds"`
	LLMUsage                   TaskLLMStats           `json:"llm_usage"`
	WorkerTerminations         WorkerTerminationStats `json:"worker_terminations"`
	RunBudget                  RunBudgetStats         `json:"run_budget"`
	DirectionRepeats           DirectionRepeatStats   `json:"direction_repeats"`
	DirectionRepeatsStructured DirectionRepeatStats   `json:"direction_repeats_structured"`
	CostByLane                 []LaneCost             `json:"cost_by_lane"`
	CostByIntent               []IntentCost           `json:"cost_by_intent"`
	ProcessYieldInputs         *ProcessYieldInputs    `json:"process_yield_inputs,omitempty"`
}

// ReadTaskScoreboardStats collects all tasks from a single read-only snapshot.
// It bypasses Open, which can create databases, run migrations, and seed data.
func ReadTaskScoreboardStats(ctx context.Context, dsn string, taskIDs []int64) ([]TaskScoreboardStats, error) {
	return ReadTaskScoreboardStatsWithExclusions(ctx, dsn, taskIDs, nil)
}

// ReadTaskScoreboardStatsWithExclusions excludes the supplied finding IDs from V only.
func ReadTaskScoreboardStatsWithExclusions(ctx context.Context, dsn string, taskIDs, findingIDs []int64) ([]TaskScoreboardStats, error) {
	conn, err := sql.Open("pgx", dsn)
	if err != nil {
		return nil, databaseFailure(err, "PostgreSQL connection failed")
	}
	defer conn.Close()
	tx, err := conn.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return nil, databaseFailure(err, "PostgreSQL read-only transaction failed")
	}
	defer tx.Rollback()
	stats := make([]TaskScoreboardStats, 0, len(taskIDs))
	for _, id := range taskIDs {
		task, err := readTaskScoreboardStats(ctx, tx, id)
		if err != nil {
			return nil, fmt.Errorf("task %d: %w", id, err)
		}
		if findingIDs != nil {
			task.ProcessYieldInputs, err = excludeBenchmarkFindings(ctx, tx, id, task.ProcessYieldInputs, findingIDs)
			if err != nil {
				return nil, fmt.Errorf("task %d: %w", id, err)
			}
		}
		stats = append(stats, task)
	}
	if err := tx.Commit(); err != nil {
		return nil, databaseFailure(err, "PostgreSQL read-only transaction did not complete")
	}
	return stats, nil
}

func readTaskScoreboardStats(ctx context.Context, tx *sql.Tx, id int64) (TaskScoreboardStats, error) {
	stats, err := readTaskStats(ctx, tx, id)
	if err != nil {
		return stats, err
	}
	if stats.CostByLane, err = costByLane(ctx, tx, stats.TaskID); err != nil {
		return stats, fmt.Errorf("cost by lane: %w", err)
	}
	if stats.CostByIntent, err = costByIntent(ctx, tx, stats.TaskID); err != nil {
		return stats, fmt.Errorf("cost by intent: %w", err)
	}
	return stats, nil
}

// ReadTaskStats reads the task stats surface and process inputs in one snapshot.
func (d *DB) ReadTaskStats(ctx context.Context, id int64) (TaskScoreboardStats, error) {
	tx, err := d.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return TaskScoreboardStats{}, err
	}
	defer tx.Rollback()
	stats, err := readTaskStats(ctx, tx, id)
	if err != nil {
		return stats, err
	}
	return stats, tx.Commit()
}

func readTaskStats(ctx context.Context, tx *sql.Tx, id int64) (TaskScoreboardStats, error) {
	stats := TaskScoreboardStats{TaskID: strconv.FormatInt(id, 10)}
	var expID int64
	err := tx.QueryRowContext(ctx, `SELECT exploration_id FROM tasks WHERE id=$1 AND deleted_at IS NULL`, id).Scan(&expID)
	if errors.Is(err, sql.ErrNoRows) {
		return stats, errors.New("task not found")
	}
	if err != nil {
		return stats, err
	}
	if stats.IntentCounts, err = nodeCountsByState(ctx, tx, expID, KindIntent); err != nil {
		return stats, fmt.Errorf("intent counts: %w", err)
	}
	if stats.FindingCounts, err = nodeCountsByState(ctx, tx, expID, KindFinding); err != nil {
		return stats, fmt.Errorf("finding counts: %w", err)
	}
	if stats.GoalCounts, err = nodeCountsByState(ctx, tx, expID, KindGoal); err != nil {
		return stats, fmt.Errorf("goal counts: %w", err)
	}
	if stats.PlanRounds, err = taskPlanRoundsSummary(ctx, tx, stats.TaskID); err != nil {
		return stats, fmt.Errorf("plan rounds: %w", err)
	}
	if stats.LLMUsage, err = taskLLMStats(ctx, tx, stats.TaskID); err != nil {
		return stats, fmt.Errorf("LLM usage: %w", err)
	}
	if stats.WorkerTerminations, stats.RunBudget, err = workerOutcomeStats(ctx, tx, expID); err != nil {
		return stats, fmt.Errorf("worker outcomes: %w", err)
	}
	if stats.DirectionRepeats, err = intentDirectionRepeats(ctx, tx, expID); err != nil {
		return stats, fmt.Errorf("direction repeats: %w", err)
	}
	if stats.DirectionRepeatsStructured, err = intentDirectionRepeatsStructured(ctx, tx, expID); err != nil {
		return stats, fmt.Errorf("structured direction repeats: %w", err)
	}
	if stats.ProcessYieldInputs, err = readProcessYieldInputs(ctx, tx, id, expID); err != nil {
		return stats, err
	}
	return stats, nil
}
