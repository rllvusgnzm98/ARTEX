package server

import (
	"net/http"
	"strconv"

	"github.com/Autumn-27/artex/db"
)

type taskStatsResponse struct {
	IntentCounts               map[string]int            `json:"intent_counts"`
	PlanRounds                 db.PlanRoundsSummary      `json:"plan_rounds"`
	LLMUsage                   db.TaskLLMStats           `json:"llm_usage"`
	WorkerTerminations         db.WorkerTerminationStats `json:"worker_terminations"`
	RunBudget                  db.RunBudgetStats         `json:"run_budget"`
	DirectionRepeats           db.DirectionRepeatStats   `json:"direction_repeats"`
	FindingCounts              map[string]int            `json:"finding_counts"`
	GoalCounts                 map[string]int            `json:"goal_counts"`
	DirectionRepeatsStructured db.DirectionRepeatStats   `json:"direction_repeats_structured"`
	ProcessYield               db.ProcessYieldResult     `json:"process_yield"`
}

func (s *Server) taskStats(w http.ResponseWriter, r *http.Request) {
	task, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, err := strconv.ParseInt(task.ID, 10, 64)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	stats, err := pg.ReadTaskStats(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, taskStatsResponse{
		IntentCounts: stats.IntentCounts, PlanRounds: stats.PlanRounds, LLMUsage: stats.LLMUsage,
		WorkerTerminations: stats.WorkerTerminations, RunBudget: stats.RunBudget, DirectionRepeats: stats.DirectionRepeats,
		FindingCounts: stats.FindingCounts, GoalCounts: stats.GoalCounts, DirectionRepeatsStructured: stats.DirectionRepeatsStructured,
		ProcessYield: db.ProcessYield(stats),
	})
}
