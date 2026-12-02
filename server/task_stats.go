package server

import (
	"net/http"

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
	counts, err := task.Store.IntentCountsByState(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	findings, err := task.Store.FindingCountsByState(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	goals, err := task.Store.GoalCountsByState(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	rounds, err := pg.TaskPlanRoundsSummary(r.Context(), task.ID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	usage, err := pg.TaskLLMStats(r.Context(), task.ID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	terminations, budget, err := task.Store.WorkerOutcomeStats(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	repeats, err := task.Store.IntentDirectionRepeats(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	structuredRepeats, err := task.Store.IntentDirectionRepeatsStructured(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, taskStatsResponse{
		IntentCounts: counts, PlanRounds: rounds, LLMUsage: usage,
		WorkerTerminations: terminations, RunBudget: budget, DirectionRepeats: repeats,
		FindingCounts: findings, GoalCounts: goals, DirectionRepeatsStructured: structuredRepeats,
	})
}
