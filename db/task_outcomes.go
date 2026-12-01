package db

import "context"

type WorkerTerminationStats struct {
	Total   int                       `json:"total"`
	ByClass map[string]map[string]int `json:"by_class_and_reason"`
}

type RunBudgetStats struct {
	Total         int            `json:"total"`
	ByExit        map[string]int `json:"by_exit"`
	ByRecovery    map[string]int `json:"by_recovery"`
	FallbackSaved int            `json:"partial_progress_saved"`
}

func (s *ExplorationStore) WorkerOutcomeStats(ctx context.Context) (WorkerTerminationStats, RunBudgetStats, error) {
	terminations := WorkerTerminationStats{ByClass: make(map[string]map[string]int)}
	budget := RunBudgetStats{ByExit: make(map[string]int), ByRecovery: make(map[string]int)}
	rows, err := s.db.QueryContext(ctx, `
WITH terminations AS (
	SELECT COALESCE(NULLIF(metadata->>'outcome_class',''),'unknown') AS class,
	       COALESCE(NULLIF(metadata->>'reason',''),'unknown') AS reason, metadata
	FROM activity WHERE exploration_id=$1 AND kind='termination'
), budget_exits AS (
	SELECT exit->>'budget_exit' AS reason, exit->>'recovery' AS recovery,
	       exit->>'partial_progress_saved' = 'true' AS saved
	FROM terminations
	CROSS JOIN LATERAL jsonb_array_elements(
		CASE WHEN jsonb_typeof(metadata->'budget_exits') = 'array' THEN metadata->'budget_exits' ELSE '[]'::jsonb END
	) AS exit
	UNION ALL
	SELECT CASE WHEN reason IN ('run_budget','call_timeout','max_turns','timeout') THEN reason ELSE 'unknown' END,
	       CASE WHEN class='settlement_transient' THEN 'transient_failure' ELSE 'unknown' END, false
	FROM terminations
	WHERE NOT (metadata ? 'budget_exits') AND
		(reason IN ('run_budget','call_timeout','max_turns','timeout') OR class IN ('budget_exhausted','settlement_transient'))
)
SELECT 'termination', class, reason, count(*), 0 FROM terminations GROUP BY class, reason
UNION ALL
SELECT 'budget', COALESCE(NULLIF(reason,''),'unknown'), COALESCE(NULLIF(recovery,''),'unknown'),
       count(*), count(*) FILTER (WHERE saved)
FROM budget_exits GROUP BY 2, 3`, s.expID)
	if err != nil {
		return terminations, budget, err
	}
	defer rows.Close()
	for rows.Next() {
		var kind, key, reason string
		var count, saved int
		if err := rows.Scan(&kind, &key, &reason, &count, &saved); err != nil {
			return terminations, budget, err
		}
		if kind == "termination" {
			terminations.Total += count
			if terminations.ByClass[key] == nil {
				terminations.ByClass[key] = make(map[string]int)
			}
			terminations.ByClass[key][reason] = count
		} else {
			budget.Total += count
			budget.ByExit[key] += count
			budget.ByRecovery[reason] += count
			budget.FallbackSaved += saved
		}
	}
	return terminations, budget, rows.Err()
}

type DirectionRepeatStats struct {
	Total           int `json:"total"`
	AfterNegative   int `json:"after_negative"`
	NoPriorNegative int `json:"no_prior_negative"`
}

// IntentDirectionRepeats matches local intents by case/whitespace-normalized
// summary and the dispatch asset IDs in the payload, not mutable graph anchors.
// A repeat is negative only if an earlier matching
// intent yielded a confirmed negative_result fact before it, ordered by node ID.
func (s *ExplorationStore) IntentDirectionRepeats(ctx context.Context) (DirectionRepeatStats, error) {
	var stats DirectionRepeatStats
	err := s.db.QueryRowContext(ctx, `
WITH directions AS (
	SELECT n.id, lower(btrim(regexp_replace(n.payload->>'summary', '[[:space:]]+', ' ', 'g'))) AS summary,
	       ARRAY(SELECT DISTINCT asset_id FROM jsonb_array_elements(
	           CASE WHEN jsonb_typeof(n.payload->'asset_ids') = 'array' THEN n.payload->'asset_ids' ELSE '[]'::jsonb END
	       ) AS target(asset_id) WHERE jsonb_typeof(asset_id) = 'number' ORDER BY asset_id) AS targets,
	       (SELECT min(f.id) FROM exploration_edges e
	        JOIN exploration_nodes f ON f.id=e.dst_id AND f.exploration_id=e.exploration_id
	        WHERE e.exploration_id=n.exploration_id AND e.src_id=n.id AND e.rel='yields'
	          AND f.kind='fact' AND f.state='confirmed' AND f.payload->>'category'='negative_result') AS negative_id
	FROM exploration_nodes n WHERE n.exploration_id=$1 AND n.kind='intent'
), repeats AS (
	SELECT id, count(*) OVER prior AS prior_count, min(negative_id) OVER prior AS prior_negative
	FROM directions WHERE summary <> ''
	WINDOW prior AS (PARTITION BY summary, targets ORDER BY id ROWS BETWEEN UNBOUNDED PRECEDING AND 1 PRECEDING)
)
SELECT count(*) FILTER (WHERE prior_count > 0), count(*) FILTER (WHERE prior_negative < id)
FROM repeats`, s.expID).Scan(&stats.Total, &stats.AfterNegative)
	stats.NoPriorNegative = stats.Total - stats.AfterNegative
	return stats, err
}
