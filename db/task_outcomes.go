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
	return workerOutcomeStats(ctx, s.db, s.expID)
}

func workerOutcomeStats(ctx context.Context, q statsQuerier, expID int64) (WorkerTerminationStats, RunBudgetStats, error) {
	terminations := WorkerTerminationStats{ByClass: make(map[string]map[string]int)}
	budget := RunBudgetStats{ByExit: make(map[string]int), ByRecovery: make(map[string]int)}
	rows, err := q.QueryContext(ctx, `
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
	SELECT CASE WHEN reason IN ('run_budget','call_timeout','gateway_waf_blocked','max_turns') THEN reason ELSE 'unknown' END,
	       CASE WHEN class='settlement_transient' THEN 'transient_failure' ELSE 'unknown' END, false
	FROM terminations
	WHERE (reason IN ('run_budget','call_timeout','gateway_waf_blocked','max_turns','timeout')
	       OR class IN ('budget_exhausted','settlement_transient'))
	  AND CASE WHEN jsonb_typeof(metadata->'budget_exits')='array'
	           THEN jsonb_array_length(metadata->'budget_exits')=0 ELSE true END
)
SELECT 'termination', class, reason, count(*), 0 FROM terminations GROUP BY class, reason
UNION ALL
SELECT 'budget', COALESCE(NULLIF(reason,''),'unknown'), COALESCE(NULLIF(recovery,''),'unknown'),
       count(*), count(*) FILTER (WHERE saved)
FROM budget_exits GROUP BY 2, 3`, expID)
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
	Eligible        int `json:"eligible"`
	Total           int `json:"total"`
	AfterNegative   int `json:"after_negative"`
	NoPriorNegative int `json:"no_prior_negative"`
}

// IntentDirectionRepeats matches local intents by case/whitespace-normalized
// summary and the dispatch asset IDs in the payload, not mutable graph anchors.
// A non-empty normalized summary is required; the asset set may be empty.
// A repeat is negative only if an earlier matching
// intent yielded a confirmed negative_result fact before it, ordered by node ID.
func (s *ExplorationStore) IntentDirectionRepeats(ctx context.Context) (DirectionRepeatStats, error) {
	return intentDirectionRepeats(ctx, s.db, s.expID)
}

func intentDirectionRepeats(ctx context.Context, q statsQuerier, expID int64) (DirectionRepeatStats, error) {
	var stats DirectionRepeatStats
	err := q.QueryRowContext(ctx, `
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
SELECT count(*), count(*) FILTER (WHERE prior_count > 0), count(*) FILTER (WHERE prior_negative < id)
FROM repeats`, expID).Scan(&stats.Eligible, &stats.Total, &stats.AfterNegative)
	stats.NoPriorNegative = stats.Total - stats.AfterNegative
	return stats, err
}

// IntentDirectionRepeatsStructured uses the dispatch direction key rather than
// the summary. Non-target-facing intents can yield evidence but are not counted
// as attempts. It counts historical repeats, not admission decisions.
func (s *ExplorationStore) IntentDirectionRepeatsStructured(ctx context.Context) (DirectionRepeatStats, error) {
	return intentDirectionRepeatsStructured(ctx, s.db, s.expID)
}

const structuredDirectionWhitespace = "\t\n\v\f\r \u0085\u00a0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a\u2028\u2029\u202f\u205f\u3000"

const structuredDirectionsSQL = `WITH directions AS (
	SELECT n.id,
	       ARRAY(SELECT DISTINCT asset_id FROM jsonb_array_elements(
	           CASE WHEN jsonb_typeof(n.payload->'asset_ids') = 'array' THEN n.payload->'asset_ids' ELSE '[]'::jsonb END
	       ) AS target(asset_id) WHERE jsonb_typeof(asset_id) = 'number' ORDER BY asset_id) AS targets,
	       CASE WHEN jsonb_typeof(n.payload->'chain_tags') = 'array' THEN n.payload->'chain_tags' ELSE '[]'::jsonb END AS chain_tags,
	       btrim(COALESCE(n.payload->>'route_key', ''), $2) AS route_key,
	       lower(btrim(COALESCE(n.payload->>'route_layer', ''), $2)) AS route_layer,
	       lower(btrim(CASE WHEN jsonb_typeof(n.payload->'execution_mode') = 'string'
	           THEN n.payload->>'execution_mode' ELSE '' END, $2))
	           IN ('', 'target', 'recon', 'validate', 'exploit', 'post_exploitation') AS target_facing
	FROM exploration_nodes n WHERE n.exploration_id=$1 AND n.kind='intent' AND n.state<>'deleted'
)`

// Keep the SQL evidence checks aligned with qualifyingNegativeFact and DirectionNegativeRecheck.
const structuredNegativeMatchSQL = `f.kind='fact' AND f.state='confirmed' AND f.payload->>'category'='negative_result'
	          AND COALESCE(jsonb_typeof(f.payload->'confidence'), 'null') IN ('string', 'null')
	          AND lower(btrim(COALESCE(f.payload->>'confidence', ''), $2)) <> 'inferred'
	          AND COALESCE(jsonb_typeof(f.payload->'evidence'), 'null') IN ('string', 'null')
	          AND COALESCE(jsonb_typeof(f.payload->'evidence_ids'), 'null') IN ('array', 'null')
	          AND (btrim(COALESCE(f.payload->>'evidence', ''), $2) <> ''
	               OR CASE WHEN jsonb_typeof(f.payload->'evidence_ids')='array'
	                       THEN jsonb_array_length(f.payload->'evidence_ids')>0 ELSE false END)
	          AND (btrim(COALESCE(f.payload->>'route_key', ''), $2) = ''
	               OR btrim(COALESCE(f.payload->>'route_key', ''), $2) = d.route_key)
	          AND (lower(btrim(COALESCE(f.payload->>'route_layer', ''), $2)) = ''
	               OR lower(btrim(COALESCE(f.payload->>'route_layer', ''), $2)) = d.route_layer)
	          AND (COALESCE(jsonb_typeof(f.payload->'chain_tags'), 'null') <> 'array'
	               OR jsonb_array_length(f.payload->'chain_tags') = 0
	               OR f.payload->'chain_tags' = d.chain_tags)
	          AND ARRAY(SELECT to_jsonb(a.asset_id) FROM exploration_anchors a
	                    WHERE a.node_id=f.id ORDER BY a.asset_id) = d.targets`

func intentDirectionRepeatsStructured(ctx context.Context, q statsQuerier, expID int64) (DirectionRepeatStats, error) {
	var stats DirectionRepeatStats
	err := q.QueryRowContext(ctx, structuredDirectionsSQL+`, evidence AS (
	SELECT d.*,
	       (SELECT min(f.id) FROM exploration_edges e
	        JOIN exploration_nodes f ON f.id=e.dst_id AND f.exploration_id=e.exploration_id
	        WHERE e.exploration_id=$1 AND e.src_id=d.id AND e.rel='yields'
	          AND `+structuredNegativeMatchSQL+`) AS negative_id
	FROM directions d WHERE cardinality(d.targets) > 0
), repeats AS (
	SELECT id, target_facing, count(*) FILTER (WHERE target_facing) OVER prior AS prior_count,
	       min(negative_id) OVER prior AS prior_negative
	FROM evidence
	WINDOW prior AS (PARTITION BY targets, chain_tags, route_key, route_layer ORDER BY id ROWS BETWEEN UNBOUNDED PRECEDING AND 1 PRECEDING)
)
SELECT count(*), count(*) FILTER (WHERE prior_count > 0),
       count(*) FILTER (WHERE prior_count > 0 AND prior_negative < id)
FROM repeats WHERE target_facing`, expID, structuredDirectionWhitespace).Scan(&stats.Eligible, &stats.Total, &stats.AfterNegative)
	stats.NoPriorNegative = stats.Total - stats.AfterNegative
	return stats, err
}
