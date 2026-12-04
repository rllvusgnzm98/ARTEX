package db

import (
	"context"
	"fmt"
)

type CredentialCounts struct {
	ByType   map[string]int `json:"by_type"`
	Total    int            `json:"total"`
	Verified int            `json:"verified"`
}

type NegativeDirectionCounts struct {
	Raw    int `json:"raw"`
	Unique int `json:"unique"`
}

type ProcessYieldInputs struct {
	CredentialCounts       CredentialCounts `json:"credential_counts"`
	AssetsTouchedConfirmed int              `json:"assets_touched_confirmed"`
	// TriagedFindings counts human-triaged true-positive findings: status in
	// (confirmed, resolved, fixed, risk_accepted), excluding dismissed exploration nodes.
	TriagedFindings           int                     `json:"triaged_findings"`
	ExcludedBenchmarkFindings *int                    `json:"excluded_benchmark_findings,omitempty"`
	NegativeDirections        NegativeDirectionCounts `json:"negative_directions"`
}

func (p ProcessYieldInputs) WithBenchmarkFindingsExcluded(count int) ProcessYieldInputs {
	p.TriagedFindings -= count
	p.ExcludedBenchmarkFindings = &count
	return p
}

const (
	ProcessYieldCredentialWeight = 1
	ProcessYieldAssetWeight      = 1
	ProcessYieldFindingWeight    = 1
)

type ProcessYieldWeights struct {
	Credential int `json:"credential"`
	Asset      int `json:"asset"`
	Finding    int `json:"finding"`
}

type ProcessYieldResult struct {
	Inputs              *ProcessYieldInputs `json:"inputs"`
	PlannerRounds       int64               `json:"planner_rounds"`
	Weights             ProcessYieldWeights `json:"weights"`
	Yield               *float64            `json:"yield"`
	Progress            *float64            `json:"progress"`
	ModelSideStallShare *float64            `json:"model_side_stall_share"`
	PathExhaustionShare *float64            `json:"path_exhaustion_share"`
	UnknownExitShare    *float64            `json:"unknown_exit_share"`
}

// ProcessYield derives an observability-only score from stored aggregates.
func ProcessYield(stats TaskScoreboardStats) ProcessYieldResult {
	r := ProcessYieldResult{
		Inputs: stats.ProcessYieldInputs, PlannerRounds: stats.PlanRounds.Count,
		Weights: ProcessYieldWeights{ProcessYieldCredentialWeight, ProcessYieldAssetWeight, ProcessYieldFindingWeight},
	}
	if p := r.Inputs; p != nil && r.PlannerRounds > 0 {
		points := r.Weights.Credential*p.CredentialCounts.Total +
			r.Weights.Asset*p.AssetsTouchedConfirmed + r.Weights.Finding*p.TriagedFindings
		yield := float64(points) / float64(r.PlannerRounds)
		discount := 1.0
		if p.NegativeDirections.Raw > 0 {
			discount = float64(p.NegativeDirections.Unique) / float64(p.NegativeDirections.Raw)
		}
		progress := yield * discount
		r.Yield, r.Progress = &yield, &progress
	}
	if exits, total := stats.RunBudget.ByExit, stats.RunBudget.Total; exits != nil && total > 0 {
		model := exits["call_timeout"] + exits["gateway_waf_blocked"]
		path := exits["run_budget"] + exits["max_turns"]
		modelShare := float64(model) / float64(total)
		pathShare := float64(path) / float64(total)
		unknownShare := float64(total-model-path) / float64(total)
		r.ModelSideStallShare, r.PathExhaustionShare, r.UnknownExitShare = &modelShare, &pathShare, &unknownShare
	}
	return r
}

const triagedFindingsSQL = `
FROM findings f
WHERE f.task_id=$1 AND f.status IN ('confirmed','resolved','fixed','risk_accepted')
  AND NOT EXISTS (SELECT 1 FROM exploration_nodes n WHERE n.id=f.node_id AND n.state='dismissed')`

func excludeBenchmarkFindings(ctx context.Context, q statsQuerier, taskID int64, p *ProcessYieldInputs, findingIDs []int64) (*ProcessYieldInputs, error) {
	var count int
	if len(findingIDs) > 0 {
		if err := q.QueryRowContext(ctx, "SELECT count(*) "+triagedFindingsSQL+" AND f.id = ANY($2::bigint[])",
			taskID, findingIDs).Scan(&count); err != nil {
			return nil, fmt.Errorf("benchmark finding exclusions: %w", err)
		}
	}
	filtered := p.WithBenchmarkFindingsExcluded(count)
	return &filtered, nil
}

func readProcessYieldInputs(ctx context.Context, q statsQuerier, taskID, expID int64) (*ProcessYieldInputs, error) {
	p := &ProcessYieldInputs{CredentialCounts: CredentialCounts{ByType: make(map[string]int)}}
	if err := readProcessCredentialCounts(ctx, q, taskID, &p.CredentialCounts); err != nil {
		return nil, fmt.Errorf("credential counts: %w", err)
	}
	if err := q.QueryRowContext(ctx, "SELECT count(*) "+triagedFindingsSQL,
		taskID).Scan(&p.TriagedFindings); err != nil {
		return nil, fmt.Errorf("triaged findings: %w", err)
	}
	if err := q.QueryRowContext(ctx, processAssetsSQL, expID, taskID).Scan(&p.AssetsTouchedConfirmed); err != nil {
		return nil, fmt.Errorf("confirmed asset touches: %w", err)
	}
	if err := q.QueryRowContext(ctx, processNegativeDirectionsSQL, expID, structuredDirectionWhitespace).
		Scan(&p.NegativeDirections.Raw, &p.NegativeDirections.Unique); err != nil {
		return nil, fmt.Errorf("negative directions: %w", err)
	}
	return p, nil
}

func readProcessCredentialCounts(ctx context.Context, q statsQuerier, taskID int64, c *CredentialCounts) error {
	rows, err := q.QueryContext(ctx, `
SELECT cred_type, count(*), count(*) FILTER (WHERE verified)
FROM credentials WHERE task_id=$1 GROUP BY cred_type`, taskID)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var typ string
		var total, verified int
		if err := rows.Scan(&typ, &total, &verified); err != nil {
			return err
		}
		c.ByType[typ] = total
		c.Total += total
		c.Verified += verified
	}
	return rows.Err()
}

// IP keys are collateral when co-anchored with a counted hostname,
// or shared hubs (two or more hostname peers) in the exploration graph.
const processAssetsSQL = `
WITH anchors AS (
	SELECT a.node_id, a.asset_id, n.kind, n.state, n.payload->>'confidence' AS confidence
	FROM exploration_anchors a
	JOIN exploration_nodes n ON n.id=a.node_id
	WHERE n.exploration_id=$1
), verified_hosts AS (
	SELECT c.host_asset_id AS asset_id FROM credentials c WHERE c.task_id=$2 AND c.verified
), asset_keys AS (
	SELECT x.id, coalesce(h.host, lower(nullif(btrim(x.bundle_id), '')),
	                     lower(nullif(btrim(x.app_name), '')), 'id:' || x.id::text) AS subject_key,
	       coalesce(h.host ~ '^([0-9]{1,3}\.){3}[0-9]{1,3}$'
	            OR (h.host LIKE '%:%' AND h.host ~ '^[0-9a-f:.]+$'), false) AS is_ip,
	       h.host IS NOT NULL AS has_host
	FROM (SELECT asset_id FROM anchors UNION SELECT asset_id FROM verified_hosts) a
	JOIN assets x ON x.id=a.asset_id
	CROSS JOIN LATERAL (
		SELECT lower(trim(both '[]' from coalesce(nullif(btrim(x.domain), ''), nullif(btrim(x.ip), ''),
			substring(btrim(x.url) from '^[a-zA-Z][a-zA-Z0-9+.-]*://(?:[^@/?#]*@)?(\[[^]]+\]|[^:/?#@]+)')))) AS host
	) h
), keyed_anchors AS (
	SELECT a.node_id, k.subject_key, k.is_ip, k.has_host
	FROM anchors a JOIN asset_keys k ON k.id=a.asset_id
), touched AS (
	SELECT DISTINCT k.subject_key
	FROM (
		SELECT asset_id FROM anchors WHERE kind='fact' AND state='confirmed' AND lower(confidence)='observed'
		UNION ALL SELECT asset_id FROM verified_hosts
	) a JOIN asset_keys k ON k.id=a.asset_id
), redundant_ips AS (
	SELECT ip.subject_key
	FROM touched t
	JOIN keyed_anchors ip ON ip.subject_key=t.subject_key AND ip.is_ip
	JOIN keyed_anchors peer ON peer.node_id=ip.node_id AND peer.has_host AND NOT peer.is_ip
	LEFT JOIN touched p ON p.subject_key=peer.subject_key
	GROUP BY ip.subject_key
	HAVING count(DISTINCT peer.subject_key)>=2 OR count(p.subject_key)>0
)
SELECT count(*) FROM touched t WHERE NOT EXISTS (SELECT 1 FROM redundant_ips ip WHERE ip.subject_key=t.subject_key)`

// A fact is a single writeback even if it has multiple yield edges. Use its
// oldest qualifying intent if more than one direction claims the writeback.
const processNegativeDirectionsSQL = structuredDirectionsSQL + `, writebacks AS (
	SELECT DISTINCT ON (f.id) d.targets, d.chain_tags, d.route_key, d.route_layer
	FROM directions d
	JOIN exploration_edges e ON e.exploration_id=$1 AND e.src_id=d.id AND e.rel='yields'
	JOIN exploration_nodes f ON f.id=e.dst_id AND f.exploration_id=e.exploration_id
	WHERE cardinality(d.targets)>0 AND ` + structuredNegativeMatchSQL + `
	ORDER BY f.id, d.id
)
SELECT count(*), count(DISTINCT (targets, chain_tags, route_key, route_layer)) FROM writebacks`
