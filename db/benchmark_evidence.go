package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
)

// ReadBenchmarkEvidence accepts only a database containing the requested task
// and no others. It never opens the database through the migrator.
func ReadBenchmarkEvidence(ctx context.Context, dsn string, taskID int64) (map[string]json.RawMessage, error) {
	conn, err := sql.Open("pgx", dsn)
	if err != nil {
		return nil, databaseFailure(err, "benchmark database connection failed")
	}
	defer conn.Close()
	tx, err := conn.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return nil, databaseFailure(err, "benchmark read-only transaction failed")
	}
	defer tx.Rollback()
	evidence, err := readBenchmarkEvidence(ctx, tx, taskID)
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, databaseFailure(err, "benchmark snapshot transaction did not complete")
	}
	return evidence, nil
}

func readBenchmarkEvidence(ctx context.Context, tx *sql.Tx, taskID int64) (map[string]json.RawMessage, error) {
	var task json.RawMessage
	var expID int64
	err := tx.QueryRowContext(ctx, `
SELECT exploration_id, jsonb_build_object('id', id, 'status', status,
    'first_run_at', first_run_at, 'completed_at', completed_at)
FROM tasks WHERE id=$1 AND deleted_at IS NULL
  AND NOT EXISTS (SELECT 1 FROM tasks other WHERE other.id<>$1)`, taskID).Scan(&expID, &task)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, errors.New("benchmark export requires the requested undeleted task to be the database's sole task")
	}
	if err != nil {
		return nil, databaseFailure(err, "benchmark task lookup failed")
	}
	result := map[string]json.RawMessage{"task": task}
	queries := []struct {
		key, query string
		args       []any
	}{
		{"nodes", `
SELECT COALESCE(jsonb_agg(jsonb_build_object('id', n.id, 'kind', n.kind, 'state', n.state,
    'origin', n.origin,
    'anchor_ids', ARRAY(SELECT asset_id FROM exploration_anchors WHERE node_id=n.id ORDER BY asset_id),
    'direction', CASE
        WHEN n.kind='intent' THEN jsonb_build_object(
            'asset_ids', n.payload->'asset_ids', 'chain_tags', n.payload->'chain_tags',
            'execution_mode', n.payload->'execution_mode', 'route_key', n.payload->'route_key',
            'route_layer', n.payload->'route_layer')
        WHEN n.kind='fact' AND (n.payload ? 'route_key' OR n.payload ? 'route_layer' OR n.payload ? 'chain_tags') THEN jsonb_build_object(
            'asset_ids', to_jsonb(ARRAY(SELECT asset_id FROM exploration_anchors WHERE node_id=n.id ORDER BY asset_id)),
            'chain_tags', n.payload->'chain_tags',
            'route_key', n.payload->'route_key',
            'route_layer', n.payload->'route_layer')
        WHEN n.kind='finding' AND (n.payload ? 'route_key' OR n.payload ? 'route_layer') THEN jsonb_build_object(
            'asset_ids', to_jsonb(ARRAY(SELECT asset_id FROM exploration_anchors WHERE node_id=n.id ORDER BY asset_id)),
            'route_key', n.payload->'route_key',
            'route_layer', n.payload->'route_layer')
    END,
    'category', CASE WHEN n.kind='fact' THEN n.payload->'category' END,
    'observation', CASE WHEN n.kind='fact' THEN n.payload->'observation' END,
    'confidence', CASE WHEN n.kind='fact' THEN n.payload->'confidence' END,
    'evidence_ids', CASE WHEN n.kind='fact' THEN n.payload->'evidence_ids' END,
    'subject_provenance', CASE WHEN n.kind='fact' THEN n.payload->'subject_provenance' END,
    'invalidates_finding_ids', CASE WHEN n.kind='fact' THEN n.payload->'invalidates_finding_ids' END,
    'has_evidence_text', CASE WHEN n.kind='fact' THEN COALESCE(
        jsonb_typeof(n.payload->'evidence')='string' AND (n.payload->>'evidence') ~ '[^[:space:]]', false) END,
    'terminal_status', CASE WHEN n.kind='goal' THEN n.payload->'terminal_status' END,
    'supporting_evidence_ids', CASE WHEN n.kind='goal' THEN n.payload->'supporting_evidence_ids' END,
    'unresolved_blockers', CASE WHEN n.kind='goal' THEN n.payload->'unresolved_blockers' END,
    'required_external_condition', CASE WHEN n.kind='goal' THEN n.payload->'required_external_condition' END,
    'report_ready', CASE WHEN n.kind='goal' THEN n.payload->'report_ready' END,
    'has_terminal_reason', CASE WHEN n.kind='goal' THEN COALESCE(
        jsonb_typeof(n.payload->'terminal_reason')='string' AND (n.payload->>'terminal_reason') ~ '[^[:space:]]', false) END,
    'has_report_summary', CASE WHEN n.kind='goal' THEN COALESCE(
        jsonb_typeof(n.payload->'report_summary')='string' AND (n.payload->>'report_summary') ~ '[^[:space:]]', false) END
) ORDER BY n.id), '[]'::jsonb)
FROM exploration_nodes n
WHERE n.exploration_id=$1 AND n.kind IN ('fact','finding','goal','intent')`, []any{expID}},
		{"edges", `
SELECT COALESCE(jsonb_agg(jsonb_build_object('src_id', src_id, 'dst_id', dst_id, 'rel', rel)
    ORDER BY src_id, dst_id, rel), '[]'::jsonb)
FROM exploration_edges WHERE exploration_id=$1`, []any{expID}},
		{"findings", `
SELECT COALESCE(jsonb_agg(jsonb_build_object('id', id, 'node_id', node_id, 'status', status,
    'vulnclass', vulnclass, 'name', name, 'severity', severity, 'asset_ids', asset_ids,
    'route_key', route_key, 'route_layer', route_layer) ORDER BY id), '[]'::jsonb)
FROM findings WHERE task_id=$1`, []any{taskID}},
		{"assets", `
SELECT COALESCE(jsonb_agg(jsonb_build_object(
    'id', id, 'type', type, 'domain', domain, 'root_domain', root_domain, 'ip', ip, 'port', port,
    'app_name', app_name, 'bundle_id', bundle_id, 'url', url, 'service_type', service_type,
    'service_name', service_name, 'method', method) ORDER BY id), '[]'::jsonb)
FROM assets`, nil},
		{"task_scope", `
SELECT COALESCE(jsonb_agg(jsonb_build_object(
    'id', id, 'kind', kind, 'company_id', company_id, 'collection_id', collection_id,
    'domain', domain, 'net', net::text, 'value', value, 'source', source) ORDER BY id), '[]'::jsonb)
FROM task_scope WHERE task_id=$1`, []any{taskID}},
		{"asset_collection_members", `
SELECT COALESCE(jsonb_agg(jsonb_build_object('collection_id', m.collection_id, 'asset_id', m.asset_id)
    ORDER BY m.collection_id, m.asset_id), '[]'::jsonb)
FROM asset_collection_members m
WHERE EXISTS (SELECT 1 FROM task_scope s
    WHERE s.task_id=$1 AND s.kind='collection' AND s.collection_id=m.collection_id)`, []any{taskID}},
		{"objective_evidence", `
SELECT COALESCE(jsonb_agg(jsonb_build_object(
    'id', id, 'goal_node_id', goal_node_id, 'evidence_node_id', evidence_node_id,
    'proof_type', proof_type, 'confidence', confidence, 'provenance', provenance,
    'scope_status', scope_status, 'artifact_ids', artifact_ids) ORDER BY id), '[]'::jsonb)
FROM objective_evidence WHERE task_id=$1`, []any{taskID}},
	}
	for _, q := range queries {
		var raw json.RawMessage
		if err := tx.QueryRowContext(ctx, q.query, q.args...).Scan(&raw); err != nil {
			return nil, databaseFailure(err, "benchmark "+q.key+" export failed")
		}
		result[q.key] = raw
	}
	row, err := readTaskScoreboardStats(ctx, tx, taskID)
	if err != nil {
		return nil, databaseFailure(err, "benchmark scoreboard export failed")
	}
	result["scoreboard"], err = json.Marshal(row)
	if err != nil {
		return nil, fmt.Errorf("marshal benchmark scoreboard: %w", err)
	}
	return result, nil
}
