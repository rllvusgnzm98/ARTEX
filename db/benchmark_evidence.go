package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"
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
	taskSecrets, err := readTaskBenchmarkSecrets(ctx, tx, taskID)
	if err != nil {
		return nil, databaseFailure(err, "benchmark credential scrubber lookup failed")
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
    'summary', CASE WHEN n.kind='fact' AND jsonb_typeof(n.payload->'summary')='string' THEN n.payload->>'summary' END,
    'evidence_text', CASE WHEN n.kind='fact' AND jsonb_typeof(n.payload->'evidence')='string' THEN n.payload->>'evidence' END,
    'detail', CASE WHEN n.kind='fact' AND jsonb_typeof(n.payload->'detail')='string' THEN n.payload->>'detail' END,
    'has_evidence_text', CASE WHEN n.kind='fact' THEN COALESCE(
        jsonb_typeof(n.payload->'evidence')='string' AND (n.payload->>'evidence') ~ '[^[:space:]]', false) END,
    'terminal_status', CASE WHEN n.kind='goal' THEN n.payload->'terminal_status' END,
    'supporting_evidence_ids', CASE WHEN n.kind='goal' THEN n.payload->'supporting_evidence_ids' END,
    'unresolved_blockers', CASE WHEN n.kind='goal' THEN n.payload->'unresolved_blockers' END,
    'required_external_condition', CASE WHEN n.kind='goal' THEN n.payload->'required_external_condition' END,
    'report_ready', CASE WHEN n.kind='goal' THEN n.payload->'report_ready' END,
    'terminal_reason', CASE WHEN n.kind='goal' AND jsonb_typeof(n.payload->'terminal_reason')='string' THEN n.payload->>'terminal_reason' END,
    'report_summary', CASE WHEN n.kind='goal' AND jsonb_typeof(n.payload->'report_summary')='string' THEN n.payload->>'report_summary' END,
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
    'vulnclass', vulnclass, 'name', name, 'severity', severity, 'summary', summary,
    'evidence_text', evidence, 'asset_ids', asset_ids, 'route_key', route_key,
    'route_layer', route_layer) ORDER BY id), '[]'::jsonb)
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
    'scope_status', scope_status, 'artifact_ids', artifact_ids, 'note', note) ORDER BY id), '[]'::jsonb)
FROM objective_evidence WHERE task_id=$1`, []any{taskID}},
	}
	for _, q := range queries {
		var raw json.RawMessage
		if err := tx.QueryRowContext(ctx, q.query, q.args...).Scan(&raw); err != nil {
			return nil, databaseFailure(err, "benchmark "+q.key+" export failed")
		}
		switch q.key {
		case "nodes":
			raw, err = sanitizeBenchmarkJSONRows(raw, taskSecrets, nil, []benchFieldLimit{
				{key: "summary", maxBytes: benchMaxFactSummaryBytes},
				{key: "evidence_text", maxBytes: benchMaxEvidenceTextBytes},
				{key: "detail", maxBytes: benchMaxEvidenceTextBytes},
				{key: "terminal_reason", maxBytes: benchMaxEvidenceTextBytes},
				{key: "report_summary", maxBytes: benchMaxGoalSummaryBytes},
			})
		case "findings":
			raw, err = sanitizeBenchmarkJSONRows(raw, taskSecrets, []benchFieldLimit{
				{key: "name", maxBytes: benchMaxFactSummaryBytes},
			}, []benchFieldLimit{
				{key: "summary", maxBytes: benchMaxFactSummaryBytes},
				{key: "evidence_text", maxBytes: benchMaxEvidenceTextBytes},
			})
		case "objective_evidence":
			raw, err = sanitizeBenchmarkJSONRows(raw, taskSecrets, nil, []benchFieldLimit{
				{key: "note", maxBytes: benchMaxFactSummaryBytes},
			})
		}
		if err != nil {
			return nil, fmt.Errorf("sanitize benchmark %s: %w", q.key, err)
		}
		result[q.key] = raw
	}
	toolObs, err := readBenchmarkToolObservations(ctx, tx, expID, taskSecrets)
	if err != nil {
		return nil, databaseFailure(err, "benchmark tool_observations export failed")
	}
	result["tool_observations"] = toolObs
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

type benchFieldLimit struct {
	key      string
	maxBytes int
}

type benchmarkToolObservation struct {
	ID        int64     `json:"id"`
	NodeID    *int64    `json:"node_id,omitempty"`
	Worker    string    `json:"worker,omitempty"`
	Kind      string    `json:"kind"`
	Tool      string    `json:"tool"`
	ToolUseID string    `json:"tool_use_id,omitempty"`
	IsError   bool      `json:"is_error,omitempty"`
	Summary   string    `json:"summary,omitempty"`
	Detail    string    `json:"detail,omitempty"`
	CreatedAt time.Time `json:"created_at"`
}

func readTaskBenchmarkSecrets(ctx context.Context, tx *sql.Tx, taskID int64) ([]string, error) {
	rows, err := tx.QueryContext(ctx, `SELECT secret FROM credentials WHERE task_id=$1 AND COALESCE(secret, '') <> ''`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var secrets []string
	for rows.Next() {
		var secret string
		if err := rows.Scan(&secret); err != nil {
			return nil, err
		}
		secrets = append(secrets, secret)
	}
	return secrets, rows.Err()
}

func sanitizeBenchmarkJSONRows(raw json.RawMessage, taskSecrets []string, required []benchFieldLimit, optional []benchFieldLimit) (json.RawMessage, error) {
	var rows []map[string]json.RawMessage
	if err := json.Unmarshal(raw, &rows); err != nil {
		return nil, err
	}
	if rows == nil {
		rows = []map[string]json.RawMessage{}
	}
	for _, row := range rows {
		for _, spec := range required {
			valRaw, ok := row[spec.key]
			if !ok || string(valRaw) == "null" {
				continue
			}
			var s string
			if err := json.Unmarshal(valRaw, &s); err != nil {
				continue
			}
			clean := sanitizeBenchmarkText(s, spec.maxBytes, taskSecrets)
			encoded, err := json.Marshal(clean)
			if err != nil {
				return nil, err
			}
			row[spec.key] = encoded
		}
		for _, spec := range optional {
			valRaw, ok := row[spec.key]
			if !ok || string(valRaw) == "null" {
				delete(row, spec.key)
				continue
			}
			var s string
			if err := json.Unmarshal(valRaw, &s); err != nil {
				delete(row, spec.key)
				continue
			}
			clean := sanitizeBenchmarkText(s, spec.maxBytes, taskSecrets)
			if clean == "" {
				delete(row, spec.key)
				continue
			}
			encoded, err := json.Marshal(clean)
			if err != nil {
				return nil, err
			}
			row[spec.key] = encoded
		}
	}
	return json.Marshal(rows)
}

func readBenchmarkToolObservations(ctx context.Context, tx *sql.Tx, expID int64, taskSecrets []string) (json.RawMessage, error) {
	rows, err := tx.QueryContext(ctx, `
SELECT id, node_id, COALESCE(worker,''), COALESCE(kind,''), COALESCE(tool,''),
       COALESCE(tool_use_id,''), is_error, COALESCE(summary,''), COALESCE(detail,''), created_at
FROM activity
WHERE exploration_id=$1 AND kind IN ('tool_use','tool_result')
ORDER BY id ASC`, expID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	obs := make([]benchmarkToolObservation, 0)
	totalBytes := 0
	for rows.Next() {
		var item benchmarkToolObservation
		var nodeID sql.NullInt64
		var rawSummary, rawDetail string
		if err := rows.Scan(&item.ID, &nodeID, &item.Worker, &item.Kind, &item.Tool, &item.ToolUseID, &item.IsError, &rawSummary, &rawDetail, &item.CreatedAt); err != nil {
			return nil, err
		}
		if nodeID.Valid {
			v := nodeID.Int64
			item.NodeID = &v
		}
		if isExcludedBenchmarkObservationTool(item.Tool) {
			continue
		}
		item.Summary = sanitizeBenchmarkText(RedactCredentialPayload(item.Tool, rawSummary), benchMaxToolSummaryBytes, taskSecrets)
		item.Detail = sanitizeBenchmarkText(RedactCredentialPayload(item.Tool, rawDetail), benchMaxToolDetailBytes, taskSecrets)
		added := len(item.Summary) + len(item.Detail)
		if len(obs) >= benchMaxToolObservations || totalBytes+added > benchMaxToolObservationsTotalBytes {
			break
		}
		totalBytes += added
		obs = append(obs, item)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return json.Marshal(obs)
}
