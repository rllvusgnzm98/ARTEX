package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

const (
	DirectionOriginIntent   = "intent"
	DirectionOriginRequest  = "request"
	DirectionOriginObserved = "observed"
)

func normalizeDirectionOrigin(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case DirectionOriginRequest:
		return DirectionOriginRequest
	case DirectionOriginObserved:
		return DirectionOriginObserved
	default:
		return DirectionOriginIntent
	}
}

func maxDirectionOrigin(a, b string) string {
	rank := func(v string) int {
		switch normalizeDirectionOrigin(v) {
		case DirectionOriginObserved:
			return 3
		case DirectionOriginIntent:
			return 2
		default:
			return 1
		}
	}
	na, nb := normalizeDirectionOrigin(a), normalizeDirectionOrigin(b)
	if rank(nb) > rank(na) {
		return nb
	}
	return na
}

// DirectionEntry is one registered direction in a task's direction_ledger.
type DirectionEntry struct {
	ID                  int64     `json:"id"`
	TaskID              int64     `json:"task_id"`
	ExplorationID       int64     `json:"exploration_id"`
	LogicalAsset        string    `json:"logical_asset"`
	AssetIDs            []int64   `json:"asset_ids"`
	RouteKey            string    `json:"route_key"`
	RouteLayer          string    `json:"route_layer"`
	Origin              string    `json:"origin"`
	Question            string    `json:"question"`
	IntentID            int64     `json:"intent_id"`
	Observation         string    `json:"observation"`
	ObservationFactID   int64     `json:"observation_fact_id"`
	ReconciledKind      string    `json:"reconciled_kind"`
	ReconciledNodeID    int64     `json:"reconciled_node_id"`
	ReconciledFindingID int64     `json:"reconciled_finding_id"`
	CreatedAt           time.Time `json:"created_at"`
	UpdatedAt           time.Time `json:"updated_at"`
}

// RegisterDirectionInput registers (or retrieves) a unique direction for an exploration.
type RegisterDirectionInput struct {
	TaskID       int64
	LogicalAsset string
	AssetIDs     []int64
	RouteKey     string
	RouteLayer   string
	Origin       string
	Question     string
	IntentID     int64
}

// NormalizeDirectionObservation validates and normalizes a record_fact observation value.
func NormalizeDirectionObservation(raw string) (string, error) {
	obs := strings.ToLower(strings.TrimSpace(raw))
	switch obs {
	case "", "present", "absent", "withheld", "unreachable":
		return obs, nil
	default:
		return "", fmt.Errorf("observation %q 非法：必须为 present / absent / withheld / unreachable", raw)
	}
}

func cleanDirectionAssetIDs(ids []int64) []int64 {
	if len(ids) == 0 {
		return nil
	}
	out := make([]int64, 0, len(ids))
	seen := make(map[int64]bool, len(ids))
	for _, id := range ids {
		if id <= 0 || seen[id] {
			continue
		}
		seen[id] = true
		out = append(out, id)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func mergeDirectionAssetIDs(a, b []int64) []int64 {
	return cleanDirectionAssetIDs(append(slices.Clone(a), b...))
}

func scanDirectionEntry(row interface{ Scan(...any) error }) (*DirectionEntry, error) {
	var d DirectionEntry
	var rawAssets []byte
	if err := row.Scan(
		&d.ID, &d.TaskID, &d.ExplorationID,
		&d.LogicalAsset, &rawAssets, &d.RouteKey, &d.RouteLayer, &d.Origin, &d.Question,
		&d.IntentID, &d.Observation, &d.ObservationFactID,
		&d.ReconciledKind, &d.ReconciledNodeID, &d.ReconciledFindingID,
		&d.CreatedAt, &d.UpdatedAt,
	); err != nil {
		return nil, err
	}
	if len(rawAssets) > 0 {
		_ = json.Unmarshal(rawAssets, &d.AssetIDs)
	}
	d.AssetIDs = cleanDirectionAssetIDs(d.AssetIDs)
	return &d, nil
}

const directionLedgerCols = `id, task_id, exploration_id, logical_asset, asset_ids, route_key, route_layer, origin, question, intent_id, observation, observation_fact_id, reconciled_kind, reconciled_node_id, reconciled_finding_id, created_at, updated_at`

// RegisterDirectionCtx idempotently registers a direction in direction_ledger for
// this exploration. Identical (logical_asset, route_key, route_layer) keys are
// registered once; subsequent calls return the existing row and backfill missing
// metadata (asset_ids, question, intent_id) without clearing observations.
func (s *ExplorationStore) RegisterDirectionCtx(ctx context.Context, in RegisterDirectionInput) (*DirectionEntry, error) {
	if s == nil {
		return nil, errors.New("exploration store required")
	}
	logicalAsset := strings.TrimSpace(in.LogicalAsset)
	routeKey := strings.TrimSpace(in.RouteKey)
	routeLayer, err := NormalizeRouteLayer(in.RouteLayer)
	if err != nil {
		return nil, err
	}
	question := strings.TrimSpace(in.Question)
	origin := normalizeDirectionOrigin(in.Origin)
	assetIDs := cleanDirectionAssetIDs(in.AssetIDs)
	if assetIDs == nil {
		assetIDs = []int64{}
	}
	taskID := in.TaskID
	if taskID <= 0 {
		taskID, _ = s.TaskID()
	}
	assetsJSON, _ := json.Marshal(assetIDs)

	d, err := scanDirectionEntry(s.db.QueryRowContext(ctx, `
INSERT INTO direction_ledger(
    task_id, exploration_id, logical_asset, asset_ids, route_key, route_layer, origin, question, intent_id
) VALUES ($1,$2,$3,$4::jsonb,$5,$6,$7,$8,$9)
ON CONFLICT (exploration_id, lower(logical_asset), route_key, lower(route_layer))
DO UPDATE SET
    task_id = CASE WHEN direction_ledger.task_id = 0 THEN EXCLUDED.task_id ELSE direction_ledger.task_id END,
    origin = CASE
        WHEN direction_ledger.origin = 'observed' OR EXCLUDED.origin = 'observed' THEN 'observed'
        WHEN direction_ledger.origin = 'intent' OR EXCLUDED.origin = 'intent' THEN 'intent'
        ELSE 'request'
    END,
    question = CASE WHEN direction_ledger.question = '' THEN EXCLUDED.question ELSE direction_ledger.question END,
    intent_id = CASE WHEN direction_ledger.intent_id = 0 THEN EXCLUDED.intent_id ELSE direction_ledger.intent_id END,
    updated_at = now()
RETURNING `+directionLedgerCols,
		taskID, s.ID(), utf8Clean(logicalAsset), string(assetsJSON), utf8Clean(routeKey), routeLayer, origin, utf8Clean(question), in.IntentID,
	))
	if err != nil {
		return nil, err
	}
	merged := mergeDirectionAssetIDs(d.AssetIDs, assetIDs)
	if !slices.Equal(merged, d.AssetIDs) {
		if merged == nil {
			merged = []int64{}
		}
		mergedJSON, _ := json.Marshal(merged)
		updated, uerr := scanDirectionEntry(s.db.QueryRowContext(ctx, `
UPDATE direction_ledger
SET asset_ids = $2::jsonb, updated_at = now()
WHERE id = $1 AND exploration_id = $3
RETURNING `+directionLedgerCols, d.ID, string(mergedJSON), s.ID()))
		if uerr == nil {
			d = updated
		}
	}
	return d, nil
}

// BindDirectionIntentCtx sets intent_id on a direction row if it was registered before
// the intent node ID existed.
func (s *ExplorationStore) BindDirectionIntentCtx(ctx context.Context, directionID, intentID int64) error {
	if s == nil || directionID <= 0 || intentID <= 0 {
		return nil
	}
	_, err := s.db.ExecContext(ctx, `
UPDATE direction_ledger
SET intent_id = CASE WHEN intent_id = 0 THEN $3 ELSE intent_id END, updated_at = now()
WHERE id = $1 AND exploration_id = $2`, directionID, s.ID(), intentID)
	return err
}

// ListDirectionsCtx returns all registered directions for this exploration ordered by ID.
func (s *ExplorationStore) ListDirectionsCtx(ctx context.Context) ([]*DirectionEntry, error) {
	if s == nil {
		return nil, nil
	}
	rows, err := s.db.QueryContext(ctx, `SELECT `+directionLedgerCols+` FROM direction_ledger WHERE exploration_id=$1 ORDER BY id ASC`, s.ID())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*DirectionEntry
	for rows.Next() {
		d, err := scanDirectionEntry(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// GetDirectionCtx fetches one direction ledger entry by ID within this exploration.
func (s *ExplorationStore) GetDirectionCtx(ctx context.Context, id int64) (*DirectionEntry, error) {
	if s == nil || id <= 0 {
		return nil, nil
	}
	d, err := scanDirectionEntry(s.db.QueryRowContext(ctx, `SELECT `+directionLedgerCols+` FROM direction_ledger WHERE id=$1 AND exploration_id=$2`, id, s.ID()))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return d, err
}

// GetDirectionByIntentCtx resolves the direction ledger entry associated with an intent node.
// It checks the intent's payload direction_id first (handling multiple intents mapped to one
// deduplicated direction), then falls back to direction_ledger.intent_id.
func (s *ExplorationStore) GetDirectionByIntentCtx(ctx context.Context, intentID int64) (*DirectionEntry, error) {
	if s == nil || intentID <= 0 {
		return nil, nil
	}
	if node, err := s.GetNodeCtx(ctx, intentID); err == nil && node != nil && node.Kind == KindIntent {
		var p struct {
			DirectionID int64 `json:"direction_id"`
		}
		if json.Unmarshal(node.Payload, &p) == nil && p.DirectionID > 0 {
			if d, derr := s.GetDirectionCtx(ctx, p.DirectionID); derr == nil && d != nil {
				return d, nil
			}
		}
	}
	d, err := scanDirectionEntry(s.db.QueryRowContext(ctx, `SELECT `+directionLedgerCols+` FROM direction_ledger WHERE exploration_id=$1 AND intent_id=$2 ORDER BY id ASC LIMIT 1`, s.ID(), intentID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return d, err
}

// FindDirectionsByRouteCtx returns all direction ledger rows matching routeKey + routeLayer in this exploration.
func (s *ExplorationStore) FindDirectionsByRouteCtx(ctx context.Context, routeKey, routeLayer string) ([]*DirectionEntry, error) {
	if s == nil {
		return nil, nil
	}
	rk := strings.TrimSpace(routeKey)
	if rk == "" {
		return nil, nil
	}
	rl, err := NormalizeRouteLayer(routeLayer)
	if err != nil {
		return nil, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT `+directionLedgerCols+` FROM direction_ledger WHERE exploration_id=$1 AND route_key=$2 AND lower(route_layer)=lower($3) ORDER BY id ASC`, s.ID(), rk, rl)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*DirectionEntry
	for rows.Next() {
		d, err := scanDirectionEntry(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// PromoteRequestDirectionCtx promotes an auto-recorded request direction (or merges metadata onto
// a direction entry) without overwriting an already-bound distinct logical asset.
func (s *ExplorationStore) PromoteRequestDirectionCtx(ctx context.Context, directionID int64, logicalAsset string, assetIDs []int64, question, newOrigin string) (*DirectionEntry, error) {
	if s == nil || directionID <= 0 {
		return nil, nil
	}
	d, err := s.GetDirectionCtx(ctx, directionID)
	if err != nil || d == nil {
		return d, err
	}
	targetOrigin := maxDirectionOrigin(d.Origin, newOrigin)
	logicalAsset = strings.TrimSpace(logicalAsset)
	question = strings.TrimSpace(question)
	cleanAssets := cleanDirectionAssetIDs(assetIDs)

	if !strings.EqualFold(strings.TrimSpace(d.Origin), DirectionOriginRequest) &&
		logicalAsset != "" && d.LogicalAsset != "" && !strings.EqualFold(d.LogicalAsset, logicalAsset) {
		return s.RegisterDirectionCtx(ctx, RegisterDirectionInput{
			TaskID:       d.TaskID,
			LogicalAsset: logicalAsset,
			AssetIDs:     cleanAssets,
			RouteKey:     d.RouteKey,
			RouteLayer:   d.RouteLayer,
			Origin:       targetOrigin,
			Question:     question,
		})
	}

	targetLogical := d.LogicalAsset
	if logicalAsset != "" && (strings.EqualFold(strings.TrimSpace(d.Origin), DirectionOriginRequest) || d.LogicalAsset == "") {
		targetLogical = logicalAsset
	}
	mergedAssets := mergeDirectionAssetIDs(d.AssetIDs, cleanAssets)
	if mergedAssets == nil {
		mergedAssets = []int64{}
	}
	if !strings.EqualFold(targetLogical, d.LogicalAsset) {
		var existingID int64
		_ = s.db.QueryRowContext(ctx, `
SELECT id FROM direction_ledger
WHERE exploration_id=$1 AND lower(logical_asset)=lower($2) AND route_key=$3 AND lower(route_layer)=lower($4) AND id<>$5
LIMIT 1`, s.ID(), utf8Clean(targetLogical), d.RouteKey, d.RouteLayer, d.ID).Scan(&existingID)
		if existingID > 0 {
			merged, merr := s.RegisterDirectionCtx(ctx, RegisterDirectionInput{
				TaskID:       d.TaskID,
				LogicalAsset: targetLogical,
				AssetIDs:     mergedAssets,
				RouteKey:     d.RouteKey,
				RouteLayer:   d.RouteLayer,
				Origin:       targetOrigin,
				Question:     question,
			})
			if merr != nil {
				return nil, merr
			}
			if strings.EqualFold(strings.TrimSpace(d.Origin), DirectionOriginRequest) &&
				strings.TrimSpace(d.Observation) == "" && d.IntentID == 0 {
				_, _ = s.db.ExecContext(ctx, `
DELETE FROM direction_ledger
WHERE id=$1 AND exploration_id=$2 AND origin='request' AND observation='' AND intent_id=0`, d.ID, s.ID())
			}
			return merged, nil
		}
	}

	assetsJSON, _ := json.Marshal(mergedAssets)
	return scanDirectionEntry(s.db.QueryRowContext(ctx, `
UPDATE direction_ledger
SET logical_asset = $2,
    asset_ids = $3::jsonb,
    question = CASE WHEN question = '' THEN $4 ELSE question END,
    origin = $5,
    updated_at = now()
WHERE id = $1 AND exploration_id = $6
RETURNING `+directionLedgerCols, d.ID, utf8Clean(targetLogical), string(assetsJSON), utf8Clean(question), targetOrigin, s.ID()))
}

// HasEstablishedObservationCtx reports whether d already holds a confirmed/observed
// present finding or observed non-dismissed absent conclusion that must not be
// downgraded into withheld/unreachable.
func (s *ExplorationStore) HasEstablishedObservationCtx(ctx context.Context, d *DirectionEntry) (bool, error) {
	if s == nil || d == nil {
		return false, nil
	}
	prevObs := strings.ToLower(strings.TrimSpace(d.Observation))
	switch prevObs {
	case "present":
		if strings.EqualFold(strings.TrimSpace(d.ReconciledKind), "finding") && d.ReconciledFindingID > 0 {
			var active bool
			err := s.db.QueryRowContext(ctx, `
SELECT EXISTS (
    SELECT 1
    FROM exploration_nodes n
    JOIN findings f ON f.node_id = n.id
    WHERE n.exploration_id = $1 AND f.id = $2 AND n.state <> 'dismissed'
)`, s.ID(), d.ReconciledFindingID).Scan(&active)
			if err == nil && active {
				return true, nil
			}
		}
		if d.ObservationFactID > 0 {
			var ok bool
			err := s.db.QueryRowContext(ctx, `
SELECT EXISTS (
    SELECT 1 FROM exploration_nodes
    WHERE id = $1 AND exploration_id = $2
      AND state <> 'dismissed'
      AND LOWER(COALESCE(payload->>'confidence', '')) <> 'inferred'
)`, d.ObservationFactID, s.ID()).Scan(&ok)
			return ok, err
		}
		return false, nil
	case "absent":
		if d.ObservationFactID <= 0 {
			return false, nil
		}
		var ok bool
		err := s.db.QueryRowContext(ctx, `
SELECT EXISTS (
    SELECT 1 FROM exploration_nodes
    WHERE id = $1 AND exploration_id = $2
      AND state <> 'dismissed'
      AND LOWER(COALESCE(payload->>'confidence', '')) <> 'inferred'
)`, d.ObservationFactID, s.ID()).Scan(&ok)
		return ok, err
	default:
		return false, nil
	}
}

// DismissStaleRouteNegativesForFindingCtx dismisses earlier negative_result facts
// on the same route that overlap with findingAssetIDs once a confirmed finding
// has been recorded on that route.
func (s *ExplorationStore) DismissStaleRouteNegativesForFindingCtx(ctx context.Context, routeKey, routeLayer string, findingAssetIDs []int64) error {
	rk := strings.TrimSpace(routeKey)
	findingAssets := cleanDirectionAssetIDs(findingAssetIDs)
	if s == nil || rk == "" || len(findingAssets) == 0 {
		return nil
	}
	rl := strings.ToLower(strings.TrimSpace(routeLayer))
	rows, err := s.db.QueryContext(ctx, `
SELECT id, LOWER(COALESCE(payload->>'route_layer', ''))
FROM exploration_nodes
WHERE exploration_id = $1
  AND kind = 'fact'
  AND state <> 'dismissed'
  AND COALESCE(payload->>'category', '') = 'negative_result'
  AND btrim(COALESCE(payload->>'route_key', '')) = $2
  AND NOT COALESCE(jsonb_typeof(payload->'resolves_fact_ids') = 'array' AND jsonb_array_length(payload->'resolves_fact_ids') > 0, false)`,
		s.ID(), rk)
	if err != nil {
		return err
	}
	defer rows.Close()
	var candidateIDs []int64
	for rows.Next() {
		var id int64
		var layer string
		if err := rows.Scan(&id, &layer); err != nil {
			return err
		}
		if rl != "" && layer != "" && layer != rl {
			continue
		}
		candidateIDs = append(candidateIDs, id)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if len(candidateIDs) == 0 {
		return nil
	}
	assetMap, err := s.NodeAssets(candidateIDs)
	if err != nil {
		return err
	}
	for _, cid := range candidateIDs {
		overlap := false
		for _, aid := range assetMap[cid] {
			if slices.Contains(findingAssets, aid) {
				overlap = true
				break
			}
		}
		if overlap {
			_ = s.SetNodeStateCtx(ctx, cid, "dismissed")
		}
	}
	return nil
}

// RecordDirectionObservationCtx stores the latest observation and fact ID for a registered
// direction. If the observation changes, prior reconciliation metadata is cleared so the
// closeout reconciler will re-evaluate the direction.
func (s *ExplorationStore) RecordDirectionObservationCtx(ctx context.Context, directionID int64, observation string, factID int64) (*DirectionEntry, error) {
	if s == nil || directionID <= 0 {
		return nil, errors.New("direction_id required")
	}
	obs, err := NormalizeDirectionObservation(observation)
	if err != nil {
		return nil, err
	}
	if obs == "" {
		return nil, errors.New("observation required")
	}
	prev, _ := s.GetDirectionCtx(ctx, directionID)
	if prev != nil && (obs == "withheld" || obs == "unreachable") && (prev.Observation == "present" || prev.Observation == "absent") {
		established, herr := s.HasEstablishedObservationCtx(ctx, prev)
		if herr == nil && established {
			return prev, fmt.Errorf("direction #%d already has established observation %q; cannot downgrade to %q", directionID, prev.Observation, obs)
		}
	}
	d, err := scanDirectionEntry(s.db.QueryRowContext(ctx, `
UPDATE direction_ledger
SET observation = $3,
    observation_fact_id = $4,
    reconciled_kind = CASE WHEN observation <> $3 THEN '' ELSE reconciled_kind END,
    reconciled_node_id = CASE WHEN observation <> $3 THEN 0 ELSE reconciled_node_id END,
    reconciled_finding_id = CASE WHEN observation <> $3 THEN 0 ELSE reconciled_finding_id END,
    updated_at = now()
WHERE id = $1 AND exploration_id = $2
RETURNING `+directionLedgerCols, directionID, s.ID(), obs, factID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("direction #%d not found", directionID)
	}
	if err == nil && prev != nil && prev.Observation != "" && prev.Observation != obs {
		var newConf string
		if factID > 0 {
			_ = s.db.QueryRowContext(ctx, `
SELECT LOWER(COALESCE(payload->>'confidence', ''))
FROM exploration_nodes
WHERE id = $1 AND exploration_id = $2`, factID, s.ID()).Scan(&newConf)
		}
		dismissIfSupersedeable := func(nodeID int64, requireCategoryCheck bool) {
			if nodeID <= 0 || nodeID == factID {
				return
			}
			var cat string
			var hasResolvesPayload bool
			_ = s.db.QueryRowContext(ctx, `
SELECT COALESCE(payload->>'category', ''),
       (jsonb_typeof(payload->'resolves_fact_ids') = 'array' AND jsonb_array_length(payload->'resolves_fact_ids') > 0)
FROM exploration_nodes
WHERE id = $1 AND exploration_id = $2`, nodeID, s.ID()).Scan(&cat, &hasResolvesPayload)
			if requireCategoryCheck && cat != "negative_result" && cat != "scope_limit" {
				return
			}
			// Never let an inferred recheck clear a real scope_limit blocker.
			if (cat == "scope_limit" || prev.ReconciledKind == "scope_limit") && newConf == "inferred" {
				return
			}
			if hasResolvesPayload {
				return
			}
			var hasResolvesEdge bool
			_ = s.db.QueryRowContext(ctx, `
SELECT EXISTS (
    SELECT 1 FROM exploration_edges
    WHERE exploration_id = $1 AND src_id = $2 AND rel = 'resolves'
)`, s.ID(), nodeID).Scan(&hasResolvesEdge)
			if !hasResolvesEdge {
				_ = s.SetNodeStateCtx(ctx, nodeID, "dismissed")
			}
		}
		if prev.ReconciledNodeID > 0 && (prev.ReconciledKind == "negative_result" || prev.ReconciledKind == "scope_limit") {
			dismissIfSupersedeable(prev.ReconciledNodeID, false)
		}
		if prev.ObservationFactID > 0 && prev.ObservationFactID != prev.ReconciledNodeID {
			dismissIfSupersedeable(prev.ObservationFactID, true)
		}
	}
	return d, err
}

// MarkDirectionReconciledCtx records the materialized output of the closeout reconciler
// for a direction so repeated closeout checks remain idempotent.
func (s *ExplorationStore) MarkDirectionReconciledCtx(ctx context.Context, directionID int64, kind string, nodeID, findingID int64) error {
	if s == nil || directionID <= 0 {
		return nil
	}
	_, err := s.db.ExecContext(ctx, `
UPDATE direction_ledger
SET reconciled_kind = $3,
    reconciled_node_id = $4,
    reconciled_finding_id = $5,
    updated_at = now()
WHERE id = $1 AND exploration_id = $2`, directionID, s.ID(), kind, nodeID, findingID)
	return err
}

// DirectionFindingRef summarizes a non-dismissed finding in this exploration for
// closeout reconciler matching.
type DirectionFindingRef struct {
	FindingID  int64
	NodeID     int64
	AssetIDs   []int64
	RouteKey   string
	RouteLayer string
	IntentIDs  []int64
}

// ListActiveDirectionFindingsCtx returns non-dismissed findings in this exploration
// with their anchored asset_ids, route metadata, and yielding intent IDs.
func (s *ExplorationStore) ListActiveDirectionFindingsCtx(ctx context.Context) ([]DirectionFindingRef, error) {
	if s == nil {
		return nil, nil
	}
	rows, err := s.db.QueryContext(ctx, `
SELECT f.id, n.id,
       COALESCE(f.asset_ids, '[]'::jsonb),
       COALESCE(NULLIF(btrim(f.route_key), ''), btrim(COALESCE(n.payload->>'route_key', ''))),
       COALESCE(NULLIF(lower(btrim(f.route_layer)), ''), lower(btrim(COALESCE(n.payload->>'route_layer', '')))),
       COALESCE((SELECT jsonb_agg(e.src_id ORDER BY e.src_id)
                 FROM exploration_edges e
                 WHERE e.exploration_id = n.exploration_id AND e.dst_id = n.id AND e.rel = 'yields'), '[]'::jsonb)
FROM exploration_nodes n
JOIN findings f ON f.node_id = n.id
WHERE n.exploration_id = $1 AND n.kind = 'finding' AND n.state <> 'dismissed'
ORDER BY f.id ASC`, s.ID())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []DirectionFindingRef
	for rows.Next() {
		var r DirectionFindingRef
		var rawAssets, rawIntents []byte
		if err := rows.Scan(&r.FindingID, &r.NodeID, &rawAssets, &r.RouteKey, &r.RouteLayer, &rawIntents); err != nil {
			return nil, err
		}
		_ = json.Unmarshal(rawAssets, &r.AssetIDs)
		_ = json.Unmarshal(rawIntents, &r.IntentIDs)
		r.AssetIDs = cleanDirectionAssetIDs(r.AssetIDs)
		r.IntentIDs = cleanDirectionAssetIDs(r.IntentIDs)
		out = append(out, r)
	}
	return out, rows.Err()
}
