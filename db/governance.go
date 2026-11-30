package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

const (
	RouteUnknown   = "unknown"
	RouteHealthy   = "healthy"
	RouteDegraded  = "degraded"
	RouteDead      = "dead"
	RouteRecovery  = "recovery"
	RouteDeadAfter = 3

	RouteLayerHost      = "host_liveness"
	RouteLayerTransport = "transport"
	RouteLayerAccess    = "access_channel"
)

type RouteHealth struct {
	ID                    int64      `json:"id"`
	TaskID                int64      `json:"task_id"`
	RouteKey              string     `json:"route_key"`
	Layer                 string     `json:"layer"`
	SrcHost               string     `json:"src_host,omitempty"`
	DstHost               string     `json:"dst_host"`
	DstPort               int        `json:"dst_port,omitempty"`
	Transport             string     `json:"transport"`
	TunnelID              *int64     `json:"tunnel_id,omitempty"`
	Status                string     `json:"status"`
	ConsecutiveFailures   int        `json:"consecutive_failures"`
	LastOKAt              *time.Time `json:"last_ok_at,omitempty"`
	LastFailAt            *time.Time `json:"last_fail_at,omitempty"`
	LastError             string     `json:"last_error,omitempty"`
	EvidenceNodeID        *int64     `json:"evidence_node_id,omitempty"`
	OwnerIntent           *int64     `json:"owner_intent,omitempty"`
	RecoveryAttempts      int        `json:"recovery_attempts"`
	RecoveryCooldownUntil *time.Time `json:"recovery_cooldown_until,omitempty"`
	UpdatedAt             time.Time  `json:"updated_at"`
}

func NormalizeRouteLayer(layer string) (string, error) {
	layer = strings.ToLower(strings.TrimSpace(layer))
	if layer == "" {
		return RouteLayerTransport, nil
	}
	switch layer {
	case RouteLayerHost, RouteLayerTransport, RouteLayerAccess:
		return layer, nil
	default:
		return "", fmt.Errorf("invalid route layer %q", layer)
	}
}

func RouteKey(transport, srcHost, dstHost string, dstPort int, tunnelID int64) string {
	transport = strings.ToLower(strings.TrimSpace(transport))
	if transport == "" {
		transport = "tcp"
	}
	srcHost = strings.ToLower(strings.TrimSpace(srcHost))
	dstHost = strings.ToLower(strings.TrimSpace(dstHost))
	return fmt.Sprintf("%s://%s->%s:%d#t%d", transport, srcHost, dstHost, dstPort, tunnelID)
}

// RecordRouteResult writes one route observation on a specific health layer.
// Three independent consecutive failures move that layer to dead; a success
// resets it to healthy. Host liveness, transport reachability and access
// channels are intentionally separate so a dead shell does not erase host
// reachability, and a dead host blocks every higher layer.
func (s *AssetStore) RecordRouteResult(taskID int64, routeKey, layer, srcHost, dstHost string, dstPort int, transport string, tunnelID *int64, ok bool, lastErr string, evidenceNodeID, ownerIntent *int64) (*RouteHealth, error) {
	if taskID <= 0 || strings.TrimSpace(routeKey) == "" {
		return nil, nil
	}
	layer, err := NormalizeRouteLayer(layer)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(transport) == "" {
		transport = "tcp"
	}
	status := RouteDegraded
	failures := 1
	if ok {
		status = RouteHealthy
		failures = 0
	}
	var tid any
	if tunnelID != nil && *tunnelID > 0 {
		tid = *tunnelID
	}
	var evid, owner any
	if evidenceNodeID != nil && *evidenceNodeID > 0 {
		evid = *evidenceNodeID
	}
	if ownerIntent != nil && *ownerIntent > 0 {
		owner = *ownerIntent
	}
	row := s.db.QueryRow(`
INSERT INTO route_health(task_id, route_key, layer, src_host, dst_host, dst_port, transport, tunnel_id,
    status, consecutive_failures, last_ok_at, last_fail_at, last_error, evidence_node_id, owner_intent)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,
    CASE WHEN $11 THEN now() ELSE NULL END,
    CASE WHEN $11 THEN NULL ELSE now() END,
    $12,$13,$14)
ON CONFLICT (task_id, route_key, layer) DO UPDATE SET
    src_host=EXCLUDED.src_host, dst_host=EXCLUDED.dst_host, dst_port=EXCLUDED.dst_port,
    transport=EXCLUDED.transport, tunnel_id=EXCLUDED.tunnel_id,
    status=CASE
        WHEN $11 THEN 'healthy'
        WHEN route_health.consecutive_failures + 1 >= `+fmt.Sprint(RouteDeadAfter)+` THEN 'dead'
        ELSE 'degraded' END,
    consecutive_failures=CASE WHEN $11 THEN 0 ELSE route_health.consecutive_failures + 1 END,
    last_ok_at=CASE WHEN $11 THEN now() ELSE route_health.last_ok_at END,
    last_fail_at=CASE WHEN $11 THEN route_health.last_fail_at ELSE now() END,
    last_error=CASE WHEN $11 THEN '' ELSE $12 END,
    evidence_node_id=COALESCE($13, route_health.evidence_node_id),
    owner_intent=COALESCE($14, route_health.owner_intent),
    updated_at=now()
RETURNING id, task_id, route_key, layer, src_host, dst_host, dst_port, transport, tunnel_id, status,
    consecutive_failures, last_ok_at, last_fail_at, last_error, evidence_node_id, owner_intent,
    recovery_attempts, recovery_cooldown_until, updated_at`,
		taskID, routeKey, layer, srcHost, dstHost, dstPort, transport, tid, status, failures, ok, lastErr, evid, owner)
	return scanRouteHealth(row)
}

func scanRouteHealth(sc interface{ Scan(...any) error }) (*RouteHealth, error) {
	var r RouteHealth
	if err := sc.Scan(&r.ID, &r.TaskID, &r.RouteKey, &r.Layer, &r.SrcHost, &r.DstHost, &r.DstPort, &r.Transport, &r.TunnelID, &r.Status, &r.ConsecutiveFailures, &r.LastOKAt, &r.LastFailAt, &r.LastError, &r.EvidenceNodeID, &r.OwnerIntent, &r.RecoveryAttempts, &r.RecoveryCooldownUntil, &r.UpdatedAt); err != nil {
		return nil, err
	}
	return &r, nil
}

func (s *AssetStore) ListRouteHealth(taskID int64) ([]*RouteHealth, error) {
	rows, err := s.db.Query(`SELECT id, task_id, route_key, layer, src_host, dst_host, dst_port, transport, tunnel_id, status,
	consecutive_failures, last_ok_at, last_fail_at, last_error, evidence_node_id, owner_intent,
	recovery_attempts, recovery_cooldown_until, updated_at
FROM route_health WHERE task_id=$1 ORDER BY updated_at DESC`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*RouteHealth
	for rows.Next() {
		r, err := scanRouteHealth(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// RouteHostBlocked reports whether a host is unusable for target-facing work.
// A dead host_liveness layer blocks everything; otherwise the host is blocked
// only when every recorded transport route is dead/recovery. Access-channel
// failures alone do not mark the host dead.
func (s *AssetStore) RouteHostBlocked(taskID int64, host string) bool {
	host = strings.ToLower(strings.TrimSpace(host))
	if taskID <= 0 || host == "" {
		return false
	}
	var deadHost int
	if err := s.db.QueryRow(`SELECT count(*) FROM route_health
WHERE task_id=$1 AND lower(dst_host)=$2 AND layer='host_liveness' AND status IN ('dead','recovery')`, taskID, host).Scan(&deadHost); err == nil && deadHost > 0 {
		return true
	}
	var usable, blocked int
	if err := s.db.QueryRow(`SELECT
    count(*) FILTER (WHERE status NOT IN ('dead','recovery')),
    count(*) FILTER (WHERE status IN ('dead','recovery'))
FROM route_health WHERE task_id=$1 AND lower(dst_host)=$2 AND layer='transport'`, taskID, host).Scan(&usable, &blocked); err != nil {
		return false
	}
	return blocked > 0 && usable == 0
}

// RouteAllowsTarget checks route usability for target-facing execution. With
// an explicit layer it checks that exact channel; without one it ignores
// access_channel rows so a stale shell does not condemn an otherwise healthy
// transport path.
func (s *AssetStore) RouteAllowsTarget(taskID int64, routeKey string, layers ...string) bool {
	if taskID <= 0 || strings.TrimSpace(routeKey) == "" {
		return true
	}
	if len(layers) > 0 {
		layer, err := NormalizeRouteLayer(layers[0])
		if err != nil {
			return false
		}
		var status string
		if err := s.db.QueryRow(`SELECT status FROM route_health WHERE task_id=$1 AND route_key=$2 AND layer=$3`, taskID, routeKey, layer).Scan(&status); err != nil {
			return true
		}
		return status != RouteDead && status != RouteRecovery
	}
	var dead int
	if err := s.db.QueryRow(`SELECT count(*) FROM route_health
WHERE task_id=$1 AND route_key=$2 AND layer IN ('host_liveness','transport') AND status IN ('dead','recovery')`, taskID, routeKey).Scan(&dead); err != nil {
		return true
	}
	return dead == 0
}

// TaskPolicy exposes the engagement policy through AssetStore so agent tools do
// not need direct DB access.
func (s *AssetStore) TaskPolicy(taskID int64) (EngagementPolicy, error) {
	return s.db.TaskPolicy(taskID)
}

// TaskEngagement returns the stored profile/overrides through AssetStore so
// agent tools can merge a patch before calling UpdateTaskEngagement.
func (s *AssetStore) TaskEngagement(taskID int64) (string, json.RawMessage, error) {
	return s.db.TaskEngagement(taskID)
}

// UpdateTaskEngagement persists a new profile/overrides pair (already merged by
// the caller) after re-validating it resolves cleanly. The policy is re-read
// per intent dispatch, so mid-run changes take effect on the next dispatch —
// lowering max_target_intents below the used count just stops new target work.
func (s *AssetStore) UpdateTaskEngagement(taskID int64, profile string, overrides json.RawMessage) (EngagementPolicy, error) {
	return s.db.UpdateTaskEngagement(taskID, profile, overrides)
}

// TaskTokenUsage reads the task's total metered LLM spend. The error is
// returned so callers can fail closed on authorization-affecting decisions.
func (s *AssetStore) TaskTokenUsage(taskID int64) (int64, error) {
	var n int64
	err := s.db.QueryRow(`SELECT COALESCE(SUM(input_tokens+output_tokens+cache_read+cache_write),0)
FROM llm_usage WHERE COALESCE(task_id,'')=$1`, itoa(taskID)).Scan(&n)
	return n, err
}

// CountTargetFacingIntents counts intents whose execution_mode is target-facing.
// Missing/legacy payloads count as target so a task cannot bypass the budget by
// omitting the field.
func (s *AssetStore) CountTargetFacingIntents(taskID int64) (int, error) {
	var n int
	err := s.db.QueryRow(`SELECT COUNT(*) FROM exploration_nodes n
JOIN tasks t ON t.id=$1
WHERE t.exploration_id=n.exploration_id AND n.kind='intent'
  AND COALESCE(NULLIF(n.payload->>'execution_mode',''),'target')
      IN ('target','recon','validate','exploit','post_exploitation')`, taskID).Scan(&n)
	return n, err
}

func (s *AssetStore) MarkRouteRecovery(taskID int64, routeKey, layer string, maxAttempts int, cooldown time.Duration) (*RouteHealth, error) {
	layer, err := NormalizeRouteLayer(layer)
	if err != nil {
		return nil, err
	}
	if maxAttempts <= 0 {
		maxAttempts = 3
	}
	if cooldown <= 0 {
		cooldown = 5 * time.Minute
	}
	row := s.db.QueryRow(`
UPDATE route_health SET
    status=CASE WHEN recovery_attempts + 1 >= $4 THEN 'dead' ELSE 'recovery' END,
    recovery_attempts=recovery_attempts + 1,
    recovery_cooldown_until=now() + ($5::bigint || ' seconds')::interval,
    updated_at=now()
WHERE task_id=$1 AND route_key=$2 AND layer=$3
RETURNING id, task_id, route_key, layer, src_host, dst_host, dst_port, transport, tunnel_id, status,
    consecutive_failures, last_ok_at, last_fail_at, last_error, evidence_node_id, owner_intent,
    recovery_attempts, recovery_cooldown_until, updated_at`, taskID, routeKey, layer, maxAttempts, int64(cooldown/time.Second))
	r, err := scanRouteHealth(row)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	return r, err
}

type Artifact struct {
	ID             int64           `json:"id"`
	TaskID         int64           `json:"task_id"`
	ArtifactKey    string          `json:"artifact_key"`
	Origin         string          `json:"origin"`
	Kind           string          `json:"kind,omitempty"`
	Path           string          `json:"path"`
	Host           string          `json:"host,omitempty"`
	RemotePath     string          `json:"remote_path,omitempty"`
	SHA256         string          `json:"sha256,omitempty"`
	SizeBytes      int64           `json:"size_bytes,omitempty"`
	ProducerIntent *int64          `json:"producer_intent,omitempty"`
	SourceTool     string          `json:"source_tool,omitempty"`
	CleanupState   string          `json:"cleanup_state"`
	Sensitivity    string          `json:"sensitivity"`
	Metadata       json.RawMessage `json:"metadata"`
	CreatedAt      time.Time       `json:"created_at"`
	UpdatedAt      time.Time       `json:"updated_at"`
}

func validArtifactOrigin(v string) string {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "target_native", "worker_created", "platform_created":
		return strings.ToLower(strings.TrimSpace(v))
	default:
		return "unknown"
	}
}

func (s *AssetStore) UpsertArtifact(taskID int64, artifactKey, origin, kind, path, host, remotePath, sha256 string, size int64, producerIntent *int64, sourceTool, cleanupState, sensitivity string, metadata json.RawMessage) (*Artifact, error) {
	if taskID <= 0 {
		return nil, nil
	}
	artifactKey = strings.TrimSpace(artifactKey)
	if artifactKey == "" {
		if sha256 != "" {
			artifactKey = "sha256:" + sha256
		} else {
			artifactKey = "host:" + host + ":path:" + path
		}
	}
	origin = validArtifactOrigin(origin)
	if cleanupState == "" {
		cleanupState = "unknown"
	}
	if sensitivity == "" {
		sensitivity = "normal"
	}
	if len(metadata) == 0 {
		metadata = json.RawMessage(`{}`)
	}
	var producer any
	if producerIntent != nil && *producerIntent > 0 {
		producer = *producerIntent
	}
	row := s.db.QueryRow(`
INSERT INTO task_artifacts(task_id, artifact_key, origin, kind, path, host, remote_path, sha256,
    size_bytes, producer_intent, source_tool, cleanup_state, sensitivity, metadata)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)
ON CONFLICT (task_id, artifact_key) DO UPDATE SET
    origin=CASE WHEN task_artifacts.origin='unknown' THEN EXCLUDED.origin ELSE task_artifacts.origin END,
    kind=COALESCE(NULLIF(EXCLUDED.kind,''), task_artifacts.kind),
    path=COALESCE(NULLIF(EXCLUDED.path,''), task_artifacts.path),
    host=COALESCE(NULLIF(EXCLUDED.host,''), task_artifacts.host),
    remote_path=COALESCE(NULLIF(EXCLUDED.remote_path,''), task_artifacts.remote_path),
    sha256=COALESCE(NULLIF(EXCLUDED.sha256,''), task_artifacts.sha256),
    size_bytes=CASE WHEN EXCLUDED.size_bytes>0 THEN EXCLUDED.size_bytes ELSE task_artifacts.size_bytes END,
    producer_intent=COALESCE(EXCLUDED.producer_intent, task_artifacts.producer_intent),
    source_tool=COALESCE(NULLIF(EXCLUDED.source_tool,''), task_artifacts.source_tool),
    cleanup_state=EXCLUDED.cleanup_state,
    sensitivity=EXCLUDED.sensitivity,
    metadata=task_artifacts.metadata || EXCLUDED.metadata,
    updated_at=now()
RETURNING id, task_id, artifact_key, origin, kind, path, host, remote_path, sha256, size_bytes,
    producer_intent, source_tool, cleanup_state, sensitivity, metadata, created_at, updated_at`,
		taskID, artifactKey, origin, kind, path, host, remotePath, sha256, size, producer, sourceTool, cleanupState, sensitivity, string(metadata))
	return scanArtifact(row)
}

func scanArtifact(sc interface{ Scan(...any) error }) (*Artifact, error) {
	var a Artifact
	if err := sc.Scan(&a.ID, &a.TaskID, &a.ArtifactKey, &a.Origin, &a.Kind, &a.Path, &a.Host, &a.RemotePath, &a.SHA256, &a.SizeBytes, &a.ProducerIntent, &a.SourceTool, &a.CleanupState, &a.Sensitivity, &a.Metadata, &a.CreatedAt, &a.UpdatedAt); err != nil {
		return nil, err
	}
	return &a, nil
}

// MarkArtifactCleanup records the lifecycle state and cleanup metadata for an
// existing artifact. Verification detail goes into metadata so the report can
// distinguish removed-but-unverified from verified traces.
func (s *AssetStore) MarkArtifactCleanup(taskID int64, artifactKey, cleanupState string, verified bool, method, residualRisk string) (*Artifact, error) {
	switch cleanupState {
	case "unknown", "none", "pending", "removed", "failed":
	default:
		return nil, fmt.Errorf("invalid cleanup_state %q", cleanupState)
	}
	meta, _ := json.Marshal(map[string]any{"cleanup_verified": verified, "cleanup_method": method, "residual_risk": residualRisk})
	row := s.db.QueryRow(`UPDATE task_artifacts SET cleanup_state=$3, metadata=metadata || $4::jsonb, updated_at=now()
WHERE task_id=$1 AND artifact_key=$2
RETURNING id, task_id, artifact_key, origin, kind, path, host, remote_path, sha256, size_bytes,
producer_intent, source_tool, cleanup_state, sensitivity, metadata, created_at, updated_at`, taskID, artifactKey, cleanupState, string(meta))
	a, err := scanArtifact(row)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	return a, err
}

func (s *AssetStore) ArtifactByPath(taskID int64, path string) (*Artifact, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return nil, nil
	}
	row := s.db.QueryRow(`SELECT id, task_id, artifact_key, origin, kind, path, host, remote_path, sha256, size_bytes,
	producer_intent, source_tool, cleanup_state, sensitivity, metadata, created_at, updated_at
FROM task_artifacts WHERE task_id=$1 AND (path=$2 OR remote_path=$2 OR artifact_key=$2)
ORDER BY updated_at DESC LIMIT 1`, taskID, path)
	a, err := scanArtifact(row)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	return a, err
}

func (s *AssetStore) ListArtifacts(taskID int64, origin string) ([]*Artifact, error) {
	q := `SELECT id, task_id, artifact_key, origin, kind, path, host, remote_path, sha256, size_bytes,
	producer_intent, source_tool, cleanup_state, sensitivity, metadata, created_at, updated_at
FROM task_artifacts WHERE task_id=$1`
	args := []any{taskID}
	if origin != "" {
		q += ` AND origin=$2`
		args = append(args, validArtifactOrigin(origin))
	}
	rows, err := s.db.Query(q+` ORDER BY updated_at DESC`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Artifact
	for rows.Next() {
		a, err := scanArtifact(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

type CoverageItem struct {
	ID             int64     `json:"id"`
	TaskID         int64     `json:"task_id"`
	Dimension      string    `json:"dimension"`
	SubjectKey     string    `json:"subject_key"`
	Status         string    `json:"status"`
	Method         string    `json:"method,omitempty"`
	ArtifactHash   string    `json:"artifact_hash,omitempty"`
	ProducerIntent *int64    `json:"producer_intent,omitempty"`
	EvidenceNodeID *int64    `json:"evidence_node_id,omitempty"`
	Notes          string    `json:"notes,omitempty"`
	UpdatedAt      time.Time `json:"updated_at"`
}

func (s *AssetStore) UpsertCoverageItem(taskID int64, dimension, subjectKey, status, method, artifactHash string, producerIntent, evidenceNodeID *int64, notes string) (*CoverageItem, error) {
	if taskID <= 0 || strings.TrimSpace(dimension) == "" || strings.TrimSpace(subjectKey) == "" {
		return nil, nil
	}
	switch status {
	case "untested", "negative", "inconclusive", "blocked", "confirmed", "out_of_scope", "not_attempted_due_to_risk", "stale":
	default:
		return nil, fmt.Errorf("invalid coverage status %q", status)
	}
	var prod, evid any
	if producerIntent != nil && *producerIntent > 0 {
		prod = *producerIntent
	}
	if evidenceNodeID != nil && *evidenceNodeID > 0 {
		evid = *evidenceNodeID
	}
	row := s.db.QueryRow(`
INSERT INTO coverage_items(task_id, dimension, subject_key, status, method, artifact_hash, producer_intent, evidence_node_id, notes)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
ON CONFLICT (task_id, dimension, subject_key, method) DO UPDATE SET
    status=EXCLUDED.status,
    artifact_hash=COALESCE(NULLIF(EXCLUDED.artifact_hash,''), coverage_items.artifact_hash),
    producer_intent=COALESCE(EXCLUDED.producer_intent, coverage_items.producer_intent),
    evidence_node_id=COALESCE(EXCLUDED.evidence_node_id, coverage_items.evidence_node_id),
    notes=COALESCE(NULLIF(EXCLUDED.notes,''), coverage_items.notes),
    updated_at=now()
RETURNING id, task_id, dimension, subject_key, status, method, artifact_hash, producer_intent, evidence_node_id, notes, updated_at`,
		taskID, dimension, subjectKey, status, method, artifactHash, prod, evid, notes)
	var c CoverageItem
	if err := row.Scan(&c.ID, &c.TaskID, &c.Dimension, &c.SubjectKey, &c.Status, &c.Method, &c.ArtifactHash, &c.ProducerIntent, &c.EvidenceNodeID, &c.Notes, &c.UpdatedAt); err != nil {
		return nil, err
	}
	return &c, nil
}

func (s *AssetStore) ListCoverageItems(taskID int64) ([]*CoverageItem, error) {
	rows, err := s.db.Query(`SELECT id, task_id, dimension, subject_key, status, method, artifact_hash, producer_intent, evidence_node_id, notes, updated_at
FROM coverage_items WHERE task_id=$1 ORDER BY updated_at DESC`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*CoverageItem
	for rows.Next() {
		var c CoverageItem
		if err := rows.Scan(&c.ID, &c.TaskID, &c.Dimension, &c.SubjectKey, &c.Status, &c.Method, &c.ArtifactHash, &c.ProducerIntent, &c.EvidenceNodeID, &c.Notes, &c.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, &c)
	}
	return out, rows.Err()
}

type Hypothesis struct {
	ID               int64           `json:"id"`
	TaskID           int64           `json:"task_id"`
	Statement        string          `json:"statement"`
	Status           string          `json:"status"`
	Falsifier        string          `json:"falsifier,omitempty"`
	CheapestNextTest string          `json:"cheapest_next_test,omitempty"`
	EvidenceFor      json.RawMessage `json:"evidence_for"`
	EvidenceAgainst  json.RawMessage `json:"evidence_against"`
	CostBudgetTokens int             `json:"cost_budget_tokens"`
	CostUsedTokens   int             `json:"cost_used_tokens"`
	ExpectedYield    string          `json:"expected_yield,omitempty"`
	OwnerIntent      *int64          `json:"owner_intent,omitempty"`
	UpdatedAt        time.Time       `json:"updated_at"`
}

func (s *AssetStore) CreateHypothesis(taskID int64, statement, falsifier, cheapestNextTest, expectedYield string, budget int, ownerIntent *int64) (*Hypothesis, error) {
	if taskID <= 0 || strings.TrimSpace(statement) == "" {
		return nil, fmt.Errorf("hypothesis statement required")
	}
	var owner any
	if ownerIntent != nil && *ownerIntent > 0 {
		owner = *ownerIntent
	}
	row := s.db.QueryRow(`
INSERT INTO task_hypotheses(task_id, statement, falsifier, cheapest_next_test, expected_yield, cost_budget_tokens, owner_intent)
VALUES ($1,$2,$3,$4,$5,$6,$7)
RETURNING id, task_id, statement, status, falsifier, cheapest_next_test, evidence_for, evidence_against,
    cost_budget_tokens, cost_used_tokens, expected_yield, owner_intent, updated_at`,
		taskID, statement, falsifier, cheapestNextTest, expectedYield, budget, owner)
	return scanHypothesis(row)
}

func scanHypothesis(sc interface{ Scan(...any) error }) (*Hypothesis, error) {
	var h Hypothesis
	if err := sc.Scan(&h.ID, &h.TaskID, &h.Statement, &h.Status, &h.Falsifier, &h.CheapestNextTest, &h.EvidenceFor, &h.EvidenceAgainst, &h.CostBudgetTokens, &h.CostUsedTokens, &h.ExpectedYield, &h.OwnerIntent, &h.UpdatedAt); err != nil {
		return nil, err
	}
	return &h, nil
}

func (s *AssetStore) UpdateHypothesis(taskID, id int64, status, falsifier, cheapestNextTest, expectedYield string, evidenceFor, evidenceAgainst json.RawMessage, addCost int) (*Hypothesis, error) {
	if len(evidenceFor) == 0 {
		evidenceFor = json.RawMessage(`null`)
	}
	if len(evidenceAgainst) == 0 {
		evidenceAgainst = json.RawMessage(`null`)
	}
	row := s.db.QueryRow(`
UPDATE task_hypotheses SET
    status=CASE
        WHEN cost_budget_tokens > 0 AND cost_used_tokens + GREATEST($9,0) >= cost_budget_tokens
             AND status='open' THEN 'blocked'
        ELSE COALESCE(NULLIF($3,''), status) END,
    falsifier=COALESCE(NULLIF($4,''), falsifier),
    cheapest_next_test=COALESCE(NULLIF($5,''), cheapest_next_test),
    expected_yield=COALESCE(NULLIF($6,''), expected_yield),
    evidence_for=CASE WHEN $7::jsonb IS NULL THEN evidence_for ELSE evidence_for || $7::jsonb END,
    evidence_against=CASE WHEN $8::jsonb IS NULL THEN evidence_against ELSE evidence_against || $8::jsonb END,
    cost_used_tokens=cost_used_tokens + GREATEST($9,0),
    updated_at=now()
WHERE task_id=$1 AND id=$2
RETURNING id, task_id, statement, status, falsifier, cheapest_next_test, evidence_for, evidence_against,
    cost_budget_tokens, cost_used_tokens, expected_yield, owner_intent, updated_at`,
		taskID, id, status, falsifier, cheapestNextTest, expectedYield, string(evidenceFor), string(evidenceAgainst), addCost)
	h, err := scanHypothesis(row)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	return h, err
}

func (s *AssetStore) ListHypotheses(taskID int64) ([]*Hypothesis, error) {
	rows, err := s.db.Query(`SELECT id, task_id, statement, status, falsifier, cheapest_next_test, evidence_for, evidence_against,
	cost_budget_tokens, cost_used_tokens, expected_yield, owner_intent, updated_at
FROM task_hypotheses WHERE task_id=$1 ORDER BY updated_at DESC`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Hypothesis
	for rows.Next() {
		h, err := scanHypothesis(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

func (s *AssetStore) AddObjectiveEvidence(taskID, goalNodeID, evidenceNodeID int64, proofType, confidence, provenance, scopeStatus string, artifactIDs []int64, note string) error {
	if taskID <= 0 || goalNodeID <= 0 || evidenceNodeID <= 0 {
		return fmt.Errorf("goal/evidence node required")
	}
	if strings.TrimSpace(proofType) == "" {
		proofType = "supports"
	}
	if strings.TrimSpace(confidence) == "" {
		confidence = "observed"
	}
	provenance = validArtifactOrigin(provenance)
	if strings.TrimSpace(scopeStatus) == "" {
		scopeStatus = "unknown"
	}
	ids, _ := json.Marshal(artifactIDs)
	_, err := s.db.Exec(`INSERT INTO objective_evidence(task_id, goal_node_id, evidence_node_id, proof_type, confidence, provenance, scope_status, artifact_ids, note)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
ON CONFLICT (goal_node_id, evidence_node_id, proof_type) DO UPDATE SET
    confidence=EXCLUDED.confidence, provenance=EXCLUDED.provenance, scope_status=EXCLUDED.scope_status,
    artifact_ids=EXCLUDED.artifact_ids, note=EXCLUDED.note`,
		taskID, goalNodeID, evidenceNodeID, proofType, confidence, provenance, scopeStatus, string(ids), note)
	return err
}

// ObjectiveEvidence is one auditable proof-chain row for a goal.
type ObjectiveEvidence struct {
	ID             int64           `json:"id"`
	TaskID         int64           `json:"task_id"`
	GoalNodeID     int64           `json:"goal_node_id"`
	EvidenceNodeID int64           `json:"evidence_node_id"`
	ProofType      string          `json:"proof_type"`
	Confidence     string          `json:"confidence"`
	Provenance     string          `json:"provenance"`
	ScopeStatus    string          `json:"scope_status"`
	ArtifactIDs    json.RawMessage `json:"artifact_ids"`
	Note           string          `json:"note,omitempty"`
	CreatedAt      time.Time       `json:"created_at"`
}

// ListObjectiveEvidence exports the task's auditable proof chain, optionally by goal.
func (s *AssetStore) ListObjectiveEvidence(taskID int64, goalNodeID int64) ([]*ObjectiveEvidence, error) {
	q := `SELECT id, task_id, goal_node_id, evidence_node_id, proof_type, confidence, provenance, scope_status, artifact_ids, note, created_at
FROM objective_evidence WHERE task_id=$1`
	args := []any{taskID}
	if goalNodeID > 0 {
		q += ` AND goal_node_id=$2`
		args = append(args, goalNodeID)
	}
	q += ` ORDER BY goal_node_id, created_at`
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*ObjectiveEvidence
	for rows.Next() {
		var e ObjectiveEvidence
		if err := rows.Scan(&e.ID, &e.TaskID, &e.GoalNodeID, &e.EvidenceNodeID, &e.ProofType, &e.Confidence, &e.Provenance, &e.ScopeStatus, &e.ArtifactIDs, &e.Note, &e.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, &e)
	}
	return out, rows.Err()
}

// GovernanceContext is a compact planner-facing situational snapshot.
func (s *AssetStore) GovernanceContext(ctx context.Context, taskID int64) (map[string]any, error) {
	_ = ctx
	routes, err := s.ListRouteHealth(taskID)
	if err != nil {
		return nil, err
	}
	coverage, err := s.ListCoverageItems(taskID)
	if err != nil {
		return nil, err
	}
	hyps, err := s.ListHypotheses(taskID)
	if err != nil {
		return nil, err
	}
	routeCounts := map[string]int{}
	for _, r := range routes {
		routeCounts[r.Status]++
	}
	coverageCounts := map[string]int{}
	for _, c := range coverage {
		coverageCounts[c.Status]++
	}
	hypCounts := map[string]int{}
	for _, h := range hyps {
		hypCounts[h.Status]++
	}
	return map[string]any{"routes": routeCounts, "coverage": coverageCounts, "hypotheses": hypCounts}, nil
}

// Policy-change request passthroughs for agent tools and the HTTP API.
func (s *AssetStore) CreatePolicyChangeRequest(taskID int64, requester, reason string, proposed, recommended json.RawMessage) (*PolicyChangeRequest, error) {
	return s.db.CreatePolicyChangeRequest(taskID, requester, reason, proposed, recommended)
}

func (s *AssetStore) GetPolicyChangeRequest(id int64) (*PolicyChangeRequest, error) {
	return s.db.GetPolicyChangeRequest(id)
}

func (s *AssetStore) DecidePolicyChangeRequest(id int64, status, decidedBy string, decidedValue json.RawMessage) (*PolicyChangeRequest, error) {
	return s.db.DecidePolicyChangeRequest(id, status, decidedBy, decidedValue)
}

func (s *AssetStore) ListPolicyChangeRequests(taskID int64, includeDecided bool) ([]*PolicyChangeRequest, error) {
	return s.db.ListPolicyChangeRequests(taskID, includeDecided)
}
