package db

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

const (
	WatcherActive     = "active"
	WatcherPaused     = "paused"
	WatcherTriggering = "triggering"
	WatcherTriggered  = "triggered"
	WatcherExpired    = "expired"
	WatcherDisabled   = "disabled"
	WatcherError      = "error"
)

type TaskWatcher struct {
	ID              int64           `json:"id"`
	TaskID          int64           `json:"task_id"`
	WatcherKey      string          `json:"watcher_key"`
	Name            string          `json:"name"`
	Targets         json.RawMessage `json:"targets"`
	ProbeSpec       json.RawMessage `json:"probe_spec"`
	IntervalSeconds int             `json:"interval_seconds"`
	TTLSeconds      int             `json:"ttl_seconds"`
	NextRunAt       *time.Time      `json:"next_run_at,omitempty"`
	LastRunAt       *time.Time      `json:"last_run_at,omitempty"`
	Status          string          `json:"status"`
	TriggerAction   json.RawMessage `json:"trigger_action"`
	LastResult      string          `json:"last_result,omitempty"`
	TriggerIntent   *int64          `json:"trigger_intent,omitempty"`
	TriggerPayload  json.RawMessage `json:"trigger_payload,omitempty"`
	TriggeredAt     *time.Time      `json:"triggered_at,omitempty"`
	OwnerIntent     *int64          `json:"owner_intent,omitempty"`
	CreatedAt       time.Time       `json:"created_at"`
	UpdatedAt       time.Time       `json:"updated_at"`
}

func NormalizeWatcherStatus(status string) (string, error) {
	status = strings.ToLower(strings.TrimSpace(status))
	switch status {
	case "", WatcherActive, WatcherPaused, WatcherTriggering, WatcherTriggered, WatcherExpired, WatcherDisabled, WatcherError:
		if status == "" {
			return "", nil
		}
		return status, nil
	default:
		return "", fmt.Errorf("invalid watcher status %q", status)
	}
}

func watcherJSON(v json.RawMessage, empty string) json.RawMessage {
	if len(v) == 0 {
		return json.RawMessage(empty)
	}
	return v
}

func scanTaskWatcher(sc interface{ Scan(...any) error }) (*TaskWatcher, error) {
	var w TaskWatcher
	// trigger_payload is nullable; json.RawMessage cannot be scanned from NULL.
	var triggerPayload []byte
	if err := sc.Scan(&w.ID, &w.TaskID, &w.WatcherKey, &w.Name, &w.Targets, &w.ProbeSpec,
		&w.IntervalSeconds, &w.TTLSeconds, &w.NextRunAt, &w.LastRunAt, &w.Status,
		&w.TriggerAction, &w.LastResult, &w.TriggerIntent, &triggerPayload,
		&w.TriggeredAt, &w.OwnerIntent, &w.CreatedAt, &w.UpdatedAt); err != nil {
		return nil, err
	}
	if len(triggerPayload) > 0 {
		w.TriggerPayload = json.RawMessage(triggerPayload)
	}
	return &w, nil
}

const taskWatcherCols = `id, task_id, watcher_key, name, targets, probe_spec, interval_seconds,
ttl_seconds, next_run_at, last_run_at, status, trigger_action, last_result,
trigger_intent, trigger_payload, triggered_at, owner_intent, created_at, updated_at`

func (s *AssetStore) UpsertTaskWatcher(taskID int64, watcherKey, name string, targets, probeSpec, triggerAction json.RawMessage, intervalSeconds, ttlSeconds int, ownerIntent *int64) (*TaskWatcher, error) {
	if taskID <= 0 {
		return nil, nil
	}
	watcherKey = strings.TrimSpace(watcherKey)
	name = strings.TrimSpace(name)
	if watcherKey == "" {
		watcherKey = strings.ToLower(strings.ReplaceAll(name, " ", "-"))
	}
	if watcherKey == "" || name == "" {
		return nil, fmt.Errorf("watcher_key/name required")
	}
	if intervalSeconds <= 0 {
		intervalSeconds = 600
	}
	if ttlSeconds < 0 {
		ttlSeconds = 0
	}
	targets = watcherJSON(targets, `[]`)
	probeSpec = watcherJSON(probeSpec, `{}`)
	triggerAction = watcherJSON(triggerAction, `{}`)
	var owner any
	if ownerIntent != nil && *ownerIntent > 0 {
		owner = *ownerIntent
	}
	row := s.db.QueryRow(`
INSERT INTO task_watchers(task_id, watcher_key, name, targets, probe_spec, interval_seconds,
    ttl_seconds, next_run_at, status, trigger_action, owner_intent)
VALUES ($1,$2,$3,$4,$5,$6,$7,now()+($6::int || ' seconds')::interval,'active',$8,$9)
ON CONFLICT (task_id, watcher_key) DO UPDATE SET
    name=EXCLUDED.name,
    targets=EXCLUDED.targets,
    probe_spec=EXCLUDED.probe_spec,
    interval_seconds=EXCLUDED.interval_seconds,
    ttl_seconds=EXCLUDED.ttl_seconds,
    trigger_action=EXCLUDED.trigger_action,
    owner_intent=COALESCE(EXCLUDED.owner_intent, task_watchers.owner_intent),
    updated_at=now()
RETURNING `+taskWatcherCols,
		taskID, watcherKey, name, string(targets), string(probeSpec), intervalSeconds, ttlSeconds, string(triggerAction), owner)
	return scanTaskWatcher(row)
}

func (s *AssetStore) GetTaskWatcher(taskID, watcherID int64) (*TaskWatcher, error) {
	row := s.db.QueryRow(`SELECT `+taskWatcherCols+` FROM task_watchers WHERE task_id=$1 AND id=$2`, taskID, watcherID)
	w, err := scanTaskWatcher(row)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	return w, err
}

func (s *AssetStore) GetTaskWatcherByKey(taskID int64, watcherKey string) (*TaskWatcher, error) {
	row := s.db.QueryRow(`SELECT `+taskWatcherCols+` FROM task_watchers WHERE task_id=$1 AND watcher_key=$2`, taskID, strings.TrimSpace(watcherKey))
	w, err := scanTaskWatcher(row)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	return w, err
}

func (s *AssetStore) ListTaskWatchers(taskID int64) ([]*TaskWatcher, error) {
	rows, err := s.db.Query(`SELECT `+taskWatcherCols+` FROM task_watchers WHERE task_id=$1 ORDER BY updated_at DESC`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*TaskWatcher
	for rows.Next() {
		w, err := scanTaskWatcher(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, w)
	}
	return out, rows.Err()
}

// ListDueTaskWatchers returns active platform watchers whose next probe is due.
// The scheduler owns only lightweight reachability checks; richer probes can be
// described in probe_spec but should still leave execution to an explicit
// recovery intent.
func (s *AssetStore) ListDueTaskWatchers(now time.Time, limit int) ([]*TaskWatcher, error) {
	if limit <= 0 {
		limit = 50
	}
	rows, err := s.db.Query(`SELECT `+taskWatcherCols+` FROM task_watchers
WHERE status='active' AND next_run_at IS NOT NULL AND next_run_at<=$1
ORDER BY next_run_at LIMIT $2`, now, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*TaskWatcher
	for rows.Next() {
		w, err := scanTaskWatcher(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, w)
	}
	return out, rows.Err()
}

func (s *AssetStore) UpdateTaskWatcher(taskID, watcherID int64, status, result string, nextRun *time.Time) (*TaskWatcher, error) {
	status, err := NormalizeWatcherStatus(status)
	if err != nil {
		return nil, err
	}
	var statusArg any
	if status != "" {
		statusArg = status
	}
	var nextArg any
	if nextRun != nil {
		nextArg = *nextRun
	}
	row := s.db.QueryRow(`
UPDATE task_watchers SET
    status=COALESCE($3, status),
    last_result=COALESCE(NULLIF($4,''), last_result),
    next_run_at=COALESCE($5, next_run_at),
    last_run_at=now(),
    updated_at=now()
WHERE task_id=$1 AND id=$2
RETURNING `+taskWatcherCols, taskID, watcherID, statusArg, strings.TrimSpace(result), nextArg)
	w, err := scanTaskWatcher(row)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	return w, err
}

// BeginWatcherTrigger atomically claims the first trigger for an active
// watcher. Call FinishWatcherTrigger after the platform-created intent exists;
// call AbortWatcherTrigger if intent creation fails.
func (s *AssetStore) BeginWatcherTrigger(taskID, watcherID int64, payload json.RawMessage) (*TaskWatcher, bool, error) {
	payload = watcherJSON(payload, `{}`)
	row := s.db.QueryRow(`
UPDATE task_watchers SET status='triggering', trigger_payload=$3, updated_at=now()
WHERE task_id=$1 AND id=$2 AND status='active' AND triggered_at IS NULL
RETURNING `+taskWatcherCols, taskID, watcherID, string(payload))
	w, err := scanTaskWatcher(row)
	if err == sql.ErrNoRows {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	return w, true, nil
}

func (s *AssetStore) FinishWatcherTrigger(taskID, watcherID, intentID int64, payload json.RawMessage) (*TaskWatcher, error) {
	payload = watcherJSON(payload, `{}`)
	var intent any
	if intentID > 0 {
		intent = intentID
	}
	row := s.db.QueryRow(`
UPDATE task_watchers SET status='triggered', trigger_intent=$3,
    trigger_payload=$4, triggered_at=now(), updated_at=now()
WHERE task_id=$1 AND id=$2 AND status='triggering'
RETURNING `+taskWatcherCols, taskID, watcherID, intent, string(payload))
	w, err := scanTaskWatcher(row)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	return w, err
}

func (s *AssetStore) AbortWatcherTrigger(taskID, watcherID int64) error {
	_, err := s.db.Exec(`UPDATE task_watchers SET status='active', trigger_payload=NULL, updated_at=now()
WHERE task_id=$1 AND id=$2 AND status='triggering' AND triggered_at IS NULL`, taskID, watcherID)
	return err
}
