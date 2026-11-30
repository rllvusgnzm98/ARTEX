package db

import (
	"encoding/json"
	"fmt"
	"time"
)

// PolicyChangeRequest is one AI-proposed RoE change awaiting operator decision.
type PolicyChangeRequest struct {
	ID           int64           `json:"id"`
	TaskID       int64           `json:"task_id"`
	Requester    string          `json:"requester"`
	Reason       string          `json:"reason"`
	Proposed     json.RawMessage `json:"proposed"`
	Recommended  json.RawMessage `json:"recommended"`
	Status       string          `json:"status"`
	DecidedValue json.RawMessage `json:"decided_value,omitempty"`
	DecidedBy    string          `json:"decided_by,omitempty"`
	CreatedAt    time.Time       `json:"created_at"`
	DecidedAt    *time.Time      `json:"decided_at,omitempty"`
}

// decided_value is NULL until decision; scanning NULL straight into
// json.RawMessage blows up, so normalize it at the SELECT layer.
const policyRequestCols = `id,task_id,requester,reason,proposed,recommended,status,COALESCE(decided_value,'null'::jsonb),COALESCE(decided_by,''),created_at,decided_at`

func scanPolicyChangeRequest(row interface{ Scan(...any) error }) (*PolicyChangeRequest, error) {
	var r PolicyChangeRequest
	if err := row.Scan(&r.ID, &r.TaskID, &r.Requester, &r.Reason, &r.Proposed, &r.Recommended, &r.Status, &r.DecidedValue, &r.DecidedBy, &r.CreatedAt, &r.DecidedAt); err != nil {
		return nil, err
	}
	return &r, nil
}

// CreatePolicyChangeRequest inserts a pending request. Proposed must be a JSON
// object (policy_overrides patch); recommended is display-only.
func (d *DB) CreatePolicyChangeRequest(taskID int64, requester, reason string, proposed, recommended json.RawMessage) (*PolicyChangeRequest, error) {
	if len(proposed) == 0 {
		proposed = json.RawMessage(`{}`)
	}
	if len(recommended) == 0 {
		recommended = json.RawMessage(`{}`)
	}
	if requester == "" {
		requester = "planner"
	}
	return scanPolicyChangeRequest(d.QueryRow(`INSERT INTO policy_change_requests(task_id,requester,reason,proposed,recommended)
VALUES($1,$2,$3,$4,$5) RETURNING `+policyRequestCols, taskID, requester, reason, proposed, recommended))
}

func (d *DB) GetPolicyChangeRequest(id int64) (*PolicyChangeRequest, error) {
	return scanPolicyChangeRequest(d.QueryRow(`SELECT `+policyRequestCols+` FROM policy_change_requests WHERE id=$1`, id))
}

// DecidePolicyChangeRequest marks the row decided once; repeat calls with the
// same status are idempotent, conflicting ones return a conflict error.
func (d *DB) DecidePolicyChangeRequest(id int64, status, decidedBy string, decidedValue json.RawMessage) (*PolicyChangeRequest, error) {
	r, err := d.GetPolicyChangeRequest(id)
	if err != nil {
		return nil, err
	}
	if r.Status != "pending" {
		if r.Status == status {
			return r, nil
		}
		return nil, fmt.Errorf("条目已处置(status=%s),冲突决定不予受理", r.Status)
	}
	if len(decidedValue) == 0 {
		decidedValue = r.Proposed
	}
	return scanPolicyChangeRequest(d.QueryRow(`UPDATE policy_change_requests
SET status=$2, decided_value=$3, decided_by=$4, decided_at=now() WHERE id=$1
RETURNING `+policyRequestCols, id, status, decidedValue, decidedBy))
}

func (d *DB) ListPolicyChangeRequests(taskID int64, includeDecided bool) ([]*PolicyChangeRequest, error) {
	q := `SELECT ` + policyRequestCols + ` FROM policy_change_requests WHERE task_id=$1`
	if !includeDecided {
		q += ` AND status='pending'`
	}
	q += ` ORDER BY id DESC`
	rows, err := d.Query(q, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*PolicyChangeRequest
	for rows.Next() {
		r, err := scanPolicyChangeRequest(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}
