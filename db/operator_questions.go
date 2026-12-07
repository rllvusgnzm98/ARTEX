package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

// OperatorQuestion represents one human-in-the-loop help request raised by a
// worker via ask_operator. Every query is strictly scoped to task_id.
type OperatorQuestion struct {
	ID                 int64      `json:"id"`
	TaskID             int64      `json:"task_id"`
	IntentID           int64      `json:"intent_id"`
	Question           string     `json:"question"`
	AttachmentName     string     `json:"attachment_name,omitempty"`
	AttachmentPath     string     `json:"attachment_path,omitempty"`
	AttachmentSize     int64      `json:"attachment_size,omitempty"`
	TargetDerivedHosts []string   `json:"target_derived_hosts,omitempty"`
	Status             string     `json:"status"`
	Answer             string     `json:"answer,omitempty"`
	AnsweredBy         string     `json:"answered_by,omitempty"`
	CreatedAt          time.Time  `json:"created_at"`
	AnsweredAt         *time.Time `json:"answered_at,omitempty"`
}

const operatorQuestionCols = `id,task_id,intent_id,question,attachment_name,attachment_path,attachment_size,target_derived_hosts,status,answer,answered_by,created_at,answered_at`

func scanOperatorQuestion(row interface{ Scan(...any) error }) (OperatorQuestion, error) {
	var q OperatorQuestion
	var hostsRaw []byte
	var answeredAt sql.NullTime
	err := row.Scan(
		&q.ID, &q.TaskID, &q.IntentID, &q.Question,
		&q.AttachmentName, &q.AttachmentPath, &q.AttachmentSize,
		&hostsRaw, &q.Status, &q.Answer, &q.AnsweredBy,
		&q.CreatedAt, &answeredAt,
	)
	if err != nil {
		return q, err
	}
	if len(hostsRaw) > 0 {
		var hosts []string
		if json.Unmarshal(hostsRaw, &hosts) == nil && len(hosts) > 0 {
			q.TargetDerivedHosts = hosts
		}
	}
	if answeredAt.Valid {
		t := answeredAt.Time
		q.AnsweredAt = &t
	}
	return q, nil
}

// CreateOperatorQuestion inserts a new pending operator question scoped to taskID.
func (d *DB) CreateOperatorQuestion(ctx context.Context, q *OperatorQuestion) (*OperatorQuestion, error) {
	if q == nil {
		return nil, errors.New("operator question is nil")
	}
	if q.TaskID <= 0 || q.IntentID <= 0 {
		return nil, errors.New("task_id and intent_id must be positive")
	}
	question := strings.TrimSpace(q.Question)
	if question == "" {
		return nil, errors.New("question is required")
	}
	hosts := q.TargetDerivedHosts
	if hosts == nil {
		hosts = []string{}
	}
	hostsJSON, err := json.Marshal(hosts)
	if err != nil {
		return nil, err
	}
	row := d.QueryRowContext(ctx, `
INSERT INTO operator_questions(
    task_id, intent_id, question,
    attachment_name, attachment_path, attachment_size,
    target_derived_hosts, status
) VALUES ($1,$2,$3,$4,$5,$6,$7,'pending')
RETURNING `+operatorQuestionCols,
		q.TaskID, q.IntentID, question,
		strings.TrimSpace(q.AttachmentName), strings.TrimSpace(q.AttachmentPath), q.AttachmentSize,
		string(jsonbClean(hostsJSON)),
	)
	out, err := scanOperatorQuestion(row)
	if err != nil {
		return nil, err
	}
	return &out, nil
}

// GetOperatorQuestion loads one question strictly scoped to taskID.
// Returns (nil, nil) if not found or if the row belongs to a different task.
func (d *DB) GetOperatorQuestion(ctx context.Context, taskID, id int64) (*OperatorQuestion, error) {
	if taskID <= 0 || id <= 0 {
		return nil, nil
	}
	row := d.QueryRowContext(ctx,
		`SELECT `+operatorQuestionCols+` FROM operator_questions WHERE id=$1 AND task_id=$2`,
		id, taskID,
	)
	out, err := scanOperatorQuestion(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &out, nil
}

// ListOperatorQuestions lists all operator questions for taskID, pending first then newest first.
func (d *DB) ListOperatorQuestions(ctx context.Context, taskID int64) ([]OperatorQuestion, error) {
	if taskID <= 0 {
		return []OperatorQuestion{}, nil
	}
	rows, err := d.QueryContext(ctx, `
SELECT `+operatorQuestionCols+`
FROM operator_questions
WHERE task_id=$1
ORDER BY (status = 'pending') DESC, created_at DESC, id DESC`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []OperatorQuestion{}
	for rows.Next() {
		q, err := scanOperatorQuestion(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, q)
	}
	return out, rows.Err()
}

// AnswerOperatorQuestion transitions a pending question for taskID to answered.
// Returns (nil, nil) when the row does not exist for taskID or is no longer pending.
func (d *DB) AnswerOperatorQuestion(ctx context.Context, taskID, id int64, answer, answeredBy string) (*OperatorQuestion, error) {
	if taskID <= 0 || id <= 0 {
		return nil, nil
	}
	row := d.QueryRowContext(ctx, `
UPDATE operator_questions
SET status='answered', answer=$3, answered_by=$4, answered_at=now()
WHERE id=$1 AND task_id=$2 AND status='pending'
RETURNING `+operatorQuestionCols,
		id, taskID, strings.TrimSpace(answer), strings.TrimSpace(answeredBy),
	)
	out, err := scanOperatorQuestion(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &out, nil
}

// MarkIntentOperatorQuestionsAnswered marks any pending questions for (taskID, intentID)
// as answered — called when the operator replies directly via the intent chat box.
func (d *DB) MarkIntentOperatorQuestionsAnswered(ctx context.Context, taskID, intentID int64, answer, answeredBy string) (int64, error) {
	if taskID <= 0 || intentID <= 0 {
		return 0, nil
	}
	res, err := d.ExecContext(ctx, `
UPDATE operator_questions
SET status='answered', answer=$3, answered_by=$4, answered_at=now()
WHERE task_id=$1 AND intent_id=$2 AND status='pending'`,
		taskID, intentID, strings.TrimSpace(answer), strings.TrimSpace(answeredBy),
	)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return n, nil
}

// DismissOperatorQuestion marks a pending question for taskID as dismissed.
// Returns (nil, nil) if not found or no longer pending.
func (d *DB) DismissOperatorQuestion(ctx context.Context, taskID, id int64, dismissedBy string) (*OperatorQuestion, error) {
	if taskID <= 0 || id <= 0 {
		return nil, nil
	}
	row := d.QueryRowContext(ctx, `
UPDATE operator_questions
SET status='dismissed', answered_by=$3, answered_at=now()
WHERE id=$1 AND task_id=$2 AND status='pending'
RETURNING `+operatorQuestionCols,
		id, taskID, strings.TrimSpace(dismissedBy),
	)
	out, err := scanOperatorQuestion(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &out, nil
}

// CountPendingOperatorQuestions counts pending questions for a task.
func (d *DB) CountPendingOperatorQuestions(ctx context.Context, taskID int64) (int, error) {
	if taskID <= 0 {
		return 0, nil
	}
	var n int
	err := d.QueryRowContext(ctx,
		`SELECT count(*) FROM operator_questions WHERE task_id=$1 AND status='pending'`,
		taskID,
	).Scan(&n)
	return n, err
}
