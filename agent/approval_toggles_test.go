package agent

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestPolicyChangeRequestAutoApprovesWhenDisabled(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skipf("no database config: %v", err)
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable: %v", err)
	}
	defer pg.Close()

	off := false
	task, err := pg.CreateTaskWithOptions("policy approval off", "auto apply", db.TaskCreateOptions{
		EngagementProfile:     db.ProfileGeneric,
		PolicyApprovalEnabled: &off,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer pg.DeleteTask(task.ID)

	emitted := 0
	ts := &ToolSet{
		ts:     pg.Exploration(task.ExplorationID),
		as:     pg.Assets(),
		taskID: task.ID,
		emitSys: func(taskID int64, worker, kind, summary, detail string) {
			emitted++
		},
	}
	tool := ts.policyChangeRequest()
	res, err := tool.Call(context.Background(), json.RawMessage(`{"proposed":{"max_target_intents":42},"reason":"unattended lab"}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.IsError {
		t.Fatalf("unexpected tool error: %+v", res.Content)
	}
	if emitted != 0 {
		t.Fatalf("expected 0 emitted policy_request cards, got %d", emitted)
	}
	reqs, err := pg.Assets().ListPolicyChangeRequests(task.ID, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(reqs) != 0 {
		t.Fatalf("expected 0 policy_change_requests rows, got %d", len(reqs))
	}
	pol, err := pg.TaskPolicy(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if pol.MaxTargetIntents != 42 {
		t.Fatalf("expected MaxTargetIntents=42 after auto-approval, got %d", pol.MaxTargetIntents)
	}
}
