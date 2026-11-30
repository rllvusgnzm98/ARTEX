package db

import (
	"encoding/json"
	"testing"
	"time"
)

func TestPolicyChangeRequestLifecycle(t *testing.T) {
	db, as, _ := testSetup(t)
	defer db.Close()
	taskID := time.Now().UnixNano()
	rec, err := as.CreatePolicyChangeRequest(taskID, "agent", "max_target 打满，申请扩额", json.RawMessage(`{"max_target_intents":24}`), json.RawMessage(`{"max_target_intents":24}`))
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if rec.Status != "pending" {
		t.Fatalf("status=%s", rec.Status)
	}
	// pending list contains it, decided list (all=false) too
	pend, _ := as.ListPolicyChangeRequests(taskID, false)
	if len(pend) == 0 {
		t.Fatal("pending list empty")
	}
	// decide approve
	done, err := as.DecidePolicyChangeRequest(rec.ID, "approved", "operator", nil)
	if err != nil {
		t.Fatalf("decide: %v", err)
	}
	if done.Status != "approved" {
		t.Fatalf("status=%s", done.Status)
	}
	// conflict decide rejected
	if _, err := as.DecidePolicyChangeRequest(rec.ID, "rejected", "operator", nil); err == nil {
		t.Fatal("conflict decide should fail")
	}
	// idempotent same-status repeat
	if _, err := as.DecidePolicyChangeRequest(rec.ID, "approved", "operator", nil); err != nil {
		t.Fatalf("idempotent decide: %v", err)
	}
	// custom decided_value retained
	rec2, _ := as.CreatePolicyChangeRequest(taskID, "agent", "r2", json.RawMessage(`{"max_target_intents":24}`), nil)
	c, err := as.DecidePolicyChangeRequest(rec2.ID, "custom", "operator", json.RawMessage(`{"max_target_intents":30}`))
	if err != nil {
		t.Fatalf("custom: %v", err)
	}
	if string(c.DecidedValue) != `{"max_target_intents":30}` {
		t.Fatalf("decided_value=%s", c.DecidedValue)
	}
}
