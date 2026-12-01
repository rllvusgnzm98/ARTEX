package db

import (
	"encoding/json"
	"testing"
)

func TestTaskWatcherNullTriggerPayload(t *testing.T) {
	d, store, _ := testSetup(t)
	defer d.Close()

	const taskID = int64(987654321)
	d.Exec(`DELETE FROM task_watchers WHERE task_id=$1`, taskID)
	defer d.Exec(`DELETE FROM task_watchers WHERE task_id=$1`, taskID)

	w, err := store.UpsertTaskWatcher(taskID, "null-payload", "null payload", json.RawMessage(`["10.0.0.1:22"]`), nil, nil, 60, 0, nil)
	if err != nil {
		t.Fatalf("upsert: %v", err)
	}
	if w.TriggerPayload != nil {
		t.Fatalf("new watcher trigger_payload = %s, want nil", w.TriggerPayload)
	}

	list, err := store.ListTaskWatchers(taskID)
	if err != nil {
		t.Fatalf("list with NULL trigger_payload: %v", err)
	}
	if len(list) != 1 || list[0].TriggerPayload != nil {
		t.Fatalf("list = %+v, want one watcher with nil trigger_payload", list)
	}
	if out, err := json.Marshal(list[0]); err != nil {
		t.Fatalf("marshal: %v", err)
	} else if json.Valid(out) == false {
		t.Fatalf("invalid json: %s", out)
	}

	if _, ok, err := store.BeginWatcherTrigger(taskID, w.ID, json.RawMessage(`{"hit":true}`)); err != nil || !ok {
		t.Fatalf("begin trigger: ok=%v err=%v", ok, err)
	}
	if err := store.AbortWatcherTrigger(taskID, w.ID); err != nil {
		t.Fatalf("abort trigger: %v", err)
	}
	got, err := store.GetTaskWatcher(taskID, w.ID)
	if err != nil {
		t.Fatalf("get after abort: %v", err)
	}
	if got.TriggerPayload != nil {
		t.Fatalf("trigger_payload after abort = %s, want nil", got.TriggerPayload)
	}

	if _, ok, err := store.BeginWatcherTrigger(taskID, w.ID, json.RawMessage(`{"hit":true}`)); err != nil || !ok {
		t.Fatalf("second begin trigger: ok=%v err=%v", ok, err)
	}
	got, err = store.GetTaskWatcher(taskID, w.ID)
	if err != nil {
		t.Fatalf("get after trigger: %v", err)
	}
	var payload map[string]any
	if err := json.Unmarshal(got.TriggerPayload, &payload); err != nil || payload["hit"] != true {
		t.Fatalf("trigger_payload = %s err=%v, want {\"hit\":true}", got.TriggerPayload, err)
	}
}
