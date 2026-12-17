package db

import (
	"context"
	"testing"
)

// The reporter is told to write the report for a finding id. The panel shows the
// findings row id while the write was keyed by exploration node id, and a miss
// returned nil: the report was dropped with no error, so the finding stayed
// undocumented and nobody saw a failure.
func TestFindingReportAcceptsRowIDAsWellAsNodeID(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()

	task, err := d.CreateTask("finding report id", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)

	store := d.Exploration(task.ExplorationID)
	nodeID, err := store.AddNode(KindFinding, map[string]any{"summary": "report by row id"}, 0, "confirmed", "test", nil)
	if err != nil {
		t.Fatal(err)
	}
	rowID, err := d.AddFinding(task.ID, nodeID, "IDOR", "report by row id", "low", "summary", "evidence", "test", nil)
	if err != nil {
		t.Fatal(err)
	}

	// Guard against leftovers from earlier runs in a shared test database: the
	// scenario only means something if no finding is already keyed by this node id.
	var clashes int
	if err := d.QueryRow("SELECT count(*) FROM findings WHERE node_id=$1", rowID).Scan(&clashes); err != nil {
		t.Fatal(err)
	}
	if clashes != 0 {
		t.Skipf("finding row id %d is already a node id in this database", rowID)
	}

	// Write with the row id: what the operator sees in the panel.
	n, err := d.SetFindingReportVersionByNodeID(context.Background(), rowID, "# report written with the row id", nil)
	if err != nil {
		t.Fatalf("write rejected: %v", err)
	}
	if n != 1 {
		t.Fatalf("report matched %d rows, want 1 (it was dropped silently)", n)
	}
	var report string
	if err := d.QueryRow("SELECT report FROM findings WHERE id=$1", rowID).Scan(&report); err != nil {
		t.Fatal(err)
	}
	if report != "# report written with the row id" {
		t.Fatalf("report = %q, want row id report", report)
	}

	// The node id must keep working, and an unknown id must be an error.
	if _, err := d.SetFindingReportByNodeID(nodeID, "# by node id"); err != nil {
		t.Fatalf("node id write failed: %v", err)
	}
	if _, err := d.SetFindingReportVersionByNodeID(context.Background(), 999999999, "# nowhere", nil); err == nil {
		t.Fatal("unknown id must fail instead of silently doing nothing")
	}
}
