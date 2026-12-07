package server

import (
	"context"
	"database/sql"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
)

func TestPauseShiftsTaskDeadlineOnResume(t *testing.T) {
	s, _, _ := trafficEvidenceServer(t)
	m := s.m
	pg := s.m.pg

	task, err := m.CreateTask("pause deadline test", "verify the deadline is frozen while paused", nil, 3600, 0)
	if err != nil {
		t.Fatal(err)
	}
	id, err := strconv.ParseInt(task.ID, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(id) })

	if _, err := m.StampTaskFirstRun(task.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := pg.Exec(`UPDATE tasks SET status='running' WHERE id=$1`, id); err != nil {
		t.Fatal(err)
	}
	var before time.Time
	if err := pg.QueryRow(`SELECT deadline_at FROM tasks WHERE id=$1`, id).Scan(&before); err != nil {
		t.Fatal(err)
	}

	if err := m.ApplyTaskPause(task.ID); err != nil {
		t.Fatal(err)
	}
	var pausedAt sql.NullTime
	if err := pg.QueryRow(`SELECT paused_at FROM tasks WHERE id=$1`, id).Scan(&pausedAt); err != nil {
		t.Fatal(err)
	}
	if !pausedAt.Valid || pausedAt.Time.After(time.Now()) {
		t.Fatalf("pause should stamp paused_at at the current time, got %v", pausedAt.Time)
	}

	const paused = 1100 * time.Millisecond
	time.Sleep(paused)

	if err := m.ApplyTaskAdmission(task.ID, "running", "running", false, "resume", false); err != nil {
		t.Fatal(err)
	}

	var after time.Time
	var cleared sql.NullTime
	if err := pg.QueryRow(`SELECT deadline_at, paused_at FROM tasks WHERE id=$1`, id).Scan(&after, &cleared); err != nil {
		t.Fatal(err)
	}
	if shifted := after.Sub(before); shifted < paused-100*time.Millisecond {
		t.Fatalf("resume should credit the paused interval onto the deadline, got shift=%v (paused=%v)", shifted, paused)
	}
	if cleared.Valid {
		t.Fatalf("admission should clear paused_at, got %v", cleared.Time)
	}
	if got := task.lifecycleSnapshot().DeadlineAt; got != after.Unix() {
		t.Fatalf("live handle deadline = %d, want the shifted %d", got, after.Unix())
	}
}

func pausedPastDeadlineTask(t *testing.T, s *Server) (*Task, int64) {
	t.Helper()
	m, pg := s.m, s.m.pg
	task, err := m.CreateTask("paused past deadline", "verify a paused task never times out", nil, 600, 0)
	if err != nil {
		t.Fatal(err)
	}
	id, err := strconv.ParseInt(task.ID, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(id) })
	if _, err := m.StampTaskFirstRun(task.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := pg.Exec(`UPDATE tasks SET status='running' WHERE id=$1`, id); err != nil {
		t.Fatal(err)
	}
	task.updateLifecycle(func(state *taskLifecycleState) { state.Status = "running" })
	if err := m.ApplyTaskPause(task.ID); err != nil {
		t.Fatal(err)
	}
	var past time.Time
	if err := pg.QueryRow(`UPDATE tasks SET deadline_at=now()-interval '1 minute' WHERE id=$1 RETURNING deadline_at`, id).Scan(&past); err != nil {
		t.Fatal(err)
	}
	task.updateLifecycle(func(state *taskLifecycleState) { state.DeadlineAt = past.Unix() })
	return task, id
}

func countPlannerResolves(s *Server) *atomic.Int32 {
	var n atomic.Int32
	s.engine.SetAuthoritativeAgentResolver(func(*Task) (*agent.Planner, *agent.Worker) {
		n.Add(1)
		return nil, nil
	})
	return &n
}

func taskDBStatus(t *testing.T, s *Server, id int64) string {
	t.Helper()
	var status string
	if err := s.m.pg.QueryRow(`SELECT status FROM tasks WHERE id=$1`, id).Scan(&status); err != nil {
		t.Fatal(err)
	}
	return status
}

func TestDeadlineCoordinatorDoesNotSettlePausedTask(t *testing.T) {
	s, _, _ := trafficEvidenceServer(t)
	task, id := pausedPastDeadlineTask(t, s)
	resolves := countPlannerResolves(s)

	ctx, cancel := context.WithTimeout(context.Background(), 2500*time.Millisecond)
	defer cancel()
	s.engine.deadlineCoordinator(ctx, task)

	if s.engine.isSettling(task.ID) {
		t.Fatal("paused task entered the settle sequence")
	}
	if n := resolves.Load(); n != 0 {
		t.Fatalf("paused task ran a final planner round (planner resolved %d times)", n)
	}
	if status := taskDBStatus(t, s, id); isTerminalStatus(status) {
		t.Fatalf("paused task settled to %q", status)
	}
}

func TestRestoredPausedTaskPastDeadlineIsNotSettled(t *testing.T) {
	s, _, _ := trafficEvidenceServer(t)
	task, id := pausedPastDeadlineTask(t, s)
	countPlannerResolves(s)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s.ctx = ctx
	s.restoreTaskRuntimes()
	stopAll := func() {
		cancel()
		for _, task := range s.m.List() {
			s.engine.StopTask(task.ID)
		}
	}
	t.Cleanup(stopAll)

	restored, ok := s.m.Task(task.ID)
	if !ok || !restored.lifecycleSnapshot().Paused {
		t.Fatal("task was not restored paused")
	}
	time.Sleep(2500 * time.Millisecond)
	if s.engine.isSettling(task.ID) {
		t.Fatal("restored paused task entered the settle sequence")
	}
	stopAll()
	if status := taskDBStatus(t, s, id); isTerminalStatus(status) {
		t.Fatalf("restored paused task settled to %q", status)
	}
}
