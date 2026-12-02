package db

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
)

type schemaExecFunc func(context.Context, string, ...any) (sql.Result, error)

func (f schemaExecFunc) ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error) {
	return f(ctx, query, args...)
}

func TestApplySchemaRetriesOnlyDeadlocks(t *testing.T) {
	deadlockAttempts := 0
	delays := []time.Duration{}
	err := applySchemaWithRetry(t.Context(), schemaExecFunc(func(context.Context, string, ...any) (sql.Result, error) {
		deadlockAttempts++
		if deadlockAttempts < 3 {
			return nil, &pgconn.PgError{Code: "40P01", Message: "deadlock detected"}
		}
		return nil, nil
	}), func(delay time.Duration) {
		delays = append(delays, delay)
	})
	if err != nil {
		t.Fatal(err)
	}
	if deadlockAttempts != 3 {
		t.Fatalf("schema attempts=%d, want 3", deadlockAttempts)
	}
	if len(delays) != 2 || delays[0] != schemaDeadlockRetryDelays[0] || delays[1] != schemaDeadlockRetryDelays[1] {
		t.Fatalf("schema retry delays=%v", delays)
	}

	nonRetryable := errors.New("permission denied")
	nonRetryableAttempts := 0
	err = applySchemaWithRetry(t.Context(), schemaExecFunc(func(context.Context, string, ...any) (sql.Result, error) {
		nonRetryableAttempts++
		return nil, nonRetryable
	}), func(time.Duration) {
		t.Fatal("non-deadlock error must not be retried")
	})
	if !errors.Is(err, nonRetryable) || nonRetryableAttempts != 1 {
		t.Fatalf("non-retryable result: attempts=%d err=%v", nonRetryableAttempts, err)
	}
}

// testDSN returns the configured DSN, skipping the test when neither the env var
// nor a config file supplies one (DSN no longer has a built-in default).
func testDSN(t *testing.T) string {
	t.Helper()
	dsn, _, err := DSN()
	if err != nil {
		t.Skipf("no database config (%v) — skipping", err)
	}
	return dsn
}

func TestGoalStateConstraintMigration(t *testing.T) {
	legacy := strings.ReplaceAll(schemaSQL, "'open','met','abandoned','blocked','partial'", "'open','met','abandoned'")
	if legacy == schemaSQL {
		t.Fatal("could not construct the legacy goal constraint")
	}
	d, err := sql.Open("pgx", testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	for _, tc := range []struct{ name, initialSchema string }{{"fresh", schemaSQL}, {"legacy", legacy}} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			tx, err := d.BeginTx(ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback()
			exec := func(query string, args ...any) {
				t.Helper()
				if _, err := tx.ExecContext(ctx, query, args...); err != nil {
					t.Fatal(err)
				}
			}
			exec(`CREATE SCHEMA goal_state_migration_test; SET LOCAL search_path TO goal_state_migration_test`)
			exec(tc.initialSchema)
			var expID int64
			if err := tx.QueryRowContext(ctx, `INSERT INTO explorations(goal) VALUES ('migration test') RETURNING id`).Scan(&expID); err != nil {
				t.Fatal(err)
			}
			insert := `INSERT INTO exploration_nodes(exploration_id, kind, state) VALUES ($1,$2,$3)`
			reject := func(kind, state string) {
				t.Helper()
				exec("SAVEPOINT check_state")
				_, err := tx.ExecContext(ctx, insert, expID, kind, state)
				var pgErr *pgconn.PgError
				if !errors.As(err, &pgErr) || pgErr.Code != "23514" || pgErr.ConstraintName != "ck_node_state" {
					t.Fatalf("%s/%s: expected ck_node_state violation, got %v", kind, state, err)
				}
				exec("ROLLBACK TO SAVEPOINT check_state")
				exec("RELEASE SAVEPOINT check_state")
			}
			if tc.name == "legacy" {
				for _, state := range []string{"open", "met", "abandoned"} {
					exec(insert, expID, "goal", state)
				}
				reject("goal", "blocked")
				reject("goal", "partial")
				exec(schemaSQL)
			}
			exec(insert, expID, "goal", "blocked")
			exec(insert, expID, "goal", "partial")
			exec(insert, expID, "intent", "blocked")
			reject("intent", "partial")
			reject("goal", "dismissed")
			constraintOID := func() int64 {
				t.Helper()
				var oid int64
				if err := tx.QueryRowContext(ctx, `SELECT oid::bigint FROM pg_constraint
WHERE conrelid='exploration_nodes'::regclass AND conname='ck_node_state'`).Scan(&oid); err != nil {
					t.Fatal(err)
				}
				return oid
			}
			before := constraintOID()
			exec(schemaSQL)
			if after := constraintOID(); after != before {
				t.Fatalf("schema reapply replaced goal state constraint: oid %d -> %d", before, after)
			}
		})
	}
}

// TestOpenSeed opens the live dev PG, applies schema, seeds, and verifies the
// builtin agents + their variable catalog exist. Skips if PG is unreachable.
func TestOpenSeed(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()

	wantAgents := len(builtinAgents)
	var agents int
	if err := d.QueryRow(`SELECT count(*) FROM agents WHERE builtin`).Scan(&agents); err != nil {
		t.Fatal(err)
	}
	if agents != wantAgents {
		t.Fatalf("want %d builtin agents, got %d", wantAgents, agents)
	}

	// planner should have at least its seeded catalog vars
	wantPlannerVars := 0
	for _, a := range builtinAgents {
		if a.key == "planner" {
			wantPlannerVars = len(a.vars)
			break
		}
	}
	var plannerVars int
	if err := d.QueryRow(`
SELECT count(*) FROM agent_prompt_vars v
JOIN agents a ON a.id = v.agent_id
WHERE a.key = 'planner'`).Scan(&plannerVars); err != nil {
		t.Fatal(err)
	}
	if plannerVars < wantPlannerVars {
		t.Fatalf("want at least %d planner vars, got %d", wantPlannerVars, plannerVars)
	}

	// re-open must be idempotent (no duplicate agents)
	d2, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d2.Close()
	if err := d2.QueryRow(`SELECT count(*) FROM agents WHERE builtin`).Scan(&agents); err != nil {
		t.Fatal(err)
	}
	if agents != wantAgents {
		t.Fatalf("after re-open want %d agents, got %d", wantAgents, agents)
	}
}
