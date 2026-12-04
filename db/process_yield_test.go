package db

import (
	"fmt"
	"testing"
)

func TestProcessYieldObservedAssetConfidence(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	ctx := t.Context()
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	var expID int64
	if err := tx.QueryRowContext(ctx, `INSERT INTO explorations(goal) VALUES ('process yield test') RETURNING id`).Scan(&expID); err != nil {
		t.Fatal(err)
	}
	for _, confidence := range []string{"observed", "Observed", "observed (unverified)"} {
		var assetID, factID int64
		if err := tx.QueryRowContext(ctx, `INSERT INTO assets(type) VALUES ('ip') RETURNING id`).Scan(&assetID); err != nil {
			t.Fatal(err)
		}
		if err := tx.QueryRowContext(ctx, `
INSERT INTO exploration_nodes(exploration_id, kind, state, payload)
VALUES ($1, 'fact', 'confirmed', jsonb_build_object('confidence', $2::text)) RETURNING id`,
			expID, confidence).Scan(&factID); err != nil {
			t.Fatal(err)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO exploration_anchors(node_id, asset_id) VALUES ($1, $2)`, factID, assetID); err != nil {
			t.Fatal(err)
		}
	}
	var touched int
	if err := tx.QueryRowContext(ctx, processAssetsSQL, expID, 0).Scan(&touched); err != nil {
		t.Fatal(err)
	}
	if touched != 2 {
		t.Fatalf("touched assets = %d, want 2 (observed and Observed only)", touched)
	}
}

func TestProcessYieldFixtureOrdering(t *testing.T) {
	// These synthetic rows reproduce the shapes, not measurements of the real runs.
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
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
	insertID := func(query string, args ...any) int64 {
		t.Helper()
		var id int64
		if err := tx.QueryRowContext(ctx, query, args...).Scan(&id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	var provenance []int64
	fixture := func(name string, hostCount, services, endpoints, creds, triaged int, rounds int64, raw, unique int, benchmark bool) (ProcessYieldResult, ProcessYieldResult) {
		expID := insertID(`INSERT INTO explorations(goal) VALUES ($1) RETURNING id`, name)
		taskID := insertID(`INSERT INTO tasks(description, goal, exploration_id) VALUES ($1, $1, $2) RETURNING id`, name, expID)
		observed := insertID(`
INSERT INTO exploration_nodes(exploration_id, kind, state, payload)
VALUES ($1, 'fact', 'confirmed', '{"confidence":"observed"}') RETURNING id`, expID)
		var firstAsset int64
		for i := range services + endpoints {
			host := fmt.Sprintf("192.0.2.%d", i%hostCount+1)
			var assetID int64
			if i < services {
				assetID = insertID(`INSERT INTO assets(type, ip, port) VALUES ('service', $1, $2) RETURNING id`, host, 8000+i)
			} else {
				url := fmt.Sprintf("https://user@%s:%d/record/%d", host, 8000+i, i)
				assetID = insertID(`INSERT INTO assets(type, url) VALUES ('endpoint', $1) RETURNING id`, url)
			}
			if i == 0 {
				firstAsset = assetID
			}
			exec(`INSERT INTO exploration_anchors(node_id, asset_id) VALUES ($1, $2)`, observed, assetID)
		}
		exec(`INSERT INTO credentials(task_id, host_asset_id, cred_type, verified)
SELECT $1, $2, 'password', true FROM generate_series(1, $3::integer)`, taskID, firstAsset, creds)
		exec(`INSERT INTO findings(task_id, status)
SELECT $1, CASE WHEN i % 2 = 0 THEN 'fixed' ELSE 'confirmed' END
FROM generate_series(1, $2::integer) AS i`, taskID, triaged)
		if benchmark {
			rows, err := tx.QueryContext(ctx, `SELECT id FROM findings WHERE task_id=$1 ORDER BY id`, taskID)
			if err != nil {
				t.Fatal(err)
			}
			for rows.Next() {
				var id int64
				if err := rows.Scan(&id); err != nil {
					rows.Close()
					t.Fatal(err)
				}
				provenance = append(provenance, id)
			}
			if err := rows.Err(); err != nil {
				t.Fatal(err)
			}
		}
		for i := range raw {
			intent := insertID(`
INSERT INTO exploration_nodes(exploration_id, kind, state, payload)
VALUES ($1, 'intent', 'done', jsonb_build_object('asset_ids', jsonb_build_array($2::bigint),
        'chain_tags', jsonb_build_array('audit'::text), 'route_key', $3::text)) RETURNING id`,
				expID, firstAsset, fmt.Sprintf("route-%d", i%unique))
			negative := insertID(`
INSERT INTO exploration_nodes(exploration_id, kind, state, payload)
VALUES ($1, 'fact', 'confirmed', '{"category":"negative_result","evidence_ids":[1]}') RETURNING id`, expID)
			exec(`INSERT INTO exploration_anchors(node_id, asset_id) VALUES ($1, $2)`, negative, firstAsset)
			exec(`INSERT INTO exploration_edges(exploration_id, src_id, dst_id, rel) VALUES ($1, $2, $3, 'yields')`,
				expID, intent, negative)
		}
		inputs, err := readProcessYieldInputs(ctx, tx, taskID, expID)
		if err != nil {
			t.Fatal(err)
		}
		result := ProcessYield(TaskScoreboardStats{PlanRounds: PlanRoundsSummary{Count: rounds}, ProcessYieldInputs: inputs})
		if inputs.CredentialCounts.Total != creds || inputs.TriagedFindings != triaged ||
			inputs.NegativeDirections != (NegativeDirectionCounts{Raw: raw, Unique: unique}) {
			t.Errorf("%s: incorrect input counts: %+v", name, inputs)
		}
		if inputs.AssetsTouchedConfirmed != hostCount {
			t.Errorf("%s: A=%d, want %d distinct hosts from %d services and %d endpoints", name,
				inputs.AssetsTouchedConfirmed, hostCount, services, endpoints)
		}
		filtered, err := excludeBenchmarkFindings(ctx, tx, taskID, inputs, provenance)
		if err != nil {
			t.Fatal(err)
		}
		wantExcluded := 0
		if benchmark {
			wantExcluded = triaged
		}
		if filtered.ExcludedBenchmarkFindings == nil || *filtered.ExcludedBenchmarkFindings != wantExcluded ||
			filtered.TriagedFindings != triaged-wantExcluded || len(filtered.CredentialCounts.ByType) != len(inputs.CredentialCounts.ByType) ||
			filtered.CredentialCounts.Total != creds || filtered.AssetsTouchedConfirmed != hostCount || filtered.NegativeDirections != inputs.NegativeDirections {
			t.Fatalf("%s: unexpected filtered inputs: %+v", name, filtered)
		}
		after := ProcessYield(TaskScoreboardStats{PlanRounds: PlanRoundsSummary{Count: rounds}, ProcessYieldInputs: filtered})
		t.Logf("%s: A=%d negatives=%+v V=%d->%d progress=%.6f->%.6f", name, inputs.AssetsTouchedConfirmed,
			inputs.NegativeDirections, inputs.TriagedFindings, filtered.TriagedFindings, *result.Progress, *after.Progress)
		return result, after
	}
	benchBefore, benchAfter := fixture("benchmark-shaped", 1, 4, 4, 1, 51, 37, 0, 0, true)
	_, busy := fixture("1613-like", 1, 16, 19, 2, 0, 45, 42, 42, false)
	_, healthy := fixture("1616-like", 3, 11, 12, 16, 11, 37, 24, 15, false)
	_, completed := fixture("253-like", 4, 4, 0, 9, 2, 26, 0, 0, false)
	if *benchBefore.Progress <= *healthy.Progress || *benchAfter.Progress >= *healthy.Progress {
		t.Errorf("benchmark progress %.6f -> %.6f should drop below real pentest %.6f", *benchBefore.Progress, *benchAfter.Progress, *healthy.Progress)
	}
	if *healthy.Progress <= *busy.Progress {
		t.Errorf("1616-like progress %.6f should exceed 1613-like %.6f", *healthy.Progress, *busy.Progress)
	}
	if *completed.Progress <= 0 || *completed.Progress != *completed.Yield {
		t.Errorf("253-like progress %.6f should equal nonzero yield %.6f", *completed.Progress, *completed.Yield)
	}
}

func TestProcessYieldExitSharesAndMissingInputs(t *testing.T) {
	stats := TaskScoreboardStats{
		PlanRounds: PlanRoundsSummary{Count: 2},
		RunBudget: RunBudgetStats{Total: 10, ByExit: map[string]int{
			"call_timeout": 1, "gateway_waf_blocked": 1, "run_budget": 2, "max_turns": 1,
			"timeout": 2, "settlement_llm_outage": 1, "unknown": 2,
		}},
	}
	got := ProcessYield(stats)
	if got.Inputs != nil || got.Yield != nil || got.Progress != nil {
		t.Fatalf("older artifacts should not imply a known zero: %+v", got)
	}
	if *got.ModelSideStallShare != 0.2 || *got.PathExhaustionShare != 0.3 || *got.UnknownExitShare != 0.5 {
		t.Fatalf("incorrect exit classification: %+v", got)
	}
	stats.ProcessYieldInputs = &ProcessYieldInputs{CredentialCounts: CredentialCounts{Total: 4, Verified: 1}}
	stats.RunBudget.ByExit = nil
	got = ProcessYield(stats)
	if *got.Yield != 2 || *got.Progress != *got.Yield || got.ModelSideStallShare != nil ||
		got.PathExhaustionShare != nil || got.UnknownExitShare != nil {
		t.Fatalf("no negatives means progress equals yield; absent exit buckets are unknown: %+v", got)
	}
	stats.PlanRounds.Count = 0
	got = ProcessYield(stats)
	if got.Yield != nil || got.Progress != nil {
		t.Fatalf("zero rounds should leave both scores unknown: %+v", got)
	}
}
