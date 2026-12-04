package db

import "testing"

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
	// These illustrative aggregates pin ordering only. The real values require
	// frozen inputs; V, A, and unique directions were not measured here.
	fixture := func(c, a, v int, r int64, raw, unique int) ProcessYieldResult {
		return ProcessYield(TaskScoreboardStats{
			PlanRounds: PlanRoundsSummary{Count: r},
			ProcessYieldInputs: &ProcessYieldInputs{
				CredentialCounts:       CredentialCounts{Total: c},
				AssetsTouchedConfirmed: a, ResolvedFindings: v,
				NegativeDirections: NegativeDirectionCounts{Raw: raw, Unique: unique},
			},
		})
	}
	busy, healthy := fixture(2, 1, 4, 45, 42, 3), fixture(16, 1, 11, 37, 24, 18)
	if busy.Progress == nil || healthy.Progress == nil || *healthy.Progress <= 10*(*busy.Progress) {
		t.Fatalf("expected healthy-stall fixture to score much higher: %+v vs %+v", busy, healthy)
	}
	t.Logf("1613-like progress=%.6f; 1616-like progress=%.6f", *busy.Progress, *healthy.Progress)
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
