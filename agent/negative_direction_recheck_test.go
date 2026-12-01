package agent

import (
	"context"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// addPriorIntent writes an existing intent on a direction (anchors + routing key)
// the way addOneIntentCtx would persist it, so DirectionNegativeRecheck sees it.
func addPriorIntent(t *testing.T, store *db.ExplorationStore, summary string, anchors []int64, tags []string, routeKey, routeLayer string) int64 {
	t.Helper()
	payload := map[string]any{"summary": summary, "execution_mode": "target"}
	if len(anchors) > 0 {
		payload["asset_ids"] = anchors
	}
	if len(tags) > 0 {
		payload["chain_tags"] = tags
	}
	if routeKey != "" {
		payload["route_key"] = routeKey
	}
	if routeLayer != "" {
		payload["route_layer"] = routeLayer
	}
	id, err := store.AddIntentCtx(context.Background(), payload, 5, anchors, "planner")
	if err != nil {
		t.Fatalf("add prior intent: %v", err)
	}
	return id
}

// addNegativeFact writes a negative_result fact yielded by intentID.
func addNegativeFact(t *testing.T, store *db.ExplorationStore, intentID int64, anchors []int64, confidence, evidence string) {
	t.Helper()
	payload := map[string]any{
		"summary":  "ruled out this direction",
		"category": "negative_result",
	}
	if confidence != "" {
		payload["confidence"] = confidence
	}
	if evidence != "" {
		payload["evidence"] = evidence
	}
	if _, err := store.AddFactCtx(context.Background(), payload, "worker", anchors, intentID); err != nil {
		t.Fatalf("add negative fact: %v", err)
	}
}

func mkAsset(t *testing.T, d *db.DB, domain string) int64 {
	t.Helper()
	id, err := d.Assets().UpsertRootDomain(db.UpsertRootDomainReq{Domain: domain})
	if err != nil {
		t.Fatalf("upsert asset %s: %v", domain, err)
	}
	return id
}

func newIntent(summary string, anchors []int64, tags []string) intentItem {
	it := intentItem{Summary: summary, ExecutionMode: "target", ChainTags: tags}
	for _, a := range anchors {
		it.AssetIDs = append(it.AssetIDs, mustJSON(a))
	}
	return it
}

func TestNegativeDirectionRecheckNoNegativeAllowed(t *testing.T) {
	d, store := retentionStore(t)
	ts := NewToolSet(store, "planner")
	a := mkAsset(t, d, "nonneg.example.test")
	// A prior intent on the same direction but with NO negative result: not blocked.
	addPriorIntent(t, store, "prior probe", []int64{a}, []string{"web"}, "", "")
	if _, err := ts.addOneIntentCtx(context.Background(), newIntent("probe again", []int64{a}, []string{"web"})); err != nil {
		t.Fatalf("direction with no negative must be allowed, got %v", err)
	}
}

func TestNegativeDirectionRecheckFirstRecheckAllowed(t *testing.T) {
	d, store := retentionStore(t)
	ts := NewToolSet(store, "planner")
	a := mkAsset(t, d, "firstrecheck.example.test")
	prior := addPriorIntent(t, store, "prior probe", []int64{a}, []string{"web"}, "", "")
	addNegativeFact(t, store, prior, []int64{a}, "observed", "HTTP 403 on all payload variants")
	// One qualifying negative + one prior intent -> this is the first recheck, allowed.
	if _, err := ts.addOneIntentCtx(context.Background(), newIntent("recheck with encoding", []int64{a}, []string{"web"})); err != nil {
		t.Fatalf("first recheck must be allowed, got %v", err)
	}
}

func TestNegativeDirectionRecheckSecondRecheckRejected(t *testing.T) {
	d, store := retentionStore(t)
	ts := NewToolSet(store, "planner")
	a := mkAsset(t, d, "secondrecheck.example.test")
	prior := addPriorIntent(t, store, "prior probe", []int64{a}, []string{"web"}, "", "")
	addNegativeFact(t, store, prior, []int64{a}, "observed", "HTTP 403 on all payload variants")
	addPriorIntent(t, store, "recheck 1", []int64{a}, []string{"web"}, "", "") // the one allowed recheck
	_, err := ts.addOneIntentCtx(context.Background(), newIntent("recheck 2", []int64{a}, []string{"web"}))
	if err == nil || !strings.Contains(err.Error(), "同一否定方向至多复核一次") {
		t.Fatalf("second recheck on ruled-out direction must be rejected, got %v", err)
	}
}

func TestNegativeDirectionRecheckInferredDoesNotCount(t *testing.T) {
	d, store := retentionStore(t)
	ts := NewToolSet(store, "planner")
	a := mkAsset(t, d, "inferred.example.test")
	p1 := addPriorIntent(t, store, "prior probe", []int64{a}, []string{"web"}, "", "")
	addNegativeFact(t, store, p1, []int64{a}, "inferred", "guessed from one 403") // inferred: does not qualify
	p2 := addPriorIntent(t, store, "recheck 1", []int64{a}, []string{"web"}, "", "")
	addNegativeFact(t, store, p2, []int64{a}, "observed", "") // no evidence: does not qualify
	if _, err := ts.addOneIntentCtx(context.Background(), newIntent("probe 3", []int64{a}, []string{"web"})); err != nil {
		t.Fatalf("inferred/no-evidence negatives must not block, got %v", err)
	}
}

func TestNegativeDirectionRecheckNonTargetFacingAllowed(t *testing.T) {
	d, store := retentionStore(t)
	ts := NewToolSet(store, "planner")
	a := mkAsset(t, d, "nontarget.example.test")
	prior := addPriorIntent(t, store, "prior probe", []int64{a}, []string{"web"}, "", "")
	addNegativeFact(t, store, prior, []int64{a}, "observed", "HTTP 403 on all payload variants")
	addPriorIntent(t, store, "recheck 1", []int64{a}, []string{"web"}, "", "")
	for _, mode := range []string{"offline", "analysis", "cleanup", "recovery"} {
		it := newIntent("re-examine offline", []int64{a}, []string{"web"})
		it.ExecutionMode = mode
		if _, err := ts.addOneIntentCtx(context.Background(), it); err != nil {
			t.Fatalf("non-target-facing mode %s must be allowed, got %v", mode, err)
		}
	}
}

func TestNegativeDirectionRecheckDifferentDirectionNotBlocked(t *testing.T) {
	d, store := retentionStore(t)
	ts := NewToolSet(store, "planner")
	a := mkAsset(t, d, "dir-a.example.test")
	b := mkAsset(t, d, "dir-b.example.test")
	prior := addPriorIntent(t, store, "prior probe", []int64{a}, []string{"web"}, "", "")
	addNegativeFact(t, store, prior, []int64{a}, "observed", "HTTP 403 on all payload variants")
	addPriorIntent(t, store, "recheck 1", []int64{a}, []string{"web"}, "", "")
	// Different anchor -> different direction -> not blocked.
	if _, err := ts.addOneIntentCtx(context.Background(), newIntent("other asset", []int64{b}, []string{"web"})); err != nil {
		t.Fatalf("different anchor must not be blocked, got %v", err)
	}
	// Same anchor, different chain_tags -> different direction -> not blocked.
	if _, err := ts.addOneIntentCtx(context.Background(), newIntent("other surface", []int64{a}, []string{"app"})); err != nil {
		t.Fatalf("different chain_tags must not be blocked, got %v", err)
	}
}

func addPriorIntentMode(t *testing.T, store *db.ExplorationStore, summary, mode string, anchors []int64, tags []string) int64 {
	t.Helper()
	payload := map[string]any{"summary": summary, "execution_mode": mode, "asset_ids": anchors, "chain_tags": tags}
	id, err := store.AddIntentCtx(context.Background(), payload, 5, anchors, "planner")
	if err != nil {
		t.Fatalf("add prior intent: %v", err)
	}
	return id
}

func TestNegativeDirectionRecheckOfflineWorkDoesNotConsumeAllowance(t *testing.T) {
	d, store := retentionStore(t)
	ts := NewToolSet(store, "planner")
	a := mkAsset(t, d, "offline-allowance.example.test")
	prior := addPriorIntent(t, store, "prior probe", []int64{a}, []string{"web"}, "", "")
	addNegativeFact(t, store, prior, []int64{a}, "observed", "HTTP 403 on all payload variants")
	addPriorIntentMode(t, store, "offline review of evidence", "offline", []int64{a}, []string{"web"})
	if _, err := ts.addOneIntentCtx(context.Background(), newIntent("first target recheck", []int64{a}, []string{"web"})); err != nil {
		t.Fatalf("offline review must not consume the target-facing recheck, got %v", err)
	}
}

func TestNegativeDirectionRecheckAssetDiscoveryKeepsHistory(t *testing.T) {
	d, store := retentionStore(t)
	ts := NewToolSet(store, "planner")
	a := mkAsset(t, d, "discovery-a.example.test")
	b := mkAsset(t, d, "discovery-b.example.test")
	prior := addPriorIntent(t, store, "prior probe", []int64{a}, []string{"web"}, "", "")
	addNegativeFact(t, store, prior, []int64{a}, "observed", "HTTP 403 on all payload variants")
	// The worker anchors a newly discovered asset to the original intent.
	if err := store.AnchorCtx(context.Background(), prior, b); err != nil {
		t.Fatalf("anchor discovered asset: %v", err)
	}
	addPriorIntent(t, store, "recheck 1", []int64{a}, []string{"web"}, "", "")
	_, err := ts.addOneIntentCtx(context.Background(), newIntent("recheck 2", []int64{a}, []string{"web"}))
	if err == nil || !strings.Contains(err.Error(), "同一否定方向至多复核一次") {
		t.Fatalf("asset discovery must not reset recheck history, got %v", err)
	}
}

func TestNegativeDirectionRecheckPartialNegativeDoesNotBlockGroup(t *testing.T) {
	d, store := retentionStore(t)
	ts := NewToolSet(store, "planner")
	a := mkAsset(t, d, "group-a.example.test")
	b := mkAsset(t, d, "group-b.example.test")
	group := []int64{a, b}
	p1 := addPriorIntent(t, store, "group probe", group, []string{"web"}, "", "")
	addNegativeFact(t, store, p1, []int64{a}, "observed", "only a was ruled out")
	addPriorIntent(t, store, "group recheck", group, []string{"web"}, "", "")
	if _, err := ts.addOneIntentCtx(context.Background(), newIntent("group probe 3", group, []string{"web"})); err != nil {
		t.Fatalf("negative for one target must not block the whole group, got %v", err)
	}
}
