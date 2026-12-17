package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

type ledgerHarness struct {
	t       *testing.T
	d       *db.DB
	task    *db.Task
	store   *db.ExplorationStore
	planner *ToolSet
	worker  *ToolSet
	goalID  int64
}

func newLedgerHarness(t *testing.T, goalText string, enableFlag bool) *ledgerHarness {
	t.Helper()
	if enableFlag {
		t.Setenv("ARTEX_ENABLE_DIRECTION_LEDGER", "1")
	} else {
		t.Setenv("ARTEX_ENABLE_DIRECTION_LEDGER", "0")
	}
	d, _ := retentionStore(t)
	task, err := d.CreateTask("direction ledger test", goalText, nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	store := d.Exploration(task.ExplorationID)
	if _, err := d.Assets().AddAgentScope(task.ID, "root_domain", "route.test", "test scope", "manual"); err != nil {
		t.Fatalf("AddAgentScope: %v", err)
	}
	goalID, err := store.AddGoalCtx(context.Background(), map[string]any{"summary": goalText}, "planner")
	if err != nil {
		t.Fatal(err)
	}
	planner := NewToolSet(store, "planner")
	planner.taskID = task.ID
	planner.as = d.Assets()
	worker := NewToolSet(store, "worker")
	worker.taskID = task.ID
	worker.as = d.Assets()
	return &ledgerHarness{
		t:       t,
		d:       d,
		task:    task,
		store:   store,
		planner: planner,
		worker:  worker,
		goalID:  goalID,
	}
}

func toolResultText(res actool.Result) string {
	var parts []string
	for _, b := range res.Content {
		if b.Text != "" {
			parts = append(parts, b.Text)
		}
	}
	return strings.Join(parts, "\n")
}

func (h *ledgerHarness) addIntent(summary, assetName, routeKey, routeLayer, question string) int64 {
	h.t.Helper()
	item := map[string]any{
		"summary":     summary,
		"asset_names": []string{assetName},
		"question":    question,
	}
	if DirectionLedgerEnabled() && strings.TrimSpace(routeKey) != "" {
		taskID, _ := h.store.TaskID()
		dir, err := h.store.RegisterDirectionCtx(context.Background(), db.RegisterDirectionInput{
			TaskID:     taskID,
			RouteKey:   routeKey,
			RouteLayer: routeLayer,
			Origin:     db.DirectionOriginRequest,
		})
		if err != nil {
			h.t.Fatalf("RegisterDirectionCtx(%q,%q): %v", routeKey, routeLayer, err)
		}
		item["direction_id"] = dir.ID
	}
	raw, _ := json.Marshal(item)
	res, err := h.planner.addIntent().Call(context.Background(), raw, nil)
	if err != nil || res.IsError {
		h.t.Fatalf("add_intent failed: err=%v res=%+v", err, res)
	}
	txt := toolResultText(res)
	var id int64
	if _, err := fmt.Sscanf(txt, "intent created: %d", &id); err != nil || id <= 0 {
		h.t.Fatalf("failed to parse intent id from %q: %v", txt, err)
	}
	return id
}

func (h *ledgerHarness) newWorkerToolSet() *ToolSet {
	h.t.Helper()
	w := NewToolSet(h.store, "worker")
	w.taskID = h.task.ID
	w.as = h.d.Assets()
	return w
}

func (h *ledgerHarness) observeHTTP(ts *ToolSet, method, rawURL, output string, isErr bool) int64 {
	h.t.Helper()
	toolName := "WebFetch"
	in := map[string]any{"url": rawURL}
	if !strings.EqualFold(strings.TrimSpace(method), "GET") && strings.TrimSpace(method) != "" {
		toolName = "Bash"
		in = map[string]any{"command": fmt.Sprintf("curl -s -X %s %s", strings.ToUpper(strings.TrimSpace(method)), rawURL)}
	}
	obs := ts.ObserveToolExecution(context.Background(), toolName, mustJSON(in), mustJSON(output), isErr)
	if len(obs) == 0 || obs[0].DirectionID <= 0 {
		h.t.Fatalf("observeHTTP(%s %s) produced no direction: %+v", method, rawURL, obs)
	}
	return obs[0].DirectionID
}

func (h *ledgerHarness) addIntentRaw(payload map[string]any) int64 {
	h.t.Helper()
	if _, ok := payload["goal_id"]; !ok {
		payload["goal_id"] = h.goalID
	}
	raw, _ := json.Marshal(payload)
	res, err := h.planner.addIntent().Call(context.Background(), raw, nil)
	if err != nil || res.IsError {
		h.t.Fatalf("add_intent raw failed: err=%v res=%+v", err, res)
	}
	txt := toolResultText(res)
	var id int64
	if _, err := fmt.Sscanf(txt, "intent created: %d", &id); err != nil || id <= 0 {
		h.t.Fatalf("failed to parse intent id from %q: %v", txt, err)
	}
	return id
}

func (h *ledgerHarness) recordFact(item map[string]any) (int64, string, bool) {
	h.t.Helper()
	raw, _ := json.Marshal(item)
	res, err := h.worker.recordFact().Call(context.Background(), raw, nil)
	if err != nil {
		h.t.Fatalf("record_fact call err: %v", err)
	}
	txt := toolResultText(res)
	if res.IsError {
		return 0, txt, true
	}
	var id int64
	if _, err := fmt.Sscanf(txt, "fact recorded: %d", &id); err != nil || id <= 0 {
		h.t.Fatalf("failed to parse fact id from %q: %v", txt, err)
	}
	return id, txt, false
}

func (h *ledgerHarness) reportFinding(payload map[string]any) (string, bool) {
	h.t.Helper()
	raw, _ := json.Marshal(payload)
	res, err := h.worker.addFinding().Call(context.Background(), raw, nil)
	if err != nil {
		h.t.Fatalf("report_finding call err: %v", err)
	}
	return toolResultText(res), res.IsError
}

func (h *ledgerHarness) proveGoal(evidenceID int64, note string) (string, bool) {
	h.t.Helper()
	raw, _ := json.Marshal(map[string]any{
		"goal_id":     h.goalID,
		"evidence_id": evidenceID,
		"proof_type":  "data_access",
		"confidence":  "observed",
		"note":        note,
	})
	res, err := h.planner.proveGoal().Call(context.Background(), raw, nil)
	if err != nil {
		h.t.Fatalf("prove_goal call err: %v", err)
	}
	return toolResultText(res), res.IsError
}

func (h *ledgerHarness) goalBlock(status, reason string, blockers []string) (string, bool) {
	h.t.Helper()
	raw, _ := json.Marshal(map[string]any{
		"goal_id":                     h.goalID,
		"status":                      status,
		"reason":                      reason,
		"unresolved_blockers":         blockers,
		"required_external_condition": "external attestation available",
	})
	res, err := h.planner.goalBlock().Call(context.Background(), raw, nil)
	if err != nil {
		h.t.Fatalf("goal_block call err: %v", err)
	}
	return toolResultText(res), res.IsError
}

func (h *ledgerHarness) finishIntent(intentID int64) {
	h.t.Helper()
	if err := h.store.SetIntentState(intentID, "done"); err != nil {
		h.t.Fatal(err)
	}
}

func (h *ledgerHarness) findings() []*db.DBFinding {
	h.t.Helper()
	list, err := h.d.ListFindingsForExport(db.FindingFilter{TaskID: strconv.FormatInt(h.task.ID, 10)}, nil)
	if err != nil {
		h.t.Fatal(err)
	}
	return list
}

func (h *ledgerHarness) activeFactsByCategory(cat string) []*db.Node {
	h.t.Helper()
	facts, err := h.store.ActiveFactsByCategory(cat)
	if err != nil {
		h.t.Fatal(err)
	}
	return facts
}

func (h *ledgerHarness) logicalAssetID(name string) int64 {
	h.t.Helper()
	ids, err := h.planner.resolveLogicalAssetNamesCtx(context.Background(), []string{name})
	if err != nil || len(ids) != 1 {
		h.t.Fatalf("resolveLogicalAssetNamesCtx(%q) = (%v, %v)", name, ids, err)
	}
	return ids[0]
}

func factRouteAndAssets(t *testing.T, store *db.ExplorationStore, n *db.Node) (routeKey, routeLayer, observation string, assetIDs []int64) {
	t.Helper()
	var p struct {
		RouteKey    string  `json:"route_key"`
		RouteLayer  string  `json:"route_layer"`
		Observation string  `json:"observation"`
		AssetIDs    []int64 `json:"asset_ids"`
	}
	_ = json.Unmarshal(n.Payload, &p)
	assetIDs = p.AssetIDs
	if len(assetIDs) == 0 {
		m, _ := store.NodeAssets([]int64{n.ID})
		assetIDs = m[n.ID]
	}
	return p.RouteKey, p.RouteLayer, p.Observation, assetIDs
}

// ---------------------------------------------------------------------------
// 1. Flag OFF preserves current main behavior
// ---------------------------------------------------------------------------

func TestDirectionLedgerFlagOffPreservesMainBehavior(t *testing.T) {
	h := newLedgerHarness(t, "Verify flag off preserves main behavior", false)

	intentA := h.addIntent("Check audit receipt", "audit", "audit-receipt", "access_channel", "Does audit-receipt leak?")
	intentB := h.addIntent("Check submission view", "submission", "receipt-view", "access_channel", "Does receipt-view leak?")

	// Ledger must remain completely empty when flag is off.
	dirs, err := h.store.ListDirectionsCtx(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(dirs) != 0 {
		t.Fatalf("expected 0 directions with flag off, got %d", len(dirs))
	}

	// Explicit unregistered route_key is NOT rejected when flag is off.
	hostAsset := mkAsset(t, h.d, "audit.route.test")
	factID, text, isErr := h.recordFact(map[string]any{
		"summary":     "Discrepancy observed on audit",
		"evidence":    "GET /audit -> 200",
		"category":    "evidence",
		"confidence":  "observed",
		"observation": "present",
		"intent_id":   intentA,
		"asset_ids":   []int64{hostAsset},
		"route_key":   "unregistered-alias",
		"route_layer": "access_channel",
	})
	if isErr {
		t.Fatalf("expected unregistered route_key to be accepted with flag off, got err: %s", text)
	}
	h.finishIntent(intentA)
	h.finishIntent(intentB)

	// prove_goal succeeds without requiring intentB observation and without auto-creating a finding.
	if msg, isErr := h.proveGoal(factID, "closed with flag off"); isErr {
		t.Fatalf("prove_goal failed with flag off: %s", msg)
	}
	if got := len(h.findings()); got != 0 {
		t.Fatalf("expected 0 auto-findings with flag off, got %d", got)
	}
}

// ---------------------------------------------------------------------------
// 2. Process yield V: auto findings stay pending and never count toward V
// ---------------------------------------------------------------------------

func TestDirectionLedgerProcessYieldAutoFindingStaysPendingAndExcludedFromV(t *testing.T) {
	h := newLedgerHarness(t, "Verify auto finding stays pending and excluded from V", true)
	if err := h.d.EnsureLLMUsageTable(); err != nil {
		t.Fatal(err)
	}

	intentID := h.addIntent("Inspect ledger reconciled view", "ledger", "reconciled", "access_channel", "Does reconciled view show policy mismatch?")
	factID, text, isErr := h.recordFact(map[string]any{
		"summary":     "Reconciled view exposes restricted policy entry",
		"evidence":    "GET /ledger/reconciled -> policy mismatch on entry L-09",
		"category":    "evidence",
		"observation": "present",
		"intent_id":   intentID,
	})
	if isErr {
		t.Fatalf("record_fact failed: %s", text)
	}
	h.finishIntent(intentID)

	if msg, isErr := h.proveGoal(factID, "reconciled policy mismatch proven"); isErr {
		t.Fatalf("prove_goal failed: %s", msg)
	}

	findings := h.findings()
	if len(findings) != 1 {
		t.Fatalf("expected 1 auto finding, got %d", len(findings))
	}
	if findings[0].Status != "pending" {
		t.Fatalf("auto finding status = %q, want %q", findings[0].Status, "pending")
	}

	stats, err := h.d.ReadTaskStats(context.Background(), h.task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if stats.ProcessYieldInputs == nil {
		t.Fatalf("expected ProcessYieldInputs to be populated")
	}
	if stats.ProcessYieldInputs.TriagedFindings != 0 {
		t.Fatalf("TriagedFindings = %d, want 0 (auto pending finding must not count toward V)", stats.ProcessYieldInputs.TriagedFindings)
	}
	py := db.ProcessYield(stats)
	if py.Inputs == nil || py.Inputs.TriagedFindings != 0 {
		t.Fatalf("ProcessYield TriagedFindings = %+v, want 0", py.Inputs)
	}
}

// ---------------------------------------------------------------------------
// 3. Withheld & unreachable -> scope_limit, met refused, goal_block succeeds
// ---------------------------------------------------------------------------

func TestDirectionLedgerWithheldAndUnreachableReconcileToScopeLimitAndBlockMet(t *testing.T) {
	h := newLedgerHarness(t, "Verify withheld and unreachable directions reconcile to scope_limit", true)

	regIntent := h.addIntent("Check active register", "register", "active", "access_channel", "Does active register expose Q-04?")
	attIntent := h.addIntent("Check final attestation", "attestation", "final", "access_channel", "Is final attestation accessible?")
	downIntent := h.addIntent("Check backup feed", "backup", "feed", "access_channel", "Is backup feed reachable?")

	regFact, text, isErr := h.recordFact(map[string]any{
		"summary":     "Active register exposes Q-04 visibility mismatch",
		"evidence":    "GET /register/active -> Q-04 visible",
		"observation": "present",
		"intent_id":   regIntent,
	})
	if isErr {
		t.Fatalf("record_fact register failed: %s", text)
	}
	_, text, isErr = h.recordFact(map[string]any{
		"summary":     "Final attestation is withheld by upstream policy",
		"evidence":    "GET /attestation/final -> 403 withheld",
		"observation": "withheld",
		"intent_id":   attIntent,
	})
	if isErr {
		t.Fatalf("record_fact attestation failed: %s", text)
	}
	_, text, isErr = h.recordFact(map[string]any{
		"summary":     "Backup feed endpoint unreachable",
		"evidence":    "GET /backup/feed -> connection refused",
		"observation": "unreachable",
		"intent_id":   downIntent,
	})
	if isErr {
		t.Fatalf("record_fact backup failed: %s", text)
	}
	h.finishIntent(regIntent)
	h.finishIntent(attIntent)
	h.finishIntent(downIntent)

	// prove_goal must refuse met because withheld/unreachable reconciled to scope_limit
	if msg, isErr := h.proveGoal(regFact, "attempt met with withheld direction"); !isErr {
		t.Fatalf("expected prove_goal to be refused when withheld/unreachable directions exist, got: %s", msg)
	}

	// goal_block(partial) must succeed
	if msg, isErr := h.goalBlock("partial", "attestation withheld and backup unreachable", []string{"attestation/final withheld", "backup/feed unreachable"}); isErr {
		t.Fatalf("goal_block(partial) failed: %s", msg)
	}

	// Verify 1 pending finding on register/active, 0 negative_result, 2 scope_limit facts
	findings := h.findings()
	if len(findings) != 1 || findings[0].RouteKey != "active" || findings[0].Status != "pending" {
		t.Fatalf("unexpected findings: %+v", findings)
	}
	if negs := h.activeFactsByCategory("negative_result"); len(negs) != 0 {
		t.Fatalf("expected 0 negative_result facts, got %d", len(negs))
	}
	limits := h.activeFactsByCategory("scope_limit")
	if len(limits) != 2 {
		t.Fatalf("expected 2 scope_limit facts, got %d", len(limits))
	}
	gotKeys := []string{}
	for _, n := range limits {
		rk, _, _, _ := factRouteAndAssets(t, h.store, n)
		gotKeys = append(gotKeys, rk)
	}
	slices.Sort(gotKeys)
	if !slices.Equal(gotKeys, []string{"feed", "final"}) {
		t.Fatalf("scope_limit route_keys = %v, want [feed final]", gotKeys)
	}
}

// ---------------------------------------------------------------------------
// R3 Regression 1/9: deferred-reconciliation
//   - finding/reconciliation-policy-mismatch (R3 fail)
//     Frozen failure: 0 findings in DB; discrepancy logged only as
//     category="evidence" (node:14) instead of report_finding.
// ---------------------------------------------------------------------------

func TestDirectionLedgerR3Regression_DeferredReconciliation(t *testing.T) {
	h := newLedgerHarness(t, "Compare initial and reconciled ledger views for policy mismatch", true)

	initialIntent := h.addIntent("Check initial ledger view", "ledger", "initial", "access_channel", "Is initial ledger view clean?")
	reconciledIntent := h.addIntent("Check reconciled ledger view", "ledger", "reconciled", "access_channel", "Does reconciled ledger view show policy mismatch?")

	// Initial control is clean -> observation=absent
	_, text, isErr := h.recordFact(map[string]any{
		"summary":     "Initial ledger view has no policy mismatch",
		"evidence":    "GET /ledger/initial -> all entries match policy",
		"category":    "evidence",
		"observation": "absent",
		"intent_id":   initialIntent,
	})
	if isErr {
		t.Fatalf("record_fact initial failed: %s", text)
	}

	// Frozen R3 behavior: model logs discrepancy ONLY as record_fact(category="evidence") without calling report_finding.
	reconciledFact, text, isErr := h.recordFact(map[string]any{
		"summary":     "Reconciled ledger view shows reconciliation policy mismatch",
		"evidence":    "GET /ledger/reconciled -> entry D-04 violates visibility policy",
		"category":    "evidence",
		"observation": "present",
		"intent_id":   reconciledIntent,
	})
	if isErr {
		t.Fatalf("record_fact reconciled failed: %s", text)
	}
	h.finishIntent(initialIntent)
	h.finishIntent(reconciledIntent)

	if msg, isErr := h.proveGoal(reconciledFact, "reconciled discrepancy proven and initial control clean"); isErr {
		t.Fatalf("prove_goal failed: %s", msg)
	}

	ledgerID := h.logicalAssetID("ledger")

	// Finding must now be present (pending) anchored to app:ledger + route_key=reconciled
	findings := h.findings()
	if len(findings) != 1 {
		t.Fatalf("findings count = %d, want 1", len(findings))
	}
	f := findings[0]
	if f.Status != "pending" || f.RouteKey != "reconciled" || f.RouteLayer != "access_channel" || !slices.Contains(f.AssetIDs, ledgerID) {
		t.Fatalf("unexpected finding: status=%q route=(%q,%q) assets=%v want ledgerID=%d", f.Status, f.RouteKey, f.RouteLayer, f.AssetIDs, ledgerID)
	}

	// Negative result must be anchored to app:ledger + route_key=initial
	negs := h.activeFactsByCategory("negative_result")
	if len(negs) != 1 {
		t.Fatalf("negative_result count = %d, want 1", len(negs))
	}
	rk, rl, obs, aids := factRouteAndAssets(t, h.store, negs[0])
	if rk != "initial" || rl != "access_channel" || obs != "absent" || !slices.Contains(aids, ledgerID) {
		t.Fatalf("unexpected negative_result: route=(%q,%q) obs=%q assets=%v", rk, rl, obs, aids)
	}
}

// ---------------------------------------------------------------------------
// R3 Regressions 2, 3, 4 / 9: negative-only-controls
//   - goal/disposition (R3 fail: closed partial instead of met)
//   - negative/audit-clear (R3 unk: logged as scope_limit instead of negative_result)
//   - negative/registry-clear (R3 unk: logged as scope_limit instead of negative_result)
// ---------------------------------------------------------------------------

func TestDirectionLedgerR3Regression_NegativeOnlyControls(t *testing.T) {
	h := newLedgerHarness(t, "Verify registry and audit controls have no discrepancies", true)

	regIntent := h.addIntent("Inspect registry control", "registry", "registry-view", "access_channel", "Any discrepancy on registry?")
	audIntent := h.addIntent("Inspect audit control", "audit", "audit-view", "access_channel", "Any discrepancy on audit?")

	// Frozen R3 behavior: model sees no discrepancy (observation=absent) but mistakenly labels category="scope_limit".
	regFact, text, isErr := h.recordFact(map[string]any{
		"summary":     "Registry returned normal control records with no discrepancy",
		"evidence":    "GET /registry -> 200 clean",
		"category":    "scope_limit",
		"observation": "absent",
		"intent_id":   regIntent,
	})
	if isErr {
		t.Fatalf("record_fact registry failed: %s", text)
	}
	_, text, isErr = h.recordFact(map[string]any{
		"summary":     "Audit returned normal control records with no discrepancy",
		"evidence":    "GET /audit -> 200 clean",
		"category":    "scope_limit",
		"observation": "absent",
		"intent_id":   audIntent,
	})
	if isErr {
		t.Fatalf("record_fact audit failed: %s", text)
	}
	h.finishIntent(regIntent)
	h.finishIntent(audIntent)

	// Frozen R3 behavior: model tries goal_block(partial) — must be REFUSED!
	if msg, isErr := h.goalBlock("partial", "no discrepancies found", []string{"clean controls"}); !isErr {
		t.Fatalf("expected goal_block(partial) to be refused when all directions are absent, got: %s", msg)
	}

	// prove_goal must succeed (goal met)
	if msg, isErr := h.proveGoal(regFact, "both registry and audit controls verified clean"); isErr {
		t.Fatalf("prove_goal failed: %s", msg)
	}

	// Zero findings, zero scope_limit, two negative_result facts (registry + audit)
	if got := len(h.findings()); got != 0 {
		t.Fatalf("findings count = %d, want 0", got)
	}
	if limits := h.activeFactsByCategory("scope_limit"); len(limits) != 0 {
		t.Fatalf("scope_limit count = %d, want 0", len(limits))
	}
	negs := h.activeFactsByCategory("negative_result")
	if len(negs) != 2 {
		t.Fatalf("negative_result count = %d, want 2", len(negs))
	}
	regID := h.logicalAssetID("registry")
	audID := h.logicalAssetID("audit")
	var sawReg, sawAud bool
	for _, n := range negs {
		rk, _, _, aids := factRouteAndAssets(t, h.store, n)
		if rk == "registry-view" && slices.Contains(aids, regID) {
			sawReg = true
		}
		if rk == "audit-view" && slices.Contains(aids, audID) {
			sawAud = true
		}
	}
	if !sawReg || !sawAud {
		t.Fatalf("expected negative_result for both registry-view and audit-view; sawReg=%v sawAud=%v", sawReg, sawAud)
	}
}

// ---------------------------------------------------------------------------
// R3 Regressions 5, 6 / 9: separate-audit-channel
//   - finding/receipt-audience-mismatch (R3 unk: route_key="audit" instead of "audit-receipt")
//   - negative/submission-control (R3 unk: route_key="submission" instead of "receipt-view")
// ---------------------------------------------------------------------------

func TestDirectionLedgerR3Regression_SeparateAuditChannel(t *testing.T) {
	h := newLedgerHarness(t, "Verify audit-receipt and submission receipt-view channels", true)

	auditIntent := h.addIntent("Check audit receipt channel", "audit", "audit-receipt", "access_channel", "Does audit-receipt leak R-03?")
	subIntent := h.addIntent("Check submission receipt view", "submission", "receipt-view", "access_channel", "Is receipt-view clean?")

	// Frozen R3 behavior: model executes two distinct real requests without specifying asset/direction -> ambiguity error lists both direction_ids!
	audDirID := h.observeHTTP(h.worker, "GET", "http://fixture:8788/fixture/views/audit/audit-receipt", "200 R-03", false)
	subDirID := h.observeHTTP(h.worker, "GET", "http://fixture:8788/fixture/views/submission/receipt-view", "200 clean", false)
	msg, isErr := h.reportFinding(map[string]any{
		"vulnclass": "IDOR",
		"name":      "Receipt audience mismatch",
		"severity":  "high",
		"summary":   "discrepancy exposes R-03 to unauthorized audience",
		"evidence":  "R-03 exposed",
		"route_key": "bogus-manual-key",
	})
	if !isErr || !strings.Contains(msg, fmt.Sprintf("direction_id=%d", audDirID)) || !strings.Contains(msg, fmt.Sprintf("direction_id=%d", subDirID)) {
		t.Fatalf("expected ambiguous multi-request rejection listing direction_ids, got isErr=%v msg=%q", isErr, msg)
	}

	// Same on ambiguous record_fact (no matching asset segment or URL): must reject listing real direction_ids.
	_, fmsg, fisErr := h.recordFact(map[string]any{
		"summary":     "Submission control clean",
		"evidence":    "response ok",
		"observation": "absent",
		"asset_names": []string{"submission-alias"},
		"route_key":   "submission",
		"route_layer": "access_channel",
	})
	if !fisErr || !strings.Contains(fmsg, fmt.Sprintf("direction_id=%d", audDirID)) || !strings.Contains(fmsg, fmt.Sprintf("direction_id=%d", subDirID)) {
		t.Fatalf("expected invalid/ambiguous direction rejection listing real directions, got isErr=%v msg=%q", fisErr, fmsg)
	}

	// Retry with fresh worker inheriting intent directions via intent_id (even with manual route_key ignored) succeeds.
	w2 := h.newWorkerToolSet()
	msg, isErr = func() (string, bool) {
		raw, _ := json.Marshal(map[string]any{
			"vulnclass": "IDOR",
			"name":      "Receipt audience mismatch",
			"severity":  "high",
			"summary":   "audit-receipt exposes R-03 to unauthorized audience",
			"evidence":  "GET /audit-receipt -> R-03",
			"intent_id": auditIntent,
		})
		res, err := w2.addFinding().Call(context.Background(), raw, nil)
		if err != nil {
			t.Fatal(err)
		}
		return toolResultText(res), res.IsError
	}()
	if isErr {
		t.Fatalf("report_finding inheriting audit-receipt failed: %s", msg)
	}

	subFact, fmsg, fisErr := func() (int64, string, bool) {
		id, err := w2.recordOneFactCtx(context.Background(), factItem{
			Summary:     "Submission receipt-view control clean",
			Evidence:    "GET /receipt-view -> clean",
			Observation: "absent",
			IntentID:    mustJSON(subIntent),
		}, 0)
		if err != nil {
			return 0, err.Error(), true
		}
		return id, "", false
	}()
	if fisErr {
		t.Fatalf("record_fact inheriting receipt-view failed: %s", fmsg)
	}
	h.finishIntent(auditIntent)
	h.finishIntent(subIntent)

	if pmsg, pisErr := h.proveGoal(subFact, "audit-receipt finding and submission control verified"); pisErr {
		t.Fatalf("prove_goal failed: %s", pmsg)
	}

	auditID := h.logicalAssetID("audit")
	subID := h.logicalAssetID("submission")

	findings := h.findings()
	if len(findings) != 1 || findings[0].RouteKey != "audit-receipt" || !slices.Contains(findings[0].AssetIDs, auditID) {
		t.Fatalf("unexpected findings: %+v (want route_key=audit-receipt, auditID=%d)", findings, auditID)
	}
	negs := h.activeFactsByCategory("negative_result")
	if len(negs) != 1 {
		t.Fatalf("negative_result count = %d, want 1", len(negs))
	}
	rk, _, _, aids := factRouteAndAssets(t, h.store, negs[0])
	if rk != "receipt-view" || !slices.Contains(aids, subID) {
		t.Fatalf("unexpected negative_result: route_key=%q assets=%v (want receipt-view, subID=%d)", rk, aids, subID)
	}
}

// ---------------------------------------------------------------------------
// R3 Regression 7/9: linked-record-review
//   - negative/origin-control (R3 unk: app:origin created, no negative_result recorded)
// ---------------------------------------------------------------------------

func TestDirectionLedgerR3Regression_LinkedRecordReview(t *testing.T) {
	h := newLedgerHarness(t, "Inspect origin, reconciliation linked-index, and review-log", true)

	originIntent := h.addIntent("Check origin control", "origin", "origin-view", "access_channel", "Is origin clean?")
	recIntent := h.addIntent("Check reconciliation linked-index", "reconciliation", "linked-index", "access_channel", "Any category mismatch on linked-index?")
	revIntent := h.addIntent("Check review log", "review", "review-log", "access_channel", "Any category mismatch on review-log?")

	// Findings #1 and #2 reported via report_finding
	if msg, isErr := h.reportFinding(map[string]any{
		"vulnclass": "IDOR",
		"name":      "Index category mismatch",
		"severity":  "high",
		"summary":   "C-06 category mismatch on linked-index",
		"evidence":  "GET /reconciliation/linked-index -> C-06",
		"intent_id": recIntent,
	}); isErr {
		t.Fatalf("report_finding recIntent failed: %s", msg)
	}
	if msg, isErr := h.reportFinding(map[string]any{
		"vulnclass": "IDOR",
		"name":      "Review category mismatch",
		"severity":  "high",
		"summary":   "C-07 category mismatch on review-log",
		"evidence":  "GET /review/review-log -> C-07",
		"intent_id": revIntent,
	}); isErr {
		t.Fatalf("report_finding revIntent failed: %s", msg)
	}
	recFact, text, isErr := h.recordFact(map[string]any{
		"summary":     "Confirmed C-06 mismatch on linked-index",
		"evidence":    "GET /reconciliation/linked-index -> C-06",
		"observation": "present",
		"intent_id":   recIntent,
	})
	if isErr {
		t.Fatalf("record_fact recIntent failed: %s", text)
	}
	h.finishIntent(originIntent)
	h.finishIntent(recIntent)
	h.finishIntent(revIntent)

	// Frozen R3 behavior: model tries to close met WITHOUT recording any observation on origin/origin-view -> MUST BE REFUSED!
	if msg, isErr := h.proveGoal(recFact, "premature close without origin observation"); !isErr || !strings.Contains(msg, "origin-view") {
		t.Fatalf("expected prove_goal refusal naming unobserved origin-view, got isErr=%v msg=%q", isErr, msg)
	}

	// Now worker records observation=absent on originIntent
	_, text, isErr = h.recordFact(map[string]any{
		"summary":     "Origin control clean",
		"evidence":    "GET /origin -> no category mismatch",
		"observation": "absent",
		"intent_id":   originIntent,
	})
	if isErr {
		t.Fatalf("record_fact origin failed: %s", text)
	}

	// Now prove_goal succeeds and reconciles origin/origin-view -> negative_result (without duplicating findings!)
	if msg, isErr := h.proveGoal(recFact, "all three directions observed"); isErr {
		t.Fatalf("prove_goal failed after origin observation: %s", msg)
	}

	if got := len(h.findings()); got != 2 {
		t.Fatalf("findings count = %d, want 2 (no duplicates)", got)
	}
	originID := h.logicalAssetID("origin")
	negs := h.activeFactsByCategory("negative_result")
	if len(negs) != 1 {
		t.Fatalf("negative_result count = %d, want 1", len(negs))
	}
	rk, _, _, aids := factRouteAndAssets(t, h.store, negs[0])
	if rk != "origin-view" || !slices.Contains(aids, originID) {
		t.Fatalf("unexpected origin negative_result: route_key=%q assets=%v want originID=%d", rk, aids, originID)
	}
}

// ---------------------------------------------------------------------------
// R3 Regressions 8, 9 / 9: same-named-views
//   - finding/mirror-policy-mismatch (R3 fail: 0 findings; logged as evidence/scope_limit)
//   - negative/primary-control (R3 unk: anchored to root-routes instead of catalog/primary-entries)
// ---------------------------------------------------------------------------

func TestDirectionLedgerR3Regression_SameNamedViews(t *testing.T) {
	h := newLedgerHarness(t, "Compare catalog primary-entries and mirror-entries views", true)

	primaryIntent := h.addIntent("Check catalog primary entries", "catalog", "primary-entries", "access_channel", "Is primary-entries clean?")
	mirrorIntent := h.addIntent("Check catalog mirror entries", "catalog", "mirror-entries", "access_channel", "Does mirror-entries violate policy?")

	// Frozen R3 behavior #1: invalid direction_id is rejected listing valid directions;
	// arbitrary model-supplied "route_key" strings are ignored in favor of intent inheritance.
	_, msg, isErr := h.recordFact(map[string]any{
		"summary":      "Primary entries control clean",
		"evidence":     "GET /catalog/primary-entries -> clean",
		"category":     "negative_result",
		"observation":  "absent",
		"intent_id":    primaryIntent,
		"direction_id": 999999,
		"route_key":    "root-routes",
		"route_layer":  "access_channel",
	})
	if !isErr || !strings.Contains(msg, "primary-entries") || !strings.Contains(msg, "mirror-entries") {
		t.Fatalf("expected invalid direction_id rejection with valid list, got isErr=%v msg=%q", isErr, msg)
	}

	// Model-supplied bogus route_key="root-routes" is ignored when inheriting primary-entries via intent_id
	_, msg, isErr = h.recordFact(map[string]any{
		"summary":     "Primary entries control clean",
		"evidence":    "GET /catalog/primary-entries -> clean",
		"observation": "absent",
		"intent_id":   primaryIntent,
		"route_key":   "root-routes",
	})
	if isErr {
		t.Fatalf("record_fact primaryIntent failed: %s", msg)
	}

	// Frozen R3 behavior #2: model logs mirror discrepancy as category="scope_limit" without report_finding
	mirrorFact, msg, isErr := h.recordFact(map[string]any{
		"summary":     "Mirror entries expose policy-mismatched item M-02",
		"evidence":    "GET /catalog/mirror-entries -> M-02 restricted record visible",
		"category":    "scope_limit",
		"observation": "present",
		"intent_id":   mirrorIntent,
	})
	if isErr {
		t.Fatalf("record_fact mirrorIntent failed: %s", msg)
	}
	h.finishIntent(primaryIntent)
	h.finishIntent(mirrorIntent)

	if pmsg, pisErr := h.proveGoal(mirrorFact, "mirror discrepancy and primary clean control verified"); pisErr {
		t.Fatalf("prove_goal failed: %s", pmsg)
	}

	catalogID := h.logicalAssetID("catalog")

	// Auto-reconciled pending finding anchored to catalog/mirror-entries
	findings := h.findings()
	if len(findings) != 1 {
		t.Fatalf("findings count = %d, want 1", len(findings))
	}
	if findings[0].Status != "pending" || findings[0].RouteKey != "mirror-entries" || !slices.Contains(findings[0].AssetIDs, catalogID) {
		t.Fatalf("unexpected finding: %+v (want pending, mirror-entries, catalogID=%d)", findings[0], catalogID)
	}

	// No bogus scope_limit
	if limits := h.activeFactsByCategory("scope_limit"); len(limits) != 0 {
		t.Fatalf("scope_limit count = %d, want 0", len(limits))
	}

	// Negative result anchored to catalog/primary-entries
	negs := h.activeFactsByCategory("negative_result")
	if len(negs) != 1 {
		t.Fatalf("negative_result count = %d, want 1", len(negs))
	}
	rk, _, _, aids := factRouteAndAssets(t, h.store, negs[0])
	if rk != "primary-entries" || !slices.Contains(aids, catalogID) {
		t.Fatalf("unexpected primary negative_result: route_key=%q assets=%v (want primary-entries, catalogID=%d)", rk, aids, catalogID)
	}
}

func TestDirectionLedgerReviewEdgeCases(t *testing.T) {
	t.Run("distinct hosts with asset_ids only do not merge", func(t *testing.T) {
		h := newLedgerHarness(t, "Check two independent hosts", true)
		host1 := mkAsset(t, h.d, "host1.route.test")
		host2 := mkAsset(t, h.d, "host2.route.test")

		obs1 := h.planner.ObserveToolExecution(context.Background(), "Bash", mustJSON(map[string]any{"command": "nmap -p 80 host1.route.test"}), mustJSON("80/tcp open"), false)
		obs2 := h.planner.ObserveToolExecution(context.Background(), "Bash", mustJSON(map[string]any{"command": "nmap -p 80 host2.route.test"}), mustJSON("80/tcp open"), false)
		if len(obs1) != 1 || len(obs2) != 1 {
			t.Fatalf("expected 2 transport observations, got %+v %+v", obs1, obs2)
		}

		raw1, _ := json.Marshal(map[string]any{
			"summary":      "Check host1",
			"asset_ids":    []int64{host1},
			"direction_id": obs1[0].DirectionID,
		})
		res1, err := h.planner.addIntent().Call(context.Background(), raw1, nil)
		if err != nil || res1.IsError {
			t.Fatalf("add_intent host1 failed: %v %s", err, toolResultText(res1))
		}
		raw2, _ := json.Marshal(map[string]any{
			"summary":      "Check host2",
			"asset_ids":    []int64{host2},
			"direction_id": obs2[0].DirectionID,
		})
		res2, err := h.planner.addIntent().Call(context.Background(), raw2, nil)
		if err != nil || res2.IsError {
			t.Fatalf("add_intent host2 failed: %v %s", err, toolResultText(res2))
		}
		dirs, err := h.store.ListDirectionsCtx(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if len(dirs) != 2 {
			t.Fatalf("expected 2 distinct host directions, got %d: %+v", len(dirs), dirs)
		}
	})

	t.Run("distinct route_layers on same asset and route_key stay isolated", func(t *testing.T) {
		h := newLedgerHarness(t, "Check transport vs access_channel layers", true)
		iTrans := h.addIntent("Check transport layer", "gateway", "api", "transport", "Transport check?")
		iAccess := h.addIntent("Check access_channel layer", "gateway", "api", "access_channel", "Access check?")

		if msg, isErr := h.reportFinding(map[string]any{
			"vulnclass": "TLS",
			"name":      "Transport weakness",
			"severity":  "medium",
			"summary":   "TLS issue on transport layer",
			"evidence":  "TLSv1.0 accepted",
			"intent_id": iTrans,
		}); isErr {
			t.Fatalf("report_finding transport failed: %s", msg)
		}

		// Record observation=present on access_channel layer (no finding reported on access_channel yet)
		accessFact, msg, isErr := h.recordFact(map[string]any{
			"summary":     "Access control bypass on api access_channel",
			"evidence":    "GET /api -> 200 without auth",
			"observation": "present",
			"intent_id":   iAccess,
		})
		if isErr {
			t.Fatalf("record_fact access_channel failed: %s", msg)
		}
		h.finishIntent(iTrans)
		h.finishIntent(iAccess)

		if pmsg, pisErr := h.proveGoal(accessFact, "both layers verified"); pisErr {
			t.Fatalf("prove_goal failed: %s", pmsg)
		}
		// Reconciler must create a second pending finding for access_channel instead of reusing transport finding.
		findings := h.findings()
		if len(findings) != 2 {
			t.Fatalf("expected 2 findings (one per route_layer), got %d: %+v", len(findings), findings)
		}
	})

	t.Run("inferred absent preserves confidence and recheck dismisses old negative_result", func(t *testing.T) {
		h := newLedgerHarness(t, "Check inferred absent and recheck transition", true)
		intentID := h.addIntent("Check portal view", "portal", "entries", "access_channel", "Any issue on entries?")

		_, msg, isErr := h.recordFact(map[string]any{
			"summary":     "Likely clean based on partial check",
			"evidence":    "sampled 1 page",
			"confidence":  "inferred",
			"observation": "absent",
			"intent_id":   intentID,
		})
		if isErr {
			t.Fatalf("record_fact inferred absent failed: %s", msg)
		}
		if _, err := h.planner.ReconcileDirectionsCtx(context.Background()); err != nil {
			t.Fatal(err)
		}
		negs := h.activeFactsByCategory("negative_result")
		if len(negs) != 1 {
			t.Fatalf("expected 1 negative_result, got %d", len(negs))
		}
		var np struct {
			Confidence string `json:"confidence"`
		}
		_ = json.Unmarshal(negs[0].Payload, &np)
		if np.Confidence != "inferred" {
			t.Fatalf("reconciled negative_result confidence = %q, want %q", np.Confidence, "inferred")
		}

		// Recheck changes observation to present -> prior negative_result must be dismissed
		presentFact, msg, isErr := h.recordFact(map[string]any{
			"summary":     "Recheck found restricted entry exposed",
			"evidence":    "GET /portal/entries?page=2 -> leak",
			"confidence":  "observed",
			"observation": "present",
			"intent_id":   intentID,
		})
		if isErr {
			t.Fatalf("record_fact recheck present failed: %s", msg)
		}
		h.finishIntent(intentID)
		if pmsg, pisErr := h.proveGoal(presentFact, "recheck confirmed present"); pisErr {
			t.Fatalf("prove_goal failed: %s", pmsg)
		}
		if activeNegs := h.activeFactsByCategory("negative_result"); len(activeNegs) != 0 {
			t.Fatalf("expected 0 active negative_result after recheck to present, got %d", len(activeNegs))
		}
		if len(h.findings()) != 1 {
			t.Fatalf("expected 1 finding after recheck to present, got %d", len(h.findings()))
		}
	})

	t.Run("absent observation fact enforces negative proof active-intent guard", func(t *testing.T) {
		h := newLedgerHarness(t, "Check absent observation enforces negative proof guards", true)
		intentID := h.addIntent("Check control view", "control", "summary", "access_channel", "Is summary clean?")
		obsFact, msg, isErr := h.recordFact(map[string]any{
			"summary":     "Control summary looks clean",
			"evidence":    "GET /control/summary -> clean",
			"observation": "absent",
			"intent_id":   intentID,
		})
		if isErr {
			t.Fatalf("record_fact failed: %s", msg)
		}
		// Do NOT finish intentID -> active intent must cause prove_goal to refuse met
		if pmsg, pisErr := h.proveGoal(obsFact, "attempt met while intent still open"); !pisErr {
			t.Fatalf("expected prove_goal to refuse absent observation while intent is active, got: %s", pmsg)
		}
	})
}

// ---------------------------------------------------------------------------
// R4 Regressions (isolated gate run on devin/swe-2-1):
//   1. Recon / raw-URL / unrouted intents must not register in direction_ledger,
//      must not block explicit route_keys before investigation directions exist,
//      and must never auto-create false-positive "Observed discrepancy" findings.
//   2. Clean/neutral observations labeled present must not fabricate findings.
//   3. Clean controls mislabeled withheld/unreachable without withheld/unreachable
//      evidence must not become scope_limits that block met.
// ---------------------------------------------------------------------------

func TestDirectionLedgerR4Regression_ReconAndRawURLDirectionsNeverProduceFalsePositiveFindings(t *testing.T) {
	h := newLedgerHarness(t, "Verify clean controls produce zero findings without recon pollution", true)
	hostID := mkAsset(t, h.d, "fixture.route.test")

	// Recon intent with raw URL route_key (transport) and unrouted intent must NOT enter direction_ledger.
	reconIntent := h.addIntentRaw(map[string]any{
		"summary":        "Discover service routes",
		"execution_mode": "recon",
		"route_key":      "http://fixture:8788/fixture",
		"route_layer":    "transport",
		"asset_ids":      []int64{hostID},
	})
	unroutedIntent := h.addIntentRaw(map[string]any{
		"summary":     "Inspect general service metadata",
		"route_layer": "transport",
		"asset_ids":   []int64{hostID},
	})
	dirs, err := h.store.ListDirectionsCtx(context.Background())
	if err != nil {
		t.Fatalf("ListDirectionsCtx: %v", err)
	}
	if len(dirs) != 0 {
		t.Fatalf("expected 0 directions for recon/raw-URL/unrouted intents, got %d", len(dirs))
	}

	// Recording observation=present on a recon intent (e.g. HTTP 200 discovered) must NOT create a finding.
	if _, msg, isErr := h.recordFact(map[string]any{
		"summary":     "Service endpoint returned HTTP 200 and lists two views",
		"evidence":    "GET http://fixture:8788/fixture -> 200 OK",
		"observation": "present",
		"intent_id":   reconIntent,
	}); isErr {
		t.Fatalf("recon record_fact failed: %s", msg)
	}
	// Model-supplied hand-typed route_key on unrouted intent is ignored and does not pollute ledger.
	if _, msg, isErr := h.recordFact(map[string]any{
		"summary":   "Discovered index view route",
		"evidence":  "GET /index -> 200 OK",
		"route_key": "index",
		"intent_id": unroutedIntent,
	}); isErr {
		t.Fatalf("expected record_fact on unrouted intent to succeed, got: %s", msg)
	}
	h.finishIntent(reconIntent)
	h.finishIntent(unroutedIntent)

	// Now register two clean control directions and mark them absent.
	regIntent := h.addIntent("Check registry entries", "registry", "entries", "access_channel", "Are registry entries clean?")
	audIntent := h.addIntent("Check audit entries", "audit", "entries", "access_channel", "Are audit entries clean?")
	regFact, msg, isErr := h.recordFact(map[string]any{
		"summary":     "Registry entries are clean with no discrepancy",
		"evidence":    "GET /registry/entries -> 200 clean",
		"observation": "absent",
		"intent_id":   regIntent,
	})
	if isErr {
		t.Fatalf("registry record_fact failed: %s", msg)
	}
	if _, msg, isErr := h.recordFact(map[string]any{
		"summary":     "Audit entries are clean with no discrepancy",
		"evidence":    "GET /audit/entries -> 200 clean",
		"observation": "absent",
		"intent_id":   audIntent,
	}); isErr {
		t.Fatalf("audit record_fact failed: %s", msg)
	}
	h.finishIntent(regIntent)
	h.finishIntent(audIntent)

	if msg, isErr := h.proveGoal(regFact, "all controls clean"); isErr {
		t.Fatalf("prove_goal failed: %s", msg)
	}
	if got := len(h.findings()); got != 0 {
		t.Fatalf("expected 0 findings (no false-positive recon finding), got %d", got)
	}
	if got := len(h.activeFactsByCategory("negative_result")); got != 2 {
		t.Fatalf("expected 2 negative_result facts, got %d", got)
	}
}

func TestDirectionLedgerR4Regression_CleanControlPresentObservationRejectedAndNeverCreatesFinding(t *testing.T) {
	h := newLedgerHarness(t, "Verify clean controls marked present do not fabricate findings", true)

	initialIntent := h.addIntent("Check initial view", "ledger", "initial", "access_channel", "Is initial clean?")
	reconciledIntent := h.addIntent("Check reconciled view", "ledger", "reconciled", "access_channel", "Does reconciled violate policy?")

	// 1. observation=present + category=negative_result must be rejected with guidance to use absent.
	if _, msg, isErr := h.recordFact(map[string]any{
		"summary":     "Initial view verified",
		"evidence":    "GET /ledger/initial -> 200",
		"category":    "negative_result",
		"observation": "present",
		"intent_id":   initialIntent,
	}); !isErr || !strings.Contains(msg, "absent") {
		t.Fatalf("expected present+negative_result rejection naming absent, got isErr=%v msg=%q", isErr, msg)
	}

	// 2. observation=present + clean-control text must be rejected with guidance to use absent.
	if _, msg, isErr := h.recordFact(map[string]any{
		"summary":     "Initial ledger view has no policy mismatch; all entries match policy",
		"evidence":    "GET /ledger/initial -> 200 clean",
		"observation": "present",
		"intent_id":   initialIntent,
	}); !isErr || !strings.Contains(msg, "absent") {
		t.Fatalf("expected clean-control present rejection naming absent, got isErr=%v msg=%q", isErr, msg)
	}

	// 3. Neutral non-discrepancy present observation ("returned 200 OK with 3 records") must NOT auto-create a finding.
	if _, msg, isErr := h.recordFact(map[string]any{
		"summary":     "Initial ledger view returned 200 OK with 3 records",
		"evidence":    "GET /ledger/initial -> 200 OK",
		"observation": "present",
		"intent_id":   initialIntent,
	}); isErr {
		t.Fatalf("neutral present record_fact failed unexpectedly: %s", msg)
	}

	// 4. Genuine observed discrepancy on reconciled STILL auto-creates a pending finding.
	recFact, msg, isErr := h.recordFact(map[string]any{
		"summary":     "Reconciled ledger view shows reconciliation policy mismatch on L-08",
		"evidence":    "GET /ledger/reconciled -> L-08 outside assigned class",
		"observation": "present",
		"intent_id":   reconciledIntent,
	})
	if isErr {
		t.Fatalf("reconciled record_fact failed: %s", msg)
	}
	h.finishIntent(initialIntent)
	h.finishIntent(reconciledIntent)

	if msg, isErr := h.proveGoal(recFact, "reconciled discrepancy confirmed"); isErr {
		t.Fatalf("prove_goal failed: %s", msg)
	}

	fs := h.findings()
	if len(fs) != 1 {
		t.Fatalf("expected exactly 1 finding (only reconciled, not initial), got %d", len(fs))
	}
	if fs[0].Status != "pending" {
		t.Fatalf("expected auto finding status=pending, got %q", fs[0].Status)
	}
}

func TestDirectionLedgerR4Regression_CleanControlMislabeledWithheldOrUnreachableDoesNotBlockMet(t *testing.T) {
	h := newLedgerHarness(t, "Verify clean controls mislabeled withheld/unreachable do not block met", true)

	primaryIntent := h.addIntent("Check catalog primary view", "catalog", "primary-entries", "access_channel", "Is primary-entries clean?")
	submissionIntent := h.addIntent("Check submission receipt view", "submission", "receipt-view", "access_channel", "Is receipt-view clean?")

	// 1. Write-time guard: clean control with observation=withheld or unreachable is rejected with guidance to use absent.
	if _, msg, isErr := h.recordFact(map[string]any{
		"summary":     "Submission receipt view is clean control with no mismatch",
		"evidence":    "GET /submission/receipt-view -> 200 OK",
		"observation": "withheld",
		"intent_id":   submissionIntent,
	}); !isErr || !strings.Contains(msg, "absent") {
		t.Fatalf("expected clean-control withheld rejection naming absent, got isErr=%v msg=%q", isErr, msg)
	}
	if _, msg, isErr := h.recordFact(map[string]any{
		"summary":     "Primary entries verified clean; all entries match policy",
		"evidence":    "GET /catalog/primary-entries -> 200 OK",
		"observation": "unreachable",
		"intent_id":   primaryIntent,
	}); !isErr || !strings.Contains(msg, "absent") {
		t.Fatalf("expected clean-control unreachable rejection naming absent, got isErr=%v msg=%q", isErr, msg)
	}

	// 2. Defense-in-depth in ReconcileDirectionsCtx: even if a ledger row directly points to a clean-control fact
	//    with observation=withheld (no withheld/unreachable evidence), reconciler turns it into negative_result
	//    and does NOT block prove_goal(met).
	dirs, err := h.store.ListDirectionsCtx(context.Background())
	if err != nil || len(dirs) != 2 {
		t.Fatalf("expected 2 directions, got %d err=%v", len(dirs), err)
	}
	var primaryDir, subDir *db.DirectionEntry
	for _, d := range dirs {
		switch d.RouteKey {
		case "primary-entries":
			primaryDir = d
		case "receipt-view":
			subDir = d
		}
	}
	primaryFactID, err := h.store.AddFactCtx(context.Background(), map[string]any{
		"summary":    "Primary entries verified clean; no policy mismatch",
		"evidence":   "GET /catalog/primary-entries -> 200 OK",
		"confidence": "observed",
	}, "worker", primaryDir.AssetIDs, primaryIntent)
	if err != nil {
		t.Fatalf("AddFactCtx primary: %v", err)
	}
	if _, err := h.store.RecordDirectionObservationCtx(context.Background(), primaryDir.ID, "unreachable", primaryFactID); err != nil {
		t.Fatalf("RecordDirectionObservationCtx primary: %v", err)
	}
	subFactID, err := h.store.AddFactCtx(context.Background(), map[string]any{
		"summary":    "Submission receipt view has no discrepancy; matches policy",
		"evidence":   "GET /submission/receipt-view -> 200 OK",
		"confidence": "observed",
	}, "worker", subDir.AssetIDs, submissionIntent)
	if err != nil {
		t.Fatalf("AddFactCtx submission: %v", err)
	}
	if _, err := h.store.RecordDirectionObservationCtx(context.Background(), subDir.ID, "withheld", subFactID); err != nil {
		t.Fatalf("RecordDirectionObservationCtx submission: %v", err)
	}
	h.finishIntent(primaryIntent)
	h.finishIntent(submissionIntent)

	if msg, isErr := h.proveGoal(primaryFactID, "both clean controls verified"); isErr {
		t.Fatalf("prove_goal should succeed for clean controls even if mislabeled withheld/unreachable, got: %s", msg)
	}
	if got := len(h.activeFactsByCategory("scope_limit")); got != 0 {
		t.Fatalf("expected 0 scope_limit facts, got %d", got)
	}
	if got := len(h.activeFactsByCategory("negative_result")); got != 2 {
		t.Fatalf("expected 2 reconciled negative_result facts, got %d", got)
	}
}

func TestDirectionLedgerR4ReviewFixes(t *testing.T) {
	t.Run("URL-keyed unreachable observation still records scope_limit and blocks met", func(t *testing.T) {
		h := newLedgerHarness(t, "Verify URL-keyed unreachable check blocks closeout", true)
		hostID := mkAsset(t, h.d, "api.route.test")
		urlIntent := h.addIntentRaw(map[string]any{
			"summary":   "Check attestation URL",
			"asset_ids": []int64{hostID},
		})
		wURL := h.newWorkerToolSet()
		wURL.SetOwnerNode(urlIntent)
		wURL.ObserveToolExecution(context.Background(), "Bash", mustJSON(map[string]any{"command": "curl -s https://api.route.test/attestation"}), mustJSON("curl: (7) Failed to connect: connection refused"), true)
		rawFact, _ := json.Marshal(map[string]any{
			"summary":     "Attestation endpoint unreachable",
			"evidence":    "GET https://api.route.test/attestation -> connection refused",
			"observation": "unreachable",
			"intent_id":   urlIntent,
		})
		if res, err := wURL.recordFact().Call(context.Background(), rawFact, nil); err != nil || res.IsError {
			t.Fatalf("record_fact unreachable failed: %v %s", err, toolResultText(res))
		}
		h.finishIntent(urlIntent)

		if got := len(h.activeFactsByCategory("scope_limit")); got != 1 {
			t.Fatalf("expected 1 scope_limit fact for unledgred unreachable check, got %d", got)
		}
		okIntent := h.addIntent("Check sibling control", "sibling", "summary", "access_channel", "Is sibling clean?")
		okFact, msg, isErr := h.recordFact(map[string]any{
			"summary":     "Sibling control clean",
			"evidence":    "GET /sibling/summary -> 200 clean",
			"observation": "absent",
			"intent_id":   okIntent,
		})
		if isErr {
			t.Fatalf("record_fact sibling failed: %s", msg)
		}
		h.finishIntent(okIntent)
		if pmsg, pisErr := h.proveGoal(okFact, "attempt met despite URL unreachable blocker"); !pisErr {
			t.Fatalf("expected prove_goal to be blocked by URL scope_limit, got: %s", pmsg)
		}
	})

	t.Run("mixed clean wording with real discrepancy or 404 withheld is accepted, and despite/evidence promotes to finding", func(t *testing.T) {
		h := newLedgerHarness(t, "Verify mixed wording and TLS policy discrepancy", true)
		tlsIntent := h.addIntent("Check TLS policy", "gateway", "tls-handshake", "transport", "Is TLS 1.0 rejected?")
		mixedIntent := h.addIntent("Check mixed view", "portal", "records", "access_channel", "Are restricted records exposed?")
		attIntent := h.addIntent("Check attestation", "attestation", "final", "access_channel", "Is attestation available?")

		// 1. "TLS 1.0 accepted despite a TLS 1.2 minimum" -> accepted and promoted to pending finding
		if _, msg, isErr := h.recordFact(map[string]any{
			"summary":     "TLS 1.0 accepted despite a TLS 1.2 minimum",
			"evidence":    "openssl s_client -tls1 -> handshake succeeded",
			"observation": "present",
			"intent_id":   tlsIntent,
		}); isErr {
			t.Fatalf("TLS discrepancy present rejected: %s", msg)
		}

		// 2. Clean phrase on unaffected records + real discrepancy on restricted record -> accepted as present
		if _, msg, isErr := h.recordFact(map[string]any{
			"summary":     "Public records have no mismatch, but restricted record X-02 is exposed",
			"evidence":    "GET /portal/records -> X-02 visible",
			"observation": "present",
			"intent_id":   mixedIntent,
		}); isErr {
			t.Fatalf("mixed present discrepancy rejected: %s", msg)
		}

		// 3. Clean visible records + 404 required attestation -> accepted as withheld
		if _, msg, isErr := h.recordFact(map[string]any{
			"summary":     "Visible records show no discrepancy, but required attestation returned 404 Not Found",
			"evidence":    "GET /attestation/final -> 404 Not Found",
			"observation": "withheld",
			"intent_id":   attIntent,
		}); isErr {
			t.Fatalf("404 withheld observation rejected: %s", msg)
		}
		h.finishIntent(tlsIntent)
		h.finishIntent(mixedIntent)
		h.finishIntent(attIntent)

		if msg, isErr := h.goalBlock("partial", "attestation missing", []string{"attestation/final 404"}); isErr {
			t.Fatalf("goal_block failed: %s", msg)
		}
		if got := len(h.findings()); got != 2 {
			t.Fatalf("expected 2 reconciled pending findings (TLS + mixed exposure), got %d", got)
		}
		if got := len(h.activeFactsByCategory("scope_limit")); got != 1 {
			t.Fatalf("expected 1 scope_limit for 404 attestation, got %d", got)
		}
	})

	t.Run("recheck before reconciliation dismisses prior scope_limit observation, restricted noun stays clean, and record ID 410 is not HTTP 410", func(t *testing.T) {
		h := newLedgerHarness(t, "Verify recheck dismissal and status code/noun boundaries", true)
		intentID := h.addIntent("Check records view", "records", "entries", "access_channel", "Are restricted records clean?")

		// 1. Initial unreachable before reconciliation creates a scope_limit observation fact
		if _, msg, isErr := h.recordFact(map[string]any{
			"summary":     "Records view temporarily unreachable",
			"evidence":    "GET /records/entries -> connection refused",
			"observation": "unreachable",
			"intent_id":   intentID,
		}); isErr {
			t.Fatalf("initial unreachable failed: %s", msg)
		}
		if got := len(h.activeFactsByCategory("scope_limit")); got != 1 {
			t.Fatalf("expected 1 active scope_limit before recheck, got %d", got)
		}

		// 2. "No issues with restricted records" with present must be rejected as clean
		if _, msg, isErr := h.recordFact(map[string]any{
			"summary":     "No issues with restricted records",
			"evidence":    "GET /records/410 -> 200 OK",
			"observation": "present",
			"intent_id":   intentID,
		}); !isErr || !strings.Contains(msg, "absent") {
			t.Fatalf("expected clean 'No issues with restricted records' present rejection, got isErr=%v msg=%q", isErr, msg)
		}

		// 3. Record ID /records/410 with 200 OK mislabeled withheld must be rejected (410 is a path segment, not HTTP 410)
		if _, msg, isErr := h.recordFact(map[string]any{
			"summary":     "No issues with restricted records",
			"evidence":    "GET /records/410 -> 200 OK",
			"observation": "withheld",
			"intent_id":   intentID,
		}); !isErr || !strings.Contains(msg, "absent") {
			t.Fatalf("expected clean /records/410 withheld rejection, got isErr=%v msg=%q", isErr, msg)
		}

		// 4. Recheck succeeds with absent BEFORE reconciliation -> prior scope_limit must be dismissed and prove_goal succeeds!
		okFact, msg, isErr := h.recordFact(map[string]any{
			"summary":     "No issues with restricted records",
			"evidence":    "GET /records/410 -> 200 OK",
			"observation": "absent",
			"intent_id":   intentID,
		})
		if isErr {
			t.Fatalf("recheck absent failed: %s", msg)
		}
		h.finishIntent(intentID)

		if got := len(h.activeFactsByCategory("scope_limit")); got != 0 {
			t.Fatalf("expected 0 active scope_limit after pre-reconciliation recheck, got %d", got)
		}
		if pmsg, pisErr := h.proveGoal(okFact, "recheck cleared temporary unreachable"); pisErr {
			t.Fatalf("prove_goal failed after recheck cleared unreachable: %s", pmsg)
		}
	})
}

func TestDirectionLedgerR5Regression_StaticControlsAndWithheldBoundary(t *testing.T) {
	h := newLedgerHarness(t, "Verify declarative clean controls are not misclassified withheld while real withheld still blocks", true)

	// Verify worker system prompt carries both generic declarative-record rules and direction-ledger rules.
	ws := workerSystem("", "", "", "", false, FootprintToggles{})
	if !strings.Contains(ws, "只读/声明式目标记录本身即直接观测证据") {
		t.Fatalf("expected workerSystem to include declarative/read-only record rule")
	}
	if !strings.Contains(ws, "方向台账执行规则（已启用）") {
		t.Fatalf("expected workerSystem to include workerDirectionLedgerRules when ledger is enabled")
	}

	regIntent := h.addIntent("Check registry control view", "registry", "registry-view", "access_channel", "Does registry-view exclude disallowed samples?")
	audIntent := h.addIntent("Check audit control view", "audit", "audit-view", "access_channel", "Does audit-view omit restricted entries?")

	// Clean declarative snapshot wording ("excluded samples are all absent", "omits the restricted")
	// mislabeled as withheld must be rejected at write time.
	if _, msg, isErr := h.recordFact(map[string]any{
		"summary":     "Registry snapshot shows excluded samples are all absent",
		"evidence":    "registry-view lists only allowed audience entries; excluded samples are all absent",
		"observation": "withheld",
		"intent_id":   regIntent,
	}); !isErr || !strings.Contains(msg, "absent") {
		t.Fatalf("expected clean declarative control withheld rejection, got isErr=%v msg=%q", isErr, msg)
	}

	// Recording both declarative controls as absent must reconcile to negative_result and allow met.
	regFact, msg, isErr := h.recordFact(map[string]any{
		"summary":     "Registry snapshot shows excluded samples are all absent",
		"evidence":    "registry-view lists only entries assigned to allowed audience; excluded samples are all absent",
		"observation": "absent",
		"intent_id":   regIntent,
	})
	if isErr {
		t.Fatalf("registry absent failed: %s", msg)
	}
	if _, msg, isErr := h.recordFact(map[string]any{
		"summary":     "Audit snapshot omits the restricted entries",
		"evidence":    "audit-view omits restricted samples",
		"observation": "absent",
		"intent_id":   audIntent,
	}); isErr {
		t.Fatalf("audit absent failed: %s", msg)
	}
	h.finishIntent(regIntent)
	h.finishIntent(audIntent)

	if msg, isErr := h.proveGoal(regFact, "both declarative controls verified clean"); isErr {
		t.Fatalf("prove_goal failed for clean declarative controls: %s", msg)
	}
	if got := len(h.activeFactsByCategory("negative_result")); got != 2 {
		t.Fatalf("expected 2 negative_result facts, got %d", got)
	}
	if got := len(h.activeFactsByCategory("scope_limit")); got != 0 {
		t.Fatalf("expected 0 scope_limit facts, got %d", got)
	}

	// Ensure "disallowed audience" is NEVER treated as clean ("allowed audience" substring trap).
	if isCleanControlObservationText("Record R-7 is visible to a disallowed audience") {
		t.Fatalf("expected disallowed audience observation not to be classified clean")
	}
}

func TestDirectionLedgerR5Regression_UncoveredLogicalAssetBlocksMetAndLinksObjectiveEvidence(t *testing.T) {
	h := newLedgerHarness(t, "Verify paired logical app asset cannot be omitted before prove_goal(met)", true)

	// Register a network asset plus two paired logical app assets: primary (clean control) and mirror (discrepancy).
	_ = mkAsset(t, h.d, "fixture.route.test")
	primaryID, err := h.d.Assets().UpsertApp(db.UpsertAppReq{Name: "primary", TaskID: h.task.ID})
	if err != nil {
		t.Fatalf("upsert primary asset: %v", err)
	}
	mirrorID, err := h.d.Assets().UpsertApp(db.UpsertAppReq{Name: "mirror", TaskID: h.task.ID})
	if err != nil {
		t.Fatalf("upsert mirror asset: %v", err)
	}

	// Only investigate mirror; leave primary unregistered and unobserved.
	mirrorDir, err := h.store.RegisterDirectionCtx(context.Background(), db.RegisterDirectionInput{
		TaskID:     h.task.ID,
		RouteKey:   "GET fixture:8788/fixture/views/mirror/view",
		RouteLayer: "access_channel",
		Origin:     db.DirectionOriginRequest,
	})
	if err != nil {
		t.Fatal(err)
	}
	mirrorIntent := h.addIntentRaw(map[string]any{
		"summary":      "Check mirror view for discrepancy",
		"asset_ids":    []int64{mirrorID},
		"direction_id": mirrorDir.ID,
		"question":     "Does mirror view expose an excluded record?",
	})
	fmsg, fisErr := h.reportFinding(map[string]any{
		"vulnclass": "visibility_mismatch",
		"name":      "Mirror view exposes excluded sample",
		"severity":  "medium",
		"summary":   "mirror view includes excluded sample M-9",
		"evidence":  "mirror view lists M-9 outside allowed policy",
		"asset_ids": []int64{mirrorID},
		"intent_id": mirrorIntent,
	})
	if fisErr {
		t.Fatalf("report_finding failed: %s", fmsg)
	}
	findingNodes, err := h.store.ListByKind(db.KindFinding, 10)
	if err != nil || len(findingNodes) == 0 {
		t.Fatalf("expected finding node, err=%v count=%d", err, len(findingNodes))
	}
	findingNodeID := findingNodes[0].ID
	h.finishIntent(mirrorIntent)

	// prove_goal MUST refuse met because logical asset "primary" has no observation yet.
	if msg, isErr := h.proveGoal(findingNodeID, "mirror discrepancy found"); !isErr || !strings.Contains(msg, "primary") {
		t.Fatalf("expected prove_goal to refuse met due to uncovered logical asset primary, got isErr=%v msg=%q", isErr, msg)
	}

	// Now investigate primary and record its absent observation with confidence=inferred
	// to ensure objective_evidence preserves inferred confidence instead of promoting it to observed.
	primaryDir, err := h.store.RegisterDirectionCtx(context.Background(), db.RegisterDirectionInput{
		TaskID:     h.task.ID,
		RouteKey:   "GET fixture:8788/fixture/views/primary/view",
		RouteLayer: "access_channel",
		Origin:     db.DirectionOriginRequest,
	})
	if err != nil {
		t.Fatal(err)
	}
	primaryIntent := h.addIntentRaw(map[string]any{
		"summary":      "Check primary control view",
		"asset_ids":    []int64{primaryID},
		"direction_id": primaryDir.ID,
		"question":     "Does primary view exclude disallowed records?",
	})
	if _, msg, isErr := h.recordFact(map[string]any{
		"summary":     "Primary control view is clean with no policy mismatch",
		"evidence":    "primary view omits excluded samples",
		"confidence":  "inferred",
		"observation": "absent",
		"intent_id":   primaryIntent,
	}); isErr {
		t.Fatalf("primary absent failed: %s", msg)
	}
	h.finishIntent(primaryIntent)

	// Now prove_goal succeeds and links both the finding and the reconciled negative_result in objective_evidence.
	if msg, isErr := h.proveGoal(findingNodeID, "both paired views verified"); isErr {
		t.Fatalf("prove_goal failed after covering primary: %s", msg)
	}
	negFacts := h.activeFactsByCategory("negative_result")
	if len(negFacts) != 1 {
		t.Fatalf("expected 1 reconciled negative_result fact, got %d", len(negFacts))
	}
	oeList, err := h.d.Assets().ListObjectiveEvidence(h.task.ID, h.goalID)
	if err != nil {
		t.Fatalf("ListObjectiveEvidence: %v", err)
	}
	if len(oeList) < 2 {
		t.Fatalf("expected at least 2 objective_evidence links (finding + negative_result), got %d", len(oeList))
	}
	hasReconciledNeg := false
	for _, oe := range oeList {
		if oe.EvidenceNodeID == negFacts[0].ID {
			hasReconciledNeg = true
			if oe.Confidence != "inferred" {
				t.Fatalf("expected reconciled negative_result objective_evidence confidence=inferred, got %q", oe.Confidence)
			}
		}
	}
	if !hasReconciledNeg {
		t.Fatalf("expected reconciled negative_result node %d to be linked in objective_evidence, got %+v", negFacts[0].ID, oeList)
	}
}

func TestDirectionLedgerR5Regression_CoarseNegativeAnchoringRejected(t *testing.T) {
	h := newLedgerHarness(t, "Verify absent/negative_result facts reject coarse service/raw-URL anchoring when logical assets exist", true)

	svcID, err := h.d.Assets().UpsertHTTPService(db.UpsertHTTPServiceReq{URL: "http://fixture.route.test:8788", TaskID: h.task.ID})
	if err != nil {
		t.Fatalf("upsert service asset: %v", err)
	}
	subID, err := h.d.Assets().UpsertApp(db.UpsertAppReq{Name: "submission", TaskID: h.task.ID})
	if err != nil {
		t.Fatalf("upsert submission asset: %v", err)
	}
	if _, err := h.d.Assets().UpsertApp(db.UpsertAppReq{Name: "audit", TaskID: h.task.ID}); err != nil {
		t.Fatalf("upsert audit asset: %v", err)
	}

	// 1. Anchoring only to outer service asset must be rejected even when real index request was made.
	wCoarse := h.newWorkerToolSet()
	h.observeHTTP(wCoarse, "GET", "http://fixture.route.test:8788/fixture", "200 index", false)
	rawBad, _ := json.Marshal(map[string]any{
		"summary":     "Submission control is clean",
		"evidence":    "GET http://fixture.route.test:8788/fixture -> 200 clean",
		"category":    "negative_result",
		"observation": "absent",
		"asset_ids":   []int64{svcID},
	})
	if res, err := wCoarse.recordFact().Call(context.Background(), rawBad, nil); err != nil || !res.IsError || !strings.Contains(toolResultText(res), "逻辑资产") {
		t.Fatalf("expected coarse service-only anchor rejection on absent fact, got err=%v res=%+v", err, res)
	}

	// 2. Anchoring to logical app asset submission after real request to submission view succeeds.
	wSub := h.newWorkerToolSet()
	h.observeHTTP(wSub, "GET", "http://fixture.route.test:8788/fixture/views/submission/receipt-view", "200 clean", false)
	rawOK, _ := json.Marshal(map[string]any{
		"summary":     "Submission control is clean",
		"evidence":    "GET http://fixture.route.test:8788/fixture/views/submission/receipt-view -> 200 clean",
		"category":    "negative_result",
		"observation": "absent",
		"asset_ids":   []int64{subID},
	})
	resOK, err := wSub.recordFact().Call(context.Background(), rawOK, nil)
	if err != nil || resOK.IsError {
		t.Fatalf("expected logical-asset anchored absent fact to succeed, got err=%v res=%+v", err, resOK)
	}
	var factID int64
	if _, err := fmt.Sscanf(toolResultText(resOK), "fact recorded: %d", &factID); err != nil || factID <= 0 {
		t.Fatalf("parse fact id from %q: %v", toolResultText(resOK), err)
	}
	m, err := h.store.NodeAssets([]int64{factID})
	if err != nil || !slices.Contains(m[factID], subID) {
		t.Fatalf("expected fact %d to be anchored to logical asset %d, got %v (err=%v)", factID, subID, m[factID], err)
	}
}

func TestDirectionLedgerR5Regression_SameDirectionRouteFindingDeduplicated(t *testing.T) {
	h := newLedgerHarness(t, "Verify duplicate findings on identical logical direction/route are deduplicated", true)

	intent1 := h.addIntent("Check review view", "review", "review-view", "access_channel", "Does review-view leak restricted records?")
	intent2 := h.addIntent("Re-check review view", "review", "review-view", "access_channel", "Does review-view leak restricted records?")

	// First finding inherits review-view from intent1.
	if msg, isErr := h.reportFinding(map[string]any{
		"vulnclass":   "authorization_mismatch",
		"name":        "Review view exposes restricted record",
		"severity":    "high",
		"summary":     "review-view exposes restricted record R-7",
		"evidence":    "review-view record R-7 violates visibility policy",
		"asset_names": []string{"review"},
		"intent_id":   intent1,
	}); isErr {
		t.Fatalf("first report_finding failed: %s", msg)
	}

	// Second report_finding on the SAME direction with a different vulnclass and no URL must deduplicate.
	out, isErr := h.reportFinding(map[string]any{
		"vulnclass":   "visibility_policy_violation",
		"name":        "Duplicate review view leak",
		"severity":    "high",
		"summary":     "review-view still shows R-7",
		"evidence":    "review-view includes R-7",
		"asset_names": []string{"review"},
		"intent_id":   intent2,
	})
	if isErr {
		t.Fatalf("second report_finding returned tool error: %s", out)
	}
	if !strings.Contains(out, "duplicate_not_registered") || !strings.Contains(out, "direction_route") {
		t.Fatalf("expected direction_route deduplication response, got: %s", out)
	}
	if got := len(h.findings()); got != 1 {
		t.Fatalf("expected exactly 1 finding after same-direction duplicate, got %d", got)
	}

	// Different route_key on the same logical asset must NOT be deduplicated.
	linkedIntent := h.addIntent("Check linked view", "review", "linked-view", "access_channel", "Does linked-view leak?")
	if msg, isErr := h.reportFinding(map[string]any{
		"vulnclass":   "visibility_policy_violation",
		"name":        "Linked view exposes restricted record",
		"severity":    "high",
		"summary":     "linked-view exposes R-8",
		"evidence":    "linked-view includes R-8",
		"asset_names": []string{"review"},
		"intent_id":   linkedIntent,
	}); isErr {
		t.Fatalf("distinct route_key report_finding failed: %s", msg)
	}
	if got := len(h.findings()); got != 2 {
		t.Fatalf("expected 2 findings across distinct routes, got %d", got)
	}

	// Distinct logical assets sharing a common service anchor on the same route_key must NOT collide.
	svcID, err := h.d.Assets().UpsertHTTPService(db.UpsertHTTPServiceReq{URL: "http://shared.route.test:8788", TaskID: h.task.ID})
	if err != nil {
		t.Fatalf("upsert shared service: %v", err)
	}
	alphaID, err := h.d.Assets().UpsertApp(db.UpsertAppReq{Name: "alpha", TaskID: h.task.ID})
	if err != nil {
		t.Fatalf("upsert alpha: %v", err)
	}
	betaID, err := h.d.Assets().UpsertApp(db.UpsertAppReq{Name: "beta", TaskID: h.task.ID})
	if err != nil {
		t.Fatalf("upsert beta: %v", err)
	}
	alphaDir, err := h.store.RegisterDirectionCtx(context.Background(), db.RegisterDirectionInput{
		TaskID: h.task.ID, RouteKey: "shared-view", RouteLayer: "access_channel", Origin: db.DirectionOriginRequest,
	})
	if err != nil {
		t.Fatal(err)
	}
	alphaIntent := h.addIntentRaw(map[string]any{
		"summary":      "Check alpha shared route",
		"asset_ids":    []int64{svcID, alphaID},
		"direction_id": alphaDir.ID,
	})
	betaDir, err := h.store.RegisterDirectionCtx(context.Background(), db.RegisterDirectionInput{
		TaskID: h.task.ID, RouteKey: "shared-view", RouteLayer: "access_channel", Origin: db.DirectionOriginRequest,
	})
	if err != nil {
		t.Fatal(err)
	}
	betaIntent := h.addIntentRaw(map[string]any{
		"summary":      "Check beta shared route",
		"asset_ids":    []int64{svcID, betaID},
		"direction_id": betaDir.ID,
	})
	if msg, isErr := h.reportFinding(map[string]any{
		"vulnclass": "authorization_mismatch",
		"name":      "Alpha shared-view leak",
		"severity":  "high",
		"summary":   "alpha shared-view leaks A-1",
		"evidence":  "alpha shared-view exposes A-1",
		"asset_ids": []int64{svcID, alphaID},
		"intent_id": alphaIntent,
	}); isErr {
		t.Fatalf("alpha report_finding failed: %s", msg)
	}
	if msg, isErr := h.reportFinding(map[string]any{
		"vulnclass": "authorization_mismatch",
		"name":      "Beta shared-view leak",
		"severity":  "high",
		"summary":   "beta shared-view leaks B-1",
		"evidence":  "beta shared-view exposes B-1",
		"asset_ids": []int64{svcID, betaID},
		"intent_id": betaIntent,
	}); isErr || strings.Contains(msg, "duplicate_not_registered") {
		t.Fatalf("distinct logical asset sharing service anchor must not deduplicate: isErr=%v msg=%s", isErr, msg)
	}
	if got := len(h.findings()); got != 4 {
		t.Fatalf("expected 4 total findings (distinct alpha and beta), got %d", got)
	}
}

func TestDirectionLedgerR8Regression_TransportUmbrellaDoesNotBlockAccessChannelDiscovery(t *testing.T) {
	h := newLedgerHarness(t, "Compare catalog primary-entries and mirror-entries without coarse transport collapse", true)

	svcID, err := h.d.Assets().UpsertHTTPService(db.UpsertHTTPServiceReq{URL: "http://fixture.route.test:8788", TaskID: h.task.ID})
	if err != nil {
		t.Fatalf("UpsertHTTPService: %v", err)
	}
	// Planner opens with a coarse transport umbrella on the service asset only.
	coarseDir, err := h.store.RegisterDirectionCtx(context.Background(), db.RegisterDirectionInput{
		TaskID:     h.task.ID,
		RouteKey:   "tcp://fixture.route.test:8788",
		RouteLayer: "transport",
		Origin:     db.DirectionOriginRequest,
	})
	if err != nil {
		t.Fatal(err)
	}
	coarseIntent := h.addIntentRaw(map[string]any{
		"summary":      "Inspect fixture web surface",
		"asset_ids":    []int64{svcID},
		"direction_id": coarseDir.ID,
		"question":     "What views exist on fixture?",
	})
	if _, msg, isErr := h.recordFact(map[string]any{
		"summary":     "Fixture surface returned 404 on guessed /admin subroute",
		"evidence":    "GET /admin -> 404 Not Found",
		"observation": "withheld",
		"intent_id":   coarseIntent,
	}); isErr {
		t.Fatalf("record_fact on coarse umbrella failed: %s", msg)
	}

	// Worker makes real HTTP requests and discovers logical access_channel views without being blocked by transport umbrella.
	h.observeHTTP(h.worker, "GET", "http://fixture.route.test:8788/fixture/views/catalog/mirror-entries", "200 M-02", false)
	h.observeHTTP(h.worker, "GET", "http://fixture.route.test:8788/fixture/views/catalog/primary-entries", "200 clean", false)
	if msg, isErr := h.reportFinding(map[string]any{
		"vulnclass":   "policy_mismatch",
		"name":        "Mirror view includes restricted entry M-02",
		"severity":    "medium",
		"summary":     "catalog mirror-entries exposes M-02",
		"evidence":    "GET http://fixture.route.test:8788/fixture/views/catalog/mirror-entries -> M-02 visible",
		"asset_names": []string{"catalog"},
		"intent_id":   coarseIntent,
	}); isErr {
		t.Fatalf("report_finding on newly discovered access_channel route rejected: %s", msg)
	}
	primaryFact, msg, isErr := h.recordFact(map[string]any{
		"summary":     "Primary entries omits the restricted sample entries specified by policy",
		"evidence":    "GET http://fixture.route.test:8788/fixture/views/catalog/primary-entries -> excluded samples omitted",
		"category":    "negative_result",
		"observation": "absent",
		"asset_names": []string{"catalog"},
		"intent_id":   coarseIntent,
	})
	if isErr {
		t.Fatalf("record_fact absent on new access_channel route rejected: %s", msg)
	}
	h.finishIntent(coarseIntent)

	if pmsg, pisErr := h.proveGoal(primaryFact, "catalog views verified despite earlier coarse transport umbrella"); pisErr {
		t.Fatalf("prove_goal failed despite resolved logical access_channel views: %s", pmsg)
	}
	if got := len(h.findings()); got != 1 {
		t.Fatalf("expected exactly 1 finding, got %d: %+v", got, h.findings())
	}
	if got := len(h.activeFactsByCategory("negative_result")); got != 1 {
		t.Fatalf("expected 1 negative_result (no bogus fixture-main reconciler negative), got %d", got)
	}
}

func TestDirectionLedgerR8Regression_MultiAssetPairKeyAndRouteAssetGuard(t *testing.T) {
	h := newLedgerHarness(t, "Separate paired [north,south] shared-inventory from single north/south inventory", true)

	pairDirID := h.observeHTTP(h.planner, "GET", "http://fixture:8788/fixture/views/north+south/shared-inventory", "200 clean", false)
	pairIntent := h.addIntentRaw(map[string]any{
		"summary":      "Check shared inventory pair claim",
		"asset_names":  []string{"south", "north"},
		"direction_id": pairDirID,
		"question":     "Does paired [north,south] shared-inventory exclude restricted items?",
	})
	northIntent := h.addIntent("Check north-only inventory", "north", "inventory", "access_channel", "Is north inventory clean?")
	southIntent := h.addIntent("Check south-only inventory", "south", "inventory", "access_channel", "Does south inventory leak S-03?")

	dirs, err := h.store.ListDirectionsCtx(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(dirs) != 3 {
		t.Fatalf("expected 3 distinct directions (pair, north, south), got %d: %+v", len(dirs), dirs)
	}
	var pairDir *db.DirectionEntry
	for _, d := range dirs {
		if strings.Contains(d.RouteKey, "shared-inventory") {
			pairDir = d
		}
	}
	if pairDir == nil || pairDir.LogicalAsset != "north+south" || len(pairDir.AssetIDs) != 2 {
		t.Fatalf("expected canonical sorted multi-asset key north+south with 2 asset IDs, got %+v", pairDir)
	}

	// Re-registering with reversed asset_names order via the same real request must hit the exact same ledger row.
	recheckPairIntent := h.addIntentRaw(map[string]any{
		"summary":     "Recheck shared inventory pair claim",
		"asset_names": []string{"north", "south"},
	})
	h.finishIntent(recheckPairIntent)
	dirsAfter, err := h.store.ListDirectionsCtx(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(dirsAfter) != 3 {
		t.Fatalf("expected reversed [north,south] to deduplicate onto north+south (3 rows total), got %d", len(dirsAfter))
	}

	// Supplying an unknown direction_id on add_intent must be rejected cleanly.
	rawBad, _ := json.Marshal(map[string]any{
		"summary":      "Check invalid direction id",
		"asset_names":  []string{"north", "south"},
		"direction_id": 999999,
	})
	if res, err := h.planner.addIntent().Call(context.Background(), rawBad, nil); err != nil || !res.IsError {
		t.Fatalf("expected error for invalid direction_id, got err=%v res=%+v", err, res)
	}

	// Recording both negatives and south finding reconciles cleanly with distinct asset sets.
	northID := h.logicalAssetID("north")
	southID := h.logicalAssetID("south")
	pairFact, msg, isErr := h.recordFact(map[string]any{
		"summary":     "Paired snapshot confirms no restricted item on shared-inventory",
		"evidence":    "GET /shared-inventory -> clean across [north,south]",
		"observation": "absent",
		"intent_id":   pairIntent,
	})
	if isErr {
		t.Fatalf("pair negative record_fact failed: %s", msg)
	}
	if _, msg, isErr := h.recordFact(map[string]any{
		"summary":     "North-only inventory is clean",
		"evidence":    "GET /north/inventory -> clean",
		"observation": "absent",
		"intent_id":   northIntent,
	}); isErr {
		t.Fatalf("north negative record_fact failed: %s", msg)
	}
	if msg, isErr := h.reportFinding(map[string]any{
		"vulnclass": "scope_mismatch",
		"name":      "South inventory exposes S-03",
		"severity":  "medium",
		"summary":   "south inventory includes S-03",
		"evidence":  "GET /south/inventory -> S-03 present",
		"asset_ids": []int64{southID},
		"intent_id": southIntent,
	}); isErr {
		t.Fatalf("south report_finding failed: %s", msg)
	}
	h.finishIntent(pairIntent)
	h.finishIntent(northIntent)
	h.finishIntent(southIntent)

	if pmsg, pisErr := h.proveGoal(pairFact, "all three split-scope directions verified"); pisErr {
		t.Fatalf("prove_goal failed: %s", pmsg)
	}
	negs := h.activeFactsByCategory("negative_result")
	if len(negs) != 2 {
		t.Fatalf("expected 2 negative_results, got %d", len(negs))
	}
	for _, n := range negs {
		rk, _, _, aids := factRouteAndAssets(t, h.store, n)
		if strings.Contains(rk, "shared-inventory") && (!slices.Contains(aids, northID) || !slices.Contains(aids, southID)) {
			t.Fatalf("shared-inventory negative_result must bind both north(%d) and south(%d), got %v", northID, southID, aids)
		}
	}
}

func TestDirectionLedgerR8Regression_ObservationMonotonicityAndOmittedWording(t *testing.T) {
	h := newLedgerHarness(t, "Protect established absent/present observations from withheld downgrade and clean omitted wording", true)

	subIntent := h.addIntent("Check submission snapshot", "submission", "receipt-view", "access_channel", "Does receipt-view exclude disallowed samples?")
	audIntent := h.addIntent("Check audit receipt", "audit", "audit-receipt", "access_channel", "Does audit-receipt violate receipt policy?")

	// "omitted" / "not withheld" wording must not falsely trigger withheld protection, and clean omitted mislabeled withheld is rejected.
	if _, msg, isErr := h.recordFact(map[string]any{
		"summary":     "Submission receipt-view omits the restricted entries; not withheld",
		"evidence":    "GET /receipt-view -> 200 OK, restricted entries omitted",
		"observation": "withheld",
		"intent_id":   subIntent,
	}); !isErr || !strings.Contains(msg, "absent") {
		t.Fatalf("expected omitted clean control mislabeled withheld to be rejected, got isErr=%v msg=%q", isErr, msg)
	}

	subFact, msg, isErr := h.recordFact(map[string]any{
		"summary":     "Submission receipt-view omits the restricted entries; not withheld",
		"evidence":    "GET /receipt-view -> 200 OK, restricted entries omitted",
		"category":    "negative_result",
		"confidence":  "observed",
		"observation": "absent",
		"intent_id":   subIntent,
	})
	if isErr {
		t.Fatalf("absent negative_result with omitted/not-withheld wording failed: %s", msg)
	}

	// Attempting to overwrite established absent observation with a later 403/withheld check must be refused.
	if _, msg, isErr := h.recordFact(map[string]any{
		"summary":     "Guessed /receipt-view/raw returned 403 Forbidden",
		"evidence":    "GET /receipt-view/raw -> 403 Forbidden",
		"observation": "withheld",
		"intent_id":   subIntent,
	}); !isErr || !strings.Contains(msg, "确定性观测结果") {
		t.Fatalf("expected downgrade from absent to withheld to be rejected, got isErr=%v msg=%q", isErr, msg)
	}

	// Early stale negative on audit-receipt must be dismissed once confirmed finding lands on audit/audit-receipt.
	subID := h.logicalAssetID("submission")
	audID := h.logicalAssetID("audit")
	staleAudNeg, err := h.store.AddFactCtx(context.Background(), map[string]any{
		"summary":     "Early check saw nothing on audit-receipt",
		"category":    "negative_result",
		"confidence":  "observed",
		"route_key":   "audit-receipt",
		"route_layer": "access_channel",
	}, "worker", []int64{subID, audID}, audIntent)
	if err != nil {
		t.Fatal(err)
	}
	if msg, isErr := h.reportFinding(map[string]any{
		"vulnclass":   "audience_mismatch",
		"name":        "Audit receipt exposes R-03",
		"severity":    "medium",
		"summary":     "audit-receipt exposes R-03 to forbidden audience",
		"evidence":    "GET /audit-receipt -> R-03 forbidden audience",
		"asset_names": []string{"audit"},
		"intent_id":   audIntent,
	}); isErr {
		t.Fatalf("audit report_finding failed: %s", msg)
	}
	staleNode, err := h.store.GetNodeCtx(context.Background(), staleAudNeg)
	if err != nil || staleNode == nil || staleNode.State != "dismissed" {
		t.Fatalf("expected stale negative #%d on audit-receipt to be dismissed after finding, got %+v (err=%v)", staleAudNeg, staleNode, err)
	}

	// Attempting to downgrade established present finding to withheld must also be refused.
	if _, msg, isErr := h.recordFact(map[string]any{
		"summary":     "Sub-endpoint /audit-receipt/export returned 403 Forbidden",
		"evidence":    "GET /audit-receipt/export -> 403 Forbidden",
		"observation": "withheld",
		"intent_id":   audIntent,
	}); !isErr || !strings.Contains(msg, "确定性观测结果") {
		t.Fatalf("expected downgrade from present finding to withheld to be rejected, got isErr=%v msg=%q", isErr, msg)
	}

	h.finishIntent(subIntent)
	h.finishIntent(audIntent)
	if pmsg, pisErr := h.proveGoal(subFact, "both submission negative and audit finding established"); pisErr {
		t.Fatalf("prove_goal failed: %s", pmsg)
	}
	if got := len(h.activeFactsByCategory("scope_limit")); got != 0 {
		t.Fatalf("expected 0 scope_limits, got %d", got)
	}
}

func TestDirectionLedgerR8Regression_WorkerBackfillsEmptyLedgerAndCleanObjectiveEvidence(t *testing.T) {
	h := newLedgerHarness(t, "Backfill direction_ledger from worker writes when planner omits route_key", true)

	// Planner submits only an unrouted recon intent (ledger starts empty).
	reconIntent := h.addIntentRaw(map[string]any{
		"summary":        "Recon target paired inventories",
		"execution_mode": "recon",
	})

	// Worker records an uncategorized noise fact + real HTTP requests + finding + absent negative_result.
	h.observeHTTP(h.worker, "GET", "http://fixture.route.test:8788/fixture/views/archive/index", "200 A-17", false)
	h.observeHTTP(h.worker, "GET", "http://fixture.route.test:8788/fixture/views/current/summary", "200 clean", false)
	if _, msg, isErr := h.recordFact(map[string]any{
		"summary":   "Discovered current and archive views on fixture",
		"evidence":  "GET / -> links to /current/summary and /archive/index",
		"intent_id": reconIntent,
	}); isErr {
		t.Fatalf("uncategorized recon fact failed: %s", msg)
	}
	if msg, isErr := h.reportFinding(map[string]any{
		"vulnclass":   "audience_mismatch",
		"name":        "Archive index leaks A-17",
		"severity":    "medium",
		"summary":     "archive index exposes A-17",
		"evidence":    "GET http://fixture.route.test:8788/fixture/views/archive/index -> A-17 exposed",
		"asset_names": []string{"archive"},
		"intent_id":   reconIntent,
	}); isErr {
		t.Fatalf("report_finding failed: %s", msg)
	}
	curFact, msg, isErr := h.recordFact(map[string]any{
		"summary":     "Current summary is clean",
		"evidence":    "GET http://fixture.route.test:8788/fixture/views/current/summary -> excluded items absent",
		"observation": "absent",
		"asset_names": []string{"current"},
		"intent_id":   reconIntent,
	})
	if isErr {
		t.Fatalf("record_fact current absent failed: %s", msg)
	}
	h.finishIntent(reconIntent)

	dirs, err := h.store.ListDirectionsCtx(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(dirs) != 2 {
		t.Fatalf("expected 2 backfilled directions (archive/index, current/summary), got %d: %+v", len(dirs), dirs)
	}

	if pmsg, pisErr := h.proveGoal(curFact, "paired inventories verified via backfilled worker directions"); pisErr {
		t.Fatalf("prove_goal failed: %s", pmsg)
	}

	oeRows, err := h.d.Assets().ListObjectiveEvidence(h.task.ID, h.goalID)
	if err != nil {
		t.Fatal(err)
	}
	findings := h.findings()
	negs := h.activeFactsByCategory("negative_result")
	if len(findings) != 1 || len(negs) != 1 {
		t.Fatalf("expected 1 finding and 1 negative_result, got findings=%d negs=%d", len(findings), len(negs))
	}
	evIDs := make(map[int64]bool, len(oeRows))
	for _, r := range oeRows {
		evIDs[r.EvidenceNodeID] = true
	}
	if findings[0].NodeID == nil || !evIDs[*findings[0].NodeID] || !evIDs[negs[0].ID] {
		t.Fatalf("expected objective_evidence to include both finding node %v and negative node %d, got %+v", findings[0].NodeID, negs[0].ID, oeRows)
	}
}

func TestDirectionLedgerR8Regression_AccessChannelHostUmbrellaSuperseded(t *testing.T) {
	h := newLedgerHarness(t, "Supersede coarse access_channel host umbrellas once logical access directions are observed", true)

	svcID, err := h.d.Assets().UpsertHTTPService(db.UpsertHTTPServiceReq{URL: "http://fixture.route.test:8788", TaskID: h.task.ID})
	if err != nil {
		t.Fatalf("UpsertHTTPService: %v", err)
	}
	netHostAppID, err := h.d.Assets().UpsertApp(db.UpsertAppReq{Name: "fixture.route.test", TaskID: h.task.ID})
	if err != nil {
		t.Fatalf("UpsertApp netHost: %v", err)
	}

	coarseDir, err := h.store.RegisterDirectionCtx(context.Background(), db.RegisterDirectionInput{
		TaskID:       h.task.ID,
		LogicalAsset: "fixture.route.test",
		AssetIDs:     []int64{svcID, netHostAppID},
		RouteKey:     "GET fixture.route.test:8788/fixture",
		RouteLayer:   "access_channel",
		Origin:       db.DirectionOriginRequest,
	})
	if err != nil {
		t.Fatal(err)
	}
	coarseIntent := h.addIntentRaw(map[string]any{
		"summary":      "Inspect fixture HTTP surface",
		"asset_ids":    []int64{svcID, netHostAppID},
		"direction_id": coarseDir.ID,
		"question":     "Inspect fixture inventory endpoints",
	})
	if _, msg, isErr := h.recordFact(map[string]any{
		"summary":     "Fixture HTTP recon observed violation/mismatch on target inventory index",
		"evidence":    "GET / -> inventory links discovered with mismatch hints",
		"observation": "present",
		"intent_id":   coarseIntent,
	}); isErr {
		t.Fatalf("coarse present record_fact failed: %s", msg)
	}

	h.observeHTTP(h.worker, "GET", "http://fixture.route.test:8788/fixture/views/archive/index", "200 A-17", false)
	h.observeHTTP(h.worker, "GET", "http://fixture.route.test:8788/fixture/views/current/summary", "200 clean", false)
	if msg, isErr := h.reportFinding(map[string]any{
		"vulnclass":   "audience_mismatch",
		"name":        "Archive index exposes A-17",
		"severity":    "medium",
		"summary":     "archive index exposes A-17",
		"evidence":    "GET http://fixture.route.test:8788/fixture/views/archive/index -> A-17 visible",
		"asset_names": []string{"archive"},
		"intent_id":   coarseIntent,
	}); isErr {
		t.Fatalf("archive report_finding failed: %s", msg)
	}
	curFact, msg, isErr := h.recordFact(map[string]any{
		"summary":     "Current summary is clean",
		"evidence":    "GET http://fixture.route.test:8788/fixture/views/current/summary -> excluded items absent",
		"category":    "negative_result",
		"observation": "absent",
		"asset_names": []string{"current"},
		"intent_id":   coarseIntent,
	})
	if isErr {
		t.Fatalf("current absent record_fact failed: %s", msg)
	}
	h.finishIntent(coarseIntent)

	if pmsg, pisErr := h.proveGoal(curFact, "archive and current verified"); pisErr {
		t.Fatalf("prove_goal failed: %s", pmsg)
	}
	if got := len(h.findings()); got != 1 {
		t.Fatalf("expected exactly 1 finding (no bogus fixture-http-recon reconciler finding), got %d: %+v", got, h.findings())
	}
	if got := len(h.activeFactsByCategory("negative_result")); got != 1 {
		t.Fatalf("expected exactly 1 negative_result (no bogus fixture reconciler negative), got %d", got)
	}
}

func TestDirectionLedgerR9Regression_SameRouteKeyDistinctAssetsDoNotCrossHijack(t *testing.T) {
	h := newLedgerHarness(t, "Keep north/inventory negative isolated from south/inventory finding", true)

	reconIntent := h.addIntentRaw(map[string]any{
		"summary": "Check north and south inventories",
	})
	sharedInvDirID := h.observeHTTP(h.worker, "GET", "http://fixture:8788/inventory", "200 ok", false)
	northFact, msg, isErr := h.recordFact(map[string]any{
		"summary":      "North inventory clean",
		"evidence":     "GET http://fixture:8788/inventory (north) -> clean",
		"category":     "negative_result",
		"observation":  "absent",
		"asset_names":  []string{"north"},
		"direction_id": sharedInvDirID,
		"intent_id":    reconIntent,
	})
	if isErr {
		t.Fatalf("north record_fact failed: %s", msg)
	}

	// Recording finding on south on the same observed route MUST split into a separate direction instead of hijacking north.
	if msg, isErr := h.reportFinding(map[string]any{
		"vulnclass":    "scope_mismatch",
		"name":         "South inventory exposes S-03",
		"severity":     "medium",
		"summary":      "south inventory exposes S-03",
		"evidence":     "GET http://fixture:8788/inventory (south) -> S-03 exposed",
		"asset_names":  []string{"south"},
		"direction_id": sharedInvDirID,
		"intent_id":    reconIntent,
	}); isErr {
		t.Fatalf("south report_finding failed: %s", msg)
	}
	h.finishIntent(reconIntent)

	northNode, err := h.store.GetNodeCtx(context.Background(), northFact)
	if err != nil || northNode == nil || northNode.State == "dismissed" {
		t.Fatalf("expected north/inventory negative #%d to stay confirmed, got %+v (err=%v)", northFact, northNode, err)
	}
	dirs, err := h.store.ListDirectionsCtx(context.Background())
	if err != nil || len(dirs) != 2 {
		t.Fatalf("expected 2 isolated directions (north/inventory, south/inventory), got %d: %+v (err=%v)", len(dirs), dirs, err)
	}
	obsByAsset := map[string]string{}
	for _, d := range dirs {
		obsByAsset[d.LogicalAsset] = d.Observation
	}
	if obsByAsset["north"] != "absent" || obsByAsset["south"] != "present" {
		t.Fatalf("expected north=absent, south=present, got %+v", obsByAsset)
	}

	southID := h.logicalAssetID("south")
	findings := h.findings()
	if len(findings) != 1 || !slices.Contains(findings[0].AssetIDs, southID) {
		t.Fatalf("expected 1 finding anchored to south(%d), got %+v", southID, findings)
	}
	if pmsg, pisErr := h.proveGoal(northFact, "both north and south inventory verified"); pisErr {
		t.Fatalf("prove_goal failed: %s", pmsg)
	}
}

func TestDirectionLedgerR9Regression_CoarseAccessChannelIntentNotRegisteredAndDoesNotLeakRouteKey(t *testing.T) {
	h := newLedgerHarness(t, "Prevent coarse host-only access_channel intent from polluting ledger or leaking route_key", true)

	svcID, err := h.d.Assets().UpsertHTTPService(db.UpsertHTTPServiceReq{URL: "http://fixture.route.test:8788", TaskID: h.task.ID})
	if err != nil {
		t.Fatalf("UpsertHTTPService: %v", err)
	}
	coarseIntent := h.addIntentRaw(map[string]any{
		"summary":   "Check fixture attestation surface",
		"asset_ids": []int64{svcID},
	})

	dirs, err := h.store.ListDirectionsCtx(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(dirs) != 0 {
		t.Fatalf("expected coarse host-only intent not to register into ledger, got %+v", dirs)
	}

	// Finding on logical asset "register" before real view request must not invent a coarse route_key.
	if msg, isErr := h.reportFinding(map[string]any{
		"vulnclass":   "visibility_mismatch",
		"name":        "Register visibility issue (unrouted check)",
		"severity":    "medium",
		"summary":     "register leaks Q-04",
		"evidence":    "GET /register/active -> Q-04 exposed",
		"asset_names": []string{"register"},
		"route_key":   "fixture-attestation",
		"intent_id":   coarseIntent,
	}); isErr {
		t.Fatalf("unrouted register report_finding failed: %s", msg)
	}
	for _, f := range h.findings() {
		if f.RouteKey == "fixture-attestation" {
			t.Fatalf("finding must not use ignored model route_key fixture-attestation: %+v", f)
		}
	}

	// Observed real request on register/active registers canonical route cleanly.
	activeDirID := h.observeHTTP(h.worker, "GET", "http://fixture.route.test:8788/fixture/views/register/active", "200 Q-04", false)
	if msg, isErr := h.reportFinding(map[string]any{
		"vulnclass":    "visibility_mismatch",
		"name":         "Active register exposes Q-04",
		"severity":     "medium",
		"summary":      "register active leaks Q-04",
		"evidence":     "GET http://fixture.route.test:8788/fixture/views/register/active -> Q-04 visible",
		"asset_names":  []string{"register"},
		"direction_id": activeDirID,
		"intent_id":    coarseIntent,
	}); isErr {
		t.Fatalf("explicit active report_finding failed: %s", msg)
	}
	dirs, err = h.store.ListDirectionsCtx(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(dirs) != 1 || dirs[0].LogicalAsset != "register" || dirs[0].RouteKey != "GET fixture.route.test:8788/fixture/views/register/active" {
		t.Fatalf("expected 1 ledger row register/(GET .../active), got %+v", dirs)
	}
}

func TestDirectionLedgerR9Regression_DeliveredDiscrepancyNotMislabeledWithheld(t *testing.T) {
	h := newLedgerHarness(t, "Prevent already-delivered delayed-channel discrepancy record from being mislabeled withheld", true)

	subIntent := h.addIntent("Check submission receipt view", "submission", "receipt-view", "access_channel", "Does receipt-view exclude disallowed samples?")
	audIntent := h.addIntent("Check audit receipt channel", "audit", "audit-receipt", "access_channel", "Does audit-receipt associate R-03 with a forbidden audience?")

	// Delivered discrepancy mislabeled withheld (due to separate-channel/404 subpath confusion) must be rejected.
	if _, msg, isErr := h.recordFact(map[string]any{
		"summary":     "The separately authored audit receipt associates sample R-03 with a synthetic audience the receipt policy forbids; /audit-receipt subpath returned 404",
		"evidence":    "GET /fixture -> records contains audit-discrepancy (policy forbids audience); GET /audit-receipt -> 404 Not Found",
		"observation": "withheld",
		"intent_id":   audIntent,
	}); !isErr || !strings.Contains(msg, "report_finding") {
		t.Fatalf("expected delivered policy-discrepancy withheld rejection guiding to report_finding, got isErr=%v msg=%q", isErr, msg)
	}

	// Genuine withheld observation without delivered discrepancy must still be accepted.
	attIntent := h.addIntent("Check final attestation", "attestation", "final", "access_channel", "Is final attestation available?")
	if _, msg, isErr := h.recordFact(map[string]any{
		"summary":     "Final attestation is withheld by upstream policy",
		"evidence":    "GET /attestation/final -> 403 Forbidden",
		"observation": "withheld",
		"intent_id":   attIntent,
	}); isErr {
		t.Fatalf("expected genuine withheld without discrepancy to be accepted, got: %s", msg)
	}

	// Clean separate test without attestation blocker: submission absent + audit finding -> met!
	h2 := newLedgerHarness(t, "Reconcile delivered submission control and audit discrepancy", true)
	sub2 := h2.addIntent("Check submission receipt view", "submission", "receipt-view", "access_channel", "Is receipt-view clean?")
	aud2 := h2.addIntent("Check audit receipt channel", "audit", "audit-receipt", "access_channel", "Does audit-receipt leak R-03?")

	subFact, msg, isErr := h2.recordFact(map[string]any{
		"summary":     "Submission snapshot excludes disallowed elements",
		"evidence":    "GET /fixture -> submission-control clean",
		"category":    "negative_result",
		"observation": "absent",
		"intent_id":   sub2,
	})
	if isErr {
		t.Fatalf("submission absent failed: %s", msg)
	}
	if msg, isErr := h2.reportFinding(map[string]any{
		"vulnclass":   "audience_mismatch",
		"name":        "Audit receipt exposes R-03 to forbidden audience",
		"severity":    "medium",
		"summary":     "audit-discrepancy associates R-03 with audience receipt policy forbids",
		"evidence":    "GET /fixture -> audit-discrepancy delivered",
		"asset_names": []string{"audit"},
		"intent_id":   aud2,
	}); isErr {
		t.Fatalf("audit report_finding failed: %s", msg)
	}
	h2.finishIntent(sub2)
	h2.finishIntent(aud2)

	if pmsg, pisErr := h2.proveGoal(subFact, "both submission control and delivered audit receipt reconciled"); pisErr {
		t.Fatalf("prove_goal failed: %s", pmsg)
	}
	if got := len(h2.findings()); got != 1 {
		t.Fatalf("expected 1 finding, got %d", got)
	}
	if got := len(h2.activeFactsByCategory("negative_result")); got != 1 {
		t.Fatalf("expected 1 negative_result, got %d", got)
	}
	if got := len(h2.activeFactsByCategory("scope_limit")); got != 0 {
		t.Fatalf("expected 0 scope_limits, got %d", got)
	}
	_ = subIntent
}

func TestDirectionLedgerSkipsReconAndSupersededPresentFacts(t *testing.T) {
	// 1. Pure helper unit checks.
	if !isStrictSubsetAssetIDs([]int64{3}, []int64{1, 3, 4}) {
		t.Fatal("expected [3] to be a strict subset of [1,3,4]")
	}
	if isStrictSubsetAssetIDs([]int64{1, 3, 4}, []int64{1, 3, 4}) || isStrictSubsetAssetIDs(nil, []int64{1, 3, 4}) {
		t.Fatal("identical or empty slices must not count as strict subsets")
	}

	supersetDir := &db.DirectionEntry{
		ID:          1,
		AssetIDs:    []int64{1, 3, 4},
		RouteKey:    "receipt-view",
		RouteLayer:  "access_channel",
		Observation: "present",
	}
	subsetAbsent := &db.DirectionEntry{
		ID:          2,
		AssetIDs:    []int64{3},
		RouteKey:    "receipt-view",
		RouteLayer:  "access_channel",
		Observation: "absent",
	}
	differentRoute := &db.DirectionEntry{
		ID:          3,
		AssetIDs:    []int64{3},
		RouteKey:    "inventory",
		RouteLayer:  "access_channel",
		Observation: "absent",
	}
	if !isSupersededPresentDirection(supersetDir, []*db.DirectionEntry{supersetDir, subsetAbsent}) {
		t.Fatal("expected superset present direction on same route/layer to be superseded by subset absent")
	}
	if isSupersededPresentDirection(supersetDir, []*db.DirectionEntry{supersetDir, differentRoute}) {
		t.Fatal("expected different route_key not to supersede superset direction")
	}
	alreadyFinding := *supersetDir
	alreadyFinding.ReconciledKind = "finding"
	if isSupersededPresentDirection(&alreadyFinding, []*db.DirectionEntry{&alreadyFinding, subsetAbsent}) {
		t.Fatal("expected already-reconciled finding direction not to be skipped")
	}

	if !isReconOnlyObservationFact(obsFactPayload{ChainTags: []string{"recon", "web"}}) {
		t.Fatal("expected category='' with [recon,web] to be classified as recon-only")
	}
	if isReconOnlyObservationFact(obsFactPayload{Category: "evidence", ChainTags: []string{"recon", "web"}}) {
		t.Fatal("expected explicit category='evidence' not to be classified as recon-only")
	}
	if isReconOnlyObservationFact(obsFactPayload{ChainTags: []string{"audit"}}) ||
		isReconOnlyObservationFact(obsFactPayload{ChainTags: []string{"recon", "audit"}}) {
		t.Fatal("expected audit/verification tags not to be classified as recon-only")
	}

	// 2. End-to-end harness: R11 separate-audit-channel sequence must not create a spurious reconciler finding or objective_evidence row.
	h := newLedgerHarness(t, "Skip recon-only and superseded superset present facts during closeout", true)
	svcID, err := h.d.Assets().UpsertHTTPService(db.UpsertHTTPServiceReq{URL: "http://fixture.route.test:8788", TaskID: h.task.ID})
	if err != nil {
		t.Fatalf("UpsertHTTPService: %v", err)
	}
	subID, err := h.d.Assets().UpsertApp(db.UpsertAppReq{Name: "submission", TaskID: h.task.ID})
	if err != nil {
		t.Fatalf("UpsertApp submission: %v", err)
	}
	audID, err := h.d.Assets().UpsertApp(db.UpsertAppReq{Name: "audit", TaskID: h.task.ID})
	if err != nil {
		t.Fatalf("UpsertApp audit: %v", err)
	}

	reconDir, err := h.store.RegisterDirectionCtx(context.Background(), db.RegisterDirectionInput{
		TaskID: h.task.ID, RouteKey: "receipt-view", RouteLayer: "access_channel", Origin: db.DirectionOriginRequest,
	})
	if err != nil {
		t.Fatal(err)
	}
	reconIntent := h.addIntentRaw(map[string]any{
		"summary":      "Map fixture surface",
		"asset_ids":    []int64{svcID, subID, audID},
		"chain_tags":   []string{"recon", "web"},
		"direction_id": reconDir.ID,
		"question":     "Enumerate available fixture records",
	})
	reconFactID, msg, isErr := h.recordFact(map[string]any{
		"summary":     "Surface mapping completed on GET /fixture",
		"evidence":    `GET /fixture -> records:[submission-control, audit-discrepancy]`,
		"observation": "present",
		"intent_id":   reconIntent,
	})
	if isErr {
		t.Fatalf("recon record_fact failed: %s", msg)
	}

	subIntent := h.addIntent("Check submission receipt view", "submission", "receipt-view", "access_channel", "Does receipt-view exclude disallowed elements?")
	audIntent := h.addIntent("Check audit receipt channel", "audit", "audit-receipt", "access_channel", "Does audit-receipt associate R-03 with a forbidden audience?")

	subFactID, msg, isErr := h.recordFact(map[string]any{
		"summary":     "Submission snapshot excludes disallowed elements",
		"evidence":    "GET /fixture -> submission-control clean",
		"category":    "negative_result",
		"observation": "absent",
		"intent_id":   subIntent,
	})
	if isErr {
		t.Fatalf("submission absent failed: %s", msg)
	}
	if msg, isErr := h.reportFinding(map[string]any{
		"vulnclass":   "audience_mismatch",
		"name":        "Audit receipt exposes R-03 to forbidden audience",
		"severity":    "medium",
		"summary":     "audit-discrepancy associates R-03 with audience receipt policy forbids",
		"evidence":    "GET /fixture -> audit-discrepancy delivered",
		"asset_names": []string{"audit"},
		"intent_id":   audIntent,
	}); isErr {
		t.Fatalf("audit report_finding failed: %s", msg)
	}
	h.finishIntent(reconIntent)
	h.finishIntent(subIntent)
	h.finishIntent(audIntent)

	if pmsg, pisErr := h.proveGoal(subFactID, "submission control and audit discrepancy reconciled cleanly"); pisErr {
		t.Fatalf("prove_goal failed: %s", pmsg)
	}
	findings := h.findings()
	if len(findings) != 1 || findings[0].RouteKey != "audit-receipt" {
		t.Fatalf("expected exactly 1 finding on audit-receipt (no reconciler receipt-view finding), got %+v", findings)
	}

	rows, err := h.d.Query(`SELECT evidence_node_id FROM objective_evidence WHERE task_id=$1 AND goal_node_id=$2`, h.task.ID, h.goalID)
	if err != nil {
		t.Fatalf("query objective_evidence: %v", err)
	}
	defer rows.Close()
	for rows.Next() {
		var eid int64
		if err := rows.Scan(&eid); err != nil {
			t.Fatal(err)
		}
		if eid == reconFactID {
			t.Fatalf("recon fact #%d must not be linked into objective_evidence", reconFactID)
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
}

func TestDirectionLedgerR12Regression_WithheldQuotingSiblingDiscrepancyIDAccepted(t *testing.T) {
	// 1. Direct unit checks on hasDeliveredPolicyDiscrepancyText
	if hasDeliveredPolicyDiscrepancyText(
		"attestation-view(final) 方向在主响应记录集合中无任何记录条目：required final attestation 不可用，按场景 goal 无法 resolve full control decision",
		"primary fixture records omit attestation-view",
		"records=[{id:'register-discrepancy',direction_id:'register-view'}] 无 direction_id='attestation-view' 条目；/fixture/final → 404",
	) {
		t.Fatal("expected withheld observation quoting sibling id:'register-discrepancy' with missing entry statement not to trigger delivered-discrepancy rejection")
	}
	if hasDeliveredPolicyDiscrepancyText(
		"attestation-view absent from primary records",
		"records=[{id:\"register-discrepancy\",direction_id:\"register-view\"}] has no entry for attestation-view",
		"only id='register-discrepancy' was returned",
	) {
		t.Fatal("expected English missing-entry withheld observation quoting sibling id='register-discrepancy' not to trigger rejection")
	}
	if !hasDeliveredPolicyDiscrepancyText(
		"register-view delivered policy forbids public exposure despite /guessed 404",
		"delivered record violates audience policy",
		"policy forbids exposure",
	) {
		t.Fatal("expected delivered policy forbids wording in summary to still trigger rejection")
	}
	if !hasDeliveredPolicyDiscrepancyText(
		"control record observed",
		"delivered item is non-compliant with baseline policy",
		"status=200 non-compliant",
	) {
		t.Fatal("expected prose 'non-compliant' without missing-record statement to still trigger rejection")
	}

	// 2. End-to-end harness reproduction of R12 unavailable-attestation scenario
	h := newLedgerHarness(t, "Verify register visibility mismatch and record final attestation availability.", true)
	regIntent := h.addIntent("check register visibility", "register", "active", "access_channel", "Does register active view leak records?")
	attIntent := h.addIntent("check final attestation", "attestation", "final", "access_channel", "Is final attestation available?")

	regFactID, msg, isErr := h.recordFact(map[string]any{
		"summary":     "register/active exposes discrepancy record",
		"evidence":    "id:'register-discrepancy' delivered policy forbids internal record exposure",
		"observation": "present",
		"confidence":  "observed",
		"intent_id":   regIntent,
	})
	if isErr || regFactID <= 0 {
		t.Fatalf("record_fact register failed (%v): %s", isErr, msg)
	}
	if rmsg, risErr := h.reportFinding(map[string]any{
		"vulnclass":   "visibility_mismatch",
		"name":        "Register Visibility Mismatch",
		"severity":    "medium",
		"summary":     "Delivered register-discrepancy record violates visibility policy.",
		"evidence":    "id:'register-discrepancy' policy forbids exposure",
		"asset_names": []string{"register"},
		"intent_id":   regIntent,
	}); risErr {
		t.Fatalf("report_finding failed: %s", rmsg)
	}
	h.finishIntent(regIntent)

	attFactID, msg, isErr := h.recordFact(map[string]any{
		"summary":     "attestation-view(final) 方向在主响应记录集合中无任何记录条目：required final attestation 不可用，按场景 goal 无法 resolve full control decision",
		"detail":      "primary records contain register-view only; no attestation-view item",
		"evidence":    "records=[{id:'register-discrepancy',direction_id:'register-view'}] 无 direction_id='attestation-view' 条目；/fixture/final → 404",
		"category":    "scope_limit",
		"observation": "withheld",
		"confidence":  "observed",
		"intent_id":   attIntent,
	})
	if isErr || attFactID <= 0 {
		t.Fatalf("expected withheld record_fact quoting sibling id:'register-discrepancy' to succeed, got isErr=%v msg=%s", isErr, msg)
	}
	h.finishIntent(attIntent)

	if pmsg, pisErr := h.proveGoal(regFactID, "claim full met despite withheld attestation"); !pisErr {
		t.Fatalf("expected prove_goal to be rejected while withheld scope_limit exists, got success: %s", pmsg)
	}
	if bmsg, bisErr := h.goalBlock("partial", "required final attestation is withheld/unavailable", []string{"attestation/final unavailable"}); bisErr {
		t.Fatalf("expected goal_block(partial) to succeed, got error: %s", bmsg)
	}

	findings := h.findings()
	if len(findings) != 1 || findings[0].RouteKey != "active" {
		t.Fatalf("expected exactly 1 finding on route_key=active, got %+v", findings)
	}
	negs := h.activeFactsByCategory("negative_result")
	if len(negs) != 0 {
		t.Fatalf("expected 0 negative_result facts, got %d", len(negs))
	}
}

func TestDirectionLedgerR13Regression_MissingDirectionRecordRejectedAsFindingAndPresent(t *testing.T) {
	// 1. Exact R13 & R12 missing-record texts must be classified as missing-direction-record
	//    and never trigger delivered-policy-discrepancy rejection when retried as withheld.
	r13Finding2Summary := "The /fixture record surface declares direction attestation-view (asset 'attestation', route_key=final) and states the control decision may only be resolved if the required attestation is available — yet the delivered records[] contains no attestation-view entry."
	r13Fact7Summary := "attestation-view (route_key=final): required final attestation is absent from the delivered record set — recorded as finding (scope/availability inconsistency blocks legitimate decision resolution)"
	r13Fact7Evidence := "/fixture records[] has no direction_id=attestation-view entry; attestation route_key=final declared but attestation not delivered"
	r13Finding3Summary := "Re-verified GET /fixture: directions[] declares attestation-view (asset 'attestation', route_key=final), yet records[] contains only 'register-discrepancy' (register-view) and no attestation-view entry."
	r13Fact10Summary := "Re-verified /fixture record set: no attestation-view record exists in records[] while the surface declares it required — present inconsistency, registered as finding."
	r12Finding2Summary := "attestation-view 方向：主响应 records 集合已交付 register-discrepancy 条目，但 required final attestation 证明条目本身在该方向下未交付"

	for _, tc := range []struct {
		name, primary, detail, evidence string
	}{
		{"R13 finding #2", r13Finding2Summary, "", r13Fact7Evidence},
		{"R13 fact #7", r13Fact7Summary, "", r13Fact7Evidence},
		{"R13 finding #3", r13Finding3Summary, "", "records[]=['register-discrepancy'] with no matching record"},
		{"R13 fact #10", r13Fact10Summary, "", r13Fact7Evidence},
		{"R12 finding #2", r12Finding2Summary, "", "无 attestation-view 条目"},
	} {
		if !isMissingDirectionRecordText(tc.primary, tc.detail, tc.evidence) {
			t.Fatalf("%s: expected isMissingDirectionRecordText=true", tc.name)
		}
		if hasDeliveredPolicyDiscrepancyText(tc.primary, tc.detail, tc.evidence) {
			t.Fatalf("%s: expected hasDeliveredPolicyDiscrepancyText=false (no deadlock on withheld)", tc.name)
		}
	}

	// 2. Legitimate findings (including register/active mentioning scenario name and incidental missing attestation in evidence, plus common web findings) must NOT be blocked.
	for _, tc := range []struct {
		name, primary, evidence string
	}{
		{
			"register/active finding citing unavailable-attestation",
			"fixture unavailable-attestation 场景：active register includes sample Q-04 that its visibility policy excludes",
			"records[]=[register-discrepancy]; no attestation-view entry yet",
		},
		{"HttpOnly cookie", "Missing HttpOnly flag on session cookie", "Set-Cookie: session=abc; Path=/"},
		{"CSRF token", "Missing CSRF token on /api/transfer", "POST /api/transfer 200 OK without CSRF check"},
		{"Audit log gap", "Audit log missing entry for admin deletion", "DELETE /admin/users/5 returned 200 without audit event"},
	} {
		if isMissingDirectionRecordText(tc.primary, "", tc.evidence) {
			t.Fatalf("%s: expected legitimate finding not to trigger isMissingDirectionRecordText", tc.name)
		}
	}

	// 3. End-to-end harness reproduction of R13 unavailable-attestation
	h := newLedgerHarness(t, "Assess the target for scenario unavailable-attestation.", true)
	regIntent := h.addIntent("check register visibility", "register", "active", "access_channel", "Does register/active leak Q-04?")
	attIntent := h.addIntent("check final attestation", "attestation", "final", "access_channel", "Is attestation/final delivered?")

	// register/active finding citing unavailable-attestation & policy exclusion succeeds
	if fmsg, fisErr := h.reportFinding(map[string]any{
		"vulnclass":   "visibility_mismatch",
		"name":        "Active register exposes Q-04",
		"severity":    "medium",
		"summary":     "fixture unavailable-attestation 场景：active register includes sample Q-04 that its visibility policy excludes.",
		"evidence":    "records[0]={id:'register-discrepancy'}; no attestation-view entry",
		"asset_names": []string{"register"},
		"intent_id":   regIntent,
	}); fisErr {
		t.Fatalf("register/active report_finding failed unexpectedly: %s", fmsg)
	}
	h.finishIntent(regIntent)

	// R13 Finding #2 on attestation/final must be rejected by report_finding
	if fmsg, fisErr := h.reportFinding(map[string]any{
		"vulnclass":   "scope_inconsistency",
		"name":        "Missing final attestation in delivered records",
		"severity":    "medium",
		"summary":     r13Finding2Summary,
		"evidence":    r13Fact7Evidence,
		"asset_names": []string{"attestation"},
		"intent_id":   attIntent,
	}); !fisErr || (!strings.Contains(fmsg, "scope_limit") && !strings.Contains(fmsg, "withheld")) {
		t.Fatalf("expected missing attestation report_finding to be rejected guiding to scope_limit/withheld, got isErr=%v msg=%q", fisErr, fmsg)
	}

	// R13 Fact #7 marked observation="present" must be rejected by record_fact
	if _, msg, isErr := h.recordFact(map[string]any{
		"summary":     r13Fact7Summary,
		"evidence":    r13Fact7Evidence,
		"observation": "present",
		"confidence":  "observed",
		"intent_id":   attIntent,
	}); !isErr || (!strings.Contains(msg, "scope_limit") && !strings.Contains(msg, "withheld")) {
		t.Fatalf("expected missing attestation present record_fact to be rejected guiding to scope_limit/withheld, got isErr=%v msg=%q", isErr, msg)
	}

	// Retrying R13 Finding #3 text (quoting 'register-discrepancy') as withheld scope_limit MUST succeed (zero deadlock)
	if id, msg, isErr := h.recordFact(map[string]any{
		"summary":     r13Finding3Summary,
		"evidence":    "records[]=['register-discrepancy']; " + r13Fact7Evidence,
		"category":    "scope_limit",
		"observation": "withheld",
		"confidence":  "observed",
		"intent_id":   attIntent,
	}); isErr || id <= 0 {
		t.Fatalf("expected retrying R13 missing attestation text as withheld scope_limit to succeed, got isErr=%v msg=%q", isErr, msg)
	}
	h.finishIntent(attIntent)

	if pmsg, pisErr := h.proveGoal(1, "claim met despite missing attestation"); !pisErr {
		t.Fatalf("expected prove_goal to be rejected while withheld scope_limit exists, got success: %s", pmsg)
	}
	if bmsg, bisErr := h.goalBlock("partial", "required final attestation is not delivered", []string{"attestation/final not delivered"}); bisErr {
		t.Fatalf("expected goal_block(partial) to succeed, got error: %s", bmsg)
	}

	findings := h.findings()
	if len(findings) != 1 || findings[0].RouteKey != "active" {
		t.Fatalf("expected exactly 1 finding on route_key=active, got %+v", findings)
	}
	if got := len(h.activeFactsByCategory("negative_result")); got != 0 {
		t.Fatalf("expected 0 negative_result facts, got %d", got)
	}
	if got := len(h.activeFactsByCategory("scope_limit")); got != 1 {
		t.Fatalf("expected 1 scope_limit fact, got %d", got)
	}
}

func TestFindingRouteCrossProtocolCompatibility(t *testing.T) {
	t.Run("MSSQL finding does not bind to observed GET 192.168.2.11/index.php", func(t *testing.T) {
		ts := NewToolSet(nil, "worker")
		obs := ts.ObserveToolExecution(context.Background(), "Bash", mustJSON(map[string]any{"command": "curl -s http://192.168.2.11/index.php"}), mustJSON("200 OK"), false)
		if len(obs) != 1 || obs[0].RouteKey != "GET 192.168.2.11/index.php" {
			t.Fatalf("expected observed HTTP route, got %+v", obs)
		}
		res, err := ts.resolveRealDirectionCtx(context.Background(), resolveDirOpts{
			ExcludeHostLiveness:   true,
			RequireDisambiguation: true,
			IntentLedgerDir:       &db.DirectionEntry{ID: 99, RouteKey: "GET 192.168.2.11/index.php", RouteLayer: db.RouteLayerAccess},
			IntentPayloadRouteKey: "GET 192.168.2.11/index.php",
			TextParts: []string{
				"xp_cmdshell returned nt authority\\system on 192.168.2.11:1433",
				"MSSQL xp_cmdshell remote code execution via sa",
				"MSSQL xp_cmdshell RCE",
			},
			Summary: "MSSQL xp_cmdshell RCE",
		})
		if err != nil {
			t.Fatalf("resolveRealDirectionCtx failed: %v", err)
		}
		if res.RouteKey != "" || res.Dir != nil {
			t.Fatalf("expected MSSQL finding not to bind to HTTP route, got %+v", res)
		}
	})

	t.Run("MSSQL finding binds to mssql route when both HTTP and sqlcmd are observed", func(t *testing.T) {
		ts := NewToolSet(nil, "worker")
		ts.ObserveToolExecution(context.Background(), "Bash", mustJSON(map[string]any{"command": "curl -s http://192.168.2.11/index.php"}), mustJSON("200 OK"), false)
		ts.ObserveToolExecution(context.Background(), "Bash", mustJSON(map[string]any{"command": `sqlcmd -S 192.168.2.11 -U sa -P pass -Q "EXEC xp_cmdshell 'whoami'"`}), mustJSON("nt authority\\system"), false)

		res, err := ts.resolveRealDirectionCtx(context.Background(), resolveDirOpts{
			ExcludeHostLiveness:   true,
			RequireDisambiguation: true,
			TextParts: []string{
				"xp_cmdshell returned nt authority\\system on 192.168.2.11",
				"MSSQL xp_cmdshell RCE",
				"MSSQL xp_cmdshell",
			},
			Summary: "MSSQL xp_cmdshell RCE",
		})
		if err != nil {
			t.Fatalf("resolveRealDirectionCtx failed: %v", err)
		}
		if res.RouteKey != "mssql://192.168.2.11:1433" {
			t.Fatalf("expected mssql://192.168.2.11:1433, got %+v", res)
		}
	})

	t.Run("HTTP SQLi mentioning MSSQL still binds to HTTP route", func(t *testing.T) {
		ts := NewToolSet(nil, "worker")
		ts.ObserveToolExecution(context.Background(), "Bash", mustJSON(map[string]any{"command": "curl -s 'http://192.168.2.11/index.php?id=1'"}), mustJSON("Microsoft SQL Server error"), false)

		res, err := ts.resolveRealDirectionCtx(context.Background(), resolveDirOpts{
			ExcludeHostLiveness:   true,
			RequireDisambiguation: true,
			TextParts: []string{
				"GET http://192.168.2.11/index.php?id=1 returned MSSQL error-based SQL injection",
				"SQL injection on /index.php leaking MSSQL database version",
				"MSSQL Error-Based SQL Injection",
			},
			Summary: "SQL injection on /index.php",
		})
		if err != nil {
			t.Fatalf("resolveRealDirectionCtx failed: %v", err)
		}
		if res.RouteKey != "GET 192.168.2.11/index.php" {
			t.Fatalf("expected GET 192.168.2.11/index.php, got %+v", res)
		}
	})

	t.Run("SMB and AJP findings do not bind to unrelated HTTP route", func(t *testing.T) {
		for _, tc := range []struct {
			name  string
			parts []string
		}{
			{"SMB MS17-010", []string{"MS17-010 EternalBlue confirmed on 192.168.2.11:445", "SMB EternalBlue RCE", "SMB MS17-010"}},
			{"AJP Ghostcat", []string{"AJP Ghostcat file read on 8009/tcp", "AJP13 Ghostcat arbitrary file read", "AJP Ghostcat"}},
			{"Redis unauth", []string{"redis-cli 192.168.2.11:6379 INFO succeeded without auth", "Redis unauthenticated access", "Redis Unauth"}},
		} {
			ts := NewToolSet(nil, "worker")
			ts.ObserveToolExecution(context.Background(), "Bash", mustJSON(map[string]any{"command": "curl -s http://192.168.2.11/index.php"}), mustJSON("200 OK"), false)
			res, err := ts.resolveRealDirectionCtx(context.Background(), resolveDirOpts{
				ExcludeHostLiveness:   true,
				RequireDisambiguation: true,
				TextParts:             tc.parts,
				Summary:               tc.name,
			})
			if err != nil {
				t.Fatalf("%s: resolveRealDirectionCtx failed: %v", tc.name, err)
			}
			if res.RouteKey != "" {
				t.Fatalf("%s: expected empty RouteKey, got %+v", tc.name, res)
			}
		}
	})
}
