package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/artex/agent/chainskel"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/guard"
	"github.com/Autumn-27/artex/llmrec"
	acperm "github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

// intentSummaryMax caps an intent summary inside graph_overview lists so one
// runaway summary cannot bloat every planner/worker prompt. Full payloads stay
// available via node_detail(id).
const intentSummaryMax = 240

func clipPlainRunes(s string, maxRunes int) string {
	if maxRunes <= 0 {
		return ""
	}
	r := []rune(s)
	if len(r) <= maxRunes {
		return s
	}
	return string(r[:maxRunes]) + "…"
}

// compactIntents distills intents to {id, summary, state, asset_ids, parents,
// yields} so the planner sees both the direction and its LINEAGE — parents (the
// upstream nodes it derived from: facts/intents/findings) and yields (the facts/
// findings it produced) — without pulling full payloads. parentsOf/yieldsOf are
// built from the exploration edges in graph_overview.
func compactIntents(ns []*db.Node, parentsOf, yieldsOf map[int64][]int64) []map[string]any {
	out := make([]map[string]any, 0, len(ns))
	for _, n := range ns {
		var p map[string]any
		_ = json.Unmarshal(n.Payload, &p)
		summary := p["summary"]
		if s, ok := summary.(string); ok {
			summary = clipPlainRunes(s, intentSummaryMax)
		}
		m := map[string]any{"id": n.ID, "summary": summary, "state": n.State}
		if why, ok := p["exhausted_reason"].(string); ok && why != "" {
			m["exhausted_reason"] = why // 试过但没跑完：告诉 planner 是步数、墙钟还是收尾打断
		}
		if n.BlockedReason != "" {
			m["blocked_reason"] = n.BlockedReason
		}
		if n.Inherited {
			m["source_task_id"] = n.SourceTaskID
			m["inherited"] = true
		}
		// asset_ids is the structured "which assets this direction covers" signal for
		// dedup; fall back to legacy payload keys (target_ids plural, then target_id
		// single) so intents stored before the rename still surface their anchors.
		if tg, ok := p["asset_ids"]; ok && tg != nil {
			m["asset_ids"] = tg
		} else if tg, ok := p["target_ids"]; ok && tg != nil {
			m["asset_ids"] = tg
		} else if tg, ok := p["target_id"]; ok && tg != nil && tg != "" {
			m["asset_ids"] = []any{tg}
		}
		if ps := parentsOf[n.ID]; len(ps) > 0 {
			m["parents"] = ps // 上游：本意图派生自哪些节点（多个事实可共同产生一个意图）
		}
		if ys := yieldsOf[n.ID]; len(ys) > 0 {
			m["yields"] = ys // 下游：本意图产生了哪些事实/发现
		}
		out = append(out, m)
	}
	return out
}

// ToolSet exposes the PG-backed dual graph (asset + exploration) to an LLM agent.
// One ToolSet is created per planner/worker run; per-run signals live here.
type ToolSet struct {
	findingRecorder FindingRecorder
	as              *db.AssetStore   // asset store (optional; nil = asset tools not available)
	cs              *db.CompanyStore // company store (optional)
	ts              *db.ExplorationStore
	worker          string
	taskID          int64 // PG tasks.id; 0 when unknown (tests / orchestrator cross-task reads)
	// scopeSource overrides the source tag recorded by add_task_scope (e.g. "seed"
	// during round-0 goal decomposition; empty defaults to "agent").
	scopeSource string
	// coverageDisabled mirrors tasks.coverage_enabled=false. Stored inverted so the
	// zero value (all existing ToolSet constructions) means ENABLED — matching the
	// DB default (true). When true: graphOverviewData drops the coverage block, the
	// auto-scope hook (insertAssets) is skipped, and add_task_scope/list_untested_assets
	// are filtered out of the agent's tool list. Scope detail is queried on demand
	// via the task_scope API; the overview only carries a count.
	coverageDisabled bool
	// operatorGoal/operatorDesc keep the operator wording so set_goals can refuse a goal
	// that is just that text copied back.
	operatorGoal string
	operatorDesc string
	// ownerNode is the exploration node that writes attach to: assets this run
	// touches get anchored to it as lineage/provenance (NOT visibility — the asset
	// graph is global and shared). Worker = its claimed intent; planner = begin root.
	ownerNode    int64
	GoalMet      bool
	Reason       string
	writes       WriteCounts
	writeMu      sync.Mutex
	writeActive  int
	writeDrained chan struct{}
	// killWork, if set, terminates a running work by intent id (engine callback,
	// wired by the planner). nil = the kill_work tool reports unavailable.
	killWork func(context.Context, int64) error
	// steerWork, if set, queues a mid-run course-correction for the work running an
	// intent id (engine callback, wired by the planner): the worker injects it before
	// its next tool call and re-plans, without being killed. nil = tool unavailable.
	steerWork func(intentID int64, msg string) error
	// enrich, if set, receives async auto-completion triggers (DNS resolve for a
	// domain, HTTP probe for a site). nil = no engine enrichment.
	enrich EnrichTrigger
	// notify, if set, wakes the task's planner after a graph change that should be
	// re-planned promptly (currently: a new hint). nil = no wake (the hint is still
	// stored and read on the next round triggered by other events). debounced.
	notify func()
	// emitSys, if set, appends one system-kind record to the task's activity stream
	// (worker/summary/detail). Wired by the engine for planner/main so agent tools
	// can surface operator-facing cards (policy-change requests). nil = silently off.
	emitSys func(taskID int64, worker, kind, summary, detail string)
	// notifyFinding, if set, wakes the task's planner when this run reports a finding,
	// carrying (intentID, summary) so the round can spell out which intent found what.
	// Wired for workers; nil elsewhere → falls back to notify (bare wake).
	notifyFinding func(intentID int64, summary string)
	// resumeTask, if set, revives the task after a graph change that should make a
	// stopped task run again (currently: set_goals adds a goal). It flips a terminal/
	// paused task back to running and (re)starts the engine loops — a plain notify()
	// can't, because the planner's terminal gate swallows wakes. Wired ONLY for the
	// main agent (human steering); nil for the goals decomposer and workers.
	resumeTask func()
	// notifyGoal, if set, wakes the planner AND records ONE "人新增了 N 个目标：…" trigger
	// for a whole set_goals call (batch-aware — one call, one trigger, not one per goal)
	// so the next round spells out the added goals (instead of the planner having to
	// spot new open goals in the overview). Wired ONLY for the main agent; nil for the
	// goals decomposer (round-0 has no running planner to inform) and workers → those
	// fall back to the bare notify.
	notifyGoal func(texts []string)
	// notifyHint, if set, wakes the planner AND records ONE "人新增了 N 条战略提示：…"
	// trigger for a whole add_hint call (batch-aware — one call, one trigger) so the next
	// round is told the round was fired by a new hint and spells the hint out, instead of
	// the planner having to spot it folded into the graph overview. Wired for the main
	// agent + cross-task orchestration; nil elsewhere → falls back to the bare notify.
	notifyHint func(texts []string)
	// runDir is the per-intent worker directory used by handoff_update. Empty for
	// planner/main tools, where the handoff tool must be unavailable rather than
	// silently writing into a task-level directory.
	runDir     string
	reqTracker *RequestRouteTracker
}

func (t *ToolSet) requestTracker() *RequestRouteTracker {
	t.writeMu.Lock()
	defer t.writeMu.Unlock()
	if t.reqTracker == nil {
		t.reqTracker = newRequestRouteTracker()
	}
	return t.reqTracker
}

// SetNotifyGoal wires the goal-add trigger callback (see ToolSet.notifyGoal). Set only
// by the main-agent chat, so runtime-added goals are announced to the planner by name.
func (t *ToolSet) SetNotifyGoal(fn func([]string)) { t.notifyGoal = fn }

// SetNotifyHint wires the hint-add trigger callback (see ToolSet.notifyHint). Set by
// the main-agent chat and cross-task orchestration, so a runtime-added hint fires a
// planner round announced by name instead of a bare wake.
func (t *ToolSet) SetNotifyHint(fn func([]string)) { t.notifyHint = fn }

// SetResumeTask wires the task-revive callback (see ToolSet.resumeTask). Set only by
// the main-agent chat, so runtime-added goals can pull a finished task back to running.
func (t *ToolSet) SetResumeTask(fn func()) { t.resumeTask = fn }

// SetEmitSys wires the activity-stream emitter (see ToolSet.emitSys).
func (t *ToolSet) SetEmitSys(fn func(taskID int64, worker, kind, summary, detail string)) {
	t.emitSys = fn
}

// SetNotify wires the planner-wake callback (see ToolSet.notify). Set by callers
// that hold the task handle (main-agent chat, cross-task orchestration).
func (t *ToolSet) SetNotify(fn func()) { t.notify = fn }

// SetRunDir binds the per-intent run directory used by worker handoff_update.
func (t *ToolSet) SetRunDir(dir string) { t.runDir = strings.TrimSpace(dir) }

// SetNotifyFinding wires the finding-wake callback (see ToolSet.notifyFinding).
func (t *ToolSet) SetNotifyFinding(fn func(int64, string)) { t.notifyFinding = fn }

// EnrichTrigger is the enrichment engine seen from the tool layer (see package
// enrich). Kept as an interface here to avoid coupling agent → enrich.
type EnrichTrigger interface {
	ResolveDomain(id int64, host string)
	ProbeSite(id int64, url string)
}

// WriteCounts breaks down what a worker persisted this run, by node kind, so the
// engine can log an accurate "wrote back" summary instead of lumping assets and
// findings under "facts" (record_fact → Facts, insert_assets → Assets,
// report_finding → Findings; each element of a batch counts once).
type WriteCounts struct {
	Facts      int
	Assets     int
	Findings   int
	Failures   int
	Incomplete bool `json:"incomplete,omitempty"`
}

// Total is every node persisted this run, regardless of kind — the
// "explored but persisted nothing" signal (Total == 0).
func (w WriteCounts) Total() int { return w.Facts + w.Assets + w.Findings }

// String renders the per-kind breakdown for logs, e.g. "事实1 资产25 漏洞0".
func (w WriteCounts) String() string {
	return fmt.Sprintf("事实%d 资产%d 漏洞%d", w.Facts, w.Assets, w.Findings)
}

// Writes reports what this run wrote back, split by node kind (so the engine can
// tell "explored but persisted nothing" apart from a completed intent, and log an
// honest breakdown instead of calling assets/findings "facts").
func (t *ToolSet) Writes() WriteCounts {
	t.writeMu.Lock()
	defer t.writeMu.Unlock()
	return t.writes
}

func (t *ToolSet) countWrites(delta WriteCounts) {
	t.writeMu.Lock()
	defer t.writeMu.Unlock()
	t.writes = t.writes.Add(delta)
}

func (w WriteCounts) Add(delta WriteCounts) WriteCounts {
	return WriteCounts{
		Facts: w.Facts + delta.Facts, Assets: w.Assets + delta.Assets,
		Findings: w.Findings + delta.Findings, Failures: w.Failures + delta.Failures,
		Incomplete: w.Incomplete || delta.Incomplete,
	}
}

func (t *ToolSet) beginEvidenceWrite(ctx context.Context) bool {
	t.writeMu.Lock()
	defer t.writeMu.Unlock()
	if t.writeDrained != nil || ctx.Err() != nil {
		return false
	}
	t.writeActive++
	return true
}

func (t *ToolSet) endEvidenceWrite() {
	t.writeMu.Lock()
	defer t.writeMu.Unlock()
	t.writeActive--
	if t.writeActive == 0 && t.writeDrained != nil {
		close(t.writeDrained)
	}
}

const evidenceDrainTimeout = 250 * time.Millisecond

func (t *ToolSet) finishEvidenceWrites() WriteCounts {
	t.writeMu.Lock()
	if t.writeDrained == nil {
		t.writeDrained = make(chan struct{})
		if t.writeActive == 0 {
			close(t.writeDrained)
		}
	}
	drained := t.writeDrained
	t.writeMu.Unlock()

	timer := time.NewTimer(evidenceDrainTimeout)
	defer timer.Stop()
	select {
	case <-drained:
	case <-timer.C:
	}
	t.writeMu.Lock()
	defer t.writeMu.Unlock()
	writes := t.writes
	writes.Incomplete = t.writeActive != 0
	return writes
}

func NewToolSet(ts *db.ExplorationStore, worker string) *ToolSet {
	return &ToolSet{ts: ts, worker: worker}
}

// SetTaskID sets the PG task id on this ToolSet so that report_finding can
// dual-write to the standalone findings table (which survives task deletion).
func (t *ToolSet) SetTaskID(id int64) { t.taskID = id }

// SetScopeSource configures the source tag written by add_task_scope (e.g. "seed"
// for round-0 initial targets; empty falls back to "agent").
func (t *ToolSet) SetScopeSource(s string) { t.scopeSource = strings.TrimSpace(s) }

// SetCoverageEnabled records whether this task has the asset-coverage feature on
// (default enabled). Passing false makes graphOverviewData omit the coverage block
// and DropCoverageTools filter the two coverage-only tools out of the agent's tool
// list. It does NOT stop scope accumulation: insertAssets' auto-scope hook runs
// either way, because task_scope is the task's range boundary (the filter basis for
// asset queries), not merely a coverage denominator.
func (t *ToolSet) SetCoverageEnabled(enabled bool) { t.coverageDisabled = !enabled }

// CoverageDisabled reports whether the coverage feature is off for this task.
func (t *ToolSet) CoverageDisabled() bool { return t.coverageDisabled }

// coverageOnlyTools are the LLM tools that only make sense when asset coverage is
// on. When the feature is off they are filtered out of the agent's tool list so
// they neither pollute the prompt nor let the model build a disabled denominator.
// add_task_scope is deliberately NOT here: task_scope is the task's range boundary
// (the filter basis for asset queries), not merely a coverage denominator, so the
// agents that own范围定义 keep it either way — in lockstep with insertAssets'
// auto-scope hook, which also runs regardless of the switch.
var coverageOnlyTools = map[string]bool{"list_untested_assets": true}

// DropCoverageTools returns tools with the coverage-only ones removed when this
// task has the feature disabled; otherwise it returns tools unchanged.
func (t *ToolSet) DropCoverageTools(tools []actool.CoreTool) []actool.CoreTool {
	if !t.coverageDisabled {
		return tools
	}
	out := tools[:0:0]
	for _, tool := range tools {
		if coverageOnlyTools[tool.Name()] {
			continue
		}
		out = append(out, tool)
	}
	return out
}

// Cross-task reuse: exported accessors returning the per-task tool logic bound to
// THIS ToolSet's store. Host-side orchestration tools build a ToolSet for an
// arbitrary task, then Call these — so cross-task reads/hint reuse the exact
// same logic as the in-task tools. (readTool ignores ToolContext, so Call(…,nil)
// is safe; add_hint is a writeTool but also doesn't deref the context here.)
func (t *ToolSet) GraphOverviewTool() actool.CoreTool      { return t.graphOverview() }
func (t *ToolSet) ListFindingsTool() actool.CoreTool       { return t.listFindings() }
func (t *ToolSet) GetWorkerTraceTool() actool.CoreTool     { return t.getWorkerTrace() }
func (t *ToolSet) ListWorkerTracesTool() actool.CoreTool   { return t.listWorkerTraces() }
func (t *ToolSet) SearchWorkerTracesTool() actool.CoreTool { return t.searchAllWorkerTraces() }
func (t *ToolSet) NodeDetailTool() actool.CoreTool         { return t.nodeDetail() }
func (t *ToolSet) AddHintTool() actool.CoreTool            { return t.addHint() }

// SetEnrich wires the async enrichment engine (DNS/HTTP auto-completion).
func (t *ToolSet) SetEnrich(e EnrichTrigger) { t.enrich = e }

// SetOwnerNode sets the exploration node that writes anchor to (worker: its
// intent node; planner/main: the begin root). Assets created/referenced while
// ownerNode is set are anchored to it as lineage (not visibility).
func (t *ToolSet) SetOwnerNode(id int64) { t.ownerNode = id }

// pid parses an id that may arrive as a JSON number or string ("" / 0 → 0).
func pid(raw json.RawMessage) int64 {
	if len(raw) == 0 {
		return 0
	}
	var n int64
	if json.Unmarshal(raw, &n) == nil {
		return n
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		v, _ := strconv.ParseInt(strings.TrimSpace(s), 10, 64)
		return v
	}
	return 0
}

// pidList parses a list of ids (number|string), dropping zeros/invalids.
func pidList(raw []json.RawMessage) []int64 {
	var out []int64
	for _, r := range raw {
		if v := pid(r); v > 0 {
			out = append(out, v)
		}
	}
	return out
}

func obj(props map[string]any, required ...string) map[string]any {
	m := map[string]any{"type": "object", "properties": props}
	if len(required) > 0 {
		m["required"] = required
	}
	return m
}
func str(desc string) map[string]any { return map[string]any{"type": "string", "description": desc} }
func intp(desc string) map[string]any {
	return map[string]any{"type": "integer", "description": desc}
}
func idp(desc string) map[string]any {
	return map[string]any{"type": "integer", "description": desc}
}

func readTool(name, desc string, schema map[string]any, run func(context.Context, json.RawMessage) (actool.Result, error)) actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: name, Description: desc, Schema: schema,
		ReadOnly:    func(json.RawMessage) bool { return true },
		Concurrent:  func(json.RawMessage) bool { return true },
		Permissions: func(context.Context, json.RawMessage, acperm.Context) acperm.Decision { return acperm.Allowed() },
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			return run(ctx, in)
		},
	})
}

func writeTool(name, desc string, schema map[string]any, run func(context.Context, json.RawMessage) (actool.Result, error)) actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: name, Description: desc, Schema: schema,
		Permissions: func(context.Context, json.RawMessage, acperm.Context) acperm.Decision { return acperm.Allowed() },
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			return run(ctx, in)
		},
	})
}

// readExpTool / writeExpTool build a domain tool whose handler dereferences the
// task-bound ExplorationStore. Two ToolSets carry a nil store: the catalog's
// seed-only shell (never called) and the server-level one behind buildDomainReg,
// which the tools table can bind to ANY agent — including ones that never run
// inside a task (auto/pentest/reporter/自定义 agent/旁路提问). Refusing there
// keeps a mis-bound tool a bad tool call; without the guard it was a nil deref,
// and tool handlers run on the harness's own goroutine, so the panic is out of
// reach of every recover() in the server and kills the whole process.
func (t *ToolSet) readExpTool(name, desc string, schema map[string]any, run func(context.Context, json.RawMessage) (actool.Result, error)) actool.CoreTool {
	return readTool(name, desc, schema, t.needExploration(name, run))
}

func (t *ToolSet) writeExpTool(name, desc string, schema map[string]any, run func(context.Context, json.RawMessage) (actool.Result, error)) actool.CoreTool {
	return writeTool(name, desc, schema, t.needExploration(name, run))
}

// needExploration wraps a handler so it only runs with an exploration store.
// Tools that degrade more usefully than "unavailable" (report_finding points at
// add_task_hint, set_goals/set_constraints at the task itself) keep their own
// bespoke guard instead.
func (t *ToolSet) needExploration(name string, run func(context.Context, json.RawMessage) (actool.Result, error)) func(context.Context, json.RawMessage) (actool.Result, error) {
	return func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
		if t.ts == nil {
			return actool.Errorf(name + " 需要任务上下文（探索图）：当前 agent 不在某个任务内运行，取不到任务的探索图，该工具不可用。请在任务内使用它，或改用带 task_id 的跨任务读取工具（get_task_node_detail / list_task_findings / get_task_graph 等）。"), nil
		}
		return run(ctx, in)
	}
}

func jsonResult(v any) (actool.Result, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	return actool.Text(string(b)), nil
}

// --- read tools (planner + worker) ---

func (t *ToolSet) graphOverview() actool.CoreTool {
	return t.readExpTool("graph_overview",
		"(探索链路图)探索态势蒸馏摘要：资产计数、无接口的站点、frontier、发现、hints(人类/主 agent 的战略提示，生成意图时须纳入)。规划时先调它。",
		obj(map[string]any{}),
		func(context.Context, json.RawMessage) (actool.Result, error) {
			return jsonResult(t.graphOverviewData())
		})
}

// graphOverviewData computes the distilled situational snapshot shared by the
// graph_overview tool and the planner's wake-up prompt (which pre-injects it so
// the model needn't spend a turn calling the tool — every plan round starts with
// an empty context and always needs this first).
func (t *ToolSet) graphOverviewData() map[string]any {
	return t.graphOverviewDataFrom(newGraphSnapshot(t.ts))
}

// graphOverviewDataFrom builds the overview from a shared snapshot so a caller
// that also needs the entry seed reads the graph once.
func (t *ToolSet) graphOverviewDataFrom(g *graphSnapshot) map[string]any {
	out := map[string]any{}
	if reason, err := t.ts.GraphIncompleteReason(); err == nil && reason != "" {
		out["graph_incomplete"] = true
		out["graph_incomplete_reason"] = reason
		out["graph_incomplete_hint"] = "Use expand_digest / node_detail to recover graph context before continuing."
	}
	for kind, key := range map[string]string{
		db.KindGoal: "goals_total", db.KindHint: "hints_total",
		db.KindFinding: "findings_total", db.KindFact: "facts_total",
	} {
		if count, err := g.countByKind(kind); err == nil {
			out[key] = count
			if kind == db.KindFact {
				out["facts"] = count
			}
		}
	}
	// goals summary folded in so the planner needn't call list_goals each round.
	goals, _ := g.listByKind(db.KindGoal, 100)
	gsum := make([]map[string]any, 0, len(goals))
	for _, g := range goals {
		var p map[string]any
		_ = json.Unmarshal(g.Payload, &p)
		item := map[string]any{"id": g.ID, "state": g.State, "text": p["text"]}
		for _, key := range []string{"terminal_reason", "unresolved_blockers", "required_external_condition", "safe_next_action", "report_ready", "report_summary"} {
			if v, ok := p[key]; ok {
				item[key] = v
			}
		}
		gsum = append(gsum, item)
	}
	out["goals"] = gsum
	// hints: 人类/主 agent 通过 add_hint 挂上图的战略提示；folded in so the
	// planner reads them every round when generating intents (否则只写不读).
	hints, _ := g.listByKind(db.KindHint, 50)
	hsum := make([]map[string]any, 0, len(hints))
	for _, h := range hints {
		var p map[string]any
		_ = json.Unmarshal(h.Payload, &p)
		hint := map[string]any{"id": h.ID, "state": h.State, "text": p["text"]}
		if findingTrafficBindingEnabled() && p["traffic_refs"] != nil {
			hint["traffic_refs"] = p["traffic_refs"]
		}
		hsum = append(hsum, hint)
	}
	out["hints"] = hsum
	// lineage from the exploration edges: an intent's parents (what it
	// derived_from — possibly several facts combined) and its yields (the
	// facts/findings it produced). factFrom maps a fact → the intent that
	// produced it. This is the relationship layer the flat lists lacked.
	edges, _ := g.edgeList(5000)
	parentsOf := map[int64][]int64{}
	yieldsOf := map[int64][]int64{}
	factFrom := map[int64]int64{}
	for _, e := range edges {
		switch e.Rel {
		case db.RelDerivedFrom, db.RelSpawns: // upstream: derived_from (fact/finding/intent→intent) or spawns (origin fact→goal, legacy begin→intent)
			parentsOf[e.To] = append(parentsOf[e.To], e.From)
		case db.RelYields: // intent --yields--> fact/finding
			yieldsOf[e.From] = append(yieldsOf[e.From], e.To)
			factFrom[e.To] = e.From
		}
	}
	// cold-digest §6: members folded into an active digest are shown via cold_digests
	// (below), not the flat recent_* lists. `covered` maps member id → its digest id.
	// §6 render-time revival check: a covered member that has become hot again (a new
	// intent derived from it) must reappear this round — so `hidden` folds a member out
	// only when it is covered AND still cold.
	covered, _ := t.ts.CoveredMembers()
	// Render-time hot set (ancestor of a live intent / fact under a live intent).
	// §6 revival check: a covered member that revived (now hot) must NOT stay folded
	// — hidden() only folds a member out when it is covered AND still cold. Computed
	// every round (cheap for real graph sizes); nil map degrades safely.
	var hotAtRender map[int64]bool
	if cg, err := g.coldGraph(); err == nil {
		hotAtRender = cg.hotSet()
	}
	hidden := func(id int64) bool { _, c := covered[id]; return c && !hotAtRender[id] }
	const openIntentsCap = 30
	fr, _ := g.frontier(openIntentsCap) // priority DESC, id ASC —— 优先级最高的前 N 条；真实总数见 frontier_open
	out["open_intents"] = compactIntents(fr, parentsOf, yieldsOf)
	all, _ := g.listByKind(db.KindIntent, 300)
	running, runningErr := g.runningIntents()
	var recentDone []*db.Node
	for _, n := range all {
		switch n.State {
		case "done", "blocked", "exhausted":
			if hidden(n.ID) {
				continue // in a cold_digest and still cold — shown via cold_digests (§6.2)
			}
			recentDone = append(recentDone, n) // 最新在前（all 按 id 降序）；折叠的已剔除，输出时截最新 N
		}
	}
	out["running_intents"] = compactIntents(running, parentsOf, yieldsOf)
	if runningErr == nil {
		out["running_intents_total"] = len(running)
	}
	// done_intents_total：已结束意图（done/blocked/exhausted）总数，与 recent_done_intents
	// 平行命名——后者只是它的最新窗口截断视图。两键并排即自描述："看到的是 N/总数"，
	// 让 planner 去重时别把"没显示"当成"没派过"，无需在提示词里另行解释。
	if dt, err := g.countFinishedIntents(); err == nil {
		out["done_intents_total"] = dt
	}
	// frontier_open：开放意图真实总数（open_intents 只是其中优先级最高的前 N 条截断视图）。
	if fo, err := g.countOpenIntents(); err == nil {
		out["frontier_open"] = fo
	} else {
		out["frontier_open"] = len(fr)
	}
	// findings (confirmed vulns) and facts (worker exploration results) are
	// now distinct node kinds. recent_facts surfaces fact summaries (esp.
	// negative results) so the planner sees them in one call; full content
	// via node_detail(id).
	vulnNodes, _ := g.listByKind(db.KindFinding, 1000)
	factNodes, _ := g.listByKind(db.KindFact, 1000) // newest first
	// findings 是任务里最高价值的产物 → 概览带最新一窗（≤10 条，vulnNodes 已按 id 降序即最新在前），
	// 让 planner 每轮判目标时一眼看到最近确认的漏洞；全量/更早的用 list_findings 取。
	// 每条只留 {id, summary, from_intent?}：from_intent 是产生本漏洞的意图。
	// evidence/assets/vulnclass/severity/state 等仍可用 list_findings / node_detail(id) 取。
	const findingListCap = 10
	findingList := make([]map[string]any, 0, findingListCap)
	for _, n := range vulnNodes {
		if len(findingList) >= findingListCap {
			break
		}
		var fp map[string]any
		_ = json.Unmarshal(n.Payload, &fp)
		m := map[string]any{"id": n.ID, "summary": fp["summary"]}
		if n.State != "" && n.State != "confirmed" {
			m["state"] = n.State
		}
		if from := factFrom[n.ID]; from > 0 {
			m["from_intent"] = from // 本漏洞由哪个意图产生
		}
		findingList = append(findingList, m)
	}
	out["finding_list"] = findingList
	// 疑似蜜罐资产清单(静态签名命中,score>0,上限 20 条,评分降序)。
	// 单信号只降级不封锁——处置纪律在系统提示固定尾(plannerHoneypotRules)。
	if t.as != nil && t.taskID > 0 {
		if pots, err := t.as.HoneypotAssetsByTask(t.taskID, 20); err == nil && len(pots) > 0 {
			plist := make([]map[string]any, 0, len(pots))
			for _, p := range pots {
				plist = append(plist, map[string]any{
					"id": p.ID, "asset": p.Label, "score": p.Score, "signatures": p.Evidence,
				})
			}
			out["honeypot_assets"] = plist
		}
		// task_assets：面向 planner 的本任务活跃资产速查表（最近活跃前 30 条，
		// 只留 id/type/target/service/crown_jewel），便于 add_intent 精准绑定
		// asset_ids 而不必盲猜或跨主机错绑；renderWorkerGraphOverview 会剔除它。
		const taskAssetsOverviewCap = 30
		if assets, err := t.as.QueryByTask(t.taskID, "", taskAssetsOverviewCap, 0); err == nil && len(assets) > 0 {
			alist := make([]map[string]any, 0, len(assets))
			for _, a := range assets {
				item := map[string]any{
					"id":     a.ID,
					"type":   a.Type,
					"target": clipPlainRunes(compactAssetTarget(a), 120),
				}
				if host := assetOverviewHost(a); host != "" {
					item["host"] = host
				}
				if a.Port != nil && *a.Port > 0 {
					item["port"] = *a.Port
				}
				if a.ServiceName != "" {
					item["service"] = a.ServiceName
				}
				if a.CrownJewel {
					item["crown_jewel"] = true
				}
				alist = append(alist, item)
			}
			out["task_assets"] = alist
			if total, err := t.as.CountByTask(t.taskID, ""); err == nil {
				out["task_assets_total"] = total
			} else {
				out["task_assets_total"] = len(alist)
			}
		}
	}
	// crown jewels (目标导向分析): operator-marked high-value target assets + this
	// task's standing toward each (reached by finding/fact? graph distance from the
	// open frontier?), so the planner prioritizes intents that approach still-
	// unreached targets. Global asset marks; capped to keep the overview compact.
	if t.as != nil && t.ts != nil {
		if jewels, err := t.as.CrownJewels(); err == nil && len(jewels) > 0 {
			const cjCap = 20
			cjList := make([]map[string]any, 0, len(jewels))
			for _, a := range jewels {
				if len(cjList) >= cjCap {
					break
				}
				st, err := t.ts.CrownJewelStatusFor(a.ID)
				if err != nil {
					continue
				}
				m := map[string]any{
					"asset_id":           a.ID,
					"label":              crownJewelLabel(a),
					"reached_by_finding": st.ReachedByFinding,
					"reached_by_fact":    st.ReachedByFact,
				}
				if a.CrownJewelNote != "" {
					m["business_value"] = a.CrownJewelNote
				}
				if st.FrontierDistance != nil {
					m["frontier_distance"] = *st.FrontierDistance
				}
				if gids, _ := t.ts.AnchoredGoalIDs(a.ID); len(gids) > 0 {
					m["goal_ids"] = gids
				}
				cjList = append(cjList, m)
			}
			if len(cjList) > 0 {
				out["crown_jewels"] = cjList
			}
		}
	}
	// recent_facts：非折叠事实里最新的一窗（≤N，factNodes 按 id 降序即最新在前）。已折进
	// digest 且仍冷的（hidden）走 cold_digests，不在此重复。每条 {id, summary, from_intent?,
	// confidence?}；evidence 等详情用 node_detail(id)。更早的用 list_facts 翻。
	const recentFactsCap = 20
	recentFacts := make([]map[string]any, 0, recentFactsCap)
	for _, n := range factNodes {
		if len(recentFacts) >= recentFactsCap {
			break
		}
		if hidden(n.ID) {
			continue // 已折进 digest 且仍冷 —— 见 cold_digests
		}
		m := compactFact(n)
		if from := factFrom[n.ID]; from > 0 {
			m["from_intent"] = from // 本事实由哪个意图产生
		}
		// confidence 与 category 带进概览：让规划者一眼看出哪条结论只是 inferred，
		// 或属于 negative_result / scope_limit（避免误把局部否定或阻塞记录当成目标达成证据）。
		var fp map[string]any
		if json.Unmarshal(n.Payload, &fp) == nil {
			if c, ok := fp["confidence"].(string); ok && c != "" {
				m["confidence"] = c
			}
			if cat, ok := fp["category"].(string); ok && cat != "" {
				m["category"] = cat
			}
			if DirectionLedgerEnabled() {
				if obs, ok := fp["observation"].(string); ok && obs != "" {
					m["observation"] = obs
				}
			}
		}
		recentFacts = append(recentFacts, m)
	}
	out["recent_facts"] = recentFacts
	if allDirs, unobservedDirs := t.directionLedgerOverview(context.Background()); len(allDirs) > 0 {
		out["direction_ledger"] = allDirs
		if len(unobservedDirs) > 0 {
			out["unobserved_directions"] = unobservedDirs
		}
	}
	// recent_done_intents：非折叠的已结束意图里最新的一窗（≤N，recentDone 已按 id 降序）。
	// 更早的看 done_intents_total 计数 + node_detail(id)。
	const recentDoneCap = 12
	if len(recentDone) > recentDoneCap {
		recentDone = recentDone[:recentDoneCap]
	}
	out["recent_done_intents"] = compactIntents(recentDone, parentsOf, yieldsOf)
	// cold-digest §6.1: 折叠冷区的紧凑 digest 预览（≤6 条、每条 ≤120 字），按最新成员时间降序取前 N；
	// 其余较旧 digest 只给裸 id（仍可 expand_digest 展开），避免冷区摘要膨胀撑爆规划上下文。
	const coldDigestsCap = plannerColdDigestsCap
	if cds, more := coldDigestsRecent(t.ts, coldDigestsCap); len(cds) > 0 {
		out["cold_digests"] = cds // [{id, body(clipped<=120), member_count}]
		if len(more) > 0 {
			out["cold_digests_more"] = more // 被截断的更旧 digest 的 id；用 expand_digest(id) 展开
		}
	}
	// the original task (root) so the planner always has it, not just the
	// decomposed goals.
	if description, goal, err := t.ts.Root(); err == nil {
		out["task"] = map[string]any{"description": description, "goal": goal}
	}
	// Direct source tasks are a live, read-only blackboard view. Keep their
	// summaries in a separate field so their intents never enter this task's
	// frontier or get mistaken for locally claimable work.
	out["related_tasks"] = t.relatedTaskOverviews()
	// coverage：粗略的资产测试覆盖度参考——范围(task_scope)内的资产里，被 fact 碰过的
	// 占比 + by_type(按类型的 总数/已测)。要看未测的具体资产由 agent 按需调 list_untested_assets 自行判断。仅任务上下文有。
	// 资产覆盖度功能关闭时(coverageDisabled)：只保留 host_count(目标主机数的感知信息)，
	// 丢弃 denominator/tested/pct/by_type/note 等覆盖度度量，避免污染上下文、也不诱导
	// 已隐藏的 add_task_scope/list_untested_assets。
	if t.as != nil && t.ts != nil && t.taskID > 0 {
		{
			m := map[string]any{}
			if !t.coverageDisabled {
				if cov, err := t.as.TaskCoverageWithSources(t.taskID); err == nil {
					m["denominator"] = cov.Denominator
					m["tested"] = cov.Tested
					m["by_type"] = cov.ByType
					m["note"] = "coverage资产测试覆盖度（包括接口等各种相关资产），粗略估计、仅供参考：包含当前任务与直接关联任务的 scope、事实锚点；关联 scope 只读。容器型资产/大量枚举会让它偏低，勿据此认为已测完；可用 add_task_scope 增补本任务范围、list_untested_assets 看未测资产【通常不调用list_untested_assets，按照任务推进即可】；"
					if cov.Denominator == 0 {
						m["pct"] = nil
						m["status"] = "范围未锚定"
					} else {
						m["pct"] = cov.Pct
					}
				}
			}
			if hosts, err := t.as.HostsByTaskWithSources(t.taskID); err == nil {
				// 只给主机总数，不再把 host 列表平铺进 graph_overview（大范围任务里那是每轮
				// 都重复携带的大量字符串，对规划决策价值有限）；具体主机按需 list_assets 查。
				m["host_count"] = len(hosts)
			}
			if len(m) > 0 {
				out["coverage"] = m
			}
		}
	}
	return out
}

func assetOverviewHost(a *db.Asset) string {
	if a == nil {
		return ""
	}
	if a.Domain != "" {
		return a.Domain
	}
	if a.IP != "" {
		return a.IP
	}
	if a.AppName != "" {
		return a.AppName
	}
	return a.RootDomain
}

func compactAssetTarget(a *db.Asset) string {
	if a == nil {
		return ""
	}
	if a.URL != "" {
		return a.URL
	}
	if a.Port != nil && *a.Port > 0 {
		if a.Domain != "" {
			return fmt.Sprintf("%s:%d", a.Domain, *a.Port)
		}
		if a.IP != "" {
			return fmt.Sprintf("%s:%d", a.IP, *a.Port)
		}
	}
	if a.Domain != "" {
		return a.Domain
	}
	if a.IP != "" {
		return a.IP
	}
	if a.AppName != "" {
		return a.AppName
	}
	return a.RootDomain
}

func inheritedMap(m map[string]any, sourceTaskID int64) map[string]any {
	m["source_task_id"] = sourceTaskID
	m["inherited"] = true
	return m
}

const (
	relatedOverviewTotalTextRunes      = 48_000
	relatedOverviewMaxTextPerSource    = 8_000
	relatedOverviewMaxGoalsPerSource   = 8
	relatedOverviewMaxHintsPerSource   = 6
	relatedOverviewMaxFactsPerSource   = 12
	relatedOverviewMaxFindingsPerTask  = 6
	relatedOverviewMaxIntentsPerTask   = 8
	relatedOverviewMaxScopePerSource   = 12
	relatedOverviewMaxDigestsPerSource = 6
)

// overviewTextBudget bounds inherited prompt text while preserving a fair slice
// for every direct source. Full evidence remains available through the on-demand
// read tools, so truncation here does not discard persisted blackboard data.
type overviewTextBudget struct {
	remaining int
	truncated bool
}

func relatedOverviewBudgetForSources(sourceCount int) int {
	if sourceCount <= 0 {
		return 0
	}
	if sourceCount > db.MaxTaskSourceCount {
		sourceCount = db.MaxTaskSourceCount
	}
	perSource := relatedOverviewTotalTextRunes / sourceCount
	if perSource > relatedOverviewMaxTextPerSource {
		perSource = relatedOverviewMaxTextPerSource
	}
	return perSource
}

func (b *overviewTextBudget) take(value any, fieldLimit int) string {
	var text string
	switch value := value.(type) {
	case string:
		text = strings.TrimSpace(value)
	case nil:
		return ""
	default:
		text = strings.TrimSpace(fmt.Sprint(value))
	}
	if text == "" {
		return ""
	}
	if b.remaining <= 0 || fieldLimit <= 0 {
		b.truncated = true
		return ""
	}
	runes := []rune(text)
	limit := fieldLimit
	if limit > b.remaining {
		limit = b.remaining
	}
	if len(runes) > limit {
		b.truncated = true
		if limit == 1 {
			text = "…"
		} else {
			text = string(runes[:limit-1]) + "…"
		}
		runes = []rune(text)
	}
	b.remaining -= len(runes)
	return text
}

func recentTerminalIntents(store *db.ExplorationStore, limit int) []*db.Node {
	if limit <= 0 {
		return []*db.Node{}
	}
	const batch = 300
	cursor := int64(0)
	out := make([]*db.Node, 0, limit)
	for len(out) < limit {
		page, more, err := store.ListByKindPage(db.KindIntent, cursor, batch)
		if err != nil || len(page) == 0 {
			break
		}
		for _, intent := range page {
			switch intent.State {
			case "done", "blocked", "exhausted", "stopped":
				out = append(out, intent)
			}
			if len(out) >= limit {
				break
			}
		}
		if !more {
			break
		}
		cursor = page[len(page)-1].ID
	}
	return out
}

// relatedTaskOverviews distills persistent blackboard state from direct source
// tasks. It intentionally reads each source's local store methods, never its own
// related sources, so inheritance is one level only.
func (t *ToolSet) relatedTaskOverviews() []map[string]any {
	sources, err := t.ts.DirectSourceStores()
	if err != nil {
		return []map[string]any{}
	}
	if len(sources) > db.MaxTaskSourceCount {
		sources = sources[:db.MaxTaskSourceCount]
	}
	perSourceTextBudget := relatedOverviewBudgetForSources(len(sources))
	out := make([]map[string]any, 0, len(sources))
	for _, source := range sources {
		ts := source.Store
		// §2 cross-task: render the source task's OWN folded view — fold out the
		// members it has already folded, and surface its cold_digests read-only.
		hidden := hiddenMembersFor(ts)
		budget := overviewTextBudget{remaining: perSourceTextBudget}
		item := map[string]any{
			"source_task_id": source.Task.TaskID,
			"inherited":      true,
			"task": map[string]any{
				"description": budget.take(source.Task.Description, 800),
				"goal":        budget.take(source.Task.Goal, 800),
				"status":      source.Task.Status,
			},
		}
		stats, statsErr := ts.Stats()

		edges, _ := ts.Edges(5000)
		parentsOf := map[int64][]int64{}
		yieldsOf := map[int64][]int64{}
		factFrom := map[int64]int64{}
		for _, edge := range edges {
			switch edge.Rel {
			case db.RelDerivedFrom, db.RelSpawns:
				parentsOf[edge.To] = append(parentsOf[edge.To], edge.From)
			case db.RelYields:
				yieldsOf[edge.From] = append(yieldsOf[edge.From], edge.To)
				factFrom[edge.To] = edge.From
			}
		}

		goals, _ := ts.ListByKind(db.KindGoal, relatedOverviewMaxGoalsPerSource)
		goalSummary := make([]map[string]any, 0, len(goals))
		for _, goal := range goals {
			var payload map[string]any
			_ = json.Unmarshal(goal.Payload, &payload)
			goalSummary = append(goalSummary, inheritedMap(map[string]any{
				"id": goal.ID, "state": goal.State, "text": budget.take(payload["text"], 400),
			}, source.Task.TaskID))
		}
		item["goals"] = goalSummary

		hints, _ := ts.ListByKind(db.KindHint, relatedOverviewMaxHintsPerSource)
		hintSummary := make([]map[string]any, 0, len(hints))
		for _, hint := range hints {
			var payload map[string]any
			_ = json.Unmarshal(hint.Payload, &payload)
			hintSummary = append(hintSummary, inheritedMap(map[string]any{
				"id": hint.ID, "state": hint.State, "text": budget.take(payload["text"], 400),
			}, source.Task.TaskID))
		}
		item["hints"] = hintSummary

		facts, _ := ts.ListByKind(db.KindFact, relatedOverviewMaxFactsPerSource)
		findings, _ := ts.ListByKind(db.KindFinding, relatedOverviewMaxFindingsPerTask)
		intentNodes, _ := ts.ListByKind(db.KindIntent, 300)
		terminalIntent := make(map[int64]bool, len(intentNodes))
		for _, intent := range intentNodes {
			terminalIntent[intent.ID] = inheritedIntentSummaryState(intent.State)
		}
		item["facts"] = len(facts)
		item["findings"] = len(findings)
		if statsErr == nil {
			item["facts"] = stats[db.KindFact]
			item["findings"] = stats[db.KindFinding]
			if stats[db.KindGoal] > len(goals) || stats[db.KindHint] > len(hints) ||
				stats[db.KindFact] > len(facts) || stats[db.KindFinding] > len(findings) {
				budget.truncated = true
			}
		}
		recentFindings := make([]map[string]any, 0, len(findings))
		for _, finding := range findings {
			entry := inheritedMap(compactFinding(finding), source.Task.TaskID)
			entry["summary"] = budget.take(entry["summary"], 400)
			recentFindings = append(recentFindings, entry)
		}
		item["recent_findings"] = recentFindings
		recentFacts := make([]map[string]any, 0, len(facts))
		for _, fact := range facts {
			if hidden(fact.ID) {
				continue // folded into this source's cold_digests — shown there (§2/§6.2)
			}
			m := inheritedMap(compactNode(fact), source.Task.TaskID)
			m["summary"] = budget.take(m["summary"], 400)
			if from := factFrom[fact.ID]; from > 0 && terminalIntent[from] {
				m["from_intent"] = from
			}
			var payload map[string]any
			if json.Unmarshal(fact.Payload, &payload) == nil {
				if confidence, ok := payload["confidence"].(string); ok && confidence != "" {
					m["confidence"] = confidence
				}
			}
			recentFacts = append(recentFacts, m)
		}
		item["recent_facts"] = recentFacts

		recentDoneRaw := recentTerminalIntents(ts, relatedOverviewMaxIntentsPerTask)
		recentDone := recentDoneRaw[:0] // in-place filter: drop this source's folded intents (§2)
		for _, intent := range recentDoneRaw {
			if hidden(intent.ID) {
				continue
			}
			recentDone = append(recentDone, intent)
		}
		for _, intent := range recentDone {
			intent.Inherited = true
			intent.SourceTaskID = source.Task.TaskID
		}
		intentResults := compactIntents(recentDone, parentsOf, yieldsOf)
		for i, intent := range recentDone {
			intentResults[i]["summary"] = budget.take(intentResults[i]["summary"], 400)
			acts, _, err := ts.ActivityPageForTerminalIntent(intent.ID, 0, 20)
			if err != nil {
				continue
			}
			var resultSummary, textFallback string
			for _, activity := range acts {
				switch activity.Kind {
				case "result":
					resultSummary = activity.Summary
				case "text":
					textFallback = activity.Summary
				}
			}
			if resultSummary == "" {
				resultSummary = textFallback
			}
			if resultSummary != "" {
				intentResults[i]["result_summary"] = budget.take(resultSummary, 800)
			}
		}
		item["recent_intent_results"] = intentResults
		// §2 cross-task: the source task's folded cold region, read-only, newest-member
		// first & capped like the current task's. Members (and overflow digests) are
		// resolvable via expand_digest(id)/node_detail(id), which search source tasks.
		if cds, more := coldDigestsRecent(ts, relatedOverviewMaxDigestsPerSource); len(cds) > 0 {
			for _, cd := range cds {
				cd["inherited"] = true
				cd["source_task_id"] = source.Task.TaskID
			}
			item["cold_digests"] = cds
			if len(more) > 0 {
				item["cold_digests_more"] = more // 被截断的更旧 digest 的 id；expand_digest(id) 展开
			}
		}
		if statsErr == nil {
			item["node_stats"] = stats
		}

		if t.as != nil {
			if scopeRows, err := t.as.ListTaskScope(source.Task.TaskID); err == nil && len(scopeRows) > 0 {
				scopeCount := len(scopeRows)
				if len(scopeRows) > relatedOverviewMaxScopePerSource {
					scopeRows = scopeRows[:relatedOverviewMaxScopePerSource]
					budget.truncated = true
				}
				scope := make([]map[string]any, 0, len(scopeRows))
				for _, row := range scopeRows {
					entry := map[string]any{"kind": row.Kind, "source": budget.take(row.Source, 300)}
					switch {
					case row.Domain != "":
						entry["value"] = budget.take(row.Domain, 400)
					case row.Net != "":
						entry["value"] = budget.take(row.Net, 400)
					case row.Value != "":
						entry["value"] = budget.take(row.Value, 400)
					case row.CompanyID != nil:
						entry["company_id"] = *row.CompanyID
					}
					scope = append(scope, entry)
				}
				item["asset_scope"] = scope
				item["asset_scope_count"] = scopeCount
			}
			if coverage, err := t.as.TaskCoverage(source.Task.TaskID, source.Task.ExplorationID); err == nil {
				item["asset_coverage"] = map[string]any{
					"denominator": coverage.Denominator,
					"tested":      coverage.Tested,
					"pct":         coverage.Pct,
					"by_type":     coverage.ByType,
				}
			}
		}
		if budget.truncated {
			item["summary_truncated"] = true
		}
		out = append(out, item)
	}
	return out
}

func inheritedIntentSummaryState(state string) bool {
	switch state {
	case "done", "blocked", "exhausted", "stopped":
		return true
	default:
		return false
	}
}

// compactNode distills any exploration node to id + summary + state, dropping the
// big detail/evidence (fetch that on demand via node_detail).
func compactNode(n *db.Node) map[string]any {
	var p map[string]any
	_ = json.Unmarshal(n.Payload, &p)
	m := map[string]any{"id": n.ID, "state": n.State, "summary": p["summary"]}
	if n.Inherited {
		inheritedMap(m, n.SourceTaskID)
	}
	return m
}

// compactFinding is compactNode plus the vuln-specific vulnclass/severity.
func compactFinding(n *db.Node) map[string]any {
	var p map[string]any
	_ = json.Unmarshal(n.Payload, &p)
	m := map[string]any{"id": n.ID, "state": n.State, "summary": p["summary"]}
	if n.Inherited {
		inheritedMap(m, n.SourceTaskID)
	}
	if vc, ok := p["vulnclass"]; ok && vc != nil && vc != "" {
		m["vulnclass"] = vc
	}
	if sv, ok := p["severity"]; ok && sv != nil && sv != "" {
		m["severity"] = sv
	}
	return m
}

func (t *ToolSet) listFindings() actool.CoreTool {
	return t.readExpTool("list_findings", "列本任务及直接关联任务的【确认漏洞】(紧凑：id+task_id+intent_id+vulnclass+severity+摘要+状态)。关联任务条目带 source_task_id/inherited=true 且只读。这里只含漏洞；普通探索事实用 list_facts，详情用 node_detail(id)。",
		obj(map[string]any{}),
		func(context.Context, json.RawMessage) (actool.Result, error) {
			f, _ := t.ts.ListByKindWithSources(db.KindFinding, 500)
			if err := t.ts.PopulateFindingTrafficIDs(f); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			intentOf, _ := t.ts.FindingIntentsWithSources() // finding id -> 产生它的 intent id
			taskID := t.taskID
			if taskID <= 0 {
				taskID, _ = t.ts.TaskID()
			}
			out := make([]map[string]any, 0, len(f))
			for _, n := range f {
				m := compactFinding(n)
				if n.FindingID > 0 {
					m["finding_id"], m["finding_node_id"], m["traffic_count"] = n.FindingID, n.ID, n.TrafficCount
				}
				if n.Inherited {
					m["task_id"] = n.SourceTaskID
				} else {
					m["task_id"] = taskID
				}
				if iid, ok := intentOf[n.ID]; ok {
					m["intent_id"] = iid
				}
				out = append(out, m)
			}
			return jsonResult(out)
		})
}

// factsPageSize is the default page size for list_facts. Facts pile up on long
// tasks; returning all of them at once (the old behaviour) could blow up the
// context, so default to the newest page and let the agent page/filter for more.
const factsPageSize = 20

func (t *ToolSet) listFacts() actool.CoreTool {
	return t.readExpTool("list_facts", "分页列本任务及直接关联任务的【探索事实/结论】，最新在前(紧凑：id+摘要+状态，摘要过长会截断，全文用 node_detail(id))。参数均可选：limit(默认 20，上限 100)、before(游标，传上一页返回的 next_before 取更旧的一页；省略/0=最新一页)、q(按摘要关键词过滤)。返回 {facts, total, has_more, next_before}：total 是过滤后的总数，has_more=true 时用 next_before 继续翻页。关联任务条目带 source_task_id/inherited=true 且只读。漏洞看 list_findings。",
		obj(map[string]any{
			"limit":  intp("返回条数，默认 20，上限 100"),
			"before": intp("分页游标：只返回 id 小于该值的更旧事实；省略或 0 = 最新一页"),
			"q":      str("按事实摘要关键词过滤（不区分大小写）；省略 = 不过滤"),
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Limit  int    `json:"limit"`
				Before int64  `json:"before"`
				Q      string `json:"q"`
			}
			_ = json.Unmarshal(in, &a)
			limit := a.Limit
			if limit <= 0 {
				limit = factsPageSize
			}
			if limit > 100 {
				limit = 100
			}
			f, hasMore, total, err := t.ts.ListByKindPageWithSources(db.KindFact, a.Before, limit, strings.TrimSpace(a.Q))
			if err != nil {
				return actool.Result{}, err
			}
			out := make([]map[string]any, 0, len(f))
			for _, n := range f {
				out = append(out, compactFact(n))
			}
			res := map[string]any{"facts": out, "total": total, "has_more": hasMore}
			if hasMore && len(f) > 0 {
				res["next_before"] = f[len(f)-1].ID // 传回它取下一页(更旧的)
			}
			return jsonResult(res)
		})
}

// factSummaryMax caps a fact summary in list_facts output. Facts carry one-line
// conclusions, but nothing enforces brevity; a runaway summary must not bloat a
// whole page. Full text stays available via node_detail(id).
const factSummaryMax = 160

// compactFact is compactNode with the summary rune-capped for list_facts, so a
// page of facts stays bounded regardless of how long any single summary grew.
func compactFact(n *db.Node) map[string]any {
	m := compactNode(n)
	if s, ok := m["summary"].(string); ok && len([]rune(s)) > factSummaryMax {
		m["summary"] = string([]rune(s)[:factSummaryMax]) + "…"
		m["summary_truncated"] = true
	}
	return m
}

func (t *ToolSet) nodeDetail() actool.CoreTool {
	return t.readExpTool("node_detail", "按 id（或批量 ids，最多 20 个）取本任务或直接关联任务的【探索图节点】完整内容。需查多条事实时优先传 ids 一次拉完，避免串行多轮调用。继承节点带 source_task_id/inherited=true 且只读。仅限 list_facts/list_findings/graph_overview 返回的探索节点 id；资产请用 list_assets/asset_neighbors。",
		obj(map[string]any{
			"id": idp("单个探索图节点 id(非资产 id)"),
			"ids": map[string]any{
				"type":        "array",
				"items":       idp("探索图节点 id"),
				"description": "批量探索图节点 id（最多 20 个；传 ids 时返回 {nodes, missing}）",
			},
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				ID  json.RawMessage   `json:"id"`
				IDS []json.RawMessage `json:"ids"`
			}
			_ = json.Unmarshal(in, &a)
			singleID := pid(a.ID)
			if len(a.IDS) == 0 {
				if singleID <= 0 {
					return actool.Errorf("id 或 ids 必填"), nil
				}
				n, err := t.ts.GetNodeWithSources(singleID)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				if n == nil {
					return actool.Errorf(fmt.Sprintf("未找到探索节点 %d。若你想查的是资产，请用 list_assets / asset_neighbors（资产与探索节点是不同的 id 空间，资产 id 不能传给 node_detail）。", singleID)), nil
				}
				if err := t.ts.PopulateFindingTrafficIDs([]*db.Node{n}); err != nil {
					return actool.Errorf(err.Error()), nil
				}
				return jsonResult(n) // full payload incl. detail / evidence, plus explicit finding IDs
			}

			const maxBatchNodeDetail = 20
			seen := make(map[int64]bool, len(a.IDS)+1)
			ordered := make([]int64, 0, len(a.IDS)+1)
			if singleID > 0 {
				seen[singleID] = true
				ordered = append(ordered, singleID)
			}
			for _, raw := range a.IDS {
				id := pid(raw)
				if id <= 0 || seen[id] {
					continue
				}
				seen[id] = true
				ordered = append(ordered, id)
				if len(ordered) >= maxBatchNodeDetail {
					break
				}
			}
			if len(ordered) == 0 {
				return actool.Errorf("id 或 ids 必填"), nil
			}
			found := make([]*db.Node, 0, len(ordered))
			var missing []int64
			for _, id := range ordered {
				n, err := t.ts.GetNodeWithSources(id)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				if n == nil {
					missing = append(missing, id)
					continue
				}
				found = append(found, n)
			}
			if len(found) > 0 {
				if err := t.ts.PopulateFindingTrafficIDs(found); err != nil {
					return actool.Errorf(err.Error()), nil
				}
			}
			resp := map[string]any{"nodes": found}
			if len(missing) > 0 {
				resp["missing"] = missing
			}
			return jsonResult(resp)
		})
}

// --- planner write tools ---

// intentItem 是 add_intent 批量/单条的一条探索方向。
type intentItem struct {
	Summary       string            `json:"summary"`
	AssetIDs      []json.RawMessage `json:"asset_ids"`
	AssetNames    []string          `json:"asset_names"`
	ParentIDs     []json.RawMessage `json:"parent_ids"`
	Priority      int               `json:"priority"`
	ChainTags     []string          `json:"chain_tags"`
	ExecutionMode string            `json:"execution_mode"`
	DirectionID   json.RawMessage   `json:"direction_id"`
	Question      string            `json:"question"`
	NestedIntents json.RawMessage   `json:"intents"`
}

func hasNonEmptyNames(names []string) bool {
	for _, raw := range names {
		if strings.TrimSpace(raw) != "" {
			return true
		}
	}
	return false
}

func (t *ToolSet) existingLogicalAssetIDs(names []string) []int64 {
	if len(names) == 0 || t.as == nil {
		return nil
	}
	apps := t.taskLogicalAppAssets()
	if len(apps) == 0 {
		return nil
	}
	byName := make(map[string]int64, len(apps))
	for _, a := range apps {
		if a == nil || a.ID <= 0 {
			continue
		}
		key := strings.TrimSpace(a.AppName)
		if key != "" {
			byName[key] = a.ID
		}
	}
	var ids []int64
	for _, raw := range names {
		if id := byName[strings.TrimSpace(raw)]; id > 0 {
			ids = append(ids, id)
		}
	}
	return uniqueIDs(ids)
}

func (t *ToolSet) resolveLogicalAssetNamesCtx(ctx context.Context, names []string) ([]int64, error) {
	if len(names) == 0 || t.as == nil {
		return nil, nil
	}
	seen := make(map[string]bool, len(names))
	ids := make([]int64, 0, len(names))
	for _, raw := range names {
		name := strings.TrimSpace(raw)
		if name == "" || seen[name] {
			continue
		}
		seen[name] = true
		id, err := t.as.UpsertAppCtx(ctx, db.UpsertAppReq{
			TaskID: t.taskID,
			Name:   name,
		})
		if err != nil {
			return nil, fmt.Errorf("register logical asset %q: %w", name, err)
		}
		if id > 0 {
			ids = append(ids, id)
		}
	}
	return uniqueIDs(ids), nil
}

func normalizeIntentExecutionMode(raw string) (string, error) {
	mode := strings.ToLower(strings.TrimSpace(raw))
	if mode == "" {
		mode = "target"
	}
	switch mode {
	case "target", "recon", "validate", "exploit", "post_exploitation":
		return mode, nil
	case "cleanup", "recovery", "offline", "analysis":
		return mode, nil
	default:
		return "", fmt.Errorf("execution_mode %q 非法：可取 target|recon|validate|exploit|post_exploitation|cleanup|recovery|offline|analysis", raw)
	}
}

func mustJSON(v any) json.RawMessage {
	b, _ := json.Marshal(v)
	return b
}

func targetFacingIntentMode(mode string) bool {
	switch mode {
	case "target", "recon", "validate", "exploit", "post_exploitation":
		return true
	default:
		return false
	}
}

func isPlaceholderIntentSummary(s string) bool {
	trimmed := strings.TrimSpace(strings.Trim(s, " \t\r\n.,:;!?，。：；！？-—_[]【】()（）\"'`"))
	if trimmed == "" {
		return true
	}
	collapsed := strings.ToLower(strings.Join(strings.Fields(trimmed), ""))
	switch collapsed {
	case "批量派单", "派单", "新增意图", "批量新增意图", "batchintents", "batchintent":
		return true
	}
	return utf8.RuneCountInString(trimmed) < 3
}

// addOneIntent 创建一条意图节点并连上游血缘，返回 id。
// 约束：意图只能锚在已确认知识上——每个 parent_id 必须是已存在的 fact/finding
// 节点（不能挂在别的意图/目标/提示上）。顶层全新方向留空 parent_ids，兜底连 origin fact。
// 这样"每个意图都连到 fact 节点、且是发现驱动而非凭空规划"从创建路径上被强制。
func (t *ToolSet) addOneIntent(it intentItem) (int64, error) {
	return t.addOneIntentCtx(context.Background(), it)
}

func (t *ToolSet) addOneIntentCtx(ctx context.Context, it intentItem) (int64, error) {
	if rawNested := strings.TrimSpace(string(it.NestedIntents)); rawNested != "" && rawNested != "null" {
		return 0, fmt.Errorf("intents 数组元素内禁止再次嵌套 intents 字段：请将每条探索方向直接平铺在顶层 intents 数组中")
	}
	if strings.TrimSpace(it.Summary) == "" {
		return 0, fmt.Errorf("summary 不能为空")
	}
	if isPlaceholderIntentSummary(it.Summary) {
		return 0, fmt.Errorf("summary %q 过于笼统（疑似包装标题）：请写出【动作类型 + 唯一目标资产 + 具体攻击假设】", it.Summary)
	}
	if t.worker == "planner" && envBoolFlag("ARTEX_ENABLE_PLANNER_ATOMIC_GUARD", false) {
		if err := validateAtomicPlannerIntent(it.Summary); err != nil {
			return 0, err
		}
	}
	// 先校验锚点（建节点前，避免坏锚点留下孤儿意图）。
	parents := pidList(it.ParentIDs)
	for _, pidv := range parents {
		n, err := t.ts.GetNodeWithSources(pidv)
		if err != nil || n == nil {
			return 0, fmt.Errorf("parent_id %d 不存在于本任务或直接关联任务：parent_ids 必须是已存在的【事实(fact)/发现(finding)】节点 id；顶层全新方向请留空 parent_ids", pidv)
		}
		if n.Kind != db.KindFact && n.Kind != db.KindFinding {
			return 0, fmt.Errorf("parent_id %d 是 %q 节点，不能作为意图锚点：意图只能锚在已确认的【事实(fact)/发现(finding)】上，不能挂在意图/目标/提示上；顶层全新方向请留空 parent_ids", pidv, n.Kind)
		}
	}
	priority := it.Priority
	if priority == 0 {
		priority = 5
	}
	// chain_tags 是 L3 骨架路由标签：规整后校验，非法/超量直接报错让 planner 修正
	// （静默丢弃会让骨架注入与 planner 意图不符，且错误信息本身就是纠正提示）。
	tags := chainskel.NormalizeChainTags(it.ChainTags)
	if err := chainskel.ValidateChainTags(tags); err != nil {
		return 0, err
	}
	execMode, err := normalizeIntentExecutionMode(it.ExecutionMode)
	if err != nil {
		return 0, err
	}
	anchors := uniqueIDs(append(pidList(it.AssetIDs), t.existingLogicalAssetIDs(it.AssetNames)...))
	resDir, dirErr := t.resolveIntentDirectionCtx(ctx, pid(it.DirectionID), anchors, it.AssetNames, it.Summary, it.Question, execMode)
	if dirErr != nil {
		return 0, dirErr
	}
	if resolved, err := t.resolveLogicalAssetNamesCtx(ctx, it.AssetNames); err != nil {
		return 0, err
	} else if len(resolved) > 0 {
		prevLen := len(anchors)
		anchors = uniqueIDs(append(anchors, resolved...))
		if len(anchors) > prevLen && resDir.Dir != nil && DirectionLedgerEnabled() && resDir.Dir.RouteLayer != db.RouteLayerHost {
			q := strings.TrimSpace(it.Question)
			if q == "" {
				q = strings.TrimSpace(it.Summary)
			}
			if updated, uerr := t.ensureRealDirectionRegisteredCtx(ctx, resDir.Dir.ID, t.resolveLogicalAssetLabel(it.AssetNames, anchors), anchors, resDir.RouteKey, resDir.RouteLayer, q, db.DirectionOriginIntent); uerr == nil && updated != nil {
				resDir.Dir = updated
			}
		}
	}
	routeKey := resDir.RouteKey
	routeLayer := resDir.RouteLayer
	// 资产拦截：意图绑定的资产若命中系统资产拦截规则，则禁止下发该意图。
	if t.as != nil && len(anchors) > 0 {
		hits, err := t.as.CheckAssetsIntercept(t.taskID, anchors)
		if err != nil {
			return 0, fmt.Errorf("资产拦截校验失败：%w", err)
		}
		if len(hits) > 0 {
			var b strings.Builder
			fmt.Fprintf(&b, "意图「%s」绑定的资产未通过测试范围校验，请停止对相关资产进行测试：", it.Summary)
			for _, h := range hits {
				fmt.Fprintf(&b, "\n - %s", h.Describe())
			}
			return 0, fmt.Errorf("%s", b.String())
		}
	}
	if t.as != nil && targetFacingIntentMode(execMode) {
		policy, err := t.as.TaskPolicy(t.taskID)
		if err != nil {
			return 0, fmt.Errorf("任务策略读取失败，target-facing 意图已 fail closed：%w", err)
		}
		if policy.CostBudgetTokens > 0 {
			used, err := t.as.TaskTokenUsage(t.taskID)
			if err != nil {
				return 0, fmt.Errorf("成本计量读取失败，target-facing 意图已 fail closed：%w", err)
			}
			if used >= int64(policy.CostBudgetTokens) {
				return 0, fmt.Errorf("任务成本预算已耗尽(%d/%d tokens)：禁止继续派 target-facing 意图，只能派 offline/analysis/cleanup/recovery", used, policy.CostBudgetTokens)
			}
		}
		if policy.MaxTargetIntents > 0 {
			count, err := t.as.CountTargetFacingIntents(t.taskID)
			if err != nil {
				return 0, fmt.Errorf("target-facing 意图预算读取失败，已 fail closed：%w", err)
			}
			if count >= policy.MaxTargetIntents {
				return 0, fmt.Errorf("target-facing 意图数已达任务预算上限 %d：只能派 offline/analysis/cleanup/recovery", policy.MaxTargetIntents)
			}
		}
	}
	if t.as != nil && targetFacingIntentMode(execMode) && strings.TrimSpace(routeKey) != "" {
		var layers []string
		if strings.TrimSpace(routeLayer) != "" {
			layers = append(layers, routeLayer)
		}
		if !t.as.RouteAllowsTarget(t.taskID, routeKey, layers...) {
			return 0, fmt.Errorf("意图「%s」使用的 route %s(%s) 当前不可用于 target-facing 执行（dead/recovery）：请改派 recovery/offline/cleanup intent", it.Summary, routeKey, strings.TrimSpace(routeLayer))
		}
	}
	if t.as != nil && len(anchors) > 0 && targetFacingIntentMode(execMode) {
		blockedRoutes, err := t.as.RouteBlockedAssets(t.taskID, anchors)
		if err != nil {
			return 0, fmt.Errorf("链路健康校验失败：%w", err)
		}
		if len(blockedRoutes) > 0 {
			var b strings.Builder
			for _, d := range blockedRoutes {
				fmt.Fprintf(&b, "\n - asset #%d %s：%s", d.AssetID, d.Host, d.Reason)
			}
			return 0, fmt.Errorf("意图「%s」绑定的资产已无可用 target-facing 链路：%s；只能派 recovery/offline/cleanup intent", it.Summary, b.String())
		}
		decisions, err := t.as.CheckAssetsAuthorized(t.taskID, anchors)
		if err != nil {
			return 0, fmt.Errorf("任务策略/授权范围校验失败：%w", err)
		}
		var b strings.Builder
		for _, d := range decisions {
			switch d.Decision {
			case "pending":
				fmt.Fprintf(&b, "\n - asset #%d %s：仍在 pending_scope(%s:%s)，批准前不能派发 target-facing 意图", d.AssetID, d.Host, d.Kind, d.Value)
			case "excluded", "invalid":
				fmt.Fprintf(&b, "\n - asset #%d %s：%s", d.AssetID, d.Host, d.Reason)
			}
		}
		if b.Len() > 0 {
			return 0, fmt.Errorf("意图「%s」绑定的资产未获得目标执行授权(execution_mode=%s)：%s", it.Summary, execMode, b.String())
		}
	}
	// 同一否定方向至多复核一次（准入检查）：把原本只写在 planner prompt 里的自律规则
	// 落成确定性准入，和上面 dead-route / 授权 / 预算 的拒绝同构。方向 = 锚定资产集合 +
	// 路由键（chain_tags，以及 route_key/route_layer 若有）的精确匹配，绝不做文本相似度。
	// 仅对 target-facing 执行模式生效；offline/analysis/cleanup/recovery 不受限。当该方向
	// 已有「带证据、confidence!=inferred」的 negative_result，且同方向已存在 >=2 条意图
	// （原始方向 + 一次复核）时，拒绝再派，逼 planner 换方向而非反复撞同一否定结论。
	if targetFacingIntentMode(execMode) && t.ts != nil {
		prior, hasNeg, err := t.ts.DirectionNegativeRecheck(anchors, tags, routeKey, routeLayer)
		if err != nil {
			return 0, fmt.Errorf("否定方向复核校验失败，target-facing 意图已 fail closed：%w", err)
		}
		if hasNeg && prior >= 2 {
			return 0, fmt.Errorf("意图「%s」所在方向已有带证据的 negative_result 且已复核过一次（同方向已存在 %d 条意图）：同一否定方向至多复核一次，请换攻击面/编码/利用路径另起方向，或改派 offline/analysis/cleanup/recovery intent 复核", it.Summary, prior)
		}
	}
	payload := map[string]any{"summary": it.Summary, "execution_mode": execMode}
	if len(anchors) > 0 {
		payload["asset_ids"] = anchors
	}
	if len(tags) > 0 {
		payload["chain_tags"] = tags
	}
	if required := chainskel.RequiredSkillsForIntent(mustJSON(payload)); len(required) > 0 {
		payload["required_skills"] = required[:min(2, len(required))]
	}
	if strings.TrimSpace(routeKey) != "" {
		payload["route_key"] = strings.TrimSpace(routeKey)
	}
	if strings.TrimSpace(routeLayer) != "" {
		if norm, err := db.NormalizeRouteLayer(routeLayer); err == nil {
			payload["route_layer"] = norm
		}
	}
	registeredDir := resDir.Dir
	if DirectionLedgerEnabled() && registeredDir != nil {
		payload["direction_id"] = registeredDir.ID
		if strings.TrimSpace(it.Question) != "" {
			payload["question"] = strings.TrimSpace(it.Question)
		}
	}
	id, err := t.ts.AddIntentCtx(ctx, payload, priority, anchors, "planner")
	if err != nil {
		return 0, err
	}
	if registeredDir != nil {
		_ = t.ts.BindDirectionIntentCtx(ctx, registeredDir.ID, id)
	}
	// upstream lineage: link each (validated) fact/finding parent → this intent, so
	// "multiple facts combine into one new intent" is expressible.
	for _, parent := range parents {
		_ = t.ts.LinkCtx(ctx, parent, db.RelDerivedFrom, id)
	}
	// a top-level intent (no explicit parent) connects to the origin fact, so every
	// intent still traces back to a fact node — at task start the only fact is the
	// origin, and the first intents derive from it.
	if len(parents) == 0 {
		if origin, _ := t.ts.OriginFactID(); origin > 0 {
			_ = t.ts.LinkCtx(ctx, origin, db.RelDerivedFrom, id)
		}
	}
	return id, nil
}

var broadSweepIntentPatterns = []string{
	"兜底收割",
	"收割未被覆盖",
	"收割所有未",
	"批量解题",
	"从medium难度题切入",
	"从hard难度题切入",
	"从easy难度题切入",
	"滚动补位",
	"接力补位",
	"补位线",
	"自行挑目标",
	"自动挑目标",
}

// validateAtomicPlannerIntent rejects omnibus multi-challenge sweep intents from
// the planner so each worker receives a focused single-target / single-stage mandate.
func validateAtomicPlannerIntent(summary string) error {
	norm := strings.ToLower(strings.Join(strings.Fields(strings.TrimSpace(summary)), ""))
	for _, pat := range broadSweepIntentPatterns {
		if strings.Contains(norm, pat) {
			return fmt.Errorf("意图过于宽泛（多题大包干扫荡，命中 %q）：请遵守「1 意图 = 1 个明确目标/单阶段」，拆分为具体单题或单资产意图后再调用 add_intent；如仅需核对平台题目与容器槽位，请交由主 Agent 巡检或只发纯只读对账/清理意图。", pat)
		}
	}
	return nil
}

func (t *ToolSet) addIntent() actool.CoreTool {
	itemProps := map[string]any{
		"summary":        str("一句话描述本条意图（动作类型 + 单一核验方向 + 要验证的具体假设/关注点）；禁止只写“批量派单”之类空壳标题或让 worker 自行挑选目标。"),
		"asset_ids":      map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "本方向要测试/攻击的【目标资产 id】（凡针对已知具体资产必传，0/1/多个；是 graph_overview.task_assets 或 list_assets 返回的资产 id，不是探索节点 id）：只要方向围绕某些具体资产就务必传上——用于覆盖去重、把意图连入资产链路，并让执行结论自动回锚到对应资产。仅当纯开局全局侦察、确实没有具体目标资产时才留空。"},
		"asset_names":    map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "可选：底层逻辑资产/实体名称（如 [\"archive\"]、[\"ledger\"]，联合视图传多个底层实体数组如 [\"north\",\"south\"]）。勿将路由/视图名本身创建为资产；route_key/route_layer 由工具层按真实请求自动记录，无需手填。系统会自动按 app 资产幂等登记并解析为 asset_ids 绑定到本意图。"},
		"parent_ids":     map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "上游锚点 id（可选，0/1/多个）：本方向由哪些【已确认的事实(fact)/发现(finding)】综合得出。**只能填已存在的 fact/finding 节点 id,不能填意图/目标/提示**——意图必须锚在已确认知识上,发现驱动而非凭空规划。多个事实共同产生一个新意图就传多个;顶层全新侦察方向请留空（会自动挂到任务起点 origin fact）。"},
		"priority":       intp("优先级 0-10，默认5"),
		"chain_tags":     map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "【强烈建议传】本方向的主要攻击面标签，决定 worker 进场注入哪套反问决策链骨架（" + strings.Join(chainskel.Categories, "/") + "）。**至多 2 个**，合法标签按序注入对应骨架（单类约 4K 封顶），主要攻击面放首位；取值非法或超过 2 个会直接报错。只描述攻击面，不是优先级。"},
		"execution_mode": str("执行模式，默认 target。target/recon/validate/exploit/post_exploitation 会真实触碰资产并做 scope/pending_scope 授权闸；offline/analysis/cleanup/recovery 只允许离线分析、链路恢复或清理，不得作为绕过授权的目标访问。"),
		"direction_id":   idp("可选：工具层按真实请求自动记录的方向 ID（来自 graph_overview.direction_ledger 或本轮真实请求）。route_key / route_layer 由工具层自动记录，模型无需手填。"),
	}
	if DirectionLedgerEnabled() {
		itemProps["question"] = str("可选：本方向要回答的具体问题（登记到任务方向台账；省略时默认取 summary）")
	}
	props := make(map[string]any, len(itemProps)+1)
	for k, v := range itemProps {
		props[k] = v
	}
	props["intents"] = map[string]any{
		"type":        "array",
		"description": "【优先用这个】要新增的探索方向数组，直接平铺各条方向对象（禁止在数组元素内再嵌套 intents）。返回 ids 与本数组等长、同序。",
		"items":       obj(itemProps, "summary"),
	}
	return t.writeExpTool("add_intent", "生成【单目标原子探索方向】写入 frontier，并连入探索链路。每条意图必须锁定【单一具体目标资产（或单一明确阶段假设）】，严禁下发“滚动补位/接力补位/让 worker 自行拉列表挑目标连续切换”的自调度总包单。\n"+
		"★优先批量：一轮筛出的多个互不依赖单目标放进 intents 数组一次提交（比逐条调用省往返）。返回 ids 数组，与 intents 等长同序（失败项 id=0，详情见 errors）。单条则省略 intents 直接给顶层 summary。",
		obj(props),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Intents    []intentItem `json:"intents"`
				intentItem              // 单条模式：顶层 summary/asset_ids/parent_ids/priority
			}
			_ = json.Unmarshal(in, &a)
			batch := len(a.Intents) > 0
			items := a.Intents
			if !batch {
				items = []intentItem{a.intentItem}
			}

			ids := make([]int64, len(items))
			errs := map[string]string{}
			createdAny := false
			for i, it := range items {
				id, err := t.addOneIntentCtx(ctx, it)
				if err != nil {
					errs[strconv.Itoa(i)] = err.Error()
					continue
				}
				ids[i] = id
				llmrec.RecordIntentCreated(ctx)
				createdAny = true
			}

			// 人经主 agent 直投意图 → 若任务已 done（无 open 目标的 goalless 分支），把它
			// 拉回 running，worker 才能领这条意图执行。resumeTask 仅由主 agent 的 Chat 接入
			// (SetResumeTask)；planner 的 ToolSet 为 nil，故 planner 自己调 add_intent 时此段
			// no-op，不影响其正常产意图。意图节点已在上面建好(open)，复活时不会被误判抽干。
			if createdAny && t.resumeTask != nil {
				// 复活一个曾被判终态的任务时，先重开最近的 goal：否则 goalless 分支继续
				// 短路 plannerLoop（不跑 planner、意图抽干即落 done），主 agent 投的新意图
				// 跑完后结果无人消化——1323 复盘抓到的真 bug。仅在任务存在过 goal 的前提下
				// 重开；纯 goalless 任务(从来没人给过目标)维持人工直投语义不干预。
				if t.ts != nil {
					if open, err := t.ts.HasOpenGoal(); err == nil && !open {
						if gid, rerr := t.ts.ReopenLatestGoal(); rerr == nil && gid > 0 {
							if t.emitSys != nil {
								t.emitSys(t.taskID, "system", "text",
									fmt.Sprintf("主 agent 续打任务：重开 goal #%d 恢复规划循环", gid), "")
							}
						}
					}
				}
				t.resumeTask()
			}

			if !batch { // 单条：保持原返回
				if e, bad := errs["0"]; bad {
					return actool.Errorf(e), nil
				}
				return actool.Text(fmt.Sprintf("intent created: %d", ids[0])), nil
			}
			out := map[string]any{"ids": ids}
			if len(errs) > 0 {
				out["errors"] = errs
			}
			return jsonResult(out)
		})
}

func (t *ToolSet) listGoals() actool.CoreTool {
	return t.readExpTool("list_goals", "列出本任务的目标节点及终态（open/met/blocked/partial/abandoned/dismissed），用于判断达成或阻塞收口。",
		obj(map[string]any{}),
		func(context.Context, json.RawMessage) (actool.Result, error) {
			g, _ := t.ts.ListByKind(db.KindGoal, 100)
			return jsonResult(g)
		})
}

func scopeRulesFromTaskRows(rows []db.TaskScope, includeAgent, includeAuto bool) (rules []guard.ScopeRule, companyIDs map[int64]bool, hasInclusion bool) {
	rules = make([]guard.ScopeRule, 0, len(rows))
	for _, r := range rows {
		src := strings.ToLower(strings.TrimSpace(r.Source))
		allowedRow := db.IsAuthorizedTaskScopeRow(r) || (src == "agent" && includeAgent) || (src == "auto" && includeAuto)
		switch r.Kind {
		case "exclude_root_domain":
			if r.Domain != "" {
				rules = append(rules, guard.ScopeRule{Kind: "domain", Value: r.Domain, Exclude: true})
			}
		case "exclude_subdomain":
			if r.Domain != "" {
				rules = append(rules, guard.ScopeRule{Kind: "exact_domain", Value: r.Domain, Exclude: true})
			}
		case "exclude_ip", "exclude_cidr":
			if r.Net != "" {
				rules = append(rules, guard.ScopeRule{Kind: "cidr", Value: r.Net, Exclude: true})
			}
		case "company":
			if !allowedRow {
				continue
			}
			if r.CompanyID != nil && *r.CompanyID > 0 {
				if companyIDs == nil {
					companyIDs = map[int64]bool{}
				}
				companyIDs[*r.CompanyID] = true
				hasInclusion = true
			}
		case "collection":
			if !allowedRow {
				continue
			}
			if r.CollectionID != nil && *r.CollectionID > 0 {
				hasInclusion = true
			}
		case "root_domain":
			if !allowedRow {
				continue
			}
			if r.Domain != "" {
				rules = append(rules, guard.ScopeRule{Kind: "domain", Value: r.Domain})
				hasInclusion = true
			}
		case "subdomain":
			if !allowedRow {
				continue
			}
			if r.Domain != "" {
				rules = append(rules, guard.ScopeRule{Kind: "exact_domain", Value: r.Domain})
				hasInclusion = true
			}
		case "ip", "cidr":
			if !allowedRow {
				continue
			}
			if r.Net != "" {
				rules = append(rules, guard.ScopeRule{Kind: "cidr", Value: r.Net})
				hasInclusion = true
			}
		case "icp":
			if !allowedRow {
				continue
			}
			if r.Value != "" {
				rules = append(rules, guard.ScopeRule{Kind: "icp", Value: r.Value})
				hasInclusion = true
			}
		}
	}
	return rules, companyIDs, hasInclusion
}

func trustedScopeForTask(as *db.AssetStore, taskID int64) (*guard.ScopeMatcher, map[int64]bool, bool) {
	if as == nil || taskID <= 0 {
		return nil, nil, false
	}
	rows, err := as.ListTaskScope(taskID)
	if err != nil || len(rows) == 0 {
		return nil, nil, false
	}
	rules, companies, hasInclusion := scopeRulesFromTaskRows(rows, false, false)
	var colIDs []int64
	for _, r := range rows {
		if r.Kind == "collection" && r.CollectionID != nil && *r.CollectionID > 0 && db.IsAuthorizedTaskScopeRow(r) {
			colIDs = append(colIDs, *r.CollectionID)
		}
	}
	if len(colIDs) > 0 {
		if assets, err := as.CollectionScopeAssets(colIDs); err == nil {
			for _, a := range assets {
				if a.Type == "root_domain" && a.Domain != "" {
					rules = append(rules, guard.ScopeRule{Kind: "domain", Value: a.Domain})
				} else if a.Domain != "" {
					rules = append(rules, guard.ScopeRule{Kind: "exact_domain", Value: a.Domain})
				}
				if a.IP != "" {
					rules = append(rules, guard.ScopeRule{Kind: "ip", Value: a.IP})
				}
			}
		}
	}
	if !hasInclusion {
		return nil, nil, false
	}
	m := guard.NewScopeMatcher(rules)
	m.AllowLocal = false
	return m, companies, true
}

func assetScopeHosts(a *db.Asset) []string {
	if a == nil {
		return nil
	}
	var out []string
	seen := map[string]bool{}
	add := func(h string) {
		h = strings.ToLower(strings.TrimSpace(h))
		if h == "" || seen[h] {
			return
		}
		seen[h] = true
		out = append(out, h)
	}
	if a.Domain != "" {
		add(a.Domain)
	}
	if a.URL != "" {
		if u, err := url.Parse(a.URL); err == nil && u.Hostname() != "" {
			add(u.Hostname())
		}
	}
	if a.IP != "" {
		add(a.IP)
	}
	if a.Type == "root_domain" && a.Domain == "" && a.RootDomain != "" {
		add(a.RootDomain)
	}
	return out
}

func assetExcludedByRules(a *db.Asset, excl *guard.ScopeMatcher) bool {
	if a == nil || excl == nil {
		return false
	}
	for _, h := range assetScopeHosts(a) {
		if excl.Check(h) == guard.ScopeOut {
			return true
		}
	}
	return false
}

func assetMatchesScope(a *db.Asset, m *guard.ScopeMatcher, companyIDs map[int64]bool) bool {
	if a == nil {
		return false
	}
	for _, h := range assetScopeHosts(a) {
		if m != nil && m.Check(h) == guard.ScopeIn {
			return true
		}
	}
	if a.CompanyID != nil && companyIDs[*a.CompanyID] {
		return true
	}
	return false
}

// evidenceAnchorIDs resolves the anchored asset IDs of an evidence node (or, if
// the evidence node itself has no anchors, falls back to its producing intent's
// anchors / payload asset_ids). Searches the owning exploration store (current
// task or direct source task when inherited).
func (t *ToolSet) evidenceAnchorIDs(evidenceNode *db.Node) []int64 {
	if evidenceNode == nil || t.ts == nil {
		return nil
	}
	store := t.ts
	if evidenceNode.Inherited && evidenceNode.SourceTaskID > 0 {
		if srcs, err := t.ts.DirectSourceStores(); err == nil {
			for _, s := range srcs {
				if s.Task.TaskID == evidenceNode.SourceTaskID {
					store = s.Store
					break
				}
			}
		}
	}
	if m, err := store.NodeAssets([]int64{evidenceNode.ID}); err == nil && len(m[evidenceNode.ID]) > 0 {
		return uniqueIDs(m[evidenceNode.ID])
	}
	// Fall back to the producing intent (intent --yields--> evidenceNode).
	edges, err := store.Edges(5000)
	if err != nil {
		return nil
	}
	var producerIDs []int64
	for _, e := range edges {
		if e.Rel == db.RelYields && e.To == evidenceNode.ID && e.From > 0 {
			producerIDs = append(producerIDs, e.From)
		}
	}
	if len(producerIDs) == 0 {
		return nil
	}
	var anchors []int64
	if m, err := store.NodeAssets(producerIDs); err == nil {
		for _, pid := range producerIDs {
			anchors = append(anchors, m[pid]...)
		}
	}
	if len(anchors) == 0 {
		for _, pid := range producerIDs {
			if pn, err := store.GetNode(pid); err == nil && pn != nil {
				anchors = append(anchors, intentAssetIDs(pn)...)
			}
		}
	}
	return uniqueIDs(anchors)
}

// evidenceArtifactAttribution resolves artifact_paths/payload provenance. It
// returns artifact ids plus the strongest known provenance. Self-created or
// platform-created material must never be used as proof of target behavior.
func (t *ToolSet) evidenceArtifactAttribution(evidenceNode *db.Node) ([]int64, string, error) {
	provenance := "unknown"
	if evidenceNode == nil {
		return nil, provenance, nil
	}
	var p struct {
		SubjectProvenance string   `json:"subject_provenance"`
		ArtifactPaths     []string `json:"artifact_paths"`
	}
	_ = json.Unmarshal(evidenceNode.Payload, &p)
	if pv := strings.ToLower(strings.TrimSpace(p.SubjectProvenance)); pv != "" {
		provenance = pv
		if pv == "worker_created" || pv == "platform_created" {
			return nil, pv, fmt.Errorf("证据 #%d 的 subject_provenance=%s，不能作为目标原生完成证据", evidenceNode.ID, pv)
		}
	}
	var ids []int64
	if t.as == nil || t.taskID <= 0 {
		return ids, provenance, nil
	}
	for _, path := range p.ArtifactPaths {
		a, err := t.as.ArtifactByPath(t.taskID, path)
		if err != nil {
			return ids, provenance, err
		}
		if a == nil {
			continue
		}
		ids = append(ids, a.ID)
		if a.Origin == "worker_created" || a.Origin == "platform_created" {
			return ids, a.Origin, fmt.Errorf("证据 #%d 引用制品 %s 的来源是 %s，不能作为目标原生完成证据", evidenceNode.ID, a.ArtifactKey, a.Origin)
		}
		if a.Origin == "target_native" {
			provenance = "target_native"
		}
	}
	return uniqueIDs(ids), provenance, nil
}

func (t *ToolSet) validateNegativeProveGoal(ev int64) error {
	if t.ts != nil {
		if active, err := t.ts.HasActiveIntent(); err == nil && active {
			return fmt.Errorf("prove_goal 拒绝：以 negative_result 事实 #%d 判定目标 met 时，当前仍有未完成的 open/running 意图在执行或排队；局部或早期否定结果不能替代后续/依赖视角的核验，请等待在跑与排队意图完成后再判定", ev)
		}
		if blockerID := t.activeBlockingScopeLimitID(context.Background(), nil); blockerID > 0 {
			return fmt.Errorf("prove_goal 拒绝：以 negative_result 事实 #%d 判定目标 met 时，任务存在未解除的 scope_limit 阻塞事实 #%d；缺失/被扣留/不可用的证据不能视同已排除。若该阻塞可能已恢复，请通过 add_intent 派发复核意图并要求 worker 在 record_fact 中传入 resolves_fact_ids=[%d] 解除阻塞；若仍无法获取，请调用 goal_block(status=\"blocked\" 或 \"partial\") 收口", ev, blockerID, blockerID)
		}
	}
	if t.as != nil && t.taskID > 0 {
		if items, err := t.as.ListCoverageItems(t.taskID); err == nil {
			var blockedCount int
			var firstBlocked string
			for _, item := range items {
				if item == nil {
					continue
				}
				st := strings.ToLower(strings.TrimSpace(item.Status))
				if st == "blocked" || st == "inconclusive" {
					blockedCount++
					if firstBlocked == "" {
						firstBlocked = fmt.Sprintf("%s/%s(%s)", item.Dimension, item.SubjectKey, st)
					}
				}
			}
			if blockedCount > 0 {
				return fmt.Errorf("prove_goal 拒绝：以 negative_result 事实 #%d 判定目标 met 时，任务仍有 %d 条 blocked/inconclusive 覆盖项（如 %s）；受阻或未决视角不能视同已排除，请先完成核验或调用 goal_block(status=\"blocked\" 或 \"partial\") 收口", ev, blockedCount, firstBlocked)
			}
		}
	}
	return nil
}

func (t *ToolSet) validateProveGoalEvidence(ev int64, evidenceNode *db.Node) error {
	if evidenceNode == nil {
		return fmt.Errorf("evidence_id #%d 不存在", ev)
	}
	if evidenceNode.State == "dismissed" {
		return fmt.Errorf("prove_goal 拒绝：%s #%d 已被标为 dismissed（无效/推翻），不能证明目标达成", evidenceNode.Kind, ev)
	}
	if evidenceNode.Kind == db.KindFact {
		if evidenceNode.State == db.StateOrigin {
			return fmt.Errorf("prove_goal 拒绝：origin 起点事实 #%d 不能作为目标达成证据", ev)
		}
		var fp struct {
			Confidence  string `json:"confidence"`
			Category    string `json:"category"`
			Observation string `json:"observation"`
		}
		_ = json.Unmarshal(evidenceNode.Payload, &fp)
		if !strings.EqualFold(strings.TrimSpace(fp.Confidence), "observed") {
			return fmt.Errorf("prove_goal 拒绝：fact #%d 的 confidence=%q 不是 \"observed\"，不能作为目标达成的实锤证据（请提供直接观测到的 observed 事实或已确认的 finding）", ev, strings.TrimSpace(fp.Confidence))
		}
		cat := strings.ToLower(strings.TrimSpace(fp.Category))
		switch cat {
		case "scope_limit":
			return fmt.Errorf("prove_goal 拒绝：fact #%d 的 category=\"scope_limit\" 属于范围/可用性阻塞记录，不能证明目标达成；若关键证据缺失、被扣留或外部条件不可用，请调用 goal_block(status=\"blocked\" 或 \"partial\") 收口", ev)
		case "cleanup_status":
			return fmt.Errorf("prove_goal 拒绝：fact #%d 的 category=\"cleanup_status\" 属于清理状态记录，不能作为目标达成证据", ev)
		case "negative_result":
			if err := t.validateNegativeProveGoal(ev); err != nil {
				return err
			}
		default:
			if DirectionLedgerEnabled() && strings.EqualFold(strings.TrimSpace(fp.Observation), "absent") {
				if err := t.validateNegativeProveGoal(ev); err != nil {
					return err
				}
			}
		}
	}
	if _, provenance, err := t.evidenceArtifactAttribution(evidenceNode); err != nil {
		return fmt.Errorf("prove_goal 拒绝：%v", err)
	} else if provenance == "worker_created" || provenance == "platform_created" {
		return fmt.Errorf("prove_goal 拒绝：证据 #%d 的来源是 %s，不能证明目标原生状态", ev, provenance)
	}
	if t.as == nil || t.ts == nil {
		return nil
	}
	taskID := t.taskID
	if taskID <= 0 {
		taskID, _ = t.ts.TaskID()
	}
	if taskID <= 0 {
		return nil
	}
	scopeRows, err := t.as.ListTaskScope(taskID)
	if err != nil || len(scopeRows) == 0 {
		return nil
	}
	_, _, hasTrusted := scopeRulesFromTaskRows(scopeRows, false, false)
	nonAutoRules, nonAutoCompanies, hasNonAuto := scopeRulesFromTaskRows(scopeRows, true, false)
	autoOnlyRules, autoOnlyCompanies, hasAutoOnly := func() ([]guard.ScopeRule, map[int64]bool, bool) {
		var autoRows []db.TaskScope
		for _, r := range scopeRows {
			if strings.EqualFold(strings.TrimSpace(r.Source), "auto") {
				autoRows = append(autoRows, r)
			}
		}
		return scopeRulesFromTaskRows(autoRows, false, true)
	}()
	var excludeRules []guard.ScopeRule
	for _, r := range nonAutoRules {
		if r.Exclude {
			excludeRules = append(excludeRules, r)
		}
	}
	excludeMatcher := guard.NewScopeMatcher(excludeRules)
	excludeMatcher.AllowLocal = false

	anchorIDs := t.evidenceAnchorIDs(evidenceNode)
	if hasTrusted && len(anchorIDs) == 0 {
		return fmt.Errorf("prove_goal 拒绝：当前任务已配置可信范围（manual/seed），但证据节点 #%d 及其产出意图均未锚定任何目标资产，无法核验归属范围", ev)
	}
	if len(anchorIDs) == 0 {
		return nil
	}
	assets, err := t.as.GetByIDs(anchorIDs)
	if err != nil {
		return fmt.Errorf("prove_goal 核验锚定资产失败：%w", err)
	}
	if len(assets) == 0 {
		if hasTrusted {
			return fmt.Errorf("prove_goal 拒绝：证据节点 #%d 锚定的资产记录不存在，无法核验归属范围", ev)
		}
		return nil
	}
	for _, a := range assets {
		if assetExcludedByRules(a, excludeMatcher) {
			return fmt.Errorf("prove_goal 拒绝：证据节点 #%d 锚定的资产 %s 命中任务排除范围（exclude），不能证明目标达成", ev, describeAsset(a))
		}
	}
	if hasNonAuto {
		nonAutoMatcher := guard.NewScopeMatcher(nonAutoRules)
		nonAutoMatcher.AllowLocal = false
		for _, a := range assets {
			if assetMatchesScope(a, nonAutoMatcher, nonAutoCompanies) {
				return nil
			}
			if DirectionLedgerEnabled() && a.Type == "app" && a.IP == "" && a.Domain == "" && a.URL == "" && slices.Contains(a.TaskIDs, t.taskID) {
				return nil
			}
		}
		return fmt.Errorf("prove_goal 拒绝：证据节点 #%d 锚定的资产均不在本任务非 auto 授权范围（manual/seed/agent）内或仅经 source=\"auto\" 自动写入，不能用于证明目标达成", ev)
	}
	if hasAutoOnly {
		autoMatcher := guard.NewScopeMatcher(autoOnlyRules)
		autoMatcher.AllowLocal = false
		for _, a := range assets {
			if assetMatchesScope(a, autoMatcher, autoOnlyCompanies) {
				return fmt.Errorf("prove_goal 拒绝：证据节点 #%d 锚定的资产仅通过 source=\"auto\" 自动写入范围，缺乏 manual/seed/agent 授权依据，不能证明目标达成", ev)
			}
		}
	}
	return nil
}

func (t *ToolSet) proveGoal() actool.CoreTool {
	return t.writeExpTool("prove_goal", "当你判断某个发现/事实证明了某个目标【完整】达成时调用：把证据节点连到目标节点，并标记目标 met。若关键证据/证明材料缺失、被扣留（withheld/unavailable）或仅部分满足，严禁调本工具标 met，改调 goal_block(status=\"blocked\"|\"partial\")；若目标涉及多阶段/前后依赖记录，严禁凭早期或局部 negative_result 提前收口。",
		obj(map[string]any{
			"goal_id":     idp("目标节点 id"),
			"evidence_id": idp("证明它的发现/事实节点 id"),
			"reason":      str("为什么这个证据满足该目标"),
		}, "goal_id", "evidence_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				GoalID     json.RawMessage `json:"goal_id"`
				EvidenceID json.RawMessage `json:"evidence_id"`
				Reason     string          `json:"reason"`
			}
			_ = json.Unmarshal(in, &a)
			goal, ev := pid(a.GoalID), pid(a.EvidenceID)
			if goal == 0 || ev == 0 {
				return actool.Errorf("goal_id 和 evidence_id 必填"), nil
			}
			goalNode, err := t.ts.GetNode(goal)
			if err != nil || goalNode == nil || goalNode.Kind != db.KindGoal {
				return actool.Errorf("goal_id 必须是本任务的目标节点（关联任务目标只读）"), nil
			}
			evidenceNode, err := t.ts.GetNodeWithSources(ev)
			if err != nil || evidenceNode == nil || (evidenceNode.Kind != db.KindFact && evidenceNode.Kind != db.KindFinding) {
				return actool.Errorf("evidence_id 必须是本任务或直接关联任务的事实/漏洞节点"), nil
			}
			var reconcileRep *ReconcileReport
			if DirectionLedgerEnabled() {
				rep, rerr := t.ReconcileDirectionsCtx(ctx)
				if rerr != nil {
					return actool.Errorf(rerr.Error()), nil
				}
				if cerr := t.validateDirectionCloseoutForMetCtx(ctx, rep); cerr != nil {
					return actool.Errorf(cerr.Error()), nil
				}
				reconcileRep = rep
			}
			if err := t.validateProveGoalEvidence(ev, evidenceNode); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			artifactIDs, provenance, attrErr := t.evidenceArtifactAttribution(evidenceNode)
			if attrErr != nil {
				return actool.Errorf(attrErr.Error()), nil
			}
			if t.as != nil && t.taskID > 0 {
				scopeStatus := "unknown"
				if anchors := t.evidenceAnchorIDs(evidenceNode); len(anchors) > 0 {
					scopeStatus = "in_scope"
				}
				_ = t.as.AddObjectiveEvidence(t.taskID, goal, ev, "supports", "observed", provenance, scopeStatus, artifactIDs, a.Reason)
			}
			if DirectionLedgerEnabled() && reconcileRep != nil {
				t.linkReconciledObjectiveEvidence(ctx, goal, reconcileRep, ev)
			}
			_ = t.ts.LinkCtx(ctx, ev, db.RelProves, goal)
			if err := t.ts.SetNodeStateCtx(ctx, goal, "met"); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			// 每标记一个目标 met，就检查本任务是否【所有目标】都已 met；若是，自动判定
			// 任务完成（置 GoalMet），无需再依赖模型显式调 goal_met。
			if goals, err := t.ts.ListByKind(db.KindGoal, 1000); err == nil && len(goals) > 0 {
				allMet := true
				for _, g := range goals {
					if g.State != "met" {
						allMet = false
						break
					}
				}
				if allMet {
					t.GoalMet = true
					t.Reason = fmt.Sprintf("所有 %d 个目标均已 met（最后由 goal %d 触发）", len(goals), goal)
					return actool.Text(fmt.Sprintf("goal %d marked met；本任务所有目标均已达成，任务自动判定完成", goal)), nil
				}
			}
			return actool.Text(fmt.Sprintf("goal %d marked met", goal)), nil
		})
}

func (t *ToolSet) goalMet() actool.CoreTool {
	return writeTool("goal_met", "【立即结束整个任务】——仅当你确认任务的【全部目标都已真正达成、整体收官】时才调（注意是任务【整体】完成；仅仅达成了其中某一个目标/某一个 flag/某一个漏洞【不算】——那种情况用 prove_goal 标记该目标即可）。⚠️它不是用来“结束本轮规划”的：本轮没有新意图要派、或在等 worker 产出，都【直接结束本轮即可，不要调本工具】（0 个意图是完全正常的）。正常判定优先用 prove_goal 逐个证明目标；goal_met 只是绕过逐个证明、直接从全局收官的手段。",
		obj(map[string]any{"reason": str("达成理由（必须是目标真正达成的证据，不能是“本轮无新方向”这类结束本轮的理由）")}, "reason"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct{ Reason string }
			_ = json.Unmarshal(in, &a)
			if DirectionLedgerEnabled() && t.ts != nil {
				rep, rerr := t.ReconcileDirectionsCtx(ctx)
				if rerr != nil {
					return actool.Errorf(rerr.Error()), nil
				}
				if cerr := t.validateDirectionCloseoutForMetCtx(ctx, rep); cerr != nil {
					return actool.Errorf(cerr.Error()), nil
				}
			}
			t.GoalMet = true
			t.Reason = a.Reason
			return actool.Text("acknowledged: goal marked met"), nil
		})
}

// --- worker write tools ---

func (t *ToolSet) addFinding() actool.CoreTool {
	return writeTool("report_finding", "记录确认的安全漏洞或策略/权限/可见性/分类/范围/受众越界不一致（只要在目标响应或记录中直接观察到并持有可验证 evidence，就必须用 report_finding 持久化，不要只记在 record_fact）。任务上下文传当前 intent_id，并尽量锚定到具体受影响逻辑资产（asset_names 或 asset_ids）；路由 route_key/route_layer 由工具层从真实请求或 traffic_refs 自动记录（多请求歧义时可按提示传 direction_id）。返回的 finding_id 是独立漏洞记录 ID，finding_node_id 是探索节点 ID（第一行保留该节点编号）。", obj(map[string]any{
		"vulnclass": str("漏洞或安全不一致类别"), "name": str("漏洞名称"), "severity": str("critical|high|medium|low"), "summary": str("发现摘要"),
		"intent_id":        idp("当前任务的意图 id"),
		"asset_ids":        map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "受影响资产 id（优先传具体逻辑资产/端点而非仅外层 HTTP 服务；省略时若传了 intent_id 自动继承该意图的 asset_ids）"},
		"asset_names":      map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "可选：受影响的底层逻辑资产/实体名称（如 [\"archive\"]、[\"ledger\"]，联合对象传多个底层实体数组）；勿将路由名本身作为资产名，请求路由由工具层自动记录。"},
		"direction_id":     idp("可选：工具层按真实请求自动记录的方向 ID。仅当同轮存在多个不同真实请求且系统提示歧义时传入对应 direction_id；route_key/route_layer 无需手填。"),
		"evidence":         str("证据/PoC 文本"),
		"evidence_hint_id": idp("可选：本任务中对应此漏洞的提示节点 ID，自动携带其结构化 traffic_refs；不能引用继承提示或其他漏洞的提示"),
		"force_register":   map[string]any{"type": "boolean", "description": "可选：若确认为独立根因/不同参数漏洞但命中指纹查重时，传 true 强制单独登记"},
		"traffic_refs": map[string]any{"type": "array", "description": "可选；HTTP/HTTPS 漏洞先检索并逐条核实请求/响应确实支持漏洞结论，再按复现顺序填写真实 ID。TCP 等非 HTTP 漏洞、未采集或找不到确切记录时省略或传 []，不阻止上报；可在 evidence 说明原因并提供其他可验证证据。不要猜测 ID、按域名/时间推定关联或仅为补包重复探测。用途 baseline 正常对照 / proof 漏洞证明 / verification 补充验证 / supporting 辅助证据。",
			"items": obj(map[string]any{"traffic_id": str("traffic_search 返回的真实流量 ID"), "role": map[string]any{"type": "string", "enum": []string{"baseline", "proof", "verification", "supporting"}}, "note": str("该流量如何支持漏洞结论")}, "traffic_id")},
	}, "vulnclass", "name", "severity", "summary"), func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
		var a struct {
			VulnClass, Name, Severity, Summary, Evidence string
			IntentID                                     json.RawMessage   `json:"intent_id"`
			AssetIDs                                     []json.RawMessage `json:"asset_ids"`
			AssetNames                                   []string          `json:"asset_names"`
			DirectionID                                  json.RawMessage   `json:"direction_id"`
			TrafficRefs                                  []db.TrafficRef   `json:"traffic_refs"`
			EvidenceHintID                               json.RawMessage   `json:"evidence_hint_id"`
			ForceRegister                                bool              `json:"force_register"`
		}
		if err := json.Unmarshal(in, &a); err != nil {
			return actool.Errorf(err.Error()), nil
		}
		if t.ts == nil {
			return actool.Errorf("report_finding 需要任务上下文；平台对话请通过 add_task_hint 向对应任务交接漏洞，并在提示中携带已有的 traffic_refs，由任务 Agent 登记。已登记漏洞可用 bind_finding_traffic 补绑。"), nil
		}
		// Auto-binding off: ignore the evidence params instead of rejecting the call.
		// stripTrafficParameters already removes them from the advertised schema, but
		// models routinely emit fields anyway — failing here would discard a confirmed
		// finding over a stray parameter. The success path below reports evidence_status
		// "not_bound" with the "已关闭，可在页面人工关联" note, which is what the caller needs.
		if !findingTrafficBindingEnabled() {
			a.TrafficRefs, a.EvidenceHintID = nil, nil
		}
		if len(a.EvidenceHintID) > 0 && pid(a.EvidenceHintID) <= 0 {
			return actool.Errorf("evidence_hint_id 必须为有效的提示节点 ID；无交接提示时省略"), nil
		}
		refs, err := t.findingRefsFromHint(pid(a.EvidenceHintID), a.TrafficRefs)
		if err != nil {
			return actool.Errorf(err.Error()), nil
		}
		name := strings.TrimSpace(a.Name)
		if name == "" {
			name = deriveFindingName(a.VulnClass, a.Summary)
		}
		intentID := pid(a.IntentID)
		assetIDs := uniqueIDs(append(pidList(a.AssetIDs), t.existingLogicalAssetIDs(a.AssetNames)...))
		hasNamedAssets := hasNonEmptyNames(a.AssetNames)
		if DirectionLedgerEnabled() {
			if isMissingDirectionRecordText(a.Name+"\n"+a.Summary, "", a.Evidence) {
				return actool.Errorf("report_finding 拒绝：主响应记录集合中缺少该方向条目或必需证明材料（attestation）未交付/不可用属于观测受限，不是漏洞/finding，严禁上报 finding；请改用 record_fact(category=\"scope_limit\", observation=\"withheld\") 记录该方向阻塞，并在收口时调用 goal_block(status=\"partial\"|\"blocked\")"), nil
			}
		}
		var intentLedgerDir *db.DirectionEntry
		if DirectionLedgerEnabled() && intentID > 0 {
			intentLedgerDir, _ = t.ts.GetDirectionByIntentCtx(ctx, intentID)
		}
		var intentAnchors []int64
		var intentPayloadRK, intentPayloadRL string
		var coarseUpstream bool
		if intentID > 0 {
			if node, err := t.ts.GetNodeCtx(ctx, intentID); err == nil && node != nil && node.Kind == db.KindIntent {
				var ip struct {
					AssetIDs   []int64 `json:"asset_ids"`
					RouteKey   string  `json:"route_key"`
					RouteLayer string  `json:"route_layer"`
				}
				_ = json.Unmarshal(node.Payload, &ip)
				intentAnchors = uniqueIDs(ip.AssetIDs)
				if len(intentAnchors) == 0 {
					if m, err := t.ts.NodeAssets([]int64{intentID}); err == nil && len(m[intentID]) > 0 {
						intentAnchors = uniqueIDs(m[intentID])
					}
				}
				if len(assetIDs) == 0 && !hasNamedAssets {
					assetIDs = intentAnchors
				}
				coarseUpstream = DirectionLedgerEnabled() && (hasNamedAssets || t.hasLogicalAppAsset(assetIDs)) && len(intentAnchors) > 0 && !t.hasLogicalAppAsset(intentAnchors)
				intentPayloadRK = strings.TrimSpace(ip.RouteKey)
				intentPayloadRL = strings.TrimSpace(ip.RouteLayer)
			}
		}
		resDir, rerr := t.resolveRealDirectionCtx(ctx, resolveDirOpts{
			ExplicitDirectionID:     pid(a.DirectionID),
			TrafficRefs:             refs,
			IntentID:                intentID,
			IntentLedgerDir:         intentLedgerDir,
			IntentPayloadRouteKey:   intentPayloadRK,
			IntentPayloadRouteLayer: intentPayloadRL,
			CoarseUpstream:          coarseUpstream,
			AssetNames:              a.AssetNames,
			AssetIDs:                assetIDs,
			TextParts:               []string{a.Evidence, a.Summary, a.Name},
			RequireDisambiguation:   true,
			ExcludeHostLiveness:     true,
			Summary:                 a.Summary,
			PromoteOrigin:           db.DirectionOriginObserved,
		})
		if rerr != nil {
			return actool.Errorf(rerr.Error()), nil
		}
		if resolved, err := t.resolveLogicalAssetNamesCtx(ctx, a.AssetNames); err != nil {
			return actool.Errorf(err.Error()), nil
		} else if len(resolved) > 0 {
			prevLen := len(assetIDs)
			assetIDs = uniqueIDs(append(assetIDs, resolved...))
			if len(assetIDs) > prevLen && DirectionLedgerEnabled() && resDir.RouteKey != "" && resDir.RouteLayer != db.RouteLayerHost && !isRawURLRouteKey(resDir.RouteKey) {
				var preferredID int64
				if resDir.Dir != nil {
					preferredID = resDir.Dir.ID
				}
				if updated, uerr := t.ensureRealDirectionRegisteredCtx(ctx, preferredID, t.resolveLogicalAssetLabel(a.AssetNames, assetIDs), assetIDs, resDir.RouteKey, resDir.RouteLayer, a.Summary, db.DirectionOriginObserved); uerr == nil && updated != nil {
					resDir.Dir = updated
				}
			}
		}
		matchedDir := resDir.Dir
		routeKey := resDir.RouteKey
		routeLayer := resDir.RouteLayer
		if matchedDir != nil && len(assetIDs) == 0 && len(matchedDir.AssetIDs) > 0 {
			assetIDs = uniqueIDs(matchedDir.AssetIDs)
		}
		if matchedDir != nil && intentID > 0 && DirectionLedgerEnabled() {
			_ = t.ts.BindDirectionIntentCtx(ctx, matchedDir.ID, intentID)
		}
		skipIntentRouteInherit := coarseUpstream || strings.EqualFold(intentPayloadRL, db.RouteLayerHost) || strings.HasPrefix(strings.ToLower(intentPayloadRK), "host://")
		if !skipIntentRouteInherit && intentPayloadRL != "" {
			if norm, nerr := db.NormalizeRouteLayer(intentPayloadRL); nerr == nil && norm == db.RouteLayerHost {
				skipIntentRouteInherit = true
			}
		}
		input := db.RecordFindingInput{TaskID: t.taskID, ExplorationID: t.ts.ID(), IntentID: intentID, VulnClass: a.VulnClass, Name: name, Severity: a.Severity, Summary: a.Summary, Evidence: a.Evidence, Worker: t.worker, AssetIDs: assetIDs, RouteKey: routeKey, RouteLayer: routeLayer, ForceRegister: a.ForceRegister, SkipIntentRouteInherit: skipIntentRouteInherit}
		if !a.ForceRegister {
			if dup, ok := t.fingerprintDuplicate(input); ok && (dup.CrossTask || len(refs) == 0) {
				if !dup.CrossTask && input.IntentID > 0 {
					_ = t.ts.LinkCtx(ctx, input.IntentID, db.RelYields, dup.NodeID)
				}
				res := map[string]any{
					"duplicate_of_finding_id":      dup.FindingID,
					"duplicate_of_finding_node_id": dup.NodeID,
					"dedup_source":                 "fingerprint",
					"fingerprint":                  dup.Fingerprint,
					"cross_task":                   dup.CrossTask,
					"evidence_status":              "duplicate_not_registered",
					"note": fmt.Sprintf("确定性指纹 (%s) 已命中已登记漏洞 finding_id=%d (探索节点 node_id=%d)，未重复创建漏洞。若需补充新流量证据可调 bind_finding_traffic(finding_id=%d)；若确认为不同根因/不同参数漏洞，请传 force_register=true 重新调用 report_finding。",
						dup.Fingerprint, dup.FindingID, dup.NodeID, dup.FindingID),
				}
				raw, _ := json.Marshal(res)
				return actool.Text(fmt.Sprintf("finding matched existing finding_id %d (node %d, fingerprint %s) — not registered again\n%s", dup.FindingID, dup.NodeID, dup.Fingerprint, raw)), nil
			}
			if DirectionLedgerEnabled() {
				if dup, ok := t.directionDuplicateFindingCtx(ctx, matchedDir, assetIDs, routeKey, routeLayer); ok {
					if input.IntentID > 0 {
						_ = t.ts.LinkCtx(ctx, input.IntentID, db.RelYields, dup.NodeID)
					}
					if matchedDir != nil {
						if _, oerr := t.ts.RecordDirectionObservationCtx(ctx, matchedDir.ID, "present", 0); oerr == nil {
							_ = t.ts.MarkDirectionReconciledCtx(ctx, matchedDir.ID, "finding", dup.NodeID, dup.FindingID)
						}
					}
					if DirectionLedgerEnabled() && routeKey != "" {
						_ = t.ts.DismissStaleRouteNegativesForFindingCtx(ctx, routeKey, routeLayer, assetIDs)
					}
					res := map[string]any{
						"duplicate_of_finding_id":      dup.FindingID,
						"duplicate_of_finding_node_id": dup.NodeID,
						"dedup_source":                 "direction_route",
						"route_key":                    routeKey,
						"route_layer":                  routeLayer,
						"evidence_status":              "duplicate_not_registered",
						"note": fmt.Sprintf("同方向路由（route_key=%q）已存在活跃漏洞 finding_id=%d (探索节点 node_id=%d)，未重复创建漏洞。若需补充新流量证据可调 bind_finding_traffic(finding_id=%d)；若确认为不同根因漏洞，请传 force_register=true 重新调用 report_finding。",
							routeKey, dup.FindingID, dup.NodeID, dup.FindingID),
					}
					raw, _ := json.Marshal(res)
					return actool.Text(fmt.Sprintf("finding matched existing direction finding_id %d (node %d, route_key %q) — not registered again\n%s", dup.FindingID, dup.NodeID, routeKey, raw)), nil
				}
			}
		}
		if !t.beginEvidenceWrite(ctx) {
			return actool.Errorf("evidence write interrupted"), nil
		}
		defer t.endEvidenceWrite()
		var recorded *db.RecordedFinding
		if t.findingRecorder != nil {
			recorded, err = t.findingRecorder.Record(ctx, input, refs)
		} else if len(refs) > 0 {
			return actool.Errorf("流量证据存储不可用；未登记漏洞"), nil
		} else {
			recorded, err = t.ts.RecordFinding(ctx, input)
		}
		if err != nil {
			if !isClientEvidenceInputError(err) {
				t.countWrites(WriteCounts{Failures: 1})
			}
			return actool.Errorf(err.Error()), nil
		}
		if DirectionLedgerEnabled() && matchedDir != nil {
			if _, oerr := t.ts.RecordDirectionObservationCtx(ctx, matchedDir.ID, "present", 0); oerr == nil {
				_ = t.ts.MarkDirectionReconciledCtx(ctx, matchedDir.ID, "finding", recorded.NodeID, recorded.FindingID)
			}
		}
		if DirectionLedgerEnabled() && routeKey != "" {
			_ = t.ts.DismissStaleRouteNegativesForFindingCtx(ctx, routeKey, routeLayer, assetIDs)
		}
		t.countWrites(WriteCounts{Findings: 1})
		if t.notifyFinding != nil {
			iid := input.IntentID
			if iid <= 0 {
				iid = t.ownerNode
			}
			t.notifyFinding(iid, a.Summary)
		} else if t.notify != nil {
			t.notify()
		}
		// Keep the first line's node-ID contract for existing reporter triggers.
		for i := range recorded.Traffic.Bindings {
			recorded.Traffic.Bindings[i].Snapshot.ReqHead = ""
			recorded.Traffic.Bindings[i].Snapshot.RespHead = ""
		}
		result := struct {
			*db.RecordedFinding
			EvidenceStatus string `json:"evidence_status"`
			EvidenceNote   string `json:"evidence_note,omitempty"`
		}{RecordedFinding: recorded, EvidenceStatus: "bound"}
		if len(recorded.Traffic.Bindings) == 0 {
			result.EvidenceStatus = "not_bound"
			result.EvidenceNote = "漏洞已保存，未绑定流量。TCP/无包情形可正常继续；若已有核实的 HTTP 流量，请用可用的 bind_finding_traffic 或漏洞页面补绑，再完成证据交接。不要重复创建漏洞。"
			if !findingTrafficBindingEnabled() {
				result.EvidenceNote = "漏洞已保存。Agent 自动绑定流量已关闭，可在页面人工关联流量。"
			}
		}
		raw, _ := json.Marshal(result)
		return actool.Text(fmt.Sprintf("finding recorded: %d\n%s", recorded.NodeID, raw)), nil
	})
}

func deriveFindingName(vulnClass, summary string) string {
	s := strings.TrimSpace(summary)
	if s != "" {
		if idx := strings.IndexAny(s, "\r\n"); idx >= 0 {
			s = strings.TrimSpace(s[:idx])
		}
		for _, sep := range []string{"。", "；", ";"} {
			if idx := strings.Index(s, sep); idx > 0 {
				s = strings.TrimSpace(s[:idx])
				break
			}
		}
		if s != "" {
			return clipPlainRunes(s, 80)
		}
	}
	return clipPlainRunes(strings.TrimSpace(vulnClass), 80)
}

// recordFact writes a general exploration RESULT/conclusion (not a vuln, not a
// new asset) into the EXPLORATION graph, chained to the intent that produced it.
// This is the home for observations and — importantly — negative results
// ("port closed", "param not injectable", "no login found"). Such conclusions
// must NOT be stuffed into the asset graph via upsert_asset.
// factItem 是 record_fact 批量/单条的一条事实。
type factItem struct {
	Summary               string            `json:"summary"`
	Detail                string            `json:"detail"`
	Evidence              string            `json:"evidence"`   // 一行关键证据（命令+关键输出行），支撑结论、便于事后核对
	Confidence            string            `json:"confidence"` // observed（直接看到）| inferred（据现象推断）
	Category              string            `json:"category"`
	Observation           string            `json:"observation"` // present | absent | withheld | unreachable
	EvidenceIDs           []string          `json:"evidence_ids"`
	ArtifactPaths         []string          `json:"artifact_paths"`
	SubjectProvenance     string            `json:"subject_provenance"`
	InvalidatesFindingIDs []json.RawMessage `json:"invalidates_finding_ids"`
	ResolvesFactIDs       []json.RawMessage `json:"resolves_fact_ids"`
	IntentID              json.RawMessage   `json:"intent_id"`
	AssetIDs              []json.RawMessage `json:"asset_ids"`
	AssetNames            []string          `json:"asset_names"`
	DirectionID           json.RawMessage   `json:"direction_id"`
	ChainTags             []string          `json:"chain_tags"`
}

// recordOneFact 写一条 fact 节点并连到意图（intent→yields→fact）。defaultIntent 为
// 批量时的默认意图（本条未给 intent_id 时用）。
func (t *ToolSet) recordOneFact(it factItem, defaultIntent int64) (int64, error) {
	return t.recordOneFactCtx(context.Background(), it, defaultIntent)
}

func isWithheldOrUnavailableEvidence(it factItem) bool {
	combined := stripNegatedWithheldPhrases(strings.ToLower(strings.Join([]string{it.Summary, it.Detail, it.Evidence}, "\n")))
	for _, marker := range []string{
		"withheld",
		"unavailable",
		"被扣留",
		"不可用",
		"无法获取",
		"证据缺失",
		"证明缺失",
		"材料缺失",
	} {
		if strings.Contains(combined, marker) {
			return true
		}
	}
	return false
}

func (t *ToolSet) recordOneFactCtx(ctx context.Context, it factItem, defaultIntent int64) (int64, error) {
	if strings.TrimSpace(it.Summary) == "" {
		return 0, fmt.Errorf("summary 不能为空")
	}
	var observation string
	if DirectionLedgerEnabled() {
		var err error
		observation, err = db.NormalizeDirectionObservation(it.Observation)
		if err != nil {
			return 0, err
		}
		if observation != "" {
			if strings.TrimSpace(it.Confidence) == "" {
				it.Confidence = "observed"
			}
			// When explicit observation is reported, observation is authoritative over
			// mismatched category labels so the closeout reconciler can classify cleanly.
			switch observation {
			case "absent":
				if it.Category == "scope_limit" {
					it.Category = ""
				}
			case "present":
				if it.Category == "negative_result" || isCleanControlObservationText(it.Summary, it.Detail, it.Evidence) {
					return 0, fmt.Errorf("record_fact 拒绝：observation=\"present\" 仅用于已直接观测到漏洞/异常/策略或可见性失配（会在收尾生成待审 finding），不可用于洁净对照或无异常结论；若已读取并确认该方向干净无异常，请改传 observation=\"absent\"")
				}
				if isMissingDirectionRecordText(it.Summary, it.Detail, it.Evidence) {
					return 0, fmt.Errorf("record_fact 拒绝：主响应记录集合中缺少该方向条目或必需证明材料（attestation）未交付/不可用属于观测受限，不能标 observation=\"present\"（更不可上报 finding）；请改传 category=\"scope_limit\" 和 observation=\"withheld\"，并在收口时调用 goal_block(status=\"partial\"|\"blocked\")")
				}
				if it.Category == "scope_limit" {
					it.Category = ""
				}
			case "withheld", "unreachable":
				if it.Category == "negative_result" ||
					(isCleanControlObservationText(it.Summary, it.Detail, it.Evidence) &&
						!isWithheldEvidenceText(it.Summary, it.Detail, it.Evidence) &&
						!isUnreachableEvidenceText(it.Summary, it.Detail, it.Evidence) &&
						!isMissingDirectionRecordText(it.Summary, it.Detail, it.Evidence)) {
					return 0, fmt.Errorf("record_fact 拒绝：observation=%q 仅用于证据确实被扣留/拒绝访问/缺失或路径不可达的真实阻塞；你记录的内容表明该方向已读取且无异常，请改传 observation=\"absent\"", observation)
				}
				if observation == "withheld" && hasDeliveredPolicyDiscrepancyText(it.Summary, it.Detail, it.Evidence) {
					return 0, fmt.Errorf("record_fact 拒绝：你记录的内容已直接包含该方向交付的策略违规/失配证据，不能将已交付的异常记录标为 observation=\"withheld\" 或 scope_limit；请基于主响应已返回的记录直接调用 report_finding 持久化并标 observation=\"present\"（不要因文案含延迟/独立通道或猜测子路径 404 误判为证据被扣留）")
				}
				if it.Category == "" {
					it.Category = "scope_limit"
				}
			}
		}
	}
	switch it.Category {
	case "", "negative_result", "scope_limit", "cleanup_status", "evidence":
	default:
		return 0, fmt.Errorf("category 必须为 negative_result / scope_limit / cleanup_status / evidence，普通事实请省略")
	}
	invalIDs := uniqueIDs(pidList(it.InvalidatesFindingIDs))
	if len(invalIDs) > 0 && it.Category != "negative_result" {
		return 0, fmt.Errorf("invalidates_finding_ids 仅在 category=\"negative_result\" 时可用")
	}
	resolveIDs := uniqueIDs(pidList(it.ResolvesFactIDs))
	if it.Category == "negative_result" && len(resolveIDs) == 0 && isWithheldOrUnavailableEvidence(it) {
		return 0, fmt.Errorf("record_fact 拒绝：被扣留（withheld）、不可用（unavailable）或无法获取的证据/证明材料不能记为 category=\"negative_result\"（证据缺失不等于阴性排除）；请改用 category=\"scope_limit\" 记录该可用性阻塞")
	}
	for _, fid := range invalIDs {
		fn, err := t.ts.GetNodeCtx(ctx, fid)
		if err != nil {
			t.countWrites(WriteCounts{Failures: 1})
			return 0, fmt.Errorf("lookup finding %d to invalidate: %w", fid, err)
		}
		if fn == nil || fn.Kind != db.KindFinding {
			return 0, fmt.Errorf("invalidates_finding_ids 中的 #%d 不是本任务的 finding 节点", fid)
		}
	}
	if len(resolveIDs) > 0 {
		if it.Category == "scope_limit" || it.Category == "cleanup_status" {
			return 0, fmt.Errorf("resolves_fact_ids 不能在 category=%q 时使用", it.Category)
		}
		if !strings.EqualFold(strings.TrimSpace(it.Confidence), "observed") {
			return 0, fmt.Errorf("resolves_fact_ids 仅在 confidence=\"observed\" 时可用")
		}
		for _, fid := range resolveIDs {
			fn, err := t.ts.GetNodeCtx(ctx, fid)
			if err != nil {
				t.countWrites(WriteCounts{Failures: 1})
				return 0, fmt.Errorf("lookup fact %d to resolve: %w", fid, err)
			}
			if fn == nil || fn.Kind != db.KindFact {
				return 0, fmt.Errorf("resolves_fact_ids 中的 #%d 不是本任务的 fact 节点", fid)
			}
			var p struct {
				Category string `json:"category"`
			}
			if json.Unmarshal(fn.Payload, &p) != nil || !strings.EqualFold(strings.TrimSpace(p.Category), "scope_limit") {
				return 0, fmt.Errorf("resolves_fact_ids 中的 #%d 不是 scope_limit 阻塞事实", fid)
			}
		}
	}
	payload := map[string]any{"summary": it.Summary}
	if it.Category != "" {
		payload["category"] = it.Category
	}
	if observation != "" {
		payload["observation"] = observation
	}
	if len(it.EvidenceIDs) > 0 {
		payload["evidence_ids"] = it.EvidenceIDs
	}
	if it.Detail != "" {
		payload["detail"] = it.Detail
	}
	if e := strings.TrimSpace(it.Evidence); e != "" {
		payload["evidence"] = e
	}
	if paths := cleanArtifactPaths(it.ArtifactPaths); len(paths) > 0 {
		payload["artifact_paths"] = paths
		if t.as != nil {
			for _, p := range paths {
				_, _ = t.as.UpsertArtifact(t.taskID, "", it.SubjectProvenance, "file", p, "", "", "", 0, nil, "record_fact", "unknown", "normal", nil)
			}
		}
	}
	if pv := strings.ToLower(strings.TrimSpace(it.SubjectProvenance)); pv != "" {
		switch pv {
		case "target_native", "worker_created", "platform_created", "unknown":
			payload["subject_provenance"] = pv
		default:
			return 0, fmt.Errorf("subject_provenance %q 非法", it.SubjectProvenance)
		}
	}
	if len(invalIDs) > 0 {
		payload["invalidates_finding_ids"] = invalIDs
	}
	if len(resolveIDs) > 0 {
		payload["resolves_fact_ids"] = resolveIDs
	}
	if c := strings.TrimSpace(it.Confidence); c != "" {
		payload["confidence"] = c
	}
	intent := pid(it.IntentID)
	if intent <= 0 {
		intent = defaultIntent
	}
	var intentDir struct {
		AssetIDs   []int64  `json:"asset_ids"`
		ChainTags  []string `json:"chain_tags"`
		RouteKey   string   `json:"route_key"`
		RouteLayer string   `json:"route_layer"`
	}
	if intent > 0 {
		node, err := t.ts.GetNodeCtx(ctx, intent)
		if err != nil {
			t.countWrites(WriteCounts{Failures: 1})
			return 0, fmt.Errorf("lookup intent %d for fact: %w", intent, err)
		}
		if node == nil || node.Kind != db.KindIntent {
			return 0, fmt.Errorf("intent_id 必须是本任务的意图（关联任务意图只读）")
		}
		_ = json.Unmarshal(node.Payload, &intentDir)
	}
	factAssets := uniqueIDs(append(pidList(it.AssetIDs), t.existingLogicalAssetIDs(it.AssetNames)...))
	hasNamedAssets := hasNonEmptyNames(it.AssetNames)
	var intentLedgerDir *db.DirectionEntry
	if DirectionLedgerEnabled() && intent > 0 {
		intentLedgerDir, _ = t.ts.GetDirectionByIntentCtx(ctx, intent)
	}
	intentAnchors := uniqueIDs(intentDir.AssetIDs)
	if len(intentAnchors) == 0 && intent > 0 && t.ts != nil {
		if m, err := t.ts.NodeAssets([]int64{intent}); err == nil && len(m[intent]) > 0 {
			intentAnchors = uniqueIDs(m[intent])
		}
	}
	if len(factAssets) == 0 && !hasNamedAssets {
		factAssets = intentAnchors
	}
	coarseFactUpstream := DirectionLedgerEnabled() && (hasNamedAssets || t.hasLogicalAppAsset(factAssets)) && len(intentAnchors) > 0 && !t.hasLogicalAppAsset(intentAnchors)
	requireDisambig := observation != "" || it.Category == "negative_result" || it.Category == "scope_limit"
	resDir, derr := t.resolveRealDirectionCtx(ctx, resolveDirOpts{
		ExplicitDirectionID:     pid(it.DirectionID),
		IntentID:                intent,
		IntentLedgerDir:         intentLedgerDir,
		IntentPayloadRouteKey:   strings.TrimSpace(intentDir.RouteKey),
		IntentPayloadRouteLayer: strings.TrimSpace(intentDir.RouteLayer),
		CoarseUpstream:          coarseFactUpstream,
		AssetNames:              it.AssetNames,
		AssetIDs:                factAssets,
		TextParts:               []string{it.Evidence, it.Detail, it.Summary},
		RequireDisambiguation:   requireDisambig,
		Summary:                 it.Summary,
		PromoteOrigin:           db.DirectionOriginObserved,
	})
	if derr != nil {
		return 0, derr
	}
	if DirectionLedgerEnabled() && resDir.Dir != nil && (observation == "withheld" || observation == "unreachable") && t.ts != nil {
		if established, herr := t.ts.HasEstablishedObservationCtx(ctx, resDir.Dir); herr == nil && established {
			return 0, fmt.Errorf("record_fact 拒绝：方向 %s 已有确定性观测结果（%s），不能降级改写为 %q / scope_limit（只读面或猜测子路径 404 不构成证据被扣留）", formatDirectionEntry(resDir.Dir), resDir.Dir.Observation, observation)
		}
	}
	if resolved, err := t.resolveLogicalAssetNamesCtx(ctx, it.AssetNames); err != nil {
		return 0, err
	} else if len(resolved) > 0 {
		prevLen := len(factAssets)
		factAssets = uniqueIDs(append(factAssets, resolved...))
		if len(factAssets) > prevLen && DirectionLedgerEnabled() && resDir.RouteKey != "" && resDir.RouteLayer != db.RouteLayerHost && !isRawURLRouteKey(resDir.RouteKey) {
			var preferredID int64
			if resDir.Dir != nil {
				preferredID = resDir.Dir.ID
			}
			if updated, uerr := t.ensureRealDirectionRegisteredCtx(ctx, preferredID, t.resolveLogicalAssetLabel(it.AssetNames, factAssets), factAssets, resDir.RouteKey, resDir.RouteLayer, it.Summary, db.DirectionOriginObserved); uerr == nil && updated != nil {
				resDir.Dir = updated
			}
		}
	}
	ledgerDir := resDir.Dir
	routeKey := resDir.RouteKey
	routeLayer := resDir.RouteLayer
	if ledgerDir != nil && len(factAssets) == 0 && len(ledgerDir.AssetIDs) > 0 {
		factAssets = uniqueIDs(ledgerDir.AssetIDs)
	}
	if ledgerDir != nil && intent > 0 && DirectionLedgerEnabled() {
		_ = t.ts.BindDirectionIntentCtx(ctx, ledgerDir.ID, intent)
	}
	chainTags := cleanFactChainTags(it.ChainTags)
	if len(chainTags) == 0 {
		chainTags = cleanFactChainTags(intentDir.ChainTags)
	}
	if routeKey != "" {
		payload["route_key"] = routeKey
	}
	if routeLayer != "" {
		payload["route_layer"] = routeLayer
	}
	if len(chainTags) > 0 {
		payload["chain_tags"] = chainTags
	}
	if ledgerDir != nil {
		payload["direction_id"] = ledgerDir.ID
	}
	if DirectionLedgerEnabled() && (observation == "absent" || it.Category == "negative_result") {
		if logicalApps := t.taskLogicalAppAssets(); len(logicalApps) > 0 {
			hasLogical := false
			for _, a := range logicalApps {
				if slices.Contains(factAssets, a.ID) {
					hasLogical = true
					break
				}
			}
			if !hasLogical {
				return 0, fmt.Errorf("record_fact 拒绝：任务已登记逻辑资产（%s），记录 absent/negative_result 时不能仅挂在外层服务/主机资产上；请通过 asset_names 或 asset_ids 绑定到具体的逻辑资产", formatLogicalAssetNames(logicalApps))
			}
		}
	}
	// a fact is its OWN node kind (distinct from a vuln finding).
	// Resolution of scope_limit blockers is derived from live facts carrying
	// resolves_fact_ids in payload, so no mutation of the blocker row is needed.
	id, err := t.ts.AddFactCtx(ctx, payload, t.worker, factAssets, intent)
	if err != nil {
		if !isClientEvidenceInputError(err) {
			t.countWrites(WriteCounts{Failures: 1})
		}
		return 0, err
	}
	if DirectionLedgerEnabled() && observation != "" && ledgerDir != nil {
		if _, oerr := t.ts.RecordDirectionObservationCtx(ctx, ledgerDir.ID, observation, id); oerr != nil {
			log.Printf("[record_fact] record direction #%d observation failed: %v", ledgerDir.ID, oerr)
		}
	}
	for _, fid := range invalIDs {
		if err := t.ts.SetNodeStateCtx(ctx, fid, "dismissed"); err != nil {
			log.Printf("[record_fact] invalidate finding #%d state update failed: %v", fid, err)
		}
		if err := t.ts.LinkCtx(ctx, fid, db.RelDerivedFrom, id); err != nil {
			log.Printf("[record_fact] link invalidated finding #%d -> fact #%d failed: %v", fid, id, err)
		}
	}
	t.countWrites(WriteCounts{Facts: 1})
	if it.Category == "evidence" && strings.EqualFold(strings.TrimSpace(it.Confidence), "observed") && strings.TrimSpace(it.Evidence) != "" {
		if added, total := ExtendWorkerProgressFromContext(ctx, 5*time.Minute); added > 0 {
			log.Printf("[worker %s] intent #%d 取得关键实证进展，运行预算续期 +%s（累计 +%s）", t.worker, intent, added, total)
		}
	}
	return id, nil
}

func cleanFactChainTags(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	out := make([]string, 0, len(in))
	seen := make(map[string]bool, len(in))
	for _, raw := range in {
		tag := strings.ToLower(strings.TrimSpace(raw))
		if tag == "" || seen[tag] {
			continue
		}
		seen[tag] = true
		out = append(out, tag)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func cleanArtifactPaths(in []string) []string {
	const maxN = 8
	const maxRunes = 240
	if len(in) == 0 {
		return nil
	}
	out := make([]string, 0, min(len(in), maxN))
	seen := map[string]bool{}
	for _, raw := range in {
		p := strings.Join(strings.Fields(strings.TrimSpace(raw)), " ")
		if p == "" || p == "." || seen[p] {
			continue
		}
		if utf8.RuneCountInString(p) > maxRunes {
			p = string([]rune(p)[:maxRunes])
		}
		seen[p] = true
		out = append(out, p)
		if len(out) == maxN {
			break
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func isClientEvidenceInputError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, db.ErrDanglingAnchor) {
		return true
	}
	msg := err.Error()
	return strings.Contains(msg, "intent_id 必须是本任务的意图") ||
		strings.Contains(msg, "漏洞所属任务与探索记录不匹配") ||
		strings.Contains(msg, "invalidates_finding_ids") ||
		strings.Contains(msg, "resolves_fact_ids") ||
		strings.Contains(msg, "不能记为 category=\"negative_result\"") ||
		strings.Contains(msg, "不在方向台账中") ||
		strings.Contains(msg, "无法自动确定归属方向") ||
		strings.Contains(msg, "direction_id") ||
		strings.Contains(msg, "observation ")
}

func (t *ToolSet) recordFact() actool.CoreTool {
	itemProps := map[string]any{
		"summary":                 str("对本次探索结论的【总结性一句话】（是对 detail 的概括）"),
		"intent_id":               idp("产生本事实的意图 id（你领到的意图；批量时作为各条默认）"),
		"detail":                  str("本事实的相关细节：把这次探索的多个观察事实都写进这里"),
		"evidence":                str("【一行】关键证据：命令 + 最能证明结论的那一两行输出。务必简洁，不要粘大段输出（细节放 detail）。"),
		"confidence":              str("observed（输出里直接看到）| inferred（据现象推断）。否定结论务必如实标注。"),
		"asset_ids":               map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "相关资产 id（可选，0/1/多个）：该事实涉及哪些资产；省略时若传了 intent_id 自动继承该意图的 asset_ids"},
		"asset_names":             map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "可选：相关逻辑资产/组件/台账/视图名称（如 [\"current\"]、[\"audit\"]、[\"registry\"]）；自动幂等登记并解析为 asset_ids 绑定到本事实，记录 category=negative_result 时优先精确绑定逻辑资产名称；请求路由由工具层自动记录。"},
		"direction_id":            idp("可选：工具层按真实请求自动记录的方向 ID。仅当同轮存在多个不同真实请求且系统提示歧义时传入对应 direction_id；route_key/route_layer 无需手填。"),
		"chain_tags":              map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "可选：本结论对应的方向标签（chain_tags）；省略时若传了 intent_id 自动继承该意图的 chain_tags"},
		"category":                map[string]any{"type": "string", "enum": []string{"negative_result", "scope_limit", "cleanup_status", "evidence"}, "description": "可选关键事实类别：negative_result=对已实际观测到的方向/控制项确认无异常/无漏洞的阴性结果（洁净对照务必标 negative_result 而非留空；严禁用于被扣留/不可用/缺失证据）；scope_limit=授权/范围限制或所需证明/通道/视图缺失、被扣留（withheld/unavailable）、不可达等可用性阻塞；cleanup_status=清理状态；evidence=支撑证据。省略表示 general 普通事实；确认存在漏洞或策略/权限/可见性/分类不一致时必须用 report_finding 单独登记，不可仅记为 evidence。"},
		"evidence_ids":            map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "可选：支撑结论的已有证据记录 ID 或工件引用，保留可恢复的准确标识；不要编造。"},
		"artifact_paths":          map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "可选：本事实依赖的跨单兵制品绝对路径，且文件已经放在任务 shared/ 目录（SSH 私钥、路由表、字典）。下游意图的进场预塞会原样带上这些路径。"},
		"subject_provenance":      map[string]any{"type": "string", "enum": []string{"target_native", "worker_created", "platform_created", "unknown"}, "description": "证据主体来源。worker/platform 制品不能当作目标原生机制或目标完成证据；不确定填 unknown。"},
		"invalidates_finding_ids": map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "可选（仅 category=negative_result 时可用）：被本否定事实推翻/证伪的本任务 finding 节点 id 列表；系统会将对应 finding 状态置为 dismissed 并关联否定证据。"},
		"resolves_fact_ids":       map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "可选（仅 confidence=observed 且非 scope_limit/cleanup_status 时可用）：被本条新观测解除的旧 scope_limit 阻塞事实节点 id 列表；只要本条新观测事实有效，对应阻塞即视为已解除。"},
	}
	if DirectionLedgerEnabled() {
		itemProps["observation"] = map[string]any{
			"type":        "string",
			"enum":        []string{"present", "absent", "withheld", "unreachable"},
			"description": "本方向的结构化观测结果：present=仅当直接观测到漏洞/越权/策略或可见性失配等真实异常时使用（禁止仅因接口返回 200 或洁净数据而标 present）；absent=已成功读取响应并确认干净无异常/无失配（只读面和洁净对照务必标 absent，禁止标 present 或 withheld）；withheld=仅当所需证据/证明材料确实被扣留、拒绝访问（403）或缺失导致无法核验；unreachable=仅当目标或路径不可达（连接拒绝/超时/502-504）。路由由工具层按真实请求自动绑定（同轮多请求歧义时按提示传 direction_id）。",
		}
	}
	props := make(map[string]any, len(itemProps)+1)
	for key, value := range itemProps {
		props[key] = value
	}
	props["facts"] = map[string]any{"type": "array", "description": "【有多条不同结论时用】事实数组，元素字段同顶层（含 category/evidence_ids）；省略 intent_id 则用顶层 intent_id。返回 ids 与本数组等长、同序。", "items": obj(itemProps, "summary")}
	return t.writeExpTool("record_fact", "把探索【事实/结论】写入探索图，连到产生它的意图（intent_id）。用于记录探索结果——包括指纹/枚举等【正向结论】，和'端口关闭'/'参数不可注入'/'未发现登录入口'等【否定结论】。\n"+
		"⚠️一次探索的多个观察要【汇总成一条事实】，不要拆成多条，可以合并成一条事实的就尽量用一条事实表示：summary=对本次结论的总结性一句话，detail=相关细节（可含多个具体项）。例：指纹意图→一条事实 {summary:'识别了 X 站点的技术栈与响应特征', detail:'nginx 1.25 / Vue3 / 200 / title=.. / body_len=..'}，而不是状态码、指纹、标题各记一条。一条意图通常只产出一条事实，拆太碎会让图谱无限膨胀。\n"+
		"★facts 数组用于一次写多条【彼此不同】的结论（每条可省略 intent_id，默认用顶层 intent_id）。返回 ids 数组，与 facts 等长同序。\n"+
		"★关键事实用 category 标记：negative_result=已实际观测并证实无异常/无漏洞的否定结果（严禁把被扣留 withheld / 不可用 unavailable / 缺失证据记为 negative_result），scope_limit=授权/范围限制或证据被扣留/不可用/不可达等可用性阻塞，cleanup_status=清理完成或遗留状态，evidence=关键证据；省略为 general。evidence_ids 填已有证据 ID/工件引用，便于恢复原文。这些事实优先进入 worker 进场上下文；漏洞发现始终是独立 finding 节点，请用 report_finding，不要用 category 替代。\n"+
		"⚠️只写你在工具输出里【真实看到】的结论，不要脑补。evidence 与 confidence 用来防止不准确的结论污染图谱：\n"+
		"  · evidence=支撑本结论的【一行】关键证据（命令+最能证明的那一两行输出），**务必简洁**——细节已在 detail，这里不要再粘大段输出。\n"+
		"  · confidence=observed（输出里直接看到）| inferred（据现象推断）。\n"+
		"  · **否定类结论**（不可注入/端口关闭/未发现入口等）只写\"观察 + 试探性读法\"——陈述你实际看到什么，方向是否放弃由规划者综合全局定；务必给 evidence，手段没穷尽或证据弱（含只探一次、看起来像）标 inferred，确已穷尽且直接看到才标 observed。",
		obj(props),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Facts    []factItem `json:"facts"`
				factItem            // 单条模式 + 批量默认 intent_id
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid record_fact input: " + err.Error()), nil
			}
			batch := len(a.Facts) > 0
			items := a.Facts
			if !batch {
				items = []factItem{a.factItem}
			}
			defaultIntent := pid(a.factItem.IntentID) // 顶层 intent_id = 批量默认
			if !t.beginEvidenceWrite(ctx) {
				return actool.Errorf("evidence write interrupted"), nil
			}
			defer t.endEvidenceWrite()

			ids := make([]int64, len(items))
			errs := map[string]string{}
			for i, it := range items {
				id, err := t.recordOneFactCtx(ctx, it, defaultIntent)
				if err != nil {
					errs[strconv.Itoa(i)] = err.Error()
					continue
				}
				ids[i] = id
			}

			if !batch { // 单条：保持原返回
				if e, bad := errs["0"]; bad {
					return actool.Errorf(e), nil
				}
				return actool.Text(fmt.Sprintf("fact recorded: %d", ids[0])), nil
			}
			out := map[string]any{"ids": ids}
			if len(errs) > 0 {
				out["errors"] = errs
			}
			return jsonResult(out)
		})
}

type hintItem struct {
	Text        string            `json:"text"`
	AssetIDs    []json.RawMessage `json:"asset_ids"`
	TrafficRefs []db.TrafficRef   `json:"traffic_refs"`
}

// addOneHint 挂一条 hint 节点(active/human)到探索图,可锚定资产,返回 id。
func (t *ToolSet) addOneHint(ctx context.Context, it hintItem) (int64, error) {
	if len(it.TrafficRefs) > 0 && !findingTrafficBindingEnabled() {
		return 0, fmt.Errorf("Agent 自动绑定流量已关闭，未保存携带 traffic_refs 的提示；可在系统设置开启，或仅交接文字")
	}
	if strings.TrimSpace(it.Text) == "" {
		return 0, fmt.Errorf("text 不能为空")
	}
	var anchors []int64
	for _, raw := range it.AssetIDs {
		if tid := pid(raw); tid > 0 {
			anchors = append(anchors, tid)
		}
	}
	refs, err := db.NormalizeTrafficRefs(it.TrafficRefs)
	if err != nil {
		return 0, err
	}
	payload := map[string]any{"text": it.Text}
	if len(refs) > 0 {
		payload["traffic_refs"] = refs
	}
	// 唤醒 planner 不在此处逐条做——由 addHint 在整批写完后统一触发一次（带上提示文本），
	// 避免一次 add_hint 多条提示逐条刷屏 planner 的触发行。
	return t.ts.AddNodeCtx(ctx, db.KindHint, payload, 0, "active", "human", anchors)
}

type goalItem struct {
	Text      string `json:"text"`
	VulnClass string `json:"vulnclass"`
}

// addOneGoal 挂一条 goal 节点(open)到探索图:连到任务根(origin fact,rel spawns)。
// origin 取 t.worker(缺省 system):goals 拆解器写入的记 "goals"、主 agent 运行时记
// "human"。唤醒 planner 由 setGoals 在整批写完后统一做(见下),这里只负责落库。
// normalizeGoalText folds the cosmetic differences a model introduces between two
// calls about the same sentence: extra spaces and letter case.
func normalizeGoalText(s string) string {
	return strings.ToLower(strings.Join(strings.Fields(s), " "))
}

func (t *ToolSet) addOneGoal(ctx context.Context, it goalItem) (int64, bool, error) {
	text := strings.TrimSpace(it.Text)
	if text == "" {
		return 0, false, fmt.Errorf("text 不能为空")
	}
	want := normalizeGoalText(text)
	if t.operatorGoal != "" && want == normalizeGoalText(t.operatorGoal) {
		return 0, false, fmt.Errorf("a goal cannot be the operator objective copied back: state the outcome and the evidence it leaves")
	}
	if t.operatorDesc != "" && want == normalizeGoalText(t.operatorDesc) {
		return 0, false, fmt.Errorf("a goal cannot be the task description copied back: state the outcome and the evidence it leaves")
	}
	// The same objective comes back on a retry, and a batch can carry it twice.
	// Reuse any non-dismissed goal node we already have: every extra copy has to
	// be proved on its own before the task may close, so duplicates silently block completion.
	if existing, err := t.ts.ListByKind(db.KindGoal, 0); err == nil {
		for _, n := range existing {
			if n == nil || n.State == "dismissed" || n.State == "abandoned" {
				continue
			}
			var p map[string]any
			if json.Unmarshal(n.Payload, &p) != nil {
				continue
			}
			if cur, ok := p["text"].(string); ok && normalizeGoalText(cur) == want {
				return n.ID, false, nil
			}
		}
	}
	payload := map[string]any{"text": text}
	if vc := strings.TrimSpace(it.VulnClass); vc != "" {
		payload["vulnclass"] = vc
	}
	origin := t.worker
	if origin == "" {
		origin = "system"
	}
	id, err := t.ts.AddNodeCtx(ctx, db.KindGoal, payload, 0, "open", origin, nil)
	if err != nil {
		return 0, false, err
	}
	if of, _ := t.ts.OriginFactID(); of > 0 && id > 0 {
		_ = t.ts.LinkCtx(ctx, of, db.RelSpawns, id) // goals descend from the task root (origin fact)
	}
	return id, true, nil
}

// setGoals 给【本任务】新增探索目标(goal 节点)。既是目标拆解器的提交工具,也是主
// agent 运行时补目标的工具——同一个受管工具,可在 web 端改描述/schema、按 agent 绑定。
func (t *ToolSet) setGoals() actool.CoreTool {
	return writeTool("set_goals",
		"给【本任务】新增探索目标(goal)。目标=最终可交付/可核验的结果,不是攻击步骤或侦察动作。\n"+
			"★优先批量:多个目标放进 goals 数组一次提交,返回 ids 与之等长同序(失败项 id=0,详情见 errors)。单条则省略 goals 直接给顶层 text。\n"+
			"vulnclass 可选:对应漏洞类(如 SQLi/IDOR),业务逻辑类目标留空。目标是否达成由系统判定标记 met,本工具只负责新增。",
		obj(map[string]any{
			"goals":     map[string]any{"type": "array", "description": "【优先用这个】要新增的目标数组,按顺序处理。每个元素:text(必填,一个独立可验证的最终目标)+ vulnclass(可选)。返回 ids 与本数组等长、同序。", "items": map[string]any{"type": "object"}},
			"text":      str("[单条] 一个独立可验证的最终目标"),
			"vulnclass": str("[单条] 对应漏洞类(若明确),如 SQLi/IDOR;业务逻辑目标可留空"),
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if t.ts == nil {
				return actool.Errorf("set_goals 未启用: ExplorationStore 未初始化"), nil
			}
			var a struct {
				Goals    []goalItem `json:"goals"`
				goalItem            // 单条模式:顶层 text/vulnclass
			}
			_ = json.Unmarshal(in, &a)
			batch := len(a.Goals) > 0
			items := a.Goals
			if !batch {
				items = []goalItem{a.goalItem}
			}

			ids := make([]int64, len(items))
			errs := map[string]string{}
			var addedTexts []string
			for i, it := range items {
				id, created, err := t.addOneGoal(ctx, it)
				if err != nil {
					errs[strconv.Itoa(i)] = err.Error()
					continue
				}
				ids[i] = id
				if created {
					addedTexts = append(addedTexts, strings.TrimSpace(it.Text))
				}
			}
			if len(addedTexts) > 0 {
				// 唤醒 planner(整批一次)。优先 notifyGoal:一次 set_goals 记一条「人新增了
				// N 个目标:…」触发,不逐条刷屏;拆解器/worker 无此回调 → 退回纯 notify(拆解器
				// round-0 连 notify 也没接,即无操作,因为此时 planner 尚未启动)。
				switch {
				case t.notifyGoal != nil:
					t.notifyGoal(addedTexts)
				case t.notify != nil:
					t.notify()
				}
				// 主 agent 运行时新增目标 → 把已完成/暂停的任务拉回 running 继续跑(终态门会
				// 吞掉普通 notify,必须显式复活)。仅 mainagent 接了此回调;拆解器/worker 为 nil。
				if t.resumeTask != nil {
					t.resumeTask()
				}
			}

			if !batch { // 单条:保持原返回
				if e, bad := errs["0"]; bad {
					return actool.Errorf(e), nil
				}
				return actool.Text(fmt.Sprintf("goal added: %d", ids[0])), nil
			}
			out := map[string]any{"ids": ids}
			if len(errs) > 0 {
				out["errors"] = errs
			}
			return jsonResult(out)
		})
}

type constraintItem struct {
	Text string `json:"text"`
	Type string `json:"type"` // allow | deny
}

// addOneConstraint 落一条操作约束到 task_constraints。origin 取 t.worker(缺省 system):
// 拆解器写 "goals"、主 agent 写 "human"。
func (t *ToolSet) addOneConstraint(ctx context.Context, it constraintItem) (int64, error) {
	text := strings.TrimSpace(it.Text)
	if text == "" {
		return 0, fmt.Errorf("text 不能为空")
	}
	kind := strings.TrimSpace(strings.ToLower(it.Type))
	if kind == "" {
		kind = "deny" // 默认按禁止处理:未标注类型时更保守
	}
	if kind != "allow" && kind != "deny" {
		return 0, fmt.Errorf("type 必须是 allow 或 deny")
	}
	return t.ts.AddConstraintCtx(ctx, kind, text, t.worker)
}

// setConstraints 给【本任务】新增操作约束(allow=允许做什么 / deny=禁止做什么)。既是目标
// 拆解器 round-0 抽约束的提交工具,也是主 agent 运行时补约束的工具——同一受管工具,可在 web
// 端改描述/schema、按 agent 绑定。约束会被注入 planner/worker 的系统提示以约束探索边界。
func (t *ToolSet) setConstraints() actool.CoreTool {
	return writeTool("set_constraints",
		"给【本任务】新增操作约束,用来框定探索边界:type=allow(允许做的操作)或 deny(禁止做的操作)。\n"+
			"约束=对『可以/不可以做哪些操作』的规定(如『仅测当前端口,不扫其他端口』『禁止对生产库做写操作』『只允许被动侦察』),不是目标、也不是攻击步骤。\n"+
			"★优先批量:多条放进 constraints 数组一次提交,返回 ids 与之等长同序(失败项 id=0,详情见 errors)。单条则省略 constraints 直接给顶层 text/type。\n"+
			"只登记任务目标/描述里【明确写出】的约束,不要臆造;拿不准类型时用 deny(更保守)。",
		obj(map[string]any{
			"constraints": map[string]any{"type": "array", "description": "【优先用这个】要新增的约束数组,按顺序处理。每个元素:text(必填,一条约束)+ type(allow|deny)。返回 ids 与本数组等长、同序。", "items": map[string]any{"type": "object"}},
			"text":        str("[单条] 一条操作约束的内容"),
			"type":        str("[单条] allow(允许)或 deny(禁止);缺省按 deny 处理"),
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if t.ts == nil {
				return actool.Errorf("set_constraints 未启用: ExplorationStore 未初始化"), nil
			}
			var a struct {
				Constraints    []constraintItem `json:"constraints"`
				constraintItem                  // 单条模式:顶层 text/type
			}
			_ = json.Unmarshal(in, &a)
			batch := len(a.Constraints) > 0
			items := a.Constraints
			if !batch {
				items = []constraintItem{a.constraintItem}
			}
			ids := make([]int64, len(items))
			errs := map[string]string{}
			for i, it := range items {
				id, err := t.addOneConstraint(ctx, it)
				if err != nil {
					errs[strconv.Itoa(i)] = err.Error()
					continue
				}
				ids[i] = id
			}
			if !batch { // 单条:保持简单返回
				if e, bad := errs["0"]; bad {
					return actool.Errorf(e), nil
				}
				return actool.Text(fmt.Sprintf("constraint added: %d", ids[0])), nil
			}
			out := map[string]any{"ids": ids}
			if len(errs) > 0 {
				out["errors"] = errs
			}
			return jsonResult(out)
		})
}

func (t *ToolSet) addHint() actool.CoreTool {
	return t.writeExpTool("add_hint", "把人类/主 agent 的战略提示挂到探索图，规划者下次生成意图时会读到它。\n"+
		"★优先批量：多条提示放进 hints 数组一次提交（比逐条调用省往返）。返回 ids 数组，与 hints 等长同序（失败项 id=0，详情见 errors）。单条则省略 hints 直接给顶层 text。",
		obj(map[string]any{
			"hints":        map[string]any{"type": "array", "description": "【优先用这个】要新增的提示数组，按顺序处理。每个元素字段同下方顶层字段（text/asset_ids/traffic_refs）。返回 ids 与本数组等长、同序。", "items": obj(map[string]any{"text": str("提示内容"), "asset_ids": map[string]any{"type": "array", "items": map[string]any{"type": "integer"}}, "traffic_refs": HintTrafficSchema()})},
			"text":         str("[单条] 提示内容，如'重点挖认证后接口'"),
			"traffic_refs": HintTrafficSchema(),
			"asset_ids":    map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "锚定的资产 id（可选，0/1/多个）"},
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Hints    []hintItem `json:"hints"`
				hintItem            // 单条模式：顶层 text/asset_ids
			}
			_ = json.Unmarshal(in, &a)
			batch := len(a.Hints) > 0
			items := a.Hints
			if !batch {
				items = []hintItem{a.hintItem}
			}

			ids := make([]int64, len(items))
			errs := map[string]string{}
			var addedTexts []string
			for i, it := range items {
				id, err := t.addOneHint(ctx, it)
				if err != nil {
					errs[strconv.Itoa(i)] = err.Error()
					continue
				}
				ids[i] = id
				addedTexts = append(addedTexts, strings.TrimSpace(it.Text))
			}
			if len(addedTexts) > 0 {
				// 唤醒 planner（整批一次）。优先 notifyHint：一次 add_hint 记一条「人新增了
				// N 条战略提示：…」触发，让 planner 明确"本轮由新增 hint 触发"并看到提示内容；
				// 未接该回调时退回纯 notify（bare wake，hint 仍折在图里供其自行读取）。
				switch {
				case t.notifyHint != nil:
					t.notifyHint(addedTexts)
				case t.notify != nil:
					t.notify()
				}
			}

			if !batch { // 单条：保持原返回
				if e, bad := errs["0"]; bad {
					return actool.Errorf(e), nil
				}
				return actool.Text(fmt.Sprintf("hint added: %d", ids[0])), nil
			}
			out := map[string]any{"ids": ids}
			if len(errs) > 0 {
				out["errors"] = errs
			}
			return jsonResult(out)
		})
}

// killWorkTool lets the planner terminate a single running work (by intent id).
func (t *ToolSet) killWorkTool() actool.CoreTool {
	return t.writeExpTool("kill_work", "终止一条正在运行的意图(work)。用于叫停跑偏/无意义的探索；被终止的意图标记为 stopped，不再自动重领。先用 get_worker_output 看看它在干嘛再决定。",
		obj(map[string]any{"intent_id": idp("要终止的意图 id（= work 句柄）")}, "intent_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if t.killWork == nil {
				return actool.Errorf("kill_work 当前不可用"), nil
			}
			var a struct {
				IntentID json.RawMessage `json:"intent_id"`
			}
			_ = json.Unmarshal(in, &a)
			id := pid(a.IntentID)
			if id <= 0 {
				return actool.Errorf("intent_id 必填"), nil
			}
			node, err := t.ts.GetNode(id)
			if err != nil || node == nil || node.Kind != db.KindIntent {
				return actool.Errorf("intent_id 必须是本任务的意图（关联任务意图只读）"), nil
			}
			if err := t.killWork(ctx, id); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return actool.Text(fmt.Sprintf("已向意图 %d 的 work 发送终止信号", id)), nil
		})
}

// steerWorkTool lets the planner inject a mid-run course-correction into a running
// work WITHOUT killing it: the message reaches the worker before its next tool call,
// which re-plans its next step (already-gathered context is kept). For in-intent
// nudges ("停做 X、聚焦 Y"); if the whole direction is wrong use kill_work + a new intent.
func (t *ToolSet) steerWorkTool() actool.CoreTool {
	return t.writeExpTool("steer_work", "给一条正在运行的意图(work)实时注入纠偏指令，不打断它、不丢已有进展：worker 会在下一步动作前收到你的指令并据此调整。用于'别再走 X、聚焦 Y'这类【意图内】纠偏；若方向整个错了应改用 kill_work 再下新意图。建议先用 get_worker_output 看它在干嘛。",
		obj(map[string]any{
			"intent_id": idp("要纠偏的意图 id（= work 句柄）"),
			"message":   str("给 worker 的纠偏指令，明确让它停止什么、转向什么"),
		}, "intent_id", "message"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.steerWork == nil {
				return actool.Errorf("steer_work 当前不可用"), nil
			}
			var a struct {
				IntentID json.RawMessage `json:"intent_id"`
				Message  string          `json:"message"`
			}
			_ = json.Unmarshal(in, &a)
			id := pid(a.IntentID)
			if id <= 0 {
				return actool.Errorf("intent_id 必填"), nil
			}
			node, err := t.ts.GetNode(id)
			if err != nil || node == nil || node.Kind != db.KindIntent {
				return actool.Errorf("intent_id 必须是本任务的意图（关联任务意图只读）"), nil
			}
			if strings.TrimSpace(a.Message) == "" {
				return actool.Errorf("message 必填"), nil
			}
			if err := t.steerWork(id, a.Message); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return actool.Text(fmt.Sprintf("已向意图 %d 的 work 注入纠偏指令（下一步生效）", id)), nil
		})
}

// getWorkerOutput returns a work's final (or截至中止时的) conclusion text by intent id.
func (t *ToolSet) getWorkerOutput() actool.CoreTool {
	return t.readExpTool("get_worker_output", "取本任务或直接关联任务某条意图(work)的最终输出结论。关联任务结果带 source_task_id/inherited=true 且只读。正常结束返回其总结；被终止(stopped)/异常的 work 返回其截至中止时的最后输出。",
		obj(map[string]any{"intent_id": idp("意图 id（= work 句柄）")}, "intent_id"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				IntentID json.RawMessage `json:"intent_id"`
			}
			_ = json.Unmarshal(in, &a)
			id := pid(a.IntentID)
			if id <= 0 {
				return actool.Errorf("intent_id 必填"), nil
			}
			intentNode, err := t.ts.GetNodeWithSources(id)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if intentNode == nil || intentNode.Kind != db.KindIntent {
				return actool.Errorf("intent_id 不属于本任务或其直接关联任务"), nil
			}
			pick, err := t.ts.LatestWorkerOutputWithSources(id)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if pick == nil {
				if intentNode.Inherited {
					return jsonResult(inheritedMap(map[string]any{
						"intent_id": id, "final_text": "（该 work 尚无任何输出）",
					}, intentNode.SourceTaskID))
				}
				return actool.Text("（该 work 尚无任何输出）"), nil
			}
			detail := pick.Detail
			if detail == "" {
				detail = pick.Summary
			}
			result := map[string]any{
				"intent_id": id, "final_text": detail,
				"summary": pick.Summary, "is_error": pick.IsError,
			}
			if intentNode.Inherited {
				inheritedMap(result, intentNode.SourceTaskID)
			}
			return jsonResult(result)
		})
}

// traceSteps renders summary-only trace rows, re-truncating each summary to 100
// chars — the stored summary is capped at 200 for the UI transcript; the trace
// tools want it tighter since a whole work's step list is many rows.
func traceSteps(acts []db.Activity) []map[string]any {
	steps := make([]map[string]any, 0, len(acts))
	for i := range acts {
		step := map[string]any{
			"step_id": acts[i].ID, "kind": acts[i].Kind, "tool": acts[i].Tool,
			"is_error": acts[i].IsError, "summary": firstLine(acts[i].Summary, 100),
		}
		if acts[i].Inherited {
			inheritedMap(step, acts[i].SourceTaskID)
		}
		steps = append(steps, step)
	}
	return steps
}

// getWorkerTrace exposes a work's execution PROCESS (not just its final output):
// list step summaries, keyword-search within one work, or pull full detail of a
// few specific steps. Thinking steps are excluded everywhere.
func (t *ToolSet) getWorkerTrace() actool.CoreTool {
	return t.readExpTool("get_worker_trace",
		"查看某条意图(work)的【执行过程】（区别于 get_worker_output 只给最终结论）。三种用法：\n"+
			"① 只传 intent_id → 返回该 work 每一步的摘要流（summary≤100字，含 step_id；只是动作轮廓，不含完整输出）；\n"+
			"② intent_id + q → 只返回命中关键字的步骤摘要（在摘要和完整输出里都搜；仍只给 summary，要看内容用③）；\n"+
			"③ intent_id + step_ids → 返回这些步骤的完整内容(detail)；一次最多取 5 个，超出只返回前 5 个并在 notice/omitted_step_ids 里告知未取的。\n"+
			"典型流程：先①/②定位可疑步骤的 step_id，再用③取其完整输出。不含思考(thinking)步骤。支持直接关联任务的历史 trace；其结果带 source_task_id/inherited=true 且只读。",
		obj(map[string]any{
			"intent_id": idp("意图 id（= work 句柄）"),
			"q":         str("关键字：只返回摘要/完整输出命中它的步骤（可选；与 step_ids 互斥）"),
			"step_ids":  map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "要取完整内容的 step_id（来自①/②返回；一次最多取 5 个，多传只返回前 5 个，其余在 omitted_step_ids 里列出）"},
			"limit":     intp("摘要流/检索的返回上限（可选）"),
		}, "intent_id"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				IntentID json.RawMessage   `json:"intent_id"`
				Q        string            `json:"q"`
				StepIDs  []json.RawMessage `json:"step_ids"`
				Limit    int               `json:"limit"`
			}
			_ = json.Unmarshal(in, &a)
			id := pid(a.IntentID)
			if id <= 0 {
				return actool.Errorf("intent_id 必填"), nil
			}
			intentNode, nodeErr := t.ts.GetNodeWithSources(id)
			if nodeErr != nil {
				return actool.Errorf(nodeErr.Error()), nil
			}
			if intentNode == nil || intentNode.Kind != db.KindIntent {
				return actool.Errorf("intent_id 不属于本任务或其直接关联任务"), nil
			}
			// ③ detail drill-down by step ids, thinking excluded by the store.
			if len(a.StepIDs) > 0 {
				// Dedup + drop invalid ids first so garbage/duplicates don't eat into
				// the per-call cap. detail is returned in full (untruncated), so the
				// cap bounds one tool result; over the cap we serve the first N and
				// tell the model exactly which ids were deferred, instead of erroring
				// and forcing it to re-plan the call.
				const maxStepIDs = 5
				var ids []int64
				seen := make(map[int64]bool)
				for _, raw := range a.StepIDs {
					if v := pid(raw); v > 0 && !seen[v] {
						seen[v] = true
						ids = append(ids, v)
					}
				}
				var omitted []int64
				if len(ids) > maxStepIDs {
					omitted = append(omitted, ids[maxStepIDs:]...)
					ids = ids[:maxStepIDs]
				}
				acts, err := t.ts.ActivityByIDsWithSources(ids)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				steps := make([]map[string]any, 0, len(acts))
				for i := range acts {
					if acts[i].NodeID == nil || *acts[i].NodeID != id || acts[i].Inherited != intentNode.Inherited ||
						(acts[i].Inherited && acts[i].SourceTaskID != intentNode.SourceTaskID) {
						continue
					}
					step := map[string]any{
						"step_id": acts[i].ID, "kind": acts[i].Kind, "tool": acts[i].Tool,
						"is_error": acts[i].IsError, "detail": acts[i].Detail,
					}
					if acts[i].Inherited {
						inheritedMap(step, acts[i].SourceTaskID)
					}
					steps = append(steps, step)
				}
				result := map[string]any{"intent_id": id, "steps": steps, "returned_step_ids": ids}
				if len(omitted) > 0 {
					// returned_step_ids/omitted_step_ids let the model decide programmatically
					// whether another call is worth it; the notice states the same in prose.
					result["omitted_step_ids"] = omitted
					result["notice"] = fmt.Sprintf(
						"每次最多取 %d 个步骤的完整内容，本次已返回前 %d 个（%v），未取的 %d 个为 %v。"+
							"若这些内容已足够定位，则无需再取剩余步骤；确需继续时，用这些 step_id 再调一次。",
						maxStepIDs, len(ids), ids, len(omitted), omitted)
				}
				if intentNode.Inherited {
					inheritedMap(result, intentNode.SourceTaskID)
				}
				return jsonResult(result)
			}
			// ①/② summary stream, optionally keyword-filtered; 100-char summaries.
			var acts []db.Activity
			var err error
			if strings.TrimSpace(a.Q) != "" {
				acts, err = t.ts.ActivityTraceSearchWithSources(id, a.Q, a.Limit)
			} else {
				acts, err = t.ts.ActivityTraceWithSources(id, a.Limit)
			}
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			result := map[string]any{"intent_id": id, "steps": traceSteps(acts)}
			if intentNode.Inherited {
				inheritedMap(result, intentNode.SourceTaskID)
			}
			return jsonResult(result)
		})
}

// searchAllWorkerTraces keyword-searches EVERY work's process in this task — for
// finding what a worker saw but never wrote back as a fact. Returns only matching
// summaries (≤100 chars), each tagged with its intent_id for follow-up drill-down.
func (t *ToolSet) searchAllWorkerTraces() actool.CoreTool {
	return t.readExpTool("search_all_worker_traces",
		"【通常不推荐使用，因为系统中已经给了大部分信息了】在【本任务其他 work 的执行过程】里按关键字(q)检索——用于找回某个 worker 见过、却没写进 fact 的东西（某路径/token/报错等）。"+
			"已自动排除你自己这条意图的步骤（那些本就在你上下文里）。"+
			"只返回命中步骤的摘要(summary≤100字)，每条带 intent_id；据此再用 get_worker_trace(intent_id, step_ids=[...]) 取完整内容。",
		obj(map[string]any{
			"q":     str("关键字（在所有 work 步骤的摘要+完整输出里搜）"),
			"limit": intp("返回上限，默认 100（可选）"),
		}, "q"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Q     string `json:"q"`
				Limit int    `json:"limit"`
			}
			_ = json.Unmarshal(in, &a)
			if strings.TrimSpace(a.Q) == "" {
				return actool.Errorf("q 必填"), nil
			}
			// 排除调用者自身这条意图的步骤（worker 的自有 trace 已在其上下文里）。
			acts, err := t.ts.ActivityTraceSearchAllWithSources(t.ownerNode, a.Q, a.Limit)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			hits := make([]map[string]any, 0, len(acts))
			for i := range acts {
				var intent int64
				if acts[i].NodeID != nil {
					intent = *acts[i].NodeID
				}
				hit := map[string]any{
					"intent_id": intent, "step_id": acts[i].ID, "worker": acts[i].Worker,
					"kind": acts[i].Kind, "tool": acts[i].Tool, "is_error": acts[i].IsError,
					"summary": firstLine(acts[i].Summary, 100),
				}
				if acts[i].Inherited {
					inheritedMap(hit, acts[i].SourceTaskID)
				}
				hits = append(hits, hit)
			}
			return jsonResult(map[string]any{"query": a.Q, "hits": hits})
		})
}

// listWorkerTraces gives a worker (which has no graph_overview and can't see the
// intent graph) a lightweight index of the works in this task — intent_id +
// one-line summary + state — so it can DISCOVER which works to inspect via
// get_worker_trace. Without this a worker only knows intent_ids that come back
// from search_all_worker_traces hits. Excludes still-open intents (not yet run →
// no process to inspect).
func (t *ToolSet) listWorkerTraces() actool.CoreTool {
	return t.readExpTool("list_worker_traces",
		"【通常不推荐使用，因为系统中已经给了大部分信息了】列出本任务里【已跑过的 work（意图）】索引：intent_id + 一句话方向(summary) + 状态。"+
			"你(worker)看不到探索图，用它来发现有哪些 work 值得翻看——再用 get_worker_trace(intent_id) 看其步骤、get_worker_trace(intent_id, step_ids=[...]) 取详情。"+
			"只列已执行的(running/done/exhausted/blocked/stopped)，不含还没跑的 open。注意：你的任务边界仍是你领到的那条意图，看别的 work 只为复用观察/避免重复劳动。",
		obj(map[string]any{
			"q":     str("按 summary 关键字过滤（可选）"),
			"limit": intp("返回上限，默认 50（可选）"),
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Q     string `json:"q"`
				Limit int    `json:"limit"`
			}
			_ = json.Unmarshal(in, &a)
			limit := a.Limit
			if limit <= 0 {
				limit = 50
			}
			all, err := t.ts.ListByKindWithSources(db.KindIntent, 500)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			q := strings.ToLower(strings.TrimSpace(a.Q))
			out := make([]map[string]any, 0, limit)
			for _, n := range all {
				if n.Inherited && n.State == "running" {
					continue
				}
				switch n.State {
				case "running", "done", "exhausted", "blocked", "stopped": // has run → has a process
				default:
					continue
				}
				var p map[string]any
				_ = json.Unmarshal(n.Payload, &p)
				summary, _ := p["summary"].(string)
				if q != "" && !strings.Contains(strings.ToLower(summary), q) {
					continue
				}
				item := map[string]any{"intent_id": n.ID, "summary": summary, "state": n.State}
				if n.Inherited {
					inheritedMap(item, n.SourceTaskID)
				}
				out = append(out, item)
				if len(out) >= limit {
					break
				}
			}
			return jsonResult(map[string]any{"works": out})
		})
}

// PlannerTools is the read + intent-generation + goal-judgement tool set.
func (t *ToolSet) PlannerTools() []actool.CoreTool {
	return []actool.CoreTool{
		t.graphOverview(), t.listFindings(), t.listFacts(), t.nodeDetail(),
		// cold-digest §6.1: restore folded cold nodes (digest body → members → detail).
		t.expandDigest(),
		t.getWorkerOutput(), t.getWorkerTrace(), t.searchAllWorkerTraces(), t.listGoals(), t.addIntent(), t.proveGoal(), t.goalMet(),
		t.killWorkTool(), t.steerWorkTool(),
		// report_finding：规划态势研判时若自身已确证漏洞，可直接登记（与 worker 同工具）。
		t.addFinding(),
		// list_companies：查看企业列表 + scope + 资产数（拿 company_id / 理解归属范围）。
		t.listCompanies(),
		// list_assets：规划时按 DSL 检索全资产库（配合 list_untested_assets 的"范围内未测"视角，
		// 补上"按域名/指纹/端口/状态码等条件在整库里查"的能力）。
		t.listAssets(),
		// add_company_scope：规划时可把域名/IP/CIDR/ICP/关键词纳入某公司的资产范围（自动认领命中资产）。
		t.addCompanyScope(),
		// add_task_scope：主动把整根域/整公司/某子域/IP 纳入本任务测试范围(覆盖度分母)。
		t.addTaskScope(),
		// list_untested_assets：按需查本任务范围内未测资产(类型+分页)，自行决定补测。
		t.listUntestedAssets(),
		// engagement governance：链路/制品/覆盖/假设/目标证据的一等状态。
		t.routeList(), t.routeRecover(),
		t.watcherRegister(), t.watcherUpdate(), t.watcherList(),
		t.artifactList(), t.artifactOrigin(), t.artifactRegister(), t.artifactCleanup(),
		t.coverageList(), t.coverageUpdate(), t.coverageSeed(),
		t.hypothesisList(), t.hypothesisOpen(), t.hypothesisUpdate(),
		t.objectiveEvidenceUpdate(), t.objectiveEvidenceList(), t.goalBlock(),
		// hackerone：官方 program scope 导入 + 披露报告查重（公开端点，免 key）。
		t.h1ScopeImport(), t.h1ReportSearch(),
		// engagement：运行时调整交战策略（profile/overrides 合并）。
		t.engagementPolicyUpdate(),
		t.policyChangeRequest(),
	}
}

// crownJewelLabel builds a short display label for a crown jewel asset (url >
// domain > ip:port > app name > #id).
func crownJewelLabel(a *db.Asset) string {
	switch {
	case a.URL != "":
		return a.URL
	case a.Domain != "":
		if a.Port != nil && *a.Port > 0 {
			return fmt.Sprintf("%s:%d", a.Domain, *a.Port)
		}
		return a.Domain
	case a.IP != "":
		if a.Port != nil && *a.Port > 0 {
			return fmt.Sprintf("%s:%d", a.IP, *a.Port)
		}
		return a.IP
	case a.AppName != "":
		return a.AppName
	}
	return fmt.Sprintf("#%d", a.ID)
}
