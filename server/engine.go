package server

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/guard"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/llmrec"
	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/llm"
	"github.com/jackc/pgx/v5/pgconn"
)

// isFKViolation reports whether err is a Postgres foreign-key violation (SQLSTATE
// 23503) — e.g. an activity insert whose exploration_id has no parent row.
func isFKViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23503"
}

// dropReason classifies why an activity write was dropped, so the log can be
// grouped/analysed by cause rather than by raw error text.
// nonRetryableWrite 判断一次写入失败是否重试也不可能成功：完整性约束（23xxx，含
// 23503 悬空锚点）、数据异常（22xxx，如非法 UTF-8/NUL）以及磁盘写满（53100）都属于
// 此类。对这些错误立刻停手，既不浪费重试预算，也让失败更快变成可见的丢弃记录，
// 而不是把 3 秒超时耗在注定失败的重试上。
func nonRetryableWrite(err error) bool {
	if errors.Is(err, db.ErrDanglingAnchor) {
		return true
	}
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) {
		return false
	}
	if pgErr.Code == "53100" {
		return true
	}
	return strings.HasPrefix(pgErr.Code, "23") || strings.HasPrefix(pgErr.Code, "22")
}

func dropReason(err error) string {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		switch pgErr.Code {
		case "23503":
			return "fk_violation(23503,父exploration不存在)"
		case "23505":
			return "unique_violation(23505)"
		case "53100":
			return "disk_full(53100,磁盘写满)"
		default:
			return "pg_error(" + pgErr.Code + ")"
		}
	}
	return "write_error"
}

// bumpDrop increments and returns the running count of dropped (unpersistable)
// activity records for a task. Concurrent planner + worker emits race here, so the
// counter is an atomic behind sync.Map. The count in the log shows loss scale at a
// glance instead of forcing a grep-and-count.
func (e *Engine) bumpDrop(taskID string) int64 {
	v, _ := e.dropCnt.LoadOrStore(taskID, new(int64))
	return atomic.AddInt64(v.(*int64), 1)
}

// preview collapses newlines and trims s to a short rune-safe snippet for one-line
// log output (avoids dumping a multi-KB summary/detail into the log).
func preview(s string, n int) string {
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	r := []rune(s)
	if len(r) > n {
		return string(r[:n]) + "…"
	}
	return string(r)
}

// model_error（provider/API 故障：LLM 层瞬时重试耗尽，或流已开始后中途断流）
// 收场的 work 不是「试过没做完」也不是真失败，而是外部抖动。默认把它当永久
// blocked 会白丢一条意图，所以这里对该终态额外重跑几次，每次之间退避一下，给
// provider 恢复的时间；重试期间若被暂停/终止/取消则立即让位给对应分支处理。
const (
	modelErrorRetries      = 2               // model_error 收场后额外重试的次数
	modelErrorRetryBackoff = 3 * time.Second // 每次重试前的退避
	workControlWaitTimeout = 30 * time.Second
)

var errWorkControlConflict = errors.New("work control conflict")

// retryableWorkerModelError excludes errors already handled by the task router.
// In particular, a quota error after partial streaming advances the task cursor
// for the next LLM call but must not replay this whole intent on the backup.
// Settlement transient errors are returned cleanly to 'open' instead of
// re-running an entire new worker loop inside the same runIntent call.
func retryableWorkerModelError(reason harness.TerminalReason, err error) bool {
	return reason == harness.ReasonModelError && !isTaskLLMRuntimeError(err) && !agent.IsSupplyFailure(err) && !agent.IsGatewayWAFBlock(err) && !agent.IsSettlementTransientError(err)
}

// Engine drives the event-driven exploration loop with real LLM agents
// (docs §4.3/§4.4): on asset/exploration-graph change (debounced) it wakes the
// planner, which reads the route, queries assets, judges goals and emits intents;
// N concurrent work agents claim intents and execute them. There is no
// simulation mode — an LLM provider is required. The planner/worker can be
// (re)installed at runtime (LLM configured from the UI); the loops always run
// but idle until an LLM is set.
type Engine struct {
	m            *Manager
	debounce     time.Duration
	planCooldown atomic.Int64

	// retroHook, when set by the server, fires once per task when all goals are met
	// (task 收官) so a structured retro can distill reusable TTP from the run.
	retroHook  func(taskID string)
	retroFired sync.Map // taskID -> true, so the retro fires at most once per task

	bc *Broadcaster // live activity pub/sub (SSE)

	started  sync.Map // taskID -> bool, so Run is idempotent per task
	lastAct  sync.Map // taskID -> int64 unix, last planner/worker activity (heartbeat)
	llmCalls sync.Map // taskID -> *int64, actual planner/worker/main-agent LLM calls
	paused   sync.Map // taskID -> bool, user-paused (planner + workers idle but loops alive)
	deleting sync.Map // taskID -> bool, delete barrier (no new task-owned writes)
	dropCnt  sync.Map // taskID -> *int64, running count of dropped (unpersistable) activity records
	// provStamped tracks which tasks already had their run provenance (build
	// version + effective config) stamped in this process.
	provStamped sync.Map // taskID -> true

	lastLLMStart       atomic.Int64
	lastLLMFinish      atomic.Int64
	providerInflight   atomic.Int64
	lastProviderStart  atomic.Int64
	lastProviderFinish atomic.Int64

	// deleteMu makes installing the delete barrier atomic with registering a new
	// task operation. Once BeginDelete returns, every admitted writer is reflected
	// in inflight and every later writer is rejected.
	deleteMu sync.RWMutex

	// Every long-lived task goroutine (planner, workers and deadline coordinator)
	// runs under one task-scoped context. Successful deletion cancels that context,
	// waits for all goroutines, then releases every task-level Engine reference.
	runtimeMu sync.Mutex
	runtimes  map[string]*taskRuntime

	// per-task execution context: each planner.Plan / worker.Execute runs under it,
	// so pausing can CANCEL an in-flight run (not just skip the next one). Recreated
	// on resume since cancelling is one-shot. Every cancellation carries a named
	// cause so the activity trace can identify the initiating control path.
	execMu     sync.Mutex
	execCancel map[string]context.CancelCauseFunc
	execCtx    map[string]context.Context

	// Per-work control lets the planner kill a worker and lets the UI pause/cancel
	// one intent without pausing the whole task. The done channel closes only after
	// runWorkerStep has stopped writing and committed its final state.
	workMu sync.Mutex
	work   map[int64]*workExecution

	// steerBox queues planner course-corrections for a running work (keyed by intent
	// id). The worker's PreToolUse hook drains it before its next tool call and hands
	// the message to the model (blocking that call) so it re-plans — no kill needed.
	steerMu  sync.Mutex
	steerBox map[int64][]string

	plannerRound sync.Map // taskID -> int, planner round counter (for UI round separators)

	// 任务级超时(见 docs/任务级超时与收尾设计.md):
	settling     sync.Map // taskID -> bool, 任务已进入收尾时序(停止派/领新意图)
	deadline     sync.Map // taskID -> int64 unix, 绝对截止时刻(首次运行时盖章;0/缺省=不限)
	stamped      sync.Map // taskID -> bool, first_run_at 是否已盖章(本进程内只盖一次)
	inflight     sync.Map // taskID -> *int64, 在跑的 planner.Plan + worker.Execute 计数(用于 drain)
	coordStarted sync.Map // taskID -> bool, deadline 协调器是否已启动(Run/reload 去重)

	// resolve returns a task's dedicated planner/worker (wired by the server as the
	// authoritative task-router). nil,nil means this task is deliberately unavailable
	// (for example an exhausted failover chain) — there is no global-pair fallback.
	resolve              func(t *Task) (*agent.Planner, *agent.Worker)
	resolveAuthoritative bool
	// readiness reports whether a global LLM provider is configured — the signal behind
	// Ready()/the llm_configured indicator. Wired once at startup; nil → not ready.
	readiness func() bool

	campaignKickoff func(t *Task) bool
	campaignPatrol  func(ctx context.Context, t *Task, trigger string) bool
	campaignWakes   sync.Map // taskID -> chan string (buffered 1)
	campaignDoneCnt sync.Map // taskID -> *atomic.Int64
	campaignKicked  sync.Map // taskID -> bool
}

type taskRuntime struct {
	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

type workExecution struct {
	cancel     context.CancelCauseFunc
	done       chan error
	action     string // user action: pause | cancel
	plannerCtx context.Context
}

// nextPlannerRound returns the next planner round number for a task (1-based).
func (e *Engine) nextPlannerRound(taskID string) int {
	v, _ := e.plannerRound.LoadOrStore(taskID, 0)
	n := v.(int) + 1
	e.plannerRound.Store(taskID, n)
	return n
}

// Pause stops a task: marks it paused AND cancels any in-flight planner/worker run
// for it (a long worker.Execute would otherwise keep going until it finishes).
func (e *Engine) Pause(taskID string, cause error) {
	e.paused.Store(taskID, true)
	e.cancelExec(taskID, cause)
}

// BeginDelete installs an execution barrier before task data/files are removed.
// The temporary pause is not a user pause. The server serializes this transition
// with lifecycle admission and tells AbortDelete whether the persisted task is
// paused/queued if cleanup fails.
func (e *Engine) BeginDelete(taskID string) bool {
	e.deleteMu.Lock()
	if _, loaded := e.deleting.LoadOrStore(taskID, true); loaded {
		e.deleteMu.Unlock()
		return false
	}
	e.paused.Store(taskID, true)
	e.deleteMu.Unlock()
	e.cancelExec(taskID, agent.AbortTaskDeleted)
	return true
}

func (e *Engine) AbortDelete(taskID string, keepPaused bool) {
	e.deleteMu.Lock()
	if !e.IsDeleting(taskID) {
		e.deleteMu.Unlock()
		return
	}
	e.deleting.Delete(taskID)
	if !keepPaused {
		e.paused.Delete(taskID)
	}
	e.deleteMu.Unlock()
	if !keepPaused && e.m != nil {
		if t, ok := e.m.Task(taskID); ok {
			t.Notify()
		}
	}
}

func (e *Engine) IsDeleting(taskID string) bool {
	_, ok := e.deleting.Load(taskID)
	return ok
}

// registerTaskRoutines reserves count goroutines in the task runtime. Callers
// hold deleteMu for reading so StopTask cannot race WaitGroup.Add with Wait.
func (e *Engine) registerTaskRoutines(parent context.Context, taskID string, count int) *taskRuntime {
	e.runtimeMu.Lock()
	defer e.runtimeMu.Unlock()
	rt := e.runtimes[taskID]
	if rt == nil {
		ctx, cancel := context.WithCancel(parent)
		rt = &taskRuntime{ctx: ctx, cancel: cancel}
		e.runtimes[taskID] = rt
	}
	rt.wg.Add(count)
	return rt
}

func runTaskRoutine(rt *taskRuntime, fn func(context.Context)) {
	go func() {
		defer rt.wg.Done()
		fn(rt.ctx)
	}()
}

// StopTask permanently stops every long-lived goroutine and removes all Engine
// state for a successfully deleted task. The delete barrier remains installed
// until cleanup finishes, so no new task operation can race the teardown.
func (e *Engine) StopTask(taskID string) {
	e.deleteMu.Lock()
	e.deleting.Store(taskID, true)
	e.deleteMu.Unlock()

	e.cancelExec(taskID, agent.AbortTaskDeleted)
	e.runtimeMu.Lock()
	rt := e.runtimes[taskID]
	if rt != nil {
		rt.cancel()
	}
	e.runtimeMu.Unlock()
	if rt != nil {
		rt.wg.Wait()
	}

	e.execMu.Lock()
	if cancel := e.execCancel[taskID]; cancel != nil {
		cancel(agent.AbortTaskDeleted)
	}
	delete(e.execCancel, taskID)
	delete(e.execCtx, taskID)
	e.execMu.Unlock()

	e.runtimeMu.Lock()
	if e.runtimes[taskID] == rt {
		delete(e.runtimes, taskID)
	}
	e.runtimeMu.Unlock()

	e.started.Delete(taskID)
	e.lastAct.Delete(taskID)
	e.llmCalls.Delete(taskID)
	e.paused.Delete(taskID)
	e.dropCnt.Delete(taskID)
	e.provStamped.Delete(taskID)
	e.plannerRound.Delete(taskID)
	e.settling.Delete(taskID)
	e.deadline.Delete(taskID)
	e.stamped.Delete(taskID)
	e.inflight.Delete(taskID)
	e.coordStarted.Delete(taskID)
	e.campaignWakes.Delete(taskID)
	e.campaignDoneCnt.Delete(taskID)
	e.campaignKicked.Delete(taskID)
	e.deleteMu.Lock()
	e.deleting.Delete(taskID)
	e.deleteMu.Unlock()

	// 任务删除/归档连带销毁其 MITM 实例（端口注销；CA/录制树保留）与持久化健康记录。
	if e.m != nil {
		if t, ok := e.m.Task(taskID); ok && t != nil && t.ExpID > 0 && e.m.pg != nil {
			e.m.pg.Health().Forget(t.ExpID)
		}
		if id, err := strconv.ParseInt(taskID, 10, 64); err == nil {
			e.m.CloseTaskProxy(id)
		}
	}
}

// cancelExec cancels a task's current per-task exec context (any in-flight
// planner.Plan / worker.Execute), if present. Shared by Pause and the settle
// sequence's hard-drain backstop.
func (e *Engine) cancelExec(taskID string, cause error) {
	e.execMu.Lock()
	if cancel := e.execCancel[taskID]; cancel != nil {
		cancel(cause)
	}
	e.execMu.Unlock()
}

// Resume un-pauses a task and nudges a fresh planning round. The next exec under
// it gets a fresh (uncancelled) context.
func (e *Engine) Resume(t *Task) {
	// BeginDelete owns the pause barrier once deletion starts. A concurrent
	// resume must never clear it and let a planner/worker re-enter while cleanup
	// is waiting for task operations to drain.
	if t == nil {
		return
	}
	e.deleteMu.RLock()
	defer e.deleteMu.RUnlock()
	if e.IsDeleting(t.ID) {
		return
	}
	e.paused.Delete(t.ID)
	t.Notify()
}

// execContextFor returns a live per-task context derived from parent, recreating
// it if a prior pause cancelled it.
func (e *Engine) execContextFor(parent context.Context, taskID string) context.Context {
	e.execMu.Lock()
	defer e.execMu.Unlock()
	if e.IsPaused(taskID) {
		// never hand out a live context while paused (guards the claim→Execute race)
		c, cancel := context.WithCancelCause(parent)
		cancel(agent.AbortPausedRaceGuard)
		return c
	}
	if c := e.execCtx[taskID]; c != nil && c.Err() == nil {
		return c
	}
	c, cancel := context.WithCancelCause(parent)
	e.execCtx[taskID] = c
	e.execCancel[taskID] = cancel
	return c
}

// IsPaused reports whether a task is user-paused.
func (e *Engine) IsPaused(taskID string) bool {
	v, ok := e.paused.Load(taskID)
	return ok && v.(bool)
}

// Started reports whether the engine loops are running for a task.
func (e *Engine) Started(taskID string) bool {
	_, ok := e.started.Load(taskID)
	return ok
}

// LastActivity returns the unix time of the last planner/worker activity for a
// task (0 if none yet).
func (e *Engine) LastActivity(taskID string) int64 {
	if v, ok := e.lastAct.Load(taskID); ok {
		return v.(int64)
	}
	return 0
}

// BeginLLMCall/EndLLMCall track actual provider calls separately from the
// scheduler's task-operation counter. A task can have live loops while all of
// them are waiting for a trigger; that state must remain idle in the UI.
func (e *Engine) BeginLLMCall(taskID string) {
	e.lastLLMStart.Store(time.Now().UnixNano())
	v, _ := e.llmCalls.LoadOrStore(taskID, new(int64))
	atomic.AddInt64(v.(*int64), 1)
}

func (e *Engine) EndLLMCall(taskID string) {
	e.lastLLMFinish.Store(time.Now().UnixNano())
	if v, ok := e.llmCalls.Load(taskID); ok {
		p := v.(*int64)
		if atomic.AddInt64(p, -1) <= 0 {
			atomic.StoreInt64(p, 0)
		}
	}
}

func (e *Engine) ActiveLLMCalls(taskID string) int64 {
	if v, ok := e.llmCalls.Load(taskID); ok {
		return atomic.LoadInt64(v.(*int64))
	}
	return 0
}

// beginProviderCall / endProviderCall track actual in-flight HTTP/streaming LLM
// requests inside taskLLMRuntime so process heartbeats can distinguish a hung
// provider call from a long-running local tool execution inside worker.Execute.
func (e *Engine) beginProviderCall() {
	if e == nil {
		return
	}
	e.lastProviderStart.Store(time.Now().UnixNano())
	e.providerInflight.Add(1)
}

func (e *Engine) endProviderCall() {
	if e == nil {
		return
	}
	e.lastProviderFinish.Store(time.Now().UnixNano())
	if e.providerInflight.Add(-1) < 0 {
		e.providerInflight.Store(0)
	}
}

func (e *Engine) touch(taskID string) { e.lastAct.Store(taskID, time.Now().Unix()) }

const (
	defaultPlanCooldown       = 20 * time.Second
	maxPlannerBackoffCooldown = 180 * time.Second
)

// plannerEffectiveCooldown returns the active cooldown between routine planner
// wakes, applying exponential backoff (capped at 180s) once zeroIntentStreak >= 2.
func plannerEffectiveCooldown(base time.Duration, zeroIntentStreak int) time.Duration {
	if base <= 0 || zeroIntentStreak < 2 {
		return base
	}
	capDur := maxPlannerBackoffCooldown
	if base > capDur {
		capDur = base
	}
	shift := zeroIntentStreak - 1
	if shift > 10 {
		return capDur
	}
	d := base << shift
	if d <= 0 || d > capDur {
		return capDur
	}
	return d
}

// stopOpenIntents transitions any stranded open intents on a completed ('done')
// task to 'stopped' so they no longer keep ancestor chains hot.
func (e *Engine) stopOpenIntents(t *Task) {
	if t == nil || t.Store == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	n, err := t.Store.StopOpenIntents(ctx)
	if err != nil {
		log.Printf("[planner] task %s 清理遗留 open 意图失败: %v", t.ID, err)
		return
	}
	if n > 0 {
		log.Printf("[planner] task %s 已完成，将 %d 条遗留 open 意图置为 stopped", t.ID, n)
	}
}

// shouldSkipHeartbeatPlan performs a zero-cost deterministic check before a
// planner heartbeat invokes the LLM: if at least one worker is actively running,
// recent activity occurred within the heartbeat window, no urgent wake is
// pending, and no newly exhausted/blocked intents appeared, skip the Planner LLM.
func (e *Engine) shouldSkipHeartbeatPlan(t *Task, interval time.Duration, lastStalled db.StalledIntentStamp, now time.Time) (bool, db.StalledIntentStamp) {
	if t == nil || t.Store == nil || interval <= 0 {
		return false, lastStalled
	}
	if t.hasUrgentWake() {
		return false, lastStalled
	}
	running, err := t.Store.CountRunningIntents()
	if err != nil || running <= 0 {
		return false, lastStalled
	}
	stalled, err := t.Store.StalledIntentStamp()
	if err != nil {
		return false, lastStalled
	}
	if stalled.Count > lastStalled.Count || stalled.LatestUpdated.After(lastStalled.LatestUpdated) {
		return false, stalled
	}
	var lastAct time.Time
	if unix := e.LastActivity(t.ID); unix > 0 {
		lastAct = time.Unix(unix, 0)
	} else if ts, terr := t.Store.LastActivityTime(); terr == nil {
		lastAct = ts
	}
	if lastAct.IsZero() || now.Sub(lastAct) >= interval {
		return false, stalled
	}
	return true, stalled
}

func resolvePlanCooldown() time.Duration {
	raw := strings.TrimSpace(os.Getenv("ARTEX_PLANNER_COOLDOWN_SECONDS"))
	if raw == "" {
		return defaultPlanCooldown
	}
	sec, err := strconv.Atoi(raw)
	if err != nil {
		return defaultPlanCooldown
	}
	if sec <= 0 {
		return 0
	}
	return time.Duration(sec) * time.Second
}

// SetPlanCooldown overrides the minimum interval between routine worker-done
// replanning rounds (0 disables cooldown). Urgent triggers and empty frontiers
// always bypass cooldown.
func (e *Engine) SetPlanCooldown(d time.Duration) {
	if d < 0 {
		d = 0
	}
	e.planCooldown.Store(int64(d))
}

// PlanCooldown returns the active minimum interval between routine worker-done
// replanning rounds.
func (e *Engine) PlanCooldown() time.Duration {
	if e == nil {
		return 0
	}
	return time.Duration(e.planCooldown.Load())
}

func NewEngine(m *Manager) *Engine {
	e := &Engine{m: m, debounce: 800 * time.Millisecond, bc: NewBroadcaster(),
		execCancel: map[string]context.CancelCauseFunc{}, execCtx: map[string]context.Context{},
		work: map[int64]*workExecution{}, steerBox: map[int64][]string{},
		runtimes: map[string]*taskRuntime{}}
	e.SetPlanCooldown(resolvePlanCooldown())
	return e
}

// registerWork records the cancel for the work currently running intentID.
func (e *Engine) registerWork(intentID int64, cancel context.CancelCauseFunc) {
	e.workMu.Lock()
	e.work[intentID] = &workExecution{cancel: cancel, done: make(chan error, 1)}
	e.workMu.Unlock()
}

// detachWork removes the live control handle once Execute has returned. complete
// must be called after the final intent state write so a waiting cancel handler can
// safely delete the worker's blackboard output without racing a late write.
func (e *Engine) detachWork(intentID int64) (action string, complete func(error)) {
	action, complete, _ = e.detachWorkAttributed(intentID)
	return
}

func (e *Engine) detachWorkAttributed(intentID int64) (action string, complete func(error), plannerCtx context.Context) {
	e.workMu.Lock()
	run := e.work[intentID]
	if run != nil {
		delete(e.work, intentID)
		action = run.action
		plannerCtx = run.plannerCtx
		run.cancel(agent.AbortWorkFinished) // release resources (no-op if already cancelled)
	}
	e.workMu.Unlock()
	e.steerMu.Lock()
	delete(e.steerBox, intentID) // drop any undelivered steering for a finished work
	e.steerMu.Unlock()
	if run == nil {
		return action, func(error) {}, plannerCtx
	}
	var once sync.Once
	return action, func(err error) { once.Do(func() { run.done <- err }) }, plannerCtx
}

// ControlWork requests a user-visible pause or cancellation and waits until the
// worker has fully stopped writing. Cancellation cleanup is performed by the API
// handler after this returns; pause state is committed by runWorkerStep itself.
func (e *Engine) ControlWork(ctx context.Context, intentID int64, action string) error {
	return e.ControlWorkWithCause(ctx, intentID, action, nil)
}

// ControlWorkWithCause requests a pause/cancel with an optional explicit AbortCause
// (e.g. agent.AbortOperatorHandoff) and waits for the worker to settle.
func (e *Engine) ControlWorkWithCause(ctx context.Context, intentID int64, action string, customCause error) error {
	if action != "pause" && action != "cancel" {
		return fmt.Errorf("unsupported work action %q", action)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	e.workMu.Lock()
	run := e.work[intentID]
	if run == nil {
		e.workMu.Unlock()
		return fmt.Errorf("%w: 意图 %d 当前没有运行中的 work（可能已结束或未被领取）", errWorkControlConflict, intentID)
	}
	if run.action != "" {
		e.workMu.Unlock()
		return fmt.Errorf("%w: 意图 %d 正在执行 %s 操作", errWorkControlConflict, intentID, run.action)
	}
	run.action = action
	done := run.done
	cause := customCause
	if cause == nil {
		cause = error(agent.AbortWorkPausedByUser)
		if action == "cancel" {
			cause = agent.AbortWorkCancelledByUser
		}
	}
	run.cancel(cause)
	e.workMu.Unlock()

	timer := time.NewTimer(workControlWaitTimeout)
	defer timer.Stop()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		e.releaseWorkControl(intentID, run, action)
		return fmt.Errorf("等待意图 %d %s 收尾: %w", intentID, action, ctx.Err())
	case <-timer.C:
		e.releaseWorkControl(intentID, run, action)
		return fmt.Errorf("等待意图 %d %s 收尾: %w", intentID, action, context.DeadlineExceeded)
	}
}

// RequestWorkPause marks the running intent for pause and cancels its context
// without waiting for runWorkerStep to unwind. Used by in-worker self-handoff
// tools (ask_operator) so the tool call can return cleanly without deadlocking.
func (e *Engine) RequestWorkPause(intentID int64, customCause error) error {
	e.workMu.Lock()
	run := e.work[intentID]
	if run == nil {
		e.workMu.Unlock()
		return fmt.Errorf("%w: 意图 %d 当前没有运行中的 work（可能已结束或未被领取）", errWorkControlConflict, intentID)
	}
	if run.action != "" {
		e.workMu.Unlock()
		return fmt.Errorf("%w: 意图 %d 正在执行 %s 操作", errWorkControlConflict, intentID, run.action)
	}
	run.action = "pause"
	cause := customCause
	if cause == nil {
		cause = agent.AbortWorkPausedByUser
	}
	run.cancel(cause)
	e.workMu.Unlock()
	return nil
}

// releaseWorkControl drops only this caller's reservation after its wait is
// cancelled. The work context stays cancelled; runWorkerStep recognizes the
// named cancellation cause and settles the intent into the recoverable paused
// state even if the HTTP caller has gone away.
func (e *Engine) releaseWorkControl(intentID int64, run *workExecution, action string) {
	e.workMu.Lock()
	if current := e.work[intentID]; current == run && current.action == action {
		current.action = ""
	}
	e.workMu.Unlock()
}

func transitionIntentState(store *db.ExplorationStore, intentID int64, expected, state string) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(context.Background()), 3*time.Second)
	defer cancel()
	changed, err := store.CompareAndSetIntentStateCtx(ctx, intentID, expected, state)
	if err != nil {
		return err
	}
	if !changed {
		return fmt.Errorf("%w: 意图 %d 不再是 %s 状态", db.ErrIntentStateConflict, intentID, expected)
	}
	return nil
}

// SteerWork queues a mid-run course-correction for the work running intentID (the
// planner's steer_work tool). The worker delivers it before its next tool call and
// re-plans — no kill. Errors if no work is currently running that intent.
func (e *Engine) SteerWork(intentID int64, msg string) error {
	if strings.TrimSpace(msg) == "" {
		return fmt.Errorf("纠偏消息不能为空")
	}
	e.workMu.Lock()
	running := e.work[intentID] != nil
	e.workMu.Unlock()
	if !running {
		return fmt.Errorf("意图 %d 当前没有运行中的 work（可能已结束或未被领取）", intentID)
	}
	e.steerMu.Lock()
	e.steerBox[intentID] = append(e.steerBox[intentID], msg)
	e.steerMu.Unlock()
	return nil
}

// hasSteer reports whether intentID has a queued steering message, without popping it.
func (e *Engine) hasSteer(intentID int64) bool {
	e.steerMu.Lock()
	defer e.steerMu.Unlock()
	return len(e.steerBox[intentID]) > 0
}

// drainSteer pops the oldest queued steering message for intentID (FIFO), if any.
func (e *Engine) drainSteer(intentID int64) (string, bool) {
	e.steerMu.Lock()
	defer e.steerMu.Unlock()
	q := e.steerBox[intentID]
	if len(q) == 0 {
		return "", false
	}
	msg := q[0]
	if len(q) == 1 {
		delete(e.steerBox, intentID)
	} else {
		e.steerBox[intentID] = q[1:]
	}
	return msg, true
}

// steerHooks wraps the guard's hook runner so the planner can steer a running work:
// before each tool call it drains a queued course-correction (if any) and blocks the
// call, handing the message back to the model — which re-plans its next step instead
// of running the tool. No queued message → the guard behaves exactly as before.
// 它同时负责「空转回合」的续跑，见 Stop。
type steerHooks struct {
	inner harness.HookRunner
	drain func() (string, bool)
	// pending 只查看是否有排队的纠偏、不出队；止损写回提醒据此让路。
	pending func() bool
	// nudges 是本条意图已注入的空转续跑次数，上限 limit。指针:harness 持有的是
	// steerHooks 的值拷贝，计数必须共享同一份。
	nudges *atomic.Int64
	// limit 是空转续跑的次数上限，由 Engine.emptyTurnNudgeLimit() 从「空响应重试
	// 次数」解析而来。<=0 = 不介入(用户显式关掉了这层)。
	limit int
	// label 形如 "worker-1 · #42"，只用于日志。
	label string
}

// 空转回合(只有思考、既无正文也无工具调用)续跑次数的默认值，与 SDK 空响应重试的
// 内置默认(norma/llm/openai.go 的 emptyResponseRetries)保持一致——两层共用同一个
// 旋钮，不配置时的行为也该对齐。解析见 Engine.emptyTurnNudgeLimit。
//
// 注意这个数是「一条意图的总量」，不是「连续几次」:harness 自身的 stopHookActive
// 已经限死了连续空转只推一次——推完那一轮若还是空转，Stop 钩子不会再被调到，run 直接
// 收场;只有真正发生过一次工具回合，配额才刷新(norma/harness/query.go:534)。所以这个
// 闸挡的是「工具 → 空转 → 推 → 工具 → 空转」这种病态循环，别让它把意图预算耗光。
const defaultEmptyTurnNudges = 2

// emptyTurnNudge 是空转回合注入的续跑指令。
//
// 这种回合在 harness 眼里是一次自然结束(stop_reason=end_turn 且无 tool_use)，五层
// LLM 重试一层都不适用——它不是错误，是模型「想完了但没动手」。SDK 的空响应重试也
// 够不着:它以「有没有 yield 过事件」判空，而思考增量本身就是事件(norma/llm/openai.go
// 的 SEThinkingDelta)，所以 thinking-only 不算空。何况那层是原样重发整个 prompt，
// 对这种由上下文形状决定的空转，重发只会让模型再想一遍。这里换成追加一条指令，让它
// 带着已经产出的思考继续，输入变了才有理由给出不同的行为。
const emptyTurnNudge = "【空转提醒】你上一轮只输出了思考过程，既没有给出正文回复，也没有调用任何工具，" +
	"这一轮等于没有产出。请直接执行你刚才想好的下一步：要么调用工具，要么给出结论文字。不要重复思考。"

// isThinkingOnlyTurn reports whether the latest assistant turn produced neither
// text nor a tool call — i.e. the model spent the whole round thinking.
func isThinkingOnlyTurn(messages []llm.Message) bool {
	for i := len(messages) - 1; i >= 0; i-- {
		m := messages[i]
		if m.Role != llm.RoleAssistant {
			continue
		}
		return strings.TrimSpace(m.Text()) == "" && len(m.ToolUses()) == 0
	}
	return false
}

func (h steerHooks) PreToolUse(ctx context.Context, name string, input []byte) (bool, string, []byte) {
	if msg, ok := h.drain(); ok {
		return true, "【规划者实时纠偏】" + msg +
			"\n（这是规划者对本意图的即时指令；本次工具调用未执行，请据此调整下一步。若与你当前打算冲突，以此为准。）", nil
	}
	if h.inner != nil {
		return h.inner.PreToolUse(ctx, name, input)
	}
	return false, "", nil
}

// SteerPending implements agent.SteerPender.
func (h steerHooks) SteerPending() bool {
	return h.pending != nil && h.pending()
}

func (h steerHooks) PostToolUse(ctx context.Context, name string, input, result []byte, isErr bool) {
	if h.inner != nil {
		h.inner.PostToolUse(ctx, name, input, result, isErr)
	}
}

// Stop 在 guard 原有语义之上补一层「空转回合」续跑:模型只输出了思考、既没给正文
// 也没调工具时，harness 会把它当成自然结束并以空 summary 收场(query.go 的
// ReasonCompleted + asst.Text())，一条本来还没做完的意图就这样断在半路。此时注入
// 一条续跑指令，让模型带着已有思考接着走。
func (h steerHooks) Stop(ctx context.Context, messages []llm.Message) (bool, []string, string) {
	var (
		prevent  bool
		blocking []string
		msg      string
	)
	if h.inner != nil {
		prevent, blocking, msg = h.inner.Stop(ctx, messages)
	}
	// inner 已经决定硬停、或已经要注入自己的续跑消息 → 尊重它，不再叠加。
	// limit<=0 = 用户把「空响应重试次数」配成了 -1，即显式关掉这层。
	if prevent || len(blocking) > 0 || h.nudges == nil || h.limit <= 0 || !isThinkingOnlyTurn(messages) {
		return prevent, blocking, msg
	}
	if stop := agent.LastStopReason(ctx); agent.IsRefusalStop(stop) {
		log.Printf("[work %s] 供应商安全策略拒答本轮请求 (stop_reason=%s)，不注入空转续跑指令", h.label, stop)
		return prevent, blocking, msg
	}
	n := h.nudges.Add(1)
	if n > int64(h.limit) {
		log.Printf("[work %s] 空转回合(仅思考、无正文无工具)已达续跑上限 %d，放行收场", h.label, h.limit)
		return prevent, blocking, msg
	}
	log.Printf("[work %s] 空转回合(仅思考、无正文无工具)，注入续跑指令 (%d/%d)", h.label, n, h.limit)
	return false, []string{emptyTurnNudge}, ""
}

// KillWork cancels the in-flight work running intentID (planner's kill_work tool).
// The work's agent-core session honors ctx cancellation and aborts promptly.
func (e *Engine) KillWork(intentID int64) error {
	return e.killWorkAttributed(context.Background(), intentID)
}

func (e *Engine) killWorkAttributed(ctx context.Context, intentID int64) error {
	e.workMu.Lock()
	run := e.work[intentID]
	if run == nil {
		e.workMu.Unlock()
		return fmt.Errorf("意图 %d 当前没有运行中的 work（可能已结束或未被领取）", intentID)
	}
	if run.plannerCtx == nil && run.action == "" {
		run.plannerCtx = ctx
	}
	e.workMu.Unlock()
	run.cancel(agent.AbortKilledByPlanner)
	return nil
}

// Broadcaster exposes the engine's live activity pub/sub (used by the SSE handler).
func (e *Engine) Broadcaster() *Broadcaster { return e.bc }

// emitActivity persists one captured step AND fans it out to live subscribers,
// from a single point so storage and the SSE stream never diverge.
func (e *Engine) emitActivity(t *Task, r db.Activity) db.Activity {
	id, err := e.appendActivity(t, r)
	if err != nil {
		// NO LONGER SILENT: dropping a record breaks command↔result pairing in the
		// trace — a tool_use whose tool_result was lost shows as "执行中" forever, and
		// a lost 'result'/'round' record leaves the session with no summary ("无总结").
		// Everything needed to分析根因 goes into ONE error-level line: reason class,
		// summary preview, running drop count for this task, and — on the FK case — a
		// live probe of WHY the parent exploration is unreachable.
		n := e.bumpDrop(t.ID)
		// 同时登记到落库健康表：日志只能事后翻查，而判定「执行成功但没落库」需要
		// 接口上能直接读到这次探索丢了多少条、最后一次为什么丢。
		e.m.pg.Health().RecordDroppedActivity(t.Store.ID(), dropReason(err))
		diag := ""
		// On the FK-parent failure (23503) probe the live DB so the log records WHY the
		// exploration is unreachable (row gone / wrong expID) instead of just that it is.
		if isFKViolation(err) {
			storeID := t.Store.ID()
			if exists, refs, maxID, dErr := e.m.pg.ExplorationDiag(storeID); dErr != nil {
				diag = fmt.Sprintf(" | FK诊断查询失败(store.expID=%d task.ExpID=%d): %v", storeID, t.ExpID, dErr)
			} else {
				diag = fmt.Sprintf(" | FK诊断: store.expID=%d task.ExpID=%d exploration存在=%v 引用它的task数=%d MAX(exploration.id)=%d",
					storeID, t.ExpID, exists, refs, maxID)
			}
		}
		log.Printf("[activity] task %s 丢弃活动记录(该任务累计第 %d 条) worker=%s kind=%s tool=%s tuid=%s reason=%s summary=%q: %v%s",
			t.ID, n, r.Worker, r.Kind, r.Tool, r.ToolUseID, dropReason(err), preview(r.Summary, 80), err, diag)
		e.touch(t.ID)
		return r
	}
	r.ID = id
	if r.CreatedAt.IsZero() {
		r.CreatedAt = time.Now()
	}
	e.bc.Publish(t.ID, r)
	e.touch(t.ID)
	return r
}

// appendActivity persists one activity row, retrying briefly on write failure.
// Concurrent planner + worker inserts into the same exploration's activity log
// occasionally fail; a couple of quick retries recover most. Crucially, every
// failure is now LOGGED (it used to be swallowed by an `if err == nil`), so the
// underlying DB error is finally visible for diagnosis.
func (e *Engine) appendActivity(t *Task, r db.Activity) (int64, error) {
	return e.appendActivityCtx(context.Background(), t, r)
}

func (e *Engine) appendActivityCtx(ctx context.Context, t *Task, r db.Activity) (int64, error) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer cancel()
	var id int64
	var err error
	for attempt := 1; attempt <= 3; attempt++ {
		if id, err = t.Store.AppendActivityCtx(ctx, r); err == nil {
			if attempt > 1 {
				log.Printf("[activity] task %s 写入第 %d 次重试成功 (worker=%s kind=%s tool=%s)",
					t.ID, attempt, r.Worker, r.Kind, r.Tool)
			}
			return id, nil
		}
		log.Printf("[activity] task %s 写入失败 (第 %d/3 次, worker=%s kind=%s tool=%s expID=%d): %v",
			t.ID, attempt, r.Worker, r.Kind, r.Tool, t.Store.ID(), err)
		if nonRetryableWrite(err) {
			return 0, err
		}
		timer := time.NewTimer(time.Duration(attempt) * 25 * time.Millisecond)
		select {
		case <-timer.C:
		case <-ctx.Done():
			if !timer.Stop() {
				<-timer.C
			}
			return 0, ctx.Err()
		}
	}
	return 0, err
}

// SetReadiness wires the global "an LLM provider is configured" predicate (read by
// Ready() / the llm_configured indicator). Called once at startup.
func (e *Engine) SetReadiness(fn func() bool) { e.readiness = fn }

// SetAgentResolver installs a per-task planner/worker resolver (wired by the server).
// Called once at startup before any task loop runs, so no lock is needed on reads.
func (e *Engine) SetAgentResolver(fn func(t *Task) (*agent.Planner, *agent.Worker)) {
	e.resolve = fn
	e.resolveAuthoritative = false
}

// SetAuthoritativeAgentResolver installs a resolver whose nil result must not
// fall through to the global provider. Task-level failover chains use this so a
// fully exhausted chain cannot silently bypass its configured boundary.
func (e *Engine) SetAuthoritativeAgentResolver(fn func(t *Task) (*agent.Planner, *agent.Worker)) {
	e.resolve = fn
	e.resolveAuthoritative = true
}

// snapshotFor returns the planner/worker a task should run on, from the task-router
// resolver. nil,nil means the task is deliberately unavailable (e.g. an exhausted
// failover chain); there is no global-pair fallback.
func (e *Engine) snapshotFor(t *Task) (*agent.Planner, *agent.Worker) {
	if e.resolve != nil {
		p, w := e.resolve(t)
		if (p != nil && w != nil) || e.resolveAuthoritative {
			return p, w
		}
	}
	return nil, nil
}

// Ready reports whether a global LLM provider is configured (via the readiness
// predicate wired at startup).
func (e *Engine) Ready() bool {
	return e.readiness != nil && e.readiness()
}

// ReadyFor reports whether a specific task can resolve a planner/worker pair.
// An explicit task profile chain can be runnable even when no global default
// provider is configured, so task status must not rely on Ready alone.
func (e *Engine) ReadyFor(t *Task) bool {
	p, w := e.snapshotFor(t)
	return p != nil && w != nil
}

const defaultCampaignPatrolInterval = 5 * time.Minute

// SetCampaignOrchestrator installs the MainAgent autonomous campaign-patrol hooks.
// Safe to leave unset in focused planner/worker unit tests.
func (e *Engine) SetCampaignOrchestrator(shouldKickoff func(t *Task) bool, patrol func(ctx context.Context, t *Task, trigger string) bool) {
	e.campaignKickoff = shouldKickoff
	e.campaignPatrol = patrol
}

func envEnabledFlag(key string) bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv(key)))
	return v == "1" || v == "true" || v == "yes" || v == "on"
}

func envCampaignDisabled() bool {
	return envEnabledFlag("ARTEX_CAMPAIGN_DISABLED")
}

func (e *Engine) campaignInterval() time.Duration {
	if envCampaignDisabled() {
		return 0
	}
	if raw := strings.TrimSpace(os.Getenv("ARTEX_CAMPAIGN_INTERVAL_SEC")); raw != "" {
		if sec, err := strconv.Atoi(raw); err == nil && sec > 0 {
			return time.Duration(sec) * time.Second
		}
	}
	return defaultCampaignPatrolInterval
}

func (e *Engine) enqueueCampaignWake(taskID, reason string) {
	if e == nil || e.campaignPatrol == nil || taskID == "" {
		return
	}
	v, _ := e.campaignWakes.LoadOrStore(taskID, make(chan string, 1))
	ch := v.(chan string)
	select {
	case ch <- reason:
	default:
	}
}

func (e *Engine) notifyCampaignFromWorker(t *Task, state string) {
	if e == nil || e.campaignPatrol == nil || t == nil {
		return
	}
	if state == "blocked" {
		e.enqueueCampaignWake(t.ID, "blocked_check")
	}
	v, _ := e.campaignDoneCnt.LoadOrStore(t.ID, &atomic.Int64{})
	if n := v.(*atomic.Int64).Add(1); n%3 == 0 {
		e.enqueueCampaignWake(t.ID, "wave_settled")
	}
}

func (e *Engine) campaignLoop(ctx context.Context, t *Task) {
	interval := e.campaignInterval()
	if interval <= 0 {
		return
	}
	v, _ := e.campaignWakes.LoadOrStore(t.ID, make(chan string, 1))
	wakeCh := v.(chan string)

	runPatrol := func(trigger string) bool {
		if e.campaignPatrol == nil || ctx.Err() != nil {
			return false
		}
		if e.IsPaused(t.ID) || e.IsDeleting(t.ID) || e.isSettling(t.ID) || taskSupplyFrozen(t) || isTerminalStatus(t.lifecycleSnapshot().Status) {
			return false
		}
		if t.Store != nil {
			if open, err := t.Store.HasOpenGoal(); err == nil && !open {
				return false
			}
		}
		if !e.beginTaskOperation(t.ID) {
			return false
		}
		defer e.decInflight(t.ID)
		ectx := e.clockCtx(e.execContextFor(ctx, t.ID), t, false)
		if ectx.Err() != nil || e.IsDeleting(t.ID) {
			return false
		}
		return e.campaignPatrol(ectx, t, trigger)
	}

	kickoffPending := false
	if e.campaignKickoff != nil && e.campaignKickoff(t) {
		if _, done := e.campaignKicked.Load(t.ID); !done {
			kickoffPending = true
		}
	}
	tryKickoff := func() {
		if !kickoffPending {
			return
		}
		if e.campaignKickoff != nil && !e.campaignKickoff(t) {
			e.campaignKicked.Store(t.ID, true)
			kickoffPending = false
			return
		}
		if runPatrol("kickoff") {
			e.campaignKicked.Store(t.ID, true)
			kickoffPending = false
			if t.Store != nil {
				if has, err := t.Store.HasActiveIntent(); err == nil && !has {
					t.Notify()
				}
			}
		}
	}
	tryKickoff()

	timer := time.NewTimer(interval)
	defer timer.Stop()
	var lastPatrol time.Time
	for {
		select {
		case <-ctx.Done():
			return
		case trigger := <-wakeCh:
			if kickoffPending {
				tryKickoff()
				if !kickoffPending {
					lastPatrol = time.Now()
					resetPlannerTimer(timer, interval)
					continue
				}
			}
			if !lastPatrol.IsZero() && time.Since(lastPatrol) < 20*time.Second && trigger != "blocked_check" {
				continue
			}
			if runPatrol(trigger) {
				lastPatrol = time.Now()
			}
		case <-timer.C:
			if kickoffPending {
				tryKickoff()
				if !kickoffPending {
					lastPatrol = time.Now()
					resetPlannerTimer(timer, interval)
					continue
				}
			}
			if runPatrol("periodic") {
				lastPatrol = time.Now()
			}
		}
		resetPlannerTimer(timer, interval)
	}
}

// Run starts the planner loop + N worker loops (plus the campaign patrol loop
// when wired) for a task. The loops always run but no-op until an LLM is
// configured (so a task created while idle picks up automatically once LLM is
// set from the UI).
func (e *Engine) Run(ctx context.Context, t *Task) {
	workers := e.m.Workers()
	e.deleteMu.RLock()
	if e.IsDeleting(t.ID) {
		e.deleteMu.RUnlock()
		return
	}
	if _, loaded := e.started.LoadOrStore(t.ID, true); loaded {
		e.deleteMu.RUnlock()
		t.Notify() // already running — just nudge a planning round
		return
	}
	hasCampaign := e.campaignPatrol != nil && !envCampaignDisabled()
	routines := 1 + workers
	if hasCampaign {
		routines++
	}
	rt := e.registerTaskRoutines(ctx, t.ID, routines)
	e.deleteMu.RUnlock()
	e.touch(t.ID)
	runTaskRoutine(rt, func(loopCtx context.Context) { e.plannerLoop(loopCtx, t) })
	for i := 0; i < workers; i++ {
		name := fmt.Sprintf("work#%d", i+1)
		runTaskRoutine(rt, func(loopCtx context.Context) { e.workerLoop(loopCtx, t, name) })
	}
	willKickoff := false
	if hasCampaign {
		if e.campaignKickoff != nil && e.campaignKickoff(t) {
			if _, done := e.campaignKicked.Load(t.ID); !done {
				willKickoff = true
			}
		}
		runTaskRoutine(rt, func(loopCtx context.Context) { e.campaignLoop(loopCtx, t) })
	}
	e.startDeadlineCoordinator(ctx, t) // 任务级超时定时器(仅 timeout>0;去重)
	// 仅在「完全没有活动意图(open+running)」且无需 MainAgent kickoff 时才 kick 首轮规划。
	// 若需 kickoff，先由 MainAgent 完成控制面预检/账本/资产种子后唤醒 planner，避免 Turn 0 抢跑。
	if !willKickoff {
		if has, _ := t.Store.HasActiveIntent(); !has {
			t.Notify() // kick the first planning round (acted on once LLM is ready)
		}
	}
}

// plannerHeartbeatInterval 解析任务的 planner 心跳间隔。db.CreateTask 已归一
// (低于 600 一律抬到 600);这里再兜一次底,防内存态异常值。
func plannerHeartbeatInterval(t *Task) time.Duration {
	sec := t.PlanHeartbeatSeconds
	if sec < db.MinPlanHeartbeatSeconds { // 下限=默认=600(10min)
		sec = db.MinPlanHeartbeatSeconds
	}
	return time.Duration(sec) * time.Second
}

// resetPlannerTimer 安全重臂一个可能已触发的 Timer(标准 Stop→drain→Reset 模式)。
func resetPlannerTimer(timer *time.Timer, d time.Duration) {
	if !timer.Stop() {
		select {
		case <-timer.C:
		default:
		}
	}
	timer.Reset(d)
}

func goalDispositionCompletionSummary(goals map[string]int, err error) string {
	const done = "任务结束"
	if err != nil {
		return "所有目标已收口，" + done
	}
	met, blocked, partial, abandoned := goals["met"], goals["blocked"], goals["partial"], goals["abandoned"]
	if blocked+partial+abandoned > 0 {
		return fmt.Sprintf("目标已收口（达成 %d、受阻 %d、部分达成 %d、放弃 %d），%s", met, blocked, partial, abandoned, done)
	}
	if met > 0 && len(goals) == 1 {
		return "目标已全部达成，" + done
	}
	return "所有目标已收口，" + done
}

func directIntentCompletionSummary(goals map[string]int, err error) string {
	const done = "直投意图已执行完毕，任务结束"
	if err != nil {
		return done
	}
	met, blocked, partial, abandoned := goals["met"], goals["blocked"], goals["partial"], goals["abandoned"]
	if blocked+partial+abandoned > 0 {
		return fmt.Sprintf("目标已收口（达成 %d、受阻 %d、部分达成 %d、放弃 %d），%s", met, blocked, partial, abandoned, done)
	}
	if met > 0 && len(goals) == 1 {
		return "目标已全部达成，" + done
	}
	return done
}

func (e *Engine) plannerLoop(ctx context.Context, t *Task) {
	interval := plannerHeartbeatInterval(t)
	// 心跳定时器在 loop 入口臂 = 从任务 start 计时:即使是跳过首轮 planner 的 seed 任务
	// (Run 里 frontier 非空不 kick 首轮)、这里一直阻塞,心跳也会在「任务 start + interval」
	// 触发第一轮规划。之后每次唤醒(边沿/心跳)都重臂 = 距上次任意规划触发的时长。
	heartbeat := time.NewTimer(interval)
	defer heartbeat.Stop()
	e.restorePlanRoundCounter(ctx, t)
	var lastPlanAt time.Time
	zeroIntentStreak := 0
	var lastWM db.GraphSignalWatermarks
	var lastStalled db.StalledIntentStamp
	if t.Store != nil {
		if wm, err := t.Store.GraphSignalWatermarks(); err == nil {
			lastWM = wm
		}
		if st, err := t.Store.StalledIntentStamp(); err == nil {
			lastStalled = st
		}
	}
	syncSignals := func() {
		if t.Store == nil {
			return
		}
		wm, err := t.Store.GraphSignalWatermarks()
		if err != nil {
			return
		}
		if wm.MaxFactID > lastWM.MaxFactID || wm.MaxFindingID > lastWM.MaxFindingID ||
			wm.MaxHintID > lastWM.MaxHintID || wm.MaxIntentID > lastWM.MaxIntentID {
			zeroIntentStreak = 0
			lastWM = wm
		}
	}

	// waitCooldown 对常规 worker done 边沿唤醒做冷却合并：若距上次真实规划不足
	// effectiveCooldown、没有紧急唤醒（finding/目标或提示变更/人工取消/显式 Notify）、且
	// 仍有 open 或 running 意图（仅当 open==0 && running==0 时才视为彻底空闲绕过冷却），
	// 则把短时间内的多个 done 聚成一轮规划；连续 >=2 轮 0 新意图时自动指数退避（上限 180s），
	// 新 fact/finding/hint/intent 到达时立即清零退避。
	waitCooldown := func() bool {
		syncSignals()
		if e.PlanCooldown() <= 0 || lastPlanAt.IsZero() {
			return true
		}
		for {
			if ctx.Err() != nil {
				return false
			}
			syncSignals()
			open, oerr := -1, error(nil)
			running, rerr := -1, error(nil)
			if t.Store != nil {
				open, oerr = t.Store.CountOpenIntents()
				running, rerr = t.Store.CountRunningIntents()
			}
			saturated := false
			if oerr == nil && rerr == nil && open > 0 && e.m != nil && e.m.Workers() > 0 && running >= e.m.Workers() {
				saturated = true
			}
			immediateWake := t.hasImmediateWake(saturated)
			if immediateWake {
				zeroIntentStreak = 0
			}
			if e.IsPaused(t.ID) || e.IsDeleting(t.ID) || e.isSettling(t.ID) || taskSupplyFrozen(t) || immediateWake {
				return true
			}
			if t.Store != nil && (oerr != nil || rerr != nil || (open == 0 && running == 0)) {
				return true
			}
			rem := plannerEffectiveCooldown(e.PlanCooldown(), zeroIntentStreak) - time.Since(lastPlanAt)
			if rem <= 0 {
				return true
			}
			cd := time.NewTimer(rem)
			select {
			case <-ctx.Done():
				cd.Stop()
				return false
			case <-heartbeat.C:
				cd.Stop()
				return true
			case <-t.notify:
				cd.Stop()
			case <-cd.C:
				return true
			}
		}
	}

	// runRound 跑一轮规划(含 debounce 合并 + 各 guard)。src 仅用于日志区分触发来源。
	// 返回值表示本轮是否真正调用了 planner.Plan（用于推进冷却计时起点）。
	runRound := func(src string) bool {
		// debounce: coalesce a burst of changes into one planning round
		timer := time.NewTimer(e.debounce)
	drain:
		for {
			select {
			case <-ctx.Done():
				timer.Stop()
				return false
			case <-t.notify:
			case <-timer.C:
				break drain
			}
		}
		planner, _ := e.snapshotFor(t)
		if planner == nil {
			return false // idle until LLM configured
		}
		if e.IsPaused(t.ID) {
			return false // user-paused: don't plan
		}
		if e.IsDeleting(t.ID) {
			return false
		}
		// terminal task (goals all met → done, or failed): the run is over. A
		// resume/nudge — e.g. auto-resume of the active task on restart — must NOT
		// re-plan (it would burn an LLM round and re-confirm a settled result).
		if isTerminalStatus(t.lifecycleSnapshot().Status) {
			return false
		}
		// 任务级超时收尾中:丢弃普通唤醒——worker 收尾写回、Resume 的 Notify 都不再
		// 触发常规规划轮;终局那一轮由协调器(settleTask)直接驱动,不走这里。
		if e.isSettling(t.ID) {
			return false
		}
		// 供应故障冻结：不规划、不把中断写成任务完成，现场等待恢复或人工。
		if taskSupplyFrozen(t) {
			return false
		}
		// goalless（人工直投）分支：任务已无 open 目标时 planner 不跑——跑了会重判
		// met→cancelExec 杀掉用户经主 agent 直投的意图。是否结束改由 frontier 决定：
		// 还有 open/running 意图 → 保持 running、静默等待；意图已全部跑干 → 落 done。
		// 整段纯 Go、不触发任何 LLM 调用，也不打规划轮 marker。
		if open, err := t.Store.HasOpenGoal(); err == nil && !open {
			t.drainTriggers() // 丢弃累积的 done/finding 触发，避免 goalless 长会话里无界增长
			if active, err := t.Store.HasActiveIntent(); err == nil && !active {
				// frontier 抽干且无在跑意图 → 收尾。用 Guarded 版做 CAS，避免踩到并发的
				// pause/delete/超时收尾的状态转换。
				if won, err := e.m.SetTaskStatusGuarded(t.ID, "done"); err != nil {
					log.Printf("[goalless] task %s 收尾落 done 失败: %v", t.ID, err)
				} else if won {
					e.stopOpenIntents(t)
					e.emitActivity(t, db.Activity{Worker: "system", Kind: "text",
						Summary: directIntentCompletionSummary(t.Store.GoalCountsByState(ctx))})
				}
			}
			return false // goalless 分支永不进入 planner.Plan
		}
		if !e.beginTaskOperation(t.ID) {
			return false
		}
		defer e.decInflight(t.ID)
		e.stampFirstRun(t) // 首次真正规划 → 盖 first_run_at + 算 deadline(仅带 timeout 的任务)
		e.touch(t.ID)
		emit := func(r db.Activity) { e.emitActivity(t, r) }
		ectx := e.clockCtx(e.execContextFor(ctx, t.ID), t, false) // cancellable by Pause; 带任务 deadline
		if ectx.Err() != nil || e.IsDeleting(t.ID) {
			return false
		}
		// 过了取消/删除这道最终准入才算「真的跑了」：在它之前盖章，会给一次根本没执行
		// 的尝试留下运行证据。
		e.stampRunProvenance(t)
		log.Printf("[planner] task %s 规划中…(%s 触发)", t.ID, src)
		// round marker: each Plan() is one planner round; emit a boundary so the
		// UI can separate rounds in the transcript (kind='round').
		round := e.nextPlannerRound(t.ID)
		e.emitActivity(t, db.Activity{Worker: "planner", Kind: "round",
			Summary: fmt.Sprintf("第 %d 轮规划", round)})
		// what fired this round (worker done / finding; may be several — debounce
		// coalesces a burst; empty for time/heartbeat wakes).
		triggers := t.drainTriggers()
		taskIDInt, _ := strconv.ParseInt(t.ID, 10, 64)
		var beforeWM db.GraphSignalWatermarks
		if t.Store != nil {
			if wm, werr := t.Store.GraphSignalWatermarks(); werr == nil {
				beforeWM = wm
			}
		}
		ectx = llmrec.WithAttribution(ectx, 0, "planner", int64(round))
		e.BeginLLMCall(t.ID)
		started := time.Now()
		met, reason, err := planner.Plan(ectx, taskIDInt, e.m.assets, t.Store, t.Goal, triggers, emit)
		duration := time.Since(started)
		e.EndLLMCall(t.ID)
		outcome := "ok"
		if err != nil {
			outcome = "error"
		} else if met {
			outcome = "met"
		}
		calls := llmrec.CallCount(ectx)
		switch {
		case err != nil && ectx.Err() == nil:
			log.Printf("[planner] task %s 规划出错: %v", t.ID, err)
		case met:
			log.Printf("[planner] task %s 判定目标达成: %s", t.ID, reason)
			// 所有目标达成 → 持久化任务状态为 done（前端 DTO 会优先展示该终态）。
			if err := e.m.SetTaskStatus(t.ID, "done"); err != nil {
				log.Printf("[planner] task %s 标记完成落库失败: %v", t.ID, err)
			}
			// 任务已判完成 → 立刻取消在跑的 worker 并停掉所有遗留 open 意图，
			// 避免它们继续锁热祖先链或污染已完成任务的意图状态。
			e.stopOpenIntents(t)
			e.cancelExec(t.ID, agent.AbortGoalMet)
			e.fireRetro(t.ID) // 结构化复盘:任务收官触发一次(best-effort,异步)
		default:
			log.Printf("[planner] task %s 规划完成", t.ID)
			if t.Store != nil {
				if afterWM, werr := t.Store.GraphSignalWatermarks(); werr == nil {
					if afterWM.MaxIntentID > beforeWM.MaxIntentID ||
						afterWM.MaxFactID > beforeWM.MaxFactID ||
						afterWM.MaxFindingID > beforeWM.MaxFindingID ||
						afterWM.MaxHintID > beforeWM.MaxHintID {
						zeroIntentStreak = 0
					} else {
						zeroIntentStreak++
					}
					lastWM = afterWM
				}
				if st, serr := t.Store.StalledIntentStamp(); serr == nil {
					lastStalled = st
				}
				// 若本轮 planner 通过 goal_block 将最后一个 open 目标收口为 blocked/partial/abandoned，
				// 且当前已无任何 open/running 意图，立即将任务落 done 并写入准确收口摘要，
				// 避免继续空等下一次 heartbeat（也不误报为目标全部 met）。
				if open, oerr := t.Store.HasOpenGoal(); oerr == nil && !open {
					if active, aerr := t.Store.HasActiveIntent(); aerr == nil && !active {
						if won, serr := e.m.SetTaskStatusGuarded(t.ID, "done"); serr != nil {
							log.Printf("[planner] task %s 目标收口后落 done 失败: %v", t.ID, serr)
						} else if won {
							e.stopOpenIntents(t)
							e.emitActivity(t, db.Activity{Worker: "system", Kind: "text",
								Summary: goalDispositionCompletionSummary(t.Store.GoalCountsByState(ctx))})
						}
					}
				}
			}
		}
		e.touch(t.ID)
		e.recordPlanRound(ectx, t, db.PlanRound{TaskID: t.ID, Round: int64(round), StartedAt: started,
			DurationMS: duration.Milliseconds(), TriggerSrc: src, TriggerCount: len(triggers),
			LLMCalls: calls, Outcome: outcome})
		return true
	}

	for {
		select {
		case <-ctx.Done():
			return
		case <-t.notify:
			if !waitCooldown() {
				return
			}
			if runRound("edge") { // worker 结束 / finding / kill / resume / seed 首轮
				lastPlanAt = time.Now()
			}
		case <-heartbeat.C:
			// 零成本确定性预检：仍有 worker 活跃运行、心跳窗内有新活动、无新 exhausted/blocked 意图 → 跳过本次 Planner LLM 调用，重置定时器。
			if skip, st := e.shouldSkipHeartbeatPlan(t, interval, lastStalled, time.Now()); skip {
				lastStalled = st
				log.Printf("[planner] task %s heartbeat 跳过：worker 活跃且无新阻断/耗尽意图", t.ID)
				break
			}
			// 周期兜底:死锁兜底 + 唤醒去监督飞行中的 worker(steer/kill) + 周期复查。
			if runRound("heartbeat") {
				lastPlanAt = time.Now()
			}
		}
		// 每次唤醒(边沿或心跳)后重臂心跳:任意规划触发都重算这段静置计时。
		resetPlannerTimer(heartbeat, interval)
	}
}

func (e *Engine) workerLoop(ctx context.Context, t *Task, name string) {
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}
		_, worker := e.snapshotFor(t)
		if worker == nil {
			if sleepCtx(ctx, 1500*time.Millisecond) {
				return
			}
			continue
		}
		if e.IsPaused(t.ID) {
			if sleepCtx(ctx, 1000*time.Millisecond) {
				return
			}
			continue // user-paused: don't claim/execute intents
		}
		if e.IsDeleting(t.ID) {
			return
		}
		if e.isSettling(t.ID) {
			if sleepCtx(ctx, 1000*time.Millisecond) {
				return
			}
			continue // 任务超时收尾中:不再领新意图(在跑的自行收尾,协调器等其 drain)
		}
		if isTerminalStatus(e.m.TaskStatus(t.ID)) {
			if sleepCtx(ctx, 1000*time.Millisecond) {
				return
			}
			continue // 任务已终态(done/failed/timeout):停止领取遗留意图,别在完成后空跑 frontier
		}
		if taskSupplyFrozen(t) {
			if sleepCtx(ctx, 1000*time.Millisecond) {
				return
			}
			continue // 供应故障冻结：不领取、不空转派工
		}
		if !e.beginTaskOperation(t.ID) {
			return
		}
		claimed := e.runWorkerStep(ctx, t, name, worker)
		e.decInflight(t.ID)
		if !claimed && sleepCtx(ctx, 800*time.Millisecond) {
			return
		}
	}
}

// runWorkerStep claims one intent from the frontier and fully settles it via
// runIntent. Returns false when nothing was claimable. The pool worker loop is its
// only caller.
func (e *Engine) runWorkerStep(ctx context.Context, t *Task, name string, worker *agent.Worker) bool {
	intent := e.claimNext(ctx, t, name)
	if intent == nil {
		return false
	}
	log.Printf("[worker %s] task %s 领取意图 #%d", name, t.ID, intent.ID)
	return e.runIntent(ctx, t, name, worker, intent, "", "")
}

// runIntent executes and fully settles one already-claimed (state=running) intent.
// Both the pool worker loop (via runWorkerStep) and the human-message handler (via
// runDetachedIntent, a dedicated goroutine outside the worker pool) call it, so the
// execute/retry/state-write logic lives in exactly one place. A non-empty message
// is injected as this turn's input through ExecuteWithMessage; requestID keys the
// transcript marker that dedups re-injection across model_error retries. The caller
// must already hold one task-operation admission for the whole sequence so a delete
// cannot observe quiescence between the LLM return and the final DB writes.
func (e *Engine) runIntent(ctx context.Context, t *Task, name string, worker *agent.Worker, intent *db.Node, requestID, message string) bool {
	hasChatMessage := message != ""
	e.stampFirstRun(t) // 首次真正执行 → 盖 first_run_at + 算 deadline(仅带 timeout 的任务)
	e.touch(t.ID)
	emit := func(r db.Activity) { e.emitActivity(t, r) }
	ectx := e.clockCtx(e.execContextFor(ctx, t.ID), t, false) // cancellable by Pause; 带任务 deadline
	if ectx.Err() != nil || e.IsDeleting(t.ID) {
		if err := transitionIntentState(t.Store, intent.ID, "running", "open"); err != nil {
			log.Printf("[worker %s] task %s 意图 #%d 领取后回退失败: %v", name, t.ID, intent.ID, err)
		}
		return true
	}
	// 同上：过了取消/删除的最终准入才盖章，避免给没真正执行的尝试留证据。
	e.stampRunProvenance(t)
	// per-work child context so the planner's kill_work can stop just this work.
	workCtx, workCancel := context.WithCancelCause(ectx)
	workCtx = llmrec.WithAttribution(workCtx, intent.ID, name, 0)
	workCtx = guard.WithScopeKey(workCtx, fmt.Sprintf("intent:%d", intent.ID))
	e.registerWork(intent.ID, workCancel)
	// wrap the guard hooks so steer_work can inject a mid-run course-correction
	// for THIS intent (drained before the worker's next tool call).
	iid := intent.ID
	taskEmit := func(a db.Activity) {
		nid := iid
		a.NodeID, a.Worker = &nid, name
		emit(a)
	}
	label := fmt.Sprintf("%s · #%d", name, iid)
	workCtx = intercept.WithTaskContext(workCtx, t.ID, label, taskEmit)
	budgetExits := []agent.WorkerSettlementTelemetry{}
	workCtx = agent.WithWorkerSettlementObserver(workCtx, func(exit agent.WorkerSettlementTelemetry) {
		budgetExits = append(budgetExits, exit)
	})
	// nudges 有意建在 model_error 重跑循环之外:空转续跑的上限是「这条意图」的总量，
	// 重跑一轮不该把额度清零重来。
	hooks := steerHooks{
		inner:   t.Guard.Hooks(),
		drain:   func() (string, bool) { return e.drainSteer(iid) },
		pending: func() bool { return e.hasSteer(iid) },
		nudges:  &atomic.Int64{},
		limit:   e.emptyTurnNudgeLimit(),
		label:   label,
	}
	wTaskID, _ := strconv.ParseInt(t.ID, 10, 64)
	e.BeginLLMCall(t.ID)
	var reason harness.TerminalReason
	var wrote agent.WriteCounts
	var err error
	if hasChatMessage {
		reason, wrote, err = worker.ExecuteWithMessage(workCtx, name, wTaskID, e.m.assets, t.Store, intent, hooks, emit, e.m.enrich, t.NotifyFinding, requestID, message)
	} else {
		reason, wrote, err = worker.Execute(workCtx, name, wTaskID, e.m.assets, t.Store, intent, hooks, emit, e.m.enrich, t.NotifyFinding)
	}
	e.EndLLMCall(t.ID)
	if reason == harness.ReasonModelError && agent.IsGatewayWAFBlock(err) &&
		workCtx.Err() == nil && ectx.Err() == nil && !e.IsPaused(t.ID) && !e.isSettling(t.ID) && t.Store != nil {
		if scrubbed, scrubErr := worker.SanitizeSessionForWAF(t.Store.ID(), intent.ID); scrubErr != nil {
			log.Printf("[worker %s] task %s 意图 #%d 网关 WAF 脱敏失败: %v", name, t.ID, intent.ID, scrubErr)
		} else if scrubbed {
			log.Printf("[worker %s] task %s 意图 #%d 命中上游网关 WAF 403，已脱敏尾部敏感载荷并自愈续跑 1 次", name, t.ID, intent.ID)
			e.BeginLLMCall(t.ID)
			var attemptWrites agent.WriteCounts
			if hasChatMessage {
				reason, attemptWrites, err = worker.ExecuteWithMessage(workCtx, name, wTaskID, e.m.assets, t.Store, intent, hooks, emit, e.m.enrich, t.NotifyFinding, requestID, message)
			} else {
				reason, attemptWrites, err = worker.Execute(workCtx, name, wTaskID, e.m.assets, t.Store, intent, hooks, emit, e.m.enrich, t.NotifyFinding)
			}
			wrote = wrote.Add(attemptWrites)
			e.EndLLMCall(t.ID)
		}
	}
	// model_error 收场 → 额外重跑几次（退避后再试）。仅在意图仍属本 work、任务
	// 未暂停/未终止/未取消【且未进入收尾】时重试；否则让位给对应分支处理(收尾期不
	// 再重试,避免退避挤占其他 worker 的优雅收尾窗口)。
	maxRetries, retryBackoff := e.modelErrorRetryPolicy()
	for attempt := 1; attempt <= maxRetries &&
		retryableWorkerModelError(reason, err) &&
		workCtx.Err() == nil && ectx.Err() == nil && !e.IsPaused(t.ID) && !e.isSettling(t.ID); attempt++ {
		log.Printf("[worker %s] task %s 意图 #%d model_error 收场，%v 后重试 (%d/%d)",
			name, t.ID, intent.ID, retryBackoff, attempt, maxRetries)
		if sleepCtx(workCtx, retryBackoff) {
			break // 退避期间被取消（终止/暂停）→ 交给下方分支处理
		}
		e.BeginLLMCall(t.ID)
		var attemptWrites agent.WriteCounts
		if hasChatMessage {
			reason, attemptWrites, err = worker.ExecuteWithMessage(workCtx, name, wTaskID, e.m.assets, t.Store, intent, hooks, emit, e.m.enrich, t.NotifyFinding, requestID, message)
		} else {
			reason, attemptWrites, err = worker.Execute(workCtx, name, wTaskID, e.m.assets, t.Store, intent, hooks, emit, e.m.enrich, t.NotifyFinding)
		}
		wrote = wrote.Add(attemptWrites)
		e.EndLLMCall(t.ID)
	}
	// Capture kill state before detachWork cancels workCtx. kill = this work's
	// ctx was cancelled (planner kill_work) while the TASK ctx kept running; a
	// pause cancels the task ctx (ectx) instead. Checking workCtx.Err() AFTER
	// unregister would always be true (unregister cancels it) → every completed
	// work would be wrongly marked stopped.
	workCause := context.Cause(workCtx)
	killed := workCtx.Err() != nil && ectx.Err() == nil
	action, completeWork, plannerCtx := e.detachWorkAttributed(intent.ID)
	// A caller may stop waiting and release its in-memory reservation before the
	// agent honors cancellation. The named context cause remains authoritative and
	// still settles the stopped run into a recoverable state.
	if action == "" {
		switch {
		case errors.Is(workCause, agent.AbortWorkPausedByUser), errors.Is(workCause, agent.AbortOperatorHandoff):
			action = "pause"
		case errors.Is(workCause, agent.AbortWorkCancelledByUser):
			action = "cancel"
		}
	}
	var controlErr error
	defer func() { completeWork(controlErr) }()
	runID := rand.Text()
	outcome, outcomeReason := workerTerminationOutcome(reason, err, wrote, workCause)
	defer func() {
		if controlErr != nil {
			outcome, outcomeReason = "persistence_failed", "intent_state_write"
			if e.m != nil && e.m.pg != nil && t.Store != nil {
				e.m.pg.Health().RecordWriteFailure(t.Store.ID(), "intent_state_write: "+controlErr.Error())
			}
		} else if wrote.Failures > 0 && e.m != nil && e.m.pg != nil && t.Store != nil {
			e.m.pg.Health().RecordWriteFailure(t.Store.ID(), fmt.Sprintf("evidence_write: %d failures", wrote.Failures))
		}
		detail := struct {
			TaskID      string                            `json:"task_id"`
			IntentID    int64                             `json:"intent_id"`
			RunID       string                            `json:"run_id"`
			Class       string                            `json:"outcome_class"`
			Reason      string                            `json:"reason"`
			Writes      agent.WriteCounts                 `json:"evidence_counts"`
			BudgetExits []agent.WorkerSettlementTelemetry `json:"budget_exits"`
		}{
			TaskID: t.ID, IntentID: intent.ID, RunID: runID,
			Class: outcome, Reason: outcomeReason, Writes: wrote, BudgetExits: budgetExits,
		}
		data, _ := json.Marshal(detail)
		taskEmit(db.Activity{Kind: "termination", Summary: outcome, Metadata: data, IsError: outcome == "persistence_failed"})
	}()
	if action == "pause" {
		controlErr = transitionIntentState(t.Store, intent.ID, "running", "paused")
		if controlErr != nil {
			log.Printf("[worker %s] task %s 意图 #%d 暂停状态落库失败: %v", name, t.ID, intent.ID, controlErr)
			return true
		}
		log.Printf("[worker %s] task %s 意图 #%d 已暂停", name, t.ID, intent.ID)
		e.touch(t.ID)
		return true
	}
	if action == "cancel" {
		// Park the stopped run in paused before handing cleanup to the API. If the
		// request disconnects after cancellation, the intent remains recoverable and
		// a later cancel can finish cleanup instead of leaving a phantom running row.
		controlErr = transitionIntentState(t.Store, intent.ID, "running", "paused")
		if controlErr != nil {
			log.Printf("[worker %s] task %s 意图 #%d 取消栅栏落库失败: %v", name, t.ID, intent.ID, controlErr)
			return true
		}
		log.Printf("[worker %s] task %s 意图 #%d 已停止，等待取消清理", name, t.ID, intent.ID)
		e.touch(t.ID)
		return true
	}
	// if a pause cancelled this run mid-flight, return the intent to the frontier
	// so it is re-claimed on resume — the worker will resume the prior LLM
	// conversation from its transcript instead of restarting from scratch.
	if ectx.Err() != nil && taskExecutionPaused(context.Cause(ectx)) {
		if controlErr = transitionIntentState(t.Store, intent.ID, "running", "open"); controlErr != nil {
			log.Printf("[worker %s] task %s 意图 #%d 任务暂停回退失败: %v", name, t.ID, intent.ID, controlErr)
		}
		return true
	}
	// 任务超时收尾的硬兜底 cancel(非 pause、非 kill)取消了本 run → 归为 exhausted(已收尾),
	// 不要误标 blocked。此时 worker 通常已在 settlement 阶段把结果写回。
	if ectx.Err() != nil && e.isSettling(t.ID) {
		if wrote.Failures == 0 {
			outcome, outcomeReason = "budget_exhausted", "task_timeout"
		}
		if controlErr = transitionIntentState(t.Store, intent.ID, "running", "exhausted"); controlErr != nil {
			log.Printf("[worker %s] task %s 意图 #%d 超时收尾状态落库失败: %v", name, t.ID, intent.ID, controlErr)
		} else {
			_ = t.Store.SetIntentExhaustedReason(intent.ID, "task_settling")
		}
		log.Printf("[worker %s] task %s 意图 #%d 因任务超时收尾结束(exhausted)，写回 %s", name, t.ID, intent.ID, wrote)
		e.touch(t.ID)
		return true
	}
	// 任务已判完成(done via 常规路径)→ 上面 cancelExec 取消了本 run。意图结果已无意义,
	// 标 stopped(不是 blocked),别污染已完成任务的意图状态。
	if ectx.Err() != nil && isTerminalStatus(e.m.TaskStatus(t.ID)) {
		if controlErr = transitionIntentState(t.Store, intent.ID, "running", "stopped"); controlErr != nil {
			log.Printf("[worker %s] task %s 意图 #%d 终态停止落库失败: %v", name, t.ID, intent.ID, controlErr)
		}
		log.Printf("[worker %s] task %s 意图 #%d 因任务已完成而取消(stopped)", name, t.ID, intent.ID)
		e.touch(t.ID)
		return true
	}
	// killed by the planner: mark stopped (don't write back results, don't auto-reclaim).
	if killed {
		if controlErr = transitionIntentState(t.Store, intent.ID, "running", "stopped"); controlErr != nil {
			log.Printf("[worker %s] task %s 意图 #%d planner 停止落库失败: %v", name, t.ID, intent.ID, controlErr)
		} else {
			llmrec.RecordIntentCancelled(plannerCtx)
		}
		log.Printf("[worker %s] task %s 意图 #%d 被终止(stopped)", name, t.ID, intent.ID)
		e.touch(t.ID)
		t.Notify()
		return true
	}
	if err != nil {
		log.Printf("[worker %s] intent %d: %v", name, intent.ID, err)
	}
	// 供应故障（403/402/额度耗尽/轮询链耗尽）≠ 目标失败，也 ≠ 任务完成。
	// 若故障转移链已切到健康备用 profile（failoverReady），仅将意图回场 open 交给
	// 备用 profile 继续跑，不冻结整个任务；否则现场冻结等待恢复或人工。
	settle := agent.SettleWorkerRun(reason, err)
	if settle.SupplyFailure {
		if controlErr = transitionIntentState(t.Store, intent.ID, "running", settle.IntentState); controlErr != nil {
			log.Printf("[worker %s] task %s 意图 #%d 供应故障回场失败: %v", name, t.ID, intent.ID, controlErr)
		}
		if isTaskLLMFailoverReady(err) {
			log.Printf("[worker %s] task %s 意图 #%d 供应故障后已切换至备用 profile，意图回场为 %s，不冻结现场；写回 %s", name, t.ID, intent.ID, settle.IntentState, wrote)
		} else if settle.FreezeScene && applySupplyHoldAt(t, taskLLMErrorRevision(err)) {
			e.emitActivity(t, db.Activity{Worker: "system", Kind: "text", IsError: true,
				Summary: agent.SupplyFreezeSummary(), Detail: fmt.Sprintf("%s: %v", settle.Signal, err)})
			log.Printf("[worker %s] task %s 意图 #%d 供应故障，现场冻结（%s），不记目标失败、不标 blocked/done；写回 %s", name, t.ID, intent.ID, settle.Signal, wrote)
		}
		e.touch(t.ID)
		return true
	}
	// 收尾阶段遇到上游 LLM 瞬时故障（非真正耗尽）：将意图回场为 open，保留已写回的
	// partial_progress 与 transcript，供上游恢复后续跑，避免以 0 写入永久标 exhausted。
	if agent.IsSettlementTransientError(err) {
		if controlErr = transitionIntentState(t.Store, intent.ID, "running", "open"); controlErr != nil {
			log.Printf("[worker %s] task %s 意图 #%d 收尾瞬时故障回场 open 失败: %v", name, t.ID, intent.ID, controlErr)
		} else {
			log.Printf("[worker %s] task %s 意图 #%d 收尾阶段遇瞬时 LLM 故障，回场 open 等待续跑（已写回 %s）", name, t.ID, intent.ID, wrote)
		}
		e.touch(t.ID)
		return true
	}
	// terminal分流：撞步数上限 / 墙钟安全上限 → exhausted
	//（规划者据此知道这个方向试过但到达预算上限，而非当成已覆盖永久跳过或目标失败）；
	// 出错→blocked；正常→done。
	state := agent.IntentStateAfterRun(reason, err)
	exhaustReason := ""
	switch {
	case reason == harness.ReasonMaxTurns && state == "exhausted":
		log.Printf("[worker %s] intent %d 撞步数上限(exhausted)，本次写回 %s", name, intent.ID, wrote)
		exhaustReason = "max_turns"
	case (reason == harness.ReasonTimeout || state == "exhausted"):
		log.Printf("[worker %s] intent %d 运行超时(exhausted，墙钟安全上限)，收尾后写回 %s", name, intent.ID, wrote)
		if state == "exhausted" {
			exhaustReason = "timeout"
		}
	}
	if state == "blocked" && isTaskLLMChainExhausted(err) {
		controlErr = t.Store.SetIntentBlockedReason(intent.ID, db.IntentBlockedLLMQuota)
	} else if state == "blocked" && agent.IsGatewayWAFBlock(err) {
		controlErr = t.Store.SetIntentBlockedReason(intent.ID, db.IntentBlockedGatewayWAF)
	} else {
		controlErr = transitionIntentState(t.Store, intent.ID, "running", state)
		if controlErr == nil && exhaustReason != "" {
			_ = t.Store.SetIntentExhaustedReason(intent.ID, exhaustReason)
		}
	}
	if controlErr != nil {
		log.Printf("[worker %s] task %s 意图 #%d outcome=persistence_failed 终态 %s 落库失败: %v", name, t.ID, intent.ID, state, controlErr)
	} else {
		log.Printf("[worker %s] task %s 意图 #%d 结束: %s (写回 %s)", name, t.ID, intent.ID, state, wrote)
	}
	e.touch(t.ID)
	t.NotifyDone(intent.ID) // results changed the graph -> wake the planner (with the just-finished intent id)
	e.notifyCampaignFromWorker(t, state)
	return true
}

func workerTerminationOutcome(reason harness.TerminalReason, runErr error, wrote agent.WriteCounts, cause error) (string, string) {
	switch {
	case errors.Is(runErr, agent.ErrPollLoopDetected) || errors.Is(cause, agent.ErrPollLoopDetected):
		return "policy_blocked", "poll_loop_detected"
	case errors.Is(runErr, context.Canceled) || cause != nil && !errors.Is(cause, context.DeadlineExceeded):
		return "cancelled", "context_cancelled"
	case wrote.Failures > 0:
		return "persistence_failed", "evidence_write"
	case agent.IsSettlementTransientError(runErr):
		return "settlement_transient", "settlement_llm_outage"
	case reason == harness.ReasonMaxTurns || reason == harness.ReasonTimeout:
		return "budget_exhausted", string(reason)
	case reason == harness.ReasonStopHookPrevented || reason == harness.ReasonHookStopped:
		return "policy_blocked", string(reason)
	case runErr == nil && reason == harness.ReasonCompleted:
		return "executed", string(reason)
	case agent.IsCallTimeout(runErr):
		return "llm_timeout", "call_timeout"
	case agent.IsGatewayWAFBlock(runErr):
		return "unknown", db.IntentBlockedGatewayWAF
	case agent.IsSupplyFailure(runErr):
		if class, ok := agent.ClassifySupplyFailure(runErr); ok {
			return "supply_failure", class.Signal
		}
		return "supply_failure", "supply_failure"
	default:
		return "unknown", string(reason)
	}
}

// runDetachedIntent runs one paused intent OUTSIDE the worker pool in its own
// goroutine — the human-message path. It transitions the intent paused->running
// itself (never through 'open'), so the pool, which only claims 'open', can never
// race it; the "at most one run per intent" invariant still holds because winning
// the CAS is the sole entry and work[intentID] was cleared when the pause settled.
// Because it does not compete for a frontier slot, a user message continues the
// worker immediately even when all pool slots are busy (mirroring how the
// main-agent chat handler starts its run directly). The spawned goroutine owns one
// task-operation admission for the whole run and roots its context at ctx (pass the
// server root, never the HTTP request, so a disconnect cannot strand the run while
// task pause/delete/shutdown still stops it). Returns an error if the run could not
// be started; the intent is left untouched in that case.
func (e *Engine) runDetachedIntent(ctx context.Context, t *Task, intentID int64, requestID, message, agentMessage string) error {
	if !e.beginTaskOperation(t.ID) {
		return fmt.Errorf("task is being deleted")
	}
	release := true
	defer func() {
		if release {
			e.decInflight(t.ID)
		}
	}()
	_, worker := e.snapshotFor(t)
	if worker == nil {
		return fmt.Errorf("worker 尚未就绪")
	}
	node, err := t.Store.GetNode(intentID)
	if err != nil {
		return err
	}
	if node == nil || node.Kind != db.KindIntent {
		return fmt.Errorf("intent not found")
	}
	changed, err := t.Store.CompareAndSetIntentState(intentID, "paused", "running")
	if err != nil {
		return err
	}
	if !changed {
		return fmt.Errorf("%w: 意图不再是 paused 状态", db.ErrIntentStateConflict)
	}
	node.State, node.Owner = "running", "chat"
	// Record the human turn as a visible activity BEFORE the run starts, so it is
	// ordered ahead of any worker step and never appears without the run happening.
	// Keep the UI copy concise; ExecuteWithMessage writes the server-resolved
	// reference snapshot into the intent transcript as the LLM input.
	uid := intentID
	e.emitActivity(t, db.Activity{NodeID: &uid, Worker: "user", Kind: "user", Summary: message, Detail: message})
	release = false // ownership of the admission passes to the goroutine
	go func() {
		defer e.decInflight(t.ID)
		e.runIntent(ctx, t, "chat", worker, node, requestID, agentMessage)
	}()
	return nil
}

func taskExecutionPaused(cause error) bool {
	var abort *agent.AbortCause
	if !errors.As(cause, &abort) {
		return false
	}
	switch abort.Code {
	case "paused_by_user", "paused_by_orchestrator", "paused_on_reload", "paused_race_guard",
		"queued_for_admission", "llm_unavailable_queued", "task_deleted", "shutdown":
		return true
	default:
		return false
	}
}

func sleepCtx(ctx context.Context, d time.Duration) (done bool) {
	select {
	case <-ctx.Done():
		return true
	case <-time.After(d):
		return false
	}
}

func (e *Engine) claimNext(ctx context.Context, t *Task, name string) *db.Node {
	fr, err := t.Store.FrontierCtx(ctx, 20)
	if err != nil || len(fr) == 0 {
		return nil
	}
	// Prefer confirmed-reachable-undelivered next hops. Graph read errors
	// fail-soft and keep the store's original frontier order.
	var assets *db.AssetStore
	if e.m != nil {
		assets = e.m.assets
	}
	fr = agent.OrderClaimSlotsFromGraph(fr, agent.LoadSlotGraph(t.Store, assets))
	for _, in := range fr {
		if in == nil {
			continue
		}
		if ok, _ := t.Store.ClaimIntentCtx(ctx, in.ID, name); ok {
			return in
		}
	}
	return nil
}

// fireRetro triggers the task-completion retro hook at most once per task. Both the
// normal planner `met` branch and the deadline-settlement path call it, so a task
// that finishes either way produces exactly one set of pending retrospective entries.
func (e *Engine) fireRetro(taskID string) {
	if e.retroHook == nil {
		return
	}
	if _, fired := e.retroFired.LoadOrStore(taskID, true); !fired {
		e.retroHook(taskID)
	}
}

func isSupplyFailure(err error) bool {
	_, ok := agent.ClassifySupplyFailure(err)
	return ok
}
