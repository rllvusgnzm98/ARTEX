package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/harness"
)

// plannerIdleMaxNudges bounds how many times Plan() deterministically re-prompts
// a Planner that finished its turn with plain prose and zero tool calls while
// open goals remain and no open/running intents exist.
const plannerIdleMaxNudges = 1

const stalePausedMinAge = 10 * time.Minute

type plannerIdleState struct {
	OpenGoals       int
	OpenIntents     int
	RunningIntents  int
	PausedIntents   int
	PausedIntentIDs []int64
	StalePausedIDs  []int64
}

type pausedIntentInfo struct {
	ID                int64
	Summary           string
	Reason            string
	Age               time.Duration
	NewerIntents      int
	DownstreamMovedOn bool
	Stale             bool
}

func inspectPausedIntents(ts *db.ExplorationStore, now time.Time) []pausedIntentInfo {
	if ts == nil {
		return nil
	}
	intents, err := ts.ListByKind(db.KindIntent, 300)
	if err != nil || len(intents) == 0 {
		return nil
	}
	var paused []*db.Node
	pausedIDs := make([]int64, 0)
	for _, n := range intents {
		if n != nil && n.State == "paused" {
			paused = append(paused, n)
			pausedIDs = append(pausedIDs, n.ID)
		}
	}
	if len(paused) == 0 {
		return nil
	}
	hasChildIntent := map[int64]bool{}
	if edges, eErr := ts.EdgesTouching(pausedIDs); eErr == nil {
		for _, e := range edges {
			if e.Rel == db.RelDerivedFrom || e.Rel == db.RelSpawns {
				hasChildIntent[e.From] = true
			}
		}
	}
	out := make([]pausedIntentInfo, 0, len(paused))
	for _, n := range paused {
		newer := 0
		for _, other := range intents {
			if other != nil && other.ID > n.ID && other.State != "deleted" {
				newer++
			}
		}
		downstreamMovedOn := hasChildIntent[n.ID] || newer >= 2
		lastAt := n.CreatedAt
		reason := strings.TrimSpace(n.BlockedReason)
		if pick, pErr := ts.LatestWorkerOutput(n.ID); pErr == nil && pick != nil {
			if !pick.CreatedAt.IsZero() && pick.CreatedAt.After(lastAt) {
				lastAt = pick.CreatedAt
			}
			if reason == "" && strings.TrimSpace(pick.Summary) != "" {
				reason = strings.TrimSpace(pick.Summary)
			}
		}
		var age time.Duration
		if !lastAt.IsZero() && now.After(lastAt) {
			age = now.Sub(lastAt).Round(time.Second)
		}
		summary := ""
		var payload map[string]any
		if json.Unmarshal(n.Payload, &payload) == nil {
			if s, ok := payload["summary"].(string); ok {
				summary = strings.TrimSpace(s)
			}
		}
		out = append(out, pausedIntentInfo{
			ID:                n.ID,
			Summary:           clipPlainRunes(summary, 80),
			Reason:            clipPlainRunes(reason, 60),
			Age:               age,
			NewerIntents:      newer,
			DownstreamMovedOn: downstreamMovedOn,
			Stale:             age >= stalePausedMinAge || downstreamMovedOn,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func formatIntentIDList(ids []int64) string {
	if len(ids) == 0 {
		return ""
	}
	const capIDs = 6
	parts := make([]string, 0, min(len(ids), capIDs))
	for i, id := range ids {
		if i >= capIDs {
			parts = append(parts, fmt.Sprintf("等共%d条", len(ids)))
			break
		}
		parts = append(parts, fmt.Sprintf("I#%d", id))
	}
	return strings.Join(parts, "、")
}

func renderPausedIntentsSituational(ts *db.ExplorationStore, now time.Time) string {
	items := inspectPausedIntents(ts, now)
	if len(items) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("\n\n【已暂停意图（paused）核查（graph_overview 未单列；长期悬置会阻塞冷区折叠并形成孤儿意图）】：")
	const capItems = 10
	for i, it := range items {
		if i >= capItems {
			b.WriteString(fmt.Sprintf("\n- …其余 %d 条已暂停意图省略", len(items)-capItems))
			break
		}
		tags := []string{"paused"}
		if it.Age > 0 {
			tags = append(tags, fmt.Sprintf("已停滞 %s", it.Age.Round(time.Second)))
		}
		if it.NewerIntents > 0 {
			tags = append(tags, fmt.Sprintf("后续已新增 %d 条意图", it.NewerIntents))
		}
		if it.Reason != "" {
			tags = append(tags, "原因="+it.Reason)
		}
		staleMark := ""
		if it.Stale {
			staleMark = " [STALE: 下游已推进或长期未恢复，建议终止/替换]"
		}
		summary := it.Summary
		if summary == "" {
			summary = "?"
		}
		b.WriteString(fmt.Sprintf("\n- I#%d「%s」(%s)%s", it.ID, summary, strings.Join(tags, ", "), staleMark))
	}
	b.WriteString("\n处置原则：若已暂停意图（如等待人工回复的 operator-handoff）已过时、被下游绕过推进或不再需要继续，请调用 kill_work(intent_id=<id>) 将其显式终止为 stopped（如方向仍需推进则补派 add_intent 替代），不要留作 paused 孤儿。")
	return b.String()
}

func readPlannerIdleState(ctx context.Context, ts *db.ExplorationStore) (plannerIdleState, error) {
	if ts == nil {
		return plannerIdleState{}, nil
	}
	goals, err := ts.GoalCountsByState(ctx)
	if err != nil {
		return plannerIdleState{}, err
	}
	intents, err := ts.IntentCountsByState(ctx)
	if err != nil {
		return plannerIdleState{}, err
	}
	st := plannerIdleState{
		OpenGoals:      goals["open"],
		OpenIntents:    intents["open"],
		RunningIntents: intents["running"],
		PausedIntents:  intents["paused"],
	}
	if st.PausedIntents > 0 {
		for _, item := range inspectPausedIntents(ts, time.Now()) {
			st.PausedIntentIDs = append(st.PausedIntentIDs, item.ID)
			if item.Stale {
				st.StalePausedIDs = append(st.StalePausedIDs, item.ID)
			}
		}
	}
	return st, nil
}

// shouldNudgeIdlePlanner deterministically checks whether Planner ended a normal
// round with plain prose and zero tool calls while open goals remain and zero
// open/running intents exist. Valid completions (no open goals, active work in
// flight, goalMet, final timeout wrapup, tool errors/non-completed turns) return false.
func shouldNudgeIdlePlanner(st plannerIdleState, toolCalls int, reason harness.TerminalReason, finalRound, goalMet bool, runErr error) bool {
	if finalRound || goalMet || runErr != nil {
		return false
	}
	if reason != harness.ReasonCompleted {
		return false
	}
	if toolCalls > 0 {
		return false
	}
	return st.OpenGoals > 0 && st.OpenIntents == 0 && st.RunningIntents == 0
}

func plannerIdleNudgePrompt(st plannerIdleState) string {
	pausedNote := ""
	pausedAction := ""
	if st.PausedIntents > 0 {
		idsLabel := formatIntentIDList(st.StalePausedIDs)
		if idsLabel != "" {
			idsLabel = "（含长期/下游已推进的 stale 条目：" + idsLabel + "）"
		} else if allLabel := formatIntentIDList(st.PausedIntentIDs); allLabel != "" {
			idsLabel = "（" + allLabel + "）"
		}
		pausedNote = fmt.Sprintf("（另有 %d 条已暂停意图%s；若长期未恢复或下游已绕行推进，禁止继续放任孤儿悬置）", st.PausedIntents, idsLabel)
		pausedAction = "\n4. 若存在不再等待人工或已被下游替代的 stale paused 意图，立即调用 kill_work(intent_id=...) 将其终止为 stopped，并按需用 add_intent 派发替代方向；"
	}
	return fmt.Sprintf(
		"【系统确定性检查：规划空转拦截】当前任务仍有 %d 个未达成目标（open），且活跃意图数为 0（open=0, running=0）%s。你在上一回合未调用任何工具即输出纯文本结束，这会导致任务停摆。\n"+
			"请立即执行实质工具调用：\n"+
			"1. 若目标尚未达成且仍有未核验视角或后续依赖记录，必须调用 add_intent 派发至少一条面向未达成目标、且与历史意图不重复的具体探索/验证意图；\n"+
			"2. 当目标所涉预期视角均已可用并核验完成（即便目标是静态/只读面）时，调用 prove_goal 标记目标完成（禁止为结束本轮而草率标记未达成目标）；\n"+
			"3. 仅当存在真实外部阻塞或完成判定所必需的关键证据/证明材料被扣留（withheld/unavailable）而无法继续时，严禁调用 prove_goal 虚报 met，必须调用 goal_block 收口为 blocked 或 partial 并写清非空 unresolved_blockers；%s\n"+
			"禁止再次仅输出纯文本空转。",
		st.OpenGoals, pausedNote, pausedAction,
	)
}
