package agent

import (
	"context"
	"fmt"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/harness"
)

// plannerIdleMaxNudges bounds how many times Plan() deterministically re-prompts
// a Planner that finished its turn with plain prose and zero tool calls while
// open goals remain and no open/running intents exist.
const plannerIdleMaxNudges = 1

type plannerIdleState struct {
	OpenGoals      int
	OpenIntents    int
	RunningIntents int
	PausedIntents  int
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
	return plannerIdleState{
		OpenGoals:      goals["open"],
		OpenIntents:    intents["open"],
		RunningIntents: intents["running"],
		PausedIntents:  intents["paused"],
	}, nil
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
	if st.PausedIntents > 0 {
		pausedNote = fmt.Sprintf("（另有 %d 条已暂停意图；如在等待人工介入，可先核查状态或派发互不重复的独立方向）", st.PausedIntents)
	}
	return fmt.Sprintf(
		"【系统确定性检查：规划空转拦截】当前任务仍有 %d 个未达成目标（open），且活跃意图数为 0（open=0, running=0）%s。你在上一回合未调用任何工具即输出纯文本结束，这会导致任务停摆。\n"+
			"请立即执行实质工具调用：\n"+
			"1. 若目标尚未达成且仍有未核验视角或后续依赖记录，必须调用 add_intent 派发至少一条面向未达成目标、且与历史意图不重复的具体探索/验证意图；\n"+
			"2. 当目标所涉预期视角均已可用并核验完成（即便目标是静态/只读面）时，调用 prove_goal 标记目标完成（禁止为结束本轮而草率标记未达成目标）；\n"+
			"3. 仅当存在真实外部阻塞或完成判定所必需的关键证据/证明材料被扣留（withheld/unavailable）而无法继续时，严禁调用 prove_goal 虚报 met，必须调用 goal_block 收口为 blocked 或 partial 并写清非空 unresolved_blockers；\n"+
			"禁止再次仅输出纯文本空转。",
		st.OpenGoals, pausedNote,
	)
}
