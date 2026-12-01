package agent

import (
	"strings"
	"testing"
)

// TestWorkerEntrySeedSurfacesTaskHypothesis checks that a hypothesis the planner
// opened (anchored to the task origin fact, the real production path) and one
// anchored to the entered intent both reach the entry seed with their falsifier
// and cheapest next test, and that both render into the worker launch prompt.
func TestWorkerEntrySeedSurfacesTaskHypothesis(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { d.Close() })
	task, err := d.CreateTask("hypothesis preseed fixture", "surface falsifier/next-test", nil, 0, 0)
	if err != nil {
		t.Fatalf("CreateTask: %v", err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })

	assets := d.Assets()
	es := d.Exploration(task.ExplorationID)

	originID, err := es.OriginFactID()
	if err != nil || originID <= 0 {
		t.Fatalf("OriginFactID: id=%d err=%v", originID, err)
	}

	intentID, err := es.AddIntent(map[string]any{"summary": "验证登录接口是否可绕过"}, 5, nil, "planner")
	if err != nil {
		t.Fatalf("AddIntent: %v", err)
	}
	intent, err := es.GetNode(intentID)
	if err != nil || intent == nil {
		t.Fatalf("GetNode intent: %v", err)
	}

	// Planner-opened hypothesis: owner is the task origin fact, not the intent.
	const taskFalsifier = "正确凭据下也返回 401 则证伪"
	const taskNextTest = "用已知测试账号发一次登录请求看响应码"
	if _, err := assets.CreateHypothesis(task.ID, "登录接口可被凭据爆破绕过", taskFalsifier, taskNextTest, "拿到一个有效会话", 0, &originID); err != nil {
		t.Fatalf("CreateHypothesis (task-level): %v", err)
	}
	// Intent-owned hypothesis also surfaces on that intent's entry.
	const intentFalsifier = "本意图专属证伪器"
	const intentNextTest = "本意图专属下一测"
	if _, err := assets.CreateHypothesis(task.ID, "本意图专属假设", intentFalsifier, intentNextTest, "yield", 0, &intentID); err != nil {
		t.Fatalf("CreateHypothesis (intent-owned): %v", err)
	}

	seed := LoadWorkerEntrySeed(es, assets, intent)
	if len(seed.Writes) != 0 {
		t.Fatalf("进场预塞必须只读, writes=%v", seed.Writes)
	}
	gotTask, gotIntent := false, false
	for _, h := range seed.Hypotheses {
		if h.Falsifier == taskFalsifier && h.CheapestNextTest == taskNextTest {
			gotTask = true
		}
		if h.Falsifier == intentFalsifier && h.CheapestNextTest == intentNextTest {
			gotIntent = true
		}
	}
	if !gotTask {
		t.Fatalf("planner 开的任务级假设应进入 seed.Hypotheses, 得到 %+v", seed.Hypotheses)
	}
	if !gotIntent {
		t.Fatalf("本意图持有的假设应进入 seed.Hypotheses, 得到 %+v", seed.Hypotheses)
	}
	prompt := RenderWorkerEntrySeed(seed)
	for _, want := range []string{taskFalsifier, taskNextTest, intentFalsifier, intentNextTest} {
		if !strings.Contains(prompt, want) {
			t.Fatalf("RenderWorkerEntrySeed 应包含 %q:\n%s", want, prompt)
		}
	}
}

// TestWorkerEntrySeedSkipsHypothesisOwnedByOtherIntent checks that a hypothesis
// owned by a different intent (not the entered one, not the task root) is not
// surfaced when entering this intent.
func TestWorkerEntrySeedSkipsHypothesisOwnedByOtherIntent(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { d.Close() })
	task, err := d.CreateTask("hypothesis preseed negative", "other intent", nil, 0, 0)
	if err != nil {
		t.Fatalf("CreateTask: %v", err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })

	assets := d.Assets()
	es := d.Exploration(task.ExplorationID)

	enteredID, err := es.AddIntent(map[string]any{"summary": "进入的意图"}, 5, nil, "planner")
	if err != nil {
		t.Fatalf("AddIntent entered: %v", err)
	}
	otherID, err := es.AddIntent(map[string]any{"summary": "另一个意图"}, 5, nil, "planner")
	if err != nil {
		t.Fatalf("AddIntent other: %v", err)
	}
	entered, err := es.GetNode(enteredID)
	if err != nil || entered == nil {
		t.Fatalf("GetNode entered: %v", err)
	}

	const otherFalsifier = "不相关意图的证伪器"
	if _, err := assets.CreateHypothesis(task.ID, "属于另一个意图的假设", otherFalsifier, "不相关下一测", "yield", 0, &otherID); err != nil {
		t.Fatalf("CreateHypothesis: %v", err)
	}

	seed := LoadWorkerEntrySeed(es, assets, entered)
	for _, h := range seed.Hypotheses {
		if h.Falsifier == otherFalsifier {
			t.Fatalf("不应预塞属于其他意图的假设: %+v", seed.Hypotheses)
		}
	}
	if strings.Contains(RenderWorkerEntrySeed(seed), otherFalsifier) {
		t.Fatalf("RenderWorkerEntrySeed 不应包含其他意图的证伪器")
	}
}
