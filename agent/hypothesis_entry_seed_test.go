package agent

import (
	"strings"
	"testing"
)

// TestWorkerEntrySeedSurfacesOwnedHypothesis checks that a hypothesis owned by
// the claimed intent reaches the entry seed with its falsifier and cheapest
// next test, and that both render into the worker launch prompt.
func TestWorkerEntrySeedSurfacesOwnedHypothesis(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { d.Close() })
	task, err := d.CreateTask("hypothesis preseed fixture", "surface falsifier/next-test", nil, 0, 0)
	if err != nil {
		t.Fatalf("CreateTask: %v", err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })

	assets := d.Assets()
	es := d.Exploration(task.ExplorationID)

	intentID, err := es.AddIntent(map[string]any{"summary": "验证登录接口是否可绕过"}, 5, nil, "planner")
	if err != nil {
		t.Fatalf("AddIntent: %v", err)
	}
	intent, err := es.GetNode(intentID)
	if err != nil || intent == nil {
		t.Fatalf("GetNode intent: %v", err)
	}

	const falsifier = "正确凭据下也返回 401 则证伪"
	const nextTest = "用已知测试账号发一次登录请求看响应码"
	if _, err := assets.CreateHypothesis(task.ID, "登录接口可被凭据爆破绕过", falsifier, nextTest, "拿到一个有效会话", 0, &intentID); err != nil {
		t.Fatalf("CreateHypothesis: %v", err)
	}

	seed := LoadWorkerEntrySeed(es, assets, intent)
	if len(seed.Writes) != 0 {
		t.Fatalf("进场预塞必须只读, writes=%v", seed.Writes)
	}
	found := false
	for _, h := range seed.Hypotheses {
		if h.Falsifier == falsifier && h.CheapestNextTest == nextTest {
			found = true
		}
	}
	if !found {
		t.Fatalf("本意图持有的假设应进入 seed.Hypotheses, 得到 %+v", seed.Hypotheses)
	}
	prompt := RenderWorkerEntrySeed(seed)
	if !strings.Contains(prompt, falsifier) {
		t.Fatalf("RenderWorkerEntrySeed 应包含证伪器:\n%s", prompt)
	}
	if !strings.Contains(prompt, nextTest) {
		t.Fatalf("RenderWorkerEntrySeed 应包含下一测:\n%s", prompt)
	}
}

// TestWorkerEntrySeedSkipsHypothesisOwnedByOtherIntent checks that a hypothesis
// owned by a different intent is not surfaced when entering this one.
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
