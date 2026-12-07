package agent

import (
	"context"
	"encoding/json"
	"errors"
	"iter"
	"strings"
	"sync"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/llm"
)

func TestShouldNudgeIdlePlannerMatrix(t *testing.T) {
	cases := []struct {
		name       string
		st         plannerIdleState
		toolCalls  int
		reason     harness.TerminalReason
		finalRound bool
		goalMet    bool
		runErr     error
		want       bool
	}{
		{
			name:   "idle prose with open goal and zero active intents",
			st:     plannerIdleState{OpenGoals: 1, OpenIntents: 0, RunningIntents: 0},
			reason: harness.ReasonCompleted,
			want:   true,
		},
		{
			name:   "idle prose with open goal and only paused intent still nudges",
			st:     plannerIdleState{OpenGoals: 1, OpenIntents: 0, RunningIntents: 0, PausedIntents: 1},
			reason: harness.ReasonCompleted,
			want:   true,
		},
		{
			name:   "open intent exists: valid wait",
			st:     plannerIdleState{OpenGoals: 1, OpenIntents: 1, RunningIntents: 0},
			reason: harness.ReasonCompleted,
			want:   false,
		},
		{
			name:   "running intent exists: valid wait",
			st:     plannerIdleState{OpenGoals: 1, OpenIntents: 0, RunningIntents: 1},
			reason: harness.ReasonCompleted,
			want:   false,
		},
		{
			name:   "no open goals: goalless or completed task",
			st:     plannerIdleState{OpenGoals: 0, OpenIntents: 0, RunningIntents: 0},
			reason: harness.ReasonCompleted,
			want:   false,
		},
		{
			name:      "tool calls were made",
			st:        plannerIdleState{OpenGoals: 1, OpenIntents: 0, RunningIntents: 0},
			toolCalls: 1,
			reason:    harness.ReasonCompleted,
			want:      false,
		},
		{
			name:    "goal already met",
			st:      plannerIdleState{OpenGoals: 1, OpenIntents: 0, RunningIntents: 0},
			reason:  harness.ReasonCompleted,
			goalMet: true,
			want:    false,
		},
		{
			name:       "task timeout final round",
			st:         plannerIdleState{OpenGoals: 1, OpenIntents: 0, RunningIntents: 0},
			reason:     harness.ReasonCompleted,
			finalRound: true,
			want:       false,
		},
		{
			name:   "non-completed terminal reason (max turns)",
			st:     plannerIdleState{OpenGoals: 1, OpenIntents: 0, RunningIntents: 0},
			reason: harness.ReasonMaxTurns,
			want:   false,
		},
		{
			name:   "provider error",
			st:     plannerIdleState{OpenGoals: 1, OpenIntents: 0, RunningIntents: 0},
			reason: harness.ReasonCompleted,
			runErr: errors.New("provider failure"),
			want:   false,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := shouldNudgeIdlePlanner(tc.st, tc.toolCalls, tc.reason, tc.finalRound, tc.goalMet, tc.runErr)
			if got != tc.want {
				t.Fatalf("shouldNudgeIdlePlanner = %v, want %v", got, tc.want)
			}
		})
	}
}

type scriptedPlannerProvider struct {
	mu      sync.Mutex
	replies []func(req llm.CompletionRequest) (llm.Message, string, error)
	calls   int
	inputs  []string
}

func (p *scriptedPlannerProvider) Complete(_ context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	p.mu.Lock()
	idx := p.calls
	p.calls++
	if len(req.Messages) > 0 {
		last := req.Messages[len(req.Messages)-1]
		var sb strings.Builder
		for _, blk := range last.Content {
			if blk.Text != "" {
				sb.WriteString(blk.Text)
			}
		}
		p.inputs = append(p.inputs, sb.String())
	}
	var fn func(llm.CompletionRequest) (llm.Message, string, error)
	if idx < len(p.replies) {
		fn = p.replies[idx]
	}
	p.mu.Unlock()
	if fn == nil {
		return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("done")}}, "end_turn", llm.Usage{}, nil
	}
	msg, stop, err := fn(req)
	return msg, stop, llm.Usage{}, err
}

func (p *scriptedPlannerProvider) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		msg, stop, usage, err := p.Complete(ctx, req)
		if err != nil {
			yield(llm.StreamEvent{}, err)
			return
		}
		if !yield(llm.StreamEvent{Type: llm.SEMessageStart, Usage: usage}, nil) {
			return
		}
		for _, blk := range msg.Content {
			switch blk.Type {
			case llm.BlockText:
				if !yield(llm.StreamEvent{Type: llm.SETextDelta, Text: blk.Text}, nil) {
					return
				}
			case llm.BlockToolUse:
				if !yield(llm.StreamEvent{Type: llm.SEToolUseStart, ToolID: blk.ID, ToolName: blk.Name}, nil) {
					return
				}
				if !yield(llm.StreamEvent{Type: llm.SEToolInputJSON, Text: string(blk.Input)}, nil) {
					return
				}
			}
		}
		if !yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: stop}, nil) {
			return
		}
		yield(llm.StreamEvent{Type: llm.SEMessageStop}, nil)
	}
}

func TestPlannerAntiIdleTextGateNudgesAndDispatchesIntent(t *testing.T) {
	_, ts := retentionStore(t)
	if _, err := ts.AddGoal(map[string]any{"text": "Verify auth bypass on https://target.example"}, "seed"); err != nil {
		t.Fatal(err)
	}

	prov := &scriptedPlannerProvider{
		replies: []func(llm.CompletionRequest) (llm.Message, string, error){
			// Call 1: idle plain prose with zero tool calls -> must trigger gate!
			func(llm.CompletionRequest) (llm.Message, string, error) {
				return llm.Message{
					Role:    llm.RoleAssistant,
					Content: []llm.ContentBlock{llm.TextBlock("当前没有明显思路，先观察一下。")},
				}, "end_turn", nil
			},
			// Call 2 (after nudge): Planner invokes add_intent!
			func(llm.CompletionRequest) (llm.Message, string, error) {
				return llm.Message{
					Role: llm.RoleAssistant,
					Content: []llm.ContentBlock{
						{Type: llm.BlockToolUse, ID: "tu-1", Name: "add_intent", Input: json.RawMessage(`{"intents":[{"summary":"测试 https://target.example/api/profile 的越权访问"}]}`)},
					},
				}, "tool_use", nil
			},
			// Call 3: finish turn after tool result.
			func(llm.CompletionRequest) (llm.Message, string, error) {
				return llm.Message{
					Role:    llm.RoleAssistant,
					Content: []llm.ContentBlock{llm.TextBlock("已补派探测意图。")},
				}, "end_turn", nil
			},
		},
	}

	p := NewPlanner(prov, "test-model", t.TempDir(), nil, 128000, 6)
	p.SetNonStreaming(func() bool { return true })
	var acts []db.Activity
	met, _, err := p.Plan(t.Context(), 1, nil, ts, "Verify auth bypass", nil, func(a db.Activity) {
		acts = append(acts, a)
	})
	if err != nil {
		t.Fatalf("Plan error: %v", err)
	}
	if met {
		t.Fatal("expected met=false after dispatching intent")
	}
	if prov.calls != 3 {
		t.Fatalf("provider calls = %d, want 3 (idle + nudge tool call + final)", prov.calls)
	}
	openIntents, err := ts.CountOpenIntents()
	if err != nil || openIntents != 1 {
		t.Fatalf("openIntents = (%d, %v), want 1", openIntents, err)
	}
	foundGateAct := false
	for _, a := range acts {
		if strings.Contains(a.Summary, "规划空转拦截") {
			foundGateAct = true
			break
		}
	}
	if !foundGateAct {
		t.Fatalf("expected anti-idle gate activity, got %+v", acts)
	}
}

func TestPlannerAntiIdleTextGateBoundedAndPreservesValidCompletions(t *testing.T) {
	t.Run("bounded to one nudge on repeated idle prose", func(t *testing.T) {
		_, ts := retentionStore(t)
		if _, err := ts.AddGoal(map[string]any{"text": "Open goal"}, "seed"); err != nil {
			t.Fatal(err)
		}
		prov := &scriptedPlannerProvider{
			replies: []func(llm.CompletionRequest) (llm.Message, string, error){
				func(llm.CompletionRequest) (llm.Message, string, error) {
					return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("stubborn idle 1")}}, "end_turn", nil
				},
				func(llm.CompletionRequest) (llm.Message, string, error) {
					return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("stubborn idle 2")}}, "end_turn", nil
				},
			},
		}
		p := NewPlanner(prov, "test-model", t.TempDir(), nil, 128000, 6)
		p.SetNonStreaming(func() bool { return true })
		if _, _, err := p.Plan(t.Context(), 1, nil, ts, "Open goal", nil, nil); err != nil {
			t.Fatal(err)
		}
		if prov.calls != 2 {
			t.Fatalf("calls = %d, want 2 (1 initial + 1 bounded nudge)", prov.calls)
		}
	})

	t.Run("skips nudge when open intent already exists", func(t *testing.T) {
		_, ts := retentionStore(t)
		if _, err := ts.AddGoal(map[string]any{"text": "Open goal"}, "seed"); err != nil {
			t.Fatal(err)
		}
		if _, err := ts.AddIntent(map[string]any{"summary": "in-flight step"}, 0, nil, "planner"); err != nil {
			t.Fatal(err)
		}
		prov := &scriptedPlannerProvider{
			replies: []func(llm.CompletionRequest) (llm.Message, string, error){
				func(llm.CompletionRequest) (llm.Message, string, error) {
					return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("waiting on queued worker")}}, "end_turn", nil
				},
			},
		}
		p := NewPlanner(prov, "test-model", t.TempDir(), nil, 128000, 6)
		p.SetNonStreaming(func() bool { return true })
		if _, _, err := p.Plan(t.Context(), 1, nil, ts, "Open goal", nil, nil); err != nil {
			t.Fatal(err)
		}
		if prov.calls != 1 {
			t.Fatalf("calls = %d, want 1 (no nudge when active intent exists)", prov.calls)
		}
	})

	t.Run("skips nudge when prove_goal completes all goals", func(t *testing.T) {
		_, ts := retentionStore(t)
		gid, err := ts.AddGoal(map[string]any{"text": "Complete me"}, "seed")
		if err != nil {
			t.Fatal(err)
		}
		fid, err := ts.AddFactCtx(t.Context(), map[string]any{"summary": "verified proof", "evidence": "200 OK", "confidence": "observed"}, "worker", nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		prov := &scriptedPlannerProvider{
			replies: []func(llm.CompletionRequest) (llm.Message, string, error){
				func(llm.CompletionRequest) (llm.Message, string, error) {
					raw, _ := json.Marshal(map[string]any{
						"goal_id":     gid,
						"evidence_id": fid,
						"reason":      "verified with evidence",
					})
					return llm.Message{
						Role:    llm.RoleAssistant,
						Content: []llm.ContentBlock{{Type: llm.BlockToolUse, ID: "tu-prove", Name: "prove_goal", Input: raw}},
					}, "tool_use", nil
				},
				func(llm.CompletionRequest) (llm.Message, string, error) {
					return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("目标已全部达成。")}}, "end_turn", nil
				},
			},
		}
		p := NewPlanner(prov, "test-model", t.TempDir(), nil, 128000, 6)
		p.SetNonStreaming(func() bool { return true })
		met, _, err := p.Plan(t.Context(), 1, nil, ts, "Complete me", nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		if !met {
			t.Fatal("expected met=true")
		}
		if prov.calls != 2 {
			t.Fatalf("calls = %d, want 2 (no spurious nudge after prove_goal)", prov.calls)
		}
	})

	t.Run("skips nudge in final timeout wrapup round", func(t *testing.T) {
		_, ts := retentionStore(t)
		if _, err := ts.AddGoal(map[string]any{"text": "Timeout goal"}, "seed"); err != nil {
			t.Fatal(err)
		}
		prov := &scriptedPlannerProvider{
			replies: []func(llm.CompletionRequest) (llm.Message, string, error){
				func(llm.CompletionRequest) (llm.Message, string, error) {
					return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("任务到点，目标未达成。")}}, "end_turn", nil
				},
			},
		}
		p := NewPlanner(prov, "test-model", t.TempDir(), nil, 128000, 6)
		p.SetNonStreaming(func() bool { return true })
		ctx := WithTaskClock(t.Context(), TaskClock{Final: true})
		if _, _, err := p.Plan(ctx, 1, nil, ts, "Timeout goal", nil, nil); err != nil {
			t.Fatal(err)
		}
		if prov.calls != 1 {
			t.Fatalf("calls = %d, want 1 (no nudge in final round)", prov.calls)
		}
	})
}
