package agent

import (
	"context"
	"errors"
	"iter"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/llmrec"
	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/llm"
)

type refusalStubProvider struct {
	stop string
}

func (p refusalStubProvider) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		if !yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: p.stop}, nil) {
			return
		}
		yield(llm.StreamEvent{Type: llm.SEMessageStop}, nil)
	}
}

func (p refusalStubProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return llm.Message{Role: llm.RoleAssistant}, p.stop, llm.Usage{}, nil
}

func TestStopTrackerAndRefusalTerminalText(t *testing.T) {
	rec := llmrec.Wrap(refusalStubProvider{stop: "refusal"}, nil, "m", "p", "", "", func() bool { return false })
	ctx := WithStopTracker(context.Background())
	for range rec.Stream(ctx, llm.CompletionRequest{}) {
	}
	if got := LastStopReason(ctx); got != "refusal" {
		t.Fatalf("LastStopReason = %q, want refusal", got)
	}
	sum, detail := terminalText(ctx, &harness.Terminal{Reason: harness.ReasonCompleted}, &runTrace{startedAt: time.Now()})
	if !strings.Contains(sum, "stop_reason refusal") || !strings.Contains(detail, "stop_reason `refusal`") {
		t.Fatalf("terminalText did not surface refusal: sum=%q detail=%q", sum, detail)
	}
}

func TestNoaBudgetProviderRejectsOversizedRequest(t *testing.T) {
	p := &noaBudgetProvider{Provider: refusalStubProvider{stop: "end_turn"}, window: 2000}
	req := llm.CompletionRequest{
		Messages:  []llm.Message{llm.UserText(strings.Repeat("A", 12000))},
		MaxTokens: 1024,
	}
	_, _, _, err := p.Complete(context.Background(), req)
	if !errors.Is(err, ErrNoaBudget) {
		t.Fatalf("Complete err = %v, want ErrNoaBudget", err)
	}
}
