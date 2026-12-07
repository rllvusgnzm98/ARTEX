package agent

import (
	"context"
	"sync"

	"github.com/Autumn-27/artex/llmrec"
)

// IsRefusalStop 判断供应商返回的 stop_reason 是否表示安全策略拒答（而非模型正常结束回合）。
// Anthropic 返回 "refusal"，OpenAI 兼容接口返回 finish_reason "content_filter"。
func IsRefusalStop(stopReason string) bool {
	return stopReason == "refusal" || stopReason == "content_filter"
}

type stopTracker struct {
	mu   sync.Mutex
	last string
}

func (t *stopTracker) set(stopReason string) {
	t.mu.Lock()
	t.last = stopReason
	t.mu.Unlock()
}

func (t *stopTracker) get() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.last
}

type stopTrackerKey struct{}

// WithStopTracker 为单次运行挂载 stop_reason 追踪器并订阅 llmrec.WithStopSink。
func WithStopTracker(ctx context.Context) context.Context {
	t := &stopTracker{}
	ctx = context.WithValue(ctx, stopTrackerKey{}, t)
	return llmrec.WithStopSink(ctx, t.set)
}

// LastStopReason 返回当前运行最近一次模型调用的 stop_reason（未观察到时返回 ""）。
func LastStopReason(ctx context.Context) string {
	if t, _ := ctx.Value(stopTrackerKey{}).(*stopTracker); t != nil {
		return t.get()
	}
	return ""
}
