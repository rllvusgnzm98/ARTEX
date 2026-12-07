package main

import (
	"context"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
)

func TestShutdownContextPreservesNamedCause(t *testing.T) {
	signalCtx, signalCancel := context.WithCancel(context.Background())
	ctx, shutdown := shutdownContext(signalCtx)
	defer shutdown(nil)
	signalCancel()
	<-ctx.Done()
	if code, _, _, ok := agent.AbortReason(ctx); !ok || code != "shutdown" {
		t.Fatalf("code=%q ok=%v, want shutdown", code, ok)
	}
}

func TestSharedBrowserEnvHelpers(t *testing.T) {
	t.Setenv("ARTEX_SHARED_BROWSER", "")
	if envBool("ARTEX_SHARED_BROWSER", false) {
		t.Fatal("empty ARTEX_SHARED_BROWSER must default to false")
	}
	t.Setenv("ARTEX_SHARED_BROWSER", "true")
	if !envBool("ARTEX_SHARED_BROWSER", false) {
		t.Fatal("ARTEX_SHARED_BROWSER=true must return true")
	}
	t.Setenv("ARTEX_SHARED_BROWSER", "invalid")
	if envBool("ARTEX_SHARED_BROWSER", false) {
		t.Fatal("invalid ARTEX_SHARED_BROWSER must fall back to default false")
	}

	t.Setenv("ARTEX_SHARED_BROWSER_LOCK_TIMEOUT", "5m")
	if got := envDuration("ARTEX_SHARED_BROWSER_LOCK_TIMEOUT", 15*time.Minute); got != 5*time.Minute {
		t.Fatalf("got %v, want 5m", got)
	}
	t.Setenv("ARTEX_SHARED_BROWSER_LOCK_TIMEOUT", "-1m")
	if got := envDuration("ARTEX_SHARED_BROWSER_LOCK_TIMEOUT", 15*time.Minute); got != 15*time.Minute {
		t.Fatalf("negative duration must fall back to default, got %v", got)
	}
}
