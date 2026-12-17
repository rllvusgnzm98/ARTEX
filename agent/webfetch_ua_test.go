package agent

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/Autumn-27/artex/internal/netguard"
	actool "github.com/Autumn-27/norma/tool"
)

func TestWebFetchUsesStableTaskUA(t *testing.T) {
	var mu sync.Mutex
	var seen []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, r.Header.Get("User-Agent"))
		mu.Unlock()
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("ok"))
	}))
	t.Cleanup(srv.Close)

	pool := []string{"UA-Task-Stable-A", "UA-Task-Stable-B"}
	taskID := int64(42)
	want := PickUA(pool, taskID)
	if want == "" {
		t.Fatal("PickUA returned empty")
	}
	// 与 BashEnv 注入的 ARTEX_UA 同一来源。
	env := uaEnv(nil, want)
	if len(env) != 1 || env[0] != "ARTEX_UA="+want {
		t.Fatalf("ARTEX_UA mismatch: %v vs %q", env, want)
	}

	tool := NewWebFetchWithUA(actool.WebFetchConfig{}, want)
	raw, _ := json.Marshal(map[string]string{"url": srv.URL + "/page"})
	res, err := tool.Call(context.Background(), raw, &actool.ToolContext{})
	if err != nil {
		t.Fatal(err)
	}
	if res.IsError {
		t.Fatalf("WebFetch error: %s", res.Flatten())
	}

	// 同一 taskID 再发一次，UA 必须稳定。
	res2, err := tool.Call(context.Background(), raw, &actool.ToolContext{})
	if err != nil || res2.IsError {
		t.Fatalf("second fetch: %v %s", err, res2.Flatten())
	}

	mu.Lock()
	defer mu.Unlock()
	if len(seen) != 2 {
		t.Fatalf("expected 2 requests, got %v", seen)
	}
	if seen[0] != want || seen[1] != want {
		t.Fatalf("WebFetch UA = %v, want stable %q (PickUA/ARTEX_UA)", seen, want)
	}
	if PickUA(pool, taskID) != want {
		t.Fatal("PickUA must be stable for the same taskID")
	}
}

func TestWebFetchNameIsOfficial(t *testing.T) {
	tool := NewWebFetchWithUA(actool.WebFetchConfig{}, "UA-X")
	if tool.Name() != "WebFetch" {
		t.Fatalf("got %q", tool.Name())
	}
}


func TestWebFetchNetGuardBlocksDirectAndProxyFallback(t *testing.T) {
	t.Cleanup(func() { netguard.SetCheck(nil) })

	var targetHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHits.Add(1)
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("secret-internal"))
	}))
	t.Cleanup(srv.Close)

	netguard.SetCheck(func(hostport string) string {
		h, _, err := net.SplitHostPort(hostport)
		if err != nil {
			h = hostport
		}
		if ip := net.ParseIP(h); ip != nil && ip.IsLoopback() {
			return "loopback blocked"
		}
		return ""
	})

	// 1. Direct call (Proxy == "") must be blocked by netguard.
	directTool := NewWebFetchWithUA(actool.WebFetchConfig{}, "UA-NetGuard")
	raw, _ := json.Marshal(map[string]string{"url": srv.URL + "/internal"})
	res, err := directTool.Call(context.Background(), raw, &actool.ToolContext{})
	if err != nil {
		t.Fatalf("unexpected Go error: %v", err)
	}
	if !res.IsError || !strings.Contains(res.Flatten(), netguard.ErrBlocked.Error()) {
		t.Fatalf("direct call expected ErrBlocked, got isErr=%v out=%q", res.IsError, res.Flatten())
	}
	if targetHits.Load() != 0 {
		t.Fatalf("direct call reached target %d times", targetHits.Load())
	}

	// 2. Proxy-error fallback (dead proxy triggers fallback to direct client) must also be blocked.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadProxyAddr := ln.Addr().String()
	ln.Close()

	proxyTool := NewWebFetchWithUA(actool.WebFetchConfig{Proxy: "http://" + deadProxyAddr}, "UA-NetGuard")
	res2, err := proxyTool.Call(context.Background(), raw, &actool.ToolContext{})
	if err != nil {
		t.Fatalf("unexpected Go error on fallback: %v", err)
	}
	if !res2.IsError || !strings.Contains(res2.Flatten(), netguard.ErrBlocked.Error()) {
		t.Fatalf("fallback call expected ErrBlocked, got isErr=%v out=%q", res2.IsError, res2.Flatten())
	}
	if targetHits.Load() != 0 {
		t.Fatalf("fallback call reached target %d times", targetHits.Load())
	}

	// 3. Clearing netguard allows direct calls again.
	netguard.SetCheck(nil)
	res3, err := directTool.Call(context.Background(), raw, &actool.ToolContext{})
	if err != nil || res3.IsError {
		t.Fatalf("after clearing netguard: err=%v isErr=%v out=%q", err, res3.IsError, res3.Flatten())
	}
	if targetHits.Load() != 1 {
		t.Fatalf("expected 1 hit after clearing netguard, got %d", targetHits.Load())
	}
}
