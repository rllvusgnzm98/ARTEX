package server

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// TestLLMTestHonorsMaxTokensField verifies POST /api/llm/test sends the output
// token cap under max_completion_tokens when configured (via form or stored
// profile), falls back to max_tokens on explicit empty override or unknown value,
// and respects explicit "" clearing vs nil fallback and "__masked__" proxy resolution.
func TestLLMTestHonorsMaxTokensField(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.Close() })
	if m.pg == nil {
		t.Skip("no database config — skipping PG test")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	s := New(ctx, m, t.TempDir(), t.TempDir(), t.TempDir())

	var mu sync.Mutex
	var lastBody map[string]any
	var lastHeader http.Header
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var body map[string]any
		_ = json.Unmarshal(raw, &body)
		mu.Lock()
		lastBody = body
		lastHeader = r.Header.Clone()
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"c","object":"chat.completion","model":"m","choices":[{"index":0,"message":{"role":"assistant","content":"OK"},"finish_reason":"stop"}],"usage":{"prompt_tokens":1,"completion_tokens":1,"total_tokens":2}}`))
	}))
	t.Cleanup(fake.Close)

	var proxyHits atomic.Int32
	spyProxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxyHits.Add(1)
		raw, _ := io.ReadAll(r.Body)
		var body map[string]any
		_ = json.Unmarshal(raw, &body)
		mu.Lock()
		lastBody = body
		lastHeader = r.Header.Clone()
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"c","object":"chat.completion","model":"m","choices":[{"index":0,"message":{"role":"assistant","content":"OK"},"finish_reason":"stop"}],"usage":{"prompt_tokens":1,"completion_tokens":1,"total_tokens":2}}`))
	}))
	t.Cleanup(spyProxy.Close)

	pid, err := m.pg.SaveProfile(&db.LLMProfile{
		Name:             "mct-field-test",
		Format:           "openai",
		Model:            "gpt-x",
		BaseURL:          fake.URL,
		Proxy:            spyProxy.URL,
		APIKey:           "k1",
		ThinkingType:     "enabled",
		ReasoningEffort:  "high",
		SessionHeaderKey: "x-test-session",
		MaxTokensField:   "max_completion_tokens",
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.pg.Exec("DELETE FROM llm_profiles WHERE id=$1", pid) })

	run := func(t *testing.T, form map[string]any) (map[string]any, http.Header) {
		t.Helper()
		mu.Lock()
		lastBody = nil
		lastHeader = nil
		mu.Unlock()
		body, _ := json.Marshal(form)
		req := httptest.NewRequest(http.MethodPost, "/api/llm/test", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		s.testLLM(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("handler status %d: %s", rec.Code, rec.Body.String())
		}
		var resp struct {
			OK    bool   `json:"ok"`
			Error string `json:"error"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil || !resp.OK {
			t.Fatalf("expected ok=true, got %s", rec.Body.String())
		}
		mu.Lock()
		defer mu.Unlock()
		if lastBody == nil {
			t.Fatalf("the test request never reached the endpoint: %s", rec.Body.String())
		}
		return lastBody, lastHeader
	}
	wantKey := func(t *testing.T, body map[string]any, want, absent string) {
		t.Helper()
		if _, ok := body[want]; !ok {
			t.Fatalf("request must carry %q, body keys: %v", want, bodyKeys(body))
		}
		if _, ok := body[absent]; ok {
			t.Fatalf("request must not carry %q, body keys: %v", absent, bodyKeys(body))
		}
	}

	t.Run("form value", func(t *testing.T) {
		body, _ := run(t, map[string]any{
			"provider": "openai", "model": "gpt-x", "base_url": fake.URL,
			"api_key": "k1", "streaming": false, "max_tokens_field": "max_completion_tokens",
		})
		wantKey(t, body, "max_completion_tokens", "max_tokens")
	})

	t.Run("stored profile fallback", func(t *testing.T) {
		proxyHits.Store(0)
		body, hdr := run(t, map[string]any{"profile_id": pid, "api_key": "", "streaming": false})
		wantKey(t, body, "max_completion_tokens", "max_tokens")
		if proxyHits.Load() != 1 {
			t.Fatalf("expected omitted proxy to use stored proxy, proxyHits=%d", proxyHits.Load())
		}
		if body["reasoning_effort"] != "high" {
			t.Fatalf("expected omitted reasoning_effort to inherit stored value 'high', got %v", body["reasoning_effort"])
		}
		if hdr.Get("x-test-session") == "" {
			t.Fatalf("expected omitted session_header_key to inherit stored header")
		}
	})

	t.Run("form override to default clears optional stored fields", func(t *testing.T) {
		proxyHits.Store(0)
		body, hdr := run(t, map[string]any{
			"provider": "openai", "model": "gpt-x", "base_url": fake.URL,
			"api_key": "", "profile_id": pid, "streaming": false,
			"proxy": "", "thinking_type": "", "reasoning_effort": "",
			"session_header_key": "", "max_tokens_field": "",
		})
		wantKey(t, body, "max_tokens", "max_completion_tokens")
		if proxyHits.Load() != 0 {
			t.Fatalf("explicit empty proxy must bypass stored proxy, proxyHits=%d", proxyHits.Load())
		}
		if _, ok := body["reasoning_effort"]; ok {
			t.Fatalf("explicit empty reasoning_effort must clear stored value, body=%v", body)
		}
		if _, ok := body["thinking"]; ok {
			t.Fatalf("explicit empty thinking_type must clear stored value, body=%v", body)
		}
		if hdr.Get("x-test-session") != "" {
			t.Fatalf("explicit empty session_header_key must clear stored header, got %q", hdr.Get("x-test-session"))
		}
	})

	t.Run("masked proxy uses stored profile proxy", func(t *testing.T) {
		proxyHits.Store(0)
		_, _ = run(t, map[string]any{
			"provider": "openai", "model": "gpt-x", "base_url": fake.URL,
			"api_key": "", "profile_id": pid, "streaming": false,
			"proxy": "__masked__",
		})
		if proxyHits.Load() != 1 {
			t.Fatalf("__masked__ proxy with profile_id must resolve stored proxy, proxyHits=%d", proxyHits.Load())
		}
	})

	t.Run("masked proxy without profile_id falls back to global llmCfg proxy", func(t *testing.T) {
		s.cfgMu.Lock()
		prevProxy := s.llmCfg.Proxy
		s.llmCfg.Proxy = spyProxy.URL
		s.cfgMu.Unlock()
		t.Cleanup(func() {
			s.cfgMu.Lock()
			s.llmCfg.Proxy = prevProxy
			s.cfgMu.Unlock()
		})
		proxyHits.Store(0)
		_, _ = run(t, map[string]any{
			"provider": "openai", "model": "gpt-x", "base_url": fake.URL,
			"api_key": "k1", "streaming": false, "proxy": "__masked__",
		})
		if proxyHits.Load() != 1 {
			t.Fatalf("__masked__ proxy without profile_id must resolve global llmCfg proxy, proxyHits=%d", proxyHits.Load())
		}
	})

	t.Run("unknown value falls back to default", func(t *testing.T) {
		body, _ := run(t, map[string]any{
			"provider": "openai", "model": "gpt-x", "base_url": fake.URL,
			"api_key": "k1", "streaming": false, "max_tokens_field": "bogus",
		})
		wantKey(t, body, "max_tokens", "max_completion_tokens")
	})
}

func bodyKeys(m map[string]any) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}
