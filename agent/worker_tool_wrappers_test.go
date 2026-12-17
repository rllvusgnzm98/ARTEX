package agent

import (
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

type stubCoreTool struct {
	name       string
	desc       string
	prompt     string
	schema     map[string]any
	readOnly   bool
	concurrent func(json.RawMessage) bool
	rawInput   bool
	callFn     func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error)
}

func (s *stubCoreTool) Name() string        { return s.name }
func (s *stubCoreTool) Description() string { return s.desc }
func (s *stubCoreTool) Prompt() string      { return s.prompt }
func (s *stubCoreTool) InputSchema() map[string]any {
	if s.schema != nil {
		return s.schema
	}
	return map[string]any{"type": "object", "properties": map[string]any{}}
}
func (s *stubCoreTool) IsReadOnly(json.RawMessage) bool { return s.readOnly }
func (s *stubCoreTool) IsConcurrencySafe(in json.RawMessage) bool {
	if s.concurrent != nil {
		return s.concurrent(in)
	}
	return false
}
func (s *stubCoreTool) CheckPermissions(context.Context, json.RawMessage, permission.Context) permission.Decision {
	return permission.Allowed()
}
func (s *stubCoreTool) AcceptsRawInput() bool { return s.rawInput }
func (s *stubCoreTool) Call(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	return s.callFn(ctx, in, tc)
}

func TestWorkerToolWrappersTaskOutputCap(t *testing.T) {
	var seenInputs []map[string]any
	inner := &stubCoreTool{
		name:     "TaskOutput",
		desc:     "Reads background task output.",
		readOnly: true,
		schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"task_id":    map[string]any{"type": "string"},
				"block":      map[string]any{"type": "boolean"},
				"timeout_ms": map[string]any{"type": "integer", "description": "Max wait when block=true."},
			},
		},
		callFn: func(_ context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var m map[string]any
			if err := json.Unmarshal(in, &m); err != nil {
				t.Fatalf("unmarshal forwarded input: %v", err)
			}
			seenInputs = append(seenInputs, m)
			if m["task_id"] == "done-task" {
				return actool.Text("[task done-task | completed | exit 0]\nok"), nil
			}
			return actool.Text("[task slow-task | running]\npartial line"), nil
		},
	}

	wrapped := wrapTaskOutputCap(inner)
	if !strings.Contains(wrapped.Description(), "90000") {
		t.Fatalf("expected description to document 90000ms cap, got %q", wrapped.Description())
	}
	props := wrapped.InputSchema()["properties"].(map[string]any)
	toDesc := props["timeout_ms"].(map[string]any)["description"].(string)
	if !strings.Contains(toDesc, "90000") {
		t.Fatalf("expected timeout_ms schema description to mention 90000, got %q", toDesc)
	}

	// 1. 600s timeout_ms -> clamped to 90000 + still-running hint appended.
	res, err := wrapped.Call(t.Context(), json.RawMessage(`{"task_id":"slow-task","block":true,"timeout_ms":600000}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("unexpected error: %v %+v", err, res)
	}
	if got := int(seenInputs[0]["timeout_ms"].(float64)); got != 90000 {
		t.Fatalf("timeout_ms not clamped: got %d want 90000", got)
	}
	flat := res.Flatten()
	if !strings.Contains(flat, "partial line") || !strings.Contains(flat, "proxy or tunnel congestion") || !strings.Contains(flat, "TaskStop") {
		t.Fatalf("expected still-running hint, got:\n%s", flat)
	}

	// 2. block:true with timeout_ms <= 0 (or omitted) -> clamped to 90000 + hint.
	res, err = wrapped.Call(t.Context(), json.RawMessage(`{"task_id":"slow-task","block":true}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("unexpected error: %v %+v", err, res)
	}
	if got := int(seenInputs[1]["timeout_ms"].(float64)); got != 90000 {
		t.Fatalf("block:true without timeout_ms not clamped to 90000: got %d", got)
	}
	if !strings.Contains(res.Flatten(), "TaskOutput 90s cap reached") {
		t.Fatalf("expected cap hint when block:true omitted timeout_ms, got:\n%s", res.Flatten())
	}

	// 3. Explicit timeout_ms <= 90000 -> not clamped, no cap hint.
	res, err = wrapped.Call(t.Context(), json.RawMessage(`{"task_id":"slow-task","block":true,"timeout_ms":5000}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := int(seenInputs[2]["timeout_ms"].(float64)); got != 5000 {
		t.Fatalf("short timeout_ms modified: got %d want 5000", got)
	}
	if strings.Contains(res.Flatten(), "TaskOutput 90s cap reached") {
		t.Fatalf("unexpected cap hint for 5000ms call: %s", res.Flatten())
	}

	// 4. Clamped call that completed -> no still-running hint.
	res, err = wrapped.Call(t.Context(), json.RawMessage(`{"task_id":"done-task","block":true,"timeout_ms":600000}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(res.Flatten(), "still running") {
		t.Fatalf("unexpected still-running hint on completed task: %s", res.Flatten())
	}

	// 5. Hook fallback clamps TaskOutput even when SDK injects TaskOutput internally.
	hooks := wrapTaskOutputCapHooks(nil)
	block, _, updated := hooks.PreToolUse(t.Context(), "TaskOutput", []byte(`{"task_id":"t1","block":true,"timeout_ms":300000}`))
	if block {
		t.Fatal("hook unexpectedly blocked TaskOutput")
	}
	var hooked map[string]any
	if err := json.Unmarshal(updated, &hooked); err != nil {
		t.Fatal(err)
	}
	if int(hooked["timeout_ms"].(float64)) != 90000 {
		t.Fatalf("hook did not clamp timeout_ms: %s", updated)
	}
}

func TestWorkerToolWrappersShellSendWithRead(t *testing.T) {
	t.Run("strip_and_expect_regex", func(t *testing.T) {
		var forwarded map[string]any
		var readCount atomic.Int32

		sendTool := &stubCoreTool{
			name: "shell_send",
			desc: "Send input to shell session.",
			schema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"session_id": map[string]any{"type": "string"},
					"text":       map[string]any{"type": "string"},
				},
			},
			callFn: func(_ context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
				if err := json.Unmarshal(in, &forwarded); err != nil {
					t.Fatal(err)
				}
				return actool.Text(`{"session_id":"s1","sent":3,"running":true}`), nil
			},
		}
		readTool := &stubCoreTool{
			name:     "shell_read",
			readOnly: true,
			callFn: func(_ context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
				var m map[string]any
				_ = json.Unmarshal(in, &m)
				if m["session_id"] != "s1" {
					t.Fatalf("unexpected session_id in shell_read: %v", m)
				}
				n := readCount.Add(1)
				switch n {
				case 1:
					return actool.Text(`{"output":"uid=0(","running":true}`), nil
				case 2:
					return actool.Text(`{"output":"root)\nmsf6 > ","running":true}`), nil
				default:
					return actool.Text(`{"output":"","running":true}`), nil
				}
			},
		}

		tools := wrapShellSendWithRead([]actool.CoreTool{sendTool, readTool})
		wrappedSend := tools[0]

		props := wrappedSend.InputSchema()["properties"].(map[string]any)
		for _, k := range []string{"wait_ms", "read_after", "expect_regex"} {
			if _, ok := props[k]; !ok {
				t.Fatalf("missing extended property %q in shell_send schema", k)
			}
		}

		res, err := wrappedSend.Call(t.Context(), json.RawMessage(`{"session_id":"s1","text":"id","wait_ms":5000,"read_after":true,"expect_regex":"msf6 >\\s*$"}`), nil)
		if err != nil || res.IsError {
			t.Fatalf("unexpected error: %v %+v", err, res)
		}
		for _, forbidden := range []string{"wait_ms", "read_after", "expect_regex"} {
			if _, exists := forwarded[forbidden]; exists {
				t.Fatalf("extra field %q leaked to inner shell_send: %v", forbidden, forwarded)
			}
		}
		if forwarded["session_id"] != "s1" || forwarded["text"] != "id" {
			t.Fatalf("core fields altered: %v", forwarded)
		}
		if readCount.Load() != 2 {
			t.Fatalf("expected polling to stop immediately on expect_regex match at poll 2, got %d polls", readCount.Load())
		}
		flat := res.Flatten()
		if !strings.Contains(flat, "uid=0(root)") || !strings.Contains(flat, "msf6 >") {
			t.Fatalf("accumulated shell_read output missing: %s", flat)
		}
	})

	t.Run("quiet_stop_with_read_after_default_wait", func(t *testing.T) {
		var readCount atomic.Int32
		sendTool := &stubCoreTool{
			name: "shell_send",
			callFn: func(_ context.Context, _ json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
				return actool.Text(`{"session_id":"s2","sent":2,"running":true}`), nil
			},
		}
		readTool := &stubCoreTool{
			name:     "shell_read",
			readOnly: true,
			callFn: func(_ context.Context, _ json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
				if readCount.Add(1) == 1 {
					return actool.Text(`{"output":"whoami\nadmin\n","running":true}`), nil
				}
				return actool.Text(`{"output":"","running":true}`), nil
			},
		}

		wrapped := wrapShellSendWithRead([]actool.CoreTool{sendTool, readTool})[0]
		start := time.Now()
		res, err := wrapped.Call(t.Context(), json.RawMessage(`{"session_id":"s2","text":"whoami","read_after":true}`), nil)
		elapsed := time.Since(start)
		if err != nil || res.IsError {
			t.Fatalf("unexpected error: %v %+v", err, res)
		}
		if elapsed >= 2*time.Second {
			t.Fatalf("quiet-stop took too long (%v); should stop ~750ms well before 3000ms default", elapsed)
		}
		if !strings.Contains(res.Flatten(), "admin") {
			t.Fatalf("missing output: %s", res.Flatten())
		}
	})

	t.Run("invalid_regex_and_noop_strip_and_cancel", func(t *testing.T) {
		var calls int
		var forwarded map[string]any
		sendTool := &stubCoreTool{
			name: "shell_send",
			callFn: func(_ context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
				calls++
				_ = json.Unmarshal(in, &forwarded)
				return actool.Text(`{"session_id":"s3","sent":1,"running":true}`), nil
			},
		}
		readTool := &stubCoreTool{
			name: "shell_read",
			callFn: func(_ context.Context, _ json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
				return actool.Text(`{"output":"","running":true}`), nil
			},
		}
		wrapped := wrapShellSendWithRead([]actool.CoreTool{sendTool, readTool})[0]

		// Invalid regex returns clean tool error without invoking inner shell_send.
		res, err := wrapped.Call(t.Context(), json.RawMessage(`{"session_id":"s3","text":"ls","expect_regex":"[unclosed"}`), nil)
		if err != nil {
			t.Fatalf("expected nil Go error with tool error result, got %v", err)
		}
		if !res.IsError || calls != 0 {
			t.Fatalf("expected IsError=true and 0 inner calls, got IsError=%v calls=%d", res.IsError, calls)
		}

		// wait_ms:0 still strips extra keys and skips polling.
		res, err = wrapped.Call(t.Context(), json.RawMessage(`{"session_id":"s3","text":"ls","wait_ms":0,"read_after":false}`), nil)
		if err != nil || res.IsError || calls != 1 {
			t.Fatalf("unexpected result: %v %+v calls=%d", err, res, calls)
		}
		if _, has := forwarded["wait_ms"]; has {
			t.Fatalf("wait_ms not stripped on wait_ms=0: %v", forwarded)
		}

		// ctx.Done cancels long wait_ms (e.g. >15000 capped) immediately.
		ctx, cancel := context.WithTimeout(t.Context(), 80*time.Millisecond)
		defer cancel()
		start := time.Now()
		res, err = wrapped.Call(ctx, json.RawMessage(`{"session_id":"s3","text":"ls","wait_ms":99999}`), nil)
		if err != nil || res.IsError {
			t.Fatalf("unexpected error on canceled poll: %v %+v", err, res)
		}
		if time.Since(start) >= 500*time.Millisecond {
			t.Fatalf("polling did not respect ctx.Done promptly: %v", time.Since(start))
		}
	})
}

func TestWorkerToolWrappersBashBinaryGuard(t *testing.T) {
	t.Run("truncates_binary_and_preserves_utf8_chinese_and_ascii", func(t *testing.T) {
		var nextOutput string
		inner := &stubCoreTool{
			name: "Bash",
			callFn: func(_ context.Context, _ json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
				return actool.Text(nextOutput), nil
			},
		}
		guarded := wrapBashBinaryGuard(inner)

		// 1. Binary NUL-heavy payload > 4096 bytes -> truncated <= 1024 preview + warning.
		nextOutput = "ELF_HDR_" + strings.Repeat("\x00\x01\x02\x7f", 1200)
		res, err := guarded.Call(t.Context(), json.RawMessage(`{"command":"cat bin"}`), nil)
		if err != nil {
			t.Fatal(err)
		}
		flat := res.Flatten()
		if len(flat) >= len(nextOutput) || len(flat) > 1024 {
			t.Fatalf("expected truncated binary output <= 1024 bytes, got %d bytes:\n%s", len(flat), flat)
		}
		if strings.ContainsRune(flat, '\x00') {
			t.Fatalf("preview still contains raw NUL byte")
		}
		if !strings.Contains(flat, "ELF_HDR_") || !strings.Contains(flat, "> out.bin") || !strings.Contains(flat, "xxd") {
			t.Fatalf("missing preview prefix or guidance warning: %s", flat)
		}

		// 2. Replacement rune (\ufffd) / invalid UTF-8 garbled payload > 4096 bytes -> truncated.
		nextOutput = strings.Repeat("\ufffd", 1800) + strings.Repeat("abc", 100)
		res, err = guarded.Call(t.Context(), json.RawMessage(`{"command":"cat bad"}`), nil)
		if err != nil {
			t.Fatal(err)
		}
		if len(res.Flatten()) > 1024 || !strings.Contains(res.Flatten(), "strings") {
			t.Fatalf("expected garbled output truncation, got len=%d", len(res.Flatten()))
		}

		// 3. Normal UTF-8 Chinese text > 4096 bytes -> untouched.
		chinese := strings.Repeat("授权安全测试正常中文输出日志响应内容，包含换行与制表符。\n\t", 120)
		if len(chinese) <= 4096 {
			t.Fatalf("fixture too small: %d", len(chinese))
		}
		nextOutput = chinese
		res, err = guarded.Call(t.Context(), json.RawMessage(`{"command":"cat cn.txt"}`), nil)
		if err != nil {
			t.Fatal(err)
		}
		if res.Flatten() != chinese {
			t.Fatalf("valid Chinese UTF-8 output was falsely truncated (len %d -> %d)", len(chinese), len(res.Flatten()))
		}

		// 4. Normal ASCII text > 4096 bytes -> untouched.
		ascii := strings.Repeat("2026-12-16 INFO ok\tstatus=200\n", 200)
		nextOutput = ascii
		res, err = guarded.Call(t.Context(), json.RawMessage(`{"command":"cat log.txt"}`), nil)
		if err != nil {
			t.Fatal(err)
		}
		if res.Flatten() != ascii {
			t.Fatalf("valid ASCII output was falsely truncated")
		}

		// 5. Small binary <= 4096 bytes -> untouched.
		smallBin := strings.Repeat("\x00\x01", 1000)
		nextOutput = smallBin
		res, err = guarded.Call(t.Context(), json.RawMessage(`{"command":"head -c 2000 bin"}`), nil)
		if err != nil {
			t.Fatal(err)
		}
		if res.Flatten() != smallBin {
			t.Fatalf("small binary <= 4096 bytes should pass through untouched")
		}
	})

	t.Run("preserves_IsConcurrencySafe_over_concurrentBash", func(t *testing.T) {
		inner := actool.NewBash()
		wrapped := wrapBashBinaryGuard(wrapConcurrentBash(inner))
		if !wrapped.IsConcurrencySafe(json.RawMessage(`{"command":"cat f"}`)) {
			t.Fatal("read-only Bash lost IsConcurrencySafe=true")
		}
		if wrapped.IsConcurrencySafe(json.RawMessage(`{"command":"rm -rf x"}`)) {
			t.Fatal("destructive Bash returned IsConcurrencySafe=true")
		}
		if wrapped.IsConcurrencySafe(json.RawMessage(`{"command":"cat f","run_in_background":true}`)) {
			t.Fatal("background Bash returned IsConcurrencySafe=true")
		}
		if !reflect.DeepEqual(wrapped.InputSchema(), inner.InputSchema()) {
			t.Fatal("Bash InputSchema changed unexpectedly")
		}

		var bashTool actool.CoreTool
		for _, tl := range defaultToolsExcept("Glob") {
			if tl.Name() == "Bash" {
				bashTool = tl
				break
			}
		}
		if bashTool == nil {
			t.Fatal("Bash missing from defaultToolsExcept")
		}
		if !bashTool.IsConcurrencySafe(json.RawMessage(`{"command":"cat f"}`)) {
			t.Fatal("defaultToolsExcept Bash lost IsConcurrencySafe=true")
		}
		if bashTool.IsConcurrencySafe(json.RawMessage(`{"command":"rm -rf x"}`)) {
			t.Fatal("defaultToolsExcept Bash marked rm unsafe command concurrent")
		}
	})
}

func TestWorkerPromptGuidanceIncludesShellSendAndTimeouts(t *testing.T) {
	sys := workerSystem("", "", "/data", "/data/tasks/1/i1", false, DefaultFootprint())
	for _, want := range []string{"shell_send(wait_ms=3000)", "timeout", "20MB", "lsass.dmp", "wlan0"} {
		if !strings.Contains(sys, want) {
			t.Fatalf("worker prompt missing %q guidance:\n%s", want, sys)
		}
	}

	intranetSys := workerSystem("", "", "/data", "/data/tasks/1/i1", true, DefaultFootprint())
	for _, want := range []string{"register_session", "credential_id", "tunnel_register", "via_session_id", "via_host"} {
		if !strings.Contains(intranetSys, want) {
			t.Fatalf("intranet worker prompt missing %q guidance:\n%s", want, intranetSys)
		}
	}
}

func TestWorkerToolWrappersBashSleepAndScanGuardrail(t *testing.T) {
	var ran int
	inner := &stubCoreTool{
		name: "Bash",
		callFn: func(_ context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			ran++
			return actool.Text("ok"), nil
		},
	}
	guarded := wrapBashBinaryGuard(inner)

	// 1. Pure sleep > 120s is rejected before calling inner Bash.
	res, err := guarded.Call(t.Context(), json.RawMessage(`{"command":"sleep 180"}`), nil)
	if err != nil {
		t.Fatalf("expected nil Go error, got %v", err)
	}
	if !res.IsError || ran != 0 {
		t.Fatalf("expected IsError=true and 0 inner calls for pure sleep 180, got IsError=%v ran=%d", res.IsError, ran)
	}
	if !strings.Contains(res.Flatten(), "watcher_register") || !strings.Contains(res.Flatten(), "120s") {
		t.Fatalf("expected actionable watcher_register error, got: %s", res.Flatten())
	}

	// 2. Pure sleep <= 120s is allowed.
	res, err = guarded.Call(t.Context(), json.RawMessage(`{"command":"sleep 120"}`), nil)
	if err != nil || res.IsError || ran != 1 {
		t.Fatalf("sleep 120 should pass through cleanly: err=%v res=%+v ran=%d", err, res, ran)
	}

	// 3. Unbounded full-disk redirect scans execute and append guardrail warning.
	for _, cmd := range []string{
		`find / -name "*flag*" 2>/dev/null > /tmp/all.txt`,
		`powershell -c "Get-ChildItem C:\\ -Recurse | Out-File C:\\Temp\\files.out"`,
	} {
		in, _ := json.Marshal(map[string]string{"command": cmd})
		res, err = guarded.Call(t.Context(), in, nil)
		if err != nil || res.IsError {
			t.Fatalf("unbounded scan %q unexpectedly failed: err=%v res=%+v", cmd, err, res)
		}
		if !strings.Contains(res.Flatten(), "guardrail warning") {
			t.Fatalf("expected guardrail warning for %q, got: %s", cmd, res.Flatten())
		}
	}

	// 4. Legitimate bounded scans and normal commands pass through with zero warning.
	for _, cmd := range []string{
		`timeout 30 find / -name "*.conf" > conf.txt`,
		`find / -maxdepth 2 -name "*.conf" > conf.txt`,
		`find /var/www/html -type f > web.txt`,
		`Get-ChildItem C:\inetpub -Recurse -Depth 2 > web.txt`,
		`curl -s --max-time 15 http://127.0.0.1:8080/health`,
	} {
		in, _ := json.Marshal(map[string]string{"command": cmd})
		res, err = guarded.Call(t.Context(), in, nil)
		if err != nil || res.IsError {
			t.Fatalf("normal command %q failed: err=%v res=%+v", cmd, err, res)
		}
		if res.Flatten() != "ok" {
			t.Fatalf("normal command %q should not get warning, got: %s", cmd, res.Flatten())
		}
	}
}
