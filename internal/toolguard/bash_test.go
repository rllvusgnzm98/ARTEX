package toolguard

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

func TestBashForeground(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell syntax")
	}
	t.Setenv(EnvBwrapSandbox, "off")
	tc := &actool.ToolContext{WorkingDir: t.TempDir(), Env: []string{"ARTEX_TEST_MARKER=from-session"}}
	res, _ := NewBash().Call(context.Background(), []byte(`{"command":"printf '%s %s' \"$ARTEX_TEST_MARKER\" \"$PWD\""}`), tc)
	cwd, err := filepath.EvalSymlinks(tc.WorkingDir)
	if err != nil {
		t.Fatal(err)
	}
	if res.IsError || res.Flatten() != "from-session "+cwd {
		t.Fatalf("cwd/env not passed: %s", res.Flatten())
	}
	res, _ = NewBash().Call(context.Background(), []byte(`{"command":"sleep 10", "timeout_ms":100}`), tc)
	if !res.IsError || !strings.Contains(res.Flatten(), "timed out") {
		t.Fatalf("missing timeout: %s", res.Flatten())
	}
}

func TestWrapBashPreservesMetadataAndPermissions(t *testing.T) {
	base := actool.Build(actool.Spec{
		Name:        "Bash",
		Description: "custom desc",
		Prompt:      "custom prompt",
		Schema:      map[string]any{"type": "object", "properties": map[string]any{"command": map[string]any{"type": "string"}}},
		ReadOnly:    func(in json.RawMessage) bool { return strings.Contains(string(in), "ls") },
		Concurrent:  func(in json.RawMessage) bool { return strings.Contains(string(in), "ls") },
		Permissions: func(_ context.Context, in json.RawMessage, _ permission.Context) permission.Decision {
			if strings.Contains(string(in), "forbidden") {
				return permission.Denied("blocked")
			}
			return permission.Allowed()
		},
		Run: func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
			return actool.Text("base"), nil
		},
	})

	wrapped := WrapBash(base, Config{Timeout: 5 * time.Second})
	if wrapped.Name() != "Bash" {
		t.Fatalf("Name = %q", wrapped.Name())
	}
	if wrapped.Description() != "custom desc" || wrapped.Prompt() != "custom prompt" {
		t.Fatalf("metadata mismatch: desc=%q prompt=%q", wrapped.Description(), wrapped.Prompt())
	}
	if !reflect.DeepEqual(wrapped.InputSchema(), base.InputSchema()) {
		t.Fatalf("InputSchema mismatch")
	}
	if !wrapped.IsReadOnly([]byte(`{"command":"ls"}`)) || wrapped.IsReadOnly([]byte(`{"command":"rm"}`)) {
		t.Fatalf("IsReadOnly delegation broken")
	}
	if !wrapped.IsConcurrencySafe([]byte(`{"command":"ls"}`)) || wrapped.IsConcurrencySafe([]byte(`{"command":"rm"}`)) {
		t.Fatalf("IsConcurrencySafe delegation broken")
	}
	if dec := wrapped.CheckPermissions(context.Background(), []byte(`{"command":"forbidden"}`), permission.Context{}); dec.Behavior != permission.Deny {
		t.Fatalf("CheckPermissions deny lost: %+v", dec)
	}
	res, err := wrapped.Call(context.Background(), []byte(`{"command":"forbidden"}`), nil)
	if err != nil || !res.IsError || !strings.Contains(res.Flatten(), "blocked") {
		t.Fatalf("Call should enforce CheckPermissions deny: %+v %v", res, err)
	}
}

func TestBashForegroundScrubsSecrets(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell syntax")
	}
	t.Setenv("ARTEX_PG_DSN", "postgres://secret")
	t.Setenv("OPENAI_API_KEY", "sk-secret")
	t.Setenv("GH_TOKEN", "ghp-secret")
	t.Setenv("ARTEX_CALLBACK_ADDR", "127.0.0.1:9999")
	t.Setenv("ARTEX_KEEP_VAR", "visible")

	res, err := NewBash().Call(context.Background(), []byte(`{"command":"printf '%s|%s|%s|%s|%s' \"$ARTEX_PG_DSN\" \"$OPENAI_API_KEY\" \"$GH_TOKEN\" \"$ARTEX_CALLBACK_ADDR\" \"$ARTEX_KEEP_VAR\""}`), &actool.ToolContext{WorkingDir: t.TempDir()})
	if err != nil || res.IsError {
		t.Fatalf("bash failed: %s %v", res.Flatten(), err)
	}
	if res.Flatten() != "||||visible" {
		t.Fatalf("secrets leaked into foreground Bash: %q", res.Flatten())
	}
}

func TestBashBackground(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell syntax")
	}
	t.Setenv("AGENT_CORE_DISABLE_BACKGROUND_TASKS", "")
	t.Setenv("ARTEX_PG_DSN", "postgres://bg-secret")
	t.Setenv("OPENAI_API_KEY", "sk-bg-secret")
	t.Setenv(EnvToolMemoryLimitMB, "0")
	t.Setenv(EnvToolPidsLimit, "0")

	mgr, err := actool.NewManager("artex-toolguard-" + filepath.Base(filepath.Dir(t.TempDir())))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(mgr.Cleanup)
	tc := &actool.ToolContext{Tasks: mgr, WorkingDir: t.TempDir(), Env: []string{"ARTEX_TEST_MARKER=background-session", "GH_TOKEN=leak"}}

	invoke := func(command string, timeoutMS int) string {
		t.Helper()
		in, _ := json.Marshal(map[string]any{"command": command, "run_in_background": true, "timeout_ms": timeoutMS})
		res, err := NewBash().Call(context.Background(), in, tc)
		if err != nil || res.IsError {
			t.Fatalf("start background command: %s %v", res.Flatten(), err)
		}
		if !strings.Contains(res.Flatten(), "Running in background as ") || !strings.Contains(res.Flatten(), "Output file: ") {
			t.Fatalf("unexpected background spawn message (deathmanifest compat): %s", res.Flatten())
		}
		tasks := mgr.List()
		return tasks[len(tasks)-1].ID
	}

	id := invoke(`printf '%s|%s|%s|%s\n' "$ARTEX_TEST_MARKER" "$ARTEX_PG_DSN" "$OPENAI_API_KEY" "$GH_TOKEN"`, 2000)
	info, done := mgr.Wait(context.Background(), id, 5*time.Second)
	out, err := mgr.Output(id, 1024)
	if !done || info.Status != actool.TaskCompleted || err != nil {
		t.Fatalf("background task failed: %+v, %q, %v", info, out, err)
	}
	if strings.TrimSpace(out) != "background-session|||" {
		t.Fatalf("background env/secrets unexpected: %q", out)
	}

	id = invoke(`touch ready; sleep 2; touch survived`, 5000)
	waitUntil := time.Now().Add(3 * time.Second)
	for {
		if _, err := os.Stat(filepath.Join(tc.WorkingDir, "ready")); err == nil {
			break
		}
		if time.Now().After(waitUntil) {
			t.Fatal("background command did not start")
		}
		time.Sleep(20 * time.Millisecond)
	}
	mgr.Kill(id)
	if info, done := mgr.Wait(context.Background(), id, 5*time.Second); !done || info.Status != actool.TaskKilled {
		t.Fatalf("TaskStop did not stop helper: %+v", info)
	}
	time.Sleep(2200 * time.Millisecond)
	if _, err := os.Stat(filepath.Join(tc.WorkingDir, "survived")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("TaskStop left the inner shell running: stat = %v", err)
	}
}
