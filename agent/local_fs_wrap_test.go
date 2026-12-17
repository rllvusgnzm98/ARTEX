package agent

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/norma/llm"
	actool "github.com/Autumn-27/norma/tool"
)

func TestLocalFileToolsIsolateTaskAFromTaskBAndHostTmp(t *testing.T) {
	base := t.TempDir()
	taskARoot := ensureRunDir(base, 1, 0)
	taskARun := ensureRunDir(base, 1, 11)
	taskATmp := filepath.Join(taskARoot, ".tmp")
	if err := os.MkdirAll(taskATmp, 0o755); err != nil {
		t.Fatal(err)
	}

	taskBRoot := ensureRunDir(base, 2, 0)
	taskBTmp := filepath.Join(taskBRoot, ".tmp")
	if err := os.MkdirAll(taskBTmp, 0o755); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(filepath.Join(taskARun, "a.txt"), []byte("task-A-ok"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(taskATmp, "a_tmp.txt"), []byte("task-A-tmp"), 0o600); err != nil {
		t.Fatal(err)
	}
	taskBSecret := filepath.Join(taskBTmp, "b_secret.txt")
	if err := os.WriteFile(taskBSecret, []byte("task-B-secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	outsideTmp := filepath.Join(t.TempDir(), "global-tmp.txt")
	if err := os.WriteFile(outsideTmp, []byte("global-secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	escapeLink := filepath.Join(taskARun, "escape.txt")
	if err := os.Symlink(taskBSecret, escapeLink); err != nil {
		t.Fatal(err)
	}

	wrapped := wrapLocalFileTools(actool.DefaultTools(), taskARoot, "i11")
	byName := map[string]actool.CoreTool{}
	for _, tl := range wrapped {
		byName[tl.Name()] = tl
	}
	readTool := byName["Read"]
	lsTool := byName["LS"]
	if readTool == nil || lsTool == nil {
		t.Fatal("expected Read and LS tools")
	}

	tc := &actool.ToolContext{WorkingDir: taskARun}

	// Task A can read its own intent file and its own task .tmp file.
	inOwn, _ := json.Marshal(map[string]any{"file_path": "a.txt"})
	res, err := readTool.Call(context.Background(), inOwn, tc)
	if err != nil || res.IsError || !strings.Contains(res.Flatten(), "task-A-ok") {
		t.Fatalf("task A failed reading own file: %s %v", res.Flatten(), err)
	}
	inOwnTmp, _ := json.Marshal(map[string]any{"file_path": filepath.Join(taskATmp, "a_tmp.txt")})
	res, err = readTool.Call(context.Background(), inOwnTmp, tc)
	if err != nil || res.IsError || !strings.Contains(res.Flatten(), "task-A-tmp") {
		t.Fatalf("task A failed reading own tmp file: %s %v", res.Flatten(), err)
	}

	// Task A MUST NOT read Task B's temp file, host /tmp, traversal, or symlink escape.
	for _, blocked := range []string{
		taskBSecret,
		outsideTmp,
		"../../2/.tmp/b_secret.txt",
		escapeLink,
	} {
		inBlocked, _ := json.Marshal(map[string]any{"file_path": blocked})
		res, err = readTool.Call(context.Background(), inBlocked, tc)
		if err != nil {
			t.Fatalf("unexpected error for %q: %v", blocked, err)
		}
		if !res.IsError || strings.Contains(res.Flatten(), "task-B-secret") || strings.Contains(res.Flatten(), "global-secret") {
			t.Fatalf("task A unexpectedly accessed %q: %s", blocked, res.Flatten())
		}
	}

	// Task A MUST NOT list Task B's directory.
	inLSB, _ := json.Marshal(map[string]any{"path": taskBRoot})
	res, err = lsTool.Call(context.Background(), inLSB, tc)
	if err != nil || !res.IsError {
		t.Fatalf("task A unexpectedly listed task B dir: %s %v", res.Flatten(), err)
	}
}

func TestDefaultDisallowedTools(t *testing.T) {
	t.Setenv("ARTEX_ALLOW_MONITOR", "")
	if got := defaultDisallowedTools(); !reflect.DeepEqual(got, []string{"Monitor"}) {
		t.Fatalf("defaultDisallowedTools() = %v, want [Monitor]", got)
	}
	t.Setenv("ARTEX_ALLOW_MONITOR", "1")
	if got := defaultDisallowedTools(); len(got) != 0 {
		t.Fatalf("defaultDisallowedTools() with ARTEX_ALLOW_MONITOR=1 = %v, want empty", got)
	}
	t.Setenv("ARTEX_ALLOW_MONITOR", "0")
	if got := defaultDisallowedTools(); !reflect.DeepEqual(got, []string{"Monitor"}) {
		t.Fatalf("defaultDisallowedTools() with ARTEX_ALLOW_MONITOR=0 = %v, want [Monitor]", got)
	}
}

func envValueForTest(env []string, key string) string {
	prefix := key + "="
	for _, kv := range env {
		if strings.HasPrefix(kv, prefix) {
			return strings.TrimPrefix(kv, prefix)
		}
	}
	return ""
}

// Everything else in the shell honours the CA env vars proxyEnv exports. wget
// does not read any of them, so a plain `wget https://…` through the recording
// proxy failed certificate verification while curl and python worked.
func TestProxyEnvMakesWgetTrustTheMITMCA(t *testing.T) {
	dir := t.TempDir()
	ca := filepath.Join(dir, "mitmproxy-ca-cert.pem")
	if err := os.WriteFile(ca, []byte("-----BEGIN CERTIFICATE-----\nxx\n-----END CERTIFICATE-----\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	env := proxyEnv("http://127.0.0.1:8080", ca)
	if got := envValueForTest(env, "SSL_CERT_FILE"); got != ca {
		t.Fatalf("SSL_CERT_FILE = %q, want %q", got, ca)
	}
	rc := envValueForTest(env, "WGETRC")
	if rc == "" {
		t.Fatal("wget gets no WGETRC: it will fail TLS through the proxy")
	}
	body, err := os.ReadFile(rc)
	if err != nil {
		t.Fatalf("read wgetrc: %v", err)
	}
	if !strings.Contains(string(body), "ca_certificate = "+ca) {
		t.Fatalf("wgetrc does not name the CA: %q", string(body))
	}
}

// Without a CA (capture off) the environment must stay as it was.
func TestProxyEnvWithoutCANamesNoWgetRC(t *testing.T) {
	env := proxyEnv("http://127.0.0.1:8080", "")
	if got := envValueForTest(env, "WGETRC"); got != "" {
		t.Fatalf("WGETRC = %q, want empty", got)
	}
	if got := envValueForTest(env, "HTTPS_PROXY"); got != "http://127.0.0.1:8080" {
		t.Fatalf("HTTPS_PROXY = %q", got)
	}
}

func TestWorkerBudgetBlockStatesTheBudget(t *testing.T) {
	got := workerBudgetBlock(10 * time.Minute)
	if !strings.Contains(got, "600 seconds") {
		t.Fatalf("budget not stated in seconds: %q", got)
	}
	if !strings.Contains(got, "Write a fact") {
		t.Fatalf("budget block does not tell the worker to write back before the cut: %q", got)
	}
	if !strings.Contains(got, "budget") {
		t.Fatalf("budget block says nothing about the budget: %q", got)
	}
}

func TestWorkerBudgetBlockIsEmptyWithoutABudget(t *testing.T) {
	if got := workerBudgetBlock(0); got != "" {
		t.Fatalf("zero budget produced a block: %q", got)
	}
	if got := workerBudgetBlock(-1 * time.Minute); got != "" {
		t.Fatalf("negative budget produced a block: %q", got)
	}
	sys := workerSystem("", "", "/data", "/data/tasks/1/i1", false, DefaultFootprint())
	if strings.Contains(sys, "RUN BUDGET") {
		t.Fatalf("workerSystem must remain static without RUN BUDGET: %q", sys)
	}
}

func TestWorkerLaunchInputIncludesBudgetAndKeepsSystemStatic(t *testing.T) {
	t.Cleanup(func() { PromptOverride = nil })
	PromptOverride = nil

	d, es := retentionStore(t)
	var taskID int64
	if err := d.QueryRow(`SELECT id FROM tasks WHERE exploration_id=$1`, es.ID()).Scan(&taskID); err != nil {
		t.Fatal(err)
	}
	iid, err := es.AddIntent(map[string]any{"summary": "probe target"}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	intent, err := es.GetNode(iid)
	if err != nil {
		t.Fatal(err)
	}

	var captured []llm.CompletionRequest
	fake := budgetFakeProvider{complete: func(_ context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
		captured = append(captured, req)
		return assistantText("done"), "end_turn", llm.Usage{}, nil
	}}
	w := NewWorker(fake, "fake", t.TempDir(), nil, 128000, 3)
	w.SetNonStreaming(func() bool { return true })
	w.SetSettleTimeout(2 * time.Minute)
	w.SetRunTimeout(12 * time.Minute) // workDuration = 10m = 600s
	if _, _, err := w.Execute(t.Context(), "w1", taskID, d.Assets(), es, intent, nil, nil, nil, nil); err != nil {
		t.Fatalf("execute with budget: %v", err)
	}

	w.SetRunTimeout(0) // unlimited -> no RUN BUDGET block, but SystemPrompt stays identical
	if _, _, err := w.Execute(t.Context(), "w2", taskID, d.Assets(), es, intent, nil, nil, nil, nil); err != nil {
		t.Fatalf("execute without budget: %v", err)
	}

	if len(captured) != 2 {
		t.Fatalf("captured %d requests, want 2", len(captured))
	}
	sysWith := strings.Join(captured[0].System, "\n---\n")
	sysWithout := strings.Join(captured[1].System, "\n---\n")
	if sysWith != sysWithout {
		t.Fatalf("SystemPrompt changed when runTimeout varied; must remain static/cacheable")
	}
	if strings.Contains(sysWith, "RUN BUDGET") {
		t.Fatalf("RUN BUDGET leaked into static SystemPrompt")
	}
	collectUser := func(req llm.CompletionRequest) string {
		var parts []string
		for _, m := range req.Messages {
			if m.Role == llm.RoleUser {
				parts = append(parts, m.Text())
			}
		}
		return strings.Join(parts, "\n")
	}
	userWith := collectUser(captured[0])
	if !strings.Contains(userWith, "RUN BUDGET") || !strings.Contains(userWith, "600 seconds") {
		t.Fatalf("launchInput missing RUN BUDGET (600 seconds):\n%s", userWith)
	}
	userWithout := collectUser(captured[1])
	if strings.Contains(userWithout, "RUN BUDGET") {
		t.Fatalf("unlimited run unexpectedly included RUN BUDGET:\n%s", userWithout)
	}
}
