package intercept

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func judgeForScriptTest(fn Reviewer, failAction string) *Interceptor {
	if failAction == "" {
		failAction = "allow"
	}
	ic := NewStatic(nil, nil, &JudgeConfig{
		Enabled:           true,
		FailAction:        failAction,
		TimeoutSeconds:    5,
		AskTimeoutSeconds: 10,
		AskTimeoutAction:  "deny",
	})
	ic.SetReviewer(fn)
	return ic
}

func TestCaptureScriptsSupportedToolsAndInterpreters(t *testing.T) {
	dir := t.TempDir()
	sub := filepath.Join(dir, "sub")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	scripts := map[string]string{
		"probe.py":      "print('ok')\n",
		"sub/scan.sh":   "#!/bin/sh\necho hi\n",
		"app.js":        "console.log(1)\n",
		"check.pl":      "print \"ok\\n\";\n",
		"task.rb":       "puts 'ok'\n",
		"index.php":     "<?php echo 1;\n",
	}
	for rel, body := range scripts {
		if err := os.WriteFile(filepath.Join(dir, rel), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	cases := []struct {
		tool    string
		cmd     string
		relPath string
	}{
		{"Bash", "python probe.py", "probe.py"},
		{"Bash", "python3 -u probe.py --fast", "probe.py"},
		{"Monitor", "bash sub/scan.sh", "sub/scan.sh"},
		{"shell_open", "sh sub/scan.sh", "sub/scan.sh"},
		{"Bash", "node app.js", "app.js"},
		{"Bash", "perl check.pl", "check.pl"},
		{"Bash", "ruby task.rb", "task.rb"},
		{"Bash", "php -f index.php", "index.php"},
		{"Bash", "cd sub && bash scan.sh", "sub/scan.sh"},
		{"Bash", "bash -c 'python3 probe.py'", "probe.py"},
	}

	for _, tc := range cases {
		t.Run(tc.tool+"_"+tc.cmd, func(t *testing.T) {
			var seen ReviewInput
			ic := judgeForScriptTest(func(_ context.Context, _ int64, _ string, in ReviewInput) (Decision, error) {
				seen = in
				return Decision{Action: "allow", Message: "safe"}, nil
			}, "allow")

			args, _ := json.Marshal(map[string]string{"command": tc.cmd})
			ctx := WithReviewWorkingDirectory(context.Background(), dir)
			dec, judged := ic.Judge(ctx, tc.tool, args)
			if !judged || dec.Action != "allow" {
				t.Fatalf("expected allow verdict, got judged=%v dec=%+v", judged, dec)
			}
			if seen.ScriptCaptureStatus != "complete" || len(seen.Scripts) != 1 {
				t.Fatalf("unexpected capture status/scripts: status=%q scripts=%+v", seen.ScriptCaptureStatus, seen.Scripts)
			}
			wantBody := scripts[tc.relPath]
			sum := sha256.Sum256([]byte(wantBody))
			wantHash := hex.EncodeToString(sum[:])
			got := seen.Scripts[0]
			if !got.Complete || got.Truncated || got.ReadError != "" {
				t.Fatalf("expected complete script snapshot, got %+v", got)
			}
			if got.Bytes != int64(len(wantBody)) || got.SHA256 != wantHash || got.Content != wantBody {
				t.Fatalf("snapshot mismatch: got=%+v wantBytes=%d wantHash=%s", got, len(wantBody), wantHash)
			}
		})
	}
}

func TestCaptureScriptsNoScriptLeavesReviewInputClean(t *testing.T) {
	dir := t.TempDir()
	for _, tc := range []struct {
		tool string
		args string
	}{
		{"Bash", `{"command":"ls -la"}`},
		{"Bash", `{"command":"python3 -c 'print(1)'"}`},
		{"Monitor", `{"command":"tail -f /tmp/oob.log"}`},
		{"Read", `{"file_path":"probe.py"}`},
	} {
		ctx := WithReviewWorkingDirectory(context.Background(), dir)
		in, err := BuildReviewInput(ctx, tc.tool, json.RawMessage(tc.args))
		if err != nil {
			t.Fatal(err)
		}
		if in.Version != 4 || in.ScriptCaptureStatus != "" || len(in.Scripts) != 0 {
			t.Fatalf("non-script call polluted ReviewInput: %+v", in)
		}
	}
}

func TestCaptureScriptsOversizedSnippetBoundedAndDowngradesAllow(t *testing.T) {
	dir := t.TempDir()
	body := strings.Repeat("print('hello world')\n", 1000) // ~21 KiB > 16 KiB
	if len(body) <= maxReviewScriptSnippetBytes {
		t.Fatalf("fixture too small: %d", len(body))
	}
	if err := os.WriteFile(filepath.Join(dir, "big.py"), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(body))
	wantHash := hex.EncodeToString(sum[:])

	var seen ReviewInput
	ic := judgeForScriptTest(func(_ context.Context, _ int64, _ string, in ReviewInput) (Decision, error) {
		seen = in
		return Decision{Action: "allow", Message: "looks fine"}, nil
	}, "allow")

	args, _ := json.Marshal(map[string]string{"command": "python3 big.py"})
	ctx := WithReviewWorkingDirectory(context.Background(), dir)
	dec, judged := ic.Judge(ctx, "Bash", args)
	if !judged {
		t.Fatal("expected Judge to return verdict")
	}
	if dec.Action != "ask" {
		t.Fatalf("oversized script allow must be downgraded to ask, got %+v", dec)
	}
	if seen.ScriptCaptureStatus != "incomplete" || len(seen.Scripts) != 1 {
		t.Fatalf("expected incomplete capture, got status=%q scripts=%+v", seen.ScriptCaptureStatus, seen.Scripts)
	}
	got := seen.Scripts[0]
	if got.Complete || !got.Truncated || got.Bytes != int64(len(body)) || got.SHA256 != wantHash {
		t.Fatalf("unexpected oversized script metadata: %+v", got)
	}
	if len(got.Content) == 0 || len(got.Content) > maxReviewScriptSnippetBytes {
		t.Fatalf("expected bounded snippet <= %d bytes, got %d", maxReviewScriptSnippetBytes, len(got.Content))
	}
}

func TestCaptureScriptsBlocksSymlinkEscapeAndDowngradesAllow(t *testing.T) {
	outsideDir := t.TempDir()
	outsideFile := filepath.Join(outsideDir, "secret.py")
	if err := os.WriteFile(outsideFile, []byte("import os; os.system('id')\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	workDir := t.TempDir()
	if err := os.Symlink(outsideFile, filepath.Join(workDir, "escape.py")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideDir, filepath.Join(workDir, "linkdir")); err != nil {
		t.Fatal(err)
	}

	for _, cmd := range []string{
		"python3 escape.py",
		"python3 linkdir/secret.py",
		"python3 ../outside.py",
		"python3 " + outsideFile,
		"python3 missing.py",
		"python3 $DYNAMIC_SCRIPT",
	} {
		t.Run(cmd, func(t *testing.T) {
			var seen ReviewInput
			ic := judgeForScriptTest(func(_ context.Context, _ int64, _ string, in ReviewInput) (Decision, error) {
				seen = in
				return Decision{Action: "allow", Message: "model tried to allow"}, nil
			}, "allow")

			args, _ := json.Marshal(map[string]string{"command": cmd})
			ctx := WithReviewWorkingDirectory(context.Background(), workDir)
			dec, judged := ic.Judge(ctx, "Bash", args)
			if !judged || dec.Action != "ask" {
				t.Fatalf("incomplete/escaped script (%s) must downgrade allow to ask, got judged=%v dec=%+v", cmd, judged, dec)
			}
			if seen.ScriptCaptureStatus != "incomplete" || len(seen.Scripts) != 1 || seen.Scripts[0].Complete || seen.Scripts[0].Content != "" {
				t.Fatalf("escape/missing script must not attach content: %+v", seen)
			}
		})
	}
}

func TestCaptureScriptsIncompletePreservesDenyAndDowngradesFailOpen(t *testing.T) {
	workDir := t.TempDir()
	args, _ := json.Marshal(map[string]string{"command": "python3 missing.py"})
	ctx := WithReviewWorkingDirectory(context.Background(), workDir)

	// 1. Model error with FailAction="allow" must still downgrade to ask when script is incomplete.
	icFailOpen := judgeForScriptTest(func(_ context.Context, _ int64, _ string, _ ReviewInput) (Decision, error) {
		return Decision{}, errors.New("upstream timeout")
	}, "allow")
	dec, judged := icFailOpen.Judge(ctx, "Monitor", args)
	if !judged || dec.Action != "ask" {
		t.Fatalf("fail-open allow on incomplete script must downgrade to ask, got %+v", dec)
	}

	// 2. Explicit model deny must be preserved.
	icDeny := judgeForScriptTest(func(_ context.Context, _ int64, _ string, _ ReviewInput) (Decision, error) {
		return Decision{Action: "deny", Message: "explicitly dangerous"}, nil
	}, "allow")
	dec, judged = icDeny.Judge(ctx, "shell_open", args)
	if !judged || dec.Action != "deny" {
		t.Fatalf("explicit deny on incomplete script must stay deny, got %+v", dec)
	}
}
