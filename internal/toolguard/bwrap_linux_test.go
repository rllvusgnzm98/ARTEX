//go:build linux

package toolguard

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	actool "github.com/Autumn-27/norma/tool"
)

func requireRealBwrap(t *testing.T) {
	t.Helper()
	if !runBwrapProbe(defaultBwrapPath) {
		t.Skip("real /usr/bin/bwrap user namespace sandbox unavailable in this environment")
	}
}

func TestBwrapSandboxIsolationAndReaping(t *testing.T) {
	requireRealBwrap(t)

	// Prepare a fake HOME with credential directories, an outside RO host dir,
	// a repo dir with config.json, and a task workDir + .tmp.
	fakeHome := t.TempDir()
	for _, rel := range []string{".ssh", ".aws", ".gnupg", ".kube", filepath.Join(".config", "gh")} {
		dir := filepath.Join(fakeHome, rel)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "secret"), []byte("top-secret-"+rel), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("HOME", fakeHome)

	// Create a non-/tmp host file to verify RO outside workDir (use a temp file
	// in /var/tmp if writable, or check /etc/hosts RO).
	roTarget := "/etc/artex-bwrap-ro-probe"
	var varTmpProbe string
	if d, err := os.MkdirTemp("/var/tmp", "artex-bwrap-ro-*"); err == nil {
		t.Cleanup(func() { _ = os.RemoveAll(d) })
		varTmpProbe = filepath.Join(d, "outside.txt")
		if err := os.WriteFile(varTmpProbe, []byte("ro-ok"), 0o644); err != nil {
			t.Fatal(err)
		}
		roTarget = filepath.Join(d, "should-fail")
	}

	// Custom hidden secret file and hidden directory.
	extraHideDir := t.TempDir()
	extraHideFile := filepath.Join(extraHideDir, "token.txt")
	if err := os.WriteFile(extraHideFile, []byte("hide-me"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Synthetic repo root with config.json and nested workDir.
	repoRoot := t.TempDir()
	if err := os.WriteFile(filepath.Join(repoRoot, "go.mod"), []byte("module test\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoRoot, "config.json"), []byte(`{"pg_dsn":"secret"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	workDir := filepath.Join(repoRoot, "data", "tasks", "1", "i1")
	if err := os.MkdirAll(workDir, 0o755); err != nil {
		t.Fatal(err)
	}

	// Also test ancestor masking: put fakeHome itself in HidePaths while
	// workDir2 lives under fakeHome/sub/work!
	nestedWork := filepath.Join(fakeHome, "sub", "work")
	if err := os.MkdirAll(nestedWork, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(fakeHome, "home-secret.txt"), []byte("home-secret"), 0o600); err != nil {
		t.Fatal(err)
	}

	t.Run("workDir_tmp_writable_RO_outside_and_hidden_secrets", func(t *testing.T) {
		cfg := Config{
			Timeout:   10 * time.Second,
			BwrapMode: "on",
			HidePaths: []string{extraHideFile, filepath.Join(repoRoot, "config.json")},
		}
		bash := WrapBash(actool.NewBash(), cfg)
		tc := &actool.ToolContext{WorkingDir: workDir}

		script := fmt.Sprintf(`
set -e
printf 'ok-work' > work_out.txt
printf 'ok-tmp' > "$TMPDIR/tmp_out.txt"
printf 'work=%%s|' "$(cat work_out.txt)"
printf 'tmp=%%s|' "$(cat "$TMPDIR/tmp_out.txt")"
if touch %q 2>/dev/null; then echo "RO_FAIL"; exit 1; else echo -n "ro=ok|"; fi
for p in %q %q %q %q %q %q %q; do
  if cat "$p" 2>/dev/null; then echo "LEAK:$p"; exit 1; fi
done
echo "hidden=ok"
`, roTarget,
			filepath.Join(fakeHome, ".ssh", "secret"),
			filepath.Join(fakeHome, ".aws", "secret"),
			filepath.Join(fakeHome, ".gnupg", "secret"),
			filepath.Join(fakeHome, ".kube", "secret"),
			filepath.Join(fakeHome, ".config", "gh", "secret"),
			extraHideFile,
			filepath.Join(repoRoot, "config.json"),
		)
		in, _ := json.Marshal(map[string]any{"command": script})
		res, err := bash.Call(context.Background(), in, tc)
		if err != nil || res.IsError {
			t.Fatalf("bwrap bash failed: %s %v", res.Flatten(), err)
		}
		want := "work=ok-work|tmp=ok-tmp|ro=ok|hidden=ok"
		if strings.TrimSpace(res.Flatten()) != want {
			t.Fatalf("got %q, want %q", res.Flatten(), want)
		}
		if varTmpProbe != "" {
			if _, err := os.Stat(roTarget); !os.IsNotExist(err) {
				t.Fatalf("outside file should not have been created: %v", err)
			}
		}
	})

	t.Run("ancestor_mask_preserves_workDir_and_tmpDir_writable", func(t *testing.T) {
		cfg := Config{
			Timeout:   10 * time.Second,
			BwrapMode: "on",
			HidePaths: []string{fakeHome},
		}
		bash := WrapBash(actool.NewBash(), cfg)
		tc := &actool.ToolContext{WorkingDir: nestedWork}

		script := fmt.Sprintf(`
set -e
printf 'nested-ok' > nested.txt
printf 'nested-tmp-ok' > "$TMPDIR/t.txt"
printf '%%s|%%s|' "$(cat nested.txt)" "$(cat "$TMPDIR/t.txt")"
if cat %q 2>/dev/null; then echo "LEAK"; exit 1; fi
echo "home_masked=ok"
`, filepath.Join(fakeHome, "home-secret.txt"))
		in, _ := json.Marshal(map[string]any{"command": script})
		res, err := bash.Call(context.Background(), in, tc)
		if err != nil || res.IsError {
			t.Fatalf("ancestor bwrap failed: %s %v", res.Flatten(), err)
		}
		if strings.TrimSpace(res.Flatten()) != "nested-ok|nested-tmp-ok|home_masked=ok" {
			t.Fatalf("unexpected output: %q", res.Flatten())
		}
	})

	t.Run("repo_config_auto_discovered_when_workDir_is_repo", func(t *testing.T) {
		cfg := Config{
			Timeout:   10 * time.Second,
			BwrapMode: "on",
		}
		bash := WrapBash(actool.NewBash(), cfg)
		tc := &actool.ToolContext{WorkingDir: repoRoot}
		in, _ := json.Marshal(map[string]any{"command": `touch rw.txt && if cat config.json 2>/dev/null; then echo LEAK; exit 1; fi; echo ok`})
		res, err := bash.Call(context.Background(), in, tc)
		if err != nil || res.IsError || strings.TrimSpace(res.Flatten()) != "ok" {
			t.Fatalf("expected repo config.json masked inside writable repoRoot: %s %v", res.Flatten(), err)
		}
	})

	t.Run("setsid_sleep_60_reaped_on_timeout", func(t *testing.T) {
		if _, err := exec.LookPath("setsid"); err != nil {
			t.Skip("setsid not available")
		}
		marker := "artex_bwrap_setsid_" + filepath.Base(t.TempDir())
		cfg := Config{
			Timeout:   400 * time.Millisecond,
			BwrapMode: "on",
		}
		cmd := exec.Command("bash", "-c", fmt.Sprintf(`setsid sh -c 'exec -a %s sleep 60' & sleep 5`, marker))
		cmd.Dir = workDir
		ctx, cancel := context.WithTimeout(context.Background(), 400*time.Millisecond)
		defer cancel()
		res := Run(ctx, cfg, cmd)
		if !res.TimedOut {
			t.Fatalf("expected timeout, got %+v", res)
		}
		time.Sleep(150 * time.Millisecond)
		if out, _ := exec.Command("pgrep", "-f", marker).Output(); strings.TrimSpace(string(out)) != "" {
			t.Fatalf("setsid child under bwrap survived timeout: pids=%s", string(out))
		}
	})

	t.Run("on_mode_fails_closed_when_bwrap_missing", func(t *testing.T) {
		orig := bwrapPath
		bwrapPath = filepath.Join(t.TempDir(), "missing-bwrap")
		t.Cleanup(func() { bwrapPath = orig })

		res := Run(context.Background(), Config{BwrapMode: "on"}, exec.Command("true"))
		if res.Err == nil || !strings.Contains(res.Err.Error(), "bwrap") {
			t.Fatalf("expected fail-closed error when bwrap missing, got %+v", res)
		}
	})
}
