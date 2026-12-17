package toolguard

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"

	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

const outputLimitNote = "\n\n[output truncated at capture limit]"

type guardedBashTool struct {
	base actool.CoreTool
	cfg  Config
}

// NewBash returns a guarded Bash tool configured from environment variables.
func NewBash() actool.CoreTool {
	return WrapBash(actool.NewBash(), FromEnv())
}

// WrapBash wraps base (defaulting to actool.NewBash() if nil) with toolguard
// resource limits, secret scrubbing, per-task temp isolation, and optional
// bubblewrap sandboxing while preserving base's metadata, schema, permissions,
// concurrency classification, and background task semantics.
func WrapBash(base actool.CoreTool, cfg Config) actool.CoreTool {
	if base == nil {
		base = actool.NewBash()
	}
	return &guardedBashTool{
		base: base,
		cfg:  cfg.withDefaults(),
	}
}

func (g *guardedBashTool) Name() string { return g.base.Name() }

func (g *guardedBashTool) Description() string { return g.base.Description() }

func (g *guardedBashTool) Prompt() string { return g.base.Prompt() }

func (g *guardedBashTool) InputSchema() map[string]any { return g.base.InputSchema() }

func (g *guardedBashTool) IsReadOnly(in json.RawMessage) bool { return g.base.IsReadOnly(in) }

func (g *guardedBashTool) IsConcurrencySafe(in json.RawMessage) bool {
	return g.base.IsConcurrencySafe(in)
}

func (g *guardedBashTool) CheckPermissions(ctx context.Context, in json.RawMessage, pc permission.Context) permission.Decision {
	return g.base.CheckPermissions(ctx, in, pc)
}

func (g *guardedBashTool) Call(ctx context.Context, input json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	var in struct {
		Command         string `json:"command"`
		TimeoutMS       int    `json:"timeout_ms"`
		RunInBackground bool   `json:"run_in_background"`
	}
	if err := json.Unmarshal(input, &in); err != nil {
		return actool.Result{}, err
	}
	if strings.TrimSpace(in.Command) == "" {
		return actool.Errorf("Error: command is required"), nil
	}

	// Enforce the base tool's permission floor (catastrophic command deny)
	// even when called outside norma's permission pipeline.
	if dec := g.base.CheckPermissions(ctx, input, permission.Context{}); dec.Behavior == permission.Deny {
		return actool.Errorf(dec.Message), nil
	}

	// Background execution delegates to base.Call with a cloned ToolContext so
	// tc.Tasks, TaskOutput, TaskStop, and agent/deathmanifest.go work identically,
	// while stripping infrastructure/provider secrets and isolating TMPDIR.
	if in.RunInBackground && tc != nil && tc.Tasks != nil && !actool.BackgroundTasksDisabled() {
		cloned := *tc
		cloned.Env = backgroundEnvOverrides(tc.WorkingDir, tc.Env)
		return g.base.Call(ctx, input, &cloned)
	}

	timeout := g.cfg.ResolveTimeout(in.TimeoutMS)
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	shell, flags := platformShellCmd()
	cmd := exec.Command(shell, append(flags, in.Command)...)
	baseEnv := ScrubSecrets(os.Environ())
	if tc != nil {
		cmd.Dir = tc.WorkingDir
		extra := EnsureTempEnv(tc.WorkingDir, ScrubSecrets(tc.Env))
		cmd.Env = MergeEnv(baseEnv, extra)
	} else {
		cmd.Env = baseEnv
	}

	res := Run(cctx, g.cfg, cmd)
	out := actool.Capture(tc, res.Output)
	if res.OutputTruncated {
		out += outputLimitNote
	}
	if res.MemoryKilled {
		if strings.TrimSpace(out) == "" {
			out = "(no output)"
		}
		return actool.Errorf(out + "\n\n" + FormatMemoryKilled(res.PeakMemoryBytes, res.MemoryLimitBytes, res.KilledByCgroup)), nil
	}
	if res.TimedOut {
		return actool.Errorf(out + timeoutNote(timeout)), nil
	}
	if ctx.Err() != nil {
		return actool.Errorf("Error: " + ctx.Err().Error()), nil
	}
	if res.Err != nil {
		if res.ExitCode >= 0 {
			if strings.TrimSpace(out) == "" {
				out = "(no output)"
			}
			return actool.Errorf(fmt.Sprintf("%s\n\n[exit code %d]", out, res.ExitCode)), nil
		}
		return actool.Errorf(fmt.Sprintf("%s\n\n[failed to run: %v]", out, res.Err)), nil
	}
	if strings.TrimSpace(out) == "" {
		out = "(command produced no output)"
	}
	return actool.Text(out), nil
}

func platformShellCmd() (string, []string) {
	if runtime.GOOS == "windows" {
		return "powershell", []string{"-NoProfile", "-NonInteractive", "-Command"}
	}
	return "bash", []string{"-c"}
}

func timeoutNote(limit time.Duration) string {
	return fmt.Sprintf("\n\n[command timed out (configured limit %s)]", limit)
}
