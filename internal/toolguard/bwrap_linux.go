//go:build linux

package toolguard

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

const defaultBwrapPath = "/usr/bin/bwrap"

var (
	bwrapPath      = defaultBwrapPath
	bwrapProbeOnce sync.Once
	bwrapProbeOK   bool
)

type hideTarget struct {
	path  string
	isDir bool
}

func bwrapModeActive(mode string) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "", "off", "0", "false", "no":
		return false, nil
	case "on", "1", "true", "yes":
		if err := checkBwrapBinary(bwrapPath); err != nil {
			return false, err
		}
		return true, nil
	case "auto":
		return probeBwrapAvailable(bwrapPath), nil
	default:
		return false, fmt.Errorf("invalid %s mode %q", EnvBwrapSandbox, mode)
	}
}

func checkBwrapBinary(bin string) error {
	info, err := os.Stat(bin)
	if err != nil {
		return fmt.Errorf("bwrap sandbox enabled but %s unavailable: %w", bin, err)
	}
	if info.IsDir() || info.Mode()&0o111 == 0 {
		return fmt.Errorf("bwrap sandbox enabled but %s is not executable", bin)
	}
	return nil
}

func probeBwrapAvailable(bin string) bool {
	if bin != defaultBwrapPath {
		return runBwrapProbe(bin)
	}
	bwrapProbeOnce.Do(func() {
		bwrapProbeOK = runBwrapProbe(bin)
	})
	return bwrapProbeOK
}

func runBwrapProbe(bin string) bool {
	if checkBwrapBinary(bin) != nil {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	probeCmd := exec.CommandContext(ctx, bin,
		"--share-net", "--unshare-pid", "--die-with-parent", "--new-session",
		"--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc", "--tmpfs", "/tmp",
		"--", "/bin/true",
	)
	return probeCmd.Run() == nil
}

// wrapWithBwrap optionally wraps cmd inside /usr/bin/bwrap according to cfg.BwrapMode.
func wrapWithBwrap(cfg Config, cmd *exec.Cmd) (*exec.Cmd, error) {
	if cmd == nil {
		return nil, fmt.Errorf("nil cmd")
	}
	if cmd.Err != nil {
		return nil, cmd.Err
	}
	use, err := bwrapModeActive(cfg.BwrapMode)
	if err != nil || !use {
		return cmd, err
	}

	args := buildBwrapArgs(cfg, cmd)
	wrapped := *cmd
	wrapped.Path = bwrapPath
	wrapped.Args = append([]string{bwrapPath}, args...)
	wrapped.Err = nil
	return &wrapped, nil
}

func buildBwrapArgs(cfg Config, cmd *exec.Cmd) []string {
	workDir := cleanAbsDir(cmd.Dir)
	tmpDir := cleanAbsDir(tmpDirFromCmd(cmd))
	if tmpDir == "/tmp" {
		tmpDir = ""
	}
	if tmpDir != "" {
		if info, err := os.Stat(tmpDir); err != nil || !info.IsDir() {
			tmpDir = ""
		}
	}

	args := []string{
		"--share-net",
		"--unshare-pid",
		"--die-with-parent",
		"--new-session",
		"--ro-bind", "/", "/",
		"--dev", "/dev",
		"--proc", "/proc",
		"--tmpfs", "/tmp",
	}

	hides := collectHideTargets(cfg, workDir, tmpDir)
	var groupA, groupB, groupC []hideTarget
	for _, h := range hides {
		if h.path == workDir || h.path == tmpDir {
			continue
		}
		inWork := workDir != "" && isSubpath(workDir, h.path)
		inTmp := tmpDir != "" && isSubpath(tmpDir, h.path)
		if !inWork && !inTmp {
			// Outside both workDir and tmpDir (including any ancestor of workDir/tmpDir).
			groupA = append(groupA, h)
			continue
		}
		if inWork && tmpDir != "" && isSubpath(h.path, tmpDir) {
			// Inside workDir and an ancestor of tmpDir: apply after workDir bind, before tmpDir bind.
			groupB = append(groupB, h)
			continue
		}
		if (workDir != "" && isSubpath(h.path, workDir)) || (tmpDir != "" && isSubpath(h.path, tmpDir)) {
			// Safety guard: never mask an ancestor of workDir/tmpDir after binding.
			groupA = append(groupA, h)
			continue
		}
		groupC = append(groupC, h)
	}

	args = appendHideArgs(args, groupA)
	if workDir != "" {
		args = append(args, "--bind", workDir, workDir)
	}
	args = appendHideArgs(args, groupB)
	if tmpDir != "" && tmpDir != workDir {
		args = append(args, "--bind", tmpDir, tmpDir)
	}
	args = appendHideArgs(args, groupC)

	if workDir != "" {
		args = append(args, "--chdir", workDir)
	}

	cmdArgs := cmd.Args
	if len(cmdArgs) == 0 {
		cmdArgs = []string{cmd.Path}
	} else {
		cmdArgs = append([]string{cmd.Path}, cmdArgs[1:]...)
	}
	args = append(args, "--")
	args = append(args, cmdArgs...)
	return args
}

func appendHideArgs(args []string, targets []hideTarget) []string {
	sort.Slice(targets, func(i, j int) bool {
		if len(targets[i].path) != len(targets[j].path) {
			return len(targets[i].path) < len(targets[j].path)
		}
		return targets[i].path < targets[j].path
	})
	for _, h := range targets {
		if h.isDir {
			args = append(args, "--tmpfs", h.path)
		} else {
			args = append(args, "--ro-bind", "/dev/null", h.path)
		}
	}
	return args
}

func collectHideTargets(cfg Config, workDir, tmpDir string) []hideTarget {
	var raw []string
	if home := resolveHomeDir(); home != "" {
		raw = append(raw,
			filepath.Join(home, ".ssh"),
			filepath.Join(home, ".aws"),
			filepath.Join(home, ".gnupg"),
			filepath.Join(home, ".kube"),
			filepath.Join(home, ".config", "gh"),
		)
	}
	raw = append(raw, discoverRepoConfigs(workDir)...)
	raw = append(raw, cfg.HidePaths...)

	seen := make(map[string]bool, len(raw)*2)
	var out []hideTarget
	add := func(p string) {
		abs := cleanAbsPath(p)
		if abs == "" || abs == "/" || abs == "/tmp" || abs == "/dev" || abs == "/proc" || seen[abs] {
			return
		}
		linfo, err := os.Lstat(abs)
		if err != nil {
			return
		}
		isDir := linfo.IsDir()
		if info, err := os.Stat(abs); err == nil {
			isDir = info.IsDir()
		}
		seen[abs] = true
		out = append(out, hideTarget{path: abs, isDir: isDir})
	}
	for _, p := range raw {
		add(p)
		abs := cleanAbsPath(p)
		if abs == "" {
			continue
		}
		if resolved, err := filepath.EvalSymlinks(abs); err == nil && resolved != abs {
			if resolved != workDir && resolved != tmpDir &&
				(workDir == "" || !isSubpath(resolved, workDir)) &&
				(tmpDir == "" || !isSubpath(resolved, tmpDir)) {
				add(resolved)
			}
		}
	}
	return out
}

func discoverRepoConfigs(workDir string) []string {
	var out []string
	if wd, err := os.Getwd(); err == nil && wd != "" {
		out = append(out, filepath.Join(wd, "config.json"))
		out = append(out, findRepoConfigUpwards(wd)...)
	}
	if exe, err := os.Executable(); err == nil && exe != "" {
		out = append(out, filepath.Join(filepath.Dir(exe), "config.json"))
	}
	if workDir != "" {
		out = append(out, findRepoConfigUpwards(workDir)...)
	}
	return out
}

func findRepoConfigUpwards(start string) []string {
	dir := cleanAbsPath(start)
	if dir == "" {
		return nil
	}
	var out []string
	for range 8 {
		cfgPath := filepath.Join(dir, "config.json")
		if _, err := os.Lstat(cfgPath); err == nil {
			if hasRepoMarker(dir) {
				out = append(out, cfgPath)
			}
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	return out
}

func hasRepoMarker(dir string) bool {
	for _, marker := range []string{"go.mod", ".git", "cmd/artex"} {
		if _, err := os.Lstat(filepath.Join(dir, marker)); err == nil {
			return true
		}
	}
	return false
}

func resolveHomeDir() string {
	if h := strings.TrimSpace(os.Getenv("HOME")); h != "" {
		return h
	}
	h, _ := os.UserHomeDir()
	return strings.TrimSpace(h)
}

func tmpDirFromCmd(cmd *exec.Cmd) string {
	if cmd == nil {
		return ""
	}
	if cmd.Env == nil {
		return strings.TrimSpace(os.Getenv("TMPDIR"))
	}
	var val string
	for _, kv := range cmd.Env {
		if k, v, ok := strings.Cut(kv, "="); ok && k == "TMPDIR" {
			val = v
		}
	}
	return strings.TrimSpace(val)
}

func cleanAbsPath(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return ""
	}
	abs, err := filepath.Abs(p)
	if err != nil {
		return filepath.Clean(p)
	}
	return filepath.Clean(abs)
}

func cleanAbsDir(p string) string {
	abs := cleanAbsPath(p)
	if abs == "" {
		return ""
	}
	if info, err := os.Stat(abs); err != nil || !info.IsDir() {
		return ""
	}
	return abs
}

func isSubpath(parent, child string) bool {
	if parent == "" || child == "" {
		return false
	}
	rel, err := filepath.Rel(parent, child)
	return err == nil && rel != "." && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}
