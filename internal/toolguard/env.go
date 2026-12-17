package toolguard

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// MergeEnv overlays extra onto base, replacing existing entries with the same
// variable name instead of appending duplicates (POSIX getenv returns the
// first match, so duplicate TMPDIR entries would let host /tmp win).
func MergeEnv(base, extra []string) []string {
	if len(extra) == 0 {
		if len(base) == 0 {
			return nil
		}
		out := make([]string, len(base))
		copy(out, base)
		return out
	}
	normKey := func(kv string) (string, bool) {
		k, _, ok := strings.Cut(kv, "=")
		if !ok || k == "" {
			return "", false
		}
		if runtime.GOOS == "windows" {
			return strings.ToUpper(k), true
		}
		return k, true
	}
	out := make([]string, 0, len(base)+len(extra))
	idx := make(map[string]int, len(base)+len(extra))
	for _, kv := range base {
		k, ok := normKey(kv)
		if !ok {
			continue
		}
		if pos, exists := idx[k]; exists {
			out[pos] = kv
		} else {
			idx[k] = len(out)
			out = append(out, kv)
		}
	}
	for _, kv := range extra {
		k, ok := normKey(kv)
		if !ok {
			continue
		}
		if pos, exists := idx[k]; exists {
			out[pos] = kv
		} else {
			idx[k] = len(out)
			out = append(out, kv)
		}
	}
	return out
}

// TempEnvForDir creates dir (best effort) and returns environment overrides
// that direct standard toolchains and runtimes to use dir as their temp root.
func TempEnvForDir(dir string) []string {
	dir = strings.TrimSpace(dir)
	if dir == "" {
		return nil
	}
	if abs, err := filepath.Abs(dir); err == nil {
		dir = abs
	}
	_ = os.MkdirAll(dir, 0o755)
	return []string{
		"TMPDIR=" + dir,
		"TEMP=" + dir,
		"TMP=" + dir,
		"GOTMPDIR=" + dir,
	}
}

// EnsureTempEnv returns extra unchanged if it already defines TMPDIR; otherwise
// when workDir is non-empty it provisions <workDir>/.tmp and appends temp env
// overrides so commands never fall back to a shared host /tmp directory.
func EnsureTempEnv(workDir string, extra []string) []string {
	for _, kv := range extra {
		k, _, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		if strings.EqualFold(k, "TMPDIR") {
			return extra
		}
	}
	workDir = strings.TrimSpace(workDir)
	if workDir == "" {
		return extra
	}
	tmpDir := filepath.Join(workDir, ".tmp")
	out := make([]string, 0, len(extra)+4)
	out = append(out, extra...)
	out = append(out, TempEnvForDir(tmpDir)...)
	return out
}

// controlPlaneSecretEnv lists infrastructure and provider credentials held by
// the ARTEX control plane that agent-launched child processes (local Bash,
// local MCP stdio servers, custom command/script tools) must never inherit.
var controlPlaneSecretEnv = map[string]bool{
	"ARTEX_PG_DSN":             true,
	"POSTGRES_PASSWORD":        true,
	"ARTEX_PG_APP_PASSWORD":    true,
	"ARTEX_DOCKER_PROXY_TOKEN": true,
	"ARTEX_GATEWAY_TOKEN":      true,
	"ARTEX_CALLBACK_ADDR":      true,
	"OPENAI_API_KEY":           true,
	"ANTHROPIC_API_KEY":        true,
	"GEMINI_API_KEY":           true,
	"DEEPSEEK_API_KEY":         true,
	"AWS_SECRET_ACCESS_KEY":    true,
	"AWS_SESSION_TOKEN":        true,
	"GITHUB_TOKEN":             true,
	"GH_TOKEN":                 true,
}

// ScrubSecrets returns env without control-plane infrastructure or provider credentials.
func ScrubSecrets(env []string) []string {
	out := make([]string, 0, len(env))
	for _, kv := range env {
		k, _, _ := strings.Cut(kv, "=")
		if runtime.GOOS == "windows" {
			k = strings.ToUpper(k)
		}
		if controlPlaneSecretEnv[k] {
			continue
		}
		out = append(out, kv)
	}
	return out
}

// backgroundEnvOverrides prepares ToolContext.Env for delegation to norma's
// background task runner (which layers extra onto os.Environ() and deduplicates
// keeping the last entry): it scrubs any secrets from extra, ensures temp env,
// and appends empty "KEY=" overrides for any secret keys present in os.Environ().
func backgroundEnvOverrides(workDir string, extra []string) []string {
	clean := EnsureTempEnv(workDir, ScrubSecrets(extra))
	var secretClears []string
	seen := make(map[string]bool)
	for _, kv := range os.Environ() {
		k, _, ok := strings.Cut(kv, "=")
		if !ok || k == "" {
			continue
		}
		lookup := k
		if runtime.GOOS == "windows" {
			lookup = strings.ToUpper(k)
		}
		if controlPlaneSecretEnv[lookup] && !seen[lookup] {
			seen[lookup] = true
			secretClears = append(secretClears, k+"=")
		}
	}
	if len(secretClears) == 0 {
		return clean
	}
	return MergeEnv(clean, secretClears)
}
