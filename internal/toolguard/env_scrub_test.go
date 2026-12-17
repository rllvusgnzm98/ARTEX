package toolguard

import (
	"os"
	"strings"
	"testing"
)

func TestScrubSecretsDropsAllCredentials(t *testing.T) {
	secrets := []string{
		"ARTEX_PG_DSN",
		"POSTGRES_PASSWORD",
		"ARTEX_PG_APP_PASSWORD",
		"ARTEX_DOCKER_PROXY_TOKEN",
		"ARTEX_GATEWAY_TOKEN",
		"ARTEX_CALLBACK_ADDR",
		"OPENAI_API_KEY",
		"ANTHROPIC_API_KEY",
		"GEMINI_API_KEY",
		"DEEPSEEK_API_KEY",
		"AWS_SECRET_ACCESS_KEY",
		"AWS_SESSION_TOKEN",
		"GITHUB_TOKEN",
		"GH_TOKEN",
	}
	in := []string{"PATH=/bin"}
	for _, k := range secrets {
		in = append(in, k+"=secret-val")
	}
	in = append(in, "HOME=/tmp", "ARTEX_UA=Mozilla/5.0")

	got := strings.Join(ScrubSecrets(in), " ")
	if got != "PATH=/bin HOME=/tmp ARTEX_UA=Mozilla/5.0" {
		t.Fatalf("ScrubSecrets = %q", got)
	}
}

func TestBackgroundEnvOverridesClearsProcessSecrets(t *testing.T) {
	t.Setenv("ARTEX_PG_DSN", "postgres://user:pass@localhost/db")
	t.Setenv("OPENAI_API_KEY", "sk-secret")
	t.Setenv("GH_TOKEN", "ghp_secret")
	t.Setenv("ARTEX_CALLBACK_ADDR", "127.0.0.1:9999")

	workDir := t.TempDir()
	overrides := backgroundEnvOverrides(workDir, []string{"CUSTOM_VAR=1", "OPENAI_API_KEY=leak-in-extra"})

	merged := MergeEnv(os.Environ(), overrides)
	vals := make(map[string]string, len(merged))
	for _, kv := range merged {
		if k, v, ok := strings.Cut(kv, "="); ok {
			vals[k] = v
		}
	}
	for _, k := range []string{"ARTEX_PG_DSN", "OPENAI_API_KEY", "GH_TOKEN", "ARTEX_CALLBACK_ADDR"} {
		if vals[k] != "" {
			t.Fatalf("secret %s leaked into background env: %q", k, vals[k])
		}
	}
	if vals["CUSTOM_VAR"] != "1" {
		t.Fatalf("missing CUSTOM_VAR: %q", vals["CUSTOM_VAR"])
	}
	if !strings.HasSuffix(vals["TMPDIR"], ".tmp") {
		t.Fatalf("expected isolated TMPDIR, got %q", vals["TMPDIR"])
	}
}
