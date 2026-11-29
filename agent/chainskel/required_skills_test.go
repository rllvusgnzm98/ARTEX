package chainskel

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSkillAutoBindingByChainTags(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("ARTEX_SKILL_DIR", dir)
	body := "---\nname: tunnel-recovery\ndescription: tunnel recovery\n---\n\nroute discipline\n"
	if err := os.MkdirAll(filepath.Join(dir, "tunnel-recovery"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "tunnel-recovery", "SKILL.md"), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	payload, _ := json.Marshal(map[string]any{"summary": "检查 chisel socks 隧道", "chain_tags": []string{"pivot"}})
	got := RequiredSkillsForIntent(payload)
	found := false
	for _, name := range got {
		found = found || name == "tunnel-recovery"
	}
	if !found {
		t.Fatalf("required skill missing: %v", got)
	}
	if guide := RequiredSkillInstructionsForIntent(payload); !strings.Contains(guide, "route discipline") {
		t.Fatalf("required skill body not injected: %s", guide)
	}
}

func TestRequiredSkillInstructionsHonorsVisibility(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("ARTEX_SKILL_DIR", dir)
	prev := SkillCatalogResolver
	t.Cleanup(func() { SkillCatalogResolver = prev })
	SkillCatalogResolver = func(string) (map[string]bool, map[string]string) {
		return map[string]bool{"tunnel-recovery": false}, nil
	}
	body := "---\nname: tunnel-recovery\ndescription: tunnel recovery\n---\n\nroute discipline\n"
	if err := os.MkdirAll(filepath.Join(dir, "tunnel-recovery"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "tunnel-recovery", "SKILL.md"), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	payload, _ := json.Marshal(map[string]any{"summary": "检查 chisel socks 隧道"})
	if guide := RequiredSkillInstructionsForIntent(payload); strings.Contains(guide, "route discipline") {
		t.Fatalf("disabled skill leaked: %s", guide)
	}
}
