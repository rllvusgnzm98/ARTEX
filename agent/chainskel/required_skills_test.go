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

func TestHuntSkillKeywordMap(t *testing.T) {
	cases := []struct {
		summary string
		want    string
	}{
		{"对订单接口做 idor 越权测试", "hunt-idor"},
		{"探测 URL fetch 参数的 SSRF 到云 metadata", "hunt-ssrf"},
		{"测试 redirect_uri 绕过的 oauth 流程", "hunt-oauth"},
		{"对登录表单做 sql注入 时间盲注验证", "hunt-sqli"},
		{"测试文件上传 webshell上传 面", "hunt-file-upload"},
		{"检查 shiro rememberMe 反序列化", "hunt-deserialization"},
		{"验证并发请求 race condition 造成超额扣款", "hunt-race-condition"},
	}
	for _, tc := range cases {
		payload, _ := json.Marshal(map[string]any{"summary": tc.summary})
		got := RequiredSkillsForIntent(payload)
		found := false
		for _, name := range got {
			if name == tc.want {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("summary %q → %v, want %s", tc.summary, got, tc.want)
		}
	}
}

// TestSkillAblation is the unit-level skills-on/off ablation: the same intent
// must inject the hunt-ssrf playbook only when the skill exists in the dir.
func TestSkillAblation(t *testing.T) {
	payload, _ := json.Marshal(map[string]any{"summary": "探测 URL fetch 参数的 SSRF 到云 metadata"})
	withSkill := t.TempDir()
	if err := os.MkdirAll(filepath.Join(withSkill, "hunt-ssrf"), 0o755); err != nil {
		t.Fatal(err)
	}
	body := "---\nname: hunt-ssrf\ndescription: ssrf hunting\n---\n\nOOB-Or-It-Didn't-Happen Gate\n"
	if err := os.WriteFile(filepath.Join(withSkill, "hunt-ssrf", "SKILL.md"), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ARTEX_SKILL_DIR", withSkill)
	on := RequiredSkillInstructionsForIntent(payload)
	if !strings.Contains(on, "OOB-Or-It-Didn't-Happen Gate") {
		t.Fatalf("skills-on run missing hunt-ssrf body: %s", on)
	}
	t.Setenv("ARTEX_SKILL_DIR", t.TempDir())
	off := RequiredSkillInstructionsForIntent(payload)
	if strings.Contains(off, "OOB-Or-It-Didn't-Happen Gate") {
		t.Fatalf("skills-off run leaked hunt-ssrf body: %s", off)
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
