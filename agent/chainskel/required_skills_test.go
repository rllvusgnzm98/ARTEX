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

func TestRequiredSkillsTask1631Regressions(t *testing.T) {
	containsSkill := func(got []string, target string) bool {
		for _, s := range got {
			if s == target {
				return true
			}
		}
		return false
	}

	cases := []struct {
		name      string
		payload   map[string]any
		forbidden []string
	}{
		{
			name: "I#68464 OpenSSH enum with parenthetical candidate wordlist must not bind weblogic-java-rce or windows-ad-postex",
			payload: map[string]any{
				"summary":        "对 192.168.111.10:22 OpenSSH 枚举常见账户与弱口令 (root/ubuntu/admin/ctf/user/weblogic/tomcat/redis/mysql)",
				"chain_tags":     []string{"recon"},
				"execution_mode": "recon",
			},
			forbidden: []string{"weblogic-java-rce", "windows-ad-postex"},
		},
		{
			name: "I#68472 pure Linux SSH intent mentioning downstream 域内 Win10 must not bind windows-ad-postex",
			payload: map[string]any{
				"summary":        "利用 SSH 凭据登录 Linux 跳板机 192.168.111.12，收集网段路由与本地配置以寻找通往域内 Win10 的入口",
				"chain_tags":     []string{"pivot"},
				"execution_mode": "target",
			},
			forbidden: []string{"windows-ad-postex", "weblogic-java-rce"},
		},
		{
			name: "I#68474 pure Linux Redis intent mentioning downstream 域内 Win10/域控 must not bind windows-ad-postex",
			payload: map[string]any{
				"summary":        "探测 Linux 主机 192.168.111.15:6379 Redis 未授权写入 SSH 公钥，获取立足点以便后续定位域内 Win10 与域控",
				"chain_tags":     []string{"web", "pivot"},
				"execution_mode": "exploit",
			},
			forbidden: []string{"windows-ad-postex", "weblogic-java-rce"},
		},
		{
			name: "I#68478 pure Linux Laravel intent mentioning downstream 域内 Win10 must not bind windows-ad-postex",
			payload: map[string]any{
				"summary":        "测试 Linux Nginx/PHP Laravel 站点 .env 泄露与 RCE，为进一步触达域内 Win10 提取内网凭据",
				"chain_tags":     []string{"web"},
				"execution_mode": "exploit",
			},
			forbidden: []string{"windows-ad-postex", "weblogic-java-rce"},
		},
		{
			name: "I#68506 pure IIS HTTP path scan mentioning downstream 域内 Win10 must not bind windows-ad-postex",
			payload: map[string]any{
				"summary":        "对 192.168.111.20:80 IIS Web 服务做 HTTP 目录与敏感路径扫描，寻找通往域内 Win10 的跳板",
				"chain_tags":     []string{"recon"},
				"execution_mode": "recon",
			},
			forbidden: []string{"windows-ad-postex", "weblogic-java-rce"},
		},
		{
			name: "standalone slash-delimited wordlist without parens must not bind weblogic-java-rce",
			payload: map[string]any{
				"summary":        "OpenSSH 常见用户字典爆破 root/ubuntu/admin/ctf/user/weblogic/tomcat/redis/mysql",
				"chain_tags":     []string{"identity"},
				"execution_mode": "target",
			},
			forbidden: []string{"weblogic-java-rce", "windows-ad-postex"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw, err := json.Marshal(tc.payload)
			if err != nil {
				t.Fatal(err)
			}
			got := RequiredSkillsForIntent(raw)
			for _, bad := range tc.forbidden {
				if containsSkill(got, bad) {
					t.Fatalf("payload %s unexpectedly bound %q in %v", string(raw), bad, got)
				}
			}
			guide := SkillGuideForIntent(raw)
			for _, line := range strings.Split(guide, "\n") {
				if strings.Contains(line, "[高匹配]") {
					for _, bad := range tc.forbidden {
						if strings.Contains(line, bad) {
							t.Fatalf("SkillGuideForIntent priority line leaked %q: %s", bad, line)
						}
					}
				}
			}
		})
	}
}

func TestRequiredSkillsWebLogicAndADPositives(t *testing.T) {
	containsSkill := func(got []string, target string) bool {
		for _, s := range got {
			if s == target {
				return true
			}
		}
		return false
	}

	cases := []struct {
		name    string
		payload map[string]any
		want    string
	}{
		{
			name: "real WebLogic wls-wsat intent binds weblogic-java-rce",
			payload: map[string]any{
				"summary":        "经跳板破袭 192.168.3.34:7001 WebLogic wls-wsat CVE-2017-10271",
				"chain_tags":     []string{"web"},
				"execution_mode": "exploit",
			},
			want: "weblogic-java-rce",
		},
		{
			name: "real WebLogic IIOP intent binds weblogic-java-rce",
			payload: map[string]any{
				"summary":        "验证 192.168.3.34:7001 (WebLogic) IIOP 反序列化",
				"chain_tags":     []string{"web"},
				"execution_mode": "validate",
			},
			want: "weblogic-java-rce",
		},
		{
			name: "AD intent with ad chain_tag binds windows-ad-postex",
			payload: map[string]any{
				"summary":        "枚举域内 Win10 共享与本地权限",
				"chain_tags":     []string{"ad"},
				"execution_mode": "post_exploitation",
			},
			want: "windows-ad-postex",
		},
		{
			name: "AD intent with Kerberos/NTDS/impacket- binds windows-ad-postex",
			payload: map[string]any{
				"summary":        "使用 impacket-secretsdump 与 Kerberos 票据导出域控 NTDS.dit",
				"chain_tags":     []string{"pivot"},
				"execution_mode": "post_exploitation",
			},
			want: "windows-ad-postex",
		},
		{
			name: "Windows xp_cmdshell + BloodHound Active Directory binds windows-ad-postex",
			payload: map[string]any{
				"summary":        "利用 MSSQL xp_cmdshell 执行并结合 BloodHound 分析 Active Directory",
				"chain_tags":     []string{"priv"},
				"execution_mode": "post_exploitation",
			},
			want: "windows-ad-postex",
		},
		{
			name: "SMB/WinRM lateral movement binds windows-ad-postex",
			payload: map[string]any{
				"summary":        "通过 SMB / WinRM 横向移动至 192.168.52.20 域成员主机",
				"chain_tags":     []string{"pivot"},
				"execution_mode": "post_exploitation",
			},
			want: "windows-ad-postex",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw, err := json.Marshal(tc.payload)
			if err != nil {
				t.Fatal(err)
			}
			got := RequiredSkillsForIntent(raw)
			if !containsSkill(got, tc.want) {
				t.Fatalf("payload %s → %v, want %q", string(raw), got, tc.want)
			}
		})
	}
}
