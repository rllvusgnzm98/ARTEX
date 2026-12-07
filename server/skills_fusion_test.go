package server

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/Autumn-27/norma/skill"
)

func TestFusedSkillsFormatLFAndMethodology(t *testing.T) {
	root := repoRoot(t)
	skillsDir := filepath.Join(root, "skills")

	checks := []struct {
		name    string
		markers []string
	}{
		{
			name:    "edr-bypass-re",
			markers: []string{"ntdll", "ETW", "AMSI", "T1562", "pe-sieve"},
		},
		{
			name:    "codeaudit",
			markers: []string{"全局共享防御台账", "正向追踪", "Reachable", "report_finding", "横向清扫"},
		},
		{
			name:    "opsec-safe-postex",
			markers: []string{"edr-bypass-re", "ETW", "AMSI"},
		},
		{
			name:    "oss-cms-patch-audit",
			markers: []string{"全局共享防御台账", "codeaudit"},
		},
	}

	reg, err := skill.LoadDir(skillsDir)
	if err != nil {
		t.Fatalf("skill.LoadDir: %v", err)
	}

	for _, tc := range checks {
		mdPath := filepath.Join(skillsDir, tc.name, "SKILL.md")
		raw, err := os.ReadFile(mdPath)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if bytes.HasPrefix(raw, []byte{0xEF, 0xBB, 0xBF}) {
			t.Errorf("%s: SKILL.md contains UTF-8 BOM", tc.name)
		}
		if bytes.Contains(raw, []byte{'\r'}) {
			t.Errorf("%s: SKILL.md must use LF line endings only", tc.name)
		}
		desc := frontmatterDescription(t, tc.name, raw)
		if n := utf8.RuneCountInString(desc); n == 0 || n > 350 {
			t.Errorf("%s: description length %d outside (0, 350]", tc.name, n)
		}
		sk, ok := reg.Get(tc.name)
		if !ok || sk.Description == "" {
			t.Errorf("%s: missing from skill.LoadDir registry", tc.name)
		}
		text := string(raw)
		for _, m := range tc.markers {
			if !strings.Contains(text, m) {
				t.Errorf("%s: missing methodology marker %q", tc.name, m)
			}
		}
	}
}
