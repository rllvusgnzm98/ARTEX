package intercept

import (
	"regexp"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestBashDecodedInputAndArgvRulesCatchObfuscations(t *testing.T) {
	ic := New(nil)
	ic.mu.Lock()
	ic.cached = []compiledRule{
		{
			InterceptRule: db.InterceptRule{
				ID: 1, Name: "block-rm-rf", Enabled: true, Priority: 100,
				MatchTarget: "tool_input", MatchType: "regex", Pattern: `\brm\s+-rf\b`, Action: "deny",
			},
			re: mustCompileRe(`\brm\s+-rf\b`),
		},
		{
			InterceptRule: db.InterceptRule{
				ID: 2, Name: "argv-block-dd", Enabled: true, Priority: 90,
				MatchTarget: "tool_input", MatchType: "argv", Pattern: `["dd"]`, Action: "deny",
			},
			argv: []string{"dd"},
		},
		{
			InterceptRule: db.InterceptRule{
				ID: 3, Name: "argv-allow-curl", Enabled: true, Priority: 50,
				MatchTarget: "tool_input", MatchType: "argv", Pattern: `["curl"]`, Action: "allow",
			},
			argv: []string{"curl"},
		},
	}
	ic.enabledTools = map[string]bool{"Bash": true}
	ic.mu.Unlock()

	for _, cmd := range []string{
		`{"command":"r\\m -rf /tmp/x"}`,
		`{"command":"r''m -rf /tmp/x"}`,
		`{"command":"$'\\x72\\x6d' -rf /tmp/x"}`,
	} {
		dec, ok := ic.Match("Bash", []byte(cmd))
		if !ok || dec.Action != "deny" || dec.RuleID != 1 {
			t.Fatalf("obfuscated rm %s slipped past regex deny: ok=%v dec=%+v", cmd, ok, dec)
		}
	}

	// Compound / bash -c wrapped dd must hit argv deny rule.
	for _, cmd := range []string{
		`{"command":"true && sudo env FOO=1 dd if=/dev/zero of=/tmp/x"}`,
		`{"command":"bash -c 'dd if=/dev/zero of=/tmp/x'"}`,
	} {
		dec, ok := ic.Match("Bash", []byte(cmd))
		if !ok || dec.Action != "deny" || dec.RuleID != 2 {
			t.Fatalf("wrapped dd %s slipped past argv deny: ok=%v dec=%+v", cmd, ok, dec)
		}
	}

	// Simple curl hits argv allow, but compound curl && whoami does NOT hit argv allow!
	if dec, ok := ic.Match("Bash", []byte(`{"command":"curl -s https://example.com"}`)); !ok || dec.Action != "allow" {
		t.Fatalf("simple curl should match argv allow, got ok=%v dec=%+v", ok, dec)
	}
	if dec, ok := ic.Match("Bash", []byte(`{"command":"curl -s https://example.com && id"}`)); ok && dec.Action == "allow" {
		t.Fatalf("compound command must never match argv allow")
	}

	// Denylist blocks dangerous programs (sqlmap.py, python3.11, nmap, sqlite3.exe, bash).
	for _, bad := range []string{"sqlmap.py", "python3.11", "nmap", "sqlite3.exe", "/bin/bash", "mkfs.ext4"} {
		if !ArgvAllowDenied(bad) {
			t.Fatalf("expected %q to be denied by alwaysAllowDenylist", bad)
		}
	}
}

func mustCompileRe(p string) *regexp.Regexp {
	re, err := regexp.Compile(p)
	if err != nil {
		panic(err)
	}
	return re
}
