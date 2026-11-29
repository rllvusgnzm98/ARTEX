package agent

import (
	"os"
	"path/filepath"
	"testing"
)

func TestCoverageSeedsProfilesAndFallback(t *testing.T) {
	for _, p := range CoverageSeedProfiles() {
		if len(CoverageSeedsFor(p)) == 0 {
			t.Fatalf("profile %s has no seeds", p)
		}
	}
	if got := CoverageSeedsFor("bogus"); len(got) == 0 {
		t.Fatal("unknown profile must fall back to generic seeds")
	}
}

func TestClassifyCoverageProfile(t *testing.T) {
	cases := []struct {
		text string
		want string
	}{
		{"IIS web app with login form and JWT cookies", ProfileWebApp},
		{"Windows Server 2016 domain controller, kerberos and ldap exposed, hostname winserver2016.xya.com", ProfileADDC},
		{"Windows 7 workgroup host, SMB 445 and RDP 3389 open", ProfileWindowsHost},
		{"Ubuntu 22.04, ssh on 22, sudo misconfig suspected", ProfileLinuxHost},
		{"OpenVPN-AS admin service on 943 with banner", ProfileNetworkService},
		{"OpenThread border router, 802.15.4 mesh firmware", ProfileIoTEmbedded},
	}
	for _, tc := range cases {
		got := ClassifyCoverageProfile(tc.text)
		if len(got) == 0 || got[0] != tc.want {
			t.Fatalf("%q → got %v, want top=%s", tc.text, got, tc.want)
		}
	}
}

func TestEvalCoverageClassifierFixture(t *testing.T) {
	fixture := filepath.Join("testdata", "coverage_scenarios.jsonl")
	records, err := LoadScenarioRecords(fixture)
	if err != nil {
		t.Fatalf("load fixture: %v", err)
	}
	res := EvalCoverageClassifier(records)
	if res.Evaluable == 0 {
		t.Fatal("fixture has no evaluable records")
	}
	if res.Recall < 0.8 {
		t.Fatalf("fixture recall %.2f < 0.8, misses=%v", res.Recall, res.Misses)
	}
}

// TestEvalCoverageClassifierDataset runs the classifier against a real
// extracted dataset slice when ARTEX_EVAL_DATASET points at a JSONL file
// produced by scripts/cybersec_extract.py. Skipped by default.
func TestEvalCoverageClassifierDataset(t *testing.T) {
	path := os.Getenv("ARTEX_EVAL_DATASET")
	if path == "" {
		t.Skip("ARTEX_EVAL_DATASET not set")
	}
	records, err := LoadScenarioRecords(path)
	if err != nil {
		t.Fatalf("load %s: %v", path, err)
	}
	res := EvalCoverageClassifier(records)
	t.Logf("total=%d evaluable=%d hits=%d recall=%.3f byDomain=%v",
		res.Total, res.Evaluable, res.Hits, res.Recall, res.ByDomain)
	if res.Evaluable == 0 {
		t.Fatalf("no evaluable records in %s", path)
	}
	if res.Recall < 0.5 {
		t.Fatalf("dataset recall %.3f too low; first misses: %v", res.Recall, res.Misses)
	}
}
