package scenarios

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestScenarioDefinitions(t *testing.T) {
	files, err := filepath.Glob("testdata/*.json")
	if err != nil {
		t.Fatal(err)
	}
	if len(files) < 8 || len(files) > 15 {
		t.Fatalf("got %d scenario definitions, want 8–15", len(files))
	}
	seen := make(map[string]bool)
	for _, path := range files {
		t.Run(filepath.Base(path), func(t *testing.T) {
			f, err := os.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			s, err := decode(f)
			if err != nil {
				t.Fatal(err)
			}
			if filepath.Base(path) != s.ID+".json" || seen[s.ID] {
				t.Fatalf("mismatched or duplicate scenario ID %q", s.ID)
			}
			seen[s.ID] = true
		})
	}
}

func TestRejectInvalidDefinitions(t *testing.T) {
	raw, err := os.ReadFile("testdata/split-scope-check.json")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, before, after, want string
	}{
		{"agent output field", `"expected": {`, `"expected": {"agent_output":{},`, `unknown field "agent_output"`},
		{"duplicate asset", `["north","south"]`, `["north","north"]`, "invalid scenario assets"},
		{"duplicate normalized direction", `"id":"north-view","asset_ids":["north"],"chain_tags":["review"],"route_key":"inventory"`, `"id":"north-view","asset_ids":["north","south"],"chain_tags":["review"],"route_key":"shared-inventory"`, "duplicate structured direction"},
		{"unrelated asset", `"asset_id":"south"`, `"asset_id":"north"`, "no matching present observation"},
		{"unknown route", `"asset_id":"south","route_key":"inventory"`, `"asset_id":"south","route_key":"unknown"`, "no matching present observation"},
		{"unlabeled negative", `["shared-claim","north-clear"]`, `["shared-claim"]`, `unlabeled observation "north-clear"`},
		{"goal does not match evidence", `"state":"met"`, `"state":"abandoned"`, "does not match required observations"},
		{"same-step dependency", `"available_at_step":1}`, `"available_at_step":1,"requires":["north-clear"]}`, "invalid prerequisite"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := string(raw)
			if !strings.Contains(input, tc.before) {
				t.Fatal("mutation does not match fixture")
			}
			_, err := decode(strings.NewReader(strings.Replace(input, tc.before, tc.after, 1)))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want error containing %q", err, tc.want)
			}
		})
	}
}
