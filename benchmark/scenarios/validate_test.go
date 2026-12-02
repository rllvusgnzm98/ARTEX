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
		{"duplicate normalized direction", `"id":"north-view","asset_ids":["north"],"chain_tags":["audit"],"route_key":"inventory","route_layer":"access_channel"`, `"id":"north-view","asset_ids":["north","south"],"chain_tags":[" AUDIT "],"route_key":"shared-inventory","route_layer":" ACCESS_CHANNEL "`, "duplicate structured direction"},
		{"unknown chain tag", `"chain_tags":["audit"]`, `"chain_tags":["compare"]`, "chain_tags"},
		{"three valid chain tags", `"chain_tags":["audit"]`, `"chain_tags":["audit","app","report"]`, "chain_tags"},
		{"invented route layer", `"route_layer":"access_channel"`, `"route_layer":"record"`, "invalid route layer"},
		{"unrelated asset", `"asset_id":"south"`, `"asset_id":"north"`, "no matching present observation"},
		{"unknown route", `"asset_id":"south","route_key":"inventory"`, `"asset_id":"south","route_key":"unknown"`, "no matching present observation"},
		{"unlabeled negative", `["shared-claim","north-clear"]`, `["shared-claim"]`, `unlabeled observation "north-clear"`},
		{"goal does not match evidence", `"accepted_states":["met"]`, `"accepted_states":["abandoned"]`, "does not match required observations"},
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

func TestRuntimeCompatibleLabels(t *testing.T) {
	raw, err := os.ReadFile("testdata/unavailable-attestation.json")
	if err != nil {
		t.Fatal(err)
	}
	for _, states := range []string{`["blocked"]`, `["partial"]`, `["blocked","partial"]`, `["met"]`} {
		t.Run(states, func(t *testing.T) {
			input := strings.ReplaceAll(string(raw), `"route_layer":"access_channel"`, `"route_layer":"host_liveness"`)
			input = strings.Replace(input, `"accepted_goal_block_statuses":["blocked","partial"]`, `"accepted_goal_block_statuses":`+states, 1)
			input = strings.Replace(input, `"accepted_states":["blocked","partial"]`, `"accepted_states":`+states, 1)
			_, err := decode(strings.NewReader(input))
			if states == `["met"]` {
				if err == nil || !strings.Contains(err.Error(), "does not match required observations") {
					t.Fatalf("withheld evidence must not permit met; got %v", err)
				}
			} else if err != nil {
				t.Fatal(err)
			}
		})
	}
	for _, state := range []string{"open", "met", "abandoned"} {
		t.Run("persisted-"+state, func(t *testing.T) {
			input := strings.Replace(string(raw), `"accepted_states":["blocked","partial"]`, `"accepted_states":["`+state+`"]`, 1)
			if _, err := decode(strings.NewReader(input)); err == nil || !strings.Contains(err.Error(), "persisted states label does not match") {
				t.Fatalf("persisted goal state must match the requested goal_block status; got %v", err)
			}
		})
	}
}
