package agent

import (
	"testing"

	actool "github.com/Autumn-27/norma/tool"
)

func namesOf(tools []actool.CoreTool) map[string]bool {
	out := make(map[string]bool, len(tools))
	for _, tool := range tools {
		out[tool.Name()] = true
	}
	return out
}

func TestGovernanceToolsRegistered(t *testing.T) {
	ts := NewToolSet(nil, "planner")
	planner := namesOf(ts.PlannerTools())
	for _, name := range []string{"route_probe", "route_recovery", "watcher_register", "watcher_update", "watcher_list", "goal_block", "coverage_seed"} {
		if !planner[name] {
			t.Fatalf("planner missing %s", name)
		}
	}
	worker := namesOf(ts.WorkerTools())
	for _, name := range []string{"route_probe", "route_list", "watcher_register", "watcher_update", "watcher_list", "coverage_seed"} {
		if !worker[name] {
			t.Fatalf("worker missing %s", name)
		}
	}
	main := namesOf(ts.MainAgentTools())
	for _, name := range []string{"watcher_list", "goal_block", "coverage_seed", "coverage_list"} {
		if !main[name] {
			t.Fatalf("main agent missing %s", name)
		}
	}
}
