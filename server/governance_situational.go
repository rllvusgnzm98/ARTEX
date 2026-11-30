package server

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// situationalExtra is the planner's per-round横切态势: cost first, then the
// machine-readable governance planes (engagement policy, route health,
// pending scope, coverage, hypotheses). Keep it compact; tools provide detail.
func (s *Server) situationalExtra(taskID int64) string {
	var out []string
	if cost := s.costSituational(taskID); cost != "" {
		out = append(out, cost)
	}
	if gov := s.governanceSituational(taskID); gov != "" {
		out = append(out, gov)
	}
	return strings.Join(out, "\n")
}

func (s *Server) governanceSituational(taskID int64) string {
	if s == nil || s.m == nil || s.m.pg == nil || taskID <= 0 {
		return ""
	}
	as := s.m.pg.Assets()
	var b strings.Builder
	b.WriteString("【交战治理态势】")
	if policy, err := s.m.pg.TaskPolicy(taskID); err == nil {
		fmt.Fprintf(&b, "profile=%s(scope=%s,lateral=%s,exploit=%s,cred=%s,data=%s,persist=%s,cleanup=%t,cost_budget=%s,max_target=%d)",
			policy.Profile, policy.ScopeExpansion, policy.LateralMovement, policy.ActiveExploitation,
			policy.CredentialAccess, policy.DataAccess, policy.Persistence, policy.CleanupRequired,
			compactTokens(policy.CostBudgetTokens), policy.MaxTargetIntents)
	}
	if pending, err := as.ListPendingScope(taskID, false); err == nil && len(pending) > 0 {
		parts := make([]string, 0, min(len(pending), 5))
		for _, p := range pending[:min(len(pending), 5)] {
			parts = append(parts, p.Kind+":"+p.Value)
		}
		fmt.Fprintf(&b, " pending_scope=%d[%s]", len(pending), strings.Join(parts, ","))
	}
	if reqs, err := as.ListPolicyChangeRequests(taskID, false); err == nil && len(reqs) > 0 {
		fmt.Fprintf(&b, " policy_requests_pending=%d(已提交操作者审批,重复提议无效)", len(reqs))
	}
	if routes, err := as.ListRouteHealth(taskID); err == nil && len(routes) > 0 {
		counts := map[string]int{}
		var dead []string
		for _, r := range routes {
			counts[r.Status]++
			if (r.Status == db.RouteDead || r.Status == db.RouteRecovery) && len(dead) < 5 {
				dead = append(dead, r.Layer+":"+r.RouteKey)
			}
		}
		fmt.Fprintf(&b, " routes(h=%d,dg=%d,dead=%d,rec=%d,unk=%d)", counts[db.RouteHealthy], counts[db.RouteDegraded], counts[db.RouteDead], counts[db.RouteRecovery], counts[db.RouteUnknown])
		if len(dead) > 0 {
			fmt.Fprintf(&b, " dead_routes=[%s](host/transport dead 禁止 target intent)", strings.Join(dead, ","))
		}
	}
	if watchers, err := as.ListTaskWatchers(taskID); err == nil && len(watchers) > 0 {
		counts := map[string]int{}
		var triggered []string
		for _, w := range watchers {
			counts[w.Status]++
			if w.Status == db.WatcherTriggered && len(triggered) < 5 {
				triggered = append(triggered, w.WatcherKey)
			}
		}
		fmt.Fprintf(&b, " watchers(active=%d,paused=%d,triggered=%d,expired=%d,disabled=%d,error=%d)", counts[db.WatcherActive], counts[db.WatcherPaused], counts[db.WatcherTriggered], counts[db.WatcherExpired], counts[db.WatcherDisabled], counts[db.WatcherError])
		if len(triggered) > 0 {
			fmt.Fprintf(&b, " watcher_hits=[%s]", strings.Join(triggered, ","))
		}
	}
	if coverage, err := as.ListCoverageItems(taskID); err == nil && len(coverage) > 0 {
		counts := map[string]int{}
		var untested []string
		for _, c := range coverage {
			counts[c.Status]++
			if (c.Status == "untested" || c.Status == "inconclusive" || c.Status == "blocked" || c.Status == "stale") && len(untested) < 8 {
				untested = append(untested, c.Dimension+":"+c.SubjectKey+":"+c.Status)
			}
		}
		fmt.Fprintf(&b, " coverage(conf=%d,neg=%d,inc=%d,blk=%d,unt=%d,stale=%d)", counts["confirmed"], counts["negative"], counts["inconclusive"], counts["blocked"], counts["untested"], counts["stale"])
		if len(untested) > 0 {
			fmt.Fprintf(&b, " open_surfaces=[%s]", strings.Join(untested, ","))
		}
	} else if err == nil {
		b.WriteString(" coverage=unseeded(新资产类别出现时用 coverage_seed 按模板播种维度，避免靠记忆漏面)")
	}
	if hyps, err := as.ListHypotheses(taskID); err == nil && len(hyps) > 0 {
		counts := map[string]int{}
		var blocked []string
		for _, h := range hyps {
			counts[h.Status]++
			if h.Status == "blocked" && len(blocked) < 5 {
				blocked = append(blocked, "#"+strconv.FormatInt(h.ID, 10))
			}
		}
		fmt.Fprintf(&b, " hypotheses(open=%d,support=%d,weak=%d,disproved=%d,blocked=%d)", counts["open"], counts["supported"], counts["weakened"], counts["disproved"], counts["blocked"])
		if len(blocked) > 0 {
			fmt.Fprintf(&b, " budget_blocked=[%s]", strings.Join(blocked, ","))
		}
	}
	return b.String()
}
