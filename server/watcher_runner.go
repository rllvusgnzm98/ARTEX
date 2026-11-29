package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
	pgdb "github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/guard"
	actool "github.com/Autumn-27/norma/tool"
)

// runTaskWatchers is the platform-side scheduler for task_watchers. It performs
// only cheap liveness checks (tcp_connect by default); a hit routes back through
// watcher_update so intent creation still goes through scope/route/cost gates.
func (m *Manager) runTaskWatchers(ctx context.Context) {
	m.runWatcherTick(ctx)
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			m.runWatcherTickAt(ctx, now)
		}
	}
}

func (m *Manager) runWatcherTick(ctx context.Context) { m.runWatcherTickAt(ctx, time.Now()) }

func (m *Manager) runWatcherTickAt(ctx context.Context, now time.Time) {
	if m == nil || m.pg == nil || m.assets == nil {
		return
	}
	watchers, err := m.assets.ListDueTaskWatchers(now, 50)
	if err != nil {
		log.Printf("[watcher] due scan failed: %v", err)
		return
	}
	for _, w := range watchers {
		m.runOneWatcher(ctx, w, now)
	}
}

func (m *Manager) runOneWatcher(ctx context.Context, w *pgdb.TaskWatcher, now time.Time) {
	if w == nil {
		return
	}
	task, err := m.pg.GetTask(w.TaskID)
	if err != nil {
		log.Printf("[watcher] task %d lookup failed: %v", w.TaskID, err)
		return
	}
	if task == nil || pgdb.IsTerminal(task.Status) {
		_, _ = m.assets.UpdateTaskWatcher(w.TaskID, w.ID, pgdb.WatcherDisabled, "task terminal/deleted", nil)
		return
	}
	if task.Paused || task.Queued {
		next := now.Add(watcherInterval(w))
		_, _ = m.assets.UpdateTaskWatcher(w.TaskID, w.ID, "", "task paused/queued; probe deferred", &next)
		return
	}
	if w.TTLSeconds > 0 && now.After(w.CreatedAt.Add(time.Duration(w.TTLSeconds)*time.Second)) {
		_, _ = m.assets.UpdateTaskWatcher(w.TaskID, w.ID, pgdb.WatcherExpired, "watcher ttl expired", nil)
		return
	}
	if allowed, reason := m.watcherScopeAllows(w); !allowed {
		_, _ = m.assets.UpdateTaskWatcher(w.TaskID, w.ID, pgdb.WatcherError, reason, nil)
		return
	}
	hit, result := probeTaskWatcher(w)
	if !hit {
		next := now.Add(watcherInterval(w))
		_, _ = m.assets.UpdateTaskWatcher(w.TaskID, w.ID, "", result, &next)
		return
	}
	if err := m.fireTaskWatcher(ctx, task, w, result); err != nil {
		log.Printf("[watcher] %s trigger failed: %v", w.WatcherKey, err)
		next := now.Add(watcherInterval(w))
		_, _ = m.assets.UpdateTaskWatcher(w.TaskID, w.ID, "", "trigger failed: "+err.Error(), &next)
	}
}

func watcherInterval(w *pgdb.TaskWatcher) time.Duration {
	if w != nil && w.IntervalSeconds > 0 {
		return time.Duration(w.IntervalSeconds) * time.Second
	}
	return 10 * time.Minute
}

// watcherScopeAllows re-checks the task's authorization edge immediately before
// the platform dials a target. source='auto' scope discoveries are treated as
// intelligence, not authorization; manual/seed/agent rows are authoritative.
func (m *Manager) watcherScopeAllows(w *pgdb.TaskWatcher) (bool, string) {
	if m == nil || m.assets == nil || w == nil {
		return false, "watcher scope check unavailable"
	}
	var targets []any
	_ = json.Unmarshal(w.Targets, &targets)
	if len(targets) == 0 {
		return false, "watcher target list empty"
	}
	rows, err := m.assets.ListTaskScope(w.TaskID)
	if err != nil {
		return false, "task_scope read failed"
	}
	var rules []guard.ScopeRule
	hasInclusion := false
	for _, r := range rows {
		src := strings.ToLower(strings.TrimSpace(r.Source))
		switch r.Kind {
		case "exclude_root_domain":
			if r.Domain != "" {
				rules = append(rules, guard.ScopeRule{Kind: "domain", Value: r.Domain, Exclude: true})
			}
		case "exclude_subdomain":
			if r.Domain != "" {
				rules = append(rules, guard.ScopeRule{Kind: "exact_domain", Value: r.Domain, Exclude: true})
			}
		case "exclude_ip", "exclude_cidr":
			if r.Net != "" {
				kind := "cidr"
				if !strings.Contains(r.Net, "/") {
					kind = "ip"
				}
				rules = append(rules, guard.ScopeRule{Kind: kind, Value: r.Net, Exclude: true})
			}
		case "root_domain":
			if src == "auto" || r.Domain == "" {
				continue
			}
			rules = append(rules, guard.ScopeRule{Kind: "domain", Value: r.Domain})
			hasInclusion = true
		case "subdomain":
			if src == "auto" || r.Domain == "" {
				continue
			}
			rules = append(rules, guard.ScopeRule{Kind: "exact_domain", Value: r.Domain})
			hasInclusion = true
		case "ip", "cidr":
			if src == "auto" || r.Net == "" {
				continue
			}
			kind := "cidr"
			if !strings.Contains(r.Net, "/") {
				kind = "ip"
			}
			rules = append(rules, guard.ScopeRule{Kind: kind, Value: r.Net})
			hasInclusion = true
		}
	}
	if !hasInclusion {
		return false, "watcher target denied: task_scope has no authorized inclusion"
	}
	matcher := guard.NewScopeMatcher(rules)
	matcher.AllowLocal = false
	var denied []string
	checked := 0
	for _, raw := range targets {
		for _, addr := range watcherTargetAddrs(raw, nil) {
			host, _, err := net.SplitHostPort(addr)
			if err != nil {
				continue
			}
			checked++
			if !matcher.InScope(host) {
				denied = append(denied, host)
			}
		}
	}
	if checked == 0 {
		return false, "watcher target denied: no usable host"
	}
	if len(denied) > 0 {
		return false, "watcher target denied by task_scope: " + strings.Join(denied, ",")
	}
	return true, ""
}

func probeTaskWatcher(w *pgdb.TaskWatcher) (bool, string) {
	if w == nil {
		return false, "nil watcher"
	}
	var spec struct {
		Type      string `json:"type"`
		TimeoutMS int    `json:"timeout_ms"`
		Ports     []int  `json:"ports"`
	}
	_ = json.Unmarshal(w.ProbeSpec, &spec)
	probeType := strings.ToLower(strings.TrimSpace(spec.Type))
	if probeType == "" {
		probeType = "tcp_connect"
	}
	if probeType == "manual" {
		return false, "manual watcher: waiting for worker/platform update"
	}
	if probeType != "tcp_connect" {
		return false, "unsupported probe type " + probeType
	}
	timeout := 1500 * time.Millisecond
	if spec.TimeoutMS > 0 {
		timeout = time.Duration(spec.TimeoutMS) * time.Millisecond
	}
	var targets []any
	_ = json.Unmarshal(w.Targets, &targets)
	if len(targets) == 0 {
		return false, "watcher has no targets"
	}
	var checked []string
	for _, raw := range targets {
		for _, addr := range watcherTargetAddrs(raw, spec.Ports) {
			if addr == "" {
				continue
			}
			checked = append(checked, addr)
			conn, err := net.DialTimeout("tcp", addr, timeout)
			if err == nil {
				_ = conn.Close()
				return true, "tcp_connect hit " + addr
			}
		}
	}
	if len(checked) == 0 {
		return false, "no usable tcp target in watcher"
	}
	return false, "tcp_connect miss: " + strings.Join(checked, ",")
}

func watcherTargetAddrs(raw any, ports []int) []string {
	if len(ports) == 0 {
		ports = []int{445, 3389, 22, 80}
	}
	host := ""
	port := 0
	switch v := raw.(type) {
	case string:
		host = strings.TrimSpace(v)
	case map[string]any:
		for _, key := range []string{"host", "dst_host", "target", "ip", "hostname"} {
			if s, ok := v[key].(string); ok && strings.TrimSpace(s) != "" {
				host = strings.TrimSpace(s)
				break
			}
		}
		port = watcherJSONInt(v["port"])
		if port == 0 {
			port = watcherJSONInt(v["dst_port"])
		}
	case map[string]string:
		host = strings.TrimSpace(v["host"])
		port, _ = strconv.Atoi(strings.TrimSpace(v["port"]))
	}
	if host == "" {
		return nil
	}
	if h, p, err := net.SplitHostPort(host); err == nil {
		return []string{net.JoinHostPort(strings.Trim(h, "[]"), p)}
	}
	if port > 0 {
		return []string{net.JoinHostPort(host, strconv.Itoa(port))}
	}
	out := make([]string, 0, len(ports))
	for _, p := range ports {
		if p > 0 && p <= 65535 {
			out = append(out, net.JoinHostPort(host, strconv.Itoa(p)))
		}
	}
	return out
}

func watcherJSONInt(v any) int {
	switch n := v.(type) {
	case float64:
		return int(n)
	case int:
		return n
	case int64:
		return int(n)
	case string:
		i, _ := strconv.Atoi(strings.TrimSpace(n))
		return i
	default:
		return 0
	}
}

// fireTaskWatcher routes the platform hit through the same watcher_update tool
// used by workers, so trigger intent creation remains atomic and policy-gated.
func (m *Manager) fireTaskWatcher(ctx context.Context, task *pgdb.Task, w *pgdb.TaskWatcher, result string) error {
	if task == nil || task.ExplorationID <= 0 {
		return fmt.Errorf("task exploration missing")
	}
	tsx := agent.NewToolSet(m.pg.Exploration(task.ExplorationID), "watcher")
	tsx.SetTaskID(w.TaskID)
	tsx.SetAssetStore(m.assets, m.assets.Companies())
	var updater actool.CoreTool
	for _, tool := range tsx.PlannerTools() {
		if tool.Name() == "watcher_update" {
			updater = tool
			break
		}
	}
	if updater == nil {
		return fmt.Errorf("watcher_update tool unavailable")
	}
	payload, _ := json.Marshal(map[string]any{
		"watcher_id": w.ID,
		"trigger":    true,
		"result":     result,
		"trigger_payload": map[string]any{
			"source":    "platform_watcher",
			"result":    result,
			"targets":   w.Targets,
			"probe":     w.ProbeSpec,
			"task_id":   w.TaskID,
			"timestamp": time.Now().UTC().Format(time.RFC3339),
		},
	})
	res, err := updater.Call(ctx, payload, &actool.ToolContext{})
	if err != nil {
		return err
	}
	if res.IsError {
		return fmt.Errorf("%s", strings.TrimSpace(res.Flatten()))
	}
	return nil
}
