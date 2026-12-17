package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
	pgdb "github.com/Autumn-27/artex/db"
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
	hit, result := m.probeTaskWatcher(ctx, w)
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
// the platform dials a target. source='auto' scope discoveries are authorized
// only when the task permits auto scope expansion (e.g. ctf_lab); manual/seed/agent
// rows are always authoritative and exclude_* rules stay strictly enforced.
func (m *Manager) watcherScopeAllows(w *pgdb.TaskWatcher) (bool, string) {
	if w == nil {
		return false, "watcher scope check unavailable"
	}
	var targets []any
	_ = json.Unmarshal(w.Targets, &targets)
	return m.watcherTargetsAuthorizedForTask(w.TaskID, targets)
}

func (m *Manager) watcherTargetsAuthorizedForTask(taskID int64, targets []any) (bool, string) {
	if m == nil || m.assets == nil {
		return false, "watcher scope check unavailable"
	}
	if len(targets) == 0 {
		return false, "watcher target list empty"
	}
	rows, err := m.assets.ListTaskScope(taskID)
	if err != nil {
		return false, "task_scope read failed"
	}
	profile := pgdb.ProfileGeneric
	allowAutoScope := false
	if m.pg != nil {
		if p, overrides, err := m.pg.TaskEngagement(taskID); err == nil {
			profile = p
			if pol, err := pgdb.ResolveEngagementPolicy(p, overrides); err == nil {
				scopeApproval, _, _ := m.pg.TaskApprovalSettings(taskID)
				if pol.ScopeExpansion == "auto" || (!scopeApproval && pol.ScopeExpansion != "forbid") {
					allowAutoScope = true
				}
			}
		}
	}
	if allowAutoScope {
		profile = pgdb.ProfileCTFLab
	}
	return watcherTargetsAuthorized(rows, targets, profile)
}

func watcherTargetsAuthorized(rows []pgdb.TaskScope, targets []any, engagementProfile string) (bool, string) {
	allowAutoScope := pgdb.NormalizeEngagementProfile(engagementProfile) == pgdb.ProfileCTFLab
	return agent.WatcherTargetsAuthorized(rows, targets, allowAutoScope)
}

type watcherProbeDeps struct {
	lookupTunnel     func(ctx context.Context, tunnelID int64) (*pgdb.TunnelRecord, error)
	scopeAllowsProxy func(proxyHostPort string) (bool, string)
}

func (m *Manager) probeTaskWatcher(ctx context.Context, w *pgdb.TaskWatcher) (bool, string) {
	var deps watcherProbeDeps
	if m != nil && m.pg != nil {
		deps.lookupTunnel = func(c context.Context, tunnelID int64) (*pgdb.TunnelRecord, error) {
			taskID := int64(0)
			if w != nil {
				taskID = w.TaskID
			}
			return m.lookupTaskTunnel(c, taskID, tunnelID)
		}
	}
	if m != nil {
		deps.scopeAllowsProxy = func(proxyHostPort string) (bool, string) {
			if w == nil {
				return false, "nil watcher"
			}
			return m.watcherTargetsAuthorizedForTask(w.TaskID, []any{proxyHostPort})
		}
	}
	return probeTaskWatcherWithDeps(ctx, w, deps)
}

func (m *Manager) lookupTaskTunnel(ctx context.Context, taskID, tunnelID int64) (*pgdb.TunnelRecord, error) {
	if m == nil || m.pg == nil {
		return nil, fmt.Errorf("tunnel store unavailable")
	}
	store := pgdb.NewTunnelStore(m.pg)
	rec, err := store.Get(ctx, tunnelID)
	if err == nil && rec != nil {
		return rec, nil
	}
	if taskID > 0 {
		list, lerr := store.ListByTask(ctx, taskID)
		if lerr == nil {
			for _, item := range list {
				if item != nil && item.ID == tunnelID {
					return item, nil
				}
			}
		} else if err == nil {
			err = lerr
		}
	}
	return rec, err
}

func isLoopbackProxyHost(host string) bool {
	h := strings.Trim(strings.TrimSpace(host), "[]")
	if h == "" {
		return false
	}
	if strings.EqualFold(h, "localhost") {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

func extractTunnelSOCKSAddr(rec *pgdb.TunnelRecord) (string, error) {
	if rec == nil {
		return "", fmt.Errorf("nil tunnel record")
	}
	if rec.Kind != "" && !strings.EqualFold(strings.TrimSpace(rec.Kind), "socks") {
		return "", fmt.Errorf("tunnel #%d kind is %q, not socks", rec.ID, rec.Kind)
	}
	var dp struct {
		SocksPort int `json:"socks_port"`
	}
	if len(rec.DeployParams) > 0 {
		_ = json.Unmarshal(rec.DeployParams, &dp)
	}
	if dp.SocksPort > 0 && dp.SocksPort <= 65535 {
		return net.JoinHostPort("127.0.0.1", strconv.Itoa(dp.SocksPort)), nil
	}
	if rec.ListenPort > 0 && rec.ListenPort <= 65535 {
		host := strings.Trim(strings.TrimSpace(rec.ListenHost), "[]")
		if host == "" || host == "0.0.0.0" || host == "::" {
			host = "127.0.0.1"
		}
		return net.JoinHostPort(host, strconv.Itoa(rec.ListenPort)), nil
	}
	return "", fmt.Errorf("socks tunnel #%d missing socks_port/listen_port", rec.ID)
}

func probeTaskWatcherWithDeps(ctx context.Context, w *pgdb.TaskWatcher, deps watcherProbeDeps) (bool, string) {
	if ctx == nil {
		ctx = context.Background()
	}
	if w == nil {
		return false, "nil watcher"
	}
	var spec struct {
		Type      string          `json:"type"`
		TimeoutMS int             `json:"timeout_ms"`
		Ports     []int           `json:"ports"`
		TunnelID  json.RawMessage `json:"tunnel_id"`
		ProxyAddr string          `json:"proxy_addr"`
	}
	if trimmed := bytes.TrimSpace(w.ProbeSpec); len(trimmed) > 0 && !bytes.Equal(trimmed, []byte("null")) {
		if err := json.Unmarshal(trimmed, &spec); err != nil {
			return false, "invalid probe_spec: " + err.Error()
		}
	}
	probeType := strings.ToLower(strings.TrimSpace(spec.Type))
	if probeType == "" {
		probeType = "tcp_connect"
	}
	if probeType == "manual" {
		return false, "manual watcher: waiting for worker/platform update"
	}
	if probeType != "tcp_connect" && probeType != "socks_tcp_connect" {
		return false, "unsupported probe type " + probeType
	}
	tunnelID, hasTunnelID, err := agent.ParseWatcherTunnelID(spec.TunnelID)
	if err != nil {
		return false, err.Error()
	}
	proxyHost, proxyAddr, err := agent.ParseWatcherProxyAddr(spec.ProxyAddr)
	if err != nil {
		return false, err.Error()
	}

	useSocks := probeType == "socks_tcp_connect" || (hasTunnelID && tunnelID > 0) || proxyAddr != ""
	if useSocks {
		if hasTunnelID && tunnelID > 0 {
			if deps.lookupTunnel == nil {
				return false, fmt.Sprintf("socks tunnel #%d lookup unavailable", tunnelID)
			}
			rec, err := deps.lookupTunnel(ctx, tunnelID)
			if err != nil {
				return false, fmt.Sprintf("socks tunnel #%d lookup failed: %v", tunnelID, err)
			}
			if rec == nil {
				return false, fmt.Sprintf("socks tunnel #%d not found", tunnelID)
			}
			if rec.TaskID != w.TaskID {
				return false, fmt.Sprintf("socks tunnel #%d rejected: task isolation mismatch", tunnelID)
			}
			if rec.State != pgdb.TunnelAlive {
				return false, fmt.Sprintf("socks tunnel #%d not alive (%s)", tunnelID, rec.State)
			}
			addr, err := extractTunnelSOCKSAddr(rec)
			if err != nil {
				return false, err.Error()
			}
			proxyAddr = addr
		} else if proxyAddr != "" {
			if !isLoopbackProxyHost(proxyHost) {
				if deps.scopeAllowsProxy == nil {
					return false, "proxy_addr denied: scope check unavailable"
				}
				allowed, reason := deps.scopeAllowsProxy(proxyAddr)
				if !allowed {
					if reason == "" {
						reason = "proxy_addr denied by task_scope: " + proxyHost
					}
					return false, reason
				}
			}
		} else {
			return false, "socks_tcp_connect requires tunnel_id or proxy_addr"
		}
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
			if useSocks {
				if err := dialTCPViaSOCKS5(ctx, proxyAddr, addr, timeout); err == nil {
					if tunnelID > 0 {
						return true, fmt.Sprintf("socks_tcp_connect hit %s via tunnel #%d (%s)", addr, tunnelID, proxyAddr)
					}
					return true, fmt.Sprintf("socks_tcp_connect hit %s via %s", addr, proxyAddr)
				}
				continue
			}
			var d net.Dialer
			dialCtx, cancel := context.WithTimeout(ctx, timeout)
			conn, err := d.DialContext(dialCtx, "tcp", addr)
			cancel()
			if err == nil {
				_ = conn.Close()
				return true, "tcp_connect hit " + addr
			}
		}
	}
	if len(checked) == 0 {
		return false, "no usable tcp target in watcher"
	}
	if useSocks {
		return false, "socks_tcp_connect miss: " + strings.Join(checked, ",")
	}
	return false, "tcp_connect miss: " + strings.Join(checked, ",")
}

// dialTCPViaSOCKS5 performs an RFC 1928 no-auth SOCKS5 CONNECT handshake to
// verify TCP reachability of targetAddr through proxyAddr, then closes immediately.
func dialTCPViaSOCKS5(ctx context.Context, proxyAddr, targetAddr string, timeout time.Duration) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if timeout <= 0 {
		timeout = 1500 * time.Millisecond
	}
	targetHost, portStr, err := net.SplitHostPort(strings.TrimSpace(targetAddr))
	if err != nil {
		return fmt.Errorf("invalid target addr %q: %w", targetAddr, err)
	}
	targetHost = strings.Trim(targetHost, "[]")
	if targetHost == "" {
		return fmt.Errorf("empty target host in %q", targetAddr)
	}
	portNum, err := strconv.Atoi(portStr)
	if err != nil || portNum < 1 || portNum > 65535 {
		return fmt.Errorf("invalid target port %q in %q", portStr, targetAddr)
	}

	deadline := time.Now().Add(timeout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}

	dialCtx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()

	var d net.Dialer
	conn, err := d.DialContext(dialCtx, "tcp", proxyAddr)
	if err != nil {
		return err
	}
	defer conn.Close()

	stopWatch := context.AfterFunc(ctx, func() {
		_ = conn.SetDeadline(time.Now())
	})
	defer stopWatch()

	if err := conn.SetDeadline(deadline); err != nil {
		return err
	}

	// RFC 1928 §3: VER=5, NMETHODS=1, METHOD=0x00 (no authentication).
	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		return fmt.Errorf("socks5 greeting write: %w", err)
	}
	var methodResp [2]byte
	if _, err := io.ReadFull(conn, methodResp[:]); err != nil {
		return fmt.Errorf("socks5 greeting read: %w", err)
	}
	if methodResp[0] != 0x05 || methodResp[1] != 0x00 {
		return fmt.Errorf("socks5 auth rejected: ver=%d method=0x%02x", methodResp[0], methodResp[1])
	}

	// RFC 1928 §4: VER=5, CMD=1 (CONNECT), RSV=0, ATYP, DST.ADDR, DST.PORT.
	req := make([]byte, 0, 4+1+len(targetHost)+2)
	req = append(req, 0x05, 0x01, 0x00)
	if ip := net.ParseIP(targetHost); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			req = append(req, 0x01)
			req = append(req, ip4...)
		} else if ip16 := ip.To16(); ip16 != nil {
			req = append(req, 0x04)
			req = append(req, ip16...)
		} else {
			return fmt.Errorf("unsupported target ip %q", targetHost)
		}
	} else {
		if len(targetHost) > 255 {
			return fmt.Errorf("target domain too long (%d bytes)", len(targetHost))
		}
		req = append(req, 0x03, byte(len(targetHost)))
		req = append(req, targetHost...)
	}
	req = append(req, byte(portNum>>8), byte(portNum&0xff))

	if _, err := conn.Write(req); err != nil {
		return fmt.Errorf("socks5 connect write: %w", err)
	}

	var replyHdr [4]byte
	if _, err := io.ReadFull(conn, replyHdr[:]); err != nil {
		return fmt.Errorf("socks5 connect reply read: %w", err)
	}
	if replyHdr[0] != 0x05 || replyHdr[1] != 0x00 {
		return fmt.Errorf("socks5 connect failed: ver=%d rep=0x%02x", replyHdr[0], replyHdr[1])
	}

	switch replyHdr[3] {
	case 0x01:
		var tail [4 + 2]byte
		if _, err := io.ReadFull(conn, tail[:]); err != nil {
			return fmt.Errorf("socks5 connect ipv4 bind read: %w", err)
		}
	case 0x04:
		var tail [16 + 2]byte
		if _, err := io.ReadFull(conn, tail[:]); err != nil {
			return fmt.Errorf("socks5 connect ipv6 bind read: %w", err)
		}
	case 0x03:
		var lenBuf [1]byte
		if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
			return fmt.Errorf("socks5 connect domain len read: %w", err)
		}
		tail := make([]byte, int(lenBuf[0])+2)
		if _, err := io.ReadFull(conn, tail); err != nil {
			return fmt.Errorf("socks5 connect domain bind read: %w", err)
		}
	default:
		return fmt.Errorf("socks5 invalid reply atyp 0x%02x", replyHdr[3])
	}
	return nil
}

func watcherTargetAddrs(raw any, ports []int) []string {
	return agent.WatcherTargetAddrs(raw, ports)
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
