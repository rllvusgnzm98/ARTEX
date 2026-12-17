package server

import (
	"log"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/internal/netguard"
	"github.com/Autumn-27/artex/traffic"
	"github.com/jackc/pgx/v5/pgconn"
)

// initNetGuard enables the recording proxy SSRF guard and installs the same
// destination policy on internal/netguard for direct control-plane dials.
func (m *Manager) initNetGuard() {
	if m == nil || m.traffic == nil {
		return
	}
	dsn, _, _ := config.PostgresDSN()
	cfg := buildSSRFGuardConfig(
		config.OwnInfraPort(),
		m.traffic.ProxyAddr(),
		dsn,
		os.Getenv("ARTEX_SSRF_ALLOW_HOSTS"),
		envBoolFlag(os.Getenv("ARTEX_PROXY_BLOCK_PRIVATE")),
		config.OwnInfraHosts(),
	)
	m.traffic.EnableSSRFGuard(cfg)
	netguard.SetCheck(m.traffic.CheckDestination)
	log.Printf("[netguard] SSRF guard enabled (host_network=true block_private=%v infra_ports=%v allow_hosts=%d)",
		cfg.BlockPrivate, cfg.InfraPorts, len(cfg.AllowHosts))
}

func envBoolFlag(v string) bool {
	s := strings.TrimSpace(v)
	return strings.EqualFold(s, "true") || s == "1"
}

func buildSSRFGuardConfig(listenPort int, proxyAddr, pgDSN, allowHostsRaw string, blockPrivate bool, ownInfraHosts []string) traffic.SSRFGuardConfig {
	portSeen := make(map[int]struct{})
	var infraPorts []int
	addPort := func(p int) {
		if p <= 0 || p >= 65536 {
			return
		}
		if _, ok := portSeen[p]; ok {
			return
		}
		portSeen[p] = struct{}{}
		infraPorts = append(infraPorts, p)
	}

	ipSeen := make(map[string]struct{})
	var infraIPs []net.IP
	hostSeen := make(map[string]struct{})
	var infraHosts []string
	addHostOrIP := func(raw string) {
		h := strings.ToLower(strings.TrimSpace(raw))
		h = strings.TrimPrefix(h, "[")
		h = strings.TrimSuffix(h, "]")
		if h == "" || strings.HasPrefix(h, "/") {
			return
		}
		if ip := net.ParseIP(h); ip != nil {
			if ip.IsUnspecified() {
				return
			}
			if v4 := ip.To4(); v4 != nil {
				ip = v4
			}
			if _, ok := ipSeen[ip.String()]; !ok {
				ipSeen[ip.String()] = struct{}{}
				infraIPs = append(infraIPs, ip)
			}
			return
		}
		if _, ok := hostSeen[h]; !ok {
			hostSeen[h] = struct{}{}
			infraHosts = append(infraHosts, h)
		}
	}

	if listenPort > 0 {
		addPort(listenPort)
	} else {
		addPort(8787)
	}

	if h, p := parseHostPortLoose(proxyAddr); p > 0 || h != "" {
		addPort(p)
		addHostOrIP(h)
	}

	for _, ep := range parsePGEndpoints(pgDSN) {
		addHostOrIP(ep.host)
		addPort(ep.port)
	}

	for _, h := range ownInfraHosts {
		addHostOrIP(h)
	}

	return traffic.SSRFGuardConfig{
		Enabled:         true,
		BlockPrivate:    blockPrivate,
		HostNetworkMode: true,
		InfraIPs:        infraIPs,
		InfraHosts:      infraHosts,
		InfraPorts:      infraPorts,
		AllowHosts:      traffic.ParseAllowHosts(allowHostsRaw),
	}
}

type hostPort struct {
	host string
	port int
}

func parseHostPortLoose(raw string) (string, int) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", 0
	}
	if strings.Contains(s, "://") {
		if u, err := url.Parse(s); err == nil {
			s = u.Host
		}
	}
	h, pStr, err := net.SplitHostPort(s)
	if err != nil {
		return s, 0
	}
	p, _ := strconv.Atoi(pStr)
	return h, p
}

func parsePGEndpoints(dsn string) []hostPort {
	dsn = strings.TrimSpace(dsn)
	if dsn == "" {
		return nil
	}
	if cfg, err := pgconn.ParseConfig(dsn); err == nil {
		seen := make(map[string]struct{})
		var out []hostPort
		add := func(host string, port uint16) {
			if host == "" || strings.HasPrefix(host, "/") {
				return
			}
			key := net.JoinHostPort(host, strconv.Itoa(int(port)))
			if _, dup := seen[key]; dup {
				return
			}
			seen[key] = struct{}{}
			out = append(out, hostPort{host: host, port: int(port)})
		}
		add(cfg.Host, cfg.Port)
		for _, fb := range cfg.Fallbacks {
			add(fb.Host, fb.Port)
		}
		return out
	}
	if u, err := url.Parse(dsn); err == nil && u.Hostname() != "" {
		p := 5432
		if ps := u.Port(); ps != "" {
			if n, err := strconv.Atoi(ps); err == nil {
				p = n
			}
		}
		return []hostPort{{host: u.Hostname(), port: p}}
	}
	return nil
}
