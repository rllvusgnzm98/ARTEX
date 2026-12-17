package traffic

import (
	"fmt"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
)

// SSRFGuardConfig controls which destinations the recording proxy and direct
// control-plane dials refuse to reach.
//
// When Enabled is true, loopback, unspecified, link-local / cloud metadata, and
// ARTEX's own control-plane infra ports (on InfraIPs / local host interfaces)
// are blocked. Private RFC1918 networks are allowed by default so authorized
// internal pentests keep working, and can be blocked by setting BlockPrivate=true.
type SSRFGuardConfig struct {
	Enabled      bool
	BlockPrivate bool
	// HostNetworkMode should be set for bare-metal / host-network deployments:
	// local interface IPs are protected on InfraPorts (via InfraIPs) rather than
	// blocked on every port, and the host's LAN router is not treated as a
	// container bridge hairpin address.
	HostNetworkMode bool
	BlockedHosts    []string
	BlockedCIDRs    []*net.IPNet
	// InfraIPs are machines hosting ARTEX / DB infrastructure (for example the
	// ARTEX host LAN address, where target services on non-infra ports may still
	// be in scope). Only InfraPorts are blocked on those addresses.
	InfraIPs   []net.IP
	InfraHosts []string
	InfraPorts []int
	// AllowHosts overrides default SSRF blocks for explicitly permitted hosts,
	// IPs, host:port pairs, or CIDRs (for example ARTEX_SSRF_ALLOW_HOSTS).
	// Bare host/IP/CIDR allow entries still protect InfraPorts on InfraIPs.
	AllowHosts []string
}

type ssrfGuard struct {
	mu             sync.RWMutex
	enabled        bool
	blockPrivate   bool
	blockedHosts   map[string]struct{}
	blockedIPs     map[string]struct{}
	blockedCIDRs   []*net.IPNet
	infraIPs       []net.IP
	infraHosts     map[string]struct{}
	infraPorts     map[string]struct{}
	allowHostPorts map[string]struct{}
	allowHosts     map[string]struct{}
	allowIPs       map[string]struct{}
	allowCIDRs     []*net.IPNet
	lookupIP       func(string) ([]net.IP, error)
}

var (
	alwaysBlockedCIDRs = mustParseCIDRs(
		"0.0.0.0/8",
		"127.0.0.0/8",
		"169.254.0.0/16",
		"100.100.100.200/32", // Alibaba Cloud ECS metadata
		"::1/128",
		"::/128",
		"fe80::/10",
		"ff00::/8",
	)
	privateCIDRs = mustParseCIDRs(
		"10.0.0.0/8",
		"172.16.0.0/12",
		"192.168.0.0/16",
		"fc00::/7",
	)
	alwaysBlockedHostnames = map[string]struct{}{
		"localhost":                {},
		"metadata.google.internal": {},
		"metadata.goog":            {},
		"host.docker.internal":     {},
		"gateway.docker.internal":  {},
	}
)

func mustParseCIDRs(raw ...string) []*net.IPNet {
	out := make([]*net.IPNet, 0, len(raw))
	for _, s := range raw {
		_, ipnet, err := net.ParseCIDR(s)
		if err == nil {
			out = append(out, ipnet)
		}
	}
	return out
}

// ParseAllowHosts splits a comma-separated ARTEX_SSRF_ALLOW_HOSTS value into
// trimmed, deduplicated entries.
func ParseAllowHosts(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	seen := make(map[string]struct{})
	var out []string
	for _, part := range strings.Split(raw, ",") {
		p := strings.TrimSpace(part)
		if p == "" {
			continue
		}
		key := strings.ToLower(p)
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, p)
	}
	return out
}

func newSSRFGuard(cfg SSRFGuardConfig) *ssrfGuard {
	g := &ssrfGuard{
		enabled:        cfg.Enabled,
		blockPrivate:   cfg.BlockPrivate,
		blockedHosts:   make(map[string]struct{}),
		blockedIPs:     make(map[string]struct{}),
		blockedCIDRs:   append([]*net.IPNet(nil), cfg.BlockedCIDRs...),
		infraHosts:     make(map[string]struct{}),
		infraPorts:     make(map[string]struct{}),
		allowHostPorts: make(map[string]struct{}),
		allowHosts:     make(map[string]struct{}),
		allowIPs:       make(map[string]struct{}),
		lookupIP:       net.LookupIP,
	}
	if len(cfg.InfraPorts) > 0 {
		for _, p := range cfg.InfraPorts {
			if p > 0 && p < 65536 {
				g.infraPorts[strconv.Itoa(p)] = struct{}{}
			}
		}
	} else {
		g.infraPorts["8787"] = struct{}{}
		g.infraPorts["8788"] = struct{}{}
	}
	for _, ip := range cfg.InfraIPs {
		if ip = normalizeIP(ip); ip != nil {
			g.infraIPs = append(g.infraIPs, ip)
		}
	}
	for _, h := range cfg.InfraHosts {
		h = normalizeHostOnly(h)
		if h == "" {
			continue
		}
		if ip := net.ParseIP(h); ip != nil {
			g.infraIPs = append(g.infraIPs, normalizeIP(ip))
			continue
		}
		g.infraHosts[h] = struct{}{}
		if ips, err := g.lookupIP(h); err == nil {
			for _, ip := range ips {
				if nip := normalizeIP(ip); nip != nil {
					g.infraIPs = append(g.infraIPs, nip)
				}
			}
		}
	}
	for _, h := range cfg.BlockedHosts {
		h = normalizeHostOnly(h)
		if h == "" {
			continue
		}
		if ip := net.ParseIP(h); ip != nil {
			g.blockedIPs[normalizeIP(ip).String()] = struct{}{}
			continue
		}
		g.blockedHosts[h] = struct{}{}
		if ips, err := g.lookupIP(h); err == nil {
			for _, ip := range ips {
				if nip := normalizeIP(ip); nip != nil {
					g.blockedIPs[nip.String()] = struct{}{}
				}
			}
		}
	}
	for _, raw := range cfg.AllowHosts {
		g.addAllowEntry(raw)
	}
	infraSet := make(map[string]struct{}, len(g.infraIPs))
	for _, ip := range g.infraIPs {
		infraSet[ip.String()] = struct{}{}
	}
	// Protect local interface IPs. In host network mode (bare-metal ARTEX), protect
	// all local interface IPs on InfraPorts via infraIPs so ARTEX/PG/proxy stay
	// unreachable while other host/LAN ports remain scannable.
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, a := range addrs {
			ipnet, ok := a.(*net.IPNet)
			if !ok || ipnet.IP == nil {
				continue
			}
			ip := normalizeIP(ipnet.IP)
			if ip == nil {
				continue
			}
			if cfg.HostNetworkMode {
				if _, seen := infraSet[ip.String()]; !seen {
					g.infraIPs = append(g.infraIPs, ip)
					infraSet[ip.String()] = struct{}{}
				}
				continue
			}
			if _, isInfra := infraSet[ip.String()]; isInfra {
				continue
			}
			g.blockedIPs[ip.String()] = struct{}{}
		}
	}
	if !cfg.HostNetworkMode {
		if gw := linuxDefaultGatewayIPv4(); gw != nil {
			if _, isInfra := infraSet[gw.String()]; !isInfra {
				g.blockedIPs[gw.String()] = struct{}{}
			}
		}
	}
	return g
}

func (g *ssrfGuard) addAllowEntry(raw string) {
	entry := strings.TrimSpace(raw)
	if entry == "" {
		return
	}
	if strings.Contains(entry, "://") {
		if u, err := url.Parse(entry); err == nil && u.Host != "" {
			entry = u.Host
		}
	}
	if _, ipnet, err := net.ParseCIDR(entry); err == nil {
		g.allowCIDRs = append(g.allowCIDRs, ipnet)
		return
	}
	if h, p, err := net.SplitHostPort(entry); err == nil && h != "" && p != "" {
		h = normalizeHostOnly(h)
		if ip := net.ParseIP(h); ip != nil {
			h = normalizeIP(ip).String()
		}
		g.allowHostPorts[net.JoinHostPort(h, p)] = struct{}{}
		return
	}
	h := normalizeHostOnly(entry)
	if h == "" {
		return
	}
	if ip := net.ParseIP(h); ip != nil {
		g.allowIPs[normalizeIP(ip).String()] = struct{}{}
		return
	}
	g.allowHosts[h] = struct{}{}
}

func normalizeHostOnly(h string) string {
	h = strings.ToLower(strings.TrimSpace(h))
	h = strings.TrimPrefix(h, "[")
	h = strings.TrimSuffix(h, "]")
	return strings.TrimRight(h, ".")
}

func normalizeIP(ip net.IP) net.IP {
	if ip == nil {
		return nil
	}
	if v4 := ip.To4(); v4 != nil {
		return v4
	}
	return ip
}

// linuxDefaultGatewayIPv4 reads the IPv4 default route. Missing on non-Linux
// and in unit tests that do not mount /proc; callers treat nil as "unknown".
func linuxDefaultGatewayIPv4() net.IP {
	data, err := os.ReadFile("/proc/net/route")
	if err != nil {
		return nil
	}
	lines := strings.Split(string(data), "\n")
	for _, line := range lines[1:] {
		fields := strings.Fields(line)
		if len(fields) < 3 || fields[1] != "00000000" {
			continue
		}
		gw, err := strconv.ParseUint(fields[2], 16, 32)
		if err != nil || gw == 0 {
			continue
		}
		return net.IPv4(byte(gw), byte(gw>>8), byte(gw>>16), byte(gw>>24)).To4()
	}
	return nil
}

// Check returns a non-empty denial reason if rawHost (host or host:port) is blocked.
func (g *ssrfGuard) Check(rawHost string) string {
	if g == nil {
		return ""
	}
	g.mu.RLock()
	defer g.mu.RUnlock()
	if !g.enabled {
		return ""
	}
	host, port := splitHostAndPort(rawHost)
	host = normalizeHostOnly(host)
	if host == "" {
		return "empty target host"
	}
	if g.isAllowedExactHostPort(host, port) {
		return ""
	}
	_, hostAllowed := g.allowHosts[host]
	if !hostAllowed {
		if _, ok := alwaysBlockedHostnames[host]; ok || strings.HasSuffix(host, ".localhost") {
			return fmt.Sprintf("internal host %q is blocked", host)
		}
		if _, ok := g.blockedHosts[host]; ok {
			return fmt.Sprintf("protected service host %q is blocked", host)
		}
	}
	if ip := net.ParseIP(host); ip != nil {
		ip = normalizeIP(ip)
		if reason := g.checkInfraPort(ip, port); reason != "" {
			return reason
		}
		if hostAllowed || g.isAllowedIP(ip) {
			return ""
		}
		return g.checkIP(ip)
	}
	if reason := g.checkInfraHostPort(host, port); reason != "" {
		return reason
	}
	// Resolve hostname to guard against DNS rebinding / internal names.
	ips, err := g.lookupIP(host)
	if err != nil {
		return ""
	}
	for _, ip := range ips {
		ip = normalizeIP(ip)
		if reason := g.checkInfraPort(ip, port); reason != "" {
			return reason
		}
		if hostAllowed || g.isAllowedIP(ip) {
			continue
		}
		if reason := g.checkIP(ip); reason != "" {
			return fmt.Sprintf("%s (resolved from %s)", reason, host)
		}
	}
	return ""
}

func (g *ssrfGuard) isAllowedExactHostPort(host, port string) bool {
	if port == "" || len(g.allowHostPorts) == 0 {
		return false
	}
	h := host
	if ip := net.ParseIP(h); ip != nil {
		h = normalizeIP(ip).String()
	}
	_, ok := g.allowHostPorts[net.JoinHostPort(h, port)]
	return ok
}

func (g *ssrfGuard) isAllowedIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	ip = normalizeIP(ip)
	if _, ok := g.allowIPs[ip.String()]; ok {
		return true
	}
	for _, n := range g.allowCIDRs {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

func splitHostAndPort(raw string) (string, string) {
	raw = strings.TrimSpace(raw)
	if h, p, err := net.SplitHostPort(raw); err == nil {
		return h, p
	}
	return raw, ""
}

func (g *ssrfGuard) checkInfraHostPort(host, port string) string {
	if port == "" || len(g.infraHosts) == 0 {
		return ""
	}
	if _, ok := g.infraPorts[port]; !ok {
		return ""
	}
	if _, ok := g.infraHosts[host]; ok {
		return fmt.Sprintf("ARTEX infra port %s on %s is blocked", port, host)
	}
	return ""
}

func (g *ssrfGuard) checkInfraPort(ip net.IP, port string) string {
	if port == "" || len(g.infraIPs) == 0 {
		return ""
	}
	if _, ok := g.infraPorts[port]; !ok {
		return ""
	}
	ip = normalizeIP(ip)
	for _, infra := range g.infraIPs {
		if infra.Equal(ip) {
			return fmt.Sprintf("ARTEX infra port %s on %s is blocked", port, ip.String())
		}
	}
	return ""
}

func (g *ssrfGuard) checkIP(ip net.IP) string {
	if ip == nil {
		return ""
	}
	ip = normalizeIP(ip)
	if _, ok := g.blockedIPs[ip.String()]; ok {
		return fmt.Sprintf("protected host IP %s is blocked", ip.String())
	}
	for _, n := range alwaysBlockedCIDRs {
		if n.Contains(ip) {
			return fmt.Sprintf("restricted address %s (%s) is blocked", ip.String(), n.String())
		}
	}
	for _, n := range g.blockedCIDRs {
		if n.Contains(ip) {
			return fmt.Sprintf("internal network address %s (%s) is blocked", ip.String(), n.String())
		}
	}
	if g.blockPrivate {
		for _, n := range privateCIDRs {
			if n.Contains(ip) {
				return fmt.Sprintf("private network address %s (%s) is blocked", ip.String(), n.String())
			}
		}
	}
	return ""
}
