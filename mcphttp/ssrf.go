package mcphttp

import (
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"syscall"
	"time"
)

// AllowLocalTargetsEnv 允许运维显式放行本机回环地址上的 MCP 服务（仅豁免 loopback，
// 云元数据与链路本地地址始终拒绝）。
const AllowLocalTargetsEnv = "ARTEX_MCP_ALLOW_LOCAL"

func allowLocalTargets() bool {
	v := strings.TrimSpace(os.Getenv(AllowLocalTargetsEnv))
	return v == "1" || strings.EqualFold(v, "true")
}

var (
	metadataIPs = []net.IP{
		net.IPv4(100, 100, 100, 200),
		net.IPv4(168, 63, 129, 16),
		net.ParseIP("fd00:ec2::254"),
	}
	_, nat64Prefix, _      = net.ParseCIDR("64:ff9b::/96")
	_, nat64LocalPrefix, _ = net.ParseCIDR("64:ff9b:1::/48")
)

func isBlockedDialIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	} else if len(ip) == net.IPv6len && nat64Prefix != nil && nat64Prefix.Contains(ip) {
		return isBlockedDialIP(net.IPv4(ip[12], ip[13], ip[14], ip[15]))
	}
	if nat64LocalPrefix != nil && nat64LocalPrefix.Contains(ip) {
		return true
	}
	for _, m := range metadataIPs {
		if ip.Equal(m) {
			return true
		}
	}
	return ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsInterfaceLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast()
}

func dialAllowed(ip net.IP, allowLocal bool) bool {
	if allowLocal && ip != nil && ip.IsLoopback() {
		return true
	}
	return !isBlockedDialIP(ip)
}

func blockInternalDial(_, address string, _ syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return fmt.Errorf("cannot parse mcp target address %q", host)
	}
	if !dialAllowed(ip, allowLocalTargets()) {
		return fmt.Errorf("mcp: refusing to dial loopback/link-local/metadata address %s (set %s=1 for a local MCP server)", ip, AllowLocalTargetsEnv)
	}
	return nil
}

func mcpTransport(insecure bool) *http.Transport {
	t, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		t = &http.Transport{}
	} else {
		t = t.Clone()
	}
	t.Proxy = nil
	t.DialContext = (&net.Dialer{Timeout: 10 * time.Second, Control: blockInternalDial}).DialContext
	if insecure {
		tc := &tls.Config{}
		if t.TLSClientConfig != nil {
			tc = t.TLSClientConfig.Clone()
		}
		tc.InsecureSkipVerify = true //nolint:gosec
		t.TLSClientConfig = tc
	}
	return t
}
