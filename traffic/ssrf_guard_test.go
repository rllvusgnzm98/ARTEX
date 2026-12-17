package traffic

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestSSRFGuardBlocksLoopbackMetadataInfraAndOptionalPrivate(t *testing.T) {
	_, sbxNet, _ := net.ParseCIDR("172.29.0.0/16")
	g := newSSRFGuard(SSRFGuardConfig{
		Enabled:         true,
		BlockPrivate:    false,
		HostNetworkMode: true,
		BlockedHosts:    []string{"postgres", "10.99.0.2"},
		BlockedCIDRs:    []*net.IPNet{sbxNet},
	})

	blocked := []string{
		"0.0.0.0:80",
		"127.0.0.1:8787",
		"127.0.0.2:80",
		"[::1]:8787",
		"[::]:80",
		"[::ffff:127.0.0.1]:80",
		"localhost:8787",
		"foo.localhost:80",
		"169.254.169.254:80",
		"100.100.100.200:80",
		"[fe80::1]:80",
		"metadata.google.internal:80",
		"postgres:5432",
		"10.99.0.2:5432",
		"172.29.0.15:8080",
	}
	for _, h := range blocked {
		if reason := g.Check(h); reason == "" {
			t.Fatalf("expected %q to be blocked", h)
		}
	}

	// Authorized RFC1918 internal target allowed when BlockPrivate=false
	for _, allowed := range []string{"192.168.110.50:8080", "10.0.0.15:80", "172.16.1.10:443", "93.184.216.34:443"} {
		if reason := g.Check(allowed); reason != "" {
			t.Fatalf("expected %q allowed when BlockPrivate=false, got: %s", allowed, reason)
		}
	}

	// Private targets blocked when BlockPrivate=true
	strict := newSSRFGuard(SSRFGuardConfig{Enabled: true, BlockPrivate: true, HostNetworkMode: true})
	for _, priv := range []string{"192.168.110.50:8080", "10.0.0.1:80", "172.16.0.1:80"} {
		if reason := strict.Check(priv); reason == "" {
			t.Fatalf("expected private IP %q blocked when BlockPrivate=true", priv)
		}
	}

	// Control-plane infra ports on InfraIPs / InfraHosts are blocked while other ports stay open.
	infra := newSSRFGuard(SSRFGuardConfig{
		Enabled:         true,
		HostNetworkMode: true,
		InfraIPs:        []net.IP{net.ParseIP("192.168.110.238")},
		InfraHosts:      []string{"pg.internal"},
		InfraPorts:      []int{8787, 8788, 5432},
	})
	for _, b := range []string{"192.168.110.238:8787", "192.168.110.238:8788", "192.168.110.238:5432", "pg.internal:5432"} {
		if reason := infra.Check(b); reason == "" {
			t.Fatalf("expected infra endpoint %q to be blocked", b)
		}
	}
	for _, ok := range []string{"192.168.110.238:18080", "192.168.110.50:8787", "pg.internal:8080"} {
		if reason := infra.Check(ok); reason != "" {
			t.Fatalf("expected non-infra endpoint %q to stay open, got %s", ok, reason)
		}
	}
}

func TestSSRFGuardAllowHostsAndDNSRebinding(t *testing.T) {
	allow := ParseAllowHosts(" 127.0.0.1:3000 , dvwa.local , 127.0.0.1:3000 ")
	if len(allow) != 2 {
		t.Fatalf("ParseAllowHosts=%v, want 2 deduplicated entries", allow)
	}

	g := newSSRFGuard(SSRFGuardConfig{
		Enabled:         true,
		HostNetworkMode: true,
		InfraIPs:        []net.IP{net.ParseIP("127.0.0.1")},
		InfraPorts:      []int{8787, 8788, 5432},
		AllowHosts:      allow,
	})
	g.lookupIP = func(host string) ([]net.IP, error) {
		switch host {
		case "dvwa.local", "rebind.evil":
			return []net.IP{net.ParseIP("127.0.0.1")}, nil
		}
		return nil, nil
	}

	if reason := g.Check("127.0.0.1:3000"); reason != "" {
		t.Fatalf("explicitly allowed host:port was blocked: %s", reason)
	}
	if reason := g.Check("127.0.0.1:8787"); reason == "" {
		t.Fatal("non-allowlisted infra port on 127.0.0.1 should remain blocked")
	}
	if reason := g.Check("dvwa.local:8080"); reason != "" {
		t.Fatalf("allowlisted host on normal port was blocked: %s", reason)
	}
	if reason := g.Check("dvwa.local:5432"); reason == "" {
		t.Fatal("allowlisted host resolving to infra IP:port should still block infra port")
	}
	if reason := g.Check("rebind.evil:8080"); reason == "" {
		t.Fatal("DNS rebinding to 127.0.0.1 must be blocked")
	}
}

func startSSRFTestProxy(t *testing.T, guard bool) (*Traffic, string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()

	tr, err := Open(t.TempDir(), addr)
	if err != nil {
		t.Fatal(err)
	}
	if guard {
		tr.EnableSSRFGuard(SSRFGuardConfig{Enabled: true, HostNetworkMode: true})
	}
	go func() { _ = tr.Start() }()
	t.Cleanup(func() {
		_ = tr.Close()
	})
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		conn, err := net.DialTimeout("tcp", addr, 100*time.Millisecond)
		if err == nil {
			conn.Close()
			return tr, addr
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("proxy did not start listening")
	return nil, ""
}

func TestProxySSRFGuardBlocksLoopbackHTTPAndConnect(t *testing.T) {
	var hits atomic.Int32
	upstream, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer upstream.Close()
	go func() {
		for {
			conn, err := upstream.Accept()
			if err != nil {
				return
			}
			hits.Add(1)
			_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 11\r\nConnection: close\r\n\r\n{\"ok\":true}")
			conn.Close()
		}
	}()

	tr, proxyAddr := startSSRFTestProxy(t, true)
	if reason := tr.CheckDestination(upstream.Addr().String()); reason == "" {
		t.Fatal("CheckDestination should block loopback when guard enabled")
	}
	proxyURL, _ := url.Parse("http://" + proxyAddr)
	client := &http.Client{
		Timeout:   3 * time.Second,
		Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)},
	}
	resp, err := client.Get("http://" + upstream.Addr().String() + "/api/health")
	if err != nil {
		t.Fatalf("guarded http request: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status=%d body=%s", resp.StatusCode, body)
	}
	if !strings.Contains(string(body), "blocked by ARTEX proxy SSRF guard") {
		t.Fatalf("body=%s", body)
	}
	if hits.Load() != 0 {
		t.Fatalf("proxy dialed loopback %d times", hits.Load())
	}

	conn, err := net.Dial("tcp", proxyAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	target := upstream.Addr().String()
	if _, err := io.WriteString(conn, "CONNECT "+target+" HTTP/1.1\r\nHost: "+target+"\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	status, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(status, "502") && !strings.Contains(status, "403") {
		t.Fatalf("CONNECT status=%q", status)
	}
	time.Sleep(150 * time.Millisecond)
	if hits.Load() != 0 {
		t.Fatalf("CONNECT dialed loopback %d times", hits.Load())
	}
}

func TestProxyForwardsLoopbackWhenGuardDisabled(t *testing.T) {
	upstream := http.Server{}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	hits := 0
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		hits++
		w.Write([]byte("ok"))
	})
	upstream.Handler = mux
	go upstream.Serve(ln)
	defer upstream.Close()

	tr, proxyAddr := startSSRFTestProxy(t, false)
	if reason := tr.CheckDestination(ln.Addr().String()); reason != "" {
		t.Fatalf("CheckDestination should allow loopback when guard disabled, got %q", reason)
	}
	proxyURL, _ := url.Parse("http://" + proxyAddr)
	client := &http.Client{
		Timeout:   3 * time.Second,
		Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)},
	}
	resp, err := client.Get("http://" + ln.Addr().String() + "/")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("status=%d", resp.StatusCode)
	}
	if hits != 1 {
		t.Fatalf("hits=%d", hits)
	}
}
