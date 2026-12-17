package server

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/internal/netguard"
	"github.com/Autumn-27/artex/traffic"
)

func TestNetGuardBuildConfigAndManagerInit(t *testing.T) {
	t.Cleanup(func() {
		netguard.SetCheck(nil)
		config.SetListenAddr("")
	})

	cfg := buildSSRFGuardConfig(
		9090,
		"http://127.0.0.1:9091",
		"postgres://artex:secret@10.20.30.40:5433/artex?sslmode=disable",
		"127.0.0.1:3000, target.internal",
		false,
		nil,
	)
	if !cfg.Enabled || !cfg.HostNetworkMode || cfg.BlockPrivate {
		t.Fatalf("unexpected flags: %+v", cfg)
	}
	wantPorts := map[int]bool{9090: true, 9091: true, 5433: true}
	for _, p := range cfg.InfraPorts {
		delete(wantPorts, p)
	}
	if len(wantPorts) != 0 {
		t.Fatalf("missing infra ports %v in %v", wantPorts, cfg.InfraPorts)
	}
	if len(cfg.AllowHosts) != 2 || cfg.AllowHosts[0] != "127.0.0.1:3000" || cfg.AllowHosts[1] != "target.internal" {
		t.Fatalf("unexpected AllowHosts: %v", cfg.AllowHosts)
	}

	// End-to-end Manager.initNetGuard wiring with real Traffic proxy.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	proxyAddr := ln.Addr().String()
	_, proxyPortStr, _ := net.SplitHostPort(proxyAddr)
	ln.Close()

	tr, err := traffic.Open(t.TempDir(), proxyAddr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tr.Close() })

	config.SetListenAddr(":18787")
	t.Setenv("ARTEX_PG_DSN", "postgres://artex:pw@10.88.0.5:15432/artex?sslmode=disable")
	t.Setenv("ARTEX_SSRF_ALLOW_HOSTS", "127.0.0.1:4321")

	m := &Manager{traffic: tr}
	m.initNetGuard()

	// Loopback, metadata, and remote PG infra ip:port must be blocked via netguard.
	blocked := []string{
		"127.0.0.1:18787",
		"127.0.0.1:" + proxyPortStr,
		"169.254.169.254:80",
		"100.100.100.200:80",
		"metadata.google.internal:80",
		"10.88.0.5:15432",
	}
	for _, dst := range blocked {
		if reason := m.traffic.CheckDestination(dst); reason == "" {
			t.Fatalf("expected %q to be blocked", dst)
		}
		_, dialErr := netguard.DialContext(context.Background(), "tcp", dst)
		if !errors.Is(dialErr, netguard.ErrBlocked) {
			t.Fatalf("netguard.DialContext(%q) err=%v, want ErrBlocked", dst, dialErr)
		}
	}

	// RFC1918 targets and non-infra ports on PG host stay allowed by default.
	for _, allowed := range []string{"192.168.50.10:8080", "10.88.0.5:80", "127.0.0.1:4321"} {
		if reason := m.traffic.CheckDestination(allowed); reason != "" {
			t.Fatalf("expected %q allowed, got %q", allowed, reason)
		}
	}

	// Direct HTTP client using netguard.Transport is blocked against local httptest server.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "nope")
	}))
	t.Cleanup(srv.Close)

	client := &http.Client{Transport: netguard.Transport()}
	if _, err := client.Get(srv.URL); !errors.Is(err, netguard.ErrBlocked) {
		t.Fatalf("expected netguard.Transport GET %s to return ErrBlocked, got %v", srv.URL, err)
	}

	// Keyword-style PG DSN parsing also works.
	kwEndpoints := parsePGEndpoints("host=10.1.2.3 port=5434 dbname=artex user=artex")
	if len(kwEndpoints) != 1 || kwEndpoints[0].host != "10.1.2.3" || kwEndpoints[0].port != 5434 {
		t.Fatalf("parsePGEndpoints keyword=%+v", kwEndpoints)
	}
	if !strings.Contains(tr.ProxyAddr(), proxyPortStr) {
		t.Fatalf("unexpected ProxyAddr %q", tr.ProxyAddr())
	}
}
