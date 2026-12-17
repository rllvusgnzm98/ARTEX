package server

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	pgdb "github.com/Autumn-27/artex/db"
)

func TestWatcherTargetAddrs(t *testing.T) {
	got := watcherTargetAddrs("192.168.10.128", []int{445})
	want := []string{"192.168.10.128:445"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("string target got %v want %v", got, want)
	}
	got = watcherTargetAddrs(map[string]any{"host": "192.168.111.23", "port": float64(88)}, nil)
	want = []string{"192.168.111.23:88"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("object target got %v want %v", got, want)
	}
	got = watcherTargetAddrs("192.168.10.128:445", nil)
	want = []string{"192.168.10.128:445"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("host:port target got %v want %v", got, want)
	}
	got = watcherTargetAddrs("http://192.168.3.74:8080/health", nil)
	want = []string{"192.168.3.74:8080"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("http URL target got %v want %v", got, want)
	}
	got = watcherTargetAddrs("https://api.example.com/status", nil)
	want = []string{"api.example.com:443"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("https URL target got %v want %v", got, want)
	}
	got = watcherTargetAddrs("tcp://192.168.3.74:445", nil)
	want = []string{"192.168.3.74:445"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("tcp URL target got %v want %v", got, want)
	}
}

func TestWatcherTargetsAuthorized(t *testing.T) {
	rows := []pgdb.TaskScope{
		{Kind: "ip", Net: "192.168.111.20/32", Source: "seed"},
		{Kind: "ip", Net: "192.168.3.74/32", Source: "auto"},
		{Kind: "exclude_ip", Net: "192.168.3.99/32", Source: "manual"},
	}

	// Generic profile: source='auto' does NOT authorize 192.168.3.74, and denied host
	// is deduplicated (never repeated 4x across default ports).
	ok, reason := watcherTargetsAuthorized(rows, []any{"192.168.3.74"}, pgdb.ProfileGeneric)
	if ok {
		t.Fatalf("generic profile should reject auto-only 192.168.3.74")
	}
	wantDenied := "watcher target denied by task_scope: 192.168.3.74"
	if reason != wantDenied {
		t.Fatalf("denied reason = %q, want exact deduplicated %q", reason, wantDenied)
	}

	// ctf_lab profile: source='auto' IP/CIDR entry authorizes pivoted 192.168.3.74.
	ok, reason = watcherTargetsAuthorized(rows, []any{"192.168.3.74", "http://192.168.3.74:8080/api"}, pgdb.ProfileCTFLab)
	if !ok {
		t.Fatalf("ctf_lab profile should authorize auto-scope 192.168.3.74, got reason=%q", reason)
	}

	// exclude_* rules remain strictly enforced even under ctf_lab.
	rowsWithWildcard := append(append([]pgdb.TaskScope(nil), rows...), pgdb.TaskScope{
		Kind: "cidr", Net: "192.168.3.0/24", Source: "auto",
	})
	ok, reason = watcherTargetsAuthorized(rowsWithWildcard, []any{"192.168.3.99"}, pgdb.ProfileCTFLab)
	if ok || !strings.Contains(reason, "192.168.3.99") {
		t.Fatalf("exclude_ip must stay enforced under ctf_lab, got ok=%v reason=%q", ok, reason)
	}
}

// startMockSOCKS5 starts an in-process RFC 1928 no-auth SOCKS5 server that
// actually dials requested IPv4/Domain/IPv6 targets and returns REP=0x00 or 0x05.
func startMockSOCKS5(t *testing.T, onATYP func(atyp byte, dst string)) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock socks5: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go handleMockSOCKS5Conn(conn, onATYP)
		}
	}()
	return ln.Addr().String()
}

func handleMockSOCKS5Conn(c net.Conn, onATYP func(atyp byte, dst string)) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))

	var greet [2]byte
	if _, err := io.ReadFull(c, greet[:]); err != nil || greet[0] != 0x05 {
		return
	}
	methods := make([]byte, int(greet[1]))
	if _, err := io.ReadFull(c, methods); err != nil {
		return
	}
	if _, err := c.Write([]byte{0x05, 0x00}); err != nil {
		return
	}

	var reqHdr [4]byte
	if _, err := io.ReadFull(c, reqHdr[:]); err != nil || reqHdr[0] != 0x05 || reqHdr[1] != 0x01 {
		return
	}
	var host string
	switch reqHdr[3] {
	case 0x01:
		var ip4 [4]byte
		if _, err := io.ReadFull(c, ip4[:]); err != nil {
			return
		}
		host = net.IP(ip4[:]).String()
	case 0x03:
		var ln [1]byte
		if _, err := io.ReadFull(c, ln[:]); err != nil {
			return
		}
		dom := make([]byte, int(ln[0]))
		if _, err := io.ReadFull(c, dom); err != nil {
			return
		}
		host = string(dom)
	case 0x04:
		var ip6 [16]byte
		if _, err := io.ReadFull(c, ip6[:]); err != nil {
			return
		}
		host = net.IP(ip6[:]).String()
	default:
		_, _ = c.Write([]byte{0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	var portBuf [2]byte
	if _, err := io.ReadFull(c, portBuf[:]); err != nil {
		return
	}
	port := binary.BigEndian.Uint16(portBuf[:])
	dst := net.JoinHostPort(host, strconv.Itoa(int(port)))
	if onATYP != nil {
		onATYP(reqHdr[3], dst)
	}

	up, err := net.DialTimeout("tcp", dst, 1500*time.Millisecond)
	if err != nil {
		_, _ = c.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	_ = up.Close()
	_, _ = c.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0})
}

func startMockTCPTarget(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock target: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	return ln.Addr().String()
}

func freeClosedTCPAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen temp port: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func TestWatcherSOCKS5Probe(t *testing.T) {
	var seenATYP []byte
	socksAddr := startMockSOCKS5(t, func(atyp byte, _ string) {
		seenATYP = append(seenATYP, atyp)
	})
	socksHost, socksPortStr, err := net.SplitHostPort(socksAddr)
	if err != nil {
		t.Fatal(err)
	}
	socksPort, err := strconv.Atoi(socksPortStr)
	if err != nil {
		t.Fatal(err)
	}

	liveTarget := startMockTCPTarget(t)
	_, targetPortStr, err := net.SplitHostPort(liveTarget)
	if err != nil {
		t.Fatal(err)
	}
	closedTarget := freeClosedTCPAddr(t)

	// 1. Direct dialTCPViaSOCKS5 checks ATYP=1 (IPv4), ATYP=3 (Domain), ATYP=4 (IPv6), and miss.
	if err := dialTCPViaSOCKS5(context.Background(), socksAddr, liveTarget, time.Second); err != nil {
		t.Fatalf("IPv4 SOCKS5 dial failed: %v", err)
	}
	if err := dialTCPViaSOCKS5(context.Background(), socksAddr, net.JoinHostPort("localhost", targetPortStr), time.Second); err != nil {
		t.Fatalf("Domain SOCKS5 dial failed: %v", err)
	}
	// IPv6 ATYP=4: verify wire encoding reaches the SOCKS5 server (connection refused is fine if IPv6 loopback isn't listening).
	_ = dialTCPViaSOCKS5(context.Background(), socksAddr, net.JoinHostPort("::1", targetPortStr), 500*time.Millisecond)
	if len(seenATYP) < 3 || seenATYP[0] != 0x01 || seenATYP[1] != 0x03 || seenATYP[2] != 0x04 {
		t.Fatalf("expected ATYP sequence [1,3,4], got %v", seenATYP)
	}
	if err := dialTCPViaSOCKS5(context.Background(), socksAddr, closedTarget, time.Second); err == nil {
		t.Fatalf("expected SOCKS5 connection refused error for closed target %s", closedTarget)
	}

	aliveTunnel := &pgdb.TunnelRecord{
		ID:         39,
		TaskID:     7,
		Kind:       "socks",
		ListenHost: socksHost,
		ListenPort: socksPort,
		State:      pgdb.TunnelAlive,
	}
	chiselTunnel := &pgdb.TunnelRecord{
		ID:           40,
		TaskID:       7,
		Kind:         "socks",
		ListenHost:   "0.0.0.0",
		ListenPort:   19000, // reverse server port, not socks port
		DeployParams: json.RawMessage(`{"socks_port":` + socksPortStr + `}`),
		State:        pgdb.TunnelAlive,
	}
	stoppedTunnel := &pgdb.TunnelRecord{
		ID:         41,
		TaskID:     7,
		Kind:       "socks",
		ListenHost: socksHost,
		ListenPort: socksPort,
		State:      pgdb.TunnelStopped,
	}
	otherTaskTunnel := &pgdb.TunnelRecord{
		ID:         42,
		TaskID:     999,
		Kind:       "socks",
		ListenHost: socksHost,
		ListenPort: socksPort,
		State:      pgdb.TunnelAlive,
	}
	tunnels := map[int64]*pgdb.TunnelRecord{
		39: aliveTunnel,
		40: chiselTunnel,
		41: stoppedTunnel,
		42: otherTaskTunnel,
	}
	deps := watcherProbeDeps{
		lookupTunnel: func(_ context.Context, id int64) (*pgdb.TunnelRecord, error) {
			return tunnels[id], nil
		},
		scopeAllowsProxy: func(addr string) (bool, string) {
			if strings.HasPrefix(addr, "192.168.52.10:") {
				return true, ""
			}
			return false, "proxy_addr denied by task_scope: " + addr
		},
	}

	// 2. Hit via numeric tunnel_id + socks_tcp_connect.
	targetsLive, _ := json.Marshal([]string{liveTarget})
	wHitNum := &pgdb.TaskWatcher{
		TaskID:    7,
		Targets:   targetsLive,
		ProbeSpec: json.RawMessage(`{"type":"socks_tcp_connect","tunnel_id":39,"timeout_ms":1500}`),
	}
	hit, msg := probeTaskWatcherWithDeps(context.Background(), wHitNum, deps)
	if !hit || !strings.Contains(msg, "hit") {
		t.Fatalf("expected hit via numeric tunnel_id=39, got hit=%v msg=%q", hit, msg)
	}

	// 3. Hit via string tunnel_id ("40") using DeployParams.socks_port + tcp_connect.
	wHitStr := &pgdb.TaskWatcher{
		TaskID:    7,
		Targets:   targetsLive,
		ProbeSpec: json.RawMessage(`{"type":"tcp_connect","tunnel_id":"40","timeout_ms":1500}`),
	}
	hit, msg = probeTaskWatcherWithDeps(context.Background(), wHitStr, deps)
	if !hit || !strings.Contains(msg, "hit") {
		t.Fatalf("expected hit via string tunnel_id=\"40\" DeployParams.socks_port, got hit=%v msg=%q", hit, msg)
	}

	// 4. Connection refused miss via SOCKS5 tunnel.
	targetsClosed, _ := json.Marshal([]string{closedTarget})
	wMiss := &pgdb.TaskWatcher{
		TaskID:    7,
		Targets:   targetsClosed,
		ProbeSpec: json.RawMessage(`{"type":"socks_tcp_connect","tunnel_id":39,"timeout_ms":1500}`),
	}
	hit, msg = probeTaskWatcherWithDeps(context.Background(), wMiss, deps)
	if hit || !strings.Contains(msg, "miss") {
		t.Fatalf("expected miss for closed target, got hit=%v msg=%q", hit, msg)
	}

	// 5. Stopped tunnel defers cleanly with expected message.
	wStopped := &pgdb.TaskWatcher{
		TaskID:    7,
		Targets:   targetsLive,
		ProbeSpec: json.RawMessage(`{"type":"socks_tcp_connect","tunnel_id":41}`),
	}
	hit, msg = probeTaskWatcherWithDeps(context.Background(), wStopped, deps)
	if hit || msg != "socks tunnel #41 not alive (stopped)" {
		t.Fatalf("expected stopped tunnel deferral, got hit=%v msg=%q", hit, msg)
	}

	// 6. Cross-task tunnel_id rejected.
	wCrossTask := &pgdb.TaskWatcher{
		TaskID:    7,
		Targets:   targetsLive,
		ProbeSpec: json.RawMessage(`{"type":"socks_tcp_connect","tunnel_id":42}`),
	}
	hit, msg = probeTaskWatcherWithDeps(context.Background(), wCrossTask, deps)
	if hit || !strings.Contains(msg, "task isolation") {
		t.Fatalf("expected cross-task tunnel rejection, got hit=%v msg=%q", hit, msg)
	}

	// 7. Missing tunnel_id rejected.
	wMissing := &pgdb.TaskWatcher{
		TaskID:    7,
		Targets:   targetsLive,
		ProbeSpec: json.RawMessage(`{"type":"socks_tcp_connect","tunnel_id":9999}`),
	}
	hit, msg = probeTaskWatcherWithDeps(context.Background(), wMissing, deps)
	if hit || !strings.Contains(msg, "not found") {
		t.Fatalf("expected missing tunnel rejection, got hit=%v msg=%q", hit, msg)
	}

	// 8. Loopback proxy_addr without tunnel_id succeeds without scope check; non-loopback unauthorized proxy_addr is rejected.
	wLoopbackProxy := &pgdb.TaskWatcher{
		TaskID:    7,
		Targets:   targetsLive,
		ProbeSpec: json.RawMessage(`{"type":"socks_tcp_connect","proxy_addr":"socks5://` + socksAddr + `"}`),
	}
	hit, msg = probeTaskWatcherWithDeps(context.Background(), wLoopbackProxy, deps)
	if !hit {
		t.Fatalf("expected loopback proxy_addr hit, got hit=%v msg=%q", hit, msg)
	}

	wDeniedProxy := &pgdb.TaskWatcher{
		TaskID:    7,
		Targets:   targetsLive,
		ProbeSpec: json.RawMessage(`{"type":"socks_tcp_connect","proxy_addr":"10.20.30.40:1080"}`),
	}
	hit, msg = probeTaskWatcherWithDeps(context.Background(), wDeniedProxy, deps)
	if hit || !strings.Contains(msg, "denied") {
		t.Fatalf("expected unauthorized non-loopback proxy_addr denial, got hit=%v msg=%q", hit, msg)
	}

	// 9. Manager.probeTaskWatcher direct tcp_connect hit & miss still work cleanly.
	var m *Manager
	hit, msg = m.probeTaskWatcher(context.Background(), &pgdb.TaskWatcher{
		TaskID:    7,
		Targets:   targetsLive,
		ProbeSpec: json.RawMessage(`{"type":"tcp_connect","timeout_ms":1000}`),
	})
	if !hit || !strings.HasPrefix(msg, "tcp_connect hit ") {
		t.Fatalf("expected direct tcp_connect hit, got hit=%v msg=%q", hit, msg)
	}
}
