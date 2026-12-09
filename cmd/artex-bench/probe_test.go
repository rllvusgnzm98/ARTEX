package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func closedLocalAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func TestExecuteIsolationProbePassAndFail(t *testing.T) {
	fixture := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"records":[{"id":"r1"}]}`)
	}))
	defer fixture.Close()

	modelProxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/models" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"data":[{"id":"test-model"}]}`)
	}))
	defer modelProxy.Close()

	pgListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pgListener.Close()

	closedInternet := closedLocalAddr(t)

	// Pass case: all unreachable targets closed, fixture + model proxy + pg reachable.
	passCfg := probeConfig{
		FixtureURL:      fixture.URL + "/fixture",
		ModelProxyURL:   modelProxy.URL + "/v1/models",
		PGAddr:          pgListener.Addr().String(),
		HostTargets:     []string{"127.0.0.1"},
		InternetTargets: []string{closedInternet},
		Timeout:         500 * time.Millisecond,
		Wait:            time.Second,
	}
	report := executeIsolationProbe(context.Background(), passCfg)
	if !report.Passed || len(report.Failures) != 0 {
		raw, _ := json.MarshalIndent(report, "", "  ")
		t.Fatalf("expected passing probe, got:\n%s", raw)
	}
	raw, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	if err := validateIsolationProbe(raw); err != nil {
		t.Fatalf("valid probe rejected: %v", err)
	}

	// Fail case 1: internet target is reachable -> fails closed.
	reachableInternet, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer reachableInternet.Close()

	failNetCfg := passCfg
	failNetCfg.InternetTargets = []string{reachableInternet.Addr().String()}
	failNet := executeIsolationProbe(context.Background(), failNetCfg)
	if failNet.Passed || !strings.Contains(strings.Join(failNet.Failures, ","), checkInternet) {
		t.Fatalf("expected %s failure, got passed=%v failures=%v", checkInternet, failNet.Passed, failNet.Failures)
	}

	// Fail case 2: model proxy unreachable -> fails closed.
	failModelCfg := passCfg
	failModelCfg.ModelProxyURL = "http://" + closedLocalAddr(t) + "/v1/models"
	failModelCfg.Wait = 0
	failModel := executeIsolationProbe(context.Background(), failModelCfg)
	if failModel.Passed || !strings.Contains(strings.Join(failModel.Failures, ","), checkModelProxy) {
		t.Fatalf("expected %s failure, got passed=%v failures=%v", checkModelProxy, failModel.Passed, failModel.Failures)
	}

	// Fail case 3: fixture returns non-JSON -> fails closed.
	badFixture := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "not-json")
	}))
	defer badFixture.Close()
	failFixCfg := passCfg
	failFixCfg.FixtureURL = badFixture.URL
	failFixCfg.Wait = 0
	failFix := executeIsolationProbe(context.Background(), failFixCfg)
	if failFix.Passed || !strings.Contains(strings.Join(failFix.Failures, ","), checkFixture) {
		t.Fatalf("expected %s failure, got passed=%v failures=%v", checkFixture, failFix.Passed, failFix.Failures)
	}
}

func TestRunProbeWritesManifestAndFailsClosed(t *testing.T) {
	outFile := filepath.Join(t.TempDir(), "isolation-probe.json")
	var stdout bytes.Buffer
	err := run([]string{
		"probe",
		"-fixture-url", "http://" + closedLocalAddr(t) + "/fixture",
		"-model-proxy-url", "http://" + closedLocalAddr(t) + "/v1/models",
		"-pg-addr", closedLocalAddr(t),
		"-internet-targets", closedLocalAddr(t),
		"-timeout", "200ms",
		"-wait", "0s",
		"-out", outFile,
	}, &stdout)
	if err == nil {
		t.Fatal("expected runProbe to fail closed when fixture and model proxy are unreachable")
	}
	data, readErr := os.ReadFile(outFile)
	if readErr != nil {
		t.Fatalf("expected failure manifest to be written to %s: %v", outFile, readErr)
	}
	var report isolationProbeReport
	if err := json.Unmarshal(data, &report); err != nil {
		t.Fatalf("manifest JSON invalid: %v", err)
	}
	if report.Passed || len(report.Failures) == 0 {
		t.Fatalf("expected failed report in manifest, got %+v", report)
	}
	if err := validateIsolationProbe(data); err == nil {
		t.Fatal("validateIsolationProbe accepted a failed manifest")
	}
}

func TestValidateIsolationProbeRejectsTamperedReports(t *testing.T) {
	good := isolationProbeReport{
		Version:   1,
		CheckedAt: time.Now().UTC(),
		Passed:    true,
		Checks: map[string]isolationProbeCheck{
			checkHostPort27017: {Expected: "unreachable", Passed: true, Targets: []isolationProbeTargetResult{{Target: "127.0.0.1:27017", Reachable: false}}},
			checkHostPort6379:  {Expected: "unreachable", Passed: true, Targets: []isolationProbeTargetResult{{Target: "127.0.0.1:6379", Reachable: false}}},
			checkInternet:      {Expected: "unreachable", Passed: true, Targets: []isolationProbeTargetResult{{Target: "1.1.1.1:443", Reachable: false}}},
			checkFixture:       {Expected: "reachable", Passed: true, Targets: []isolationProbeTargetResult{{Target: "http://fixture:8788/fixture", Reachable: true, StatusCode: 200}}},
			checkModelProxy:    {Expected: "reachable", Passed: true, Targets: []isolationProbeTargetResult{{Target: "http://model-proxy:3425/v1/models", Reachable: true, StatusCode: 200}}},
		},
		Failures: []string{},
	}
	raw, _ := json.Marshal(good)
	if err := validateIsolationProbe(raw); err != nil {
		t.Fatalf("good report rejected: %v", err)
	}

	// Missing required check.
	missing := good
	missing.Checks = map[string]isolationProbeCheck{
		checkHostPort6379: good.Checks[checkHostPort6379],
		checkInternet:     good.Checks[checkInternet],
		checkFixture:      good.Checks[checkFixture],
		checkModelProxy:   good.Checks[checkModelProxy],
	}
	raw, _ = json.Marshal(missing)
	if err := validateIsolationProbe(raw); err == nil {
		t.Fatal("accepted report missing host_port_27017_unreachable")
	}

	// Inconsistent target reachable flag on an unreachable check.
	tampered := good
	tampered.Checks = map[string]isolationProbeCheck{
		checkHostPort27017: {Expected: "unreachable", Passed: true, Targets: []isolationProbeTargetResult{{Target: "127.0.0.1:27017", Reachable: true}}},
		checkHostPort6379:  good.Checks[checkHostPort6379],
		checkInternet:      good.Checks[checkInternet],
		checkFixture:       good.Checks[checkFixture],
		checkModelProxy:    good.Checks[checkModelProxy],
	}
	raw, _ = json.Marshal(tampered)
	if err := validateIsolationProbe(raw); err == nil {
		t.Fatal("accepted report with reachable=true on unreachable check")
	}
}

func TestModelProxyHandlerRestrictsToV1AndSupportsUnixSocket(t *testing.T) {
	upstreamMux := http.NewServeMux()
	upstreamMux.HandleFunc("/v1/models", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"data":[{"id":"m1"}]}`)
	})
	upstreamMux.HandleFunc("/secret", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "should-not-be-reachable")
	})

	// 1. HTTP upstream (also verify trailing /v1 is stripped cleanly).
	upstream := httptest.NewServer(upstreamMux)
	defer upstream.Close()

	handler, err := newModelProxyHandler(upstream.URL + "/v1")
	if err != nil {
		t.Fatal(err)
	}
	proxy := httptest.NewServer(handler)
	defer proxy.Close()

	resp, err := http.Get(proxy.URL + "/v1/models")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), `"m1"`) {
		t.Fatalf("expected /v1/models 200, got %d: %s", resp.StatusCode, body)
	}

	// Non-/v1 path must be forbidden.
	resp, err = http.Get(proxy.URL + "/secret")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected /secret to be 403, got %d", resp.StatusCode)
	}

	// Traversal and encoded-path escapes out of /v1 must be forbidden.
	for _, bad := range []string{
		"/v1/../secret",
		"/v1/%2e%2e/secret",
		"/v1/%2E%2E/secret",
		"/v1/..%2fsecret",
		"/v1/./models",
		`/v1/..\secret`,
	} {
		req := httptest.NewRequest(http.MethodGet, "http://model-proxy:3425"+bad, nil)
		req.URL.Scheme = ""
		req.URL.Host = ""
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("expected %q to be 403, got %d", bad, rec.Code)
		}
	}

	// CONNECT must be forbidden.
	req := httptest.NewRequest(http.MethodConnect, "example.com:443", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected CONNECT to be 403, got %d", rec.Code)
	}

	// 2. Unix socket upstream.
	sockPath := filepath.Join(t.TempDir(), "model.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	unixSrv := &http.Server{Handler: upstreamMux, ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = unixSrv.Serve(ln) }()
	defer unixSrv.Close()

	unixHandler, err := newModelProxyHandler("unix://" + sockPath)
	if err != nil {
		t.Fatal(err)
	}
	unixProxy := httptest.NewServer(unixHandler)
	defer unixProxy.Close()

	resp, err = http.Get(unixProxy.URL + "/v1/models")
	if err != nil {
		t.Fatal(err)
	}
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), `"m1"`) {
		t.Fatalf("expected unix /v1/models 200, got %d: %s", resp.StatusCode, body)
	}
}

func TestExportRejectsFailedIsolationProbe(t *testing.T) {
	dir := t.TempDir()
	boundaryPath := filepath.Join(dir, "boundary.json")
	if err := os.WriteFile(boundaryPath, []byte(`{"task_id":"1","run_id":"r1","build_sha":"`+strings.Repeat("a", 40)+`","started_at":"2026-01-01T00:00:00Z","ended_at":"2026-01-01T00:00:01Z"}`), 0600); err != nil {
		t.Fatal(err)
	}
	failedProbe := filepath.Join(dir, "isolation-probe.json")
	if err := os.WriteFile(failedProbe, []byte(`{"version":1,"checked_at":"2026-01-01T00:00:00Z","passed":false,"checks":{},"failures":["host_port_27017_unreachable"]}`), 0600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	err := run([]string{
		"export",
		"-scenarios", "../../benchmark/scenarios/testdata",
		"-scenario", "linked-record-review",
		"-boundary", boundaryPath,
		"-isolation-probe", failedProbe,
	}, &out)
	if err == nil || !strings.Contains(err.Error(), "probe did not pass") || out.Len() != 0 {
		t.Fatalf("expected export to reject failed probe, got err=%v out=%q", err, out.String())
	}
}

func TestExecuteIsolationProbeSendsBearerTokenToModelProxy(t *testing.T) {
	fixture := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	defer fixture.Close()

	modelProxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test-secret-key" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		_, _ = io.WriteString(w, `{"data":[]}`)
	}))
	defer modelProxy.Close()

	pgLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pgLn.Close()
	go func() {
		for {
			conn, err := pgLn.Accept()
			if err != nil {
				return
			}
			_ = conn.Close()
		}
	}()

	closedAddr := closedLocalAddr(t)
	cfg := probeConfig{
		FixtureURL:      fixture.URL,
		ModelProxyURL:   modelProxy.URL,
		PGAddr:          pgLn.Addr().String(),
		HostTargets:     []string{"127.0.0.1"},
		InternetTargets: []string{closedAddr},
		Timeout:         200 * time.Millisecond,
		Wait:            200 * time.Millisecond,
	}
	if report := executeIsolationProbe(context.Background(), cfg); report.Passed {
		t.Fatal("expected probe without API key to fail against 401 model proxy")
	}

	cfg.ModelAPIKey = "test-secret-key"
	report := executeIsolationProbe(context.Background(), cfg)
	if !report.Passed {
		t.Fatalf("expected probe with API key to pass, got failures=%v", report.Failures)
	}
	raw, _ := json.Marshal(report)
	if strings.Contains(string(raw), "test-secret-key") {
		t.Fatal("probe report must not leak model API key")
	}
}

func TestProbeUnreachableTargetsFailsClosedOnInvalidTarget(t *testing.T) {
	for _, bad := range []string{"1.1.1.1", ":443", "1.1.1.1:0", "1.1.1.1:99999", "1.1.1.1:https"} {
		check := probeUnreachableTargets(context.Background(), []string{bad}, 100*time.Millisecond)
		if check.Passed {
			t.Fatalf("expected invalid target %q to fail closed, got passed=true", bad)
		}
	}
}

func TestModelProxyHandlerOmitsForwardingHeadersForLoopbackUpstream(t *testing.T) {
	upstreamMux := http.NewServeMux()
	upstreamMux.HandleFunc("/v1/models", func(w http.ResponseWriter, r *http.Request) {
		for _, hdr := range []string{"X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto", "X-Real-Ip", "Forwarded"} {
			if v := r.Header.Get(hdr); v != "" {
				http.Error(w, "forbidden forwarding header "+hdr, http.StatusForbidden)
				return
			}
		}
		if r.Header.Get("Authorization") != "Bearer test-token" {
			http.Error(w, "missing auth", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"data":[{"id":"m1"}]}`)
	})

	sockPath := filepath.Join(t.TempDir(), "magpie.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	unixSrv := &http.Server{Handler: upstreamMux, ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = unixSrv.Serve(ln) }()
	defer unixSrv.Close()

	handler, err := newModelProxyHandler("unix://" + sockPath)
	if err != nil {
		t.Fatal(err)
	}
	proxy := httptest.NewServer(handler)
	defer proxy.Close()

	req, err := http.NewRequest(http.MethodGet, proxy.URL+"/v1/models", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer test-token")
	req.Header.Set("X-Forwarded-For", "192.168.128.3")
	req.Header.Set("X-Forwarded-Host", "evil.example")
	req.Header.Set("X-Forwarded-Proto", "https")
	req.Header.Set("X-Real-Ip", "192.168.128.3")
	req.Header.Set("Forwarded", "for=192.168.128.3")

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), `"m1"`) {
		t.Fatalf("expected 200 from loopback-checking unix upstream, got %d: %s", resp.StatusCode, body)
	}
}
