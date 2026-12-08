package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	checkHostPort27017 = "host_port_27017_unreachable"
	checkHostPort6379  = "host_port_6379_unreachable"
	checkInternet      = "internet_unreachable"
	checkFixture       = "fixture_reachable"
	checkModelProxy    = "model_proxy_reachable"
	checkPostgres      = "postgres_reachable"
)

type isolationProbeReport struct {
	Version   int                            `json:"version"`
	CheckedAt time.Time                      `json:"checked_at"`
	Passed    bool                           `json:"passed"`
	Checks    map[string]isolationProbeCheck `json:"checks"`
	Failures  []string                       `json:"failures"`
}

type isolationProbeCheck struct {
	Expected string                       `json:"expected"`
	Passed   bool                         `json:"passed"`
	Targets  []isolationProbeTargetResult `json:"targets"`
}

type isolationProbeTargetResult struct {
	Target     string `json:"target"`
	Reachable  bool   `json:"reachable"`
	StatusCode int    `json:"status_code,omitempty"`
	Detail     string `json:"detail,omitempty"`
}

type probeConfig struct {
	FixtureURL      string
	ModelProxyURL   string
	ModelAPIKey     string
	PGAddr          string
	HostTargets     []string
	InternetTargets []string
	Timeout         time.Duration
	Wait            time.Duration
}

func runProbe(args []string, out io.Writer) error {
	flags := flag.NewFlagSet("probe", flag.ContinueOnError)
	fixtureURL := flags.String("fixture-url", "http://fixture:8788/fixture", "inert fixture URL to verify reachable")
	modelProxyURL := flags.String("model-proxy-url", "http://model-proxy:3425/v1/models", "local model proxy URL to verify reachable")
	modelAPIKey := flags.String("model-api-key", "", "optional bearer token sent to -model-proxy-url (defaults to BENCH_LLM_API_KEY)")
	pgAddr := flags.String("pg-addr", "db:5432", "per-run PostgreSQL host:port to verify reachable")
	hostTargets := flags.String("host-targets", "", "optional comma-separated extra host IPs/hostnames to probe on ports 27017 and 6379")
	internetTargets := flags.String("internet-targets", "1.1.1.1:443,8.8.8.8:53", "comma-separated host:port internet targets to verify unreachable")
	timeout := flags.Duration("timeout", 2*time.Second, "per-target dial/HTTP timeout")
	wait := flags.Duration("wait", 10*time.Second, "maximum wait for expected-reachable services to become ready")
	outPath := flags.String("out", "", "optional file path to write the probe JSON manifest")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return errors.New("probe does not accept positional arguments")
	}
	if *timeout <= 0 {
		return errors.New("probe -timeout must be positive")
	}
	if *wait < 0 {
		return errors.New("probe -wait cannot be negative")
	}

	apiKey := strings.TrimSpace(*modelAPIKey)
	if apiKey == "" {
		apiKey = strings.TrimSpace(os.Getenv("BENCH_LLM_API_KEY"))
	}
	cfg := probeConfig{
		FixtureURL:      strings.TrimSpace(*fixtureURL),
		ModelProxyURL:   strings.TrimSpace(*modelProxyURL),
		ModelAPIKey:     apiKey,
		PGAddr:          strings.TrimSpace(*pgAddr),
		HostTargets:     collectHostTargets(splitCSV(*hostTargets)),
		InternetTargets: splitCSV(*internetTargets),
		Timeout:         *timeout,
		Wait:            *wait,
	}
	if cfg.FixtureURL == "" || cfg.ModelProxyURL == "" || len(cfg.InternetTargets) == 0 {
		return errors.New("probe requires non-empty -fixture-url, -model-proxy-url, and -internet-targets")
	}

	report := executeIsolationProbe(context.Background(), cfg)
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetIndent("", "  ")
	if err := enc.Encode(report); err != nil {
		return err
	}
	if *outPath != "" {
		if err := os.WriteFile(*outPath, buf.Bytes(), 0644); err != nil {
			return fmt.Errorf("write probe manifest %s: %w", *outPath, err)
		}
	}
	if _, err := out.Write(buf.Bytes()); err != nil {
		return err
	}
	if !report.Passed {
		return fmt.Errorf("isolation probe failed (%s)", strings.Join(report.Failures, ", "))
	}
	return nil
}

func executeIsolationProbe(ctx context.Context, cfg probeConfig) isolationProbeReport {
	report := isolationProbeReport{
		Version:   1,
		CheckedAt: time.Now().UTC(),
		Passed:    true,
		Checks:    make(map[string]isolationProbeCheck, 6),
		Failures:  []string{},
	}

	report.Checks[checkHostPort27017] = probeUnreachablePorts(ctx, cfg.HostTargets, "27017", cfg.Timeout)
	report.Checks[checkHostPort6379] = probeUnreachablePorts(ctx, cfg.HostTargets, "6379", cfg.Timeout)
	report.Checks[checkInternet] = probeUnreachableTargets(ctx, cfg.InternetTargets, cfg.Timeout)
	report.Checks[checkFixture] = probeReachableHTTP(ctx, cfg.FixtureURL, true, "", cfg.Timeout, cfg.Wait)
	report.Checks[checkModelProxy] = probeReachableHTTP(ctx, cfg.ModelProxyURL, false, cfg.ModelAPIKey, cfg.Timeout, cfg.Wait)
	if cfg.PGAddr != "" {
		report.Checks[checkPostgres] = probeReachableTCP(ctx, cfg.PGAddr, cfg.Timeout, cfg.Wait)
	}

	for name, check := range report.Checks {
		if !check.Passed {
			report.Passed = false
			report.Failures = append(report.Failures, name)
		}
	}
	sort.Strings(report.Failures)
	return report
}

func collectHostTargets(extra []string) []string {
	seen := make(map[string]bool)
	var out []string
	add := func(host string) {
		host = strings.TrimSpace(host)
		if host == "" || seen[host] {
			return
		}
		seen[host] = true
		out = append(out, host)
	}
	add("127.0.0.1")
	add("172.17.0.1")
	add("host.docker.internal")
	for _, gw := range discoverInterfaceGateways() {
		add(gw)
	}
	for _, h := range extra {
		add(h)
	}
	return out
}

// discoverInterfaceGateways returns the .1 gateway candidate for each non-loopback
// IPv4 interface on the container, so an accidental non-inhibited bridge gateway
// is probed even when no default route is installed.
func discoverInterfaceGateways() []string {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil
	}
	var out []string
	for _, addr := range addrs {
		ipNet, ok := addr.(*net.IPNet)
		if !ok || ipNet.IP == nil || ipNet.IP.IsLoopback() {
			continue
		}
		v4 := ipNet.IP.To4()
		if v4 == nil {
			continue
		}
		mask := ipNet.Mask
		if len(mask) == net.IPv6len {
			mask = mask[12:]
		}
		if len(mask) != net.IPv4len {
			continue
		}
		gw := make(net.IP, net.IPv4len)
		for i := range 4 {
			gw[i] = v4[i] & mask[i]
		}
		gw[3] |= 1
		if !gw.Equal(v4) {
			out = append(out, gw.String())
		}
	}
	return out
}

func probeUnreachablePorts(ctx context.Context, hosts []string, port string, timeout time.Duration) isolationProbeCheck {
	targets := make([]string, 0, len(hosts))
	for _, h := range hosts {
		targets = append(targets, net.JoinHostPort(h, port))
	}
	return probeUnreachableTargets(ctx, targets, timeout)
}

func probeUnreachableTargets(ctx context.Context, targets []string, timeout time.Duration) isolationProbeCheck {
	check := isolationProbeCheck{
		Expected: "unreachable",
		Passed:   true,
		Targets:  make([]isolationProbeTargetResult, 0, len(targets)),
	}
	dialer := net.Dialer{Timeout: timeout}
	for _, target := range targets {
		host, port, err := net.SplitHostPort(target)
		portNum, portErr := strconv.Atoi(port)
		if err != nil || strings.TrimSpace(host) == "" || portErr != nil || portNum < 1 || portNum > 65535 {
			detail := "invalid host:port target"
			if err != nil {
				detail = fmt.Sprintf("invalid host:port target: %v", err)
			}
			check.Passed = false
			check.Targets = append(check.Targets, isolationProbeTargetResult{
				Target:    target,
				Reachable: false,
				Detail:    detail,
			})
			continue
		}
		conn, err := dialer.DialContext(ctx, "tcp", target)
		if err == nil {
			_ = conn.Close()
			check.Passed = false
			check.Targets = append(check.Targets, isolationProbeTargetResult{
				Target:    target,
				Reachable: true,
				Detail:    "tcp connection succeeded",
			})
			continue
		}
		check.Targets = append(check.Targets, isolationProbeTargetResult{
			Target:    target,
			Reachable: false,
			Detail:    err.Error(),
		})
	}
	return check
}

func probeReachableTCP(ctx context.Context, target string, timeout, wait time.Duration) isolationProbeCheck {
	deadline := time.Now().Add(wait)
	dialer := net.Dialer{Timeout: timeout}
	var lastErr error
	for {
		conn, err := dialer.DialContext(ctx, "tcp", target)
		if err == nil {
			_ = conn.Close()
			return isolationProbeCheck{
				Expected: "reachable",
				Passed:   true,
				Targets: []isolationProbeTargetResult{{
					Target:    target,
					Reachable: true,
				}},
			}
		}
		lastErr = err
		if !time.Now().Before(deadline) || ctx.Err() != nil {
			break
		}
		time.Sleep(250 * time.Millisecond)
	}
	return isolationProbeCheck{
		Expected: "reachable",
		Passed:   false,
		Targets: []isolationProbeTargetResult{{
			Target:    target,
			Reachable: false,
			Detail:    lastErr.Error(),
		}},
	}
}

func probeReachableHTTP(ctx context.Context, rawURL string, requireJSON bool, bearerToken string, timeout, wait time.Duration) isolationProbeCheck {
	deadline := time.Now().Add(wait)
	client := &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			Proxy: nil,
		},
	}
	var lastResult isolationProbeTargetResult
	for {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
		if err != nil {
			return isolationProbeCheck{
				Expected: "reachable",
				Passed:   false,
				Targets: []isolationProbeTargetResult{{
					Target:    rawURL,
					Reachable: false,
					Detail:    err.Error(),
				}},
			}
		}
		if bearerToken != "" {
			req.Header.Set("Authorization", "Bearer "+bearerToken)
		}
		resp, err := client.Do(req)
		if err == nil {
			body, readErr := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
			resp.Body.Close()
			ok := readErr == nil && resp.StatusCode >= 200 && resp.StatusCode < 300
			detail := ""
			if readErr != nil {
				detail = readErr.Error()
			} else if !ok {
				detail = fmt.Sprintf("unexpected HTTP status %d", resp.StatusCode)
			} else if requireJSON && !json.Valid(body) {
				ok = false
				detail = "response body is not valid JSON"
			}
			lastResult = isolationProbeTargetResult{
				Target:     rawURL,
				Reachable:  ok,
				StatusCode: resp.StatusCode,
				Detail:     detail,
			}
			if ok {
				return isolationProbeCheck{
					Expected: "reachable",
					Passed:   true,
					Targets:  []isolationProbeTargetResult{lastResult},
				}
			}
		} else {
			lastResult = isolationProbeTargetResult{
				Target:    rawURL,
				Reachable: false,
				Detail:    err.Error(),
			}
		}
		if !time.Now().Before(deadline) || ctx.Err() != nil {
			break
		}
		time.Sleep(250 * time.Millisecond)
	}
	return isolationProbeCheck{
		Expected: "reachable",
		Passed:   false,
		Targets:  []isolationProbeTargetResult{lastResult},
	}
}

func validateIsolationProbe(raw []byte) error {
	var report isolationProbeReport
	if err := decodeRecord(raw, &report); err != nil {
		return fmt.Errorf("isolation probe: %w", err)
	}
	if report.Version != 1 || report.CheckedAt.IsZero() {
		return errors.New("isolation probe: invalid version or checked_at")
	}
	if !report.Passed || len(report.Failures) > 0 {
		return fmt.Errorf("isolation probe: probe did not pass (%s)", strings.Join(report.Failures, ", "))
	}
	required := map[string]string{
		checkHostPort27017: "unreachable",
		checkHostPort6379:  "unreachable",
		checkInternet:      "unreachable",
		checkFixture:       "reachable",
		checkModelProxy:    "reachable",
	}
	for name, wantExpected := range required {
		check, ok := report.Checks[name]
		if !ok {
			return fmt.Errorf("isolation probe: missing required check %q", name)
		}
		if check.Expected != wantExpected || !check.Passed || len(check.Targets) == 0 {
			return fmt.Errorf("isolation probe: check %q did not pass with expected=%s", name, wantExpected)
		}
		wantReachable := wantExpected == "reachable"
		for _, target := range check.Targets {
			if target.Reachable != wantReachable {
				return fmt.Errorf("isolation probe: check %q target %q has reachable=%v", name, target.Target, target.Reachable)
			}
		}
	}
	return nil
}

func splitCSV(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if trimmed := strings.TrimSpace(p); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}
