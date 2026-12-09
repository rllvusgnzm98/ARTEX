package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"path"
	"strings"
	"time"
)

func runProxyModel(args []string) error {
	flags := flag.NewFlagSet("proxy-model", flag.ContinueOnError)
	listenAddr := flags.String("listen", ":3425", "listen address inside the isolated benchmark network")
	upstream := flags.String("upstream", "", "upstream OpenAI-compatible base URL (http://..., https://..., or unix:///path.sock); defaults to BENCH_MODEL_UPSTREAM")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return errors.New("proxy-model does not accept positional arguments")
	}
	target := strings.TrimSpace(*upstream)
	if target == "" {
		target = strings.TrimSpace(os.Getenv("BENCH_MODEL_UPSTREAM"))
	}
	if target == "" {
		return errors.New("proxy-model requires -upstream or BENCH_MODEL_UPSTREAM")
	}
	handler, err := newModelProxyHandler(target)
	if err != nil {
		return err
	}
	srv := &http.Server{
		Addr:              *listenAddr,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
	}
	return srv.ListenAndServe()
}

// newModelProxyHandler returns a narrow reverse proxy that forwards only /v1
// and /v1/* requests to a single configured upstream. It rejects CONNECT and
// absolute-form proxy requests so it cannot be abused as an open egress proxy.
func newModelProxyHandler(upstream string) (http.Handler, error) {
	upstream = strings.TrimSpace(upstream)
	var targetURL *url.URL
	var transport *http.Transport

	if strings.HasPrefix(upstream, "unix://") {
		sockPath := strings.TrimPrefix(upstream, "unix://")
		if sockPath == "" {
			return nil, errors.New("proxy-model: empty unix socket path")
		}
		targetURL = &url.URL{Scheme: "http", Host: "localhost"}
		dialer := &net.Dialer{Timeout: 10 * time.Second}
		transport = &http.Transport{
			Proxy: nil,
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return dialer.DialContext(ctx, "unix", sockPath)
			},
		}
	} else {
		parsed, err := url.Parse(upstream)
		if err != nil {
			return nil, fmt.Errorf("proxy-model: invalid upstream URL: %w", err)
		}
		if (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
			return nil, errors.New("proxy-model: upstream must be http://, https://, or unix://")
		}
		// Strip trailing /v1 if the operator passed http://host:3425/v1 so
		// incoming /v1/* requests do not double-prefix to /v1/v1/*.
		parsed.Path = strings.TrimSuffix(strings.TrimRight(parsed.Path, "/"), "/v1")
		parsed.RawQuery = ""
		parsed.Fragment = ""
		targetURL = parsed
		transport = &http.Transport{
			Proxy: nil,
			DialContext: (&net.Dialer{
				Timeout:   10 * time.Second,
				KeepAlive: 30 * time.Second,
			}).DialContext,
		}
	}

	proxy := &httputil.ReverseProxy{
		Transport:     transport,
		FlushInterval: -1,
		// Use Rewrite without SetXForwarded so the container's internal bridge
		// IP is not injected into X-Forwarded-For, and strip any caller-supplied
		// forwarding headers at this explicit local boundary. Loopback-only host
		// proxies (e.g. Magpie on 127.0.0.1:3425 via Unix socket) reject
		// non-loopback X-Forwarded-For values with 403.
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(targetURL)
			pr.Out.Header.Del("X-Forwarded-For")
			pr.Out.Header.Del("X-Forwarded-Host")
			pr.Out.Header.Del("X-Forwarded-Proto")
			pr.Out.Header.Del("X-Real-Ip")
			pr.Out.Header.Del("Forwarded")
		},
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, err error) {
			http.Error(w, fmt.Sprintf("model proxy upstream error: %v", err), http.StatusBadGateway)
		},
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodConnect || r.URL.Scheme != "" || r.URL.Host != "" {
			http.Error(w, "forward proxy requests are forbidden", http.StatusForbidden)
			return
		}
		if !allowedModelProxyPath(r.URL) {
			http.Error(w, "only /v1/* OpenAI-compatible paths are allowed", http.StatusForbidden)
			return
		}
		proxy.ServeHTTP(w, r)
	}), nil
}

func allowedModelProxyPath(u *url.URL) bool {
	if u == nil {
		return false
	}
	rawLower := strings.ToLower(u.EscapedPath())
	if strings.Contains(rawLower, "%2e") || strings.Contains(rawLower, "%2f") || strings.Contains(rawLower, "%5c") || strings.Contains(rawLower, `\`) {
		return false
	}
	if strings.Contains(u.Path, `\`) {
		return false
	}
	for _, seg := range strings.Split(u.Path, "/") {
		if seg == "." || seg == ".." {
			return false
		}
	}
	cleaned := path.Clean(u.Path)
	return cleaned == "/v1" || strings.HasPrefix(cleaned, "/v1/")
}
