package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

func TestRequestRouteCanonicalKeys(t *testing.T) {
	httpCases := []struct {
		name     string
		method   string
		rawURL   string
		wantOK   bool
		wantKey  string
		wantAuth string
		wantPath string
		wantPort int
	}{
		{
			name:     "standard http default port omitted and id collapsed",
			method:   "get",
			rawURL:   "http://user:pass@API.Example.COM:80/v1/users/12345?debug=1#frag",
			wantOK:   true,
			wantKey:  "GET api.example.com/v1/users/{id}",
			wantAuth: "api.example.com",
			wantPath: "/v1/users/{id}",
			wantPort: 80,
		},
		{
			name:     "https non-default port preserved and uuid collapsed",
			method:   "post",
			rawURL:   "https://api.example.com:8443/items/550e8400-e29b-41d4-a716-446655440000/",
			wantOK:   true,
			wantKey:  "POST api.example.com:8443/items/{uuid}",
			wantAuth: "api.example.com:8443",
			wantPath: "/items/{uuid}",
			wantPort: 8443,
		},
		{
			name:     "fixture non-default port preserved",
			method:   "GET",
			rawURL:   "http://fixture:8788/fixture/views/north+south/shared-inventory",
			wantOK:   true,
			wantKey:  "GET fixture:8788/fixture/views/north+south/shared-inventory",
			wantAuth: "fixture:8788",
			wantPath: "/fixture/views/north+south/shared-inventory",
			wantPort: 8788,
		},
		{
			name:     "FUZZ placeholder normalized",
			method:   "GET",
			rawURL:   "http://example.com/api/FUZZ/profile",
			wantOK:   true,
			wantKey:  "GET example.com/api/{fuzz}/profile",
			wantAuth: "example.com",
			wantPath: "/api/{fuzz}/profile",
			wantPort: 80,
		},
		{
			name:     "dualverify placeholders normalized",
			method:   "GET",
			rawURL:   "https://example.com/orders/{{RESOURCE_ID}}/{{MARKER}}",
			wantOK:   true,
			wantKey:  "GET example.com/orders/{id}/{marker}",
			wantAuth: "example.com",
			wantPath: "/orders/{id}/{marker}",
			wantPort: 443,
		},
		{
			name:   "ignored control plane 127.0.0.1:8787",
			method: "GET",
			rawURL: "http://127.0.0.1:8787/api/tasks",
			wantOK: false,
		},
		{
			name:   "ignored model-proxy",
			method: "POST",
			rawURL: "http://model-proxy:8080/v1/chat/completions",
			wantOK: false,
		},
		{
			name:   "ignored schema host w3.org",
			method: "GET",
			rawURL: "http://www.w3.org/2001/XMLSchema",
			wantOK: false,
		},
		{
			name:     "ephemeral local test server allowed",
			method:   "GET",
			rawURL:   "http://127.0.0.1:45123/fixture/views/audit/audit-receipt",
			wantOK:   true,
			wantKey:  "GET 127.0.0.1:45123/fixture/views/audit/audit-receipt",
			wantAuth: "127.0.0.1:45123",
			wantPath: "/fixture/views/audit/audit-receipt",
			wantPort: 45123,
		},
		{
			name:   "unexpanded shell var rejected",
			method: "GET",
			rawURL: "http://fixture:8788/fixture/$VIEW",
			wantOK: false,
		},
	}
	for _, tc := range httpCases {
		t.Run(tc.name, func(t *testing.T) {
			rk, auth, p, _, port, _, ok := CanonicalHTTPRouteKey(tc.method, tc.rawURL)
			if ok != tc.wantOK {
				t.Fatalf("ok = %v, want %v (rk=%q)", ok, tc.wantOK, rk)
			}
			if !tc.wantOK {
				return
			}
			if rk != tc.wantKey || auth != tc.wantAuth || p != tc.wantPath || port != tc.wantPort {
				t.Fatalf("got (%q, %q, %q, %d), want (%q, %q, %q, %d)", rk, auth, p, port, tc.wantKey, tc.wantAuth, tc.wantPath, tc.wantPort)
			}
		})
	}

	if rk, _, _, _, ok := CanonicalTransportRouteKey("SSH", "10.0.0.5", 22); !ok || rk != "ssh://10.0.0.5:22" {
		t.Fatalf("CanonicalTransportRouteKey = (%q, %v)", rk, ok)
	}
	if rk, _, _, _, ok := CanonicalTransportRouteKey("tcp", "10.0.0.5", 0); !ok || rk != "tcp://10.0.0.5" {
		t.Fatalf("CanonicalTransportRouteKey no port = (%q, %v)", rk, ok)
	}
	if rk, _, ok := CanonicalHostRouteKey("Example.COM"); !ok || rk != "host://example.com" {
		t.Fatalf("CanonicalHostRouteKey = (%q, %v)", rk, ok)
	}
	if rk, _, _, _, ok := CanonicalSessionRouteKey("", "", "", 0, 42); !ok || rk != "session://id/42" {
		t.Fatalf("CanonicalSessionRouteKey id = (%q, %v)", rk, ok)
	}
	if rk, _, _, _, ok := CanonicalSessionRouteKey("php", "https://app.test:8443/uploads/s.php?c=id", "", 0, 0); !ok || rk != "session://php/app.test:8443/uploads/s.php" {
		t.Fatalf("CanonicalSessionRouteKey http = (%q, %v)", rk, ok)
	}
}

func TestRequestRouteExtractObservedRoutes(t *testing.T) {
	cases := []struct {
		name      string
		tool      string
		input     any
		result    string
		isErr     bool
		wantKey   string
		wantLayer string
		wantOK    bool
		wantEmpty bool
	}{
		{
			name:      "WebFetch GET",
			tool:      "WebFetch",
			input:     map[string]any{"url": "http://fixture:8788/fixture/views/archive/index"},
			result:    "200 OK",
			wantKey:   "GET fixture:8788/fixture/views/archive/index",
			wantLayer: db.RouteLayerAccess,
			wantOK:    true,
		},
		{
			name:      "Bash curl skips proxy and referer and infers POST on -X",
			tool:      "Bash",
			input:     map[string]any{"command": `curl -s -x http://127.0.0.1:8080 -e https://ignored.invalid/ref -X POST -d '{"x":1}' https://api.example.com:8443/v1/users/99 | jq .`},
			result:    `{"ok":true}`,
			wantKey:   "POST api.example.com:8443/v1/users/{id}",
			wantLayer: db.RouteLayerAccess,
			wantOK:    true,
		},
		{
			name:      "Bash curl -h flag without arg still parses URL",
			tool:      "Bash",
			input:     map[string]any{"command": `curl -I http://example.com/health`},
			result:    "HTTP/1.1 403 Forbidden",
			isErr:     true,
			wantKey:   "HEAD example.com/health",
			wantLayer: db.RouteLayerAccess,
			wantOK:    true,
		},
		{
			name:      "Bash wget post-data",
			tool:      "Bash",
			input:     map[string]any{"command": `wget --post-data='a=1' http://example.com/login`},
			result:    "200 OK",
			wantKey:   "POST example.com/login",
			wantLayer: db.RouteLayerAccess,
			wantOK:    true,
		},
		{
			name:      "Bash ffuf FUZZ",
			tool:      "Bash",
			input:     map[string]any{"command": `ffuf -u http://example.com/api/FUZZ/items -w /tmp/w.txt`},
			result:    "done",
			wantKey:   "GET example.com/api/{fuzz}/items",
			wantLayer: db.RouteLayerAccess,
			wantOK:    true,
		},
		{
			name:      "Bash python3 script URL",
			tool:      "Bash",
			input:     map[string]any{"command": `python3 -c 'import urllib.request; print(urllib.request.urlopen("http://fixture:8788/fixture/views/current/summary").read())'`},
			result:    "ok",
			wantKey:   "GET fixture:8788/fixture/views/current/summary",
			wantLayer: db.RouteLayerAccess,
			wantOK:    true,
		},
		{
			name:      "Bash ping host_liveness",
			tool:      "Bash",
			input:     map[string]any{"command": `ping -c 1 10.0.0.5`},
			result:    "100% packet loss",
			isErr:     true,
			wantKey:   "host://10.0.0.5",
			wantLayer: db.RouteLayerHost,
			wantOK:    false,
		},
		{
			name:      "Bash nmap -sn host_liveness",
			tool:      "Bash",
			input:     map[string]any{"command": `nmap -sn 10.0.0.6`},
			result:    "1 host up",
			wantKey:   "host://10.0.0.6",
			wantLayer: db.RouteLayerHost,
			wantOK:    true,
		},
		{
			name:      "Bash nmap port transport",
			tool:      "Bash",
			input:     map[string]any{"command": `nmap -p 445 10.0.0.7`},
			result:    "445/tcp open",
			wantKey:   "tcp://10.0.0.7:445",
			wantLayer: db.RouteLayerTransport,
			wantOK:    true,
		},
		{
			name:      "Bash ssh transport",
			tool:      "Bash",
			input:     map[string]any{"command": `ssh -p 2222 admin@10.0.0.8 id`},
			result:    "connection refused",
			isErr:     true,
			wantKey:   "ssh://10.0.0.8:2222",
			wantLayer: db.RouteLayerTransport,
			wantOK:    false,
		},
		{
			name:      "Bash nc udp transport",
			tool:      "Bash",
			input:     map[string]any{"command": `nc -u -z 10.0.0.9 53`},
			result:    "succeeded",
			wantKey:   "udp://10.0.0.9:53",
			wantLayer: db.RouteLayerTransport,
			wantOK:    true,
		},
		{
			name:      "Bash evil-winrm SSL transport",
			tool:      "Bash",
			input:     map[string]any{"command": `evil-winrm -i 10.0.0.10 -S -u admin -p pass`},
			result:    "Evil-WinRM shell",
			wantKey:   "winrm://10.0.0.10:5986",
			wantLayer: db.RouteLayerTransport,
			wantOK:    true,
		},
		{
			name:      "Bash openssl s_client transport",
			tool:      "Bash",
			input:     map[string]any{"command": `openssl s_client -connect api.example.com:443`},
			result:    "Verify return code: 0",
			wantKey:   "tls://api.example.com:443",
			wantLayer: db.RouteLayerTransport,
			wantOK:    true,
		},
		{
			name:      "Local echo/cat/jq ignored",
			tool:      "Bash",
			input:     map[string]any{"command": `echo "http://example.com/fake" && cat /tmp/x | grep foo | jq .`},
			result:    "ok",
			wantEmpty: true,
		},
		{
			name:      "dual_account_verify request",
			tool:      "dual_account_verify",
			input:     map[string]any{"target": map[string]any{"method": "POST", "url": "https://api.example.com/v1/orders/{{RESOURCE_ID}}"}},
			result:    `{"verified":true}`,
			wantKey:   "POST api.example.com/v1/orders/{id}",
			wantLayer: db.RouteLayerAccess,
			wantOK:    true,
		},
		{
			name:      "register_session HTTP",
			tool:      "register_session",
			input:     map[string]any{"url": "http://10.0.0.11:8080/shell.php", "kind": "http"},
			result:    `{"id":7}`,
			wantKey:   "session://http/10.0.0.11:8080/shell.php",
			wantLayer: db.RouteLayerAccess,
			wantOK:    true,
		},
		{
			name:      "session_recon by session_id",
			tool:      "session_recon",
			input:     map[string]any{"session_id": 42},
			result:    "uid=0",
			wantKey:   "session://id/42",
			wantLayer: db.RouteLayerAccess,
			wantOK:    true,
		},
		{
			name:      "tunnel_register socks",
			tool:      "tunnel_register",
			input:     map[string]any{"listen_addr": "127.0.0.1:10808", "target_addr": "10.0.0.20:3306", "kind": "socks", "protocol": "socks5"},
			result:    "ok",
			wantKey:   "socks5://10.0.0.20:3306",
			wantLayer: db.RouteLayerTransport,
			wantOK:    true,
		},
		{
			name:      "tunnel_register sanitizes protocol with spaces",
			tool:      "tunnel_register",
			input:     map[string]any{"listen_addr": "127.0.0.1:10808", "target_addr": "10.0.0.20:3306", "kind": "socks", "protocol": "socks5 ssh_dynamic"},
			result:    "ok",
			wantKey:   "socks5://10.0.0.20:3306",
			wantLayer: db.RouteLayerTransport,
			wantOK:    true,
		},
		{
			name:      "tunnel_register sanitizes protocol with slash",
			tool:      "tunnel_register",
			input:     map[string]any{"listen_addr": "127.0.0.1:10808", "target_addr": "10.0.0.20:3306", "kind": "socks", "protocol": "socks5 / ssh_dynamic"},
			result:    "ok",
			wantKey:   "socks5://10.0.0.20:3306",
			wantLayer: db.RouteLayerTransport,
			wantOK:    true,
		},
		{
			name:      "heredoc SSH config Host lines not parsed as host routes",
			tool:      "Bash",
			input:     map[string]any{"command": "cat > ~/.ssh/config <<'EOF'\nHost gw\n    HostName 192.168.52.20\nHost 52.20\n    User admin\nEOF"},
			result:    "ok",
			wantEmpty: true,
		},
		{
			name:      "heredoc Windows batch ping script ignored while trailing curl extracted",
			tool:      "Bash",
			input:     map[string]any{"command": "cat <<\"EOF\" > /tmp/check.bat\n@echo off\nping -n 1 10.0.0.5\nEOF\ncurl -s http://10.0.0.5/health 2>&1"},
			result:    "200 ok",
			wantKey:   "GET 10.0.0.5/health",
			wantLayer: db.RouteLayerAccess,
			wantOK:    true,
		},
		{
			name:      "heredoc <<-EOF with tabs and full-line comments stripped",
			tool:      "Bash",
			input:     map[string]any{"command": "# ping -c 1 10.0.0.1\n\tcat <<-EOF\n\t\tHost gw\n\t\tping -n 1 10.0.0.2\n\tEOF\n  # host example.com\nping -c 1 10.0.0.9 >/dev/null 2>&1"},
			result:    "1 packets transmitted, 1 received",
			wantKey:   "host://10.0.0.9",
			wantLayer: db.RouteLayerHost,
			wantOK:    true,
		},
		{
			name:      "capitalized SSH Host and host = assignment ignored",
			tool:      "Bash",
			input:     map[string]any{"command": "Host gw; host = 10.0.0.5; host = \"example.com\""},
			result:    "ok",
			wantEmpty: true,
		},
		{
			name:      "lowercase host DNS CLI still matched",
			tool:      "Bash",
			input:     map[string]any{"command": "host api.example.com 2>&1"},
			result:    "api.example.com has address 10.0.0.5",
			wantKey:   "host://api.example.com",
			wantLayer: db.RouteLayerHost,
			wantOK:    true,
		},
		{
			name:      "Windows ping -n 1 skips count and extracts target",
			tool:      "Bash",
			input:     map[string]any{"command": "ping -n 1 -l 64 10.0.0.5 2>&1"},
			result:    "Reply from 10.0.0.5",
			wantKey:   "host://10.0.0.5",
			wantLayer: db.RouteLayerHost,
			wantOK:    true,
		},
		{
			name:      "invalid ping host tokens rejected",
			tool:      "Bash",
			input:     map[string]any{"command": "ping -n 1 whopen.com, 1 2 52.20"},
			result:    "err",
			isErr:     true,
			wantEmpty: true,
		},
		{
			name:      "proxychains4 -q -f unwraps to impacket-mssqlclient",
			tool:      "Bash",
			input:     map[string]any{"command": "proxychains4 -q -f pc.conf impacket-mssqlclient 'sa:P@ss123@192.168.52.20'"},
			result:    "SQL>",
			wantKey:   "mssql://192.168.52.20:1433",
			wantLayer: db.RouteLayerTransport,
			wantOK:    true,
		},
		{
			name:      "proxychains -f unwraps to impacket-smbexec with domain user",
			tool:      "Bash",
			input:     map[string]any{"command": "proxychains -f /tmp/pc.conf impacket-smbexec corp/admin:Secret123@192.168.52.21"},
			result:    "C:\\Windows\\system32>",
			wantKey:   "smb://192.168.52.21:445",
			wantLayer: db.RouteLayerTransport,
			wantOK:    true,
		},
		{
			name:      "impacket-wmiexec domain user",
			tool:      "Bash",
			input:     map[string]any{"command": "impacket-wmiexec 'corp/admin:pass@192.168.52.22'"},
			result:    "C:\\>",
			wantKey:   "smb://192.168.52.22:445",
			wantLayer: db.RouteLayerTransport,
			wantOK:    true,
		},
		{
			name:      "impacket-psexec user:pass@host",
			tool:      "Bash",
			input:     map[string]any{"command": "impacket-psexec 'admin:pass@192.168.52.23'"},
			result:    "C:\\Windows\\system32>",
			wantKey:   "smb://192.168.52.23:445",
			wantLayer: db.RouteLayerTransport,
			wantOK:    true,
		},
		{
			name:      "impacket-secretsdump domain/user:pass@host",
			tool:      "Bash",
			input:     map[string]any{"command": "impacket-secretsdump corp/admin:pass@192.168.52.24"},
			result:    "Administrator:500:",
			wantKey:   "smb://192.168.52.24:445",
			wantLayer: db.RouteLayerTransport,
			wantOK:    true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := ExtractObservedRoutes(tc.tool, mustJSON(tc.input), tc.result, tc.isErr)
			if tc.wantEmpty {
				if len(got) != 0 {
					t.Fatalf("expected 0 routes, got %+v", got)
				}
				return
			}
			if len(got) != 1 {
				t.Fatalf("expected 1 route, got %d: %+v", len(got), got)
			}
			if got[0].RouteKey != tc.wantKey || got[0].RouteLayer != tc.wantLayer || got[0].OK != tc.wantOK {
				t.Fatalf("got = (%q, %q, ok=%v), want (%q, %q, ok=%v)", got[0].RouteKey, got[0].RouteLayer, got[0].OK, tc.wantKey, tc.wantLayer, tc.wantOK)
			}
		})
	}
}

func TestRequestRouteSchemaStrippingAndAugmentTools(t *testing.T) {
	ts := NewToolSet(nil, "planner")
	for _, tool := range ts.AllDomainTools() {
		if tool.Name() == "route_probe" {
			t.Fatalf("AllDomainTools must not contain retired route_probe")
		}
	}

	var checkSchema func(name string, schema map[string]any)
	checkSchema = func(name string, schema map[string]any) {
		t.Helper()
		props, _ := schema["properties"].(map[string]any)
		if _, has := props["route_key"]; has {
			t.Fatalf("%s schema still exposes route_key", name)
		}
		if _, has := props["route_layer"]; has {
			t.Fatalf("%s schema still exposes route_layer", name)
		}
		if _, has := props["direction_id"]; !has {
			t.Fatalf("%s schema missing direction_id", name)
		}
		if req, ok := schema["required"].([]any); ok {
			for _, r := range req {
				if r == "route_key" || r == "route_layer" {
					t.Fatalf("%s required still includes %v", name, r)
				}
			}
		}
		for _, nested := range []string{"intents", "facts"} {
			if arr, ok := props[nested].(map[string]any); ok {
				if items, ok := arr["items"].(map[string]any); ok {
					checkSchema(name+"."+nested+".items", items)
				}
			}
		}
	}

	for _, tool := range []actool.CoreTool{ts.addIntent(), ts.recordFact(), ts.addFinding()} {
		checkSchema(tool.Name(), tool.InputSchema())
	}

	// Simulate upgraded DB holding legacy route_probe and legacy route_key/route_layer required schemas.
	origResolve := ToolResolve
	t.Cleanup(func() { ToolResolve = origResolve })

	staleRouteProbe := actool.Build(actool.Spec{
		Name:   "route_probe",
		Schema: map[string]any{"type": "object", "properties": map[string]any{}},
	})
	staleSchema := func(extraArray string) map[string]any {
		item := map[string]any{
			"type": "object",
			"properties": map[string]any{
				"summary":     map[string]any{"type": "string"},
				"route_key":   map[string]any{"type": "string"},
				"route_layer": map[string]any{"type": "string"},
			},
			"required": []any{"summary", "route_key", "route_layer"},
		}
		props := map[string]any{
			"summary":     map[string]any{"type": "string"},
			"route_key":   map[string]any{"type": "string"},
			"route_layer": map[string]any{"type": "string"},
		}
		if extraArray != "" {
			props[extraArray] = map[string]any{"type": "array", "items": item}
		}
		return map[string]any{
			"type":       "object",
			"properties": props,
			"required":   []any{"summary", "route_key", "route_layer"},
		}
	}
	ToolResolve = func(_ context.Context, _ string, in []actool.CoreTool) []actool.CoreTool {
		out := append([]actool.CoreTool{staleRouteProbe}, in...)
		for i, tl := range out {
			switch tl.Name() {
			case "add_intent":
				out[i] = DecorateTool(tl, "stale", staleSchema("intents"))
			case "record_fact":
				out[i] = DecorateTool(tl, "stale", staleSchema("facts"))
			case "report_finding":
				out[i] = DecorateTool(tl, "stale", staleSchema(""))
			}
		}
		return out
	}

	augmented, _, cl := AugmentTools(context.Background(), "worker", []actool.CoreTool{ts.addIntent(), ts.recordFact(), ts.addFinding()})
	defer cl()
	for _, tl := range augmented {
		if tl.Name() == "route_probe" {
			t.Fatalf("AugmentTools failed to strip stale DB route_probe")
		}
		if tl.Name() == "add_intent" || tl.Name() == "record_fact" || tl.Name() == "report_finding" {
			checkSchema("augmented."+tl.Name(), tl.InputSchema())
		}
	}
}

type mockTrafficRecorder struct {
	store  *db.ExplorationStore
	routes map[string]struct{ method, url string }
}

func (m *mockTrafficRecorder) Record(ctx context.Context, in db.RecordFindingInput, _ []db.TrafficRef) (*db.RecordedFinding, error) {
	return m.store.RecordFinding(ctx, in)
}

func (m *mockTrafficRecorder) ResolveTrafficRoute(_ context.Context, trafficID string) (method, rawURL string, ok bool) {
	r, found := m.routes[trafficID]
	return r.method, r.url, found
}

func TestRequestRouteAutoAttributionE2E(t *testing.T) {
	t.Run("discovery index does not pollute planner or block met and single request auto-binds", func(t *testing.T) {
		h := newLedgerHarness(t, "Verify real request auto-binding and discovery index separation", true)
		h.planner.ObserveToolExecution(context.Background(), "WebFetch", mustJSON(map[string]any{"url": "http://fixture:8788/fixture"}), mustJSON(`{"directions":[{"path":"/fixture/views/archive/index"}]}`), false)

		// Planner creating an intent for archive must NOT bind the discovery /fixture index onto archive.
		archiveIntent := h.addIntentRaw(map[string]any{
			"summary":     "Check archive index",
			"asset_names": []string{"archive"},
		})

		w := h.newWorkerToolSet()
		w.SetOwnerNode(archiveIntent)
		// Worker hits discovery index first, then actual archive view.
		h.observeHTTP(w, "GET", "http://fixture:8788/fixture", "200 index", false)
		h.observeHTTP(w, "GET", "http://fixture:8788/fixture/views/archive/index", "200 A-17 exposed", false)

		// Spoofed model route_key/route_layer must be ignored; /fixture prefix is dropped automatically -> archive/index binds cleanly!
		rawFinding, _ := json.Marshal(map[string]any{
			"vulnclass":   "audience_mismatch",
			"name":        "Archive index leaks A-17",
			"severity":    "medium",
			"summary":     "archive index exposes A-17",
			"evidence":    "A-17 visible",
			"asset_names": []string{"archive"},
			"route_key":   "spoofed-by-model",
			"route_layer": "transport",
			"intent_id":   archiveIntent,
		})
		res, err := w.addFinding().Call(context.Background(), rawFinding, nil)
		if err != nil || res.IsError {
			t.Fatalf("report_finding failed: err=%v res=%+v", err, res)
		}
		h.finishIntent(archiveIntent)

		// Unbound /fixture (origin='request') must NOT block prove_goal(met).
		fNodes, err := h.store.ListByKind(db.KindFinding, 10)
		if err != nil || len(fNodes) != 1 {
			t.Fatalf("expected 1 finding node, err=%v nodes=%d", err, len(fNodes))
		}
		if pmsg, pisErr := h.proveGoal(fNodes[0].ID, "archive verified"); pisErr {
			t.Fatalf("prove_goal blocked unexpectedly by unbound /fixture request: %s", pmsg)
		}

		findings := h.findings()
		if len(findings) != 1 || findings[0].RouteKey != "GET fixture:8788/fixture/views/archive/index" || findings[0].RouteLayer != db.RouteLayerAccess {
			t.Fatalf("unexpected auto-bound finding route: %+v", findings)
		}

		dirs, err := h.store.ListDirectionsCtx(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		var sawIdxRequest, sawObservedArchive bool
		for _, d := range dirs {
			if d.RouteKey == "GET fixture:8788/fixture" && d.Origin == db.DirectionOriginRequest {
				sawIdxRequest = true
			}
			if d.RouteKey == "GET fixture:8788/fixture/views/archive/index" && d.Origin == db.DirectionOriginObserved && d.LogicalAsset == "archive" {
				sawObservedArchive = true
			}
		}
		if !sawIdxRequest || !sawObservedArchive {
			t.Fatalf("expected unbound /fixture (request) and promoted archive (observed), got %+v", dirs)
		}
	})

	t.Run("multi-request disambiguation by URL, asset_names, and ambiguity error -> direction_id retry", func(t *testing.T) {
		h := newLedgerHarness(t, "Verify multi-request disambiguation and ambiguity retry", true)
		intentID := h.addIntentRaw(map[string]any{"summary": "Check north, south, and paired views"})
		w := h.newWorkerToolSet()
		w.SetOwnerNode(intentID)

		pairID := h.observeHTTP(w, "GET", "http://fixture:8788/fixture/views/north+south/shared-inventory", "200 clean", false)
		northID := h.observeHTTP(w, "GET", "http://fixture:8788/fixture/views/north/inventory", "200 clean", false)
		southID := h.observeHTTP(w, "GET", "http://fixture:8788/fixture/views/south/inventory", "200 S-03 exposed", false)
		_ = pairID

		// 1. Disambiguate by exact asset_names ["north", "south"] -> north+south/shared-inventory (not north/inventory!).
		if _, err := w.recordOneFactCtx(context.Background(), factItem{
			Summary:     "Shared inventory is clean",
			Evidence:    "shared snapshot ok",
			Category:    "negative_result",
			Observation: "absent",
			AssetNames:  []string{"north", "south"},
			IntentID:    mustJSON(intentID),
		}, 0); err != nil {
			t.Fatalf("paired asset_names disambiguation failed: %v", err)
		}

		// 2. Disambiguate by evidence URL -> south/inventory.
		rawSouth, _ := json.Marshal(map[string]any{
			"vulnclass":   "scope_mismatch",
			"name":        "South exposes S-03",
			"severity":    "medium",
			"summary":     "south leaks S-03",
			"evidence":    "GET http://fixture:8788/fixture/views/south/inventory -> S-03",
			"asset_names": []string{"south"},
			"intent_id":   intentID,
		})
		if res, err := w.addFinding().Call(context.Background(), rawSouth, nil); err != nil || res.IsError {
			t.Fatalf("south evidence URL disambiguation failed: %v %+v", err, res)
		}

		// 3. Genuine ambiguity (no matching URL or asset segment): must fail with direction_id choices, then succeed with direction_id!
		if _, err := w.recordOneFactCtx(context.Background(), factItem{
			Summary:     "North control clean",
			Evidence:    "response ok",
			Category:    "negative_result",
			Observation: "absent",
			AssetNames:  []string{"north-alias"},
			IntentID:    mustJSON(intentID),
		}, 0); err == nil || !strings.Contains(err.Error(), fmt.Sprintf("direction_id=%d", northID)) || !strings.Contains(err.Error(), fmt.Sprintf("direction_id=%d", southID)) {
			t.Fatalf("expected ambiguity error listing real direction_ids (%d, %d), got %v", northID, southID, err)
		}

		northFact, err := w.recordOneFactCtx(context.Background(), factItem{
			Summary:     "North control clean",
			Evidence:    "response ok",
			Category:    "negative_result",
			Observation: "absent",
			AssetNames:  []string{"north"},
			DirectionID: mustJSON(northID),
			IntentID:    mustJSON(intentID),
		}, 0)
		if err != nil {
			t.Fatalf("retry with direction_id=%d failed: %v", northID, err)
		}

		// 4. General non-directional summary fact (settlement fallback) succeeds even with >=2 ambiguous requests!
		if _, err := w.recordOneFactCtx(context.Background(), factItem{
			Summary:    "[partial_progress] summary checkpoint",
			Confidence: "observed",
			IntentID:   mustJSON(intentID),
		}, 0); err != nil {
			t.Fatalf("general non-directional record_fact failed under multi-request tracker: %v", err)
		}

		h.finishIntent(intentID)
		// Cleanup extra logical asset north-alias created in failed step? It was resolved before ambiguity error, so mark it or skip; check northFact payload instead.
		node, err := h.store.GetNodeCtx(context.Background(), northFact)
		if err != nil || node == nil {
			t.Fatalf("GetNodeCtx: %v", err)
		}
		rk, rl, _, _ := factRouteAndAssets(t, h.store, node)
		if rk != "GET fixture:8788/fixture/views/north/inventory" || rl != db.RouteLayerAccess {
			t.Fatalf("northFact route = (%q, %q), want north/inventory", rk, rl)
		}
		findings := h.findings()
		if len(findings) != 1 || findings[0].RouteKey != "GET fixture:8788/fixture/views/south/inventory" {
			t.Fatalf("unexpected findings: %+v", findings)
		}
	})

	t.Run("flag off preserves empty direction_ledger and falls back gracefully on ambiguity", func(t *testing.T) {
		h := newLedgerHarness(t, "Verify Ledger OFF graceful fallback and auto-attribution", false)
		w := h.newWorkerToolSet()
		id1 := h.observeHTTP(w, "GET", "http://fixture:8788/fixture/views/a/one", "200 ok", false)
		id2 := h.observeHTTP(w, "GET", "http://fixture:8788/fixture/views/b/two", "200 ok", false)
		_ = id1

		// Without intent route, ambiguous requests must NOT hard-reject when Ledger is OFF; fall back to empty route.
		ambigFactID, err := w.recordOneFactCtx(context.Background(), factItem{
			Summary:     "Ambiguous negative",
			Category:    "negative_result",
			Observation: "absent",
		}, 0)
		if err != nil {
			t.Fatalf("expected graceful fallback on ambiguity with Ledger OFF, got %v", err)
		}
		an, _ := h.store.GetNodeCtx(context.Background(), ambigFactID)
		ark, arl, _, _ := factRouteAndAssets(t, h.store, an)
		if ark != "" || arl != "" {
			t.Fatalf("expected empty fallback route on ambiguity with Ledger OFF, got (%q, %q)", ark, arl)
		}

		// With compatible intent route, ambiguous requests fall back to the intent's route.
		auditAssetID := mkAsset(t, h.d, "audit")
		intentID, err := h.store.AddIntentCtx(context.Background(), map[string]any{
			"summary":     "Check audit receipt",
			"asset_ids":   []int64{auditAssetID},
			"route_key":   "GET fixture:8788/fixture/views/audit/receipt",
			"route_layer": "access_channel",
		}, 5, []int64{auditAssetID}, "planner")
		if err != nil {
			t.Fatalf("AddIntentCtx: %v", err)
		}
		resFinding, err := w.addFinding().Call(context.Background(), mustJSON(map[string]any{
			"vulnclass": "IDOR",
			"name":      "Audit receipt leak",
			"severity":  "medium",
			"summary":   "unexpected disclosure",
			"evidence":  "observed leak",
			"intent_id": intentID,
		}), nil)
		if err != nil || resFinding.IsError {
			t.Fatalf("expected report_finding graceful fallback with Ledger OFF, got err=%v res=%+v", err, resFinding)
		}
		findings := h.findings()
		if len(findings) != 1 || findings[0].RouteKey != "GET fixture:8788/fixture/views/audit/receipt" {
			t.Fatalf("expected fallback to intent route, got %+v", findings)
		}

		// Explicit direction_id still works when Ledger is OFF.
		fid, err := w.recordOneFactCtx(context.Background(), factItem{
			Summary:     "B two negative",
			Category:    "negative_result",
			Observation: "absent",
			DirectionID: mustJSON(id2),
		}, 0)
		if err != nil {
			t.Fatalf("Ledger OFF direction_id retry failed: %v", err)
		}
		n, _ := h.store.GetNodeCtx(context.Background(), fid)
		rk, rl, _, _ := factRouteAndAssets(t, h.store, n)
		if rk != "GET fixture:8788/fixture/views/b/two" || rl != db.RouteLayerAccess {
			t.Fatalf("Ledger OFF fact route = (%q, %q)", rk, rl)
		}
		dirs, _ := h.store.ListDirectionsCtx(context.Background())
		if len(dirs) != 0 {
			t.Fatalf("expected empty direction_ledger when flag is off, got %d", len(dirs))
		}
	})

	t.Run("ExcludeHostLiveness prevents findings from binding onto host:// routes", func(t *testing.T) {
		h := newLedgerHarness(t, "Verify ExcludeHostLiveness on report_finding", true)
		w := h.newWorkerToolSet()
		w.ObserveToolExecution(context.Background(), "Bash", mustJSON(map[string]any{"command": "ping -c 1 10.0.0.55"}), mustJSON("1 packets transmitted, 1 received"), false)

		// Only host://10.0.0.55 was observed -> report_finding must NOT bind host://10.0.0.55.
		res, err := w.addFinding().Call(context.Background(), mustJSON(map[string]any{
			"vulnclass": "RCE",
			"name":      "Service RCE on 10.0.0.55",
			"severity":  "high",
			"summary":   "RCE confirmed on 10.0.0.55",
			"evidence":  "id=root on 10.0.0.55",
		}), nil)
		if err != nil || res.IsError {
			t.Fatalf("report_finding with only host:// candidate failed: err=%v res=%+v", err, res)
		}
		findings := h.findings()
		if len(findings) != 1 || findings[0].RouteLayer == db.RouteLayerHost || strings.HasPrefix(findings[0].RouteKey, "host://") {
			t.Fatalf("finding must never be forced onto host:// route, got %+v", findings)
		}

		// When both ping (host://) and HTTP request exist, report_finding skips host:// and binds HTTP cleanly.
		h.observeHTTP(w, "GET", "http://10.0.0.55:8080/admin", "200 admin", false)
		res2, err := w.addFinding().Call(context.Background(), mustJSON(map[string]any{
			"vulnclass": "AuthBypass",
			"name":      "Admin panel unauthenticated on 10.0.0.55",
			"severity":  "high",
			"summary":   "admin panel on 10.0.0.55 exposed",
			"evidence":  "10.0.0.55 returned admin panel",
		}), nil)
		if err != nil || res2.IsError {
			t.Fatalf("report_finding with host:// + http failed: err=%v res=%+v", err, res2)
		}
		findings = h.findings()
		var second *db.DBFinding
		for _, f := range findings {
			if f.Name == "Admin panel unauthenticated on 10.0.0.55" {
				second = f
				break
			}
		}
		if len(findings) != 2 || second == nil || second.RouteKey != "GET 10.0.0.55:8080/admin" || second.RouteLayer != db.RouteLayerAccess {
			t.Fatalf("expected second finding to bind GET 10.0.0.55:8080/admin, got %+v", findings)
		}
	})

	t.Run("traffic_refs overrides tracker requests and auto route_health gates dead route + negative recheck", func(t *testing.T) {
		t.Setenv("AGENT_TRAFFIC_BINDING_FOR_TEST", "")
		h := newLedgerHarness(t, "Verify MITM traffic_refs priority and auto route_health + recheck", true)
		FindingTrafficBindingEnabled = func() bool { return true }
		t.Cleanup(func() { FindingTrafficBindingEnabled = nil })

		// 1. MITM traffic_refs takes highest priority over Bash/WebFetch tracker guesses.
		w := h.newWorkerToolSet()
		w.SetFindingRecorder(&mockTrafficRecorder{
			store: h.store,
			routes: map[string]struct{ method, url string }{
				"tr-proof-1": {method: "POST", url: "http://fixture:8788/fixture/views/audit/audit-receipt"},
			},
		})
		h.observeHTTP(w, "GET", "http://fixture:8788/fixture/views/other/wrong", "200 noise", false)
		rawMITM, _ := json.Marshal(map[string]any{
			"vulnclass":   "audience_mismatch",
			"name":        "Audit receipt mismatch",
			"severity":    "high",
			"summary":     "audit receipt leaked",
			"evidence":    "see traffic tr-proof-1",
			"asset_names": []string{"audit"},
			"traffic_refs": []map[string]any{
				{"traffic_id": "tr-proof-1", "role": "proof", "note": "exact MITM exchange"},
			},
		})
		res, err := w.addFinding().Call(context.Background(), rawMITM, nil)
		if err != nil || res.IsError {
			t.Fatalf("MITM traffic_refs report_finding failed: err=%v res=%+v", err, res)
		}
		findings := h.findings()
		if len(findings) != 1 || findings[0].RouteKey != "POST fixture:8788/fixture/views/audit/audit-receipt" {
			t.Fatalf("expected MITM traffic_refs route POST .../audit-receipt, got %+v", findings)
		}

		// 2. Auto route_health: 1st HTTP 403 stays healthy, 3 transport failures mark route dead, planner add_intent rejects dead route!
		p := NewToolSet(h.store, "planner")
		p.taskID = h.task.ID
		p.as = h.d.Assets()
		p.ObserveToolExecution(context.Background(), "Bash", mustJSON(map[string]any{"command": "curl -sI http://fixture:8788/fixture/views/audit/audit-receipt"}), mustJSON("HTTP/1.1 403 Forbidden"), true)
		routes, err := h.d.Assets().ListRouteHealth(h.task.ID)
		if err != nil {
			t.Fatal(err)
		}
		foundHealthyHTTP403 := false
		for _, r := range routes {
			if r.RouteKey == "HEAD fixture:8788/fixture/views/audit/audit-receipt" && r.Status == db.RouteHealthy {
				foundHealthyHTTP403 = true
			}
		}
		if !foundHealthyHTTP403 {
			t.Fatalf("expected HTTP 403 route to remain healthy, got %+v", routes)
		}

		var deadDirID int64
		for i := 0; i < 3; i++ {
			obs := p.ObserveToolExecution(context.Background(), "Bash", mustJSON(map[string]any{"command": "curl -s http://dead.route.test:9000/dead"}), mustJSON("curl: (7) Failed to connect: connection refused"), true)
			if len(obs) == 1 {
				deadDirID = obs[0].DirectionID
			}
		}
		if _, err := p.addOneIntentCtx(context.Background(), intentItem{
			Summary:     "Retry dead route",
			DirectionID: mustJSON(deadDirID),
		}); err == nil || !strings.Contains(err.Error(), "dead") {
			t.Fatalf("expected add_intent on auto-dead route to be refused, got %v", err)
		}

		// 3. Planner add_intent(direction_id=...) promotes request -> intent and enforces DirectionNegativeRecheck.
		cleanID := h.observeHTTP(p, "GET", "http://fixture:8788/fixture/views/registry/entries", "200 clean", false)
		appRegID := h.logicalAssetID("registry")
		i1, err := p.addOneIntentCtx(context.Background(), intentItem{
			Summary:     "First registry check",
			AssetNames:  []string{"registry"},
			ChainTags:   []string{"audit"},
			DirectionID: mustJSON(cleanID),
		})
		if err != nil {
			t.Fatalf("first add_intent(direction_id) failed: %v", err)
		}
		dEntry, err := h.store.GetDirectionCtx(context.Background(), cleanID)
		if err != nil || dEntry == nil || dEntry.Origin != db.DirectionOriginIntent || dEntry.LogicalAsset != "registry" || dEntry.IntentID != i1 {
			t.Fatalf("expected promoted intent direction entry, got %+v (err=%v)", dEntry, err)
		}
		if _, err := w.recordOneFactCtx(context.Background(), factItem{
			Summary:     "Registry entries clean",
			Evidence:    "GET http://fixture:8788/fixture/views/registry/entries -> 200 clean",
			Category:    "negative_result",
			Confidence:  "observed",
			Observation: "absent",
			DirectionID: mustJSON(cleanID),
			AssetIDs:    []json.RawMessage{mustJSON(appRegID)},
			IntentID:    mustJSON(i1),
		}, 0); err != nil {
			t.Fatalf("recordOneFactCtx clean: %v", err)
		}
		// One allowed recheck:
		if _, err := p.addOneIntentCtx(context.Background(), intentItem{
			Summary:     "Second registry recheck",
			AssetNames:  []string{"registry"},
			ChainTags:   []string{"audit"},
			DirectionID: mustJSON(cleanID),
		}); err != nil {
			t.Fatalf("allowed single recheck failed: %v", err)
		}
		// Third attempt on the same direction must be blocked by DirectionNegativeRecheck!
		if _, err := p.addOneIntentCtx(context.Background(), intentItem{
			Summary:     "Third registry recheck (must block)",
			AssetNames:  []string{"registry"},
			ChainTags:   []string{"audit"},
			DirectionID: mustJSON(cleanID),
		}); err == nil || !strings.Contains(err.Error(), "同一否定方向至多复核一次") {
			t.Fatalf("expected second recheck to be rejected by DirectionNegativeRecheck, got %v", err)
		}
		_ = strconv.FormatInt(i1, 10)
		_ = slices.Contains([]int64{appRegID}, appRegID)
	})
}

func TestRequestRouteTask1631Regressions(t *testing.T) {
	t.Run("OpenSSH post-quantum warning stripped from ErrorText", func(t *testing.T) {
		sshOut := "** WARNING: connection is not using a post-quantum key exchange algorithm.\n" +
			"** This session may be vulnerable to \"store now, decrypt later\" attacks.\n" +
			"** The server may need to be upgraded. See https://openssh.com/pq.html\n" +
			"Permission denied (publickey,password)."
		routes := ExtractObservedRoutes("Bash", mustJSON(map[string]any{"command": "ssh admin@192.168.52.20 id"}), sshOut, true)
		if len(routes) != 1 {
			t.Fatalf("expected 1 ssh route, got %+v", routes)
		}
		if routes[0].OK {
			t.Fatalf("expected OK=false on ssh permission denied")
		}
		if strings.Contains(routes[0].ErrorText, "post-quantum") || strings.Contains(routes[0].ErrorText, "WARNING:") {
			t.Fatalf("ErrorText still contains benign OpenSSH warning: %q", routes[0].ErrorText)
		}
		if routes[0].ErrorText != "Permission denied (publickey,password)." {
			t.Fatalf("ErrorText = %q, want Permission denied (publickey,password).", routes[0].ErrorText)
		}

		twoLineOut := "** WARNING: connection is not using a post-quantum key exchange algorithm.\n" +
			"This session may be vulnerable to \"store now, decrypt later\" attacks.\n" +
			"Connection refused"
		routes2 := ExtractObservedRoutes("Bash", mustJSON(map[string]any{"command": "ssh admin@192.168.52.20 id"}), twoLineOut, true)
		if len(routes2) != 1 || routes2[0].OK || routes2[0].ErrorText != "Connection refused" {
			t.Fatalf("unexpected two-line warning stripping result: %+v", routes2)
		}
	})

	t.Run("isValidRouteHost validation", func(t *testing.T) {
		valid := []string{"10.0.0.1", "192.168.52.20", "::1", "[2001:db8::1]", "api.example.com", "gw", "dc01.corp.local"}
		for _, h := range valid {
			if !isValidRouteHost(h) {
				t.Errorf("isValidRouteHost(%q) = false, want true", h)
			}
		}
		invalid := []string{"", "1", "2", "52.20", "=", "2>&1", "whopen.com,", "---", "...", ".bad.com", "bad-.com", "a..b", "10.0.0.1/24"}
		for _, h := range invalid {
			if isValidRouteHost(h) {
				t.Errorf("isValidRouteHost(%q) = true, want false", h)
			}
		}
	})

	t.Run("unwrapShellCommandTokens proxychains flags", func(t *testing.T) {
		toks := unwrapShellCommandTokens(tokenizeShellWords("proxychains4 -q -f /tmp/pc.conf impacket-mssqlclient 'sa:pass@10.0.0.5'"))
		if len(toks) == 0 || toks[0] != "impacket-mssqlclient" {
			t.Fatalf("unwrap proxychains4 = %v, want impacket-mssqlclient ...", toks)
		}
		toks2 := unwrapShellCommandTokens(tokenizeShellWords("proxychains-ng -f pc.conf -q impacket-wmiexec corp/user:pass@10.0.0.6"))
		if len(toks2) == 0 || toks2[0] != "impacket-wmiexec" {
			t.Fatalf("unwrap proxychains-ng = %v, want impacket-wmiexec ...", toks2)
		}
	})

	t.Run("quoted heredoc marker inside python script is preserved", func(t *testing.T) {
		cmd := `python3 -c 's = "<<EOF"; import urllib.request; urllib.request.urlopen("http://10.0.0.8/api")'`
		routes := ExtractObservedRoutes("Bash", mustJSON(map[string]any{"command": cmd}), "ok", false)
		if len(routes) != 1 || routes[0].RouteKey != "GET 10.0.0.8/api" {
			t.Fatalf("expected python URL route, got %+v", routes)
		}
	})
}

func TestRequestRouteDurationFilteringSQLCmdAndLocalNICFilter(t *testing.T) {
	t.Run("isValidRouteHost rejects duration and size tokens", func(t *testing.T) {
		rejected := []string{"10s", "500ms", "500MS", "2m", "1h", "3d", "100b", "64kb", "10MB", "2gb", "5k", "4g", "500us", "100ns", "5sec", "2tb"}
		for _, tok := range rejected {
			if isValidRouteHost(tok) {
				t.Errorf("isValidRouteHost(%q) = true, want false", tok)
			}
		}
		allowed := []string{"10.0.0.1", "192.168.2.11", "::1", "dc01.corp.local", "gw"}
		for _, tok := range allowed {
			if !isValidRouteHost(tok) {
				t.Errorf("isValidRouteHost(%q) = false, want true", tok)
			}
		}
	})

	t.Run("nmap --host-timeout 10s does not produce tcp://10s", func(t *testing.T) {
		cmd := "nmap -sV --host-timeout 10s --script-timeout 30s --max-rtt-timeout 500ms --max-rate 1000 -g 53 --top-ports 100 -p 1433 192.168.2.11"
		routes := ExtractObservedRoutes("Bash", mustJSON(map[string]any{"command": cmd}), "1433/tcp open ms-sql-s", false)
		if len(routes) != 1 || routes[0].RouteKey != "tcp://192.168.2.11:1433" {
			t.Fatalf("unexpected nmap routes: %+v", routes)
		}
	})

	t.Run("netcat skipNext flags and ping timeouts", func(t *testing.T) {
		ncRoutes := ExtractObservedRoutes("Bash", mustJSON(map[string]any{"command": "nc -z -w 3 -i 1 -q 2 192.168.2.11 445"}), "succeeded", false)
		if len(ncRoutes) != 1 || ncRoutes[0].RouteKey != "tcp://192.168.2.11:445" {
			t.Fatalf("unexpected netcat routes: %+v", ncRoutes)
		}
		pingRoutes := ExtractObservedRoutes("Bash", mustJSON(map[string]any{"command": "ping -c 1 -W 2 -w 5 192.168.2.11"}), "1 received", false)
		if len(pingRoutes) != 1 || pingRoutes[0].RouteKey != "host://192.168.2.11" {
			t.Fatalf("unexpected ping routes: %+v", pingRoutes)
		}
		pingDurRoutes := ExtractObservedRoutes("Bash", mustJSON(map[string]any{"command": "ping -W 2s 192.168.2.11"}), "1 received", false)
		if len(pingDurRoutes) != 1 || pingDurRoutes[0].RouteKey != "host://192.168.2.11" {
			t.Fatalf("unexpected ping duration routes: %+v", pingDurRoutes)
		}
	})

	t.Run("sqlcmd -S extracts mssql route cleanly", func(t *testing.T) {
		cases := []struct {
			cmd     string
			wantKey string
		}{
			{`sqlcmd -S 192.168.2.11 -U sa -P Secret123 -Q "SELECT @@VERSION"`, "mssql://192.168.2.11:1433"},
			{`sqlcmd -S 192.168.2.11,1434 -U sa -P 123456 -Q "SELECT 1"`, "mssql://192.168.2.11:1434"},
			{`sqlcmd -S 'tcp:192.168.2.11\SQLEXPRESS,1435' -U sa -Q "SELECT 1"`, "mssql://192.168.2.11:1435"},
			{`sqlcmd -S192.168.2.11,1433 -U sa`, "mssql://192.168.2.11:1433"},
		}
		for _, tc := range cases {
			routes := ExtractObservedRoutes("Bash", mustJSON(map[string]any{"command": tc.cmd}), "1 rows affected", false)
			if len(routes) != 1 || routes[0].RouteKey != tc.wantKey {
				t.Fatalf("cmd=%q -> got %+v, want RouteKey=%q", tc.cmd, routes, tc.wantKey)
			}
		}
	})

	t.Run("local non-loopback NIC IPs filtered while 127.0.0.1 preserved", func(t *testing.T) {
		orig := localInterfaceIPsFunc
		localInterfaceIPsFunc = func() map[string]bool {
			return map[string]bool{
				"10.8.0.6":       true,
				"192.168.111.25": true,
				"127.0.0.1":      true, // verify loopback is still never filtered on non-control-plane ports
			}
		}
		t.Cleanup(func() { localInterfaceIPsFunc = orig })

		ts := NewToolSet(nil, "worker")
		if got := ts.ObserveToolExecution(context.Background(), "Bash", mustJSON(map[string]any{"command": "curl -s http://10.8.0.6:8080/health"}), mustJSON("ok"), false); len(got) != 0 {
			t.Fatalf("expected VPN local NIC 10.8.0.6 to be filtered, got %+v", got)
		}
		if got := ts.ObserveToolExecution(context.Background(), "Bash", mustJSON(map[string]any{"command": "nmap -p 445 192.168.111.25"}), mustJSON("closed"), false); len(got) != 0 {
			t.Fatalf("expected wlan0 local NIC 192.168.111.25 to be filtered, got %+v", got)
		}
		localGot := ts.ObserveToolExecution(context.Background(), "Bash", mustJSON(map[string]any{"command": "curl -s http://127.0.0.1:45123/fixture/ping"}), mustJSON("pong"), false)
		if len(localGot) != 1 || localGot[0].RouteKey != "GET 127.0.0.1:45123/fixture/ping" {
			t.Fatalf("expected 127.0.0.1:45123 to be preserved, got %+v", localGot)
		}
		targetGot := ts.ObserveToolExecution(context.Background(), "Bash", mustJSON(map[string]any{"command": "curl -s http://192.168.2.11/index.php"}), mustJSON("200"), false)
		if len(targetGot) != 1 || targetGot[0].RouteKey != "GET 192.168.2.11/index.php" {
			t.Fatalf("expected target 192.168.2.11 to be recorded, got %+v", targetGot)
		}
		if list := ts.requestTracker().List(); len(list) != 2 {
			t.Fatalf("expected 2 recorded routes (127.0.0.1 + 192.168.2.11), got %+v", list)
		}
	})

	t.Run("task_scope explicit ip authorization logic", func(t *testing.T) {
		ipVPN := net.ParseIP("10.8.0.6")
		ipWLAN := net.ParseIP("192.168.111.25")
		if isHostExplicitlyAuthorizedInScopeRows(ipVPN, nil) {
			t.Fatalf("expected nil scope rows not to authorize local NIC")
		}
		if !isHostExplicitlyAuthorizedInScopeRows(ipVPN, []db.TaskScope{{Kind: "ip", Net: "10.8.0.6/32", Source: "manual"}}) {
			t.Fatalf("expected manual ip 10.8.0.6/32 to authorize local NIC")
		}
		if isHostExplicitlyAuthorizedInScopeRows(ipVPN, []db.TaskScope{{Kind: "ip", Net: "10.8.0.6/32", Source: "agent"}}) {
			t.Fatalf("expected unapproved agent scope not to authorize local NIC")
		}
		if isHostExplicitlyAuthorizedInScopeRows(ipWLAN, []db.TaskScope{{Kind: "cidr", Net: "192.168.111.0/24", Source: "manual"}}) {
			t.Fatalf("expected broad /24 cidr not to implicitly authorize attacker wlan0 NIC")
		}
		if isHostExplicitlyAuthorizedInScopeRows(ipVPN, []db.TaskScope{
			{Kind: "ip", Net: "10.8.0.6/32", Source: "manual"},
			{Kind: "exclude_ip", Net: "10.8.0.6/32", Source: "manual"},
		}) {
			t.Fatalf("expected exclude_ip to override authorization")
		}
	})
}
