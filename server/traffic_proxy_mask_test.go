package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/traffic"
)

func TestGetTrafficMasksGlobalProxy(t *testing.T) {
	tr, err := traffic.Open(t.TempDir(), ":0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tr.Close() })
	get := func(m *Manager) string {
		t.Helper()
		w := httptest.NewRecorder()
		(&Server{m: m}).getTraffic(w, httptest.NewRequest(http.MethodGet, "/api/traffic", nil))
		if w.Code != http.StatusOK || strings.Contains(w.Body.String(), "gp-secret") {
			t.Fatalf("GET /api/traffic: HTTP %d or proxy password leaked: %s", w.Code, w.Body.String())
		}
		var body struct {
			Proxy string `json:"proxy"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		return body.Proxy
	}
	const gp = "http://user:gp-secret@lab-proxy:8080"
	if got := get(&Manager{traffic: tr, globalProxy: gp}); got != "__masked__" {
		t.Fatalf("capture off: proxy = %q, want __masked__", got)
	}
	if got := get(&Manager{traffic: tr}); got != "" {
		t.Fatalf("capture off, no global proxy: proxy = %q, want empty", got)
	}
	if got := get(&Manager{traffic: tr, globalProxy: gp, trafficOn: true}); got != tr.ProxyAddr() {
		t.Fatalf("capture on: proxy = %q, want %q", got, tr.ProxyAddr())
	}
}

func TestTrafficProxyRoundTripKeepsGlobalProxy(t *testing.T) {
	s, _, request := trafficEvidenceServer(t)
	pg := s.m.pg
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM settings WHERE key IN ('global_proxy','traffic_capture')`) })
	const gp = "http://user:gp-secret@lab-proxy:8080"
	if w := request("PUT", "/api/settings", `{"global_proxy":"`+gp+`","traffic_capture":false}`); w.Code != 200 || strings.Contains(w.Body.String(), "gp-secret") {
		t.Fatalf("PUT /api/settings: HTTP %d or leaked secret: %s", w.Code, w.Body.String())
	}
	w := request("GET", "/api/traffic", "")
	if w.Code != 200 || strings.Contains(w.Body.String(), "gp-secret") {
		t.Fatalf("GET /api/traffic: HTTP %d or leaked secret: %s", w.Code, w.Body.String())
	}
	var got struct {
		Proxy string `json:"proxy"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if w := request("PUT", "/api/settings", `{"global_proxy":"`+got.Proxy+`"}`); w.Code != 200 {
		t.Fatalf("PUT /api/settings round-trip: HTTP %d %s", w.Code, w.Body.String())
	}
	if v, _, err := pg.GetSetting("global_proxy"); err != nil || v != gp || s.m.GlobalProxy() != gp {
		t.Fatalf("stored global proxy changed after __masked__ round-trip: %q / %q (%v)", v, s.m.GlobalProxy(), err)
	}
	for _, bad := range []string{"http://user:gp-secret@", "user:gp-secret@lab-proxy:8080", "http://user:gp-secret@lab proxy:8080", "ftp://user:gp-secret@lab-proxy:21"} {
		w := request("PUT", "/api/settings", `{"global_proxy":"`+bad+`"}`)
		if w.Code != 400 || strings.Contains(w.Body.String(), "gp-secret") || strings.Contains(w.Body.String(), "user") {
			t.Fatalf("PUT /api/settings %q: HTTP %d %s, want redacted 400", bad, w.Code, w.Body.String())
		}
	}
}
