package server

import (
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/traffic"
)

func trafficWorkbenchTestServer(t *testing.T, trafficOn, live bool) (*Server, string, func(method, path, body string) *httptest.ResponseRecorder) {
	t.Helper()
	var tr *traffic.Traffic
	if live {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		addr := ln.Addr().String()
		ln.Close()
		tr, err = traffic.Open(t.TempDir(), addr)
		if err != nil {
			t.Fatal(err)
		}
		go func() { _ = tr.Start() }()
		t.Cleanup(func() { _ = tr.Close() })
		deadline := time.Now().Add(5 * time.Second)
		for {
			c, err := net.DialTimeout("tcp", addr, 200*time.Millisecond)
			if err == nil {
				c.Close()
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("proxy did not listen on %s: %v", addr, err)
			}
			time.Sleep(15 * time.Millisecond)
		}
	} else if trafficOn {
		var err error
		tr, err = traffic.Open(t.TempDir(), "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = tr.Close() })
	}
	key := []byte("0123456789abcdef0123456789abcdef")
	s := &Server{
		m:      &Manager{traffic: tr},
		jwtKey: key,
	}
	tok, err := signJWT(key)
	if err != nil {
		t.Fatal(err)
	}
	h := s.Handler()
	req := func(method, path, body string) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+tok)
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	return s, tok, req
}

func TestTrafficReplayRequiresAuth(t *testing.T) {
	s, _, _ := trafficWorkbenchTestServer(t, true, false)
	r := httptest.NewRequest(http.MethodPost, "/api/traffic/replay", strings.NewReader(`{"method":"GET","url":"http://example.com/"}`))
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated replay status = %d, want 401", w.Code)
	}
}

func TestTrafficReplayRouteTrafficOff(t *testing.T) {
	_, _, request := trafficWorkbenchTestServer(t, false, false)
	if w := request(http.MethodPost, "/api/traffic/replay", `{"method":"GET","url":"http://example.com/"}`); w.Code != http.StatusServiceUnavailable {
		t.Fatalf("traffic off = %d %s, want 503", w.Code, w.Body)
	}
}

func TestTrafficReplayRouteValidation(t *testing.T) {
	_, _, request := trafficWorkbenchTestServer(t, true, false)
	for name, c := range map[string]struct {
		body string
		want int
	}{
		"bad json":      {`{"method":`, http.StatusBadRequest},
		"CONNECT":       {`{"method":"CONNECT","url":"http://example.com/"}`, http.StatusBadRequest},
		"ftp url":       {`{"method":"GET","url":"ftp://example.com/x"}`, http.StatusBadRequest},
		"no host":       {`{"method":"GET","url":"http:///x"}`, http.StatusBadRequest},
		"user info":     {`{"method":"GET","url":"http://user:pw@example.com/"}`, http.StatusBadRequest},
		"bad base64":    {`{"method":"POST","url":"http://example.com/","body":"%%%","body_base64":true}`, http.StatusBadRequest},
		"header CRLF":   {`{"method":"GET","url":"http://example.com/","headers":[{"name":"X-A","value":"a\r\nb"}]}`, http.StatusBadRequest},
		"host mismatch": {`{"method":"GET","url":"http://example.com/","headers":[{"name":"Host","value":"other.example"}]}`, http.StatusBadRequest},
		"upgrade":       {`{"method":"GET","url":"http://example.com/","headers":[{"name":"Upgrade","value":"websocket"}]}`, http.StatusBadRequest},
		"too large":     {`{"method":"POST","url":"http://example.com/","body":"` + strings.Repeat("a", 17<<20) + `"}`, http.StatusRequestEntityTooLarge},
		"proxy down":    {`{"method":"GET","url":"http://127.0.0.1:1/"}`, http.StatusBadGateway},
		"body too big":  {`{"method":"POST","url":"http://example.com/","body":"` + base64.StdEncoding.EncodeToString(make([]byte, 9<<20)) + `","body_base64":true}`, http.StatusRequestEntityTooLarge},
	} {
		if w := request(http.MethodPost, "/api/traffic/replay", c.body); w.Code != c.want {
			t.Errorf("%s: %d %s, want %d", name, w.Code, strings.TrimSpace(w.Body.String()), c.want)
		}
	}
}

func TestTrafficReplayRouteRedactsGlobalProxyOnError(t *testing.T) {
	s, _, request := trafficWorkbenchTestServer(t, true, false)
	s.m.globalProxy = "http://user:gp-secret@lab-proxy:8080"
	w := request(http.MethodPost, "/api/traffic/replay", `{"method":"GET","url":"http://127.0.0.1:1/"}`)
	if w.Code != http.StatusBadGateway {
		t.Fatalf("status = %d %s, want 502", w.Code, w.Body.String())
	}
	if strings.Contains(w.Body.String(), "gp-secret") {
		t.Fatalf("replay error leaked global proxy password: %s", w.Body.String())
	}
}

func TestTrafficReplayRouteEndToEnd(t *testing.T) {
	s, _, request := trafficWorkbenchTestServer(t, true, true)
	s.m.globalProxy = "http://user:gp-secret@lab-proxy:8080"
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		w.Header().Set("X-Seen", r.Method+" "+r.Header.Get("X-Custom"))
		_, _ = w.Write(append([]byte("got:"), b...))
	}))
	t.Cleanup(target.Close)

	rawURL := target.URL + "/replayed?x=1"
	reqPayload, _ := json.Marshal(map[string]any{
		"method":      "PUT",
		"url":         rawURL,
		"headers":     []map[string]string{{"name": "X-Custom", "value": "edited"}},
		"body":        base64.StdEncoding.EncodeToString([]byte("payload")),
		"body_base64": true,
	})
	w := request(http.MethodPost, "/api/traffic/replay", string(reqPayload))
	if w.Code != http.StatusOK {
		t.Fatalf("replay = %d %s", w.Code, w.Body)
	}
	var res struct {
		Status     int                    `json:"status"`
		Headers    []traffic.ReplayHeader `json:"headers"`
		Raw        string                 `json:"raw"`
		DurationMS int64                  `json:"duration_ms"`
		Truncated  bool                   `json:"truncated"`
		Recorded   bool                   `json:"recorded"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &res); err != nil {
		t.Fatal(err)
	}
	if res.Status != 200 || res.Truncated || !res.Recorded || !strings.Contains(res.Raw, "X-Seen: PUT edited") || !strings.HasSuffix(res.Raw, "got:payload") {
		t.Fatalf("result %+v", res)
	}
	seen := false
	for _, h := range res.Headers {
		seen = seen || (h.Name == "X-Seen" && h.Value == "PUT edited")
	}
	if !seen {
		t.Fatalf("headers %+v lack X-Seen", res.Headers)
	}

	deadline := time.Now().Add(5 * time.Second)
	for {
		var n int
		_ = s.m.Traffic().DB().QueryRow(`SELECT COUNT(*) FROM exchanges WHERE method='PUT' AND url=?`, rawURL).Scan(&n)
		if n == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("replayed exchange not recorded in traffic store")
		}
		time.Sleep(15 * time.Millisecond)
	}

	// Verify GET /api/traffic still masks global proxy after replay.
	wList := request(http.MethodGet, "/api/traffic", "")
	if wList.Code != http.StatusOK || strings.Contains(wList.Body.String(), "gp-secret") {
		t.Fatalf("GET /api/traffic failed or leaked global proxy: %d %s", wList.Code, wList.Body.String())
	}
	var listBody struct {
		Proxy string `json:"proxy"`
	}
	if err := json.Unmarshal(wList.Body.Bytes(), &listBody); err != nil {
		t.Fatal(err)
	}
	if listBody.Proxy != "__masked__" {
		t.Fatalf("GET /api/traffic proxy = %q, want __masked__", listBody.Proxy)
	}
}
