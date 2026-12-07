package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestTrafficIngestRequiresAuth(t *testing.T) {
	s, _, _ := trafficWorkbenchTestServer(t, true, false)
	r := httptest.NewRequest(http.MethodPost, "/api/traffic/ingest", strings.NewReader(`{"exchanges":[]}`))
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated ingest status = %d, want 401", w.Code)
	}
}

func TestTrafficIngestCORSPreflightAllowsAuthorization(t *testing.T) {
	s, _, _ := trafficWorkbenchTestServer(t, true, false)
	r := httptest.NewRequest(http.MethodOptions, "/api/traffic/ingest", nil)
	r.Header.Set("Origin", "chrome-extension://abcdefghijklmnopabcdefghijklmnop")
	r.Header.Set("Access-Control-Request-Method", "POST")
	r.Header.Set("Access-Control-Request-Headers", "authorization, content-type")
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	if w.Code != http.StatusNoContent {
		t.Fatalf("OPTIONS /api/traffic/ingest = %d, want 204", w.Code)
	}
	allowHeaders := strings.ToLower(w.Header().Get("Access-Control-Allow-Headers"))
	if !strings.Contains(allowHeaders, "authorization") || !strings.Contains(allowHeaders, "content-type") {
		t.Fatalf("Access-Control-Allow-Headers = %q, want both Content-Type and Authorization", w.Header().Get("Access-Control-Allow-Headers"))
	}
}

func TestTrafficIngestTrafficOff(t *testing.T) {
	_, _, request := trafficWorkbenchTestServer(t, false, false)
	if w := request(http.MethodPost, "/api/traffic/ingest", `{"exchanges":[{"method":"GET","url":"https://a.example/"}]}`); w.Code != http.StatusServiceUnavailable {
		t.Fatalf("ingest traffic off = %d, want 503", w.Code)
	}
}

func TestTrafficIngestBatchValidationAndStorage(t *testing.T) {
	s, _, request := trafficWorkbenchTestServer(t, true, false)

	// Invalid JSON and empty batch return 400.
	if w := request(http.MethodPost, "/api/traffic/ingest", `{bad`); w.Code != http.StatusBadRequest {
		t.Fatalf("bad json = %d, want 400", w.Code)
	}
	if w := request(http.MethodPost, "/api/traffic/ingest", `{"exchanges":[]}`); w.Code != http.StatusBadRequest {
		t.Fatalf("empty exchanges = %d, want 400", w.Code)
	}

	// Over-limit batch (> maxIngestBatch) returns 400.
	many := make([]map[string]any, maxIngestBatch+1)
	for i := range many {
		many[i] = map[string]any{"method": "GET", "url": "https://a.example/"}
	}
	rawMany, _ := json.Marshal(map[string]any{"exchanges": many})
	if w := request(http.MethodPost, "/api/traffic/ingest", string(rawMany)); w.Code != http.StatusBadRequest {
		t.Fatalf("too many exchanges = %d, want 400", w.Code)
	}

	// Valid batch of 2 exchanges.
	w := request(http.MethodPost, "/api/traffic/ingest", `{
		"exchanges": [
			{"method":"POST","url":"https://ext.example/login","status":200,"requestHeaders":{"content-type":"application/json"},"requestBody":"{\"u\":\"a\"}","responseHeaders":{"content-type":"application/json"},"responseBody":"{\"ok\":true}"},
			{"method":"GET","url":"https://ext.example/profile","status":200,"responseHeaders":{"content-type":"text/plain"},"responseBody":"hello-from-extension"}
		]
	}`)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"ingested":2`) || !strings.Contains(w.Body.String(), `"failed":0`) {
		t.Fatalf("valid batch = %d %s", w.Code, w.Body.String())
	}

	// Partial batch (1 good + 1 invalid URL).
	w = request(http.MethodPost, "/api/traffic/ingest", `{
		"exchanges": [
			{"method":"GET","url":"https://ext.example/good","status":204},
			{"method":"GET","url":"javascript:alert(1)","status":200}
		]
	}`)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"ingested":1`) || !strings.Contains(w.Body.String(), `"failed":1`) {
		t.Fatalf("partial batch = %d %s", w.Code, w.Body.String())
	}

	// Oversized body gets truncated cleanly and still ingests.
	oversized, _ := json.Marshal(map[string]any{
		"exchanges": []map[string]any{{
			"method":          "GET",
			"url":             "https://ext.example/big",
			"status":          200,
			"responseHeaders": map[string]string{"content-type": "text/plain"},
			"responseBody":    strings.Repeat("x", maxIngestBodySize+1024),
		}},
	})
	w = request(http.MethodPost, "/api/traffic/ingest", string(oversized))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"ingested":1`) {
		t.Fatalf("oversized body batch = %d %s", w.Code, w.Body.String())
	}

	if n, _ := s.m.Traffic().Count(); n != 4 {
		t.Fatalf("final count = %d, want 4", n)
	}

	// Verify ingested traffic shows up via GET /api/traffic search.
	wList := request(http.MethodGet, "/api/traffic?body=hello-from-extension", "")
	if wList.Code != http.StatusOK || !strings.Contains(wList.Body.String(), "ext.example/profile") {
		t.Fatalf("GET /api/traffic body search = %d %s", wList.Code, wList.Body.String())
	}
}

func TestTruncateBodyKeepsValidUTF8(t *testing.T) {
	// "é" is 2 bytes; an odd cap lands in the middle of a rune.
	s := "a" + strings.Repeat("é", maxIngestBodySize)
	got := truncateBody(s)
	if !utf8.ValidString(got) {
		t.Fatalf("truncated body is not valid UTF-8")
	}
	if !strings.HasSuffix(got, "[truncated by ingest]") {
		t.Fatalf("missing truncation note")
	}
}
