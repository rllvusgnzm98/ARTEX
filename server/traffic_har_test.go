package server

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/traffic"
)

func TestTrafficHARRequiresAuth(t *testing.T) {
	s, _, _ := trafficWorkbenchTestServer(t, true, false)
	h := s.Handler()
	for _, tc := range []struct {
		method, path string
	}{
		{http.MethodPost, "/api/traffic/import/har"},
		{http.MethodGet, "/api/traffic/export/har"},
	} {
		r := httptest.NewRequest(tc.method, tc.path, strings.NewReader(`{}`))
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("%s %s unauthenticated = %d, want 401", tc.method, tc.path, w.Code)
		}
	}
}

func TestTrafficHAREndpointsTrafficOff(t *testing.T) {
	_, _, request := trafficWorkbenchTestServer(t, false, false)
	if w := request(http.MethodPost, "/api/traffic/import/har", `{"log":{"version":"1.2","entries":[]}}`); w.Code != http.StatusServiceUnavailable {
		t.Fatalf("import traffic off = %d, want 503", w.Code)
	}
	if w := request(http.MethodGet, "/api/traffic/export/har", ""); w.Code != http.StatusServiceUnavailable {
		t.Fatalf("export traffic off = %d, want 503", w.Code)
	}
}

func TestTrafficHAREndpointsRoundTripFilterAndErrors(t *testing.T) {
	_, _, request := trafficWorkbenchTestServer(t, true, false)

	binPayload := []byte{0x00, 0x01, 0x89, 0x50, 0xfe, 0xff}
	harIn := traffic.HAR{
		Log: &traffic.HARLog{
			Version: "1.2",
			Creator: traffic.HARCreator{Name: "TestSuite", Version: "1.0"},
			Entries: []traffic.HAREntry{
				{
					StartedDateTime: "2026-06-01T08:00:00Z",
					Request: traffic.HARRequest{
						Method:  "POST",
						URL:     "https://har-a.example/api/login",
						Headers: []traffic.HARHeader{{Name: "Content-Type", Value: "application/json"}},
						PostData: &traffic.HARPostData{
							MimeType: "application/json",
							Text:     `{"user":"alice"}`,
						},
					},
					Response: traffic.HARResponse{
						Status:  200,
						Headers: []traffic.HARHeader{{Name: "Content-Type", Value: "application/json"}},
						Content: traffic.HARContent{
							MimeType: "application/json",
							Text:     `{"ok":true}`,
						},
					},
				},
				{
					StartedDateTime: "2026-06-01T08:00:10Z",
					Request: traffic.HARRequest{
						Method:  "GET",
						URL:     "https://har-b.example/blob.bin",
						Headers: []traffic.HARHeader{},
					},
					Response: traffic.HARResponse{
						Status:  200,
						Headers: []traffic.HARHeader{{Name: "Content-Type", Value: "application/octet-stream"}},
						Content: traffic.HARContent{
							MimeType: "application/octet-stream",
							Text:     base64.StdEncoding.EncodeToString(binPayload),
							Encoding: "base64",
						},
					},
				},
			},
		},
	}
	rawIn, err := json.Marshal(harIn)
	if err != nil {
		t.Fatal(err)
	}

	// Import via HTTP endpoint.
	w := request(http.MethodPost, "/api/traffic/import/har", string(rawIn))
	if w.Code != http.StatusOK {
		t.Fatalf("POST /api/traffic/import/har status=%d body=%s", w.Code, w.Body.String())
	}
	var importRes traffic.HARImportResult
	if err := json.Unmarshal(w.Body.Bytes(), &importRes); err != nil {
		t.Fatal(err)
	}
	if importRes.Imported != 2 || importRes.Skipped != 0 || importRes.Failed != 0 {
		t.Fatalf("importRes = %+v, want 2/0/0", importRes)
	}

	// Re-import is idempotent.
	w2 := request(http.MethodPost, "/api/traffic/import/har", string(rawIn))
	if w2.Code != http.StatusOK {
		t.Fatalf("re-import status=%d body=%s", w2.Code, w2.Body.String())
	}
	var importRes2 traffic.HARImportResult
	if err := json.Unmarshal(w2.Body.Bytes(), &importRes2); err != nil {
		t.Fatal(err)
	}
	if importRes2.Imported != 0 || importRes2.Skipped != 2 || importRes2.Failed != 0 {
		t.Fatalf("re-import res = %+v, want 0/2/0", importRes2)
	}

	// Imported rows are visible on GET /api/traffic.
	wList := request(http.MethodGet, "/api/traffic?host=har-", "")
	if wList.Code != http.StatusOK {
		t.Fatalf("GET /api/traffic status=%d body=%s", wList.Code, wList.Body.String())
	}
	var listResp struct {
		Total     int                  `json:"total"`
		Exchanges []TrafficExchangeDTO `json:"exchanges"`
	}
	if err := json.Unmarshal(wList.Body.Bytes(), &listResp); err != nil {
		t.Fatal(err)
	}
	if listResp.Total != 2 || len(listResp.Exchanges) != 2 {
		t.Fatalf("listResp = %+v, want 2 exchanges", listResp)
	}

	// Filtered export by host returns only har-b.example with binary payload preserved as base64.
	wExp := request(http.MethodGet, "/api/traffic/export/har?host=har-b.example", "")
	if wExp.Code != http.StatusOK {
		t.Fatalf("GET /api/traffic/export/har status=%d body=%s", wExp.Code, wExp.Body.String())
	}
	if ct := wExp.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Fatalf("Content-Type = %q", ct)
	}
	if cd := wExp.Header().Get("Content-Disposition"); !strings.Contains(cd, "artex-traffic.har") {
		t.Fatalf("Content-Disposition = %q", cd)
	}
	if wExp.Header().Get("X-ARTEX-HAR-Exported") != "1" || wExp.Header().Get("X-ARTEX-HAR-Matched") != "1" || wExp.Header().Get("X-ARTEX-HAR-Truncated") != "false" {
		t.Fatalf("HAR headers = %v", wExp.Header())
	}
	if exp := wExp.Header().Get("Access-Control-Expose-Headers"); !strings.Contains(exp, "X-ARTEX-HAR-Exported") || !strings.Contains(exp, jwtRefreshHeader) {
		t.Fatalf("Access-Control-Expose-Headers = %q", exp)
	}
	var exported traffic.HAR
	if err := json.Unmarshal(wExp.Body.Bytes(), &exported); err != nil {
		t.Fatal(err)
	}
	if exported.Log == nil || len(exported.Log.Entries) != 1 || exported.Log.Entries[0].Response.Content.Encoding != "base64" {
		t.Fatalf("exported HAR unexpected: %+v", exported.Log)
	}
	decoded, err := base64.StdEncoding.DecodeString(exported.Log.Entries[0].Response.Content.Text)
	if err != nil || !bytes.Equal(decoded, binPayload) {
		t.Fatalf("exported binary mismatch: %x vs %x (%v)", decoded, binPayload, err)
	}

	// Invalid HAR returns 400.
	if wBad := request(http.MethodPost, "/api/traffic/import/har", `{"log":{"version":"2.0","entries":[]}}`); wBad.Code != http.StatusBadRequest {
		t.Fatalf("invalid HAR status = %d, want 400", wBad.Code)
	}

	// Oversized HAR (>32 MiB) returns 413.
	bigBody := strings.Repeat("a", maxHARRequestBytes+1024)
	if wBig := request(http.MethodPost, "/api/traffic/import/har", bigBody); wBig.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized HAR status = %d, want 413", wBig.Code)
	}
}
