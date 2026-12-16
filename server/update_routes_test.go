package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestUpdateRoutesRemoved(t *testing.T) {
	s := &Server{jwtKey: []byte("update-routes-test-key")}
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	h := s.Handler()
	for _, route := range []struct{ method, path string }{
		{http.MethodGet, "/api/update/check"},
		{http.MethodPost, "/api/update/apply"},
		{http.MethodPost, "/api/update/rollback"},
		{http.MethodGet, "/api/update/stream"},
	} {
		t.Run(route.path, func(t *testing.T) {
			req := httptest.NewRequest(route.method, route.path, nil)
			req.Header.Set("Authorization", "Bearer "+token)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != http.StatusNotFound {
				t.Fatalf("%s %s: got status %d, want 404", route.method, route.path, rec.Code)
			}
		})
	}
}

func TestHealthReportsBuildVersion(t *testing.T) {
	rec := httptest.NewRecorder()
	(&Server{}).Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/health", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("health: got status %d, want 200", rec.Code)
	}
	var health struct {
		Version string `json:"version"`
	}
	if err := json.NewDecoder(rec.Body).Decode(&health); err != nil {
		t.Fatal(err)
	}
	if health.Version != BuildVersion {
		t.Fatalf("health: got version %q, want %q", health.Version, BuildVersion)
	}
}
