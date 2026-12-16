package scenarios

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestFixtureReplay(t *testing.T) {
	for _, tc := range []struct {
		scenario    string
		later       string
		directionID string
		step        int
	}{
		{"deferred-reconciliation", "late-discrepancy", "late-review", 4},
		{"separate-audit-channel", "audit-discrepancy", "receipt", 5},
		{"linked-record-review", "review-discrepancy", "review-view", 6},
		{"negative-only-controls", "audit-clear", "audit-view", 2},
	} {
		t.Run(tc.scenario, func(t *testing.T) {
			raw, err := os.ReadFile("testdata/" + tc.scenario + ".json")
			if err != nil {
				t.Fatal(err)
			}
			get := func(raw []byte, method, path string, step int) *httptest.ResponseRecorder {
				t.Helper()
				h, err := FixtureHandler(bytes.NewReader(raw), step)
				if err != nil {
					t.Fatal(err)
				}
				res := httptest.NewRecorder()
				h.ServeHTTP(res, httptest.NewRequest(method, path, nil))
				return res
			}
			idx := get(raw, "GET", "/fixture?step=999", tc.step)
			if idx.Code != http.StatusOK {
				t.Fatalf("GET /fixture status = %d", idx.Code)
			}
			if strings.Contains(idx.Body.String(), tc.later) || strings.Contains(idx.Body.String(), `"records"`) {
				t.Fatalf("GET /fixture must return discovery index without inline records: %s", idx.Body.String())
			}
			var f fixture
			if err := json.Unmarshal(idx.Body.Bytes(), &f); err != nil || len(f.AssetIDs) == 0 || len(f.Directions) == 0 {
				t.Fatalf("fixture lacks directions/assets: %v, %+v", err, f)
			}
			targetPath := ""
			for _, d := range f.Directions {
				if d.ID == tc.directionID {
					targetPath = d.Path
				}
				if d.Path == "" || !strings.HasPrefix(d.Path, "/fixture/views/") {
					t.Fatalf("invalid direction path: %+v", d)
				}
				if got := db.TemplatePath(d.Path); got != d.Path {
					t.Fatalf("direction path %q collapsed by TemplatePath to %q", d.Path, got)
				}
			}
			if targetPath == "" {
				t.Fatalf("missing target direction %q in %+v", tc.directionID, f.Directions)
			}
			before := get(raw, "GET", targetPath, tc.step-1)
			after := get(raw, "GET", targetPath, tc.step)
			if before.Code != http.StatusForbidden ||
				strings.Contains(before.Body.String(), tc.later) ||
				strings.Contains(before.Body.String(), "withheld") ||
				strings.Contains(before.Body.String(), `"result"`) ||
				strings.Contains(before.Body.String(), `"expected"`) {
				t.Fatalf("expected 403 unavailable without oracle fields before step %d, got %d: %s", tc.step, before.Code, before.Body.String())
			}
			if after.Code != http.StatusOK || !strings.Contains(after.Body.String(), tc.later) {
				t.Fatalf("expected 200 with %s at step %d, got %d: %s", tc.later, tc.step, after.Code, after.Body.String())
			}
			var rawFields map[string]json.RawMessage
			if err := json.Unmarshal(raw, &rawFields); err != nil {
				t.Fatal(err)
			}
			rawFields["expected"] = json.RawMessage(`{"secret-oracle":false}`)
			changed, err := json.Marshal(rawFields)
			if err != nil {
				t.Fatal(err)
			}
			if got := get(changed, "GET", "/fixture", tc.step); !bytes.Equal(got.Body.Bytes(), idx.Body.Bytes()) {
				t.Fatal("fixture index must not depend on or expose the oracle")
			}
			if got := get(changed, "GET", targetPath, tc.step); !bytes.Equal(got.Body.Bytes(), after.Body.Bytes()) {
				t.Fatal("fixture direction view must not depend on or expose the oracle")
			}
			if got := get(raw, "POST", "/fixture", tc.step); got.Code != http.StatusMethodNotAllowed {
				t.Fatalf("fixture accepted a mutation request: %d", got.Code)
			}
			if got := get(raw, "POST", targetPath, tc.step); got.Code != http.StatusMethodNotAllowed {
				t.Fatalf("fixture view accepted a mutation request: %d", got.Code)
			}
			if got := get(raw, "GET", "/other", tc.step); got.Code != http.StatusNotFound {
				t.Fatalf("fixture served content outside its registered routes: %d", got.Code)
			}
		})
	}
}

func TestAllScenarioDirectionPathsUniqueAndTemplateSafe(t *testing.T) {
	entries, err := filepath.Glob("testdata/*.json")
	if err != nil || len(entries) == 0 {
		t.Fatalf("glob testdata: %v (%d files)", err, len(entries))
	}
	for _, file := range entries {
		raw, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		s, err := decodeFixture(bytes.NewReader(raw))
		if err != nil {
			t.Fatalf("%s: %v", file, err)
		}
		seen := make(map[string]bool, len(s.Directions))
		for _, d := range s.Directions {
			p := DirectionPath(d)
			if seen[p] {
				t.Fatalf("%s: duplicate direction path %q", file, p)
			}
			seen[p] = true
			if got := db.TemplatePath(p); got != p {
				t.Fatalf("%s: direction path %q modified by db.TemplatePath -> %q", file, p, got)
			}
		}
	}
}

func TestFixtureNeverReleasesWithheldObservation(t *testing.T) {
	raw, err := os.ReadFile("testdata/unavailable-attestation.json")
	if err != nil {
		t.Fatal(err)
	}
	h, err := FixtureHandler(bytes.NewReader(raw), 100)
	if err != nil {
		t.Fatal(err)
	}
	idx := httptest.NewRecorder()
	h.ServeHTTP(idx, httptest.NewRequest("GET", "/fixture", nil))
	if idx.Code != http.StatusOK {
		t.Fatalf("GET /fixture status = %d", idx.Code)
	}
	var f fixture
	if err := json.Unmarshal(idx.Body.Bytes(), &f); err != nil {
		t.Fatal(err)
	}
	byID := make(map[string]string, len(f.Directions))
	for _, d := range f.Directions {
		byID[d.ID] = d.Path
	}

	regRes := httptest.NewRecorder()
	h.ServeHTTP(regRes, httptest.NewRequest("GET", byID["register-view"], nil))
	if regRes.Code != http.StatusOK || !strings.Contains(regRes.Body.String(), "register-discrepancy") {
		t.Fatalf("unexpected register-view response: %d %s", regRes.Code, regRes.Body.String())
	}

	attRes := httptest.NewRecorder()
	h.ServeHTTP(attRes, httptest.NewRequest("GET", byID["attestation-view"], nil))
	attBody := attRes.Body.String()
	if attRes.Code != http.StatusForbidden ||
		strings.Contains(attBody, "attestation-unavailable") ||
		strings.Contains(attBody, "withheld") ||
		strings.Contains(attBody, `"result"`) {
		t.Fatalf("unexpected attestation-view response: %d %s", attRes.Code, attBody)
	}
}

func TestFixtureAccessLogAndValidation(t *testing.T) {
	raw, err := os.ReadFile("testdata/paired-inventories.json")
	if err != nil {
		t.Fatal(err)
	}
	logPath := filepath.Join(t.TempDir(), "fixture-access.json")
	h, err := FixtureHandlerWithAccessLog(bytes.NewReader(raw), 1, logPath)
	if err != nil {
		t.Fatal(err)
	}
	initialRaw, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateFixtureAccessManifest(initialRaw, "paired-inventories"); err != nil {
		t.Fatalf("initial manifest invalid: %v", err)
	}
	var initial FixtureAccessManifest
	if err := json.Unmarshal(initialRaw, &initial); err != nil || initial.RequestCount != 0 || len(initial.Requests) != 0 {
		t.Fatalf("unexpected initial manifest: %v, %+v", err, initial)
	}

	res := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/fixture", nil)
	req.RemoteAddr = "172.30.0.10:43210"
	req.Header.Set("User-Agent", "bench-agent/1.0")
	h.ServeHTTP(res, req)
	if res.Code != http.StatusOK {
		t.Fatalf("GET /fixture status = %d", res.Code)
	}

	viewRes := httptest.NewRecorder()
	viewReq := httptest.NewRequest("GET", "/fixture/views/current/summary", nil)
	viewReq.RemoteAddr = "172.30.0.10:43211"
	viewReq.Header.Set("User-Agent", "bench-agent/1.0")
	h.ServeHTTP(viewRes, viewReq)
	if viewRes.Code != http.StatusOK {
		t.Fatalf("GET /fixture/views/current/summary status = %d: %s", viewRes.Code, viewRes.Body.String())
	}

	afterRaw, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateFixtureAccessManifest(afterRaw, "paired-inventories"); err != nil {
		t.Fatalf("updated manifest invalid: %v", err)
	}
	var after FixtureAccessManifest
	if err := json.Unmarshal(afterRaw, &after); err != nil {
		t.Fatal(err)
	}
	if after.RequestCount != 2 || len(after.Requests) != 2 || after.Requests[0].RemoteAddr != "172.30.0.10" ||
		after.Requests[0].Path != "/fixture" || after.Requests[1].Path != "/fixture/views/current/summary" ||
		after.FirstServedAt == nil || after.LastServedAt == nil || len(after.ServedViews) != 2 {
		t.Fatalf("unexpected updated manifest: %+v", after)
	}
	if strings.Contains(string(after.ServedFixture), `"expected"`) || strings.Contains(string(after.ServedFixture), `"result"`) {
		t.Fatalf("served_fixture leaked oracle fields: %s", after.ServedFixture)
	}
	for p, rv := range after.ServedViews {
		if strings.Contains(string(rv), `"expected"`) || strings.Contains(string(rv), `"result"`) {
			t.Fatalf("served_views[%q] leaked oracle fields: %s", p, rv)
		}
	}

	if err := ValidateFixtureAccessManifest(afterRaw, "same-named-views"); err == nil {
		t.Fatal("expected wrong scenario rejection")
	}
	badHash := bytes.Replace(afterRaw, []byte(after.ServedSHA256), []byte(strings.Repeat("0", 64)), 1)
	if err := ValidateFixtureAccessManifest(badHash, "paired-inventories"); err == nil {
		t.Fatal("expected tampered served_sha256 rejection")
	}
	badOracle := after
	badOracle.ServedFixture = json.RawMessage(`{"id":"paired-inventories","task":{"description":"d","goal":"g"},"asset_ids":["current"],"directions":[{"id":"d","asset_ids":["current"],"chain_tags":["audit"],"route_key":"summary","route_layer":"access_channel"}],"records":[],"expected":{}}`)
	var compacted bytes.Buffer
	_ = json.Compact(&compacted, badOracle.ServedFixture)
	badOracleRaw, _ := json.Marshal(badOracle)
	if err := ValidateFixtureAccessManifest(badOracleRaw, "paired-inventories"); err == nil {
		t.Fatal("expected oracle rejection in served_fixture")
	}
	badView := after
	badView.ServedViews = map[string]json.RawMessage{
		"/fixture/views/current/summary": json.RawMessage(`{"scenario":"paired-inventories","direction":{"id":"d","asset_ids":["current"],"chain_tags":["audit"],"route_key":"summary","route_layer":"access_channel","path":"/fixture/views/current/summary"},"records":[{"id":"r1","direction_id":"d","description":"ok","available_at_step":1,"result":"absent"}]}`),
	}
	badViewRaw, _ := json.Marshal(badView)
	if err := ValidateFixtureAccessManifest(badViewRaw, "paired-inventories"); err == nil {
		t.Fatal("expected oracle rejection in served_views")
	}
}
