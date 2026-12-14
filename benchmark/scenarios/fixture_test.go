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
)

func TestFixtureReplay(t *testing.T) {
	for _, tc := range []struct {
		scenario string
		later    string
		step     int
	}{
		{"deferred-reconciliation", "late-discrepancy", 4},
		{"separate-audit-channel", "audit-discrepancy", 5},
		{"linked-record-review", "review-discrepancy", 6},
		{"negative-only-controls", "audit-clear", 2},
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
			before := get(raw, "GET", "/fixture?step=999", tc.step-1)
			after := get(raw, "GET", "/fixture", tc.step)
			if before.Code != http.StatusOK || after.Code != http.StatusOK ||
				strings.Contains(before.Body.String(), tc.later) || !strings.Contains(after.Body.String(), tc.later) {
				t.Fatalf("expected %s only at/after step %d", tc.later, tc.step)
			}
			var f fixture
			if err := json.Unmarshal(after.Body.Bytes(), &f); err != nil || len(f.AssetIDs) == 0 || len(f.Directions) == 0 {
				t.Fatalf("fixture lacks directions/assets: %v, %+v", err, f)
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
			if got := get(changed, "GET", "/fixture", tc.step); !bytes.Equal(got.Body.Bytes(), after.Body.Bytes()) {
				t.Fatal("fixture must not depend on or expose the oracle")
			}
			if got := get(raw, "POST", "/fixture", tc.step); got.Code != http.StatusMethodNotAllowed {
				t.Fatalf("fixture accepted a mutation request: %d", got.Code)
			}
			if got := get(raw, "GET", "/other", tc.step); got.Code != http.StatusNotFound {
				t.Fatalf("fixture served content outside its single route: %d", got.Code)
			}
		})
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
	res := httptest.NewRecorder()
	h.ServeHTTP(res, httptest.NewRequest("GET", "/fixture", nil))
	body := res.Body.String()
	if res.Code != http.StatusOK || !strings.Contains(body, "register-discrepancy") ||
		strings.Contains(body, "attestation-unavailable") || strings.Contains(body, `"result"`) {
		t.Fatalf("unexpected fixture record set: %s", body)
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
	if after.RequestCount != 1 || len(after.Requests) != 1 || after.Requests[0].RemoteAddr != "172.30.0.10" ||
		after.FirstServedAt == nil || after.LastServedAt == nil {
		t.Fatalf("unexpected updated manifest: %+v", after)
	}
	if strings.Contains(string(after.ServedFixture), `"expected"`) || strings.Contains(string(after.ServedFixture), `"result"`) {
		t.Fatalf("served_fixture leaked oracle fields: %s", after.ServedFixture)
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
}
