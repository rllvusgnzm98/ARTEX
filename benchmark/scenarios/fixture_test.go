package scenarios

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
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
