package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestH1AssetToScope(t *testing.T) {
	cases := []struct {
		typ, id   string
		excluded  bool
		wantKind  string
		wantValue string
	}{
		{"domain", "example.com", false, "root_domain", "example.com"},
		{"domain", "app.example.com", false, "subdomain", "app.example.com"},
		{"wildcard", "*.example.com", false, "root_domain", "example.com"},
		{"domain", "evil.example.com", true, "exclude_subdomain", "evil.example.com"},
		{"url", "https://api.example.com/v1", false, "subdomain", "api.example.com"},
		{"ip-address", "10.0.0.8", false, "ip", "10.0.0.8"},
		{"cidr", "10.0.0.0/24", true, "exclude_cidr", "10.0.0.0/24"},
		{"hardware", "printer-01", false, "", ""},
		{"other", "misc", false, "", ""},
	}
	for _, tc := range cases {
		kind, val := h1AssetToScope(tc.typ, tc.id, tc.excluded)
		if kind != tc.wantKind || (tc.wantValue != "" && val != tc.wantValue) {
			t.Fatalf("%s %q excl=%v → (%q,%q), want (%q,%q)",
				tc.typ, tc.id, tc.excluded, kind, val, tc.wantKind, tc.wantValue)
		}
	}
}

func h1Mock(t *testing.T, handler func(query string) string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Query string `json:"query"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(handler(req.Query)))
	}))
	old := h1GraphQLURL
	h1GraphQLURL = srv.URL
	t.Cleanup(func() {
		srv.Close()
		h1GraphQLURL = old
	})
	return srv
}

func TestH1ProgramScopePagination(t *testing.T) {
	var pages int
	h1Mock(t, func(query string) string {
		pages++
		var nodes string
		if pages == 1 {
			nodes = `{"asset_type":"domain","asset_identifier":"example.com","eligible_for_bounty":true,"eligible_for_submission":true,"max_severity":"critical","instruction":""}`
		} else {
			nodes = `{"asset_type":"domain","asset_identifier":"staging.example.com","eligible_for_bounty":false,"eligible_for_submission":false,"max_severity":"none","instruction":""}`
		}
		return fmt.Sprintf(`{"data":{"team":{"handle":"acme","name":"Acme","policy":"be nice","structured_scopes":{"total_count":2,"pageInfo":{"hasNextPage":%v,"endCursor":"abc"},"nodes":[%s]}}}}`,
			pages == 1, nodes)
	})
	scope, err := newH1Client().ProgramScope(context.Background(), "acme", true)
	if err != nil {
		t.Fatalf("ProgramScope: %v", err)
	}
	if pages != 2 {
		t.Fatalf("expected 2 pages, got %d", pages)
	}
	if scope.Program != "acme" || scope.Total != 2 || scope.Policy != "be nice" {
		t.Fatalf("bad scope meta: %+v", scope)
	}
	if len(scope.InScope) != 1 || len(scope.OutOfScope) != 1 {
		t.Fatalf("bad scope split: in=%d out=%d", len(scope.InScope), len(scope.OutOfScope))
	}
	if scope.OutOfScope[0].AssetIdentifier != "staging.example.com" {
		t.Fatalf("missing deny rule at tail page: %+v", scope.OutOfScope)
	}
}

func TestH1SearchReports(t *testing.T) {
	h1Mock(t, func(query string) string {
		if !strings.Contains(query, "CompleteHacktivityReportIndex") {
			t.Fatalf("missing index in query: %s", query)
		}
		return `{"data":{"search":{"total_count":42,"nodes":[{"severity_rating":"high","total_awarded_amount":2500,"currency":"usd","cwe":"CWE-918","cve_ids":[],"votes":10,"team":{"handle":"acme"},"reporter":{"username":"bob"},"report":{"_id":"1","title":"SSRF via import","url":"https://hackerone.com/reports/1"}}]}}}`
	})
	res, err := newH1Client().SearchReports(context.Background(), "ssrf", "acme", 10)
	if err != nil {
		t.Fatalf("SearchReports: %v", err)
	}
	if res.Total != 42 || len(res.Reports) != 1 {
		t.Fatalf("bad search result: %+v", res)
	}
	if res.Reports[0].Currency != "USD" || res.Reports[0].Severity != "high" {
		t.Fatalf("bad report fields: %+v", res.Reports[0])
	}
}
