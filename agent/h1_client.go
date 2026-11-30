package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	db "github.com/Autumn-27/artex/db"
)

// h1GraphQLURL is the public, keyless HackerOne GraphQL endpoint. Var (not
// const) so tests can point the client at an httptest server.
var h1GraphQLURL = "https://hackerone.com/graphql"

// H1Client is a minimal public-API HackerOne reader. It only uses endpoints
// that require no credentials: program/scope metadata, disclosed hacktivity
// search, and public report JSON.
type H1Client struct {
	HTTP *http.Client
}

func newH1Client() *H1Client {
	return &H1Client{HTTP: &http.Client{Timeout: 25 * time.Second}}
}

func h1Escape(s string) string {
	s = strings.ReplaceAll(s, "\\", "\\\\")
	return strings.ReplaceAll(s, "\"", "\\\"")
}

func (c *H1Client) graphql(ctx context.Context, query string) (map[string]json.RawMessage, error) {
	body, _ := json.Marshal(map[string]string{"query": query})
	req, err := http.NewRequestWithContext(ctx, "POST", h1GraphQLURL, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	// Origin/Referer headers trip Cloudflare on this endpoint; a plain
	// Content-Type + UA request is accepted.
	req.Header.Set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36")
	httpc := c.HTTP
	if httpc == nil {
		httpc = &http.Client{Timeout: 25 * time.Second}
	}
	resp, err := httpc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("HackerOne GraphQL 请求失败: %w", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("HackerOne GraphQL HTTP %d", resp.StatusCode)
	}
	var out struct {
		Data   map[string]json.RawMessage `json:"data"`
		Errors []struct {
			Message string `json:"message"`
		} `json:"errors"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("HackerOne GraphQL 响应解析失败: %w", err)
	}
	if len(out.Errors) > 0 {
		return nil, fmt.Errorf("HackerOne GraphQL 错误: %s", out.Errors[0].Message)
	}
	return out.Data, nil
}

// H1ScopeAsset is one structured_scopes entry.
type H1ScopeAsset struct {
	AssetType             string `json:"asset_type"`
	AssetIdentifier       string `json:"asset_identifier"`
	EligibleForBounty     bool   `json:"eligible_for_bounty"`
	EligibleForSubmission bool   `json:"eligible_for_submission"`
	MaxSeverity           string `json:"max_severity"`
	Instruction           string `json:"instruction"`
}

// H1ProgramScope is a program's full public scope, paged to completion —
// deny rules sit at the tail on large programs, so partial pages are unsafe.
type H1ProgramScope struct {
	Program    string
	Name       string
	Policy     string
	Total      int
	InScope    []H1ScopeAsset
	OutOfScope []H1ScopeAsset
}

// ProgramScope pages through every structured_scopes row for a public program.
func (c *H1Client) ProgramScope(ctx context.Context, handle string, includePolicy bool) (*H1ProgramScope, error) {
	handle = strings.TrimSpace(handle)
	if handle == "" {
		return nil, fmt.Errorf("program handle 必填")
	}
	var out H1ProgramScope
	cursor := ""
	var policyBuf string
	for page := 0; page < 50; page++ {
		after := ""
		if cursor != "" {
			after = fmt.Sprintf(`, after: "%s"`, h1Escape(cursor))
		}
		policyField := ""
		if includePolicy {
			policyField = "policy"
		}
		q := fmt.Sprintf(`{ team(handle: "%s") { handle name %s structured_scopes(first: 100, archived: false%s) { total_count pageInfo { hasNextPage endCursor } nodes { asset_type asset_identifier eligible_for_bounty eligible_for_submission max_severity instruction } } } }`,
			h1Escape(handle), policyField, after)
		data, err := c.graphql(ctx, q)
		if err != nil {
			return nil, err
		}
		var team struct {
			Handle string `json:"handle"`
			Name   string `json:"name"`
			Policy string `json:"policy"`
			Scopes struct {
				TotalCount int `json:"total_count"`
				PageInfo   struct {
					HasNextPage bool   `json:"hasNextPage"`
					EndCursor   string `json:"endCursor"`
				} `json:"pageInfo"`
				Nodes []H1ScopeAsset `json:"nodes"`
			} `json:"structured_scopes"`
		}
		raw, ok := data["team"]
		if !ok || string(raw) == "null" {
			return nil, fmt.Errorf("公开 program '%s' 不存在（私有 program 需要登录态，本工具只读公开数据）", handle)
		}
		if err := json.Unmarshal(raw, &team); err != nil {
			return nil, err
		}
		out.Program, out.Name, out.Total = team.Handle, team.Name, team.Scopes.TotalCount
		if includePolicy && team.Policy != "" {
			policyBuf = team.Policy
		}
		for _, n := range team.Scopes.Nodes {
			if n.EligibleForSubmission {
				out.InScope = append(out.InScope, n)
			} else {
				out.OutOfScope = append(out.OutOfScope, n)
			}
		}
		if !team.Scopes.PageInfo.HasNextPage || team.Scopes.PageInfo.EndCursor == "" {
			break
		}
		cursor = team.Scopes.PageInfo.EndCursor
	}
	out.Policy = policyBuf
	return &out, nil
}

// H1Report is one disclosed-report search hit.
type H1Report struct {
	Title    string   `json:"title"`
	URL      string   `json:"url"`
	Program  string   `json:"program"`
	Severity string   `json:"severity"`
	CWE      string   `json:"cwe"`
	CVEs     []string `json:"cve_ids"`
	Bounty   float64  `json:"bounty"`
	Currency string   `json:"currency"`
	Votes    int      `json:"votes"`
	Reporter string   `json:"reporter"`
}

// H1SearchResult wraps the search hits with the total the server reported.
type H1SearchResult struct {
	Total   int        `json:"total_matches"`
	Reports []H1Report `json:"reports"`
}

const h1ReportFields = `... on HacktivityDocument { id severity_rating total_awarded_amount currency cwe cve_ids votes team { handle name } reporter { username } report { _id title url } }`

// SearchReports queries disclosed hacktivity. query supports H1's own AND/OR
// syntax; program adds a team_handle: filter server-side.
func (c *H1Client) SearchReports(ctx context.Context, query, program string, limit int) (*H1SearchResult, error) {
	var terms []string
	if q := strings.TrimSpace(query); q != "" {
		terms = append(terms, "("+q+")")
	}
	if p := strings.TrimSpace(program); p != "" {
		terms = append(terms, "team_handle:"+p)
	}
	if len(terms) == 0 {
		return nil, fmt.Errorf("query 或 program 至少给一个")
	}
	if limit <= 0 || limit > 50 {
		limit = 50
	}
	q := fmt.Sprintf(`{ search(index: CompleteHacktivityReportIndex, query_string: "%s", first: 50) { total_count nodes { %s } } }`,
		h1Escape(strings.Join(terms, " AND ")), h1ReportFields)
	data, err := c.graphql(ctx, q)
	if err != nil {
		return nil, err
	}
	var search struct {
		TotalCount int `json:"total_count"`
		Nodes      []struct {
			SeverityRating string   `json:"severity_rating"`
			Bounty         float64  `json:"total_awarded_amount"`
			Currency       string   `json:"currency"`
			CWE            string   `json:"cwe"`
			CVEs           []string `json:"cve_ids"`
			Votes          int      `json:"votes"`
			Team           struct {
				Handle string `json:"handle"`
			} `json:"team"`
			Reporter struct {
				Username string `json:"username"`
			} `json:"reporter"`
			Report *struct {
				Title string `json:"title"`
				URL   string `json:"url"`
			} `json:"report"`
		} `json:"nodes"`
	}
	raw, ok := data["search"]
	if !ok {
		return nil, fmt.Errorf("HackerOne search 返回缺少 search 字段")
	}
	if err := json.Unmarshal(raw, &search); err != nil {
		return nil, err
	}
	res := &H1SearchResult{Total: search.TotalCount}
	for _, n := range search.Nodes {
		if n.Report == nil {
			continue
		}
		cur := strings.ToUpper(strings.TrimSpace(n.Currency))
		if cur == "" {
			cur = "USD"
		}
		res.Reports = append(res.Reports, H1Report{
			Title: n.Report.Title, URL: n.Report.URL, Program: n.Team.Handle,
			Severity: strings.ToLower(n.SeverityRating), CWE: n.CWE, CVEs: n.CVEs,
			Bounty: n.Bounty, Currency: cur, Votes: n.Votes, Reporter: n.Reporter.Username,
		})
		if len(res.Reports) >= limit {
			break
		}
	}
	return res, nil
}

// h1AssetToScope maps a HackerOne structured-scope asset to a task_scope
// (kind,value). excluded=true flips to the exclude_* kind. Returns "" for
// asset classes task_scope cannot express (hardware, source_code, other...).
func h1AssetToScope(assetType, identifier string, excluded bool) (kind, value string) {
	at := strings.ToLower(strings.TrimSpace(assetType))
	ident := strings.TrimSpace(identifier)
	if ident == "" {
		return "", ""
	}
	switch at {
	case "domain", "wildcard":
		d := strings.TrimPrefix(ident, "*.")
		d = strings.ToLower(strings.Trim(d, "."))
		if d == "" {
			return "", ""
		}
		if root, _ := db.RootDomain(d); root != "" && root != d {
			if excluded {
				return "exclude_subdomain", d
			}
			return "subdomain", d
		}
		if excluded {
			return "exclude_root_domain", d
		}
		return "root_domain", d
	case "url", "reference":
		u := ident
		if !strings.Contains(u, "://") {
			u = "https://" + u
		}
		if parsed, err := url.Parse(u); err == nil && parsed.Hostname() != "" {
			host := strings.ToLower(parsed.Hostname())
			if excluded {
				return "exclude_subdomain", host
			}
			return "subdomain", host
		}
		return "", ""
	case "ip-address":
		if excluded {
			return "exclude_ip", ident
		}
		return "ip", ident
	case "cidr":
		if excluded {
			return "exclude_cidr", ident
		}
		return "cidr", ident
	default:
		return "", ""
	}
}
