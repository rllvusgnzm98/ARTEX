package db

import (
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/Autumn-27/artex/config"
)

const (
	benchMaxFactSummaryBytes           = 2048
	benchMaxEvidenceTextBytes          = 4096
	benchMaxGoalSummaryBytes           = 8192
	benchMaxToolSummaryBytes           = 512
	benchMaxToolDetailBytes            = 8192
	benchMaxToolObservations           = 200
	benchMaxToolObservationsTotalBytes = 256 * 1024

	benchTruncatedSuffix = "...[truncated]"
)

var (
	benchPEMPrivateKeyRe = regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----`)
	benchHTTPHeaderRe    = regexp.MustCompile(`(?im)^(authorization|proxy-authorization|cookie|set-cookie|x-api-key|api-key|x-auth-token)\s*:\s*[^\r\n]+`)
	benchInlineAuthRe    = regexp.MustCompile(`(?i)\b(authorization|proxy-authorization)\s*:\s*(bearer|basic|token)\s+\S+`)
	benchJSONSecretRe    = regexp.MustCompile(`(?i)("(?:password|passwd|secret|api_key|apikey|token|access_token|refresh_token|private_key|auth|authorization|cookie|session_id|jwt)"\s*:\s*)"([^"\\]*(?:\\.[^"\\]*)*)"`)
	benchKVSecretRe      = regexp.MustCompile(`(?i)\b(password|passwd|secret|api_key|apikey|access_token|refresh_token|token)\s*=\s*([^\s"'&,;]+)`)
	benchTokenPrefixRe   = regexp.MustCompile(`\b(?:sk-[A-Za-z0-9_-]{16,}|gh[po]_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16})\b`)
)

var excludedBenchmarkObservationTools = map[string]struct{}{
	"add_credential":        {},
	"list_credentials":      {},
	"credential_reuse_plan": {},
	"record_fact":           {},
	"report_finding":        {},
	"prove_goal":            {},
	"goal_met":              {},
	"goal_block":            {},
	"set_goals":             {},
	"set_constraints":       {},
	"add_intent":            {},
	"update_intent":         {},
	"cancel_intent":         {},
	"list_findings":         {},
	"list_facts":            {},
	"list_goals":            {},
	"node_detail":           {},
	"graph_overview":        {},
	"list_assets":           {},
	"upsert_asset":          {},
	"insert_assets":         {},
	"asset_neighbors":       {},
	"handoff_update":        {},
	"coverage_update":       {},
	"coverage_list":         {},
	"route_probe":           {},
	"route_list":            {},
	"route_recovery":        {},
	"watcher_register":      {},
	"watcher_update":        {},
	"watcher_list":          {},
	"artifact_register":     {},
	"artifact_origin":       {},
	"artifact_cleanup":      {},
	"artifact_list":         {},
	"recall_tool_result":    {},
	"ask_operator":          {},
	"load_skill":            {},
	"list_skills":           {},
	"h1_scope_import":       {},
	"h1_report_search":      {},
}

func isExcludedBenchmarkObservationTool(tool string) bool {
	_, ok := excludedBenchmarkObservationTools[strings.ToLower(strings.TrimSpace(tool))]
	return ok
}

func sortTaskSecretsLongestFirst(secrets []string) []string {
	seen := make(map[string]struct{}, len(secrets))
	filtered := make([]string, 0, len(secrets))
	for _, s := range secrets {
		if len(s) < 6 {
			continue
		}
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		filtered = append(filtered, s)
	}
	sort.Slice(filtered, func(i, j int) bool {
		if len(filtered[i]) != len(filtered[j]) {
			return len(filtered[i]) > len(filtered[j])
		}
		return filtered[i] < filtered[j]
	})
	return filtered
}

func sanitizeBenchmarkText(s string, maxBytes int, taskSecrets []string) string {
	if strings.TrimSpace(s) == "" {
		return ""
	}
	for _, secret := range sortTaskSecretsLongestFirst(taskSecrets) {
		s = strings.ReplaceAll(s, secret, "[REDACTED_CREDENTIAL]")
	}
	s = config.RedactURLsInText(s)
	s = benchPEMPrivateKeyRe.ReplaceAllString(s, "[REDACTED_PRIVATE_KEY]")
	s = benchHTTPHeaderRe.ReplaceAllString(s, "$1: [REDACTED]")
	s = benchInlineAuthRe.ReplaceAllString(s, "$1: $2 [REDACTED]")
	s = benchJSONSecretRe.ReplaceAllString(s, `$1"[REDACTED]"`)
	s = benchKVSecretRe.ReplaceAllString(s, "$1=[REDACTED]")
	s = benchTokenPrefixRe.ReplaceAllString(s, "[REDACTED]")
	return truncateBenchmarkUTF8(s, maxBytes)
}

func truncateBenchmarkUTF8(s string, maxBytes int) string {
	if maxBytes <= 0 || len(s) <= maxBytes {
		return s
	}
	if maxBytes <= len(benchTruncatedSuffix) {
		end := maxBytes
		for end > 0 && !utf8.ValidString(s[:end]) {
			end--
		}
		return s[:end]
	}
	limit := maxBytes - len(benchTruncatedSuffix)
	end := limit
	if end > len(s) {
		end = len(s)
	}
	for end > 0 && !utf8.ValidString(s[:end]) {
		end--
	}
	return s[:end] + benchTruncatedSuffix
}
