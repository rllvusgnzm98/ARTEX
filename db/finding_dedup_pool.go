package db

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
)

const prefixedNodeCols = `n.id, n.kind, n.payload, n.priority, n.state, ` +
	`COALESCE(n.origin,''), COALESCE(n.owner,''), COALESCE(n.blocked_reason,''), ` +
	`COALESCE(n.delete_reason,''), n.created_at`

var (
	fpURLRe        = regexp.MustCompile(`(?i)\bhttps?://[^\s"'<>\]\)]+`)
	fpMethodPathRe = regexp.MustCompile(`(?i)\b(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+(/[^\s"'<>\]\)]+)`)
	fpBarePathRe   = regexp.MustCompile(`(?:^|[\s(\["'])(/[a-zA-Z0-9._~/%{}:-]+(?:\?[a-zA-Z0-9._~=&%-]+)?)`)
	fpParamRe      = regexp.MustCompile(`(?i)\b(?:param(?:eter)?|field|query\s+param(?:eter)?|参数)\s*(?:=|:|：|\s+)\s*["'\x60]?([a-zA-Z_][a-zA-Z0-9_.-]{0,63})["'\x60]?`)
	fpCWERe        = regexp.MustCompile(`(?i)\bcwe-\d{1,5}\b`)
	fpNonAlnumRe   = regexp.MustCompile(`[^\p{Han}a-z0-9]+`)
)

// FindingFingerprint 从三个必选维度生成确定性 SHA-256 漏洞指纹：
//  1. 归一化同义漏洞族 / CWE；
//  2. 归一化资产锚点（升序去重 asset_ids 或 URL host）；
//  3. 归一化受影响端点路径与查询参数名。
//
// 任一维度缺失或无法无歧义提取时返回 ""，避免宽泛漏洞被误去重。
func FindingFingerprint(in RecordFindingInput) string {
	vulnClass := canonicalVulnFamily(in.VulnClass)
	if vulnClass == "" {
		return ""
	}
	corpus := strings.Join([]string{in.Name, in.Summary, in.Evidence}, "\n")
	assetKey := canonicalFindingAssetKey(in.AssetIDs, corpus)
	if assetKey == "" {
		return ""
	}
	endpointKey := canonicalFindingEndpointKey(corpus)
	if endpointKey == "" {
		return ""
	}
	if rk := strings.TrimSpace(in.RouteKey); rk != "" {
		endpointKey += "|route:" + rk
	}
	h := sha256.Sum256([]byte(vulnClass + "\x00" + assetKey + "\x00" + endpointKey))
	return "fp:" + hex.EncodeToString(h[:16])
}

func canonicalVulnFamily(s string) string {
	raw := strings.ToLower(strings.TrimSpace(s))
	if raw == "" {
		return ""
	}
	if cves := extractFindingCVEs(raw); len(cves) > 0 {
		return "cve:" + strings.Join(cves, ",")
	}
	if m := fpCWERe.FindString(raw); m != "" {
		return strings.ToLower(m)
	}
	tok := strings.Trim(fpNonAlnumRe.ReplaceAllString(raw, "_"), "_")
	if tok == "" {
		return ""
	}
	switch {
	case tok == "sqli" || strings.Contains(tok, "sql_inject") || strings.Contains(tok, "sql注入"):
		return "sqli"
	case tok == "xss" || strings.Contains(tok, "cross_site_script") || strings.Contains(tok, "跨站脚本"):
		return "xss"
	case tok == "ssrf" || strings.Contains(tok, "server_side_request_forgery") || strings.Contains(tok, "服务端请求伪造"):
		return "ssrf"
	case tok == "xxe" || strings.Contains(tok, "xml_external_entity") || strings.Contains(tok, "xml外部实体"):
		return "xxe"
	case tok == "ssti" || strings.Contains(tok, "template_inject") || strings.Contains(tok, "模板注入"):
		return "ssti"
	case tok == "csrf" || strings.Contains(tok, "cross_site_request_forgery") || strings.Contains(tok, "跨站请求伪造"):
		return "csrf"
	case tok == "idor" || tok == "bola" || strings.Contains(tok, "insecure_direct_object") || strings.Contains(tok, "越权"):
		return "idor"
	case tok == "lfi" || strings.Contains(tok, "path_traversal") || strings.Contains(tok, "directory_traversal") || strings.Contains(tok, "目录穿越") || strings.Contains(tok, "任意文件读取"):
		return "path_traversal"
	case tok == "rce" || strings.Contains(tok, "command_inject") || strings.Contains(tok, "code_execution") || strings.Contains(tok, "命令注入") || strings.Contains(tok, "远程代码执行") || strings.Contains(tok, "命令执行"):
		return "rce"
	case strings.Contains(tok, "open_redirect") || strings.Contains(tok, "url_redirect") || strings.Contains(tok, "任意重定向"):
		return "open_redirect"
	case strings.Contains(tok, "file_upload") || strings.Contains(tok, "任意文件上传") || strings.Contains(tok, "文件上传"):
		return "arbitrary_file_upload"
	default:
		return tok
	}
}

func canonicalFindingAssetKey(assetIDs []int64, corpus string) string {
	if len(assetIDs) > 0 {
		seen := make(map[int64]struct{}, len(assetIDs))
		ids := make([]int64, 0, len(assetIDs))
		for _, id := range assetIDs {
			if id > 0 {
				if _, ok := seen[id]; !ok {
					seen[id] = struct{}{}
					ids = append(ids, id)
				}
			}
		}
		if len(ids) > 0 {
			slices.Sort(ids)
			parts := make([]string, len(ids))
			for i, id := range ids {
				parts[i] = strconv.FormatInt(id, 10)
			}
			return "ids:" + strings.Join(parts, ",")
		}
	}
	for _, raw := range fpURLRe.FindAllString(corpus, 4) {
		raw = strings.TrimRight(raw, ".,;:!?)")
		u, err := url.Parse(raw)
		if err != nil || strings.TrimSpace(u.Host) == "" {
			continue
		}
		return "host:" + strings.ToLower(strings.TrimSuffix(u.Host, "."))
	}
	return ""
}

func canonicalFindingEndpointKey(corpus string) string {
	var pathSig string
	var paramNames []string

	for _, raw := range fpURLRe.FindAllString(corpus, 4) {
		raw = strings.TrimRight(raw, ".,;:!?)")
		u, err := url.Parse(raw)
		if err != nil {
			continue
		}
		p := normalizeEndpointPath(u.Path)
		if p != "" {
			pathSig = p
			paramNames = append(paramNames, sortedQueryParamNames(u.RawQuery)...)
			break
		}
	}
	if pathSig == "" {
		if m := fpMethodPathRe.FindStringSubmatch(corpus); len(m) == 2 {
			pathSig, paramNames = splitPathAndQuery(m[1])
		}
	}
	if pathSig == "" {
		for _, m := range fpBarePathRe.FindAllStringSubmatch(corpus, 8) {
			if len(m) != 2 {
				continue
			}
			candidate := strings.TrimRight(m[1], ".,;:!?)")
			if len(candidate) <= 1 || strings.HasPrefix(candidate, "//") {
				continue
			}
			pathSig, paramNames = splitPathAndQuery(candidate)
			if pathSig != "" {
				break
			}
		}
	}
	for _, m := range fpParamRe.FindAllStringSubmatch(corpus, 4) {
		if len(m) == 2 {
			if name := strings.ToLower(strings.TrimSpace(m[1])); name != "" {
				paramNames = append(paramNames, name)
			}
		}
	}
	paramNames = dedupSortedStrings(paramNames)
	if pathSig == "" && len(paramNames) == 0 {
		return ""
	}
	if len(paramNames) == 0 {
		return "path:" + pathSig
	}
	return "path:" + pathSig + "|params:" + strings.Join(paramNames, ",")
}

func splitPathAndQuery(raw string) (string, []string) {
	raw = strings.TrimRight(strings.TrimSpace(raw), ".,;:!?)")
	pathPart, queryPart, _ := strings.Cut(raw, "?")
	return normalizeEndpointPath(pathPart), sortedQueryParamNames(queryPart)
}

func normalizeEndpointPath(p string) string {
	p = strings.TrimSpace(p)
	if p == "" || p == "/" {
		return ""
	}
	p = strings.ToLower(p)
	for strings.Contains(p, "//") {
		p = strings.ReplaceAll(p, "//", "/")
	}
	p = strings.TrimRight(p, "/")
	if p == "" {
		return ""
	}
	return p
}

func sortedQueryParamNames(rawQuery string) []string {
	if strings.TrimSpace(rawQuery) == "" {
		return nil
	}
	var names []string
	for pair := range strings.SplitSeq(rawQuery, "&") {
		if pair == "" {
			continue
		}
		k, _, _ := strings.Cut(pair, "=")
		if k = strings.ToLower(strings.TrimSpace(k)); k != "" {
			names = append(names, k)
		}
	}
	return dedupSortedStrings(names)
}

func dedupSortedStrings(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if _, ok := seen[s]; !ok {
			seen[s] = struct{}{}
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}

func IsDismissedFindingStatus(status string) bool {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "false_positive", "ignored", "duplicate":
		return true
	default:
		return false
	}
}

// FindingsSharingAssets 查询其他未删除任务中锚定到相同资产的漏洞节点（用于跨任务去重池）。
// 仅按具备网络/实体标识的资产跨任务关联；纯名称逻辑 app 资产（无 domain/ip/url/bundle_id）
// 不作为跨任务去重桥接，避免不同宿主机上同名逻辑资产误抑制彼此的独立漏洞。
func (s *ExplorationStore) FindingsSharingAssets(assetIDs []int64, excludeTask int64, limit int) ([]*Node, error) {
	if len(assetIDs) == 0 {
		return nil, nil
	}
	if limit <= 0 {
		limit = 50
	}
	concreteIDs := make([]int64, 0, len(assetIDs))
	if rows, err := s.db.Query(
		`SELECT id FROM assets
		 WHERE id = ANY($1::bigint[])
		   AND NOT (
		     type = 'app'
		     AND COALESCE(domain, '') = ''
		     AND COALESCE(ip, '') = ''
		     AND COALESCE(url, '') = ''
		     AND COALESCE(bundle_id, '') = ''
		   )`,
		assetIDs,
	); err == nil {
		for rows.Next() {
			var id int64
			if err := rows.Scan(&id); err == nil {
				concreteIDs = append(concreteIDs, id)
			}
		}
		rows.Close()
	} else {
		concreteIDs = assetIDs
	}
	if len(concreteIDs) == 0 {
		return nil, nil
	}
	ors := make([]string, 0, len(concreteIDs))
	args := []any{excludeTask}
	for _, id := range concreteIDs {
		args = append(args, "["+itoa(id)+"]")
		ors = append(ors, "f.asset_ids @> $"+itoa(int64(len(args)))+"::jsonb")
	}
	args = append(args, limit)
	q := `SELECT ` + prefixedNodeCols + `, f.id, f.task_id
	      FROM findings f
	      JOIN exploration_nodes n ON n.id = f.node_id
	      LEFT JOIN tasks t ON t.id = f.task_id
	      WHERE COALESCE(f.task_id, 0) <> $1
	        AND (f.task_id IS NULL OR t.deleted_at IS NULL)
	        AND (` + strings.Join(ors, " OR ") + `)
	      ORDER BY f.id DESC LIMIT $` + itoa(int64(len(args)))
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Node
	for rows.Next() {
		var n Node
		var payload []byte
		var findingID int64
		var taskID *int64
		if err := rows.Scan(&n.ID, &n.Kind, &payload, &n.Priority, &n.State, &n.Origin, &n.Owner,
			&n.BlockedReason, &n.DeleteReason, &n.CreatedAt, &findingID, &taskID); err != nil {
			return nil, err
		}
		n.Payload = payload
		n.FindingID = findingID
		if taskID != nil {
			n.SourceTaskID = *taskID
		}
		n.Inherited = true
		out = append(out, &n)
	}
	return out, rows.Err()
}

type FindingDedupMeta struct {
	AssetIDs []int64
	RouteKey string
	Status   string
}

func (s *ExplorationStore) FindingDedupMetadata(findingIDs []int64) (map[int64]FindingDedupMeta, error) {
	out := make(map[int64]FindingDedupMeta, len(findingIDs))
	if len(findingIDs) == 0 {
		return out, nil
	}
	placeholders := make([]string, 0, len(findingIDs))
	args := make([]any, 0, len(findingIDs))
	seen := make(map[int64]struct{}, len(findingIDs))
	for _, id := range findingIDs {
		if id <= 0 {
			continue
		}
		if _, ok := seen[id]; ok {
			continue
		}
		seen[id] = struct{}{}
		args = append(args, id)
		placeholders = append(placeholders, "$"+itoa(int64(len(args))))
	}
	if len(args) == 0 {
		return out, nil
	}
	rows, err := s.db.Query(
		`SELECT id, COALESCE(asset_ids, '[]'::jsonb), COALESCE(route_key, ''), COALESCE(status, 'pending') FROM findings WHERE id IN (`+strings.Join(placeholders, ",")+`)`,
		args...,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		var rawAssets []byte
		var routeKey, status string
		if err := rows.Scan(&id, &rawAssets, &routeKey, &status); err != nil {
			return nil, err
		}
		var aids []int64
		_ = json.Unmarshal(rawAssets, &aids)
		out[id] = FindingDedupMeta{AssetIDs: aids, RouteKey: routeKey, Status: status}
	}
	return out, rows.Err()
}
