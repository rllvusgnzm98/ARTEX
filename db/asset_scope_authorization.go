package db

import (
	"fmt"
	"net"
	"net/url"
	"slices"
	"strings"
)

// AssetScopeDecision describes why one intent-bound asset is/is not authorized
// to receive target-facing execution. Pending scope remains a queue: it may
// explain the rejection, but it does not authorize the asset by itself.
type AssetScopeDecision struct {
	AssetID  int64  `json:"asset_id"`
	Host     string `json:"host,omitempty"`
	Kind     string `json:"kind,omitempty"`
	Value    string `json:"value,omitempty"`
	Decision string `json:"decision"` // authorized | pending | excluded | invalid
	Pending  bool   `json:"pending,omitempty"`
	Reason   string `json:"reason,omitempty"`
}

func urlHost(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return ""
	}
	return stripHostPort(u.Host)
}

func assetScopeCandidate(taskID int64, a *Asset) TaskScope {
	if a == nil {
		return TaskScope{}
	}
	switch a.Type {
	case "root_domain", "subdomain":
		return autoScopeCandidate(taskID, a.Type, a.Domain, "", a.IP)
	case "ip":
		return autoScopeCandidate(taskID, "ip", "", "", a.IP)
	case "service", "endpoint":
		host := urlHost(a.URL)
		ip := a.IP
		if ip == "" && net.ParseIP(host) != nil {
			ip = host
		}
		return autoScopeCandidate(taskID, a.Type, a.Domain, a.URL, ip)
	default:
		host := a.Domain
		if host == "" {
			host = urlHost(a.URL)
		}
		if host == "" {
			host = a.IP
		}
		if net.ParseIP(host) != nil {
			return autoScopeCandidate(taskID, "ip", "", "", host)
		}
		if host != "" {
			return autoScopeCandidate(taskID, "subdomain", host, "", "")
		}
		return TaskScope{}
	}
}

func pendingKindValue(cand TaskScope, pendingKind, pendingVal string) (string, string) {
	if pendingKind != "" && pendingVal != "" {
		return pendingKind, pendingVal
	}
	switch cand.Kind {
	case "ip", "cidr":
		return "ip", strings.TrimSuffix(cand.Net, "/32")
	case "root_domain", "subdomain":
		return cand.Kind, cand.Domain
	default:
		return cand.Kind, cand.Net + cand.Domain + cand.Value
	}
}

// CheckAssetsAuthorized evaluates intent-bound assets against official
// task_scope plus the task's engagement policy. Pending scope is deliberately
// non-authoritative: auto profiles may promote it to task_scope here; approval
// profiles return it as pending and the caller must reject target execution.
// RouteBlockedAssets returns intent-bound assets whose only recorded routes are
// dead/recovery. Assets without route evidence are not blocked here.
func (s *AssetStore) RouteBlockedAssets(taskID int64, assetIDs []int64) ([]AssetScopeDecision, error) {
	if taskID <= 0 || len(assetIDs) == 0 {
		return nil, nil
	}
	assets, err := s.GetByIDs(assetIDs)
	if err != nil {
		return nil, err
	}
	var out []AssetScopeDecision
	for _, a := range assets {
		if a == nil {
			continue
		}
		hosts := []string{a.IP, a.Domain, urlHost(a.URL)}
		seen := map[string]bool{}
		blockedHost := ""
		for _, h := range hosts {
			h = strings.ToLower(strings.TrimSpace(h))
			if h == "" || seen[h] {
				continue
			}
			seen[h] = true
			if s.RouteHostBlocked(taskID, h) {
				blockedHost = h
				break
			}
		}
		if blockedHost != "" {
			out = append(out, AssetScopeDecision{AssetID: a.ID, Host: blockedHost, Decision: "blocked", Reason: "全部已记录链路 dead/recovery"})
		}
	}
	return out, nil
}

func (s *AssetStore) CheckAssetsAuthorized(taskID int64, assetIDs []int64) ([]AssetScopeDecision, error) {
	if taskID <= 0 || len(assetIDs) == 0 {
		return nil, nil
	}
	assets, err := s.GetByIDs(assetIDs)
	if err != nil {
		return nil, err
	}
	byID := make(map[int64]*Asset, len(assets))
	for _, a := range assets {
		if a != nil {
			byID[a.ID] = a
		}
	}
	existing, err := s.ListTaskScope(taskID)
	if err != nil {
		return nil, err
	}
	policy, err := s.db.TaskPolicy(taskID)
	if err != nil {
		return nil, err
	}
	scopeApproval, _, _ := s.db.TaskApprovalSettings(taskID)
	autoExpand := policy.ScopeExpansion == "auto" || (!scopeApproval && policy.ScopeExpansion != "forbid")
	out := make([]AssetScopeDecision, 0, len(assetIDs))
	companyScope := map[int64]bool{}
	hasAuthorizedScope := false
	for _, r := range existing {
		if r.Kind == "company" && r.CompanyID != nil {
			companyScope[*r.CompanyID] = true
		}
		if r.Kind != "" && !strings.HasPrefix(r.Kind, "exclude_") {
			hasAuthorizedScope = true
		}
	}
	for _, id := range assetIDs {
		a := byID[id]
		if a == nil {
			out = append(out, AssetScopeDecision{AssetID: id, Decision: "invalid", Reason: "资产不存在"})
			continue
		}
		if a.CompanyID != nil && companyScope[*a.CompanyID] {
			out = append(out, AssetScopeDecision{AssetID: id, Decision: "authorized", Kind: "company", Reason: "公司范围授权"})
			continue
		}
		if hasAuthorizedScope && a.Type == "app" && a.IP == "" && a.Domain == "" && a.URL == "" && slices.Contains(a.TaskIDs, taskID) {
			out = append(out, AssetScopeDecision{AssetID: id, Decision: "authorized", Kind: "app", Value: a.AppName, Reason: "任务内逻辑资产"})
			continue
		}
		cand := assetScopeCandidate(taskID, a)
		dec, pk, pv := evaluateAutoScope(existing, cand)
		kind, val := pendingKindValue(cand, pk, pv)
		host := val
		if host == "" {
			host = a.IP
		}
		if host == "" {
			host = a.Domain
		}
		if host == "" {
			host = urlHost(a.URL)
		}
		switch dec {
		case autoScopeAllow:
			out = append(out, AssetScopeDecision{AssetID: id, Host: host, Kind: kind, Value: val, Decision: "authorized"})
		case autoScopePending:
			if autoExpand {
				if err := s.upsertTaskScope(cand); err != nil {
					return nil, fmt.Errorf("auto scope expansion failed for asset %d: %w", id, err)
				}
				out = append(out, AssetScopeDecision{AssetID: id, Host: host, Kind: kind, Value: val, Decision: "authorized", Reason: "profile auto scope expansion"})
				continue
			}
			_, _ = s.UpsertPendingScope(taskID, kind, val)
			out = append(out, AssetScopeDecision{AssetID: id, Host: host, Kind: kind, Value: val, Decision: "pending", Pending: true, Reason: "等待 scope 批准"})
		default:
			out = append(out, AssetScopeDecision{AssetID: id, Host: host, Kind: kind, Value: val, Decision: "excluded", Reason: "命中排除/本地范围或无法归一"})
		}
	}
	return out, nil
}
