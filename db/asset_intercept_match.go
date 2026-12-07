package db

import (
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"unicode"

	"golang.org/x/net/idna"
)

func CanonicalInterceptDomain(s string) string {
	d, _ := canonicalInterceptDomain(s)
	return d
}

func canonicalInterceptDomain(s string) (d string, mapped bool) {
	d = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(s)), ".")
	if d == "" {
		return "", false
	}
	if ascii, err := idna.Lookup.ToASCII(d); err == nil && ascii != "" {
		return ascii, true
	}
	return d, false
}

func ValidInterceptDomain(s string) (string, error) {
	for _, r := range strings.TrimSpace(s) {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return "", fmt.Errorf("包含空白或控制字符")
		}
	}
	d, mapped := canonicalInterceptDomain(s)
	if d == "" {
		return "", fmt.Errorf("域名不能为空")
	}
	if _, err := netip.ParseAddr(d); err == nil {
		return "", fmt.Errorf("不能填写 IP 地址（请使用 exact_ip 或 cidr）")
	}
	labels := strings.Split(d, ".")
	for _, l := range labels {
		if l == "" {
			return "", fmt.Errorf("包含空标签（前导点、连续点或多余末尾点）")
		}
	}
	if len(labels) < 2 {
		return "", fmt.Errorf("不能只填顶级域单标签（示例：example.com）")
	}
	if strings.Trim(labels[len(labels)-1], "0123456789") == "" {
		return "", fmt.Errorf("形如 IP 地址（请使用 exact_ip 或 cidr）")
	}
	if strings.ContainsAny(d, "*/:") {
		return "", fmt.Errorf("包含 URL 或通配符字符（*、/ 或 :）")
	}
	if !mapped {
		for _, r := range d {
			if r > unicode.MaxASCII {
				return "", fmt.Errorf("不是合法的国际化域名(IDN)")
			}
		}
		for _, l := range labels {
			if strings.HasPrefix(l, "xn--") {
				return "", fmt.Errorf("包含非法 punycode 标签：%s", l)
			}
		}
	}
	return d, nil
}

func DomainSuffixPattern(s string) string {
	return CanonicalInterceptDomain(domainSuffixDomain(s))
}

func ValidDomainSuffixPattern(s string) (string, error) {
	return ValidInterceptDomain(domainSuffixDomain(s))
}

func domainSuffixDomain(s string) string {
	d := strings.TrimSpace(s)
	if rest, ok := strings.CutPrefix(d, "*."); ok {
		return rest
	}
	return strings.TrimPrefix(d, ".")
}

func CanonicalInterceptIP(s string) (string, bool) {
	a, err := netip.ParseAddr(strings.TrimSpace(s))
	if err != nil {
		return "", false
	}
	return a.Unmap().WithZone("").String(), true
}

func AssetInterceptKindLabel(kind string) string {
	switch kind {
	case "exact_domain":
		return "域名(全等)"
	case "exact_ip":
		return "IP(全等)"
	case "exact_url":
		return "URL(全等)"
	case "domain_suffix":
		return "域名(后缀)"
	case "fuzzy_domain":
		return "域名(模糊)"
	case "fuzzy_ip":
		return "IP(模糊)"
	case "fuzzy_url":
		return "URL(模糊)"
	case "cidr":
		return "CIDR 网段"
	}
	return kind
}

func (r AssetInterceptRule) Reason() string {
	s := fmt.Sprintf("命中资产拦截规则 [%s: %s]", AssetInterceptKindLabel(r.Kind), r.Pattern)
	if note := strings.TrimSpace(r.Note); note != "" {
		s += "（" + note + "）"
	}
	return s
}

func matchOne(r AssetInterceptRule, domains, ips, urls []string) (string, bool) {
	p := strings.TrimSpace(r.Pattern)
	if p == "" {
		return "", false
	}
	switch r.Kind {
	case "exact_domain":
		want := CanonicalInterceptDomain(p)
		if want == "" {
			return "", false
		}
		for _, d := range domains {
			if CanonicalInterceptDomain(d) == want {
				return d, true
			}
		}
	case "exact_ip":
		want, ok := CanonicalInterceptIP(p)
		if !ok {
			return "", false
		}
		for _, ip := range ips {
			if got, ok := CanonicalInterceptIP(ip); ok && got == want {
				return ip, true
			}
		}
	case "exact_url":
		for _, u := range urls {
			if strings.TrimSpace(u) == p {
				return u, true
			}
		}
	case "domain_suffix":
		want := DomainSuffixPattern(p)
		if want == "" {
			return "", false
		}
		for _, d := range domains {
			if cd := CanonicalInterceptDomain(d); cd == want || strings.HasSuffix(cd, "."+want) {
				return d, true
			}
		}
	case "fuzzy_domain":
		lp := CanonicalInterceptDomain(p)
		if lp == "" {
			return "", false
		}
		for _, d := range domains {
			if cd := CanonicalInterceptDomain(d); cd != "" && strings.Contains(cd, lp) {
				return d, true
			}
		}
	case "fuzzy_ip":
		lp := strings.ToLower(p)
		if c, ok := CanonicalInterceptIP(p); ok {
			lp = c
		}
		for _, ip := range ips {
			raw := strings.ToLower(strings.TrimSpace(ip))
			if raw == "" {
				continue
			}
			if strings.Contains(raw, lp) {
				return ip, true
			}
			if c, ok := CanonicalInterceptIP(raw); ok && strings.Contains(c, lp) {
				return ip, true
			}
		}
	case "fuzzy_url":
		lp := strings.ToLower(p)
		for _, u := range urls {
			if u != "" && strings.Contains(strings.ToLower(u), lp) {
				return u, true
			}
		}
	case "cidr":
		_, ipnet, err := net.ParseCIDR(p)
		if err != nil {
			return "", false
		}
		for _, ip := range ips {
			if c, ok := CanonicalInterceptIP(ip); ok && ipnet.Contains(net.ParseIP(c)) {
				return ip, true
			}
		}
	}
	return "", false
}

func MatchAssetInterceptRules(rules []AssetInterceptRule, domains, ips, urls []string) (AssetInterceptRule, string, bool) {
	for _, r := range rules {
		if !r.Enabled {
			continue
		}
		if v, ok := matchOne(r, domains, ips, urls); ok {
			return r, v, true
		}
	}
	return AssetInterceptRule{}, "", false
}

func (a *Asset) interceptCandidates() (domains, ips, urls []string) {
	add := func(dst *[]string, s string) {
		if s = strings.TrimSpace(s); s != "" {
			*dst = append(*dst, s)
		}
	}
	add(&domains, a.Domain)
	add(&domains, a.RootDomain)
	for _, d := range a.BoundDomains {
		add(&domains, d)
	}
	add(&ips, a.IP)
	add(&urls, a.URL)
	if a.URL != "" {
		if u, err := url.Parse(a.URL); err == nil {
			if h := u.Hostname(); h != "" {
				if _, ok := CanonicalInterceptIP(h); ok {
					add(&ips, h)
				} else {
					add(&domains, h)
				}
			}
		}
	}
	return domains, ips, urls
}

func (a *Asset) InterceptLabel() string {
	var target string
	switch {
	case a.Domain != "":
		target = a.Domain
	case a.URL != "":
		target = a.URL
	case a.IP != "":
		target = a.IP
	default:
		target = fmt.Sprintf("#%d", a.ID)
	}
	return fmt.Sprintf("资产#%d[%s] %s", a.ID, a.Type, target)
}

func hasEnabledRule(rules []AssetInterceptRule) bool {
	for _, r := range rules {
		if r.Enabled {
			return true
		}
	}
	return false
}

type AssetGateDecision struct {
	Allowed bool
	Reason  string
}

func EvaluateAssetGate(blockRules, allowRules []AssetInterceptRule, domains, ips, urls []string) AssetGateDecision {
	if rule, _, ok := MatchAssetInterceptRules(blockRules, domains, ips, urls); ok {
		return AssetGateDecision{Allowed: false, Reason: rule.Reason()}
	}
	if hasEnabledRule(allowRules) {
		if _, _, ok := MatchAssetInterceptRules(allowRules, domains, ips, urls); !ok {
			return AssetGateDecision{Allowed: false, Reason: "不在任务允许(白名单)范围内，不允许测试"}
		}
	}
	return AssetGateDecision{Allowed: true}
}

type AssetInterceptHit struct {
	Asset  *Asset
	Reason string
}

func (h AssetInterceptHit) Describe() string {
	return fmt.Sprintf("%s → %s", h.Asset.InterceptLabel(), h.Reason)
}

func (s *AssetStore) ListAssetInterceptRules() ([]AssetInterceptRule, error) {
	return s.db.ListAssetInterceptRules()
}

func (s *AssetStore) CheckAssetsIntercept(taskID int64, ids []int64) ([]AssetInterceptHit, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	blockRules, err := s.db.ListAssetInterceptRules()
	if err != nil {
		return nil, err
	}
	var allowRules []AssetInterceptRule
	if taskID > 0 {
		tb, ta, err := s.TaskInterceptRulesSplit(taskID)
		if err != nil {
			return nil, err
		}
		blockRules = append(blockRules, tb...)
		allowRules = ta
	}
	if len(blockRules) == 0 && !hasEnabledRule(allowRules) {
		return nil, nil
	}
	assets, err := s.GetByIDs(ids)
	if err != nil {
		return nil, err
	}
	var hits []AssetInterceptHit
	for _, a := range assets {
		domains, ips, urls := a.interceptCandidates()
		if a.Type == "app" && len(domains) == 0 && len(ips) == 0 && len(urls) == 0 && taskID > 0 && slices.Contains(a.TaskIDs, taskID) {
			continue
		}
		if d := EvaluateAssetGate(blockRules, allowRules, domains, ips, urls); !d.Allowed {
			hits = append(hits, AssetInterceptHit{Asset: a, Reason: d.Reason})
		}
	}
	return hits, nil
}
