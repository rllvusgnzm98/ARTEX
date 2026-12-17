package server

import (
	"encoding/json"
	"fmt"
	"net"
	"regexp"
	"sort"
	"strings"

	"github.com/Autumn-27/artex/db"
)

type hostEnrichEvidence struct {
	explicitOS         string
	explicitDeviceType string
	explicitRole       string
	explicitADDomain   string
	explicitCtrlMethod string
	explicitPrivilege  string
	technologies       []string
	techSet            map[string]bool
	texts              []string
	facts              []topoFactRef
	factIDs            map[int64]bool
	findingBlobs       []string
	sessionKinds       []string
	sessionNotes       []string
	crownJewel         bool
	crownJewelNote     string
	healthFlag         string
	healthNote         string
	nicIPs             []string
	nicSet             map[string]bool
}

func newHostEnrichEvidence() *hostEnrichEvidence {
	return &hostEnrichEvidence{
		techSet: map[string]bool{},
		factIDs: map[int64]bool{},
		nicSet:  map[string]bool{},
	}
}

func (e *hostEnrichEvidence) addTech(v string) {
	v = strings.TrimSpace(v)
	if v == "" || e.techSet[v] {
		return
	}
	e.techSet[v] = true
	e.technologies = append(e.technologies, v)
}

func (e *hostEnrichEvidence) addText(v string) {
	v = strings.TrimSpace(v)
	if v != "" {
		e.texts = append(e.texts, v)
	}
}

func (e *hostEnrichEvidence) addNIC(ip string) {
	ip = strings.TrimSpace(ip)
	if ip == "" || !validTopoIPv4(ip) || e.nicSet[ip] {
		return
	}
	e.nicSet[ip] = true
	e.nicIPs = append(e.nicIPs, ip)
}

func (e *hostEnrichEvidence) addFact(ref topoFactRef) {
	if ref.ID > 0 && e.factIDs[ref.ID] {
		return
	}
	if ref.ID > 0 {
		e.factIDs[ref.ID] = true
	}
	e.facts = append(e.facts, ref)
}

func ensureEvidence(m map[string]*hostEnrichEvidence, ip string) *hostEnrichEvidence {
	ev := m[ip]
	if ev == nil {
		ev = newHostEnrichEvidence()
		m[ip] = ev
	}
	return ev
}

func parseExtraStringSlice(v any) []string {
	switch tv := v.(type) {
	case []string:
		return tv
	case []any:
		out := make([]string, 0, len(tv))
		for _, item := range tv {
			if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
				out = append(out, strings.TrimSpace(s))
			}
		}
		return out
	case string:
		if strings.TrimSpace(tv) != "" {
			return []string{strings.TrimSpace(tv)}
		}
	}
	return nil
}

func extraString(extra map[string]any, keys ...string) string {
	for _, k := range keys {
		if v, ok := extra[k]; ok {
			if s, ok := v.(string); ok && strings.TrimSpace(s) != "" {
				return strings.TrimSpace(s)
			}
		}
	}
	return ""
}

func ingestAssetMetadata(evMap map[string]*hostEnrichEvidence, assetIP map[int64]string, nodes map[string]*topoNode, a *db.Asset) {
	if a == nil {
		return
	}
	ip := strings.TrimSpace(a.IP)
	if ip == "" {
		return
	}
	ev := ensureEvidence(evMap, ip)
	for _, tech := range a.Technologies {
		ev.addTech(tech)
	}
	if a.PageTitle != "" {
		ev.addText(a.PageTitle)
	}
	if a.BundleID != "" {
		ev.addText("bundle_id:" + a.BundleID)
	}
	if a.AppName != "" {
		ev.addText(a.AppName)
	}
	if a.Category != "" {
		ev.addText(a.Category)
	}
	if a.CrownJewel {
		ev.crownJewel = true
		if ev.crownJewelNote == "" && a.CrownJewelNote != "" {
			ev.crownJewelNote = strings.TrimSpace(a.CrownJewelNote)
		}
	}
	if len(a.Extra) > 0 {
		if v := extraString(a.Extra, "os"); v != "" && ev.explicitOS == "" {
			ev.explicitOS = v
		}
		if v := extraString(a.Extra, "device_type"); v != "" && ev.explicitDeviceType == "" {
			ev.explicitDeviceType = strings.ToLower(v)
		}
		if v := extraString(a.Extra, "role"); v != "" && ev.explicitRole == "" {
			ev.explicitRole = strings.ToLower(v)
		}
		if v := extraString(a.Extra, "ad_domain"); v != "" && ev.explicitADDomain == "" {
			ev.explicitADDomain = strings.ToLower(v)
		}
		if v := extraString(a.Extra, "hostname"); v != "" {
			if n := nodes[ip]; n != nil && n.Hostname == "" {
				n.Hostname = v
			}
		}
		for _, nic := range parseExtraStringSlice(a.Extra["nic_ips"]) {
			if nic != ip && validTopoIPv4(nic) {
				ev.addNIC(nic)
			}
		}
	}
	_ = assetIP
}

type expNodePayload struct {
	Summary     string  `json:"summary"`
	Detail      string  `json:"detail"`
	Category    string  `json:"category"`
	Observation string  `json:"observation"`
	RouteKey    string  `json:"route_key"`
	Target      string  `json:"target"`
	AssetIDs    []int64 `json:"asset_ids"`
}

func ingestExplorationNodes(
	evMap map[string]*hostEnrichEvidence,
	nodes map[string]*topoNode,
	assetIP map[int64]string,
	expNodes []*db.Node,
	callbackHost string,
) {
	if len(expNodes) == 0 {
		return
	}
	var goalSummaries []string
	goalTargets := map[string]string{} // lower ip/domain/keyword -> goal summary

	for _, en := range expNodes {
		if en == nil {
			continue
		}
		var pl expNodePayload
		if len(en.Payload) > 0 {
			_ = json.Unmarshal(en.Payload, &pl)
		}
		summary := strings.TrimSpace(pl.Summary)
		detail := strings.TrimSpace(pl.Detail)
		blob := strings.TrimSpace(summary + " " + detail)

		if en.Kind == db.KindGoal {
			if summary != "" {
				goalSummaries = append(goalSummaries, summary)
				for _, ip := range extractTopoIPv4s(summary+" "+detail, callbackHost) {
					goalTargets[ip] = summary
				}
				lower := strings.ToLower(summary + " " + detail)
				if strings.Contains(lower, "域控") || strings.Contains(lower, "domain controller") || strings.Contains(lower, "ntds") || strings.Contains(lower, "krbtgt") {
					goalTargets["__dc__"] = summary
				}
			}
			continue
		}

		// Map anchors + payload asset_ids + route_key + text IPs to host IP(s).
		matched := map[string]bool{}
		for _, aid := range en.Anchors {
			if ip := assetIP[aid]; ip != "" {
				matched[ip] = true
			}
		}
		for _, aid := range pl.AssetIDs {
			if ip := assetIP[aid]; ip != "" {
				matched[ip] = true
			}
		}
		if len(matched) == 0 {
			for _, candidate := range []string{pl.RouteKey, pl.Target} {
				if rh := extractHostFromRouteKey(candidate); rh != "" && validTopoIPv4(rh) {
					matched[rh] = true
				}
			}
		}
		if len(matched) == 0 && summary != "" {
			if ips := extractTopoIPv4s(summary, callbackHost); len(ips) == 1 {
				matched[ips[0]] = true
			}
		}
		if len(matched) == 0 {
			continue
		}

		isConfirmedFact := en.Kind == db.KindFact && en.State == "confirmed"
		isBlockedScope := (pl.Category == "scope_limit" && en.State == "confirmed") ||
			(en.State == "blocked" && (en.Kind == db.KindFact || en.Kind == db.KindIntent))

		lowerBlob := strings.ToLower(blob)
		isFirewallBlocked := strings.Contains(lowerBlob, "防火墙") ||
			strings.Contains(lowerBlob, "firewall") ||
			strings.Contains(lowerBlob, "拦截") ||
			strings.Contains(lowerBlob, "阻断") ||
			strings.Contains(lowerBlob, "withheld") ||
			strings.Contains(lowerBlob, "unavailable")
		isOffline := strings.Contains(lowerBlob, "关机") ||
			strings.Contains(lowerBlob, "离线") ||
			strings.Contains(lowerBlob, "offline") ||
			strings.Contains(lowerBlob, "powered off") ||
			strings.Contains(lowerBlob, "wake-on-lan") ||
			strings.Contains(lowerBlob, "wol")

		for ip := range matched {
			ev := ensureEvidence(evMap, ip)
			if isConfirmedFact {
				if summary != "" {
					ev.addFact(topoFactRef{
						ID:       en.ID,
						Summary:  summary,
						Category: pl.Category,
						State:    en.State,
					})
				}
				ev.addText(blob)
				// Extract explicit NIC hints mentioning this IP and sibling private IPv4s.
				if hasDualNICCue(blob) && !hasCrossHostVerb(blob) {
					for _, other := range extractTopoIPv4s(blob, callbackHost) {
						if other != ip && isPrivateOrLabIPv4(other) && segmentOf(other, "") != segmentOf(ip, "") {
							ev.addNIC(other)
						}
					}
				}
			}
			if isBlockedScope {
				note := summary
				if len([]rune(note)) > 80 {
					note = string([]rune(note)[:80]) + "…"
				}
				if isOffline && ev.healthFlag == "" {
					ev.healthFlag = "offline"
					ev.healthNote = note
				} else if isFirewallBlocked && ev.healthFlag == "" {
					ev.healthFlag = "blocked"
					ev.healthNote = note
				}
			}
		}
	}

	// Mark goal targets & Crown Jewels.
	for ip, ev := range evMap {
		if summary, ok := goalTargets[ip]; ok {
			ev.crownJewel = true
			if ev.crownJewelNote == "" {
				ev.crownJewelNote = summary
			}
		}
		if n := nodes[ip]; n != nil && n.Hostname != "" {
			lh := strings.ToLower(n.Hostname)
			for _, gs := range goalSummaries {
				if strings.Contains(strings.ToLower(gs), lh) {
					ev.crownJewel = true
					if ev.crownJewelNote == "" {
						ev.crownJewelNote = gs
					}
					break
				}
			}
		}
	}
	if dcGoal, ok := goalTargets["__dc__"]; ok {
		for ip, ev := range evMap {
			joined := strings.ToLower(strings.Join(ev.texts, " "))
			hn := ""
			if n := nodes[ip]; n != nil {
				hn = strings.ToLower(n.Hostname)
			}
			if strings.Contains(joined, "域控") || strings.Contains(joined, "domain controller") || strings.Contains(hn, "dc") || strings.Contains(hn, "owa") {
				ev.crownJewel = true
				if ev.crownJewelNote == "" {
					ev.crownJewelNote = dcGoal
				}
			}
		}
	}
}

func isPrivateOrLabIPv4(ipStr string) bool {
	ip := net.ParseIP(strings.TrimSpace(ipStr))
	if ip == nil {
		return false
	}
	v4 := ip.To4()
	if v4 == nil {
		return false
	}
	if v4.IsPrivate() {
		return true
	}
	// RFC 5737 / RFC 6598 / lab subnets
	if v4[0] == 100 && v4[1] >= 64 && v4[1] <= 127 {
		return true
	}
	return false
}

func hasDualNICCue(text string) bool {
	lower := strings.ToLower(text)
	for _, kw := range []string{
		"双网卡", "多网卡", "dual-homed", "dual nic", "dual-nic", "multi-nic",
		"第二张网卡", "内网网卡", "ens33", "ens38", "enp0s", "eth0", "eth1",
		"ip addr", "ifconfig", "ipconfig", "网卡接口",
	} {
		if strings.Contains(lower, kw) {
			return true
		}
	}
	return false
}

func hasCrossHostVerb(text string) bool {
	lower := strings.ToLower(text)
	for _, kw := range []string{
		"扫描", "横向", "代理到", "转发到", "跳转至", "跳转到", "攻击", "探测",
		"连接到", "从 ", "-> ", "-->", "lateral", "pivot to",
	} {
		if strings.Contains(lower, kw) {
			return true
		}
	}
	return false
}

var genericHostnames = map[string]bool{
	"localhost": true, "fixture": true, "target": true, "server": true, "app": true,
	"web": true, "db": true, "host": true, "router": true, "gateway": true,
}

func isNonGenericHostname(h string) bool {
	h = strings.ToLower(strings.TrimSpace(h))
	if h == "" || len(h) < 3 || net.ParseIP(h) != nil {
		return false
	}
	short := h
	if dot := strings.IndexByte(h, '.'); dot > 0 {
		short = h[:dot]
	}
	return !genericHostnames[h] && !genericHostnames[short]
}

// mergeMultiNICHosts merges high-confidence same-host secondary NIC IPs into one primary topoNode
// before multi-hop edges are constructed, so cross-subnet pivot hosts show unified multi-NIC cards.
func mergeMultiNICHosts(
	nodes map[string]*topoNode,
	evMap map[string]*hostEnrichEvidence,
	assetIP map[int64]string,
	sessionHost map[int64]string,
	cSegs map[string]string,
) map[string]string {
	parent := map[string]string{}
	var find func(string) string
	find = func(x string) string {
		if p, ok := parent[x]; !ok {
			parent[x] = x
			return x
		} else if p != x {
			parent[x] = find(p)
		}
		return parent[x]
	}
	unite := func(a, b string) {
		if a == "" || b == "" || a == b {
			return
		}
		if nodes[a] == nil || nodes[b] == nil {
			return
		}
		ra, rb := find(a), find(b)
		if ra != rb {
			parent[rb] = ra
		}
	}

	// 1. Explicit nic_ips from Extra or high-confidence dual-NIC facts (only if secondary IP exists as a node too).
	for ip, ev := range evMap {
		if nodes[ip] == nil {
			continue
		}
		for _, nic := range ev.nicIPs {
			if nodes[nic] != nil {
				unite(ip, nic)
			}
		}
	}

	// 2. Identical non-generic hostname across different /24 segments.
	byHost := map[string][]string{}
	for ip, n := range nodes {
		if isNonGenericHostname(n.Hostname) {
			key := strings.ToLower(strings.TrimSpace(n.Hostname))
			byHost[key] = append(byHost[key], ip)
		}
	}
	for _, ips := range byHost {
		if len(ips) < 2 {
			continue
		}
		sort.Strings(ips)
		for i := 1; i < len(ips); i++ {
			if segmentOf(ips[i], cSegs[ips[i]]) != segmentOf(ips[0], cSegs[ips[0]]) {
				unite(ips[0], ips[i])
			}
		}
	}

	// Group members by Union-Find root.
	groups := map[string][]string{}
	for ip := range nodes {
		r := find(ip)
		groups[r] = append(groups[r], ip)
	}

	ipAlias := map[string]string{} // every IP -> canonical primary IP
	for _, members := range groups {
		if len(members) <= 1 {
			if len(members) == 1 {
				ipAlias[members[0]] = members[0]
			}
			continue
		}
		sort.Slice(members, func(i, j int) bool {
			ni, nj := nodes[members[i]], nodes[members[j]]
			// Prefer host with alive sessions, then more findings/services, then lexicographically smaller IP.
			if (ni.AliveSessions > 0) != (nj.AliveSessions > 0) {
				return ni.AliveSessions > nj.AliveSessions
			}
			if ni.HasSession != nj.HasSession {
				return ni.HasSession
			}
			if len(ni.Services) != len(nj.Services) {
				return len(ni.Services) > len(nj.Services)
			}
			return ni.IP < nj.IP
		})
		primaryIP := members[0]
		primary := nodes[primaryIP]
		pev := ensureEvidence(evMap, primaryIP)
		primary.IsBridge = true
		for _, secIP := range members[1:] {
			sec := nodes[secIP]
			if sec == nil {
				continue
			}
			ipAlias[secIP] = primaryIP
			pev.addNIC(secIP)
			if primary.Hostname == "" && sec.Hostname != "" {
				primary.Hostname = sec.Hostname
			}
			for _, svc := range sec.Services {
				p, _ := svc["port"].(int)
				sName, _ := svc["service"].(string)
				appendUniqueTopoService(primary, p, sName)
			}
			if sec.HasSession {
				primary.HasSession = true
			}
			primary.AliveSessions += sec.AliveSessions
			primary.Sessions = append(primary.Sessions, sec.Sessions...)
			for _, f := range sec.Findings {
				primary.Findings = append(primary.Findings, f)
				primary.FindingsCount++
				if strings.EqualFold(f.Severity, db.SeverityCritical) {
					primary.CriticalCount++
				}
			}
			for _, c := range sec.Credentials {
				primary.Credentials = append(primary.Credentials, c)
				primary.CredentialsCount++
			}
			primary.Routes = append(primary.Routes, sec.Routes...)

			if sev := evMap[secIP]; sev != nil {
				for _, t := range sev.technologies {
					pev.addTech(t)
				}
				for _, tx := range sev.texts {
					pev.addText(tx)
				}
				for _, fr := range sev.facts {
					pev.addFact(fr)
				}
				for _, fb := range sev.findingBlobs {
					pev.findingBlobs = append(pev.findingBlobs, fb)
				}
				for _, nic := range sev.nicIPs {
					if nic != primaryIP {
						pev.addNIC(nic)
					}
				}
				if sev.crownJewel {
					pev.crownJewel = true
					if pev.crownJewelNote == "" {
						pev.crownJewelNote = sev.crownJewelNote
					}
				}
				if pev.explicitOS == "" && sev.explicitOS != "" {
					pev.explicitOS = sev.explicitOS
				}
				if pev.explicitDeviceType == "" && sev.explicitDeviceType != "" {
					pev.explicitDeviceType = sev.explicitDeviceType
				}
				if pev.explicitADDomain == "" && sev.explicitADDomain != "" {
					pev.explicitADDomain = sev.explicitADDomain
				}
			}
			delete(nodes, secIP)
		}
		ipAlias[primaryIP] = primaryIP
	}

	// Remap assetIP & sessionHost to canonical primary IP.
	for aid, ip := range assetIP {
		if mapped := ipAlias[ip]; mapped != "" {
			assetIP[aid] = mapped
		}
	}
	for sid, ip := range sessionHost {
		if mapped := ipAlias[ip]; mapped != "" {
			sessionHost[sid] = mapped
		}
	}
	return ipAlias
}

var (
	reWinServer = regexp.MustCompile(`(?i)windows\s+server\s*(2008(?:\s*r2)?|2012(?:\s*r2)?|2016|2019|2022|2025)?`)
	reWinClient = regexp.MustCompile(`(?i)windows\s*(11|10|8\.1|8|7|xp)\b`)
	reWinShort  = regexp.MustCompile(`(?i)\bwin(11|10|7|2012|2016|2019|2022)\b`)
	reUbuntu    = regexp.MustCompile(`(?i)ubuntu(?:\s+linux)?(?:\s*[/:\s]?\s*(\d{2}\.\d{2}(?:\.\d+)?))?`)
	reCentOS    = regexp.MustCompile(`(?i)centos(?:\s+linux)?(?:\s*[/:\s]?\s*(\d+(?:\.\d+)?))?`)
	reDebian    = regexp.MustCompile(`(?i)debian(?:\s+gnu/linux)?(?:\s*[/:\s]?\s*(\d+(?:\.\d+)?))?`)
	reAndroid   = regexp.MustCompile(`(?i)android(?:\s*[/:\s]?\s*(\d+(?:\.\d+)?))?`)
	reIOS       = regexp.MustCompile(`(?i)\bios\s+(\d+(?:\.\d+)?)\b`)
	reADDomain  = regexp.MustCompile(`(?i)(?:domain|域|ad)[:：\s]+([a-z0-9-]+(?:\.[a-z0-9-]+)+)`)
)

func parseOSString(raw string) (family, version string) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", ""
	}
	lower := strings.ToLower(raw)
	if m := reWinServer.FindStringSubmatch(raw); len(m) > 0 {
		ver := "Windows Server"
		if strings.TrimSpace(m[1]) != "" {
			ver = "Windows Server " + strings.ToUpper(strings.TrimSpace(m[1]))
		}
		return "windows", ver
	}
	if m := reWinClient.FindStringSubmatch(raw); len(m) > 0 {
		return "windows", "Windows " + strings.ToUpper(strings.TrimSpace(m[1]))
	}
	if m := reWinShort.FindStringSubmatch(raw); len(m) > 0 {
		tag := strings.ToUpper(strings.TrimSpace(m[1]))
		if len(tag) == 4 {
			return "windows", "Windows Server " + tag
		}
		return "windows", "Windows " + tag
	}
	if strings.Contains(lower, "windows") || strings.Contains(lower, "win32") || strings.Contains(lower, "winrm") {
		return "windows", "Windows"
	}
	if m := reUbuntu.FindStringSubmatch(raw); len(m) > 0 {
		if m[1] != "" {
			return "ubuntu", "Ubuntu " + m[1]
		}
		return "ubuntu", "Ubuntu"
	}
	if m := reCentOS.FindStringSubmatch(raw); len(m) > 0 {
		if m[1] != "" {
			return "centos", "CentOS " + m[1]
		}
		return "centos", "CentOS"
	}
	if m := reDebian.FindStringSubmatch(raw); len(m) > 0 {
		if m[1] != "" {
			return "debian", "Debian " + m[1]
		}
		return "debian", "Debian"
	}
	if strings.Contains(lower, "alpine") {
		return "alpine", "Alpine Linux"
	}
	if strings.Contains(lower, "kali") {
		return "kali", "Kali Linux"
	}
	if strings.Contains(lower, "red hat") || strings.Contains(lower, "rhel") || strings.Contains(lower, "rocky") || strings.Contains(lower, "almalinux") {
		return "redhat", "RHEL / Enterprise Linux"
	}
	if strings.Contains(lower, "openwrt") {
		return "network_os", "OpenWrt"
	}
	if strings.Contains(lower, "routeros") || strings.Contains(lower, "mikrotik") {
		return "network_os", "RouterOS"
	}
	if strings.Contains(lower, "cisco ios") || strings.Contains(lower, "fortios") || strings.Contains(lower, "pfsense") || strings.Contains(lower, "vrp") {
		return "network_os", "网络设备 OS"
	}
	if m := reAndroid.FindStringSubmatch(raw); len(m) > 0 {
		if m[1] != "" {
			return "android", "Android " + m[1]
		}
		return "android", "Android"
	}
	if m := reIOS.FindStringSubmatch(raw); len(m) > 0 {
		return "ios", "iOS " + m[1]
	}
	if strings.Contains(lower, "macos") || strings.Contains(lower, "darwin") || strings.Contains(lower, "mac os x") {
		return "macos", "macOS"
	}
	if strings.Contains(lower, "freebsd") {
		return "freebsd", "FreeBSD"
	}
	if strings.Contains(lower, "linux") || strings.Contains(lower, "gnu/linux") {
		return "linux", "Linux"
	}
	return "", ""
}

func inferOS(n *topoNode, ev *hostEnrichEvidence) (family, version string) {
	if ev != nil && ev.explicitOS != "" {
		if fam, ver := parseOSString(ev.explicitOS); fam != "" {
			return fam, ver
		}
		return "unknown", ev.explicitOS
	}
	var corpus []string
	if ev != nil {
		corpus = append(corpus, ev.texts...)
		corpus = append(corpus, ev.findingBlobs...)
		corpus = append(corpus, ev.technologies...)
		corpus = append(corpus, ev.sessionNotes...)
	}
	if n != nil {
		corpus = append(corpus, n.Hostname, n.ControlSummary)
	}
	joined := strings.Join(corpus, "\n")
	if fam, ver := parseOSString(joined); fam != "" {
		return fam, ver
	}
	// Heuristic fallback from sessions & ports.
	if n != nil {
		hasPort := func(p int) bool {
			for _, s := range n.Services {
				if sp, _ := s["port"].(int); sp == p {
					return true
				}
			}
			return false
		}
		for _, s := range n.Sessions {
			k := strings.ToLower(s.Kind)
			if k == "winrm" || strings.Contains(strings.ToLower(s.Lang), "aspx") {
				return "windows", "Windows"
			}
			if k == "ssh" {
				return "linux", "Linux"
			}
		}
		if hasPort(135) || hasPort(445) || hasPort(3389) || hasPort(5985) || hasPort(1433) || hasPort(88) {
			return "windows", "Windows"
		}
		if hasPort(5555) {
			return "android", "Android"
		}
		if hasPort(22) || hasPort(6379) || hasPort(3306) || hasPort(5432) || hasPort(8000) {
			return "linux", "Linux"
		}
	}
	return "unknown", "未识别系统"
}

func normalizeDeviceType(v string) string {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "platform":
		return "platform"
	case "router", "firewall", "gateway", "gw":
		return "router"
	case "dc", "domain_controller":
		return "dc"
	case "server", "db", "web", "app":
		return "server"
	case "container", "docker":
		return "container"
	case "pc", "workstation", "desktop", "laptop":
		return "pc"
	case "mobile", "phone", "android", "ios":
		return "mobile"
	case "iot", "camera", "printer", "nas", "embedded":
		return "iot"
	default:
		return ""
	}
}

func inferDeviceTypeAndRole(n *topoNode, ev *hostEnrichEvidence, osFamily, osVersion string) (devType, role string) {
	if n != nil && (n.IsCallback || n.ID == "platform") {
		return "platform", "攻击控制平台"
	}
	if ev != nil && ev.explicitDeviceType != "" {
		if norm := normalizeDeviceType(ev.explicitDeviceType); norm != "" {
			return norm, defaultDeviceRole(norm, ev.explicitRole, n)
		}
	}

	var corpus []string
	if ev != nil {
		corpus = append(corpus, ev.texts...)
		corpus = append(corpus, ev.findingBlobs...)
		corpus = append(corpus, ev.technologies...)
		corpus = append(corpus, ev.explicitRole)
	}
	if n != nil {
		corpus = append(corpus, n.Hostname, n.ControlSummary)
	}
	lower := strings.ToLower(strings.Join(corpus, " "))

	hasPort := func(p int) bool {
		if n == nil {
			return false
		}
		for _, s := range n.Services {
			if sp, _ := s["port"].(int); sp == p {
				return true
			}
		}
		return false
	}

	// Domain Controller
	if strings.Contains(lower, "域控") ||
		strings.Contains(lower, "domain controller") ||
		strings.Contains(lower, "ntds") ||
		strings.Contains(lower, "krbtgt") ||
		strings.Contains(lower, "dcsync") ||
		(hasPort(88) && (hasPort(389) || hasPort(636))) {
		return "dc", "域控制器 (DC)"
	}

	// Router / Gateway / Firewall
	if osFamily == "network_os" ||
		strings.Contains(lower, "路由器") ||
		strings.Contains(lower, "防火墙") ||
		strings.Contains(lower, "网关") ||
		strings.Contains(lower, "firewall") ||
		strings.Contains(lower, "router") ||
		strings.Contains(lower, "mikrotik") ||
		strings.Contains(lower, "openwrt") ||
		strings.Contains(lower, "pfsense") ||
		strings.Contains(lower, "fortigate") {
		return "router", "路由 / 防火墙网关"
	}

	// Mobile terminal
	if osFamily == "android" || osFamily == "ios" ||
		strings.Contains(lower, "bundle_id:") ||
		strings.Contains(lower, "手机") ||
		strings.Contains(lower, "移动端") ||
		hasPort(5555) {
		return "mobile", "移动终端"
	}

	// IoT / Printer / Camera / Embedded
	if hasPort(554) || hasPort(9100) || hasPort(502) || hasPort(1883) ||
		strings.Contains(lower, "摄像头") || strings.Contains(lower, "camera") ||
		strings.Contains(lower, "打印机") || strings.Contains(lower, "printer") ||
		strings.Contains(lower, "iot") || strings.Contains(lower, "nas") || strings.Contains(lower, "hikvision") {
		return "iot", "IoT / 专用终端"
	}

	// Container (note: Docker host != container itself)
	isDockerHost := strings.Contains(lower, "docker host") || strings.Contains(lower, "docker 宿主机") || strings.Contains(lower, "docker宿主")
	if !isDockerHost && (osFamily == "alpine" ||
		strings.Contains(lower, "docker 容器") ||
		strings.Contains(lower, "docker container") ||
		strings.Contains(lower, ".dockerenv") ||
		strings.Contains(lower, "kubernetes pod")) {
		return "container", "容器节点"
	}

	// PC / Workstation
	hnUpper := ""
	if n != nil {
		hnUpper = strings.ToUpper(n.Hostname)
	}
	if strings.HasPrefix(osVersion, "Windows 10") ||
		strings.HasPrefix(osVersion, "Windows 11") ||
		strings.HasPrefix(osVersion, "Windows 7") ||
		osFamily == "macos" ||
		strings.HasPrefix(hnUpper, "DESKTOP-") ||
		strings.HasPrefix(hnUpper, "LAPTOP-") ||
		strings.Contains(lower, "工作站") ||
		strings.Contains(lower, "workstation") ||
		strings.Contains(lower, "桌面终端") ||
		strings.Contains(lower, "个人电脑") {
		return "pc", "PC / 工作站"
	}

	// Server
	hasServerPort := hasPort(22) || hasPort(80) || hasPort(443) || hasPort(1433) ||
		hasPort(3306) || hasPort(5432) || hasPort(6379) || hasPort(8000) ||
		hasPort(8080) || hasPort(8443) || hasPort(9200) || hasPort(27017)
	if strings.HasPrefix(osVersion, "Windows Server") || hasServerPort ||
		osFamily == "ubuntu" || osFamily == "centos" || osFamily == "debian" ||
		osFamily == "redhat" || osFamily == "linux" || osFamily == "freebsd" ||
		isDockerHost || (n != nil && n.IsBridge) {
		return "server", inferServerSubRole(n, lower, hasPort)
	}

	return "unknown", "未知终端"
}

func defaultDeviceRole(devType, explicitRole string, n *topoNode) string {
	switch explicitRole {
	case "gateway":
		return "边界网关"
	case "domain_controller":
		return "域控制器 (DC)"
	case "pivot":
		return "内网跳板机"
	case "db_server":
		return "数据库服务器"
	case "workstation":
		return "PC / 工作站"
	}
	switch devType {
	case "router":
		return "路由 / 网关"
	case "dc":
		return "域控制器 (DC)"
	case "container":
		return "容器节点"
	case "pc":
		return "PC / 工作站"
	case "mobile":
		return "移动终端"
	case "iot":
		return "IoT / 专用终端"
	case "server":
		if n != nil && n.IsBridge {
			return "双网卡跳板服务器"
		}
		return "服务器"
	default:
		return "未知终端"
	}
}

func inferServerSubRole(n *topoNode, lower string, hasPort func(int) bool) string {
	if n != nil && n.IsBridge {
		return "跳板服务器"
	}
	if hasPort(1433) || hasPort(3306) || hasPort(5432) || hasPort(6379) || hasPort(27017) || strings.Contains(lower, "mssql") || strings.Contains(lower, "mysql") {
		return "数据库 / 中间件服务器"
	}
	if hasPort(80) || hasPort(443) || hasPort(8000) || hasPort(8080) {
		return "Web / 应用服务器"
	}
	return "服务器"
}

func inferControlMethod(n *topoNode, ev *hostEnrichEvidence, findings []*db.DBFinding) string {
	if n == nil {
		return ""
	}
	if ev != nil && ev.explicitCtrlMethod != "" {
		return ev.explicitCtrlMethod
	}
	if n.IsCallback || n.ControlStatus == "platform" {
		return "C2 / 代理调度中心"
	}

	// Alive session(s) take highest priority.
	if n.AliveSessions > 0 {
		var blobParts []string
		if ev != nil {
			blobParts = append(blobParts, ev.sessionNotes...)
			blobParts = append(blobParts, ev.findingBlobs...)
		}
		blob := strings.ToLower(strings.Join(blobParts, " "))
		for _, s := range n.Sessions {
			if s.Status != db.SessionAlive {
				continue
			}
			k := strings.ToLower(s.Kind)
			switch {
			case k == "ssh":
				if strings.Contains(blob, "公钥") || strings.Contains(blob, "ssh_key") || strings.Contains(blob, "authorized_keys") {
					return "SSH 公钥认证"
				}
				if strings.Contains(blob, "复用") {
					return "SSH 密钥复用"
				}
				return "SSH 交互会话"
			case k == "winrm":
				return "WinRM 远程会话"
			case k == "msf_bind":
				return "MSF Bind 会话"
			case strings.HasPrefix(k, "http"):
				lang := strings.ToUpper(strings.TrimSuffix(strings.TrimPrefix(s.Lang, "http_"), "cmd"))
				if lang == "" || lang == "AUTO" {
					lang = "Web"
				}
				return lang + " Webshell"
			}
		}
	}

	// Compromise findings.
	if n.ControlStatus == "controlled_rce" {
		var findingIDs = map[int64]bool{}
		for _, nf := range n.Findings {
			findingIDs[nf.ID] = true
		}
		var blobParts []string
		for _, f := range findings {
			if f != nil && findingIDs[f.ID] {
				blobParts = append(blobParts, f.Name, f.VulnClass, f.Summary)
			}
		}
		blob := strings.ToLower(strings.Join(blobParts, " "))
		switch {
		case strings.Contains(blob, "ntds") || strings.Contains(blob, "dcsync") || strings.Contains(blob, "全域沦陷"):
			return "NTDS / DCSync 域控沦陷"
		case strings.Contains(blob, "xp_cmdshell"):
			return "MSSQL xp_cmdshell"
		case strings.Contains(blob, "winrm"):
			return "WinRM 远程执行"
		case strings.Contains(blob, "psexec") || strings.Contains(blob, "wmi"):
			return "SMB / WMI 横向控制"
		case strings.Contains(blob, "redis") && (strings.Contains(blob, "公钥") || strings.Contains(blob, "ssh") || strings.Contains(blob, "rce")):
			return "Redis 未授权写公钥"
		case strings.Contains(blob, "webshell"):
			return "Webshell 植入执行"
		case strings.Contains(blob, "laravel") && strings.Contains(blob, "rce"):
			return "Laravel RCE"
		case strings.Contains(blob, "ssh"):
			return "SSH 凭据突破"
		}
		if len(n.Findings) > 0 {
			name := strings.TrimSpace(n.Findings[0].Name)
			if len([]rune(name)) > 26 {
				name = string([]rune(name)[:26]) + "…"
			}
			return name
		}
	}

	// Verified credentials.
	if n.ControlStatus == "controlled_cred" {
		for _, c := range n.Credentials {
			if c.Verified {
				src := strings.ToLower(c.Source)
				switch {
				case strings.Contains(src, "ssh") || strings.Contains(c.CredType, "ssh"):
					return "已验证 SSH 凭据"
				case strings.Contains(src, "mssql"):
					return "已验证 MSSQL 凭据"
				case c.Domain != "":
					return fmt.Sprintf("已验证域凭据 (%s)", c.Domain)
				default:
					return "已验证凭据"
				}
			}
		}
		return "已验证凭据"
	}

	if n.ControlStatus == "unreachable" || (ev != nil && ev.healthFlag == "blocked") {
		return "探测受阻 / 防火墙拦截"
	}
	if ev != nil && ev.healthFlag == "offline" {
		return "离线 / 待唤醒"
	}
	return "未控制 · 资产发现"
}

func inferADDomainAndRole(n *topoNode, ev *hostEnrichEvidence, osFamily string) (domain, adRole string) {
	if ev != nil && ev.explicitADDomain != "" {
		domain = ev.explicitADDomain
	}
	if domain == "" && n != nil {
		for _, c := range n.Credentials {
			if d := strings.TrimSpace(c.Domain); d != "" && strings.Contains(d, ".") {
				domain = strings.ToLower(d)
				break
			}
		}
	}
	if domain == "" && n != nil && n.Hostname != "" && strings.Contains(n.Hostname, ".") {
		parts := strings.SplitN(strings.ToLower(strings.TrimSpace(n.Hostname)), ".", 2)
		if len(parts) == 2 && !strings.HasSuffix(parts[1], ".local") && parts[1] != "arpa" {
			domain = parts[1]
		}
	}
	if domain == "" && ev != nil {
		joined := strings.Join(append(ev.texts, ev.findingBlobs...), " ")
		if m := reADDomain.FindStringSubmatch(joined); len(m) > 1 {
			domain = strings.ToLower(strings.TrimSpace(m[1]))
		}
	}
	if domain != "" && n != nil {
		if n.DeviceType == "dc" {
			adRole = "dc"
		} else if osFamily == "windows" {
			adRole = "member"
		}
	}
	return domain, adRole
}

func inferEdgeProtocol(kind, label string, toNode *topoNode) string {
	l := strings.ToLower(label)
	switch {
	case kind == "socks" || strings.Contains(l, "socks"):
		return "SOCKS5"
	case kind == "portfwd" || strings.Contains(l, "转发"):
		return "PORTFWD"
	case kind == "lateral":
		if toNode != nil {
			cm := strings.ToLower(toNode.ControlMethod)
			switch {
			case strings.Contains(cm, "mssql") || strings.Contains(cm, "xp_cmdshell"):
				return "MSSQL"
			case strings.Contains(cm, "ntds") || strings.Contains(cm, "dcsync"):
				return "AD / DCSync"
			case strings.Contains(cm, "smb") || strings.Contains(cm, "wmi"):
				return "SMB / WMI"
			case strings.Contains(cm, "winrm"):
				return "WinRM"
			case strings.Contains(cm, "ssh"):
				return "SSH"
			}
		}
		return "横向移动"
	case kind == "pivot":
		return "SOCKS5"
	case kind == "segment":
		return "同网段"
	default:
		if toNode != nil {
			for _, s := range toNode.Sessions {
				if s.Status == db.SessionAlive && s.Kind != "" {
					return strings.ToUpper(s.Kind)
				}
			}
		}
		return "直连"
	}
}

func inferSegmentRole(minHop int, isAD bool, anyBridge bool) string {
	if isAD {
		return "域内核心网段"
	}
	switch {
	case minHop <= 1:
		return "边界 / DMZ 网段"
	case minHop == 2 && anyBridge:
		return "内网跳板区"
	case minHop == 2:
		return "一级内网"
	case minHop == 3:
		return "二级业务内网"
	default:
		return fmt.Sprintf("纵深内网 (Hop %d+)", minHop)
	}
}
