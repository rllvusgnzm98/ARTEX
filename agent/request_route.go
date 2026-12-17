package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/llm"
)

// ObservedRequestRoute represents one canonical route automatically extracted from a
// real tool invocation (without relying on model-supplied route strings).
type ObservedRequestRoute struct {
	Seq         int    `json:"seq"`
	ToolName    string `json:"tool_name"`
	Method      string `json:"method,omitempty"`
	RawURL      string `json:"raw_url,omitempty"`
	Authority   string `json:"authority,omitempty"`
	Path        string `json:"path,omitempty"`
	RouteKey    string `json:"route_key"`
	RouteLayer  string `json:"route_layer"`
	DstHost     string `json:"dst_host,omitempty"`
	DstPort     int    `json:"dst_port,omitempty"`
	Transport   string `json:"transport,omitempty"`
	OK          bool   `json:"ok"`
	ErrorText   string `json:"error_text,omitempty"`
	DirectionID int64  `json:"direction_id,omitempty"`
}

// RequestRouteTracker records unique observed routes within one ToolSet execution.
type RequestRouteTracker struct {
	mu      sync.Mutex
	nextSeq int
	order   []string
	byKey   map[string]ObservedRequestRoute
}

func newRequestRouteTracker() *RequestRouteTracker {
	return &RequestRouteTracker{
		byKey: make(map[string]ObservedRequestRoute),
	}
}

func requestRouteMapKey(routeKey, routeLayer string) string {
	return strings.TrimSpace(routeKey) + "\x00" + strings.ToLower(strings.TrimSpace(routeLayer))
}

func (rt *RequestRouteTracker) Record(r ObservedRequestRoute) ObservedRequestRoute {
	if rt == nil || strings.TrimSpace(r.RouteKey) == "" {
		return r
	}
	rt.mu.Lock()
	defer rt.mu.Unlock()
	k := requestRouteMapKey(r.RouteKey, r.RouteLayer)
	if existing, ok := rt.byKey[k]; ok {
		r.Seq = existing.Seq
		if r.DirectionID <= 0 {
			r.DirectionID = existing.DirectionID
		}
		if r.Authority == "" {
			r.Authority = existing.Authority
		}
		if r.Path == "" {
			r.Path = existing.Path
		}
		if r.RawURL == "" {
			r.RawURL = existing.RawURL
		}
		if r.Method == "" {
			r.Method = existing.Method
		}
		if r.DstHost == "" {
			r.DstHost = existing.DstHost
		}
		if r.DstPort == 0 {
			r.DstPort = existing.DstPort
		}
		if r.Transport == "" {
			r.Transport = existing.Transport
		}
		rt.byKey[k] = r
		return r
	}
	rt.nextSeq++
	r.Seq = rt.nextSeq
	if r.DirectionID <= 0 {
		r.DirectionID = int64(r.Seq)
	}
	rt.order = append(rt.order, k)
	rt.byKey[k] = r
	return r
}

func (rt *RequestRouteTracker) List() []ObservedRequestRoute {
	if rt == nil {
		return nil
	}
	rt.mu.Lock()
	defer rt.mu.Unlock()
	out := make([]ObservedRequestRoute, 0, len(rt.order))
	for _, k := range rt.order {
		if r, ok := rt.byKey[k]; ok {
			out = append(out, r)
		}
	}
	return out
}

func (rt *RequestRouteTracker) ByID(id int64) (ObservedRequestRoute, bool) {
	if rt == nil || id <= 0 {
		return ObservedRequestRoute{}, false
	}
	rt.mu.Lock()
	defer rt.mu.Unlock()
	for _, k := range rt.order {
		if r, ok := rt.byKey[k]; ok && r.DirectionID == id {
			return r, true
		}
	}
	return ObservedRequestRoute{}, false
}

var ignoredControlPlaneHosts = map[string]bool{
	"model-proxy":               true,
	"www.w3.org":                true,
	"w3.org":                    true,
	"schemas.openxmlformats.org": true,
	"schemas.xmlsoap.org":       true,
	"json-schema.org":           true,
}

func isIgnoredRouteHostPort(host string, port int) bool {
	h := strings.ToLower(strings.TrimSpace(strings.Trim(host, "[]")))
	if h == "" || strings.ContainsAny(h, "$ \t\n\r{}") {
		return true
	}
	if ignoredControlPlaneHosts[h] || strings.HasSuffix(h, ".w3.org") || strings.HasPrefix(h, "schemas.") {
		return true
	}
	if h == "127.0.0.1" || h == "localhost" || h == "::1" {
		switch port {
		case 8787, 3425, 5432:
			return true
		}
	}
	return false
}

func bracketIPv6(host string) string {
	h := strings.Trim(strings.TrimSpace(host), "[]")
	if strings.Contains(h, ":") {
		return "[" + h + "]"
	}
	return h
}

// NormalizeHTTPPath applies canonical cleaning and db.TemplatePath normalization.
func NormalizeHTTPPath(rawPath string) string {
	p := strings.TrimSpace(rawPath)
	if p == "" {
		return "/"
	}
	p = strings.ReplaceAll(p, "{{RESOURCE_ID}}", "{id}")
	p = strings.ReplaceAll(p, "%7B%7BRESOURCE_ID%7D%7D", "{id}")
	p = strings.ReplaceAll(p, "%7b%7bRESOURCE_ID%7d%7d", "{id}")
	p = strings.ReplaceAll(p, "{{MARKER}}", "{marker}")
	p = strings.ReplaceAll(p, "%7B%7BMARKER%7D%7D", "{marker}")
	p = strings.ReplaceAll(p, "%7b%7bMARKER%7d%7d", "{marker}")
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	segs := strings.Split(p, "/")
	for i, s := range segs {
		if s == "FUZZ" {
			segs[i] = "{fuzz}"
		}
	}
	p = strings.Join(segs, "/")
	cleaned := path.Clean(p)
	if !strings.HasPrefix(cleaned, "/") {
		cleaned = "/" + cleaned
	}
	if len(cleaned) > 1 {
		cleaned = strings.TrimRight(cleaned, "/")
	}
	return db.TemplatePath(cleaned)
}

// CanonicalHTTPRouteKey normalizes an HTTP(S) method + URL into "<METHOD> <authority><normalized_path>".
func CanonicalHTTPRouteKey(method, rawURL string) (routeKey, authority, normPath, dstHost string, dstPort int, transport string, ok bool) {
	rawURL = strings.TrimSpace(rawURL)
	if rawURL == "" || strings.Contains(rawURL, "$") {
		return "", "", "", "", 0, "", false
	}
	u, err := url.Parse(rawURL)
	if err != nil || u == nil {
		return "", "", "", "", 0, "", false
	}
	scheme := strings.ToLower(strings.TrimSpace(u.Scheme))
	if scheme != "http" && scheme != "https" {
		return "", "", "", "", 0, "", false
	}
	host := strings.ToLower(strings.TrimSpace(u.Hostname()))
	if host == "" {
		return "", "", "", "", 0, "", false
	}
	port := 0
	if p := strings.TrimSpace(u.Port()); p != "" {
		if n, err := strconv.Atoi(p); err == nil && n > 0 {
			port = n
		}
	}
	if port == 0 {
		if scheme == "https" {
			port = 443
		} else {
			port = 80
		}
	}
	if isIgnoredRouteHostPort(host, port) {
		return "", "", "", "", 0, "", false
	}
	authority = bracketIPv6(host)
	if (scheme == "http" && port != 80) || (scheme == "https" && port != 443) {
		authority += ":" + strconv.Itoa(port)
	}
	escapedPath := u.EscapedPath()
	if escapedPath == "" {
		escapedPath = u.Path
	}
	normPath = NormalizeHTTPPath(escapedPath)
	m := strings.ToUpper(strings.TrimSpace(method))
	if m == "" {
		m = "GET"
	}
	return m + " " + authority + normPath, authority, normPath, host, port, scheme, true
}

// CanonicalTransportRouteKey builds "<proto>://<host>:<port>" (or "<proto>://<host>" when port <= 0).
func CanonicalTransportRouteKey(proto, host string, port int) (routeKey, dstHost string, dstPort int, transport string, ok bool) {
	h := strings.ToLower(strings.TrimSpace(strings.Trim(host, "[]")))
	if !isValidRouteHost(h) {
		return "", "", 0, "", false
	}
	p := sanitizeRouteProto(proto, "tcp")
	if isIgnoredRouteHostPort(h, port) {
		return "", "", 0, "", false
	}
	if port > 0 {
		return fmt.Sprintf("%s://%s:%d", p, bracketIPv6(h), port), h, port, p, true
	}
	return fmt.Sprintf("%s://%s", p, bracketIPv6(h)), h, 0, p, true
}

// CanonicalHostRouteKey builds "host://<host>".
func CanonicalHostRouteKey(host string) (routeKey, dstHost string, ok bool) {
	h := strings.ToLower(strings.TrimSpace(strings.Trim(host, "[]")))
	if !isValidRouteHost(h) {
		return "", "", false
	}
	if ignoredControlPlaneHosts[h] || h == "model-proxy" {
		return "", "", false
	}
	return "host://" + h, h, true
}

// CanonicalSessionRouteKey builds "session://<kind>/<authority><normalized_path>" (or host/id fallback).
func CanonicalSessionRouteKey(kind, rawURL, host string, port int, sessionID int64) (routeKey, dstHost string, dstPort int, transport string, ok bool) {
	normKind := strings.ToLower(strings.TrimSpace(kind))
	if normKind == "" {
		normKind = "http"
	}
	if rk, authority, normPath, dh, dp, tr, hok := CanonicalHTTPRouteKey("GET", rawURL); hok && rk != "" {
		return "session://" + normKind + "/" + authority + normPath, dh, dp, tr, true
	}
	h := strings.ToLower(strings.TrimSpace(strings.Trim(host, "[]")))
	if h != "" && !strings.ContainsAny(h, "$ \t\n\r{}") && !isIgnoredRouteHostPort(h, port) {
		target := bracketIPv6(h)
		if port > 0 {
			target += ":" + strconv.Itoa(port)
		}
		return "session://" + normKind + "/" + target, h, port, normKind, true
	}
	if sessionID > 0 {
		if strings.TrimSpace(kind) == "" {
			return fmt.Sprintf("session://id/%d", sessionID), "", 0, normKind, true
		}
		return fmt.Sprintf("session://%s/id-%d", normKind, sessionID), "", 0, normKind, true
	}
	return "", "", 0, "", false
}

var skipLocalShellCommands = map[string]bool{
	"echo": true, "printf": true, "cat": true, "head": true, "tail": true,
	"grep": true, "egrep": true, "fgrep": true, "rg": true, "awk": true, "sed": true, "jq": true,
	"ls": true, "find": true, "mkdir": true, "rm": true, "cp": true, "mv": true, "touch": true,
	"chmod": true, "chown": true, "cd": true, "pwd": true, "export": true, "unset": true,
	"set": true, "true": true, "false": true, "sleep": true, "wc": true, "sort": true,
	"uniq": true, "cut": true, "tr": true, "base64": true, "xxd": true, "sha256sum": true,
	"md5sum": true, "git": true, "diff": true, "stat": true, "file": true, "test": true,
	"[": true, "[[": true, "tee": true, "xargs": true, "dirname": true, "basename": true,
}

var (
	durationOrSizeTokenPattern  = regexp.MustCompile(`(?i)^\d+(?:ns|us|ms|s|m|h|d|b|kb|mb|gb|k|g)$`)
	singleLabelDigitUnitPattern = regexp.MustCompile(`(?i)^\d+(?:ns|us|µs|ms|s|sec|secs|m|min|mins|h|hr|hrs|d|day|days|w|wk|wks|y|yr|yrs|b|k|kb|kib|mb|mib|g|gb|gib|t|tb|tib|p|pb|pib|bps|kbps|mbps|gbps)$`)
)

func isValidRouteHost(host string) bool {
	h := strings.TrimSpace(host)
	if strings.HasPrefix(h, "[") && strings.HasSuffix(h, "]") && len(h) >= 2 {
		h = h[1 : len(h)-1]
	}
	if h == "" || len(h) > 253 {
		return false
	}
	if strings.ContainsAny(h, "$ \t\n\r{}[]><&=,/\\;'\"()?!#@:") {
		if ip := net.ParseIP(h); ip != nil {
			return true
		}
		return false
	}
	if ip := net.ParseIP(h); ip != nil {
		return true
	}
	if durationOrSizeTokenPattern.MatchString(h) {
		return false
	}
	hasLetter := false
	labels := strings.Split(h, ".")
	if len(labels) == 1 && singleLabelDigitUnitPattern.MatchString(h) {
		return false
	}
	for _, lbl := range labels {
		if len(lbl) == 0 || len(lbl) > 63 {
			return false
		}
		for i := 0; i < len(lbl); i++ {
			c := lbl[i]
			isAlpha := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
			isDigit := c >= '0' && c <= '9'
			if isAlpha {
				hasLetter = true
			}
			if !isAlpha && !isDigit && c != '-' && c != '_' {
				return false
			}
			if (i == 0 || i == len(lbl)-1) && !isAlpha && !isDigit {
				return false
			}
		}
	}
	return hasLetter
}

func sanitizeRouteProto(raw, fallback string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		isValid := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '+' || c == '-'
		if isValid {
			b.WriteByte(c)
		} else if b.Len() > 0 {
			break
		}
	}
	if b.Len() > 0 {
		return b.String()
	}
	return fallback
}

func stripBenignRouteWarnings(resultText string) string {
	normalized := strings.ReplaceAll(resultText, "\r\n", "\n")
	lines := strings.Split(normalized, "\n")
	kept := make([]string, 0, len(lines))
	inPQWarn := false
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		lower := strings.ToLower(trimmed)
		if strings.Contains(lower, "warning: connection is not using a post-quantum key exchange algorithm") {
			inPQWarn = true
			continue
		}
		if inPQWarn {
			if trimmed == "" || strings.HasPrefix(trimmed, "**") {
				continue
			}
			if strings.Contains(lower, "store now, decrypt later") ||
				strings.Contains(lower, "openssh.com/pq.html") ||
				strings.Contains(lower, "server may need to be upgraded") {
				inPQWarn = false
				continue
			}
			inPQWarn = false
		}
		kept = append(kept, line)
	}
	return strings.TrimSpace(strings.Join(kept, "\n"))
}

func formatRouteErrorText(resultText string) string {
	return clipPlainRunes(stripBenignRouteWarnings(resultText), 240)
}

func routeHealthOK(routeLayer, resultText string, isErr bool) bool {
	lower := strings.ToLower(stripBenignRouteWarnings(resultText))
	for _, marker := range []string{
		"could not resolve host",
		"name or service not known",
		"temporary failure in name resolution",
		"connection refused",
		"failed to connect to",
		"connection timed out",
		"operation timed out",
		"i/o timeout",
		"no route to host",
		"network is unreachable",
		"connection reset by peer",
		"tls handshake",
		"remote error: tls:",
		"curl: (6)",
		"curl: (7)",
		"curl: (28)",
		"curl: (35)",
		"curl: (52)",
		"curl: (56)",
		"0 hosts up",
		"100% packet loss",
		"host seems down",
		"502 bad gateway",
		"503 service unavailable",
		"504 gateway timeout",
	} {
		if strings.Contains(lower, marker) {
			return false
		}
	}
	if isErr && strings.EqualFold(strings.TrimSpace(routeLayer), db.RouteLayerAccess) {
		if hasHTTPStatusCode(lower, "400", "401", "403", "404", "405", "409", "410", "422", "429") ||
			strings.Contains(lower, "http/1.") || strings.Contains(lower, "http/2") {
			return true
		}
	}
	return !isErr
}

// ExtractObservedRoutes inspects a tool execution's inputs and result and extracts canonical
// real-request route entries without relying on model-supplied route_key/route_layer fields.
func ExtractObservedRoutes(toolName string, input []byte, resultText string, isErr bool) []ObservedRequestRoute {
	var raw []ObservedRequestRoute
	switch toolName {
	case "WebFetch":
		var in struct {
			URL string `json:"url"`
		}
		if json.Unmarshal(input, &in) == nil {
			if r, ok := buildHTTPRoute(toolName, "GET", in.URL, resultText, isErr); ok {
				raw = append(raw, r)
			}
		}
	case "Bash":
		var in struct {
			Command string `json:"command"`
		}
		if json.Unmarshal(input, &in) == nil && strings.TrimSpace(in.Command) != "" {
			raw = extractBashObservedRoutes(in.Command, resultText, isErr)
		}
	case "dual_account_verify":
		var in struct {
			Target struct {
				Method string `json:"method"`
				URL    string `json:"url"`
			} `json:"target"`
			Plant struct {
				Method string `json:"method"`
				URL    string `json:"url"`
			} `json:"plant"`
			Cleanup struct {
				Method string `json:"method"`
				URL    string `json:"url"`
			} `json:"cleanup"`
		}
		if json.Unmarshal(input, &in) == nil {
			m, u := in.Target.Method, in.Target.URL
			if strings.TrimSpace(u) == "" {
				m, u = in.Plant.Method, in.Plant.URL
			}
			if strings.TrimSpace(u) == "" {
				m, u = in.Cleanup.Method, in.Cleanup.URL
			}
			if r, ok := buildHTTPRoute(toolName, m, u, resultText, isErr); ok {
				raw = append(raw, r)
			}
		}
	case "register_session", "session_recon", "session_exec", "session_read", "session_write":
		var in struct {
			URL       string          `json:"url"`
			Kind      string          `json:"kind"`
			Host      string          `json:"host"`
			Port      int             `json:"port"`
			SessionID json.RawMessage `json:"session_id"`
		}
		if json.Unmarshal(input, &in) == nil {
			sid := pid(in.SessionID)
			if rk, dh, dp, tr, ok := CanonicalSessionRouteKey(in.Kind, in.URL, in.Host, in.Port, sid); ok {
				okHealth := routeHealthOK(db.RouteLayerAccess, resultText, isErr)
				errText := ""
				if !okHealth {
					errText = formatRouteErrorText(resultText)
				}
				raw = append(raw, ObservedRequestRoute{
					ToolName:   toolName,
					RawURL:     strings.TrimSpace(in.URL),
					RouteKey:   rk,
					RouteLayer: db.RouteLayerAccess,
					DstHost:    dh,
					DstPort:    dp,
					Transport:  tr,
					OK:         okHealth,
					ErrorText:  errText,
				})
			}
		}
	case "tunnel_register":
		var in struct {
			ListenAddr string `json:"listen_addr"`
			TargetAddr string `json:"target_addr"`
			Kind       string `json:"kind"`
			Protocol   string `json:"protocol"`
		}
		if json.Unmarshal(input, &in) == nil {
			fallbackProto := "tcp"
			if strings.EqualFold(strings.TrimSpace(in.Kind), "socks") {
				fallbackProto = "socks"
			}
			proto := sanitizeRouteProto(in.Protocol, fallbackProto)
			addr := strings.TrimSpace(in.TargetAddr)
			if addr == "" {
				addr = strings.TrimSpace(in.ListenAddr)
			}
			host, port := splitHostPortLoose(addr, 0)
			if rk, dh, dp, tr, ok := CanonicalTransportRouteKey(proto, host, port); ok {
				okHealth := routeHealthOK(db.RouteLayerTransport, resultText, isErr)
				errText := ""
				if !okHealth {
					errText = formatRouteErrorText(resultText)
				}
				raw = append(raw, ObservedRequestRoute{
					ToolName:   toolName,
					RouteKey:   rk,
					RouteLayer: db.RouteLayerTransport,
					DstHost:    dh,
					DstPort:    dp,
					Transport:  tr,
					OK:         okHealth,
					ErrorText:  errText,
				})
			}
		}
	}

	if len(raw) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(raw))
	out := make([]ObservedRequestRoute, 0, len(raw))
	for _, r := range raw {
		k := requestRouteMapKey(r.RouteKey, r.RouteLayer)
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, r)
	}
	return out
}

func buildHTTPRoute(toolName, method, rawURL, resultText string, isErr bool) (ObservedRequestRoute, bool) {
	rk, auth, normPath, dh, dp, tr, ok := CanonicalHTTPRouteKey(method, rawURL)
	if !ok {
		return ObservedRequestRoute{}, false
	}
	m := strings.ToUpper(strings.TrimSpace(method))
	if m == "" {
		m = "GET"
	}
	okHealth := routeHealthOK(db.RouteLayerAccess, resultText, isErr)
	errText := ""
	if !okHealth {
		errText = formatRouteErrorText(resultText)
	}
	return ObservedRequestRoute{
		ToolName:   toolName,
		Method:     m,
		RawURL:     strings.TrimSpace(rawURL),
		Authority:  auth,
		Path:       normPath,
		RouteKey:   rk,
		RouteLayer: db.RouteLayerAccess,
		DstHost:    dh,
		DstPort:    dp,
		Transport:  tr,
		OK:         okHealth,
		ErrorText:  errText,
	}, true
}

func buildHostRoute(host, resultText string, isErr bool) (ObservedRequestRoute, bool) {
	rk, dh, ok := CanonicalHostRouteKey(host)
	if !ok {
		return ObservedRequestRoute{}, false
	}
	okHealth := routeHealthOK(db.RouteLayerHost, resultText, isErr)
	errText := ""
	if !okHealth {
		errText = formatRouteErrorText(resultText)
	}
	return ObservedRequestRoute{
		ToolName:   "Bash",
		RouteKey:   rk,
		RouteLayer: db.RouteLayerHost,
		DstHost:    dh,
		Transport:  "icmp",
		OK:         okHealth,
		ErrorText:  errText,
	}, true
}

func buildTransportRoute(proto, host string, port int, resultText string, isErr bool) (ObservedRequestRoute, bool) {
	rk, dh, dp, tr, ok := CanonicalTransportRouteKey(proto, host, port)
	if !ok {
		return ObservedRequestRoute{}, false
	}
	okHealth := routeHealthOK(db.RouteLayerTransport, resultText, isErr)
	errText := ""
	if !okHealth {
		errText = formatRouteErrorText(resultText)
	}
	return ObservedRequestRoute{
		ToolName:   "Bash",
		RouteKey:   rk,
		RouteLayer: db.RouteLayerTransport,
		DstHost:    dh,
		DstPort:    dp,
		Transport:  tr,
		OK:         okHealth,
		ErrorText:  errText,
	}, true
}

type heredocSpec struct {
	delim     string
	stripTabs bool
}

func isShellWordSep(c byte) bool {
	switch c {
	case ' ', '\t', '\r', '\n', ';', '|', '&', '>', '<', '(', ')':
		return true
	}
	return false
}

func parseHeredocDelim(line string, start int) (delim string, nextIdx int) {
	j := start
	for j < len(line) && (line[j] == ' ' || line[j] == '\t') {
		j++
	}
	if j >= len(line) || isShellWordSep(line[j]) {
		return "", start
	}
	if line[j] == '\'' || line[j] == '"' {
		q := line[j]
		j++
		var b strings.Builder
		for j < len(line) && line[j] != q {
			if q == '"' && line[j] == '\\' && j+1 < len(line) {
				j++
			}
			b.WriteByte(line[j])
			j++
		}
		if j < len(line) && line[j] == q {
			j++
		}
		return b.String(), j
	}
	var b strings.Builder
	for j < len(line) && !isShellWordSep(line[j]) {
		if line[j] == '\\' && j+1 < len(line) {
			j++
		}
		b.WriteByte(line[j])
		j++
	}
	return b.String(), j
}

func stripShellHeredocsAndComments(cmd string) string {
	normalized := strings.ReplaceAll(cmd, "\r\n", "\n")
	lines := strings.Split(normalized, "\n")
	out := make([]string, 0, len(lines))
	var quote byte
	escaped := false
	var pending []heredocSpec

	for _, line := range lines {
		if len(pending) > 0 {
			cand := line
			if pending[0].stripTabs {
				cand = strings.TrimLeft(cand, "\t")
			}
			if cand == pending[0].delim {
				pending = pending[1:]
			}
			continue
		}
		if quote == 0 && !escaped && strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}
		var lineBuf strings.Builder
		for i := 0; i < len(line); i++ {
			c := line[i]
			if escaped {
				lineBuf.WriteByte(c)
				escaped = false
				continue
			}
			if c == '\\' && quote != '\'' {
				lineBuf.WriteByte(c)
				escaped = true
				continue
			}
			if quote == 0 && (c == '\'' || c == '"') {
				quote = c
				lineBuf.WriteByte(c)
				continue
			}
			if quote != 0 {
				if c == quote {
					quote = 0
				}
				lineBuf.WriteByte(c)
				continue
			}
			if c == '<' && i+1 < len(line) && line[i+1] == '<' {
				if i+2 < len(line) && line[i+2] == '<' {
					lineBuf.WriteString("<<<")
					i += 2
					continue
				}
				j := i + 2
				stripTabs := false
				if j < len(line) && line[j] == '-' {
					stripTabs = true
					j++
				}
				if delim, nextIdx := parseHeredocDelim(line, j); delim != "" {
					pending = append(pending, heredocSpec{delim: delim, stripTabs: stripTabs})
					lineBuf.WriteByte(' ')
					i = nextIdx - 1
					continue
				}
			}
			lineBuf.WriteByte(c)
		}
		escaped = false
		out = append(out, lineBuf.String())
	}
	return strings.Join(out, "\n")
}

func isRedirFDBoundary(s string, idx int) bool {
	if idx == 0 {
		return true
	}
	switch s[idx-1] {
	case ' ', '\t', '\r', '\n', ';', '|', '&', '(', '{':
		return true
	}
	return false
}

func skipOneShellWord(s string, p int) int {
	for p < len(s) && (s[p] == ' ' || s[p] == '\t') {
		p++
	}
	var quote byte
	escaped := false
	for p < len(s) {
		c := s[p]
		if escaped {
			escaped = false
			p++
			continue
		}
		if c == '\\' && quote != '\'' {
			escaped = true
			p++
			continue
		}
		if quote == 0 && (c == '\'' || c == '"') {
			quote = c
			p++
			continue
		}
		if quote != 0 {
			if c == quote {
				quote = 0
			}
			p++
			continue
		}
		if isShellWordSep(c) {
			break
		}
		p++
	}
	return p
}

func stripShellRedirections(cmd string) string {
	var b strings.Builder
	var quote byte
	escaped := false
	for i := 0; i < len(cmd); i++ {
		c := cmd[i]
		if escaped {
			b.WriteByte(c)
			escaped = false
			continue
		}
		if c == '\\' && quote != '\'' {
			b.WriteByte(c)
			escaped = true
			continue
		}
		if quote == 0 && (c == '\'' || c == '"') {
			quote = c
			b.WriteByte(c)
			continue
		}
		if quote != 0 {
			if c == quote {
				quote = 0
			}
			b.WriteByte(c)
			continue
		}
		// Match optional fd prefix [0-9]+ followed by '>' or '<' at a token boundary.
		if c >= '0' && c <= '9' && isRedirFDBoundary(cmd, i) {
			k := i
			for k < len(cmd) && cmd[k] >= '0' && cmd[k] <= '9' {
				k++
			}
			if k < len(cmd) && (cmd[k] == '>' || cmd[k] == '<') {
				opEnd := k + 1
				if opEnd < len(cmd) {
					two := cmd[k : k+2]
					switch two {
					case "<<":
						if opEnd+1 < len(cmd) && cmd[opEnd+1] == '<' {
							opEnd += 2
						}
					case ">>", ">|", "<>", ">&", "<&":
						opEnd++
					}
				}
				p := skipOneShellWord(cmd, opEnd)
				b.WriteByte(' ')
				i = p - 1
				continue
			}
		}
		if c == '&' && i+1 < len(cmd) && cmd[i+1] == '>' {
			opEnd := i + 2
			if opEnd < len(cmd) && cmd[opEnd] == '>' {
				opEnd++
			}
			p := skipOneShellWord(cmd, opEnd)
			b.WriteByte(' ')
			i = p - 1
			continue
		}
		if c == '>' || c == '<' {
			opEnd := i + 1
			if opEnd < len(cmd) {
				two := cmd[i : i+2]
				switch two {
				case "<<":
					if opEnd+1 < len(cmd) && cmd[opEnd+1] == '<' {
						opEnd += 2
					}
				case ">>", ">|", "<>", ">&", "<&":
					opEnd++
				}
			}
			p := skipOneShellWord(cmd, opEnd)
			b.WriteByte(' ')
			i = p - 1
			continue
		}
		b.WriteByte(c)
	}
	return b.String()
}

func splitShellCommands(cmd string) []string {
	cmd = stripShellRedirections(stripShellHeredocsAndComments(cmd))
	var parts []string
	var cur strings.Builder
	var quote byte
	escaped := false
	flush := func() {
		s := strings.TrimSpace(cur.String())
		if s != "" {
			parts = append(parts, s)
		}
		cur.Reset()
	}
	for i := 0; i < len(cmd); i++ {
		c := cmd[i]
		if escaped {
			cur.WriteByte(c)
			escaped = false
			continue
		}
		if c == '\\' && quote != '\'' {
			cur.WriteByte(c)
			escaped = true
			continue
		}
		if quote == 0 && (c == '\'' || c == '"') {
			quote = c
			cur.WriteByte(c)
			continue
		}
		if quote != 0 {
			if c == quote {
				quote = 0
			}
			cur.WriteByte(c)
			continue
		}
		if c == ';' || c == '\n' {
			flush()
			continue
		}
		if c == '|' {
			if i+1 < len(cmd) && cmd[i+1] == '|' {
				i++
			}
			flush()
			continue
		}
		if c == '&' && i+1 < len(cmd) && cmd[i+1] == '&' {
			i++
			flush()
			continue
		}
		cur.WriteByte(c)
	}
	flush()
	return parts
}

func tokenizeShellWords(segment string) []string {
	var tokens []string
	var cur strings.Builder
	var quote byte
	inTok := false
	escaped := false
	flush := func() {
		if inTok {
			tokens = append(tokens, cur.String())
			cur.Reset()
			inTok = false
		}
	}
	for i := 0; i < len(segment); i++ {
		c := segment[i]
		if escaped {
			cur.WriteByte(c)
			inTok = true
			escaped = false
			continue
		}
		if c == '\\' && quote != '\'' {
			escaped = true
			inTok = true
			continue
		}
		if quote == 0 && (c == '\'' || c == '"') {
			quote = c
			inTok = true
			continue
		}
		if quote != 0 {
			if c == quote {
				quote = 0
			} else {
				cur.WriteByte(c)
			}
			continue
		}
		if c == ' ' || c == '\t' || c == '\r' || c == '\n' {
			flush()
			continue
		}
		cur.WriteByte(c)
		inTok = true
	}
	flush()
	return tokens
}

func isEnvAssignment(tok string) bool {
	eq := strings.IndexByte(tok, '=')
	if eq <= 0 {
		return false
	}
	name := tok[:eq]
	for i := 0; i < len(name); i++ {
		c := name[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_' || (i > 0 && c >= '0' && c <= '9')) {
			return false
		}
	}
	return true
}

func unwrapShellCommandTokens(tokens []string) []string {
	i := 0
	for i < len(tokens) {
		for i < len(tokens) && isEnvAssignment(tokens[i]) {
			i++
		}
		if i >= len(tokens) {
			return nil
		}
		base := filepath.Base(tokens[i])
		switch base {
		case "env", "command", "nohup":
			i++
			continue
		case "proxychains", "proxychains4", "proxychains-ng":
			i++
			for i < len(tokens) && strings.HasPrefix(tokens[i], "-") {
				if tokens[i] == "-f" && i+1 < len(tokens) {
					i += 2
				} else {
					i++
				}
			}
			continue
		case "sudo":
			i++
			for i < len(tokens) && strings.HasPrefix(tokens[i], "-") {
				if (tokens[i] == "-u" || tokens[i] == "-g") && i+1 < len(tokens) {
					i += 2
				} else {
					i++
				}
			}
			continue
		case "timeout":
			i++
			for i < len(tokens) && strings.HasPrefix(tokens[i], "-") {
				if (tokens[i] == "-s" || tokens[i] == "-k") && i+1 < len(tokens) {
					i += 2
				} else {
					i++
				}
			}
			if i < len(tokens) {
				i++ // duration arg
			}
			continue
		case "stdbuf":
			i++
			for i < len(tokens) && strings.HasPrefix(tokens[i], "-") {
				i++
			}
			continue
		}
		break
	}
	if i >= len(tokens) {
		return nil
	}
	return tokens[i:]
}

func extractBashObservedRoutes(command, resultText string, isErr bool) []ObservedRequestRoute {
	var out []ObservedRequestRoute
	for _, seg := range splitShellCommands(command) {
		tokens := unwrapShellCommandTokens(tokenizeShellWords(seg))
		if len(tokens) == 0 {
			continue
		}
		origBase := filepath.Base(tokens[0])
		cmdBase := strings.ToLower(origBase)
		if skipLocalShellCommands[cmdBase] {
			continue
		}
		if (cmdBase == "bash" || cmdBase == "sh" || cmdBase == "zsh") && len(tokens) >= 3 && tokens[1] == "-c" {
			out = append(out, extractBashObservedRoutes(tokens[2], resultText, isErr)...)
			continue
		}
		switch cmdBase {
		case "curl":
			out = append(out, extractCurlRoutes(tokens[1:], resultText, isErr)...)
		case "wget":
			out = append(out, extractWgetRoutes(tokens[1:], resultText, isErr)...)
		case "http", "https", "xh":
			out = append(out, extractHTTPieRoutes(cmdBase, tokens[1:], resultText, isErr)...)
		case "httpx", "ffuf", "gobuster", "feroxbuster", "dirsearch", "nuclei", "sqlmap", "nikto", "wfuzz", "katana", "dalfox":
			out = append(out, extractScannerHTTPRoutes(tokens[1:], resultText, isErr)...)
		case "python", "python3", "python2", "node", "ruby", "perl", "php", "go":
			out = append(out, extractScriptHTTPRoutes(seg, resultText, isErr)...)
		case "host":
			if origBase == "host" && (len(tokens) < 2 || (tokens[1] != "=" && !strings.HasPrefix(tokens[1], "="))) {
				out = append(out, extractHostLivenessRoutes(cmdBase, tokens[1:], resultText, isErr)...)
			}
		case "ping", "ping6", "fping", "arping", "dig", "nslookup":
			out = append(out, extractHostLivenessRoutes(cmdBase, tokens[1:], resultText, isErr)...)
		case "nmap":
			out = append(out, extractNmapRoutes(tokens[1:], resultText, isErr)...)
		case "nc", "ncat", "netcat", "telnet":
			out = append(out, extractNetcatRoutes(tokens[1:], resultText, isErr)...)
		case "ssh", "scp", "sftp":
			out = append(out, extractSSHRoutes(cmdBase, tokens[1:], resultText, isErr)...)
		case "smbclient", "smbmap", "crackmapexec", "nxc", "netexec", "evil-winrm", "openssl", "psql", "mysql", "redis-cli", "mongosh", "mongo", "ftp", "ldapsearch", "sqlcmd":
			out = append(out, extractServiceCLIRoutes(cmdBase, tokens[1:], resultText, isErr)...)
		default:
			if strings.HasPrefix(cmdBase, "impacket-") || strings.HasSuffix(cmdBase, "exec.py") || cmdBase == "secretsdump.py" || cmdBase == "mssqlclient.py" {
				out = append(out, extractImpacketRoutes(cmdBase, tokens[1:], resultText, isErr)...)
			}
		}
	}
	return out
}

func isHTTPURL(tok string) bool {
	low := strings.ToLower(tok)
	return strings.HasPrefix(low, "http://") || strings.HasPrefix(low, "https://")
}

var curlSkipArgFlags = map[string]bool{
	"-x": true, "--proxy": true, "--socks4": true, "--socks4a": true, "--socks5": true, "--socks5-hostname": true,
	"-e": true, "--referer": true, "--resolve": true, "--connect-to": true,
	"-o": true, "--output": true, "-w": true, "--write-out": true,
	"-H": true, "--header": true, "-A": true, "--user-agent": true,
	"-b": true, "--cookie": true, "-c": true, "--cookie-jar": true,
	"-u": true, "--user": true, "--cacert": true, "--cert": true, "--key": true,
	"-T": true, "--upload-file": true, "--interface": true, "--dns-servers": true,
	"--max-time": true, "-m": true, "--connect-timeout": true,
}

func extractCurlRoutes(args []string, resultText string, isErr bool) []ObservedRequestRoute {
	method := ""
	hasData := false
	forceGet := false
	var urls []string
	for i := 0; i < len(args); i++ {
		tok := args[i]
		if tok == "--" {
			for j := i + 1; j < len(args); j++ {
				if isHTTPURL(args[j]) {
					urls = append(urls, args[j])
				}
			}
			break
		}
		if tok == "-X" || tok == "--request" {
			if i+1 < len(args) {
				method = strings.ToUpper(strings.TrimSpace(args[i+1]))
				i++
			}
			continue
		}
		if strings.HasPrefix(tok, "--request=") {
			method = strings.ToUpper(strings.TrimSpace(strings.TrimPrefix(tok, "--request=")))
			continue
		}
		if strings.HasPrefix(tok, "-X") && len(tok) > 2 {
			method = strings.ToUpper(strings.TrimSpace(tok[2:]))
			continue
		}
		if tok == "--url" {
			if i+1 < len(args) && isHTTPURL(args[i+1]) {
				urls = append(urls, args[i+1])
				i++
			}
			continue
		}
		if strings.HasPrefix(tok, "--url=") {
			u := strings.TrimPrefix(tok, "--url=")
			if isHTTPURL(u) {
				urls = append(urls, u)
			}
			continue
		}
		if tok == "-I" || tok == "--head" {
			if method == "" {
				method = "HEAD"
			}
			continue
		}
		if tok == "-G" || tok == "--get" {
			forceGet = true
			continue
		}
		if tok == "-d" || tok == "--data" || tok == "--data-raw" || tok == "--data-binary" || tok == "--data-urlencode" || tok == "--data-ascii" || tok == "-F" || tok == "--form" || tok == "--json" {
			hasData = true
			if i+1 < len(args) {
				i++
			}
			continue
		}
		if strings.HasPrefix(tok, "-d") || strings.HasPrefix(tok, "--data") || strings.HasPrefix(tok, "--json=") || strings.HasPrefix(tok, "-F") || strings.HasPrefix(tok, "--form=") {
			hasData = true
			continue
		}
		if curlSkipArgFlags[tok] {
			if i+1 < len(args) {
				i++
			}
			continue
		}
		if strings.HasPrefix(tok, "-") {
			if !strings.HasPrefix(tok, "--") && strings.ContainsRune(tok[1:], 'I') {
				if method == "" {
					method = "HEAD"
				}
			}
			continue
		}
		if isHTTPURL(tok) {
			urls = append(urls, tok)
		}
	}
	if method == "" {
		if hasData && !forceGet {
			method = "POST"
		} else {
			method = "GET"
		}
	}
	var out []ObservedRequestRoute
	for _, u := range urls {
		if r, ok := buildHTTPRoute("Bash", method, u, resultText, isErr); ok {
			out = append(out, r)
		}
	}
	return out
}

func extractWgetRoutes(args []string, resultText string, isErr bool) []ObservedRequestRoute {
	method := "GET"
	var urls []string
	skipNext := map[string]bool{"-O": true, "-P": true, "-U": true, "--user-agent": true, "--header": true, "--referer": true, "--post-data": true, "--post-file": true, "-e": true, "--timeout": true, "-T": true}
	for i := 0; i < len(args); i++ {
		tok := args[i]
		if strings.HasPrefix(tok, "--method=") {
			method = strings.ToUpper(strings.TrimSpace(strings.TrimPrefix(tok, "--method=")))
			continue
		}
		if tok == "--method" && i+1 < len(args) {
			method = strings.ToUpper(strings.TrimSpace(args[i+1]))
			i++
			continue
		}
		if tok == "--post-data" || tok == "--post-file" {
			method = "POST"
			if i+1 < len(args) {
				i++
			}
			continue
		}
		if strings.HasPrefix(tok, "--post-data=") || strings.HasPrefix(tok, "--post-file=") {
			method = "POST"
			continue
		}
		if tok == "--spider" {
			method = "HEAD"
			continue
		}
		if skipNext[tok] {
			if i+1 < len(args) {
				i++
			}
			continue
		}
		if strings.HasPrefix(tok, "-") {
			continue
		}
		if isHTTPURL(tok) {
			urls = append(urls, tok)
		}
	}
	var out []ObservedRequestRoute
	for _, u := range urls {
		if r, ok := buildHTTPRoute("Bash", method, u, resultText, isErr); ok {
			out = append(out, r)
		}
	}
	return out
}

func extractHTTPieRoutes(cmdBase string, args []string, resultText string, isErr bool) []ObservedRequestRoute {
	method := ""
	var urls []string
	for _, tok := range args {
		if strings.HasPrefix(tok, "-") {
			continue
		}
		if method == "" && isHTTPMethodToken(tok) {
			method = strings.ToUpper(tok)
			continue
		}
		if isHTTPURL(tok) {
			urls = append(urls, tok)
		} else if !strings.ContainsAny(tok, "=:") && cmdBase == "https" {
			urls = append(urls, "https://"+tok)
		}
	}
	if method == "" {
		method = "GET"
	}
	var out []ObservedRequestRoute
	for _, u := range urls {
		if r, ok := buildHTTPRoute("Bash", method, u, resultText, isErr); ok {
			out = append(out, r)
		}
	}
	return out
}

func isHTTPMethodToken(s string) bool {
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS":
		return true
	}
	return false
}

func extractScannerHTTPRoutes(args []string, resultText string, isErr bool) []ObservedRequestRoute {
	method := "GET"
	var urls []string
	urlFlags := map[string]bool{"-u": true, "--url": true, "-t": true, "-target": true}
	skipNext := map[string]bool{"-x": true, "--proxy": true, "-p": true, "-H": true, "--header": true, "-w": true, "-o": true, "-d": true, "-l": true}
	for i := 0; i < len(args); i++ {
		tok := args[i]
		if (tok == "-X" || tok == "-m" || tok == "--method") && i+1 < len(args) {
			method = strings.ToUpper(strings.TrimSpace(args[i+1]))
			i++
			continue
		}
		if urlFlags[tok] {
			if i+1 < len(args) && isHTTPURL(args[i+1]) {
				urls = append(urls, args[i+1])
				i++
			}
			continue
		}
		if strings.HasPrefix(tok, "-u=") || strings.HasPrefix(tok, "--url=") {
			u := strings.SplitN(tok, "=", 2)[1]
			if isHTTPURL(u) {
				urls = append(urls, u)
			}
			continue
		}
		if skipNext[tok] {
			if i+1 < len(args) {
				i++
			}
			continue
		}
		if !strings.HasPrefix(tok, "-") && isHTTPURL(tok) {
			urls = append(urls, tok)
		}
	}
	var out []ObservedRequestRoute
	for _, u := range urls {
		if r, ok := buildHTTPRoute("Bash", method, u, resultText, isErr); ok {
			out = append(out, r)
		}
	}
	return out
}

var scriptURLPattern = regexp.MustCompile(`https?://[^\s'"` + "`" + `<>\\()\[\]{};,]+`)

func extractScriptHTTPRoutes(segment, resultText string, isErr bool) []ObservedRequestRoute {
	matches := scriptURLPattern.FindAllString(segment, -1)
	if len(matches) == 0 {
		return nil
	}
	lower := strings.ToLower(segment)
	method := "GET"
	switch {
	case strings.Contains(lower, ".post(") || strings.Contains(lower, `method="post"`) || strings.Contains(lower, `method='post'`):
		method = "POST"
	case strings.Contains(lower, ".put(") || strings.Contains(lower, `method="put"`) || strings.Contains(lower, `method='put'`):
		method = "PUT"
	case strings.Contains(lower, ".delete(") || strings.Contains(lower, `method="delete"`) || strings.Contains(lower, `method='delete'`):
		method = "DELETE"
	case strings.Contains(lower, ".patch(") || strings.Contains(lower, `method="patch"`) || strings.Contains(lower, `method='patch'`):
		method = "PATCH"
	case strings.Contains(lower, ".head(") || strings.Contains(lower, `method="head"`) || strings.Contains(lower, `method='head'`):
		method = "HEAD"
	}
	var out []ObservedRequestRoute
	for _, rawURL := range matches {
		u := strings.TrimRight(rawURL, ".,:;!?)")
		if r, ok := buildHTTPRoute("Bash", method, u, resultText, isErr); ok {
			out = append(out, r)
		}
	}
	return out
}

func extractHostLivenessRoutes(cmdBase string, args []string, resultText string, isErr bool) []ObservedRequestRoute {
	skipNext := map[string]bool{
		"-c": true, "-W": true, "-w": true, "-i": true, "-I": true,
		"-t": true, "-s": true, "-p": true,
		"-n": true, "-l": true, "-S": true, "-Q": true, "-m": true, "-a": true,
	}
	var out []ObservedRequestRoute
	for i := 0; i < len(args); i++ {
		tok := args[i]
		if strings.HasPrefix(tok, "@") && cmdBase == "dig" {
			continue
		}
		if skipNext[tok] {
			if i+1 < len(args) {
				i++
			}
			continue
		}
		if strings.HasPrefix(tok, "-") || strings.HasPrefix(tok, "+") {
			continue
		}
		if strings.ContainsAny(tok, "><&=") {
			continue
		}
		if cmdBase == "dig" || cmdBase == "host" || cmdBase == "nslookup" {
			upper := strings.ToUpper(tok)
			if upper == "A" || upper == "AAAA" || upper == "TXT" || upper == "MX" || upper == "NS" || upper == "CNAME" || upper == "ANY" || upper == "PTR" || upper == "SRV" {
				continue
			}
		}
		h := strings.TrimSuffix(strings.TrimSpace(tok), ".")
		if !isValidRouteHost(h) {
			continue
		}
		if r, ok := buildHostRoute(h, resultText, isErr); ok {
			out = append(out, r)
			break
		}
	}
	return out
}

func extractNmapRoutes(args []string, resultText string, isErr bool) []ObservedRequestRoute {
	isHostOnly := false
	port := 0
	var hosts []string
	skipNext := map[string]bool{
		"-oN": true, "-oX": true, "-oG": true, "-oA": true, "-iL": true, "-e": true,
		"--script": true, "--min-rate": true, "-T": true,
		"--host-timeout": true, "--script-timeout": true,
		"--max-rtt-timeout": true, "--min-rtt-timeout": true, "--initial-rtt-timeout": true,
		"--max-retries": true, "--scan-delay": true, "--max-scan-delay": true,
		"--min-hostgroup": true, "--max-hostgroup": true,
		"--min-parallelism": true, "--max-parallelism": true,
		"--stats-every": true, "--script-args": true, "--script-args-file": true,
		"--proxies": true, "--source-port": true, "-g": true, "-S": true, "-D": true,
		"--data-length": true, "--ttl": true, "--max-rate": true, "--top-ports": true,
		"--exclude": true, "--excludefile": true, "-b": true,
	}
	for i := 0; i < len(args); i++ {
		tok := args[i]
		if tok == "-sn" || tok == "-sP" {
			isHostOnly = true
			continue
		}
		if tok == "-p" && i+1 < len(args) {
			if p, err := strconv.Atoi(strings.TrimPrefix(args[i+1], "T:")); err == nil && p > 0 {
				port = p
			}
			i++
			continue
		}
		if strings.HasPrefix(tok, "-p") && len(tok) > 2 {
			if p, err := strconv.Atoi(strings.TrimPrefix(tok[2:], "T:")); err == nil && p > 0 {
				port = p
			}
			continue
		}
		if skipNext[tok] {
			if i+1 < len(args) {
				i++
			}
			continue
		}
		if strings.HasPrefix(tok, "-") {
			continue
		}
		hosts = append(hosts, tok)
	}
	var out []ObservedRequestRoute
	for _, h := range hosts {
		if isHostOnly {
			if r, ok := buildHostRoute(h, resultText, isErr); ok {
				out = append(out, r)
			}
		} else {
			if r, ok := buildTransportRoute("tcp", h, port, resultText, isErr); ok {
				out = append(out, r)
			}
		}
	}
	return out
}

func extractNetcatRoutes(args []string, resultText string, isErr bool) []ObservedRequestRoute {
	proto := "tcp"
	skipNext := map[string]bool{
		"-w": true, "-W": true, "-p": true, "-s": true, "-e": true, "-c": true, "-X": true, "-x": true,
		"-i": true, "-q": true, "-G": true, "-C": true, "-T": true,
	}
	var pos []string
	for i := 0; i < len(args); i++ {
		tok := args[i]
		if tok == "-u" {
			proto = "udp"
			continue
		}
		if skipNext[tok] {
			if i+1 < len(args) {
				i++
			}
			continue
		}
		if strings.HasPrefix(tok, "-") {
			continue
		}
		pos = append(pos, tok)
	}
	if len(pos) < 1 {
		return nil
	}
	host := pos[0]
	port := 0
	if len(pos) >= 2 {
		if p, err := strconv.Atoi(pos[1]); err == nil && p > 0 {
			port = p
		}
	}
	if r, ok := buildTransportRoute(proto, host, port, resultText, isErr); ok {
		return []ObservedRequestRoute{r}
	}
	return nil
}

func extractSSHRoutes(cmdBase string, args []string, resultText string, isErr bool) []ObservedRequestRoute {
	port := 22
	skipNext := map[string]bool{"-i": true, "-l": true, "-o": true, "-F": true, "-J": true, "-W": true, "-L": true, "-R": true, "-D": true, "-c": true}
	var host string
	for i := 0; i < len(args); i++ {
		tok := args[i]
		if (tok == "-p" || tok == "-P") && i+1 < len(args) {
			if p, err := strconv.Atoi(args[i+1]); err == nil && p > 0 {
				port = p
			}
			i++
			continue
		}
		if skipNext[tok] {
			if i+1 < len(args) {
				i++
			}
			continue
		}
		if strings.HasPrefix(tok, "-") {
			continue
		}
		candidate := tok
		if at := strings.LastIndexByte(candidate, '@'); at >= 0 {
			candidate = candidate[at+1:]
		}
		if cmdBase == "scp" || cmdBase == "sftp" {
			if colon := strings.IndexByte(candidate, ':'); colon >= 0 {
				candidate = candidate[:colon]
			}
			if candidate == "" || strings.Contains(candidate, "/") {
				continue
			}
		}
		host = candidate
		break
	}
	if r, ok := buildTransportRoute("ssh", host, port, resultText, isErr); ok {
		return []ObservedRequestRoute{r}
	}
	return nil
}

func extractServiceCLIRoutes(cmdBase string, args []string, resultText string, isErr bool) []ObservedRequestRoute {
	switch cmdBase {
	case "openssl":
		for i := 0; i < len(args); i++ {
			if args[i] == "-connect" && i+1 < len(args) {
				h, p := splitHostPortLoose(args[i+1], 443)
				if r, ok := buildTransportRoute("tls", h, p, resultText, isErr); ok {
					return []ObservedRequestRoute{r}
				}
			}
		}
		return nil
	case "evil-winrm":
		host, port := "", 5985
		for i := 0; i < len(args); i++ {
			switch args[i] {
			case "-i":
				if i+1 < len(args) {
					host = args[i+1]
					i++
				}
			case "-P":
				if i+1 < len(args) {
					if p, err := strconv.Atoi(args[i+1]); err == nil && p > 0 {
						port = p
					}
					i++
				}
			case "-S":
				if port == 5985 {
					port = 5986
				}
			}
		}
		if r, ok := buildTransportRoute("winrm", host, port, resultText, isErr); ok {
			return []ObservedRequestRoute{r}
		}
		return nil
	case "smbclient":
		for _, tok := range args {
			if strings.HasPrefix(tok, "//") || strings.HasPrefix(tok, `\\`) {
				trimmed := strings.TrimLeft(strings.ReplaceAll(tok, `\`, "/"), "/")
				host := strings.SplitN(trimmed, "/", 2)[0]
				if r, ok := buildTransportRoute("smb", host, 445, resultText, isErr); ok {
					return []ObservedRequestRoute{r}
				}
			}
		}
		return nil
	case "sqlcmd":
		host, port := "", 1433
		parseSQLCmdTarget := func(raw string) {
			s := strings.TrimSpace(raw)
			if strings.HasPrefix(strings.ToLower(s), "tcp:") {
				s = s[4:]
			}
			if comma := strings.LastIndexByte(s, ','); comma > 0 {
				if p, err := strconv.Atoi(strings.TrimSpace(s[comma+1:])); err == nil && p > 0 {
					port = p
					s = s[:comma]
				}
			}
			if slash := strings.IndexAny(s, `\/`); slash > 0 {
				s = s[:slash]
			}
			h, p := splitHostPortLoose(s, port)
			host = h
			port = p
		}
		for i := 0; i < len(args); i++ {
			tok := args[i]
			if (tok == "-S" || tok == "--server") && i+1 < len(args) {
				parseSQLCmdTarget(args[i+1])
				i++
				continue
			}
			if strings.HasPrefix(tok, "-S") && len(tok) > 2 {
				parseSQLCmdTarget(tok[2:])
				continue
			}
		}
		if r, ok := buildTransportRoute("mssql", host, port, resultText, isErr); ok {
			return []ObservedRequestRoute{r}
		}
		return nil
	}

	defaultPorts := map[string]struct {
		proto string
		port  int
	}{
		"smbmap":       {"smb", 445},
		"crackmapexec": {"smb", 445},
		"nxc":          {"smb", 445},
		"netexec":      {"smb", 445},
		"psql":         {"postgres", 5432},
		"mysql":        {"mysql", 3306},
		"redis-cli":    {"redis", 6379},
		"mongosh":      {"mongodb", 27017},
		"mongo":        {"mongodb", 27017},
		"ftp":          {"ftp", 21},
		"ldapsearch":   {"ldap", 389},
	}
	spec := defaultPorts[cmdBase]
	proto := spec.proto
	port := spec.port
	host := ""
	for i := 0; i < len(args); i++ {
		tok := args[i]
		if (tok == "-H" || tok == "-h" || tok == "--host") && i+1 < len(args) {
			host = args[i+1]
			i++
			continue
		}
		if (tok == "-p" || tok == "-P" || tok == "--port") && i+1 < len(args) {
			if p, err := strconv.Atoi(args[i+1]); err == nil && p > 0 {
				port = p
			}
			i++
			continue
		}
		if (cmdBase == "crackmapexec" || cmdBase == "nxc" || cmdBase == "netexec") && !strings.HasPrefix(tok, "-") {
			low := strings.ToLower(tok)
			switch low {
			case "smb":
				proto, port = "smb", 445
				continue
			case "winrm":
				proto, port = "winrm", 5985
				continue
			case "ssh":
				proto, port = "ssh", 22
				continue
			case "ldap":
				proto, port = "ldap", 389
				continue
			case "mssql":
				proto, port = "mssql", 1433
				continue
			case "ftp":
				proto, port = "ftp", 21
				continue
			case "rdp":
				proto, port = "rdp", 3389
				continue
			}
			if host == "" {
				host = tok
			}
			continue
		}
		if cmdBase == "ftp" && !strings.HasPrefix(tok, "-") && host == "" {
			host = tok
		}
	}
	if r, ok := buildTransportRoute(proto, host, port, resultText, isErr); ok {
		return []ObservedRequestRoute{r}
	}
	return nil
}

func impacketProtoPort(cmdBase string) (string, int) {
	name := strings.ToLower(strings.TrimPrefix(cmdBase, "impacket-"))
	name = strings.TrimSuffix(name, ".py")
	switch name {
	case "mssqlclient":
		return "mssql", 1433
	case "smbexec", "wmiexec", "psexec", "secretsdump", "smbclient", "atexec", "dcomexec", "smbserver":
		return "smb", 445
	case "rdp_check":
		return "rdp", 3389
	case "getuserspns", "getnpusers", "gettgt", "getst", "ticketer", "raisechild":
		return "kerberos", 88
	default:
		return "smb", 445
	}
}

func extractImpacketRoutes(cmdBase string, args []string, resultText string, isErr bool) []ObservedRequestRoute {
	proto, port := impacketProtoPort(cmdBase)
	var targetTok string
	for i := 0; i < len(args); i++ {
		tok := args[i]
		if tok == "-port" && i+1 < len(args) {
			if p, err := strconv.Atoi(args[i+1]); err == nil && p > 0 {
				port = p
			}
			i++
			continue
		}
		if strings.HasPrefix(tok, "-port=") {
			if p, err := strconv.Atoi(strings.TrimPrefix(tok, "-port=")); err == nil && p > 0 {
				port = p
			}
			continue
		}
		if strings.HasPrefix(tok, "-") {
			continue
		}
		if targetTok == "" {
			if at := strings.LastIndexByte(tok, '@'); at >= 0 && at+1 < len(tok) {
				targetTok = tok[at+1:]
			}
		}
	}
	if targetTok == "" {
		return nil
	}
	h, p := splitHostPortLoose(targetTok, port)
	if r, ok := buildTransportRoute(proto, h, p, resultText, isErr); ok {
		return []ObservedRequestRoute{r}
	}
	return nil
}

func splitHostPortLoose(addr string, defaultPort int) (string, int) {
	a := strings.TrimSpace(addr)
	if a == "" {
		return "", defaultPort
	}
	if h, p, err := net.SplitHostPort(a); err == nil {
		if n, perr := strconv.Atoi(p); perr == nil && n > 0 {
			return strings.Trim(h, "[]"), n
		}
		return strings.Trim(h, "[]"), defaultPort
	}
	if idx := strings.LastIndexByte(a, ':'); idx > 0 && !strings.Contains(a[:idx], ":") {
		if n, err := strconv.Atoi(a[idx+1:]); err == nil && n > 0 {
			return a[:idx], n
		}
	}
	return strings.Trim(a, "[]"), defaultPort
}

var localInterfaceIPsFunc = cachedLocalNonLoopbackIPs

var (
	localIFCacheMu   sync.Mutex
	localIFCacheIPs  map[string]bool
	localIFCacheTime time.Time
)

func cachedLocalNonLoopbackIPs() map[string]bool {
	localIFCacheMu.Lock()
	cached := localIFCacheIPs
	fresh := cached != nil && time.Since(localIFCacheTime) < 30*time.Second
	localIFCacheMu.Unlock()
	if !fresh {
		collected := collectLocalNonLoopbackNICIPs()
		localIFCacheMu.Lock()
		localIFCacheIPs = collected
		localIFCacheTime = time.Now()
		cached = collected
		localIFCacheMu.Unlock()
	}
	out := make(map[string]bool, len(cached)+1)
	for k := range cached {
		out[k] = true
	}
	if cb := strings.TrimSpace(config.CallbackAddr()); cb != "" {
		cbHost := cb
		if u, err := url.Parse(cb); err == nil && u != nil && u.Hostname() != "" {
			cbHost = u.Hostname()
		} else if h, _, err := net.SplitHostPort(cb); err == nil && h != "" {
			cbHost = h
		}
		cbHost = strings.Trim(strings.TrimSpace(cbHost), "[]")
		if ip := net.ParseIP(cbHost); ip != nil && !ip.IsLoopback() && !ip.IsUnspecified() {
			out[strings.ToLower(ip.String())] = true
		}
	}
	return out
}

func collectLocalNonLoopbackNICIPs() map[string]bool {
	out := make(map[string]bool)
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return out
	}
	for _, a := range addrs {
		var ip net.IP
		switch v := a.(type) {
		case *net.IPNet:
			ip = v.IP
		case *net.IPAddr:
			ip = v.IP
		}
		if ip == nil || ip.IsLoopback() || ip.IsUnspecified() {
			continue
		}
		out[strings.ToLower(ip.String())] = true
	}
	return out
}

func isLoopbackHostOrIP(host string) bool {
	h := strings.ToLower(strings.TrimSpace(strings.Trim(host, "[]")))
	if h == "localhost" || strings.HasSuffix(h, ".localhost") {
		return true
	}
	if zone := strings.IndexByte(h, '%'); zone > 0 {
		h = h[:zone]
	}
	if ip := net.ParseIP(h); ip != nil {
		return ip.IsLoopback()
	}
	return false
}

func isHostExplicitlyAuthorizedInScopeRows(ip net.IP, rows []db.TaskScope) bool {
	if ip == nil || len(rows) == 0 {
		return false
	}
	for _, r := range rows {
		if r.Kind == "exclude_ip" || r.Kind == "exclude_cidr" {
			if _, n, err := net.ParseCIDR(strings.TrimSpace(r.Net)); err == nil && n.Contains(ip) {
				return false
			}
			if exIP := net.ParseIP(strings.TrimSpace(r.Net)); exIP != nil && exIP.Equal(ip) {
				return false
			}
		}
	}
	for _, r := range rows {
		if !db.IsAuthorizedTaskScopeRow(r) {
			continue
		}
		netStr := strings.TrimSpace(r.Net)
		if netStr == "" {
			continue
		}
		switch r.Kind {
		case "ip":
			if _, n, err := net.ParseCIDR(netStr); err == nil && n.Contains(ip) {
				return true
			}
			if scIP := net.ParseIP(netStr); scIP != nil && scIP.Equal(ip) {
				return true
			}
		case "cidr":
			if _, n, err := net.ParseCIDR(netStr); err == nil {
				ones, bits := n.Mask.Size()
				if ones == bits && n.Contains(ip) {
					return true
				}
			}
		}
	}
	return false
}

func (t *ToolSet) isLocalNonLoopbackInterfaceRoute(r ObservedRequestRoute) bool {
	h := strings.TrimSpace(strings.Trim(r.DstHost, "[]"))
	if h == "" || isLoopbackHostOrIP(h) {
		return false
	}
	if zone := strings.IndexByte(h, '%'); zone > 0 {
		h = h[:zone]
	}
	ip := net.ParseIP(h)
	if ip == nil || ip.IsLoopback() || ip.IsUnspecified() {
		return false
	}
	localIPs := localInterfaceIPsFunc()
	if !localIPs[strings.ToLower(ip.String())] {
		return false
	}
	if t != nil && t.as != nil && t.taskID > 0 {
		if rows, err := t.as.ListTaskScope(t.taskID); err == nil {
			if isHostExplicitlyAuthorizedInScopeRows(ip, rows) {
				return false
			}
		}
	}
	return true
}

// ObserveToolExecution extracts canonical routes from one real tool invocation,
// updates route_health and direction_ledger (when enabled), and caches the route
// on the ToolSet's RequestRouteTracker for automatic attribution.
func (t *ToolSet) ObserveToolExecution(ctx context.Context, toolName string, input, result []byte, isErr bool) []ObservedRequestRoute {
	if t == nil {
		return nil
	}
	var resultText string
	if json.Unmarshal(result, &resultText) != nil {
		resultText = string(result)
	}
	routes := ExtractObservedRoutes(toolName, input, resultText, isErr)
	if len(routes) == 0 {
		return nil
	}
	tracker := t.requestTracker()
	var recorded []ObservedRequestRoute
	for _, r := range routes {
		if t.isLocalNonLoopbackInterfaceRoute(r) {
			continue
		}
		if t.as != nil && t.taskID > 0 && r.RouteKey != "" {
			var ownerIntent *int64
			if t.ownerNode > 0 {
				oid := t.ownerNode
				ownerIntent = &oid
			}
			_, _ = t.as.RecordRouteResult(t.taskID, r.RouteKey, r.RouteLayer, "", r.DstHost, r.DstPort, r.Transport, nil, r.OK, r.ErrorText, nil, ownerIntent)
		}
		if DirectionLedgerEnabled() && t.ts != nil && r.RouteKey != "" {
			r.DirectionID = t.registerObservedRequestDirectionCtx(ctx, r)
		}
		recorded = append(recorded, tracker.Record(r))
	}
	return recorded
}

func (t *ToolSet) registerObservedRequestDirectionCtx(ctx context.Context, r ObservedRequestRoute) int64 {
	if t.ts == nil || r.RouteKey == "" {
		return 0
	}
	if t.ownerNode > 0 {
		if intentDir, err := t.ts.GetDirectionByIntentCtx(ctx, t.ownerNode); err == nil && intentDir != nil &&
			intentDir.RouteKey == r.RouteKey && strings.EqualFold(intentDir.RouteLayer, r.RouteLayer) {
			return intentDir.ID
		}
	}
	if existing, err := t.ts.FindDirectionsByRouteCtx(ctx, r.RouteKey, r.RouteLayer); err == nil && len(existing) > 0 {
		for _, d := range existing {
			if d != nil && strings.TrimSpace(d.LogicalAsset) == "" {
				return d.ID
			}
		}
		return existing[0].ID
	}
	entry, err := t.ts.RegisterDirectionCtx(ctx, db.RegisterDirectionInput{
		TaskID:     t.taskID,
		RouteKey:   r.RouteKey,
		RouteLayer: r.RouteLayer,
		Origin:     db.DirectionOriginRequest,
	})
	if err != nil || entry == nil {
		return 0
	}
	return entry.ID
}

type requestRouteHooks struct {
	inner harness.HookRunner
	tsx   *ToolSet
}

func wrapRequestRouteHooks(inner harness.HookRunner, tsx *ToolSet) harness.HookRunner {
	if tsx == nil {
		return inner
	}
	return requestRouteHooks{inner: inner, tsx: tsx}
}

func (h requestRouteHooks) PreToolUse(ctx context.Context, name string, input []byte) (bool, string, []byte) {
	if h.inner != nil {
		return h.inner.PreToolUse(ctx, name, input)
	}
	return false, "", nil
}

func (h requestRouteHooks) PostToolUse(ctx context.Context, name string, input, result []byte, isErr bool) {
	if h.tsx != nil {
		h.tsx.ObserveToolExecution(ctx, name, input, result, isErr)
	}
	if h.inner != nil {
		h.inner.PostToolUse(ctx, name, input, result, isErr)
	}
}

func (h requestRouteHooks) Stop(ctx context.Context, messages []llm.Message) (bool, []string, string) {
	if h.inner != nil {
		return h.inner.Stop(ctx, messages)
	}
	return false, nil, ""
}
