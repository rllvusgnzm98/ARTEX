package agent

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// ErrPollLoopDetected 在单兵无写回进展下连续夹杂 sleep/Sleep 重复执行只读探测、
// 或累计 sleep 时长达到上限时返回，强制收队并提示改用平台级 watcher_register。
var ErrPollLoopDetected = errors.New("检测到轮询死循环或长时睡眠空转：单兵在无写回进展下连续夹杂 sleep 重复执行只读探测或累计 sleep 时长达到上限（>=180s）；已中断当前回合，请改用 watcher_register（probe_spec 支持 tcp_connect / socks_tcp_connect 与 SOCKS5 tunnel_id）登记平台级低频值守并立即收队")

const (
	pollLoopRepeatThreshold      = 3
	pollLoopSleepStreakThreshold = 4
	pollLoopMaxSleepSeconds      = 180.0
)

var (
	bashSleepRe         = regexp.MustCompile(`(?i)(?:^|[;&|\s(])(?:(?:/usr)?/bin/)?sleep\s+([0-9]+(?:\.[0-9]+)?)\s*([smhd]?)`)
	bashOnlySleepRe     = regexp.MustCompile(`(?i)^\s*(?:(?:(?:/usr)?/bin/)?sleep\s+[0-9]+(?:\.[0-9]+)?\s*[smhd]?(?:\s*(?:&&|\|\||;)\s*)?)+\s*$`)
	bashMutateHintRe    = regexp.MustCompile(`(?i)(?:^|\s)(?:-X|--request)\s*=*\s*["']?(?:POST|PUT|PATCH|DELETE)\b|(?:-d|--data|--data-raw|--data-binary|-F|--form)(?:\s|=)`)
	untrustedFenceRe    = regexp.MustCompile(`(?m)^(?:</?untrusted-data[^>]*>|\[\[(?:END_)?ARTEX_DATA [^\r\n\]]+\]\]|<<<(?:END_)?UNTRUSTED_OUTPUT [^\r\n]+>>>>)\r?\n?`)
	isoTimestampNoiseRe = regexp.MustCompile(`\b\d{4}[-/]\d{2}[-/]\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:\s*(?:Z|[+-]\d{2}:?\d{2}))?`)
	hhmmssNoiseRe       = regexp.MustCompile(`\b\d{2}:\d{2}:\d{2}(?:\.\d+)?\b`)
	roundNoiseRe        = regexp.MustCompile(`(?i)\bround\s*[:#-]?\s*\d+\b|第\s*\d+\s*轮`)
	pidNoiseRe          = regexp.MustCompile(`(?i)("pid"\s*:\s*|\bpid\s*[:=#]?\s*)\d+\b`)
)

type pollLoopDetector struct {
	pending        map[string]string  // toolUseID -> canonical read-only poll signature
	pendingSleep   map[string]float64 // toolUseID -> extracted sleep seconds
	pendingWrites  map[string]bool    // toolUseID -> meaningful progress write / ask_operator
	lastSig        string
	lastRespHash   string
	sawSleep       bool
	repeats        int
	sleepPollStreak int
	sleepCalls     int
	totalSleepSec  float64
}

func newPollLoopDetector() *pollLoopDetector {
	return &pollLoopDetector{
		pending:       map[string]string{},
		pendingSleep:  map[string]float64{},
		pendingWrites: map[string]bool{},
	}
}

func (d *pollLoopDetector) onToolUse(toolUseID, toolName, inputJSON string) {
	if d == nil {
		return
	}
	if strings.EqualFold(toolName, "sleep") {
		d.sawSleep = true
		d.pendingSleep[toolUseID] = extractSleepSecondsFromJSON(inputJSON)
		return
	}
	if isProgressWriteTool(toolName) {
		d.pendingWrites[toolUseID] = true
		return
	}
	if toolName == "Bash" {
		var in struct {
			Command string `json:"command"`
		}
		_ = json.Unmarshal([]byte(inputJSON), &in)
		cmd := strings.TrimSpace(in.Command)
		if bashSleepRe.MatchString(cmd) {
			d.sawSleep = true
			d.pendingSleep[toolUseID] = parseBashSleepSeconds(cmd)
			if bashOnlySleepRe.MatchString(cmd) {
				return
			}
		}
		if cmd == "" || bashMutateHintRe.MatchString(cmd) {
			d.resetPollStreak()
			return
		}
		d.pending[toolUseID] = "Bash:" + strings.Join(strings.Fields(cmd), " ")
		return
	}
	if toolName == "WebFetch" {
		var in struct {
			URL    string `json:"url"`
			Method string `json:"method"`
		}
		_ = json.Unmarshal([]byte(inputJSON), &in)
		m := strings.ToUpper(strings.TrimSpace(in.Method))
		if m != "" && m != "GET" && m != "HEAD" {
			d.resetPollStreak()
			return
		}
		d.pending[toolUseID] = "WebFetch:" + strings.TrimSpace(in.URL)
		return
	}
	if toolName == "TaskOutput" {
		var in struct {
			TaskID string `json:"task_id"`
		}
		_ = json.Unmarshal([]byte(inputJSON), &in)
		d.pending[toolUseID] = "TaskOutput:" + strings.TrimSpace(in.TaskID)
		return
	}
	if isActiveNonPollTool(toolName) {
		d.resetPollStreak()
	}
}

func (d *pollLoopDetector) onToolResult(toolUseID, output string, isError bool) bool {
	if d == nil {
		return false
	}
	if d.pendingWrites[toolUseID] {
		delete(d.pendingWrites, toolUseID)
		if !isError {
			d.reset()
		}
		return false
	}
	sleepSec, wasSleep := d.pendingSleep[toolUseID]
	delete(d.pendingSleep, toolUseID)
	sig, ok := d.pending[toolUseID]
	delete(d.pending, toolUseID)

	if isError {
		if wasSleep {
			d.sawSleep = false
		}
		return false
	}
	if wasSleep {
		d.sleepCalls++
		d.totalSleepSec += sleepSec
		if d.totalSleepSec >= pollLoopMaxSleepSeconds {
			return true
		}
	}
	if !ok {
		return false
	}
	normOut := normalizePollOutput(output)
	h := sha256.Sum256([]byte(normOut))
	respHash := hex.EncodeToString(h[:])

	if d.sawSleep {
		if d.sleepPollStreak == 0 {
			d.sleepPollStreak = 1
		} else {
			d.sleepPollStreak++
		}
	} else {
		d.sleepPollStreak = 1
	}

	if sig == d.lastSig && respHash == d.lastRespHash {
		if d.sawSleep {
			d.repeats++
			d.sawSleep = false
			if d.repeats >= pollLoopRepeatThreshold || d.sleepPollStreak >= pollLoopSleepStreakThreshold {
				return true
			}
		}
		return false
	}
	d.lastSig = sig
	d.lastRespHash = respHash
	d.repeats = 1
	d.sawSleep = false
	return d.sleepPollStreak >= pollLoopSleepStreakThreshold
}

func (d *pollLoopDetector) resetPollStreak() {
	d.lastSig = ""
	d.lastRespHash = ""
	d.repeats = 0
	d.sleepPollStreak = 0
}

func (d *pollLoopDetector) reset() {
	d.resetPollStreak()
	d.sawSleep = false
	d.sleepCalls = 0
	d.totalSleepSec = 0
}

func isProgressWriteTool(toolName string) bool {
	switch toolName {
	case "record_fact", "report_finding", "insert_assets",
		"add_credential", "register_session", "tunnel_register", "watcher_register",
		"ask_operator":
		return true
	default:
		return false
	}
}

func isActiveNonPollTool(toolName string) bool {
	switch toolName {
	case "Write", "Edit", "MultiEdit", "shell_send", "session_exec", "session_write":
		return true
	default:
		return false
	}
}

func normalizePollOutput(output string) string {
	s := untrustedFenceRe.ReplaceAllString(output, "")
	s = isoTimestampNoiseRe.ReplaceAllString(s, "<TS>")
	s = hhmmssNoiseRe.ReplaceAllString(s, "<TIME>")
	s = roundNoiseRe.ReplaceAllString(s, "<ROUND>")
	s = pidNoiseRe.ReplaceAllString(s, "${1}<PID>")
	return strings.TrimSpace(s)
}

func extractSleepSecondsFromJSON(inputJSON string) float64 {
	var m map[string]any
	if err := json.Unmarshal([]byte(inputJSON), &m); err != nil {
		return 0
	}
	for _, key := range []string{"seconds", "duration"} {
		if v, ok := m[key]; ok {
			if sec := parseSleepDurationValue(v); sec > 0 {
				return sec
			}
		}
	}
	return 0
}

func parseSleepDurationValue(v any) float64 {
	switch n := v.(type) {
	case float64:
		if n > 0 {
			return n
		}
	case int:
		if n > 0 {
			return float64(n)
		}
	case int64:
		if n > 0 {
			return float64(n)
		}
	case json.Number:
		if fv, err := n.Float64(); err == nil && fv > 0 {
			return fv
		}
	case string:
		s := strings.TrimSpace(strings.ToLower(n))
		if s == "" {
			return 0
		}
		if fv, err := strconv.ParseFloat(s, 64); err == nil && fv > 0 {
			return fv
		}
		if strings.HasSuffix(s, "d") {
			if fv, err := strconv.ParseFloat(strings.TrimSuffix(s, "d"), 64); err == nil && fv > 0 {
				return fv * 86400
			}
		}
		if dur, err := time.ParseDuration(s); err == nil && dur > 0 {
			return dur.Seconds()
		}
	}
	return 0
}

func parseBashSleepSeconds(cmd string) float64 {
	matches := bashSleepRe.FindAllStringSubmatch(cmd, -1)
	var total float64
	for _, m := range matches {
		if len(m) < 3 {
			continue
		}
		val, err := strconv.ParseFloat(m[1], 64)
		if err != nil || val <= 0 {
			continue
		}
		switch strings.ToLower(m[2]) {
		case "m":
			val *= 60
		case "h":
			val *= 3600
		case "d":
			val *= 86400
		}
		total += val
	}
	return total
}
