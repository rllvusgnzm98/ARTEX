package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/llm"
	actool "github.com/Autumn-27/norma/tool"
)

const (
	taskOutputMaxTimeoutMS = 90000

	shellSendDefaultWaitMS = 3000
	shellSendMaxWaitMS     = 15000
	shellSendPollInterval  = 250 * time.Millisecond
	shellSendQuietWindow   = 500 * time.Millisecond

	bashBinaryThresholdBytes  = 4096
	bashBinaryPreviewMaxBytes = 512
	bashBinaryBadRatioPercent = 15

	bashPureSleepMaxSeconds = 120.0
)

const bashUnboundedScanWarning = "[guardrail warning: unbounded full-disk redirect scan detected; cap remote scans with timeout <=180s, -maxdepth/-Depth, or head/Select-Object -First (output <=20MB), and clean up target-side temp files before exiting]"

const taskOutputStillRunningHint = "[TaskOutput 90s cap reached: task is still running] Inspect progress/output so far, check for proxy or tunnel congestion, or TaskStop and switch to a lightweight or port-forwarded script instead of blocking for minutes."

// wrapWorkerDefaultTools applies execution-ergonomics wrappers inside defaultToolsExcept.
func wrapWorkerDefaultTools(tools []actool.CoreTool) []actool.CoreTool {
	out := make([]actool.CoreTool, len(tools))
	for i, t := range tools {
		if t == nil {
			continue
		}
		switch t.Name() {
		case "Bash":
			t = wrapBashBinaryGuard(t)
		case "TaskOutput":
			t = wrapTaskOutputCap(t)
		}
		out[i] = t
	}
	return wrapShellSendWithRead(out)
}

// wrapWorkerPostAugmentTools applies wrappers to tools injected after defaultToolsExcept
// (such as shell_send / shell_read added by ToolResolve inside AugmentTools), without
// re-wrapping Bash outside wrapTargetSideOutput.
func wrapWorkerPostAugmentTools(tools []actool.CoreTool) []actool.CoreTool {
	out := make([]actool.CoreTool, len(tools))
	for i, t := range tools {
		if t != nil && t.Name() == "TaskOutput" {
			t = wrapTaskOutputCap(t)
		}
		out[i] = t
	}
	return wrapShellSendWithRead(out)
}

// wrapTaskOutputCap wraps TaskOutput to cap blocking waits at 90s (90000ms) and
// append an actionable hint when the task is still running after hitting the cap.
func wrapTaskOutputCap(t actool.CoreTool) actool.CoreTool {
	if t == nil || t.Name() != "TaskOutput" {
		return t
	}
	if _, ok := t.(*taskOutputCapTool); ok {
		return t
	}
	desc := t.Description()
	if !strings.Contains(desc, "90000") {
		desc = strings.TrimSpace(desc) + " (timeout_ms capped at 90000ms / 90s)."
	}
	schema := cloneToolSchema(t.InputSchema())
	props := ensureSchemaProperties(schema)
	if prop, ok := props["timeout_ms"].(map[string]any); ok {
		pDesc, _ := prop["description"].(string)
		if !strings.Contains(pDesc, "90000") {
			prop["description"] = strings.TrimSpace(pDesc) + " Capped at 90000ms (90s)."
		}
	} else {
		props["timeout_ms"] = map[string]any{
			"type":        "integer",
			"description": "Max wait when block=true (default 30000, capped at 90000ms / 90s).",
		}
	}
	return &taskOutputCapTool{
		CoreTool: t,
		desc:     desc,
		schema:   schema,
	}
}

type taskOutputCapTool struct {
	actool.CoreTool
	desc   string
	schema map[string]any
}

func (t *taskOutputCapTool) Description() string         { return t.desc }
func (t *taskOutputCapTool) InputSchema() map[string]any { return t.schema }
func (t *taskOutputCapTool) AcceptsRawInput() bool       { return forwardAcceptsRawInput(t.CoreTool) }

func (t *taskOutputCapTool) Call(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	clampedIn, capped := clampTaskOutputInput(in)
	res, err := t.CoreTool.Call(ctx, clampedIn, tc)
	if err != nil || res.IsError {
		return res, err
	}
	if capped && taskOutputStillRunning(res.Flatten()) {
		res = appendResultText(res, taskOutputStillRunningHint)
	}
	return res, nil
}

func clampTaskOutputInput(in json.RawMessage) (json.RawMessage, bool) {
	m, ok := decodeJSONObject(in)
	if !ok {
		return in, false
	}
	block, _ := m["block"].(bool)
	timeoutMS, hasTimeout := jsonInt(m["timeout_ms"])
	shouldCap := (hasTimeout && timeoutMS > taskOutputMaxTimeoutMS) || (block && (!hasTimeout || timeoutMS <= 0))
	if !shouldCap {
		return in, false
	}
	m["timeout_ms"] = taskOutputMaxTimeoutMS
	b, err := json.Marshal(m)
	if err != nil {
		return in, false
	}
	return b, true
}

func taskOutputStillRunning(flat string) bool {
	lower := strings.ToLower(flat)
	for _, marker := range []string{
		"| running]",
		"| running ",
		"still running",
		`"status":"running"`,
		`"status": "running"`,
		"status=running",
	} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

// wrapTaskOutputCapHooks enforces the 90s timeout_ms cap via PreToolUse even when
// TaskOutput is injected internally by agentcore.NewSession.
func wrapTaskOutputCapHooks(inner harness.HookRunner) harness.HookRunner {
	return taskOutputCapHooks{inner: inner}
}

type taskOutputCapHooks struct {
	inner harness.HookRunner
}

func (h taskOutputCapHooks) PreToolUse(ctx context.Context, name string, input []byte) (bool, string, []byte) {
	var msg string
	if h.inner != nil {
		var block bool
		var updated []byte
		block, msg, updated = h.inner.PreToolUse(ctx, name, input)
		if block {
			return true, msg, updated
		}
		if len(updated) > 0 {
			input = updated
		}
	}
	if name == "TaskOutput" {
		if clamped, capped := clampTaskOutputInput(input); capped {
			return false, msg, clamped
		}
	}
	return false, msg, input
}

func (h taskOutputCapHooks) PostToolUse(ctx context.Context, name string, input, result []byte, isErr bool) {
	if h.inner != nil {
		h.inner.PostToolUse(ctx, name, input, result, isErr)
	}
}

func (h taskOutputCapHooks) Stop(ctx context.Context, messages []llm.Message) (bool, []string, string) {
	if h.inner != nil {
		return h.inner.Stop(ctx, messages)
	}
	return false, nil, ""
}

// wrapShellSendWithRead pairs shell_send with shell_read in the same tool slice so
// callers can send input and poll incremental output in one call via wait_ms /
// read_after / expect_regex.
func wrapShellSendWithRead(tools []actool.CoreTool) []actool.CoreTool {
	var readTool actool.CoreTool
	for _, t := range tools {
		if t != nil && t.Name() == "shell_read" {
			readTool = t
			break
		}
	}
	if readTool == nil {
		return tools
	}
	out := append([]actool.CoreTool(nil), tools...)
	for i, t := range out {
		if t == nil || t.Name() != "shell_send" {
			continue
		}
		if _, already := t.(*shellSendWithReadTool); already {
			continue
		}
		out[i] = newShellSendWithReadTool(t, readTool)
	}
	return out
}

func newShellSendWithReadTool(sendTool, readTool actool.CoreTool) *shellSendWithReadTool {
	desc := sendTool.Description()
	if !strings.Contains(desc, "wait_ms") {
		desc = strings.TrimSpace(desc) + " Supports optional wait_ms (0..15000), read_after, and expect_regex to poll shell_read automatically in one call."
	}
	schema := cloneToolSchema(sendTool.InputSchema())
	props := ensureSchemaProperties(schema)
	props["wait_ms"] = map[string]any{
		"type":        "integer",
		"minimum":     0,
		"maximum":     shellSendMaxWaitMS,
		"description": "Optional max milliseconds (0..15000) to poll shell_read after sending; defaults to 3000 when read_after or expect_regex is set.",
	}
	props["read_after"] = map[string]any{
		"type":        "boolean",
		"description": "Optional: when true, poll shell_read after sending until output settles or wait_ms elapses.",
	}
	props["expect_regex"] = map[string]any{
		"type":        "string",
		"description": "Optional regex pattern: poll shell_read after sending until accumulated output matches or wait_ms elapses.",
	}
	return &shellSendWithReadTool{
		CoreTool:     sendTool,
		readTool:     readTool,
		desc:         desc,
		schema:       schema,
		pollInterval: shellSendPollInterval,
		quietWindow:  shellSendQuietWindow,
	}
}

type shellSendWithReadTool struct {
	actool.CoreTool
	readTool     actool.CoreTool
	desc         string
	schema       map[string]any
	pollInterval time.Duration
	quietWindow  time.Duration
}

func (t *shellSendWithReadTool) Description() string         { return t.desc }
func (t *shellSendWithReadTool) InputSchema() map[string]any { return t.schema }
func (t *shellSendWithReadTool) AcceptsRawInput() bool       { return forwardAcceptsRawInput(t.CoreTool) }

func (t *shellSendWithReadTool) Call(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	m, ok := decodeJSONObject(in)
	if !ok {
		return t.CoreTool.Call(ctx, in, tc)
	}

	waitMS, hasWaitMS := jsonInt(m["wait_ms"])
	readAfter, _ := m["read_after"].(bool)
	expectRegex, _ := m["expect_regex"].(string)

	_, hadWaitMS := m["wait_ms"]
	_, hadReadAfter := m["read_after"]
	_, hadExpectRegex := m["expect_regex"]
	delete(m, "wait_ms")
	delete(m, "read_after")
	delete(m, "expect_regex")

	var re *regexp.Regexp
	if expectRegex != "" {
		var err error
		re, err = regexp.Compile(expectRegex)
		if err != nil {
			return actool.Errorf(fmt.Sprintf("Error: invalid expect_regex %q: %v", expectRegex, err)), nil
		}
	}

	wantPoll := (hasWaitMS && waitMS > 0) || readAfter || expectRegex != ""
	if wantPoll {
		if !hasWaitMS || waitMS <= 0 {
			waitMS = shellSendDefaultWaitMS
		}
		if waitMS > shellSendMaxWaitMS {
			waitMS = shellSendMaxWaitMS
		}
		// Prevent norma's shell_send from blocking on its 8s default quiet wait when
		// the caller asked for bounded wait_ms/read_after/expect_regex polling.
		if _, hasWait := m["wait"]; !hasWait {
			m["wait"] = false
		}
	}

	forwardIn := in
	if hadWaitMS || hadReadAfter || hadExpectRegex || wantPoll {
		b, err := json.Marshal(m)
		if err != nil {
			return actool.Errorf(fmt.Sprintf("Error: marshal shell_send input: %v", err)), nil
		}
		forwardIn = b
	}

	res, err := t.CoreTool.Call(ctx, forwardIn, tc)
	if err != nil || res.IsError || !wantPoll {
		return res, err
	}

	sessionID, _ := m["session_id"].(string)
	if strings.TrimSpace(sessionID) == "" {
		return res, nil
	}

	acc, reason := t.pollShellRead(ctx, sessionID, time.Duration(waitMS)*time.Millisecond, re, tc)
	switch {
	case acc != "":
		return appendResultText(res, "[shell_read output]\n"+acc), nil
	case reason == "canceled":
		return appendResultText(res, "[shell_read: polling canceled]"), nil
	default:
		return appendResultText(res, fmt.Sprintf("[shell_read: no new output within %dms]", waitMS)), nil
	}
}

func (t *shellSendWithReadTool) pollShellRead(ctx context.Context, sessionID string, maxWait time.Duration, re *regexp.Regexp, tc *actool.ToolContext) (string, string) {
	readInput, err := json.Marshal(map[string]any{"session_id": sessionID})
	if err != nil {
		return "", "marshal_error"
	}
	deadline := time.Now().Add(maxWait)
	var acc strings.Builder
	var gotOutput bool
	var lastOutAt time.Time

	for {
		rem := time.Until(deadline)
		if rem <= 0 {
			return acc.String(), "timeout"
		}
		step := t.pollInterval
		if rem < step {
			step = rem
		}
		timer := time.NewTimer(step)
		select {
		case <-ctx.Done():
			timer.Stop()
			return acc.String(), "canceled"
		case <-timer.C:
		}

		rRes, rErr := t.readTool.Call(ctx, readInput, tc)
		if rErr != nil || rRes.IsError {
			return acc.String(), "read_error"
		}
		chunk, running := extractShellReadOutput(rRes)
		now := time.Now()
		if chunk != "" {
			acc.WriteString(chunk)
			gotOutput = true
			lastOutAt = now
			if re != nil && re.MatchString(acc.String()) {
				return acc.String(), "matched"
			}
		} else {
			if running != nil && !*running {
				return acc.String(), "exited"
			}
			if gotOutput && now.Sub(lastOutAt) >= t.quietWindow {
				return acc.String(), "quiet"
			}
		}
	}
}

func extractShellReadOutput(res actool.Result) (string, *bool) {
	flat := res.Flatten()
	var parsed struct {
		Output  *string `json:"output"`
		Running *bool   `json:"running"`
	}
	if err := json.Unmarshal([]byte(flat), &parsed); err == nil && parsed.Output != nil {
		return *parsed.Output, parsed.Running
	}
	return flat, nil
}

// wrapBashBinaryGuard guards Bash text results against large (>4096 bytes)
// predominantly binary or garbled payloads while preserving IsConcurrencySafe.
func wrapBashBinaryGuard(t actool.CoreTool) actool.CoreTool {
	if t == nil || t.Name() != "Bash" {
		return t
	}
	if _, ok := t.(*bashBinaryGuardTool); ok {
		return t
	}
	return &bashBinaryGuardTool{CoreTool: t}
}

type bashBinaryGuardTool struct {
	actool.CoreTool
}

func (t *bashBinaryGuardTool) IsConcurrencySafe(in json.RawMessage) bool {
	return t.CoreTool.IsConcurrencySafe(in)
}

func (t *bashBinaryGuardTool) AcceptsRawInput() bool {
	return forwardAcceptsRawInput(t.CoreTool)
}

func (t *bashBinaryGuardTool) Call(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	cmd := extractBashCommand(in)
	if cmd != "" && bashOnlySleepRe.MatchString(cmd) {
		if sec := parseBashSleepSeconds(cmd); sec > bashPureSleepMaxSeconds {
			return actool.Errorf(fmt.Sprintf("Error: pure Bash sleep %.0fs exceeds the %.0fs single-command limit. Do not block a worker with long sleep loops; use watcher_register (probe_spec supports tcp_connect / socks_tcp_connect with SOCKS5 tunnel_id) and exit cleanly.", sec, bashPureSleepMaxSeconds)), nil
		}
	}
	res, err := t.CoreTool.Call(ctx, in, tc)
	if err != nil {
		return res, err
	}
	var copied bool
	for i, b := range res.Content {
		if b.Type != llm.BlockText || !isPredominantlyBinary(b.Text) {
			continue
		}
		if !copied {
			res.Content = append([]llm.ContentBlock(nil), res.Content...)
			copied = true
		}
		res.Content[i].Text = truncateBinaryOutput(b.Text)
	}
	if cmd != "" && isUnboundedFullDiskRedirectScan(cmd) {
		res = appendResultText(res, bashUnboundedScanWarning)
	}
	return res, nil
}

var (
	unboundedFindRootRe    = regexp.MustCompile(`(?i)(?:^|[;&|\s(])find\s+/(?:\s|$)`)
	unboundedGciRecurseRe  = regexp.MustCompile(`(?i)\b(?:Get-ChildItem|gci)\b[^\r\n]*-Recurse\b`)
	scanRedirectTargetRe   = regexp.MustCompile(`(?i)(?:(?:>>?|\|?\s*tee(?:\s+-a)?)\s*["']?[^\s"'|;&>]+\.(?:out|txt|log)\b|\b(?:Out-File|Set-Content)\b[^\r\n]*\.(?:out|txt|log)\b)`)
	scanBoundedGuardHintRe = regexp.MustCompile(`(?i)(?:(?:^|[;&|\s(])timeout\s+(?:-[a-zA-Z0-9=]+\s+)*[0-9]|\s-maxdepth\b|\s-Depth\b|\|\s*head\b|\bSelect-Object\s+-First\b|\bSelect\s+-First\b|\bWait-Job\s+-Timeout\b)`)
)

func extractBashCommand(in json.RawMessage) string {
	var args struct {
		Command string `json:"command"`
	}
	_ = json.Unmarshal(in, &args)
	return strings.TrimSpace(args.Command)
}

func isUnboundedFullDiskRedirectScan(cmd string) bool {
	if cmd == "" || scanBoundedGuardHintRe.MatchString(cmd) {
		return false
	}
	if !scanRedirectTargetRe.MatchString(cmd) {
		return false
	}
	return unboundedFindRootRe.MatchString(cmd) || unboundedGciRecurseRe.MatchString(cmd)
}

func isPredominantlyBinary(s string) bool {
	if len(s) <= bashBinaryThresholdBytes {
		return false
	}
	var totalRunes, badRunes, badBytes int
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		totalRunes++
		if isBinaryOrGarbledRune(r) {
			badRunes++
			badBytes += size
		}
		i += size
	}
	if totalRunes == 0 {
		return false
	}
	return badRunes*100 >= totalRunes*bashBinaryBadRatioPercent || badBytes*100 >= len(s)*bashBinaryBadRatioPercent
}

func isBinaryOrGarbledRune(r rune) bool {
	if r == 0 || r == '\ufffd' {
		return true
	}
	if r < 0x20 && r != '\n' && r != '\r' && r != '\t' {
		return true
	}
	return r == 0x7f || (r >= 0x80 && r <= 0x9f)
}

func truncateBinaryOutput(s string) string {
	var preview strings.Builder
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		outR := r
		if isBinaryOrGarbledRune(r) {
			outR = '.'
		}
		w := utf8.RuneLen(outR)
		if preview.Len()+w > bashBinaryPreviewMaxBytes {
			break
		}
		preview.WriteRune(outR)
		i += size
	}
	warning := fmt.Sprintf("\n\n[binary/garbled output truncated: %d bytes total; redirect binary/large output to a file (> out.bin) and inspect with file, strings, xxd, or head]", len(s))
	return preview.String() + warning
}

func forwardAcceptsRawInput(t actool.CoreTool) bool {
	raw, ok := t.(interface{ AcceptsRawInput() bool })
	return ok && raw.AcceptsRawInput()
}

func cloneToolSchema(schema map[string]any) map[string]any {
	if len(schema) == 0 {
		return map[string]any{"type": "object", "properties": map[string]any{}}
	}
	b, err := json.Marshal(schema)
	if err != nil {
		return map[string]any{"type": "object", "properties": map[string]any{}}
	}
	var out map[string]any
	if err := json.Unmarshal(b, &out); err != nil || out == nil {
		return map[string]any{"type": "object", "properties": map[string]any{}}
	}
	return out
}

func ensureSchemaProperties(schema map[string]any) map[string]any {
	props, _ := schema["properties"].(map[string]any)
	if props == nil {
		props = map[string]any{}
		schema["properties"] = props
	}
	return props
}

func decodeJSONObject(raw json.RawMessage) (map[string]any, bool) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, false
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var m map[string]any
	if err := dec.Decode(&m); err != nil || m == nil {
		return nil, false
	}
	return m, true
}

func jsonInt(v any) (int, bool) {
	switch n := v.(type) {
	case json.Number:
		if iv, err := n.Int64(); err == nil {
			return int(iv), true
		}
		if fv, err := n.Float64(); err == nil {
			return int(fv), true
		}
		if iv, err := strconv.Atoi(n.String()); err == nil {
			return iv, true
		}
	case float64:
		return int(n), true
	case int:
		return n, true
	case int64:
		return int(n), true
	}
	return 0, false
}

func appendResultText(res actool.Result, suffix string) actool.Result {
	if suffix == "" {
		return res
	}
	res.Content = append([]llm.ContentBlock(nil), res.Content...)
	for i := len(res.Content) - 1; i >= 0; i-- {
		if res.Content[i].Type == llm.BlockText {
			cur := res.Content[i].Text
			switch {
			case cur == "":
				res.Content[i].Text = suffix
			case strings.HasSuffix(cur, "\n"):
				res.Content[i].Text = cur + "\n" + suffix
			default:
				res.Content[i].Text = cur + "\n\n" + suffix
			}
			return res
		}
	}
	res.Content = append(res.Content, llm.TextBlock(suffix))
	return res
}
