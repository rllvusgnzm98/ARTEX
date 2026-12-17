package agent

import (
	"strings"
	"testing"
)

func TestPollLoopDetector(t *testing.T) {
	// Even when each Bash/WebFetch call carries a fresh random-nonce WrapUntrustedTargetFrame,
	// pollLoopDetector must strip the envelope and detect 3 identical responses interleaved with sleep!
	f1 := WrapUntrustedTargetFrame("webfetch-output", `{"status":"pending"}`)
	f2 := WrapUntrustedTargetFrame("webfetch-output", `{"status":"pending"}`)
	f3 := WrapUntrustedTargetFrame("webfetch-output", `{"status":"pending"}`)
	if f1 == f2 {
		t.Fatal("expected distinct random nonces across WrapUntrustedTargetFrame calls")
	}

	d := newPollLoopDetector()
	steps := []struct {
		id, tool, in, out string
		want              bool
	}{
		{"1", "WebFetch", `{"url":"https://a.ctf/api/status"}`, f1, false},
		{"s1", "Sleep", `{"seconds":30}`, "slept", false},
		{"2", "WebFetch", `{"url":"https://a.ctf/api/status"}`, f2, false},
		{"s2", "Bash", `{"command":"sleep 30"}`, "", false},
		{"3", "WebFetch", `{"url":"https://a.ctf/api/status"}`, f3, true},
	}
	for _, st := range steps {
		d.onToolUse(st.id, st.tool, st.in)
		if got := d.onToolResult(st.id, st.out, false); got != st.want {
			t.Fatalf("step %s: got %v, want %v", st.id, got, st.want)
		}
	}

	// Changing response body resets streak.
	d2 := newPollLoopDetector()
	d2.onToolUse("1", "Bash", `{"command":"curl -s https://a.ctf/s"}`)
	_ = d2.onToolResult("1", WrapUntrustedTargetFrame("bash-output", "v1"), false)
	d2.onToolUse("2", "Bash", `{"command":"sleep 10 && curl -s https://a.ctf/s"}`)
	if d2.onToolResult("2", WrapUntrustedTargetFrame("bash-output", "v2"), false) {
		t.Fatal("changed output must not trigger")
	}

	// Calling ask_operator resets the polling streak instead of tripping ErrPollLoopDetected.
	d3 := newPollLoopDetector()
	d3.onToolUse("1", "WebFetch", `{"url":"https://a.ctf/api/status"}`)
	_ = d3.onToolResult("1", f1, false)
	d3.onToolUse("s1", "Sleep", `{"seconds":15}`)
	_ = d3.onToolResult("s1", "slept", false)
	d3.onToolUse("2", "WebFetch", `{"url":"https://a.ctf/api/status"}`)
	if d3.onToolResult("2", f2, false) {
		t.Fatal("second poll must not trigger before threshold")
	}
	d3.onToolUse("ask1", "ask_operator", `{"question":"请完成验证码并回复 done"}`)
	_ = d3.onToolResult("ask1", "Question delivered", false)
	d3.onToolUse("s2", "Sleep", `{"seconds":15}`)
	_ = d3.onToolResult("s2", "slept", false)
	d3.onToolUse("3", "WebFetch", `{"url":"https://a.ctf/api/status"}`)
	if d3.onToolResult("3", f3, false) {
		t.Fatal("ask_operator must reset polling streak")
	}
}

func TestPollLoopDetectorLowercaseSleepAndNoiseNormalization(t *testing.T) {
	// 1. Lowercase "sleep" tool with timestamp/round/PID noise varying every poll.
	d := newPollLoopDetector()
	p1 := WrapUntrustedTargetFrame("webfetch-output", "2026-12-17T02:25:35Z 02:25:35 round 1 第1轮 pid=1001 status=pending")
	p2 := WrapUntrustedTargetFrame("webfetch-output", "2026-12-17T02:26:05Z 02:26:05 round 2 第2轮 pid=1002 status=pending")
	p3 := WrapUntrustedTargetFrame("webfetch-output", "2026-12-17T02:26:35Z 02:26:35 round 3 第3轮 pid=1003 status=pending")

	steps := []struct {
		id, tool, in, out string
		want              bool
	}{
		{"1", "WebFetch", `{"url":"https://a.ctf/api/job"}`, p1, false},
		{"s1", "sleep", `{"seconds":20}`, "slept", false},
		{"2", "WebFetch", `{"url":"https://a.ctf/api/job"}`, p2, false},
		{"s2", "sleep", `{"duration":"20s"}`, "slept", false},
		{"3", "WebFetch", `{"url":"https://a.ctf/api/job"}`, p3, true},
	}
	for _, st := range steps {
		d.onToolUse(st.id, st.tool, st.in)
		if got := d.onToolResult(st.id, st.out, false); got != st.want {
			t.Fatalf("step %s: got %v, want %v", st.id, got, st.want)
		}
	}

	// 2. TaskOutput polling with genuinely changing payload interleaved with sleep trips at >= 4.
	d2 := newPollLoopDetector()
	pollSteps := []struct {
		id, tool, in, out string
		want              bool
	}{
		{"t1", "TaskOutput", `{"task_id":"bg1"}`, "[task bg1 | running]\nbytes=100", false},
		{"s1", "sleep", `{"seconds":15}`, "slept", false},
		{"t2", "TaskOutput", `{"task_id":"bg1"}`, "[task bg1 | running]\nbytes=200", false},
		{"s2", "sleep", `{"seconds":15}`, "slept", false},
		{"t3", "TaskOutput", `{"task_id":"bg1"}`, "[task bg1 | running]\nbytes=300", false},
		{"s3", "sleep", `{"seconds":15}`, "slept", false},
		{"t4", "TaskOutput", `{"task_id":"bg1"}`, "[task bg1 | running]\nbytes=400", true},
	}
	for _, st := range pollSteps {
		d2.onToolUse(st.id, st.tool, st.in)
		if got := d2.onToolResult(st.id, st.out, false); got != st.want {
			t.Fatalf("taskoutput step %s: got %v, want %v", st.id, got, st.want)
		}
	}

	// 3. Cumulative sleep cap (>= 180s) triggers even without identical polling, and record_fact resets budget.
	d3 := newPollLoopDetector()
	d3.onToolUse("s1", "sleep", `{"seconds":100}`)
	if d3.onToolResult("s1", "slept", false) {
		t.Fatal("100s sleep must not trip 180s budget")
	}
	// Non-progress read tool must NOT reset cumulative sleep budget.
	d3.onToolUse("r1", "Read", `{"file_path":"note.txt"}`)
	if d3.onToolResult("r1", "ok", false) {
		t.Fatal("Read must not trip")
	}
	// record_fact IS a meaningful progress write and resets cumulative sleep budget.
	d3.onToolUse("w1", "record_fact", `{"summary":"discovered service"}`)
	if d3.onToolResult("w1", "saved", false) {
		t.Fatal("record_fact must not trip")
	}
	if d3.totalSleepSec != 0 || d3.sleepCalls != 0 {
		t.Fatalf("expected sleep budget reset after record_fact, got calls=%d sec=%.1f", d3.sleepCalls, d3.totalSleepSec)
	}

	// Accumulate 90s + 90s via Bash and lowercase sleep without write progress -> trips at 180s.
	d3.onToolUse("b1", "Bash", `{"command":"sleep 90"}`)
	if d3.onToolResult("b1", "", false) {
		t.Fatal("90s sleep must not trip 180s budget")
	}
	d3.onToolUse("s2", "sleep", `{"duration":90}`)
	if !d3.onToolResult("s2", "slept", false) {
		t.Fatal("expected cumulative 180s sleep without write progress to trigger ErrPollLoopDetected")
	}

	// Verify ErrPollLoopDetected mentions watcher_register and tunnel_id.
	msg := ErrPollLoopDetected.Error()
	if !strings.Contains(msg, "watcher_register") || !strings.Contains(msg, "tunnel_id") {
		t.Fatalf("ErrPollLoopDetected missing watcher_register/tunnel_id guidance: %q", msg)
	}
}
