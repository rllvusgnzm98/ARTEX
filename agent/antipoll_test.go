package agent

import "testing"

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
