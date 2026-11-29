package agent

import "testing"

func TestIntentExecutionModeGateClassification(t *testing.T) {
	for _, mode := range []string{"target", "recon", "validate", "exploit", "post_exploitation"} {
		got, err := normalizeIntentExecutionMode(mode)
		if err != nil || got != mode || !targetFacingIntentMode(got) {
			t.Fatalf("%s should be target-facing: got=%q err=%v", mode, got, err)
		}
	}
	for _, mode := range []string{"offline", "analysis", "cleanup", "recovery"} {
		got, err := normalizeIntentExecutionMode(mode)
		if err != nil || got != mode || targetFacingIntentMode(got) {
			t.Fatalf("%s should be non-target: got=%q err=%v", mode, got, err)
		}
	}
	if _, err := normalizeIntentExecutionMode("bypass_scope"); err == nil {
		t.Fatal("invalid execution_mode must be rejected")
	}
}
