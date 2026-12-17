package toolguard

import (
	"math"
	"reflect"
	"testing"
	"time"
)

func TestConfigFromEnv(t *testing.T) {
	for _, tc := range []struct {
		name, memory, timeout, pids, bwrap string
		wantMemory, wantPids               int
		wantTime, wantMax                  time.Duration
		wantBwrap                          string
	}{
		{"defaults", "", "", "", "", 2048, 256, 120 * time.Second, 600 * time.Second, "off"},
		{"override", "64", "700", "32", "on", 64, 32, 700 * time.Second, 700 * time.Second, "on"},
		{"disabled", "0", "8", "off", "AUTO", 0, 0, 8 * time.Second, 600 * time.Second, "auto"},
		{"invalid", "-5", "999999999999999999", "abc", "", 2048, 256, 120 * time.Second, 600 * time.Second, "off"},
		{"overflow", "999999999999999999", "0", "-5", "off", 2048, 256, 120 * time.Second, 600 * time.Second, "off"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(EnvToolMemoryLimitMB, tc.memory)
			t.Setenv(EnvToolTimeoutS, tc.timeout)
			t.Setenv(EnvToolPidsLimit, tc.pids)
			t.Setenv(EnvBwrapSandbox, tc.bwrap)
			t.Setenv(EnvBwrapHidePaths, "/etc/secret:/var/secret")
			c := FromEnv()
			if c.MemoryLimitBytes() != int64(tc.wantMemory)<<20 || c.PidsLimit != tc.wantPids ||
				c.ResolveTimeout(0) != tc.wantTime || c.ResolveTimeout(math.MaxInt) != tc.wantMax ||
				c.ResolveTimeout(125) != 125*time.Millisecond || c.BwrapMode != tc.wantBwrap {
				t.Fatalf("unexpected settings: %+v", c)
			}
			if !reflect.DeepEqual(c.HidePaths, []string{"/etc/secret", "/var/secret"}) {
				t.Fatalf("unexpected HidePaths: %v", c.HidePaths)
			}
		})
	}
}
