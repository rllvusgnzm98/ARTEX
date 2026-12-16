package server

import (
	"reflect"
	"strings"
	"testing"

	pgdb "github.com/Autumn-27/artex/db"
)

func TestWatcherTargetAddrs(t *testing.T) {
	got := watcherTargetAddrs("192.168.10.128", []int{445})
	want := []string{"192.168.10.128:445"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("string target got %v want %v", got, want)
	}
	got = watcherTargetAddrs(map[string]any{"host": "192.168.111.23", "port": float64(88)}, nil)
	want = []string{"192.168.111.23:88"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("object target got %v want %v", got, want)
	}
	got = watcherTargetAddrs("192.168.10.128:445", nil)
	want = []string{"192.168.10.128:445"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("host:port target got %v want %v", got, want)
	}
	got = watcherTargetAddrs("http://192.168.3.74:8080/health", nil)
	want = []string{"192.168.3.74:8080"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("http URL target got %v want %v", got, want)
	}
	got = watcherTargetAddrs("https://api.example.com/status", nil)
	want = []string{"api.example.com:443"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("https URL target got %v want %v", got, want)
	}
	got = watcherTargetAddrs("tcp://192.168.3.74:445", nil)
	want = []string{"192.168.3.74:445"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("tcp URL target got %v want %v", got, want)
	}
}

func TestWatcherTargetsAuthorized(t *testing.T) {
	rows := []pgdb.TaskScope{
		{Kind: "ip", Net: "192.168.111.20/32", Source: "seed"},
		{Kind: "ip", Net: "192.168.3.74/32", Source: "auto"},
		{Kind: "exclude_ip", Net: "192.168.3.99/32", Source: "manual"},
	}

	// Generic profile: source='auto' does NOT authorize 192.168.3.74, and denied host
	// is deduplicated (never repeated 4x across default ports).
	ok, reason := watcherTargetsAuthorized(rows, []any{"192.168.3.74"}, pgdb.ProfileGeneric)
	if ok {
		t.Fatalf("generic profile should reject auto-only 192.168.3.74")
	}
	wantDenied := "watcher target denied by task_scope: 192.168.3.74"
	if reason != wantDenied {
		t.Fatalf("denied reason = %q, want exact deduplicated %q", reason, wantDenied)
	}

	// ctf_lab profile: source='auto' IP/CIDR entry authorizes pivoted 192.168.3.74.
	ok, reason = watcherTargetsAuthorized(rows, []any{"192.168.3.74", "http://192.168.3.74:8080/api"}, pgdb.ProfileCTFLab)
	if !ok {
		t.Fatalf("ctf_lab profile should authorize auto-scope 192.168.3.74, got reason=%q", reason)
	}

	// exclude_* rules remain strictly enforced even under ctf_lab.
	rowsWithWildcard := append(append([]pgdb.TaskScope(nil), rows...), pgdb.TaskScope{
		Kind: "cidr", Net: "192.168.3.0/24", Source: "auto",
	})
	ok, reason = watcherTargetsAuthorized(rowsWithWildcard, []any{"192.168.3.99"}, pgdb.ProfileCTFLab)
	if ok || !strings.Contains(reason, "192.168.3.99") {
		t.Fatalf("exclude_ip must stay enforced under ctf_lab, got ok=%v reason=%q", ok, reason)
	}
}
