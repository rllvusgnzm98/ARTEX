package server

import (
	"reflect"
	"testing"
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
}
