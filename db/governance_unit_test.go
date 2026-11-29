package db

import "testing"

func TestNormalizeRouteLayer(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"", RouteLayerTransport},
		{"host_liveness", RouteLayerHost},
		{"TRANSPORT", RouteLayerTransport},
		{"access_channel", RouteLayerAccess},
	} {
		got, err := NormalizeRouteLayer(tc.in)
		if err != nil || got != tc.want {
			t.Fatalf("%q: got=%q err=%v want=%q", tc.in, got, err, tc.want)
		}
	}
	if _, err := NormalizeRouteLayer("everything"); err == nil {
		t.Fatal("invalid route layer accepted")
	}
}

func TestNormalizeWatcherStatus(t *testing.T) {
	for _, status := range []string{WatcherActive, WatcherPaused, WatcherTriggering, WatcherTriggered, WatcherExpired, WatcherDisabled, WatcherError} {
		if got, err := NormalizeWatcherStatus(status); err != nil || got != status {
			t.Fatalf("%s: got=%q err=%v", status, got, err)
		}
	}
	if got, err := NormalizeWatcherStatus(""); err != nil || got != "" {
		t.Fatalf("empty status: got=%q err=%v", got, err)
	}
	if _, err := NormalizeWatcherStatus("sleeping"); err == nil {
		t.Fatal("invalid watcher status accepted")
	}
}
