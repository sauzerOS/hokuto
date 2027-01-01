package hokuto

import (
	"testing"
	"time"
)

func TestHeavyPackagesDoNotBuildTogether(t *testing.T) {
	pm := &ParallelManager{Running: map[string]time.Time{"zlib": time.Now()}}
	if pm.heavyBuildBlockedLocked("firefox") {
		t.Fatal("blocked with no heavy package building")
	}
	pm.Running["firefox"] = time.Now()
	if !pm.heavyBuildBlockedLocked("thunderbird") {
		t.Fatal("two heavy packages allowed")
	}
	if pm.heavyBuildBlockedLocked("glib") {
		t.Fatal("light package blocked")
	}
}
