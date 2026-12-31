package hokuto

import "testing"

func TestManifestPathMatchesExact(t *testing.T) {
	for _, tc := range []struct {
		path, query string
		exact, want bool
	}{
		{"/usr/bin/find", "/usr/bin/find", true, true},
		{"/usr/bin/findmnt", "/usr/bin/find", true, false},
		{"/usr/bin/findmnt", "/usr/bin/find", false, true},
		{"/usr/bin/find", "find", true, true},
		{"/usr/bin/findmnt", "find", true, false},
	} {
		if got := manifestPathMatches(tc.path, tc.path, tc.query, tc.query, tc.exact); got != tc.want {
			t.Errorf("%s ~ %s (exact=%v): got %v", tc.path, tc.query, tc.exact, got)
		}
	}
}
