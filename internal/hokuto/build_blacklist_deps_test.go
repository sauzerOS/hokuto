package hokuto

import (
	"reflect"
	"testing"
)

func TestHoldBackBlacklistedDeps(t *testing.T) {
	_, repo := withTempDependencyRepo(t)
	writeTestPackage(t, repo, "nodejs", "")
	writeTestPackage(t, repo, "firefox", "nodejs make\n")
	writeTestPackage(t, repo, "firefox-ext", "firefox\n")
	writeTestPackage(t, repo, "zlib", "")
	blacklisted := func(name string) bool { return name == "nodejs" }

	for _, tc := range []struct {
		older bool
		want  []string
	}{
		{older: true, want: []string{"zlib", "firefox", "firefox-ext"}},
		{older: false, want: []string{"zlib"}},
	} {
		plan := &BuildPlan{Order: []string{"nodejs", "zlib", "firefox", "firefox-ext"}}
		holdBackBlacklistedDeps(plan, map[string]bool{"firefox": true}, blacklisted,
			func(string, DepSpec) bool { return tc.older })
		if !reflect.DeepEqual(plan.Order, tc.want) {
			t.Fatalf("older=%v: plan %v, want %v", tc.older, plan.Order, tc.want)
		}
	}

	// Asked for by name, it is built.
	plan := &BuildPlan{Order: []string{"nodejs"}}
	holdBackBlacklistedDeps(plan, map[string]bool{"nodejs": true}, blacklisted, nil)
	if len(plan.Order) != 1 {
		t.Fatalf("requested package removed: %v", plan.Order)
	}
}
