package hokuto

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestRebuiltDependentIsNotReportedForOldLibraries(t *testing.T) {
	withTempDependencyRepo(t)
	dir := filepath.Join(Installed, "qt")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "version"), []byte("6.0 1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// A name no real system has.
	removed := []string{"libhokutotest.so.78"}
	check := func(libdeps string, want []string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, "libdeps"), []byte(libdeps), 0o644); err != nil {
			t.Fatal(err)
		}
		if got := removedLibrariesStillNeeded("qt", removed); !reflect.DeepEqual(got, want) {
			t.Fatalf("libdeps %q: got %v, want %v", libdeps, got, want)
		}
	}
	// Rebuilt, with an unrelated library nowhere to be found.
	check("elf64:libhokutotest.so.79\nelf64:libunrelated-plugin.so\n", nil)
	// Built against the old library after all.
	check("elf64:libhokutotest.so.78\n", removed)
}
