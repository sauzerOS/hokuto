package hokuto

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestDependencyCycleIsRemovedTogether(t *testing.T) {
	root := t.TempDir()
	cfg := &Config{Values: map[string]string{"HOKUTO_ROOT": root}}
	add := func(name, depends string) {
		dir := filepath.Join(root, "var", "db", "hokuto", "installed", name)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "depends"), []byte(depends), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	add("xlibre", "xlibre-input\n")
	add("xlibre-input", "xlibre\n")

	if got := dependencyCycle([]string{"xlibre"}, cfg); !reflect.DeepEqual(got, []string{"xlibre-input"}) {
		t.Fatalf("got %v", got)
	}
	if got := dependencyCycle([]string{"xlibre", "xlibre-input"}, cfg); len(got) != 0 {
		t.Fatalf("both named: got %v", got)
	}
	// Something outside the loop needs it: keep refusing.
	add("desktop", "xlibre\n")
	if got := dependencyCycle([]string{"xlibre"}, cfg); got != nil {
		t.Fatalf("offered to remove a real dependent: %v", got)
	}
}
