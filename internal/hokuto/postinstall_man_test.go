package hokuto

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

func TestManDatabaseUpdate(t *testing.T) {
	dir := t.TempDir()
	man1 := filepath.Join(dir, "man1")
	write := func(path string) {
		// File times are coarse: keep each step apart.
		time.Sleep(20 * time.Millisecond)
		if err := os.WriteFile(path, nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	check := func(step string, want []string) {
		t.Helper()
		if got := manDatabaseUpdate(dir); !reflect.DeepEqual(got, want) {
			t.Fatalf("%s: got %q, want %q", step, got, want)
		}
	}
	if err := os.Mkdir(man1, 0o755); err != nil {
		t.Fatal(err)
	}
	write(filepath.Join(man1, "old.1"))
	check("no database", []string{dir})
	write(filepath.Join(dir, "mandoc.db"))
	check("fresh database", nil)

	ssh := filepath.Join(man1, "ssh.1")
	write(ssh)
	// An install can leave files with an old modification time.
	old := time.Now().Add(-24 * time.Hour)
	for _, path := range []string{ssh, man1} {
		if err := os.Chtimes(path, old, old); err != nil {
			t.Fatal(err)
		}
	}
	check("new page", []string{"-d", dir, ssh})

	write(filepath.Join(dir, "mandoc.db"))
	time.Sleep(20 * time.Millisecond)
	if err := os.Remove(ssh); err != nil {
		t.Fatal(err)
	}
	check("removed page", []string{dir})
}
