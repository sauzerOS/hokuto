package hokuto

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestManDatabaseStale(t *testing.T) {
	dir := t.TempDir()
	man1 := filepath.Join(dir, "man1")
	write := func(path string) {
		// File times are coarse: keep each step apart.
		time.Sleep(20 * time.Millisecond)
		if err := os.WriteFile(path, nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(man1, 0o755); err != nil {
		t.Fatal(err)
	}
	if !manDatabaseStale(dir) {
		t.Fatal("no database: want stale")
	}
	write(filepath.Join(dir, "mandoc.db"))
	if manDatabaseStale(dir) {
		t.Fatal("fresh database: want current")
	}
	write(filepath.Join(man1, "ssh.1"))
	// An install can leave the directory with an old modification time.
	old := time.Now().Add(-24 * time.Hour)
	if err := os.Chtimes(man1, old, old); err != nil {
		t.Fatal(err)
	}
	if !manDatabaseStale(dir) {
		t.Fatal("new page: want stale")
	}
}
