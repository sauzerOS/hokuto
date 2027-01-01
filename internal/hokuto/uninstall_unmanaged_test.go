package hokuto

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestUninstallDiscardsUnmanagedLeftovers(t *testing.T) {
	root := t.TempDir()
	execCtx := &Executor{Context: context.Background()}
	db := &GlobalAlternativesDB{Files: map[string]*FileEntry{}}
	paths := []string{"/usr/bin/tool", "/etc/tool.conf"}
	for _, path := range paths {
		disk := filepath.Join(root, path)
		if err := os.MkdirAll(filepath.Dir(disk), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("mine", disk); err != nil {
			t.Fatal(err)
		}
		// The unmanaged version was kept; the package's is stashed.
		info, err := alternativeFileMetadata(disk, execCtx)
		if err != nil {
			t.Fatal(err)
		}
		mine := alternativeFromInfo(info)
		mine.State, mine.Owners = StateActive, []string{"unmanaged"}
		other := disk + ".other"
		if err := os.Symlink("theirs", other); err != nil {
			t.Fatal(err)
		}
		otherInfo, err := alternativeFileMetadata(other, execCtx)
		if err != nil {
			t.Fatal(err)
		}
		theirs := alternativeFromInfo(otherInfo)
		theirs.State, theirs.Owners = StateStashed, []string{"tool"}
		db.Files[path] = &FileEntry{Alternatives: []*Alternative{mine, theirs}}
	}
	if err := saveAlternativesDB(root, db, execCtx); err != nil {
		t.Fatal(err)
	}

	kept, err := restoreAlternativesOnUninstallSet("tool", root, execCtx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(root, "/usr/bin/tool")); !os.IsNotExist(err) || kept["/usr/bin/tool"] {
		t.Fatalf("unmanaged file left behind (err %v)", err)
	}
	if _, err := os.Lstat(filepath.Join(root, "/etc/tool.conf")); err != nil || !kept["/etc/tool.conf"] {
		t.Fatalf("/etc file not kept (err %v)", err)
	}
	after, err := loadAlternativesDB(root)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := after.Files["/usr/bin/tool"]; ok {
		t.Fatal("record not dropped")
	}
}
