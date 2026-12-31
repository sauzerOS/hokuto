package hokuto

import (
	"io"
	"os"
	"testing"
)

// A system with no recipes still lists an installed metapackage, names only.
func TestShowDependenciesOfInstalledMetaPackage(t *testing.T) {
	cfg, _ := withTempDependencyRepo(t)
	oldRoot := rootDir
	rootDir = t.TempDir()
	t.Cleanup(func() { rootDir = oldRoot })
	if err := installMetaPackageMarker(MetaPackage{Name: "testmeta", Depends: []DepSpec{{Name: "bash"}, {Name: "sed"}}}); err != nil {
		t.Fatal(err)
	}

	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	oldStdout := os.Stdout
	os.Stdout = w
	err = ShowPackageDependencies("testmeta", false, cfg)
	os.Stdout = oldStdout
	w.Close()
	out, _ := io.ReadAll(r)
	if err != nil || string(out) != "bash\nsed\n" {
		t.Fatalf("got %q, err %v", out, err)
	}
}
