package hokuto

import (
	"archive/tar"
	"os"
	"path/filepath"
	"testing"

	"github.com/klauspost/compress/zstd"
)

func TestManifestFromArchive(t *testing.T) {
	archive := filepath.Join(t.TempDir(), "demo.tar.zst")
	f, err := os.Create(archive)
	if err != nil {
		t.Fatal(err)
	}
	zw, err := zstd.NewWriter(f)
	if err != nil {
		t.Fatal(err)
	}
	tw := tar.NewWriter(zw)
	// A file of the same name that is not the package's manifest comes first.
	for _, file := range [][2]string{
		{"./usr/share/demo/manifest", "wrong"},
		{"./var/db/hokuto/installed/demo/manifest", "/usr/bin/demo  abc\n"},
	} {
		if err := tw.WriteHeader(&tar.Header{Name: file[0], Mode: 0o644, Size: int64(len(file[1]))}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(file[1])); err != nil {
			t.Fatal(err)
		}
	}
	for _, closer := range []interface{ Close() error }{tw, zw, f} {
		if err := closer.Close(); err != nil {
			t.Fatal(err)
		}
	}
	data, err := manifestFromArchive(archive)
	if err != nil || string(data) != "/usr/bin/demo  abc\n" {
		t.Fatalf("got %q, %v", data, err)
	}
}
