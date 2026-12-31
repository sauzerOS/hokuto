package hokuto

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLockedPackageUsesNewestAllowedBinary(t *testing.T) {
	cfg, repo := withTempDependencyRepo(t)
	cfg.Values["HOKUTO_ARCH"] = "x86_64"
	writeTestPackage(t, repo, "libcups", "")
	if err := os.WriteFile(filepath.Join(repo, "libcups", "version"), []byte("2.4.21 1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	oldLock := LockFile
	LockFile = filepath.Join(t.TempDir(), "hokuto.lock")
	t.Cleanup(func() { LockFile = oldLock })
	if err := os.WriteFile(LockFile, []byte("libcups 2.4.20\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	variant := GetSystemVariantForPackage(cfg, "libcups")
	var index []RepoEntry
	for _, v := range []string{"2.4.19", "2.4.20", "2.4.21"} {
		index = append(index, RepoEntry{Name: "libcups", Version: v, Revision: "1", Arch: "x86_64", Variant: variant})
	}
	withTestRemoteIndex(t, index)
	// Left behind by the failed run: it must not be picked from the cache.
	writeTestBinaryTarball(t, filepath.Join(BinDir, StandardizeRemoteName("libcups", "2.4.21", "1", "x86_64", variant)), "libcups", "2.4.21", "1")

	for name, locate := range map[string]func(string, *Config, bool) (binaryTarball, bool, error){
		"exact": locateBinaryPackageTarball,
		"build": locateBuildDependencyBinaryTarball,
	} {
		b, ok, err := locate("libcups", cfg, false)
		if err != nil || !ok || !strings.Contains(b.path, "2.4.20") {
			t.Fatalf("%s: got %q ok=%v err=%v, want 2.4.20", name, b.path, ok, err)
		}
	}
}

// libcups is an output of the cups recipe, which has its own install paths.
func TestLockedSplitPackageDownloadsAllowedBinary(t *testing.T) {
	cfg, repo := withTempDependencyRepo(t)
	cfg.Values["HOKUTO_ARCH"] = "x86_64"
	writeTestPackage(t, repo, "cups", "")
	writeTestSplitDeclaration(t, repo, "cups", "libcups")
	if err := os.WriteFile(filepath.Join(repo, "cups", "version"), []byte("2.4.21 1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	oldLock := LockFile
	LockFile = filepath.Join(t.TempDir(), "hokuto.lock")
	t.Cleanup(func() { LockFile = oldLock })
	if err := os.WriteFile(LockFile, []byte("libcups 2.4.20\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	variant := GetSystemVariantForPackage(cfg, "libcups")
	var index []RepoEntry
	for _, v := range []string{"2.4.20", "2.4.21"} {
		index = append(index, RepoEntry{Name: "libcups", Version: v, Revision: "1", Arch: "x86_64", Variant: variant,
			Filename: StandardizeRemoteName("libcups", v, "1", "x86_64", variant)})
	}
	withTestRemoteIndex(t, index)
	var requested []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requested = append(requested, r.URL.Path)
		w.Write([]byte("not a real tarball"))
	}))
	defer srv.Close()
	BinaryMirror = srv.URL

	for _, install := range []func(string, string, *Config, bool, map[string]bool, bool) (bool, error){
		installAvailableSplitDependencyBinary, ensureSplitPackageInstalled,
	} {
		requested = nil
		// Each path starts with nothing cached.
		matches, _ := filepath.Glob(filepath.Join(BinDir, "libcups-*"))
		for _, m := range matches {
			os.Remove(m)
		}
		// The fake archive cannot install; what was asked for is the point.
		_, _ = install("cups", "libcups", cfg, false, nil, true)
		got := strings.Join(requested, " ")
		if !strings.Contains(got, "2.4.20") || strings.Contains(got, "2.4.21") {
			t.Fatalf("requested %q, want only 2.4.20", got)
		}
	}
}
