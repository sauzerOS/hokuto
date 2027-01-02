package hokuto

import (
	"os"
	"path/filepath"
	"testing"
)

func TestNoarchPackageIsSharedBetweenArchitectures(t *testing.T) {
	cfg, repo := withTempDependencyRepo(t)
	writeTestPackage(t, repo, "theme", "")
	writeTestPackage(t, repo, "tool", "")
	if err := os.WriteFile(filepath.Join(repo, "theme", "options"), []byte("noarch\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	withTestRemoteIndex(t, []RepoEntry{
		{Name: "theme", Version: "1.0", Revision: "1", Arch: "any", Variant: "generic"},
		// No recipe for these: the mirror's newest release decides.
		{Name: "icons", Version: "1.0", Revision: "1", Arch: "x86_64", Variant: "optimized"},
		{Name: "icons", Version: "1.0", Revision: "2", Arch: "any", Variant: "generic"},
		{Name: "was-noarch", Version: "1.0", Revision: "1", Arch: "any", Variant: "generic"},
		{Name: "was-noarch", Version: "2.0", Revision: "1", Arch: "x86_64", Variant: "optimized"},
	})

	for _, arch := range []string{"x86_64", "aarch64"} {
		cfg.Values["HOKUTO_ARCH"] = arch
		for name, want := range map[string]string{
			"theme": "any", "icons": "any", "tool": arch, "was-noarch": arch,
		} {
			if got := GetSystemArchForPackage(cfg, name); got != want {
				t.Errorf("on %s, %s is %q, want %q", arch, name, got, want)
			}
		}
		if v := GetSystemVariantForPackage(cfg, "theme"); v != "generic" {
			t.Errorf("theme variant %q", v)
		}
		if !IsPackageInIndex(GlobalRemoteIndex, "theme", "1.0", "1", cfg) {
			t.Errorf("theme not found on %s", arch)
		}
	}
}

func TestVerifyNoarchOutput(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "index.theme"), []byte("[Theme]\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := verifyNoarchOutput(dir); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "engine.so"), []byte("\x7fELF\x02\x01\x01\x00"), 0o755); err != nil {
		t.Fatal(err)
	}
	if verifyNoarchOutput(dir) == nil {
		t.Fatal("compiled code accepted")
	}
}
