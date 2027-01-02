package hokuto

// "noarch" in a recipe's options marks a package whose files are the same on
// every architecture (themes, icons, fonts). It is built once, published as
// arch "any" and installed everywhere.

import (
	"bytes"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
)

const noarchArch = "any"

// isNoarchPackage reports whether pkgName's archives are arch "any". The
// recipe decides; a system without it goes by the mirror's newest release.
// A cross-system package (aarch64-foo) installs into a sysroot and is not.
func isNoarchPackage(pkgName string) bool {
	if pkgName == "" || archPrefixOf(pkgName) != "" {
		return false
	}
	if dir, err := findPackageDir(pkgName); err == nil {
		return loadBuildOptions(dir)["noarch"]
	}
	if _, dir, ok := findSplitPackageSource(pkgName); ok {
		return loadBuildOptions(dir)["noarch"]
	}
	return noarchOnMirror(pkgName)
}

// noarchOnMirror only looks at an index already fetched: asking about an
// architecture must not go to the network.
func noarchOnMirror(pkgName string) bool {
	GlobalRemoteIndexMu.Lock()
	defer GlobalRemoteIndexMu.Unlock()
	var shared, specific *RepoEntry
	for i := range GlobalRemoteIndex {
		entry := &GlobalRemoteIndex[i]
		if entry.Type == "meta" || entry.Name != pkgName {
			continue
		}
		newest := &specific
		if entry.Arch == noarchArch {
			newest = &shared
		}
		if *newest == nil || isNewer(*entry, **newest) {
			*newest = entry
		}
	}
	return shared != nil && (specific == nil || !isNewer(*specific, *shared))
}

// verifyNoarchOutput fails when a "noarch" package holds compiled code, which
// would be installed on machines that cannot run it.
func verifyNoarchOutput(outputDir string) error {
	return filepath.WalkDir(outputDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() {
			return err
		}
		f, err := os.Open(path)
		if err != nil {
			return err
		}
		defer f.Close()
		head := make([]byte, 8)
		n, _ := io.ReadFull(f, head)
		if bytes.HasPrefix(head[:n], []byte("\x7fELF")) || bytes.HasPrefix(head[:n], []byte("!<arch>\n")) {
			rel, _ := filepath.Rel(outputDir, path)
			return fmt.Errorf("the recipe says noarch, but /%s is compiled code", rel)
		}
		return nil
	})
}
