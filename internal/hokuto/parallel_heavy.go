package hokuto

import "strings"

// heavyPackages are too big to build side by side: a parallel build runs at
// most one of them at a time. Other packages still build alongside it. Add to
// this list as needed, by recipe name; a cross-system build (aarch64-firefox)
// counts as the same package.
var heavyPackages = map[string]bool{
	"firefox":     true,
        "llvm":        true,
        "nodejs":      true,
        "qt":	       true,
        "rust":        true,
	"thunderbird": true,
}

func isHeavyPackage(pkgName string) bool {
	return heavyPackages[strings.TrimPrefix(pkgName, archPrefixOf(pkgName))]
}

// heavyBuildBlockedLocked reports whether pkgName has to wait because another
// heavy package is building. It stays pending and is tried again when a job
// finishes.
func (pm *ParallelManager) heavyBuildBlockedLocked(pkgName string) bool {
	if !isHeavyPackage(pkgName) {
		return false
	}
	for running := range pm.Running {
		if isHeavyPackage(running) {
			return true
		}
	}
	return false
}
