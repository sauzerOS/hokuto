package hokuto

import (
	"sort"
	"strings"
)

// The build blacklist holds for dependencies too: an unattended run must not
// build a blacklisted package because something else needs it. The dependents
// use what is installed or an older binary, and are skipped without one.

// holdBackBlacklistedDeps removes from plan the blacklisted packages nobody
// asked for, and whatever cannot be built without them. available reports
// whether a dependency can be had without building it. It returns why each
// package was removed.
func holdBackBlacklistedDeps(plan *BuildPlan, userRequested map[string]bool, blacklisted func(string) bool, available func(name string, dep DepSpec) bool) map[string]string {
	removed := make(map[string]string)
	for _, name := range plan.Order {
		if !userRequested[name] && blacklisted(name) {
			removed[name] = "blacklisted"
		}
	}
	if len(removed) == 0 {
		return removed
	}

	// Which removed package a dependency name comes from, if any.
	removedSource := func(name string) string {
		if _, ok := removed[name]; ok {
			return name
		}
		if source, ok := findSplitDependencySource(name); ok {
			if _, gone := removed[source]; gone {
				return source
			}
		}
		return ""
	}

	for changed := true; changed; {
		changed = false
		for _, name := range plan.Order {
			if _, gone := removed[name]; gone {
				continue
			}
			dir, err := findPackageMetadataDir(name)
			if err != nil {
				continue
			}
			deps, err := parseDependsFile(dir)
			if err != nil {
				continue
			}
			for _, dep := range deps {
				if dep.Optional || dep.Suggest || dep.PostInstall || dep.Rebuild {
					continue
				}
				names := dep.Alternatives
				if len(names) == 0 {
					names = []string{dep.Name}
				}
				missing := ""
				for _, depName := range names {
					source := removedSource(depName)
					if source == "" || source == name || available(depName, dep) {
						missing = ""
						break
					}
					missing = depName
				}
				if missing != "" {
					removed[name] = "needs " + missing
					changed = true
					break
				}
			}
		}
	}

	kept := plan.Order[:0]
	for _, name := range plan.Order {
		if _, gone := removed[name]; !gone {
			kept = append(kept, name)
		}
	}
	plan.Order = kept
	for name := range removed {
		delete(plan.PostRebuilds, name)
		delete(plan.PostBuildRebuilds, name)
	}
	return removed
}

// applyBuildBlacklist is holdBackBlacklistedDeps for this run: it installs
// older binaries where they exist and says what was left out.
func applyBuildBlacklist(plan *BuildPlan, userRequested map[string]bool, cfg *Config, noRemote, quiet bool, addTemporaryBuildDep func(string)) {
	ignores, err := loadBuildIgnoreList()
	if err != nil {
		colWarn.Printf("Warning: failed to read build blacklist %s: %v\n", BuildIgnoreFile, err)
		return
	}
	arch := cfg.Values["HOKUTO_CROSS_ARCH"]
	removed := holdBackBlacklistedDeps(plan, userRequested,
		func(name string) bool {
			return buildIgnoredArch(ignores, name, arch, buildIgnoreRelease(name))
		},
		func(name string, dep DepSpec) bool {
			if findInstalledDependencySatisfying(name, dep.Op, dep.Version) != "" {
				return true
			}
			installed, err := installAvailableBuildDependencyBinaryWithOptions(name, packageBuildConfig(name, cfg), noRemote, quiet, true)
			if err != nil {
				colWarn.Printf("Warning: no older binary of %s: %v\n", name, err)
				return false
			}
			if installed {
				addTemporaryBuildDep(name)
			}
			return findInstalledDependencySatisfying(name, dep.Op, dep.Version) != ""
		})
	if len(removed) == 0 {
		return
	}
	lines := make([]string, 0, len(removed))
	for name, reason := range removed {
		lines = append(lines, name+" ("+reason+")")
	}
	sort.Strings(lines)
	colArrow.Print("-> ")
	colWarn.Printf("Not building because of the build blacklist: %s\n", strings.Join(lines, ", "))
}
