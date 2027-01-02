package hokuto

import "slices"

// settleOptionalRebuilds makes a plan say what will really happen with a
// package that optionally depends on others built in the same run, when some
// of those need the package itself (systemd -> cryptsetup -> lvm2 -> systemd).
//
// If it is installed, or nothing needs it first, the optional dependencies are
// built against the installed one and it is built once, after them. Otherwise
// it has to be built first, and rebuilt when they exist.
func settleOptionalRebuilds(plan *BuildPlan) {
	for parent, optional := range plan.PostRebuilds {
		at := slices.Index(plan.Order, parent)
		if at < 0 {
			continue
		}
		before := func(name string) bool {
			i := slices.Index(plan.Order, name)
			return i >= 0 && i < at
		}
		// Rebuilds for something planned later stay as they are.
		if slices.ContainsFunc(optional, func(dep string) bool { return !before(dep) }) {
			continue
		}

		first := -1
		if !isPackageInstalled(parent) {
			first = slices.IndexFunc(plan.Order[:at], func(name string) bool {
				return requiresPackage(name, parent)
			})
		}
		if first < 0 {
			if plan.OptionalFirst == nil {
				plan.OptionalFirst = make(map[string][]string)
			}
			plan.OptionalFirst[parent] = optional
			delete(plan.PostRebuilds, parent)
			continue
		}
		plan.Order = slices.Insert(slices.Delete(plan.Order, at, at+1), first, parent)
	}
}

// requiresPackage reports whether name's recipe cannot be built without dep.
func requiresPackage(name, dep string) bool {
	dir, err := findPackageMetadataDir(name)
	if err != nil {
		return false
	}
	deps, err := parseDependsFile(dir)
	if err != nil {
		return false
	}
	return slices.ContainsFunc(deps, func(d DepSpec) bool {
		return (d.Name == dep || sameSourcePackage(d.Name, dep)) && !d.Optional && !d.MakeOpt && !d.Cross && !d.Suggest &&
			!d.PostInstall && !d.RuntimeOnly
	})
}
