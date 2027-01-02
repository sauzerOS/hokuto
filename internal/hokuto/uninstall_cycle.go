package hokuto

import (
	"slices"
	"strings"
)

// maxCycleSize bounds the search: past a few packages this is no longer a
// small loop that should be offered for removal in one step.
const maxCycleSize = 6

// dependencyCycle returns the installed packages that have to go together
// with requested because they depend on each other: every package depending on
// them, directly or not, is also depended on by one of them. It returns nil
// when nothing is missing from requested, or when something else needs them,
// which must keep blocking the removal.
func dependencyCycle(requested []string, cfg *Config) []string {
	// dependents lists everything that needs one of roots, or nil, false
	// when there are too many.
	dependents := func(roots []string) ([]string, bool) {
		seen := make(map[string]bool)
		for _, name := range roots {
			seen[name] = true
		}
		var found []string
		for queue := slices.Clone(roots); len(queue) > 0; queue = queue[1:] {
			for _, other := range installedDependents(queue[0], cfg, nil) {
				if !seen[other] {
					seen[other] = true
					found = append(found, other)
					queue = append(queue, other)
					if len(found) > maxCycleSize {
						return nil, false
					}
				}
			}
		}
		return found, true
	}

	extra, ok := dependents(requested)
	if !ok {
		return nil
	}
	for _, name := range extra {
		// Do the requested packages need it back?
		var needsRequested bool
		for _, other := range installedDependents(name, cfg, nil) {
			if slices.Contains(requested, other) {
				needsRequested = true
			}
		}
		if !needsRequested {
			theirs, ok := dependents([]string{name})
			needsRequested = ok && slices.ContainsFunc(theirs, func(p string) bool { return slices.Contains(requested, p) })
		}
		if !needsRequested || name == protectedBasePackage {
			return nil
		}
	}
	return extra
}

// offerDependencyCycle asks to remove the rest of a dependency loop along with
// requested, and returns the list to remove.
func offerDependencyCycle(requested []string, cfg *Config, yes bool) []string {
	extra := dependencyCycle(requested, cfg)
	if len(extra) == 0 {
		return requested
	}
	colArrow.Print("-> ")
	colSuccess.Printf("%s and %s depend on each other.\n", strings.Join(requested, ", "), strings.Join(extra, ", "))
	if !yes && !askForConfirmationDefaultNo(colSuccess, "Remove them together?") {
		return requested
	}
	return append(slices.Clone(requested), extra...)
}
