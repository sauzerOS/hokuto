package hokuto

// Code in this file was split out of main.go/update.go for readability.
// No behavior changes intended.

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/gookit/color"
	"github.com/schollz/progressbar/v3"
)

// Cache for resolved alternative dependencies to avoid prompting multiple times
var alternativeDepCache = make(map[string]string)

var dependencyBinaryVersionlessLogOnce sync.Map

var runtimeDependencyInstallInProgress sync.Map

// installPlanPending holds the packages an install plan still has to
// install. A package's runtime dependencies that are among them are left to
// the plan: with a dependency cycle (libheif -> ffmpeg -> ... -> libheif)
// some package comes before a dependency, and installing that dependency
// from inside its install pulled in most of the rest of the plan, nested and
// off the progress bar (an mpv install sat at 25% for 8 s, then jumped).
var installPlanPending sync.Map

var suppressRuntimeDependencyAutoInstall atomic.Int32

// binaryOnlyRuntimeDependencyInstall is enabled while handling a build command.
// Runtime dependencies are useful when a freshly built package is installed, but
// they must never expand the source build graph. In this mode we install an
// available binary and otherwise leave the runtime dependency unresolved.
var binaryOnlyRuntimeDependencyInstall atomic.Int32

func suppressRuntimeDependencyAutoInstallScope() func() {
	suppressRuntimeDependencyAutoInstall.Add(1)
	return func() {
		suppressRuntimeDependencyAutoInstall.Add(-1)
	}
}

func binaryOnlyRuntimeDependencyInstallScope() func() {
	binaryOnlyRuntimeDependencyInstall.Add(1)
	return func() {
		binaryOnlyRuntimeDependencyInstall.Add(-1)
	}
}

var develInstallMu sync.Mutex

var dependencyInstallProgress = struct {
	sync.Mutex
	bars []*progressbar.ProgressBar
	// lineFinishers terminate other active progress lines (such as the
	// top-level install bar) that must not be cleared or redescribed.
	lineFinishers []func()
}{}

var baseDevelPackages = []string{
	"autoconf",
	"automake",
	"binutils",
	"bison",
	"diffutils",
	"file",
	"findutils",
	"flex",
	"gawk",
	"gcc",
	"gettext",
	"grep",
	"gzip",
	"libtool",
	"m4",
	"make",
	"patch",
	"pkgconf",
	"sed",
	"texinfo",
	"which",
}

var multilibDevelPackages = []string{
	"lib32-glibc",
	"lib32-gcc-libs",
}

// MovePackageToFront moves a specific package to the beginning of the list if it exists.
func MovePackageToFront(list []string, pkgName string) []string {
	foundIdx := -1
	for i, name := range list {
		if name == pkgName {
			foundIdx = i
			break
		}
	}
	if foundIdx == -1 {
		return list
	}
	// Move it to the front
	newList := make([]string, 0, len(list))
	newList = append(newList, list[foundIdx])
	newList = append(newList, list[:foundIdx]...)
	newList = append(newList, list[foundIdx+1:]...)
	return newList
}

func multilibEnabled(cfg *Config) bool {
	return EnableMultilib || (cfg != nil && cfg.Values["HOKUTO_MULTILIB"] == "1")
}

func isMultilibPackageDepName(name string) bool {
	return strings.HasPrefix(name, "lib32-") || strings.HasSuffix(name, "-32")
}

func shouldSkipMultilibMakeDep(dep DepSpec, name string, cfg *Config) bool {
	if !dep.Make || !isMultilibPackageDepName(name) {
		return false
	}
	// lib32-* make deps only exist to build the 32-bit x86 split package.
	// They're irrelevant to a cross-arch sysroot build regardless of whether
	// multilib is enabled for the host.
	if cfg != nil && cfg.Values["HOKUTO_CROSS_ARCH"] != "" {
		return true
	}
	return !multilibEnabled(cfg)
}

func dependencyVariantCandidates(pkgName string, cfg *Config) []string {
	preferred := GetSystemVariantForPackage(cfg, pkgName)
	candidates := []string{preferred}
	add := func(v string) {
		for _, existing := range candidates {
			if existing == v {
				return
			}
		}
		candidates = append(candidates, v)
	}

	switch preferred {
	case "optimized":
		add("generic")
		if isMultilibPackage(pkgName) {
			add("multi-optimized")
			add("multi-generic")
		}
	case "generic":
		add("optimized")
		if isMultilibPackage(pkgName) {
			add("multi-generic")
			add("multi-optimized")
		}
	case "multi-optimized":
		add("multi-generic")
		add("optimized")
		add("generic")
	case "multi-generic":
		add("multi-optimized")
		add("generic")
		add("optimized")
	}

	return candidates
}

func findCachedBinaryTarball(pkgName string, cfg *Config) string {
	if _, _, versioned := splitVersionedPackageName(pkgName); versioned {
		tarballPath, _ := findCachedVersionedBinaryTarball(pkgName, cfg)
		return tarballPath
	}
	for _, variant := range dependencyVariantCandidates(pkgName, cfg) {
		tarballPath, _, _ := findNewestTarball(pkgName, variant)
		if tarballPath != "" {
			return tarballPath
		}
	}
	return ""
}

func findCachedBinaryTarballVersion(pkgName, version, revision string, cfg *Config) string {
	arch := GetSystemArchForPackage(cfg, pkgName)
	archivePkgName := canonicalParallelPackageName(pkgName)
	for _, variant := range dependencyVariantCandidates(pkgName, cfg) {
		tarballPath := filepath.Join(BinDir, StandardizeRemoteName(archivePkgName, version, revision, arch, variant))
		if _, err := os.Stat(tarballPath); err == nil {
			return tarballPath
		}
	}
	return ""
}

func findCachedRequestedBinaryTarball(pkgRequest string, cfg *Config) (path, version, revision string, ok bool) {
	name := pkgRequest
	request := ""
	if idx := strings.Index(pkgRequest, "@"); idx != -1 {
		name = pkgRequest[:idx]
		request = pkgRequest[idx+1:]
	}
	if name == "" || request == "" {
		return "", "", "", false
	}
	// A parallel name (glew-2) is looked up as its package's archives.
	name = canonicalParallelPackageName(name)
	version = request
	if lastDash := strings.LastIndex(request, "-"); lastDash != -1 {
		if _, err := strconv.Atoi(request[lastDash+1:]); err == nil {
			version = request[:lastDash]
			revision = request[lastDash+1:]
		}
	}

	arch := GetSystemArchForPackage(cfg, name)
	for _, variant := range dependencyVariantCandidates(name, cfg) {
		pattern := filepath.Join(BinDir, fmt.Sprintf("%s-*-*-*-%s.tar.zst", name, variant))
		matches, _ := filepath.Glob(pattern)
		bestRevision := ""
		bestPath := ""
		for _, match := range matches {
			metadata, _, err := scanTarballMetadata(match)
			if err != nil || metadata["name"] != name || metadata["version"] != version {
				continue
			}
			if metadata["arch"] != "" && metadata["arch"] != arch {
				continue
			}
			candidateRevision := metadata["revision"]
			if revision != "" && candidateRevision != revision {
				continue
			}
			if bestPath == "" || revisionCompare(candidateRevision, bestRevision) > 0 {
				bestPath = match
				bestRevision = candidateRevision
			}
		}
		if bestPath != "" {
			return bestPath, version, bestRevision, true
		}
	}
	return "", version, revision, false
}

func splitVersionedPackageName(pkgName string) (baseName, line string, ok bool) {
	lastDash := strings.LastIndex(pkgName, "-")
	if lastDash == -1 || lastDash == len(pkgName)-1 {
		return "", "", false
	}
	line = pkgName[lastDash+1:]
	if !isNumericVersionLine(line) {
		return "", "", false
	}
	return pkgName[:lastDash], line, true
}

func isNumericVersionLine(line string) bool {
	if line == "" {
		return false
	}
	for _, part := range strings.Split(line, ".") {
		if part == "" {
			return false
		}
		if _, err := strconv.Atoi(part); err != nil {
			return false
		}
	}
	return true
}

func versionMatchesPackageLine(version, line string) bool {
	if !isNumericVersionLine(line) {
		return false
	}
	versionParts := strings.Split(strings.TrimSpace(version), ".")
	lineParts := strings.Split(line, ".")
	if len(versionParts) < len(lineParts) {
		return false
	}
	return compareVersions(strings.Join(versionParts[:len(lineParts)], "."), line) == 0
}

func versionedPackageMajorMatches(pkgName, version string) bool {
	_, line, ok := splitVersionedPackageName(pkgName)
	if !ok {
		return true
	}
	return versionMatchesPackageLine(version, line)
}

// findSourcePackageSatisfying resolves a constrained logical package name to a
// source package in the repositories. Besides the exact name, it recognizes the
// pkg-MAJOR layout used for parallel-installable ABI versions (for example,
// webrtc-audio-processing-1 satisfying webrtc-audio-processing<2.0).
func findSourcePackageSatisfying(name, op, refVersion string) string {
	if op == "" || refVersion == "" {
		return ""
	}

	type sourceCandidate struct {
		name    string
		version string
	}
	seen := make(map[string]bool)
	var candidates []sourceCandidate
	consider := func(candidate, pkgDir string) {
		if candidate == "" || seen[candidate] {
			return
		}
		if candidate != name {
			base, _, ok := splitVersionedPackageName(candidate)
			if !ok || base != name {
				return
			}
		}
		data, err := os.ReadFile(filepath.Join(pkgDir, "version"))
		if err != nil {
			return
		}
		fields := strings.Fields(string(data))
		if len(fields) == 0 || !versionSatisfies(fields[0], op, refVersion) {
			return
		}
		seen[candidate] = true
		candidates = append(candidates, sourceCandidate{name: candidate, version: fields[0]})
	}

	for pkgName, pkgDir := range versionedPkgDirs {
		consider(pkgName, pkgDir)
	}
	for _, repoPath := range filepath.SplitList(repoPaths) {
		repoPath = strings.TrimSpace(repoPath)
		if repoPath == "" {
			continue
		}
		consider(name, filepath.Join(repoPath, name))
		entries, err := os.ReadDir(repoPath)
		if err != nil {
			continue
		}
		prefix := name + "-"
		for _, entry := range entries {
			if entry.IsDir() && strings.HasPrefix(entry.Name(), prefix) {
				consider(entry.Name(), filepath.Join(repoPath, entry.Name()))
			}
		}
	}

	best := ""
	bestVersion := ""
	for _, candidate := range candidates {
		if best == "" || compareVersions(candidate.version, bestVersion) > 0 ||
			(compareVersions(candidate.version, bestVersion) == 0 && candidate.name == name) {
			best = candidate.name
			bestVersion = candidate.version
		}
	}
	return best
}

func revisionCompare(a, b string) int {
	ai, aerr := strconv.Atoi(a)
	bi, berr := strconv.Atoi(b)
	if aerr == nil && berr == nil {
		switch {
		case ai < bi:
			return -1
		case ai > bi:
			return 1
		default:
			return 0
		}
	}
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	default:
		return 0
	}
}

func findCachedVersionedBinaryTarball(pkgName string, cfg *Config) (string, bool) {
	baseName, line, ok := splitVersionedPackageName(pkgName)
	if !ok {
		return "", false
	}

	arch := GetSystemArchForPackage(cfg, pkgName)
	for _, variant := range dependencyVariantCandidates(pkgName, cfg) {
		pattern := filepath.Join(BinDir, fmt.Sprintf("%s-*-*-*-%s.tar.zst", baseName, variant))
		matches, err := filepath.Glob(pattern)
		if err != nil {
			continue
		}

		var bestPath, bestVersion, bestRevision string
		for _, match := range matches {
			metadata, _, err := scanTarballMetadata(match)
			if err != nil {
				debugf("Skipping cached tarball %s: failed to read metadata: %v\n", match, err)
				continue
			}
			if metadata["name"] != baseName {
				continue
			}
			if metadata["arch"] != "" && metadata["arch"] != arch {
				continue
			}
			if IdentifyVariant(metadata["name"], metadata["generic"] == "1", metadata["multilib"] == "1") != variant {
				continue
			}
			version := metadata["version"]
			if requestedVersion := parallelPackageVersion(pkgName); requestedVersion != "" && version != requestedVersion {
				continue
			}
			if !versionMatchesPackageLine(version, line) {
				continue
			}
			revision := metadata["revision"]
			if revision == "" {
				revision = "1"
			}
			if bestPath == "" || compareVersions(version, bestVersion) > 0 ||
				(compareVersions(version, bestVersion) == 0 && revisionCompare(revision, bestRevision) > 0) {
				bestPath = match
				bestVersion = version
				bestRevision = revision
			}
		}
		if bestPath != "" {
			return bestPath, true
		}
	}

	return "", false
}

func depSpecsFromNames(names []string) []DepSpec {
	deps := make([]DepSpec, 0, len(names))
	for _, name := range names {
		if parsed, err := parseDependsData([]byte(name + "\n")); err == nil {
			deps = append(deps, parsed...)
		}
	}
	return deps
}

// repoEntryHasDependencyMetadata distinguishes a dependency-free package from
// an older index entry that was never scanned. Keep accepting populated legacy
// entries, while current entries may legitimately contain an empty Depends list.
func repoEntryHasDependencyMetadata(entry RepoEntry) bool {
	return entry.MetadataVersion >= repoEntryDependsMetadataVersion || len(entry.Depends) > 0
}

func resolveBinaryDependenciesFromArchive(pkgName string, cfg *Config, remoteIndex []RepoEntry, allowRemote bool) ([]DepSpec, bool, error) {
	deps, found, err := archiveDependencySpecs(pkgName, cfg, remoteIndex, allowRemote)
	return expandArchiveEquivalentDependencies(deps, pkgName), found, err
}

// expandArchiveEquivalentDependencies gives a binary package's dependencies
// the same equivalence alternatives a recipe's get. Without them binary
// kcmutils asked for plain kcoreaddons while the sonic packages of the same
// run had chosen sonic-frameworks-core-addons, and the two conflicted on
// install. deps may come from a cache that must not change, so a copy is
// expanded.
func expandArchiveEquivalentDependencies(deps []DepSpec, consumer string) []DepSpec {
	if len(deps) == 0 {
		return deps
	}
	if at := strings.Index(consumer, "@"); at != -1 {
		consumer = consumer[:at]
	}
	return expandPackageEquivalentDependencies(append([]DepSpec(nil), deps...), consumer)
}

// archiveDependencySpecs reads a binary package's dependencies from a cached
// archive or the remote index, without equivalence expansion.
func archiveDependencySpecs(pkgName string, cfg *Config, remoteIndex []RepoEntry, allowRemote bool) ([]DepSpec, bool, error) {
	lookupName := pkgName
	if idx := strings.Index(pkgName, "@"); idx != -1 {
		lookupName = pkgName[:idx]
	}

	tarballPath := ""
	if strings.Contains(pkgName, "@") {
		tarballPath, _, _, _ = findCachedRequestedBinaryTarball(pkgName, cfg)
	} else {
		tarballPath = findCachedBinaryTarball(lookupName, cfg)
	}
	if tarballPath != "" {
		deps, err := scanTarballDependencySpecs(tarballPath)
		if err != nil {
			return nil, true, fmt.Errorf("failed to scan dependencies from %s: %w", filepath.Base(tarballPath), err)
		}
		return deps, true, nil
	}

	if !allowRemote {
		return nil, false, nil
	}

	if allowRemote && len(remoteIndex) == 0 && BinaryMirror != "" {
		if idx, err := GetCachedRemoteIndex(cfg); err == nil {
			remoteIndex = idx
		} else {
			debugf("Failed to fetch remote index for %s dependency fallback: %v\n", lookupName, err)
		}
	}

	if len(remoteIndex) == 0 {
		return nil, false, nil
	}

	entryRef, err := GetRemotePackageEntry(pkgName, cfg, remoteIndex)
	if err != nil {
		return nil, false, nil
	}
	entry := *entryRef

	if repoEntryHasDependencyMetadata(entry) {
		return append(depSpecsFromNames(entry.Depends), depSpecsFromNames(entry.PostInstallDepends)...), true, nil
	}

	if err := fetchSpecificBinaryPackage(entry.Name, entry.Version, entry.Revision, entry.Variant, cfg, !Debug, entry.B3Sum, false); err != nil {
		return nil, true, fmt.Errorf("failed to fetch %s for dependency resolution: %w", lookupName, err)
	}

	arch := GetSystemArchForPackage(cfg, entry.Name)
	tarballName := StandardizeRemoteName(entry.Name, entry.Version, entry.Revision, arch, entry.Variant)
	tarballPath = filepath.Join(BinDir, tarballName)
	deps, err := scanTarballDependencySpecs(tarballPath)
	if err != nil {
		return nil, true, fmt.Errorf("failed to scan dependencies from %s: %w", tarballName, err)
	}
	return deps, true, nil
}

func splitDependencySourceCandidates(pkgName string) []string {
	var candidates []string
	add := func(name string) {
		if name == "" || name == pkgName {
			return
		}
		for _, existing := range candidates {
			if existing == name {
				return
			}
		}
		candidates = append(candidates, name)
	}

	if strings.HasPrefix(pkgName, "lib32-") {
		add(strings.TrimPrefix(pkgName, "lib32-"))
	}
	return candidates
}

func splitPackageNamesFromDir(pkgDir string) []string {
	seen := make(map[string]bool)
	var names []string
	add := func(name string) {
		name = strings.TrimSpace(name)
		if name == "" || seen[name] {
			return
		}
		seen[name] = true
		names = append(names, name)
	}

	if entries, err := os.ReadDir(pkgDir); err == nil {
		for _, entry := range entries {
			if entry.IsDir() {
				continue
			}
			if name, ok := strings.CutPrefix(entry.Name(), "depends."); ok {
				add(name)
			}
		}
	}

	splitDir := filepath.Join(pkgDir, "split")
	if entries, err := os.ReadDir(splitDir); err == nil {
		for _, entry := range entries {
			if !entry.IsDir() {
				continue
			}
			dependsPath := filepath.Join(splitDir, entry.Name(), "depends")
			if fi, err := os.Stat(dependsPath); err == nil && !fi.IsDir() {
				add(entry.Name())
			}
		}
	}

	sort.Strings(names)
	return names
}

type splitSourceEntry struct {
	sourcePkg string
	sourceDir string
}

var (
	splitPackageCacheMu  sync.RWMutex
	splitPackageCacheKey string
	splitPackageCacheMap map[string]splitSourceEntry
)

func getSplitPackageCache(repoPathsKey string) map[string]splitSourceEntry {
	splitPackageCacheMu.RLock()
	if splitPackageCacheKey == repoPathsKey && splitPackageCacheMap != nil {
		m := splitPackageCacheMap
		splitPackageCacheMu.RUnlock()
		return m
	}
	splitPackageCacheMu.RUnlock()

	splitPackageCacheMu.Lock()
	defer splitPackageCacheMu.Unlock()
	if splitPackageCacheKey == repoPathsKey && splitPackageCacheMap != nil {
		return splitPackageCacheMap
	}

	newMap := make(map[string]splitSourceEntry)
	paths := filepath.SplitList(repoPathsKey)
	for _, repoPath := range paths {
		repoPath = strings.TrimSpace(repoPath)
		if repoPath == "" {
			continue
		}
		entries, err := os.ReadDir(repoPath)
		if err != nil {
			continue
		}
		for _, entry := range entries {
			if !entry.IsDir() {
				continue
			}
			pkgDir := filepath.Join(repoPath, entry.Name())
			for _, splitName := range splitPackageNamesFromDir(pkgDir) {
				if _, exists := newMap[splitName]; !exists {
					newMap[splitName] = splitSourceEntry{
						sourcePkg: entry.Name(),
						sourceDir: pkgDir,
					}
				}
			}
		}
	}
	splitPackageCacheKey = repoPathsKey
	splitPackageCacheMap = newMap
	return newMap
}

func findSplitPackageSource(pkgName string) (sourcePkg string, sourceDir string, ok bool) {
	lookupNames := []string{pkgName}
	if canonicalName := canonicalParallelPackageName(pkgName); canonicalName != pkgName {
		lookupNames = append(lookupNames, canonicalName)
	}
	for _, prefix := range []string{"aarch64-", "x86_64-"} {
		if strings.HasPrefix(pkgName, prefix) {
			lookupNames = append(lookupNames, strings.TrimPrefix(pkgName, prefix))
			break
		}
	}
	for historicalName, historicalDir := range versionedPkgDirs {
		for _, splitName := range splitPackageNamesFromDir(historicalDir) {
			for _, lookupName := range lookupNames {
				if splitName == lookupName {
					return historicalName, historicalDir, true
				}
			}
		}
	}

	cache := getSplitPackageCache(repoPaths)
	for _, lookupName := range lookupNames {
		if entry, found := cache[lookupName]; found {
			return entry.sourcePkg, entry.sourceDir, true
		}
	}
	return "", "", false
}

func findSplitDependencySource(pkgName string) (string, bool) {
	if sourcePkg, _, ok := findSplitPackageSource(pkgName); ok {
		return sourcePkg, true
	}
	for _, candidate := range splitDependencySourceCandidates(pkgName) {
		if _, err := findPackageMetadataDir(candidate); err == nil {
			return candidate, true
		}
	}
	return "", false
}

func dependencyBinaryAvailable(pkgName string, cfg *Config, noRemote bool) bool {
	lookupName := pkgName
	if idx := strings.Index(pkgName, "@"); idx != -1 {
		lookupName = pkgName[:idx]
	}

	if lookupName == pkgName && lockExceeded(pkgName) {
		_, ok, err := locateBinaryPackageTarball(pkgName, cfg, noRemote)
		return ok && err == nil
	}

	if _, ok := findCachedVersionedBinaryTarball(lookupName, cfg); ok {
		return true
	}

	if version, revision, err := getRepoVersion2(lookupName); err == nil {
		outputName := getOutputPackageName(lookupName, cfg)
		if findCachedBinaryTarballVersion(outputName, version, revision, cfg) != "" {
			return true
		}
	} else if findCachedBinaryTarball(lookupName, cfg) != "" {
		logKey := strings.Join([]string{BinDir, repoPaths, BinaryMirror, lookupName, err.Error()}, "\x00")
		if _, loaded := dependencyBinaryVersionlessLogOnce.LoadOrStore(logKey, true); !loaded {
			debugf("Using versionless cached binary availability check for %s: %v\n", lookupName, err)
		}
		return true
	}
	if noRemote || BinaryMirror == "" {
		return false
	}

	index, err := GetCachedRemoteIndex(cfg)
	if err != nil {
		debugf("Skipping remote binary availability check for %s: %v\n", lookupName, err)
		return false
	}
	_, err = GetRemotePackageEntry(lookupName, cfg, index)
	return err == nil
}

// tarballDependencyCache memoizes scanTarballDependencySpecs per archive path:
// depends sits near the end of a package, so each scan decompresses nearly
// the whole archive.
var tarballDependencyCache sync.Map // path -> []DepSpec

// recordedBinaryDependencySpecs returns the dependencies recorded in the binary
// package that will be installed for pkgName. They include the libraries found
// when the package was made, which its recipe may not list (rust's cargo links
// libssh2), so a dependency installed from a binary needs them in addition to
// the recipe's. Unknown or unreadable packages contribute nothing.
func recordedBinaryDependencySpecs(pkgName string, cfg *Config, noRemote bool) []DepSpec {
	if strings.Contains(pkgName, "@") {
		return nil
	}
	version, revision, err := getRepoVersion2(pkgName)
	if err != nil {
		return nil
	}
	outputName := getOutputPackageName(pkgName, cfg)
	if tarballPath := findCachedBinaryTarballVersion(outputName, version, revision, cfg); tarballPath != "" {
		if cached, ok := tarballDependencyCache.Load(tarballPath); ok {
			return cached.([]DepSpec)
		}
		deps, err := scanTarballDependencySpecs(tarballPath)
		if err != nil {
			debugf("Ignoring recorded dependencies of %s: %v\n", filepath.Base(tarballPath), err)
			return nil
		}
		tarballDependencyCache.Store(tarballPath, deps)
		return deps
	}
	if noRemote || BinaryMirror == "" {
		return nil
	}
	index, err := GetCachedRemoteIndex(cfg)
	if err != nil {
		return nil
	}
	// The exact recipe version first; otherwise the entry that made
	// dependencyBinaryAvailable report a binary.
	entry, err := GetRemotePackageEntry(outputName+"@"+version+"-"+revision, cfg, index)
	if err != nil {
		if entry, err = GetRemotePackageEntry(pkgName, cfg, index); err != nil {
			return nil
		}
	}
	if !repoEntryHasDependencyMetadata(*entry) {
		return nil
	}
	return depSpecsFromNames(entry.Depends)
}

// settleEquivalentChoices makes parentPkg's choices between equivalent
// packages before its dependencies are explored. The run shares one choice
// per pair (alternativeDepCache), so otherwise the first dependency to reach
// the pair (a KDE framework preferring kcoreaddons) would decide it for the
// sonic package that pulled it in.
func settleEquivalentChoices(deps []DepSpec, yes bool, cfg *Config, parentPkg string) error {
	for _, dep := range deps {
		if isPackageEquivalentAlternative(dep) {
			if _, err := resolveAlternativeDep(dep, yes, cfg, parentPkg); err != nil {
				return err
			}
		}
	}
	return nil
}

func resolveDependencyList(parentPkg string, deps []DepSpec, visited map[string]bool, plan *[]string, force bool, yes bool, cfg *Config, remoteIndex []RepoEntry, allowRemote bool) error {
	// A package's own choices between equivalents (kcoreaddons or
	// sonic-frameworks-core-addons) are made before its dependencies are
	// explored: the run shares one choice per pair, and otherwise the first
	// dependency to reach the pair (a KDE framework preferring kcoreaddons)
	// would decide it for the sonic package that pulled it in.
	if err := settleEquivalentChoices(deps, yes, cfg, parentPkg); err != nil {
		return err
	}
	for _, dep := range deps {
		if dep.Make || dep.Optional || dep.Rebuild || dep.PostInstall || dep.Suggest {
			continue
		}
		// "cross" lines are for cross builds. A cross-system package
		// (aarch64-foo) is the exception: they are its real dependencies.
		if (dep.Cross || dep.CrossNative) && cfg.Values["HOKUTO_CROSS_ARCH"] == "" && archPrefixOf(parentPkg) == "" {
			continue
		}

		depName := dep.Name
		if len(dep.Alternatives) > 0 {
			resolved, err := resolveAlternativeDep(dep, yes, cfg, parentPkg)
			if err != nil {
				return fmt.Errorf("failed to resolve alternative dependency for %s: %w", parentPkg, err)
			}
			depName = resolved
		}

		if !force {
			if findInstalledDependencySatisfying(depName, dep.Op, dep.Version) != "" {
				continue
			}
		}
		// A constraint the current release does not meet (glew<2.3) is met
		// by an older release from the mirror, installed next to it.
		if allowRemote {
			if pinned, ok := pinnedReleaseFor(depName, dep.Op, dep.Version, cfg, remoteIndex); ok {
				if err := resolveBinaryDependencies(pinned, visited, plan, force, yes, cfg, remoteIndex, allowRemote); err != nil {
					return err
				}
				continue
			}
		}
		depName = wildcardMajorDependencyName(depName, dep.Op, dep.Version)

		if err := resolveBinaryDependencies(depName, visited, plan, force, yes, cfg, remoteIndex, allowRemote); err != nil {
			return err
		}
	}
	return nil
}

// resolveBinaryDependencies recursively finds missing dependencies for a package.
// It populates 'plan' with the names of packages that need to be installed, in topological order.
// 'visited' tracks packages processed in this specific resolution pass to prevent cycles.
// cfg is used to check if multilib is enabled and resolve package names accordingly.

func resolveBinaryDependencies(pkgName string, visited map[string]bool, plan *[]string, force bool, yes bool, cfg *Config, remoteIndex []RepoEntry, allowRemote bool) error {
	// 1. Cycle detection
	if visited[pkgName] {
		return nil
	}
	visited[pkgName] = true

	// 2. Check if already installed
	// If the package is already installed, we don't need to do anything for it
	// or its dependencies (assuming installed packages are consistent).
	// Skip this check if force is enabled.
	if !force && checkPackageExactMatch(pkgName) {
		return nil
	}
	if !force && isMetaPackageInstalled(pkgName) {
		return nil
	}

	if meta, ok := findMetaPackage(pkgName); ok {
		if err := resolveDependencyList(pkgName, meta.Depends, visited, plan, force, yes, cfg, remoteIndex, allowRemote); err != nil {
			return err
		}
		return nil
	}
	if meta, ok := findRemoteMetaPackage(pkgName, cfg, remoteIndex, allowRemote); ok {
		if err := resolveDependencyList(pkgName, meta.Depends, visited, plan, force, yes, cfg, remoteIndex, allowRemote); err != nil {
			return err
		}
		return nil
	}

	// 3. Remote Resolution (Priority if remoteIndex is provided)
	// If the user requested --remote (implied by non-empty remoteIndex), we prioritize
	// the remote package's dependencies over the local source definition.
	if allowRemote && len(remoteIndex) > 0 {
		if _, entryErr := GetRemotePackageEntry(pkgName, cfg, remoteIndex); entryErr == nil {
			// Unmark visited to allow resolveRemoteDependencies to handle it
			delete(visited, pkgName)
			if err := resolveRemoteDependencies(pkgName, visited, plan, force, yes, cfg, remoteIndex); err != nil {
				return fmt.Errorf("remote resolution failed for %s: %w", pkgName, err)
			}
			return nil
		}
		// If not found in remote, fall through to local source check
	}

	// 4. Find source directory to read 'depends' file
	// We rely on the source repo metadata to know what the binary dependencies are.
	lookupName := pkgName
	if idx := strings.Index(pkgName, "@"); idx != -1 {
		lookupName = pkgName[:idx]
	}
	pkgDir, err := findPackageMetadataDir(lookupName)
	if err != nil {
		if _, sourceDir, ok := findSplitPackageSource(lookupName); ok {
			deps, err := parsePackageDependsFile(sourceDir, lookupName)
			if err != nil {
				return fmt.Errorf("failed to parse depends for split package %s: %w", pkgName, err)
			}
			if err := resolveDependencyList(pkgName, deps, visited, plan, force, yes, cfg, remoteIndex, allowRemote); err != nil {
				return err
			}
			if !force && findInstalledSatisfying(pkgName, "", "") != "" {
				return nil
			}
			*plan = append(*plan, pkgName)
			return nil
		}
		if sourcePkg, ok := findSplitDependencySource(pkgName); ok {
			if err := resolveBinaryDependencies(sourcePkg, visited, plan, force, yes, cfg, remoteIndex, allowRemote); err != nil {
				return err
			}
			if !force && findInstalledSatisfying(pkgName, "", "") != "" {
				return nil
			}
			*plan = append(*plan, pkgName)
			return nil
		}
		deps, found, depErr := resolveBinaryDependenciesFromArchive(pkgName, cfg, remoteIndex, allowRemote)
		if depErr != nil {
			return depErr
		}
		if !found {
			if allowRemote && len(remoteIndex) > 0 {
				arch := GetSystemArchForPackage(cfg, pkgName)
				variant := GetSystemVariantForPackage(cfg, pkgName)
				return fmt.Errorf("cannot resolve dependencies for %s: package is not available in the remote index for %s (%s), and source not found in HOKUTO_PATH", pkgName, arch, variant)
			}
			return fmt.Errorf("cannot resolve dependencies for %s: source not found in HOKUTO_PATH", pkgName)
		}
		if err := resolveDependencyList(pkgName, deps, visited, plan, force, yes, cfg, remoteIndex, allowRemote); err != nil {
			return err
		}
		*plan = append(*plan, pkgName)
		return nil
	}

	// 4. Parse dependencies
	deps, err := parseDependsFile(pkgDir)
	if err != nil {
		return fmt.Errorf("failed to parse depends for %s: %w", pkgName, err)
	}

	// 5. Recurse for each dependency
	if err := resolveDependencyList(pkgName, deps, visited, plan, force, yes, cfg, remoteIndex, allowRemote); err != nil {
		return err
	}

	// 6. Add current package to plan (Post-order traversal)
	// This ensures dependencies are listed before the package that needs them.
	*plan = append(*plan, pkgName)
	return nil
}

// newPackage creates a minimal package skeleton in $newPackageDir/<pkg>.
// - creates directory $newPackageDir/<pkg>
// - creates build, version, sources files with the right modes and contents

func resolveMissingDeps(pkgName string, processed map[string]bool, missing *[]string, forceBuild map[string]bool, cfg *Config, noRemote bool) error {

	// 1. Mark this package as processed to prevent infinite recursion
	if processed[pkgName] {
		return nil
	}
	processed[pkgName] = true

	// An installed package is not necessarily complete: force removal may have
	// removed one of its runtime dependencies. Continue walking its dependency
	// graph and only skip adding the package itself to the missing/build list at
	// the end of this function.
	if !forceBuild[pkgName] && isMetaPackageInstalled(pkgName) {
		return nil
	}

	if meta, ok := findMetaPackage(pkgName); ok {
		for _, dep := range meta.Depends {
			if dep.Make || dep.Optional || dep.Rebuild || dep.PostInstall || dep.Suggest {
				continue
			}
			depName := dep.Name
			if len(dep.Alternatives) > 0 {
				resolved, err := resolveAlternativeDep(dep, false, cfg, pkgName)
				if err != nil {
					return fmt.Errorf("failed to resolve alternative dependency: %w", err)
				}
				depName = resolved
			}
			if err := resolveMissingDeps(depName, processed, missing, forceBuild, cfg, noRemote); err != nil {
				return err
			}
		}
		return nil
	}

	// In a cross session a plain package that is not a cross target is a
	// native one (a host tool such as glycin): its binary is the host's,
	// not an aarch64 package of that name.
	pkgCfg := packageBuildConfig(pkgName, cfg)
	binaryAvailableForPkg := !forceBuild[pkgName] && dependencyBinaryAvailable(pkgName, pkgCfg, noRemote) &&
		!crossToolchainBinaryUnusable(pkgName, pkgCfg, noRemote)

	// --- 3. Find the Package Source Directory (pkgDir) ---
	pkgDir, err := findPackageMetadataDir(pkgName)
	var dependencies []DepSpec
	if err != nil {
		archiveDeps, found, depErr := resolveBinaryDependenciesFromArchive(pkgName, pkgCfg, nil, !noRemote)
		if depErr != nil {
			return depErr
		}
		if !found {
			if sourcePkg, ok := findSplitDependencySource(pkgName); ok {
				// pkgName (e.g. "aarch64-libelf") already carries the target
				// arch prefix, so its source recipe ("elfutils") is a genuine
				// cross target too -- not the redundant native duplicate a
				// plain, unprefixed split dependency would resolve to.
				if dependencyNameHasCrossPrefix(pkgName, cfg) {
					if cfg.CrossOutputPackages == nil {
						cfg.CrossOutputPackages = make(map[string]bool)
					}
					cfg.CrossOutputPackages[sourcePkg] = true
				}
				if err := resolveMissingDeps(sourcePkg, processed, missing, forceBuild, cfg, noRemote); err != nil {
					return err
				}
				if !isPackageInstalled(pkgName) {
					*missing = append(*missing, pkgName)
				}
				return nil
			}
			return err
		}
		dependencies = archiveDeps
	} else {
		// --- 4. Parse the depends file (Now that we have the confirmed pkgDir) ---
		// Check if a depends file exists in the located pkgDir.
		dependencies, err = parseDependsFile(pkgDir)
		if err != nil {
			return fmt.Errorf("failed to parse dependencies for %s: %w", pkgName, err)
		}
		if binaryAvailableForPkg && !isPackageInstalled(pkgName) {
			// The binary's recorded dependencies get the recipe's equivalence
			// alternatives too: plain kcoreaddons from binary kcmutils was
			// planned next to the sonic-frameworks-core-addons the run chose.
			dependencies = append(dependencies, expandArchiveEquivalentDependencies(recordedBinaryDependencySpecs(pkgName, pkgCfg, noRemote), pkgName)...)
		}
	}

	// A host tool and its cross runtime used together must match.
	noteCrossToolchainPairs(dependencies, cfg)

	// This package's own choices between equivalents come before its
	// dependencies are explored, as in resolveDependencyList.
	settleEquivalentChoices(dependencies, false, cfg, pkgName)

	// --- 5. Recursively check all dependencies ---
	for _, dep := range dependencies {
		if dep.RuntimeOnly || dep.PostInstall || dep.Suggest {
			continue
		}
		// makeopt is satisfied only by an already installed package or an
		// available binary. It must never pull source into the build graph.
		if dep.MakeOpt {
			continue
		}
		if dep.Optional && !forceBuild[pkgName] {
			continue
		}

		// A cross package (aarch64-gdk-pixbuf) also records the host tools of
		// its own cross build ("glycin cross"); using it needs none of them,
		// and following one pulls in that tool's own build dependencies. A
		// cross package that is built here (aarch64-rust) needs them.
		usedAsBinary := (binaryAvailableForPkg || isPackageInstalled(pkgName)) && !forceBuild[pkgName]
		if usedAsBinary && hostLineOfCrossSystemPackage(pkgName, dep.Name) {
			continue
		}

		// New filtering: skip cross dependencies if not cross-compiling
		if dep.Cross && cfg.Values["HOKUTO_CROSS_ARCH"] == "" {
			continue
		}

		// New filtering: skip crossnative dependencies unless we are in a cross-native build
		// (Cross-native build = HOKUTO_CROSS_ARCH set AND HOKUTO_CROSS_SYSTEM unset/empty)
		if dep.CrossNative {
			if cfg.Values["HOKUTO_CROSS_ARCH"] == "" {
				continue // Skip on native
			}
			if cfg.Values["HOKUTO_CROSS_SYSTEM"] == "1" {
				continue // Skip on cross-system (toolchain) build
			}
		}

		// FILTER: ignore a cross-tagged dependency that names a *different*
		// architecture (e.g. "x86_64-gcc cross make" while targeting arm64).
		// A bare cross-tagged name is kept: it's a host tool the cross build
		// needs. See crossDependencyTargetsOtherArch.
		if dep.Cross && crossDependencyTargetsOtherArch(dep.Name, cfg) {
			continue
		}

		// FILTER: a cross build only honors dependencies that say they're for
		// the cross target. See crossBuildIgnoresDependency.
		if crossBuildIgnoresDependency(dep, cfg) {
			continue
		}

		// Make dependencies are only needed when the parent package will be
		// built from source. Decide that before resolving alternatives so a
		// binary/installed parent cannot trigger a prompt for an unused dep.
		if dep.Make && (isPackageInstalled(pkgName) || binaryAvailableForPkg) && !forceBuild[pkgName] {
			continue
		}

		depName := dep.Name

		// Resolve alternative dependencies if present
		if len(dep.Alternatives) > 0 {
			resolved, err := resolveAlternativeDep(dep, false, cfg, pkgName) // resolveMissingDeps doesn't have yes flag, use false
			if err != nil {
				return fmt.Errorf("failed to resolve alternative dependency: %w", err)
			}
			depName = resolved
		}
		depName = wildcardMajorDependencyName(depName, dep.Op, dep.Version)

		// Safety check: a package cannot depend on itself. In a cross build,
		// a bare cross dependency on its own name is the native package, a
		// host tool the build runs (wayland needs the host's
		// wayland-scanner): installCrossHostTools installs it first.
		if sameSourcePackage(depName, pkgName) {
			if dep.Cross {
				noteCrossHostTool(depName, cfg)
			}
			continue
		}

		if shouldSkipMultilibMakeDep(dep, depName, cfg) {
			continue
		}

		noteCrossHostTool(depName, cfg)

		// CHECK VERSION CONSTRAINTS & FETCH IF NEEDED
		if dep.Op != "" && dep.Version != "" {
			// 1. Check if any satisfying package is ALREADY INSTALLED (including renamed ones)
			satisfyingPkg := findInstalledDependencySatisfying(depName, dep.Op, dep.Version)
			if satisfyingPkg != "" {
				// Great, a satisfying version is already installed (maybe it's depName-MAJOR)
				depName = satisfyingPkg
			} else if satisfyingSource := findSourcePackageSatisfying(depName, dep.Op, dep.Version); satisfyingSource != "" {
				depName = satisfyingSource
			} else {
				// 2. Not installed or doesn't satisfy. Check the current repository version.
				repoVer, _, err := getRepoVersion2(depName)
				if err != nil {
					if _, _, versioned := splitVersionedPackageName(depName); versioned {
						renamed, prepareErr := prepareConstrainedDependencySource(depName, dep.Op, dep.Version)
						if prepareErr != nil {
							return fmt.Errorf("failed to prepare versioned package %s: %w", depName, prepareErr)
						}
						depName = renamed
					}
				} else {
					if !versionSatisfies(repoVer, dep.Op, dep.Version) {
						// Repo version doesn't satisfy. Fetch from git history.
						renamed, err := prepareConstrainedDependencySource(depName, dep.Op, dep.Version)
						if err != nil {
							return fmt.Errorf("failed to prepare versioned package %s@%s%s: %w", depName, dep.Op, dep.Version, err)
						}
						depName = renamed
					}
				}
			}
		}

		if err := resolveMissingDeps(depName, processed, missing, forceBuild, cfg, noRemote); err != nil {
			// Propagate the error up
			return err
		}
	}

	// --- 6. Add the missing package to the list ---
	// Only *after* checking all dependencies, we check if the
	// package itself is installed. If it is, we're done.
	if isPackageInstalled(pkgName) {
		return nil
	}

	// If it's not installed, *then* we add it to the list.
	*missing = append(*missing, pkgName)

	return nil
}

// isPackageInstalled checks if a package is currently installed.
// This is the function called by the dependency resolver (resolveMissingDeps).

func parseDependsFile(pkgDir string) ([]DepSpec, error) {
	if _, err := loadPackageEquivalentPairs(); err != nil {
		return nil, err
	}
	dependsPath := filepath.Join(pkgDir, "depends")
	content, err := os.ReadFile(dependsPath)
	if err != nil {
		if os.IsNotExist(err) {
			return []DepSpec{}, nil // No depends file is valid.
		}
		return nil, fmt.Errorf("failed to read depends file: %w", err)
	}
	deps, err := parseDependsData(content)
	if err != nil {
		return nil, err
	}
	return expandPackageEquivalentDependencies(deps, filepath.Base(pkgDir)), nil
}

func parsePackageDependsFile(pkgDir, pkgName string) ([]DepSpec, error) {
	if _, err := loadPackageEquivalentPairs(); err != nil {
		return nil, err
	}
	dependsPath := findPackageMetadataFile(pkgDir, pkgName, "depends")
	content, err := os.ReadFile(dependsPath)
	if err != nil {
		if os.IsNotExist(err) {
			return []DepSpec{}, nil
		}
		return nil, fmt.Errorf("failed to read depends file: %w", err)
	}
	deps, err := parseDependsData(content)
	if err != nil {
		return nil, err
	}
	return expandPackageEquivalentDependencies(deps, pkgName), nil
}

func resolveRemoteDependencies(pkgName string, visited map[string]bool, plan *[]string, force bool, yes bool, cfg *Config, remoteIndex []RepoEntry) error {
	// 1. Cycle detection
	if visited[pkgName] {
		return nil
	}
	visited[pkgName] = true

	// 2. Check installed (skip if force)
	if !force && checkPackageExactMatch(pkgName) {
		return nil
	}

	// 3. Find in remote index
	entryRef, err := GetRemotePackageEntry(pkgName, cfg, remoteIndex)
	if err != nil {
		return err // Error now contains specific "not found" message
	}
	// Copy to local variable since we use entry a lot
	var entry = *entryRef

	var deps []DepSpec
	if repoEntryHasDependencyMetadata(entry) {
		// Optimization: Use pre-resolved dependencies from index
		deps = depSpecsFromNames(entry.Depends)
		// The post-install dependencies too (metadata version 4): the hook
		// would install them anyway, so the plan, its summary and its
		// download list are complete only with them.
		deps = append(deps, depSpecsFromNames(entry.PostInstallDepends)...)
	} else {
		// Fallback: Fetch binary package to read depends (older index or missing info)
		if err := fetchSpecificBinaryPackage(entry.Name, entry.Version, entry.Revision, entry.Variant, cfg, !Debug, entry.B3Sum, false); err != nil {
			return fmt.Errorf("failed to fetch remote package for dependency resolution (%s): %v", pkgName, err)
		}

		tarballName := entry.Filename
		if tarballName == "" {
			tarballName = StandardizeRemoteName(entry.Name, entry.Version, entry.Revision, entry.Arch, entry.Variant)
		}
		tarballPath := filepath.Join(BinDir, tarballName)

		// 5. Scan metadata (pkginfo and depends)
		scan, err := scanTarballFull(tarballPath)
		if err != nil {
			return fmt.Errorf("failed to scan metadata from %s: %w", tarballName, err)
		}

		deps = append(depSpecsFromNames(scan.deps), depSpecsFromNames(scan.postInstallDeps)...)
	}

	deps = expandArchiveEquivalentDependencies(deps, pkgName)

	// 7. Recurse
	if err := resolveDependencyList(pkgName, deps, visited, plan, force, yes, cfg, remoteIndex, true); err != nil {
		return err
	}

	// 8. Add to plan
	*plan = append(*plan, pkgName)
	return nil
}

// resolveAlternativeDep resolves an alternative dependency by checking which alternatives are available
// and prompting the user to choose. Returns the chosen package name.
// Uses a cache to avoid prompting multiple times for the same alternative set.
func resolveAlternativeDep(dep DepSpec, yes bool, cfg *Config, requestingPkg ...string) (string, error) {
	if len(dep.Alternatives) < 2 {
		// Not an alternative dependency, return the name as-is
		return dep.Name, nil
	}

	cacheKey := alternativeDepCacheKey(dep)

	// Check cache first
	if cached, ok := cachedAlternativeDep(dep); ok {
		return cached, nil
	}

	// Check which alternatives are available (installed or can be found in repos)
	// Separate installed from available in repos for priority handling
	var installed []string
	var available []string
	for _, altName := range dep.Alternatives {
		if shouldSkipMultilibMakeDep(dep, altName, cfg) {
			continue
		}

		// Check if installed first (prioritize installed).
		// Alternatives currently don't support version constraints, but for this
		// explicit alternative selection any installed ABI-suffixed variant counts.
		if sat := findInstalledPackageVariant(altName); sat != "" {
			installed = append(installed, sat)
			available = append(available, sat)
			continue
		}
		// A split output may have no standalone source directory while still
		// being directly installable from the local binary cache.
		if findCachedBinaryTarball(altName, cfg) != "" {
			available = append(available, altName)
			continue
		}
		// Split outputs such as lib32-nvidia-utils may be buildable from a
		// parent source package even though they have no standalone directory.
		if _, _, ok := findSplitPackageSource(altName); ok {
			available = append(available, altName)
			continue
		}
		// Check if can be found in repos
		if _, err := findPackageMetadataDir(altName); err == nil {
			available = append(available, altName)
			continue
		}
		// A binary-only or split package can exist solely in the remote index.
		// The build command has normally fetched this index already, so this is
		// process-local and does not add another network request.
		if index, err := GetCachedRemoteIndex(cfg); err == nil {
			if _, err := GetRemotePackageEntry(altName, cfg, index); err == nil {
				available = append(available, altName)
			}
		}
	}

	if len(available) == 0 {
		return "", fmt.Errorf("none of the alternative dependencies are available: %s", strings.Join(dep.Alternatives, ", "))
	}

	// If any are installed, automatically use the first installed one
	if len(installed) > 0 {
		alternativeDepCache[cacheKey] = installed[0]
		return installed[0], nil
	}

	// Otherwise the choice hokuto.prefer makes for every such dependency.
	if preferred := preferredAlternative(available); preferred != "" {
		alternativeDepCache[cacheKey] = preferred
		return preferred, nil
	}

	// Repository equivalence pairs have a declared preference order and do not
	// need an interactive provider choice. The installed-provider preference
	// above still wins when either equivalent is already present.
	if isPackageEquivalentAlternative(dep) {
		choice := available[0]
		// An install of the replacement side (sonic-desktop) prefers it for
		// every consumer, whatever order a published package recorded.
		if preferEquivalentReplacements.Load() {
			if pair, ok := packageEquivalentPairFor(dep.Alternatives[0]); ok && slices.Contains(available, pair.Replacement) {
				choice = pair.Replacement
			}
		}
		alternativeDepCache[cacheKey] = choice
		return choice, nil
	}

	// If only one is available (and not installed), use it automatically and cache it
	if len(available) == 1 {
		alternativeDepCache[cacheKey] = available[0]
		return available[0], nil
	}

	// A build-only choice between toolchains (rust | rustup, go | go-bin)
	// does not need asking: the first listed one with a binary package is
	// installed for the build and removed afterwards. Runtime choices (which
	// Vulkan driver, which kernel) depend on the machine and are still asked.
	if dep.Make {
		for _, alt := range available {
			if alternativeHasBinary(alt, cfg) {
				alternativeDepCache[cacheKey] = alt
				return alt, nil
			}
		}
	}

	// Multiple alternatives available (none installed) - prompt user
	if yes || GlobalAssumeYes {
		// In --yes mode, use the first available alternative and cache it
		alternativeDepCache[cacheKey] = available[0]
		return available[0], nil
	}

	// Prompt user to choose
	interactiveMu.Lock()
	defer interactiveMu.Unlock()
	if promptStartHook != nil {
		promptStartHook()
	}
	if promptEndHook != nil {
		defer promptEndHook()
	}

	clearProgressForPrompt()
	fmt.Println()
	cPrintf(colArrow, "-> ")
	parent := ""
	if len(requestingPkg) > 0 {
		parent = strings.TrimSpace(requestingPkg[0])
	}
	if parent != "" {
		cPrintf(colSuccess, "Package ")
		cPrintf(color.Bold, "%s", parent)
		cPrintln(colSuccess, " requires one of the following dependencies:")
	} else {
		cPrintln(colSuccess, "Package requires one of the following dependencies:")
	}
	for i, alt := range available {
		cPrintf(colNote, "  %d) ", i+1)
		cPrintf(color.Bold, "%s", alt)
		if isPackageInstalled(alt) {
			cPrintf(colSuccess, " (installed)")
		}
		fmt.Println()
	}
	cPrintf(colArrow, "-> ")
	cPrintf(colSuccess, "Choose dependency ")
	cPrintf(colNote, "[1-%d]", len(available))
	cPrintf(colSuccess, " (default: ")
	cPrintf(colNote, "1")
	cPrintf(colSuccess, "): ")

	stdinReader := bufio.NewReader(os.Stdin)
	response, err := stdinReader.ReadString('\n')
	if err != nil {
		// Default to first option on read error
		alternativeDepCache[cacheKey] = available[0]
		return available[0], nil
	}

	response = strings.TrimSpace(response)
	if response == "" {
		// Default to first option
		alternativeDepCache[cacheKey] = available[0]
		return available[0], nil
	}

	choice, err := strconv.Atoi(response)
	if err != nil || choice < 1 || choice > len(available) {
		// Invalid choice, default to first option
		alternativeDepCache[cacheKey] = available[0]
		return available[0], nil
	}

	chosen := available[choice-1]
	alternativeDepCache[cacheKey] = chosen
	return chosen, nil
}

// alternativeHasBinary reports whether a binary package of name is in the
// local binary cache or the remote index. A plain name in a cross session is
// a host tool, so it is looked up natively.
func alternativeHasBinary(name string, cfg *Config) bool {
	lookupCfg := packageBuildConfig(name, cfg)
	if findCachedBinaryTarball(name, lookupCfg) != "" {
		return true
	}
	index, err := GetCachedRemoteIndex(lookupCfg)
	if err != nil {
		return false
	}
	_, err = GetRemotePackageEntry(name, lookupCfg, index)
	return err == nil
}

func alternativeDepCacheKey(dep DepSpec) string {
	sortedAlts := make([]string, len(dep.Alternatives))
	copy(sortedAlts, dep.Alternatives)
	sort.Strings(sortedAlts)
	return strings.Join(sortedAlts, "|")
}

func cachedAlternativeDep(dep DepSpec) (string, bool) {
	if len(dep.Alternatives) < 2 {
		return dep.Name, true
	}
	if isPackageEquivalentAlternative(dep) {
		for _, candidate := range dep.Alternatives {
			if installed := findInstalledPackageVariant(candidate); installed != "" {
				alternativeDepCache[alternativeDepCacheKey(dep)] = installed
				return installed, true
			}
		}
	}
	cacheKey := alternativeDepCacheKey(dep)
	cached, ok := alternativeDepCache[cacheKey]
	if !ok {
		return "", false
	}
	if isPackageInstalled(cached) {
		return cached, true
	}
	if _, err := findPackageMetadataDir(cached); err == nil {
		return cached, true
	}
	delete(alternativeDepCache, cacheKey)
	return "", false
}

// buildDependencyMatchCandidates lists every package a dependency line can be
// satisfied by, without choosing between alternatives. It is for questions
// that hold for any choice ("does this name the package itself?"), where
// resolvedBuildDependencyCandidates would ask the user to pick one.
func buildDependencyMatchCandidates(dep DepSpec) []string {
	names := dep.Alternatives
	if len(names) == 0 {
		names = []string{dep.Name}
	}
	var candidates []string
	for _, name := range names {
		if name == "" {
			continue
		}
		if dep.Op != "" && dep.Version != "" {
			if installed := findInstalledDependencySatisfying(name, dep.Op, dep.Version); installed != "" {
				candidates = append(candidates, installed)
				continue
			}
			if source := findSourcePackageSatisfying(name, dep.Op, dep.Version); source != "" {
				candidates = append(candidates, source)
				continue
			}
		}
		candidates = append(candidates, wildcardMajorDependencyName(name, dep.Op, dep.Version))
	}
	return candidates
}

func resolvedBuildDependencyCandidates(dep DepSpec, yes bool, cfg *Config) ([]string, error) {
	resolved := dep.Name
	if len(dep.Alternatives) > 0 {
		if cached, ok := cachedAlternativeDep(dep); ok {
			resolved = cached
		} else {
			var err error
			resolved, err = resolveAlternativeDep(dep, yes, cfg)
			if err != nil {
				return nil, err
			}
		}
	}
	if dep.Op != "" && dep.Version != "" {
		if installed := findInstalledDependencySatisfying(resolved, dep.Op, dep.Version); installed != "" {
			return []string{installed}, nil
		}
		if source := findSourcePackageSatisfying(resolved, dep.Op, dep.Version); source != "" {
			return []string{source}, nil
		}
	}
	resolved = wildcardMajorDependencyName(resolved, dep.Op, dep.Version)
	return []string{resolved}, nil
}

// parseDepToken parses tokens like "pkg", "pkg<=1.2.3 optional", "pkg rebuild",
// "pkg post-install", and "pkg suggest Optional support" and returns name, op,
// version, flags, and optional suggestion text.

func parseDepToken(token string) (name string, op string, ver string, optional bool, rebuild bool, makeDep bool, cross bool, crossNative bool, noCross bool, runtimeOnly bool, postInstall bool, suggest bool, suggestText string) {
	// Split by whitespace to separate package spec from flags
	parts := strings.Fields(token)
	if len(parts) == 0 {
		return "", "", "", false, false, false, false, false, false, false, false, false, ""
	}

	pkgSpec := parts[0]
	// Check for flags in remaining parts
	for i := 1; i < len(parts); i++ {
		switch strings.ToLower(parts[i]) {
		case "optional":
			optional = true
		case "rebuild":
			rebuild = true
		case "make":
			makeDep = true
		case "makeopt":
			makeDep = true
		case "cross":
			cross = true
		case "nocross":
			noCross = true
		case "crossnative":
			crossNative = true
			cross = true // Implies cross because it's only for cross-compilation scenarios
		case "runtime", "runtime-only", "runtimeonly":
			runtimeOnly = true
		case "post-install", "postinstall":
			postInstall = true
		case "suggest", "suggested", "optional-runtime", "runtime-optional":
			suggest = true
			if i+1 < len(parts) {
				suggestText = strings.Join(parts[i+1:], " ")
				if unquoted, err := strconv.Unquote(suggestText); err == nil {
					suggestText = unquoted
				}
				suggestText = strings.TrimSpace(suggestText)
			}
			i = len(parts)
		}
	}

	// Parse version constraint from package spec
	ops := []string{"<=", ">=", "==", "<", ">"}
	for _, op := range ops {
		if idx := strings.Index(pkgSpec, op); idx != -1 {
			name := pkgSpec[:idx]
			ver := pkgSpec[idx+len(op):]
			return strings.TrimSpace(name), op, strings.TrimSpace(ver), optional, rebuild, makeDep, cross, crossNative, noCross, runtimeOnly, postInstall, suggest, suggestText
		}
	}
	return pkgSpec, "", "", optional, rebuild, makeDep, cross, crossNative, noCross, runtimeOnly, postInstall, suggest, suggestText
}

func hasDependencyFlag(token, flag string) bool {
	parts := strings.Fields(token)
	for _, part := range parts[1:] {
		if strings.EqualFold(part, flag) {
			return true
		}
	}
	return false
}

// BuildPlan represents the complete build plan with proper ordering

type BuildPlan struct {
	Order             []string            // Final build order
	SkippedPackages   map[string]string   // pkgName -> reason for skip
	RebuildPackages   map[string]bool     // Packages marked for rebuild
	PostRebuilds      map[string][]string // Packages needing a rebuild for optional deps
	PostBuildRebuilds map[string][]string // Stores post-build actions
	ManualPrereqs     map[string][]string // pkgs that MUST be completed before this one (from /etc/hokuto/hokuto.update)
	BinaryPackages    map[string]bool     // Targets whose archive metadata replaces source-recipe dependencies
	OptionalFirst     map[string][]string // Optional deps to wait for, so the package is built once
	NoDeps            bool                // Skip dependency checking during execution
	NoInstall         bool                // Do not install deferred/final user targets
}

// resolveBuildPlan creates a dynamic, context-aware build plan.
// It correctly handles resolvable circular dependencies caused by optional dependencies.
// binaryAvailable is a map of package names that have a pre-built binary available (locally or remotely).
// If a package is in this map, its Make dependencies will be treated as if it were already installed.

func resolveBuildPlan(targetPackages []string, userRequestedPackages map[string]bool, withRebuilds bool, cfg *Config, binaryAvailable map[string]bool) (*BuildPlan, error) {
	plan := &BuildPlan{
		Order:             []string{},
		SkippedPackages:   make(map[string]string),
		RebuildPackages:   make(map[string]bool),
		PostRebuilds:      make(map[string][]string),
		PostBuildRebuilds: make(map[string][]string),
		ManualPrereqs:     make(map[string][]string),
		BinaryPackages:    make(map[string]bool),
	}

	processed := make(map[string]bool)
	inProgress := make(map[string]bool)
	alreadyInOrder := make(map[string]bool)
	sourceBuildPackages := make(map[string]bool, len(targetPackages))
	for _, pkgName := range targetPackages {
		sourceBuildPackages[pkgName] = true
	}

	// Record which bare (non arch-prefixed) package names are the actual
	// -cross=<arch> targets the user asked for, so a plain build-time
	// dependency pulled in alongside them (e.g. "bash-completion make", which
	// is just as bare) isn't mistaken for one. See Config.CrossOutputPackages.
	if cfg.Values["HOKUTO_CROSS_ARCH"] != "" {
		if cfg.CrossOutputPackages == nil {
			cfg.CrossOutputPackages = make(map[string]bool)
		}
		for pkgName, requested := range userRequestedPackages {
			if !requested {
				continue
			}
			cfg.CrossOutputPackages[pkgName] = true
			// A requested target may actually be a split sub-package (e.g.
			// "libelf" split from "elfutils"): what actually gets built and
			// passed to pkgBuild is the *source* package name, so that needs
			// to be recognized as a cross target too.
			if sourcePkg, _, ok := findSplitPackageSource(pkgName); ok {
				cfg.CrossOutputPackages[sourcePkg] = true
			}
		}
	}

	var processPkg func(pkgName string) error

	// requirePlannedRuntimeDeps puts the runtime dependencies of provider
	// (an installed package, or a binary of this plan) that are missing and
	// built in this plan ahead of pkgName: first in the order, and as its
	// prerequisites for the parallel builder, whose own check reads only
	// pkgName's recipe.
	requirePlannedRuntimeDeps := func(pkgName, provider string, deps []DepSpec) error {
		for _, planned := range plannedRuntimeDeps(deps, sourceBuildPackages) {
			if planned == pkgName || sameSourcePackage(planned, provider) {
				continue
			}
			if err := processPkg(planned); err != nil {
				return err
			}
			if !slices.Contains(plan.ManualPrereqs[pkgName], planned) {
				plan.ManualPrereqs[pkgName] = append(plan.ManualPrereqs[pkgName], planned)
			}
		}
		return nil
	}

	processPkg = func(pkgName string) error {
		// --- SMART CYCLE DETECTION ---
		// If we are already in the middle of processing this package, just return.
		// This breaks the recursive loop without erroring, allowing the original
		// call to eventually resolve the package in the correct order.
		if inProgress[pkgName] {
			return nil
		}
		if processed[pkgName] {
			// If it's already in the order, we definitely don't need to process it again.
			// If it's NOT in the order, but it's now marked for rebuild, we MUST process it
			// to ensure it and its make-dependencies are added.
			if !plan.RebuildPackages[pkgName] || alreadyInOrder[pkgName] {
				return nil
			}
		}

		inProgress[pkgName] = true
		defer func() { delete(inProgress, pkgName) }()

		isInstalled := isPackageInstalled(pkgName)
		if isInstalled && !sourceBuildPackages[pkgName] && !plan.RebuildPackages[pkgName] {
			processed[pkgName] = true
			plan.SkippedPackages[pkgName] = "already installed"
			return nil
		}

		// A confirmed binary target must not pull dependencies from its source
		// recipe into the build plan. Those entries include build-time tools and
		// may not match the archive being installed. The binary's packaged depends
		// metadata is authoritative and is handled by pkgInstall.
		if binaryAvailable != nil && binaryAvailable[pkgName] && !plan.RebuildPackages[pkgName] {
			plan.BinaryPackages[pkgName] = true
			// What the archive needs that this plan builds comes first.
			if (sourceBuildPackages[pkgName] || !isInstalled) && !alreadyInOrder[pkgName] {
				if archiveDeps, found, _ := resolveBinaryDependenciesFromArchive(pkgName, cfg, nil, true); found {
					if err := requirePlannedRuntimeDeps(pkgName, pkgName, archiveDeps); err != nil {
						return err
					}
				}
			}
			if (sourceBuildPackages[pkgName] || !isInstalled) && !alreadyInOrder[pkgName] {
				plan.Order = append(plan.Order, pkgName)
				alreadyInOrder[pkgName] = true
			}
			processed[pkgName] = true
			return nil
		}

		pkgDir, err := findPackageMetadataDir(pkgName)
		if err != nil {
			if sourcePkg, ok := findSplitDependencySource(pkgName); ok {
				// pkgName (e.g. "aarch64-libelf") already carries the target
				// arch prefix, so its source recipe ("elfutils") is a genuine
				// cross target too -- not the redundant native duplicate a
				// plain, unprefixed split dependency would resolve to.
				if dependencyNameHasCrossPrefix(pkgName, cfg) {
					if cfg.CrossOutputPackages == nil {
						cfg.CrossOutputPackages = make(map[string]bool)
					}
					cfg.CrossOutputPackages[sourcePkg] = true
				}
				sourceBuildPackages[sourcePkg] = true
				if processed[sourcePkg] && !alreadyInOrder[sourcePkg] {
					delete(processed, sourcePkg)
					delete(plan.SkippedPackages, sourcePkg)
				}
				return processPkg(sourcePkg)
			}
			return fmt.Errorf("package source not found for '%s': %w", pkgName, err)
		}

		deps, err := parseDependsFile(pkgDir)
		if err != nil {
			return fmt.Errorf("failed to parse dependencies for %s: %w", pkgName, err)
		}

		// Process all dependencies recursively first.
		for _, dep := range deps {
			if dep.RuntimeOnly || dep.PostInstall || dep.Suggest {
				continue
			}
			// Optional bootstrap tools are installed in a separate binary-only
			// pass. They do not impose graph ordering and cannot create a
			// self-cycle when a package bootstraps itself.
			if dep.MakeOpt {
				continue
			}

			// New filtering: skip cross dependencies if not cross-compiling
			if dep.Cross && cfg.Values["HOKUTO_CROSS_ARCH"] == "" {
				continue
			}

			// New filtering: skip crossnative dependencies unless we are in a cross-native build
			if dep.CrossNative {
				if cfg.Values["HOKUTO_CROSS_ARCH"] == "" {
					continue
				}
				if cfg.Values["HOKUTO_CROSS_SYSTEM"] == "1" {
					continue
				}
			}

			// FILTER: ignore a cross-tagged dependency that names a *different*
			// architecture (e.g. "x86_64-gcc cross make" while targeting
			// arm64). A bare cross-tagged name is kept: it's a host tool the
			// cross build needs. See crossDependencyTargetsOtherArch.
			if dep.Cross && crossDependencyTargetsOtherArch(dep.Name, cfg) {
				continue
			}

			// FILTER: a cross build only honors dependencies that say they're
			// for the cross target. See crossBuildIgnoresDependency.
			if crossBuildIgnoresDependency(dep, cfg) {
				continue
			}

			// Resolve make-only dependencies only when this package is actually
			// going to be built. In particular, do not ask the user to choose an
			// alternative that an available binary will never consume.
			if dep.Make {
				hasBinary := binaryAvailable != nil && binaryAvailable[pkgName]
				skip := false

				// A binary is available locally or remotely and no rebuild was
				// requested, so its build dependencies are irrelevant.
				if hasBinary && !plan.RebuildPackages[pkgName] {
					skip = true
				}
				// An installed dependency is also reused unless it was explicitly
				// requested as a build target.
				if isInstalled && !userRequestedPackages[pkgName] && !plan.RebuildPackages[pkgName] {
					skip = true
				}

				if skip {
					continue
				}
			}

			depName := dep.Name

			// Resolve alternative dependencies if present
			if len(dep.Alternatives) > 0 {
				resolved, err := resolveAlternativeDep(dep, false, cfg, pkgName) // Use false for build (no yes flag available)
				if err != nil {
					return fmt.Errorf("failed to resolve alternative dependency for %s: %w", pkgName, err)
				}
				depName = resolved
			}
			depName = wildcardMajorDependencyName(depName, dep.Op, dep.Version)
			if sameSourcePackage(depName, pkgName) {
				continue
			}

			if sameSourcePackage(depName, pkgName) {
				continue
			}

			if shouldSkipMultilibMakeDep(dep, depName, cfg) {
				continue
			}

			if dep.Optional {
				if !isPackageInstalled(depName) {
					plan.PostRebuilds[pkgName] = append(plan.PostRebuilds[pkgName], depName)
				}
				if !sourceBuildPackages[pkgName] && !plan.RebuildPackages[pkgName] {
					continue
				}
			}

			// CHECK VERSION CONSTRAINTS & FETCH IF NEEDED
			// If the dependency has a specific version constraint (e.g. == 0.14.0),
			// and the current repo version doesn't match, we try to fetch it from history.
			if dep.Op != "" && dep.Version != "" {
				// 1. Check if any satisfying package is ALREADY INSTALLED (including renamed ones)
				satisfyingPkg := findInstalledDependencySatisfying(depName, dep.Op, dep.Version)
				if satisfyingPkg != "" {
					// Great, a satisfying version is already installed (maybe it's depName-MAJOR)
					depName = satisfyingPkg
				} else if satisfyingSource := findSourcePackageSatisfying(depName, dep.Op, dep.Version); satisfyingSource != "" {
					depName = satisfyingSource
				} else {
					// 2. Not installed. Check the current repository version.
					// We now support all standard operators (==, <=, >=, <, >)
					repoVer, _, err := getRepoVersion2(depName)
					if err != nil {
						if _, _, versioned := splitVersionedPackageName(depName); versioned {
							renamed, prepareErr := prepareConstrainedDependencySource(depName, dep.Op, dep.Version)
							if prepareErr != nil {
								return fmt.Errorf("failed to prepare versioned package %s: %w", depName, prepareErr)
							}
							depName = renamed
						}
					} else {
						if !versionSatisfies(repoVer, dep.Op, dep.Version) {
							// The repo has a different version / doesn't satisfy constraint.
							// Attempt to fetch a satisfying version from git history.
							colArrow.Print("-> ")
							colSuccess.Printf("Repo version %s of %s does not match constraint %s%s. Fetching from git history\n", repoVer, depName, dep.Op, dep.Version)

							// Pass the full constraint (e.g. "pkg@<=5.0.0") to prepareVersionedPackage
							renamed, err := prepareConstrainedDependencySource(depName, dep.Op, dep.Version)
							if err != nil {
								return fmt.Errorf("failed to prepare versioned package %s@%s%s: %w", depName, dep.Op, dep.Version, err)
							}
							depName = renamed
						}
					}
				}
			}

			// Conditionally handle the 'rebuild' flag
			if withRebuilds && dep.Rebuild {
				// This is a post-build action. Add it to the map for the current package.
				plan.PostBuildRebuilds[pkgName] = append(plan.PostBuildRebuilds[pkgName], depName)
				// Mark this package for rebuild so its make dependencies are processed
				plan.RebuildPackages[depName] = true

			}

			// Process required dependencies so they get into the build order at least once.
			// Optional dependencies are advisory and are handled by PostRebuilds only if they
			// become available through another required edge in this build.
			if err := processPkg(depName); err != nil {
				return err
			}
			// An installed dependency can still lack runtime dependencies this
			// plan builds: gparted needs the gtkmm3 binary installed for it,
			// which needs glibmm-2.66, built here. Without this gparted was
			// built first, against a gtkmm3 missing its libraries.
			if !alreadyInOrder[depName] && isPackageInstalled(depName) {
				if installedDeps, err := parseDependsFile(filepath.Join(Installed, depName)); err == nil {
					if err := requirePlannedRuntimeDeps(pkgName, depName, installedDeps); err != nil {
						return err
					}
				}
			}
		}

		// Now, decide if the package itself needs to be in the build order.
		shouldBuild := false
		if sourceBuildPackages[pkgName] {
			shouldBuild = true // This package is scheduled to be built from source in this plan.
		} else if plan.RebuildPackages[pkgName] {
			shouldBuild = true // Another package marked it for rebuild.
		} else if !isPackageInstalled(pkgName) {
			shouldBuild = true // It's a dependency that isn't installed.
		}

		if shouldBuild {
			if !alreadyInOrder[pkgName] {
				plan.Order = append(plan.Order, pkgName)
				alreadyInOrder[pkgName] = true
			}
		}

		processed[pkgName] = true
		return nil
	}

	// Start the process for all initial targets.
	for _, target := range targetPackages {
		if err := processPkg(target); err != nil {
			return nil, err
		}
	}

	// CRITICAL: Always prioritize sauzeros-base if it's in the build plan
	plan.Order = MovePackageToFront(plan.Order, "sauzeros-base")
	prunePostRebuilds(plan)

	return plan, nil
}

// plannedRuntimeDeps lists the hard runtime dependencies in deps that are
// not installed and that the plan builds (planned): the name itself, its
// ==2.66* parallel name (glibmm-2.66), or a parallel name of it for a
// constraint (glew-2 for glew<2.3).
func plannedRuntimeDeps(deps []DepSpec, planned map[string]bool) []string {
	var result []string
	add := func(name string) {
		if !slices.Contains(result, name) {
			result = append(result, name)
		}
	}
	for _, dep := range deps {
		if dep.Make || dep.Optional || dep.Rebuild || dep.PostInstall || dep.Suggest || dep.Name == "" {
			continue
		}
		if findInstalledDependencySatisfying(dep.Name, dep.Op, dep.Version) != "" {
			continue
		}
		if planned[dep.Name] {
			add(dep.Name)
			continue
		}
		if dep.Op == "" {
			continue
		}
		for target := range planned {
			if base, line, ok := splitVersionedPackageName(target); ok && base == dep.Name &&
				(versionSatisfies(line, dep.Op, dep.Version) || strings.HasPrefix(dep.Version, line)) {
				add(target)
			}
		}
	}
	sort.Strings(result)
	return result
}

func prunePostRebuilds(plan *BuildPlan) {
	if len(plan.PostRebuilds) == 0 {
		return
	}

	inOrder := make(map[string]bool, len(plan.Order))
	for _, pkgName := range plan.Order {
		inOrder[pkgName] = true
	}

	for parent, deps := range plan.PostRebuilds {
		filtered := deps[:0]
		for _, dep := range deps {
			keep := inOrder[dep]
			if !keep {
				if sourcePkg, ok := findSplitDependencySource(dep); ok && inOrder[sourcePkg] {
					keep = true
				}
			}
			if keep {
				filtered = append(filtered, dep)
			}
		}
		if len(filtered) == 0 {
			delete(plan.PostRebuilds, parent)
			continue
		}
		plan.PostRebuilds[parent] = filtered
	}
}

// findPackageDir locates the package source directory

func versionSatisfies(installed, op, ref string) bool {
	if strings.Contains(ref, "*") {
		prefix, wildcard := wildcardEqualityPrefix(ref)
		if op != "==" || !wildcard {
			return false
		}
		installedParts := strings.Split(installed, ".")
		prefixParts := strings.Split(prefix, ".")
		if len(installedParts) < len(prefixParts) {
			return false
		}
		return compareVersions(strings.Join(installedParts[:len(prefixParts)], "."), prefix) == 0
	}
	cmp := compareVersions(installed, ref)
	switch op {
	case "==":
		return cmp == 0
	case "<=":
		return cmp <= 0
	case ">=":
		return cmp >= 0
	case "<":
		return cmp < 0
	case ">":
		return cmp > 0
	default:
		return true
	}
}

func wildcardEqualityPrefix(ref string) (string, bool) {
	if strings.HasSuffix(ref, ".*") {
		ref = strings.TrimSuffix(ref, ".*")
	} else if strings.HasSuffix(ref, "*") {
		ref = strings.TrimSuffix(ref, "*")
	} else {
		return "", false
	}
	prefix := strings.TrimSuffix(ref, ".")
	if prefix == "" || strings.Contains(prefix, "*") {
		return "", false
	}
	return prefix, true
}

func wildcardMajorDependencyName(name, op, version string) string {
	prefix, ok := wildcardEqualityPrefix(version)
	if op != "==" || !ok || !isNumericVersionLine(prefix) {
		return name
	}
	base, line, alreadyVersioned := splitVersionedPackageName(name)
	if alreadyVersioned {
		if line == prefix {
			registerParallelPackageName(name, base)
			return name
		}
		installName := base + "-" + prefix
		registerParallelPackageName(installName, base)
		return installName
	}
	installName := name + "-" + prefix
	registerParallelPackageName(installName, name)
	return installName
}

// prepareConstrainedDependencySource resolves either a normal constrained
// package name or an already-derived pkg-VERSION.LINE identity. Wildcard
// identities must be reconstructed from their canonical source package rather
// than treating the dotted suffix as part of the repository package name.
func prepareConstrainedDependencySource(name, op, version string) (string, error) {
	if _, _, versioned := splitVersionedPackageName(name); versioned {
		return prepareVersionedPackageMajor(name)
	}
	return prepareVersionedPackage(fmt.Sprintf("%s@%s%s", name, op, version))
}

// prepareVersionedPlanSources completes all historical source lookups before
// parallel workers start. Besides preventing workers from falling back to the
// current repository source, this keeps versionedPkgDirs writes out of the
// concurrent build phase.
func prepareVersionedPlanSources(packages []string) error {
	for _, pkgName := range packages {
		if _, _, versioned := splitVersionedPackageName(pkgName); !versioned {
			continue
		}
		if _, _, err := getRepoVersion2(pkgName); err == nil {
			continue
		}
		resolved, err := prepareVersionedPackageMajor(pkgName)
		if err != nil {
			return fmt.Errorf("failed to prepare historical source for %s: %w", pkgName, err)
		}
		if resolved != pkgName {
			return fmt.Errorf("historical source for %s resolved as %s", pkgName, resolved)
		}
	}
	return nil
}

// completeVersionedPlanSources extracts in full, before parallel workers
// start, the historical recipes the plan builds from source: planning
// extracted only what it reads (completeVersionedPackageDir).
func completeVersionedPlanSources(plan *BuildPlan) error {
	for _, pkgName := range plan.Order {
		if plan.BinaryPackages[pkgName] {
			continue
		}
		pkgDir, ok := versionedPkgDirs[pkgName]
		if !ok {
			continue
		}
		if err := completeVersionedPackageDir(pkgDir, false); err != nil {
			return fmt.Errorf("failed to extract the historical source of %s: %w", pkgName, err)
		}
	}
	return nil
}

// compareVersions compares two version strings split by dots. Numeric segments are compared numerically; non-numeric fall back to lexicographic.
// Returns -1 if a<b, 0 if equal, 1 if a>b.

func compareVersions(a, b string) int {
	as := strings.Split(a, ".")
	bs := strings.Split(b, ".")
	n := len(as)
	if len(bs) > n {
		n = len(bs)
	}
	for i := 0; i < n; i++ {
		var av, bv string
		if i < len(as) {
			av = as[i]
		} else {
			av = "0"
		}
		if i < len(bs) {
			bv = bs[i]
		} else {
			bv = "0"
		}

		// Try numeric compare
		ai, aerr := strconv.Atoi(av)
		bi, berr := strconv.Atoi(bv)
		if aerr == nil && berr == nil {
			if ai < bi {
				return -1
			}
			if ai > bi {
				return 1
			}
			continue
		}
		// Fallback string compare
		if av < bv {
			return -1
		}
		if av > bv {
			return 1
		}
	}
	return 0
}

// getPackageDependenciesForward recursively collects all dependencies for a package
// in forward order (as they appear in depends files).
// Duplicates are only allowed for "gcc" - all other packages are added once.
// This is used with the --alldeps flag to rebuild everything including duplicates.

func getPackageDependenciesForward(pkgName string, cfg *Config) ([]string, error) {
	var result []string
	seen := make(map[string]bool)       // Track non-gcc packages to avoid duplicates
	inProgress := make(map[string]bool) // Track packages currently being processed to prevent infinite recursion

	// Helper function for recursive traversal
	var collectDeps func(string) error
	collectDeps = func(currentPkg string) error {
		// Check if we're already processing this package (prevents infinite recursion)
		if inProgress[currentPkg] {
			return nil
		}

		// Mark as in-progress
		inProgress[currentPkg] = true
		defer func() {
			// Unmark when done (allows gcc to be processed multiple times in different branches)
			delete(inProgress, currentPkg)
		}()

		// --- Find the Package Source Directory (pkgDir) ---
		paths := strings.Split(repoPaths, ":")
		var pkgDir string
		var found bool

		for _, repoPath := range paths {
			repoPath = strings.TrimSpace(repoPath)
			if repoPath == "" {
				continue
			}
			currentPkgDir := filepath.Join(repoPath, currentPkg)
			if info, err := os.Stat(currentPkgDir); err == nil && info.IsDir() {
				pkgDir = currentPkgDir
				found = true
				break
			}
		}

		if !found {
			return fmt.Errorf("package source not found in any repository path for %s", currentPkg)
		}

		// --- Parse the depends file ---
		dependencies, err := parseDependsFile(pkgDir)
		if err != nil {
			return fmt.Errorf("failed to parse dependencies for %s: %w", currentPkg, err)
		}

		// --- Recursively collect dependencies in forward order ---
		for _, dep := range dependencies {
			if dep.RuntimeOnly || dep.PostInstall || dep.Suggest {
				continue
			}
			// FILTER: skip cross dependencies if not cross-compiling
			if dep.Cross && cfg.Values["HOKUTO_CROSS_ARCH"] == "" {
				continue
			}

			// FILTER: skip crossnative dependencies unless we are in a cross-native build
			if dep.CrossNative {
				if cfg.Values["HOKUTO_CROSS_ARCH"] == "" || cfg.Values["HOKUTO_CROSS_SYSTEM"] == "1" {
					continue
				}
			}

			// FILTER: a cross build only honors dependencies that say they're
			// for the cross target. See crossBuildIgnoresDependency.
			if crossBuildIgnoresDependency(dep, cfg) {
				continue
			}

			depName := dep.Name

			// Resolve alternative dependencies if present
			if len(dep.Alternatives) > 0 {
				resolved, err := resolveAlternativeDep(dep, false, cfg, currentPkg) // Use false for build (no yes flag available)
				if err != nil {
					return fmt.Errorf("failed to resolve alternative dependency: %w", err)
				}
				depName = resolved
			}

			// Safety check: a package cannot depend on itself
			if depName == currentPkg {
				continue
			}

			if shouldSkipMultilibMakeDep(dep, depName, cfg) {
				continue
			}

			// Version constraint checking (same as resolveMissingDeps)
			if dep.Op != "" && isPackageInstalled(depName) {
				if installedVer, ok := getInstalledVersion(depName); ok {
					if !versionSatisfies(installedVer, dep.Op, dep.Version) {
						switch dep.Op {
						case "<=":
							return fmt.Errorf("error %s version %s or lower required for build (installed %s)", depName, dep.Version, installedVer)
						case ">=":
							return fmt.Errorf("error %s version %s or higher required for build (installed %s)", depName, dep.Version, installedVer)
						case "==":
							return fmt.Errorf("error %s version exactly %s required for build (installed %s)", depName, dep.Version, installedVer)
						case "<":
							return fmt.Errorf("error %s version lower than %s required for build (installed %s)", depName, dep.Version, installedVer)
						case ">":
							return fmt.Errorf("error %s version greater than %s required for build (installed %s)", depName, dep.Version, installedVer)
						default:
							return fmt.Errorf("error %s version constraint %s%s not satisfied (installed %s)", depName, dep.Op, dep.Version, installedVer)
						}
					}
				}
			}

			// Recursively collect dependencies of this dependency
			if err := collectDeps(depName); err != nil {
				return err
			}

			// Add the dependency itself AFTER its dependencies (forward order)
			// Special handling: gcc can be added multiple times, all others only once
			if depName == "gcc" {
				// Always add gcc, allowing duplicates
				result = append(result, depName)
			} else {
				// For non-gcc packages, only add if not seen before
				if !seen[depName] {
					seen[depName] = true
					result = append(result, depName)
				}
			}
		}

		return nil
	}

	// Start the recursive collection
	if err := collectDeps(pkgName); err != nil {
		return nil, err
	}

	// CRITICAL: Always prioritize sauzeros-base if it's in the dependency list
	result = MovePackageToFront(result, "sauzeros-base")

	return result, nil
}

// getInstalledDeps returns the list of dependencies for an *installed* package
// by reading the /var/db/hokuto/installed/<pkg>/depends file.
func getInstalledDeps(pkgName string) ([]string, error) {
	depFile := filepath.Join(Installed, pkgName, "depends")
	data, err := os.ReadFile(depFile)
	if err != nil {
		if !os.IsNotExist(err) {
			return nil, err
		}
		data = nil
	}

	parsed, err := parseDependsData(data)
	if err != nil {
		return nil, err
	}
	var deps []string
	seen := make(map[string]bool)
	for _, dep := range parsed {
		if dep.Make || dep.Optional || dep.Rebuild || dep.PostInstall || dep.Suggest {
			continue
		}
		name := findInstalledDependencySatisfying(dep.Name, dep.Op, dep.Version)
		if len(dep.Alternatives) > 0 {
			name = ""
			for _, candidate := range dep.Alternatives {
				if installed := findInstalledDependencySatisfying(candidate, dep.Op, dep.Version); installed != "" {
					name = installed
					break
				}
			}
			if name == "" {
				name = dep.Name
			}
		} else if name == "" {
			name = dep.Name
		}
		if name != "" && name != pkgName && !seen[name] {
			deps = append(deps, name)
			seen[name] = true
		}
	}
	for _, name := range acceptedSuggestedDependencies(pkgName) {
		if name != "" && name != pkgName && !seen[name] {
			deps = append(deps, name)
			seen[name] = true
		}
	}
	return deps, nil
}

type DepSpec struct {
	Name         string
	Op           string // one of: "<=", ">=", "==", "<", ">", or empty for no constraint
	Version      string
	Optional     bool
	Rebuild      bool
	Make         bool     // True if dependency is only needed at build time
	MakeOpt      bool     // True if an available binary may be used as an optional build-time bootstrap
	Cross        bool     // True if dependency is only for cross-compilation
	NoCross      bool     // True if dependency does NOT apply to a cross-built package
	CrossNative  bool     // True if dependency is only for cross-compilation AND NOT cross-system
	RuntimeOnly  bool     // True if dependency is needed after install but not for the build graph
	PostInstall  bool     // True if dependency is needed only while running the post-install hook
	Suggest      bool     // True if dependency should be suggested after install, not required
	SuggestText  string   // Human-readable explanation shown with suggested dependencies
	Alternatives []string // List of alternative package names (e.g., ["rust", "rustup"] for "rust | rustup")
}

func ShowPackageDependencies(pkgName string, reverse bool, cfg *Config) error {
	if reverse {
		return showReverseDependencies(pkgName)
	}
	if meta, ok := lookupMetaPackage(pkgName, cfg); ok {
		// Names alone, one per line, so the list can be piped.
		for _, line := range metaPackageDependsLines(meta) {
			fmt.Println(line)
		}
		return nil
	}
	return showForwardDependencies(pkgName)
}

// lookupMetaPackage finds a metapackage in the recipe repositories, among the
// installed ones, or on the mirror, for systems that have no recipes.
func lookupMetaPackage(name string, cfg *Config) (MetaPackage, bool) {
	if meta, ok := findMetaPackage(name); ok {
		return meta, true
	}
	if meta, ok := readInstalledMetaPackageMarker(name); ok {
		return meta, true
	}
	if checkPackageExactMatch(name) {
		return MetaPackage{}, false
	}
	if _, err := findPackageDir(name); err == nil {
		return MetaPackage{}, false
	}
	return findRemoteMetaPackage(name, cfg, nil, true)
}

func showForwardDependencies(pkgName string) error {
	// Try installed first
	dependsPath := filepath.Join(Installed, pkgName, "depends")
	data, err := os.ReadFile(dependsPath)
	if err != nil {
		// Try repo
		pkgDir, findErr := findPackageDir(pkgName)
		if findErr != nil {
			return fmt.Errorf("package %s not found (installed or in repos)", pkgName)
		}
		dependsPath = filepath.Join(pkgDir, "depends")
		data, err = os.ReadFile(dependsPath)
		if err != nil {
			if os.IsNotExist(err) {
				fmt.Printf("Package %s has no dependencies.\n", pkgName)
				return nil
			}
			return fmt.Errorf("failed to read depends file: %v", err)
		}
	}

	if len(data) == 0 {
		fmt.Printf("Package %s has no dependencies.\n", pkgName)
		return nil
	}
	colArrow.Printf("-> ")
	colSuccess.Printf("Dependencies for %s:\n", pkgName)
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		if line == "" {
			continue
		}
		colArrow.Printf("-> ")
		colNote.Println(line)
	}
	return nil
}

func showReverseDependencies(targetPkg string) error {
	foundIn := make(map[string]bool)

	// Scan installed
	installedEntries, _ := os.ReadDir(Installed)
	for _, entry := range installedEntries {
		if !entry.IsDir() {
			continue
		}
		dependsPath := filepath.Join(Installed, entry.Name(), "depends")
		if containsDep(dependsPath, targetPkg) {
			foundIn[entry.Name()] = true
		}
	}

	// Scan repos
	paths := strings.Split(repoPaths, ":")
	for _, repo := range paths {
		repoEntries, _ := os.ReadDir(repo)
		for _, entry := range repoEntries {
			if !entry.IsDir() {
				continue
			}
			dependsPath := filepath.Join(repo, entry.Name(), "depends")
			if containsDep(dependsPath, targetPkg) {
				foundIn[entry.Name()] = true
			}
		}
	}

	if len(foundIn) == 0 {
		fmt.Printf("No reverse dependencies found for %s.\n", targetPkg)
		return nil
	}

	colArrow.Printf("-> ")
	colSuccess.Printf("Packages depending on %s:\n", targetPkg)
	var sorted []string
	for k := range foundIn {
		sorted = append(sorted, k)
	}
	sort.Strings(sorted)
	for _, p := range sorted {
		colArrow.Printf("-> ")
		colNote.Println(p)
	}
	return nil
}

func containsDep(dependsPath, targetPkg string) bool {
	content, err := os.ReadFile(dependsPath)
	if err != nil {
		return false
	}
	deps, err := parseDependsData(content)
	if err != nil {
		return false
	}
	for _, dep := range deps {
		if dep.PostInstall {
			continue
		}
		if dep.Name == targetPkg {
			return true
		}
		for _, alt := range dep.Alternatives {
			if alt == targetPkg {
				return true
			}
		}
	}
	return false
}

// installBuildDependencies identifies and installs all missing build-time dependencies for a package.
// It returns a list of packages that were newly installed, which can later be uninstalled.
func installBuildDependencies(pkgName string, cfg *Config, noRemote bool) ([]string, error) {
	return installBuildDependenciesWithOptions(pkgName, cfg, noRemote, false)
}

func installBuildDependenciesWithOptions(pkgName string, cfg *Config, noRemote bool, quiet bool) ([]string, error) {
	var newlyInstalled []string

	// Collect ALL missing dependencies (both runtime and build-time)
	var missing []string
	masterProcessed := make(map[string]bool)
	userRequested := map[string]bool{pkgName: true}

	if err := resolveMissingDeps(pkgName, masterProcessed, &missing, userRequested, cfg, noRemote); err != nil {
		return newlyInstalled, fmt.Errorf("failed to resolve dependencies for %s: %v", pkgName, err)
	}
	hostTools, err := installCrossHostTools(cfg, noRemote, quiet)
	newlyInstalled = append(newlyInstalled, hostTools...)
	if err != nil {
		return newlyInstalled, err
	}

	// makeopt dependencies never enter the source dependency graph. Install an
	// exact or older available binary now, and silently leave the feature
	// disabled when no binary exists.
	makeOptPlan := &BuildPlan{Order: []string{pkgName}, BinaryPackages: make(map[string]bool)}
	makeOptInstalled, err := installAvailableMakeOptDependenciesForPlanWithOptions(makeOptPlan, cfg, noRemote, quiet)
	if err != nil {
		return newlyInstalled, fmt.Errorf("failed to install optional build dependency for %s: %w", pkgName, err)
	}
	newlyInstalled = append(newlyInstalled, makeOptInstalled...)

	if len(missing) == 0 {
		return newlyInstalled, nil
	}

	// Ensure base is first
	missing = MovePackageToFront(missing, "sauzeros-base")

	var installQueue []string
	for _, depPkg := range missing {
		if depPkg == pkgName || isPackageInstalled(depPkg) {
			continue
		}
		installQueue = append(installQueue, depPkg)
	}

	// A binary when there is one, else the general install; planned and
	// installed as in build_deps_install.go.
	var installs []buildDepInstall
	for _, depPkg := range installQueue {
		b, ok, err := locateBuildDependencyBinaryTarball(depPkg, cfg, noRemote)
		if err != nil {
			return newlyInstalled, err
		}
		if ok {
			installs = append(installs, buildDepInstall{name: depPkg, cfg: cfg, tarball: b})
		} else {
			installs = append(installs, buildDepInstall{name: depPkg, cfg: cfg, ensure: true})
		}
	}
	installs = withBuildDepRuntimeClosure(installs, cfg, noRemote)
	addInstalled := func(name string) { newlyInstalled = append(newlyInstalled, name) }
	err = installBuildDependencyPlan(installs, noRemote, quiet, addInstalled, func(string, string) {})
	return newlyInstalled, err
}

func installRebuildDependenciesWithOptions(pkgNames []string, cfg *Config, noRemote bool, quiet bool) ([]string, error) {
	seen := make(map[string]bool)
	var newlyInstalled []string
	addInstalled := func(pkgName string) {
		if pkgName == "" || seen[pkgName] {
			return
		}
		seen[pkgName] = true
		newlyInstalled = append(newlyInstalled, pkgName)
	}

	if packageSetNeedsDevelPackages(pkgNames) {
		includeMultilib := packageSetHasBuildOption(pkgNames, "multilib")
		installed, err := ensureDevelPackagesInstalledForBuild(cfg, pkgNames, includeMultilib, noRemote, quiet)
		for _, pkgName := range installed {
			addInstalled(pkgName)
		}
		if err != nil {
			return newlyInstalled, fmt.Errorf("failed to prepare devel packages: %w", err)
		}
	}

	for _, pkgName := range pkgNames {
		installed, err := installBuildDependenciesWithOptions(pkgName, cfg, noRemote, quiet)
		for _, depName := range installed {
			addInstalled(depName)
		}
		if err != nil {
			return newlyInstalled, fmt.Errorf("%s: %w", pkgName, err)
		}
	}
	return newlyInstalled, nil
}

// ensurePackageInstalled handles the "fetch binary OR build and then install" logic for a single package.
func ensurePackageInstalled(pkgName string, cfg *Config, noRemote bool) (bool, error) {
	return ensurePackageInstalledWithOptions(pkgName, cfg, noRemote, nil, false)
}

func ensurePackageInstalledWithSeen(pkgName string, cfg *Config, noRemote bool, seen map[string]bool) (bool, error) {
	return ensurePackageInstalledWithOptions(pkgName, cfg, noRemote, seen, false)
}

func ensurePackageInstalledWithOptions(pkgName string, cfg *Config, noRemote bool, seen map[string]bool, quiet bool) (bool, error) {
	if isPackageInstalled(pkgName) {
		return false, nil
	}
	if quiet {
		describeActiveDependencyInstallProgress(pkgName)
	}
	if _, inProgress := runtimeDependencyInstallInProgress.Load(pkgName); inProgress {
		debugf("Skipping recursive install for in-progress dependency %s\n", pkgName)
		return false, nil
	}
	runtimeDependencyInstallInProgress.Store(pkgName, true)
	defer runtimeDependencyInstallInProgress.Delete(pkgName)

	if _, err := findPackageMetadataDir(pkgName); err != nil {
		if sourcePkg, _, ok := findSplitPackageSource(pkgName); ok {
			return ensureSplitPackageInstalled(sourcePkg, pkgName, cfg, noRemote, seen, quiet)
		}
	}

	if installName, tarballPath, ok, err := availableBinaryPackageTarball(pkgName, cfg, noRemote); err != nil {
		return false, err
	} else if ok {
		if err := ensureBinaryRuntimeDependenciesInstalledWithOptions(installName, cfg, noRemote, seen, quiet); err != nil {
			return false, err
		}
		return installBinaryTarballWithRemotePolicy(tarballPath, installName, cfg, quiet, noRemote)
	}

	// 1. Get repo version
	version, revision, err := getRepoVersion2(pkgName)
	if err != nil {
		if _, _, versioned := splitVersionedPackageName(pkgName); versioned {
			preparedName, prepareErr := prepareVersionedPackageMajor(pkgName)
			if prepareErr != nil {
				return false, fmt.Errorf("failed to prepare sources for versioned package %s: %w", pkgName, prepareErr)
			}
			if preparedName != pkgName {
				return false, fmt.Errorf("versioned package %s resolved to unexpected package name %s", pkgName, preparedName)
			}
			version, revision, err = getRepoVersion2(pkgName)
		}
		if err != nil {
			return ensureBinaryOnlyPackageInstalled(pkgName, cfg, noRemote)
		}
	}

	outputPkgName := getOutputPackageName(pkgName, cfg)
	archivePkgName := getArchivePackageName(pkgName, cfg)
	arch := GetSystemArchForPackage(cfg, pkgName)
	variant := GetSystemVariantForPackage(cfg, pkgName)
	tarballName := StandardizeRemoteName(archivePkgName, version, revision, arch, variant)
	tarballPath := filepath.Join(BinDir, tarballName)

	foundBinary := false
	if _, err := os.Stat(tarballPath); err == nil {
		foundBinary = true
	} else if !noRemote && BinaryMirror != "" {
		// Try to fetch binary
		index, _ := GetCachedRemoteIndex(cfg)
		var expectedSum string
		shouldTryDownload := true
		if index != nil {
			shouldTryDownload = false
			for _, entry := range index {
				if entry.Name == archivePkgName && entry.Version == version && entry.Revision == revision && entry.Arch == arch && entry.Variant == variant {
					shouldTryDownload = true
					expectedSum = entry.B3Sum
					break
				}
			}
		}
		if shouldTryDownload {
			if err := fetchSpecificBinaryPackage(archivePkgName, version, revision, variant, cfg, true, expectedSum, false); err == nil {
				foundBinary = true
			}
		}
	}

	if foundBinary {
		if err := ensureBinaryRuntimeDependenciesInstalledWithOptions(pkgName, cfg, noRemote, seen, quiet); err != nil {
			return false, err
		}
		logger, fast := dependencyInstallLogger(quiet)
		isCriticalAtomic.Store(1)
		defer isCriticalAtomic.Store(0)
		handlePreInstallUninstall(outputPkgName, cfg, RootExec, true, logger)
		if _, err := pkgInstallWithRemotePolicy(tarballPath, outputPkgName, cfg, RootExec, true, fast, false, noRemote, logger); err != nil {
			return false, fmt.Errorf("failed to install binary %s: %v", pkgName, err)
		}
		return true, nil
	}

	// 2. Build from source
	if err := installSourceFallbackBuildDependenciesWithOptions(pkgName, cfg, noRemote, quiet); err != nil {
		return false, err
	}
	buildOpts := BuildOptions{Quiet: true}
	if quiet {
		buildOpts.LogWriter = io.Discard
	}
	_, err = pkgBuild(pkgName, cfg, UserExec, buildOpts)
	if err != nil {
		return false, fmt.Errorf("failed to build %s: %v", pkgName, err)
	}

	// 3. Install after build
	logger, fast := dependencyInstallLogger(quiet)
	isCriticalAtomic.Store(1)
	defer isCriticalAtomic.Store(0)
	handlePreInstallUninstall(outputPkgName, cfg, RootExec, true, logger)
	if _, err := pkgInstallWithRemotePolicy(tarballPath, outputPkgName, cfg, RootExec, true, fast, false, noRemote, logger); err != nil {
		return false, fmt.Errorf("failed to install built package %s: %v", pkgName, err)
	}
	return true, nil
}

func ensureSplitPackageInstalled(sourcePkg, splitPkg string, cfg *Config, noRemote bool, seen map[string]bool, quiet bool) (bool, error) {
	if isPackageInstalled(splitPkg) {
		return false, nil
	}
	if lockExceeded(splitPkg) {
		return installLockedSplitBinary(splitPkg, cfg, noRemote, seen, quiet)
	}

	version, revision, err := getRepoVersion2(sourcePkg)
	if err != nil {
		return false, err
	}

	sourceDir, err := findPackageMetadataDir(sourcePkg)
	if err != nil {
		return false, err
	}
	options := loadBuildOptions(sourceDir)
	arch := GetSystemArchForPackage(cfg, splitPkg)
	// Must match how the split was actually finalized, or the expected
	// tarball name won't exist and the owner gets needlessly rebuilt from
	// source (arm64/cross builds finalize as "generic").
	isGeneric := splitPackageIsGeneric(splitPkg, arch, cfg, options)
	variant := IdentifyVariant(splitPkg, isGeneric, isMultilibPackage(splitPkg))
	archiveSplitName := canonicalParallelPackageName(splitPkg)
	tarballName := StandardizeRemoteName(archiveSplitName, version, revision, arch, variant)
	tarballPath := filepath.Join(BinDir, tarballName)

	foundBinary := false
	if _, err := os.Stat(tarballPath); err == nil {
		foundBinary = true
	} else if !noRemote && BinaryMirror != "" {
		index, _ := GetCachedRemoteIndex(cfg)
		var expectedSum string
		shouldTryDownload := true
		if index != nil {
			shouldTryDownload = false
			for _, entry := range index {
				if entry.Name == archiveSplitName && entry.Version == version && entry.Revision == revision && entry.Arch == arch && entry.Variant == variant {
					shouldTryDownload = true
					expectedSum = entry.B3Sum
					break
				}
			}
		}
		if shouldTryDownload {
			if err := fetchSpecificBinaryPackage(archiveSplitName, version, revision, variant, cfg, true, expectedSum, false); err == nil {
				foundBinary = true
			}
		}
	}

	if foundBinary {
		if err := ensureBinaryRuntimeDependenciesInstalledWithOptions(splitPkg, cfg, noRemote, seen, quiet); err != nil {
			return false, err
		}
		return installBinaryTarballWithRemotePolicy(tarballPath, splitPkg, cfg, quiet, noRemote)
	}

	if err := installSourceFallbackBuildDependenciesWithOptions(sourcePkg, cfg, noRemote, quiet); err != nil {
		return false, err
	}
	buildOpts := BuildOptions{Quiet: true}
	if quiet {
		buildOpts.LogWriter = io.Discard
	}
	if _, err := pkgBuild(sourcePkg, cfg, UserExec, buildOpts); err != nil {
		return false, fmt.Errorf("failed to build %s for split package %s: %v", sourcePkg, splitPkg, err)
	}
	if err := installBuiltSplitDependencyWithOptions(sourcePkg, splitPkg, cfg, quiet); err != nil {
		return false, fmt.Errorf("failed to install split package %s from %s: %w", splitPkg, sourcePkg, err)
	}
	return true, nil
}

func installAvailableSplitDependencyBinary(sourcePkg, splitPkg string, cfg *Config, noRemote bool, seen map[string]bool, quiet bool) (bool, error) {
	if isPackageInstalled(splitPkg) {
		return false, nil
	}
	if lockExceeded(splitPkg) {
		return installLockedSplitBinary(splitPkg, cfg, noRemote, seen, quiet)
	}

	version, revision, err := getRepoVersion2(sourcePkg)
	if err != nil {
		return false, err
	}

	sourceDir, err := findPackageMetadataDir(sourcePkg)
	if err != nil {
		return false, err
	}
	options := loadBuildOptions(sourceDir)
	arch := GetSystemArchForPackage(cfg, splitPkg)
	// Must match how the split was actually finalized, or the expected
	// tarball name won't exist and the owner gets needlessly rebuilt from
	// source (arm64/cross builds finalize as "generic").
	isGeneric := splitPackageIsGeneric(splitPkg, arch, cfg, options)
	variant := IdentifyVariant(splitPkg, isGeneric, isMultilibPackage(splitPkg))
	archiveSplitName := canonicalParallelPackageName(splitPkg)
	tarballPath := filepath.Join(BinDir, StandardizeRemoteName(archiveSplitName, version, revision, arch, variant))

	if _, err := os.Stat(tarballPath); err != nil {
		if noRemote || BinaryMirror == "" {
			return false, nil
		}

		index, _ := GetCachedRemoteIndex(cfg)
		var expectedSum string
		shouldTryDownload := true
		if index != nil {
			shouldTryDownload = false
			for _, entry := range index {
				if entry.Name == archiveSplitName && entry.Version == version && entry.Revision == revision && entry.Arch == arch && entry.Variant == variant {
					shouldTryDownload = true
					expectedSum = entry.B3Sum
					break
				}
			}
		}
		if !shouldTryDownload {
			return false, nil
		}
		if err := fetchSpecificBinaryPackage(archiveSplitName, version, revision, variant, cfg, true, expectedSum, false); err != nil {
			return false, err
		}
		if _, err := os.Stat(tarballPath); err != nil {
			return false, nil
		}
	}

	if err := ensureBinaryRuntimeDependenciesInstalledWithOptions(splitPkg, cfg, noRemote, seen, quiet); err != nil {
		return false, err
	}
	return installBinaryTarballWithRemotePolicy(tarballPath, splitPkg, cfg, quiet, noRemote)
}

// installLockedSplitBinary installs a split output locked below its recipe's
// release. The recipe cannot build what the lock allows, so only a binary will
// do.
func installLockedSplitBinary(splitPkg string, cfg *Config, noRemote bool, seen map[string]bool, quiet bool) (bool, error) {
	installName, tarballPath, ok, err := availableBinaryPackageTarball(splitPkg, cfg, noRemote)
	if err != nil {
		return false, err
	}
	if !ok {
		return false, fmt.Errorf("%s is locked at version %s (%s) and no binary of it is cached or on the mirror", splitPkg, readLockFile()[splitPkg], LockFile)
	}
	if err := ensureBinaryRuntimeDependenciesInstalledWithOptions(installName, cfg, noRemote, seen, quiet); err != nil {
		return false, err
	}
	return installBinaryTarballWithRemotePolicy(tarballPath, installName, cfg, quiet, noRemote)
}

func binaryRuntimeDependencySpecs(pkgName string, cfg *Config, noRemote bool) ([]DepSpec, error) {
	lookupName := pkgName
	if idx := strings.Index(pkgName, "@"); idx != -1 {
		lookupName = pkgName[:idx]
	}

	// When installing a binary, its own metadata is authoritative. A source
	// recipe can omit dependencies that were generated while packaging, or can
	// describe a newer build than the archive being installed.
	deps, found, err := resolveBinaryDependenciesFromArchive(pkgName, cfg, nil, !noRemote)
	if err != nil {
		return nil, err
	}
	if found {
		return deps, nil
	}

	if pkgDir, err := findPackageMetadataDir(lookupName); err == nil {
		return parseDependsFile(pkgDir)
	}
	return nil, nil
}

func ensureBinaryRuntimeDependenciesInstalled(pkgName string, cfg *Config, noRemote bool, seen map[string]bool) error {
	return ensureBinaryRuntimeDependenciesInstalledWithOptions(pkgName, cfg, noRemote, seen, false)
}

func ensureBinaryRuntimeDependenciesInstalledWithOptions(pkgName string, cfg *Config, noRemote bool, seen map[string]bool, quiet bool) error {
	if seen == nil {
		seen = make(map[string]bool)
	}
	if seen[pkgName] {
		return nil
	}
	seen[pkgName] = true

	deps, err := binaryRuntimeDependencySpecs(pkgName, cfg, noRemote)
	if err != nil {
		return fmt.Errorf("failed to resolve runtime dependencies for %s: %w", pkgName, err)
	}

	for _, dep := range deps {
		if dep.Make || dep.Optional || dep.Rebuild || dep.PostInstall || dep.Suggest {
			continue
		}
		if dep.Cross && cfg.Values["HOKUTO_CROSS_ARCH"] == "" {
			continue
		}
		if dep.CrossNative && (cfg.Values["HOKUTO_CROSS_ARCH"] == "" || cfg.Values["HOKUTO_CROSS_SYSTEM"] == "1") {
			continue
		}

		depName := dep.Name
		if len(dep.Alternatives) > 0 {
			resolved, err := resolveAlternativeDep(dep, true, cfg)
			if err != nil {
				return fmt.Errorf("failed to resolve alternative runtime dependency for %s: %w", pkgName, err)
			}
			depName = resolved
		}
		if depName == "" || sameSourcePackage(depName, pkgName) || shouldSkipMultilibMakeDep(dep, depName, cfg) {
			continue
		}
		if hostLineOfCrossSystemPackage(pkgName, depName) {
			continue
		}
		if findInstalledDependencySatisfying(depName, dep.Op, dep.Version) != "" {
			continue
		}
		// An older release a constraint needs (glew<2.3): from the mirror.
		if !noRemote {
			if pinned, ok := pinnedReleaseFor(depName, dep.Op, dep.Version, cfg, nil); ok {
				if _, err := installRuntimeDependencyBinaryOnly(pinned, cfg, noRemote, seen, quiet); err != nil {
					return fmt.Errorf("failed to install runtime dependency %s for %s: %w", pinned, pkgName, err)
				}
				continue
			}
		}
		depName = wildcardMajorDependencyName(depName, dep.Op, dep.Version)
		if binaryOnlyRuntimeDependencyInstall.Load() > 0 {
			installed, err := installRuntimeDependencyBinaryOnly(depName, cfg, noRemote, seen, quiet)
			if err != nil {
				return fmt.Errorf("failed to install binary runtime dependency %s for %s: %w", depName, pkgName, err)
			}
			if !installed {
				// Often only "not built yet" (this run builds it) or a cycle
				// still being resolved; repairInstalledRuntimeDeps reports
				// what is really missing before anything is compiled.
				debugf("Skipping runtime dependency %s for %s during build: no binary available\n", depName, pkgName)
			}
			continue
		}

		if quiet {
			describeActiveDependencyInstallProgress(depName)
		}
		if err := ensureBinaryRuntimeDependenciesInstalledWithOptions(depName, cfg, noRemote, seen, quiet); err != nil {
			return err
		}
		if findInstalledDependencySatisfying(depName, dep.Op, dep.Version) != "" {
			continue
		}
		if _, err := ensurePackageInstalledWithOptions(depName, cfg, noRemote, seen, quiet); err != nil {
			return fmt.Errorf("failed to install runtime dependency %s for %s: %w", depName, pkgName, err)
		}
	}
	return nil
}

// installRuntimeDependencyBinaryOnly installs pkgName only when a binary is
// available. It deliberately has no source-build fallback. Runtime dependencies
// of that binary are handled recursively under the same policy.
func installRuntimeDependencyBinaryOnly(pkgName string, cfg *Config, noRemote bool, seen map[string]bool, quiet bool) (bool, error) {
	if isPackageInstalled(pkgName) {
		return false, nil
	}
	if seen == nil {
		seen = make(map[string]bool)
	}
	if seen[pkgName] {
		return false, nil
	}

	// A runtime dependency installed during a cross session is a host
	// package unless it carries the target prefix (or is itself a requested
	// cross target): find and install it with the native configuration, or
	// the lookup asks for an aarch64 binary of, say, cmake's jsoncpp.
	depCfg := packageBuildConfig(pkgName, cfg)
	// The build dependency policy, as for the build dependency that needs
	// it: the current revision's binary, or an older one while the current
	// revision is not published. With the exact revision only, a recipe
	// bumped in the same run lost its package under the others: building
	// openal before glycin 2.2.1-4, gdk-pixbuf (under ffmpeg) was installed
	// without glycin and openal's alffplay failed to link.
	installName, tarballPath, ok, err := availableBuildDependencyBinaryTarball(pkgName, depCfg, noRemote)
	if err != nil || !ok {
		return false, err
	}
	// A pinned release's dependencies are its own, not those of the newest
	// release of its parallel name.
	if err := ensureBinaryRuntimeDependenciesInstalledWithOptions(runtimeDepsLookupName(pkgName, installName), cfg, noRemote, seen, quiet); err != nil {
		return false, err
	}

	// pkgInstall also scans the installed depends file. Suppress that second pass;
	// the recursive binary-only pass above has already handled it.
	defer suppressRuntimeDependencyAutoInstallScope()()
	return installBinaryTarballWithRemotePolicy(tarballPath, installName, depCfg, quiet, noRemote)
}

func dependencyInstallLogger(quiet bool) (io.Writer, bool) {
	if Debug {
		return nil, false
	}
	if quiet {
		return io.Discard, true
	}
	return nil, true
}

func newDependencyInstallProgress(total int, description string, quiet bool) *progressbar.ProgressBar {
	if !quiet || total <= 0 {
		return nil
	}
	return progressbar.NewOptions64(
		int64(total),
		progressbar.OptionSetDescription(colArrow.Sprint("-> ")+colSuccess.Sprint(description)),
		progressbar.OptionSetWriter(os.Stderr),
		progressbar.OptionSetWidth(12),
		progressbar.OptionUseANSICodes(true),
		progressbar.OptionShowTotalBytes(true),
		// No throttle: the bar is redrawn once per package, and with one a
		// label set by Describe was not drawn until a later package, so a
		// slow install showed an earlier package's name.
		progressbar.OptionShowCount(),
		progressbar.OptionShowIts(),
		progressbar.OptionOnCompletion(func() { fmt.Fprintln(os.Stderr) }),
		progressbar.OptionSpinnerType(14),
		progressbar.OptionSetRenderBlankState(true),
	)
}

func activateDependencyInstallProgress(bar *progressbar.ProgressBar) func() {
	if bar == nil {
		return func() {}
	}
	dependencyInstallProgress.Lock()
	dependencyInstallProgress.bars = append(dependencyInstallProgress.bars, bar)
	dependencyInstallProgress.Unlock()
	return func() {
		dependencyInstallProgress.Lock()
		if len(dependencyInstallProgress.bars) > 0 {
			dependencyInstallProgress.bars = dependencyInstallProgress.bars[:len(dependencyInstallProgress.bars)-1]
		}
		dependencyInstallProgress.Unlock()
	}
}

const dependencyProgressPackageWidth = 28

func formatDependencyProgressPackageName(pkgName string) string {
	runes := []rune(pkgName)
	if len(runes) > dependencyProgressPackageWidth {
		runes = append(runes[:dependencyProgressPackageWidth-1], '…')
	}
	return fmt.Sprintf("%-*s", dependencyProgressPackageWidth, string(runes))
}

func describeDependencyInstallProgress(bar *progressbar.ProgressBar, pkgName string) {
	if bar != nil {
		bar.Describe(colArrow.Sprint("-> ") + colSuccess.Sprint("Installing ") + colNote.Sprint(formatDependencyProgressPackageName(pkgName)))
		// Describe only stores the label; draw it now.
		_ = bar.RenderBlank()
	}
}

func describeDependencyCheckProgress(bar *progressbar.ProgressBar, pkgName string) {
	if bar != nil {
		bar.Describe(colArrow.Sprint("-> ") + colSuccess.Sprint("Checking ") + colNote.Sprint(formatDependencyProgressPackageName(pkgName)))
		_ = bar.RenderBlank()
	}
}

func clearDependencyInstallProgress(bar *progressbar.ProgressBar) {
	if bar != nil {
		_ = bar.Clear()
	}
}

// prepareDependencyProgressLogOutput moves ordinary log output off an active
// progress-bar line. The bar will be redrawn by the next dependency update.
// activateProgressLineFinisher registers finish, which ends an active progress
// line with a newline, so log output started by nested operations begins on a
// fresh line. The returned function unregisters it.
func activateProgressLineFinisher(finish func()) func() {
	dependencyInstallProgress.Lock()
	dependencyInstallProgress.lineFinishers = append(dependencyInstallProgress.lineFinishers, finish)
	dependencyInstallProgress.Unlock()
	return func() {
		dependencyInstallProgress.Lock()
		if n := len(dependencyInstallProgress.lineFinishers); n > 0 {
			dependencyInstallProgress.lineFinishers = dependencyInstallProgress.lineFinishers[:n-1]
		}
		dependencyInstallProgress.Unlock()
	}
}

func prepareDependencyProgressLogOutput() {
	dependencyInstallProgress.Lock()
	var bar *progressbar.ProgressBar
	if len(dependencyInstallProgress.bars) > 0 {
		bar = dependencyInstallProgress.bars[len(dependencyInstallProgress.bars)-1]
	}
	finishers := append([]func(){}, dependencyInstallProgress.lineFinishers...)
	dependencyInstallProgress.Unlock()
	if bar != nil && !bar.IsFinished() {
		_ = bar.Clear()
		fmt.Fprintln(os.Stderr)
		return
	}
	for i := len(finishers) - 1; i >= 0; i-- {
		finishers[i]()
	}
}

func describeActiveDependencyInstallProgress(pkgName string) {
	dependencyInstallProgress.Lock()
	var bar *progressbar.ProgressBar
	if len(dependencyInstallProgress.bars) > 0 {
		bar = dependencyInstallProgress.bars[len(dependencyInstallProgress.bars)-1]
	}
	dependencyInstallProgress.Unlock()
	describeDependencyInstallProgress(bar, pkgName)
}

func advanceDependencyInstallProgress(bar *progressbar.ProgressBar) {
	if bar != nil {
		_ = bar.Add(1)
	}
}

func installBinaryTarball(tarballPath, pkgName string, cfg *Config) (bool, error) {
	return installBinaryTarballWithOptions(tarballPath, pkgName, cfg, false)
}

func installBinaryTarballWithOptions(tarballPath, pkgName string, cfg *Config, quiet bool) (bool, error) {
	return installBinaryTarballWithRemotePolicy(tarballPath, pkgName, cfg, quiet, true)
}

func installBinaryTarballWithRemotePolicy(tarballPath, pkgName string, cfg *Config, quiet, noRemote bool) (bool, error) {
	if quiet {
		describeActiveDependencyInstallProgress(pkgName)
	}
	logger, fast := dependencyInstallLogger(quiet)
	execCtx := RootExec
	if quiet {
		execCtx = &Executor{
			Context:         RootExec.Context,
			ShouldRunAsRoot: RootExec.ShouldRunAsRoot,
			Interactive:     false,
			Stdout:          io.Discard,
			Stderr:          io.Discard,
		}
	}
	isCriticalAtomic.Store(1)
	defer isCriticalAtomic.Store(0)
	handlePreInstallUninstall(pkgName, cfg, execCtx, true, logger)
	if _, err := pkgInstallWithRemotePolicy(tarballPath, pkgName, cfg, execCtx, true, fast, false, noRemote, logger); err != nil {
		return false, fmt.Errorf("failed to install binary %s: %v", pkgName, err)
	}
	return true, nil
}

func ensureBinaryOnlyPackageInstalled(pkgName string, cfg *Config, noRemote bool) (bool, error) {
	installName, tarballPath, ok, err := availableBinaryPackageTarball(pkgName, cfg, noRemote)
	if err != nil {
		return false, err
	}
	if !ok {
		if noRemote || BinaryMirror == "" {
			return false, fmt.Errorf("source not found for %s and no cached binary package is available", pkgName)
		}
		return false, fmt.Errorf("source not found for %s and no remote binary package is available", pkgName)
	}
	if err := ensureBinaryRuntimeDependenciesInstalled(installName, cfg, noRemote, nil); err != nil {
		return false, err
	}
	return installBinaryTarballWithRemotePolicy(tarballPath, installName, cfg, false, noRemote)
}

func fetchExactBinaryTarballIfAvailable(pkgName, version, revision, variant string, cfg *Config, noRemote bool) (string, bool, error) {
	entry := locateExactBinaryEntry(pkgName, version, revision, variant, cfg, noRemote)
	if entry == nil {
		return "", false, nil
	}
	path, err := remoteBinaryTarball(entry.Name, entry, cfg).fetch(cfg)
	if err != nil {
		return "", false, err
	}
	return path, true, nil
}

// locateExactBinaryEntry is the remote index entry of exactly this release
// and variant, or nil.
func locateExactBinaryEntry(pkgName, version, revision, variant string, cfg *Config, noRemote bool) *RepoEntry {
	if noRemote || BinaryMirror == "" {
		return nil
	}

	index, err := GetCachedRemoteIndex(cfg)
	if err != nil {
		debugf("Skipping remote binary install check for %s: %v\n", pkgName, err)
		return nil
	}

	arch := GetSystemArchForPackage(cfg, pkgName)
	archivePkgName := canonicalParallelPackageName(pkgName)
	for i := range index {
		entry := &index[i]
		if entry.Name != archivePkgName || entry.Version != version || entry.Revision != revision || entry.Arch != arch || entry.Variant != variant {
			continue
		}
		return entry
	}

	return nil
}

// binaryTarball is where the archive of a package to install is: in BinDir
// already, or, with entry set, still on the mirror (path is where fetch puts
// it). Locating a binary and downloading it are separate steps, so a plan
// can decide what it installs before downloading everything at once.
type binaryTarball struct {
	name  string
	path  string
	entry *RepoEntry
}

func cachedBinaryTarball(name, path string) binaryTarball {
	return binaryTarball{name: name, path: path}
}

func remoteBinaryTarball(name string, entry *RepoEntry, cfg *Config) binaryTarball {
	arch := GetSystemArchForPackage(cfg, entry.Name)
	return binaryTarball{
		name:  name,
		path:  filepath.Join(BinDir, StandardizeRemoteName(entry.Name, entry.Version, entry.Revision, arch, entry.Variant)),
		entry: entry,
	}
}

// fetch downloads the archive unless it is in BinDir, and returns its path.
func (b binaryTarball) fetch(cfg *Config) (string, error) {
	if b.entry == nil {
		return b.path, nil
	}
	e := b.entry
	if err := fetchSpecificBinaryPackage(e.Name, e.Version, e.Revision, e.Variant, cfg, true, e.B3Sum, false); err != nil {
		return "", err
	}
	return b.path, nil
}

func availableBinaryPackageTarball(pkgName string, cfg *Config, noRemote bool) (installName, tarballPath string, ok bool, err error) {
	b, ok, err := locateBinaryPackageTarball(pkgName, cfg, noRemote)
	if err != nil || !ok {
		return "", "", false, err
	}
	if tarballPath, err = b.fetch(cfg); err != nil {
		return "", "", false, err
	}
	return b.name, tarballPath, true, nil
}

// locateBinaryPackageTarball is availableBinaryPackageTarball without the
// download: the archive of the current release, cached or on the mirror.
func locateBinaryPackageTarball(pkgName string, cfg *Config, noRemote bool) (binaryTarball, bool, error) {
	// A locked package whose current release is past the lock takes the
	// newest binary the lock allows instead.
	if lockExceeded(pkgName) {
		return newestBinaryTarball(pkgName, cfg, noRemote, func(version, _ string) bool {
			return checkLock(pkgName, version) == nil
		})
	}
	if strings.Contains(pkgName, "@") {
		return locatePinnedBinaryTarball(pkgName, cfg, noRemote)
	}
	lookupName := pkgName
	if idx := strings.Index(pkgName, "@"); idx != -1 {
		lookupName = pkgName[:idx]
	}

	if tarballPath, ok := findCachedVersionedBinaryTarball(lookupName, cfg); ok {
		return cachedBinaryTarball(lookupName, tarballPath), true, nil
	}
	if _, _, versioned := splitVersionedPackageName(lookupName); versioned {
		if noRemote || BinaryMirror == "" {
			return binaryTarball{}, false, nil
		}
		index, err := GetCachedRemoteIndex(cfg)
		if err != nil {
			debugf("Skipping remote versioned binary check for %s: %v\n", lookupName, err)
			return binaryTarball{}, false, nil
		}
		entry, err := GetRemotePackageEntry(lookupName, cfg, index)
		if err != nil {
			return binaryTarball{}, false, nil
		}
		return remoteBinaryTarball(lookupName, entry, cfg), true, nil
	}

	if _, sourceErr := findPackageMetadataDir(lookupName); sourceErr != nil {
		if sourcePkg, sourceDir, splitOK := findSplitPackageSource(lookupName); splitOK {
			version, revision, err := getRepoVersion2(sourcePkg)
			if err != nil {
				return binaryTarball{}, false, err
			}

			options := loadBuildOptions(sourceDir)
			arch := GetSystemArchForPackage(cfg, lookupName)
			isGeneric := options["generic"] || archPrefixOf(lookupName) != ""
			if cfg != nil {
				isGeneric = splitPackageIsGeneric(lookupName, arch, cfg, options)
			}
			variant := IdentifyVariant(lookupName, isGeneric, isMultilibPackage(lookupName))
			tarballName := StandardizeRemoteName(lookupName, version, revision, arch, variant)
			tarballPath := filepath.Join(BinDir, tarballName)
			if _, err := os.Stat(tarballPath); err == nil {
				return cachedBinaryTarball(lookupName, tarballPath), true, nil
			}
			if entry := locateExactBinaryEntry(lookupName, version, revision, variant, cfg, noRemote); entry != nil {
				return remoteBinaryTarball(lookupName, entry, cfg), true, nil
			}
			return binaryTarball{}, false, nil
		}

		if tarballPath := findCachedBinaryTarball(lookupName, cfg); tarballPath != "" {
			return cachedBinaryTarball(lookupName, tarballPath), true, nil
		}
		if noRemote || BinaryMirror == "" {
			return binaryTarball{}, false, nil
		}
		index, err := GetCachedRemoteIndex(cfg)
		if err != nil {
			debugf("Skipping remote binary install check for %s: %v\n", lookupName, err)
			return binaryTarball{}, false, nil
		}
		entry, err := GetRemotePackageEntry(lookupName, cfg, index)
		if err != nil {
			return binaryTarball{}, false, nil
		}
		return remoteBinaryTarball(entry.Name, entry, cfg), true, nil
	}

	version, revision, err := getRepoVersion2(lookupName)
	if err != nil {
		return binaryTarball{}, false, nil
	}
	outputName := getOutputPackageName(lookupName, cfg)
	if tarballPath := findCachedBinaryTarballVersion(outputName, version, revision, cfg); tarballPath != "" {
		return cachedBinaryTarball(outputName, tarballPath), true, nil
	}

	variant := GetSystemVariantForPackage(cfg, lookupName)
	if entry := locateExactBinaryEntry(outputName, version, revision, variant, cfg, noRemote); entry != nil {
		return remoteBinaryTarball(outputName, entry, cfg), true, nil
	}
	if outputName != lookupName {
		if entry := locateExactBinaryEntry(lookupName, version, revision, variant, cfg, noRemote); entry != nil {
			return remoteBinaryTarball(lookupName, entry, cfg), true, nil
		}
	}

	return binaryTarball{}, false, nil
}

func releaseIsOlder(version, revision, currentVersion, currentRevision string) bool {
	if cmp := compareVersions(version, currentVersion); cmp != 0 {
		return cmp < 0
	}
	return revisionCompare(revision, currentRevision) < 0
}

// availableBuildDependencyBinaryTarball first uses the normal exact-version
// lookup. If the source repository has moved ahead of the binary repository, it
// falls back to the newest older binary. This policy is intentionally limited to
// temporary build dependencies; requested packages still require an exact build.
func availableBuildDependencyBinaryTarball(pkgName string, cfg *Config, noRemote bool) (installName, tarballPath string, ok bool, err error) {
	b, ok, err := locateBuildDependencyBinaryTarball(pkgName, cfg, noRemote)
	if err != nil || !ok {
		return "", "", false, err
	}
	if tarballPath, err = b.fetch(cfg); err != nil {
		return "", "", false, err
	}
	return b.name, tarballPath, true, nil
}

// locateBuildDependencyBinaryTarball is availableBuildDependencyBinaryTarball
// without the download.
func locateBuildDependencyBinaryTarball(pkgName string, cfg *Config, noRemote bool) (binaryTarball, bool, error) {
	if b, ok, err := locateBinaryPackageTarball(pkgName, cfg, noRemote); err != nil || ok || strings.Contains(pkgName, "@") {
		// A pinned release (glew@2.2.0-1) is that release or nothing.
		return b, ok, err
	}

	lookupName := pkgName
	if idx := strings.Index(lookupName, "@"); idx != -1 {
		lookupName = lookupName[:idx]
	}
	currentVersion, currentRevision, versionErr := getRepoVersion2(lookupName)
	if versionErr != nil {
		if sourcePkg, _, splitOK := findSplitPackageSource(lookupName); splitOK {
			currentVersion, currentRevision, versionErr = getRepoVersion2(sourcePkg)
		}
	}
	if versionErr != nil {
		return binaryTarball{}, false, nil
	}

	b, ok, err := newestBinaryTarball(lookupName, cfg, noRemote, func(version, revision string) bool {
		return releaseIsOlder(version, revision, currentVersion, currentRevision) &&
			checkLock(lookupName, version) == nil
	})
	if ok {
		debugf("Using older binary of %s as build dependency; repository version is %s-%s\n", lookupName, currentVersion, currentRevision)
	}
	return b, ok, err
}

// lockExceeded reports whether pkgName is locked below the release the
// repository has now (or the repository has no recipe to tell).
func lockExceeded(pkgName string) bool {
	if _, locked := readLockFile()[pkgName]; !locked {
		return false
	}
	version, _, err := getRepoVersion2(pkgName)
	if err != nil {
		if sourcePkg, _, ok := findSplitPackageSource(pkgName); ok {
			version, _, err = getRepoVersion2(sourcePkg)
		}
	}
	return err != nil || checkLock(pkgName, version) != nil
}

// newestBinaryTarball is the newest release of lookupName, cached or on the
// mirror, that accept allows.
func newestBinaryTarball(lookupName string, cfg *Config, noRemote bool, accept func(version, revision string) bool) (binaryTarball, bool, error) {
	outputName := getOutputPackageName(lookupName, cfg)
	names := []string{outputName}
	if outputName != lookupName {
		names = append(names, lookupName)
	}
	arch := GetSystemArchForPackage(cfg, lookupName)
	variantRank := make(map[string]int)
	for i, variant := range dependencyVariantCandidates(lookupName, cfg) {
		variantRank[variant] = i
	}

	type candidate struct {
		name, path, version, revision, variant string
		entry                                  *RepoEntry
	}
	// The cross runtime of a host tool the build also uses (aarch64-rust
	// with rust) must be its release; see cross_toolchain.go.
	requiredVersion := crossToolchainVersion(lookupName, cfg, noRemote)
	var best *candidate
	consider := func(c candidate) {
		if !accept(c.version, c.revision) {
			return
		}
		if requiredVersion != "" && compareVersions(c.version, requiredVersion) != 0 {
			return
		}
		if _, accepted := variantRank[c.variant]; !accepted {
			return
		}
		if best == nil || compareVersions(c.version, best.version) > 0 ||
			(compareVersions(c.version, best.version) == 0 && revisionCompare(c.revision, best.revision) > 0) ||
			(compareVersions(c.version, best.version) == 0 && revisionCompare(c.revision, best.revision) == 0 && variantRank[c.variant] < variantRank[best.variant]) {
			copy := c
			best = &copy
		}
	}

	for _, name := range names {
		for variant := range variantRank {
			pattern := filepath.Join(BinDir, fmt.Sprintf("%s-*-*-*-%s.tar.zst", name, variant))
			matches, _ := filepath.Glob(pattern)
			for _, match := range matches {
				metadata, _, scanErr := scanTarballMetadata(match)
				if scanErr != nil || metadata["name"] != name {
					continue
				}
				if metadata["arch"] != "" && metadata["arch"] != arch {
					continue
				}
				consider(candidate{name: name, path: match, version: metadata["version"], revision: metadata["revision"], variant: variant})
			}
		}
	}

	if !noRemote && BinaryMirror != "" {
		if index, indexErr := GetCachedRemoteIndex(cfg); indexErr == nil {
			for i := range index {
				entry := &index[i]
				nameMatch := false
				for _, name := range names {
					if entry.Name == name {
						nameMatch = true
						break
					}
				}
				if entry.Type == "meta" || !nameMatch || entry.Arch != arch {
					continue
				}
				consider(candidate{name: entry.Name, version: entry.Version, revision: entry.Revision, variant: entry.Variant, entry: entry})
			}
		}
	}

	if best == nil {
		if requiredVersion != "" {
			debugf("No binary of %s matches its host tool's version %s; it is built instead\n", lookupName, requiredVersion)
		}
		return binaryTarball{}, false, nil
	}
	if best.entry != nil {
		return remoteBinaryTarball(best.name, best.entry, cfg), true, nil
	}
	return cachedBinaryTarball(best.name, best.path), true, nil
}

func installAvailableBuildDependencyBinaryWithOptions(pkgName string, cfg *Config, noRemote bool, quiet bool, installRuntimeDeps bool) (bool, error) {
	if isPackageInstalled(pkgName) {
		return false, nil
	}
	installName, tarballPath, ok, err := availableBuildDependencyBinaryTarball(pkgName, cfg, noRemote)
	if err != nil || !ok {
		return false, err
	}
	if installRuntimeDeps {
		if err := ensureBinaryRuntimeDependenciesInstalledWithOptions(runtimeDepsLookupName(pkgName, installName), cfg, noRemote, nil, quiet); err != nil {
			return false, err
		}
	} else {
		defer suppressRuntimeDependencyAutoInstallScope()()
	}
	return installBinaryTarballWithRemotePolicy(tarballPath, installName, cfg, quiet, noRemote)
}

func installAvailableBinaryPackageOnly(pkgName string, cfg *Config, noRemote bool) (bool, error) {
	return installAvailableBinaryPackageOnlyWithOptions(pkgName, cfg, noRemote, false)
}

func installAvailableBinaryPackageOnlyWithOptions(pkgName string, cfg *Config, noRemote bool, quiet bool) (bool, error) {
	return installAvailableBinaryPackageWithRuntimeDepsOption(pkgName, cfg, noRemote, quiet, false)
}

func installAvailableBinaryPackageWithRuntimeDepsOption(pkgName string, cfg *Config, noRemote bool, quiet bool, installRuntimeDeps bool) (bool, error) {
	if isPackageInstalled(pkgName) {
		return false, nil
	}

	installName, tarballPath, ok, err := availableBinaryPackageTarball(pkgName, cfg, noRemote)
	if err != nil || !ok {
		return false, err
	}

	if installRuntimeDeps {
		if err := ensureBinaryRuntimeDependenciesInstalledWithOptions(runtimeDepsLookupName(pkgName, installName), cfg, noRemote, nil, quiet); err != nil {
			return false, err
		}
	} else {
		defer suppressRuntimeDependencyAutoInstallScope()()
	}
	return installBinaryTarballWithRemotePolicy(tarballPath, installName, cfg, quiet, noRemote)
}

func requiredDevelPackages(cfg *Config, includeMultilib bool) []string {
	required := append([]string{}, baseDevelPackages...)
	if includeMultilib && multilibEnabled(cfg) {
		required = append(required, multilibDevelPackages...)
	}
	return append(required, crossDevelPackages(cfg)...)
}

// crossDevelMetaPackage is to cross builds what base-devel is to native ones:
// the cross toolchain, installed before the build when missing.
const crossDevelMetaPackage = "aarch64-base-devel"

// crossDevelPackages lists the members of crossDevelMetaPackage for a cross
// or cross-system arm64 build, and nothing otherwise.
func crossDevelPackages(cfg *Config) []string {
	if cfg == nil {
		return nil
	}
	switch cfg.Values["HOKUTO_CROSS_ARCH"] {
	case "arm64", "aarch64":
	default:
		return nil
	}
	meta, ok := findMetaPackage(crossDevelMetaPackage)
	if !ok {
		debugf("Meta package %s not found; not installing a cross toolchain\n", crossDevelMetaPackage)
		return nil
	}
	var names []string
	for _, dep := range meta.Depends {
		if dep.Make || dep.Optional || dep.Rebuild || dep.PostInstall || dep.Suggest {
			continue
		}
		names = append(names, dep.Name)
	}
	return names
}

func isRequiredDevelPackage(pkgName string, cfg *Config) bool {
	for _, develPkg := range requiredDevelPackages(cfg, true) {
		if pkgName == develPkg || pkgName == getOutputPackageName(develPkg, cfg) {
			return true
		}
	}
	return false
}

func installSourceFallbackBuildDependencies(pkgName string, cfg *Config, noRemote bool) error {
	return installSourceFallbackBuildDependenciesWithOptions(pkgName, cfg, noRemote, false)
}

func installSourceFallbackBuildDependenciesWithOptions(pkgName string, cfg *Config, noRemote bool, quiet bool) error {
	if cfg != nil && cfg.Values["HOKUTO_BOOTSTRAP"] != "1" && !isRequiredDevelPackage(pkgName, cfg) && packageSetNeedsDevelPackages([]string{pkgName}) {
		includeMultilib := packageSetHasBuildOption([]string{pkgName}, "multilib")
		if _, err := ensureDevelPackagesInstalledWithOptions(cfg, includeMultilib, noRemote, quiet); err != nil {
			return fmt.Errorf("failed to prepare devel packages for %s: %w", pkgName, err)
		}
	}

	if _, err := installBuildDependenciesWithOptions(pkgName, cfg, noRemote, quiet); err != nil {
		return err
	}
	return nil
}

func ensureDevelPackagesInstalled(cfg *Config, includeMultilib bool, noRemote bool) ([]string, error) {
	return ensureDevelPackagesInstalledWithOptions(cfg, includeMultilib, noRemote, false)
}

func ensureDevelPackagesInstalledWithOptions(cfg *Config, includeMultilib bool, noRemote bool, quiet bool) ([]string, error) {
	return ensureDevelPackagesInstalledForBuild(cfg, nil, includeMultilib, noRemote, quiet)
}

// crossToolchainBeingBuilt returns the cross-system packages (aarch64-*) that
// building produces. They are the only devel packages a build set can
// provide itself: a plain cross build of gcc makes a target gcc, not the
// host's.
func crossToolchainBeingBuilt(cfg *Config, building []string) map[string]bool {
	built := make(map[string]bool)
	for _, pkgName := range building {
		for _, name := range []string{pkgName, getOutputPackageName(pkgName, cfg)} {
			if dependencyNameHasCrossPrefix(name, cfg) {
				built[name] = true
			}
		}
	}
	return built
}

// noteCrossHostTool records depName in cfg.CrossHostTools when a dependency
// edge names, without the target prefix, a package that is also requested as
// a cross target: a bare cross dependency is a host tool (see hokuto.html),
// not the target being built in the same session.
func noteCrossHostTool(depName string, cfg *Config) {
	if cfg == nil || cfg.Values["HOKUTO_CROSS_ARCH"] == "" || !cfg.CrossOutputPackages[depName] || dependencyNameHasCrossPrefix(depName, cfg) {
		return
	}
	if cfg.CrossHostTools == nil {
		cfg.CrossHostTools = make(map[string]bool)
	}
	cfg.CrossHostTools[depName] = true
}

// installCrossHostTools installs the native package of each name noted by
// noteCrossHostTool that is not installed yet, before the cross build starts,
// and returns what it installed. This is the state a build host normally
// already has (native meson installed while aarch64-meson is cross built).
// A host tool without a native binary cannot be built in this session, since
// the plan would build its cross target instead, so that is an error.
func installCrossHostTools(cfg *Config, noRemote bool, quiet bool) ([]string, error) {
	if cfg == nil || len(cfg.CrossHostTools) == 0 {
		return nil, nil
	}
	names := make([]string, 0, len(cfg.CrossHostTools))
	for name := range cfg.CrossHostTools {
		if !isPackageInstalled(name) {
			names = append(names, name)
		}
	}
	if len(names) == 0 {
		return nil, nil
	}
	sort.Strings(names)

	prepareDependencyProgressLogOutput()
	colArrow.Print("-> ")
	colSuccess.Printf("Installing native host tools also requested as cross targets: %s\n", strings.Join(names, ", "))

	hostCfg := nativeConfig(cfg)
	var installed []string
	for _, name := range names {
		ok, err := installAvailableBuildDependencyBinaryWithOptions(name, hostCfg, noRemote, quiet, true)
		if err != nil {
			return installed, fmt.Errorf("failed to install native %s: %w", name, err)
		}
		if !ok && !isPackageInstalled(name) {
			return installed, fmt.Errorf("%s is needed natively as a build tool and requested as a cross target, but has no native binary package; install it first (hokuto install %s) or cross build %s in a separate run", name, name, name)
		}
		if ok {
			installed = append(installed, name)
		}
	}
	return installed, nil
}

// develInstallConfig is the configuration a devel package is installed
// with. Devel packages run on the build host, so one without the cross prefix
// (base-devel, qemu-user-static-binfmt) is the native package even during a
// cross build; under cfg it would be looked up as an aarch64 package.
func develInstallConfig(pkgName string, cfg *Config) *Config {
	if cfg == nil || cfg.Values["HOKUTO_CROSS_ARCH"] == "" || dependencyNameHasCrossPrefix(pkgName, cfg) {
		return cfg
	}
	return nativeConfig(cfg)
}

// ensureDevelPackagesInstalledForBuild is ensureDevelPackagesInstalledWithOptions
// for a known build set. A toolchain package the set itself builds is not
// installed first, so the cross toolchain (aarch64-gcc, ...) can be built
// before any package of it exists.
func ensureDevelPackagesInstalledForBuild(cfg *Config, building []string, includeMultilib bool, noRemote bool, quiet bool) ([]string, error) {
	develInstallMu.Lock()
	defer develInstallMu.Unlock()

	built := crossToolchainBeingBuilt(cfg, building)
	var missing []string
	for _, pkgName := range requiredDevelPackages(cfg, includeMultilib) {
		if built[pkgName] || isPackageInstalled(pkgName) {
			continue
		}
		missing = append(missing, pkgName)
	}
	if len(missing) == 0 {
		return nil, nil
	}

	prepareDependencyProgressLogOutput()
	colArrow.Print("-> ")
	colSuccess.Printf("Installing missing devel packages: %s\n", strings.Join(missing, ", "))

	// Planned like the other build dependencies (build_deps_install.go):
	// located first, their runtime dependencies added from the index,
	// downloaded at once, installed in order under one bar.
	var installs []buildDepInstall
	for _, pkgName := range missing {
		installCfg := develInstallConfig(pkgName, cfg)
		b, ok, err := locateBuildDependencyBinaryTarball(pkgName, installCfg, noRemote)
		if err != nil {
			return nil, err
		}
		if !ok {
			return nil, fmt.Errorf("required devel package %s has no available binary package; install it manually or build it in bootstrap mode", pkgName)
		}
		installs = append(installs, buildDepInstall{name: pkgName, cfg: installCfg, tarball: b})
	}
	installs = withBuildDepRuntimeClosure(installs, cfg, noRemote)

	var newlyInstalled []string
	addInstalled := func(name string) { newlyInstalled = append(newlyInstalled, name) }
	noSplits := func(string, string) {}
	err := installBuildDependencyPlan(installs, noRemote, quiet, addInstalled, noSplits)
	return newlyInstalled, err
}

// uninstallBuildDependencies uninstalls a list of packages in reverse order.
func uninstallBuildDependencies(packages []string, cfg *Config) {
	uninstallBuildDependenciesWithOptions(packages, cfg, false)
}

func uninstallBuildDependenciesWithOptions(packages []string, cfg *Config, quiet bool) int {
	if len(packages) == 0 {
		return 0
	}
	if activeSessions := otherActiveHokutoBuildSessions(); len(activeSessions) > 0 {
		colArrow.Print("-> ")
		colWarn.Printf("Skipping temporary build dependency cleanup; another Hokuto build is active (pid %s)\n", joinPIDs(activeSessions))
		return 0
	}

	removedCount := 0
	remaining := append([]string(nil), packages...)

	for len(remaining) > 0 {
		removedThisPass := false
		var stillNeeded []string
		removing := make(map[string]bool, len(remaining))
		for _, pkgName := range remaining {
			removing[pkgName] = true
		}

		// Uninstall in reverse order, then retry skipped packages after their
		// temporary dependents may have been removed.
		for i := len(remaining) - 1; i >= 0; i-- {
			pkgName := remaining[i]
			if len(installedDependents(pkgName, cfg, removing)) > 0 {
				stillNeeded = append(stillNeeded, pkgName)
				continue
			}
			logger, _ := dependencyInstallLogger(quiet)
			if !quiet {
				colArrow.Print("-> ")
				colSuccess.Print("Removing build dependency: ")
				colNote.Println(pkgName)
			}
			if err := pkgUninstallWithRemovalSet(pkgName, cfg, RootExec, false, true, logger, removing); err != nil {
				if quiet {
					debugf("Warning: failed to uninstall build dependency %s: %v\n", pkgName, err)
				} else {
					colWarn.Printf("Warning: failed to uninstall build dependency %s: %v\n", pkgName, err)
				}
				continue
			}
			removedCount++
			removeFromWorld(pkgName)
			removeFromWorldMake(pkgName)
			removedThisPass = true
		}

		if !removedThisPass {
			break
		}
		remaining = stillNeeded
	}

	if quiet && removedCount > 0 {
		colArrow.Print("-> ")
		colSuccess.Printf("Removed %d temporary build dependencies\n", removedCount)
	}
	return removedCount
}

// splitPackageIsGeneric reports whether the split package splitName was
// finalized as the generic variant. A cross-system split (aarch64-libelf) is
// a sysroot package, always generic, also when a plain -cross=arm64 build,
// whose own packages are optimized, needs it; looking it up as optimized
// missed the published binary and rebuilt its source in the wrong mode.
func splitPackageIsGeneric(splitName, arch string, cfg *Config, options map[string]bool) bool {
	return archPrefixOf(splitName) != "" || isGenericBuildVariant(arch, cfg, options)
}
