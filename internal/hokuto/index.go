package hokuto

import (
	"archive/tar"
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	"os/exec"
	"runtime"

	"github.com/klauspost/compress/zstd"
)

// GetSystemArch returns the current system architecture, normalized (e.g., x86_64, aarch64).
func GetSystemArch(cfg *Config) string {
	return GetSystemArchForPackage(cfg, "")
}

// GetSystemArchForPackage returns the appropriate architecture for a given package.
// If the package name starts with an architecture prefix (e.g., aarch64-curl), it returns that architecture.
func GetSystemArchForPackage(cfg *Config, pkgName string) string {
	// 1. Explicit package prefix detection
	// We handle prefixes like aarch64-, x86_64-
	if strings.HasPrefix(pkgName, "aarch64-") {
		return "aarch64"
	}
	if strings.HasPrefix(pkgName, "x86_64-") {
		return "x86_64"
	}

	// A "noarch" package is the same archive everywhere.
	if isNoarchPackage(pkgName) {
		return noarchArch
	}

	// 2. Cross-compilation override
	if cfg.Values["HOKUTO_CROSS_ARCH"] != "" {
		arch := cfg.Values["HOKUTO_CROSS_ARCH"]
		if arch == "arm64" || arch == "aarch64" {
			return "aarch64"
		}
		if arch == "amd64" || arch == "x86_64" {
			return "x86_64"
		}
		return arch
	}

	// 3. System detection
	arch := cfg.Values["HOKUTO_ARCH"]
	if arch == "" {
		cmd := exec.Command("uname", "-m")
		out, err := cmd.Output()
		if err == nil {
			arch = strings.TrimSpace(string(out))
		} else {
			arch = runtime.GOARCH
		}
	}
	if arch == "amd64" {
		arch = "x86_64"
	}
	if arch == "arm64" {
		arch = "aarch64"
	}
	return arch
}

// GetSystemVariant returns "generic" if HOKUTO_GENERIC=1 is set in config, otherwise "optimized".
// If multilib is enabled and the package supports it, returns "multi-generic" or "multi-optimized".
func GetSystemVariant(cfg *Config) string {
	return GetSystemVariantForPackage(cfg, "")
}

// GetSystemVariantForPackage returns the variant string for a specific package.
// If multilib is enabled and the package supports it, returns "multi-generic" or "multi-optimized".
func GetSystemVariantForPackage(cfg *Config, pkgName string) string {
	// One build serves every machine, so it has one variant.
	if isNoarchPackage(pkgName) {
		return "generic"
	}

	baseVariant := "optimized"

	// Cross-packages (prefixed with architecture) or forced generic logic
	isCrossPkg := strings.HasPrefix(pkgName, "aarch64-") || strings.HasPrefix(pkgName, "x86_64-")

	// A package's own build options decide which variant it is finalized as,
	// so the lookup has to ask the same question the build did. Two gaps used
	// to make it answer "optimized" for things that were published "generic":
	//
	//   - a split package has no recipe directory of its own, so its options
	//     were never consulted at all; they live in the recipe that produces
	//     it (llvm-libs -> llvm).
	//   - only options["generic"] was honoured, while the build also turns
	//     aarch64 output generic for "nocrossopt" recipes and the cross modes.
	//
	// isGenericBuildVariant is the function the build itself uses, so defer to
	// it once the right options file has been located.
	isGenericOpt := false
	if pkgName != "" && cfg != nil {
		optionsDir := ""
		if pkgDir, err := findPackageMetadataDir(pkgName); err == nil && pkgDir != "" {
			optionsDir = pkgDir
		} else if _, sourceDir, ok := findSplitPackageSource(pkgName); ok {
			optionsDir = sourceDir
		}
		if optionsDir != "" {
			isGenericOpt = isGenericBuildVariant(GetSystemArchForPackage(cfg, pkgName), cfg, loadBuildOptions(optionsDir))
		}
	}

	if HokutoGeneric || cfg.Values["HOKUTO_GENERIC"] == "1" || cfg.Values["HOKUTO_CROSS_ARCH"] != "" || isCrossPkg || isGenericOpt {
		baseVariant = "generic"
	}

	// Check if multilib is enabled and package supports it
	// FIX: Disable multilib for cross builds to match build-time packaging logic
	if cfg.Values["HOKUTO_CROSS_ARCH"] == "" && cfg.Values["HOKUTO_MULTILIB"] == "1" && pkgName != "" && pkgName != "sauzeros-base" && !isCrossPkg {
		if isMultilibPackage(pkgName) {
			return "multi-" + baseVariant
		}
	}

	return baseVariant
}

// repoEntryMetadataVersion identifies entries whose archive metadata has been
// fully scanned. Increment it whenever ReadPackageMetadata gains a field that
// requires existing remote archives to be scanned again; `hokuto upload
// --reindex` then rescans the older entries.
//
//	1: depends
//	2: libdeps
//	3: privatedeps
//	4: installed_size, post_install_depends
const repoEntryMetadataVersion = 4

// repoEntryMetadataCurrent reports whether entry was written with everything
// the current metadata version records, so it can be reused without scanning
// its archive again. The version alone is not enough: a hokuto from before
// version 4 that rewrites the index keeps metadata_version 4 on the entries
// but drops the fields it does not know (an upload with 0.4.22 left 4789
// entries without installed_size and post_install_depends). Every package
// has a non-zero installed size, so an entry without one is rescanned.
func repoEntryMetadataCurrent(entry RepoEntry) bool {
	return entry.MetadataVersion >= repoEntryMetadataVersion && entry.InstalledSize > 0
}

// repoEntryDependsMetadataVersion is the first metadata version with a
// scanned depends list. Clients check this one, not repoEntryMetadataVersion,
// so an index that has not been reindexed yet does not make them download
// packages just to read their dependencies.
const repoEntryDependsMetadataVersion = 1

// repoEntryLibdepsMetadataVersion is the first metadata version with a
// scanned libdeps list; older entries' Libdeps are unknown, not empty.
const repoEntryLibdepsMetadataVersion = 2

// repoEntryPrivateDepsMetadataVersion is the first metadata version with a
// scanned privatedeps list; older entries' PrivateDeps are unknown.
const repoEntryPrivateDepsMetadataVersion = 3

// RepoEntry represents a single package in the repository index.
type RepoEntry struct {
	Name     string   `json:"name"`
	Type     string   `json:"type,omitempty"`
	Version  string   `json:"version"`
	Revision string   `json:"revision"`
	Arch     string   `json:"arch"`
	Variant  string   `json:"variant"` // generic or optimized
	Filename string   `json:"filename"`
	Size     int64    `json:"size"`
	B3Sum    string   `json:"b3sum"`
	Depends  []string `json:"depends,omitempty"`
	// Libdeps are the shared libraries the package links against, as in its
	// libdeps file (elf64:libfoo.so.3). Known from metadata version 2 on.
	Libdeps []string `json:"libdeps,omitempty"`
	// PrivateDeps are the libraries (sonames) the package uses private API
	// of, as in its privatedeps file (libQt6Gui.so.6). Known from metadata
	// version 3 on.
	PrivateDeps []string `json:"privatedeps,omitempty"`
	// PostInstallDepends are the dependencies only the package's post-install
	// script needs (dracut post-install), which Depends leaves out. With
	// them an install knows every package it will need before it starts.
	// Known from metadata version 4 on.
	PostInstallDepends []string `json:"post_install_depends,omitempty"`
	// InstalledSize is what the package takes once installed: the sum of
	// its files, hard links counted once. Known from metadata version 4 on.
	InstalledSize   int64    `json:"installed_size,omitempty"`
	Suggests        []string `json:"suggests,omitempty"`
	Description     string   `json:"description,omitempty"`
	MetadataVersion int      `json:"metadata_version,omitempty"`
	// Equivalents is the equivalence pair the package belongs to, from its
	// equivalents metadata ("kcoreaddons sonic-frameworks-core-addons"), so
	// a system without the recipe repositories knows the pair before
	// installing either side. Optional; absent on older entries.
	Equivalents string `json:"equivalents,omitempty"`
}

// ReadPackageMetadata extracts pkginfo and computes checksum for a local tarball.
func ReadPackageMetadata(tarballPath string) (RepoEntry, error) {
	entry := RepoEntry{
		Filename:        filepath.Base(tarballPath),
		MetadataVersion: repoEntryMetadataVersion,
	}

	// 1. Compute checksum and size
	info, err := os.Stat(tarballPath)
	if err != nil {
		return entry, err
	}
	entry.Size = info.Size()

	sum, err := ComputeChecksum(tarballPath, nil)
	if err != nil {
		return entry, fmt.Errorf("failed to compute checksum: %w", err)
	}
	entry.B3Sum = sum

	// 2. Scan tarball once for all metadata (pkginfo, depends and libdeps)
	r, err := scanTarballFull(tarballPath)
	if err != nil {
		return entry, fmt.Errorf("failed to scan tarball metadata: %w", err)
	}

	fillRepoEntryMetadata(&entry, r.metadata, r.deps, r.libdeps, r.privatedeps)
	entry.PostInstallDepends = r.postInstallDeps
	entry.InstalledSize = r.installedSize
	entry.Equivalents = r.equivalents
	return entry, nil
}

// fillRepoEntryMetadata sets the fields of entry that come from a package's
// pkginfo, depends and libdeps files.
func fillRepoEntryMetadata(entry *RepoEntry, metadata map[string]string, deps, libdeps, privatedeps []string) {
	entry.Name = metadata["name"]
	entry.Version = metadata["version"]
	entry.Revision = metadata["revision"]
	entry.Arch = metadata["arch"]
	entry.Variant = IdentifyVariant(entry.Name, metadata["generic"] == "1", metadata["multilib"] == "1")
	entry.Depends = deps
	entry.Libdeps = libdeps
	entry.PrivateDeps = privatedeps
}

// repoEntryFromPackageOutput is ReadPackageMetadata for a tarball hokuto has
// just created from outputDir: the metadata is read from the files the archive
// was made of instead of decompressing the archive to find them again.
func repoEntryFromPackageOutput(tarballPath, outputDir, pkgName string) (RepoEntry, error) {
	entry := RepoEntry{
		Filename:        filepath.Base(tarballPath),
		MetadataVersion: repoEntryMetadataVersion,
	}
	info, err := os.Stat(tarballPath)
	if err != nil {
		return entry, err
	}
	entry.Size = info.Size()
	if entry.B3Sum, err = ComputeChecksum(tarballPath, nil); err != nil {
		return entry, fmt.Errorf("failed to compute checksum: %w", err)
	}

	metaDir := filepath.Join(outputDir, "var", "db", "hokuto", "installed", pkgName)
	pkginfo, err := os.ReadFile(filepath.Join(metaDir, "pkginfo"))
	if err != nil {
		return entry, err
	}
	var deps, postInstallDeps []string
	if data, err := os.ReadFile(filepath.Join(metaDir, "depends")); err == nil {
		deps = runtimeDependsForIndex(data, tarballPath)
		postInstallDeps = postInstallDependsForIndex(data, tarballPath)
	}
	libdeps := []string{}
	if data, err := os.ReadFile(filepath.Join(metaDir, "libdeps")); err == nil {
		libdeps = append(libdeps, libdepsForIndex(data)...)
	}
	var privatedeps []string
	if data, err := os.ReadFile(filepath.Join(metaDir, "privatedeps")); err == nil {
		privatedeps = privateDepsForIndex(data)
	}
	fillRepoEntryMetadata(&entry, ParsePkgInfo(pkginfo), deps, libdeps, privatedeps)
	entry.PostInstallDepends = postInstallDeps
	if data, err := os.ReadFile(filepath.Join(metaDir, equivalentsFile)); err == nil {
		entry.Equivalents = equivalentsForIndex(data)
	}
	if entry.InstalledSize, err = installedSize(outputDir); err != nil {
		return entry, fmt.Errorf("failed to measure %s: %w", outputDir, err)
	}
	if entry.Name == "" || entry.Version == "" {
		return entry, fmt.Errorf("pkginfo in %s has no name or version", metaDir)
	}
	return entry, nil
}

// libdepsForIndex returns a libdeps file's entries as the index stores them.
func libdepsForIndex(data []byte) []string {
	var libdeps []string
	for _, line := range strings.Split(string(data), "\n") {
		if dep, ok := parseLibDepRef(line); ok {
			libdeps = append(libdeps, dep.String())
		}
	}
	return libdeps
}

// equivalentsForIndex returns a package's equivalents metadata as the index
// stores it: its one pair, "base replacement", or "" when it has none.
func equivalentsForIndex(data []byte) string {
	pairs, err := parsePackageEquivalentPairs(data, equivalentsFile)
	if err != nil || len(pairs) == 0 {
		return ""
	}
	return pairs[0].Base + " " + pairs[0].Replacement
}

// privateDepsForIndex returns a privatedeps file's sonames.
func privateDepsForIndex(data []byte) []string {
	var libs []string
	for _, line := range strings.Split(string(data), "\n") {
		if line = strings.TrimSpace(line); line != "" {
			libs = append(libs, line)
		}
	}
	return libs
}

// runtimeDependsForIndex returns the hard runtime dependencies of a depends
// file as the index stores them. source only labels a parse warning.
func runtimeDependsForIndex(data []byte, source string) []string {
	depSpecs, err := parseDependsData(data)
	if err != nil {
		debugf("Warning: failed to parse depends data for %s: %v\n", source, err)
		return nil
	}
	var dependencies []string
	for _, d := range depSpecs {
		if !d.Make && !d.Optional && !d.Rebuild && !d.PostInstall && !d.Suggest { // Only store hard runtime dependencies
			name := d.Name
			if len(d.Alternatives) > 1 {
				name = strings.Join(d.Alternatives, " | ")
			}
			dependencies = append(dependencies, name+d.Op+d.Version)
		}
	}
	return dependencies
}

// postInstallDependsForIndex returns the post-install dependencies of a
// depends file, as the index stores them ("a | b", constraints kept).
func postInstallDependsForIndex(data []byte, source string) []string {
	depSpecs, err := parseDependsData(data)
	if err != nil {
		debugf("Warning: failed to parse depends data for %s: %v\n", source, err)
		return nil
	}
	var dependencies []string
	for _, d := range depSpecs {
		if !d.PostInstall || d.Suggest {
			continue
		}
		name := d.Name
		if len(d.Alternatives) > 1 {
			name = strings.Join(d.Alternatives, " | ")
		}
		dependencies = append(dependencies, name+d.Op+d.Version)
	}
	return dependencies
}

// scanTarballMetadata reads pkginfo and depends files from a .tar.zst archive in one pass.
func scanTarballMetadata(tarballPath string) (map[string]string, []string, error) {
	metadata, deps, _, _, err := scanTarballMetadataWithLibdeps(tarballPath)
	return metadata, deps, err
}

// scanTarballMetadataWithLibdeps is scanTarballMetadata that also returns the
// package's libdeps entries. Only hokuto's own metadata directory counts, not
// a payload file that happens to be called libdeps.
func scanTarballMetadataWithLibdeps(tarballPath string) (map[string]string, []string, []string, []string, error) {
	r, err := scanTarballFull(tarballPath)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	return r.metadata, r.deps, r.libdeps, r.privatedeps, nil
}

// scanTarballFull is the cached archive scan with everything the index
// records: what scanTarballMetadataWithLibdeps returns, the post-install
// dependencies and the installed size.
func scanTarballFull(tarballPath string) (tarballMetadataResult, error) {
	key, cacheable := tarballScanKeyFor(tarballPath)
	if cacheable {
		if v, ok := tarballMetadataCache.Load(key); ok {
			return v.(tarballMetadataResult), nil
		}
	}
	r, err := scanTarballMetadataUncached(tarballPath)
	if err == nil && cacheable {
		tarballMetadataCache.Store(key, r)
	}
	return r, err
}

// The metadata of a package archive is read again and again during one
// command (dependency resolution, variant checks, the install itself), and
// each read decompresses the archive up to hokuto's metadata files, usually
// all of it. Results are kept per file, keyed by its size and mtime so a
// rewritten archive is read afresh. Callers must not modify what they get.
type tarballScanKey struct {
	path  string
	size  int64
	mtime int64
}

type tarballMetadataResult struct {
	metadata                   map[string]string
	deps, libdeps, privatedeps []string
	postInstallDeps            []string
	installedSize              int64
	equivalents                string
}

var (
	tarballMetadataCache sync.Map // tarballScanKey -> tarballMetadataResult
	tarballDepSpecsCache sync.Map // tarballScanKey -> []DepSpec
)

func tarballScanKeyFor(tarballPath string) (tarballScanKey, bool) {
	info, err := os.Stat(tarballPath)
	if err != nil || !info.Mode().IsRegular() {
		return tarballScanKey{}, false
	}
	return tarballScanKey{path: tarballPath, size: info.Size(), mtime: info.ModTime().UnixNano()}, true
}

func scanTarballMetadataUncached(tarballPath string) (tarballMetadataResult, error) {
	var r tarballMetadataResult
	f, err := os.Open(tarballPath)
	if err != nil {
		return r, err
	}
	defer f.Close()

	zsr, err := zstd.NewReader(f)
	if err != nil {
		return r, err
	}
	defer zsr.Close()

	var metadata map[string]string
	libdeps := []string{}
	var dependencies []string
	var privatedeps []string

	tr := tar.NewReader(zsr)
	for {
		header, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return r, err
		}

		// Installed size: every file the package unpacks (hard links,
		// stored as TypeLink with no data, count once).
		if header.Typeflag == tar.TypeReg {
			r.installedSize += header.Size
		}

		if strings.HasSuffix(header.Name, "/equivalents") && strings.Contains(header.Name, "var/db/hokuto/installed/") {
			data, err := io.ReadAll(tr)
			if err != nil {
				return r, fmt.Errorf("failed to read equivalents from %s: %w", tarballPath, err)
			}
			r.equivalents = equivalentsForIndex(data)
			continue
		}

		if strings.HasSuffix(header.Name, "/privatedeps") && strings.Contains(header.Name, "var/db/hokuto/installed/") {
			data, err := io.ReadAll(tr)
			if err != nil {
				return r, fmt.Errorf("failed to read privatedeps from %s: %w", tarballPath, err)
			}
			privatedeps = append(privatedeps, privateDepsForIndex(data)...)
			continue
		}

		if strings.HasSuffix(header.Name, "/libdeps") && strings.Contains(header.Name, "var/db/hokuto/installed/") {
			data, err := io.ReadAll(tr)
			if err != nil {
				return r, fmt.Errorf("failed to read libdeps from %s: %w", tarballPath, err)
			}
			libdeps = append(libdeps, libdepsForIndex(data)...)
			continue
		}

		// 1. Look for pkginfo
		if strings.HasSuffix(header.Name, "/pkginfo") {
			data, err := io.ReadAll(tr)
			if err != nil {
				return r, fmt.Errorf("failed to read pkginfo from %s: %w", tarballPath, err)
			}
			metadata = ParsePkgInfo(data)
			continue
		}

		// 2. Look for depends
		if strings.HasSuffix(header.Name, "/depends") {
			data, err := io.ReadAll(tr)
			if err != nil {
				return r, fmt.Errorf("failed to read depends from %s: %w", tarballPath, err)
			}
			dependencies = append(dependencies, runtimeDependsForIndex(data, tarballPath)...)
			r.postInstallDeps = append(r.postInstallDeps, postInstallDependsForIndex(data, tarballPath)...)
			continue
		}
	}

	if metadata == nil {
		return r, fmt.Errorf("pkginfo not found in %s", tarballPath)
	}

	r.metadata, r.deps, r.libdeps, r.privatedeps = metadata, dependencies, libdeps, privatedeps
	return r, nil
}

func scanTarballDependencySpecs(tarballPath string) ([]DepSpec, error) {
	key, cacheable := tarballScanKeyFor(tarballPath)
	if cacheable {
		if v, ok := tarballDepSpecsCache.Load(key); ok {
			return v.([]DepSpec), nil
		}
	}
	deps, err := scanTarballDependencySpecsUncached(tarballPath)
	if err == nil && cacheable {
		tarballDepSpecsCache.Store(key, deps)
	}
	return deps, err
}

func scanTarballDependencySpecsUncached(tarballPath string) ([]DepSpec, error) {
	f, err := os.Open(tarballPath)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	zsr, err := zstd.NewReader(f)
	if err != nil {
		return nil, err
	}
	defer zsr.Close()

	tr := tar.NewReader(zsr)
	for {
		header, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}

		if strings.HasSuffix(header.Name, "/depends") {
			data, err := io.ReadAll(tr)
			if err != nil {
				return nil, fmt.Errorf("failed to read depends from %s: %w", tarballPath, err)
			}
			return parseDependsData(data)
		}
	}

	return []DepSpec{}, nil
}

func ParsePkgInfo(data []byte) map[string]string {
	meta := make(map[string]string)
	scanner := bufio.NewScanner(strings.NewReader(string(data)))
	for scanner.Scan() {
		line := scanner.Text()
		parts := strings.SplitN(line, "=", 2)
		if len(parts) == 2 {
			meta[parts[0]] = parts[1]
		}
	}
	return meta
}

// IdentifyVariant returns the variant string (e.g., "optimized", "generic", "multi-optimized").
func IdentifyVariant(pkgName string, isGeneric bool, isMultilib bool) string {
	variant := "optimized"
	if isGeneric {
		variant = "generic"
	}
	if isMultilib && isMultilibPackage(pkgName) {
		variant = "multi-" + variant
	}
	return variant
}

// StandardizeRemoteName generates a consistent filename for the remote repository.
func StandardizeRemoteName(name, ver, rev, arch, variant string) string {
	return fmt.Sprintf("%s-%s-%s-%s-%s.tar.zst", name, ver, rev, arch, variant)
}

// isNewer returns true if a is newer than b.
func isNewer(a, b RepoEntry) bool {
	cmp := compareVersions(a.Version, b.Version)
	if cmp > 0 {
		return true
	}
	if cmp < 0 {
		return false
	}
	// Revisions
	ar, _ := strconv.Atoi(a.Revision)
	br, _ := strconv.Atoi(b.Revision)
	return ar > br
}

// SaveRepoIndex writes the index to a JSON file.
func SaveRepoIndex(path string, index []RepoEntry) error {
	data, err := json.MarshalIndent(index, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0644)
}

// ParseRepoIndex reads the index from JSON data.
func ParseRepoIndex(data []byte) ([]RepoEntry, error) {
	var index []RepoEntry
	if len(data) == 0 {
		return index, nil
	}
	err := json.Unmarshal(data, &index)
	return index, err
}

func parseDependsData(content []byte) ([]DepSpec, error) {
	var dependencies []DepSpec
	lines := strings.Split(string(content), "\n")

	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		// Check if this line contains alternative dependencies (using |)
		if strings.Contains(line, "|") {
			// Parse alternative dependencies
			altDeps, err := parseAlternativeDeps(line)
			if err != nil {
				return nil, fmt.Errorf("failed to parse alternative dependencies: %w", err)
			}
			dependencies = append(dependencies, altDeps...)
		} else {
			// Regular dependency parsing
			name, op, ver, optional, rebuild, makeDep, cross, crossNative, noCross, runtimeOnly, postInstall, suggest, suggestText := parseDepToken(line)
			makeOpt := hasDependencyFlag(line, "makeopt")
			if name != "" {
				dependencies = append(dependencies, DepSpec{
					Name:         name,
					Op:           op,
					Version:      ver,
					Optional:     optional,
					Rebuild:      rebuild,
					Make:         makeDep || makeOpt,
					MakeOpt:      makeOpt,
					Cross:        cross,
					CrossNative:  crossNative,
					NoCross:      noCross,
					RuntimeOnly:  runtimeOnly,
					PostInstall:  postInstall,
					Suggest:      suggest,
					SuggestText:  suggestText,
					Alternatives: nil,
				})
			}
		}
	}

	return dependencies, nil
}

// parseAlternativeDeps parses a line with alternative dependencies like "rust | rustup make"
// Returns a single DepSpec with Alternatives populated
func parseAlternativeDeps(line string) ([]DepSpec, error) {
	// Split by | to get alternatives
	parts := strings.Split(line, "|")
	var alternatives []string
	var commonOp, commonVer string
	var commonOptional, commonRebuild, commonMake, commonMakeOpt, commonCross, commonCrossNative, commonNoCross, commonRuntimeOnly, commonPostInstall, commonSuggest bool
	var commonSuggestText string

	for _, part := range parts {
		part = strings.TrimSpace(part)
		name, op, ver, optional, rebuild, makeDep, cross, crossNative, noCross, runtimeOnly, postInstall, suggest, suggestText := parseDepToken(part)
		makeOpt := hasDependencyFlag(part, "makeopt")
		if name != "" {
			alternatives = append(alternatives, name)
			if commonOp == "" && op != "" {
				commonOp = op
				commonVer = ver
			}
			commonOptional = commonOptional || optional
			commonRebuild = commonRebuild || rebuild
			commonMake = commonMake || makeDep || makeOpt
			commonMakeOpt = commonMakeOpt || makeOpt
			commonCross = commonCross || cross
			commonNoCross = commonNoCross || noCross
			commonCrossNative = commonCrossNative || crossNative
			commonRuntimeOnly = commonRuntimeOnly || runtimeOnly
			commonPostInstall = commonPostInstall || postInstall
			commonSuggest = commonSuggest || suggest
			if commonSuggestText == "" && suggestText != "" {
				commonSuggestText = suggestText
			}
		}
	}

	if len(alternatives) == 0 {
		return nil, fmt.Errorf("no alternatives found in line: %s", line)
	}

	// For binary index, we mostly care about runtime names.
	return []DepSpec{{
		Name:         alternatives[0],
		Op:           commonOp,
		Version:      commonVer,
		Optional:     commonOptional,
		Rebuild:      commonRebuild,
		Make:         commonMake,
		MakeOpt:      commonMakeOpt,
		Cross:        commonCross,
		CrossNative:  commonCrossNative,
		RuntimeOnly:  commonRuntimeOnly,
		PostInstall:  commonPostInstall,
		Suggest:      commonSuggest,
		SuggestText:  commonSuggestText,
		Alternatives: alternatives,
	}}, nil
}
