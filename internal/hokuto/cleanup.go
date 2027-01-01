package hokuto

// Code in this file was split out of main.go for readability.
// No behavior changes intended.

import (
	"bufio"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
)

func handleCleanupCommand(args []string, cfg *Config) error {
	cleanupCmd := flag.NewFlagSet("cleanup", flag.ExitOnError)
	cleanSources := cleanupCmd.Bool("sources", false, "Remove all cached source files.")
	cleanBins := cleanupCmd.Bool("bins", false, "Remove all built binary packages.")
	cleanOrphans := cleanupCmd.Bool("orphans", false, "Check and remove orphaned packages.")
	cleanKernels := cleanupCmd.Bool("kernel", false, "Prompt to remove old kernels and related out-of-tree modules.")
	cleanTmp := cleanupCmd.Bool("tmp", false, "Remove temporary build directories.")
	cleanAll := cleanupCmd.Bool("all", false, "sources, binaries, orphans and temporary build dirs.")
	packageNumbers := cleanupCmd.String("number", "", "Pre-select packages by number (e.g. 1,2 or -3)")

	if err := cleanupCmd.Parse(args); err != nil {
		return err // Should not happen with flag.ExitOnError
	}

	// If no flags are provided, show help and exit
	if !*cleanSources && !*cleanBins && !*cleanAll && !*cleanOrphans && !*cleanKernels && !*cleanTmp {
		fmt.Println("Usage: hokuto cleanup [flag]")
		fmt.Println("You must specify what to clean up. Use one of the following flags:")
		cleanupCmd.PrintDefaults()
		return nil
	}

	// If -all is used, it implies both sources, bins, orphans, and tmp
	if *cleanAll {
		*cleanSources = true
		*cleanBins = true
		*cleanOrphans = true
		*cleanTmp = true
	}

	if *cleanSources {
		colArrow.Print("-> ")
		cPrintf(colWarn, "Deleting sources cache at %s.\n", SourcesDir)
		if askForConfirmation(colArrow, "Are you sure you want to proceed?") {
			debugf("Removing source cache directory: %s\n", SourcesDir)
			if os.Geteuid() == 0 {
				if err := os.RemoveAll(SourcesDir); err != nil {
					return fmt.Errorf("failed to remove source cache natively: %w", err)
				}
			} else {
				rmCmd := exec.Command("rm", "-rf", SourcesDir)
				if err := RootExec.Run(rmCmd); err != nil {
					return fmt.Errorf("failed to remove source cache: %w", err)
				}
			}
			colArrow.Print("-> ")
			colSuccess.Println("Source cache removed successfully.")
		} else {
			colArrow.Print("-> ")
			colSuccess.Println("Cleanup of source cache canceled.")
		}
	}

	if *cleanBins {
		cPrintf(colWarn, "This will permanently delete all built binary packages at %s.\n", BinDir)
		if askForConfirmation(colArrow, "Are you sure you want to proceed?") {
			debugf("Removing binary cache directory: %s\n", BinDir)
			if os.Geteuid() == 0 {
				if err := os.RemoveAll(BinDir); err != nil {
					return fmt.Errorf("failed to remove binary cache natively: %w", err)
				}
			} else {
				rmCmd := exec.Command("rm", "-rf", BinDir)
				if err := RootExec.Run(rmCmd); err != nil {
					return fmt.Errorf("failed to remove binary cache: %w", err)
				}
			}
			colArrow.Print("-> ")
			colSuccess.Println("Binary cache removed successfully.")
		} else {
			colArrow.Print("-> ")
			colSuccess.Println("Cleanup of binary cache canceled.")
		}
	}

	if *cleanOrphans {
		handleOrphanCleanup(cfg, *packageNumbers)
	}

	if *cleanKernels {
		if err := handleKernelCleanup(cfg); err != nil {
			return err
		}
	}

	if *cleanTmp {
		// Get HOKUTO_ROOT if set
		hokutoRoot := os.Getenv("HOKUTO_ROOT")

		tmpDir1 := cfg.Values["TMPDIR"]
		if tmpDir1 == "" {
			tmpDir1 = "/tmp"
		}
		if hokutoRoot != "" {
			tmpDir1 = filepath.Join(hokutoRoot, strings.TrimPrefix(tmpDir1, "/"))
		}

		tmpDir2 := cfg.Values["TMPDIR2"]
		if tmpDir2 == "" {
			tmpDir2 = "/var/tmpdir"
		}
		if hokutoRoot != "" {
			tmpDir2 = filepath.Join(hokutoRoot, strings.TrimPrefix(tmpDir2, "/"))
		}

		var allPaths []string

		if entries, err := os.ReadDir(tmpDir1); err == nil {
			for _, entry := range entries {
				allPaths = append(allPaths, filepath.Join(tmpDir1, entry.Name()))
			}
		}

		if entries, err := os.ReadDir(tmpDir2); err == nil {
			for _, entry := range entries {
				allPaths = append(allPaths, filepath.Join(tmpDir2, entry.Name()))
			}
		}

		if len(allPaths) == 0 {
			colArrow.Print("-> ")
			colSuccess.Println("No temporary build directories or files found to clean.")
		} else {
			colArrow.Print("-> ")
			cPrintf(colWarn, "Found %d items in temporary build directories to delete:\n", len(allPaths))
			for _, path := range allPaths {
				cPrintf(colInfo, "  - %s\n", path)
			}

			if askForConfirmation(colArrow, "Are you sure you want to proceed?") {
				for _, path := range allPaths {
					debugf("Removing temporary build item: %s\n", path)
					if os.Geteuid() == 0 {
						if err := os.RemoveAll(path); err != nil {
							cPrintf(colWarn, "Warning: failed to remove %s natively: %v\n", path, err)
						}
					} else {
						rmCmd := exec.Command("rm", "-rf", path)
						if err := RootExec.Run(rmCmd); err != nil {
							cPrintf(colWarn, "Warning: failed to remove %s: %v\n", path, err)
						}
					}
				}
				colArrow.Print("-> ")
				colSuccess.Println("Temporary build directories cleaned successfully.")
			} else {
				colArrow.Print("-> ")
				colSuccess.Println("Cleanup of temporary build directories canceled.")
			}
		}
	}

	return nil
}

type kernelCleanupCandidate struct {
	Release  string
	Packages []string
	Paths    []string
	Running  bool
}

func handleKernelCleanup(cfg *Config) error {
	kernels, err := findKernelCleanupCandidates(cfg)
	if err != nil {
		return err
	}
	if len(kernels) <= 1 {
		colArrow.Print("-> ")
		colSuccess.Println("No removable old kernels found.")
		return nil
	}

	colArrow.Print("-> ")
	colSuccess.Println("Installed kernels:")
	for i, k := range kernels {
		owners := strings.Join(k.Packages, ", ")
		if owners == "" {
			owners = "no package, leftover files"
		}
		note := ""
		if k.Running {
			note = " [running]"
		}
		fmt.Printf("  %d) %s (%s)%s\n", i+1, k.Release, owners, colWarn.Sprint(note))
	}

	reader := bufio.NewReader(os.Stdin)
	fmt.Print(colArrow.Sprint("-> ") + "Kernels to remove (e.g. 1 3), Enter for none: ")
	line, _ := reader.ReadString('\n')
	selected, err := parseKernelSelection(line, kernels)
	if err != nil {
		return err
	}
	if len(selected) == 0 {
		colArrow.Print("-> ")
		colSuccess.Println("Nothing removed.")
		return nil
	}

	// A package that also serves a kernel staying behind is not removed.
	keptPackages := make(map[string]bool)
	for i, k := range kernels {
		if !selected[i] {
			for _, pkg := range k.Packages {
				keptPackages[pkg] = true
			}
		}
	}
	var releases, packages []string
	seen := make(map[string]bool)
	for i, k := range kernels {
		if !selected[i] {
			continue
		}
		releases = append(releases, k.Release)
		for _, pkg := range k.Packages {
			if !keptPackages[pkg] && !seen[pkg] {
				seen[pkg] = true
				packages = append(packages, pkg)
			}
		}
	}

	colArrow.Print("-> ")
	colWarn.Printf("Removing kernel(s): %s\n", strings.Join(releases, ", "))
	if len(packages) > 0 {
		colArrow.Print("-> ")
		colWarn.Printf("Uninstalling: %s\n", strings.Join(packages, ", "))
	}
	fmt.Print(colArrow.Sprint("-> ") + "Proceed? " + colArrow.Sprint("[y/N]") + ": ")
	answer, _ := reader.ReadString('\n')
	if answer = strings.ToLower(strings.TrimSpace(answer)); answer != "y" && answer != "yes" {
		colArrow.Print("-> ")
		colSuccess.Println("Nothing removed.")
		return nil
	}

	failed := make(map[string]bool)
	for _, pkg := range packages {
		if err := pkgUninstall(pkg, cfg, RootExec, true, true, nil); err != nil {
			colWarn.Printf("Warning: failed to uninstall %s: %v\n", pkg, err)
			failed[pkg] = true
		} else {
			removeFromWorld(pkg)
			removeFromWorldMake(pkg)
		}
	}
	for i, k := range kernels {
		// Leave the files of a package that is still installed.
		if !selected[i] || slices.ContainsFunc(k.Packages, func(pkg string) bool { return failed[pkg] }) {
			continue
		}
		if err := removeKernelLeftovers(cfg, k); err != nil {
			colWarn.Printf("Warning: failed to remove leftovers for %s: %v\n", k.Release, err)
		}
	}
	return nil
}

// parseKernelSelection reads which of kernels to remove. The running kernel
// and the last remaining one cannot be chosen.
func parseKernelSelection(line string, kernels []kernelCleanupCandidate) (map[int]bool, error) {
	selected := make(map[int]bool)
	for _, field := range strings.FieldsFunc(line, func(r rune) bool { return strings.ContainsRune(" ,\t\r\n", r) }) {
		n, err := strconv.Atoi(field)
		if err != nil || n < 1 || n > len(kernels) {
			return nil, fmt.Errorf("invalid kernel selection %q", field)
		}
		if kernels[n-1].Running {
			return nil, fmt.Errorf("%s is the running kernel; boot another one to remove it", kernels[n-1].Release)
		}
		selected[n-1] = true
	}
	if len(selected) > 0 && len(selected) == len(kernels) {
		return nil, fmt.Errorf("refusing to remove every installed kernel")
	}
	return selected, nil
}

func findKernelCleanupCandidates(cfg *Config) ([]kernelCleanupCandidate, error) {
	hRoot := cfg.Values["HOKUTO_ROOT"]
	if hRoot == "" {
		hRoot = "/"
	}

	releases := installedKernelReleases(hRoot)
	owners := packagesByKernelRelease(hRoot, releases)
	running := ""
	if filepath.Clean(hRoot) == "/" {
		if data, err := os.ReadFile("/proc/sys/kernel/osrelease"); err == nil {
			running = strings.TrimSpace(string(data))
		}
	}

	var kernels []kernelCleanupCandidate
	for _, release := range releases {
		pkgs := owners[release]
		sort.Strings(pkgs)
		kernels = append(kernels, kernelCleanupCandidate{
			Release:  release,
			Packages: pkgs,
			Paths:    kernelReleasePaths(hRoot, release),
			Running:  release == running,
		})
	}
	return kernels, nil
}

func installedKernelReleases(hRoot string) []string {
	seen := make(map[string]bool)
	var releases []string
	for _, base := range []string{"usr/lib/modules", "lib/modules"} {
		dir := filepath.Join(hRoot, base)
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, entry := range entries {
			if !entry.IsDir() {
				continue
			}
			name := entry.Name()
			if !isSauzerosKernelRelease(name) || seen[name] {
				continue
			}
			seen[name] = true
			releases = append(releases, name)
		}
	}
	sort.Strings(releases)
	return releases
}

func isSauzerosKernelRelease(name string) bool {
	return strings.HasSuffix(name, "-sauzerOS") || strings.HasSuffix(name, "-sauzerOS_C")
}

func packagesByKernelRelease(hRoot string, releases []string) map[string][]string {
	result := make(map[string][]string)
	releaseSet := make(map[string]bool)
	for _, release := range releases {
		releaseSet[release] = true
	}

	dbRoot := filepath.Join(hRoot, "var", "db", "hokuto", "installed")
	entries, err := os.ReadDir(dbRoot)
	if err != nil {
		return result
	}
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		pkg := entry.Name()
		manifestPath := filepath.Join(dbRoot, pkg, "manifest")
		data, err := readFileAsRoot(manifestPath)
		if err != nil {
			continue
		}
		matches := make(map[string]bool)
		sc := bufio.NewScanner(strings.NewReader(string(data)))
		for sc.Scan() {
			path := manifestPathFromLine(sc.Text())
			for release := range releaseSet {
				if pathMentionsKernelRelease(path, release) {
					matches[release] = true
				}
			}
		}
		for release := range matches {
			result[release] = append(result[release], pkg)
		}
	}
	return result
}

func manifestPathFromLine(line string) string {
	line = strings.TrimSpace(line)
	if line == "" {
		return ""
	}
	if strings.HasSuffix(line, "/") {
		return strings.Trim(line, "/")
	}
	fields := strings.Fields(line)
	if len(fields) == 0 {
		return ""
	}
	if len(fields) == 1 {
		return strings.Trim(fields[0], "/")
	}
	return strings.Trim(strings.Join(fields[:len(fields)-1], " "), "/")
}

func pathMentionsKernelRelease(path, release string) bool {
	return strings.Contains(path, "lib/modules/"+release+"/") ||
		mentionsRelease(path, "boot/vmlinuz-"+release) ||
		mentionsRelease(path, "boot/initramfs-"+release) ||
		mentionsRelease(path, "boot/System.map-"+release) ||
		mentionsRelease(path, "boot/config-"+release)
}

// mentionsRelease reports whether text names release itself, not a longer one
// that starts the same: x-sauzerOS is not x-sauzerOS_C.
func mentionsRelease(text, release string) bool {
	part := func(c byte) bool {
		return c == '_' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
	}
	for {
		i := strings.Index(text, release)
		if i < 0 {
			return false
		}
		end := i + len(release)
		if (i == 0 || !part(text[i-1])) && (end == len(text) || !part(text[end])) {
			return true
		}
		text = text[i+1:]
	}
}

func kernelReleasePaths(hRoot, release string) []string {
	relPaths := []string{
		filepath.Join("usr/lib/modules", release),
		filepath.Join("lib/modules", release),
		filepath.Join("boot", "vmlinuz-"+release),
		filepath.Join("boot", "initramfs-"+release+".img"),
		filepath.Join("boot", "initramfs-"+release+"-fallback.img"),
		filepath.Join("boot", "System.map-"+release),
		filepath.Join("boot", "config-"+release),
		filepath.Join("boot", "loader", "entries", "sauzeros-"+release+".conf"),
	}
	paths := make([]string, 0, len(relPaths))
	for _, rel := range relPaths {
		paths = append(paths, filepath.Join(hRoot, rel))
	}
	return paths
}

func removeKernelLeftovers(cfg *Config, cand kernelCleanupCandidate) error {
	for _, path := range cand.Paths {
		if err := removeKernelPath(path); err != nil {
			return err
		}
	}
	if err := removeKernelBootloaderEntries(cfg, cand.Release); err != nil {
		return err
	}
	return nil
}

func removeKernelPath(path string) error {
	clean := filepath.Clean(path)
	if clean == "/" {
		return fmt.Errorf("refusing to remove root")
	}
	if os.Geteuid() == 0 {
		return os.RemoveAll(clean)
	}
	cmd := exec.Command("rm", "-rf", clean)
	return RootExec.Run(cmd)
}

func removeKernelBootloaderEntries(cfg *Config, release string) error {
	hRoot := cfg.Values["HOKUTO_ROOT"]
	if hRoot == "" {
		hRoot = "/"
	}
	configPaths := []string{
		filepath.Join(hRoot, "boot", "limine.conf"),
		filepath.Join(hRoot, "boot", "EFI", "limine", "limine.conf"),
		filepath.Join(hRoot, "boot", "EFI", "BOOT", "limine.conf"),
		filepath.Join(hRoot, "boot", "refind_linux.conf"),
	}
	for _, path := range configPaths {
		if err := removeMarkedBlock(path, release); err != nil {
			return err
		}
	}
	entriesDir := filepath.Join(hRoot, "boot", "loader", "entries")
	if err := filepath.WalkDir(entriesDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".conf") {
			return nil
		}
		data, readErr := os.ReadFile(path)
		if readErr != nil {
			return nil
		}
		if mentionsRelease(string(data), release) {
			return removeKernelPath(path)
		}
		return nil
	}); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

func removeMarkedBlock(path, release string) error {
	data, err := readFileAsRoot(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	start := "# hokuto kernel " + release + " begin"
	end := "# hokuto kernel " + release + " end"
	lines := strings.Split(string(data), "\n")
	var out []string
	skipping := false
	changed := false
	for _, line := range lines {
		switch strings.TrimSpace(line) {
		case start:
			skipping = true
			changed = true
			continue
		case end:
			skipping = false
			continue
		}
		if !skipping {
			out = append(out, line)
		}
	}
	if !changed {
		return nil
	}
	newData := []byte(strings.TrimRight(strings.Join(out, "\n"), "\n") + "\n")
	perm := os.FileMode(0o644)
	if info, statErr := os.Stat(path); statErr == nil {
		perm = info.Mode().Perm()
	}
	return writeFileAsRoot(path, newData, perm, RootExec)
}
