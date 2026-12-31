package hokuto

// Code in this file was split out of main.go for readability.
// No behavior changes intended.

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/gookit/color"
)

func getAntigravityString() (string, error) {
	baseURL := "https://antigravity.google"
	downloadURL := baseURL + "/download?app=antigravity-ide"
	client := simpleHTTPClient()
	resp, err := client.Get(downloadURL)
	if err != nil {
		return "", fmt.Errorf("failed to fetch download page: %v", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", fmt.Errorf("failed to read response body: %v", err)
	}

	// The download page currently includes the tarball URL directly. Older
	// versions of the site kept it in the main JavaScript bundle instead.
	if releaseString, ok := findAntigravityString(body); ok {
		return releaseString, nil
	}

	// Find the main JS file used by older versions of the download page.
	// <script src="main-UR65DTH6.js" type="module"></script>
	reScript := regexp.MustCompile(`(?i)src=["']([^"']*main-[a-z0-9_-]+\.js)["']`)
	matchesScript := reScript.FindSubmatch(body)
	if len(matchesScript) < 2 {
		return "", fmt.Errorf("could not find Antigravity download link or main.js script in download page")
	}
	jsURL, err := url.Parse(string(matchesScript[1]))
	if err != nil {
		return "", fmt.Errorf("invalid main.js URL in download page: %v", err)
	}
	base, _ := url.Parse(downloadURL)
	jsURL = base.ResolveReference(jsURL)

	// Fetch main.js
	respJS, err := client.Get(jsURL.String())
	if err != nil {
		return "", fmt.Errorf("failed to fetch JS file %s: %v", jsURL, err)
	}
	defer respJS.Body.Close()

	jsBody, err := io.ReadAll(respJS.Body)
	if err != nil {
		return "", fmt.Errorf("failed to read JS body: %v", err)
	}

	if releaseString, ok := findAntigravityString(jsBody); ok {
		return releaseString, nil
	}

	return "", fmt.Errorf("could not find version string in JS file")
}

func findAntigravityString(content []byte) (string, bool) {
	// The numeric suffix after the public version is the ${string} recipe
	// substitution. Require the IDE filename because the page also contains a
	// different Linux archive for the Antigravity 2.0 product.
	re := regexp.MustCompile(`/stable/[0-9.]+-([0-9]+)/linux-x64/Antigravity(?:%20|\s)IDE\.tar\.gz`)
	matches := re.FindSubmatch(content)
	if len(matches) < 2 {
		return "", false
	}

	return string(matches[1]), true
}

func getVSCodeString() (string, error) {
	downloadURL := "https://code.visualstudio.com/sha/download?build=stable&os=linux-x64"
	// Use HEAD request to follow redirects and get the final URL
	resp, err := simpleHTTPClient().Head(downloadURL)
	if err != nil {
		return "", fmt.Errorf("failed to fetch VS Code download link: %v", err)
	}
	resp.Body.Close()

	if resp.StatusCode >= 400 {
		return "", fmt.Errorf("VS Code download link returned status: %d", resp.StatusCode)
	}

	// The final URL after all redirects
	return resp.Request.URL.String(), nil
}

func getExtraSubs(pkgName string) (map[string]string, error) {
	base := filepath.Base(pkgName)
	if base == "antigravity-ide" {
		s, err := getAntigravityString()
		if err != nil {
			return nil, err
		}
		return map[string]string{"${string}": s}, nil
	}
	if base == "vscode" || base == "vscode-bin" {
		s, err := getVSCodeString()
		if err != nil {
			return nil, err
		}
		return map[string]string{"${string}": s}, nil
	}
	return nil, nil
}

func applySubstitutions(content, version, revision, pkgName string, extraSubs map[string]string) string {
	sepFunc := func(r rune) bool {
		return r == '.' || r == '_' || r == '-'
	}
	parts := strings.FieldsFunc(version, sepFunc)

	major := ""
	majorMinor := ""
	if len(parts) > 0 {
		major = parts[0]
		majorMinor = parts[0]
		if len(parts) > 1 {
			majorMinor = parts[0] + "." + parts[1]
		}
	}

	// Logic for ${version-glued-last}: 1.0.0.a -> 1.0.0a
	versionGluedLast := version
	versionLastOnly := version
	if lastDot := strings.LastIndex(version, "."); lastDot != -1 {
		versionGluedLast = version[:lastDot] + version[lastDot+1:]
		versionLastOnly = version[lastDot+1:]
	}

	// Logic for ${version-kernel}: 6.19.0 -> 6.19, 6.19.1 -> 6.19.1
	versionKernel := version
	if strings.HasSuffix(version, ".0") {
		versionKernel = strings.TrimSuffix(version, ".0")
	}

	// SQLite version format: Mmmppee (Major, Minor, Patch, Extra)
	// Example: 3.51.1 -> 3510100
	sqliteVer := ""
	if len(parts) > 0 {
		var v [4]int
		for i := 0; i < len(parts) && i < 4; i++ {
			fmt.Sscanf(parts[i], "%d", &v[i])
		}
		sqliteVer = fmt.Sprintf("%d%02d%02d%02d", v[0], v[1], v[2], v[3])
	}

	// Logic for ${version-libburnia}: 1.5.8.2 -> 1.5.8.pl02, 1.5.8 -> 1.5.8
	versionLibburnia := version
	partsLibburnia := strings.Split(version, ".")
	if len(partsLibburnia) == 4 {
		if val, err := strconv.Atoi(partsLibburnia[3]); err == nil {
			versionLibburnia = fmt.Sprintf("%s.%s.%s.pl%02d", partsLibburnia[0], partsLibburnia[1], partsLibburnia[2], val)
		}
	}

	// CUnit publishes 2.1.3 under the upstream 2.1-3 directory/archive name.
	versionCUnit := version
	if lastDot := strings.LastIndex(version, "."); lastDot != -1 {
		versionCUnit = version[:lastDot] + "-" + version[lastDot+1:]
	}

	args := []string{
		"${version}", version,
		"${version-clean}", strings.ReplaceAll(version, "_", "."),
		"${version_}", strings.ReplaceAll(version, ".", "_"),
		"${version-}", strings.ReplaceAll(version, ".", "-"),
		"${version-undertomid}", strings.ReplaceAll(version, "_", "-"),
		"${version-major}", major,
		"${version-major-minor}", majorMinor,
		"${version-sqlite}", sqliteVer,
		"${version-glued}", strings.ReplaceAll(version, ".", ""),
		"${version-glued-last}", versionGluedLast,
		"${version-last-only}", versionLastOnly,
		"${version-kernel}", versionKernel,
		"${version-libburnia}", versionLibburnia,
		"${version-cunit}", versionCUnit,
		"${revision}", revision,
		"${pkgname}", pkgName,
	}

	for k, v := range extraSubs {
		args = append(args, k, v)
	}

	r := strings.NewReplacer(args...)
	return r.Replace(content)
}

func runEditor(editor string, files ...string) error {
	if len(files) == 0 {
		return nil
	}
	cmd := exec.Command(editor, files...)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	return cmd.Run()
}

func newPackage(pkgName string, targetDir string) error {
	var pkgDir string
	if targetDir != "" {
		// Use provided target directory (current working directory when -here is used)
		pkgDir = filepath.Join(targetDir, pkgName)
	} else {
		// Use default newPackageDir
		if newPackageDir == "" {
			return fmt.Errorf("newPackageDir is not set")
		}
		pkgDir = filepath.Join(newPackageDir, pkgName)
	}

	// Don't overwrite existing package dir
	if fi, err := os.Stat(pkgDir); err == nil {
		if fi.IsDir() {
			return fmt.Errorf("package %s already exists at %s", pkgName, pkgDir)
		}
		return fmt.Errorf("path %s exists and is not a directory", pkgDir)
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("failed to stat path %s: %w", pkgDir, err)
	}

	// Create package dir
	if err := os.MkdirAll(pkgDir, 0o755); err != nil {
		return fmt.Errorf("failed to create package directory %s: %w", pkgDir, err)
	}

	// 1) build file: mode 0755, content "#!/bin/bash -e\n"
	buildPath := filepath.Join(pkgDir, "build")
	buildContent := []byte("#!/bin/bash -e\n")
	if err := os.WriteFile(buildPath, buildContent, 0o755); err != nil {
		return fmt.Errorf("failed to create build file: %w", err)
	}

	// 2) version file: mode 0644, content " 1\n"
	versionPath := filepath.Join(pkgDir, "version")
	versionContent := []byte(" 1\n")
	if err := os.WriteFile(versionPath, versionContent, 0o644); err != nil {
		return fmt.Errorf("failed to create version file: %w", err)
	}

	// 3) sources file: mode 0644, empty
	sourcesPath := filepath.Join(pkgDir, "sources")
	if err := os.WriteFile(sourcesPath, []byte(""), 0o644); err != nil {
		return fmt.Errorf("failed to create sources file: %w", err)
	}

	// 4) .sources file: mode 0644, empty
	dotsourcesPath := filepath.Join(pkgDir, ".sources")
	if err := os.WriteFile(dotsourcesPath, []byte(""), 0o644); err != nil {
		return fmt.Errorf("failed to create sources file: %w", err)
	}

	// Success messages
	cPrintln(colInfo, "=> Creating build file.")
	cPrintln(colInfo, "=> Creating version file with ' 1'.")
	cPrintln(colInfo, "=> Creating sources file with ''.")
	cPrintf(colInfo, "=> Package %s created in %s.\n", pkgName, pkgDir)

	return nil
}

// editPackage searches for pkgName under the colon-separated repoPaths
// and opens version, sources, build, depends, and depends.* files in the user's editor.

func editPackage(pkgName string) error {
	// Determine editor
	editor := os.Getenv("EDITOR")
	if editor == "" {
		editor = os.Getenv("VISUAL")
	}
	if editor == "" {
		editor = "nano"
	}

	// repoPaths is expected to be a colon-separated string of base paths,
	// for example "/repo/sauzeros/core:/repo/sauzeros/extra".
	paths := filepath.SplitList(repoPaths)
	if len(paths) == 0 {
		return fmt.Errorf("no repo paths configured")
	}

	// Find the first directory that contains the package dir
	var pkgDirEd string
	for _, base := range paths {
		candidate := filepath.Join(base, pkgName)
		if fi, err := os.Stat(candidate); err == nil && fi.IsDir() {
			pkgDirEd = candidate
			break
		}
	}

	if pkgDirEd == "" {
		return fmt.Errorf("package %s not found in any repo path", pkgName)
	}

	versionPath := filepath.Join(pkgDirEd, "version")
	sourcesPath := filepath.Join(pkgDirEd, "sources")
	dotSourcesPath := filepath.Join(pkgDirEd, ".sources")

	// 1. Open version file in editor (current behaviour)
	if _, err := os.Stat(versionPath); os.IsNotExist(err) {
		if err := os.WriteFile(versionPath, nil, 0o644); err != nil {
			return fmt.Errorf("failed to create %s: %v", versionPath, err)
		}
	}
	if err := runEditor(editor, versionPath); err != nil {
		return fmt.Errorf("editor failed for version file: %v", err)
	}

	// 2. Open .sources in editor
	if _, err := os.Stat(dotSourcesPath); os.IsNotExist(err) {
		// If .sources doesn't exist yet, try to create it by copying from sources
		if _, err := os.Stat(sourcesPath); err == nil {
			sourcesData, err := os.ReadFile(sourcesPath)
			if err == nil {
				if err := os.WriteFile(dotSourcesPath, sourcesData, 0o644); err != nil {
					return fmt.Errorf("failed to copy sources to %s: %v", dotSourcesPath, err)
				}
			}
		} else {
			// If sources also doesn't exist, create an empty .sources
			if err := os.WriteFile(dotSourcesPath, nil, 0o644); err != nil {
				return fmt.Errorf("failed to create %s: %v", dotSourcesPath, err)
			}
		}
	}
	if err := runEditor(editor, dotSourcesPath); err != nil {
		return fmt.Errorf("editor failed for .sources file: %v", err)
	}

	// 3. Read .sources and update sources if it exists
	if _, err := os.Stat(dotSourcesPath); err == nil {
		versionData, err := os.ReadFile(versionPath)
		if err != nil {
			return fmt.Errorf("failed to read version file: %v", err)
		}
		versionFields := strings.Fields(string(versionData))
		if len(versionFields) == 0 {
			return fmt.Errorf("version file is empty")
		}
		version := versionFields[0]
		revision := "1"
		if len(versionFields) > 1 {
			revision = versionFields[1]
		}

		dotSourcesData, err := os.ReadFile(dotSourcesPath)
		if err != nil {
			return fmt.Errorf("failed to read .sources file: %v", err)
		}

		extraSubs, err := getExtraSubs(pkgName)
		if err != nil {
			// If we fail to get extra subs (e.g. download failed), warn but proceed?
			// Or fail? For editPackage, maybe just warn?
			fmt.Printf("Warning: failed to get extra substitutions: %v\n", err)
		}

		updatedSources := applySubstitutions(string(dotSourcesData), version, revision, pkgName, extraSubs)
		if err := os.WriteFile(sourcesPath, []byte(updatedSources), 0o644); err != nil {
			return fmt.Errorf("failed to write updated sources file: %v", err)
		}
	} else if _, err := os.Stat(sourcesPath); os.IsNotExist(err) {
		// Ensure sources exists even if no .sources
		if err := os.WriteFile(sourcesPath, nil, 0o644); err != nil {
			return fmt.Errorf("failed to create sources file: %v", err)
		}
	}

	// 4. Open sources file in editor for review, along with the build and depends files.
	filesToOpen := []string{sourcesPath, filepath.Join(pkgDirEd, "build"), filepath.Join(pkgDirEd, "depends")}
	splitDepends, err := filepath.Glob(filepath.Join(pkgDirEd, "depends.*"))
	if err != nil {
		return fmt.Errorf("failed to list split depends files: %v", err)
	}
	sort.Strings(splitDepends)
	filesToOpen = append(filesToOpen, splitDepends...)

	// Ensure files exist
	for _, f := range filesToOpen {
		if _, err := os.Stat(f); os.IsNotExist(err) {
			if err := os.WriteFile(f, nil, 0o644); err != nil {
				return fmt.Errorf("failed to create %s: %v", f, err)
			}
		}
	}

	return runEditor(editor, filesToOpen...)
}

// getGitRepoRoot finds the root definition of the git repository containing path.
func getGitRepoRoot(path string) (string, error) {
	cmd := exec.Command("git", "-C", path, "rev-parse", "--show-toplevel")
	output, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("failed to get git repo root for %s: %v", path, err)
	}
	return strings.TrimSpace(string(output)), nil
}

// pushGitRepo pushes changes to the remote repository.
func pushGitRepo(repoPath string) error {
	colArrow.Print("-> ")
	colSuccess.Printf("Pushing changes for repo: %s\n", repoPath)
	cmd := exec.Command("git", "-C", repoPath, "push")
	out, err := cmd.CombinedOutput()
	if err != nil {
		fmt.Fprint(os.Stderr, string(out))
		return err
	}
	if Verbose {
		fmt.Print(string(out))
	}
	return nil
}

// isLikelyVersion determines if an argument looks like a target package version
// rather than a commit message.
func isLikelyVersion(s string) bool {
	s = strings.TrimSpace(s)
	if s == "" {
		return false
	}
	// Commit messages often have spaces, tabs, or newlines; package versions never do.
	if strings.ContainsAny(s, " \t\n\r") {
		return false
	}
	// Versions typically start with a digit (e.g., "1.2.3", "2024.1") or 'v'/'V' followed by a digit (e.g., "v1.0").
	if unicode.IsDigit(rune(s[0])) {
		return true
	}
	if (strings.HasPrefix(s, "v") || strings.HasPrefix(s, "V")) && len(s) > 1 && unicode.IsDigit(rune(s[1])) {
		return true
	}
	return false
}

// parseSingleBumpArgs parses positional and flag arguments for a single package bump.
// Supported patterns:
//   - hokuto bump <pkg>
//   - hokuto bump <pkg> <message> (e.g. hokuto bump rust "rebuild for llvm 22.1.8")
//   - hokuto bump <pkg> <newversion> (e.g. hokuto bump rust 1.85.0)
//   - hokuto bump <pkg> <newversion> <message>
//   - hokuto bump [-m <message>] <pkg> [<newversion>]
func parseSingleBumpArgs(args []string, flagMsg string) (pkgName, newVersion, commitMsg string, err error) {
	if len(args) == 0 {
		return "", "", "", errors.New("missing package name")
	}

	pkgName = args[0]
	commitMsg = strings.TrimSpace(flagMsg)
	rest := args[1:]

	var filteredRest []string
	for i := 0; i < len(rest); i++ {
		arg := rest[i]
		if (arg == "-m" || arg == "--message" || arg == "-message") && i+1 < len(rest) {
			if commitMsg == "" {
				commitMsg = rest[i+1]
			}
			i++
			continue
		}
		if strings.HasPrefix(arg, "-m=") {
			if commitMsg == "" {
				commitMsg = strings.TrimPrefix(arg, "-m=")
			}
			continue
		}
		if strings.HasPrefix(arg, "--message=") {
			if commitMsg == "" {
				commitMsg = strings.TrimPrefix(arg, "--message=")
			}
			continue
		}
		if strings.HasPrefix(arg, "-message=") {
			if commitMsg == "" {
				commitMsg = strings.TrimPrefix(arg, "-message=")
			}
			continue
		}
		filteredRest = append(filteredRest, arg)
	}

	if len(filteredRest) == 0 {
		return pkgName, "", commitMsg, nil
	}

	if len(filteredRest) == 1 {
		arg := filteredRest[0]
		if commitMsg != "" {
			newVersion = arg
		} else if isLikelyVersion(arg) {
			newVersion = arg
		} else {
			commitMsg = arg
		}
		return pkgName, newVersion, commitMsg, nil
	}

	if commitMsg != "" {
		newVersion = filteredRest[0]
		return pkgName, newVersion, commitMsg, nil
	}

	if isLikelyVersion(filteredRest[0]) {
		newVersion = filteredRest[0]
		commitMsg = strings.Join(filteredRest[1:], " ")
	} else {
		commitMsg = strings.Join(filteredRest, " ")
	}
	return pkgName, newVersion, commitMsg, nil
}

// parseSetBumpArgs parses positional and flag arguments for a package set bump.
// Supported patterns:
//   - hokuto bump -set <pkgset> <oldversion> <newversion> [<message>]
//   - hokuto bump -set [-m <message>] <pkgset> <oldversion> <newversion>
func parseSetBumpArgs(args []string, flagMsg string) (pkgsetName, oldVersion, newVersion, commitMsg string, err error) {
	commitMsg = strings.TrimSpace(flagMsg)
	var filtered []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if (arg == "-m" || arg == "--message" || arg == "-message") && i+1 < len(args) {
			if commitMsg == "" {
				commitMsg = args[i+1]
			}
			i++
			continue
		}
		if strings.HasPrefix(arg, "-m=") {
			if commitMsg == "" {
				commitMsg = strings.TrimPrefix(arg, "-m=")
			}
			continue
		}
		if strings.HasPrefix(arg, "--message=") {
			if commitMsg == "" {
				commitMsg = strings.TrimPrefix(arg, "--message=")
			}
			continue
		}
		if strings.HasPrefix(arg, "-message=") {
			if commitMsg == "" {
				commitMsg = strings.TrimPrefix(arg, "-message=")
			}
			continue
		}
		filtered = append(filtered, arg)
	}

	if len(filtered) < 3 {
		return "", "", "", "", errors.New("usage: hokuto bump -set <pkgset> <oldversion> <newversion> [message]")
	}

	pkgsetName = filtered[0]
	oldVersion = filtered[1]
	newVersion = filtered[2]
	if commitMsg == "" && len(filtered) > 3 {
		commitMsg = strings.Join(filtered[3:], " ")
	}
	return pkgsetName, oldVersion, newVersion, commitMsg, nil
}

// bumpPackage performs the bump operation on a single package.
// If expectedOldVersion is empty, the version check is skipped.
// If commitMsg is non-empty, it is passed to git commit.
// Returns the package directory on success.
func bumpPackage(pkgName, expectedOldVersion, newVersion, commitMsg string) (string, error) {
	colArrow.Print("-> ")
	if expectedOldVersion != "" {
		colSuccess.Printf("Bumping %s: %s -> %s\n", pkgName, expectedOldVersion, newVersion)
	} else {
		colSuccess.Printf("Bumping %s: -> %s\n", pkgName, newVersion)
	}

	pkgDir, err := findPackageDir(pkgName)
	if err != nil {
		return "", fmt.Errorf("%s: package not found", pkgName)
	}

	// 1) Verify .sources exists
	dotSourcesPath := filepath.Join(pkgDir, ".sources")
	if _, err := os.Stat(dotSourcesPath); os.IsNotExist(err) {
		return "", fmt.Errorf("%s: .sources file missing", pkgName)
	}

	// 2) Verify version file matches oldVersion (if checked)
	versionPath := filepath.Join(pkgDir, "version")
	versionData, err := os.ReadFile(versionPath)
	if err != nil {
		return "", fmt.Errorf("%s: could not read version file", pkgName)
	}
	fields := strings.Fields(string(versionData))
	if len(fields) == 0 {
		return "", fmt.Errorf("%s: version file empty", pkgName)
	}
	currentVer := fields[0]
	currentRev := 1
	if len(fields) > 1 {
		if r, err := strconv.Atoi(fields[1]); err == nil {
			currentRev = r
		}
	}

	if expectedOldVersion != "" && currentVer != expectedOldVersion {
		return "", fmt.Errorf("%s: wrong version (found %s, expected %s)", pkgName, currentVer, expectedOldVersion)
	}

	// The version and sources files are rewritten before the new sources are
	// downloaded. If anything fails before the commit, put the recipe back:
	// a half-bumped recipe already carries the new version, so the next
	// auto-bump would take it for up to date.
	snapshot := snapshotRecipeFiles(pkgDir, "version", "sources", "checksums")
	recipeUpdated := false
	defer func() {
		if recipeUpdated {
			return
		}
		if err := snapshot.restore(); err != nil {
			colWarn.Printf("%s: failed to restore recipe files after a failed bump: %v\n", pkgName, err)
			return
		}
		debugf("%s: restored version, sources and checksums after a failed bump\n", pkgName)
	}()

	// 3) Amend version to newVersion
	// Logic: If version changed, reset revision to 1
	//        If version same, increment revision
	var newRev int
	if newVersion == currentVer {
		newRev = currentRev + 1
	} else {
		newRev = 1
	}

	newVersionContent := fmt.Sprintf("%s %d\n", newVersion, newRev)
	if err := os.WriteFile(versionPath, []byte(newVersionContent), 0o644); err != nil {
		return "", fmt.Errorf("%s: failed to update version file", pkgName)
	}

	// 4) Execute automatic version substitution
	dotSourcesData, err := os.ReadFile(dotSourcesPath)
	if err != nil {
		return "", fmt.Errorf("%s: failed to read .sources", pkgName)
	}
	extraSubs, err := getExtraSubs(pkgName)
	if err != nil {
		return "", fmt.Errorf("failed to get extra substitutions: %w", err)
	}

	updatedSources := applySubstitutions(string(dotSourcesData), newVersion, strconv.Itoa(newRev), pkgName, extraSubs)
	sourcesPath := filepath.Join(pkgDir, "sources")
	if err := os.WriteFile(sourcesPath, []byte(updatedSources), 0o644); err != nil {
		return "", fmt.Errorf("%s: failed to update sources file", pkgName)
	}

	// 5) Update checksums (fetchSources + verifyOrCreateChecksums)
	if err := fetchSources(pkgName, pkgDir, false); err != nil {
		return "", fmt.Errorf("%s: could not download sources: %v", pkgName, err)
	}
	// The version just changed, so the freshly downloaded source is expected to
	// hash differently from the one recorded for the previous release. Adopt it
	// instead of prompting -- see checksumAdoptDownloaded.
	if err := verifyOrCreateChecksumsWithPolicy(pkgName, pkgDir, false, checksumAdoptDownloaded, nil); err != nil {
		return "", fmt.Errorf("%s: failed to generate checksums: %v", pkgName, err)
	}

	// The recipe is consistent from here on; a failed commit keeps it.
	recipeUpdated = true

	// 6) git add . (within pkgDir)
	gitAdd := exec.Command("git", "-C", pkgDir, "add", ".")
	if out, err := gitAdd.CombinedOutput(); err != nil {
		return "", fmt.Errorf("%s: git add failed: %v: %s", pkgName, err, strings.TrimSpace(string(out)))
	}

	// 7) git commit (use hook or custom commit message)
	var gitCommit *exec.Cmd
	if commitMsg != "" {
		gitCommit = exec.Command("git", "-C", pkgDir, "commit", "-m", commitMsg, ".")
	} else {
		gitCommit = exec.Command("git", "-C", pkgDir, "commit", "--no-edit", ".")
	}
	if out, err := gitCommit.CombinedOutput(); err != nil {
		return "", fmt.Errorf("%s: git commit failed: %v: %s", pkgName, err, strings.TrimSpace(string(out)))
	}

	return pkgDir, nil
}

type recipeFileSnapshot struct {
	path    string
	data    []byte
	mode    os.FileMode
	existed bool
}

type recipeSnapshot []recipeFileSnapshot

// snapshotRecipeFiles records the named files of a recipe, including which
// ones do not exist yet, so restore can return the recipe to this state.
func snapshotRecipeFiles(pkgDir string, names ...string) recipeSnapshot {
	snap := make(recipeSnapshot, 0, len(names))
	for _, name := range names {
		path := filepath.Join(pkgDir, name)
		entry := recipeFileSnapshot{path: path, mode: 0o644}
		if info, err := os.Stat(path); err == nil {
			if data, err := os.ReadFile(path); err == nil {
				entry.data, entry.mode, entry.existed = data, info.Mode().Perm(), true
			}
		}
		snap = append(snap, entry)
	}
	return snap
}

func (snap recipeSnapshot) restore() error {
	var errs []error
	for _, entry := range snap {
		if entry.existed {
			if err := os.WriteFile(entry.path, entry.data, entry.mode); err != nil {
				errs = append(errs, err)
			}
		} else if err := os.Remove(entry.path); err != nil && !os.IsNotExist(err) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// buildBumpedPackage builds a bumped package through the regular build command
// orchestration so dependency resolution, base-devel preparation, cleanup, and
// recipe options stay consistent with `hokuto build`.
// autoBumpBuildJobs is how many packages "bump --auto --build" builds at
// once (bump -j).
var autoBumpBuildJobs = 4

// buildBumpedPackages builds, in one parallel build, the packages a bump
// run bumped, and returns those built and those that failed. The bumps all
// come first: one failing to download or commit no longer holds up the
// others' builds, the build orders the bumped packages among themselves
// (python-sip before python-pyqt6-sip), and one failed build does not stop
// the rest.
func buildBumpedPackages(pkgNames []string, cfg *Config) (built, failed []string) {
	pkgNames = filterNoBuild(pkgNames, false)
	if len(pkgNames) == 0 {
		return nil, nil
	}
	jobs := max(autoBumpBuildJobs, 1)
	colNote.Printf(">> [BUILDING] %s (%s, %d jobs)\n", strings.Join(pkgNames, " "), bumpBuildMode(), jobs)
	args := append(bumpBuildFlags(), "--parallel", strconv.Itoa(jobs))
	if err := handleBuildCommand(append(args, pkgNames...), cfg); err != nil {
		debugf("Build of the bumped packages: %v\n", err)
	}
	// What was built is what now has a package of its new release.
	for _, pkgName := range pkgNames {
		if bumpedPackageBuilt(pkgName, cfg) {
			built = append(built, pkgName)
		} else {
			failed = append(failed, pkgName)
		}
	}
	return built, failed
}

// bumpedPackageBuilt reports whether BinDir has the package of pkgName's
// current recipe release.
func bumpedPackageBuilt(pkgName string, cfg *Config) bool {
	version, revision, err := getRepoVersion2(pkgName)
	if err != nil {
		return false
	}
	return findCachedBinaryTarballVersion(getOutputPackageName(pkgName, cfg), version, revision, cfg) != ""
}

func buildBumpedPackage(pkgName string, cfg *Config) error {
	if len(filterNoBuild([]string{pkgName}, false)) == 0 {
		return nil
	}
	colNote.Printf(">> [BUILDING] %s (%s)\n", pkgName, bumpBuildMode())
	return handleBuildCommand(append(bumpBuildFlags(), pkgName), cfg)
}

// bumpBuildFlags are the build flags of "bump --build": idle, not
// installed, published to the index. In a hokuto-builder container the build
// uses every core instead; the container's cgroup runs at idle CPU weight, so
// it still yields to the host's own work.
func bumpBuildFlags() []string {
	if runningInHokutoBuilder() {
		return []string{"--no-install", "--index"}
	}
	return []string{"-i", "--no-install", "--index"}
}

func bumpBuildMode() string {
	if runningInHokutoBuilder() {
		return "hokuto-builder"
	}
	return "idle mode"
}

// resolveBumpSourcePackage maps a split output back to the recipe that owns it.
// Prefer a directly bumpable recipe so a source package and a split package with
// the same name in another repository do not get conflated.
func resolveBumpSourcePackage(pkgName string) string {
	if pkgDir, err := findPackageDir(pkgName); err == nil {
		if info, statErr := os.Stat(filepath.Join(pkgDir, ".sources")); statErr == nil && !info.IsDir() {
			return pkgName
		}
	}

	if sourcePkg, sourceDir, ok := findSplitPackageSource(pkgName); ok {
		if info, err := os.Stat(filepath.Join(sourceDir, ".sources")); err == nil && !info.IsDir() {
			return sourcePkg
		}
	}

	return pkgName
}

func handleSingleBumpCommand(pkgName, newVersion, commitMsg string, build bool, cfg *Config) error {
	bumpPkgName := resolveBumpSourcePackage(pkgName)

	// If newVersion is empty, we infer it means "keep version, bump revision"
	// So we need to look up the current version first.
	if newVersion == "" {
		pkgDir, err := findPackageDir(bumpPkgName)
		if err != nil {
			return fmt.Errorf("%s: package not found", pkgName)
		}
		versionPath := filepath.Join(pkgDir, "version")
		versionData, err := os.ReadFile(versionPath)
		if err != nil {
			return fmt.Errorf("%s: could not read version file", pkgName)
		}
		fields := strings.Fields(string(versionData))
		if len(fields) == 0 {
			return fmt.Errorf("%s: version file empty", pkgName)
		}
		// The current version is the first field (e.g. "1.2.3")
		newVersion = fields[0]
	}

	var oldPerlVersion string
	if bumpPkgName == "perl" {
		if v, err := currentRecipeVersion("perl"); err == nil {
			oldPerlVersion = v
		}
	}

	pkgDir, err := bumpPackage(bumpPkgName, "", newVersion, commitMsg)
	if err != nil {
		return err
	}

	// Recipes sharing this package's version (bump-follows) move with it.
	followerDirs, err := bumpFollowingRecipes(bumpPkgName, newVersion)
	if err != nil {
		return fmt.Errorf("%s bumped, but bumping the recipes that follow it failed: %w", bumpPkgName, err)
	}

	// A new Perl API version breaks the XS modules built against the old one,
	// so their recipes are bumped in the same push.
	if oldPerlVersion != "" && perlAPIVersion(oldPerlVersion) != perlAPIVersion(newVersion) {
		if err := bumpPerlDependents(newVersion); err != nil {
			return fmt.Errorf("perl bumped, but bumping its dependents failed: %w", err)
		}
	}

	// Push changes
	repoRoot, err := getGitRepoRoot(pkgDir)
	if err != nil {
		return fmt.Errorf("failed to determine git repo root: %v", err)
	}
	if err := pushGitRepo(repoRoot); err != nil {
		return fmt.Errorf("git push failed: %v", err)
	}
	pushed := map[string]bool{repoRoot: true}
	for _, dir := range followerDirs {
		root, err := getGitRepoRoot(dir)
		if err != nil {
			return fmt.Errorf("failed to determine git repo root: %v", err)
		}
		if pushed[root] {
			continue
		}
		pushed[root] = true
		if err := pushGitRepo(root); err != nil {
			return fmt.Errorf("git push failed: %v", err)
		}
	}

	printGithubReleaseNotes(pkgDir)

	if build {
		if err := buildBumpedPackage(pkgName, cfg); err != nil {
			return err
		}
		_ = generatePkgDBQuiet(cfg)
		handleUploadCommand([]string{"--sync"}, cfg)
	}

	return nil
}

func handleSetBumpCommand(pkgsetName, oldVersion, newVersion, commitMsg string, build bool, cfg *Config) error {
	sets, err := loadPkgsets()
	if err != nil {
		return fmt.Errorf("failed to load pkgsets: %v", err)
	}

	pkgs, ok := sets[pkgsetName]
	if !ok {
		return fmt.Errorf("pkgset %s not found in %s", pkgsetName, PkgsetFile)
	}

	var failed []string
	repoRoots := make(map[string]bool)

	for _, pkgName := range pkgs {
		pkgDir, err := bumpPackage(pkgName, oldVersion, newVersion, commitMsg)
		if err != nil {
			failed = append(failed, err.Error())
			continue
		}
		followerDirs, err := bumpFollowingRecipes(pkgName, newVersion)
		if err != nil {
			failed = append(failed, fmt.Sprintf("%s: bumping the recipes that follow it failed: %v", pkgName, err))
		}
		// Collect repo roots for later push
		for _, dir := range append([]string{pkgDir}, followerDirs...) {
			if repoRoot, err := getGitRepoRoot(dir); err == nil {
				repoRoots[repoRoot] = true
			} else {
				fmt.Fprintf(os.Stderr, "Warning: failed to determine git repo root for %s: %v\n", dir, err)
			}
		}

		if build {
			if err := buildBumpedPackage(pkgName, cfg); err != nil {
				failed = append(failed, fmt.Sprintf("%s: build failed: %v", pkgName, err))
			}
		}
	}

	if len(failed) > 0 {
		fmt.Fprintln(os.Stderr)
		for _, f := range failed {
			colArrow.Print("-> ")
			colError.Printf("Failed %s\n", f)
		}
	}

	// Push unique repositories
	for repoRoot := range repoRoots {
		if err := pushGitRepo(repoRoot); err != nil {
			colError.Printf("Failed to push repo %s: %v\n", repoRoot, err)
		}
	}

	if build {
		_ = generatePkgDBQuiet(cfg)
		handleUploadCommand([]string{"--sync"}, cfg)
	}

	return nil
}

func printGithubReleaseNotes(pkgDir string) {
	sourcesPath := filepath.Join(pkgDir, "sources")
	content, err := os.ReadFile(sourcesPath)
	if err != nil {
		return
	}

	urls := strings.Fields(string(content))
	for _, u := range urls {
		if strings.Contains(u, "github.com") {
			u = strings.TrimSpace(u)
			parts := strings.Split(u, "/")
			var owner, repo, tag string
			for i, p := range parts {
				if p == "github.com" && i+2 < len(parts) {
					owner = parts[i+1]
					repo = strings.TrimSuffix(parts[i+2], ".git")
				}
				if p == "download" && i > 0 && parts[i-1] == "releases" {
					if i+1 < len(parts) {
						tag = parts[i+1]
					}
				}
				if p == "tags" && i > 1 && parts[i-1] == "refs" && parts[i-2] == "archive" {
					if i+1 < len(parts) {
						tag = strings.TrimSuffix(parts[i+1], ".tar.gz")
						tag = strings.TrimSuffix(tag, ".zip")
						tag = strings.TrimSuffix(tag, ".tar.bz2")
					}
				}
				if p == "archive" && i+1 < len(parts) && parts[i+1] != "refs" {
					tag = parts[i+1]
					tag = strings.TrimSuffix(tag, ".tar.gz")
					tag = strings.TrimSuffix(tag, ".zip")
					tag = strings.TrimSuffix(tag, ".tar.bz2")
				}
			}

			if owner != "" && repo != "" && tag != "" {
				apiURL := fmt.Sprintf("https://api.github.com/repos/%s/%s/releases/tags/%s", owner, repo, tag)
				resp, err := simpleHTTPClient().Get(apiURL)
				if err == nil && resp.StatusCode == 200 {
					defer resp.Body.Close()
					var result struct {
						Body string `json:"body"`
					}
					if err := json.NewDecoder(resp.Body).Decode(&result); err == nil {
						if result.Body != "" {
							colArrow.Print("-> ")
							colSuccess.Println("Release notes:")
							fmt.Println(result.Body)
						}
					}
				}
				return // only process the first github link
			}
		}
	}
}

type RepologyEntry struct {
	Repo    string `json:"repo"`
	Version string `json:"version"`
	Status  string `json:"status"`
}

type AutoBumpCandidate struct {
	PkgName         string
	CurVersion      string
	NewVersion      string
	RepologyCurrent string
	IsPkgSet        bool
}

type autoBumpRepository struct {
	DisplayName  string
	Path         string
	RepologyName string
}

var optionalAutoBumpRepositories = []autoBumpRepository{
	{DisplayName: "Cosmic", Path: "/repo/cosmic", RepologyName: "sauzeros-cosmic"},
	{DisplayName: "KDE", Path: "/repo/kde", RepologyName: "sauzeros-kde"},
}

func repologyURLForRepository(configuredURL, repository string) (string, error) {
	parsed, err := url.Parse(configuredURL)
	if err != nil {
		return "", fmt.Errorf("invalid REPOLOGY_URL: %w", err)
	}
	query := parsed.Query()
	query.Set("inrepo", repository)
	parsed.RawQuery = query.Encode()
	return parsed.String(), nil
}

func autoBumpRepositoryAvailable(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.IsDir()
}

func prioritizeAutoBumpRepository(path, currentPaths string) string {
	paths := []string{path}
	cleanPath := filepath.Clean(path)
	for _, candidate := range filepath.SplitList(currentPaths) {
		if candidate == "" || filepath.Clean(candidate) == cleanPath {
			continue
		}
		paths = append(paths, candidate)
	}
	return strings.Join(paths, string(os.PathListSeparator))
}

// autoBumpRecipeMissing reports whether pkgName names no recipe and no package
// set, the case of a Repology project whose name maps to nothing here.
func autoBumpRecipeMissing(pkgName string, sets map[string][]string, repositoryPath string) bool {
	if pkgs, ok := sets[pkgName]; ok && len(pkgs) > 0 {
		return false
	}
	if repositoryPath != "" {
		_, err := os.Stat(filepath.Join(repositoryPath, pkgName))
		return os.IsNotExist(err)
	}
	_, err := findPackageMetadataDir(pkgName)
	return err != nil
}

func autoBumpLocalVersion(pkgName string, sets map[string][]string, repositoryPath string) (string, bool, error) {
	lookupName := pkgName
	isPkgSet := false
	if pkgs, ok := sets[pkgName]; ok && len(pkgs) > 0 {
		lookupName = pkgs[0]
		isPkgSet = true
	}

	if repositoryPath != "" {
		versionPath := filepath.Join(repositoryPath, lookupName, "version")
		if _, err := os.Stat(versionPath); err != nil {
			return "", isPkgSet, fmt.Errorf("package %s not found in repository %s: %w", lookupName, repositoryPath, err)
		}
	}

	version, _, err := getRepoVersion2(lookupName)
	return version, isPkgSet, err
}

func runOptionalAutoBumpRepositories(
	assumeYes bool,
	available func(string) bool,
	confirm func(autoBumpRepository) bool,
	run func(autoBumpRepository) error,
) error {
	for _, repository := range optionalAutoBumpRepositories {
		if !available(repository.Path) {
			continue
		}
		if !assumeYes && !confirm(repository) {
			continue
		}
		if err := run(repository); err != nil {
			return fmt.Errorf("%s repository auto-bump failed: %w", repository.DisplayName, err)
		}
	}
	return nil
}

type bumpIgnoreEntry struct {
	Package         string    `json:"package"`
	Version         string    `json:"version"`
	RepologyCurrent string    `json:"repology_current,omitempty"`
	AddedAt         time.Time `json:"added_at"`
}

func loadBumpIgnoreList() (map[string]bumpIgnoreEntry, error) {
	ignores := make(map[string]bumpIgnoreEntry)
	data, err := os.ReadFile(BumpIgnoreFile)
	if err != nil {
		if os.IsNotExist(err) {
			return ignores, nil
		}
		return ignores, err
	}
	if len(strings.TrimSpace(string(data))) == 0 {
		return ignores, nil
	}

	var entries []bumpIgnoreEntry
	if err := json.Unmarshal(data, &entries); err != nil {
		return ignores, err
	}
	for _, entry := range entries {
		if entry.Package == "" || entry.Version == "" {
			continue
		}
		ignores[entry.Package] = entry
	}
	return ignores, nil
}

func saveBumpIgnoreList(ignores map[string]bumpIgnoreEntry) error {
	entries := make([]bumpIgnoreEntry, 0, len(ignores))
	for _, entry := range ignores {
		entries = append(entries, entry)
	}
	sort.Slice(entries, func(i, j int) bool {
		return entries[i].Package < entries[j].Package
	})

	data, err := json.MarshalIndent(entries, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return writeStateFile(BumpIgnoreFile, data)
}

// writeStateFile writes one of hokuto's root-owned state files (mode 644),
// through sudo when not running as root. It overwrites the file in place
// (cp, not rename), so a file bind-mounted into the build container stays the
// host's copy.
func writeStateFile(path string, data []byte) error {
	if os.Geteuid() == 0 {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			return err
		}
		return os.WriteFile(path, data, 0o644)
	}
	// A location the user may write to needs no privileges.
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err == nil {
		if err := os.WriteFile(path, data, 0o644); err == nil {
			return nil
		}
	}

	tmp, err := os.CreateTemp("", "hokuto-state-*.json")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}

	if err := RootExec.Run(exec.Command("mkdir", "-p", filepath.Dir(path))); err != nil {
		return err
	}
	if err := RootExec.Run(exec.Command("cp", tmpPath, path)); err != nil {
		return err
	}
	return RootExec.Run(exec.Command("chmod", "644", path))
}

type autoBumpSelection struct {
	Selected  []int
	Blacklist []int
	NoBuild   []int // selected, but bumped without building (=numbers)
	Skip      bool
}

func parseAutoBumpSelection(input string, count int) (autoBumpSelection, error) {
	var result autoBumpSelection
	trimmed := strings.TrimSpace(input)
	if strings.EqualFold(trimmed, "s") || strings.EqualFold(trimmed, "skip") {
		result.Skip = true
		return result, nil
	}
	if trimmed == "" {
		for i := 0; i < count; i++ {
			result.Selected = append(result.Selected, i)
		}
		return result, nil
	}

	selected := make(map[int]bool)
	blacklisted := make(map[int]bool)
	noBuild := make(map[int]bool)
	var selectionParts []string

	for _, part := range strings.Split(input, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}

		// "=N": bump N but do not build it, in an --auto --build run.
		if rest, ok := strings.CutPrefix(part, "="); ok {
			rest = strings.TrimSpace(rest)
			idx, err := strconv.Atoi(rest)
			if err != nil {
				return result, fmt.Errorf("invalid bump-only number: =%s", rest)
			}
			if idx <= 0 || idx > count {
				return result, fmt.Errorf("number out of range (1-%d): %d", count, idx)
			}
			noBuild[idx-1] = true
			continue
		}

		isBlacklist := strings.HasPrefix(part, "!")
		if isBlacklist {
			part = strings.TrimSpace(strings.TrimPrefix(part, "!"))
			if part == "" {
				return result, fmt.Errorf("missing number after !")
			}
		}

		if isBlacklist {
			idx, err := strconv.Atoi(part)
			if err != nil {
				return result, fmt.Errorf("invalid blacklist number: !%s", part)
			}
			if idx <= 0 || idx > count {
				return result, fmt.Errorf("number out of range (1-%d): %d", count, idx)
			}
			blacklisted[idx-1] = true
			continue
		}

		selectionParts = append(selectionParts, part)
	}

	if len(selectionParts) > 0 {
		indices, _, err := ParseSelectionIndices(strings.Join(selectionParts, ","), count)
		if err != nil {
			return result, err
		}
		for _, idx := range indices {
			selected[idx] = true
		}
	} else if len(blacklisted) > 0 || len(noBuild) > 0 {
		// Only markers were given: they modify "all".
		for i := 0; i < count; i++ {
			if !blacklisted[i] {
				selected[i] = true
			}
		}
	}
	// A bump-only number is always bumped, even next to an exclusion list.
	for idx := range noBuild {
		selected[idx] = true
	}

	for idx := range blacklisted {
		delete(selected, idx)
		delete(noBuild, idx)
		result.Blacklist = append(result.Blacklist, idx)
	}
	for idx := range noBuild {
		result.NoBuild = append(result.NoBuild, idx)
	}

	for idx := range selected {
		result.Selected = append(result.Selected, idx)
	}
	sort.Ints(result.Selected)
	sort.Ints(result.Blacklist)
	sort.Ints(result.NoBuild)
	return result, nil
}

func askForAutoBumpSelection(prompt string, count int) (autoBumpSelection, bool) {
	interactiveMu.Lock()
	defer interactiveMu.Unlock()

	scanner := bufio.NewScanner(os.Stdin)
	for {
		colArrow.Print("-> ")
		colNote.Print(prompt + " ")

		if !scanner.Scan() {
			return autoBumpSelection{}, false
		}

		input := strings.TrimSpace(scanner.Text())
		lower := strings.ToLower(input)
		if lower == "" || lower == "y" || lower == "yes" || lower == "a" || lower == "all" {
			selection := autoBumpSelection{}
			for i := 0; i < count; i++ {
				selection.Selected = append(selection.Selected, i)
			}
			return selection, true
		}
		if lower == "n" || lower == "no" || lower == "c" || lower == "cancel" {
			return autoBumpSelection{}, false
		}
		if lower == "q" || lower == "quit" {
			exitHokuto(0)
		}

		selection, err := parseAutoBumpSelection(input, count)
		if err != nil {
			colError.Printf("Error: %v\n", err)
			continue
		}
		if selection.Skip {
			return selection, true
		}
		if len(selection.Selected) == 0 && len(selection.Blacklist) == 0 {
			colWarn.Println("No items selected.")
			continue
		}
		return selection, true
	}
}

// HandleAutoBumpCommand runs the configured repository first, then offers
// separate passes for optional desktop repositories that are present locally.
func HandleAutoBumpCommand(cfg *Config, autoBuild bool, assumeYes bool) error {
	configuredURL := cfg.Values["REPOLOGY_URL"]
	if configuredURL == "" {
		return fmt.Errorf("REPOLOGY_URL is not configured in hokuto.conf")
	}

	if err := handleAutoBumpRepository(cfg, autoBuild, assumeYes, configuredURL, "sauzeros", ""); err != nil {
		return err
	}

	return runOptionalAutoBumpRepositories(
		assumeYes,
		autoBumpRepositoryAvailable,
		func(repository autoBumpRepository) bool {
			return askForConfirmation(colSuccess, "Process %s repo?", repository.DisplayName)
		},
		func(repository autoBumpRepository) error {
			repositoryURL, err := repologyURLForRepository(configuredURL, repository.RepologyName)
			if err != nil {
				return err
			}

			colArrow.Print("-> ")
			colSuccess.Printf("Processing %s repository\n", repository.DisplayName)

			oldRepoPaths := repoPaths
			repoPaths = prioritizeAutoBumpRepository(repository.Path, oldRepoPaths)
			defer func() { repoPaths = oldRepoPaths }()

			return handleAutoBumpRepository(cfg, autoBuild, assumeYes, repositoryURL, repository.RepologyName, repository.Path)
		},
	)
}

func handleAutoBumpRepository(cfg *Config, autoBuild bool, assumeYes bool, repoURL, currentRepo, repositoryPath string) error {
	GlobalAssumeYes = true
	defer func() { GlobalAssumeYes = false }()

	// Ensure log directory and file exist with correct permissions
	logDir := filepath.Dir(BumpLogFile)
	if _, err := os.Stat(logDir); os.IsNotExist(err) {
		if os.Geteuid() == 0 {
			_ = os.MkdirAll(logDir, 0755)
		} else {
			_ = RootExec.Run(exec.Command("mkdir", "-p", logDir))
		}
	}

	// Try to open first
	logFile, err := os.OpenFile(BumpLogFile, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0644)
	if err != nil && os.Geteuid() != 0 {
		// If fails and not root, try to create/fix via sudo
		_ = RootExec.Run(exec.Command("touch", BumpLogFile))
		_ = RootExec.Run(exec.Command("chmod", "666", BumpLogFile)) // Make writable for now
		logFile, err = os.OpenFile(BumpLogFile, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0644)
	}

	if err != nil {
		fmt.Printf("Warning: failed to open global log file %s: %v\n", BumpLogFile, err)
	} else {
		// Ensure it's closed on return
		defer logFile.Close()
	}

	logMsg := func(format string, a ...interface{}) {
		msg := fmt.Sprintf(format, a...)
		fmt.Print(msg)
		if logFile != nil {
			fmt.Fprintf(logFile, "[%s] %s", time.Now().Format("2006-01-02 15:04:05"), msg)
		}
	}

	// Load pkgsets for possible batch updates (e.g. linux kernel set)
	sets, err := loadPkgsets()
	if err != nil {
		fmt.Printf("Warning: failed to load pkgsets: %v\n", err)
	}

	colArrow.Print("-> ")
	colNote.Printf("Fetching outdated packages from Repology\n")

	resp, err := simpleHTTPClient().Get(repoURL)
	if err != nil {
		return fmt.Errorf("failed to fetch from Repology: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("Repology API returned status: %d", resp.StatusCode)
	}

	var projects map[string][]RepologyEntry
	if err := json.NewDecoder(resp.Body).Decode(&projects); err != nil {
		return fmt.Errorf("failed to decode Repology JSON: %v", err)
	}

	if len(projects) == 0 {
		colSuccess.Println("No outdated packages found.")
		return nil
	}

	bumpIgnores, err := loadBumpIgnoreList()
	if err != nil {
		colWarn.Printf("Warning: failed to read bump ignore list %s: %v\n", BumpIgnoreFile, err)
		bumpIgnores = make(map[string]bumpIgnoreEntry)
	}
	ignoreListChanged := false
	var candidates []AutoBumpCandidate
	// Repology projects with no recipe or package set of the mapped name:
	// project -> "name tried\tRepology version".
	unmatched := make(map[string]string)

	// Sort project names to scan deterministically
	var projectNames []string
	for proj := range projects {
		projectNames = append(projectNames, proj)
	}
	sort.Strings(projectNames)

	for _, project := range projectNames {
		entries := projects[project]
		// Map name to repo convention (python:chardet -> python-chardet)
		pkgName := strings.ReplaceAll(project, ":", "-")

		// Specific name tweaks
		// Works for pkgname or pkgset
		switch pkgName {
		case "libtorrent-rasterbar":
			pkgName = "libtorrent"
		case "cairomm":
			pkgName = "libcairomm1"
		case "hatchling":
			pkgName = "python-hatchling"
		case "legendary-heroic":
			pkgName = "legendary"
		case "zerotier-one":
			pkgName = "zerotier"
		case "pcsc-lite":
			pkgName = "pcsclite"
		case "aom":
			pkgName = "libaom"
		case "intel-microcode":
			pkgName = "intel-ucode"
		case "openal-soft":
			pkgName = "openal"
		case "maturin":
			pkgName = "python-maturin"
		case "pip":
			pkgName = "python-pip"
		case "python-cython":
			pkgName = "cython"
		case "gnupg":
			pkgName = "gnupg2"
		case "lcms":
			pkgName = "lcms2"
		case "highway-simd-library":
			pkgName = "highway"
		case "tabby-terminal":
			pkgName = "tabby"
		case "minizip-ng":
			pkgName = "minizip"
		case "manpages":
			pkgName = "man-pages"
		case "gnumpc":
			pkgName = "mpc"
		case "elfutils":
			pkgName = "libelf"
		case "webkitgtk":
			// Repology's project covers the webkit2gtk source recipe. The
			// "-4.1" name is an API/output identity, not the recipe directory.
			pkgName = "webkit2gtk"
		case "tiff":
			pkgName = "libtiff"
		case "catch":
			pkgName = "catch2"
		case "xrdb":
			pkgName = "xorg-xrdb"
		case "xset":
			pkgName = "xorg-xset"
		case "xsetroot":
			pkgName = "xorg-xsetroot"
		case "tcl-lang":
			pkgName = "tcl"
		case "adventuregamestudio":
			pkgName = "ags"
		case "cosmic-icons":
			pkgName = "cosmic-icon-theme"
		case "xmodmap":
			pkgName = "xorg-xmodmap"
		case "xwininfo":
			pkgName = "xorg-xwininfo"
		case "tesseract-ocr":
			pkgName = "tesseract"
		case "vte":
			pkgName = "vte3"
		case "vulkan-loader":
			pkgName = "vulkan-icd-loader"
		case "udisks":
			pkgName = "udisks2"
		case "spectacle-kde":
			pkgName = "spectacle"
		case "procps":
			pkgName = "procps-ng"
		case "solid-hardware-abstraction":
			pkgName = "solid"
		case "dolphin-fm":
			pkgName = "dolphin"
		case "fd-find":
			pkgName = "fd"
		case "gstreamer-orc":
			pkgName = "orc"
		case "fonttools":
			pkgName = "python-fonttools"
		case "libfuse":
			pkgName = "fuse3"
		case "userspace-rcu":
			pkgName = "liburcu"
		case "ark-archiver":
			pkgName = "ark"
		case "xfce-exo":
			pkgName = "exo"
		case "eden-emulator":
			pkgName = "eden"
		case "fast-float":
			pkgName = "fast_float"
		case "cairo-graphics-library":
			pkgName = "cairo"
		case "utf8proc":
			pkgName = "libutf8proc"
		case "python-dbus-python":
			pkgName = "dbus-python"
		case "python-pyqt-builder":
			pkgName = "pyqt-builder"
		case "pacman-package-manager":
			pkgName = "pacman"
		case "discord-linux":
			pkgName = "discord"
		case "zig":
			pkgName = "zig-bin"
		case "python-python-dateutil":
			pkgName = "python-dateutil"
		case "cosmic-term":
			pkgName = "cosmic-terminal"
		case "inih":
			pkgName = "libinih"
		case "fusefs-sshfs":
			pkgName = "sshfs"
		case "game-music-emu":
			pkgName = "libgme"
		case "gmime":
			pkgName = "gmime3"
		case "uvicorn":
			pkgName = "python-uvicorn"
		case "a52dec":
			pkgName = "liba52"
                case "exiftool":
			pkgName = "perl-image-exiftool"
		}

		var newestVer string
		var develVer string
		var repologyCurrent string

		for _, e := range entries {
			if e.Status == "newest" {
				if newestVer == "" || compareVersions(e.Version, newestVer) > 0 {
					newestVer = e.Version
				}
			}
			if e.Status == "devel" {
				if develVer == "" || compareVersions(e.Version, develVer) > 0 {
					develVer = e.Version
				}
			}
			if e.Repo == currentRepo {
				if repologyCurrent == "" || compareVersions(e.Version, repologyCurrent) > 0 {
					repologyCurrent = e.Version
				}
			}
		}

		newVer := newestVer
		if pkgName == "wine" && develVer != "" {
			newVer = develVer
		} else if newVer == "" {
			newVer = develVer
		}

		// Package-specific version tweaks
		newVer = tweakVersion(pkgName, newVer)
		repologyCurrent = tweakVersion(pkgName, repologyCurrent)

		if newVer == "" {
			continue // Should not happen if it's outdated
		}

		// Double check actual local version
		curVer, isPkgSet, err := autoBumpLocalVersion(pkgName, sets, repositoryPath)
		if err != nil {
			if autoBumpRecipeMissing(pkgName, sets, repositoryPath) {
				colWarn.Printf(">> [NO MATCH] Repology project %s maps to %s, which is no recipe here: add a case to the auto-bump name switch\n", project, pkgName)
				unmatched[project] = pkgName + "\t" + newVer
			} else {
				colWarn.Printf("Skipping %s: could not determine local version: %v\n", pkgName, err)
			}
			continue
		}

		fmt.Printf("Found: %s (Local: %s | Repology: %s | Target: %s)\n", pkgName, curVer, repologyCurrent, newVer)

		if curVer == newVer {
			colSuccess.Printf(">> [SKIP] %s is already at %s locally.\n", pkgName, newVer)
			continue
		}

		if ignored, ok := bumpIgnores[pkgName]; ok {
			if ignored.Version == newVer {
				colNote.Printf(">> [SKIP] %s %s is blacklisted until Repology changes.\n", pkgName, newVer)
				continue
			}
			delete(bumpIgnores, pkgName)
			ignoreListChanged = true
		}

		candidates = append(candidates, AutoBumpCandidate{
			PkgName:         pkgName,
			CurVersion:      curVer,
			NewVersion:      newVer,
			RepologyCurrent: repologyCurrent,
			IsPkgSet:        isPkgSet,
		})
	}

	if len(unmatched) > 0 {
		names := make([]string, 0, len(unmatched))
		for project := range unmatched {
			names = append(names, project)
		}
		sort.Strings(names)
		colArrow.Print("-> ")
		colWarn.Printf("%d Repology project(s) match no recipe here and were not bumped: %s\n", len(names), strings.Join(names, ", "))
		reportNewNoMatches(currentRepo, unmatched)
	}

	if len(candidates) == 0 {
		if ignoreListChanged {
			if err := saveBumpIgnoreList(bumpIgnores); err != nil {
				colWarn.Printf("Warning: failed to save bump ignore list %s: %v\n", BumpIgnoreFile, err)
			}
		}
		colSuccess.Println("No packages need to be bumped.")
		return nil
	}

	// Sort candidates alphabetically by PkgName for selection TUI
	sort.SliceStable(candidates, func(i, j int) bool {
		return candidates[i].PkgName < candidates[j].PkgName
	})
	// Then honour /etc/hokuto/hokuto.update, as `hokuto update` does, so
	// chains like "vulkan-headers vulkan-loader vulkan-tools" are bumped and
	// built in that order. Done before the list is shown so the numbers the
	// user picks match the order they are processed in.
	candidates = orderAutoBumpCandidates(candidates, sets, loadUpdateOrderChains())

	fmt.Println()
	colSuccess.Printf("--- %d Package(s) to Bump ---\n", len(candidates))
	for i, cand := range candidates {
		colArrow.Print("-> ")
		fmt.Printf("%2d) ", i+1)
		color.Bold.Printf("%s", cand.PkgName)
		fmt.Print(": ")
		colNote.Printf("%s -> %s\n", cand.CurVersion, cand.NewVersion)
	}

	var indices []int
	skipBuild := make(map[int]bool)
	var ok bool
	if assumeYes {
		for i := range candidates {
			indices = append(indices, i)
		}
		ok = true
	} else {
		var selection autoBumpSelection
		prompt := "Bump (a)ll, (s)kip repo, (q)uit, pick packages (numbers or -numbers), or blacklist versions (!numbers):"
		if autoBuild {
			prompt = "Bump (a)ll, (s)kip repo, (q)uit, pick packages (numbers or -numbers), bump without building (=numbers), or blacklist versions (!numbers):"
		}
		selection, ok = askForAutoBumpSelection(prompt, len(candidates))
		if selection.Skip {
			colNote.Println("Skipping repository.")
			return nil
		}
		indices = selection.Selected
		for _, idx := range selection.NoBuild {
			skipBuild[idx] = true
		}
		if ok && len(selection.Blacklist) > 0 {
			now := time.Now()
			for _, idx := range selection.Blacklist {
				cand := candidates[idx]
				bumpIgnores[cand.PkgName] = bumpIgnoreEntry{
					Package:         cand.PkgName,
					Version:         cand.NewVersion,
					RepologyCurrent: cand.RepologyCurrent,
					AddedAt:         now,
				}
				colNote.Printf(">> [BLACKLIST] %s %s ignored until Repology changes.\n", cand.PkgName, cand.NewVersion)
			}
			ignoreListChanged = true
		}
	}

	if !ok {
		colNote.Println("Bump canceled by user.")
		return nil
	}

	if ignoreListChanged {
		if err := saveBumpIgnoreList(bumpIgnores); err != nil {
			colWarn.Printf("Warning: failed to save bump ignore list %s: %v\n", BumpIgnoreFile, err)
		}
	}

	if len(indices) == 0 {
		colSuccess.Println("No packages selected to bump.")
		return nil
	}

	var successfullyBumped []string
	var failedBumps []string
	var successfullyBuilt []string
	var failedBuilds []string
	var toBuild []string

	for _, idx := range indices {
		cand := candidates[idx]
		pkgName := cand.PkgName
		curVer := cand.CurVersion
		newVer := cand.NewVersion
		isPkgSet := cand.IsPkgSet

		colNote.Printf(">> [BUMPING] %s to %s\n", pkgName, newVer)
		var bumpErr error
		if isPkgSet {
			bumpErr = handleSetBumpCommand(pkgName, curVer, newVer, "", false, cfg)
		} else {
			bumpErr = handleSingleBumpCommand(pkgName, newVer, "", false, cfg)
		}

		if bumpErr != nil {
			colError.Printf(">> [ERROR] bump failed for %s: %v\n", pkgName, bumpErr)
			failedBumps = append(failedBumps, pkgName)
			logMsg("BUMP_FAILED: %s to %s: %v\n", pkgName, newVer, bumpErr)
		} else {
			colSuccess.Printf(">> [SUCCESS] %s updated.\n", pkgName)
			successfullyBumped = append(successfullyBumped, pkgName)
			logMsg("BUMP_SUCCESS: %s: %s -> %s\n", pkgName, curVer, newVer)

			if autoBuild && skipBuild[idx] {
				colNote.Printf(">> [SKIP BUILD] %s bumped only, as selected.\n", pkgName)
			} else if autoBuild {
				if isPkgSet {
					toBuild = append(toBuild, sets[pkgName]...)
				} else {
					toBuild = append(toBuild, pkgName)
				}
			}
		}
		fmt.Println("------------------------------------------------")
	}

	// Then the successful bumps are built together. The build's ABI check
	// (it publishes with --index) logs here, and the hint is printed once
	// at the end.
	abiRebuildLog, abiRebuildHintDeferred, lastABIRebuildLibs = logMsg, true, nil
	defer func() { abiRebuildLog, abiRebuildHintDeferred = func(string, ...interface{}) {}, false }()
	if autoBuild && len(toBuild) > 0 {
		successfullyBuilt, failedBuilds = buildBumpedPackages(toBuild, cfg)
		// Unattended: rebuild would otherwise try them again every round.
		if assumeYes {
			blacklistFailedBuilds(failedBuilds, "", recipeRelease, ownBuildFailed)
		}
		for _, pkgName := range successfullyBuilt {
			colSuccess.Printf(">> [SUCCESS] %s built.\n", pkgName)
			logMsg("BUILD_SUCCESS: %s\n", pkgName)
		}
		for _, pkgName := range failedBuilds {
			colError.Printf(">> [ERROR] build failed for %s\n", pkgName)
			logMsg("BUILD_FAILED: %s\n", pkgName)
		}
	}

	// Published packages linked against a library these builds dropped got a
	// revision bump from the builds' ABI check, to be rebuilt by
	// `hokuto update --build-missing-binaries`.
	abiLibs := lastABIRebuildLibs

	// If build was requested and some packages were built, run upload --sync
	if autoBuild && len(successfullyBuilt) > 0 {
		// upload --sync must see the new database immediately, so this one
		// refresh is synchronous, but remains silent like the background hook.
		_ = generatePkgDBQuiet(cfg)
		colArrow.Print("-> ")
		colNote.Println("Builds complete. Running upload --sync")
		if err := handleUploadCommand([]string{"--sync"}, cfg); err != nil {
			colError.Printf("Warning: upload --sync failed: %v\n", err)
			logMsg("UPLOAD_SYNC_FAILED: %v\n", err)
		} else {
			logMsg("UPLOAD_SYNC_SUCCESS\n")
		}
	}

	// Final Summary to log
	logMsg("=== Auto-Bump Work Complete ===\n")
	logMsg("Successfully bumped: %v\n", successfullyBumped)
	if len(failedBumps) > 0 {
		logMsg("Failed bumps: %v\n", failedBumps)
	}
	if autoBuild {
		logMsg("Successfully built: %v\n", successfullyBuilt)
		if len(failedBuilds) > 0 {
			logMsg("Failed builds: %v\n", failedBuilds)
		}
	}
	logMsg("================================\n")

	colSuccess.Println("=== Work Complete ===")
	printABIRebuildHint(abiLibs)
	return nil
}

// tweakVersion maps external repository version formats (e.g. from Repology/Arch Linux)
// to local version format schemes for specific packages.
func tweakVersion(pkgName, ver string) string {
	switch pkgName {
	case "openssh":
		// Repology often reports openssh versions with an underscore (10.3_p1)
		// while the actual version used by openssh and our repo is 10.3p1.
		return strings.ReplaceAll(ver, "_p", "p")
	case "imagemagick":
		// Upstream tags releases as 7.1.2-27. Repology has reported the
		// patch level as 7.1.2-27, 7.1.2.27 and 7.1.2_32 over time.
		if m := imagemagickVersionRe.FindStringSubmatch(ver); m != nil {
			return m[1] + "-" + m[2]
		}
	}
	return ver
}

var imagemagickVersionRe = regexp.MustCompile(`^(\d+\.\d+\.\d+)[-._](\d+)$`)
