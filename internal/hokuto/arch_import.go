package hokuto

import (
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
	"strings"
	"time"
)

var errImportPackageNotFound = errors.New("import package not found")

func isImportPackageNotFound(err error) bool {
	return errors.Is(err, errImportPackageNotFound)
}

// PKGBUILDInfo holds parsed information from a PKGBUILD
type PKGBUILDInfo struct {
	PkgBase     string
	Version     string
	URL         string
	Description string
	License     string
	Sources     []string
	Depends     []string
	MakeDepends []string
	PrepareFunc string
	BuildFunc   string
	PackageFunc string
	SplitFuncs  []PKGBUILDFunction
}

type PKGBUILDFunction struct {
	Name    string
	Package string
	Body    string
	Depends []string
}

// fetchPKGBUILD downloads the PKGBUILD from Arch or AUR
func fetchPKGBUILD(pkgName string, source string) (string, string, string, error) {
	client := &http.Client{Timeout: 15 * time.Second}
	var packageURL, sourceRef, repository string

	if source == "AUR" {
		// AUR PKGBUILD URL format
		packageURL = fmt.Sprintf("https://aur.archlinux.org/cgit/aur.git/plain/PKGBUILD?h=%s", pkgName)
	} else {
		pkgBase, releaseRef, repo, err := fetchArchPackageRelease(client, pkgName)
		if err != nil {
			return "", "", "", err
		}
		sourceRef = releaseRef
		repository = repo
		packageURL = fmt.Sprintf("https://gitlab.archlinux.org/archlinux/packaging/packages/%s/-/raw/%s/PKGBUILD",
			url.PathEscape(pkgBase), url.PathEscape(releaseRef))
	}

	resp, err := client.Get(packageURL)
	if err != nil {
		return "", "", "", fmt.Errorf("failed to fetch PKGBUILD: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != 200 {
		if source == "AUR" && resp.StatusCode == http.StatusNotFound {
			return "", "", "", fmt.Errorf("%w: AUR package %s", errImportPackageNotFound, pkgName)
		}
		return "", "", "", fmt.Errorf("PKGBUILD not found at release %s (HTTP %d): %s", sourceRef, resp.StatusCode, packageURL)
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", "", "", fmt.Errorf("failed to read PKGBUILD: %w", err)
	}

	return string(body), sourceRef, repository, nil
}

func fetchArchPackageRelease(client *http.Client, pkgName string) (string, string, string, error) {
	apiURL := "https://archlinux.org/packages/search/json/?name=" + url.QueryEscape(pkgName)
	resp, err := client.Get(apiURL)
	if err != nil {
		return "", "", "", fmt.Errorf("failed to query Arch package release: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", "", "", fmt.Errorf("failed to query Arch package release (HTTP %d)", resp.StatusCode)
	}

	var result struct {
		Results []struct {
			PkgName string `json:"pkgname"`
			PkgBase string `json:"pkgbase"`
			PkgVer  string `json:"pkgver"`
			PkgRel  string `json:"pkgrel"`
			Epoch   int    `json:"epoch"`
			Repo    string `json:"repo"`
		} `json:"results"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return "", "", "", fmt.Errorf("failed to decode Arch package release: %w", err)
	}
	for _, pkg := range result.Results {
		if pkg.PkgName != pkgName {
			continue
		}
		if pkg.PkgBase == "" || pkg.PkgVer == "" || pkg.PkgRel == "" {
			return "", "", "", fmt.Errorf("Arch package release metadata for %s is incomplete", pkgName)
		}
		return pkg.PkgBase, archReleaseTag(pkg.Epoch, pkg.PkgVer, pkg.PkgRel), pkg.Repo, nil
	}
	return "", "", "", fmt.Errorf("%w: Arch package %s was not found in an official repository", errImportPackageNotFound, pkgName)
}

// archReleaseTag builds the git tag an Arch packaging repository uses for a
// release.
//
// The tag is pkgver-pkgrel, prefixed with the epoch whenever the package has
// one: zlib 1.3.2-3 at epoch 1 is tagged 1-1.3.2-3, not 1.3.2-3. Arch writes
// the epoch with a trailing dash rather than the usual colon because a colon
// cannot appear in a git ref. Omitting it does not fall back to anything, it
// simply 404s.
func archReleaseTag(epoch int, pkgver, pkgrel string) string {
	if epoch > 0 {
		return fmt.Sprintf("%d-%s-%s", epoch, pkgver, pkgrel)
	}
	return pkgver + "-" + pkgrel
}

func archPackageFileURL(pkgName, source, fileName string) (string, error) {
	return archPackageFileURLAtRef(pkgName, source, fileName, "main")
}

func archPackageFileURLAtRef(pkgName, source, fileName, sourceRef string) (string, error) {
	clean := filepath.ToSlash(filepath.Clean(fileName))
	if clean == "." || clean == "" || strings.HasPrefix(clean, "../") || strings.HasPrefix(clean, "/") {
		return "", fmt.Errorf("unsafe local PKGBUILD source path %q", fileName)
	}
	parts := strings.Split(clean, "/")
	for i, part := range parts {
		parts[i] = url.PathEscape(part)
	}
	escapedPath := strings.Join(parts, "/")
	if source == "AUR" {
		return fmt.Sprintf(aurPlainURL, escapedPath, url.QueryEscape(pkgName)), nil
	}
	if sourceRef == "" {
		sourceRef = "main"
	}
	return fmt.Sprintf("https://gitlab.archlinux.org/archlinux/packaging/packages/%s/-/raw/%s/%s",
		url.PathEscape(pkgName), url.PathEscape(sourceRef), escapedPath), nil
}

func downloadArchPackageFile(pkgName, source, sourceRef, fileName, destination string) error {
	fileURL, err := archPackageFileURLAtRef(pkgName, source, fileName, sourceRef)
	if err != nil {
		return err
	}
	client := &http.Client{Timeout: 30 * time.Second}
	resp, err := client.Get(fileURL)
	if err != nil {
		return fmt.Errorf("failed to fetch %s: %w", fileName, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("failed to fetch %s (HTTP %d)", fileName, resp.StatusCode)
	}
	if err := os.MkdirAll(filepath.Dir(destination), 0o755); err != nil {
		return err
	}
	tmp := destination + ".part"
	out, err := os.Create(tmp)
	if err != nil {
		return err
	}
	_, copyErr := io.Copy(out, resp.Body)
	closeErr := out.Close()
	if copyErr != nil {
		_ = os.Remove(tmp)
		return copyErr
	}
	if closeErr != nil {
		_ = os.Remove(tmp)
		return closeErr
	}
	if err := os.Rename(tmp, destination); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

// aurPlainURL serves single files of an AUR package.
var aurPlainURL = "https://aur.archlinux.org/cgit/aur.git/plain/%s?h=%s"

// aurRepositoryURL is where the AUR's git repositories live.
var aurRepositoryURL = "https://aur.archlinux.org/%s.git"

// aurCheckout clones an AUR package at most once, and only when needed.
type aurCheckout struct {
	dir  string
	err  error
	done bool
}

func (c *aurCheckout) path(pkgName string) (string, error) {
	if !c.done {
		c.done = true
		if c.dir, c.err = os.MkdirTemp("", "hokuto-aur-"); c.err == nil {
			cmd := exec.Command("git", "clone", "--quiet", "--depth=1", "--",
				fmt.Sprintf(aurRepositoryURL, url.PathEscape(pkgName)), c.dir)
			if out, err := cmd.CombinedOutput(); err != nil {
				c.err = fmt.Errorf("git clone failed: %s", strings.TrimSpace(string(out)))
			}
		}
	}
	return c.dir, c.err
}

func (c *aurCheckout) remove() {
	if c.dir != "" {
		_ = os.RemoveAll(c.dir)
	}
}

// fetchImportFile downloads one local source of a PKGBUILD. The AUR's web
// front end can refuse or fail where git still works, so that is tried next.
func fetchImportFile(pkgName, source, sourceRef, clean, destination string, aur *aurCheckout) error {
	// Also rejects paths that would leave the package directory.
	if _, err := archPackageFileURLAtRef(pkgName, source, clean, sourceRef); err != nil {
		return err
	}
	httpErr := downloadArchPackageFile(pkgName, source, sourceRef, clean, destination)
	if httpErr == nil || source != "AUR" {
		return httpErr
	}
	dir, err := aur.path(pkgName)
	if err != nil {
		return fmt.Errorf("%w (%v)", httpErr, err)
	}
	from := filepath.Join(dir, filepath.FromSlash(clean))
	// Only a plain file: a symlink in the repository could point anywhere.
	if info, err := os.Lstat(from); err != nil || !info.Mode().IsRegular() {
		return fmt.Errorf("%w (not a file in the AUR repository)", httpErr)
	}
	data, err := os.ReadFile(from)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(destination), 0o755); err != nil {
		return err
	}
	return os.WriteFile(destination, data, 0o644)
}

func materializeArchLocalSources(info *PKGBUILDInfo, pkgName, source, sourceRef, pkgDir string) error {
	aurClone := &aurCheckout{}
	defer aurClone.remove()
	for i, item := range info.Sources {
		if isRemoteImportSource(item) || strings.HasPrefix(item, "files/") {
			continue
		}
		// Renamed remote sources have already been translated to "URL -> name".
		if fields := strings.Fields(item); len(fields) >= 3 && fields[len(fields)-2] == "->" && isRemoteImportSource(fields[0]) {
			continue
		}
		clean := filepath.ToSlash(filepath.Clean(item))
		destination := filepath.Join(pkgDir, "files", filepath.FromSlash(clean))
		colArrow.Print("-> ")
		colSuccess.Printf("Downloading PKGBUILD file %s\n", item)
		if err := fetchImportFile(pkgName, source, sourceRef, clean, destination, aurClone); err != nil {
			// One missing asset should not lose the whole import. The
			// source entry stays, so a build cannot silently go without it.
			colArrow.Print("-> ")
			colWarn.Printf("Warning: %v; add it by hand as %s\n", err, destination)
		}
		info.Sources[i] = "files/" + clean
	}
	return nil
}

// parsePKGBUILD extracts relevant information from PKGBUILD content
func parsePKGBUILD(content string, pkgName string) (*PKGBUILDInfo, error) {
	info := &PKGBUILDInfo{}
	variables := extractPKGBUILDVariables(content)
	info.PkgBase = variables["pkgbase"]
	if info.PkgBase == "" {
		info.PkgBase = pkgName
	}

	// Extract pkgver
	info.Version = variables["pkgver"]
	info.URL = variables["url"]
	info.Description = variables["pkgdesc"]
	licenses := extractBashArray(content, "license")
	if len(licenses) > 0 {
		for i := range licenses {
			licenses[i] = expandPKGBUILDVariables(licenses[i], variables)
		}
		info.License = strings.Join(licenses, ", ")
	} else {
		info.License = variables["license"]
	}

	// Extract source array (handle multi-line)
	info.Sources = extractBashArray(content, "source")

	// Extract depends array
	info.Depends = extractBashArray(content, "depends")

	// Extract makedepends array
	info.MakeDepends = extractBashArray(content, "makedepends")

	packageNames := extractBashArray(content, "pkgname")
	for _, fn := range extractBashFunctions(content) {
		fn.Body = expandPKGBUILDVariables(fn.Body, variables)
		switch fn.Name {
		case "prepare":
			info.PrepareFunc = fn.Body
		case "build":
			info.BuildFunc = fn.Body
		case "package":
			info.PackageFunc = fn.Body
		default:
			if !strings.HasPrefix(fn.Name, "package_") {
				continue
			}
			suffix := strings.TrimPrefix(fn.Name, "package_")
			splitName := suffix
			for _, candidate := range packageNames {
				if candidate == suffix || strings.ReplaceAll(candidate, "-", "_") == suffix {
					splitName = candidate
					break
				}
			}
			fn.Package = splitName
			fn.Depends = extractBashArray(fn.Body, "depends")
			if splitName == pkgName && info.PackageFunc == "" {
				info.PackageFunc = fn.Body
				if len(fn.Depends) > 0 {
					info.Depends = append([]string(nil), fn.Depends...)
				}
				continue
			}
			info.SplitFuncs = append(info.SplitFuncs, fn)
		}
	}

	// Replace variable references in sources
	// Replace variable references in sources
	for i, src := range info.Sources {
		// Keep direct pkgver references tied to Hokuto's version placeholder.
		src = strings.ReplaceAll(src, "${pkgver}", "${version}")
		src = strings.ReplaceAll(src, "$pkgver", "${version}")
		src = expandPKGBUILDVariables(src, variables)
		if info.PkgBase != "" {
			first := string([]rune(info.PkgBase)[0])
			src = strings.ReplaceAll(src, "${pkgbase::1}", first)
			src = strings.ReplaceAll(src, "${pkgbase}", info.PkgBase)
			src = strings.ReplaceAll(src, "$pkgbase", info.PkgBase)
		}
		src = strings.ReplaceAll(src, "${pkgname}", pkgName)
		src = strings.ReplaceAll(src, "$pkgname", pkgName)

		// Convert Arch-style renaming "filename::URL" to Hokuto-style "URL -> filename"
		if filename, sourceURL, ok := splitArchRenamedSource(src); ok {
			src = fmt.Sprintf("%s -> %s", sourceURL, filename)
		}

		info.Sources[i] = src
	}

	return info, nil
}

func extractPKGBUILDVariables(content string) map[string]string {
	variables := make(map[string]string)
	re := regexp.MustCompile(`(?m)^([A-Za-z_][A-Za-z0-9_]*)=([^\n]*)$`)
	for _, match := range re.FindAllStringSubmatch(content, -1) {
		value := strings.TrimSpace(match[2])
		if strings.HasPrefix(value, "(") {
			continue
		}
		value = strings.Trim(value, `"'`)
		variables[match[1]] = expandPKGBUILDVariables(value, variables)
	}
	// Resolve forward references and chained assignments with a bounded pass.
	for range 10 {
		changed := false
		for name, value := range variables {
			expanded := expandPKGBUILDVariables(value, variables)
			if expanded != value {
				variables[name] = expanded
				changed = true
			}
		}
		if !changed {
			break
		}
	}
	return variables
}

func expandPKGBUILDVariables(value string, variables map[string]string) string {
	caseModification := regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)(,,|\^\^|,|\^)\}`)
	value = caseModification.ReplaceAllStringFunc(value, func(expr string) string {
		parts := caseModification.FindStringSubmatch(expr)
		resolved, ok := variables[parts[1]]
		if !ok {
			return expr
		}
		switch parts[2] {
		case ",,":
			return strings.ToLower(resolved)
		case "^^":
			return strings.ToUpper(resolved)
		case ",":
			runes := []rune(resolved)
			if len(runes) > 0 {
				runes[0] = []rune(strings.ToLower(string(runes[0])))[0]
			}
			return string(runes)
		case "^":
			runes := []rune(resolved)
			if len(runes) > 0 {
				runes[0] = []rune(strings.ToUpper(string(runes[0])))[0]
			}
			return string(runes)
		default:
			return expr
		}
	})

	substring := regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)::([0-9]+)\}`)
	value = substring.ReplaceAllStringFunc(value, func(expr string) string {
		parts := substring.FindStringSubmatch(expr)
		resolved, ok := variables[parts[1]]
		if !ok {
			return expr
		}
		length := 0
		fmt.Sscanf(parts[2], "%d", &length)
		runes := []rune(resolved)
		if length < len(runes) {
			runes = runes[:length]
		}
		return string(runes)
	})

	replacement := regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)/(\/)?([^/]*)/([^}]*)\}`)
	value = replacement.ReplaceAllStringFunc(value, func(expr string) string {
		parts := replacement.FindStringSubmatch(expr)
		resolved, ok := variables[parts[1]]
		if !ok {
			return expr
		}
		if parts[2] == "/" {
			return strings.ReplaceAll(resolved, parts[3], parts[4])
		}
		return strings.Replace(resolved, parts[3], parts[4], 1)
	})

	braced := regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)\}`)
	value = braced.ReplaceAllStringFunc(value, func(expr string) string {
		name := braced.FindStringSubmatch(expr)[1]
		if resolved, ok := variables[name]; ok {
			return resolved
		}
		return expr
	})
	unbraced := regexp.MustCompile(`\$([A-Za-z_][A-Za-z0-9_]*)`)
	return unbraced.ReplaceAllStringFunc(value, func(expr string) string {
		name := expr[1:]
		if resolved, ok := variables[name]; ok {
			return resolved
		}
		return expr
	})
}

func extractBashScalar(content, name string) string {
	pattern := fmt.Sprintf(`(?m)^[ \t]*%s=([^\n#]+)`, regexp.QuoteMeta(name))
	match := regexp.MustCompile(pattern).FindStringSubmatch(content)
	if len(match) < 2 {
		return ""
	}
	return strings.Trim(strings.TrimSpace(match[1]), `"'`)
}

func splitArchRenamedSource(source string) (string, string, bool) {
	idx := strings.Index(source, "::")
	if idx <= 0 {
		return "", "", false
	}
	filename, sourceURL := source[:idx], source[idx+2:]
	if !isRemoteImportSource(sourceURL) {
		return "", "", false
	}
	return filename, sourceURL, true
}

func isRemoteImportSource(source string) bool {
	for _, prefix := range []string{"http://", "https://", "ftp://", "git+", "svn+", "hg+"} {
		if strings.HasPrefix(source, prefix) {
			return true
		}
	}
	return false
}

// extractBashArray extracts values from a bash array declaration
func extractBashArray(content string, arrayName string) []string {
	var result []string

	// Match array declaration (single or multi-line)
	// Use ^\s* to ensure we match the variable definition at the start of a line
	// preventing 'depends' from matching 'makedepends'.
	pattern := fmt.Sprintf(`(?ms)^\s*%s=\((.*?)\)`, arrayName)
	re := regexp.MustCompile(pattern)
	match := re.FindStringSubmatch(content)

	if len(match) < 2 {
		return result
	}

	arrayContent := match[1]

	// Split by whitespace and newlines, respecting quotes
	var current strings.Builder
	inQuote := false
	inComment := false
	quoteChar := rune(0)
	appendValue := func(value string) {
		result = append(result, expandBashBraceWord(value)...)
	}

	for _, ch := range arrayContent {
		// A comment runs to the end of the line. Arch groups long source
		// arrays with them, and without this every word of "# BEGIN managed
		// sources" is taken for a source file name.
		if inComment {
			if ch == '\n' {
				inComment = false
			}
			continue
		}

		if (ch == '"' || ch == '\'') && !inQuote {
			inQuote = true
			quoteChar = ch
			continue
		} else if ch == quoteChar && inQuote {
			inQuote = false
			quoteChar = 0
			continue
		}

		// Outside quotes, '#' opens a comment only at the start of a word.
		// Mid-word it is ordinary text, which matters because that is how a
		// URL fragment is written: the git sources in the same arrays look
		// like git+https://example.com/x.git#tag=v1.
		if !inQuote && ch == '#' && current.Len() == 0 {
			inComment = true
			continue
		}

		if inQuote {
			current.WriteRune(ch)
		} else if ch != ' ' && ch != '\n' && ch != '\t' {
			current.WriteRune(ch)
		} else if current.Len() > 0 {
			appendValue(current.String())
			current.Reset()
		}
	}

	if current.Len() > 0 {
		appendValue(current.String())
	}

	return result
}

func expandBashBraceWord(word string) []string {
	open, close := -1, -1
	var choices []string
	for searchFrom := 0; searchFrom < len(word); {
		relOpen := strings.IndexByte(word[searchFrom:], '{')
		if relOpen < 0 {
			break
		}
		candidateOpen := searchFrom + relOpen
		depth := 0
		candidateClose := -1
		for i := candidateOpen; i < len(word); i++ {
			switch word[i] {
			case '{':
				depth++
			case '}':
				depth--
				if depth == 0 {
					candidateClose = i
					i = len(word)
				}
			}
		}
		if candidateClose < 0 {
			break
		}

		var candidateChoices []string
		start, nested := 0, 0
		body := word[candidateOpen+1 : candidateClose]
		for i := 0; i <= len(body); i++ {
			if i < len(body) {
				switch body[i] {
				case '{':
					nested++
				case '}':
					nested--
				case ',':
					if nested != 0 {
						continue
					}
				default:
					continue
				}
				if body[i] != ',' || nested != 0 {
					continue
				}
			}
			candidateChoices = append(candidateChoices, body[start:i])
			start = i + 1
		}
		if len(candidateChoices) >= 2 {
			open, close, choices = candidateOpen, candidateClose, candidateChoices
			break
		}
		searchFrom = candidateClose + 1
	}
	if open < 0 {
		return []string{word}
	}

	prefix, suffix := word[:open], word[close+1:]
	var expanded []string
	for _, choice := range choices {
		expanded = append(expanded, expandBashBraceWord(prefix+choice+suffix)...)
	}
	return expanded
}

// extractBashFunction extracts the body of a bash function
func extractBashFunction(content string, funcName string) string {
	for _, fn := range extractBashFunctions(content) {
		if fn.Name == funcName {
			return fn.Body
		}
	}
	return ""
}

func extractBashFunctions(content string) []PKGBUILDFunction {
	re := regexp.MustCompile(`(?m)^[ \t]*([A-Za-z0-9_+.-]+)[ \t]*\([ \t]*\)[ \t]*\{`)
	matches := re.FindAllStringSubmatchIndex(content, -1)
	var functions []PKGBUILDFunction
	for _, match := range matches {
		name := content[match[2]:match[3]]
		open := match[1] - 1
		depth := 0
		inSingle, inDouble, escaped, comment := false, false, false, false
		end := -1
		for i := open; i < len(content); i++ {
			ch := content[i]
			if comment {
				if ch == '\n' {
					comment = false
				}
				continue
			}
			if escaped {
				escaped = false
				continue
			}
			if ch == '\\' && !inSingle {
				escaped = true
				continue
			}
			if ch == '\'' && !inDouble {
				inSingle = !inSingle
				continue
			}
			if ch == '"' && !inSingle {
				inDouble = !inDouble
				continue
			}
			if inSingle || inDouble {
				continue
			}
			if ch == '#' && (i == 0 || content[i-1] == ' ' || content[i-1] == '\t' || content[i-1] == '\n') {
				comment = true
				continue
			}
			switch ch {
			case '{':
				depth++
			case '}':
				depth--
				if depth == 0 {
					end = i
				}
			}
			if end >= 0 {
				break
			}
		}
		if end > open {
			functions = append(functions, PKGBUILDFunction{Name: name, Body: dedentShellBody(content[open+1 : end])})
		}
	}
	return functions
}

func dedentShellBody(body string) string {
	lines := strings.Split(strings.Trim(body, "\n\r"), "\n")
	indent := -1
	for _, line := range lines {
		if strings.TrimSpace(line) == "" {
			continue
		}
		width := len(line) - len(strings.TrimLeft(line, " \t"))
		if indent == -1 || width < indent {
			indent = width
		}
	}
	if indent > 0 {
		for i, line := range lines {
			if len(line) >= indent {
				lines[i] = line[indent:]
			}
		}
	}
	return strings.TrimSpace(strings.Join(lines, "\n"))
}

// generatePackageFromArch creates a package structure from Arch/AUR PKGBUILD
func generatePackageFromArch(pkgName string, source string, targetDir string) error {
	colArrow.Print("-> ")
	colSuccess.Printf("Searching %s for '%s'\n", source, pkgName)

	// Fetch PKGBUILD
	pkgbuild, sourceRef, repository, err := fetchPKGBUILD(pkgName, source)
	if err != nil {
		return fmt.Errorf("failed to fetch PKGBUILD: %w", err)
	}

	colArrow.Print("-> ")
	colSuccess.Println("Parsing PKGBUILD")

	// Parse PKGBUILD
	info, err := parsePKGBUILD(pkgbuild, pkgName)
	if err != nil {
		return fmt.Errorf("failed to parse PKGBUILD: %w", err)
	}

	if info.Version == "" {
		return fmt.Errorf("could not extract version from PKGBUILD")
	}

	// Determine package directory
	var pkgDir string
	if targetDir != "" {
		pkgDir = filepath.Join(targetDir, pkgName)
	} else {
		if newPackageDir == "" {
			return fmt.Errorf("newPackageDir is not set")
		}
		pkgDir = filepath.Join(newPackageDir, pkgName)
	}

	if err := atomicPackageImport(pkgDir, pkgName, func(importDir string) error {
		return writeImportedPackageFiles(importDir, pkgName, source, sourceRef, repository, info)
	}); err != nil {
		return err
	}

	// Success messages
	colArrow.Print("-> ")
	colSuccess.Printf("Package %s created in %s\n", pkgName, pkgDir)
	colArrow.Print("-> ")
	colInfo.Printf("Version: %s 1\n", info.Version)
	if len(info.Sources) > 0 {
		colArrow.Print("-> ")
		colInfo.Printf("Sources: %d URLs added\n", len(info.Sources))
	}
	if len(info.Depends)+len(info.MakeDepends) > 0 {
		colArrow.Print("-> ")
		colInfo.Printf("Depends: %d packages\n", len(info.Depends)+len(info.MakeDepends))
	}
	if len(info.SplitFuncs) > 0 {
		colArrow.Print("-> ")
		colInfo.Printf("Split packages: %d preserved\n", len(info.SplitFuncs))
	}

	return nil
}

func atomicPackageImport(pkgDir, pkgName string, populate func(string) error) error {
	if fi, err := os.Stat(pkgDir); err == nil {
		if fi.IsDir() {
			return fmt.Errorf("package %s already exists at %s", pkgName, pkgDir)
		}
		return fmt.Errorf("path %s exists and is not a directory", pkgDir)
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("failed to inspect package path %s: %w", pkgDir, err)
	}

	parentDir := filepath.Dir(pkgDir)
	if err := os.MkdirAll(parentDir, 0o755); err != nil {
		return fmt.Errorf("failed to create package parent directory: %w", err)
	}
	importDir, err := os.MkdirTemp(parentDir, "."+filepath.Base(pkgDir)+".import-")
	if err != nil {
		return fmt.Errorf("failed to create temporary package directory: %w", err)
	}
	defer os.RemoveAll(importDir)

	if err := populate(importDir); err != nil {
		return err
	}
	if _, err := os.Stat(pkgDir); err == nil {
		return fmt.Errorf("package %s already exists at %s", pkgName, pkgDir)
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("failed to inspect package path %s: %w", pkgDir, err)
	}
	if err := os.Rename(importDir, pkgDir); err != nil {
		return fmt.Errorf("failed to publish imported package: %w", err)
	}
	return nil
}

func writeImportedPackageFiles(pkgDir, pkgName, source, sourceRef, repository string, info *PKGBUILDInfo) error {
	if err := materializeArchLocalSources(info, info.PkgBase, source, sourceRef, pkgDir); err != nil {
		return fmt.Errorf("failed to import local PKGBUILD source: %w", err)
	}

	// 1. Create version file
	versionContent := fmt.Sprintf("%s 1\n", info.Version)
	versionPath := filepath.Join(pkgDir, "version")
	if err := os.WriteFile(versionPath, []byte(versionContent), 0o644); err != nil {
		return fmt.Errorf("failed to create version file: %w", err)
	}

	// 2. Create .sources file (with placeholders)
	dotSourcesPath := filepath.Join(pkgDir, ".sources")
	dotSourcesContent := strings.Join(info.Sources, "\n")
	if dotSourcesContent != "" {
		dotSourcesContent += "\n"
	}
	if err := os.WriteFile(dotSourcesPath, []byte(dotSourcesContent), 0o644); err != nil {
		return fmt.Errorf("failed to create .sources file: %w", err)
	}

	// 3. Create sources file (with version substituted)
	sourcesPath := filepath.Join(pkgDir, "sources")
	sourcesContent := applySubstitutions(dotSourcesContent, info.Version, "1", pkgName, nil)
	if err := os.WriteFile(sourcesPath, []byte(sourcesContent), 0o644); err != nil {
		return fmt.Errorf("failed to create sources file: %w", err)
	}

	// 4. Create depends file
	dependsPath := filepath.Join(pkgDir, "depends")
	var dependsLines []string
	for _, dep := range info.Depends {
		dependsLines = append(dependsLines, dep)
	}
	for _, dep := range info.MakeDepends {
		dependsLines = append(dependsLines, dep+" make")
	}
	dependsContent := strings.Join(dependsLines, "\n")
	if dependsContent != "" {
		dependsContent += "\n"
	}
	if err := os.WriteFile(dependsPath, []byte(dependsContent), 0o644); err != nil {
		return fmt.Errorf("failed to create depends file: %w", err)
	}
	for _, split := range info.SplitFuncs {
		splitDir := filepath.Join(pkgDir, "split", split.Package)
		if err := os.MkdirAll(splitDir, 0o755); err != nil {
			return fmt.Errorf("failed to create split package metadata for %s: %w", split.Package, err)
		}
		splitDepends := split.Depends
		if len(splitDepends) == 0 {
			splitDepends = info.Depends
		}
		content := strings.Join(splitDepends, "\n")
		if content != "" {
			content += "\n"
		}
		if err := os.WriteFile(filepath.Join(splitDir, "depends"), []byte(content), 0o644); err != nil {
			return fmt.Errorf("failed to create split depends file for %s: %w", split.Package, err)
		}
	}

	// 5. Create build script
	buildPath := filepath.Join(pkgDir, "build")
	buildScript := generateBuildScript(info, pkgName)
	if err := os.WriteFile(buildPath, []byte(buildScript), 0o755); err != nil {
		return fmt.Errorf("failed to create build file: %w", err)
	}

	// 6. Create metadata.json without prompting. Imported PKGBUILD metadata is
	// authoritative for these basic fields; tags and additional info are left
	// empty for the package maintainer to fill later.
	if err := writeImportedPackageMetadata(pkgDir, info, source, repository); err != nil {
		return err
	}

	return nil
}

func importedPackageMetadata(info *PKGBUILDInfo, source, repository string) PackageMetadata {
	category := "extra"
	if source == "Arch" && strings.HasPrefix(repository, "core") {
		category = "base"
	}

	metadata := PackageMetadata{
		URL:         info.URL,
		Category:    category,
		Description: info.Description,
		Info:        "",
		License:     info.License,
		Tags:        []string{},
	}
	for _, split := range info.SplitFuncs {
		if split.Package != "" {
			metadata.Subpackages = append(metadata.Subpackages, split.Package)
		}
	}
	return metadata
}

func writeImportedPackageMetadata(pkgDir string, info *PKGBUILDInfo, source, repository string) error {
	metadataData, err := json.MarshalIndent(importedPackageMetadata(info, source, repository), "", "  ")
	if err != nil {
		return fmt.Errorf("failed to encode metadata.json: %w", err)
	}
	metadataData = append(metadataData, '\n')
	if err := os.WriteFile(filepath.Join(pkgDir, "metadata.json"), metadataData, 0o644); err != nil {
		return fmt.Errorf("failed to create metadata.json: %w", err)
	}
	return nil
}

// generateBuildScript creates a build script from PKGBUILD functions
func generateBuildScript(info *PKGBUILDInfo, pkgName string) string {
	var script strings.Builder

	script.WriteString("#!/bin/bash -e\n")
	script.WriteString("# Auto-generated from PKGBUILD\n")
	script.WriteString("# You may need to adjust this script for Hokuto\n\n")
	if info.PrepareFunc != "" {
		script.WriteString("# Prepare phase\n")
		script.WriteString(translatePKGBUILDFunction(info.PrepareFunc, pkgName))
		script.WriteString("\n\n")
	}

	// Add build() function content if present
	if info.BuildFunc != "" {
		script.WriteString("# Build phase\n")
		buildContent := translatePKGBUILDFunction(info.BuildFunc, pkgName)
		script.WriteString(buildContent)
		script.WriteString("\n\n")
	}

	// Add package() function content if present
	if info.PackageFunc != "" {
		script.WriteString("# Install phase\n")
		packageContent := translatePKGBUILDFunction(info.PackageFunc, pkgName)
		script.WriteString(packageContent)
		script.WriteString("\n")
	}

	for _, split := range info.SplitFuncs {
		script.WriteString("\n# Split install phase: " + split.Package + "\n")
		dest := `${HOKUTO_SPLIT_DIR}/` + split.Package
		packageContent := translatePKGBUILDFunctionWithValues(split.Body, dest, split.Package)
		script.WriteString(packageContent)
		script.WriteString("\n")
	}

	if info.PrepareFunc == "" && info.BuildFunc == "" && info.PackageFunc == "" && len(info.SplitFuncs) == 0 {
		script.WriteString("# No build or package functions found in PKGBUILD\n")
		script.WriteString("# Add your build instructions here\n")
	}

	return script.String()
}

// translatePKGBUILDFunction translates PKGBUILD function body to Hokuto format
func translatePKGBUILDFunction(funcBody string, pkgName string) string {
	return translatePKGBUILDFunctionWithValues(funcBody, "${1}", "${3}")
}

func translatePKGBUILDFunctionWithValues(funcBody, pkgdirValue, pkgnameValue string) string {
	// Replace PKGBUILD variables with Hokuto equivalents
	// ${pkgdir} -> ${1}
	// ${pkgver} -> ${2}
	// ${pkgname} -> ${3}
	// Remove ${srcdir} references (hokuto builds in source dir)

	result := stripPKGBUILDFunctionMetadata(funcBody)

	// Replace pkgdir
	result = strings.ReplaceAll(result, "${pkgdir}", pkgdirValue)
	result = strings.ReplaceAll(result, "$pkgdir", pkgdirValue)

	// Replace pkgver
	result = strings.ReplaceAll(result, "${pkgver}", "${2}")
	result = strings.ReplaceAll(result, "$pkgver", "${2}")

	// Replace pkgname
	result = strings.ReplaceAll(result, "${pkgname}", pkgnameValue)
	result = strings.ReplaceAll(result, "$pkgname", pkgnameValue)

	// Remove srcdir references (just remove the variable, keep the path)
	result = regexp.MustCompile(`\$\{srcdir\}/`).ReplaceAllString(result, "")
	result = regexp.MustCompile(`\$srcdir/`).ReplaceAllString(result, "")
	result = strings.ReplaceAll(result, "${srcdir}", ".")
	result = strings.ReplaceAll(result, "$srcdir", ".")

	return dedentShellBody(result)
}

func stripPKGBUILDFunctionMetadata(body string) string {
	metadata := `(?:pkgdesc|arch|url|license|groups|depends|optdepends|provides|conflicts|replaces|backup|options|install|changelog)`
	arrayAssignment := regexp.MustCompile(`(?ms)^[ \t]*` + metadata + `\+?=\(.*?\)[ \t]*(?:\n|$)`)
	body = arrayAssignment.ReplaceAllString(body, "")
	scalarAssignment := regexp.MustCompile(`(?m)^[ \t]*` + metadata + `\+?=[^\n]*(?:\n|$)`)
	return scalarAssignment.ReplaceAllString(body, "")
}
