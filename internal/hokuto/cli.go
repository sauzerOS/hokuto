package hokuto

import (
	"bufio"
	"context"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"math/rand"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/gookit/color"
	"golang.org/x/sys/unix"
	"golang.org/x/term"
)

// printHelp prints the commands table
func printHelp() {
	// General Usage Header
	colSuccess.Println("Usage: hokuto <command> [arguments]")
	colSuccess.Println("Run 'hokuto <command>' for advanced options")
	fmt.Println()
	color.Info.Println("Available Commands:")

	type cmdInfo struct {
		Cmd  string
		Args string
		Desc string
	}
	cmdGroups := [][]cmdInfo{
		{
			{"build, b", "<pkg>", "Build package(s)"},
			{"install, i", "[-g] [-multi] <pkg>", "Install pre-built package(s)"},
			{"list, ls", "<pkg>", "List installed packages; on a terminal, search, sort and uninstall them"},
			{"log", "[pkg]", "View saved build logs (TUI when no package is given)"},
			{"search, s", "[query | pkg@MAJOR | -tag <tag>]", "Search packages and major version lines"},
			{"uninstall, r", "<pkg>", "Uninstall package(s)"},
			{"update, u", "[options]", "Update repositories and check for upgrades"},
		},
		{
			{"alt", "<pkg>", "List packages with alternatives or show/switch alternatives for a package"},
			{"cleanup", "[options]", "Cleanup caches"},
			{"depends", "[--reverse] <pkg>", "Show package dependencies or reverse dependencies, or what a metapackage contains"},
			{"fetch", "[-f] <pkg[@ver]>...", "Download binary packages into the binary cache and keep them"},
			{"find, f", "[--exact] <query>", "Find which package matches query string"},
			{"info", "", "View notices and additional information for installed packages"},
			{"manifest, m", "<pkg>", "Show a package's file list, installed or not"},
			{"size", "<pkg>", "Show installed package disk usage"},
			{"sync", "", "Manually sync global package database from mirror"},
			{"unmanaged", "", "Inspect, search, and delete unmanaged files in /etc and /usr"},
		},
		{
			{"bump", "[options] [pkg]", "Update package(s) or batch update sets"},
			{"cd", "<pkg>", "Change directory to package repository directory"},
			{"checksum, c", "<pkg>", "Fetch sources and generate checksum file"},
			{"edit, e", "<pkg>", "Edit a package's build files"},
			{"meta", "pkgname [-e] [-db]", "Show/edit package metadata or generate global DB"},
			{"new, n", "<pkg>", "Create a new package skeleton"},
			{"upload", "[options] [pkgname...]", "Upload local binaries to remote mirror and update index"},
		},
		{
			{"bootstrap", "<dir>", "Build a bootstrap rootfs in target directory"},
			{"chroot", "<dir> [cmd]", "Enter chroot and run command (default: /bin/bash)"},
			{"cross-sync", "[-system] [-no-install] [-jN] [-i] [-y]", "Build missing native aarch64 packages (or, with -system, outdated aarch64-* cross-system packages)"},
			{"init-repos", "", "Initialize repositories"},
			{"blacklist", "[list | remove [-arch <arch>] <pkg>... | clear]", "Show or edit the packages unattended builds skip after a failed build"},
			{"perl-rebuild", "", "Bump the revision of Perl modules and packages that depend on perl"},
			{"python-rebuild", "[status | list | check [build flags] | confirm [--force] | cancel]", "A held python minor upgrade: test-build the packages that need the rebuild, then bump them"},
			{"settings", "", "Manage hokuto configuration interactively"},
			{"version, --version", "", "Version information"},
		},
	}

	// --- Dynamic Padding Logic ---
	// 1. Find the longest usage string to calculate the ideal width for the first column.
	maxLen := 0
	for _, group := range cmdGroups {
		for _, c := range group {
			length := len(c.Cmd) + len(c.Args)
			if c.Args != "" {
				length++ // Account for the space
			}
			if length > maxLen {
				maxLen = length
			}
		}
	}
	// The final column width is the longest command plus some buffer space.
	columnWidth := maxLen + 4

	// 2. Print the formatted list with calculated padding.
	for groupIndex, group := range cmdGroups {
		if groupIndex > 0 {
			fmt.Println()
		}
		for _, c := range group {
			// This will hold the uncolored string to measure its length for padding
			var usageString string
			if c.Args != "" {
				usageString = fmt.Sprintf("  %s %s", c.Cmd, c.Args)
			} else {
				usageString = fmt.Sprintf("  %s", c.Cmd)
			}

			// Print the colored command and arguments
			fmt.Print("  ") // Indent
			color.Bold.Print(c.Cmd)
			if c.Args != "" {
				fmt.Print(" ")
				color.Cyan.Print(c.Args)
			}

			// Calculate the necessary padding and print it
			pad := columnWidth - len(usageString)
			if pad < 1 {
				pad = 1
			}
			fmt.Print(strings.Repeat(" ", pad))

			// Print the description
			color.Info.Println(c.Desc)
		}
	}

	fmt.Println()

}

// refreshPkgDBInBackground starts a detached, best-effort database refresh.
// The child owns no terminal streams, so it cannot delay the command or add
// output after edit, bump, or update has completed.
const backgroundPkgDBRefreshEnv = "HOKUTO_BACKGROUND_PKG_DB_REFRESH"

func pkgDBWritableByCurrentUser() bool {
	path := PkgDBPath
	if _, err := os.Stat(path); os.IsNotExist(err) {
		path = filepath.Dir(path)
	}
	return unix.Access(path, unix.W_OK) == nil
}

func refreshPkgDBInBackground() {
	executable, err := os.Executable()
	if err != nil {
		return
	}

	var cmd *exec.Cmd
	if hasProcessPrivileges() || pkgDBWritableByCurrentUser() {
		cmd = exec.Command(executable, "__refresh-pkg-db")
		cmd.Env = append(os.Environ(), backgroundPkgDBRefreshEnv+"=1")
		cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	} else {
		// Check sudo while the parent still has its terminal/session context.
		// Never let a detached refresh authenticate or fall back to run0: a
		// best-effort background hook must not produce a polkit prompt.
		if _, lookErr := exec.LookPath("sudo"); lookErr != nil {
			return
		}
		check := exec.Command("sudo", "-n", "true")
		check.Stdin = nil
		check.Stdout = nil
		check.Stderr = nil
		if check.Run() != nil {
			return
		}
		cmd = exec.Command("sudo", "-n", "-E", executable, "__refresh-pkg-db")
		// Keep the controlling-session context used by sudo's timestamp while
		// isolating the worker from Hokuto's foreground process group.
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	}
	cmd.Stdin = nil
	cmd.Stdout = nil
	cmd.Stderr = nil
	if err := cmd.Start(); err != nil {
		return
	}
	_ = cmd.Process.Release()
}

// Main is the CLI entrypoint for cmd/hokuto.
func Main() {
	// 1. CONTEXT AND SIGNAL SETUP
	// Create the main application context and the function to cancel it.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	// Packages downloaded for this command are not kept; exitHokuto covers the
	// paths that leave through os.Exit.
	defer removeFetchedBinaries()

	// 2. SIGNAL CHANNEL SETUP
	sigs := make(chan os.Signal, 1)
	// Register to receive SIGINT (Ctrl+C) and SIGTERM (kill command)
	signal.Notify(sigs, os.Interrupt, syscall.SIGTERM)

	// 3. SIGNAL HANDLING GOROUTINE
	go func() {
		for {
			select {
			case sig := <-sigs:
				if isCriticalAtomic.Load() == 1 {
					// --- CRITICAL PHASE: Block 1st signal, force exit on 2nd ---
					colArrow.Print("\n-> ")
					colError.Printf("Critical operation in progress (e.g., install). Press Ctrl+C AGAIN to force exit NOW.\n")

					// Wait for a second signal or a short delay
					select {
					case <-sigs:
						colArrow.Print("\n-> ")
						colError.Printf("Forced immediate exit.")
						exitHokuto(130) // Common exit code for SIGINT
					case <-time.After(5 * time.Second):
						// If no second signal, continue waiting for the loop to repeat
						continue
					case <-ctx.Done():
						return // Context cancelled from outside
					}
				} else {
					// --- NON-CRITICAL PHASE: Graceful Cancellation ---
					colArrow.Print("\n-> ")
					color.Danger.Printf("Received %v. Cancelling process gracefully\n", sig)
					cancel() // Cancel the context

					// Give the command a moment to die and flush its buffers
					time.Sleep(100 * time.Millisecond)

					// Wait for a second signal for immediate exit
					// NOTE: Don't check ctx.Done() here since we just cancelled it
					select {
					case <-sigs:
						colArrow.Print("\n-> ")
						color.Danger.Printf("Second interrupt received. Forcing immediate exit.")
						exitHokuto(130)
					case <-time.After(2 * time.Second):
						// Give more time for graceful shutdown (increased from 500ms to 2s)
						colArrow.Print("\n-> ")
						color.Danger.Printf("Graceful shutdown timeout. Exiting.")
						exitHokuto(130)
					}
				}

			case <-ctx.Done():
				return // Context cancelled from the main flow
			} // <-- Correctly closed 'select' statement
		} // <-- Correctly closed 'for' loop
	}() // <-- Correctly closed 'go func'

	// 4. MAIN LOGIC EXECUTION
	// Check for immediate cancellation before starting (e.g., if signal received early)
	if ctx.Err() != nil {
		// Already cancelled before we started the main logic
		return
	}

	if len(os.Args) < 2 {
		printHelp()
		return
	}

	configPath := ConfigFile
	if root := os.Getenv("HOKUTO_ROOT"); root != "" {
		configPath = filepath.Join(root, "etc", "hokuto", "hokuto.conf")
	}
	cfg, err := loadConfig(configPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Failed to load configuration: %v\n", err)
		exitHokuto(1)
	}
	mergeEnvOverrides(cfg)
	initConfig(cfg)
	if remindsAtStartup(os.Args[1]) {
		printOptionalRebuildReminders()
	}

	// Authenticate before preparing versioned package arguments. The run0
	// backend may re-execute Hokuto, so any in-memory historical source mapping
	// created before this point would otherwise be lost while the rewritten
	// pkg-MAJOR argument survives in os.Args.
	requiresRoot := needsRootPrivileges(os.Args[1:])
	if requiresRoot {
		if err := authenticateOnce(false); err != nil {
			fmt.Fprintf(os.Stderr, "Authentication failed: %v\n", err)
			exitHokuto(1)
		}
	}

	// 4.5 Handle versioned package requests (pkg@version)
	// This allows commands like 'build gcc@1.2.3' to work by extracting the old version from Git history.
	if len(os.Args) >= 2 {
		cmd := os.Args[1]
		// List of commands that support package name arguments and should handle @version
		versionedSupportedCmds := map[string]bool{
			"build": true, "b": true, "checksum": true, "c": true, "edit": true, "e": true, "cd": true,
			"manifest": true, "m": true, "size": true, "uninstall": true, "r": true, "remove": true,
		}

		if versionedSupportedCmds[cmd] {
			for i := 2; i < len(os.Args); i++ {
				arg := os.Args[i]
				// Basic check to see if it's a versioned package request and not a flag or file path
				if strings.Contains(arg, "@") && !strings.HasPrefix(arg, "-") && !strings.HasSuffix(arg, ".tar.zst") && !strings.Contains(arg, "/") {
					// If it's an 'install --remote' command, we skip prepareVersionedPackage
					// because we want to resolve the version from the remote index, not Git.
					isRemoteInstall := false
					if cmd == "install" || cmd == "i" {
						for _, a := range os.Args {
							if a == "--remote" || a == "-remote" {
								isRemoteInstall = true
								break
							}
						}
					}

					if isRemoteInstall {
						continue
					}

					pkgName, err := prepareVersionedPackage(arg)
					if err == nil {
						os.Args[i] = pkgName // Replace gcc@1.2.3 with gcc in Args
					} else {
						// Only fail if it's not a direct tarball path (already checked above, but to be safe)
						fmt.Fprintf(os.Stderr, "Error: %v\n", err)
						exitHokuto(1)
					}
				}
			}
		}
	}

	// 5. Ensure critical directories have correct ownership after establishing the
	// operation-wide privilege session. This avoids separate run0 prompts.
	if len(os.Args) > 1 && os.Args[1] != "check" && os.Args[1] != "__complete" && os.Args[1] != "__refresh-pkg-db" {
		if err := ensureHokutoOwnership(cfg, requiresRoot); err != nil {
			if requiresRoot {
				fmt.Fprintf(os.Stderr, "Error: failed to prepare Hokuto directories: %v\n", err)
				exitHokuto(1)
			}
			fmt.Fprintf(os.Stderr, "Warning: Ownership check failed: %v\n", err)
		}
	}

	// 6. INITIALIZE EXECUTORS
	UserExec = &Executor{
		Context:         ctx,
		ShouldRunAsRoot: false,
		Interactive:     true,
	}
	RootExec = &Executor{
		Context:         ctx,
		ShouldRunAsRoot: true,
		Interactive:     true,
	}

	// 7. MAIN LOGIC
	var exitCode int

	switch os.Args[1] {
	case "__refresh-pkg-db":
		// Internal detached hook. All output is discarded by the parent.
		if os.Getenv(backgroundPkgDBRefreshEnv) == "1" {
			// This path was selected only because the database is directly
			// writable. Disable all privilege fallback if that changes while the
			// worker is running.
			RootExec = nil
		}
		// Without recipe repositories there is nothing to generate the
		// database from: fetch the mirror's instead.
		if hasLocalRepositories() {
			_ = generatePkgDBQuiet(cfg)
		} else {
			_ = SyncPkgDB(cfg)
		}

	case "__zstd-frames":
		// Internal filter used through tar's --use-compress-program: packs
		// stdin into independent zstd frames so installs can decode in
		// parallel, and unpacks with -d.
		if err := runZstdFramesFilter(os.Args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "hokuto: zstd filter failed: %v\n", err)
			exitHokuto(1)
		}

	case "__place-staging":
		// Internal helper: places a staging tree into the target root.
		// Split out as a subcommand so the privileged path can reuse the
		// Executor's sudo/run0 handling instead of re-implementing it.
		if len(os.Args) != 4 {
			fmt.Fprintln(os.Stderr, "Usage: hokuto __place-staging <staging-dir> <root-dir>")
			exitHokuto(2)
		}
		if err := placeStagingLocally(os.Args[2], os.Args[3]); err != nil {
			fmt.Fprintf(os.Stderr, "hokuto: staging placement failed: %v\n", err)
			exitHokuto(1)
		}
		// Still privileged: remove the (root-owned) staging tree here rather
		// than with a second sudo call from the caller.
		if err := os.RemoveAll(os.Args[2]); err != nil {
			fmt.Fprintf(os.Stderr, "hokuto: failed to remove staging dir %s: %v\n", os.Args[2], err)
			exitHokuto(1)
		}

	case "__complete":
		if len(os.Args) >= 3 {
			switch os.Args[2] {
			case "install":
				word := ""
				if len(os.Args) >= 4 {
					word = os.Args[3]
				}
				printInstallCompletionCandidates(cfg, word)
			case "log":
				printLogCompletionCandidates(cfg)
			}
		}
	case "log":
		if len(os.Args) >= 3 {
			pkgName := os.Args[2]
			logPath, cleanup, err := preparePackageBuildLog(pkgName, cfg)
			if err != nil {
				fmt.Fprintf(os.Stderr, "Log lookup failed: %v\n", err)
				exitCode = 1
				break
			}
			if err := displayCompressedBuildLog(logPath); err != nil {
				fmt.Fprintf(os.Stderr, "Failed to display build log: %v\n", err)
				exitCode = 1
			}
			cleanup()
		} else {
			exitCode = runTUI()
		}

	case "chroot":
		// Call the new wrapper function that contains the defer logic
		exitCode = runChrootCommand(os.Args[2:], RootExec)

	case "cleanup":
		// Pass 'cfg' to the function
		if err := handleCleanupCommand(os.Args[2:], cfg); err != nil {
			fmt.Fprintf(os.Stderr, "Cleanup failed: %v\n", err)
			exitHokuto(1)
		}

	case "python-rebuild":
		if err := handlePythonRebuildCommand(os.Args[2:], cfg); err != nil {
			fmt.Fprintf(os.Stderr, "Python rebuild failed: %v\n", err)
			exitHokuto(1)
		}

	case "perl-rebuild":
		if err := handlePerlRebuildCommand(cfg); err != nil {
			fmt.Fprintf(os.Stderr, "Perl rebuild failed: %v\n", err)
			exitHokuto(1)
		}

	case "alt":
		if err := handleAlternativesCommand(os.Args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "Alternatives command failed: %v\n", err)
			exitHokuto(1)
		}

	case "info":
		if err := handlePackageInfoCommand(cfg); err != nil {
			fmt.Fprintf(os.Stderr, "Package info command failed: %v\n", err)
			exitCode = 1
		}

	case "settings":
		if err := handleSettingsCommand(cfg); err != nil {
			fmt.Fprintf(os.Stderr, "Settings command failed: %v\n", err)
			exitHokuto(1)
		}

	case "init-repos":
		if err := handleInitReposCommand(cfg); err != nil {
			fmt.Fprintf(os.Stderr, "Repository initialization failed: %v\n", err)
			exitHokuto(1)
		}

	case "upload":
		if err := handleUploadCommand(os.Args[2:], cfg); err != nil {
			fmt.Fprintf(os.Stderr, "Upload failed: %v\n", err)
			exitHokuto(1)
		}

	case "keys":
		if err := handleKeysCommand(os.Args[2:], cfg); err != nil {
			fmt.Fprintf(os.Stderr, "Keys command failed: %v\n", err)
			exitHokuto(1)
		}

	case "blacklist":
		if err := handleBlacklistCommand(os.Args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "blacklist: %v\n", err)
			exitHokuto(1)
		}

	case "nobuild":
		if err := handleNoBuildCommand(os.Args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "nobuild: %v\n", err)
			exitHokuto(1)
		}

	case "website-round":
		// Used by hokuto-builder cycle; not listed in the help.
		if err := handleWebsiteRoundCommand(os.Args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "website-round failed: %v\n", err)
			exitHokuto(1)
		}

	case "sign-file":
		if len(os.Args) < 3 {
			fmt.Println("Usage: hokuto sign-file <path>")
			exitHokuto(1)
		}
		if err := handleSignFileCommand(os.Args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "Sign-file failed: %v\n", err)
			exitHokuto(1)
		}

	case "depends":
		if err := handleDependsCommand(os.Args[2:], cfg); err != nil {
			fmt.Fprintf(os.Stderr, "Depends command failed: %v\n", err)
			exitHokuto(1)
		}

	case "fetch":
		if err := handleFetchCommand(os.Args[2:], cfg); err != nil {
			fmt.Fprintf(os.Stderr, "Fetch failed: %v\n", err)
			exitHokuto(1)
		}

	case "cross-sync":
		if err := handleCrossSyncCommand(os.Args[2:], cfg); err != nil {
			fmt.Fprintf(os.Stderr, "Cross-sync failed: %v\n", err)
			exitHokuto(1)
		}

	case "version", "--version":
		// Try to pick and show a random embedded PNG from assets/
		imgs, err := listEmbeddedImages()
		if err != nil || len(imgs) == 0 {
			// No images available — nothing more to do
			if err != nil {
				debugf("warning: failed to list embedded images: %v\n", err)
			}
			break
		}

		// Choose a random image
		choice := imgs[rand.Intn(len(imgs))]

		// Display via chafa using the main context (ctx must be in scope in main)
		// Forward a small default set of chafa flags; you may change or pass none.
		if err := displayEmbeddedWithChafa(ctx, choice, "--symbols=block", "--size=80x40"); err != nil {
			debugf("error displaying image: %v\n", err)
		}

		// Print version and architecture
		colNote.Printf("hokuto %s (%s) built %s\n", version, arch, buildDate)

	case "list", "ls":
		lsCmd := flag.NewFlagSet("list", flag.ExitOnError)
		var remote = lsCmd.Bool("remote", false, "List packages from the remote repository.")
		var sortSize = lsCmd.Bool("size", false, "Sort packages by size, largest first.")
		var checkIntegrity = lsCmd.Bool("check-integrity", false, "Check installed manifests for missing or modified files and offer to reinstall affected packages.")
		var force = lsCmd.Bool("f", false, "Start the interactive list in force mode (uninstall ignores dependency checks).")
		var forceLong = lsCmd.Bool("force", false, "Start the interactive list in force mode (uninstall ignores dependency checks).")
		if err := lsCmd.Parse(os.Args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "Error parsing ls flags: %v\n", err)
			exitHokuto(1)
		}

		pkg := ""
		if lsCmd.NArg() > 0 {
			pkg = lsCmd.Arg(0)
		}

		if *remote && *checkIntegrity {
			fmt.Fprintln(os.Stderr, "Error: --remote and --check-integrity cannot be used together.")
			exitCode = 1
		} else if *remote {
			if err := listRemotePackages(pkg, cfg, *sortSize); err != nil {
				fmt.Fprintln(os.Stderr, "Error listing remote packages:", err)
				exitCode = 1
			}
		} else if *checkIntegrity {
			if err := checkInstalledPackageIntegrity(pkg, cfg); err != nil {
				fmt.Fprintln(os.Stderr, "Error checking package integrity:", err)
				exitCode = 1
			}
		} else {
			if err := listPackages(pkg, *sortSize, cfg, *force || *forceLong); err != nil {
				// If it's the "not found" error, the friendly message was already printed.
				if errors.Is(err, errPackageNotFound) {
					exitCode = 1
				} else {
					fmt.Fprintln(os.Stderr, "Error:", err)
					exitCode = 1
				}
			}
		}

	case "check":
		if len(os.Args) < 3 {
			fmt.Println("Usage: hokuto check <pkgname>")
			exitHokuto(1)
		}
		pkgName := os.Args[2]

		// Perform exact match check
		if checkPackageExactMatch(pkgName) {
			// Package found - silent success, exit 0
			exitHokuto(0)
		} else {
			// Package not found - silent failure, exit 1
			exitHokuto(1)
		}

	case "checksum", "c":
		force := false
		unpack := false

		if len(os.Args) < 3 {
			colNote.Println(" Usage: hokuto checksum [-unpack] <pkg1> [<pkg2> ...] [-f]")
			colSuccess.Println("  -unpack: Unpack the sources in build directory")
			colSuccess.Println("  -f: Force sources download")
			return
		}

		// Collect args after the command
		args := os.Args[2:]

		// Check for flags
		for i := len(args) - 1; i >= 0; i-- {
			switch args[i] {
			case "-f":
				force = true
				args = append(args[:i], args[i+1:]...)
			case "-unpack":
				unpack = true
				args = append(args[:i], args[i+1:]...)
			}
		}

		if len(args) == 0 {
			colNote.Println(" Usage: hokuto checksum [-unpack] <pkg1> [<pkg2> ...] [-f]")
			colSuccess.Println("  -unpack: Unpack the sources in build directory")
			colSuccess.Println("  -f: Force sources download")
			return
		}

		// args now contains one or more package names
		var overallErr error
		for _, pkg := range args {
			if err := hokutoChecksum(pkg, force, unpack); err != nil {
				fmt.Printf("Error for %s: %v\n", pkg, err)
				overallErr = err
				// continue to process remaining packages
			}
		}

		if overallErr != nil {
			exitHokuto(1)
		}

	case "build", "b":
		if err := handleBuildCommand(os.Args[2:], cfg); err != nil {
			fmt.Fprintf(os.Stderr, "Build failed: %v\n", err)
			exitHokuto(1)
		}

	case "bootstrap":
		// 1. Verify that the bootstrap directory is provided.
		if len(os.Args) < 3 {
			fmt.Fprintln(os.Stderr, "Usage: hokuto bootstrap <bootstrap-dir>")
			fmt.Fprintln(os.Stderr, "Error: Missing required argument: <bootstrap-dir>")
			exitHokuto(1)
		}
		bootstrapDirArg := os.Args[2]

		// 2. Construct the arguments to pass to the build handler.
		// This effectively translates `hokuto bootstrap /mnt/lfs` into
		// `hokuto build --bootstrap --bootstrap-dir /mnt/lfs bootstrap`.
		buildArgs := []string{
			"-bootstrap",
			"-bootstrap-dir",
			bootstrapDirArg,
			"bootstrap", // The actual package name to build
		}
		colArrow.Print("-> ")
		colSuccess.Printf("Starting bootstrap process in directory: %s\n", bootstrapDirArg)

		// 3. Call the generic build handler with the constructed arguments.
		if err := handleBuildCommand(buildArgs, cfg); err != nil {
			fmt.Fprintf(os.Stderr, "Bootstrap failed: %v\n", err)
			exitHokuto(1)
		}

	case "install", "i":
		installCmd := flag.NewFlagSet("install", flag.ExitOnError)
		var yes = installCmd.Bool("y", false, "Assume 'yes' to all prompts and overwrite modified files.")
		var yesLong = installCmd.Bool("yes", false, "Assume 'yes' to all prompts and overwrite modified files.")
		var force = installCmd.Bool("force", false, "Install even if package is already installed.")
		var noDeps = installCmd.Bool("no-deps", false, "Ignore dependencies.")
		var genericFlag = installCmd.Bool("generic", false, "Install the generic variant of the package.")
		var genericShortFlag = installCmd.Bool("g", false, "Install the generic variant of the package.")
		var arm64Flag = installCmd.Bool("arm64", false, "Install arm64 version of the package.")
		var x86_64Flag = installCmd.Bool("x86_64", false, "Install x86_64 version of the package.")
		var multiFlag = installCmd.Bool("multi", false, "Install multilib variants of packages that support them.")
		var remote = installCmd.Bool("remote", false, "Install from remote mirror even if not in HOKUTO_PATH.")
		var noRemote = installCmd.Bool("no-remote", false, "Install only from local package sources and cached package files.")
		var debug = installCmd.Bool("debug", false, "Enable debug output and detailed install mode (HOKUTO_DEBUG=1).")
		var ask = installCmd.Bool("ask", false, "Show the install plan and ask before installing packages.")

		if err := installCmd.Parse(os.Args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "Error parsing install flags: %v\n", err)
			exitHokuto(1)
		}
		if *debug {
			enableRuntimeDebug(cfg)
		}

		if *genericFlag || *genericShortFlag {
			cfg.Values["HOKUTO_GENERIC"] = "1"
		}

		if *arm64Flag {
			cfg.Values["HOKUTO_ARCH"] = "aarch64"
		}
		if *x86_64Flag {
			cfg.Values["HOKUTO_ARCH"] = "x86_64"
		}

		// Handle multilib flag or HOKUTO_MULTILIB environment variable
		if *multiFlag || cfg.Values["HOKUTO_MULTILIB"] == "1" {
			cfg.Values["HOKUTO_MULTILIB"] = "1"
		}

		if *remote && *noRemote {
			fmt.Fprintln(os.Stderr, "Error: --remote and --no-remote cannot be used together.")
			exitHokuto(1)
		}
		if *noDeps {
			defer suppressRuntimeDependencyAutoInstallScope()()
		}
		effectiveYes := *yes || *yesLong
		effectiveFast := !Debug

		var remoteIndex []RepoEntry
		if *remote {
			var err error
			remoteIndex, err = fetchRemoteIndex(cfg, effectiveFast)
			if err != nil {
				fmt.Fprintf(os.Stderr, "Error fetching remote index: %v\n", err)
				exitHokuto(1)
			}
			setLoadedRemoteIndex(remoteIndex)
		} else if !*noRemote && BinaryMirror != "" {
			// A normal install may still obtain packages from the binary mirror. Use
			// the mirror's dependency metadata when constructing that install plan;
			// local recipes can differ from the dependencies recorded in a built
			// archive (for example, through generated shared-library dependencies).
			if index, err := getCachedRemoteIndex(cfg, effectiveFast); err == nil {
				remoteIndex = index
			} else {
				debugf("Failed to load remote index for install planning: %v\n", err)
			}
		}

		packagesToInstall := installCmd.Args()
		if len(packagesToInstall) == 0 {
			fmt.Println("Usage: hokuto install [options] <tarball|pkgname>")
			installCmd.PrintDefaults()
			exitHokuto(1)
		}

		// Kernel module packages are installed per kernel (nvidia-open~linux).
		stdinReader := bufio.NewReader(os.Stdin)
		packagesToInstall, legacyKmods, err := expandKmodRequests(packagesToInstall, kmodPromptAssumesYes(effectiveYes), stdinReader, os.Stdout)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error: %v\n", err)
			exitHokuto(1)
		}
		for _, legacy := range legacyKmods {
			colWarn.Printf("%s was installed before kernel modules were tracked per kernel; it is replaced by the per-kernel package(s).\n", legacy)
			if !effectiveYes {
				colArrow.Print("-> ")
				fmt.Print(styledPrompt("Uninstall ", legacy, " now?") + " " + colArrow.Sprint("[Y/n]") + ": ")
				answer, _ := stdinReader.ReadString('\n')
				if a := strings.ToLower(strings.TrimSpace(answer)); a != "" && a != "y" && a != "yes" {
					fmt.Fprintf(os.Stderr, "Aborted: %s must be removed before its per-kernel packages can be installed.\n", legacy)
					exitHokuto(1)
				}
			}
			if err := pkgUninstall(legacy, cfg, RootExec, true, true, nil); err != nil {
				fmt.Fprintf(os.Stderr, "Error: failed to uninstall %s: %v\n", legacy, err)
				exitHokuto(1)
			}
			if err := removeFromWorld(legacy); err != nil {
				debugf("Warning: failed to remove %s from world: %v\n", legacy, err)
			}
		}

		// Ensure 'sauzeros-base' is installed first if missing
		if !packageOrMetaInstalled("sauzeros-base") {
			alreadyRequested := slices.Contains(packagesToInstall, "sauzeros-base")
			if !alreadyRequested {
				colArrow.Print("-> ")
				colSuccess.Println("Adding implicit dependency: sauzeros-base")
				// Prepend to ensure it's processed first
				packagesToInstall = append([]string{"sauzeros-base"}, packagesToInstall...)
			}
		}

		// We build a list of ALL packages to install (explicit + dependencies).
		var installPlan []string
		visited := make(map[string]bool)

		// Map to track which packages were explicitly requested by the user
		// so we only add those to the World file later.
		userRequestedMap := make(map[string]bool)
		requestedMetas := make(map[string]MetaPackage)

		// Installing a sonic desktop: every equivalence pair prefers its
		// replacement side, so the KDE frameworks it pulls in get sonic's
		// equivalents too, without asking for each.
		var requestedNames []string
		for _, arg := range packagesToInstall {
			if strings.HasSuffix(arg, ".tar.zst") {
				continue
			}
			requestedNames = append(requestedNames, arg)
			if meta, ok := findInstallMetaPackage(arg, cfg, remoteIndex, !*noRemote); ok {
				for _, dep := range meta.Depends {
					requestedNames = append(requestedNames, dep.Name)
					requestedNames = append(requestedNames, dep.Alternatives...)
				}
			}
		}
		preferEquivalentReplacementsFor(requestedNames)

		for _, arg := range packagesToInstall {
			// If argument is a tarball file (ends in .tar.zst), we just add it to the plan directly.
			// We cannot auto-resolve dependencies for a raw file path easily.
			if strings.HasSuffix(arg, ".tar.zst") {
				installPlan = append(installPlan, arg)
				// Requested by path: the path is no extra dependency, and the
				// package it holds goes into world.
				userRequestedMap[arg] = true
				if pkgName, err := localTarballPackageName(arg); err == nil {
					userRequestedMap[pkgName] = true
				}
				continue
			}

			// If argument is a package name
			pkgName := arg
			// Keep package name as-is, but will use multi variant in filename if multilib is enabled
			userRequestedMap[pkgName] = true
			meta, isMeta := findInstallMetaPackage(pkgName, cfg, remoteIndex, !*noRemote)
			if isMeta {
				requestedMetas[pkgName] = meta
			}

			if *noDeps {
				// Bypass dependency resolution if --no-deps is set
				// But still need to add the package itself if not installed, or if force is used
				if isMeta {
					continue
				}
				if !checkPackageExactMatch(pkgName) || *force {
					installPlan = append(installPlan, pkgName)
				} else {
					colArrow.Print("-> ")
					colSuccess.Printf("Package %s is already installed. Skipping (use -force to reinstall).\n", pkgName)
				}
			} else {
				// Recursively find missing dependencies (always check if deps are installed, force doesn't apply to deps)
				if err := resolveBinaryDependencies(pkgName, visited, &installPlan, false, effectiveYes, cfg, remoteIndex, !*noRemote); err != nil {
					fmt.Fprintf(os.Stderr, "Error resolving dependencies for %s: %v\n", pkgName, err)
					exitHokuto(1)
				}
			}

			// If force is enabled, add the user-requested package even if it's already installed
			// (dependencies are handled above and won't be added if already installed)
			if *force {
				if isMeta {
					continue
				}
				// Check if package is already in plan (from dependency resolution)
				alreadyInPlan := false
				for _, pkg := range installPlan {
					if pkg == pkgName {
						alreadyInPlan = true
						break
					}
				}
				// If not in plan (because it's already installed), add it anyway when force is enabled
				if !alreadyInPlan {
					installPlan = append(installPlan, pkgName)
				}
			}
		}
		if !*noDeps {
			installPlan = addEquivalentCompanions(installPlan, visited, effectiveYes, cfg, remoteIndex, !*noRemote)
		}
		installPlan = MovePackageToFront(installPlan, "sauzeros-base")

		if len(installPlan) == 0 && len(requestedMetas) == 0 && !*force {
			colArrow.Print("-> ")
			colSuccess.Println("All packages and dependencies are already installed.")
			exitHokuto(0)
		}

		// Notify user if extra dependencies were pulled in
		var extraDeps []string
		for _, pkg := range installPlan {
			// Only add if it wasn't explicitly asked for by the user
			if !userRequestedMap[pkg] {
				extraDeps = append(extraDeps, pkg)
			}
		}

		if len(extraDeps) > 0 {
			sort.Strings(extraDeps)
			colArrow.Print("-> ")
			// [extra dependencies/all packages in the plan]
			colSuccess.Print("The following extra dependencies will be installed ")
			fmt.Printf("[%d/%d]", len(extraDeps), len(installPlan))
			colSuccess.Print(": [")
			for i, dep := range extraDeps {
				if i > 0 {
					colSuccess.Print(" ")
				}
				colNote.Print(dep)
			}
			colSuccess.Println("]")
		}

		if len(installPlan) == 0 && len(requestedMetas) == 0 && *force {
			colArrow.Print("-> ")
			colSuccess.Println("All packages and dependencies are already installed.")
			exitHokuto(0)
		}

		if len(installPlan) > 0 {
			sizes := computeInstallPlanSizes(installPlan, cfg, remoteIndex)
			printInstallPlanSizes(sizes)
			if !reportFreeSpace(sizes.download, sizes.installed) {
				exitHokuto(1)
			}
		}

		if *ask && !confirmInstallPlanWithAsk(installPlan, requestedMetas) {
			colArrow.Print("-> ")
			colWarn.Println("Install canceled.")
			break
		}
		// As pacman does: confirm the plan and its sizes before anything is
		// downloaded. Only on a terminal, so scripts and pipes keep working;
		// -y (and --ask, which asked already) skip it.
		if !*ask && !effectiveYes && len(installPlan) > 0 && term.IsTerminal(int(os.Stdin.Fd())) {
			colArrow.Print("-> ")
			if !askForConfirmation(colSuccess, "Proceed with installation?") {
				colArrow.Print("-> ")
				colWarn.Println("Install canceled.")
				break
			}
		}
		if !*noRemote {
			prefetchInstallPlan(installPlan, cfg, remoteIndex)
		}

		// Set to CRITICAL (1) for the entire installation process
		isCriticalAtomic.Store(1)
		// Ensure it is reset when the install function returns/panics
		defer isCriticalAtomic.Store(0)

		allSucceeded := true

		// Iterate through the calculated plan
		var bar *installProgress
		if effectiveFast {
			bar = newInstallProgress(len(installPlan))
		}
		finishInstallProgressLine := bar.endLine

		for _, arg := range installPlan {
			installPlanPending.Store(arg, true)
		}
		// A forced reinstall keeps an installed dependency a dependency:
		// naming it to reinstall it does not make it a package the user
		// chose, which would keep it after what needed it is gone.
		keepAsDependency := forcedReinstallDependencies(userRequestedMap, *force)
		for i, arg := range installPlan {
			installPlanPending.Delete(arg)
			var tarballPath, pkgName, resolvedVersion string
			parallelVersionRequest := false
			explicitlyRequested := userRequestedMap[arg]

			// A dependency is only in the plan because it was missing when the
			// plan was made. Installing an earlier package also installs the
			// runtime and post-install dependencies its archive lists, which
			// can run ahead of the plan: such an entry is already installed by
			// now, and installing it again doubles the work (most of an mpv
			// install, 123 of 175 packages, was placed twice).
			if !explicitlyRequested && !strings.HasSuffix(arg, ".tar.zst") && !strings.Contains(arg, "@") && checkPackageExactMatch(arg) {
				debugf("%s was installed earlier in this run; skipping it\n", arg)
				bar.advance()
				continue
			}

			if strings.HasSuffix(arg, ".tar.zst") {
				// Case A: Direct Tarball
				tarballPath = arg
				name, err := localTarballPackageName(tarballPath)
				if err != nil {
					finishInstallProgressLine()
					fmt.Fprintf(os.Stderr, "Error: %v\n", err)
					allSucceeded = false
					continue
				}
				pkgName = name
				if _, err := os.Stat(tarballPath); err != nil {
					finishInstallProgressLine()
					fmt.Fprintf(os.Stderr, "Error: Tarball not found or inaccessible: %s\n", tarballPath)
					allSucceeded = false
					continue
				}
			} else {
				// Case B: Package Name (Auto-resolved or requested)
				pkgName = arg
				parallelVersionRequest = strings.Contains(arg, "@")
				if idx := strings.Index(arg, "@"); idx != -1 {
					pkgName = arg[:idx]
				}
				archivePkgName := canonicalParallelPackageName(pkgName)
				// Keep package name as-is, but use multi variant in filename if multilib is enabled

				version, revision, err := "", "", error(nil)
				tarballFoundDirectly := false

				// Explicit versions must never silently resolve to the current source
				// version. Prefer an exact cached archive, then the remote index.
				if strings.Contains(arg, "@") {
					if cached, cachedVersion, cachedRevision, ok := findCachedRequestedBinaryTarball(arg, cfg); ok && !*remote {
						tarballPath = cached
						version = cachedVersion
						revision = cachedRevision
						tarballFoundDirectly = true
						err = nil
					} else if !*noRemote && len(remoteIndex) > 0 {
						version, revision, err = GetRemotePackageVersion(arg, cfg, remoteIndex)
					} else {
						err = fmt.Errorf("exact binary %s is not available in the local cache", arg)
					}
				} else {
					version, revision, err = getRepoVersion2(arg)
					// If --remote is used and local lookup failed, try remote index
					if err != nil && *remote {
						rv, rr, rerr := GetRemotePackageVersion(arg, cfg, remoteIndex)
						if rerr == nil {
							version = rv
							revision = rr
							err = nil
						}
					}
				}

				if err != nil {
					// Fallback: If local version lookup failed, try remote index
					if !*noRemote && remoteIndex == nil {
						// Lazily fetch index
						if idx, rErr := getCachedRemoteIndex(cfg, effectiveFast); rErr == nil {
							remoteIndex = idx
						}
					}

					if !*noRemote && len(remoteIndex) > 0 {
						rv, rr, rerr := GetRemotePackageVersion(arg, cfg, remoteIndex)
						if rerr == nil {
							version = rv
							revision = rr
							err = nil
							// This package needed remote metadata, but that must not
							// turn the user's explicit --remote cache-bypass policy on
							// for every package that follows it in the install plan.
						}
					}
				}

				if err != nil {
					if cached, ok := findCachedVersionedBinaryTarball(pkgName, cfg); ok {
						metadata, _, scanErr := scanTarballMetadata(cached)
						if scanErr == nil {
							tarballPath = cached
							version = metadata["version"]
							revision = metadata["revision"]
							if revision == "" {
								revision = "1"
							}
							tarballFoundDirectly = true
							err = nil
						}
					}
				}

				if err != nil {
					// If source not found (e.g., renamed cross-system packages), try to find tarball
					if strings.Contains(err.Error(), "not found") {
						// Try to find the newest tarball matching this package name with appropriate variant
						variant := GetSystemVariantForPackage(cfg, pkgName)
						foundTarball, foundVersion, foundRevision := findNewestTarball(pkgName, variant)
						if foundTarball != "" {
							tarballPath = foundTarball
							version = foundVersion
							revision = foundRevision
							tarballFoundDirectly = true
						} else {
							finishInstallProgressLine()
							fmt.Fprintf(os.Stderr, "Error determining version for %s: %v\n", pkgName, err)
							allSucceeded = false
							continue
						}
					} else {
						finishInstallProgressLine()
						fmt.Fprintf(os.Stderr, "Error determining version for %s: %v\n", pkgName, err)
						allSucceeded = false
						continue
					}
				} else if !tarballFoundDirectly {
					arch := GetSystemArchForPackage(cfg, pkgName)
					variant := GetSystemVariantForPackage(cfg, pkgName)
					tarballPath = filepath.Join(BinDir, StandardizeRemoteName(archivePkgName, version, revision, arch, variant))
				}

				// 1. Check Local Cache (skip if we already found the tarball directly)
				if !tarballFoundDirectly {
					if _, err := os.Stat(tarballPath); err != nil || *remote {
						foundOnMirror := false
						var mirrorFetchErr error

						// 2. Not in local cache? Try Mirror.
						if !*noRemote && BinaryMirror != "" {
							// Ensure remote index is available
							if remoteIndex == nil {
								if idx, rErr := getCachedRemoteIndex(cfg, effectiveFast); rErr == nil {
									remoteIndex = idx
								} else {
									finishInstallProgressLine()
									cPrintf(colWarn, "Warning: Failed to fetch remote index: %v\n", rErr)
								}
							}

							// Check if package exists in index BEFORE trying to download
							targetArch := GetSystemArchForPackage(cfg, pkgName)
							targetVariant := GetSystemVariantForPackage(cfg, pkgName)

							inIndex := false
							var expectedSum string
							if len(remoteIndex) > 0 {
								for _, entry := range remoteIndex {
									if entry.Name == archivePkgName && entry.Version == version &&
										entry.Revision == revision && entry.Arch == targetArch &&
										entry.Variant == targetVariant {
										inIndex = true
										expectedSum = entry.B3Sum
										break
									}
								}
							}

							if inIndex {
								if err := fetchBinaryPackage(archivePkgName, version, revision, cfg, effectiveFast, expectedSum, *remote); err == nil {
									foundOnMirror = true
								} else {
									mirrorFetchErr = err
									debugf("Mirror fetch failed for %s: %v\n", pkgName, err)
								}
							} else {
								// Not in index - don't try to download, just log debug
								debugf("Package %s %s-%s (%s/%s) not found in remote index\n",
									pkgName, version, revision, targetArch, targetVariant)
							}

							if !foundOnMirror {
								// 2a. FALLBACK: Try generic if optimized failed
								variant := GetSystemVariantForPackage(cfg, pkgName)
								if !strings.Contains(variant, "generic") {
									fallbackVariant := "generic"
									if strings.HasPrefix(variant, "multi-") {
										fallbackVariant = "multi-generic"
									}

									// Re-check index for generic variant
									oldGeneric := cfg.Values["HOKUTO_GENERIC"]
									cfg.Values["HOKUTO_GENERIC"] = "1"
									targetVariantGeneric := GetSystemVariantForPackage(cfg, pkgName)
									cfg.Values["HOKUTO_GENERIC"] = oldGeneric

									inIndexGeneric := false
									expectedSumGeneric := ""
									if len(remoteIndex) > 0 {
										for _, entry := range remoteIndex {
											if entry.Name == archivePkgName && entry.Version == version &&
												entry.Revision == revision && entry.Arch == targetArch &&
												entry.Variant == targetVariantGeneric {
												inIndexGeneric = true
												expectedSumGeneric = entry.B3Sum
												break
											}
										}
									}

									if inIndexGeneric {
										if !effectiveFast {
											fmt.Fprintln(os.Stdout, colArrow.Sprint("->"), colInfo.Sprintf("Optimized binary not found, trying fallback: %s", fallbackVariant))
										}

										cfg.Values["HOKUTO_GENERIC"] = "1"
										if err := fetchBinaryPackage(archivePkgName, version, revision, cfg, effectiveFast, expectedSumGeneric, *remote); err == nil {
											foundOnMirror = true
											// Update tarballPath for installation
											arch := GetSystemArchForPackage(cfg, pkgName)
											tarballPath = filepath.Join(BinDir, StandardizeRemoteName(archivePkgName, version, revision, arch, fallbackVariant))
										} else {
											mirrorFetchErr = err
										}
										cfg.Values["HOKUTO_GENERIC"] = oldGeneric
									}
								}

								// 2b. FALLBACK: Try multi-lib variants if standard failed
								if !foundOnMirror && isMultilibPackage(pkgName) && cfg.Values["HOKUTO_MULTILIB"] != "1" {
									if !effectiveFast {
										fmt.Fprintln(os.Stdout, colArrow.Sprint("->"), colInfo.Sprint("Standard binary not found, trying fallback: multi-lib"))
									}

									oldMulti := cfg.Values["HOKUTO_MULTILIB"]
									cfg.Values["HOKUTO_MULTILIB"] = "1"

									// Try multi-optimized
									targetVariantMulti := GetSystemVariantForPackage(cfg, pkgName)
									inIndexMulti := false
									expectedSumMulti := ""
									if len(remoteIndex) > 0 {
										for _, entry := range remoteIndex {
											if entry.Name == archivePkgName && entry.Version == version &&
												entry.Revision == revision && entry.Arch == targetArch &&
												entry.Variant == targetVariantMulti {
												inIndexMulti = true
												expectedSumMulti = entry.B3Sum
												break
											}
										}
									}

									if inIndexMulti {
										if err := fetchBinaryPackage(archivePkgName, version, revision, cfg, effectiveFast, expectedSumMulti, *remote); err == nil {
											foundOnMirror = true
											arch := GetSystemArchForPackage(cfg, pkgName)
											variant := GetSystemVariantForPackage(cfg, pkgName)
											tarballPath = filepath.Join(BinDir, StandardizeRemoteName(archivePkgName, version, revision, arch, variant))
										} else {
											mirrorFetchErr = err
										}
									}

									if !foundOnMirror {
										// Try multi-generic
										oldGeneric := cfg.Values["HOKUTO_GENERIC"]
										cfg.Values["HOKUTO_GENERIC"] = "1"
										targetVariantMultiGeneric := GetSystemVariantForPackage(cfg, pkgName)
										cfg.Values["HOKUTO_GENERIC"] = oldGeneric // reset for now

										inIndexMultiGeneric := false
										expectedSumMultiGeneric := ""
										if len(remoteIndex) > 0 {
											for _, entry := range remoteIndex {
												if entry.Name == archivePkgName && entry.Version == version &&
													entry.Revision == revision && entry.Arch == targetArch &&
													entry.Variant == targetVariantMultiGeneric {
													inIndexMultiGeneric = true
													expectedSumMultiGeneric = entry.B3Sum
													break
												}
											}
										}

										if inIndexMultiGeneric {
											oldGeneric := cfg.Values["HOKUTO_GENERIC"]
											if oldGeneric != "1" {
												cfg.Values["HOKUTO_GENERIC"] = "1"
												if err := fetchBinaryPackage(archivePkgName, version, revision, cfg, effectiveFast, expectedSumMultiGeneric, *remote); err == nil {
													foundOnMirror = true
													arch := GetSystemArchForPackage(cfg, pkgName)
													variant := GetSystemVariantForPackage(cfg, pkgName)
													tarballPath = filepath.Join(BinDir, StandardizeRemoteName(archivePkgName, version, revision, arch, variant))
												} else {
													mirrorFetchErr = err
												}
												cfg.Values["HOKUTO_GENERIC"] = oldGeneric
											}
										}
									}
									cfg.Values["HOKUTO_MULTILIB"] = oldMulti
								}
							}
						}

						// 3. If still not found, error out.
						if !foundOnMirror {
							if mirrorFetchErr != nil {
								finishInstallProgressLine()
								cPrintf(colWarn, "Error fetching binary package %s: %v\n", pkgName, mirrorFetchErr)
								allSucceeded = false
								continue
							}
							finishInstallProgressLine()
							cPrintf(colWarn, "Error: Binary package not found for %s.\n", pkgName)
							cPrintf(colInfo, "Expected path: %s\n", tarballPath)
							if BinaryMirror != "" {
								cPrintf(colInfo, "Mirror check failed or file missing on server.\n")
							}
							cPrintf(colInfo, "Tip: Run 'hokuto build %s' to create the binary.\n", pkgName)
							allSucceeded = false
							continue
						}
					}
				}
				resolvedVersion = version
			}

			if parallelVersionRequest {
				pkgName = parallelInstallPackageName(pkgName, resolvedVersion, cfg)
			}

			handlePreInstallUninstall(pkgName, cfg, RootExec, effectiveYes, nil)

			if bar != nil {
				bar.start(pkgName)
			} else {
				colArrow.Print("-> ")
				colSuccess.Printf("Installing:")
				colNote.Printf(" %s (%d/%d)\n", pkgName, i+1, len(installPlan))
			}

			// The tasks run once, after the loop: also in debug mode,
			// which does not use the fast installer.
			postInstallDeferred.Store(true)
			_, err := pkgInstallWithRemotePolicy(tarballPath, pkgName, cfg, RootExec, effectiveYes, effectiveFast, false, *noRemote, nil)
			postInstallDeferred.Store(false)
			if err != nil {
				finishInstallProgressLine()
				fmt.Fprintln(os.Stderr,
					colArrow.Sprint("->"),
					colSuccess.Sprintf("Error installing package"),
					colNote.Sprintf(" %s", pkgName),
					fmt.Sprintf("%v", err),
				)
				allSucceeded = false
				continue
			}

			// --- Add to World File ---
			// Only if the user explicitly requested this package (not auto-deps)
			if (explicitlyRequested || userRequestedMap[pkgName]) && !keepAsDependency[pkgName] {
				if err := addToWorld(pkgName); err != nil {
					finishInstallProgressLine()
					fmt.Fprintf(os.Stderr, "Warning: failed to add %s to world file: %v\n", pkgName, err)
				}
			}

			if bar != nil {
				bar.advance()
			} else {
				colArrow.Print("-> ")
				colSuccess.Printf("Package ")
				colNote.Printf("%s", pkgName)
				colSuccess.Printf(" installed successfully.\n")
			}
		}

		bar.finish(allSucceeded)
		// A failed or canceled plan leaves entries behind.
		installPlanPending.Clear()

		if allSucceeded {
			metaNames := make([]string, 0, len(requestedMetas))
			for name := range requestedMetas {
				metaNames = append(metaNames, name)
			}
			sort.Strings(metaNames)
			for _, name := range metaNames {
				meta := requestedMetas[name]
				if err := installMetaPackageMarker(meta); err != nil {
					fmt.Fprintf(os.Stderr, "Warning: failed to mark meta package %s as installed: %v\n", name, err)
					allSucceeded = false
					continue
				}
				collectMetaPackageSuggestions(meta)
				colArrow.Print("-> ")
				colSuccess.Printf("Meta package ")
				colNote.Printf("%s", name)
				colSuccess.Printf(" installed successfully.\n")
			}
		}

		if allSucceeded || !effectiveFast {
			if err := PostInstallTasks(RootExec, os.Stdout); err != nil {
				fmt.Fprintf(os.Stderr, "Warning: Post-install tasks failed: %v\n", err)
				// We don't mark allSucceeded as false here because packages ARE installed
			}
		}

		flushPackageSuggestions(os.Stdout, cfg, *noRemote, true, effectiveYes)

		if !allSucceeded {
			exitHokuto(1)
		}

	case "uninstall", "remove", "r":
		// 1. Initialize a FlagSet for the "uninstall" subcommand
		uninstallCmd := flag.NewFlagSet("uninstall", flag.ExitOnError)
		var force = uninstallCmd.Bool("f", false, "Force uninstallation, ignoring dependency checks.")
		var yes = uninstallCmd.Bool("y", false, "Assume 'yes' to all prompts.")
		var purge = uninstallCmd.Bool("p", false, "Also remove the packages the removal leaves orphaned.")
		var purgeLong = uninstallCmd.Bool("purge", false, "Also remove the packages the removal leaves orphaned.")
		// Also support long flags for consistency
		var forceLong = uninstallCmd.Bool("force", false, "Force uninstallation, ignoring dependency checks.")
		var yesLong = uninstallCmd.Bool("yes", false, "Assume 'yes' to all prompts.")

		if err := uninstallCmd.Parse(os.Args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "Error parsing uninstall flags: %v\n", err)
			exitHokuto(1)
		}

		packagesToUninstall := uninstallCmd.Args()
		effectiveForce := *force || *forceLong
		effectiveYes := *yes || *yesLong
		if len(packagesToUninstall) == 0 {
			fmt.Println("Usage: hokuto uninstall [options] <pkgname> [pkgname...]")
			fmt.Println("Options:")
			uninstallCmd.PrintDefaults()
			exitHokuto(1)
		}

		if *purge || *purgeLong {
			if err := runPurgeUninstall(packagesToUninstall, cfg, effectiveForce, effectiveYes); err != nil {
				colArrow.Print("-> ")
				color.Light.Printf("Error: %v\n", err)
				exitHokuto(1)
			}
			break
		}

		// critical section for the entire operation
		isCriticalAtomic.Store(1)
		defer isCriticalAtomic.Store(0)
		if !effectiveForce {
			packagesToUninstall = offerDependencyCycle(packagesToUninstall, cfg, effectiveYes)
		}
		packagesToUninstall = orderPackagesForUninstall(packagesToUninstall)

		allSucceeded := true
		removedMetaPackage := false
		removedAny := false
		removingSet := make(map[string]bool, len(packagesToUninstall))
		for _, pkgName := range packagesToUninstall {
			removingSet[pkgName] = true
		}
		for _, pkgName := range packagesToUninstall {
			colArrow.Print("-> ")
			colSuccess.Printf("Attempting to uninstall package: %s\n", pkgName)
			if pkgName == protectedBasePackage {
				colArrow.Print("-> ")
				color.Light.Printf("Error uninstalling %s: protected base filesystem package cannot be removed\n", pkgName)
				delete(removingSet, pkgName)
				allSucceeded = false
				continue
			}

			if isMetaPackageInstalled(pkgName) {
				if err := removeMetaPackageMarker(pkgName); err != nil {
					colArrow.Print("-> ")
					color.Light.Printf("Error uninstalling meta package %s: %v\n", pkgName, err)
					allSucceeded = false
				} else {
					colArrow.Print("-> ")
					colSuccess.Printf("Meta package %s removed\n", pkgName)
					removeFromWorld(pkgName)
					removedMetaPackage = true
				}
				continue
			}

			uninstallErr := pkgUninstallWithRemovalSet(pkgName, cfg, RootExec, effectiveForce, effectiveYes, nil, removingSet)
			// Only packages still pending remain exempt from reverse-dependency
			// checks. If this removal failed, later packages must see it as an
			// installed dependent and remain protected in normal mode.
			delete(removingSet, pkgName)
			if uninstallErr != nil {
				colArrow.Print("-> ")
				color.Light.Printf("Error uninstalling %s: %v\n", pkgName, uninstallErr)
				allSucceeded = false
			} else {
				colArrow.Print("-> ")
				colSuccess.Printf("Package %s removed\n", pkgName)
				removeFromWorld(pkgName)
				removedAny = true
			}
		}

		// Caches built from many packages' files (VLC plugins, gdk-pixbuf
		// loaders, icons, desktop entries) must drop what was removed.
		if removedAny {
			if err := PostInstallTasks(RootExec, os.Stdout); err != nil {
				fmt.Fprintf(os.Stderr, "post-remove tasks completed with warnings: %v\n", err)
			}
		}

		if !allSucceeded {
			exitHokuto(1)
		}
		if removedMetaPackage {
			handleOrphanCleanup(cfg, "")
		}

	case "update", "u":
		if err := ensureHokutoOwnership(cfg, true); err != nil {
			fmt.Fprintf(os.Stderr, "Ownership check failed: %v\n", err)
		}
		// Preprocess arguments to handle custom flag formats (e.g. -j4)
		args := PreprocessBuildArgs(os.Args[2:])

		// Use a proper FlagSet to parse arguments and set buildPriority
		updateCmd := flag.NewFlagSet("update", flag.ExitOnError)
		var idleBuild = updateCmd.Bool("i", false, "Use half CPU cores and lowest niceness for build process.")
		var superidleBuild = updateCmd.Bool("ii", false, "Use one CPU core and lowest niceness for build process.")
		var verbose = updateCmd.Bool("v", false, "Enable verbose output.")
		var parallel = updateCmd.Int("j", 1, "Number of parallel jobs (default: 1)")
		// Add long flags for consistency
		var idleBuildLong = updateCmd.Bool("idle", false, "Use half CPU cores and lowest niceness for build process.")
		var parallelLong = updateCmd.Int("parallel", 1, "Number of parallel jobs (default: 1)")

		var verboseLong = updateCmd.Bool("verbose", false, "Enable verbose output.")
		var remote = updateCmd.Bool("remote", false, "Check for updates from remote binary mirror only.")
		var buildMissingBinaries = updateCmd.Bool("build-missing-binaries", false, "Build current repository packages missing from the binary cache and remote mirror.")
		var indexBuilds = updateCmd.Bool("index", false, "With --build-missing-binaries: update the github.io build status table, as build --index does.")
		var yes = updateCmd.Bool("y", false, "Assume 'yes' to all prompts.")
		var yesLong = updateCmd.Bool("yes", false, "Assume 'yes' to all prompts.")

		if err := updateCmd.Parse(args); err != nil {
			fmt.Fprintf(os.Stderr, "Error parsing update flags: %v\n", err)
			exitHokuto(1)
		}

		// Set the global variables that pkgBuild() reads
		if *superidleBuild {
			buildPriority = "superidle"
		} else if *idleBuild || *idleBuildLong {
			buildPriority = "idle"
		} else {
			buildPriority = "normal"
		}
		Verbose = *verbose || *verboseLong

		if *remote && *buildMissingBinaries {
			fmt.Fprintln(os.Stderr, "Error: --remote and --build-missing-binaries cannot be used together.")
			exitHokuto(1)
		}
		// Without any local repository there is nothing to update from but
		// the binary mirror.
		if !*remote && !*buildMissingBinaries && len(localRepoPaths()) == 0 {
			debugf("No repository from HOKUTO_PATH exists; updating from the binary mirror\n")
			*remote = true
		}
		if *remote {
			if err := checkForRemoteUpgrades(ctx, cfg, *yes || *yesLong); err != nil {
				fmt.Fprintf(os.Stderr, "Remote upgrade process failed: %v\n", err)
				exitHokuto(1)
			}
			refreshPkgDBInBackground()
			exitHokuto(0) // Exit after remote update
		}

		updateRepos()

		if err := PostInstallTasks(RootExec, nil); err != nil {
			fmt.Fprintf(os.Stderr, "post-remove tasks completed with warnings: %v\n", err)
		}

		// Determine max jobs
		maxJobs := *parallel
		if *parallelLong > maxJobs {
			maxJobs = *parallelLong
		}

		effectiveYes := *yes || *yesLong
		if *buildMissingBinaries {
			buildArgs := []string{"--no-install", "--parallel", strconv.Itoa(maxJobs)}
			if *superidleBuild {
				buildArgs = append(buildArgs, "-ii")
			} else if *idleBuild || *idleBuildLong {
				buildArgs = append(buildArgs, "-i")
			}
			if *verbose || *verboseLong {
				buildArgs = append(buildArgs, "--verbose")
			}
			if *indexBuilds {
				buildArgs = append(buildArgs, "--index")
			}
			if err := buildMissingRepositoryBinaries(cfg, buildArgs, effectiveYes); err != nil {
				fmt.Fprintf(os.Stderr, "Missing binary build failed: %v\n", err)
				exitHokuto(1)
			}
			refreshPkgDBInBackground()
			break
		}
		if err := checkForUpgrades(ctx, cfg, maxJobs, effectiveYes); err != nil {
			fmt.Fprintf(os.Stderr, "Upgrade process failed: %v\n", err)
			exitHokuto(1)
		}
		refreshPkgDBInBackground()

	case "manifest", "m":
		if len(os.Args) < 3 {
			fmt.Println("Usage: hokuto manifest <pkgname|archive.tar.zst>")
			exitHokuto(1)
		}
		pkg := os.Args[2]
		if err := showManifest(pkg, cfg); err != nil {
			fmt.Fprintln(os.Stderr, "Error:", err)
			exitHokuto(1)
		}

	case "size":
		if len(os.Args) < 3 {
			fmt.Println("Usage: hokuto size <pkgname>")
			exitHokuto(1)
		}
		pkg := os.Args[2]
		if err := showInstalledPackageSize(pkg); err != nil {
			fmt.Fprintln(os.Stderr, "Error:", err)
			exitHokuto(1)
		}

	case "unmanaged":
		unmanagedCmd := flag.NewFlagSet("unmanaged", flag.ExitOnError)
		var extraPaths stringListFlag
		checkChecksums := unmanagedCmd.Bool("checksums", false, "Also check installed manifest checksums and include modified files.")
		backupPath := unmanagedCmd.String("backup", "", "Create a tar.zst backup archive from selected files.")
		restorePath := unmanagedCmd.String("restore", "", "Restore selected files from a tar.zst backup archive.")
		unmanagedCmd.Var(&extraPaths, "add", "Add a file or directory to the backup selection. Can be repeated.")
		if err := unmanagedCmd.Parse(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "Error:", err)
			exitHokuto(1)
		}
		opts := unmanagedOptions{
			CheckChecksums: *checkChecksums,
			BackupPath:     *backupPath,
			RestorePath:    *restorePath,
			ExtraPaths:     []string(extraPaths),
		}
		if err := handleUnmanagedCommand(cfg, opts); err != nil {
			fmt.Fprintln(os.Stderr, "Error:", err)
			exitHokuto(1)
		}

	case "find", "f":
		findCmd := flag.NewFlagSet("find", flag.ExitOnError)
		var exact = findCmd.Bool("exact", false, "Match the whole path, or the whole file name for a query without a slash.")
		findCmd.BoolVar(exact, "e", false, "Alias for -exact")
		if err := findCmd.Parse(os.Args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "Error parsing find flags: %v\n", err)
			exitHokuto(1)
		}
		if findCmd.NArg() != 1 {
			fmt.Println("Usage: hokuto find [--exact] <string>")
			exitHokuto(1)
		}
		if err := findPackagesByManifestString(findCmd.Arg(0), *exact); err != nil {
			fmt.Fprintln(os.Stderr, "Error:", err)
			exitHokuto(1)
		}

	case "new", "n":
		newCmd := flag.NewFlagSet("new", flag.ExitOnError)
		var here = newCmd.Bool("here", false, "Create package in current working directory")
		var fromArch = newCmd.Bool("from-arch", false, "Import package from Arch Linux official repos")
		var fromAUR = newCmd.Bool("from-aur", false, "Import package from AUR")
		if err := newCmd.Parse(os.Args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "Error parsing new flags: %v\n", err)
			exitHokuto(1)
		}
		args := newCmd.Args()
		if len(args) < 1 {
			fmt.Println("Usage: hokuto new [-here] [--from-arch | --from-aur] <pkgname>")
			exitHokuto(1)
		}
		pkg := args[0]
		var targetDir string
		if *here {
			// Use current working directory
			cwd, err := os.Getwd()
			if err != nil {
				fmt.Fprintf(os.Stderr, "Error getting current directory: %v\n", err)
				exitHokuto(1)
			}
			targetDir = cwd
		} else {
			// Use default newPackageDir
			targetDir = ""
		}

		// Handle import from Arch/AUR
		if *fromArch || *fromAUR {
			source := "Arch"
			if *fromAUR {
				source = "AUR"
			}

			// Try exact match first
			if err := generatePackageFromArch(pkg, source, targetDir); err != nil {
				if !isImportPackageNotFound(err) {
					fmt.Fprintln(os.Stderr, "Error:", err)
					exitHokuto(1)
				}
				// If exact match fails, try fuzzy search
				colWarn.Printf("Exact match failed: %v\n", err)
				colArrow.Print("-> ")
				colNote.Println("Searching for similar packages...")

				candidates, searchErr := searchMetadata(pkg)
				if searchErr != nil || len(candidates) == 0 {
					fmt.Fprintf(os.Stderr, "Error: No packages found matching '%s'\n", pkg)
					exitHokuto(1)
				}

				// Filter candidates by source if specified
				var filtered []MetadataCandidate
				for _, c := range candidates {
					if (*fromArch && c.Source == "Arch") || (*fromAUR && c.Source == "AUR") || (!*fromArch && !*fromAUR) {
						filtered = append(filtered, c)
					}
				}

				if len(filtered) == 0 {
					fmt.Fprintf(os.Stderr, "Error: No packages found in %s matching '%s'\n", source, pkg)
					exitHokuto(1)
				}

				selected := promptSelection(filtered)
				if selected == nil {
					fmt.Println("Package creation cancelled.")
					exitHokuto(0)
				}

				// Try again with selected package
				if err := generatePackageFromArch(selected.Name, selected.Source, targetDir); err != nil {
					fmt.Fprintf(os.Stderr, "Error: %v\n", err)
					exitHokuto(1)
				}
			}
		} else {
			// Original behavior - create empty skeleton
			if err := newPackage(pkg, targetDir); err != nil {
				fmt.Fprintln(os.Stderr, "Error:", err)
				exitHokuto(1)
			}
		}

	case "cd":
		if len(os.Args) < 3 {
			fmt.Println("Usage: hokuto cd <pkgname>")
			exitHokuto(1)
		}
		pkgName := os.Args[2]
		pkgDir, err := findPackageDir(pkgName)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error: Package '%s' not found in any repository: %v\n", pkgName, err)
			exitHokuto(1)
		}
		// Spawn a shell in the package directory
		shell := os.Getenv("SHELL")
		if shell == "" {
			shell = "/bin/bash"
		}
		cmd := exec.Command(shell)
		cmd.Dir = pkgDir
		cmd.Stdin = os.Stdin
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		if err := cmd.Run(); err != nil {
			fmt.Fprintf(os.Stderr, "Error running shell: %v\n", err)
			exitHokuto(1)
		}
		exitHokuto(0)

	case "edit", "e":
		if len(os.Args) != 3 {
			fmt.Println("Usage: hokuto edit <pkgname>")
			exitHokuto(1)
		}

		pkg := os.Args[2]

		if err := editPackage(pkg); err != nil {
			fmt.Fprintln(os.Stderr, "Error:", err)
			exitHokuto(1)
		}
		refreshPkgDBInBackground()

	case "bump":
		bumpCmd := flag.NewFlagSet("bump", flag.ExitOnError)
		var isSet = bumpCmd.Bool("set", false, "Bump a package set")
		var auto = bumpCmd.Bool("auto", false, "Automagically bump outdated packages using Repology")
		var build = bumpCmd.Bool("build", false, "Automatically build bumped packages (idle mode, except in hokuto-builder)")
		var yes = bumpCmd.Bool("y", false, "Assume 'yes' to all prompts")
		var yesLong = bumpCmd.Bool("yes", false, "Assume 'yes' to all prompts")
		var msg = bumpCmd.String("m", "", "Commit message")
		var msgLong = bumpCmd.String("message", "", "Commit message")
		var jobs = bumpCmd.Int("j", autoBumpBuildJobs, "With --auto --build: packages built at once")
		var jobsLong = bumpCmd.Int("parallel", 0, "With --auto --build: packages built at once")
		// -j4 as well as -j 4, as build and update take it (hokuto-builder
		// passes -jN).
		if err := bumpCmd.Parse(PreprocessBuildArgs(os.Args[2:])); err != nil {
			fmt.Fprintf(os.Stderr, "Error parsing bump flags: %v\n", err)
			exitHokuto(1)
		}
		autoBumpBuildJobs = max(*jobs, *jobsLong)

		if *auto {
			effectiveYes := *yes || *yesLong
			if err := HandleAutoBumpCommand(cfg, *build, effectiveYes); err != nil {
				fmt.Fprintf(os.Stderr, "Auto bump failed: %v\n", err)
				exitHokuto(1)
			}
			refreshPkgDBInBackground()
			exitHokuto(0)
		}

		args := bumpCmd.Args()
		flagMsg := *msg
		if flagMsg == "" {
			flagMsg = *msgLong
		}

		if *isSet {
			// Mode: Set Bump (hokuto bump -set <pkgset> <old> <new> [message])
			pkgsetName, oldVersion, newVersion, commitMsg, err := parseSetBumpArgs(args, flagMsg)
			if err != nil {
				fmt.Println("Usage: hokuto bump -set <pkgset> <oldversion> <newversion> [message]")
				exitHokuto(1)
			}
			if err := handleSetBumpCommand(pkgsetName, oldVersion, newVersion, commitMsg, *build, cfg); err != nil {
				fmt.Fprintf(os.Stderr, "Bump failed: %v\n", err)
				exitHokuto(1)
			}
		} else {
			// Mode: Single Bump (hokuto bump <pkg> [newversion] [message] or hokuto bump <pkg> [message])
			pkgName, newVersion, commitMsg, err := parseSingleBumpArgs(args, flagMsg)
			if err != nil {
				fmt.Println("Usage: hokuto bump <pkgname> [newversion] [message]")
				fmt.Println("       hokuto bump <pkgname> [message]")
				fmt.Println("       hokuto bump --auto")
				exitHokuto(1)
			}

			if err := handleSingleBumpCommand(pkgName, newVersion, commitMsg, *build, cfg); err != nil {
				fmt.Fprintf(os.Stderr, "Bump failed: %v\n", err)
				exitHokuto(1)
			}
		}
		refreshPkgDBInBackground()

	case "meta":
		if err := HandleMetaCommand(os.Args[2:], cfg); err != nil {
			fmt.Fprintf(os.Stderr, "Meta command failed: %v\n", err)
			exitHokuto(1)
		}

	case "sync":
		if err := SyncPkgDB(cfg); err != nil {
			fmt.Fprintf(os.Stderr, "Sync failed: %v\n", err)
			exitHokuto(1)
		}

	case "search", "s":
		if err := SearchPkgDB(os.Args[2:], cfg); err != nil {
			fmt.Fprintf(os.Stderr, "Search failed: %v\n", err)
			exitHokuto(1)
		}

	default:
		printHelp()
		exitCode = 1
	}
	printPackageInfoReminderIfNeeded()
	exitHokuto(exitCode)
}

// findNewestTarball finds the newest tarball matching the package name and variant pattern
// Returns (tarballPath, version, revision) or ("", "", "") if not found
func findNewestTarball(pkgName, variant string) (string, string, string) {
	// All packages are now stored directly in BinDir
	binDirs := []string{BinDir}

	var newestTarball string
	var newestModTime time.Time
	var foundVersion, foundRevision string

	for _, binDir := range binDirs {
		// Pattern: pkgname-ver-rev-arch-variant.tar.zst
		pattern := filepath.Join(binDir, fmt.Sprintf("%s-*-*-*-%s.tar.zst", pkgName, variant))
		matches, err := filepath.Glob(pattern)
		if err != nil {
			continue
		}

		for _, match := range matches {
			metadata, _, err := scanTarballMetadata(match)
			if err != nil {
				debugf("Skipping cached tarball %s: failed to read metadata: %v\n", match, err)
				continue
			}
			if metadata["name"] != pkgName {
				debugf("Skipping cached tarball %s: metadata name %q does not match %q\n", match, metadata["name"], pkgName)
				continue
			}
			if !versionedPackageMajorMatches(pkgName, metadata["version"]) {
				debugf("Skipping cached tarball %s: version %q does not match package major\n", match, metadata["version"])
				continue
			}
			if IdentifyVariant(metadata["name"], metadata["generic"] == "1", metadata["multilib"] == "1") != variant {
				debugf("Skipping cached tarball %s: metadata variant does not match %q\n", match, variant)
				continue
			}

			info, err := os.Stat(match)
			if err != nil {
				continue
			}

			// Check if this is newer than what we've found so far
			if newestTarball == "" || info.ModTime().After(newestModTime) {
				newestTarball = match
				newestModTime = info.ModTime()
				foundVersion = metadata["version"]
				foundRevision = metadata["revision"]
			}
		}
	}

	return newestTarball, foundVersion, foundRevision
}

func handleKeysCommand(args []string, cfg *Config) error {
	keysCmd := flag.NewFlagSet("keys", flag.ContinueOnError)
	var sync = keysCmd.Bool("sync", false, "Scan local keys and update remote keyring")
	if err := keysCmd.Parse(args); err != nil {
		return nil
	}
	if *sync {
		return SyncKeyring(context.Background(), cfg)
	}

	keyring, err := FetchKeyring(cfg)
	if err != nil {
		return err
	}
	colSuccess.Println("Trusted Public Keys (Keyring):")
	for _, e := range keyring {
		colNote.Printf("  %-15s ", e.ID)
		fmt.Printf("%s\n", e.Pub)
	}
	return nil
}

func handleSignFileCommand(args []string) error {
	if len(args) < 1 {
		return fmt.Errorf("missing file path")
	}
	path := args[0]

	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("failed to read file: %w", err)
	}

	priv, err := PromptForMasterPrivateKey()
	if err != nil {
		return err
	}

	sig := SignData(data, priv)
	sigHex := hex.EncodeToString(sig)

	sigPath := path + ".sig"
	if err := os.WriteFile(sigPath, []byte(sigHex), 0644); err != nil {
		return fmt.Errorf("failed to write signature: %w", err)
	}
	colArrow.Printf("-> ")
	colSuccess.Printf("Signature written to %s\n", sigPath)
	return nil
}

func handleDependsCommand(args []string, cfg *Config) error {
	dependsCmd := flag.NewFlagSet("depends", flag.ContinueOnError)
	reverse := dependsCmd.Bool("reverse", false, "Show reverse dependencies")
	dependsCmd.BoolVar(reverse, "r", false, "Show reverse dependencies (shorthand)")

	if err := dependsCmd.Parse(args); err != nil {
		return err
	}

	remaining := dependsCmd.Args()
	if len(remaining) < 1 {
		return fmt.Errorf("missing package name")
	}

	pkgName := remaining[0]
	return ShowPackageDependencies(pkgName, *reverse, cfg)
}
