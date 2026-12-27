package hokuto

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

type uploadCacheEntry struct {
	Size  int64     `json:"size"`
	Mtime time.Time `json:"mtime"`
	Entry RepoEntry `json:"entry"`
}

type remoteDeleteEntry struct {
	Key  string
	Size int64
	Meta string
}

type optionalStringFlag struct {
	Value string
	Seen  bool
}

func r2MigrationSourceConfig(cfg *Config) *Config {
	sourceCfg := &Config{Values: make(map[string]string)}
	maps.Copy(sourceCfg.Values, cfg.Values)

	const sourceMirror = "cloudflare-r2"
	prefix := "MIRROR_" + sourceMirror + "_"
	if cfg.Values[prefix+"URL"] != "" ||
		cfg.Values[prefix+"ACCESS_KEY"] != "" ||
		cfg.Values[prefix+"SECRET_KEY"] != "" {
		sourceCfg.Values["HOKUTO_MIRROR_NAME"] = sourceMirror
	} else {
		// No named Cloudflare mirror is configured. Preserve support for the
		// legacy R2_ACCOUNT_ID/R2_ACCESS_KEY_ID/R2_SECRET_ACCESS_KEY settings.
		delete(sourceCfg.Values, "HOKUTO_MIRROR_NAME")
	}

	return sourceCfg
}

func (f *optionalStringFlag) String() string {
	return f.Value
}

func (f *optionalStringFlag) Set(value string) error {
	f.Seen = true
	if value == "true" {
		f.Value = ""
		return nil
	}
	f.Value = strings.TrimSpace(value)
	return nil
}

func (f *optionalStringFlag) IsBoolFlag() bool {
	return true
}

func loadUploadCache(path string) map[string]uploadCacheEntry {
	cache := make(map[string]uploadCacheEntry)
	data, err := os.ReadFile(path)
	if err != nil {
		return cache
	}
	json.Unmarshal(data, &cache)
	return cache
}

func saveUploadCache(path string, cache map[string]uploadCacheEntry) error {
	data, err := json.MarshalIndent(cache, "", "  ")
	if err != nil {
		return err
	}
	// Replace atomically: a reader must never see a half-written file.
	tmp, err := os.CreateTemp(filepath.Dir(path), ".upload-cache-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmp.Name(), 0o644); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// uploadCachePath is where upload remembers the metadata of local binaries,
// keyed by file name, so it does not have to decompress every archive.
func uploadCachePath() string {
	return filepath.Join(CacheDir, "upload-scanning-cache.json")
}

var uploadCacheMu sync.Mutex

// updateUploadCache applies set and remove to the scanning cache on disk.
// Builds, binary fetches and upload all write it, possibly from several
// hokuto processes at once, so the read-modify-write happens under a lock and
// each writer only touches its own entries.
func updateUploadCache(set map[string]uploadCacheEntry, remove []string) error {
	if len(set) == 0 && len(remove) == 0 {
		return nil
	}
	uploadCacheMu.Lock()
	defer uploadCacheMu.Unlock()

	path := uploadCachePath()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	// Read-only is enough for flock, and still works when a hokuto running as
	// root (run0) created the lock file and the next run is the plain user.
	lock, err := os.OpenFile(path+".lock", os.O_CREATE|os.O_RDONLY, 0o644)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := unix.Flock(int(lock.Fd()), unix.LOCK_EX); err != nil {
		return err
	}
	defer unix.Flock(int(lock.Fd()), unix.LOCK_UN)

	cache := loadUploadCache(path)
	for _, filename := range remove {
		delete(cache, filename)
	}
	maps.Copy(cache, set)
	return saveUploadCache(path, cache)
}

// recordUploadCacheEntry remembers entry for the local binary at path, which
// hokuto just created or fetched, so upload finds its metadata without
// reading the archive. It is best effort: on failure upload scans the file.
func recordUploadCacheEntry(path string, entry RepoEntry) {
	info, err := os.Stat(path)
	if err != nil || info.Size() != entry.Size {
		return
	}
	err = updateUploadCache(map[string]uploadCacheEntry{
		filepath.Base(path): {Size: info.Size(), Mtime: info.ModTime(), Entry: entry},
	}, nil)
	if err != nil {
		debugf("Warning: failed to record %s in the upload scanning cache: %v\n", filepath.Base(path), err)
	}
}

func repoEntriesByFilename(entries []RepoEntry) map[string]RepoEntry {
	byFilename := make(map[string]RepoEntry, len(entries))
	for _, entry := range entries {
		if entry.Type == "meta" || entry.Filename == "" {
			continue
		}
		byFilename[entry.Filename] = entry
	}
	return byFilename
}

func selectRemoteDeleteEntries(entries []remoteDeleteEntry, action func([]remoteDeleteEntry) error) error {
	displayEntries := make([]selectableEntry, len(entries))
	for i, entry := range entries {
		displayEntries[i] = selectableEntry{
			Primary: entry.Key,
			Size:    entry.Size,
			Meta:    entry.Meta,
		}
	}
	return selectEntries("Remote Delete", "[gray]Space toggles, a selects all, n selects none, / searches, d deletes, q quits.[white]", 'd', true, displayEntries, func(indices []int) error {
		chosen := make([]remoteDeleteEntry, 0, len(indices))
		for _, idx := range indices {
			chosen = append(chosen, entries[idx])
		}
		return action(chosen)
	})
}

// handleUploadCommand implements the 'hokuto upload' command.
func handleUploadCommand(args []string, cfg *Config) error {
	ctx := context.Background()

	// 1. Parse Flags
	uploadCmd := flag.NewFlagSet("upload", flag.ContinueOnError)
	var cleanup = uploadCmd.Bool("cleanup", false, "Prompt to remove older versions on remote")
	var cleanupAll = uploadCmd.Bool("cleanup-all", false, "Remove all older versions on remote without prompting for each file")
	var reindex = uploadCmd.Bool("reindex", false, "Regenerate the remote index by scanning the bucket")
	var sync = uploadCmd.Bool("sync", false, "Upload all local files missing on remote without prompt")
	var prompt = uploadCmd.Bool("prompt", false, "Prompt for each local file missing on remote (optionally filtered by name)")
	var syncdb = uploadCmd.Bool("syncdb", false, "Upload only the global package database (pkg-db.json.zst)")
	var deletePkg optionalStringFlag
	uploadCmd.Var(&deletePkg, "delete", "Delete remote files with selector; optionally pass package name. Use --delete=all to delete everything immediately")
	var migrate = uploadCmd.Bool("copy-from-r2", false, "Copy all files from Cloudflare R2 to current mirror")
	var keepLocal = uploadCmd.Bool("keep-local", false, "Keep local binary packages that are already on the remote after --sync/--prompt")

	// Set output to stderr to avoid polluting stdout if captured
	uploadCmd.SetOutput(os.Stderr)

	if len(args) == 0 {
		fmt.Println("Usage: hk upload [options] [pkgname]")
		fmt.Println("")
		fmt.Println("Options:")
		uploadCmd.PrintDefaults()
		return nil
	}

	if err := uploadCmd.Parse(args); err != nil {
		return nil
	}

	filters := uploadCmd.Args()
	if deletePkg.Seen && deletePkg.Value == "" && len(filters) > 0 {
		deletePkg.Value = filters[0]
		filters = filters[1:]
	}

	// Usage check
	if !deletePkg.Seen && !*sync && !*prompt && !*cleanup && !*cleanupAll && !*reindex && !*syncdb && !*migrate {
		fmt.Println("Usage: hk upload [options] [pkgname]")
		fmt.Println("")
		fmt.Println("Options:")
		uploadCmd.PrintDefaults()
		return nil
	}

	// Every mode but syncdb and the copy writes the index, which is signed
	// at the end, possibly after a long sync: read the key now, while root
	// access works (an interrupt cancels it), and do not start without it.
	if *sync || *prompt || *cleanup || *cleanupAll || *reindex || deletePkg.Seen {
		if _, err := getPrivateKey(); err != nil {
			return fmt.Errorf("cannot sign the repo index: %w", err)
		}
	}

	// --- Migration Logic ---
	if *migrate {
		if cfg.Values["HOKUTO_MIRROR_NAME"] == "" || cfg.Values["HOKUTO_MIRROR_NAME"] == "cloudflare-r2" {
			return fmt.Errorf("Copying requires an active mirror different from the default Cloudflare R2")
		}

		colArrow.Print("-> ")
		colSuccess.Printf("Copying from Cloudflare R2 to '%s'\n", cfg.Values["HOKUTO_MIRROR_NAME"])

		// 1. Destination Client (Active Mirror)
		destClient, err := NewR2Client(cfg)
		if err != nil {
			return fmt.Errorf("failed to connect to destination mirror: %w", err)
		}

		// 2. Source Client (R2). Prefer the named Cloudflare mirror and only
		// fall back to the legacy R2_* configuration when it is not configured.
		sourceClient, err := NewR2Client(r2MigrationSourceConfig(cfg))
		if err != nil {
			return fmt.Errorf("failed to connect to R2: %w", err)
		}

		// 3. List Source
		colArrow.Print("-> ")
		colSuccess.Println("Listing files on R2")
		objects, err := sourceClient.ListObjects(ctx, "")
		if err != nil {
			return fmt.Errorf("failed to list R2 objects: %w", err)
		}

		colNote.Printf("Found %d objects. Checking destination\n", len(objects))

		var migratedCount int
		var skippedCount int

		destObjects, err := destClient.ListObjects(ctx, "")
		if err != nil {
			return fmt.Errorf("failed to list destination objects: %w", err)
		}
		destMap := make(map[string]int64)
		for _, o := range destObjects {
			destMap[o.Key] = o.Size
		}

		var toMigrate []R2Object
		for _, obj := range objects {
			if size, exists := destMap[obj.Key]; exists && size == obj.Size {
				skippedCount++
				continue
			}
			toMigrate = append(toMigrate, obj)
		}

		for i, obj := range toMigrate {
			// Download
			data, err := sourceClient.DownloadFile(ctx, obj.Key)
			if err != nil {
				colError.Printf("Failed to download: %v\n", err)
				continue
			}

			// Upload
			if err := destClient.UploadFile(ctx, obj.Key, data, i+1, len(toMigrate)); err != nil {
				colError.Printf("Failed to upload: %v\n", err)
				continue
			}
			migratedCount++
		}

		colSuccess.Printf("Copy complete. Copied: %d, Skipped: %d\n", migratedCount, skippedCount)
		return nil
	}

	// 2. Initialize R2 Client (Normal Flow)
	if cfg.Values["R2_ACCESS_KEY_ID"] == "" && cfg.Values["HOKUTO_MIRROR_NAME"] == "" {
		// Only check legacy keys if no named mirror is active.
		// NewR2Client checks specifics internally but this check preempts it.
		// We should relax this check if HOKUTO_MIRROR_NAME is set.
	}

	r2, err := NewR2Client(cfg)
	if err != nil {
		return err
	}

	if *syncdb {
		debugf("Flag -syncdb detected. Uploading DB\n")
		return uploadPkgDB(ctx, r2)
	}

	// 3. Fetch Remote Index
	colArrow.Print("-> ")
	colSuccess.Printf("Fetching remote index from %s\n", getMirrorDisplayName(cfg))
	remoteIndexData, err := r2.DownloadFile(ctx, "repo-index.json")
	var remoteIndex []RepoEntry
	if err != nil {
		debugf("Remote index not found or error fetching: %v\n", err)
	} else {
		remoteIndex, err = ParseRepoIndex(remoteIndexData)
		if err != nil {
			return fmt.Errorf("failed to parse remote index: %w", err)
		}
	}

	// 4. Scan Local BinDir and filter for LATEST only
	// (Skip if we are just cleaning up or reindexing and no sync/prompt requested, but reindexing needs scans?
	// The original logic scanned first. Let's keep it to support syncing.)
	colArrow.Print("-> ")
	colSuccess.Printf("Scanning local binaries in %s\n", BinDir)
	localFiles, err := filepath.Glob(filepath.Join(BinDir, "*.tar.zst"))
	if err != nil {
		return err
	}

	cache := loadUploadCache(uploadCachePath())
	cacheSet := make(map[string]uploadCacheEntry)

	scanned := scanLocalBinaries(localFiles, cache)
	latestLocals := make(map[string]RepoEntry) // key: Name-Arch-Variant
	for _, result := range scanned {
		if !result.ok {
			continue
		}
		entry := result.entry
		if result.fresh {
			cacheSet[filepath.Base(result.file)] = uploadCacheEntry{
				Size:  result.size,
				Mtime: result.mtime,
				Entry: entry,
			}
		}

		key := fmt.Sprintf("%s-%s-%s-%s-%s", entry.Name, entry.Version, entry.Revision, entry.Arch, entry.Variant)
		if existing, ok := latestLocals[key]; ok {
			// This case should only happen if we have duplicates of the exact same version/revision/arch/variant
			// which shouldn't happen with unique filenames, but good to be safe.
			if isNewer(entry, existing) {
				latestLocals[key] = entry
			}
		} else {
			latestLocals[key] = entry
		}
	}

	// Forget files that are gone, so the cache does not grow with every
	// package that was ever built or fetched. Check the disk rather than the
	// listing above: a concurrent build may have added one since.
	var cacheRemove []string
	for filename := range cache {
		if _, err := os.Stat(filepath.Join(BinDir, filename)); os.IsNotExist(err) {
			cacheRemove = append(cacheRemove, filename)
		}
	}

	if err := updateUploadCache(cacheSet, cacheRemove); err != nil {
		debugf("Warning: failed to save upload scanning cache: %v\n", err)
	}

	// 5. Compare with Remote and Upload
	newIndexMap := make(map[string]RepoEntry)
	for _, entry := range remoteIndex {
		key := fmt.Sprintf("%s-%s-%s-%s-%s", entry.Name, entry.Version, entry.Revision, entry.Arch, entry.Variant)
		newIndexMap[key] = entry
	}

	// Handle --delete logic explicitly
	var deletionsOccurred bool
	if deletePkg.Seen {
		// Check if user wants to delete everything
		if deletePkg.Value == "all" {
			colArrow.Print("-> ")
			colError.Println("WARNING: This will delete ALL packages from the remote repository!")
			if !askForConfirmation(colError, "Are you absolutely sure you want to delete ALL remote packages? ") {
				colSuccess.Println("Deletion cancelled.")
				return nil
			}

			colArrow.Print("-> ")
			colSuccess.Println("Scanning all remote packages")

			remoteObjects, err := r2.ListObjects(ctx, "")
			if err != nil {
				return fmt.Errorf("failed to list remote objects: %w", err)
			}

			var foundCount int
			for _, obj := range remoteObjects {
				if strings.HasSuffix(obj.Key, ".tar.zst") {
					if err := r2.DeleteFile(ctx, obj.Key); err != nil {
						fmt.Fprintf(os.Stderr, "Error deleting %s: %v\n", obj.Key, err)
					} else {
						foundCount++
						colSuccess.Printf("Deleted %s\n", obj.Key)
						deletionsOccurred = true
						// Clear the entire index since we're deleting everything
						for k, v := range newIndexMap {
							if v.Filename == obj.Key {
								delete(newIndexMap, k)
							}
						}
					}
				}
			}

			if foundCount == 0 {
				colWarn.Println("No remote packages found.")
			} else {
				colArrow.Print("-> ")
				colSuccess.Printf("Deleted %d packages from remote.\n", foundCount)
			}
		} else {
			// Delete selected remote files, optionally filtered by package.
			colArrow.Print("-> ")
			if deletePkg.Value == "" {
				colSuccess.Println("Scanning all remote packages")
			} else {
				colSuccess.Printf("Scanning remote for package: %s\n", deletePkg.Value)
			}

			remoteObjects, err := r2.ListObjects(ctx, "")
			if err != nil {
				return fmt.Errorf("failed to list remote objects: %w", err)
			}

			// Pattern to match: pkgname-version-revision-arch-variant.tar.zst
			// We want to verify that the filename starts with "pkgname-" to avoid partial matches (e.g. "foobar" matching "foo")
			// But verify it carefully.
			// StandardizedRemoteName uses dashes.
			// A stricter check: matches "{pkgName}-*.tar.zst"
			prefix := deletePkg.Value + "-"
			remoteIndexByFilename := repoEntriesByFilename(remoteIndex)

			var candidates []remoteDeleteEntry
			for _, obj := range remoteObjects {
				if strings.HasSuffix(obj.Key, ".tar.zst") && (deletePkg.Value == "" || strings.HasPrefix(obj.Key, prefix)) {
					meta := "remote"
					if entry, ok := remoteIndexByFilename[obj.Key]; ok {
						meta = fmt.Sprintf("%s %s-%s %s/%s", entry.Name, entry.Version, entry.Revision, entry.Arch, entry.Variant)
					}
					candidates = append(candidates, remoteDeleteEntry{Key: obj.Key, Size: obj.Size, Meta: meta})
				}
			}
			sort.Slice(candidates, func(i, j int) bool {
				return candidates[i].Key < candidates[j].Key
			})

			if len(candidates) == 0 {
				if deletePkg.Value == "" {
					colWarn.Println("No remote package files found.")
				} else {
					colWarn.Printf("No remote files found for package '%s'.\n", deletePkg.Value)
				}
			} else {
				var foundCount int
				if err := selectRemoteDeleteEntries(candidates, func(chosen []remoteDeleteEntry) error {
					if len(chosen) == 0 {
						return fmt.Errorf("no remote files selected")
					}
					for _, item := range chosen {
						if err := r2.DeleteFile(ctx, item.Key); err != nil {
							fmt.Fprintf(os.Stderr, "Error deleting %s: %v\n", item.Key, err)
							continue
						}
						foundCount++
						deletionsOccurred = true
						for k, v := range newIndexMap {
							if v.Filename == item.Key {
								delete(newIndexMap, k)
							}
						}
					}
					return nil
				}); err != nil {
					return err
				}
				if foundCount > 0 {
					colArrow.Print("-> ")
					colSuccess.Printf("Deleted %d remote file(s).\n", foundCount)
				} else {
					colWarn.Println("No remote files deleted.")
				}
			}
		}
	}

	var reindexedCount int
	if *reindex {
		colArrow.Print("-> ")
		colSuccess.Printf("Re-indexing: Scanning all objects on %s\n", getMirrorDisplayName(cfg))
		remoteObjects, err := r2.ListObjects(ctx, "")
		if err != nil {
			return fmt.Errorf("failed to list remote objects for re-indexing: %w", err)
		}

		// Reconciliation Map: only items actually present on R2 will be in the final index
		reconciledMap := make(map[string]RepoEntry)

		// Index current remoteIndex by filename for fast reconciliation
		oldByFilename := repoEntriesByFilename(remoteIndex)

		localByFilename := make(map[string]RepoEntry)
		for _, entry := range latestLocals {
			if entry.Filename == "" {
				continue
			}
			localByFilename[entry.Filename] = entry
		}

		for _, obj := range remoteObjects {
			if !strings.HasSuffix(obj.Key, ".tar.zst") {
				continue
			}

			// Reuse entries produced by the current metadata scanner. An empty
			// dependency list is valid and must not force another archive download.
			if existing, ok := oldByFilename[obj.Key]; ok &&
				existing.Size == obj.Size &&
				repoEntryMetadataCurrent(existing) {
				key := fmt.Sprintf("%s-%s-%s-%s-%s", existing.Name, existing.Version, existing.Revision, existing.Arch, existing.Variant)
				reconciledMap[key] = existing
				continue
			}

			// 2. Check if we have it locally
			if local, ok := localByFilename[obj.Key]; ok && local.Size == obj.Size {
				key := fmt.Sprintf("%s-%s-%s-%s-%s", local.Name, local.Version, local.Revision, local.Arch, local.Variant)
				reconciledMap[key] = local
				reindexedCount++
				continue
			}

			// 3. Last resort: download and parse (expensive but necessary for new/changed files)
			colArrow.Print("-> ")
			colWarn.Printf("Remote file %s not in index or local cache. Fetching metadata\n", obj.Key)
			data, err := r2.DownloadFile(ctx, obj.Key)
			if err != nil {
				debugf("Warning: failed to download %s for re-indexing: %v\n", obj.Key, err)
				continue
			}

			// We need a temporary file to use ReadPackageMetadata logic or just use bytes
			tmpDir, cleanup, err := privateTempDir("hokuto-reindex-")
			if err != nil {
				debugf("Warning: %v\n", err)
				continue
			}
			tmpFile := filepath.Join(tmpDir, filepath.Base(obj.Key))
			if err := os.WriteFile(tmpFile, data, 0644); err != nil {
				cleanup()
				debugf("Warning: failed to write tmp file for %s: %v\n", obj.Key, err)
				continue
			}
			entry, err := ReadPackageMetadata(tmpFile)
			cleanup()
			if err != nil {
				debugf("Warning: failed to parse metadata for %s: %v\n", obj.Key, err)
				continue
			}
			// --- NEW: Sanity Check ---
			if entry.Name == "" || entry.Version == "" {
				debugf("Warning: skipping remote file %s: missing metadata Name or Version\n", obj.Key)
				continue
			}

			key := fmt.Sprintf("%s-%s-%s-%s-%s", entry.Name, entry.Version, entry.Revision, entry.Arch, entry.Variant)
			reconciledMap[key] = entry
			reindexedCount++
		}

		newIndexMap = reconciledMap

		if reindexedCount > 0 {
			colSuccess.Printf("Re-indexing complete. Added/Updated %d files in the index.\n", reindexedCount)
		}
	}

	var uploadedCount int
	// Sort local keys for deterministic processing
	var sortedKeys []string
	for k := range latestLocals {
		sortedKeys = append(sortedKeys, k)
	}
	sort.Strings(sortedKeys)

	// First, build a list of everything that definitely needs uploading (or might if prompted)
	type uploadTask struct {
		key    string
		local  RepoEntry
		prompt bool
		reason string
	}
	var tasks []uploadTask

	for _, key := range sortedKeys {
		local := latestLocals[key]
		//if *sync && strings.HasPrefix(local.Name, "cuda") {
		//	continue
		//}

		remote, exists := newIndexMap[key]
		needsUpload := false
		reason := ""
		if !exists {
			needsUpload = true
			reason = " (remote missing)"
			// Since we now include version in the key, "newer" logic in the map is less relevant
			// because existing remote versions are separate keys.
			// But if we are overwriting an EXACT match (same version/rev/arch/variant), check checksum.
		} else if local.B3Sum != remote.B3Sum {
			needsUpload = true
			reason = " (checksum mismatch)"
		}

		if needsUpload {
			activePrompt := *prompt
			if activePrompt && len(filters) > 0 {
				matched := false
				for _, f := range filters {
					if strings.Contains(local.Name, f) {
						matched = true
						break
					}
				}
				if !matched {
					activePrompt = false
				}
			}

			if !*sync && !activePrompt {
				continue
			}

			tasks = append(tasks, uploadTask{
				key:    key,
				local:  local,
				prompt: activePrompt,
				reason: reason,
			})
		}
	}

	for i, task := range tasks {
		if task.prompt {
			colArrow.Print("-> ")
			if !askForConfirmation(colWarn, "Upload %s %s-%s (%s, %s)%s? ", task.local.Name, task.local.Version, task.local.Revision, task.local.Arch, task.local.Variant, task.reason) {
				continue
			}
		}

		localPath := filepath.Join(BinDir, task.local.Filename)
		if err := r2.UploadLocalFile(ctx, task.local.Filename, localPath, i+1, len(tasks)); err != nil {
			return fmt.Errorf("failed to upload %s: %w", task.local.Name, err)
		}

		newIndexMap[task.key] = task.local
		uploadedCount++
	}

	// 6. Cleanup old versions on R2
	if *cleanup || *cleanupAll {
		colArrow.Print("-> ")
		colSuccess.Printf("Checking for old versions on %s to cleanup\n", getMirrorDisplayName(cfg))
		remoteObjects, err := r2.ListObjects(ctx, "")
		if err != nil {
			return fmt.Errorf("failed to list remote files: %w", err)
		}

		// Identify the latest version in each retained major release line.
		type pkgGroupKey struct {
			Name    string
			Major   string
			Arch    string
			Variant string
		}
		groupedPkgs := make(map[pkgGroupKey][]RepoEntry)
		for _, entry := range newIndexMap {
			if entry.Type == "meta" || entry.Filename == "" {
				continue
			}
			major := strings.SplitN(entry.Version, ".", 2)[0]
			k := pkgGroupKey{Name: entry.Name, Major: major, Arch: entry.Arch, Variant: entry.Variant}
			groupedPkgs[k] = append(groupedPkgs[k], entry)
		}

		activeFiles := make(map[string]bool)
		activeFiles["repo-index.json"] = true
		activeFiles["repo-index.json.sig"] = true

		for _, entries := range groupedPkgs {
			// Sort so the first element is the newest
			sort.Slice(entries, func(i, j int) bool {
				return isNewer(entries[i], entries[j])
			})
			// Keep the newest version of this major as active.
			if len(entries) > 0 {
				activeFiles[entries[0].Filename] = true
			}
		}
		// And the older releases published packages depend on (glew 2.2.0
		// for rpcs3's glew<2.3), which share a major line with a newer one.
		var indexEntries []RepoEntry
		for _, entry := range newIndexMap {
			indexEntries = append(indexEntries, entry)
		}
		for filename := range releasesNeededByDependents(indexEntries) {
			activeFiles[filename] = true
		}

		var deletedCount int
		for _, obj := range remoteObjects {
			if !activeFiles[obj.Key] && strings.HasSuffix(obj.Key, ".tar.zst") {
				shouldDelete := *cleanupAll
				if !shouldDelete {
					colArrow.Print("-> ")
					shouldDelete = askForConfirmation(colError, "Delete old version/orphan from %s: %s? ", getMirrorDisplayName(cfg), obj.Key)
				}
				if shouldDelete {
					if *cleanupAll {
						colArrow.Print("-> ")
						colSuccess.Printf("Deleting old version/orphan: ")
						colNote.Printf("%s\n", obj.Key)
					}
					if err := r2.DeleteFile(ctx, obj.Key); err != nil {
						fmt.Fprintf(os.Stderr, "Warning: failed to delete %s: %v\n", obj.Key, err)
					} else {
						deletedCount++
						deletionsOccurred = true
						// IMPORTANT: Remove from the index map so we don't re-upload a broken link
						for k, v := range newIndexMap {
							if v.Filename == obj.Key {
								delete(newIndexMap, k)
							}
						}
					}
				}
			}
		}
		if deletedCount > 0 {
			colSuccess.Printf("Cleanup complete. Deleted %d old files.\n", deletedCount)
		}
	}

	// 7. Storage Reporting
	colArrow.Print("-> ")
	colSuccess.Println("Calculating storage usage")
	allObjects, err := r2.ListObjects(ctx, "")
	if err == nil {
		var totalSize int64
		for _, obj := range allObjects {
			totalSize += obj.Size
		}

		activeMirrorName := cfg.Values["HOKUTO_MIRROR_NAME"]
		mType := cfg.Values["MIRROR_"+activeMirrorName+"_TYPE"]
		isR2 := (activeMirrorName == "" && cfg.Values["R2_ACCOUNT_ID"] != "") ||
			strings.HasPrefix(strings.ToLower(activeMirrorName), "cloudflare") ||
			strings.ToLower(mType) == "r2"

		colArrow.Print("-> ")
		colSuccess.Printf("Storage used: ")
		if isR2 {
			const tenGB = 10 * 1024 * 1024 * 1024
			percent := (float64(totalSize) / float64(tenGB)) * 100
			colNote.Printf("%s / 10 GiB (%.1f%%)\n", humanReadableSize(totalSize), percent)

			if totalSize > (tenGB * 9 / 10) {
				colWarn.Printf("Warning: You are using over 90%% of your free %s storage limit!\n", getMirrorDisplayName(cfg))
			}
		} else {
			colNote.Printf("%s\n", humanReadableSize(totalSize))
		}
	}

	// 8. Finalize Index
	metaIndexChanged := syncMetaPackageIndexEntries(newIndexMap)
	if uploadedCount > 0 || *cleanup || *cleanupAll || (*reindex && reindexedCount > 0) || deletionsOccurred || metaIndexChanged {
		colArrow.Print("-> ")
		colSuccess.Println("Updating remote index")

		var finalizedIndex []RepoEntry
		for _, k := range sortedKeys {
			if entry, ok := newIndexMap[k]; ok {
				finalizedIndex = append(finalizedIndex, entry)
			}
		}
		// Also add entries from remote that weren't in sortedKeys (local)
		for k, entry := range newIndexMap {
			found := false
			for _, sk := range sortedKeys {
				if k == sk {
					found = true
					break
				}
			}
			if !found {
				finalizedIndex = append(finalizedIndex, entry)
			}
		}
		// Sort final index by Name, Arch, Variant for consistency
		sort.Slice(finalizedIndex, func(i, j int) bool {
			a, b := finalizedIndex[i], finalizedIndex[j]
			if a.Name != b.Name {
				return a.Name < b.Name
			}
			if a.Arch != b.Arch {
				return a.Arch < b.Arch
			}
			if a.Variant != b.Variant {
				return a.Variant < b.Variant
			}
			// Sort by version (descending preferred? No, usually ls lists ascending, but let's stick to standard sort order)
			// Actually, for "ls", seeing versions in order is good.
			// Let's sort ascending by version, then revision.
			cmp := compareVersions(a.Version, b.Version)
			if cmp != 0 {
				return cmp < 0
			}
			ar, _ := strconv.Atoi(a.Revision)
			br, _ := strconv.Atoi(b.Revision)
			return ar < br
		})

		indexBytes, err := json.MarshalIndent(finalizedIndex, "", "  ")
		if err != nil {
			return err
		}
		// 9. Sign, then upload the index and its signature: an index the
		// signature does not match is refused by every client, so without a
		// signature the published index stays as it is.
		sigBytes, err := SignRepoIndex(indexBytes)
		if err != nil {
			return fmt.Errorf("%w; the remote index was not updated: run hokuto upload --reindex", err)
		}
		if err := r2.UploadFile(ctx, "repo-index.json", indexBytes); err != nil {
			return fmt.Errorf("failed to upload index: %w", err)
		}
		if err := r2.UploadFile(ctx, "repo-index.json.sig", sigBytes); err != nil {
			return fmt.Errorf("failed to upload index signature: %w; run hokuto upload --reindex", err)
		}
		colSuccess.Println("Remote index signature updated.")

		colSuccess.Printf("Sync complete. Updated index with %d new uploads.\n", uploadedCount)
	} else {
		colArrow.Print("-> ")
		colSuccess.Printf("Everything up to date.\n")
	}

	if *sync || *reindex {
		if *reindex {
			if err := generatePkgDBQuiet(cfg); err != nil {
				return fmt.Errorf("failed to refresh global package database: %w", err)
			}
		}
		if err := uploadPkgDB(ctx, r2); err != nil {
			return err
		}
	}

	if (*sync || *prompt) && !*keepLocal {
		removeUploadedLocalBinaries(latestLocals, newIndexMap)
	}

	return nil
}

type localBinaryScan struct {
	file  string
	entry RepoEntry
	size  int64
	mtime time.Time
	ok    bool
	fresh bool // read from the archive rather than the scanning cache
}

// localBinaryScanWorkers bounds how many archives are read at once. Each one
// holds a zstd decoder and hashes the whole file, so the limit trades memory
// and disk contention against the per-file latency it hides.
const localBinaryScanWorkers = 4

// scanLocalBinaries returns the metadata of each file, in input order. Files
// whose size and mtime match the scanning cache are served from it; only new
// or changed files are opened, and those are read in parallel, since each
// needs a full BLAKE3 pass and a full decompression of the archive.
func scanLocalBinaries(files []string, cache map[string]uploadCacheEntry) []localBinaryScan {
	results := make([]localBinaryScan, len(files))
	var pending []int
	for i, file := range files {
		results[i].file = file
		info, err := os.Stat(file)
		if err != nil {
			debugf("Warning: skipping %s: %v\n", file, err)
			continue
		}
		results[i].size = info.Size()
		results[i].mtime = info.ModTime()
		if cached, ok := cache[filepath.Base(file)]; ok &&
			cached.Size == info.Size() &&
			cached.Mtime.Equal(info.ModTime()) &&
			repoEntryMetadataCurrent(cached.Entry) {
			results[i].entry = cached.Entry
			results[i].ok = true
			continue
		}
		pending = append(pending, i)
	}
	if len(pending) > 0 {
		debugf("Reading metadata of %d new local binaries (%d cached)\n", len(pending), len(files)-len(pending))
	}

	jobs := make(chan int)
	var wg sync.WaitGroup
	for w := 0; w < min(localBinaryScanWorkers, len(pending)); w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				file := results[i].file
				entry, err := ReadPackageMetadata(file)
				if err != nil {
					debugf("Warning: skipping %s: %v\n", file, err)
					continue
				}
				if entry.Name == "" || entry.Version == "" {
					debugf("Warning: skipping %s: missing metadata Name or Version (corruption?)\n", filepath.Base(file))
					continue
				}
				results[i].entry = entry
				results[i].ok = true
				results[i].fresh = true
			}
		}()
	}
	for _, i := range pending {
		jobs <- i
	}
	close(jobs)
	wg.Wait()
	return results
}

// removeUploadedLocalBinaries deletes local packages from BinDir once the
// remote index serves the identical file (same name and checksum): builds
// uploaded by this run and dependencies fetched from the mirror. Anything the
// remote does not have -- a build declined at the prompt, packages --sync
// skips, local-only builds -- is kept. Nothing is removed while another hokuto
// build runs, since it may be about to install a package it just built.
func removeUploadedLocalBinaries(locals, remote map[string]RepoEntry) {
	if activeSessions := otherActiveHokutoBuildSessions(); len(activeSessions) > 0 {
		colArrow.Print("-> ")
		colWarn.Printf("Keeping local binary packages; another Hokuto build is active (pid %s)\n", joinPIDs(activeSessions))
		return
	}

	removed, kept := 0, 0
	var freed int64
	var removedFiles []string
	for key, local := range locals {
		if local.Filename == "" {
			continue
		}
		served, ok := remote[key]
		if !ok || served.Filename != local.Filename || served.B3Sum == "" || served.B3Sum != local.B3Sum {
			kept++
			continue
		}
		path := filepath.Join(BinDir, local.Filename)
		info, err := os.Stat(path)
		if err != nil {
			continue
		}
		if err := os.Remove(path); err != nil {
			debugf("Warning: failed to remove uploaded package %s: %v\n", path, err)
			kept++
			continue
		}
		removedFiles = append(removedFiles, local.Filename)
		freed += info.Size()
		removed++
	}
	if removed == 0 {
		return
	}
	if err := updateUploadCache(nil, removedFiles); err != nil {
		debugf("Warning: failed to save upload scanning cache: %v\n", err)
	}
	colArrow.Print("-> ")
	colSuccess.Printf("Removed %d local binary package(s) already on the remote (%s freed", removed, humanReadableSize(freed))
	if kept > 0 {
		colSuccess.Printf(", kept %d not on the remote", kept)
	}
	colSuccess.Println(")")
}

func uploadPkgDB(ctx context.Context, r2 *R2Client) error {
	colArrow.Print("-> ")
	colNote.Printf("Syncing global package database to %s\n", getMirrorDisplayName(r2.Config))

	debugf("Reading local database from %s\n", PkgDBPath)
	data, err := os.ReadFile(PkgDBPath)
	if err != nil {
		if os.IsNotExist(err) {
			return fmt.Errorf("local database not found: %s. Generate it first with 'hokuto meta -db'", PkgDBPath)
		}
		return fmt.Errorf("failed to read local database: %w", err)
	}
	debugf("Read %d bytes from database\n", len(data))

	filename := filepath.Base(PkgDBPath)
	debugf("Uploading to R2 as %s\n", filename)
	if err := r2.UploadFile(ctx, filename, data); err != nil {
		return fmt.Errorf("failed to upload database: %w", err)
	}

	colArrow.Print("-> ")
	colSuccess.Println("Global package database synced successfully.")
	return nil
}

func humanReadableSize(b int64) string {
	const unit = 1024
	if b < unit {
		return fmt.Sprintf("%d B", b)
	}
	div, exp := int64(unit), 0
	for n := b / unit; n >= unit; n /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(b)/float64(div), "KMGTPE"[exp])
}
