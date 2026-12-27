package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/docindex"
	"github.com/seaG7/Loup/internal/gitrepo"
	"github.com/seaG7/Loup/internal/model"
)

// cmdRemember provides merge-safe typed institutional decision & domain-glossary capture
// (`loup remember "<text>" --for <scope> [--kind invariant|pitfall|term|decision|convention]`),
// plus `--list [--for <scope>]` and `--prune` lifecycle hygiene.
// Persists into `.loup/memory.jsonl` (merge-conflict free across parallel branches) while transparently reading legacy `.loup/memory.md`.
func cmdRemember(ctx context.Context, args []string) int {
	fs := flag.NewFlagSet("remember", flag.ContinueOnError)
	forScope := fs.String("for", "", "Path, glob, or domain this decision applies to (e.g. internal/verify/**)")
	kindFlag := fs.String("kind", "invariant", "Record kind: invariant | pitfall | term | decision | convention")
	listFlag := fs.Bool("list", false, "List saved records from .loup/memory.jsonl + .loup/memory.md")
	pruneFlag := fs.Bool("prune", false, "Remove stale entries whose scope matches 0 repo files/domains")
	supersedeID := fs.String("supersede", "", "Supersede an existing memory record ID with a new decision")
	forgetID := fs.String("forget", "", "Mark an existing memory record ID as decayed/forgotten")
	reverifyID := fs.String("reverify", "", "Recompute AST anchor hashes for an existing memory record ID against live code")
	reverifyStale := fs.Bool("reverify-stale", false, "Batch-reverify all stale memory records whose anchored symbols exist in live code")
	staleAlias := fs.Bool("stale", false, "Alias for --reverify-stale")
	dryRunFlag := fs.Bool("dry-run", false, "Preview batch reverify updates without writing .loup/memory.jsonl")
	var anchorFlags stringSliceFlag
	fs.Var(&anchorFlags, "anchor", "AST symbol anchor (<path#Symbol>, repeatable) for automatic staleness detection")
	args = reorderFlags(args, map[string]bool{"for": true, "kind": true, "supersede": true, "forget": true, "reverify": true, "anchor": true})
	if err := fs.Parse(args); err != nil {
		return model.ExitRuntimeError
	}

	repo, _, err := openRepoAndConfig(ctx)
	if err != nil {
		fmt.Fprintf(os.Stderr, "loup kb add: %v\n", err)
		return model.ExitRuntimeError
	}

	if *listFlag {
		recs := docindex.LoadMemoryRecords(repo.TopLevel)
		scopeFilter := docindex.NormalizeMemoryScope(*forScope)
		var allAnchors []string
		for _, r := range recs {
			allAnchors = append(allAnchors, r.Anchors...)
		}
		anchorFiles := make(map[string]*astcore.FileFacts)
		if len(allAnchors) > 0 {
			for _, ff := range parseAnchorFiles(repo.TopLevel, allAnchors) {
				if ff != nil {
					anchorFiles[filepath.ToSlash(ff.Path)] = ff
				}
			}
		}
		rawLookup := diskRawLookup(repo.TopLevel)
		var freshLines, staleLines []string
		for _, r := range recs {
			if scopeFilter != "" && !strings.EqualFold(r.Scope, scopeFilter) &&
				!docindex.MemoryScopeMatchesPath(scopeFilter, r.Scope) &&
				!docindex.MemoryScopeMatchesPath(r.Scope, scopeFilter) {
				continue
			}
			extra := ""
			stale := false
			reason := ""
			if len(r.Anchors) > 0 {
				extra = " [anchors: " + strings.Join(r.Anchors, ", ") + "]"
				stale, reason = docindex.MemoryAnchorDriftStatusWithRaw(r, anchorFiles, rawLookup)
				if stale {
					if reason != "" {
						extra += " [STALE: " + reason + "]"
					} else {
						extra += " [STALE]"
					}
				}
			}
			line := fmt.Sprintf("- [%s] (%s %s)%s %s\n", r.Scope, r.ID, r.Kind, extra, r.Text)
			if stale {
				staleLines = append(staleLines, line)
			} else {
				freshLines = append(freshLines, line)
			}
		}
		if len(freshLines)+len(staleLines) == 0 {
			fmt.Println("(no matching entries in .loup/memory.jsonl / .loup/memory.md)")
		} else {
			for _, l := range freshLines {
				fmt.Print(l)
			}
			for _, l := range staleLines {
				fmt.Print(l)
			}
		}
		return model.ExitOK
	}

	if *pruneFlag {
		recs := docindex.LoadMemoryRecords(repo.TopLevel)
		if len(recs) == 0 {
			fmt.Println("loup remember --prune: 0 entries in .loup/memory.jsonl")
			return model.ExitOK
		}
		workingFiles, wErr := repo.ListWorkingFiles(ctx)
		if wErr != nil {
			fmt.Fprintf(os.Stderr, "loup remember --prune: failed to list repo files: %v\n", wErr)
			return model.ExitRuntimeError
		}
		legacyRaw, _ := os.ReadFile(filepath.Join(repo.TopLevel, filepath.FromSlash(docindex.MemoryMDRelPath)))
		legacyIDs := make(map[string]bool)
		for _, lr := range docindex.ParseMemoryMD(legacyRaw) {
			legacyIDs[lr.ID] = true
		}
		// Preserve existing decayed tombstones for read-only `.loup/memory.md` records so pruning never resurrects them.
		existingTombstones := make(map[string]model.MemoryRecord)
		if rawJSONL, rErr := os.ReadFile(filepath.Join(repo.TopLevel, filepath.FromSlash(docindex.MemoryJSONLRelPath))); rErr == nil {
			for _, jr := range docindex.ParseMemoryJSONL(rawJSONL) {
				if legacyIDs[jr.ID] {
					if jr.Status == "decayed" {
						existingTombstones[jr.ID] = jr
					} else if jr.Status == "active" {
						delete(existingTombstones, jr.ID)
					}
				}
			}
		}
		var kept []model.MemoryRecord
		activeKept := 0
		pruned := 0
		for _, r := range recs {
			if memoryScopeMatchesAnyRepoFile(r.Scope, workingFiles) {
				kept = append(kept, r)
				activeKept++
			} else {
				pruned++
				if legacyIDs[r.ID] {
					// Keep `.loup/memory.md` strictly read-only by recording a decayed tombstone in `.loup/memory.jsonl`.
					tomb := r
					tomb.Status = "decayed"
					tomb.Supersedes = ""
					existingTombstones[r.ID] = tomb
				}
			}
		}
		if pruned == 0 {
			fmt.Printf("loup kb prune: all %d entry(s) match live repo files\n", activeKept)
			return model.ExitOK
		}
		for _, tomb := range existingTombstones {
			kept = append(kept, tomb)
		}
		if wErr := docindex.WriteMemoryJSONL(repo.TopLevel, kept); wErr != nil {
			fmt.Fprintf(os.Stderr, "loup kb prune: %v\n", wErr)
			return model.ExitRuntimeError
		}
		// Legacy `.loup/memory.md` is strictly read-only import; never mutated.
		fmt.Printf("loup kb prune: removed %d stale entry(s), kept %d in %s\n", pruned, activeKept, docindex.MemoryJSONLRelPath)
		return model.ExitOK
	}

	if *reverifyStale || (*staleAlias && *reverifyID == "") {
		if len(fs.Args()) > 0 || *reverifyID != "" {
			fmt.Fprintln(os.Stderr, "loup kb reverify: cannot combine --stale with an explicit record ID")
			return model.ExitRuntimeError
		}
		rawJSONL, _ := os.ReadFile(filepath.Join(repo.TopLevel, filepath.FromSlash(docindex.MemoryJSONLRelPath)))
		recs := docindex.ParseMemoryJSONL(rawJSONL)
		superseded := make(map[string]bool)
		latestIdx := make(map[string]int, len(recs))
		for i, r := range recs {
			latestIdx[r.ID] = i
			if r.Supersedes != "" {
				superseded[r.Supersedes] = true
			}
		}
		var allAnchors []string
		for i, r := range recs {
			if latestIdx[r.ID] != i || r.Status == "decayed" || r.Status == "superseded" || superseded[r.ID] || len(r.Anchors) == 0 {
				continue
			}
			allAnchors = append(allAnchors, r.Anchors...)
		}
		parsedAnchors := parseAnchorFiles(repo.TopLevel, allAnchors)
		anchorFiles := make(map[string]*astcore.FileFacts, len(parsedAnchors))
		for _, ff := range parsedAnchors {
			if ff != nil {
				anchorFiles[filepath.ToSlash(ff.Path)] = ff
			}
		}
		rawLookup := diskRawLookup(repo.TopLevel)
		updatedCnt := 0
		skippedCnt := 0
		for i := range recs {
			r := &recs[i]
			if latestIdx[r.ID] != i || r.Status == "decayed" || r.Status == "superseded" || superseded[r.ID] || len(r.Anchors) == 0 {
				continue
			}
			stale, reason := docindex.MemoryAnchorDriftStatusWithRaw(*r, anchorFiles, rawLookup)
			if !stale {
				continue
			}
			hashes, missing := docindex.ComputeAnchorHashes(r.Anchors, parsedAnchors)
			if len(missing) > 0 {
				skippedCnt++
				fmt.Printf("  [SKIP] %s (%s): %s\n", r.ID, r.Scope, reason)
				continue
			}
			bodyHashes := docindex.ComputeAnchorBodyHashes(r.Anchors, parsedAnchors, rawLookup)
			updatedCnt++
			if *dryRunFlag {
				fmt.Printf("  [DRY-RUN] would reverify %s (%s): %s\n", r.ID, r.Scope, reason)
			} else {
				r.AnchorHashes = hashes
				r.AnchorBodyHashes = bodyHashes
				fmt.Printf("  [REVERIFIED] %s (%s): %s\n", r.ID, r.Scope, reason)
			}
		}
		if updatedCnt == 0 && skippedCnt == 0 {
			fmt.Println("loup kb reverify --stale: 0 stale anchored records found.")
			return model.ExitOK
		}
		if !*dryRunFlag && updatedCnt > 0 {
			if wErr := docindex.WriteMemoryJSONL(repo.TopLevel, recs); wErr != nil {
				fmt.Fprintf(os.Stderr, "loup kb reverify: %v\n", wErr)
				return model.ExitRuntimeError
			}
		}
		if *dryRunFlag {
			fmt.Printf("loup kb reverify --stale --dry-run: %d would be reverified, %d skipped (missing symbols)\n", updatedCnt, skippedCnt)
		} else {
			fmt.Printf("loup kb reverify --stale: reverified %d record(s), skipped %d (missing symbols)\n", updatedCnt, skippedCnt)
		}
		return model.ExitOK
	}

	if *reverifyID != "" {
		targetID := strings.TrimSpace(*reverifyID)
		rawJSONL, _ := os.ReadFile(filepath.Join(repo.TopLevel, filepath.FromSlash(docindex.MemoryJSONLRelPath)))
		recs := docindex.ParseMemoryJSONL(rawJSONL)
		superseded := make(map[string]bool)
		idx := -1
		for i, r := range recs {
			if r.Supersedes != "" {
				superseded[r.Supersedes] = true
			}
			if r.ID == targetID {
				idx = i
			}
		}
		if idx < 0 || recs[idx].Status == "decayed" || recs[idx].Status == "superseded" || superseded[targetID] {
			fmt.Fprintf(os.Stderr, "loup kb reverify: active record ID %q not found\n", targetID)
			return model.ExitRuntimeError
		}
		if len(anchorFlags) > 0 {
			clean, aErr := docindex.ValidateMemoryAnchors(anchorFlags)
			if aErr != nil {
				fmt.Fprintf(os.Stderr, "loup remember --reverify: %v\n", aErr)
				return model.ExitRuntimeError
			}
			recs[idx].Anchors = clean
		}
		if len(recs[idx].Anchors) == 0 {
			fmt.Fprintf(os.Stderr, "loup remember --reverify: record %q has no --anchor symbols to reverify\n", targetID)
			return model.ExitRuntimeError
		}
		parsedAnchors := parseAnchorFiles(repo.TopLevel, recs[idx].Anchors)
		hashes, missing := docindex.ComputeAnchorHashes(recs[idx].Anchors, parsedAnchors)
		if len(missing) > 0 {
			fmt.Fprintf(os.Stderr, "loup kb reverify: anchor(s) not found in live AST: %s\n", strings.Join(missing, ", "))
			return model.ExitRuntimeError
		}
		recs[idx].AnchorHashes = hashes
		recs[idx].AnchorBodyHashes = docindex.ComputeAnchorBodyHashes(recs[idx].Anchors, parsedAnchors, diskRawLookup(repo.TopLevel))
		if wErr := docindex.WriteMemoryJSONL(repo.TopLevel, recs); wErr != nil {
			fmt.Fprintf(os.Stderr, "loup kb reverify: %v\n", wErr)
			return model.ExitRuntimeError
		}
		fmt.Printf("loup kb: reverified %d AST anchor(s) for record `%s`\n", len(hashes), targetID)
		return model.ExitOK
	}

	if *forgetID != "" {
		targetID := strings.TrimSpace(*forgetID)
		rawJSONL, _ := os.ReadFile(filepath.Join(repo.TopLevel, filepath.FromSlash(docindex.MemoryJSONLRelPath)))
		recs := docindex.ParseMemoryJSONL(rawJSONL)
		legacyRaw, _ := os.ReadFile(filepath.Join(repo.TopLevel, filepath.FromSlash(docindex.MemoryMDRelPath)))
		legacyByID := make(map[string]model.MemoryRecord)
		for _, lr := range docindex.ParseMemoryMD(legacyRaw) {
			legacyByID[lr.ID] = lr
		}
		var kept []model.MemoryRecord
		found := false
		activeKept := 0
		for _, r := range recs {
			if r.ID == targetID {
				if r.Status != "decayed" && r.Status != "superseded" {
					found = true
				}
				continue
			}
			kept = append(kept, r)
			if r.Status != "decayed" && r.Status != "superseded" {
				activeKept++
			}
		}
		if lr, isLegacy := legacyByID[targetID]; isLegacy {
			// Always retain a decayed tombstone when targetID exists in read-only `.loup/memory.md`
			// so repeat `forget` or a prior `prune` can NEVER resurrect the legacy record!
			kept = append(kept, model.MemoryRecord{
				ID:     lr.ID,
				Kind:   lr.Kind,
				Scope:  lr.Scope,
				Text:   lr.Text,
				Status: "decayed",
			})
			if wErr := docindex.WriteMemoryJSONL(repo.TopLevel, kept); wErr != nil {
				fmt.Fprintf(os.Stderr, "loup kb forget: %v\n", wErr)
				return model.ExitRuntimeError
			}
			fmt.Printf("loup kb forget: marked legacy record %q decayed in %s (legacy %s left read-only)\n", targetID, docindex.MemoryJSONLRelPath, docindex.MemoryMDRelPath)
			return model.ExitOK
		}
		if !found {
			fmt.Fprintf(os.Stderr, "loup kb forget: record ID %q not found\n", targetID)
			return model.ExitRuntimeError
		}
		if wErr := docindex.WriteMemoryJSONL(repo.TopLevel, kept); wErr != nil {
			fmt.Fprintf(os.Stderr, "loup kb forget: %v\n", wErr)
			return model.ExitRuntimeError
		}
		fmt.Printf("loup kb forget: forgotten record %q (kept %d active record(s))\n", targetID, activeKept)
		return model.ExitOK
	}

	decision := strings.Join(fs.Args(), " ")
	scope := docindex.NormalizeMemoryScope(*forScope)
	if *supersedeID != "" && scope == "" {
		for _, r := range docindex.LoadMemoryRecords(repo.TopLevel) {
			if r.ID == strings.TrimSpace(*supersedeID) {
				scope = r.Scope
				break
			}
		}
	}
	if strings.TrimSpace(decision) == "" || scope == "" {
		fmt.Fprintln(os.Stderr, "usage: loup kb add \"<decision or term>\" --for <path|glob|domain> [--kind invariant|pitfall|term|decision|convention] [--anchor <file#Sym>] [--supersede <id>]")
		return model.ExitRuntimeError
	}

	if workingFiles, wErr := repo.ListWorkingFiles(ctx); wErr == nil && len(workingFiles) > 0 {
		if !memoryScopeMatchesAnyRepoFile(scope, workingFiles) {
			fmt.Fprintf(os.Stderr, "loup kb add: warning: scope %q matched 0 files/domains in repo\n", scope)
		}
	}

	var cleanAnchors []string
	var anchorHashes map[string]string
	var anchorBodyHashes map[string]string
	if len(anchorFlags) > 0 {
		var aErr error
		cleanAnchors, aErr = docindex.ValidateMemoryAnchors(anchorFlags)
		if aErr != nil {
			fmt.Fprintf(os.Stderr, "loup kb add: %v\n", aErr)
			return model.ExitRuntimeError
		}
		parsedAnchors := parseAnchorFiles(repo.TopLevel, cleanAnchors)
		var missing []string
		anchorHashes, missing = docindex.ComputeAnchorHashes(cleanAnchors, parsedAnchors)
		anchorBodyHashes = docindex.ComputeAnchorBodyHashes(cleanAnchors, parsedAnchors, diskRawLookup(repo.TopLevel))
		if len(missing) > 0 {
			fmt.Fprintf(os.Stderr, "loup kb add: warning: anchor(s) not found in live AST: %s\n", strings.Join(missing, ", "))
		}
	}

	saved, dup, aErr := docindex.AppendMemoryRecord(repo.TopLevel, model.MemoryRecord{
		Kind:             *kindFlag,
		Scope:            scope,
		Text:             decision,
		Supersedes:       strings.TrimSpace(*supersedeID),
		Anchors:          cleanAnchors,
		AnchorHashes:     anchorHashes,
		AnchorBodyHashes: anchorBodyHashes,
	})
	if aErr != nil {
		fmt.Fprintf(os.Stderr, "loup kb add: %v\n", aErr)
		return model.ExitRuntimeError
	}
	if dup {
		if len(cleanAnchors) > 0 {
			fmt.Printf("loup kb add: updated anchors on existing record `%s` for `%s` (%d anchor(s))\n", saved.ID, saved.Scope, len(saved.Anchors))
			return model.ExitOK
		}
		fmt.Printf("loup kb add: invariant already recorded for `%s` (%s, skipped duplicate)\n", saved.Scope, saved.ID)
		return model.ExitOK
	}
	fmt.Printf("loup kb add: saved %s `%s` for `%s` in %s\n", saved.Kind, saved.ID, saved.Scope, docindex.MemoryJSONLRelPath)
	return model.ExitOK
}

// diskRawLookup returns a symlink-safe (os.OpenRoot), memoized file-byte loader for verifying
// `.loup/memory.jsonl` semantic body hashes on anchored leaf symbols.
func diskRawLookup(repoRoot string) func(path string) []byte {
	if repoRoot == "" {
		return nil
	}
	cache := make(map[string][]byte)
	return func(rel string) []byte {
		norm := filepath.ToSlash(rel)
		if b, ok := cache[norm]; ok {
			return b
		}
		root, err := os.OpenRoot(repoRoot)
		if err != nil {
			cache[norm] = nil
			return nil
		}
		defer root.Close()
		b, err := root.ReadFile(filepath.FromSlash(norm))
		if err != nil {
			cache[norm] = nil
			return nil
		}
		cache[norm] = b
		return b
	}
}

// filterMemoryForPaths returns formatted `[kind:scope] text` strings from `.loup/memory.jsonl` + `.loup/memory.md`
// matching any of the given repository paths or their domains (for `review.BuildOptions.ProjectMemory`).
func filterMemoryForPaths(repoRoot string, paths []string) []string {
	recs := docindex.SortMemoriesBySpecificity(docindex.LoadMemoryRecords(repoRoot))
	if len(recs) == 0 || len(paths) == 0 {
		return nil
	}
	var out []string
	seen := make(map[string]bool)
	for _, r := range recs {
		matched := false
		for _, p := range paths {
			if docindex.MemoryScopeMatchesPath(p, r.Scope) {
				matched = true
				break
			}
		}
		if matched {
			line := fmt.Sprintf("[%s:%s] %s", r.Kind, r.Scope, r.Text)
			if !seen[line] {
				seen[line] = true
				out = append(out, line)
			}
		}
	}
	return out
}

func parseAnchorFiles(repoRoot string, anchors []string) []*astcore.FileFacts {
	parser := astcore.NewParserWithRepo(repoRoot)
	root, err := os.OpenRoot(repoRoot)
	if err != nil {
		return nil
	}
	defer root.Close()
	seen := make(map[string]bool)
	var out []*astcore.FileFacts
	for _, a := range anchors {
		fp, _, ok := strings.Cut(a, "#")
		if !ok || seen[fp] || !filepath.IsLocal(filepath.FromSlash(fp)) {
			continue
		}
		seen[fp] = true
		if raw, rErr := root.ReadFile(fp); rErr == nil && len(raw) > 0 {
			if ff, pErr := parser.ParseFile(fp, gitrepo.NormalizeLF(raw)); pErr == nil && ff != nil {
				out = append(out, ff)
			}
		}
	}
	return out
}

func memoryScopeMatchesAnyRepoFile(scope string, workingFiles []string) bool {
	if scope == "*" || scope == "**" || scope == "." {
		return len(workingFiles) > 0
	}
	// Support `path/to/file.go#Symbol` anchors cleanly by matching the file part!
	baseScope := scope
	if fp, _, ok := strings.Cut(scope, "#"); ok && fp != "" {
		baseScope = fp
	}
	for _, wf := range workingFiles {
		if docindex.MemoryScopeMatchesPath(wf, baseScope) {
			return true
		}
	}
	return false
}

// buildSearchDigestKey computes a staleness-proof SHA-256 over FileFacts content keys, memory files, and schema version
// so `search.cbor.zst` invalidates immediately on any dirty edit, untracked file, or `loup remember`!
func buildSearchDigestKey(repoRoot string, files []*astcore.FileFacts) string {
	h := sha256.New()
	fmt.Fprintf(h, "v%d\x00", model.SearchCacheSchemaVersion)
	keys := make([]string, 0, len(files))
	for _, f := range files {
		if f == nil {
			continue
		}
		if f.BlobOID != "" {
			keys = append(keys, f.Path+":"+f.BlobOID)
		} else if info, err := os.Stat(filepath.Join(repoRoot, filepath.FromSlash(f.Path))); err == nil {
			keys = append(keys, fmt.Sprintf("%s:%d:%d", f.Path, info.Size(), info.ModTime().UnixNano()))
		} else {
			keys = append(keys, fmt.Sprintf("%s:loc%d", f.Path, f.LineCount))
		}
	}
	slices.Sort(keys)
	for _, k := range keys {
		_, _ = h.Write([]byte(k + "\n"))
	}
	for _, memRel := range []string{docindex.MemoryJSONLRelPath, docindex.MemoryMDRelPath} {
		if raw, err := os.ReadFile(filepath.Join(repoRoot, filepath.FromSlash(memRel))); err == nil {
			_, _ = h.Write([]byte(memRel + "\x00"))
			_, _ = h.Write(raw)
		}
	}
	return hex.EncodeToString(h.Sum(nil)[:16])
}

func loadRepoSearchIndex(repo *gitrepo.Repo, files []*astcore.FileFacts, mems []model.MemoryRecord) *docindex.CodeSearchIndex {
	if repo == nil {
		return docindex.BuildCodeSearchIndex("", files, mems, false)
	}
	digest := buildSearchDigestKey(repo.TopLevel, files)
	return docindex.LoadOrBuildCodeSearchIndex(repo.CacheDir(), repo.TopLevel, digest, files, mems)
}
