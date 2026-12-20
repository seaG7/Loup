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
	var anchorFlags stringSliceFlag
	fs.Var(&anchorFlags, "anchor", "AST symbol anchor (<path#Symbol>, repeatable) for automatic staleness detection")
	args = reorderFlags(args, map[string]bool{"for": true, "kind": true, "supersede": true, "forget": true, "reverify": true, "anchor": true})
	if err := fs.Parse(args); err != nil {
		return model.ExitRuntimeError
	}

	repo, _, err := openRepoAndConfig(ctx)
	if err != nil {
		fmt.Fprintf(os.Stderr, "loup remember: %v\n", err)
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
		shown := 0
		for _, r := range recs {
			if scopeFilter != "" && !strings.EqualFold(r.Scope, scopeFilter) &&
				!docindex.MemoryScopeMatchesPath(scopeFilter, r.Scope) &&
				!docindex.MemoryScopeMatchesPath(r.Scope, scopeFilter) {
				continue
			}
			extra := ""
			if len(r.Anchors) > 0 {
				extra = " [anchors: " + strings.Join(r.Anchors, ", ") + "]"
				if stale, _ := docindex.MemoryAnchorDriftStatus(r, anchorFiles); stale {
					extra += " [STALE]"
				}
			}
			fmt.Printf("- [%s] (%s %s)%s %s\n", r.Scope, r.ID, r.Kind, extra, r.Text)
			shown++
		}
		if shown == 0 {
			fmt.Println("(no matching entries in .loup/memory.jsonl / .loup/memory.md)")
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
		var kept []model.MemoryRecord
		pruned := 0
		for _, r := range recs {
			if memoryScopeMatchesAnyRepoFile(r.Scope, workingFiles) {
				kept = append(kept, r)
			} else {
				pruned++
			}
		}
		if pruned == 0 {
			fmt.Printf("loup remember --prune: all %d entry(s) match live repo files\n", len(kept))
			return model.ExitOK
		}
		if wErr := docindex.WriteMemoryJSONL(repo.TopLevel, kept); wErr != nil {
			fmt.Fprintf(os.Stderr, "loup remember --prune: %v\n", wErr)
			return model.ExitRuntimeError
		}
		// Safely prune stale entries from legacy `.loup/memory.md` (if present) via os.OpenRoot + symlink check
		if pErr := docindex.PruneLegacyMemoryMD(repo.TopLevel, func(scope string) bool {
			return memoryScopeMatchesAnyRepoFile(scope, workingFiles)
		}); pErr != nil {
			fmt.Fprintf(os.Stderr, "loup remember --prune: warning pruning legacy memory.md: %v\n", pErr)
		}
		fmt.Printf("loup remember --prune: removed %d stale entry(s), kept %d in %s\n", pruned, len(kept), docindex.MemoryJSONLRelPath)
		return model.ExitOK
	}

	if *reverifyID != "" {
		targetID := strings.TrimSpace(*reverifyID)
		rawJSONL, _ := os.ReadFile(filepath.Join(repo.TopLevel, filepath.FromSlash(docindex.MemoryJSONLRelPath)))
		recs := docindex.ParseMemoryJSONL(rawJSONL)
		idx := -1
		for i, r := range recs {
			if r.ID == targetID {
				idx = i
				break
			}
		}
		if idx < 0 {
			fmt.Fprintf(os.Stderr, "loup remember --reverify: record ID %q not found\n", targetID)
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
			fmt.Fprintf(os.Stderr, "loup remember --reverify: anchor(s) not found in live AST: %s\n", strings.Join(missing, ", "))
			return model.ExitRuntimeError
		}
		recs[idx].AnchorHashes = hashes
		if wErr := docindex.WriteMemoryJSONL(repo.TopLevel, recs); wErr != nil {
			fmt.Fprintf(os.Stderr, "loup remember --reverify: %v\n", wErr)
			return model.ExitRuntimeError
		}
		fmt.Printf("loup remember: reverified %d AST anchor(s) for record `%s`\n", len(hashes), targetID)
		return model.ExitOK
	}

	if *forgetID != "" {
		targetID := strings.TrimSpace(*forgetID)
		rawJSONL, _ := os.ReadFile(filepath.Join(repo.TopLevel, filepath.FromSlash(docindex.MemoryJSONLRelPath)))
		recs := docindex.ParseMemoryJSONL(rawJSONL)
		var kept []model.MemoryRecord
		found := false
		for _, r := range recs {
			if r.ID == targetID {
				found = true
				continue
			}
			kept = append(kept, r)
		}
		if !found {
			// Also allow forgetting a legacy `.loup/memory.md` record cleanly without resurrecting it!
			legacyRaw, _ := os.ReadFile(filepath.Join(repo.TopLevel, filepath.FromSlash(docindex.MemoryMDRelPath)))
			legacyRecs := docindex.ParseMemoryMD(legacyRaw)
			legacyScope := ""
			for _, lr := range legacyRecs {
				if lr.ID == targetID {
					found = true
					legacyScope = lr.Scope
					break
				}
			}
			if found && legacyScope != "" {
				_ = docindex.PruneLegacyMemoryMD(repo.TopLevel, func(scope string) bool {
					return !strings.EqualFold(scope, legacyScope)
				})
				fmt.Printf("loup remember: forgotten legacy record %q from %s\n", targetID, docindex.MemoryMDRelPath)
				return model.ExitOK
			}
			fmt.Fprintf(os.Stderr, "loup remember --forget: record ID %q not found\n", targetID)
			return model.ExitRuntimeError
		}
		if wErr := docindex.WriteMemoryJSONL(repo.TopLevel, kept); wErr != nil {
			fmt.Fprintf(os.Stderr, "loup remember --forget: %v\n", wErr)
			return model.ExitRuntimeError
		}
		fmt.Printf("loup remember: forgotten record %q (kept %d active record(s))\n", targetID, len(kept))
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
		fmt.Fprintln(os.Stderr, "usage: loup remember \"<decision or term>\" --for <path|glob|domain> [--kind invariant|pitfall|term|decision|convention] [--supersede <id>] | --forget <id> | --list | --prune")
		return model.ExitRuntimeError
	}

	if workingFiles, wErr := repo.ListWorkingFiles(ctx); wErr == nil && len(workingFiles) > 0 {
		if !memoryScopeMatchesAnyRepoFile(scope, workingFiles) {
			fmt.Fprintf(os.Stderr, "loup remember: warning: scope %q matched 0 files/domains in repo\n", scope)
		}
	}

	var cleanAnchors []string
	var anchorHashes map[string]string
	if len(anchorFlags) > 0 {
		var aErr error
		cleanAnchors, aErr = docindex.ValidateMemoryAnchors(anchorFlags)
		if aErr != nil {
			fmt.Fprintf(os.Stderr, "loup remember: %v\n", aErr)
			return model.ExitRuntimeError
		}
		parsedAnchors := parseAnchorFiles(repo.TopLevel, cleanAnchors)
		var missing []string
		anchorHashes, missing = docindex.ComputeAnchorHashes(cleanAnchors, parsedAnchors)
		if len(missing) > 0 {
			fmt.Fprintf(os.Stderr, "loup remember: warning: anchor(s) not found in live AST: %s\n", strings.Join(missing, ", "))
		}
	}

	saved, dup, aErr := docindex.AppendMemoryRecord(repo.TopLevel, model.MemoryRecord{
		Kind:         *kindFlag,
		Scope:        scope,
		Text:         decision,
		Supersedes:   strings.TrimSpace(*supersedeID),
		Anchors:      cleanAnchors,
		AnchorHashes: anchorHashes,
	})
	if aErr != nil {
		fmt.Fprintf(os.Stderr, "loup remember: %v\n", aErr)
		return model.ExitRuntimeError
	}
	if dup {
		fmt.Printf("loup remember: invariant already recorded for `%s` (%s, skipped duplicate)\n", saved.Scope, saved.ID)
		return model.ExitOK
	}
	fmt.Printf("loup remember: saved %s `%s` for `%s` in %s\n", saved.Kind, saved.ID, saved.Scope, docindex.MemoryJSONLRelPath)
	return model.ExitOK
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
