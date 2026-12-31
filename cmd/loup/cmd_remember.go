package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/docindex"
	"github.com/seaG7/Loup/internal/gitrepo"
	"github.com/seaG7/Loup/internal/graph"
	"github.com/seaG7/Loup/internal/model"
)

// cmdRemember implements `loup kb add "<text>" --for <scope> [--kind invariant|pitfall|term|decision|convention]`,
// plus `--list [--for <scope>]` and `--prune` lifecycle hygiene.
// Persists into `.loup/memory.jsonl` (merge-conflict free across parallel branches) while transparently reading legacy `.loup/memory.md`.
func cmdRemember(ctx context.Context, args []string) int {
	fs := flag.NewFlagSet("kb add", flag.ContinueOnError)
	forScope := fs.String("for", "", "Path, glob, or domain this decision applies to (e.g. internal/verify/**)")
	kindFlag := fs.String("kind", "invariant", "Record kind: invariant | pitfall | term | decision | convention")
	listFlag := fs.Bool("list", false, "List saved records from .loup/memory.jsonl + .loup/memory.md")
	pruneFlag := fs.Bool("prune", false, "Remove stale entries whose scope matches 0 repo files/domains")
	supersedeID := fs.String("supersede", "", "Supersede an existing memory record ID with a new decision")
	forgetID := fs.String("forget", "", "Mark an existing memory record ID as decayed/forgotten")
	reverifyID := fs.String("reverify", "", "Recompute AST anchor hashes for an existing memory record ID against live code")
	reverifyStale := fs.Bool("reverify-stale", false, "Batch-reverify all stale memory records whose anchored symbols exist in live code")
	staleAlias := fs.Bool("stale", false, "Alias for --reverify-stale")
	rebindFlag := fs.Bool("rebind", false, "Re-anchor moved symbols uniquely matched across the live repository index during --stale reverify")
	dryRunFlag := fs.Bool("dry-run", false, "Preview batch reverify updates without writing .loup/memory.jsonl")
	var anchorFlags stringSliceFlag
	var tagFlags stringSliceFlag
	fs.Var(&anchorFlags, "anchor", "AST symbol anchor (<path#Symbol>, repeatable) for automatic staleness detection")
	fs.Var(&tagFlags, "tag", "Optional tag for categorizing and filtering memory records (repeatable)")
	args = reorderFlags(args, map[string]bool{"for": true, "kind": true, "supersede": true, "forget": true, "reverify": true, "anchor": true, "tag": true})
	if code, ok := parseFlags(fs, args); !ok {
		return code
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
			fmt.Println("loup kb prune: 0 entries in .loup/memory.jsonl")
			return model.ExitOK
		}
		workingFiles, wErr := repo.ListWorkingFiles(ctx)
		if wErr != nil {
			fmt.Fprintf(os.Stderr, "loup kb prune: failed to list repo files: %v\n", wErr)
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
		var repoFilesForRebind []*astcore.FileFacts
		if *rebindFlag {
			repoFilesForRebind, _, _, _ = indexRepoFull(ctx, repo, astcore.NewParserWithRepo(repo.TopLevel), indexOpts{SkipGraph: true, SkipJITWarm: true, SkipSave: true})
		}
		updatedCnt := 0
		reboundCnt := 0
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
			effAnchors := slices.Clone(r.Anchors)
			effParsed := parsedAnchors
			reboundNotes := []string(nil)
			hashes, missing := docindex.ComputeAnchorHashes(effAnchors, effParsed)
			if len(missing) > 0 && *rebindFlag && len(repoFilesForRebind) > 0 {
				rebound := false
				for ai, a := range effAnchors {
					if !slices.Contains(missing, a) {
						continue
					}
					origFile, symName, hasSym := strings.Cut(a, "#")
					if !hasSym || strings.TrimSpace(symName) == "" {
						continue
					}
					if newTarget, ok := findUniqueRebindSymbolTarget(repoFilesForRebind, origFile, strings.TrimSpace(symName)); ok {
						newAnchor := newTarget.RelFile + "#" + newTarget.SymName
						effAnchors[ai] = newAnchor
						reboundNotes = append(reboundNotes, a+" -> "+newAnchor)
						rebound = true
					}
				}
				if rebound {
					effParsed = repoFilesForRebind
					hashes, missing = docindex.ComputeAnchorHashes(effAnchors, effParsed)
				}
			}
			if len(missing) > 0 {
				skippedCnt++
				fmt.Printf("  [SKIP] %s (%s): %s\n", r.ID, r.Scope, reason)
				continue
			}
			bodyHashes := docindex.ComputeAnchorBodyHashes(effAnchors, effParsed, rawLookup)
			sigPreview := describeAnchorLiveSigs(effAnchors, effParsed)
			updatedCnt++
			if len(reboundNotes) > 0 {
				reboundCnt++
			}
			if *dryRunFlag {
				fmt.Printf("  [DRY-RUN] would reverify %s (%s): %s%s\n", r.ID, r.Scope, reason, sigPreview)
				for _, rn := range reboundNotes {
					fmt.Printf("    rebind: %s\n", rn)
				}
			} else {
				r.Anchors = effAnchors
				r.AnchorHashes = hashes
				r.AnchorBodyHashes = bodyHashes
				fmt.Printf("  [REVERIFIED] %s (%s): %s%s\n", r.ID, r.Scope, reason, sigPreview)
				for _, rn := range reboundNotes {
					fmt.Printf("    rebound: %s\n", rn)
				}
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
			fmt.Printf("loup kb reverify --stale --dry-run: %d would be reverified (%d rebound), %d skipped (missing symbols)\n", updatedCnt, reboundCnt, skippedCnt)
		} else {
			fmt.Printf("loup kb reverify --stale: reverified %d record(s) (%d rebound), skipped %d (missing symbols)\n", updatedCnt, reboundCnt, skippedCnt)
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
				fmt.Fprintf(os.Stderr, "loup kb reverify: %v\n", aErr)
				return model.ExitRuntimeError
			}
			recs[idx].Anchors = clean
		}
		if len(recs[idx].Anchors) == 0 {
			fmt.Fprintf(os.Stderr, "loup kb reverify: record %q has no --anchor symbols to reverify\n", targetID)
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
		activeRecs := docindex.LoadMemoryRecords(repo.TopLevel)
		var targetRec *model.MemoryRecord
		for i := range activeRecs {
			if activeRecs[i].ID == targetID {
				r := activeRecs[i]
				targetRec = &r
				break
			}
		}
		legacyRaw, _ := os.ReadFile(filepath.Join(repo.TopLevel, filepath.FromSlash(docindex.MemoryMDRelPath)))
		var legacyRec *model.MemoryRecord
		for _, lr := range docindex.ParseMemoryMD(legacyRaw) {
			if lr.ID == targetID {
				r := lr
				legacyRec = &r
				break
			}
		}
		if targetRec == nil && legacyRec == nil {
			fmt.Fprintf(os.Stderr, "loup kb forget: record ID %q not found\n", targetID)
			return model.ExitRuntimeError
		}
		tomb := model.MemoryRecord{}
		if targetRec != nil {
			tomb = *targetRec
		} else {
			tomb = *legacyRec
		}
		tomb.Status = "decayed"
		tomb.Supersedes = ""
		if wErr := docindex.AppendMemoryTombstone(repo.TopLevel, tomb); wErr != nil {
			fmt.Fprintf(os.Stderr, "loup kb forget: %v\n", wErr)
			return model.ExitRuntimeError
		}
		if legacyRec != nil && targetRec == nil {
			fmt.Printf("loup kb forget: marked legacy record %q decayed in %s (legacy %s left read-only)\n", targetID, docindex.MemoryJSONLRelPath, docindex.MemoryMDRelPath)
			return model.ExitOK
		}
		remaining := max(0, len(activeRecs)-1)
		fmt.Printf("loup kb forget: forgotten record %q via append-only tombstone (kept %d active record(s))\n", targetID, remaining)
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
		if len(missing) > 0 {
			fmt.Fprintf(os.Stderr, "loup kb add: invalid --anchor (file or symbol not found in live AST): %s\n", strings.Join(missing, ", "))
			return model.ExitRuntimeError
		}
		anchorBodyHashes = docindex.ComputeAnchorBodyHashes(cleanAnchors, parsedAnchors, diskRawLookup(repo.TopLevel))
	}

	var cleanTags []string
	seenTags := make(map[string]bool)
	for _, rawTag := range tagFlags {
		for part := range strings.SplitSeq(rawTag, ",") {
			if t := strings.ToLower(strings.TrimSpace(part)); t != "" && !seenTags[t] {
				seenTags[t] = true
				cleanTags = append(cleanTags, t)
			}
		}
	}

	saved, dup, aErr := docindex.AppendMemoryRecord(repo.TopLevel, model.MemoryRecord{
		Kind:             *kindFlag,
		Scope:            scope,
		Text:             decision,
		Tags:             cleanTags,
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
	parsedByPath := make(map[string]*astcore.FileFacts)
	var out []*astcore.FileFacts
	needSCIP := false
	for _, a := range anchors {
		fp, _, ok := strings.Cut(a, "#")
		if !ok {
			continue
		}
		fp = filepath.ToSlash(strings.TrimSpace(fp))
		if seen[fp] || !filepath.IsLocal(filepath.FromSlash(fp)) {
			continue
		}
		seen[fp] = true
		if raw, rErr := root.ReadFile(fp); rErr == nil && len(raw) > 0 {
			if ff, pErr := parser.ParseFile(fp, gitrepo.NormalizeLF(raw)); pErr == nil && ff != nil {
				out = append(out, ff)
				parsedByPath[filepath.ToSlash(ff.Path)] = ff
				continue
			}
			needSCIP = true
		}
	}
	if needSCIP && graph.HasSCIPFiles(repoRoot) {
		g := graph.Build(repoRoot, out)
		for _, sf := range g.SynthesizedFileFacts(parsedByPath) {
			if seen[sf.Path] {
				out = append(out, sf)
			}
		}
	}
	return out
}

// findUniqueRebindSymbolTarget finds a unique moved symbol matching `symName` in the same language
// family as `origFile`, refusing to rebind production invariants onto test/helper files or cross-type leaves.
func findUniqueRebindSymbolTarget(files []*astcore.FileFacts, origFile, symName string) (symbolTarget, bool) {
	if symName == "" {
		return symbolTarget{}, false
	}
	origIsTest := astcore.IsTestFile(origFile) || astcore.IsTestHelperFile(origFile)
	origExt := strings.ToLower(filepath.Ext(origFile))
	sameLangExt := func(p string) bool {
		if origExt == "" {
			return true
		}
		ext := strings.ToLower(filepath.Ext(p))
		if ext == origExt {
			return true
		}
		isJS := func(e string) bool {
			switch e {
			case ".ts", ".tsx", ".js", ".jsx", ".mts", ".cts", ".mjs", ".cjs":
				return true
			}
			return false
		}
		return isJS(origExt) && isJS(ext)
	}
	var hits []symbolTarget
	for _, f := range files {
		if f == nil || !sameLangExt(f.Path) {
			continue
		}
		if !origIsTest && (astcore.IsTestFile(f.Path) || astcore.IsTestHelperFile(f.Path)) {
			continue
		}
		for _, s := range f.Symbols {
			qual := s.Name
			if s.ParentSym != "" && !strings.Contains(s.Name, ".") {
				qual = s.ParentSym + "." + s.Name
			}
			if s.Name == symName || qual == symName {
				hits = append(hits, symbolTarget{RelFile: f.Path, SymName: qual})
				break
			}
		}
		if len(hits) > 1 {
			return symbolTarget{}, false
		}
	}
	if len(hits) != 1 {
		return symbolTarget{}, false
	}
	return hits[0], true
}

func describeAnchorLiveSigs(anchors []string, files []*astcore.FileFacts) string {
	if len(anchors) == 0 || len(files) == 0 {
		return ""
	}
	byPath := make(map[string]*astcore.FileFacts, len(files))
	for _, f := range files {
		if f != nil {
			byPath[filepath.ToSlash(f.Path)] = f
		}
	}
	var parts []string
	for _, a := range anchors {
		fp, sym, ok := strings.Cut(a, "#")
		if !ok {
			continue
		}
		ff := byPath[filepath.ToSlash(strings.TrimSpace(fp))]
		if ff == nil {
			continue
		}
		want := strings.TrimSpace(sym)
		for _, s := range ff.Symbols {
			qual := s.Name
			if s.ParentSym != "" && !strings.Contains(s.Name, ".") {
				qual = s.ParentSym + "." + s.Name
			}
			if s.Name == want || qual == want {
				sig := strings.TrimSpace(s.Signature)
				if sig != "" {
					if rs := []rune(sig); len(rs) > 96 {
						sig = string(rs[:93]) + "..."
					}
					parts = append(parts, sig)
				}
				break
			}
		}
	}
	if len(parts) == 0 {
		return ""
	}
	return " [live: " + strings.Join(parts, " ; ") + "]"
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
