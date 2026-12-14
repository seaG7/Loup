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

// cmdRemember provides merge-safe typed institutional decision capture (`loup remember "<text>" --for <scope> [--kind invariant|decision|pitfall|convention]`),
// plus `--list [--for <scope>]` and `--prune` lifecycle hygiene.
// Persists into `.loup/memory.jsonl` (merge-conflict free across parallel branches) while transparently reading legacy `.loup/memory.md`.
func cmdRemember(ctx context.Context, args []string) int {
	fs := flag.NewFlagSet("remember", flag.ContinueOnError)
	forScope := fs.String("for", "", "Path, glob, or domain this decision applies to (e.g. internal/verify/**)")
	kindFlag := fs.String("kind", "invariant", "Record kind: invariant | decision | pitfall | convention")
	listFlag := fs.Bool("list", false, "List saved records from .loup/memory.jsonl + .loup/memory.md")
	pruneFlag := fs.Bool("prune", false, "Remove stale entries whose scope matches 0 repo files/domains")
	args = reorderFlags(args, map[string]bool{"for": true, "kind": true})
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
		shown := 0
		for _, r := range recs {
			if scopeFilter != "" && !strings.EqualFold(r.Scope, scopeFilter) &&
				!docindex.MemoryScopeMatchesPath(scopeFilter, r.Scope) &&
				!docindex.MemoryScopeMatchesPath(r.Scope, scopeFilter) {
				continue
			}
			fmt.Printf("- [%s] (%s %s) %s\n", r.Scope, r.ID, r.Kind, r.Text)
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

	decision := strings.Join(fs.Args(), " ")
	scope := docindex.NormalizeMemoryScope(*forScope)
	if strings.TrimSpace(decision) == "" || scope == "" {
		fmt.Fprintln(os.Stderr, "usage: loup remember \"<decision or invariant>\" --for <path|glob|domain> [--kind invariant|decision|pitfall|convention] | --list | --prune")
		return model.ExitRuntimeError
	}

	if workingFiles, wErr := repo.ListWorkingFiles(ctx); wErr == nil && len(workingFiles) > 0 {
		if !memoryScopeMatchesAnyRepoFile(scope, workingFiles) {
			fmt.Fprintf(os.Stderr, "loup remember: warning: scope %q matched 0 files/domains in repo\n", scope)
		}
	}

	saved, dup, aErr := docindex.AppendMemoryRecord(repo.TopLevel, model.MemoryRecord{
		Kind:  *kindFlag,
		Scope: scope,
		Text:  decision,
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

func memoryScopeMatchesAnyRepoFile(scope string, workingFiles []string) bool {
	if scope == "*" || scope == "**" || scope == "." {
		return len(workingFiles) > 0
	}
	for _, wf := range workingFiles {
		if docindex.MemoryScopeMatchesPath(wf, scope) {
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
		if f == nil || astcore.IsTestFile(f.Path) {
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
