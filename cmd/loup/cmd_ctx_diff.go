package main

import (
	"cmp"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/config"
	"github.com/seaG7/Loup/internal/digest"
	"github.com/seaG7/Loup/internal/gitrepo"
	"github.com/seaG7/Loup/internal/graph"
	"github.com/seaG7/Loup/internal/worktree"
)

// buildDiffContextBundle resolves diff targets, deleted-file caller seeds, and a compact
// 1-shot [Branch Handoff] summary (branch, <=5 recent commits, BEFORE->AFTER exported sig deltas,
// and untouched 1-hop callers) shared by `loup ctx --diff`.
func buildDiffContextBundle(
	ctx context.Context,
	repo *gitrepo.Repo,
	cfg config.Config,
	parser astcore.Parser,
	files []*astcore.FileFacts,
	g *graph.Graph,
	factsCache *graph.FactsCache,
	explicitBase string,
) (diffTargets, extraSeeds []string, diffNote string, handoff []string, changedLines map[string]map[int]bool, hasChanges bool) {
	return buildDiffContextBundlePreResolved(ctx, repo, cfg, parser, files, g, factsCache, explicitBase, nil, "", "")
}

func buildDiffContextBundlePreResolved(
	ctx context.Context,
	repo *gitrepo.Repo,
	cfg config.Config,
	parser astcore.Parser,
	files []*astcore.FileFacts,
	g *graph.Graph,
	factsCache *graph.FactsCache,
	explicitBase string,
	preChanges []gitrepo.FileChange,
	preBaseRef string,
	preDiffNote string,
) (diffTargets, extraSeeds []string, diffNote string, handoff []string, changedLines map[string]map[int]bool, hasChanges bool) {
	changes := preChanges
	baseRef := preBaseRef
	diffNote = preDiffNote
	if len(changes) == 0 {
		if explicitBase != "" {
			if c, bRef, _, _, code := resolveDiffChanges(ctx, repo, cfg, explicitBase, false); code == -1 && len(c) > 0 {
				changes = c
				baseRef = bRef
				diffNote = fmt.Sprintf("diff against %s (%d changed file(s))", baseRef, len(changes))
			}
		} else {
			if c, bRef, _, _, code := resolveDiffChanges(ctx, repo, cfg, "", false); code == -1 && len(c) > 0 {
				changes = c
				baseRef = bRef
				diffNote = fmt.Sprintf("diff against %s (%d changed file(s))", baseRef, len(changes))
			} else if histChanges, hErr := repo.DiffRange(ctx, "HEAD~1", "HEAD"); hErr == nil && len(histChanges) > 0 {
				changes = histChanges
				baseRef = "HEAD~1"
				diffNote = "working tree clean — showing context for last commit (HEAD~1..HEAD)"
			}
		}
	}
	if len(changes) == 0 {
		return nil, nil, "", nil, nil, false
	}

	bulk := len(changes) > 20
	changedSet := make(map[string]bool, len(changes))
	for _, ch := range changes {
		changedSet[ch.Path] = true
		if bulk && isBulkSkippedPath(ch.Path) {
			continue
		}
		if ch.Kind == gitrepo.ChangeDeleted {
			extraSeeds = append(extraSeeds, findDeletedFileDependents(files, ch.Path)...)
			continue
		}
		diffTargets = append(diffTargets, ch.Path)
	}
	if len(diffTargets) == 0 && len(extraSeeds) > 0 {
		diffTargets = extraSeeds
	}

	// Build concise 1-shot [Branch Handoff] lines (zero extra LLM round-trips when resuming work in a fresh chat!)
	branch := cmp.Or(repo.CurrentBranch(ctx), "HEAD")
	handoff = append(handoff, fmt.Sprintf("Branch `%s` vs `%s` (%d changed file(s))", branch, cmp.Or(baseRef, "HEAD"), len(changes)))
	// Scope Scatter: surface how many distinct domains are touched so agents notice cross-domain sprawl early!
	domSet := make(map[string]bool)
	var doms []string
	for _, ch := range changes {
		d := graph.InferDomain(ch.Path)
		if d != "" && !domSet[d] {
			domSet[d] = true
			doms = append(doms, d)
		}
	}
	slices.Sort(doms)
	if len(doms) >= 2 {
		shownD := doms[:min(6, len(doms))]
		extra := ""
		if len(doms) > 6 {
			extra = fmt.Sprintf(", +%d", len(doms)-6)
		}
		handoff = append(handoff, fmt.Sprintf("Scope Scatter: %d domains (%s%s)", len(doms), strings.Join(shownD, ", "), extra))
	}
	// Only emit `Changed:` manifest when >5 files (<=5 files are already listed verbatim in the `=== LOUP CONTEXT:` header!).
	if len(changes) > 5 {
		manifest := make([]string, 0, min(len(changes), 8))
		for _, ch := range changes[:min(len(changes), 8)] {
			manifest = append(manifest, ch.Path)
		}
		if len(changes) > 8 {
			manifest = append(manifest, fmt.Sprintf("+%d more", len(changes)-8))
		}
		handoff = append(handoff, "Changed: "+strings.Join(manifest, ", "))
	}
	if commits := repo.RecentCommitSubjects(ctx, baseRef, 5); len(commits) > 0 {
		for i, c := range commits {
			if runes := []rune(c); len(runes) > 72 {
				commits[i] = string(runes[:69]) + "..."
			}
		}
		handoff = append(handoff, "Commits: "+strings.Join(commits, " ; "))
	}

	// Batched BEFORE -> AFTER exported signature deltas & hunk-scoped changed lines on up to 80 modified non-test code files.
	if baseRef != "" && parser != nil {
		filesByPath := make(map[string]*astcore.FileFacts, len(files))
		for _, f := range files {
			if f != nil {
				filesByPath[f.Path] = f
			}
		}
		var specs []string
		type modItem struct {
			path    string
			oldPath string
			spec    string
		}
		var mods []modItem
		for _, ch := range changes {
			if len(mods) >= 80 {
				break
			}
			if ch.Kind == gitrepo.ChangeAdded || ch.Kind == gitrepo.ChangeDeleted || ch.Untracked || astcore.IsTestFile(ch.Path) {
				continue
			}
			if filesByPath[ch.Path] == nil {
				continue
			}
			oldP := filepath.ToSlash(cmp.Or(ch.OldPath, ch.Path))
			spec := baseRef + ":" + oldP
			specs = append(specs, spec)
			mods = append(mods, modItem{path: ch.Path, oldPath: oldP, spec: spec})
		}
		if len(specs) > 0 {
			blobs, _ := repo.BatchShowFiles(ctx, specs)
			baseLookup := buildBaseFactsLookupFromCache(factsCache)
			if baseLookup == nil {
				baseLookup = buildBaseFactsLookup(repo, parser)
			}
			changedLines = make(map[string]map[int]bool, len(mods))
			parsedBase := make([]*astcore.FileFacts, len(mods))
			modChanged := make([]map[int]bool, len(mods))
			workers := max(1, min(runtime.GOMAXPROCS(0), len(mods)))
			idxCh := make(chan int, len(mods))
			for idx := range mods {
				idxCh <- idx
			}
			close(idxCh)
			var wg sync.WaitGroup
			for range workers {
				wg.Add(1)
				go func() {
					defer wg.Done()
					for idx := range idxCh {
						m := mods[idx]
						baseRaw := blobs[m.spec]
						if len(baseRaw) == 0 {
							continue
						}
						var bf *astcore.FileFacts
						if baseLookup != nil {
							bf = baseLookup(m.oldPath, baseRaw)
						}
						if bf == nil {
							bf, _ = astcore.ParseFileLight(parser, m.oldPath, baseRaw)
						}
						parsedBase[idx] = bf
						if headRaw, rErr := repo.ReadWorkingFile(m.path); rErr == nil && len(headRaw) > 0 {
							if lns := computeChangedHeadLinesFast(baseRaw, headRaw); len(lns) > 0 {
								modChanged[idx] = lns
							}
						}
					}
				}()
			}
			wg.Wait()

			var deltaPaths []string
			sigLines := 0
			for idx, m := range mods {
				if len(modChanged[idx]) > 0 {
					changedLines[m.path] = modChanged[idx]
				}
				if sigLines >= 5 || parsedBase[idx] == nil {
					continue
				}
				deltas := diffExportedSignatures(parsedBase[idx], filesByPath[m.path])
				if len(deltas) == 0 {
					continue
				}
				deltaPaths = append(deltaPaths, m.path)
				for _, d := range deltas {
					if sigLines >= 5 {
						break
					}
					handoff = append(handoff, fmt.Sprintf("Contract `%s`: %s", m.path, d))
					sigLines++
				}
			}
			// Surface symbol-level callers of changed functions + untouched 1-hop contract callers!
			if g != nil && len(deltaPaths) > 0 {
				var symCallers []string
				seenSC := make(map[string]bool)
				for idx, m := range mods {
					if parsedBase[idx] == nil || filesByPath[m.path] == nil {
						continue
					}
					for _, sym := range changedExportedSymNames(parsedBase[idx], filesByPath[m.path]) {
						for _, c := range g.CallersOfSymbol(m.path, sym) {
							if changedSet[c.CallerFile] {
								continue
							}
							lbl := fmt.Sprintf("%s:%d->%s", c.CallerFile, c.Line, sym)
							if !seenSC[lbl] {
								seenSC[lbl] = true
								symCallers = append(symCallers, lbl)
							}
							if len(symCallers) >= 6 {
								break
							}
						}
						if len(symCallers) >= 6 {
							break
						}
					}
					if len(symCallers) >= 6 {
						break
					}
				}
				if len(symCallers) > 0 {
					handoff = append(handoff, "Symbol callers of changed exports: "+strings.Join(symCallers, ", "))
				}
				var untouched []string
				for _, caller := range g.RankedBlastRadius(deltaPaths, 1) {
					if !changedSet[caller] {
						untouched = append(untouched, caller)
						if len(untouched) >= 6 {
							break
						}
					}
				}
				if len(untouched) > 0 {
					handoff = append(handoff, "Untouched callers of changed contracts: "+strings.Join(untouched, ", "))
				}
			}
		}
	}
	// Auto-surface cross-worktree collisions in `loup ctx --diff` (0ms on 1 worktree, bounded 300ms when >1!).
	if worktree.HasMultipleWorktreesFast(repo) {
		wtCtx, wtCancel := context.WithTimeout(ctx, 300*time.Millisecond)
		defaultBranch := repo.ResolveDefaultBranch(wtCtx, explicitBase, cfg.Git.DefaultBranch)
		if conflicts, wErr := worktree.CheckConflictsWithExports(wtCtx, repo, defaultBranch, changes, nil, g, nil); wErr == nil && len(conflicts) > 0 {
			for i, c := range conflicts {
				if i >= 3 {
					handoff = append(handoff, fmt.Sprintf("Worktree collisions: +%d more (run `loup check --worktrees`)", len(conflicts)-i))
					break
				}
				handoff = append(handoff, fmt.Sprintf("Worktree collision [%s]: %s", strings.ToUpper(c.Severity), c.Message))
			}
		}
		wtCancel()
	}
	for _, sn := range readBoundedSessionHandoffWithFallback(sharedRunsDir(repo), repo.CacheDir(), branch, 3) {
		handoff = append(handoff, "Session handoff: "+sn)
	}
	// Surface fresh (<2h) same-branch last wrap/test failure summary so `loup ctx --diff` hands off active error state!
	if lastErrLine := readFreshLastErrorOneLiner(repo.CacheDir(), branch, 2*time.Hour); lastErrLine != "" {
		handoff = append(handoff, "Last error: "+lastErrLine+" (inspect: `loup ctx --from-error last`)")
	}
	return diffTargets, extraSeeds, diffNote, handoff, changedLines, true
}

func changedExportedSymNames(base, head *astcore.FileFacts) []string {
	if base == nil || head == nil {
		return nil
	}
	symKey := func(s astcore.SymbolDecl) string {
		if s.ParentSym != "" && !strings.Contains(s.Name, ".") {
			return s.ParentSym + "." + s.Name
		}
		return s.Name
	}
	headSig := make(map[string]string, len(head.Symbols))
	for _, s := range head.Symbols {
		if s.Exported && s.Name != "" {
			headSig[symKey(s)] = s.Signature
		}
	}
	var out []string
	seen := make(map[string]bool)
	for _, s := range base.Symbols {
		if !s.Exported || s.Name == "" {
			continue
		}
		k := symKey(s)
		if seen[k] {
			continue
		}
		if hs, ok := headSig[k]; !ok || hs != s.Signature {
			seen[k] = true
			out = append(out, k)
		}
	}
	return out
}

func readFreshLastErrorOneLiner(cacheDir, curBranch string, maxAge time.Duration) string {
	if cacheDir == "" {
		return ""
	}
	p := filepath.Join(cacheDir, lastErrorLogFileName)
	info, err := os.Stat(p)
	if err != nil || time.Since(info.ModTime()) > maxAge {
		return ""
	}
	raw, errBranch, err := readLastErrorLogWithBranch(cacheDir)
	if err != nil || len(raw) == 0 {
		return ""
	}
	if errBranch != "" && curBranch != "" && errBranch != curBranch {
		return ""
	}
	brief := digest.ParseRawLog(raw)
	if brief == nil || len(brief.Failures) == 0 {
		return ""
	}
	title := strings.TrimSpace(brief.Failures[0].Title)
	if rs := []rune(title); len(rs) > 120 {
		title = string(rs[:117]) + "..."
	}
	return title
}

// computeChangedHeadLinesFast returns 1-based line numbers in headRaw that differ from baseRaw
// using a fast O(N) prefix/suffix trim + line-multiset check (zero heavy O(N^2) LCS for ctx hints!).
func computeChangedHeadLinesFast(baseRaw, headRaw []byte) map[int]bool {
	bLines := strings.Split(strings.ReplaceAll(string(baseRaw), "\r\n", "\n"), "\n")
	hLines := strings.Split(strings.ReplaceAll(string(headRaw), "\r\n", "\n"), "\n")
	pre := 0
	for pre < len(bLines) && pre < len(hLines) && bLines[pre] == hLines[pre] {
		pre++
	}
	bEnd, hEnd := len(bLines), len(hLines)
	for bEnd > pre && hEnd > pre && bLines[bEnd-1] == hLines[hEnd-1] {
		bEnd--
		hEnd--
	}
	if pre == bEnd && pre == hEnd {
		return nil
	}
	baseCounts := make(map[string]int, bEnd-pre)
	for i := pre; i < bEnd; i++ {
		baseCounts[bLines[i]]++
	}
	out := make(map[int]bool)
	for j := pre; j < hEnd; j++ {
		if baseCounts[hLines[j]] > 0 {
			baseCounts[hLines[j]]--
			continue
		}
		if strings.TrimSpace(hLines[j]) != "" {
			out[j+1] = true
		}
	}
	if len(out) == 0 && pre < bEnd {
		ln := min(max(1, pre+1), len(hLines))
		out[ln] = true
	}
	return out
}

// findDeletedFileDependents scans remaining files' imports for references to a deleted file's directory or stem.
func findDeletedFileDependents(files []*astcore.FileFacts, deletedPath string) []string {
	del := strings.ReplaceAll(filepath.ToSlash(deletedPath), `\`, "/")
	dir := filepath.ToSlash(filepath.Dir(del))
	if dir == "." {
		dir = ""
	}
	base := filepath.Base(del)
	stem := strings.TrimSuffix(base, filepath.Ext(base))
	var out []string
	seen := make(map[string]bool)
	for _, f := range files {
		if f == nil || seen[f.Path] {
			continue
		}
		for _, imp := range f.Imports {
			t := strings.ReplaceAll(imp.Target, `\`, "/")
			if (dir != "" && (strings.HasSuffix(t, "/"+dir) || t == dir)) ||
				(stem != "" && (strings.HasSuffix(t, "/"+stem) || t == "./"+stem || t == "../"+stem)) {
				seen[f.Path] = true
				out = append(out, f.Path)
				break
			}
		}
	}
	slices.Sort(out)
	return out
}

func isBulkSkippedPath(rel string) bool {
	l := strings.ToLower(filepath.Base(rel))
	switch l {
	case "go.sum", "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "cargo.lock", "poetry.lock", "uv.lock":
		return true
	}
	return strings.HasSuffix(l, ".pb.go") || strings.HasSuffix(l, ".gen.go") || strings.HasSuffix(l, ".min.js")
}
