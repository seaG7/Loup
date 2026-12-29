package main

import (
	"cmp"
	"context"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/seaG7/Loup/internal/analytics"
	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/config"
	"github.com/seaG7/Loup/internal/docindex"
	"github.com/seaG7/Loup/internal/docs"
	"github.com/seaG7/Loup/internal/gitrepo"
	"github.com/seaG7/Loup/internal/graph"
	"github.com/seaG7/Loup/internal/hooks"
	"github.com/seaG7/Loup/internal/model"
	"github.com/seaG7/Loup/internal/rules"
)

func cmdCtx(ctx context.Context, args []string) int {
	cmdStart := time.Now()
	if len(args) > 0 && args[0] == "search" {
		return cmdSearch(ctx, args[1:])
	}
	fs := flag.NewFlagSet("ctx", flag.ContinueOnError)
	budget := fs.Int("budget", 2000, "Max output token budget (~4 chars/token)")
	diffMode := fs.Bool("diff", false, "Build surgical context for current diff (honors --base / branch merge-base)")
	baseFlag := fs.String("base", "", "Base git ref for --diff (default: auto merge-base)")
	taskFlag := fs.String("task", "", "Pre-flight brief for a natural-language task intent (default <=800 tok)")
	noInlineKB := fs.Bool("no-inline-kb", false, "Show KB note pointers only instead of inlining top 1-2 active KB notes")
	explainFlag := fs.Bool("explain", false, "Print token budget allocation and ranking rationale")
	refsFlag := fs.Bool("refs", false, "List symbol-resolved incoming callers/references for <file>#<Symbol> or <Symbol> (supports --depth 1..4)")
	traceFlag := fs.Bool("trace", false, "Trace outgoing symbol call chain for <file>#<Symbol>")
	implsFlag := fs.Bool("impls", false, "List concrete types implementing/extending <file>#<Interface> or <Interface>")
	impactFlag := fs.Bool("impact", false, "1-shot refactor impact brief (callers, 2-hop blast radius, paired tests, rules, invariants, memory, recent commits)")
	fromErrorFlag := fs.String("from-error", "", "Extract repo-local file:line frames from error/stacktrace file path or '-' (stdin) and output bounded enclosing symbols")
	depthFlag := fs.Int("depth", 4, "Max call-chain depth (default 1 for --refs up to 4; default 4 for --trace up to 6)")
	offsetFlag := fs.Int("offset", 0, "Start line offset for surgical <file>#<Symbol> body pagination")
	maxLinesFlag := fs.Int("max-lines", 250, "Max lines per symbol body for <file>#<Symbol> (cap 250)")
	args = reorderFlags(args, map[string]bool{"budget": true, "base": true, "task": true, "depth": true, "offset": true, "max-lines": true, "from-error": true})
	if err := fs.Parse(args); err != nil {
		return model.ExitRuntimeError
	}
	posArgs := fs.Args()
	budgetExplicit := false
	depthExplicit := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "budget" {
			budgetExplicit = true
		}
		if f.Name == "depth" {
			depthExplicit = true
		}
	})
	if *refsFlag && !depthExplicit {
		*depthFlag = 1
	}
	if *taskFlag != "" && !budgetExplicit {
		*budget = 800
	}
	if len(posArgs) == 0 && !*diffMode && strings.TrimSpace(*taskFlag) == "" && strings.TrimSpace(*fromErrorFlag) == "" {
		fmt.Fprintln(os.Stderr, "usage: loup ctx [--budget N] [--diff] [--task \"<intent>\"] [--refs|--trace|--impls|--impact] [--from-error <path|->] [target1 target2 | file#Symbol ...]")
		return model.ExitRuntimeError
	}
	repo, cfg, err := openRepoAndConfig(ctx)
	if err != nil {
		fmt.Fprintf(os.Stderr, "loup ctx: %v\n", err)
		return model.ExitRuntimeError
	}
	// Fast-path stacktrace-to-context (`--from-error <path|->`) BEFORE full-repo indexRepo()!
	if strings.TrimSpace(*fromErrorFlag) != "" {
		return runCtxFromError(ctx, repo, cfg, *fromErrorFlag, *budget, *maxLinesFlag)
	}
	// Fast-path surgical reads (`file#Symbol`, `file#L10-L40`, `file:line`) BEFORE full-repo indexRepo()!
	// Parses ONLY the 1..N requested files directly via os.OpenRoot + ParseFileLight (<30ms warm vs 5.8s full-repo graph build).
	surgicalParserFor := func(relPaths []string) astcore.Parser {
		allBuiltin := len(relPaths) > 0
		for _, rp := range relPaths {
			if !astcore.IsCoreBuiltinPath(rp) {
				allBuiltin = false
				break
			}
		}
		if allBuiltin {
			return astcore.NewParser()
		}
		return astcore.NewParserWithRepo(repo.TopLevel)
	}
	if !*impactFlag && !*refsFlag && !*traceFlag && !*implsFlag && !*diffMode && !*explainFlag && strings.TrimSpace(*taskFlag) == "" {
		if symTargets, ok := allTargetsAreSymbols(repo.TopLevel, posArgs); ok {
			allHaveFile := true
			relPaths := make([]string, 0, len(symTargets))
			for _, st := range symTargets {
				if st.RelFile == "" {
					allHaveFile = false
					break
				}
				relPaths = append(relPaths, st.RelFile)
			}
			if allHaveFile {
				localFiles, preloaded := parseLocalFilesForSurgicalRead(repo.TopLevel, surgicalParserFor(relPaths), relPaths)
				out, rawBytes, rawLines, outLines, sErr := renderSymbolReadBatchWithCache(repo.TopLevel, localFiles, preloaded, symTargets, *offsetFlag, *maxLinesFlag, true, false)
				if sErr != nil {
					fmt.Fprintf(os.Stderr, "loup ctx: %v\n", sErr)
					return model.ExitRuntimeError
				}
				fmt.Print(out)
				if cfg.Analytics.Enabled {
					headSHA, _ := repo.HeadSHA(ctx)
					recordSymbolReadSavings(sharedRunsDir(repo), resolveTelemetryBranch(repo), headSHA, "ctx", "ctx_symbol", rawBytes, rawLines, out, outLines, *offsetFlag, cmdTelemetryMeta{
						DurationMs:   max(1, int(time.Since(cmdStart).Milliseconds())),
						BudgetTokens: *budget,
					})
				}
				return model.ExitOK
			}
		}
		if len(posArgs) == 1 {
			if lr, ok := parseLineRangeTarget(repo.TopLevel, posArgs[0]); ok {
				localFiles, preloaded := parseLocalFilesForSurgicalRead(repo.TopLevel, surgicalParserFor([]string{lr.RelFile}), []string{lr.RelFile})
				out, rawBytes, rawLines, outLines, rErr := renderLineRangeReadWithCache(repo.TopLevel, localFiles, preloaded, lr, *maxLinesFlag)
				if rErr != nil {
					fmt.Fprintf(os.Stderr, "loup ctx: %v\n", rErr)
					return model.ExitRuntimeError
				}
				fmt.Print(out)
				if cfg.Analytics.Enabled {
					headSHA, _ := repo.HeadSHA(ctx)
					recordSymbolReadSavings(sharedRunsDir(repo), resolveTelemetryBranch(repo), headSHA, "ctx", "ctx_range", rawBytes, rawLines, out, outLines, lr.StartLine)
				}
				return model.ExitOK
			}
		}
		// Support 1..N `file:line` targets in the surgical fast path (zero full-repo indexRepo()!).
		if len(posArgs) >= 1 {
			flTargets := make([]fileLineTarget, 0, len(posArgs))
			relPaths := make([]string, 0, len(posArgs))
			seenRel := make(map[string]bool, len(posArgs))
			allFileLines := true
			for _, a := range posArgs {
				if fl, ok := parseFileLineTarget(repo.TopLevel, a); ok {
					flTargets = append(flTargets, fl)
					if !seenRel[fl.RelFile] {
						seenRel[fl.RelFile] = true
						relPaths = append(relPaths, fl.RelFile)
					}
				} else {
					allFileLines = false
					break
				}
			}
			if allFileLines && len(flTargets) > 0 {
				localFiles, preloaded := parseLocalFilesForSurgicalRead(repo.TopLevel, surgicalParserFor(relPaths), relPaths)
				var combined strings.Builder
				totalRawBytes, totalRawLines, totalOutLines := 0, 0, 0
				countedFile := make(map[string]bool, len(relPaths))
				for i, fl := range flTargets {
					out, rawBytes, rawLines, outLines, fErr := renderFileLineTargetWithCache(repo.TopLevel, localFiles, preloaded, fl, *maxLinesFlag)
					if fErr != nil {
						fmt.Fprintf(os.Stderr, "loup ctx: %v\n", fErr)
						return model.ExitRuntimeError
					}
					if i > 0 {
						combined.WriteByte('\n')
					}
					combined.WriteString(out)
					if !countedFile[fl.RelFile] {
						countedFile[fl.RelFile] = true
						totalRawBytes += rawBytes
						totalRawLines += rawLines
					}
					totalOutLines += outLines
				}
				outStr := combined.String()
				fmt.Print(outStr)
				if cfg.Analytics.Enabled {
					headSHA, _ := repo.HeadSHA(ctx)
					recordSymbolReadSavings(sharedRunsDir(repo), resolveTelemetryBranch(repo), headSHA, "ctx", "ctx_line", totalRawBytes, totalRawLines, outStr, totalOutLines, flTargets[0].Line)
				}
				return model.ExitOK
			}
		}
	}

	parser := astcore.NewParserWithRepo(repo.TopLevel)

	// Fast-path `loup ctx #Sym` and unique bare `loup ctx UniqueSym` using SkipGraph: true (0 graph build!).
	// Skipped when `--explain` is requested so budget/ranking rationale always runs full ContextSliceMulti.
	var preFiles []*astcore.FileFacts
	var prePaths []string
	var preCache *graph.FactsCache
	if !*impactFlag && !*refsFlag && !*traceFlag && !*implsFlag && !*diffMode && !*explainFlag && strings.TrimSpace(*taskFlag) == "" {
		if symTargets, ok := allTargetsAreSymbols(repo.TopLevel, posArgs); ok {
			filesOnly, _, _ := indexRepoWithOpts(ctx, repo, parser, indexOpts{SkipGraph: true, SkipJITWarm: true})
			out, rawBytes, rawLines, outLines, sErr := renderSymbolReadBatch(repo.TopLevel, filesOnly, symTargets, *offsetFlag, *maxLinesFlag, true, false)
			if sErr != nil {
				fmt.Fprintf(os.Stderr, "loup ctx: %v\n", sErr)
				return model.ExitRuntimeError
			}
			fmt.Print(out)
			if cfg.Analytics.Enabled {
				headSHA, _ := repo.HeadSHA(ctx)
				recordSymbolReadSavings(sharedRunsDir(repo), resolveTelemetryBranch(repo), headSHA, "ctx", "ctx_symbol", rawBytes, rawLines, out, outLines, *offsetFlag)
			}
			return model.ExitOK
		}
		if len(posArgs) == 1 && isBareSymbolIdent(posArgs[0]) {
			if _, statErr := os.Stat(filepath.Join(repo.TopLevel, posArgs[0])); statErr != nil {
				filesOnly, _, pathsOnly, cacheOnly := indexRepoFull(ctx, repo, parser, indexOpts{SkipGraph: true, SkipJITWarm: true})
				if uniqueTarget, ok := findUniqueBareSymbolTarget(filesOnly, posArgs[0]); ok {
					out, rawBytes, rawLines, outLines, sErr := renderSymbolReadBatch(repo.TopLevel, filesOnly, []symbolTarget{uniqueTarget}, *offsetFlag, *maxLinesFlag, true, false)
					if sErr == nil {
						fmt.Print(out)
						if cfg.Analytics.Enabled {
							headSHA, _ := repo.HeadSHA(ctx)
							recordSymbolReadSavings(sharedRunsDir(repo), resolveTelemetryBranch(repo), headSHA, "ctx", "ctx_symbol", rawBytes, rawLines, out, outLines, *offsetFlag)
						}
						return model.ExitOK
					}
				}
				// Ambiguous bare symbol: reuse the already-indexed FileFacts & cache instead of double-indexing!
				preFiles, prePaths, preCache = filesOnly, pathsOnly, cacheOnly
			}
		}
	}

	files, g, workingFiles, factsCache := indexRepoFull(ctx, repo, parser, indexOpts{
		SkipJITWarm:     true,
		PreindexedFiles: preFiles,
		PreindexedPaths: prePaths,
		PreindexedCache: preCache,
	})

	// Surgical CLI symbol navigation folded directly into `loup ctx` (zero extra top-level commands!):
	//   - `loup ctx <file>#<Symbol> [<file2>#<Symbol2> ...]` -> batch AST body read + compact imports
	//   - `loup ctx <file>:<line>`                           -> enclosing AST symbol (or ±25 lines) + imports
	//   - `loup ctx --refs <file>#<Symbol>`                  -> 1-hop symbol callers
	//   - `loup ctx --trace <file>#<Symbol> [--depth N]`     -> outgoing call chain
	//   - `loup ctx --impact <file[#Symbol]> [...]`          -> 1-shot callers, blast radius, tests & invariants
	if *impactFlag {
		if len(posArgs) == 0 {
			fmt.Fprintln(os.Stderr, "loup ctx: --impact requires at least one <file> or <file>#<Symbol> target")
			return model.ExitRuntimeError
		}
		activeRules, _ := rules.LoadDir(repo.TopLevel)
		memRecs := docindex.LoadMemoryRecords(repo.TopLevel)
		kbNotes, _ := indexDocs(ctx, repo, cfg, workingFiles)
		out, iErr := renderImpactReport(ctx, repo, g, files, workingFiles, activeRules, memRecs, posArgs, kbNotes...)
		if iErr != nil {
			fmt.Fprintf(os.Stderr, "loup ctx --impact: %v\n", iErr)
			return model.ExitRuntimeError
		}
		if *budget > 0 && len(out) > *budget*4 {
			cut := *budget * 4
			for cut > 0 && !utf8.RuneStart(out[cut]) {
				cut--
			}
			if nl := strings.LastIndexByte(out[:cut], '\n'); nl > cut/2 {
				cut = nl
			}
			out = out[:cut] + fmt.Sprintf("\n... (truncated to --budget %d tok; re-run with higher --budget for full impact)\n", *budget)
		}
		fmt.Print(out)
		var bareTargets []string
		for _, p := range posArgs {
			fPart, _, _ := strings.Cut(p, "#")
			bareTargets = append(bareTargets, fPart)
		}
		hooks.MarkFilesCtxSeen(repo.CacheDir(), bareTargets)
		if cfg.Analytics.Enabled {
			headSHA, _ := repo.HeadSHA(ctx)
			rawBytes, rawLines := sumRepoFileStats(repo.TopLevel, bareTargets)
			recordSymbolReadSavings(sharedRunsDir(repo), resolveTelemetryBranch(repo), headSHA, "ctx", "ctx_impact", rawBytes, rawLines, out, strings.Count(out, "\n"), 0, cmdTelemetryMeta{
				DurationMs:   max(1, int(time.Since(cmdStart).Milliseconds())),
				BudgetTokens: *budget,
				Truncated:    strings.Contains(out, "truncated to --budget"),
			})
		}
		return model.ExitOK
	}
	if *refsFlag || *traceFlag || *implsFlag {
		if len(posArgs) == 0 {
			fmt.Fprintln(os.Stderr, "loup ctx: --refs/--trace/--impls requires a <file>#<Symbol> or <Symbol> target")
			return model.ExitRuntimeError
		}
		st, ok := parseSymbolTarget(repo.TopLevel, posArgs[0])
		if !ok {
			st = symbolTarget{SymName: strings.TrimSpace(posArgs[0])}
		}
		var out string
		cls := "ctx_trace"
		switch {
		case *implsFlag:
			cls = "ctx_impls"
			out = renderSymbolImpls(g, files, buildFilesByPathMap(files), st.RelFile, st.SymName)
		case *refsFlag:
			cls = "ctx_refs"
			out = renderSymbolRefsDepth(g, files, buildFilesByPathMap(files), st.RelFile, st.SymName, *depthFlag)
		default:
			out = renderSymbolTrace(g, files, st.RelFile, st.SymName, *depthFlag)
		}
		fmt.Print(out)
		if cfg.Analytics.Enabled {
			headSHA, _ := repo.HeadSHA(ctx)
			var rawBytes, rawLines int
			if st.RelFile != "" {
				rawBytes, rawLines = sumRepoFileStats(repo.TopLevel, []string{st.RelFile})
			}
			recordSymbolReadSavings(sharedRunsDir(repo), resolveTelemetryBranch(repo), headSHA, "ctx", cls, rawBytes, rawLines, out, strings.Count(out, "\n"), 0)
		}
		return model.ExitOK
	}
	if !*diffMode && strings.TrimSpace(*taskFlag) == "" {
		if symTargets, ok := allTargetsAreSymbols(repo.TopLevel, posArgs); ok {
			out, rawBytes, rawLines, outLines, sErr := renderSymbolReadBatch(repo.TopLevel, files, symTargets, *offsetFlag, *maxLinesFlag, true, false)
			if sErr != nil {
				fmt.Fprintf(os.Stderr, "loup ctx: %v\n", sErr)
				return model.ExitRuntimeError
			}
			fmt.Print(out)
			if cfg.Analytics.Enabled {
				headSHA, _ := repo.HeadSHA(ctx)
				recordSymbolReadSavings(sharedRunsDir(repo), resolveTelemetryBranch(repo), headSHA, "ctx", "ctx_symbol", rawBytes, rawLines, out, outLines, *offsetFlag)
			}
			return model.ExitOK
		}
	}

	var diffNote string
	var extraSeeds []string
	var handoff []string
	var changedLines map[string]map[int]bool
	if *diffMode {
		var diffTargets []string
		var hasChanges bool
		diffTargets, extraSeeds, diffNote, handoff, changedLines, hasChanges = buildDiffContextBundle(ctx, repo, cfg, parser, files, g, factsCache, *baseFlag)
		if !hasChanges {
			fmt.Println("loup ctx --diff: no changed files in working tree or HEAD~1..HEAD.")
			return model.ExitOK
		}
		posArgs = append(diffTargets, posArgs...)
	}

	notes, sections := indexDocs(ctx, repo, cfg, workingFiles)
	if g != nil && !*diffMode {
		g.AttachDocs(sections, notes)
	}

	activeRules, _ := rules.LoadDir(repo.TopLevel)
	memRecs := docindex.LoadMemoryRecords(repo.TopLevel)
	// Lazily load CodeSearchIndex only when --task is set OR any target is a free-text concept (not an exact known file/dir)!
	needSearchIdx := *taskFlag != "" || len(posArgs) == 0
	if !needSearchIdx && !*diffMode {
		for _, t := range posArgs {
			cleanT := strings.TrimSuffix(strings.TrimPrefix(filepath.ToSlash(strings.TrimSpace(t)), "./"), "/")
			matchedExact := false
			for _, f := range files {
				if f != nil && (f.Path == cleanT || strings.HasPrefix(f.Path, cleanT+"/") || g.FileDomain(f.Path) == cleanT) {
					matchedExact = true
					break
				}
			}
			if !matchedExact {
				needSearchIdx = true
				break
			}
		}
	}
	var searchIdx *docindex.CodeSearchIndex
	if needSearchIdx {
		searchIdx = loadRepoSearchIndex(repo, files, memRecs)
	}
	headSHA, _ := repo.HeadSHA(ctx)
	cachedHotspots := analytics.LoadCachedHotspots(repo.CacheDir(), headSHA, g, posArgs)
	out, ctxStats := docs.ContextSliceMultiWithStats(repo.TopLevel, g, files, workingFiles, docs.ContextOptions{
		BudgetTokens:  *budget,
		Targets:       posArgs,
		Seeds:         extraSeeds,
		DiffNote:      diffNote,
		BranchHandoff: handoff,
		DiffMode:      *diffMode,
		ChangedLines:  changedLines,
		NoInlineKB:    *noInlineKB,
		Explain:       *explainFlag,
		KBDirs:        cfg.Docs.KBDirs,
		Notes:         notes,
		Sections:      sections,
		DocsPreloaded: true,
		ActiveRules:   activeRules,
		MemoryRecords: memRecs,
		RawLookup:     diskRawLookup(repo.TopLevel),
		SearchIndex:   searchIdx,
		Hotspots:      cachedHotspots,
		TaskQuery:     *taskFlag,
	})
	fmt.Print(out)
	if len(posArgs) > 0 {
		hooks.MarkFilesCtxSeen(repo.CacheDir(), posArgs)
	}
	if cfg.Analytics.Enabled {
		ctxClass := "ctx"
		if *diffMode {
			ctxClass = "ctx_diff"
		} else if strings.TrimSpace(*taskFlag) != "" {
			ctxClass = "ctx_task"
		}
		recordContextStatsSavings(sharedRunsDir(repo), resolveTelemetryBranch(repo), headSHA, "ctx", ctxClass, ctxStats, out, cmdTelemetryMeta{
			DurationMs:   max(1, int(time.Since(cmdStart).Milliseconds())),
			BudgetTokens: *budget,
			Truncated:    strings.Contains(out, "truncated to --budget") || strings.Contains(out, "omitted to stay within"),
		})
	}
	return model.ExitOK
}

// buildDiffContextBundle resolves diff targets, deleted-file caller seeds, and a compact
// 1-shot [Branch Handoff] summary (branch, <=5 recent commits, BEFORE->AFTER exported sig deltas,
// and untouched 1-hop callers) shared by `loup ctx --diff` and MCP `loup_context(diff: true)`.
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
	var changes []gitrepo.FileChange
	var baseRef string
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
			// Surface untouched 1-hop callers of files whose exported contracts actually changed!
			if g != nil && len(deltaPaths) > 0 {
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
	for _, sn := range readBoundedSessionHandoff(repo.CacheDir(), repo.CurrentBranch(ctx), 3) {
		handoff = append(handoff, "Session handoff: "+sn)
	}
	return diffTargets, extraSeeds, diffNote, handoff, changedLines, true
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

func parseLocalFilesForSurgicalRead(repoRoot string, parser astcore.Parser, relPaths []string) ([]*astcore.FileFacts, map[string][]byte) {
	if repoRoot == "" || len(relPaths) == 0 {
		return nil, nil
	}
	root, err := os.OpenRoot(repoRoot)
	if err != nil {
		return nil, nil
	}
	defer root.Close()
	seen := make(map[string]bool, len(relPaths))
	out := make([]*astcore.FileFacts, 0, len(relPaths))
	rawByPath := make(map[string][]byte, len(relPaths))
	for _, rel := range relPaths {
		norm := filepath.ToSlash(strings.TrimPrefix(filepath.Clean(rel), "./"))
		if norm == "" || seen[norm] {
			continue
		}
		seen[norm] = true
		raw, rErr := root.ReadFile(filepath.FromSlash(norm))
		if rErr != nil || len(raw) == 0 || len(raw) > 4*1024*1024 {
			continue
		}
		rawByPath[norm] = raw
		if parser == nil {
			continue
		}
		if _, ok := parser.Supports(norm); !ok {
			continue
		}
		if ff, pErr := astcore.ParseFileLight(parser, norm, gitrepo.NormalizeLF(raw)); pErr == nil && ff != nil {
			out = append(out, ff)
		}
	}
	return out, rawByPath
}

func sumRepoFileStats(repoRoot string, paths []string) (rawBytes, rawLines int) {
	if repoRoot == "" || len(paths) == 0 {
		return 0, 0
	}
	root, err := os.OpenRoot(repoRoot)
	if err != nil {
		return 0, 0
	}
	defer root.Close()
	seen := make(map[string]bool, len(paths))
	for _, p := range paths {
		rel := gitrepo.ToRepoRel(repoRoot, p)
		if rel == "" {
			rel = strings.TrimPrefix(filepath.ToSlash(filepath.Clean(p)), "./")
		}
		if rel == "" || seen[rel] || !filepath.IsLocal(filepath.FromSlash(rel)) {
			continue
		}
		seen[rel] = true
		raw, rErr := root.ReadFile(filepath.FromSlash(rel))
		if rErr != nil || len(raw) == 0 {
			continue
		}
		rawBytes += len(raw)
		rawLines += strings.Count(string(raw), "\n") + 1
	}
	return rawBytes, rawLines
}

func renderImpactReport(
	ctx context.Context,
	repo *gitrepo.Repo,
	g *graph.Graph,
	files []*astcore.FileFacts,
	workingFiles []string,
	activeRules []model.RuleSpec,
	memRecords []model.MemoryRecord,
	paths []string,
	kbNotes ...model.KBNote,
) (string, error) {
	repoRoot := ""
	if repo != nil {
		repoRoot = repo.TopLevel
	}
	var rels []string
	var symTargets [][2]string
	for _, p := range paths {
		if len(rels) >= 50 {
			break
		}
		filePart, symPart, hasSym := strings.Cut(p, "#")
		if rel := gitrepo.ToRepoRel(repoRoot, filePart); rel != "" {
			rels = append(rels, rel)
			if hasSym && strings.TrimSpace(symPart) != "" {
				symTargets = append(symTargets, [2]string{rel, strings.TrimSpace(symPart)})
			}
		}
	}
	if len(rels) == 0 {
		return "", fmt.Errorf("no valid repository-local paths provided")
	}

	filesByPath := buildFilesByPathMap(files)
	sortProdFirst := func(items []string) []string {
		cp := slices.Clone(items)
		slices.SortStableFunc(cp, func(a, b string) int {
			aTest := astcore.IsTestFile(a)
			bTest := astcore.IsTestFile(b)
			if aTest != bTest {
				if !aTest {
					return -1
				}
				return 1
			}
			return 0
		})
		return cp
	}

	blast1 := sortProdFirst(g.RankedBlastRadius(rels, 1))
	blast2 := g.RankedBlastRadius(rels, 2)
	allTargetsHaveSym := len(symTargets) > 0 && len(symTargets) == len(rels)

	var b strings.Builder
	fmt.Fprintf(&b, "=== LOUP IMPACT (%d target(s)) ===\n", len(rels))
	fmt.Fprintf(&b, "Targets: %s\n", strings.Join(rels, ", "))

	var symCallerFiles []string
	seenSymCaller := make(map[string]bool)
	for _, st := range symTargets {
		if ff := filesByPath[st[0]]; ff != nil {
			var matchedSym *astcore.SymbolDecl
			for i := range ff.Symbols {
				s := &ff.Symbols[i]
				if s.Name == st[1] || (s.ParentSym != "" && s.ParentSym+"."+s.Name == st[1]) {
					matchedSym = s
					break
				}
			}
			if matchedSym == nil {
				for i := range ff.Symbols {
					s := &ff.Symbols[i]
					if strings.HasSuffix(s.Name, "."+st[1]) {
						matchedSym = s
						break
					}
				}
			}
			if matchedSym != nil {
				sig := cmp.Or(matchedSym.Signature, matchedSym.Kind+" "+matchedSym.Name)
				if rs := []rune(sig); len(rs) > 140 {
					sig = string(rs[:137]) + "..."
				}
				fmt.Fprintf(&b, "Target Signature (%s#%s L%d-%d): %s\n", st[0], st[1], matchedSym.StartLine, matchedSym.EndLine, sig)
			}
		}
		callers := slices.Clone(g.CallersOfSymbol(st[0], st[1]))
		slices.SortStableFunc(callers, func(a, b graph.SymbolCaller) int {
			aTest := astcore.IsTestFile(a.CallerFile)
			bTest := astcore.IsTestFile(b.CallerFile)
			if aTest != bTest {
				if !aTest {
					return -1
				}
				return 1
			}
			return 0
		})
		for _, c := range callers {
			if !seenSymCaller[c.CallerFile] {
				seenSymCaller[c.CallerFile] = true
				symCallerFiles = append(symCallerFiles, c.CallerFile)
			}
		}
		fmt.Fprintf(&b, "Symbol Callers (%s#%s, %d):", st[0], st[1], len(callers))
		shownN := min(8, len(callers))
		for i, c := range callers[:shownN] {
			if i > 0 {
				b.WriteString(",")
			}
			fmt.Fprintf(&b, " %s:%d", c.CallerFile, c.Line)
		}
		if len(callers) > shownN {
			fmt.Fprintf(&b, " (+%d more)", len(callers)-shownN)
		}
		b.WriteByte('\n')
		if impls := g.ImplementorsOf(st[0], st[1]); len(impls) > 0 {
			shownI := min(8, len(impls))
			fmt.Fprintf(&b, "Implementors (%s#%s, %d):", st[0], st[1], len(impls))
			for i, im := range impls[:shownI] {
				if i > 0 {
					b.WriteString(",")
				}
				fmt.Fprintf(&b, " %s#%s", im.File, im.Name)
			}
			if len(impls) > shownI {
				fmt.Fprintf(&b, " (+%d more)", len(impls)-shownI)
			}
			b.WriteByte('\n')
		}
	}

	pairedSeeds := rels
	if allTargetsHaveSym && len(symCallerFiles) > 0 {
		// Scope paired tests tightly to target file(s) + resolved symbol callers (prod callers + direct test callers)!
		pairedSeeds = append(slices.Clone(rels), symCallerFiles...)
	}
	paired := graph.FindPairedTests(g, files, workingFiles, pairedSeeds)
	if allTargetsHaveSym && len(symCallerFiles) > 0 {
		// Put test files that directly call the target symbol FIRST!
		var directTestCallers, otherTests []string
		for _, tf := range paired {
			if seenSymCaller[tf] {
				directTestCallers = append(directTestCallers, tf)
			} else {
				otherTests = append(otherTests, tf)
			}
		}
		paired = append(directTestCallers, otherTests...)
	}
	pairedForCmd := paired
	if len(pairedForCmd) > 10 {
		pairedForCmd = pairedForCmd[:10]
	}
	cmds := graph.InferTestCommands(repoRoot, pairedForCmd)

	if allTargetsHaveSym {
		// For symbol-level impact, avoid polluting Direct Callers with unrelated file-level importers!
		if len(symCallerFiles) > 0 {
			shown := symCallerFiles[:min(12, len(symCallerFiles))]
			extra := ""
			if len(symCallerFiles) > len(shown) {
				extra = fmt.Sprintf(" (+%d more)", len(symCallerFiles)-len(shown))
			}
			fmt.Fprintf(&b, "Symbol-Scoped Caller Files (%d): %s%s\n", len(symCallerFiles), strings.Join(shown, ", "), extra)
		} else if len(blast1) > 0 {
			shown := blast1[:min(8, len(blast1))]
			extra := ""
			if len(blast1) > len(shown) {
				extra = fmt.Sprintf(" (+%d more)", len(blast1)-len(shown))
			}
			fmt.Fprintf(&b, "File-Level Importers (0 direct symbol callers, %d): %s%s\n", len(blast1), strings.Join(shown, ", "), extra)
		}
	} else {
		if len(blast1) > 0 {
			shown := blast1[:min(12, len(blast1))]
			extra := ""
			if len(blast1) > len(shown) {
				extra = fmt.Sprintf(" (+%d more)", len(blast1)-len(shown))
			}
			fmt.Fprintf(&b, "Direct Callers (1-hop, %d): %s%s\n", len(blast1), strings.Join(shown, ", "), extra)
		}
		if len(blast2) > len(blast1) {
			fmt.Fprintf(&b, "2-Hop Blast Radius: %d file(s)\n", len(blast2))
		}
	}
	if len(paired) > 0 {
		shown := paired[:min(8, len(paired))]
		extra := ""
		if len(paired) > len(shown) {
			extra = fmt.Sprintf(" (+%d more)", len(paired)-len(shown))
		}
		fmt.Fprintf(&b, "Paired Tests: %s%s\n", strings.Join(shown, ", "), extra)
	}
	if len(cmds) > 0 {
		fmt.Fprintf(&b, "Run Targeted Tests: loup test  (direct: %s)\n", strings.Join(cmds, " ; "))
	}
	for _, r := range activeRules {
		for _, sc := range r.Scope {
			matched := false
			for _, rp := range rels {
				if graph.MatchGlobPath(sc, rp) {
					matched = true
					break
				}
			}
			if matched {
				fmt.Fprintf(&b, "Rule [%s]: %s\n", r.ID, cmp.Or(r.Message, r.Description))
				break
			}
		}
	}
	relSet := make(map[string]bool, len(rels))
	for _, rp := range rels {
		relSet[rp] = true
	}
	for _, f := range files {
		if f != nil && relSet[f.Path] {
			for _, inv := range f.Invariants {
				fmt.Fprintf(&b, "Invariant (%s:%d): %s\n", f.Path, inv.Line, inv.Text)
			}
		}
	}
	rawLookup := diskRawLookup(repoRoot)
	var freshImpactMems, staleImpactMems []string
	for _, m := range docindex.SortMemoriesBySpecificity(memRecords) {
		if docindex.MemoryScopeSpecificity(m.Scope) == 0 {
			continue // Hide global `*` memories from targeted --impact reports!
		}
		matched := false
		for _, rp := range rels {
			if docindex.MemoryScopeMatchesPath(rp, m.Scope) {
				matched = true
				break
			}
		}
		if !matched {
			continue
		}
		if stale, reason := docindex.MemoryAnchorDriftStatusWithRaw(m, filesByPath, rawLookup); stale {
			staleImpactMems = append(staleImpactMems, fmt.Sprintf("Memory [%s:%s] [STALE: %s]: %s\n", m.Kind, m.Scope, cmp.Or(reason, "anchored symbol changed"), m.Text))
		} else {
			freshImpactMems = append(freshImpactMems, fmt.Sprintf("Memory [%s:%s]: %s\n", m.Kind, m.Scope, m.Text))
		}
	}
	for _, line := range freshImpactMems {
		b.WriteString(line)
	}
	for _, line := range staleImpactMems {
		b.WriteString(line)
	}
	// Surface active KB notes anchored to any target file/symbol (capped at 5 to preserve tight token budget).
	shownKB := 0
	for _, note := range kbNotes {
		if shownKB >= 5 {
			break
		}
		if note.Status != "" && note.Status != "active" {
			continue
		}
		matched := false
		for _, ap := range note.AppliesPaths {
			apNorm := strings.TrimPrefix(filepath.ToSlash(strings.TrimSpace(ap)), "./")
			if apNorm == "" || apNorm == "*" || apNorm == "**" || apNorm == "**/*" {
				continue
			}
			for _, rp := range rels {
				if graph.MatchGlobPath(apNorm, rp) || rp == apNorm || strings.HasPrefix(rp, strings.TrimSuffix(apNorm, "/")+"/") {
					matched = true
					break
				}
			}
			if matched {
				break
			}
		}
		if !matched && len(note.AppliesSyms) > 0 {
			for _, as := range note.AppliesSyms {
				for _, st := range symTargets {
					if as == st[0]+"#"+st[1] || as == st[1] {
						matched = true
						break
					}
				}
				if !matched {
					for _, rp := range rels {
						if strings.HasPrefix(as, rp+"#") {
							matched = true
							break
						}
					}
				}
				if matched {
					break
				}
			}
		}
		if matched {
			fmt.Fprintf(&b, "KB [%s]: %s (%s)\n", cmp.Or(note.ID, note.File), cmp.Or(note.Title, note.File), note.File)
			shownKB++
		}
	}
	if commits := recentCommitIntentForPaths(ctx, repo, rels, 3); len(commits) > 0 {
		b.WriteString("Recent Commits:\n")
		for _, c := range commits {
			fmt.Fprintf(&b, "  - %s\n", c)
		}
	}
	return b.String(), nil
}

// isBareSymbolIdent matches code-shaped symbol identifiers (requiring at least one uppercase letter
// or underscore, e.g. `ParseRawLog`, `handle_request`, `httpClient`) so plain lowercase English concept
// queries (`billing`, `auth`, `retry`) stay concept searches and never trigger double indexing!
func isBareSymbolIdent(s string) bool {
	s = strings.TrimSpace(s)
	if len(s) < 3 || strings.ContainsAny(s, `/\.:# `) {
		return false
	}
	hasCodeShape := false
	for i, r := range s {
		if i == 0 && !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || r == '_') {
			return false
		}
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_') {
			return false
		}
		if (r >= 'A' && r <= 'Z') || r == '_' {
			hasCodeShape = true
		}
	}
	return hasCodeShape
}

func findUniqueBareSymbolTarget(files []*astcore.FileFacts, symName string) (symbolTarget, bool) {
	lowTarget := strings.ToLower(symName)
	var prodHits, allHits []symbolTarget
	for _, f := range files {
		if f == nil {
			continue
		}
		// Never treat a directory or domain name as a bare symbol!
		if strings.EqualFold(graph.InferDomain(f.Path), lowTarget) {
			return symbolTarget{}, false
		}
		for seg := range strings.SplitSeq(filepath.ToSlash(f.Path), "/") {
			if strings.EqualFold(seg, lowTarget) {
				return symbolTarget{}, false
			}
		}
		isTest := astcore.IsTestFile(f.Path)
		seenInFile := make(map[string]bool)
		for _, s := range f.Symbols {
			qualName := s.Name
			if s.ParentSym != "" && !strings.Contains(s.Name, ".") {
				qualName = s.ParentSym + "." + s.Name
			}
			leaf := qualName
			if dot := strings.LastIndexByte(leaf, '.'); dot >= 0 && dot+1 < len(leaf) {
				leaf = leaf[dot+1:]
			}
			if qualName == symName || s.Name == symName || leaf == symName {
				if seenInFile[qualName] {
					continue
				}
				seenInFile[qualName] = true
				st := symbolTarget{RelFile: f.Path, SymName: qualName}
				allHits = append(allHits, st)
				if !isTest {
					prodHits = append(prodHits, st)
				}
			}
		}
	}
	if len(prodHits) == 1 {
		return prodHits[0], true
	}
	if len(prodHits) == 0 && len(allHits) == 1 {
		return allHits[0], true
	}
	return symbolTarget{}, false
}
