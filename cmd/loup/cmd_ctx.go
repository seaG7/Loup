package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/seaG7/Loup/internal/analytics"
	"github.com/seaG7/Loup/internal/astcore"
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
	args = reorderFlags(args, map[string]bool{"budget": true, "base": true, "depth": true, "offset": true, "max-lines": true, "from-error": true})
	if code, ok := parseFlags(fs, args); !ok {
		return code
	}
	posArgs := fs.Args()
	depthExplicit := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "depth" {
			depthExplicit = true
		}
	})
	if *refsFlag && !depthExplicit {
		*depthFlag = 1
	}
	if len(posArgs) == 0 && !*diffMode && strings.TrimSpace(*fromErrorFlag) == "" {
		fmt.Fprintln(os.Stderr, "usage: loup ctx [--budget N] [--diff] [--refs|--trace|--impls|--impact] [--from-error <path|->] [target1 target2 | file#Symbol ...]")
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
	appendSymbolExplain := func(out, mode, detail string, rawBytes, rawLines, outLines int) string {
		if !*explainFlag {
			return out
		}
		rawTok := max(1, (rawBytes+3)/4)
		outTok := max(1, (len(out)+3)/4)
		savedPct := 0
		if rawTok > outTok {
			savedPct = (rawTok - outTok) * 100 / rawTok
		}
		return out + fmt.Sprintf("\n[Explain]\n- Mode: %s (%s)\n- Budget: %d tok | Output: ~%d tok (%d lines) vs raw files ~%d tok (%d lines) [%d%% saved]\n",
			mode, detail, *budget, outTok, outLines, rawTok, rawLines, savedPct)
	}
	if !*impactFlag && !*refsFlag && !*traceFlag && !*implsFlag && !*diffMode {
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
				scipFallback := (sErr != nil || outLines == 0) && graph.HasSCIPFiles(repo.TopLevel)
				if !scipFallback {
					if sErr != nil {
						fmt.Fprintf(os.Stderr, "loup ctx: %v\n", sErr)
						return model.ExitRuntimeError
					}
					fmt.Print(appendSymbolExplain(out, "symbol-read", "zero full-repo graph build; local AST parse", rawBytes, rawLines, outLines))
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
		}
		if len(posArgs) == 1 {
			if lr, ok := parseLineRangeTarget(repo.TopLevel, posArgs[0]); ok {
				localFiles, preloaded := parseLocalFilesForSurgicalRead(repo.TopLevel, surgicalParserFor([]string{lr.RelFile}), []string{lr.RelFile})
				out, rawBytes, rawLines, outLines, rErr := renderLineRangeReadWithCache(repo.TopLevel, localFiles, preloaded, lr, *maxLinesFlag)
				if rErr != nil {
					fmt.Fprintf(os.Stderr, "loup ctx: %v\n", rErr)
					return model.ExitRuntimeError
				}
				fmt.Print(appendSymbolExplain(out, "line-range", "zero full-repo graph build; local AST parse", rawBytes, rawLines, outLines))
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
				fmt.Print(appendSymbolExplain(outStr, "file-line-symbol", "zero full-repo graph build; local AST parse", totalRawBytes, totalRawLines, totalOutLines))
				if cfg.Analytics.Enabled {
					headSHA, _ := repo.HeadSHA(ctx)
					recordSymbolReadSavings(sharedRunsDir(repo), resolveTelemetryBranch(repo), headSHA, "ctx", "ctx_line", totalRawBytes, totalRawLines, outStr, totalOutLines, flTargets[0].Line)
				}
				return model.ExitOK
			}
		}
	}

	// Resolve diff ONCE before indexRepoFull: fast-returns on clean tree (0 indexing!) and reuses
	// pre-resolved changes inside buildDiffContextBundle (zero duplicate git diff/warnings!).
	var preDiffChanges []gitrepo.FileChange
	var preDiffBase, preDiffNote string
	if *diffMode {
		if *baseFlag != "" {
			if c, bRef, _, _, code := resolveDiffChanges(ctx, repo, cfg, *baseFlag, false); code == -1 && len(c) > 0 {
				preDiffChanges, preDiffBase = c, bRef
				preDiffNote = fmt.Sprintf("diff against %s (%d changed file(s))", bRef, len(c))
			}
		} else {
			if c, bRef, _, _, code := resolveDiffChanges(ctx, repo, cfg, "", false); code == -1 && len(c) > 0 {
				preDiffChanges, preDiffBase = c, bRef
				preDiffNote = fmt.Sprintf("diff against %s (%d changed file(s))", bRef, len(c))
			} else if histC, hErr := repo.DiffRange(ctx, "HEAD~1", "HEAD"); hErr == nil && len(histC) > 0 {
				preDiffChanges, preDiffBase = histC, "HEAD~1"
				preDiffNote = "working tree clean — showing context for last commit (HEAD~1..HEAD)"
			}
		}
		if len(preDiffChanges) == 0 && len(posArgs) == 0 {
			fmt.Println("loup ctx --diff: no changed files in working tree or HEAD~1..HEAD.")
			return model.ExitOK
		}
	}

	parser := astcore.NewParserWithRepo(repo.TopLevel)

	// Fast-path `loup ctx #Sym` and unique bare `loup ctx UniqueSym` using SkipGraph: true (0 graph build!).
	var preFiles []*astcore.FileFacts
	var prePaths []string
	var preCache *graph.FactsCache
	if !*impactFlag && !*refsFlag && !*traceFlag && !*implsFlag && !*diffMode {
		if symTargets, ok := allTargetsAreSymbols(repo.TopLevel, posArgs); ok {
			filesOnly, _, pathsOnly, cacheOnly := indexRepoFull(ctx, repo, parser, indexOpts{SkipGraph: true, SkipJITWarm: true})
			out, rawBytes, rawLines, outLines, sErr := renderSymbolReadBatch(repo.TopLevel, filesOnly, symTargets, *offsetFlag, *maxLinesFlag, true, false)
			scipFallback := (sErr != nil || outLines == 0) && graph.HasSCIPFiles(repo.TopLevel)
			if !scipFallback {
				if sErr != nil {
					fmt.Fprintf(os.Stderr, "loup ctx: %v\n", sErr)
					return model.ExitRuntimeError
				}
				fmt.Print(appendSymbolExplain(out, "symbol-read", "cached repo index; SkipGraph", rawBytes, rawLines, outLines))
				if cfg.Analytics.Enabled {
					headSHA, _ := repo.HeadSHA(ctx)
					recordSymbolReadSavings(sharedRunsDir(repo), resolveTelemetryBranch(repo), headSHA, "ctx", "ctx_symbol", rawBytes, rawLines, out, outLines, *offsetFlag)
				}
				return model.ExitOK
			}
			preFiles, prePaths, preCache = filesOnly, pathsOnly, cacheOnly
		}
		if len(posArgs) == 1 && isBareSymbolIdent(posArgs[0]) {
			if _, statErr := os.Stat(filepath.Join(repo.TopLevel, posArgs[0])); statErr != nil {
				filesOnly, _, pathsOnly, cacheOnly := indexRepoFull(ctx, repo, parser, indexOpts{SkipGraph: true, SkipJITWarm: true})
				if uniqueTarget, ok := findUniqueBareSymbolTarget(filesOnly, posArgs[0]); ok {
					out, rawBytes, rawLines, outLines, sErr := renderSymbolReadBatch(repo.TopLevel, filesOnly, []symbolTarget{uniqueTarget}, *offsetFlag, *maxLinesFlag, true, false)
					if sErr == nil {
						fmt.Print(appendSymbolExplain(out, "bare-symbol-read", "cached repo index; SkipGraph", rawBytes, rawLines, outLines))
						if cfg.Analytics.Enabled {
							headSHA, _ := repo.HeadSHA(ctx)
							recordSymbolReadSavings(sharedRunsDir(repo), resolveTelemetryBranch(repo), headSHA, "ctx", "ctx_symbol", rawBytes, rawLines, out, outLines, *offsetFlag)
						}
						return model.ExitOK
					}
				}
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
	if g != nil {
		if synth := g.SynthesizedFileFacts(buildFilesByPathMap(files)); len(synth) > 0 {
			files = append(files, synth...)
		}
		if g.SCIPStats.StaleDocs > 0 {
			fmt.Fprintf(os.Stderr, "[SCIP] notice: %d/%d SCIP docs are stale (edge confidence downgraded to AST) — re-run your SCIP indexer\n",
				g.SCIPStats.StaleDocs, g.SCIPStats.TotalDocs)
		}
	}

	if *impactFlag {
		if len(posArgs) == 0 {
			fmt.Fprintln(os.Stderr, "loup ctx: --impact requires at least one <file>, <file>#<Symbol>, or <Symbol> target")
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
		resolvedRels, _, _, _ := resolveImpactTargets(repo.TopLevel, g, files, posArgs)
		hooks.MarkFilesCtxSeen(repo.CacheDir(), resolvedRels)
		if cfg.Analytics.Enabled {
			headSHA, _ := repo.HeadSHA(ctx)
			rawBytes, rawLines := sumRepoFileStats(repo.TopLevel, resolvedRels)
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
	if !*diffMode {
		if symTargets, ok := allTargetsAreSymbols(repo.TopLevel, posArgs); ok {
			out, rawBytes, rawLines, outLines, sErr := renderSymbolReadBatch(repo.TopLevel, files, symTargets, *offsetFlag, *maxLinesFlag, true, false)
			if sErr != nil {
				fmt.Fprintf(os.Stderr, "loup ctx: %v\n", sErr)
				return model.ExitRuntimeError
			}
			fmt.Print(appendSymbolExplain(out, "symbol-read", "graph/SCIP-resolved symbol lookup", rawBytes, rawLines, outLines))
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
		diffTargets, extraSeeds, diffNote, handoff, changedLines, hasChanges = buildDiffContextBundlePreResolved(ctx, repo, cfg, parser, files, g, factsCache, *baseFlag, preDiffChanges, preDiffBase, preDiffNote)
		if !hasChanges {
			fmt.Println("loup ctx --diff: no changed files in working tree or HEAD~1..HEAD.")
			return model.ExitOK
		}
		posArgs = append(diffTargets, posArgs...)
	}

	notes, sections := indexDocs(ctx, repo, cfg, workingFiles)
	if g != nil {
		g.AttachDocs(sections, notes)
	}

	activeRules, _ := rules.LoadDir(repo.TopLevel)
	memRecs := docindex.LoadMemoryRecords(repo.TopLevel)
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
		Hotspots:      cachedHotspots,
	})
	fmt.Print(out)
	if len(posArgs) > 0 {
		hooks.MarkFilesCtxSeen(repo.CacheDir(), posArgs)
	}
	if cfg.Analytics.Enabled {
		ctxClass := "ctx"
		if *diffMode {
			ctxClass = "ctx_diff"
		}
		recordContextStatsSavings(sharedRunsDir(repo), resolveTelemetryBranch(repo), headSHA, "ctx", ctxClass, ctxStats, out, cmdTelemetryMeta{
			DurationMs:   max(1, int(time.Since(cmdStart).Milliseconds())),
			BudgetTokens: *budget,
			Truncated:    strings.Contains(out, "truncated to --budget") || strings.Contains(out, "omitted to stay within"),
		})
	}
	return model.ExitOK
}
