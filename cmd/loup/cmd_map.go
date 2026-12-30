package main

import (
	"bytes"
	"cmp"
	"context"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/seaG7/Loup/internal/analytics"
	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/config"
	"github.com/seaG7/Loup/internal/gitrepo"
	"github.com/seaG7/Loup/internal/graph"
	"github.com/seaG7/Loup/internal/mapgen"
	"github.com/seaG7/Loup/internal/model"
	"github.com/seaG7/Loup/internal/rules"
	"github.com/seaG7/Loup/internal/view"
)

func cmdView(ctx context.Context, args []string) int {
	fs := flag.NewFlagSet("view", flag.ContinueOnError)
	format := fs.String("format", "auto", "Output format: auto | ascii | mermaid")
	flowQuery := fs.String("flow", "", "Trace end-to-end execution flow for a route, file, symbol, or domain")
	diffMode := fs.Bool("diff", false, "Render compact diff & blast-radius architecture map (optional range arg)")
	baseFlag := fs.String("base", "", "Base git ref for --diff")
	ciFlag := fs.Bool("ci", false, "Compare base..HEAD instead of working tree for --diff")
	_ = fs.Bool("compact", false, "Compact dense ASCII layout (default)")
	mermaidELK := fs.Bool("mermaid-elk", false, "Opt-in Mermaid v11 ELK layout frontmatter for >=12-node graphs (default false)")
	plainFlag := fs.Bool("plain", false, "Force 7-bit ASCII glyphs (auto-enabled on non-UTF-8 Windows consoles)")
	reachesFlag := fs.String("reaches", "", "Show reverse transitive dependency slice reaching <target>")
	depsOfFlag := fs.String("deps-of", "", "Show forward transitive dependency slice from <source>")
	pathFlag := fs.Bool("path", false, "Show shortest dependency path between two positional targets <from> <to>")
	outFlag := fs.String("out", "", "Optional output file path (writes ASCII/Mermaid diagram to disk instead of stdout)")
	// Partition flags before/after positional scope so `loup view internal/graph --format mermaid` works cleanly!
	valFlags := map[string]bool{
		"--format": true, "-format": true,
		"--flow": true, "-flow": true,
		"--base": true, "-base": true,
		"--reaches": true, "-reaches": true,
		"--deps-of": true, "-deps-of": true,
		"--out": true, "-out": true,
	}
	var flagArgs, posArgs []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			posArgs = append(posArgs, args[i+1:]...)
			break
		}
		if strings.HasPrefix(a, "-") && a != "-" {
			flagArgs = append(flagArgs, a)
			if valFlags[a] && i+1 < len(args) {
				i++
				flagArgs = append(flagArgs, args[i])
			}
		} else {
			posArgs = append(posArgs, a)
		}
	}
	if err := fs.Parse(flagArgs); err != nil {
		return model.ExitRuntimeError
	}
	posArgs = append(posArgs, fs.Args()...)
	if err := validateFormat(*format, "auto", "ascii", "mermaid"); err != nil {
		fmt.Fprintf(os.Stderr, "loup map: %v\n", err)
		return model.ExitRuntimeError
	}
	fmtMode := *format
	if fmtMode == "auto" {
		fmtMode = "ascii"
	}

	repo, cfg, err := openRepoAndConfig(ctx)
	if err != nil {
		fmt.Fprintf(os.Stderr, "loup map: %v\n", err)
		return model.ExitRuntimeError
	}
	parser := astcore.NewParserWithRepo(repo.TopLevel)
	_, g, _ := indexRepoWithOpts(ctx, repo, parser, indexOpts{SkipJITWarm: true})

	emitView := func(content string) int {
		if strings.TrimSpace(*outFlag) != "" {
			if err := os.MkdirAll(filepath.Dir(*outFlag), 0o755); err != nil {
				fmt.Fprintf(os.Stderr, "loup map --out: %v\n", err)
				return model.ExitRuntimeError
			}
			if err := os.WriteFile(*outFlag, []byte(content), 0o644); err != nil {
				fmt.Fprintf(os.Stderr, "loup map --out: %v\n", err)
				return model.ExitRuntimeError
			}
			fmt.Printf("loup map: wrote %s diagram -> %s\n", fmtMode, *outFlag)
			return model.ExitOK
		}
		fmt.Print(content)
		return model.ExitOK
	}

	if *reachesFlag != "" {
		return emitView(view.RenderReachesWithOpts(g, *reachesFlag, fmtMode, *plainFlag))
	}
	if *depsOfFlag != "" {
		return emitView(view.RenderDepsOfWithOpts(g, *depsOfFlag, fmtMode, *plainFlag))
	}
	if *pathFlag {
		if len(posArgs) < 2 {
			fmt.Fprintln(os.Stderr, "loup map --path requires two arguments: <from> <to>")
			return model.ExitRuntimeError
		}
		return emitView(view.RenderShortestPathWithOpts(g, posArgs[0], posArgs[1], fmtMode, *plainFlag))
	}
	if *flowQuery != "" {
		return emitView(view.RenderFlow(g, *flowQuery, fmtMode))
	}

	if *diffMode {
		var changes []gitrepo.FileChange
		var baseRef, headRef string
		var code int
		if len(posArgs) > 0 {
			changes, baseRef, headRef, _, code = resolveExplicitRange(ctx, repo, posArgs[0])
		} else {
			changes, baseRef, headRef, _, code = resolveDiffChanges(ctx, repo, cfg, *baseFlag, *ciFlag)
		}
		if code != -1 {
			return code
		}
		changedFiles := make([]string, 0, len(changes))
		changedSet := make(map[string]bool, len(changes))
		for _, ch := range changes {
			changedFiles = append(changedFiles, ch.Path)
			changedSet[ch.Path] = true
		}
		var hiddenCC [][2]string
		headSHA, _ := repo.HeadSHA(ctx)
		if pairs, _, _, cErr := analytics.ComputeHiddenCoChangesCached(ctx, repo.TopLevel, repo.CacheDir(), headSHA, g, analytics.DefaultCoChangeOptions()); cErr == nil {
			for _, cc := range pairs {
				if changedSet[cc.FileA] || changedSet[cc.FileB] {
					hiddenCC = append(hiddenCC, [2]string{cc.FileA, cc.FileB})
				}
			}
		}
		return emitView(view.RenderDiff(g, view.DiffSummaryInput{
			BaseRef:         baseRef,
			HeadRef:         headRef,
			ChangedFiles:    changedFiles,
			HiddenCoChanges: hiddenCC,
			Format:          fmtMode,
		}))
	}

	scope := ""
	if len(posArgs) > 0 {
		scope = posArgs[0]
	}
	return emitView(view.Render(g, view.Options{
		Scope:    scope,
		Format:   fmtMode,
		MaxNodes: cfg.View.MaxNodes,
		MaxEdges: cfg.View.MaxEdges,
		UseELK:   *mermaidELK,
		Plain:    *plainFlag,
	}))
}

// cmdMap generates the self-contained, zero-CDN, file://-safe interactive Architecture Map (`map.html`)
// and also routes CLI diagram/query flags (`--ascii`, `--mermaid`, `--reaches`, `--deps-of`, `--path`, `--flow`)
// directly to `cmdView` so `loup map` is the single unified architecture verb.
func cmdMap(ctx context.Context, args []string) int {
	if viewArgs, ok := routeMapToViewArgs(args); ok {
		return cmdView(ctx, viewArgs)
	}
	// Normalize bare `--diff` (at end of args or followed by another flag) to `--diff=working` for HTML mode!
	normArgs := make([]string, 0, len(args))
	for i := 0; i < len(args); i++ {
		if (args[i] == "--diff" || args[i] == "-diff") && (i+1 >= len(args) || strings.HasPrefix(args[i+1], "-")) {
			normArgs = append(normArgs, "--diff=working")
			continue
		}
		normArgs = append(normArgs, args[i])
	}
	args = normArgs
	fs := flag.NewFlagSet("map", flag.ContinueOnError)
	formatFlag := fs.String("format", "html", "Output format: html | mermaid | ascii")
	_ = fs.Bool("ascii", false, "Shorthand for --format ascii")
	_ = fs.Bool("mermaid", false, "Shorthand for --format mermaid")
	outFlag := fs.String("out", "", "Output path (HTML default: <git-dir>/loup/map.html; or file path for --format mermaid|ascii)")
	diffFlag := fs.String("diff", "", "Highlight diff & blast radius (e.g. 'working' or 'HEAD~1..HEAD')")
	scopeFlag := fs.String("scope", "", "Focus map on a single domain and its 1-hop neighbors")
	_ = fs.String("reaches", "", "Show reverse transitive dependency slice reaching <target> (ASCII/Mermaid)")
	_ = fs.String("deps-of", "", "Show forward transitive dependency slice from <source> (ASCII/Mermaid)")
	_ = fs.Bool("path", false, "Show shortest dependency path between <from> <to> (ASCII/Mermaid)")
	_ = fs.String("flow", "", "Trace end-to-end execution flow for a route, file, symbol, or domain (ASCII/Mermaid)")
	maxDomains := fs.Int("max-domains", 40, "Max domain cards before collapsing tail into other (+N)")
	openFlag := fs.Bool("open", false, "Open generated map.html in default browser")
	noAbsPaths := fs.Bool("no-abs-paths", false, "Omit local repo_root and IDE deep-links for shareable HTML")
	ideFlag := fs.String("ide", "vscode", "IDE deep-link scheme: vscode | cursor | zed | idea")
	refreshMetrics := fs.Bool("refresh-metrics", false, "Run git log to refresh 14d rework, churn hotspots, bus factor, and co-changes")
	args = reorderFlags(args, map[string]bool{"format": true, "out": true, "diff": true, "scope": true, "max-domains": true, "ide": true, "reaches": true, "deps-of": true, "flow": true})
	if err := fs.Parse(args); err != nil {
		return model.ExitRuntimeError
	}
	if err := validateFormat(*formatFlag, "html", "ascii", "mermaid"); err != nil {
		fmt.Fprintf(os.Stderr, "loup map: %v\n", err)
		return model.ExitRuntimeError
	}

	repo, cfg, err := openRepoAndConfig(ctx)
	if err != nil {
		fmt.Fprintf(os.Stderr, "loup map: %v\n", err)
		return model.ExitRuntimeError
	}

	parser := astcore.NewParserWithRepo(repo.TopLevel)
	files, g, workingFiles := indexRepoWithOpts(ctx, repo, parser, indexOpts{SkipJITWarm: true})
	mapSnap, hasMapSnap := peekCachedRepoSnapshot(repo.TopLevel)
	notes, sections := indexDocs(ctx, repo, cfg, workingFiles)
	if g != nil {
		g.AttachDocs(sections, notes)
	}
	activeRules, _ := rules.LoadDir(repo.TopLevel)
	co := gitrepo.LoadCodeowners(repo.TopLevel)

	// Optional diff, base/head graph edge delta (+NEW/-REMOVED), & signature delta signals
	var changedFiles []string
	var baseGraph *graph.Graph
	headGraph := g
	headFiles := files
	sigDeltas := make(map[string][]string)
	filesByPath := make(map[string]*astcore.FileFacts, len(files))
	for _, f := range files {
		if f != nil {
			filesByPath[filepath.ToSlash(f.Path)] = f
		}
	}
	collectDiffSignals := func(changes []gitrepo.FileChange, baseRef, headRef string) {
		var batchSpecs []string
		baseFactsOverlay := make(map[string]*astcore.FileFacts)
		headFactsOverlay := make(map[string]*astcore.FileFacts)
		deletedInBase := make(map[string]bool)
		deletedInHead := make(map[string]bool)
		for _, ch := range changes {
			changedFiles = append(changedFiles, ch.Path)
			curNorm := filepath.ToSlash(ch.Path)
			oldNorm := filepath.ToSlash(cmp.Or(ch.OldPath, ch.Path))
			if ch.Kind == gitrepo.ChangeAdded || ch.Untracked {
				deletedInBase[curNorm] = true
			}
			if ch.Kind == gitrepo.ChangeRenamed && oldNorm != curNorm {
				deletedInBase[curNorm] = true
				deletedInHead[oldNorm] = true
			}
			if ch.Kind == gitrepo.ChangeDeleted {
				deletedInHead[curNorm] = true
			}
			if ch.Kind != gitrepo.ChangeAdded && !ch.Untracked && baseRef != "" {
				if _, ok := parser.Supports(oldNorm); ok {
					batchSpecs = append(batchSpecs, baseRef+":"+oldNorm)
				}
			}
			if headRef != "" && ch.Kind != gitrepo.ChangeDeleted {
				if _, ok := parser.Supports(curNorm); ok {
					batchSpecs = append(batchSpecs, headRef+":"+curNorm)
				}
			}
		}
		var blobs map[string][]byte
		if len(batchSpecs) > 0 {
			blobs, _ = repo.BatchShowFiles(ctx, batchSpecs)
		}
		for _, ch := range changes {
			curNorm := filepath.ToSlash(ch.Path)
			oldNorm := filepath.ToSlash(cmp.Or(ch.OldPath, ch.Path))
			var bf, hf *astcore.FileFacts
			if ch.Kind != gitrepo.ChangeAdded && !ch.Untracked && baseRef != "" {
				if _, ok := parser.Supports(oldNorm); ok {
					var baseBytes []byte
					if blobs != nil {
						baseBytes = blobs[baseRef+":"+oldNorm]
					} else {
						baseBytes, _ = repo.ShowFile(ctx, baseRef, oldNorm)
					}
					if len(baseBytes) > 0 {
						bf, _ = parser.ParseFile(oldNorm, baseBytes)
						if bf != nil {
							baseFactsOverlay[oldNorm] = bf
						}
					}
				}
			}
			if ch.Kind != gitrepo.ChangeDeleted {
				if _, ok := parser.Supports(curNorm); ok {
					if headRef == "" {
						hf = filesByPath[curNorm]
					} else {
						var headBytes []byte
						if blobs != nil {
							headBytes = blobs[headRef+":"+curNorm]
						} else {
							headBytes, _ = repo.ShowFile(ctx, headRef, curNorm)
						}
						if len(headBytes) > 0 {
							hf, _ = parser.ParseFile(curNorm, headBytes)
							if hf != nil {
								headFactsOverlay[curNorm] = hf
							}
						}
					}
				}
			}
			if bf != nil && hf != nil {
				if deltas := diffExportedSignatures(bf, hf); len(deltas) > 0 {
					sigDeltas[ch.Path] = deltas
				}
			}
		}
		buildOverlayGraph := func(base []*astcore.FileFacts, overlay map[string]*astcore.FileFacts, drop map[string]bool) ([]*astcore.FileFacts, *graph.Graph) {
			outFiles := make([]*astcore.FileFacts, 0, len(base)+len(overlay))
			emitted := make(map[string]bool, len(base))
			for _, f := range base {
				if f == nil {
					continue
				}
				np := filepath.ToSlash(f.Path)
				if drop[np] {
					continue
				}
				if of, ok := overlay[np]; ok {
					outFiles = append(outFiles, of)
					emitted[np] = true
				} else {
					outFiles = append(outFiles, f)
					emitted[np] = true
				}
			}
			for np, of := range overlay {
				if !emitted[np] {
					outFiles = append(outFiles, of)
				}
			}
			return outFiles, graph.Build(repo.TopLevel, outFiles)
		}
		if headRef != "" && (len(headFactsOverlay) > 0 || len(deletedInHead) > 0) {
			headFiles, headGraph = buildOverlayGraph(files, headFactsOverlay, deletedInHead)
		}
		if len(baseFactsOverlay) > 0 || len(deletedInBase) > 0 {
			_, baseGraph = buildOverlayGraph(headFiles, baseFactsOverlay, deletedInBase)
		}
	}
	if *diffFlag != "" {
		var changes []gitrepo.FileChange
		var baseRef, headRef string
		var code int
		if strings.EqualFold(*diffFlag, "working") || strings.EqualFold(*diffFlag, "dirty") {
			changes, baseRef, headRef, _, code = resolveDiffChanges(ctx, repo, cfg, "", false)
		} else {
			changes, baseRef, headRef, _, code = resolveExplicitRange(ctx, repo, *diffFlag)
		}
		if code != -1 {
			return code
		}
		collectDiffSignals(changes, baseRef, headRef)
	} else {
		// Reuse indexRepo's working-tree snapshot (captured before indexDocs consumes it)
		// to skip redundant git diff/status on clean repositories!
		if !hasMapSnap || mapSnap.DirtyErr != nil || len(mapSnap.DirtyMap) > 0 || mapSnap.HasUntracked {
			if dirty, dErr := repo.DiffWorkingTreeFast(ctx); dErr == nil && len(dirty) > 0 {
				collectDiffSignals(dirty, "HEAD", "")
			}
		}
	}

	// Decoupled git-history analytics with Stale-While-Revalidate:
	//  - Always compute zero-git AST clones so AST Clones lens & Metrics never flash zeros!
	//  - By default read analytics-cache.json (<5ms, 0 git log spawns) and keep showing the previous
	//    snapshot with `cached from <sha7>, N commits ago` when HEAD moved.
	//  - Pass --refresh-metrics to refresh Changesets/Hotspots/Knowledge in a SINGLE git log pass + Survival.
	headSHA, _ := repo.HeadSHA(ctx)
	var surv *analytics.SurvivalReport
	var ent *analytics.EntropyReport
	var hotspots *analytics.HotspotReport
	var knowledge *analytics.KnowledgeReport
	var hasGitMetrics bool
	var metricsCachedFrom string
	if *refreshMetrics {
		surv, ent, hotspots, knowledge = analytics.RefreshAnalyticsSinglePass(ctx, repo.TopLevel, repo.CacheDir(), headSHA, files, g, analytics.DefaultCoChangeOptions())
		hasGitMetrics = surv != nil || hotspots != nil || knowledge != nil
	} else {
		snap := analytics.LoadAnalyticsSnapshot(repo.CacheDir(), headSHA)
		surv = snap.Survival
		hotspots = snap.Hotspots
		knowledge = snap.Knowledge
		hasGitMetrics = snap.HasGitMetrics
		ent = analytics.ComputeStructuralEntropyFromCache(files, g, snap.Changesets, analytics.DefaultCoChangeOptions())
		if !snap.HasGitMetrics {
			fmt.Fprintln(os.Stderr, "loup map: structural map built (run 'loup map --refresh-metrics' to populate churn/rework/bus-factor history)")
		} else if snap.Stale && snap.CachedHeadSHA != "" {
			sha7 := snap.CachedHeadSHA
			if len(sha7) > 7 {
				sha7 = sha7[:7]
			}
			commitsAgo := countCommitsBetweenFast(ctx, repo.TopLevel, snap.CachedHeadSHA, headSHA)
			if commitsAgo > 0 {
				metricsCachedFrom = fmt.Sprintf("cached from %s, %d commit(s) ago", sha7, commitsAgo)
			} else {
				metricsCachedFrom = fmt.Sprintf("cached from %s", sha7)
			}
			fmt.Fprintf(os.Stderr, "loup map: showing cached git metrics (%s; run 'loup map --refresh-metrics' to update)\n", metricsCachedFrom)
		}
	}

	reworkByDom := make(map[string]float64)
	if surv != nil {
		for _, m := range surv.Modules {
			reworkByDom[m.Domain] = m.ReworkRate
		}
	}
	var coArcs []mapgen.CoChangeArc
	var cloneCountByDom map[string]int
	if ent != nil {
		cloneCountByDom = ent.ClonedByDomain
		for _, cc := range ent.HiddenCoChanges[:min(len(ent.HiddenCoChanges), 16)] {
			da, db := g.FileDomain(cc.FileA), g.FileDomain(cc.FileB)
			if da != db {
				coArcs = append(coArcs, mapgen.CoChangeArc{
					FromDomain: da,
					ToDomain:   db,
					FileA:      cc.FileA,
					FileB:      cc.FileB,
					Prob:       cc.ConditionalP,
					Lift:       cc.Lift,
				})
			}
		}
	}
	var studioHealth *mapgen.StudioHealth
	events, _ := loadRepoRunEvents(repo)
	runsDir := sharedRunsDir(repo)
	var traceSince time.Time
	if sw, ok := analytics.LoadStatsWindow(runsDir); ok && !sw.ResetAt.IsZero() {
		traceSince = sw.ResetAt
		filtered := make([]model.CommitRunEvent, 0, len(events))
		for _, ev := range events {
			if ev.Timestamp.IsZero() || !ev.Timestamp.Before(sw.ResetAt) {
				filtered = append(filtered, ev)
			}
		}
		events = filtered
	}
	customIDs := make([]string, 0, len(activeRules))
	for _, r := range activeRules {
		customIDs = append(customIDs, r.ID)
	}
	runM := analytics.AggregateRuns(events, customIDs, time.Now().UTC())
	trace := analytics.LoadHookTrace(runsDir, traceSince)
	verdictTrace := analytics.LoadHookTraceRolling(runsDir, 14, 200)
	stopBudgetMs := analytics.DefaultStopP95BudgetMs(runtime.GOOS, len(headFiles) > 50000 || isLargeGitIndex(repo))
	gain := analytics.BuildGainSummaryWithVerdictTrace(events, trace, &verdictTrace, 0, stopBudgetMs)
	fullRep := &analytics.FullReport{
		RepoName:  filepath.Base(repo.TopLevel),
		Survival:  surv,
		Entropy:   ent,
		Hotspots:  hotspots,
		Knowledge: knowledge,
		Runs:      runM,
		Gain:      &gain,
		HookTrace: &trace,
	}
	studioHealth = buildStudioHealth(fullRep, events)

	var impactedTests []string
	if len(changedFiles) > 0 && headGraph != nil {
		impactedTests = graph.FindPairedTestsTiered(headGraph, headFiles, workingFiles, changedFiles, headGraph.BlastRadius(changedFiles, 2))
	}
	var busByDom map[string]int
	if knowledge != nil {
		busByDom = knowledge.BusFactorByDomain
	}
	var churnByFile map[string]int
	if hotspots != nil {
		if len(hotspots.Churn90dByFile) > 0 {
			churnByFile = hotspots.Churn90dByFile
		} else {
			churnByFile = make(map[string]int, len(hotspots.TopHotspots))
			for _, fh := range hotspots.TopHotspots {
				churnByFile[fh.Path] = fh.Churn90d
			}
		}
	}
	ir := mapgen.BuildIR(mapgen.Input{
		RepoName:          filepath.Base(repo.TopLevel),
		RepoRoot:          repo.TopLevel,
		NoAbsPaths:        *noAbsPaths,
		IDE:               *ideFlag,
		Scope:             *scopeFlag,
		MaxDomains:        *maxDomains,
		Graph:             headGraph,
		BaseGraph:         baseGraph,
		Files:             headFiles,
		Notes:             notes,
		Rules:             activeRules,
		Config:            cfg,
		Codeowners:        co,
		ChangedFiles:      changedFiles,
		ImpactedTests:     impactedTests,
		SigDeltas:         sigDeltas,
		ReworkByDomain:    reworkByDom,
		BusFactorByDom:    busByDom,
		ChurnByFile:       churnByFile,
		CloneCountByDom:   cloneCountByDom,
		HasGitMetrics:     hasGitMetrics,
		MetricsCachedFrom: metricsCachedFrom,
		HiddenCoChange:    coArcs,
		Health:            studioHealth,
	})

	outPath := strings.TrimSpace(*outFlag)
	if outPath == "" {
		outPath = filepath.Join(repo.CacheDir(), "map.html")
	}
	if err := mapgen.WriteFile(outPath, ir); err != nil {
		fmt.Fprintf(os.Stderr, "loup map: %v\n", err)
		return model.ExitRuntimeError
	}

	totalNodes := len(ir.Nodes) + len(ir.CompositionRoots) + len(ir.SharedFoundations)
	fmt.Printf("loup map: wrote interactive offline map -> %s (%d domains, %d primary edges, %d cycles)\n",
		outPath, totalNodes, len(ir.Edges), len(ir.Cycles))
	if *openFlag {
		if abs, aErr := filepath.Abs(outPath); aErr == nil {
			openBrowser(abs)
		} else {
			openBrowser(outPath)
		}
	}
	return model.ExitOK
}

// buildStudioHealth projects FullReport + gain summary into plain serializable mapgen.StudioHealth (0 DAG violations!).
func buildStudioHealth(fullRep *analytics.FullReport, events []model.CommitRunEvent) *mapgen.StudioHealth {
	sh := &mapgen.StudioHealth{}
	var gain analytics.GainSummary
	if fullRep != nil && fullRep.Gain != nil {
		gain = *fullRep.Gain
	} else {
		gain = analytics.BuildGainSummary(events)
	}
	sh.TokensSaved = gain.TokensSaved
	sh.TokensRecalled = gain.TokensRecalled
	sh.WrapInflations = gain.WrapInflations
	sh.JITTokensInjected = gain.JITTokensInjected
	sh.TokensInjected = gain.TokensInjected
	sh.NetTokenDelta = gain.NetTokenDelta
	sh.ROIVerdict = gain.ROIVerdict
	sh.HookSamples = gain.HookSamples
	sh.HookP50Ms = gain.HookP50Ms
	sh.HookP95Ms = gain.HookP95Ms
	if gain.HookTrace != nil {
		sh.PreP95Ms = gain.HookTrace.PreP95Ms
		sh.StopP95Ms = gain.HookTrace.StopP95Ms
		sh.StopTimeouts = gain.HookTrace.StopTimeouts
	}
	sh.AutofixesApplied = gain.AutofixesApplied
	sh.PreCICatches = gain.PreCICatches
	if fullRep != nil {
		if runM := fullRep.Runs; runM != nil {
			sh.FirstGreenRate = runM.FirstGreenRate
			sh.TotalSessions = runM.TotalSessions
			sh.MeanTriesToGreen = runM.MeanTriesToGreen
			sh.LoopBreaks = runM.LoopBreaks
			sh.PreCICatches = runM.PreCICatches
			if sh.TokensSaved == 0 {
				sh.TokensSaved = runM.TotalTokensSaved
			}
			sh.DigestRuns = runM.DigestRuns
			sh.Digest1ShotRate = runM.Digest1ShotFixRate
			for _, wk := range runM.WeeklyBuckets {
				if wk.CompletedSessions == 0 {
					continue // Never plot false 0% First-Green crashes for wrap-only weeks!
				}
				sh.WeeklyTrend = append(sh.WeeklyTrend, mapgen.StudioWeekPoint{
					Week:           wk.WeekStart,
					FirstGreenRate: wk.FirstGreenRate,
					Sessions:       wk.CompletedSessions,
				})
			}
			for cls, cnt := range runM.FailureTaxonomy {
				if cnt > 0 {
					sh.FailureTaxonomy = append(sh.FailureTaxonomy, mapgen.StudioCountItem{Label: string(cls), Count: cnt})
				}
			}
			slices.SortFunc(sh.FailureTaxonomy, func(a, b mapgen.StudioCountItem) int {
				if c := cmp.Compare(b.Count, a.Count); c != 0 {
					return c
				}
				return cmp.Compare(a.Label, b.Label)
			})
			for k, cnt := range runM.SuppressionPressure {
				if cnt > 0 {
					sh.SuppressionPressure = append(sh.SuppressionPressure, mapgen.StudioCountItem{Label: k, Count: cnt})
				}
			}
			slices.SortFunc(sh.SuppressionPressure, func(a, b mapgen.StudioCountItem) int {
				if c := cmp.Compare(b.Count, a.Count); c != 0 {
					return c
				}
				return cmp.Compare(a.Label, b.Label)
			})
			for _, rh := range runM.RuleHealth {
				status := cmp.Or(rh.Status, "Healthy")
				if rh.AutoDemote {
					status = "AUTO_DEMOTE"
				} else if rh.DeadFor90Days {
					status = "Dead >90d"
				} else {
					denom := max(rh.FiredCount, rh.OverriddenCount)
					if denom >= 5 && rh.OverriddenCount*2 >= denom {
						status = "Noisy (>=50% override)"
					}
				}
				sh.RuleHealth = append(sh.RuleHealth, mapgen.StudioRuleHealth{
					RuleID:     rh.RuleID,
					Fired:      rh.FiredCount,
					Fixed:      rh.FixedInNextCommit,
					Overridden: rh.OverriddenCount,
					Status:     status,
				})
			}
		}
		if fullRep.Survival != nil {
			sh.OverallReworkRate = fullRep.Survival.OverallReworkRate
			sh.SurvivalInsufficient = fullRep.Survival.InsufficientHistory
		}
		if fullRep.Entropy != nil {
			sh.ASTCloneRatio = fullRep.Entropy.ASTCloneRatio
		}
	}
	return sh
}

// writeStudioMapFromAnalytics writes the unified map.html Studio reusing already-computed analytics & graph
// so `loup stats --open` opens map.html#metrics with ZERO redundant indexing or git-log passes!
func writeStudioMapFromAnalytics(ctx context.Context, repo *gitrepo.Repo, cfg config.Config, files []*astcore.FileFacts, g *graph.Graph, workingFiles []string, fullRep *analytics.FullReport) (string, error) {
	notes, sections := indexDocs(ctx, repo, cfg, workingFiles)
	if g != nil {
		g.AttachDocs(sections, notes)
	}
	activeRules, _ := rules.LoadDir(repo.TopLevel)
	co := gitrepo.LoadCodeowners(repo.TopLevel)
	reworkByDom := make(map[string]float64)
	if fullRep != nil && fullRep.Survival != nil {
		for _, m := range fullRep.Survival.Modules {
			reworkByDom[m.Domain] = m.ReworkRate
		}
	}
	var coArcs []mapgen.CoChangeArc
	if fullRep != nil && fullRep.Entropy != nil {
		for _, cc := range fullRep.Entropy.HiddenCoChanges[:min(len(fullRep.Entropy.HiddenCoChanges), 16)] {
			da, db := g.FileDomain(cc.FileA), g.FileDomain(cc.FileB)
			if da != db {
				coArcs = append(coArcs, mapgen.CoChangeArc{
					FromDomain: da,
					ToDomain:   db,
					FileA:      cc.FileA,
					FileB:      cc.FileB,
					Prob:       cc.ConditionalP,
					Lift:       cc.Lift,
				})
			}
		}
	}
	var busByDom map[string]int
	if fullRep != nil && fullRep.Knowledge != nil {
		busByDom = fullRep.Knowledge.BusFactorByDomain
	}
	var churnByFile map[string]int
	if fullRep != nil && fullRep.Hotspots != nil {
		if len(fullRep.Hotspots.Churn90dByFile) > 0 {
			churnByFile = fullRep.Hotspots.Churn90dByFile
		} else {
			churnByFile = make(map[string]int, len(fullRep.Hotspots.TopHotspots))
			for _, fh := range fullRep.Hotspots.TopHotspots {
				churnByFile[fh.Path] = fh.Churn90d
			}
		}
	}
	var cloneCountByDom map[string]int
	if fullRep != nil && fullRep.Entropy != nil {
		cloneCountByDom = fullRep.Entropy.ClonedByDomain
	}
	events, _ := loadRepoRunEvents(repo)
	ir := mapgen.BuildIR(mapgen.Input{
		RepoName:        filepath.Base(repo.TopLevel),
		RepoRoot:        repo.TopLevel,
		IDE:             "vscode",
		MaxDomains:      40,
		Graph:           g,
		Files:           files,
		Notes:           notes,
		Rules:           activeRules,
		Config:          cfg,
		Codeowners:      co,
		ReworkByDomain:  reworkByDom,
		BusFactorByDom:  busByDom,
		ChurnByFile:     churnByFile,
		CloneCountByDom: cloneCountByDom,
		HasGitMetrics:   true,
		HiddenCoChange:  coArcs,
		Health:          buildStudioHealth(fullRep, events),
	})
	outPath := filepath.Join(repo.CacheDir(), "map.html")
	if err := mapgen.WriteFile(outPath, ir); err != nil {
		return "", err
	}
	return outPath, nil
}

// diffExportedSignatures cancels identical signatures in multisets per Kind:Name so multi-class/multi-impl
// methods sharing a name never produce bogus deltas!
func diffExportedSignatures(bf, hf *astcore.FileFacts) []string {
	if bf == nil || hf == nil {
		return nil
	}
	baseByKey := make(map[string]map[string]int)
	for _, s := range bf.Symbols {
		if !s.Exported {
			continue
		}
		k := s.Kind + ":" + s.Name
		if baseByKey[k] == nil {
			baseByKey[k] = make(map[string]int)
		}
		baseByKey[k][s.Signature]++
	}
	headByKey := make(map[string]map[string]int)
	for _, s := range hf.Symbols {
		if !s.Exported {
			continue
		}
		k := s.Kind + ":" + s.Name
		if headByKey[k] == nil {
			headByKey[k] = make(map[string]int)
		}
		headByKey[k][s.Signature]++
	}
	var out []string
	for k, bCounts := range baseByKey {
		hCounts := headByKey[k]
		if len(hCounts) == 0 {
			continue
		}
		var remB, remH []string
		for sig, bc := range bCounts {
			hc := hCounts[sig]
			for range max(0, bc-hc) {
				remB = append(remB, sig)
			}
		}
		for sig, hc := range hCounts {
			bc := bCounts[sig]
			for range max(0, hc-bc) {
				remH = append(remH, sig)
			}
		}
		slices.Sort(remB)
		slices.Sort(remH)
		for i := 0; i < min(len(remB), len(remH)); i++ {
			out = append(out, fmt.Sprintf("%s -> %s", remB[i], remH[i]))
		}
	}
	slices.Sort(out)
	return out
}

func countCommitsBetweenFast(ctx context.Context, repoRoot, fromSHA, toSHA string) int {
	if repoRoot == "" || fromSHA == "" || toSHA == "" || fromSHA == toSHA {
		return 0
	}
	cmd := gitrepo.NewCommand(ctx, repoRoot, "--no-optional-locks", "rev-list", "--count", fromSHA+".."+toSHA)
	var out bytes.Buffer
	cmd.Stdout = &out
	if err := cmd.Run(); err != nil {
		return -1
	}
	n, err := strconv.Atoi(strings.TrimSpace(out.String()))
	if err != nil {
		return -1
	}
	return n
}

func routeMapToViewArgs(args []string) ([]string, bool) {
	isView := false
	hasFormat := false
	hasMermaidELK := false
	hasDiff := false
	out := make([]string, 0, len(args)+4)
	var scopePos string
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch a {
		case "--ascii", "-ascii":
			isView = true
			hasFormat = true
			out = append(out, "--format", "ascii")
		case "--mermaid", "-mermaid":
			isView = true
			hasFormat = true
			out = append(out, "--format", "mermaid")
		case "--mermaid-elk", "-mermaid-elk":
			isView = true
			hasMermaidELK = true
			out = append(out, "--mermaid-elk")
		case "--plain", "-plain":
			isView = true
			out = append(out, "--plain")
		case "--format", "-format":
			hasFormat = true
			if i+1 < len(args) {
				v := strings.ToLower(strings.TrimSpace(args[i+1]))
				if v == "ascii" || v == "mermaid" {
					isView = true
				}
				out = append(out, "--format", args[i+1])
				i++
			} else {
				out = append(out, a)
			}
		case "--diff", "-diff":
			hasDiff = true
			out = append(out, "--diff")
			// Map-style `--diff working|HEAD~1..HEAD` -> cmdView bool `--diff` (+ range positional if not working/dirty)
			if i+1 < len(args) && !strings.HasPrefix(args[i+1], "-") {
				v := strings.TrimSpace(args[i+1])
				i++
				if !strings.EqualFold(v, "working") && !strings.EqualFold(v, "dirty") && v != "" {
					out = append(out, v)
				}
			}
		case "--scope", "-scope":
			if i+1 < len(args) {
				scopePos = args[i+1]
				i++
			}
		case "--reaches", "-reaches", "--deps-of", "-deps-of", "--path", "-path", "--flow", "-flow":
			isView = true
			out = append(out, a)
		default:
			if strings.HasPrefix(a, "--format=") || strings.HasPrefix(a, "-format=") {
				hasFormat = true
				_, v, _ := strings.Cut(a, "=")
				if vl := strings.ToLower(strings.TrimSpace(v)); vl == "ascii" || vl == "mermaid" {
					isView = true
				}
				out = append(out, a)
			} else if strings.HasPrefix(a, "--diff=") || strings.HasPrefix(a, "-diff=") {
				hasDiff = true
				_, v, _ := strings.Cut(a, "=")
				out = append(out, "--diff")
				v = strings.TrimSpace(v)
				if !strings.EqualFold(v, "working") && !strings.EqualFold(v, "dirty") && v != "" {
					out = append(out, v)
				}
			} else if strings.HasPrefix(a, "--scope=") || strings.HasPrefix(a, "-scope=") {
				_, v, _ := strings.Cut(a, "=")
				scopePos = v
			} else {
				for _, pref := range []string{"--reaches=", "-reaches=", "--deps-of=", "-deps-of=", "--flow=", "-flow="} {
					if strings.HasPrefix(a, pref) {
						isView = true
						break
					}
				}
				out = append(out, a)
			}
		}
	}
	if hasMermaidELK && !hasFormat {
		out = append([]string{"--format", "mermaid"}, out...)
	}
	if scopePos != "" && !hasDiff {
		out = append(out, scopePos)
	}
	return out, isView
}
