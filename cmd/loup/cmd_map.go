package main

import (
	"cmp"
	"context"
	"flag"
	"fmt"
	"os"
	"path/filepath"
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
	"github.com/seaG7/Loup/internal/tune"
	"github.com/seaG7/Loup/internal/view"
)

func cmdView(ctx context.Context, args []string) int {
	fs := flag.NewFlagSet("view", flag.ContinueOnError)
	format := fs.String("format", "auto", "Output format: auto | ascii | mermaid | d2")
	flowQuery := fs.String("flow", "", "Trace end-to-end execution flow for a route, file, symbol, or domain")
	diffMode := fs.Bool("diff", false, "Render compact diff & blast-radius architecture map (optional range arg)")
	baseFlag := fs.String("base", "", "Base git ref for --diff")
	ciFlag := fs.Bool("ci", false, "Compare base..HEAD instead of working tree for --diff")
	compactFlag := fs.Bool("compact", false, "Compact dense ASCII layout optimized for LLM tokens")
	boxFlag := fs.Bool("box", false, "Render 2D Unicode box-and-arrow ASCII diagram")
	mermaidELK := fs.Bool("mermaid-elk", false, "Opt-in Mermaid v11 ELK layout frontmatter for >=12-node graphs (default false)")
	widthFlag := fs.Int("width", 0, "Terminal width for 2D ASCII wrap (default 92 or $COLUMNS)")
	reachesFlag := fs.String("reaches", "", "Show reverse transitive dependency slice reaching <target>")
	depsOfFlag := fs.String("deps-of", "", "Show forward transitive dependency slice from <source>")
	pathFlag := fs.Bool("path", false, "Show shortest dependency path between two positional targets <from> <to>")
	// Partition flags before/after positional scope so `loup view internal/graph --format mermaid` works cleanly!
	valFlags := map[string]bool{
		"--format": true, "-format": true,
		"--flow": true, "-flow": true,
		"--base": true, "-base": true,
		"--width": true, "-width": true,
		"--reaches": true, "-reaches": true,
		"--deps-of": true, "-deps-of": true,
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
	if err := validateFormat(*format, "auto", "ascii", "mermaid", "d2"); err != nil {
		fmt.Fprintf(os.Stderr, "loup view: %v\n", err)
		return model.ExitRuntimeError
	}
	fmtMode := *format
	if fmtMode == "auto" {
		fmtMode = "ascii"
	}

	repo, cfg, err := openRepoAndConfig(ctx)
	if err != nil {
		fmt.Fprintf(os.Stderr, "loup view: %v\n", err)
		return model.ExitRuntimeError
	}
	parser := astcore.NewParserWithRepo(repo.TopLevel)
	_, g, _ := indexRepo(ctx, repo, parser)

	if *reachesFlag != "" {
		fmt.Print(view.RenderReaches(g, *reachesFlag, fmtMode))
		return model.ExitOK
	}
	if *depsOfFlag != "" {
		fmt.Print(view.RenderDepsOf(g, *depsOfFlag, fmtMode))
		return model.ExitOK
	}
	if *pathFlag {
		if len(posArgs) < 2 {
			fmt.Fprintln(os.Stderr, "loup view --path requires two arguments: <from> <to>")
			return model.ExitRuntimeError
		}
		fmt.Print(view.RenderShortestPath(g, posArgs[0], posArgs[1], fmtMode))
		return model.ExitOK
	}
	if *flowQuery != "" {
		fmt.Print(view.RenderFlow(g, *flowQuery, fmtMode))
		return model.ExitOK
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
		fmt.Print(view.RenderDiff(g, view.DiffSummaryInput{
			BaseRef:         baseRef,
			HeadRef:         headRef,
			ChangedFiles:    changedFiles,
			HiddenCoChanges: hiddenCC,
			Format:          fmtMode,
		}))
		return model.ExitOK
	}

	scope := ""
	if len(posArgs) > 0 {
		scope = posArgs[0]
	}
	isTTY := false
	if fi, stErr := os.Stdout.Stat(); stErr == nil && (fi.Mode()&os.ModeCharDevice) != 0 {
		isTTY = true
	}
	useColor := isTTY && os.Getenv("NO_COLOR") == ""
	useBox2D := (*boxFlag || (isTTY && (*format == "auto" || *format == "ascii"))) && !*compactFlag
	termW := *widthFlag
	if termW <= 0 {
		if cols, pErr := strconv.Atoi(strings.TrimSpace(os.Getenv("COLUMNS"))); pErr == nil && cols >= 60 {
			termW = cols
		}
	}
	fmt.Print(view.Render(g, view.Options{
		Scope:    scope,
		Format:   fmtMode,
		MaxNodes: cfg.View.MaxNodes,
		MaxEdges: cfg.View.MaxEdges,
		Compact:  *compactFlag,
		Box2D:    useBox2D,
		UseELK:   *mermaidELK,
		Width:    termW,
		Color:    useColor,
	}))
	return model.ExitOK
}

// cmdMap generates the self-contained, zero-CDN, file://-safe interactive Architecture Map (`map.html`)
// and also routes CLI diagram/query flags (`--ascii`, `--mermaid`, `--d2`, `--reaches`, `--deps-of`, `--path`, `--flow`)
// directly to `cmdView` so `loup map` is the single unified architecture verb.
func cmdMap(ctx context.Context, args []string) int {
	if viewArgs, ok := routeMapToViewArgs(args); ok {
		return cmdView(ctx, viewArgs)
	}
	fs := flag.NewFlagSet("map", flag.ContinueOnError)
	outFlag := fs.String("out", "", "Output HTML path (defaults to <git-dir>/loup/map.html)")
	diffFlag := fs.String("diff", "", "Highlight diff & blast radius (e.g. 'working' or 'HEAD~1..HEAD')")
	scopeFlag := fs.String("scope", "", "Focus map on a single domain and its 1-hop neighbors")
	maxDomains := fs.Int("max-domains", 40, "Max domain cards before collapsing tail into other (+N)")
	openFlag := fs.Bool("open", false, "Open generated map.html in default browser")
	noAbsPaths := fs.Bool("no-abs-paths", false, "Omit local repo_root and IDE deep-links for shareable HTML")
	ideFlag := fs.String("ide", "vscode", "IDE deep-link scheme: vscode | cursor | zed | idea")
	args = reorderFlags(args, map[string]bool{"out": true, "diff": true, "scope": true, "max-domains": true, "ide": true})
	if err := fs.Parse(args); err != nil {
		return model.ExitRuntimeError
	}

	repo, cfg, err := openRepoAndConfig(ctx)
	if err != nil {
		fmt.Fprintf(os.Stderr, "loup map: %v\n", err)
		return model.ExitRuntimeError
	}

	parser := astcore.NewParserWithRepo(repo.TopLevel)
	files, g, workingFiles := indexRepo(ctx, repo, parser)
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
		if dirty, dErr := repo.DiffWorkingTree(ctx, "HEAD"); dErr == nil && len(dirty) > 0 {
			collectDiffSignals(dirty, "HEAD", "")
		}
	}

	// Best-effort 14d rework, hidden co-change, and Studio Health KPIs + proposals (aligned 104:50 key with loup stats!)
	headSHA, _ := repo.HeadSHA(ctx)
	reworkByDom := make(map[string]float64)
	surv, _ := analytics.ComputeCodeSurvivalCached(ctx, repo.TopLevel, repo.CacheDir(), headSHA, 104, 50)
	if surv != nil {
		for _, m := range surv.Modules {
			reworkByDom[m.Domain] = m.ReworkRate
		}
	}
	ent, _ := analytics.ComputeStructuralEntropyCached(ctx, repo.TopLevel, repo.CacheDir(), headSHA, files, g, analytics.DefaultCoChangeOptions())
	var coArcs []mapgen.CoChangeArc
	if ent != nil {
		for _, cc := range ent.HiddenCoChanges[:min(len(ent.HiddenCoChanges), 16)] {
			da, db := graph.InferDomain(cc.FileA), graph.InferDomain(cc.FileB)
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
	customIDs := make([]string, 0, len(activeRules))
	for _, r := range activeRules {
		customIDs = append(customIDs, r.ID)
	}
	hotspots := analytics.ComputeHotspotsCached(ctx, repo.TopLevel, repo.CacheDir(), headSHA, files)
	knowledge := analytics.ComputeKnowledgeDistributionCached(ctx, repo.TopLevel, repo.CacheDir(), headSHA, hotspots)
	runM := analytics.AggregateRuns(events, customIDs, time.Now().UTC())
	trace := analytics.LoadHookTrace(sharedRunsDir(repo), time.Time{})
	gain := analytics.BuildGainSummaryWithTrace(events, trace, 0)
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
	props := tune.GenerateProposalsWithGraph(repo.TopLevel, fullRep, activeRules, g, workingFiles, time.Now().UTC())
	studioHealth = buildStudioHealth(fullRep, events, props)

	var impactedTests []string
	if len(changedFiles) > 0 && headGraph != nil {
		impacted := append([]string{}, changedFiles...)
		impacted = append(impacted, headGraph.BlastRadius(changedFiles, 2)...)
		impactedTests = graph.FindPairedTests(headGraph, headFiles, workingFiles, impacted)
	}
	var busByDom map[string]int
	if knowledge != nil {
		busByDom = knowledge.BusFactorByDomain
	}
	ir := mapgen.BuildIR(mapgen.Input{
		RepoName:       filepath.Base(repo.TopLevel),
		RepoRoot:       repo.TopLevel,
		NoAbsPaths:     *noAbsPaths,
		IDE:            *ideFlag,
		Scope:          *scopeFlag,
		MaxDomains:     *maxDomains,
		Graph:          headGraph,
		BaseGraph:      baseGraph,
		Files:          headFiles,
		Notes:          notes,
		Rules:          activeRules,
		Config:         cfg,
		Codeowners:     co,
		ChangedFiles:   changedFiles,
		ImpactedTests:  impactedTests,
		SigDeltas:      sigDeltas,
		ReworkByDomain: reworkByDom,
		BusFactorByDom: busByDom,
		HiddenCoChange: coArcs,
		Health:         studioHealth,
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

// buildStudioHealth projects FullReport + gain summary + proposals into plain serializable mapgen.StudioHealth (0 DAG violations!).
func buildStudioHealth(fullRep *analytics.FullReport, events []model.CommitRunEvent, props []model.TuningProposal) *mapgen.StudioHealth {
	sh := &mapgen.StudioHealth{}
	var gain analytics.GainSummary
	if fullRep != nil && fullRep.Gain != nil {
		gain = *fullRep.Gain
	} else {
		gain = analytics.BuildGainSummary(events)
	}
	sh.TokensSaved = gain.TokensSaved
	sh.TokensInjected = gain.TokensInjected
	sh.NetTokenDelta = gain.NetTokenDelta
	sh.HookSamples = gain.HookSamples
	sh.HookP50Ms = gain.HookP50Ms
	sh.HookP95Ms = gain.HookP95Ms
	sh.AutofixesApplied = gain.AutofixesApplied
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
				status := "Healthy"
				denom := max(rh.FiredCount, rh.OverriddenCount)
				if rh.DeadFor90Days {
					status = "Dead >90d"
				} else if denom >= 5 && rh.OverriddenCount*2 >= denom {
					status = "Noisy (>=50% override)"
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
	for _, p := range props {
		applyCmd := ""
		if p.Applicable {
			applyCmd = "loup tune --apply " + p.ID
		}
		sh.Proposals = append(sh.Proposals, mapgen.StudioProposal{
			ID:       p.ID,
			Kind:     p.Kind,
			Title:    p.Title,
			Evidence: p.Evidence.MetricsSummary,
			ApplyCmd: applyCmd,
		})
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
			da, db := graph.InferDomain(cc.FileA), graph.InferDomain(cc.FileB)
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
	var props []model.TuningProposal
	if fullRep != nil {
		props = fullRep.Proposals
	}
	var busByDom map[string]int
	if fullRep != nil && fullRep.Knowledge != nil {
		busByDom = fullRep.Knowledge.BusFactorByDomain
	}
	events, _ := loadRepoRunEvents(repo)
	ir := mapgen.BuildIR(mapgen.Input{
		RepoName:       filepath.Base(repo.TopLevel),
		RepoRoot:       repo.TopLevel,
		IDE:            "vscode",
		MaxDomains:     40,
		Graph:          g,
		Files:          files,
		Notes:          notes,
		Rules:          activeRules,
		Config:         cfg,
		Codeowners:     co,
		ReworkByDomain: reworkByDom,
		BusFactorByDom: busByDom,
		HiddenCoChange: coArcs,
		Health:         buildStudioHealth(fullRep, events, props),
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

func routeMapToViewArgs(args []string) ([]string, bool) {
	isView := false
	out := make([]string, 0, len(args)+2)
	for _, a := range args {
		switch a {
		case "--ascii":
			isView = true
			out = append(out, "--format", "ascii")
		case "--mermaid":
			isView = true
			out = append(out, "--format", "mermaid")
		case "--d2":
			isView = true
			out = append(out, "--format", "d2")
		case "--reaches", "--deps-of", "--path", "--flow":
			isView = true
			out = append(out, a)
		default:
			if strings.HasPrefix(a, "--reaches=") || strings.HasPrefix(a, "--deps-of=") || strings.HasPrefix(a, "--flow=") {
				isView = true
			}
			out = append(out, a)
		}
	}
	return out, isView
}
