package main

import (
	"cmp"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"slices"
	"strings"
	"time"

	"github.com/seaG7/Loup/internal/analytics"
	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/config"
	"github.com/seaG7/Loup/internal/design"
	"github.com/seaG7/Loup/internal/docindex"
	"github.com/seaG7/Loup/internal/docs"
	"github.com/seaG7/Loup/internal/gitrepo"
	"github.com/seaG7/Loup/internal/graph"
	"github.com/seaG7/Loup/internal/hooks"
	"github.com/seaG7/Loup/internal/model"
	"github.com/seaG7/Loup/internal/rules"
	"github.com/seaG7/Loup/internal/view"
)

func cmdDocs(ctx context.Context, args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: loup docs <update [--out <dir>]|show [map|overview|arch|data|metrics]|audit [--format text|json] [--strict]|check>")
		return model.ExitRuntimeError
	}
	sub := args[0]
	if sub == "sync" {
		sub = "update"
	}
	switch sub {
	case "update", "check", "show", "audit":
	default:
		fmt.Fprintln(os.Stderr, "usage: loup docs <update [--out <dir>]|show [map|overview|arch|data|metrics]|audit [--format text|json] [--strict]|check>")
		return model.ExitRuntimeError
	}

	// Zero-write Day-0 wedge: `loup docs audit` works even WITHOUT `loup init` or a git repo and writes 0 bytes!
	if sub == "audit" {
		return cmdDocsAudit(ctx, args[1:])
	}

	repo, cfg, err := openRepoAndConfig(ctx)
	if err != nil {
		fmt.Fprintf(os.Stderr, "loup docs: %v\n", err)
		return model.ExitRuntimeError
	}
	files, g, workingFiles := indexRepo(ctx, repo, astcore.NewParserWithRepo(repo.TopLevel))

	outMode := docs.ResolveOutputMode(repo.TopLevel, cfg)
	if sub == "show" {
		which := "map"
		if len(args) > 1 {
			which = strings.ToLower(strings.TrimSpace(args[1]))
		}
		fileName := ""
		switch which {
		case "map", "repo_map", "repo-map":
			fileName = "REPO_MAP.md"
		case "overview":
			fileName = "OVERVIEW.md"
		case "arch", "architecture":
			fileName = "ARCHITECTURE.md"
		case "data":
			fileName = "DATA.md"
		case "metrics":
			fileName = "METRICS.md"
		default:
			fmt.Fprintf(os.Stderr, "loup docs show: unknown doc %q (expected map | overview | arch | data | metrics)\n", which)
			return model.ExitRuntimeError
		}
		// Render ONLY the single requested doc from already-indexed AST graph (skips Mermaid & unused docs!)
		var co *gitrepo.Codeowners
		if fileName == "OVERVIEW.md" {
			co = gitrepo.LoadCodeowners(repo.TopLevel)
		}
		var mermaidDiagram string
		if fileName == "ARCHITECTURE.md" {
			mermaidDiagram = view.Render(g, view.Options{Format: "mermaid", MaxNodes: cfg.View.MaxNodes, MaxEdges: cfg.View.MaxEdges})
		}
		enrich := buildDocsEnrichment(ctx, repo, cfg, files, workingFiles, g, fileName == "METRICS.md")
		rendered := docs.RenderSingleDoc(fileName, repo.TopLevel, cfg, g, files, co, mermaidDiagram, enrich)
		if strings.TrimSpace(rendered) != "" {
			fmt.Print(rendered)
			return model.ExitOK
		}
		fmt.Fprintf(os.Stderr, "loup docs show: %s not available (analytics may be disabled)\n", fileName)
		return model.ExitOK
	}

	co := gitrepo.LoadCodeowners(repo.TopLevel)
	mermaidDiagram := view.Render(g, view.Options{
		Format:   "mermaid",
		MaxNodes: cfg.View.MaxNodes,
		MaxEdges: cfg.View.MaxEdges,
	})
	enrich := buildDocsEnrichment(ctx, repo, cfg, files, workingFiles, g, sub == "update")

	if sub == "check" {
		if outMode != "committed" {
			activeRules, _ := rules.LoadDir(repo.TopLevel)
			rep := docs.AuditContextFiles(repo.TopLevel, g, activeRules)
			fmt.Printf("loup docs check: PASS (%s mode — zero committed derived docs; AGENTS/CLAUDE audit: %d issue(s))\n", outMode, len(rep.Issues))
			return model.ExitOK
		}
		stale := docs.CheckFreshnessWithEnrichment(repo.TopLevel, cfg, g, files, co, mermaidDiagram, enrich)
		if len(stale) == 0 {
			fmt.Println("loup docs check: PASS (all auto-generated docs are up to date)")
			return model.ExitOK
		}
		fmt.Printf("loup docs check: %d stale auto-generated doc(s):\n", len(stale))
		for _, s := range stale {
			fmt.Printf("  - %s\n", s)
		}
		fmt.Println("Run `loup docs update` to refresh them deterministically.")
		return model.ExitBlocker
	}

	fs := flag.NewFlagSet("docs update", flag.ContinueOnError)
	outFlag := fs.String("out", "", "Write generated docs to a specific output directory (zero git churn)")
	if err := fs.Parse(args[1:]); err != nil {
		return model.ExitRuntimeError
	}

	var res *docs.UpdateResult
	if *outFlag != "" {
		res, err = docs.UpdateToDir(*outFlag, repo.TopLevel, cfg, g, files, co, mermaidDiagram, enrich)
	} else if outMode != "committed" {
		ephemDir := filepath.Join(repo.CacheDir(), "docs")
		res, err = docs.UpdateToDir(ephemDir, repo.TopLevel, cfg, g, files, co, mermaidDiagram, enrich)
	} else {
		if strings.TrimSpace(cfg.Docs.OutputMode) == "" {
			fmt.Fprintln(os.Stderr, "loup docs: existing tracked docs detected (implicit committed mode); set `output_mode = \"ephemeral\"` in [docs] of loup.toml for zero git churn.")
		}
		res, err = docs.UpdateAllWithEnrichment(repo.TopLevel, cfg, g, files, co, mermaidDiagram, enrich)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "loup docs update: %v\n", err)
		return model.ExitRuntimeError
	}
	fmt.Printf("loup docs update (%s): wrote %d file(s) (AI context: ~%d tok, %d exports, %d routes)\n",
		cmp.Or(*outFlag, outMode), len(res.FilesWritten), res.AIContextTokens, res.TotalExports, res.TotalRoutes)
	for _, f := range res.FilesWritten {
		fmt.Printf("  - %s\n", f)
	}
	return model.ExitOK
}

func buildDocsEnrichment(ctx context.Context, repo *gitrepo.Repo, cfg config.Config, files []*astcore.FileFacts, workingFiles []string, g *graph.Graph, includeMetrics bool) docs.DocsEnrichment {
	kbNotes, _ := indexDocs(ctx, repo, cfg, workingFiles)
	enrich := docs.DocsEnrichment{
		Commands: discoverRepoCommands(repo.TopLevel),
		KBNotes:  kbNotes,
	}
	activeRules, err := rules.LoadDir(repo.TopLevel)
	var customIDs []string
	if err == nil {
		for _, r := range activeRules {
			customIDs = append(customIDs, r.ID)
			enrich.ActiveRules = append(enrich.ActiveRules, fmt.Sprintf("`%s` (%s, %s)", r.ID, r.Kind, r.Severity))
		}
		slices.Sort(enrich.ActiveRules)
	}

	if !includeMetrics {
		// In `loup docs check`, skip expensive wall-clock git-history analytics (volatile hotspots are stripped in CheckFreshness!).
		return enrich
	}

	headSHA, _ := repo.HeadSHA(ctx)
	surv, _ := analytics.ComputeCodeSurvivalCachedWithGraph(ctx, repo.TopLevel, repo.CacheDir(), headSHA, 104, 50, g)
	ent, _ := analytics.ComputeStructuralEntropyCached(ctx, repo.TopLevel, repo.CacheDir(), headSHA, files, g, analytics.DefaultCoChangeOptions())

	if surv != nil && !surv.InsufficientHistory {
		for _, m := range surv.Modules {
			if m.ReworkRate >= 0.25 && len(enrich.Hotspots) < 3 {
				enrich.Hotspots = append(enrich.Hotspots, fmt.Sprintf("rework `%s`: %.0f%% rewritten within 14d", m.Domain, m.ReworkRate*100))
			}
		}
	}
	if ent != nil {
		for _, cc := range ent.HiddenCoChanges {
			if len(enrich.Hotspots) >= 5 {
				break
			}
			enrich.Hotspots = append(enrich.Hotspots, fmt.Sprintf("co-change `%s` <-> `%s` (P=%.0f%%, lift=%.1fx)", cc.FileA, cc.FileB, cc.ConditionalP*100, cc.Lift))
		}
	}

	if cfg.Analytics.Enabled {
		events, _ := loadRepoRunEvents(repo)
		runM := analytics.AggregateRuns(events, customIDs, time.Now().UTC())
		trace := analytics.LoadHookTrace(sharedRunsDir(repo), time.Time{})
		gain := analytics.BuildGainSummaryWithTrace(events, trace, 0)
		hotspots := analytics.ComputeHotspotsCachedWithGraph(ctx, repo.TopLevel, repo.CacheDir(), headSHA, files, g)
		knowledge := analytics.ComputeKnowledgeDistributionCachedWithGraph(ctx, repo.TopLevel, repo.CacheDir(), headSHA, hotspots, g)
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
		enrich.MetricsMarkdown = fullRep.RenderMarkdown()
	}
	return enrich
}

func discoverRepoCommands(repoRoot string) []string {
	var cmds []string
	if _, err := os.Stat(filepath.Join(repoRoot, "go.mod")); err == nil {
		cmds = append(cmds, "go test ./...", "go vet ./...")
	}
	if raw, err := os.ReadFile(filepath.Join(repoRoot, "package.json")); err == nil {
		var pkg struct {
			Scripts map[string]string `json:"scripts"`
		}
		if json.Unmarshal(raw, &pkg) == nil {
			for _, name := range []string{"test", "lint", "typecheck", "build"} {
				if _, ok := pkg.Scripts[name]; ok {
					cmds = append(cmds, "npm run "+name)
				}
			}
		}
	}
	if _, err := os.Stat(filepath.Join(repoRoot, "Cargo.toml")); err == nil {
		cmds = append(cmds, "cargo test", "cargo clippy")
	}
	if _, err := os.Stat(filepath.Join(repoRoot, "pyproject.toml")); err == nil {
		cmds = append(cmds, "pytest")
	}
	return cmds
}

func cmdCtx(ctx context.Context, args []string) int {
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
	refsFlag := fs.Bool("refs", false, "List 1-hop symbol-resolved callers/references for <file>#<Symbol> or <Symbol>")
	traceFlag := fs.Bool("trace", false, "Trace outgoing symbol call chain for <file>#<Symbol>")
	impactFlag := fs.Bool("impact", false, "1-shot refactor impact brief (callers, 2-hop blast radius, paired tests, rules, invariants, memory)")
	depthFlag := fs.Int("depth", 4, "Max call-chain depth for --trace (1..6)")
	offsetFlag := fs.Int("offset", 0, "Start line offset for surgical <file>#<Symbol> body pagination")
	maxLinesFlag := fs.Int("max-lines", 250, "Max lines per symbol body for <file>#<Symbol> (cap 250)")
	args = reorderFlags(args, map[string]bool{"budget": true, "base": true, "task": true, "depth": true, "offset": true, "max-lines": true})
	if err := fs.Parse(args); err != nil {
		return model.ExitRuntimeError
	}
	posArgs := fs.Args()
	budgetExplicit := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "budget" {
			budgetExplicit = true
		}
	})
	if *taskFlag != "" && !budgetExplicit {
		*budget = 800
	}
	if len(posArgs) == 0 && !*diffMode && strings.TrimSpace(*taskFlag) == "" {
		fmt.Fprintln(os.Stderr, "usage: loup ctx [--budget N] [--diff] [--task \"<intent>\"] [--refs|--trace] [target1 target2 | file#Symbol ...]")
		return model.ExitRuntimeError
	}
	repo, cfg, err := openRepoAndConfig(ctx)
	if err != nil {
		fmt.Fprintf(os.Stderr, "loup ctx: %v\n", err)
		return model.ExitRuntimeError
	}
	parser := astcore.NewParserWithRepo(repo.TopLevel)

	// Fast-path surgical reads (`file#Symbol`, `file#L10-L40`, `file:line`) BEFORE full-repo indexRepo()!
	// Parses ONLY the 1..N requested files directly via os.OpenRoot (<30ms warm vs 5.8s full-repo graph build).
	if !*impactFlag && !*refsFlag && !*traceFlag && !*diffMode && strings.TrimSpace(*taskFlag) == "" {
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
				localFiles := parseLocalFilesForSurgicalRead(repo.TopLevel, parser, relPaths)
				out, rawBytes, rawLines, outLines, sErr := renderSymbolReadBatch(repo.TopLevel, localFiles, symTargets, *offsetFlag, *maxLinesFlag, true, false)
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
		if len(posArgs) == 1 {
			if lr, ok := parseLineRangeTarget(repo.TopLevel, posArgs[0]); ok {
				localFiles := parseLocalFilesForSurgicalRead(repo.TopLevel, parser, []string{lr.RelFile})
				out, rawBytes, rawLines, outLines, rErr := renderLineRangeRead(repo.TopLevel, localFiles, lr, *maxLinesFlag)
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
			if fl, ok := parseFileLineTarget(repo.TopLevel, posArgs[0]); ok {
				localFiles := parseLocalFilesForSurgicalRead(repo.TopLevel, parser, []string{fl.RelFile})
				out, rawBytes, rawLines, outLines, fErr := renderFileLineTarget(repo.TopLevel, localFiles, fl, *maxLinesFlag)
				if fErr != nil {
					fmt.Fprintf(os.Stderr, "loup ctx: %v\n", fErr)
					return model.ExitRuntimeError
				}
				fmt.Print(out)
				if cfg.Analytics.Enabled {
					headSHA, _ := repo.HeadSHA(ctx)
					recordSymbolReadSavings(sharedRunsDir(repo), resolveTelemetryBranch(repo), headSHA, "ctx", "ctx_line", rawBytes, rawLines, out, outLines, fl.Line)
				}
				return model.ExitOK
			}
		}
	}

	files, g, workingFiles := indexRepo(ctx, repo, parser)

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
		out, iErr := renderImpactReport(repo.TopLevel, g, files, workingFiles, activeRules, memRecs, posArgs)
		if iErr != nil {
			fmt.Fprintf(os.Stderr, "loup ctx --impact: %v\n", iErr)
			return model.ExitRuntimeError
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
			recordSymbolReadSavings(sharedRunsDir(repo), resolveTelemetryBranch(repo), headSHA, "ctx", "ctx_impact", rawBytes, rawLines, out, strings.Count(out, "\n"), 0)
		}
		return model.ExitOK
	}
	if *refsFlag || *traceFlag {
		if len(posArgs) == 0 {
			fmt.Fprintln(os.Stderr, "loup ctx: --refs/--trace requires a <file>#<Symbol> or <Symbol> target")
			return model.ExitRuntimeError
		}
		st, ok := parseSymbolTarget(repo.TopLevel, posArgs[0])
		if !ok {
			st = symbolTarget{SymName: strings.TrimSpace(posArgs[0])}
		}
		var out string
		cls := "ctx_trace"
		if *refsFlag {
			cls = "ctx_refs"
			out = renderSymbolRefs(g, files, buildFilesByPathMap(files), st.RelFile, st.SymName)
		} else {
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

	notes, sections := indexDocs(ctx, repo, cfg, workingFiles)
	if g != nil {
		g.AttachDocs(sections, notes)
	}

	var diffNote string
	var extraSeeds []string
	var handoff []string
	if *diffMode {
		var diffTargets []string
		var hasChanges bool
		diffTargets, extraSeeds, diffNote, handoff, hasChanges = buildDiffContextBundle(ctx, repo, cfg, parser, files, g, *baseFlag)
		if !hasChanges {
			fmt.Println("loup ctx --diff: no changed files in working tree or HEAD~1..HEAD.")
			return model.ExitOK
		}
		posArgs = append(diffTargets, posArgs...)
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
	// Layer 1 Shift-Left Design Capsule: included ONLY when target files include a UI file or whole-word UI task token (0 tokens on backend!).
	designCapsule := maybeBuildDesignCapsuleForContext(ctx, repo, cfg, workingFiles, posArgs, *taskFlag)
	out, ctxStats := docs.ContextSliceMultiWithStats(repo.TopLevel, g, files, workingFiles, docs.ContextOptions{
		BudgetTokens:  *budget,
		Targets:       posArgs,
		Seeds:         extraSeeds,
		DiffNote:      diffNote,
		BranchHandoff: handoff,
		NoInlineKB:    *noInlineKB,
		Explain:       *explainFlag,
		DesignCapsule: designCapsule,
		KBDirs:        cfg.Docs.KBDirs,
		Notes:         notes,
		Sections:      sections,
		DocsPreloaded: true,
		ActiveRules:   activeRules,
		MemoryRecords: memRecs,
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
		recordContextStatsSavings(sharedRunsDir(repo), resolveTelemetryBranch(repo), headSHA, "ctx", ctxClass, ctxStats, out)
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
	explicitBase string,
) (diffTargets, extraSeeds []string, diffNote string, handoff []string, hasChanges bool) {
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
		return nil, nil, "", nil, false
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
	if len(changes) > 0 {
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

	// Batched BEFORE -> AFTER exported signature deltas on up to 20 modified non-test code files.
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
			if len(mods) >= 20 {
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
			var deltaPaths []string
			sigLines := 0
			for _, m := range mods {
				if sigLines >= 5 {
					break
				}
				baseRaw := blobs[m.spec]
				if len(baseRaw) == 0 {
					continue
				}
				bf, _ := parser.ParseFile(m.oldPath, baseRaw)
				deltas := diffExportedSignatures(bf, filesByPath[m.path])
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
	return diffTargets, extraSeeds, diffNote, handoff, true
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

var uiTaskWordRe = model.NewLazyRegexp(`(?i)\b(?:ui|css|tailwind|component|button|modal|frontend|badge|card|theme|design|navbar|sidebar|dialog|drawer)\b|page\.tsx|layout\.tsx`)

// maybeBuildDesignCapsuleForContext returns a <=220-tok Design System Capsule strictly when
// targets contain a UI file or task mentions a whole-word UI term (never matching "build"/"suite"/"require"!).
func maybeBuildDesignCapsuleForContext(ctx context.Context, repo *gitrepo.Repo, cfg config.Config, workingFiles, targets []string, task string) string {
	if repo == nil {
		return ""
	}
	hasUI := false
	for _, t := range targets {
		if design.IsUIFile(t) {
			hasUI = true
			break
		}
	}
	if !hasUI && strings.TrimSpace(task) != "" && uiTaskWordRe.MatchString(task) {
		hasUI = true
	}
	if !hasUI {
		return ""
	}
	dp := hooks.LoadHeadDesignProfile(ctx, repo, cfg, workingFiles)
	return design.FormatCapsule(dp)
}

func isBulkSkippedPath(rel string) bool {
	l := strings.ToLower(filepath.Base(rel))
	switch l {
	case "go.sum", "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "cargo.lock", "poetry.lock", "uv.lock":
		return true
	}
	return strings.HasSuffix(l, ".pb.go") || strings.HasSuffix(l, ".gen.go") || strings.HasSuffix(l, ".min.js")
}

func parseLocalFilesForSurgicalRead(repoRoot string, parser astcore.Parser, relPaths []string) []*astcore.FileFacts {
	if repoRoot == "" || parser == nil || len(relPaths) == 0 {
		return nil
	}
	root, err := os.OpenRoot(repoRoot)
	if err != nil {
		return nil
	}
	defer root.Close()
	seen := make(map[string]bool, len(relPaths))
	out := make([]*astcore.FileFacts, 0, len(relPaths))
	for _, rel := range relPaths {
		norm := filepath.ToSlash(strings.TrimPrefix(filepath.Clean(rel), "./"))
		if norm == "" || seen[norm] {
			continue
		}
		seen[norm] = true
		if _, ok := parser.Supports(norm); !ok {
			continue
		}
		raw, rErr := root.ReadFile(filepath.FromSlash(norm))
		if rErr != nil || len(raw) == 0 || len(raw) > 4*1024*1024 {
			continue
		}
		if ff, pErr := parser.ParseFile(norm, gitrepo.NormalizeLF(raw)); pErr == nil && ff != nil {
			out = append(out, ff)
		}
	}
	return out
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
	repoRoot string,
	g *graph.Graph,
	files []*astcore.FileFacts,
	workingFiles []string,
	activeRules []model.RuleSpec,
	memRecords []model.MemoryRecord,
	paths []string,
) (string, error) {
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
	if len(paired) > 0 {
		shown := paired[:min(8, len(paired))]
		extra := ""
		if len(paired) > len(shown) {
			extra = fmt.Sprintf(" (+%d more)", len(paired)-len(shown))
		}
		fmt.Fprintf(&b, "Paired Tests: %s%s\n", strings.Join(shown, ", "), extra)
	}
	if len(cmds) > 0 {
		fmt.Fprintf(&b, "Run Commands: %s\n", strings.Join(cmds, " ; "))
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
	for _, m := range docindex.SortMemoriesBySpecificity(memRecords) {
		if docindex.MemoryScopeSpecificity(m.Scope) == 0 {
			continue // Hide global `*` memories from targeted --impact reports!
		}
		for _, rp := range rels {
			if docindex.MemoryScopeMatchesPath(rp, m.Scope) {
				fmt.Fprintf(&b, "Memory [%s:%s]: %s\n", m.Kind, m.Scope, m.Text)
				break
			}
		}
	}
	return b.String(), nil
}
