package main

import (
	"cmp"
	"context"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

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
	"github.com/seaG7/Loup/internal/setup"
	"github.com/seaG7/Loup/internal/tune"
	"github.com/seaG7/Loup/internal/verify"
	"github.com/seaG7/Loup/internal/view"
)

func cmdStats(ctx context.Context, args []string) int {
	if len(args) > 0 && args[0] == "merge" {
		if len(args) < 2 {
			fmt.Fprintln(os.Stderr, "usage: loup stats merge <runs1.jsonl> [runs2.jsonl ...]")
			return model.ExitRuntimeError
		}
		repo, _, err := openRepoAndConfig(ctx)
		if err != nil {
			fmt.Fprintf(os.Stderr, "loup stats merge: %v\n", err)
			return model.ExitRuntimeError
		}
		added, err := analytics.MergeRunFiles(sharedRunsDir(repo), args[1:])
		if err != nil {
			fmt.Fprintf(os.Stderr, "loup stats merge: %v\n", err)
			return model.ExitRuntimeError
		}
		fmt.Printf("loup stats merge: imported %d new event(s) into %s\n", added, filepath.Join(sharedRunsDir(repo), analytics.RunsFileName))
		return model.ExitOK
	}

	fs := flag.NewFlagSet("stats", flag.ContinueOnError)
	days := fs.Int("days", 104, "Git history lookback window in days")
	gainOnly := fs.Bool("gain", false, "Show per-command-class token savings from loup wrap/digest")
	openHTML := fs.Bool("open", false, "Generate and open standalone SVG HTML dashboard")
	record := fs.Bool("record", false, "Append a repository snapshot CommitRunEvent to local runs.jsonl")
	exportOut := fs.String("export", "", "Export local runs.jsonl artifact to path (or auto when analytics.storage = \"artifact\")")
	format := fs.String("format", "text", "Output format: text | json | markdown")
	if err := fs.Parse(args); err != nil {
		return model.ExitRuntimeError
	}
	if err := validateFormat(*format, "text", "json", "markdown"); err != nil {
		fmt.Fprintf(os.Stderr, "loup stats: %v\n", err)
		return model.ExitRuntimeError
	}

	repo, cfg, err := openRepoAndConfig(ctx)
	if err != nil {
		fmt.Fprintf(os.Stderr, "loup stats: %v\n", err)
		return model.ExitRuntimeError
	}
	if *gainOnly {
		events, lErr := loadRepoRunEvents(repo)
		if lErr != nil {
			fmt.Fprintf(os.Stderr, "loup stats --gain: %v\n", lErr)
			return model.ExitRuntimeError
		}
		switch *format {
		case "json":
			if err := writeJSON(analytics.BuildGainSummary(events)); err != nil {
				fmt.Fprintf(os.Stderr, "loup stats --gain: %v\n", err)
				return model.ExitRuntimeError
			}
		case "markdown":
			fmt.Print(analytics.FormatGainMarkdown(events))
		default:
			fmt.Print(analytics.FormatGainCLI(events))
		}
		return model.ExitOK
	}
	fullRep, files, g, workingFiles := buildFullAnalyticsReport(ctx, repo, *days)

	if *record && cfg.Analytics.Enabled {
		headSHA, _ := repo.HeadSHA(ctx)
		cloneRatio := 0.0
		if fullRep.Entropy != nil {
			cloneRatio = fullRep.Entropy.ASTCloneRatio
		}
		if wErr := analytics.AppendRunEvent(sharedRunsDir(repo), model.CommitRunEvent{
			SchemaVersion: 1,
			Timestamp:     time.Now().UTC(),
			Branch:        repo.CurrentBranch(ctx),
			CommitSHA:     headSHA,
			Passed:        true,
			Source:        "snapshot", // Never inflates FirstGreenRate or resets fail streaks!
			ASTCloneRatio: cloneRatio,
		}); wErr != nil {
			fmt.Fprintf(os.Stderr, "loup stats --record: %v\n", wErr)
		}
	}

	if *exportOut != "" || (cfg.Analytics.Storage == "artifact" && *record) {
		dst := strings.TrimSpace(*exportOut)
		if dst == "" {
			dst = filepath.Join(repo.TopLevel, ".loup", "analytics-artifact.jsonl")
		}
		if srcRaw, rErr := os.ReadFile(filepath.Join(sharedRunsDir(repo), analytics.RunsFileName)); rErr == nil {
			if mErr := os.MkdirAll(filepath.Dir(dst), 0o755); mErr == nil {
				if wErr := os.WriteFile(dst, srcRaw, 0o644); wErr != nil {
					fmt.Fprintf(os.Stderr, "loup stats export: %v\n", wErr)
				} else {
					fmt.Fprintf(os.Stderr, "loup stats: exported analytics artifact -> %s\n", dst)
				}
			}
		}
	}

	if *openHTML {
		p, err := writeStudioMapFromAnalytics(ctx, repo, cfg, files, g, workingFiles, fullRep)
		if err != nil {
			fmt.Fprintf(os.Stderr, "loup stats --open: %v\n", err)
			return model.ExitRuntimeError
		}
		fmt.Printf("loup stats: wrote unified Studio -> %s#metrics\n", p)
		openBrowserWithHash(p, "metrics")
		return model.ExitOK
	}

	switch *format {
	case "json":
		if err := writeJSON(fullRep); err != nil {
			return model.ExitRuntimeError
		}
	case "markdown":
		fmt.Print(fullRep.RenderMarkdown())
	default:
		fmt.Print(fullRep.FormatCLI())
	}
	return model.ExitOK
}

func cmdTune(ctx context.Context, args []string) int {
	if len(args) > 0 && args[0] == "rule" {
		return cmdTuneRule(ctx, args[1:])
	}

	fs := flag.NewFlagSet("tune", flag.ContinueOnError)
	_ = fs.Bool("proposals", false, "List active deterministic tuning proposals (default)")
	applyID := fs.String("apply", "", "Apply proposal ID into .loup/rules/tuned.toml")
	dryRun := fs.Bool("dry-run", false, "Preview --apply diff/TOML without writing")
	forceApply := fs.Bool("force", false, "Override auto-backtest safety gate (>20% historical hit rate) when using --apply")
	dismissID := fs.String("dismiss", "", "Dismiss proposal ID into .loup/tuning-state.toml")
	reason := fs.String("reason", "declined by maintainer", "Reason when using --dismiss")
	format := fs.String("format", "text", "Output format: text | json")
	if err := fs.Parse(args); err != nil {
		return model.ExitRuntimeError
	}
	if err := validateFormat(*format, "text", "json"); err != nil {
		fmt.Fprintf(os.Stderr, "loup tune: %v\n", err)
		return model.ExitRuntimeError
	}

	repo, _, err := openRepoAndConfig(ctx)
	if err != nil {
		fmt.Fprintf(os.Stderr, "loup tune: %v\n", err)
		return model.ExitRuntimeError
	}
	if _, stateErr := tune.LoadState(repo.TopLevel); stateErr != nil {
		fmt.Fprintf(os.Stderr, "loup tune: %v\n", stateErr)
		return model.ExitRuntimeError
	}

	if *dismissID != "" {
		if err := tune.Dismiss(repo.TopLevel, *dismissID, *reason, 90); err != nil {
			fmt.Fprintf(os.Stderr, "loup tune --dismiss: %v\n", err)
			return model.ExitRuntimeError
		}
		fmt.Printf("loup tune: dismissed %q for 90 days in %s\n", *dismissID, tune.TuningStateFile)
		return model.ExitOK
	}

	fullRep, _, g, _ := buildFullAnalyticsReport(ctx, repo, 104)
	if *applyID != "" {
		for _, p := range fullRep.Proposals {
			if p.ID == *applyID {
				if *dryRun {
					preview, pErr := tune.PreviewApplyProposal(p)
					if pErr != nil {
						fmt.Fprintf(os.Stderr, "loup tune --apply --dry-run: %v\n", pErr)
						return model.ExitRuntimeError
					}
					fmt.Print(preview)
					return model.ExitOK
				}
				// Auto-backtest gate (C3): replay proposed rule over last 30 commits; refuse if >20% hit rate unless --force!
				if p.RulePatch != nil && !*forceApply {
					if bt, bErr := tune.BacktestRules(ctx, repo, g, []model.RuleSpec{*p.RulePatch}, 30); bErr == nil && len(bt) > 0 && bt[0].CommitsChecked >= 5 {
						hitRate := float64(bt[0].Hits) / float64(bt[0].CommitsChecked)
						if hitRate > 0.20 {
							fmt.Fprintf(os.Stderr, "loup tune --apply: refused %q — backtest hit %.0f%% (%d/%d commits > 20%% noise threshold). Re-run with --force to override.\n",
								p.ID, hitRate*100, bt[0].Hits, bt[0].CommitsChecked)
							return model.ExitBlocker
						}
					}
				}
				target, err := tune.ApplyProposal(repo.TopLevel, p)
				if err != nil {
					fmt.Fprintf(os.Stderr, "loup tune --apply: %v\n", err)
					return model.ExitRuntimeError
				}
				fmt.Printf("loup tune: applied %q to %s\n", p.ID, target)
				return model.ExitOK
			}
		}
		fmt.Fprintf(os.Stderr, "loup tune --apply: proposal %q not found\n", *applyID)
		return model.ExitRuntimeError
	}

	if *format == "json" {
		if err := writeJSON(fullRep.Proposals); err != nil {
			return model.ExitRuntimeError
		}
		return model.ExitOK
	}
	if len(fullRep.Proposals) == 0 {
		fmt.Println("loup tune: 0 active proposals (rules and codebase look clean)")
		return model.ExitOK
	}
	fmt.Printf("=== LOUP ZERO-RULE TUNING PROPOSALS (%d) ===\n", len(fullRep.Proposals))
	for _, p := range fullRep.Proposals {
		fmt.Printf("  [%s] %s — %s\n    evidence: %s\n    action:   %s\n", p.Kind, p.ID, p.Title, p.Evidence.MetricsSummary, p.HumanAction)
	}
	return model.ExitOK
}

func buildFullAnalyticsReport(ctx context.Context, repo *gitrepo.Repo, days int) (*analytics.FullReport, []*astcore.FileFacts, *graph.Graph, []string) {
	files, g, workingFiles := indexRepo(ctx, repo, astcore.NewParserWithRepo(repo.TopLevel))
	activeRules, rErr := rules.LoadDir(repo.TopLevel)
	if rErr != nil {
		fmt.Fprintf(os.Stderr, "loup analytics: warning: load rules: %v\n", rErr)
	}
	customIDs := make([]string, 0, len(activeRules))
	for _, r := range activeRules {
		customIDs = append(customIDs, r.ID)
	}

	headSHA, _ := repo.HeadSHA(ctx)
	surv, sErr := analytics.ComputeCodeSurvivalCached(ctx, repo.TopLevel, repo.CacheDir(), headSHA, days, 50)
	if sErr != nil {
		fmt.Fprintf(os.Stderr, "loup analytics: warning: code survival: %v\n", sErr)
	}
	ent, eErr := analytics.ComputeStructuralEntropyCached(ctx, repo.TopLevel, repo.CacheDir(), headSHA, files, g, analytics.DefaultCoChangeOptions())
	if eErr != nil {
		fmt.Fprintf(os.Stderr, "loup analytics: warning: structural entropy: %v\n", eErr)
	}
	events, lErr := loadRepoRunEvents(repo)
	if lErr != nil {
		fmt.Fprintf(os.Stderr, "loup analytics: warning: load runs.jsonl: %v\n", lErr)
	}
	runM := analytics.AggregateRuns(events, customIDs, time.Now().UTC())
	hotspots := analytics.ComputeHotspotsCached(ctx, repo.TopLevel, repo.CacheDir(), headSHA, files)
	knowledge := analytics.ComputeKnowledgeDistributionCached(ctx, repo.TopLevel, repo.CacheDir(), headSHA, hotspots)

	rep := &analytics.FullReport{
		RepoName:  filepath.Base(repo.TopLevel),
		Survival:  surv,
		Entropy:   ent,
		Hotspots:  hotspots,
		Knowledge: knowledge,
		Runs:      runM,
	}
	rep.Proposals = tune.GenerateProposalsWithGraph(repo.TopLevel, rep, activeRules, g, workingFiles, time.Now().UTC())
	return rep, files, g, workingFiles
}

func cmdDoctor(ctx context.Context, args []string) int {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	format := fs.String("format", "text", "Output format: text | json")
	if err := fs.Parse(args); err != nil {
		return model.ExitRuntimeError
	}
	if err := validateFormat(*format, "text", "json"); err != nil {
		fmt.Fprintf(os.Stderr, "loup doctor: %v\n", err)
		return model.ExitRuntimeError
	}

	repo, cfg, err := openRepoAndConfig(ctx)
	if err != nil {
		fmt.Fprintf(os.Stderr, "loup doctor: %v\n", err)
		return model.ExitRuntimeError
	}
	files, g, _ := indexRepo(ctx, repo, astcore.NewParserWithRepo(repo.TopLevel))
	items := setup.RunDoctor(repo.TopLevel, cfg, files)
	// Warn when working-tree loup.toml diverges from committed HEAD:loup.toml (hooks & CI trust HEAD/BaseRef!).
	if headRaw, hErr := repo.ShowFile(ctx, "HEAD", config.DefaultFileName); hErr == nil && len(headRaw) > 0 {
		if diskRaw, dErr := os.ReadFile(filepath.Join(repo.TopLevel, config.DefaultFileName)); dErr == nil {
			if string(gitrepo.NormalizeLF(headRaw)) != string(gitrepo.NormalizeLF(diskRaw)) {
				items = append(items, setup.DoctorItem{
					Status:  "RISK",
					Check:   "config_drift",
					Message: "Working-tree loup.toml diverges from HEAD:loup.toml — commit loup.toml so hooks/CI enforce your updated policy",
				})
			}
		}
	}
	activeRules, _ := rules.LoadDir(repo.TopLevel)
	auditRep := docs.AuditContextFiles(repo.TopLevel, g, activeRules)
	if auditRep.Passed {
		items = append(items, setup.DoctorItem{
			Status:  "PASS",
			Check:   "context_audit",
			Message: fmt.Sprintf("Root AI context files clean (~%d tokens across %d file(s))", auditRep.TotalTokens, len(auditRep.Files)),
		})
	} else {
		firstMsg := ""
		if len(auditRep.Issues) > 0 {
			firstMsg = ": " + auditRep.Issues[0].Message
		}
		items = append(items, setup.DoctorItem{
			Status:  "RISK",
			Check:   "context_audit",
			Message: fmt.Sprintf("%d context hygiene issue(s) found (~%d tokens; run `loup docs audit` for details)%s", len(auditRep.Issues), auditRep.TotalTokens, firstMsg),
		})
	}
	if red := docindex.FindRedundantProse(repo.TopLevel, activeRules); len(red) > 0 {
		items = append(items, setup.DoctorItem{
			Status:  "RISK",
			Check:   "redundant_prose",
			Message: fmt.Sprintf("%d AI instruction section(s) duplicate active linters/rules (e.g. %s:%d — duplicates %s)", len(red), red[0].DocFile, red[0].StartLine, red[0].Source),
		})
	}
	if lErr := config.ValidateLocalOverrides(repo.CacheDir()); lErr != nil {
		items = append(items, setup.DoctorItem{
			Status:  "RISK",
			Check:   "local_toml",
			Message: lErr.Error(),
		})
	}

	if *format == "json" {
		if err := writeJSON(items); err != nil {
			return model.ExitRuntimeError
		}
		return model.ExitOK
	}
	fmt.Println("=== LOUP HARNESS DOCTOR (read-only) ===")
	for _, it := range items {
		fmt.Printf("  [%-4s] %-16s %s\n", it.Status, it.Check, it.Message)
	}
	return model.ExitOK
}

func cmdInit(ctx context.Context, args []string) int {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	dryRun := fs.Bool("dry-run", false, "Preview changes without writing")
	localOnly := fs.Bool("local", false, "Zero-footprint local init (default when no team flags passed; 0 tracked files)")
	teamMode := fs.Bool("team", false, "Team repo setup (writes tracked loup.toml, CI workflow, optional Skill & MCP)")
	ciType := fs.String("ci", "auto", "CI template: auto | github | gitlab | none")
	hooksMode := fs.String("hooks", "auto", "Install native AI hooks: auto | all | none")
	fullHooks := fs.Bool("full-hooks", false, "Install full 6-event hook profile instead of minimal fast profile (PreToolUse+Stop)")
	installSkill := fs.Bool("skill", false, "Install concise (<220 tok) conditional Agent Skill (auto-enabled when .claude/.cursor detected)")
	installMCP := fs.Bool("mcp", false, "Merge read-only 6-tool `loup mcp` server into .mcp.json")
	withDocs := fs.Bool("with-docs", false, "Opt-in: generate human-facing living docs (`loup docs update`)")
	writeAgents := fs.Bool("write-agents", false, "Opt-in: create AGENTS.md pointer file if absent (default: only patch existing AGENTS.md/CLAUDE.md)")
	noDocs := fs.Bool("no-docs", false, "Deprecated no-op alias (init skips auto-generated docs by default)")
	uninstall := fs.Bool("uninstall", false, "Remove Loup CI/setup artifacts")
	purge := fs.Bool("purge", false, "With --uninstall, also remove loup.toml, .loup/, docs/loup/, and local runs")
	if err := fs.Parse(args); err != nil {
		return model.ExitRuntimeError
	}
	skillExplicit := false
	ciExplicit := false
	localExplicit := false
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "skill":
			skillExplicit = true
		case "ci":
			ciExplicit = true
		case "local":
			localExplicit = true
		}
	})
	// Reject contradictory --local + team-only flags instead of silently ignoring them!
	if localExplicit && (*teamMode || ciExplicit || skillExplicit || *installMCP) {
		fmt.Fprintln(os.Stderr, "loup init: cannot combine --local with --team, --ci, --skill, or --mcp (use --team for tracked repo setup)")
		return model.ExitRuntimeError
	}
	// Bare `loup init` defaults to zero-footprint local mode unless team-scoped flags (`--team`, `--ci`, `--skill`, `--mcp`) are given!
	if !localExplicit && !*teamMode && !ciExplicit && !skillExplicit && !*installMCP && !*uninstall {
		*localOnly = true
	}

	// Open git repo directly (WITHOUT parsing loup.toml) so `--uninstall` still works if loup.toml is malformed!
	cwd, err := os.Getwd()
	if err != nil {
		fmt.Fprintf(os.Stderr, "loup init: %v\n", err)
		return model.ExitRuntimeError
	}
	repo, err := gitrepo.Open(ctx, cwd)
	if err != nil {
		fmt.Fprintf(os.Stderr, "loup init: %v\n", err)
		return model.ExitRuntimeError
	}
	if *uninstall {
		removed, err := setup.Uninstall(repo.TopLevel, repo.CacheDir(), *purge)
		if err != nil {
			fmt.Fprintf(os.Stderr, "loup init --uninstall: %v\n", err)
			return model.ExitRuntimeError
		}
		if hRes, hErr := hooks.Uninstall(repo.TopLevel, "all"); hErr == nil && hRes != nil {
			removed = append(removed, hRes.Files...)
		}
		if hRes, hErr := hooks.UninstallWithScope(repo.TopLevel, "all", "local"); hErr == nil && hRes != nil {
			removed = append(removed, hRes.Files...)
		}
		removed = append(removed, setup.UninstallSkillAndMCP(repo.TopLevel)...)
		fmt.Printf("loup uninstall: removed %d item(s)\n", len(removed))
		for _, r := range removed {
			fmt.Printf("  - %s\n", r)
		}
		return model.ExitOK
	}

	// Validate --hooks upfront BEFORE mutating any repository files!
	hMode := strings.ToLower(strings.TrimSpace(*hooksMode))
	switch hMode {
	case "auto", "", "all", "none":
	default:
		fmt.Fprintf(os.Stderr, "loup init: unknown --hooks mode %q (expected auto | all | none)\n", *hooksMode)
		return model.ExitRuntimeError
	}

	// Single indexRepo pass shared across profile detection, Day-0 docs generation, and readiness summary!
	cfg := config.Default()
	if loaded, cErr := config.Load(repo.TopLevel); cErr == nil {
		cfg = loaded
	}
	files, g, workingFiles := indexRepo(ctx, repo, astcore.NewParserWithRepo(repo.TopLevel))
	profile := verify.DetectProfile(repo.TopLevel, files, cfg)
	outMode := docs.ResolveOutputMode(repo.TopLevel, cfg)
	hookProf := cmp.Or(strings.ToLower(strings.TrimSpace(cfg.Hooks.Profile)), "minimal")
	if *fullHooks {
		hookProf = "full"
	}

	if *localOnly {
		localFiles, lErr := setup.InitLocalWithProfile(repo.CacheDir(), hookProf, *dryRun)
		if lErr != nil {
			fmt.Fprintf(os.Stderr, "loup init --local: %v\n", lErr)
			return model.ExitRuntimeError
		}
		var installed []string
		var skipped []hooks.SkippedHook
		installed = append(installed, localFiles...)
		if hMode != "none" {
			var agents []string
			if hMode == "all" {
				agents = []string{"claude", "codex", "cursor", "opencode"}
			} else {
				agents = setup.DetectAgentDirs(repo.TopLevel)
				if len(agents) == 0 {
					agents = setup.DetectGlobalAgents()
				}
				if len(agents) == 0 {
					agents = []string{"claude"}
				}
			}
			for _, ag := range agents {
				if res, hErr := hooks.InstallWithProfile(repo.TopLevel, ag, "local", hookProf, *dryRun); hErr == nil && res != nil {
					installed = append(installed, res.Files...)
					skipped = append(skipped, res.Skipped...)
				}
			}
		}
		if !*dryRun && *withDocs && !*noDocs {
			co := gitrepo.LoadCodeowners(repo.TopLevel)
			mermaidDiagram := view.Render(g, view.Options{Format: "mermaid", MaxNodes: cfg.View.MaxNodes, MaxEdges: cfg.View.MaxEdges})
			enrich := buildDocsEnrichment(ctx, repo, cfg, files, workingFiles, g, false)
			_, _ = docs.UpdateToDir(filepath.Join(repo.CacheDir(), "docs"), repo.TopLevel, cfg, g, files, co, mermaidDiagram, enrich)
			installed = append(installed, filepath.Join(repo.CacheDir(), "docs"))
		}
		if !*dryRun {
			_ = setup.WriteCacheManifest(repo.CacheDir(), "local", installed)
		}
		mode := "applied"
		if *dryRun {
			mode = "dry-run"
		}
		fmt.Printf("loup init --local (%s, hooks=%s) — zero tracked files touched (%d local item(s))\n", mode, hookProf, len(installed))
		for _, f := range installed {
			fmt.Printf("  - %s\n", f)
		}
		for _, sk := range skipped {
			fmt.Printf("  ! skipped %s (%s): %s -> run `%s`\n", sk.Agent, sk.Path, sk.Reason, sk.SuggestedCmd)
		}
		printDay1Diagnostic(repo.TopLevel, cfg, files, g)
		return model.ExitOK
	}

	detectedAgents := setup.DetectAgentDirs(repo.TopLevel)
	if len(detectedAgents) == 0 {
		detectedAgents = setup.DetectGlobalAgents()
	}
	wantSkill := *installSkill
	if !skillExplicit {
		for _, ag := range detectedAgents {
			if ag == "claude" || ag == "cursor" {
				wantSkill = true
				break
			}
		}
	}

	// Skip .gitattributes churn whenever docs are ephemeral (default) or prototype!
	initOpts := setup.InitOptions{
		CI:                *ciType,
		DryRun:            *dryRun,
		SkipGitattributes: outMode != "committed" || profile == verify.ProfilePrototype,
		HookProfile:       hookProf,
		WriteAgents:       *writeAgents,
	}
	if profile == verify.ProfilePrototype {
		initOpts.StartupTokenBudget = 400
	}

	plan, err := setup.PlanAndApplyInit(repo.TopLevel, initOpts)
	if err != nil {
		fmt.Fprintf(os.Stderr, "loup init: %v\n", err)
		return model.ExitRuntimeError
	}
	if !*dryRun {
		invalidateRepoSnapshot()
	}
	mode := "applied"
	if *dryRun {
		mode = "dry-run"
	}
	fmt.Printf("loup init (%s) — detected stack: %s\n", mode, cmp.Or(strings.Join(plan.DetectedStack, ", "), "generic"))
	for _, f := range plan.Files {
		fmt.Printf("  - %s\n", f)
	}

	if *dryRun {
		switch hMode {
		case "all":
			if res, hErr := hooks.InstallWithProfile(repo.TopLevel, "all", "repo", hookProf, true); hErr == nil {
				for _, f := range res.Files {
					fmt.Printf("  - %s (hook:%s)\n", f, hookProf)
				}
			}
		case "auto", "":
			for _, ag := range detectedAgents {
				if res, hErr := hooks.InstallWithProfile(repo.TopLevel, ag, "repo", hookProf, true); hErr == nil {
					for _, f := range res.Files {
						fmt.Printf("  - %s (hook:%s)\n", f, hookProf)
					}
				}
			}
		}
		if *installMCP {
			if mcpFiles, mErr := setup.InstallMCPConfigs(repo.TopLevel, true); mErr == nil {
				for _, mf := range mcpFiles {
					fmt.Printf("  - %s (loup mcp server)\n", mf)
				}
			}
		}
		if wantSkill {
			var sFiles []string
			var sErr error
			if skillExplicit {
				sFiles, sErr = setup.InstallSkill(repo.TopLevel, true)
			} else {
				sFiles, sErr = setup.InstallSkillAuto(repo.TopLevel, true)
			}
			if sErr == nil {
				for _, f := range sFiles {
					fmt.Printf("  - %s (skill)\n", f)
				}
			}
		}
		return model.ExitOK
	}

	// Wire native hooks BEFORE InstallSkillAuto so `.claude/` / `.cursor/` exist on fresh repos!
	var installedHooks []string
	switch hMode {
	case "all":
		res, hErr := hooks.InstallWithProfile(repo.TopLevel, "all", "repo", hookProf, false)
		if hErr != nil {
			fmt.Fprintf(os.Stderr, "loup init: warning: failed to install hooks: %v\n", hErr)
		} else if len(res.Files) > 0 {
			installedHooks = append(installedHooks, res.Files...)
			fmt.Printf("loup init: installed native hooks (%s; profile=%s)\n", strings.Join(res.Files, ", "), hookProf)
		}
	case "auto", "":
		if len(detectedAgents) > 0 {
			for _, ag := range detectedAgents {
				res, hErr := hooks.InstallWithProfile(repo.TopLevel, ag, "repo", hookProf, false)
				if hErr != nil {
					fmt.Fprintf(os.Stderr, "loup init: warning: failed to install %s hook: %v\n", ag, hErr)
					continue
				}
				installedHooks = append(installedHooks, res.Files...)
			}
			if len(installedHooks) > 0 {
				fmt.Printf("loup init: auto-installed native hooks (%s; profile=%s)\n", strings.Join(installedHooks, ", "), hookProf)
			}
		}
	}

	// Wire MCP BEFORE skill so claudeSkillMD() adapts automatically to CLI-first vs MCP-first!
	if *installMCP {
		if mcpFiles, mErr := setup.InstallMCPConfigs(repo.TopLevel, false); mErr != nil {
			fmt.Fprintf(os.Stderr, "loup init: warning: install mcp config: %v\n", mErr)
		} else if len(mcpFiles) > 0 {
			fmt.Printf("loup init: wired read-only MCP server in %s\n", strings.Join(mcpFiles, ", "))
		}
	}
	if wantSkill {
		var sFiles []string
		var sErr error
		if skillExplicit {
			sFiles, sErr = setup.InstallSkill(repo.TopLevel, false)
		} else {
			sFiles, sErr = setup.InstallSkillAuto(repo.TopLevel, false)
		}
		if sErr != nil {
			fmt.Fprintf(os.Stderr, "loup init: warning: install skill: %v\n", sErr)
		} else if len(sFiles) > 0 {
			fmt.Printf("loup init: installed agent skill (%s)\n", strings.Join(sFiles, ", "))
		}
	}

	// Human-facing docs are strictly opt-in (--with-docs) so init never adds AI doc bloat!
	if *withDocs && !*noDocs {
		if reloaded, cErr := config.Load(repo.TopLevel); cErr == nil {
			cfg = reloaded
		}
		co := gitrepo.LoadCodeowners(repo.TopLevel)
		mermaidDiagram := view.Render(g, view.Options{Format: "mermaid", MaxNodes: cfg.View.MaxNodes, MaxEdges: cfg.View.MaxEdges})
		enrich := buildDocsEnrichment(ctx, repo, cfg, files, workingFiles, g, false)
		var wErr error
		if outMode != "committed" {
			_, wErr = docs.UpdateToDir(filepath.Join(repo.CacheDir(), "docs"), repo.TopLevel, cfg, g, files, co, mermaidDiagram, enrich)
		} else {
			_, wErr = docs.UpdateAllWithEnrichment(repo.TopLevel, cfg, g, files, co, mermaidDiagram, enrich)
		}
		if wErr != nil {
			fmt.Fprintf(os.Stderr, "loup init: warning: initial docs update failed: %v\n", wErr)
		}
	}

	// Concise 4-line Day-0 readiness summary
	totalExports := 0
	for _, f := range files {
		if f == nil {
			continue
		}
		for _, s := range f.Symbols {
			if s.Exported {
				totalExports++
			}
		}
	}
	hooksLabel := "none (run `loup hook install --agent all`)"
	if len(installedHooks) > 0 {
		hooksLabel = fmt.Sprintf("%d file(s)", len(installedHooks))
	}
	fmt.Printf("\nReady: profile=%s | %d files, %d exports | docs=%s | hooks=%s\n",
		profile, len(files), totalExports, outMode, hooksLabel)
	printDay1Diagnostic(repo.TopLevel, cfg, files, g)
	fmt.Println("Try:   loup ctx --task \"<goal>\"   (pre-flight rules, invariants & contracts)")
	fmt.Println("       loup check                 (fast integrity gate before finishing)")
	fmt.Println("       loup map --open            (interactive architecture & metrics studio)")
	return model.ExitOK
}

// printDay1Diagnostic prints an immediate, factual 1-2 line structural "Aha!" snapshot on Day 1
// (oversized files, top high-fan-in hubs, and doctor gaps) without spawning git log.
func printDay1Diagnostic(repoRoot string, cfg config.Config, files []*astcore.FileFacts, g *graph.Graph) {
	oversized := 0
	for _, f := range files {
		if f != nil && f.LineCount > 800 && !astcore.IsTestFile(f.Path) {
			oversized++
		}
	}
	var hubs []string
	if g != nil {
		domains, edges := g.DomainEdges()
		inDeg := make(map[string]int, len(domains))
		for pair := range edges {
			inDeg[pair[1]]++
		}
		for _, d := range domains {
			if inDeg[d] >= 4 {
				hubs = append(hubs, fmt.Sprintf("%s(fan-in=%d)", d, inDeg[d]))
			}
		}
	}
	risks := 0
	for _, it := range setup.RunDoctor(repoRoot, cfg, files) {
		if it.Status == "RISK" || it.Status == "GAP" {
			risks++
		}
	}
	hubStr := "none"
	if len(hubs) > 0 {
		hubStr = strings.Join(hubs[:min(3, len(hubs))], ", ")
	}
	fmt.Printf("Day-1 Scan: %d prod/test files | oversized(>800 LOC)=%d | top hubs: %s | doctor findings=%d\n",
		len(files), oversized, hubStr, risks)
	if linters := detectInstalledLinters(repoRoot); len(linters) > 0 {
		fmt.Printf("Detected Linters: %s — add [[adapters]] to loup.toml or run `loup check --ingest <report>`\n",
			strings.Join(linters, ", "))
		if snippet := adapterHintSnippet(linters[0]); snippet != "" {
			fmt.Printf("  Example: %s\n", snippet)
		}
	}
}

func detectInstalledLinters(repoRoot string) []string {
	candidates := []struct {
		bin     string
		cfgFile string
	}{
		{"gitleaks", ".gitleaks.toml"},
		{"golangci-lint", ".golangci.yml"},
		{"ruff", "ruff.toml"},
		{"biome", "biome.json"},
		{"squawk", ".squawk.toml"},
		{"oasdiff", ""},
		{"opengrep", ""},
		{"trivy", ""},
	}
	var found []string
	for _, c := range candidates {
		_, inPath := exec.LookPath(c.bin)
		hasCfg := c.cfgFile != "" && func() bool { _, err := os.Stat(filepath.Join(repoRoot, c.cfgFile)); return err == nil }()
		if inPath == nil || hasCfg {
			found = append(found, c.bin)
		}
	}
	return found
}

func adapterHintSnippet(bin string) string {
	switch bin {
	case "gitleaks":
		return `[[adapters]] name="gitleaks" format="gitleaks" command=["gitleaks","detect","--no-git","--report-format","json","--report-path","-"] domain="secret" supersedes=["HARDCODED_SECRET"]`
	case "golangci-lint":
		return `[[adapters]] name="golangci-lint" format="sarif" command=["golangci-lint","run","--output.sarif.path=stdout"] domain="lint"`
	case "ruff":
		return `[[adapters]] name="ruff" format="sarif" command=["ruff","check","--output-format","sarif"] files_arg="append" domain="lint"`
	case "biome":
		return `[[adapters]] name="biome" format="biome" command=["biome","check","--reporter=json"] files_arg="append" domain="lint"`
	}
	return ""
}
