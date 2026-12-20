package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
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
	"github.com/seaG7/Loup/internal/model"
	"github.com/seaG7/Loup/internal/rules"
	"github.com/seaG7/Loup/internal/setup"
	"github.com/seaG7/Loup/internal/tune"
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
	daysExplicit := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "days" {
			daysExplicit = true
		}
	})
	if err := validateFormat(*format, "text", "json", "markdown"); err != nil {
		fmt.Fprintf(os.Stderr, "loup stats: %v\n", err)
		return model.ExitRuntimeError
	}

	repo, cfg, err := openRepoAndConfig(ctx)
	if err != nil {
		fmt.Fprintf(os.Stderr, "loup stats: %v\n", err)
		return model.ExitRuntimeError
	}
	winDays := 0
	var traceCutoff time.Time
	if daysExplicit && *days > 0 {
		winDays = *days
		traceCutoff = time.Now().UTC().AddDate(0, 0, -winDays)
	}
	if *gainOnly {
		events, lErr := loadRepoRunEvents(repo)
		if lErr != nil {
			fmt.Fprintf(os.Stderr, "loup stats --gain: %v\n", lErr)
			return model.ExitRuntimeError
		}
		if winDays > 0 {
			events = analytics.FilterEventsByDays(events, winDays, time.Now().UTC())
		}
		trace := analytics.LoadHookTrace(sharedRunsDir(repo), traceCutoff)
		sum := analytics.BuildGainSummaryWithTrace(events, trace, winDays)
		switch *format {
		case "json":
			if err := writeJSON(sum); err != nil {
				fmt.Fprintf(os.Stderr, "loup stats --gain: %v\n", err)
				return model.ExitRuntimeError
			}
		case "markdown":
			fmt.Print(analytics.FormatGainSummaryMarkdown(sum))
		default:
			fmt.Print(analytics.FormatGainSummaryCLI(sum))
		}
		return model.ExitOK
	}
	fullRep, files, g, workingFiles := buildFullAnalyticsReportWithWindow(ctx, repo, *days, winDays)

	if *record && cfg.Analytics.Enabled {
		headSHA, _ := repo.HeadSHA(ctx)
		cloneRatio := 0.0
		if fullRep.Entropy != nil {
			cloneRatio = fullRep.Entropy.ASTCloneRatio
		}
		if wErr := analytics.AppendRunEvent(sharedRunsDir(repo), model.CommitRunEvent{
			SchemaVersion: 1,
			Timestamp:     time.Now().UTC(),
			Branch:        resolveTelemetryBranch(repo),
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
		if allEvs, rErr := loadRepoRunEvents(repo); rErr == nil {
			if winDays > 0 {
				allEvs = analytics.FilterEventsByDays(allEvs, winDays, time.Now().UTC())
			}
			var buf bytes.Buffer
			for _, ev := range allEvs {
				analytics.ScrubRunEvent(&ev)
				if raw, mErr := json.Marshal(ev); mErr == nil {
					buf.Write(raw)
					buf.WriteByte('\n')
				}
			}
			if mErr := os.MkdirAll(filepath.Dir(dst), 0o755); mErr == nil {
				if wErr := os.WriteFile(dst, buf.Bytes(), 0o644); wErr != nil {
					fmt.Fprintf(os.Stderr, "loup stats export: %v\n", wErr)
				} else {
					fmt.Fprintf(os.Stderr, "loup stats: exported %d scrubbed event(s) -> %s\n", len(allEvs), dst)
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
	return buildFullAnalyticsReportWithWindow(ctx, repo, days, 0)
}

func buildFullAnalyticsReportWithWindow(ctx context.Context, repo *gitrepo.Repo, survivalDays, runWindowDays int) (*analytics.FullReport, []*astcore.FileFacts, *graph.Graph, []string) {
	files, g, workingFiles := indexRepo(ctx, repo, astcore.NewParserWithRepo(repo.TopLevel))
	activeRules, rErr := rules.LoadDir(repo.TopLevel)
	if rErr != nil {
		fmt.Fprintf(os.Stderr, "loup analytics: warning: load rules: %v\n", rErr)
	}
	customIDs := make([]string, 0, len(activeRules))
	for _, r := range activeRules {
		customIDs = append(customIDs, r.ID)
	}

	now := time.Now().UTC()
	headSHA, _ := repo.HeadSHA(ctx)
	surv, sErr := analytics.ComputeCodeSurvivalCached(ctx, repo.TopLevel, repo.CacheDir(), headSHA, survivalDays, 50)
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
	var traceCutoff time.Time
	if runWindowDays > 0 {
		events = analytics.FilterEventsByDays(events, runWindowDays, now)
		traceCutoff = now.AddDate(0, 0, -runWindowDays)
	}
	runM := analytics.AggregateRuns(events, customIDs, now)
	trace := analytics.LoadHookTrace(sharedRunsDir(repo), traceCutoff)
	gain := analytics.BuildGainSummaryWithTrace(events, trace, runWindowDays)
	hotspots := analytics.ComputeHotspotsCached(ctx, repo.TopLevel, repo.CacheDir(), headSHA, files)
	knowledge := analytics.ComputeKnowledgeDistributionCached(ctx, repo.TopLevel, repo.CacheDir(), headSHA, hotspots)

	rep := &analytics.FullReport{
		RepoName:   filepath.Base(repo.TopLevel),
		WindowDays: runWindowDays,
		Survival:   surv,
		Entropy:    ent,
		Hotspots:   hotspots,
		Knowledge:  knowledge,
		Runs:       runM,
		Gain:       &gain,
		HookTrace:  &trace,
	}
	rep.Proposals = tune.GenerateProposalsWithGraph(repo.TopLevel, rep, activeRules, g, workingFiles, now)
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
	// Strictly zero-write Day-0 read-only audit (never creates or mutates .git/loup/)
	files, g, _ := indexRepoWithOpts(ctx, repo, astcore.NewParserWithRepo(repo.TopLevel), indexOpts{SkipSave: true})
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
