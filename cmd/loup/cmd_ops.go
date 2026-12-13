package main

import (
	"cmp"
	"context"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/seaG7/Loup/internal/analytics"
	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/gitrepo"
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
		added, err := analytics.MergeRunFiles(repo.CacheDir(), args[1:])
		if err != nil {
			fmt.Fprintf(os.Stderr, "loup stats merge: %v\n", err)
			return model.ExitRuntimeError
		}
		fmt.Printf("loup stats merge: imported %d new event(s) into %s\n", added, filepath.Join(repo.CacheDir(), analytics.RunsFileName))
		return model.ExitOK
	}

	fs := flag.NewFlagSet("stats", flag.ContinueOnError)
	days := fs.Int("days", 104, "Git history lookback window in days")
	openHTML := fs.Bool("open", false, "Generate and open standalone SVG HTML dashboard")
	record := fs.Bool("record", false, "Append a repository snapshot CommitRunEvent to local runs.jsonl")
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
	fullRep := buildFullAnalyticsReport(ctx, repo, *days)

	if *record && cfg.Analytics.Enabled {
		headSHA, _ := repo.HeadSHA(ctx)
		cloneRatio := 0.0
		if fullRep.Entropy != nil {
			cloneRatio = fullRep.Entropy.ASTCloneRatio
		}
		if wErr := analytics.AppendRunEvent(repo.CacheDir(), model.CommitRunEvent{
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

	if *openHTML {
		p, err := fullRep.WriteHTMLDashboard(repo.CacheDir())
		if err != nil {
			fmt.Fprintf(os.Stderr, "loup stats --open: %v\n", err)
			return model.ExitRuntimeError
		}
		fmt.Printf("loup stats: wrote standalone HTML dashboard -> %s\n", p)
		openBrowser(p)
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

	fullRep := buildFullAnalyticsReport(ctx, repo, 104)
	if *applyID != "" {
		for _, p := range fullRep.Proposals {
			if p.ID == *applyID {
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

func cmdTuneRule(ctx context.Context, args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: loup tune rule <test|backtest [--last N]>")
		return model.ExitRuntimeError
	}
	switch args[0] {
	case "test":
		return cmdRule(ctx, []string{"test"})
	case "backtest":
		fs := flag.NewFlagSet("backtest", flag.ContinueOnError)
		lastN := fs.Int("last", 50, "Number of first-parent commits to replay")
		if err := fs.Parse(args[1:]); err != nil {
			return model.ExitRuntimeError
		}
		repo, _, err := openRepoAndConfig(ctx)
		if err != nil {
			fmt.Fprintf(os.Stderr, "loup tune rule backtest: %v\n", err)
			return model.ExitRuntimeError
		}
		specs, err := rules.LoadDir(repo.TopLevel)
		if err != nil {
			fmt.Fprintf(os.Stderr, "loup tune rule backtest: %v\n", err)
			return model.ExitRuntimeError
		}
		_, g, _ := indexRepo(ctx, repo, astcore.NewParserWithRepo(repo.TopLevel))
		for _, r := range specs {
			res, err := tune.BacktestRule(ctx, repo, g, r, *lastN)
			if err != nil {
				fmt.Fprintf(os.Stderr, "backtest %s: %v\n", r.ID, err)
				continue
			}
			fmt.Printf("  %-32s hits=%d/%d commits\n", res.RuleID, res.Hits, res.CommitsChecked)
		}
		return model.ExitOK
	default:
		fmt.Fprintln(os.Stderr, "usage: loup tune rule <test|backtest [--last N]>")
		return model.ExitRuntimeError
	}
}

func buildFullAnalyticsReport(ctx context.Context, repo *gitrepo.Repo, days int) *analytics.FullReport {
	files, g, workingFiles := indexRepo(ctx, repo, astcore.NewParserWithRepo(repo.TopLevel))
	activeRules, rErr := rules.LoadDir(repo.TopLevel)
	if rErr != nil {
		fmt.Fprintf(os.Stderr, "loup analytics: warning: load rules: %v\n", rErr)
	}
	customIDs := make([]string, 0, len(activeRules))
	for _, r := range activeRules {
		customIDs = append(customIDs, r.ID)
	}

	surv, sErr := analytics.ComputeCodeSurvival(ctx, repo.TopLevel, days, 50)
	if sErr != nil {
		fmt.Fprintf(os.Stderr, "loup analytics: warning: code survival: %v\n", sErr)
	}
	ent, eErr := analytics.ComputeStructuralEntropy(ctx, repo.TopLevel, files, g, analytics.DefaultCoChangeOptions())
	if eErr != nil {
		fmt.Fprintf(os.Stderr, "loup analytics: warning: structural entropy: %v\n", eErr)
	}
	events, lErr := analytics.LoadRunEvents(repo.CacheDir())
	if lErr != nil {
		fmt.Fprintf(os.Stderr, "loup analytics: warning: load runs.jsonl: %v\n", lErr)
	}
	runM := analytics.AggregateRuns(events, customIDs, time.Now().UTC())

	rep := &analytics.FullReport{
		RepoName: filepath.Base(repo.TopLevel),
		Survival: surv,
		Entropy:  ent,
		Runs:     runM,
	}
	rep.Proposals = tune.GenerateProposalsWithGraph(repo.TopLevel, rep, activeRules, g, workingFiles, time.Now().UTC())
	return rep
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
	files, _, _ := indexRepo(ctx, repo, astcore.NewParserWithRepo(repo.TopLevel))
	items := setup.RunDoctor(repo.TopLevel, cfg, files)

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
	ciType := fs.String("ci", "github", "CI template: github | gitlab | none")
	uninstall := fs.Bool("uninstall", false, "Remove Loup CI/setup artifacts")
	purge := fs.Bool("purge", false, "With --uninstall, also remove loup.toml, .loup/, docs/loup/, and local runs")
	if err := fs.Parse(args); err != nil {
		return model.ExitRuntimeError
	}

	repo, _, err := openRepoAndConfig(ctx)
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
		fmt.Printf("loup uninstall: removed %d item(s)\n", len(removed))
		for _, r := range removed {
			fmt.Printf("  - %s\n", r)
		}
		return model.ExitOK
	}

	plan, err := setup.PlanAndApplyInit(repo.TopLevel, setup.InitOptions{CI: *ciType, DryRun: *dryRun})
	if err != nil {
		fmt.Fprintf(os.Stderr, "loup init: %v\n", err)
		return model.ExitRuntimeError
	}
	mode := "applied"
	if *dryRun {
		mode = "dry-run"
	}
	fmt.Printf("loup init (%s) — detected stack: %s\n", mode, cmp.Or(strings.Join(plan.DetectedStack, ", "), "generic"))
	for _, f := range plan.Files {
		fmt.Printf("  - %s\n", f)
	}
	return model.ExitOK
}
