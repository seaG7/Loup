package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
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
		var verdictTrace *analytics.HookTraceSummary
		if winDays == 0 {
			rt := analytics.LoadHookTraceRolling(sharedRunsDir(repo), 14, 200)
			verdictTrace = &rt
		}
		largeRepo := isLargeGitIndex(repo)
		stopBudgetMs := analytics.DefaultStopP95BudgetMs(runtime.GOOS, largeRepo)
		sum := analytics.BuildGainSummaryWithVerdictTrace(events, trace, verdictTrace, winDays, stopBudgetMs)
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

// isLargeGitIndex estimates >50k-file repositories in <0.1ms (0 git forks) by checking `.git/index` size
// (~90 bytes per index entry -> 4 MiB ~= 45k-50k tracked files).
func isLargeGitIndex(repo *gitrepo.Repo) bool {
	if repo == nil || repo.GitDir == "" {
		return false
	}
	info, err := os.Stat(filepath.Join(repo.GitDir, "index"))
	return err == nil && info.Size() > 4*1024*1024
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
	surv, sErr := analytics.ComputeCodeSurvivalCachedWithGraph(ctx, repo.TopLevel, repo.CacheDir(), headSHA, survivalDays, 50, g)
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
	var verdictTrace *analytics.HookTraceSummary
	if runWindowDays == 0 {
		rt := analytics.LoadHookTraceRolling(sharedRunsDir(repo), 14, 200)
		verdictTrace = &rt
	}
	stopBudgetMs := analytics.DefaultStopP95BudgetMs(runtime.GOOS, len(files) > 50000 || isLargeGitIndex(repo))
	gain := analytics.BuildGainSummaryWithVerdictTrace(events, trace, verdictTrace, runWindowDays, stopBudgetMs)
	hotspots := analytics.ComputeHotspotsCachedWithGraph(ctx, repo.TopLevel, repo.CacheDir(), headSHA, files, g)
	knowledge := analytics.ComputeKnowledgeDistributionCachedWithGraph(ctx, repo.TopLevel, repo.CacheDir(), headSHA, hotspots, g)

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
	return rep, files, g, workingFiles
}

func cmdDoctor(ctx context.Context, args []string) int {
	// Route `loup doctor --context [...]` directly to zero-write context audit (`cmdDocsAudit`).
	var auditArgs []string
	contextAudit := false
	for _, a := range args {
		switch a {
		case "--context", "-context", "--context=true", "-context=true":
			contextAudit = true
			continue
		case "--context=false", "-context=false":
			contextAudit = false
			continue
		}
		auditArgs = append(auditArgs, a)
	}
	if contextAudit {
		return cmdDocsAudit(ctx, auditArgs)
	}
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	_ = fs.Bool("context", false, "Run zero-write AI context audit")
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
	// Strictly zero-write Day-0 read-only audit (never creates or mutates .git/loup/).
	// Count source-file lines directly on disk without running an uncached full AST parse so cold
	// `loup doctor` stays <1s even on 50k-file repos!
	files := countSourceLinesFast(ctx, repo, cfg)
	var g *graph.Graph
	if rootContextFilesContainQualifiedSymbols(repo.TopLevel) {
		_, g, _ = indexRepoWithOpts(ctx, repo, astcore.NewParserWithRepo(repo.TopLevel), indexOpts{SkipSave: true})
	}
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
	activeRules, ruleWarnings, _ := rules.LoadDirWithWarnings(repo.TopLevel)
	for _, rw := range ruleWarnings {
		items = append(items, setup.DoctorItem{
			Status:  "RISK",
			Check:   "deprecated_rule",
			Message: rw,
		})
	}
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
			Message: fmt.Sprintf("%d context hygiene issue(s) found (~%d tokens; run `loup doctor --context` for details)%s", len(auditRep.Issues), auditRep.TotalTokens, firstMsg),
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
	items = append(items, inspectDoctorRuntimeStatus(ctx, repo.TopLevel)...)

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

// inspectDoctorRuntimeStatus performs strictly read-only runtime diagnostics:
// binary size, optional index.scip presence, and Windows OS spawn latency (with Defender hint >100ms).
func inspectDoctorRuntimeStatus(ctx context.Context, repoRoot string) []setup.DoctorItem {
	var out []setup.DoctorItem
	exe, exeErr := os.Executable()
	isTestBin := exeErr == nil && (strings.HasSuffix(strings.ToLower(exe), ".test") || strings.HasSuffix(strings.ToLower(exe), ".test.exe"))

	if exeErr == nil && !isTestBin {
		if info, err := os.Stat(exe); err == nil {
			mb := float64(info.Size()) / (1024 * 1024)
			st := "PASS"
			msg := fmt.Sprintf("%.1f MB (%s)", mb, filepath.Base(exe))
			if mb > 27.0 {
				st = "RISK"
				buildScript := "scripts/build-local.sh"
				if runtime.GOOS == "windows" {
					buildScript = "scripts/install-local.ps1"
				}
				msg += " — rebuild slim 12-grammar binary via " + buildScript + " for faster hook spawn"
			}
			out = append(out, setup.DoctorItem{Status: st, Check: "binary_size", Message: msg})
		}
	}

	scipCount := 0
	if _, err := os.Stat(filepath.Join(repoRoot, "index.scip")); err == nil {
		scipCount++
	}
	if matches, err := filepath.Glob(filepath.Join(repoRoot, ".loup", "scip", "*.scip")); err == nil {
		scipCount += len(matches)
	}
	if scipCount > 0 {
		out = append(out, setup.DoctorItem{
			Status:  "PASS",
			Check:   "scip_index",
			Message: fmt.Sprintf("%d SCIP compiler index file(s) active (upgrading graph edges to ConfCompiler)", scipCount),
		})
	} else {
		out = append(out, setup.DoctorItem{
			Status:  "PASS",
			Check:   "scip_index",
			Message: "No index.scip / .loup/scip/*.scip present (optional: add SCIP for compiler-exact edges)",
		})
	}

	if runtime.GOOS == "windows" && exeErr == nil && !isTestBin {
		probeCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		t0 := time.Now()
		_ = exec.CommandContext(probeCtx, exe, "version").Run()
		elapsedMs := time.Since(t0).Milliseconds()
		cancel()
		if elapsedMs > 100 {
			psDir := strings.ReplaceAll(filepath.Dir(exe), "'", "''")
			out = append(out, setup.DoctorItem{
				Status:  "RISK",
				Check:   "windows_spawn",
				Message: fmt.Sprintf("OS spawn took %dms (>100ms, likely Windows Defender) — run elevated PowerShell: Add-MpPreference -ExclusionPath '%s'", elapsedMs, psDir),
			})
		} else {
			out = append(out, setup.DoctorItem{
				Status:  "PASS",
				Check:   "windows_spawn",
				Message: fmt.Sprintf("OS spawn latency %dms (<=100ms)", elapsedMs),
			})
		}
	}
	return out
}

// countSourceLinesFast scans first-party source files on disk without AST parsing so cold
// `loup doctor` finishes in <1s even on 50k-file repos while still reporting oversized (>1000 LOC) files.
func countSourceLinesFast(ctx context.Context, repo *gitrepo.Repo, cfg config.Config) []*astcore.FileFacts {
	if repo == nil {
		return nil
	}
	workingFiles, err := repo.ListWorkingFiles(ctx)
	if err != nil || len(workingFiles) == 0 {
		return nil
	}
	root, err := os.OpenRoot(repo.TopLevel)
	if err != nil {
		return nil
	}
	defer root.Close()
	parser := astcore.NewParser()
	var out []*astcore.FileFacts
	for _, rel := range workingFiles {
		norm := filepath.ToSlash(rel)
		if astcore.IsTestFile(norm) || config.ClassifyFileRole(norm) != config.RoleFirstParty {
			continue
		}
		if _, ok := parser.Supports(norm); !ok {
			continue
		}
		excluded := false
		for _, pat := range cfg.Git.ExcludePaths {
			if graph.MatchGlobPath(pat, norm) {
				excluded = true
				break
			}
		}
		if excluded {
			continue
		}
		info, sErr := root.Stat(filepath.FromSlash(norm))
		if sErr != nil || info.IsDir() || info.Size() < 1000 || info.Size() > 8*1024*1024 {
			continue // <1000 bytes cannot exceed 1000 lines
		}
		raw, rErr := root.ReadFile(filepath.FromSlash(norm))
		if rErr != nil || len(raw) == 0 {
			continue
		}
		lc := bytes.Count(raw, []byte{'\n'}) + 1
		if lc > 1000 {
			out = append(out, &astcore.FileFacts{Path: norm, LineCount: lc})
		}
	}
	return out
}
