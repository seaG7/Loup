package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/seaG7/Loup/internal/analytics"
	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/config"
	"github.com/seaG7/Loup/internal/docs"
	"github.com/seaG7/Loup/internal/gitrepo"
	"github.com/seaG7/Loup/internal/graph"
	"github.com/seaG7/Loup/internal/model"
	"github.com/seaG7/Loup/internal/rules"
	"github.com/seaG7/Loup/internal/setup"
	"github.com/seaG7/Loup/internal/worktree"
)

func cmdStats(ctx context.Context, args []string) int {
	if len(args) > 0 && args[0] == "merge" {
		if len(args) > 1 && isHelpArg(args[1]) {
			fmt.Println("usage: loup stats merge <runs1.jsonl> [runs2.jsonl ...]")
			return model.ExitOK
		}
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
	gainOnly := fs.Bool("gain", false, "Show per-command-class token savings from loup wrap/test/ctx")
	healthOnly := fs.Bool("health", false, "Show operational harness health (hook budgets, cache hit rates, rule signal, CLI latencies)")
	adaptOnly := fs.Bool("adapt", false, "Evaluate telemetry & backtest safe self-tuning recommendations (read-only by default)")
	applyFlag := fs.Bool("apply", false, "With --adapt, apply ONLY safe local config / clean-tree backtested advisory rules")
	resetWindow := fs.Bool("reset-window", false, "Start a fresh metrics window in stats-window.json without deleting historical runs")
	allTime := fs.Bool("all-time", false, "Ignore stats-window.json soft-reset cutoff and inspect full history")
	openHTML := fs.Bool("open", false, "Generate and open standalone SVG HTML dashboard")
	record := fs.Bool("record", false, "Append a repository snapshot CommitRunEvent to local runs.jsonl")
	exportOut := fs.String("export", "", "Export local runs.jsonl artifact to path (or auto when analytics.storage = \"artifact\")")
	format := fs.String("format", "text", "Output format: text | json | markdown")
	if code, ok := parseFlags(fs, args); !ok {
		return code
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
	runsDir := sharedRunsDir(repo)
	if *resetWindow {
		now := time.Now().UTC()
		if wErr := analytics.SaveStatsWindow(runsDir, now, "manual --reset-window"); wErr != nil {
			fmt.Fprintf(os.Stderr, "loup stats --reset-window: %v\n", wErr)
			return model.ExitRuntimeError
		}
		fmt.Printf("loup stats: active metrics window reset to %s (historical events preserved; pass --all-time for full history)\n", now.Format(time.RFC3339))
		return model.ExitOK
	}
	if *applyFlag && !*adaptOnly {
		fmt.Fprintln(os.Stderr, "loup stats: --apply requires --adapt")
		return model.ExitRuntimeError
	}

	winDays := 0
	var traceCutoff time.Time
	windowLabel := "all time"
	now := time.Now().UTC()
	if daysExplicit && *days > 0 {
		winDays = *days
		traceCutoff = now.AddDate(0, 0, -winDays)
		windowLabel = fmt.Sprintf("last %dd", winDays)
	}
	windowResetActive := false
	if !*allTime {
		if sw, ok := analytics.LoadStatsWindow(runsDir); ok {
			if traceCutoff.IsZero() || sw.ResetAt.After(traceCutoff) {
				traceCutoff = sw.ResetAt
				windowLabel = "since " + sw.ResetAt.Format("2006-01-02")
				windowResetActive = true
			}
		}
	}

	if *adaptOnly {
		if err := validateFormat(*format, "text", "json"); err != nil {
			fmt.Fprintf(os.Stderr, "loup stats --adapt: %v\n", err)
			return model.ExitRuntimeError
		}
		return runStatsAdapt(ctx, repo, cfg, *applyFlag, *format, traceCutoff)
	}

	if *healthOnly {
		if err := validateFormat(*format, "text", "json"); err != nil {
			fmt.Fprintf(os.Stderr, "loup stats --health: %v\n", err)
			return model.ExitRuntimeError
		}
		events, lErr := loadRepoRunEvents(repo)
		if lErr != nil {
			fmt.Fprintf(os.Stderr, "loup stats --health: %v\n", lErr)
			return model.ExitRuntimeError
		}
		if !traceCutoff.IsZero() {
			events = analytics.FilterEventsSince(events, traceCutoff)
		}
		activeRules, _ := rules.LoadDir(repo.TopLevel)
		customIDs := make([]string, 0, len(activeRules))
		for _, r := range activeRules {
			customIDs = append(customIDs, r.ID)
		}
		runM := analytics.AggregateRuns(events, customIDs, now)
		trace := analytics.LoadHookTrace(runsDir, traceCutoff)
		var verdictTrace *analytics.HookTraceSummary
		if traceCutoff.IsZero() {
			rt := analytics.LoadHookTraceRolling(runsDir, 14, 200)
			verdictTrace = &rt
		}
		stopBudgetMs := analytics.DefaultStopP95BudgetMs(runtime.GOOS, isLargeGitIndex(repo))
		gain := analytics.BuildGainSummaryWithAgg(events, trace, verdictTrace, runM, winDays, stopBudgetMs)
		health := analytics.BuildHealthReport(events, trace, verdictTrace, runM, gain, analytics.LoadDemotedAdvisoryRules(runsDir), windowLabel)
		if sp := analytics.LoadSpawnProbe(runsDir); sp != nil {
			health.OSSpawnMs = sp.SpawnMs
		}
		if windowResetActive {
			if n := len(events) + trace.TotalCalls; n < 20 {
				health.LowSampleNote = fmt.Sprintf("low sample (n=%d %s — pass --all-time for full history)", n, windowLabel)
			}
		}
		if *format == "json" {
			if err := writeJSON(health); err != nil {
				return model.ExitRuntimeError
			}
		} else {
			fmt.Print(health.FormatCLI())
		}
		return model.ExitOK
	}

	if *gainOnly {
		allEvents, lErr := loadRepoRunEvents(repo)
		if lErr != nil {
			fmt.Fprintf(os.Stderr, "loup stats --gain: %v\n", lErr)
			return model.ExitRuntimeError
		}
		events := allEvents
		if !traceCutoff.IsZero() {
			events = analytics.FilterEventsSince(allEvents, traceCutoff)
		}
		trace := analytics.LoadHookTrace(runsDir, traceCutoff)
		var verdictTrace *analytics.HookTraceSummary
		if traceCutoff.IsZero() {
			rt := analytics.LoadHookTraceRolling(runsDir, 14, 200)
			verdictTrace = &rt
		}
		largeRepo := isLargeGitIndex(repo)
		stopBudgetMs := analytics.DefaultStopP95BudgetMs(runtime.GOOS, largeRepo)
		sum := analytics.BuildGainSummaryWithVerdictTrace(events, trace, verdictTrace, winDays, stopBudgetMs)
		// Always evaluate 60d Kill Switch against full unfiltered history so `--days 30` never masks it!
		sum.UnusedCommands60d = analytics.ComputeUnusedCommands60d(allEvents, time.Now().UTC())
		sum.WindowLabel = windowLabel
		if windowResetActive {
			if n := len(events) + trace.TotalCalls; n < 20 {
				sum.LowSampleNote = fmt.Sprintf("low sample (n=%d %s — pass --all-time for full history)", n, windowLabel)
			}
		}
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
	fullRep, files, g, workingFiles := buildFullAnalyticsReportWithCutoff(ctx, repo, *days, winDays, traceCutoff)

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
			if !traceCutoff.IsZero() {
				allEvs = analytics.FilterEventsSince(allEvs, traceCutoff)
			} else if winDays > 0 {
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
	var cutoff time.Time
	if runWindowDays > 0 {
		cutoff = time.Now().UTC().AddDate(0, 0, -runWindowDays)
	}
	return buildFullAnalyticsReportWithCutoff(ctx, repo, survivalDays, runWindowDays, cutoff)
}

func buildFullAnalyticsReportWithCutoff(ctx context.Context, repo *gitrepo.Repo, survivalDays, runWindowDays int, runCutoff time.Time) (*analytics.FullReport, []*astcore.FileFacts, *graph.Graph, []string) {
	files, g, workingFiles := indexRepoWithOpts(ctx, repo, astcore.NewParserWithRepo(repo.TopLevel), indexOpts{SkipJITWarm: true})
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
	if !runCutoff.IsZero() {
		events = analytics.FilterEventsSince(events, runCutoff)
	}
	runM := analytics.AggregateRuns(events, customIDs, now)
	trace := analytics.LoadHookTrace(sharedRunsDir(repo), runCutoff)
	var verdictTrace *analytics.HookTraceSummary
	if runCutoff.IsZero() {
		rt := analytics.LoadHookTraceRolling(sharedRunsDir(repo), 14, 200)
		verdictTrace = &rt
	}
	stopBudgetMs := analytics.DefaultStopP95BudgetMs(runtime.GOOS, len(files) > 50000 || isLargeGitIndex(repo))
	gain := analytics.BuildGainSummaryWithAgg(events, trace, verdictTrace, runM, runWindowDays, stopBudgetMs)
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
	if code, ok := parseFlags(fs, args); !ok {
		return code
	}
	if err := validateFormat(*format, "text", "json"); err != nil {
		fmt.Fprintf(os.Stderr, "loup doctor: %v\n", err)
		return model.ExitRuntimeError
	}

	// Open repo directly and load config with in-memory legacy-key tolerance (strictly 0 disk writes!)
	// so `loup doctor` never crashes on a deprecated `loup.toml` before `upgrade_status` can report `loup init --upgrade`!
	cwd, err := os.Getwd()
	if err != nil {
		fmt.Fprintf(os.Stderr, "loup doctor: %v\n", err)
		return model.ExitRuntimeError
	}
	repo, err := gitrepo.Open(ctx, cwd)
	if err != nil {
		fmt.Fprintf(os.Stderr, "loup doctor: %v\n", err)
		return model.ExitRuntimeError
	}
	cfg, _, err := config.LoadForUpgrade(repo.TopLevel)
	if err != nil {
		fmt.Fprintf(os.Stderr, "loup doctor: %v\n", err)
		return model.ExitRuntimeError
	}
	if os.Getenv("CI") == "" {
		config.ApplyLocalOverridesWithShared(&cfg, repo.CacheDir(), repo.SharedCacheDir())
	}
	// Strictly zero-write Day-0 read-only audit (never creates or mutates .git/loup/).
	// Run independent I/O & subprocess probes concurrently (source line count, loup.toml drift,
	// runtime/spawn diagnostics) so `loup doctor` finishes in <1s small/mid and <2.5s on 104k repos!
	var (
		files         []*astcore.FileFacts
		trackedCount  int
		configDriftIt *setup.DoctorItem
		runtimeItems  []setup.DoctorItem
		docWG         sync.WaitGroup
	)
	docWG.Add(3)
	go func() {
		defer docWG.Done()
		files, trackedCount = countSourceLinesFast(ctx, repo, cfg)
	}()
	go func() {
		defer docWG.Done()
		// Check disk loup.toml FIRST (0 git forks on repos without loup.toml!).
		diskRaw, dErr := os.ReadFile(filepath.Join(repo.TopLevel, config.DefaultFileName))
		if dErr != nil {
			return
		}
		if headRaw, hErr := repo.ShowFile(ctx, "HEAD", config.DefaultFileName); hErr == nil && len(headRaw) > 0 {
			if string(gitrepo.NormalizeLF(headRaw)) != string(gitrepo.NormalizeLF(diskRaw)) {
				configDriftIt = &setup.DoctorItem{
					Status:  "RISK",
					Check:   "config_drift",
					Message: "Working-tree loup.toml diverges from HEAD:loup.toml — commit loup.toml so hooks/CI enforce your updated policy",
				}
			}
		}
	}()
	go func() {
		defer docWG.Done()
		runtimeItems = inspectDoctorRuntimeStatus(ctx, repo, cfg)
	}()
	docWG.Wait()

	var g *graph.Graph
	hasQualifiedSyms := rootContextFilesContainQualifiedSymbols(repo.TopLevel)
	if hasQualifiedSyms {
		g = loadAuditSymbolGraphFast(repo, astcore.NewParserWithRepo(repo.TopLevel))
	}
	items := setup.RunDoctorWithTrackedCount(repo.TopLevel, cfg, files, trackedCount)
	if configDriftIt != nil {
		items = append(items, *configDriftIt)
	}
	activeRules, _ := rules.LoadDir(repo.TopLevel)
	auditRep := docs.AuditContextFiles(repo.TopLevel, g, activeRules)
	if hasQualifiedSyms && g == nil {
		auditRep.ColdASTNote = "facts.cbor.zst cache is cold — skipped live AST stale-symbol resolution (run `loup check` once to warm)"
	}
	if auditRep.Passed {
		msg := fmt.Sprintf("Root AI context files clean (~%d tokens across %d file(s))", auditRep.TotalTokens, len(auditRep.Files))
		if auditRep.ColdASTNote != "" {
			msg += " (" + auditRep.ColdASTNote + ")"
		}
		items = append(items, setup.DoctorItem{
			Status:  "PASS",
			Check:   "context_audit",
			Message: msg,
		})
	} else {
		firstMsg := ""
		if len(auditRep.Issues) > 0 {
			firstMsg = ": " + auditRep.Issues[0].Message
		}
		msg := fmt.Sprintf("%d context hygiene issue(s) found (~%d tokens; run `loup doctor --context` for details)%s", len(auditRep.Issues), auditRep.TotalTokens, firstMsg)
		if auditRep.ColdASTNote != "" {
			msg += " (" + auditRep.ColdASTNote + ")"
		}
		items = append(items, setup.DoctorItem{
			Status:  "RISK",
			Check:   "context_audit",
			Message: msg,
		})
	}
	// Reuse redundant_prose findings already computed inside AuditContextFiles (0 duplicate file reads!).
	var redCount int
	var firstRed docs.AuditIssue
	for _, iss := range auditRep.Issues {
		if iss.Kind == "redundant_prose" {
			if redCount == 0 {
				firstRed = iss
			}
			redCount++
		}
	}
	if redCount > 0 {
		items = append(items, setup.DoctorItem{
			Status:  "RISK",
			Check:   "redundant_prose",
			Message: fmt.Sprintf("%d AI instruction section(s) duplicate active linters/rules (%s)", redCount, firstRed.Message),
		})
	}
	if lErr := config.ValidateLocalOverrides(repo.CacheDir()); lErr != nil {
		items = append(items, setup.DoctorItem{
			Status:  "RISK",
			Check:   "local_toml",
			Message: lErr.Error(),
		})
	}
	hasInstalledHooks := false
	for _, it := range items {
		if it.Check == "agent_hooks" && it.Status == "PASS" {
			hasInstalledHooks = true
			break
		}
	}
	if cfg.Hooks.JITContext && hasInstalledHooks && repo.CacheDir() != "" {
		agNote := antigravityJITNote(repo)
		if headSHA, hErr := repo.HeadSHA(ctx); hErr == nil && headSHA != "" {
			kbCachePath := filepath.Join(repo.CacheDir(), "kb-cache.json")
			if rawKB, rErr := os.ReadFile(kbCachePath); rErr != nil {
				items = append(items, setup.DoctorItem{
					Status:  "GAP",
					Check:   "jit_cache",
					Message: "JIT context cache (kb-cache.json) is cold — run `loup check` or `loup init` once to warm PreToolUse JIT rules" + agNote,
				})
			} else {
				var hdr struct {
					HeadSHA string    `json:"head_sha"`
					SavedAt time.Time `json:"saved_at"`
				}
				if json.Unmarshal(rawKB, &hdr) == nil && hdr.HeadSHA == headSHA {
					items = append(items, setup.DoctorItem{
						Status:  "PASS",
						Check:   "jit_cache",
						Message: "JIT context cache (kb-cache.json) is warm for HEAD" + agNote,
					})
				} else if !hdr.SavedAt.IsZero() && time.Since(hdr.SavedAt) <= 24*time.Hour {
					items = append(items, setup.DoctorItem{
						Status:  "PASS",
						Check:   "jit_cache",
						Message: "JIT context cache (kb-cache.json) is warm (24h cross-commit cache active)" + agNote,
					})
				} else {
					items = append(items, setup.DoctorItem{
						Status:  "GAP",
						Check:   "jit_cache",
						Message: "JIT context cache (kb-cache.json) is stale (>24h) — run `loup check` once to refresh" + agNote,
					})
				}
			}
		}
	}
	items = append(items, runtimeItems...)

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
func inspectDoctorRuntimeStatus(ctx context.Context, repo *gitrepo.Repo, cfg config.Config) []setup.DoctorItem {
	repoRoot := repo.TopLevel
	var out []setup.DoctorItem
	exe, exeErr := os.Executable()
	isTestBin := exeErr == nil && (strings.HasSuffix(strings.ToLower(exe), ".test") || strings.HasSuffix(strings.ToLower(exe), ".test.exe"))

	if exeErr == nil && !isTestBin {
		if info, err := os.Stat(exe); err == nil {
			mb := float64(info.Size()) / (1024 * 1024)
			st := "PASS"
			msg := fmt.Sprintf("%.1f MB (%s)", mb, filepath.Base(exe))
			if mb > 25.0 {
				st = "RISK"
				buildScript := "scripts/build-local.sh"
				if runtime.GOOS == "windows" {
					buildScript = "scripts/install-local.ps1"
				}
				if _, sErr := os.Stat(filepath.Join(repoRoot, filepath.FromSlash(buildScript))); sErr == nil {
					msg += " — rebuild slim 5-grammar Core-3 binary via " + buildScript + " for faster hook spawn"
				} else if runtime.GOOS == "windows" {
					msg += " — reinstall the slim Core-3 release binary (<=25 MB) via `irm https://raw.githubusercontent.com/seaG7/Loup/main/scripts/install.ps1 | iex` for faster hook spawn"
				} else {
					msg += " — reinstall the slim Core-3 release binary (<=25 MB) via `curl -fsSL https://raw.githubusercontent.com/seaG7/Loup/main/scripts/install.sh | sh` for faster hook spawn"
				}
			}
			out = append(out, setup.DoctorItem{Status: st, Check: "binary_size", Message: msg})
		}
	}

	// Read-only live hook-trace.tsv health summary (NEW-3: 0 disk writes, worktree-aware sharedRunsDir + stats-window!)
	if repo != nil {
		runsDir := sharedRunsDir(repo)
		tracePath := filepath.Join(runsDir, analytics.HookTraceFileName)
		if _, sErr := os.Stat(tracePath); sErr == nil {
			var tr analytics.HookTraceSummary
			if sw, ok := analytics.LoadStatsWindow(runsDir); ok && !sw.ResetAt.IsZero() {
				tr = analytics.LoadHookTrace(runsDir, sw.ResetAt)
			} else {
				tr = analytics.LoadHookTraceRolling(runsDir, 14, 200)
			}
			if tr.TotalCalls > 0 {
				stopBudget := analytics.DefaultStopP95BudgetMs(runtime.GOOS, isLargeGitIndex(repo))
				st := "PASS"
				msg := fmt.Sprintf("%d hook events | Pre p95=%dms | Stop p95=%dms (budget %dms) | timeouts=%d",
					tr.TotalCalls, tr.PreP95Ms, tr.StopP95Ms, stopBudget, tr.StopTimeouts)
				if tr.PreP95Ms > 25 || tr.StopP95Ms > stopBudget || tr.StopTimeouts > 0 {
					st = "RISK"
				}
				out = append(out, setup.DoctorItem{Status: st, Check: "hook_latency", Message: msg})
			}
		}
	}

	// Surface clear friction warning if auto_wrap is enabled without auto_wrap_allow (causes Claude prompt on every wrapped cmd).
	if cfg.Hooks.AutoWrap && !cfg.Hooks.AutoWrapAllow {
		out = append(out, setup.DoctorItem{
			Status:  "GAP",
			Check:   "auto_wrap_allow",
			Message: "hooks.auto_wrap = true without hooks.auto_wrap_allow = true — Claude Code will prompt before every wrapped test/build command; set `auto_wrap_allow = true` under [hooks] in loup.toml to eliminate prompts",
		})
	}
	// Unified read-only check for any deprecated/outdated Loup hooks, skills, configs, MCP entries, CI templates, or obsolete caches.
	if upItem := inspectDoctorUpgradeStatus(ctx, repo, cfg); upItem != nil {
		out = append(out, *upItem)
	}
	// Worktree UX hint: when linked git worktrees exist, recommend `--scope global` hooks so every new worktree gets hooks automatically.
	if repo != nil && worktree.HasMultipleWorktreesFast(repo) {
		out = append(out, setup.DoctorItem{
			Status:  "PASS",
			Check:   "worktrees",
			Message: "Linked git worktrees active (shared runs/handoffs + read-only cache seeding enabled; tip: `loup hook install --scope global` covers new worktrees automatically)",
		})
	}

	headSHA := ""
	if repo != nil {
		headSHA, _ = repo.HeadSHA(ctx)
	}
	scipCount, staleSCIPUnits := graph.InspectSCIPFreshness(repoRoot, headSHA)
	if scipCount > 0 {
		st := "PASS"
		msg := fmt.Sprintf("%d SCIP compiler index file(s) active (upgrading graph edges to ConfCompiler)", scipCount)
		if staleSCIPUnits > 0 {
			st = "RISK"
			msg = fmt.Sprintf("%d/%d SCIP index file(s) stale vs HEAD (.scip.sha mismatch) — re-run your SCIP indexer", staleSCIPUnits, scipCount)
		}
		out = append(out, setup.DoctorItem{
			Status:  st,
			Check:   "scip_index",
			Message: msg,
		})
	} else {
		scipHint := "optional: add SCIP for compiler-exact edges"
		hasFile := func(name string) bool {
			_, err := os.Stat(filepath.Join(repoRoot, name))
			return err == nil
		}
		topo := config.DiscoverWorkspace(repoRoot)
		unitHasStack := func(needles ...string) bool {
			for _, u := range topo.Units {
				for _, st := range u.Stacks {
					low := strings.ToLower(strings.TrimSpace(st))
					for _, nd := range needles {
						if low == nd {
							return true
						}
					}
				}
			}
			return false
		}
		switch {
		case hasFile("pyproject.toml") || hasFile("uv.lock") || hasFile("requirements.txt") || unitHasStack("python"):
			scipHint = "optional: `scip-python index --output .loup/index.scip && git rev-parse HEAD > .loup/index.scip.sha`"
		case hasFile("tsconfig.json") || hasFile("package.json") || unitHasStack("node", "node/ts", "typescript", "javascript", "ts", "js"):
			scipHint = "optional: `npx @sourcegraph/scip-typescript index --output .loup/index.scip && git rev-parse HEAD > .loup/index.scip.sha`"
		case hasFile("go.mod") || hasFile("go.work") || unitHasStack("go"):
			scipHint = "optional: `scip-go --output .loup/index.scip && git rev-parse HEAD > .loup/index.scip.sha`"
		case hasFile("Cargo.toml") || unitHasStack("rust"):
			scipHint = "optional: `rust-analyzer scip . --output .loup/index.scip && git rev-parse HEAD > .loup/index.scip.sha`"
		case topo.Kind == config.ArchetypeUnity || unitHasStack("unity", "dotnet", "dotnet/csharp", "csharp"):
			scipHint = "optional: `scip-dotnet index --output .loup/index.scip && git rev-parse HEAD > .loup/index.scip.sha`"
		}
		out = append(out, setup.DoctorItem{
			Status:  "PASS",
			Check:   "scip_index",
			Message: "No index.scip / .loup/index.scip / .loup/scip/*.scip present (" + scipHint + ")",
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

// antigravityJITNote returns an honest disclosure suffix when Antigravity is the dominant (>=90%)
// or sole installed hook agent, since Antigravity ignores PreToolUse additionalContext.
func antigravityJITNote(repo *gitrepo.Repo) string {
	if repo == nil {
		return ""
	}
	runsDir := sharedRunsDir(repo)
	if tr := analytics.LoadHookTraceRolling(runsDir, 14, 200); tr.TotalCalls > 0 {
		totalAg := 0
		for _, c := range tr.ByAgent {
			totalAg += c
		}
		if ag := tr.ByAgent["antigravity"]; ag > 0 && totalAg > 0 && ag*10 >= totalAg*9 {
			return " (note: Antigravity ignores PreToolUse additionalContext; JIT runs via SessionStart/CLI)"
		}
		if totalAg > 0 {
			return ""
		}
	}
	hasHook := func(rel string) bool {
		raw, err := os.ReadFile(filepath.Join(repo.TopLevel, filepath.FromSlash(rel)))
		return err == nil && strings.Contains(string(raw), "loup")
	}
	hasAG := hasHook(".agents/hooks.json") || hasHook(".gemini/hooks.json")
	hasOther := hasHook(".claude/settings.local.json") || hasHook(".claude/settings.json") ||
		hasHook(".cursor/hooks.json") || hasHook(".codex/hooks.json")
	if hasAG && !hasOther {
		return " (note: Antigravity ignores PreToolUse additionalContext; JIT runs via SessionStart/CLI)"
	}
	return ""
}

// loadAuditSymbolGraphFast loads a lightweight Nodes-only symbol graph directly from warm `<cacheDir>/facts.cbor.zst`
// (strictly read-only, 0 AST parses, 0 graph.Build, <50ms even on 100k-file repos!).
// Filters cached entries against live files on disk via os.OpenRoot AND selects deterministically by sorted key
// so deleted files lingering in facts.cbor.zst NEVER mask real `stale_path`/`stale_symbol` findings!
func loadAuditSymbolGraphFast(repo *gitrepo.Repo, parser astcore.Parser) *graph.Graph {
	if repo == nil || repo.CacheDir() == "" {
		return nil
	}
	cache := graph.LoadFactsCacheWithSpec(repo.CacheDir(), astcore.ParserSpecHash(parser))
	if cache == nil || len(cache.ByContentKey) == 0 {
		return nil
	}
	root, err := os.OpenRoot(repo.TopLevel)
	if err != nil {
		return nil
	}
	defer root.Close()
	keys := make([]string, 0, len(cache.ByContentKey))
	for k := range cache.ByContentKey {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	byPath := make(map[string]*astcore.FileFacts, len(keys))
	existsCache := make(map[string]bool, len(keys))
	for _, k := range keys {
		ff := cache.ByContentKey[k]
		if ff == nil || ff.Path == "" {
			continue
		}
		norm := filepath.ToSlash(ff.Path)
		live, checked := existsCache[norm]
		if !checked {
			// Always stat on disk so unstaged deleted files never mask real stale_path/stale_symbol findings!
			info, sErr := root.Stat(filepath.FromSlash(norm))
			live = sErr == nil && !info.IsDir()
			existsCache[norm] = live
		}
		if !live {
			continue
		}
		// Prefer content-hashed (working-tree) entries over older `oid:` entries deterministically!
		if prev, ok := byPath[norm]; !ok || (prev.BlobOID != "" && !strings.HasPrefix(k, "oid:")) {
			byPath[norm] = ff
		}
	}
	if len(byPath) == 0 {
		return nil
	}
	paths := make([]string, 0, len(byPath))
	for p := range byPath {
		paths = append(paths, p)
	}
	slices.Sort(paths)
	all := make([]*astcore.FileFacts, 0, len(paths))
	for _, p := range paths {
		all = append(all, byPath[p])
	}
	return graph.NewSymbolLookupGraph(all)
}

func doctorExtClassify(rel string) (isCode bool, definitive bool) {
	switch strings.ToLower(filepath.Ext(rel)) {
	case ".meta", ".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp", ".tga", ".psd", ".ico", ".svg",
		".json", ".yaml", ".yml", ".xml", ".md", ".mdx", ".txt", ".lock", ".sum", ".toml", ".ini", ".cfg",
		".csv", ".tsv", ".css", ".scss", ".less", ".html", ".htm",
		".prefab", ".unity", ".asset", ".mat", ".anim", ".controller", ".mesh", ".vox", ".fbx", ".obj",
		".wav", ".mp3", ".ogg", ".mp4", ".ttf", ".otf", ".woff", ".woff2", ".pdf", ".zip", ".gz", ".zst",
		".dll", ".so", ".dylib", ".exe", ".pdb", ".wasm", ".bin", ".dat", ".scip", ".shadervariants", ".lighting":
		return false, true
	case ".go", ".py", ".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs",
		".rs", ".cs", ".java", ".kt", ".kts", ".scala", ".c", ".cc", ".cpp", ".cxx", ".h", ".hpp",
		".rb", ".php", ".swift", ".dart", ".lua", ".zig", ".ex", ".exs", ".sql", ".sh":
		return true, true
	}
	return false, false
}

// countSourceLinesFast scans first-party source files on disk without AST parsing so cold
// `loup doctor` finishes in <1s small/mid and <2.5s on 104k-file repos while reporting >1000 LOC files.
// Uses a single `git ls-files`, lock-free extension filtering BEFORE grammars.DetectLanguage,
// and single `root.Open` + `f.Stat()` + `io.ReadAll` (halving NTFS opens vs Stat+ReadFile!).
func countSourceLinesFast(ctx context.Context, repo *gitrepo.Repo, cfg config.Config) ([]*astcore.FileFacts, int) {
	if repo == nil {
		return nil, -1
	}
	trackedFiles, err := repo.ListIndexFiles(ctx)
	if err != nil || len(trackedFiles) == 0 {
		trackedFiles, err = repo.ListWorkingFiles(ctx)
		if err != nil || len(trackedFiles) == 0 {
			return nil, -1
		}
	}
	trackedCount := len(trackedFiles)
	root, err := os.OpenRoot(repo.TopLevel)
	if err != nil {
		return nil, trackedCount
	}
	defer root.Close()
	parser := astcore.NewParser()
	arch := config.DetectArchetype(repo.TopLevel)
	excludeGlobs := make([]string, 0, len(arch.DefaultExcludeGlobs)+len(arch.DefaultVendoredGlobs)+len(cfg.Git.ExcludePaths))
	excludeGlobs = append(excludeGlobs, arch.DefaultExcludeGlobs...)
	excludeGlobs = append(excludeGlobs, arch.DefaultVendoredGlobs...)
	excludeGlobs = append(excludeGlobs, cfg.Git.ExcludePaths...)
	excludeSet := rules.CompileGlobSet(excludeGlobs)
	userExcludeSet := rules.CompileGlobSet(cfg.Git.ExcludePaths)

	candidates := make([]string, 0, min(len(trackedFiles), 2048))
	for _, rel := range trackedFiles {
		norm := filepath.ToSlash(rel)
		// Lock-free extension fast-path BEFORE grammars.DetectLanguage mutex!
		isCode, def := doctorExtClassify(norm)
		if def && !isCode {
			continue
		}
		if !def {
			if _, ok := parser.Supports(norm); !ok {
				continue
			}
		}
		if astcore.IsTestFile(norm) || config.ClassifyFileRole(norm) != config.RoleFirstParty {
			continue
		}
		if excludeSet != nil && excludeSet.Match(norm) {
			continue
		}
		if config.IsVendoredPath(norm) && !userExcludeSet.HasNegationMatch(norm) {
			continue
		}
		candidates = append(candidates, norm)
	}
	if len(candidates) == 0 {
		return nil, trackedCount
	}

	workers := max(1, min(runtime.GOMAXPROCS(0), len(candidates)))
	ch := make(chan string, len(candidates))
	for _, c := range candidates {
		ch <- c
	}
	close(ch)
	var mu sync.Mutex
	var out []*astcore.FileFacts
	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for norm := range ch {
				f, oErr := root.Open(filepath.FromSlash(norm))
				if oErr != nil {
					continue
				}
				info, sErr := f.Stat()
				if sErr != nil || info.IsDir() || info.Size() < 1000 || info.Size() > 8*1024*1024 {
					_ = f.Close()
					continue // <1000 bytes cannot exceed 1000 lines
				}
				raw, rErr := io.ReadAll(f)
				_ = f.Close()
				if rErr != nil || len(raw) == 0 || config.IsMinifiedJSContent(norm, raw) {
					continue
				}
				lc := bytes.Count(raw, []byte{'\n'}) + 1
				if lc > 1000 {
					mu.Lock()
					out = append(out, &astcore.FileFacts{Path: norm, LineCount: lc})
					mu.Unlock()
				}
			}
		}()
	}
	wg.Wait()
	return out, trackedCount
}
