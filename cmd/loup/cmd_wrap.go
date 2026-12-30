package main

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/seaG7/Loup/internal/analytics"
	"github.com/seaG7/Loup/internal/config"
	"github.com/seaG7/Loup/internal/digest"
	"github.com/seaG7/Loup/internal/gitrepo"
	"github.com/seaG7/Loup/internal/model"
)

func cmdDigest(ctx context.Context, args []string) int {
	fs := flag.NewFlagSet("digest", flag.ContinueOnError)
	sarifPath := fs.String("sarif", "", "Path to SARIF 2.1.0 file")
	junitPath := fs.String("junit", "", "Path to JUnit XML file")
	goJSONPath := fs.String("go-test-json", "", "Path to go test -json output")
	squawkPath := fs.String("squawk", "", "Path to squawk --reporter=json output")
	oasPath := fs.String("oasdiff", "", "Path to oasdiff breaking --format json output")
	astGrepPath := fs.String("ast-grep", "", "Path to ast-grep scan --json=compact output")
	trufflePath := fs.String("trufflehog", "", "Path to trufflehog --json output")
	biomePath := fs.String("biome", "", "Path to biome check --reporter=json output")
	fromGH := fs.String("from-gh", "", "Fetch failed GitHub Actions run logs: owner/repo:run_id (opt-in network)")
	_ = fs.Bool("stdin", false, "Read raw log from stdin")
	budget := fs.Int("budget", 3000, "Max output token budget (~4 chars/token)")
	record := fs.Bool("record", true, "Append digest telemetry to local <git-dir>/loup/runs.jsonl (default true)")
	noRecord := fs.Bool("no-record", false, "Skip automatic telemetry recording to <git-dir>/loup/runs.jsonl")
	format := fs.String("format", "text", "Output format: text | json")
	if err := fs.Parse(args); err != nil {
		return model.ExitRuntimeError
	}
	if err := validateFormat(*format, "text", "json"); err != nil {
		fmt.Fprintf(os.Stderr, "loup wrap --digest: %v\n", err)
		return model.ExitRuntimeError
	}

	var cwd string
	var repo *gitrepo.Repo
	if wd, wdErr := os.Getwd(); wdErr == nil {
		cwd = wd
		if r, rErr := gitrepo.Open(ctx, cwd); rErr == nil {
			repo = r
		}
	}

	var brief *digest.Brief
	var rawBytes int
	var rawStdin []byte
	switch {
	case *fromGH != "":
		ownerRepo, runID, ok := strings.Cut(*fromGH, ":")
		if !ok {
			fmt.Fprintln(os.Stderr, "loup wrap --from-gh: requires owner/repo:run_id")
			return model.ExitRuntimeError
		}
		offlineCfg := config.Default()
		config.NormalizeAndApplyEnv(&offlineCfg)
		if offlineCfg.IsOffline() {
			fmt.Fprintln(os.Stderr, "loup wrap --from-gh: blocked by LOUP_OFFLINE=1")
			return model.ExitRuntimeError
		}
		if repo != nil {
			repoCfg, cErr := config.Load(repo.TopLevel)
			if cErr != nil {
				fmt.Fprintf(os.Stderr, "loup wrap --from-gh: refusing network call with unreadable %s: %v\n", config.DefaultFileName, cErr)
				return model.ExitRuntimeError
			}
			if repoCfg.IsOffline() {
				fmt.Fprintln(os.Stderr, "loup wrap --from-gh: blocked by offline = true in loup.toml")
				return model.ExitRuntimeError
			}
		} else if cwd != "" {
			if _, statErr := os.Stat(filepath.Join(cwd, config.DefaultFileName)); statErr == nil {
				repoCfg, cErr := config.Load(cwd)
				if cErr != nil || repoCfg.IsOffline() {
					fmt.Fprintf(os.Stderr, "loup wrap --from-gh: blocked by %s\n", config.DefaultFileName)
					return model.ExitRuntimeError
				}
			}
		}
		raw, err := digest.FetchFailedGitHubRunLogs(ctx, ownerRepo, runID, cmp.Or(os.Getenv("GITHUB_TOKEN"), os.Getenv("GH_TOKEN")), false)
		if err != nil {
			fmt.Fprintf(os.Stderr, "loup wrap --from-gh: %v\n", err)
			return model.ExitRuntimeError
		}
		rawBytes += len(raw)
		brief = digest.ParseRawLog(raw)
	case *junitPath != "":
		raw, err := os.ReadFile(*junitPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "loup wrap --digest: %v\n", err)
			return model.ExitRuntimeError
		}
		rawBytes += len(raw)
		brief, err = digest.ParseJUnitXML(raw)
		if err != nil {
			fmt.Fprintf(os.Stderr, "loup wrap --digest: %v\n", err)
			return model.ExitRuntimeError
		}
	case *goJSONPath != "":
		raw, err := os.ReadFile(*goJSONPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "loup wrap --digest: %v\n", err)
			return model.ExitRuntimeError
		}
		rawBytes += len(raw)
		brief = digest.ParseGoTestJSON(raw)
	default:
		brief = &digest.Brief{FailureClasses: make(map[model.FailureClass]int)}
		if *sarifPath == "" && *squawkPath == "" && *oasPath == "" && *astGrepPath == "" && *trufflePath == "" && *biomePath == "" {
			raw, err := io.ReadAll(io.LimitReader(os.Stdin, 32*1024*1024))
			if err != nil {
				fmt.Fprintf(os.Stderr, "loup wrap --stdin: %v\n", err)
				return model.ExitRuntimeError
			}
			rawBytes += len(raw)
			rawStdin = raw
			brief = digest.ParseRawLog(raw)
		}
	}

	repoRoot := ""
	if repo != nil {
		repoRoot = repo.TopLevel
	}
	for _, pair := range []struct {
		p     string
		fn    func([]byte, ...string) ([]model.Finding, error)
		class model.FailureClass
	}{
		{*sarifPath, digest.ParseSARIF, model.FailLintStyle},
		{*squawkPath, digest.ParseSquawkJSON, model.FailContractBreak},
		{*oasPath, digest.ParseOASDiffJSON, model.FailContractBreak},
		{*astGrepPath, digest.ParseAstGrepJSON, model.FailIntegrityBlock},
		{*trufflePath, digest.ParseTrufflehogJSON, model.FailIntegrityBlock},
		{*biomePath, digest.ParseBiomeJSON, model.FailLintStyle},
	} {
		if pair.p == "" {
			continue
		}
		raw, err := os.ReadFile(pair.p)
		if err != nil {
			fmt.Fprintf(os.Stderr, "loup wrap --digest: %v\n", err)
			return model.ExitRuntimeError
		}
		rawBytes += len(raw)
		fs, err := pair.fn(raw, repoRoot)
		if err != nil {
			fmt.Fprintf(os.Stderr, "loup wrap --digest: %v\n", err)
			return model.ExitRuntimeError
		}
		brief.ToolFindings = append(brief.ToolFindings, fs...)
		if len(fs) > 0 {
			if brief.FailureClasses == nil {
				brief.FailureClasses = make(map[model.FailureClass]int)
			}
			brief.FailureClasses[pair.class] += len(fs)
		}
	}

	// Best-effort 5-line source snippet enrichment when running inside a repository.
	if repoRoot != "" {
		brief.EnrichWithSourceSnippets(repoRoot)
	} else if cwd != "" {
		brief.EnrichWithSourceSnippets(cwd)
	}

	explicitRecord := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "record" {
			explicitRecord = true
		}
	})
	if *format == "json" {
		jsonBytes, err := json.MarshalIndent(brief, "", "  ")
		if err != nil {
			fmt.Fprintf(os.Stderr, "loup wrap --digest: %v\n", err)
			return model.ExitRuntimeError
		}
		if *record && !*noRecord {
			recordDigestEvent(ctx, "digest", "", "", brief, rawBytes, string(jsonBytes), explicitRecord, false)
		}
		fmt.Println(string(jsonBytes))
		return model.ExitOK
	}
	rendered := brief.FormatTextWithBudget(*budget)
	// Enforce zero-inflation contract on raw text stdin logs (never inflate <=30-line or short raw logs!).
	if len(rawStdin) > 0 && len(brief.ToolFindings) == 0 && (brief.RawLines <= 30 || len(rendered) >= len(rawStdin)) {
		rendered = string(rawStdin)
	}
	if *record && !*noRecord {
		recordDigestEvent(ctx, "digest", "", "", brief, rawBytes, rendered, explicitRecord, false)
	}
	fmt.Print(rendered)
	return model.ExitOK
}

// isExplicitWrapDigestMode checks whether `loup wrap` was invoked with explicit digest flags or `-` (stdin)
// BEFORE any positional command token (so `loup wrap pytest --junit=out.xml` or `loup wrap cat -` NEVER misroutes!).
func isExplicitWrapDigestMode(args []string) ([]string, bool) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			return nil, false
		}
		if a == "-" {
			out := make([]string, 0, len(args)-1)
			out = append(out, args[:i]...)
			out = append(out, args[i+1:]...)
			return out, true
		}
		for _, pref := range []string{"--digest", "--sarif", "--junit", "--go-test-json", "--squawk", "--oasdiff", "--ast-grep", "--trufflehog", "--biome", "--from-gh", "--stdin"} {
			if a == pref || strings.HasPrefix(a, pref+"=") {
				if pref == "--digest" {
					return rewriteCanonicalDigestArgs(args, i), true
				}
				return args, true
			}
		}
		if strings.HasPrefix(a, "-") {
			// Skip values of wrap's own value flags (e.g. `--budget 2000`) before the command token!
			if a == "--budget" || a == "-budget" || a == "--format" || a == "-format" {
				i++
			}
			continue
		}
		// First positional non-flag token is the child command executable -> stop scanning!
		return nil, false
	}
	return nil, false
}

// cmdWrap executes a command and distills its output for AI/CI loops (60-90% token savings, $0 LLM).
// Also routes explicit digest flags (`--sarif`, `--junit`, `--from-gh`, `--stdin`, or `-`) to `cmdDigest`.
// Emits 10s stderr heartbeats on long runs and flushes partial briefs on SIGINT/SIGTERM!
func cmdWrap(ctx context.Context, args []string) int {
	if len(args) > 0 && args[0] == "recall" {
		return cmdWrapRecall(ctx, args[1:])
	}
	if len(args) > 0 && args[0] == "discover" {
		return cmdWrapDiscover(ctx, args[1:])
	}
	if dArgs, ok := isExplicitWrapDigestMode(args); ok {
		return cmdDigest(ctx, dArgs)
	}
	fs := flag.NewFlagSet("wrap", flag.ContinueOnError)
	budget := fs.Int("budget", 3000, "Max failure output token budget (~4 chars/token)")
	timeoutFlag := fs.Duration("timeout", 0, "Optional child command timeout (e.g. 2m, 30s)")
	record := fs.Bool("record", true, "Record run outcome to local <git-dir>/loup/runs.jsonl (default true)")
	noRecord := fs.Bool("no-record", false, "Skip automatic telemetry recording to <git-dir>/loup/runs.jsonl")
	_ = fs.String("digest", "", "Digest external report or stdin: [<fmt>:]<path|-> (auto-detects sarif/junit/go-test-json/squawk/oasdiff/ast-grep/trufflehog/biome)")
	_ = fs.Bool("stdin", false, "Digest raw log from stdin (or pass `-`)")
	_ = fs.String("sarif", "", "Digest SARIF 2.1.0 report file")
	_ = fs.String("junit", "", "Digest JUnit XML report file")
	_ = fs.String("go-test-json", "", "Digest `go test -json` output file")
	_ = fs.String("squawk", "", "Digest Squawk JSON report file")
	_ = fs.String("oasdiff", "", "Digest oasdiff JSON report file")
	_ = fs.String("ast-grep", "", "Digest ast-grep compact JSON report file")
	_ = fs.String("trufflehog", "", "Digest trufflehog JSON report file")
	_ = fs.String("biome", "", "Digest biome JSON report file")
	_ = fs.String("from-gh", "", "Digest failed GitHub Actions run logs: owner/repo:run_id (opt-in network)")
	_ = fs.String("format", "text", "Output format for digest modes: text | json")
	if err := fs.Parse(args); err != nil {
		return model.ExitRuntimeError
	}
	explicitRecord := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "record" {
			explicitRecord = true
		}
	})
	childArgs := fs.Args()
	if len(childArgs) == 0 {
		fmt.Fprintln(os.Stderr, "usage: loup wrap [--budget N] [--no-record] -- <command> [args...]  (or `loup wrap --stdin` / `--from-gh` / `--sarif`)")
		return model.ExitRuntimeError
	}

	// Resolve binary via PATH (handles Windows `.cmd`/`.bat` shims like npm/pnpm/yarn/npx cleanly!).
	exePath := childArgs[0]
	if resolved, lpErr := exec.LookPath(exePath); lpErr == nil {
		exePath = resolved
	}

	start := time.Now()
	runCtx := ctx
	var runCancel context.CancelFunc
	if *timeoutFlag > 0 {
		runCtx, runCancel = context.WithTimeout(ctx, *timeoutFlag)
		defer runCancel()
	}
	cmd := exec.CommandContext(runCtx, exePath, childArgs[1:]...)
	cmd.Env = append(os.Environ(), "LOUP_IN_WRAP=1")
	cmd.WaitDelay = 3 * time.Second
	capBuf := newHeadTailBuffer(16*1024*1024, 16*1024*1024)
	cmd.Stdout = capBuf
	cmd.Stderr = capBuf

	// Liveness heartbeat on stderr for commands running >10s so agents/CI don't assume a hang!
	doneCh := make(chan struct{})
	go func() {
		ticker := time.NewTicker(10 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-doneCh:
				return
			case <-ticker.C:
				fmt.Fprintf(os.Stderr, "loup wrap: running %s (%s elapsed, %d lines captured)...\n",
					childArgs[0], time.Since(start).Round(time.Second), capBuf.TotalLines())
			}
		}
	}()

	err := gitrepo.RunCmdWithTreeKill(runCtx, cmd)
	close(doneCh)
	elapsed := time.Since(start).Round(time.Millisecond)
	raw := capBuf.Bytes()
	rawLines := capBuf.TotalLines()

	cmdStr := strings.Join(childArgs, " ")
	mode, cmdClass := digest.ClassifyCommand(childArgs)

	// Best-effort resolve repo ONCE via fast pure-Go OpenFast for cacheDir, HEAD filters, snippet enrichment, and 0-fork telemetry!
	var wrapRepo *gitrepo.Repo
	var wrapCfg *config.Config
	var cacheDir, repoTop, workCWD, wrapBranch, wrapHeadSHA string
	var wrapFilters []digest.WrapFilter
	if cwd, cErr := os.Getwd(); cErr == nil {
		workCWD = cwd
		if repo, sha, rErr := gitrepo.OpenFast(ctx, cwd); rErr == nil {
			wrapRepo = repo
			wrapHeadSHA = sha
			cacheDir = repo.CacheDir()
			repoTop = repo.TopLevel
			wrapBranch = resolveTelemetryBranch(repo)
			if loadedCfg, cfgErr := config.Load(repo.TopLevel); cfgErr == nil {
				if os.Getenv("CI") == "" {
					config.ApplyLocalOverrides(&loadedCfg, cacheDir)
				}
				wrapCfg = &loadedCfg
			}
			if headFilterBytes := loadHeadWrapFiltersCached(ctx, repo, cacheDir, sha); len(headFilterBytes) > 0 {
				if rf, fErr := digest.ParseWrapFilters(headFilterBytes); fErr == nil {
					wrapFilters = append(wrapFilters, rf...)
				}
			}
			if home, hErr := os.UserHomeDir(); hErr == nil {
				if userFilterBytes, _ := os.ReadFile(filepath.Join(home, ".config", "loup", "filters.toml")); len(userFilterBytes) > 0 {
					if uf, fErr := digest.ParseWrapFilters(userFilterBytes); fErr == nil {
						wrapFilters = append(wrapFilters, uf...)
					}
				}
			}
		}
	}
	isSecretCmd := digest.IsSecretBearingCommand(childArgs)
	cleanRaw, cleanLines := cleanRawWrapOutput(raw)

	if err == nil {
		// Exit 0: Dual-Mode -> Compact-Stream for info/filter-matched commands, Gate 1-line PASS for test/build/lint!
		var rendered string
		var logID string
		if compact, used := digest.CompactStream(childArgs, raw, *budget, wrapFilters); used {
			outLines := strings.Count(compact, "\n")
			rendered = compact
			if rawLines > outLines {
				footer := fmt.Sprintf("[loup wrap: %s | %d -> %d lines | %s", cmdClass, rawLines, outLines, elapsed)
				if cacheDir != "" && rawLines > 3 && rawLines > outLines+2 && len(rendered)+len(footer)+42 < len(cleanRaw) {
					logID, _ = digest.SaveWrapLogWithMeta(cacheDir, childArgs, raw, 0)
				}
				if logID != "" {
					footer += " | recall: loup wrap recall " + logID
				}
				footer += "]\n"
				rendered += footer
			}
			var fallback bool
			rendered, fallback = applyZeroInflationPass(cleanRaw, cleanLines, rendered, true)
			if fallback && logID != "" && cacheDir != "" {
				digest.RemoveWrapLog(cacheDir, logID)
			}
		} else {
			diagHint := summarizeWrapPassDiagnostics(raw)
			// Short exit-0 output (<= 15 lines) containing warnings/skips/0-tests passes through verbatim
			// so actionable compiler warnings or skipped tests are never silently swallowed!
			hasNotableDiag := strings.Contains(diagHint, "warning(s)") || strings.Contains(diagHint, "skipped") || strings.Contains(diagHint, "0 tests ran!")
			if cleanLines > 0 && cleanLines <= 15 && hasNotableDiag {
				rendered = cleanRaw
			} else {
				bannerCmd := cmdStr
				if runes := []rune(bannerCmd); len(runes) > 60 {
					bannerCmd = string(runes[:57]) + "..."
				}
				baseLine := fmt.Sprintf("loup wrap: PASS (%s | %d lines suppressed | %s%s)\n", bannerCmd, rawLines, elapsed, diagHint)
				if cacheDir != "" && rawLines > 3 && len(baseLine)+40 < len(cleanRaw) {
					logID, _ = digest.SaveWrapLogWithMeta(cacheDir, childArgs, raw, 0)
				}
				recallHint := ""
				if logID != "" {
					recallHint = " | recall: loup wrap recall " + logID
				}
				rendered = fmt.Sprintf("loup wrap: PASS (%s | %d lines suppressed | %s%s%s)\n", bannerCmd, rawLines, elapsed, diagHint, recallHint)
				var fallback bool
				rendered, fallback = applyZeroInflationPass(cleanRaw, cleanLines, rendered, false)
				if fallback && logID != "" && cacheDir != "" {
					digest.RemoveWrapLog(cacheDir, logID)
				}
			}
		}
		if cacheDir != "" {
			digest.RecordWrapOutcome(cacheDir, wrapBranch, cmdClass, "", true)
		}
		if *record && !*noRecord {
			durMs := max(1, int(elapsed.Milliseconds()))
			recordDigestEventFast(ctx, wrapRepo, wrapCfg, wrapHeadSHA, wrapBranch, "wrap", cmdClass, cmdStr, &digest.Brief{
				RawLines:       max(rawLines, 1),
				OutLines:       max(1, strings.Count(rendered, "\n")),
				FailureClasses: map[model.FailureClass]int{},
			}, len(cleanRaw), rendered, explicitRecord, false, isSecretCmd, cmdTelemetryMeta{
				DurationMs:   durMs,
				PhaseMs:      map[string]int{"child": durMs},
				BudgetTokens: *budget,
				Truncated:    strings.Contains(rendered, "omitted to stay within token budget"),
			})
		}
		fmt.Print(rendered)
		return model.ExitOK
	}
	_ = mode

	exitCode := 1
	if ee, ok := errors.AsType[*exec.ExitError](err); ok {
		exitCode = exitCodeFromExecError(ee)
	} else if *timeoutFlag > 0 && runCtx.Err() == context.DeadlineExceeded {
		exitCode = 124
	} else if ctx.Err() != nil {
		// Interrupted/cancelled: still flush captured head/tail failure brief!
		exitCode = 130
	} else {
		fmt.Fprintf(os.Stderr, "loup wrap: failed to execute %q: %v\n", childArgs[0], err)
		return model.ExitRuntimeError
	}

	// HARD INVARIANT: Non-zero exit preserves exact exit code AND obeys Zero-Inflation Contract!
	brief := digest.ParseRawLog(raw)
	if len(brief.Failures) == 0 {
		lines := strings.Split(strings.TrimRight(cleanRaw, "\n"), "\n")
		if len(lines) > 40 {
			lines = lines[len(lines)-40:]
		}
		fc := model.FailTestAssertion
		brief.FailureClasses[fc]++
		brief.Failures = append(brief.Failures, digest.FailureItem{
			Source:       "wrap-exit",
			FailureClass: fc,
			Title:        fmt.Sprintf("Command exited with code %d: %s", exitCode, cmdStr),
			Details:      strings.Join(lines, "\n"),
			ReproCmd:     cmdStr,
		})
	} else {
		for i := range brief.Failures {
			if brief.Failures[i].ReproCmd == "" {
				brief.Failures[i].ReproCmd = cmdStr
			}
		}
	}

	// Short-log / silent-exit Zero-Inflation fast path (cleanLines <= 30): do NOT save .log.zst or build Repair Brief framing!
	shortLog := cleanLines <= wrapShortLogLineThreshold
	rendered := cleanRaw
	if cleanLines == 0 {
		rendered = fmt.Sprintf("loup wrap: command exited with code %d: %s\n", exitCode, cmdStr)
	}
	loopBroken := false
	primarySig := ""
	if len(brief.Failures) > 0 {
		primarySig = strings.TrimSpace(brief.Failures[0].Source + ":" + brief.Failures[0].Title)
		if brief.Failures[0].Source == "wrap-exit" && brief.Failures[0].Details != "" {
			if errLine := firstMeaningfulErrorLine(brief.Failures[0].Details); errLine != "" {
				primarySig += " | " + errLine
			}
		}
	}

	logID := ""
	if !shortLog {
		brief.EnrichWithSourceSnippetsDirs(workCWD, repoTop)
		rendered = brief.FormatTextWithBudget(*budget)
	}
	// Peek thrash strike count BEFORE writing `.log.zst` or `wrap-thrash-*.json` so Zero-Inflation
	// is evaluated against the FINAL rendered output (including pivot/hint/nudge + recall footer reserve),
	// guaranteeing zero dangling recall IDs in `wrap-thrash-*.json` and zero write+delete churn!
	wouldBreak := cacheDir != "" && primarySig != "" && digest.PeekWrapThrashStrike(cacheDir, wrapBranch, cmdClass, primarySig)+1 >= 3
	pivotSuffix := ""
	if cacheDir != "" && len(brief.Failures) > 0 {
		if wouldBreak {
			// Strike-3 Pivot Brief ALWAYS fires even on short failing logs (<= 30 lines) to break agent thrash loops!
			pivotSuffix = buildStrike3PivotBrief(repoTop, cacheDir, brief)
			if !shortLog {
				rendered += "\n" + digest.WrapThrashDiagnostic + "\n" + pivotSuffix
			}
		} else if !shortLog {
			if hint := buildStrike1MiniBrief(repoTop, cacheDir, brief); hint != "" {
				rendered += "\n" + hint
			} else if nudge := buildWrapImpactNudge(cacheDir, brief); nudge != "" {
				rendered += "\n" + nudge
			}
		}
	}
	const recallPlaceholder = "__LOUP_RECALL_ID__"
	recallFooter := ""
	if !shortLog && cacheDir != "" && len(raw) > 0 && !isSecretCmd {
		linesHint := "--tail 80"
		if len(brief.Failures) > 0 && brief.Failures[0].RawStartLine > 0 {
			lo := max(1, brief.Failures[0].RawStartLine-5)
			hi := max(lo, brief.Failures[0].RawEndLine+15)
			linesHint = fmt.Sprintf("--lines %d:%d", lo, hi)
		}
		recallFooter = fmt.Sprintf("\n[full log saved locally: `loup wrap recall %s %s` or `--grep <pattern>`]\n", recallPlaceholder, linesHint)
		rendered += recallFooter
	}
	var fellBackToRaw bool
	rendered, fellBackToRaw = applyZeroInflationFailureWithPivot(cleanRaw, cleanLines, rendered, wouldBreak, pivotSuffix)
	if !fellBackToRaw && recallFooter != "" {
		if savedID, sErr := digest.SaveWrapLogWithMeta(cacheDir, childArgs, raw, exitCode); sErr == nil && savedID != "" {
			logID = savedID
			rendered = strings.Replace(rendered, recallPlaceholder, logID, 1)
		} else {
			rendered = strings.TrimSuffix(rendered, recallFooter)
		}
	}
	if cacheDir != "" && primarySig != "" {
		reproForThrash := cmdStr
		if isSecretCmd {
			reproForThrash = ""
		}
		loopBroken, _ = digest.RecordWrapOutcomeWithMeta(cacheDir, wrapBranch, cmdClass, primarySig, reproForThrash, logID, false)
	}
	if brief.RawLines < rawLines {
		brief.RawLines = rawLines
	}
	brief.OutLines = max(1, strings.Count(rendered, "\n"))
	if *record && !*noRecord {
		durMs := max(1, int(elapsed.Milliseconds()))
		recordDigestEventFast(ctx, wrapRepo, wrapCfg, wrapHeadSHA, wrapBranch, "wrap", cmdClass, cmdStr, brief, len(cleanRaw), rendered, explicitRecord, loopBroken, isSecretCmd, cmdTelemetryMeta{
			DurationMs:   durMs,
			PhaseMs:      map[string]int{"child": durMs},
			BudgetTokens: *budget,
			Truncated:    strings.Contains(rendered, "truncated to --budget"),
		})
	}
	fmt.Print(rendered)
	return exitCode
}

func cmdWrapRecall(ctx context.Context, args []string) int {
	fs := flag.NewFlagSet("wrap recall", flag.ContinueOnError)
	linesFlag := fs.String("lines", "", "Line range A:B (1-indexed inclusive)")
	grepFlag := fs.String("grep", "", "Regex pattern to filter log lines")
	ignoreCase := fs.Bool("i", false, "Case-insensitive --grep matching")
	ctxFlag := fs.Int("C", 0, "Context lines before and after each --grep match")
	lastFlag := fs.Bool("last", false, "Recall the most recently saved wrap log")
	listFlag := fs.Bool("list", false, "List saved wrap logs (newest first)")
	tailFlag := fs.Int("tail", 80, "Show last N lines (default 80)")
	budgetFlag := fs.Int("budget", 2500, "Max recalled output budget in tokens (~4 chars/token, default 2500)")
	args = reorderFlags(args, map[string]bool{"lines": true, "grep": true, "C": true, "tail": true, "budget": true})
	if err := fs.Parse(args); err != nil {
		return model.ExitRuntimeError
	}
	if !*listFlag && !*lastFlag && fs.NArg() < 1 {
		fmt.Fprintln(os.Stderr, "usage: loup wrap recall <id | --last | --list> [--lines A:B | --grep <pat> [-i] [-C N] | --tail N] [--budget N]")
		return model.ExitRuntimeError
	}
	cwd, err := os.Getwd()
	if err != nil {
		fmt.Fprintf(os.Stderr, "loup wrap recall: %v\n", err)
		return model.ExitRuntimeError
	}
	repo, headSHA, err := gitrepo.OpenFast(ctx, cwd)
	if err != nil {
		fmt.Fprintf(os.Stderr, "loup wrap recall: %v\n", err)
		return model.ExitRuntimeError
	}
	if *listFlag {
		logs, lErr := digest.ListWrapLogs(repo.CacheDir())
		if lErr != nil {
			fmt.Fprintf(os.Stderr, "loup wrap recall --list: %v\n", lErr)
			return model.ExitRuntimeError
		}
		if len(logs) == 0 {
			fmt.Println("loup wrap recall: no saved wrap logs")
			return model.ExitOK
		}
		for _, l := range logs {
			fmt.Printf("%s  exit=%d  lines=%d  cmd=%s  saved=%s\n", l.ID, l.ExitCode, l.RawLines, l.CmdClass, l.SavedAt.Format(time.RFC3339))
		}
		return model.ExitOK
	}
	logID := ""
	if *lastFlag {
		latest, lErr := digest.LatestWrapLogID(repo.CacheDir())
		if lErr != nil {
			fmt.Fprintf(os.Stderr, "loup wrap recall --last: %v\n", lErr)
			return model.ExitRuntimeError
		}
		logID = latest
	} else {
		logID = fs.Arg(0)
	}
	startLine, endLine := 0, 0
	if *linesFlag != "" {
		a, b, ok := strings.Cut(*linesFlag, ":")
		if !ok {
			fmt.Fprintln(os.Stderr, "loup wrap recall: --lines expects A:B (e.g. 1:80)")
			return model.ExitRuntimeError
		}
		var e1, e2 error
		startLine, e1 = strconv.Atoi(strings.TrimSpace(a))
		endLine, e2 = strconv.Atoi(strings.TrimSpace(b))
		if e1 != nil || e2 != nil || startLine <= 0 || endLine < startLine {
			fmt.Fprintln(os.Stderr, "loup wrap recall: invalid --lines range")
			return model.ExitRuntimeError
		}
	}
	grepPat := *grepFlag
	if *ignoreCase && grepPat != "" && !strings.HasPrefix(grepPat, "(?i)") {
		grepPat = "(?i)" + grepPat
	}
	maxChars := max(400, *budgetFlag*4)
	out, err := digest.RecallWrapLogWithContext(repo.CacheDir(), logID, startLine, endLine, grepPat, *ctxFlag, *tailFlag, maxChars)
	if err != nil {
		fmt.Fprintf(os.Stderr, "loup wrap recall: %v\n", err)
		return model.ExitRuntimeError
	}
	if len(out) > 0 {
		cfg, _ := config.Load(repo.TopLevel)
		if os.Getenv("CI") == "" {
			config.ApplyLocalOverrides(&cfg, repo.CacheDir())
		}
		config.NormalizeAndApplyEnv(&cfg)
		if cfg.Analytics.Enabled {
			recallOf := ""
			if meta, ok := digest.LoadWrapLogMeta(repo.CacheDir(), logID); ok {
				recallOf = meta.CmdClass
			}
			_ = analytics.AppendRunEvent(sharedRunsDir(repo), model.CommitRunEvent{
				SchemaVersion:     1,
				Timestamp:         time.Now().UTC(),
				Branch:            resolveTelemetryBranch(repo),
				CommitSHA:         headSHA,
				Source:            "wrap_recall",
				CmdClass:          "wrap_recall",
				RecallOf:          recallOf,
				Passed:            true,
				DigestOutLines:    max(1, strings.Count(out, "\n")),
				TokensInjectedEst: max(1, (len(out)+3)/4),
			})
		}
	}
	fmt.Print(out)
	return model.ExitOK
}

// rewriteCanonicalDigestArgs maps `--digest [<fmt>:]<path|->` into the corresponding `cmdDigest` flag.
func rewriteCanonicalDigestArgs(args []string, idx int) []string {
	val := ""
	nextIdx := idx + 1
	if after, ok := strings.CutPrefix(args[idx], "--digest="); ok {
		val = after
	} else if nextIdx < len(args) && (args[nextIdx] == "-" || !strings.HasPrefix(args[nextIdx], "-")) {
		val = args[nextIdx]
		nextIdx++
	}
	out := make([]string, 0, len(args))
	out = append(out, args[:idx]...)
	val = strings.TrimSpace(val)
	if val == "" || val == "-" {
		out = append(out, "--stdin")
	} else if fmtName, pathVal, hasColon := strings.Cut(val, ":"); hasColon && !strings.ContainsAny(fmtName, `/\.`) && len(fmtName) > 1 {
		switch strings.ToLower(fmtName) {
		case "sarif", "junit", "go-test-json", "squawk", "oasdiff", "ast-grep", "trufflehog", "biome", "from-gh":
			out = append(out, "--"+strings.ToLower(fmtName), pathVal)
		default:
			out = append(out, "--sarif", val)
		}
	} else {
		low := strings.ToLower(val)
		switch {
		case strings.HasSuffix(low, ".sarif") || strings.HasSuffix(low, ".sarif.json"):
			out = append(out, "--sarif", val)
		case strings.HasSuffix(low, ".xml"):
			out = append(out, "--junit", val)
		default:
			out = append(out, "--sarif", val)
		}
	}
	if nextIdx < len(args) {
		out = append(out, args[nextIdx:]...)
	}
	return out
}

func cmdWrapDiscover(ctx context.Context, args []string) int {
	fs := flag.NewFlagSet("wrap discover", flag.ContinueOnError)
	if err := fs.Parse(args); err != nil {
		return model.ExitRuntimeError
	}
	repo, _, err := openRepoAndConfig(ctx)
	if err != nil {
		fmt.Fprintf(os.Stderr, "loup wrap discover: %v\n", err)
		return model.ExitRuntimeError
	}
	events, err := loadRepoRunEvents(repo)
	if err != nil {
		fmt.Fprintf(os.Stderr, "loup wrap discover: %v\n", err)
		return model.ExitRuntimeError
	}
	type agg struct {
		cls         string
		runs        int
		rawLines    int
		outLines    int
		tokensSaved int
	}
	byCls := make(map[string]*agg)
	for _, ev := range events {
		if ev.Source != "wrap" && ev.Source != "test" && ev.Source != "digest" {
			continue
		}
		cls := cmp.Or(ev.CmdClass, ev.Source)
		a := byCls[cls]
		if a == nil {
			a = &agg{cls: cls}
			byCls[cls] = a
		}
		a.runs++
		a.rawLines += ev.DigestRawLines
		a.outLines += ev.DigestOutLines
		a.tokensSaved += ev.TokensSavedEst
	}
	if len(byCls) == 0 {
		fmt.Println("loup wrap discover: no wrap telemetry yet. Run `loup wrap -- <cmd>` or enable `hooks.auto_wrap = true`.")
		return model.ExitOK
	}
	list := make([]*agg, 0, len(byCls))
	for _, a := range byCls {
		list = append(list, a)
	}
	slices.SortFunc(list, func(a, b *agg) int {
		if c := cmp.Compare(b.tokensSaved, a.tokensSaved); c != 0 {
			return c
		}
		return cmp.Compare(a.cls, b.cls)
	})
	fmt.Println("=== LOUP WRAP DISCOVER (Command Class ROI & Filter Candidates) ===")
	for _, a := range list {
		pct := 0.0
		if a.rawLines > 0 {
			pct = float64(max(0, a.rawLines-a.outLines)) / float64(a.rawLines) * 100
		}
		fmt.Printf("  %-20s runs=%-4d raw=%-6d out=%-5d saved~%d tok (%.0f%% reduction)\n",
			a.cls, a.runs, a.rawLines, a.outLines, a.tokensSaved, pct)
	}
	return model.ExitOK
}

func recordDigestEvent(ctx context.Context, source, cmdClass, cmdTarget string, brief *digest.Brief, rawBytes int, rendered string, logErrors bool, loopBroken bool) {
	recordDigestEventFast(ctx, nil, nil, "", "", source, cmdClass, cmdTarget, brief, rawBytes, rendered, logErrors, loopBroken, false)
}

// headTailBuffer safely captures up to headLimit + tailLimit bytes (mutex-protected),
// preserving BOTH early build headers and final crash/failure tails on >32 MB logs!
type headTailBuffer struct {
	mu        sync.Mutex
	head      bytes.Buffer
	headLimit int
	tail      []byte
	tailLimit int
	truncated bool
	lines     int
	lastByte  byte
	hasBytes  bool
}

func newHeadTailBuffer(headLimit, tailLimit int) *headTailBuffer {
	return &headTailBuffer{headLimit: headLimit, tailLimit: tailLimit}
}

func (b *headTailBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	origLen := len(p)
	if origLen == 0 {
		return 0, nil
	}
	b.lines += bytes.Count(p, []byte{'\n'})
	b.lastByte = p[origLen-1]
	b.hasBytes = true

	rem := b.headLimit - b.head.Len()
	if rem > 0 {
		if len(p) <= rem {
			b.head.Write(p)
			return origLen, nil
		}
		b.head.Write(p[:rem])
		p = p[rem:]
	}
	if b.tailLimit <= 0 {
		b.truncated = true
		return origLen, nil
	}
	if len(p) >= b.tailLimit {
		b.truncated = true
		b.tail = append(b.tail[:0], p[len(p)-b.tailLimit:]...)
	} else {
		b.tail = append(b.tail, p...)
		if len(b.tail) > b.tailLimit {
			b.truncated = true
			overflow := len(b.tail) - b.tailLimit
			copy(b.tail, b.tail[overflow:])
			b.tail = b.tail[:b.tailLimit]
		}
	}
	return origLen, nil
}

func (b *headTailBuffer) TotalLines() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.hasBytes && b.lastByte != '\n' {
		return b.lines + 1
	}
	return b.lines
}

func (b *headTailBuffer) Bytes() []byte {
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.tail) == 0 {
		return bytes.Clone(b.head.Bytes())
	}
	var out bytes.Buffer
	out.Write(b.head.Bytes())
	if b.truncated {
		out.WriteString("\n... (middle output omitted by loup wrap 32MB cap) ...\n")
	}
	out.Write(b.tail)
	return out.Bytes()
}

// summarizeWrapPassDiagnostics scans exit-0 Gate Mode output (ANSI-stripped) for test pass counts
// and silent regressions (compiler warnings, skipped tests, or true zero-test runs when 0 tests passed).
func summarizeWrapPassDiagnostics(raw []byte) string {
	if len(raw) == 0 {
		return ""
	}
	clean := digest.StripANSI(strings.ReplaceAll(string(raw), "\r\n", "\n"))
	warns, skips, noTests, passedPkgs, passedTests := 0, 0, 0, 0, 0
	for line := range strings.SplitSeq(clean, "\n") {
		tr := strings.TrimSpace(line)
		low := strings.ToLower(tr)
		if low == "" {
			continue
		}
		if strings.HasPrefix(line, "ok\t") || strings.HasPrefix(low, "ok  \t") {
			passedPkgs++
		}
		if strings.Contains(low, "--- pass:") {
			passedTests++
		}
		if idx := strings.Index(low, " passed"); idx > 0 {
			numEnd := idx
			numStart := numEnd
			for numStart > 0 && low[numStart-1] >= '0' && low[numStart-1] <= '9' {
				numStart--
			}
			if numStart < numEnd {
				if n, err := strconv.Atoi(low[numStart:numEnd]); err == nil && n > 0 {
					passedTests += n
				}
			}
		}
		if strings.Contains(low, "warning:") || strings.HasPrefix(low, "warning[") {
			warns++
		}
		if strings.Contains(low, "--- skip:") || strings.Contains(low, " skipped") || strings.HasPrefix(low, "skipped ") {
			skips++
		}
		if strings.Contains(low, "[no test files]") || strings.Contains(low, "0 passed") || strings.Contains(low, "no tests ran") || strings.Contains(low, "no tests to run") || strings.Contains(low, "collected 0 items") {
			noTests++
		}
	}
	var parts []string
	if passedTests > 0 {
		parts = append(parts, fmt.Sprintf("%d passed", passedTests))
	} else if passedPkgs > 0 {
		parts = append(parts, fmt.Sprintf("%d pkg ok", passedPkgs))
	}
	if warns > 0 {
		parts = append(parts, fmt.Sprintf("%d warning(s)", warns))
	}
	if skips > 0 {
		parts = append(parts, fmt.Sprintf("%d skipped", skips))
	}
	if noTests > 0 && passedTests == 0 && passedPkgs == 0 {
		parts = append(parts, "0 tests ran!")
	}
	if len(parts) == 0 {
		return ""
	}
	return " | " + strings.Join(parts, ", ")
}

func firstMeaningfulErrorLine(details string) string {
	for line := range strings.SplitSeq(strings.ReplaceAll(details, "\r\n", "\n"), "\n") {
		t := strings.TrimSpace(line)
		if t == "" {
			continue
		}
		low := strings.ToLower(t)
		if strings.Contains(low, "error") || strings.Contains(low, "fail") || strings.Contains(low, "panic") ||
			strings.Contains(low, "exception") || strings.Contains(low, "fatal") || strings.Contains(low, "denied") {
			return t
		}
	}
	for line := range strings.SplitSeq(strings.ReplaceAll(details, "\r\n", "\n"), "\n") {
		if t := strings.TrimSpace(line); t != "" {
			return t
		}
	}
	return ""
}

// loadHeadWrapFiltersCached reads HEAD:.loup/filters.toml once per HEAD SHA using a single overwritten
// `<cacheDir>/filters-head.cache` file (zero `filters-head-<sha>.cache` clutter across commits!).
func loadHeadWrapFiltersCached(ctx context.Context, repo *gitrepo.Repo, cacheDir, headSHA string) []byte {
	if repo == nil {
		return nil
	}
	if cacheDir != "" && len(headSHA) >= 8 {
		cachePath := filepath.Join(cacheDir, "filters-head.cache")
		header := "#head:" + headSHA + "\n"
		if raw, err := os.ReadFile(cachePath); err == nil && strings.HasPrefix(string(raw), header) {
			body := raw[len(header):]
			if string(body) == "__LOUP_NONE__" {
				return nil
			}
			return body
		}
		data, err := repo.ShowFile(ctx, headSHA, ".loup/filters.toml")
		if ctx.Err() != nil {
			return nil
		}
		_ = os.MkdirAll(cacheDir, 0o700)
		if err != nil || len(data) == 0 {
			_ = model.AtomicWriteFile(cachePath, []byte(header+"__LOUP_NONE__"), 0o600)
			return nil
		}
		_ = model.AtomicWriteFile(cachePath, append([]byte(header), data...), 0o600)
		return data
	}
	data, _ := repo.ShowFile(ctx, "HEAD", ".loup/filters.toml")
	return data
}
