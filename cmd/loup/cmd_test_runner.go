package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/config"
	"github.com/seaG7/Loup/internal/digest"
	"github.com/seaG7/Loup/internal/gitrepo"
	"github.com/seaG7/Loup/internal/graph"
	"github.com/seaG7/Loup/internal/model"
	"github.com/seaG7/Loup/internal/verify"
)

// cmdTest implements `loup test [--base <ref>] [--dry-run] [--list] [--keep-going] [--allow-wrappers] [--budget N] [--no-record]`:
// computes diff-scoped paired tests via CSR symbol blast radius and runs each structured command directly
// via exec.CommandContext (zero shell string parsing, monorepo per-package Dir, bounded buffer + heartbeat,
// and BaseRef wrapper trust verification!) with Loup wrap compression on PASS / Repair Brief on FAIL.
func cmdTest(ctx context.Context, args []string) int {
	cmdStart := time.Now()
	if len(args) > 0 && args[0] == "changed" {
		// Route `loup test changed --dry-run` / `--list` cleanly into unified `cmdTest` instead of failing in legacy cmdChanged!
		useUnified := false
		for _, a := range args[1:] {
			if a == "--dry-run" || a == "-dry-run" || strings.HasPrefix(a, "--dry-run=") || strings.HasPrefix(a, "-dry-run=") ||
				a == "--list" || a == "-list" || strings.HasPrefix(a, "--list=") || strings.HasPrefix(a, "-list=") {
				useUnified = true
				break
			}
		}
		if !useUnified {
			return cmdChanged(ctx, args[1:])
		}
		args = args[1:]
	}
	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	baseFlag := fs.String("base", "", "Base git ref (default: working tree against HEAD or merge-base)")
	dryRun := fs.Bool("dry-run", false, "Print selected test files and commands without executing them")
	listOnly := fs.Bool("list", false, "Print selected paired test file paths (1 per line) without executing them")
	failedOnly := fs.Bool("failed", false, "Re-run ONLY previously failed tests recorded from the last failing `loup test` run")
	failFast := fs.Bool("fail-fast", false, "Pass ecosystem fail-fast flag (-failfast / -x / --bail=1) to stop on first failing test")
	keepGoing := fs.Bool("keep-going", false, "Continue running remaining test suites after a failure instead of stopping on the first failure")
	allowWrappers := fs.Bool("allow-wrappers", false, "Allow executing modified local repo wrappers (./gradlew, ./mvnw)")
	timeoutFlag := fs.Duration("timeout", 0, "Optional per-suite test execution timeout (e.g. 2m, 60s)")
	budget := fs.Int("budget", 1500, "Max token budget for failure Repair Brief (~4 chars/token)")
	noRecord := fs.Bool("no-record", false, "Skip local runs.jsonl telemetry recording")
	// Split `-- <extra-args>` passthrough before flag parsing so `loup test -- -v -run TestFoo` works!
	var extraTestArgs []string
	for i, a := range args {
		if a == "--" {
			extraTestArgs = append([]string(nil), args[i+1:]...)
			args = args[:i]
			break
		}
	}
	args = reorderFlags(args, map[string]bool{"base": true, "budget": true, "timeout": true})
	if code, ok := parseFlags(fs, args); !ok {
		return code
	}

	repo, cfg, err := openRepoAndConfig(ctx)
	if err != nil {
		fmt.Fprintf(os.Stderr, "loup test: %v\n", err)
		return model.ExitRuntimeError
	}

	var specs []graph.TestCommand
	var pairedTests []string
	var diffBase string
	var trustedCfg config.Config
	if *failedOnly {
		failedState, fErr := loadLastFailedTests(repo.CacheDir())
		curBranch := resolveTelemetryBranch(repo)
		if fErr != nil || failedState == nil || len(failedState.Suites) == 0 {
			fmt.Println("loup test --failed: no recent failed tests recorded.")
			return model.ExitOK
		}
		if failedState.Branch != "" && curBranch != "" && failedState.Branch != curBranch {
			fmt.Printf("loup test --failed: recorded failures belong to branch %q (current: %q) — run `loup test` first.\n", failedState.Branch, curBranch)
			return model.ExitOK
		}
		var baseCode int
		diffBase, _, baseCode = resolveDiffBaseOnly(ctx, repo, cfg, *baseFlag)
		if baseCode != -1 {
			return baseCode
		}
		trustedCfg = verify.LoadTrustedPolicyConfig(ctx, repo, diffBase, cfg)
		specs = buildFailedTestSpecs(failedState)
		for _, s := range failedState.Suites {
			pairedTests = append(pairedTests, s.TestFiles...)
			pairedTests = append(pairedTests, s.Packages...)
		}
	} else {
		// Fast fail-closed early-exit for single-unit non-CLI stacks (e.g. Unity/Godot/Unreal) BEFORE DiffWorkingTree!
		// Validates `--base` and unconditionally loads trusted BaseRef `verify.test_cmd` (never gated on disk loup.toml!).
		topo := config.DiscoverWorkspace(repo.TopLevel)
		var preloadedTrustedCfg *config.Config
		if !topo.HasCLITestRunner && len(topo.Units) <= 1 {
			var baseCode int
			diffBase, _, baseCode = resolveDiffBaseOnly(ctx, repo, cfg, *baseFlag)
			if baseCode != -1 {
				return baseCode
			}
			tc := verify.LoadTrustedPolicyConfig(ctx, repo, diffBase, cfg)
			preloadedTrustedCfg = &tc
			if strings.TrimSpace(tc.Verify.TestCmd) == "" {
				if !*listOnly {
					fmt.Printf("loup test: %s project detected (no CLI test runner; run tests in the %s editor/runner).\n", topo.Kind, topo.Kind)
				}
				return model.ExitOK
			}
		}

		var changes []gitrepo.FileChange
		var code int
		changes, diffBase, _, _, code = resolveDiffChanges(ctx, repo, cfg, *baseFlag, false)
		if code != -1 {
			return code
		}
		if len(changes) == 0 {
			if !*listOnly {
				fmt.Println("loup test: 0 changed files — nothing to test.")
			}
			return model.ExitOK
		}

		changedPaths := make([]string, 0, len(changes))
		changedSet := make(map[string]bool, len(changes))
		for _, ch := range changes {
			changedPaths = append(changedPaths, ch.Path)
			changedSet[filepath.ToSlash(ch.Path)] = true
		}

		// Honor optional trusted BaseRef `verify.test_cmd` from loup.toml BEFORE early-exiting multi-unit non-CLI stacks!
		if preloadedTrustedCfg != nil {
			trustedCfg = *preloadedTrustedCfg
		} else {
			trustedCfg = verify.LoadTrustedPolicyConfig(ctx, repo, diffBase, cfg)
		}
		customCmd := strings.TrimSpace(trustedCfg.Verify.TestCmd)
		if customCmd == "" {
			allNonCode := true
			for _, cp := range changedPaths {
				if !isNonCodeDocOrConfigPath(cp) {
					allNonCode = false
					break
				}
			}
			if allNonCode {
				if !*listOnly {
					fmt.Printf("loup test: no paired tests matched %d non-code changed file(s).\n", len(changedPaths))
				}
				return model.ExitOK
			}
			allNoCLI := false
			noCLIKind := ""
			for _, cp := range changedPaths {
				if isNonCodeDocOrConfigPath(cp) {
					continue
				}
				if u, ok := topo.UnitForPath(cp); ok && !u.HasCLITestRunner {
					allNoCLI = true
					if noCLIKind == "" {
						noCLIKind = string(u.Kind)
					}
					continue
				}
				allNoCLI = false
				break
			}
			if allNoCLI && noCLIKind != "" {
				if !*listOnly {
					fmt.Printf("loup test: %s unit detected for changed file(s) (no CLI test runner; run tests in the %s editor/runner).\n", noCLIKind, noCLIKind)
				}
				return model.ExitOK
			}
		}

		// Skip full-repo indexRepoWithOpts when `verify.test_cmd` is a static command (no `{files}` / `{packages}` placeholders)!
		customNeedsSelection := strings.Contains(customCmd, "{files}") || strings.Contains(customCmd, "{packages}")
		if customCmd == "" || customNeedsSelection {
			pairedTests = selectPairedTestTargets(ctx, repo, changes, changedPaths, changedSet, false)
		}
		specs = graph.InferTestCommandSpecsWithDirect(repo.TopLevel, pairedTests, changedSet)
		if customCmd != "" {
			if parts := expandCustomTestCmdTemplate(customCmd, pairedTests); len(parts) > 0 {
				bin := parts[0]
				isLocalScript := strings.HasPrefix(bin, "./") || strings.ContainsAny(bin, `/\`)
				specs = []graph.TestCommand{{Bin: bin, Args: parts[1:], UsesLocalWrapper: isLocalScript}}
			} else if customNeedsSelection && len(pairedTests) == 0 {
				specs = nil
			}
		}
		if len(specs) == 0 && !*listOnly {
			fmt.Printf("loup test: no paired tests matched %d changed file(s).\n", len(changedPaths))
			return model.ExitOK
		}
	}
	if *failFast {
		for i := range specs {
			specs[i] = applyFailFastFlag(specs[i])
		}
	}
	if len(extraTestArgs) > 0 {
		for i := range specs {
			specs[i].Args = append(specs[i].Args, extraTestArgs...)
		}
	}
	if *listOnly {
		for _, pt := range pairedTests {
			fmt.Println(pt)
		}
		return model.ExitOK
	}
	if len(specs) == 0 {
		fmt.Println("loup test: no test commands selected.")
		return model.ExitOK
	}
	if *dryRun {
		fmt.Printf("loup test --dry-run (%d paired test file(s), %d command(s)):\n", len(pairedTests), len(specs))
		for _, spec := range specs {
			fmt.Printf("  $ %s\n", spec.ShellString())
		}
		return model.ExitOK
	}

	wrapBranch := resolveTelemetryBranch(repo)
	testHeadSHA := ""
	if _, sha, fErr := gitrepo.OpenFast(ctx, repo.TopLevel); fErr == nil {
		testHeadSHA = sha
	}
	cacheDir := repo.CacheDir()

	firstFailCode := 0
	passedSuites := 0
	failedSuites := 0
	var failedRecords []FailedSuiteRecord
	for specIdx, spec := range specs {
		if spec.UsesLocalWrapper && !*allowWrappers {
			if !isLocalWrapperCleanAgainstBase(ctx, repo, diffBase, spec.Dir, spec.Bin) {
				fmt.Fprintf(os.Stderr, "loup test: refusing to execute modified/untrusted local wrapper %q (against base %q) without --allow-wrappers\n",
					path.Join(spec.Dir, strings.TrimPrefix(filepath.ToSlash(spec.Bin), "./")), diffBase)
				return model.ExitRuntimeError
			}
		}

		cmdStr := spec.ShellString()
		fullArgs := append([]string{spec.Bin}, spec.Args...)
		_, cmdClass := digest.ClassifyCommand(fullArgs)

		workDir := repo.TopLevel
		if spec.Dir != "" {
			workDir = filepath.Join(repo.TopLevel, filepath.FromSlash(spec.Dir))
		}
		execBin := spec.Bin
		execArgs := spec.Args
		if spec.UsesLocalWrapper {
			// Resolve explicit path inside workDir to avoid Go's exec.ErrDot on Windows/POSIX!
			execBin = filepath.Join(workDir, filepath.FromSlash(strings.TrimPrefix(filepath.ToSlash(spec.Bin), "./")))
		} else if spec.Bin == "pytest" {
			if venvPytest := resolveUntrackedLocalVenvPytest(ctx, repo, workDir, repo.TopLevel); venvPytest != "" {
				execBin = venvPytest
			} else if _, lpErr := exec.LookPath("pytest"); lpErr != nil {
				// Stdlib fallback when pytest is not installed: run `python -m unittest` / `python3 -m unittest`!
				// On Windows, check `python` FIRST to avoid Microsoft Store's WindowsApps\python3.exe stub (exit 9009).
				pyBin := "python3"
				if runtime.GOOS == "windows" {
					if _, pErr := exec.LookPath("python"); pErr == nil {
						pyBin = "python"
					}
				} else if _, p3Err := exec.LookPath(pyBin); p3Err != nil {
					pyBin = "python"
				}
				execBin = pyBin
				execArgs = append([]string{"-m", "unittest"}, spec.Args...)
				cmdStr = (graph.TestCommand{Dir: spec.Dir, Bin: execBin, Args: execArgs}).ShellString()
			}
		}

		start := time.Now()
		runCtx := ctx
		var runCancel context.CancelFunc
		if *timeoutFlag > 0 {
			runCtx, runCancel = context.WithTimeout(ctx, *timeoutFlag)
		}
		cmd := exec.CommandContext(runCtx, execBin, execArgs...)
		cmd.Dir = workDir
		cmd.Env = append(os.Environ(), "LOUP_IN_WRAP=1")
		if trustedCfg.IsOffline() && strings.EqualFold(filepath.Base(spec.Bin), "uv") {
			cmd.Env = append(cmd.Env, "UV_OFFLINE=1")
		}
		cmd.WaitDelay = 3 * time.Second
		buf := newHeadTailBuffer(16*1024*1024, 2*1024*1024)
		cmd.Stdout = buf
		cmd.Stderr = buf

		doneCh := make(chan struct{})
		startWrapWatchdog(doneCh, start, cmdStr, buf)

		runErr := gitrepo.RunCmdWithTreeKill(runCtx, cmd)
		close(doneCh)
		timedOut := *timeoutFlag > 0 && runCtx.Err() == context.DeadlineExceeded
		if runCancel != nil {
			runCancel()
		}
		elapsed := time.Since(start)

		raw := buf.Bytes()
		rawLines := buf.TotalLines()
		exitCode := 0
		if runErr != nil {
			var ee *exec.ExitError
			if errors.As(runErr, &ee) {
				exitCode = exitCodeFromExecError(ee)
			} else if timedOut {
				exitCode = 124
			} else if ctx.Err() != nil {
				exitCode = 130
			} else {
				fmt.Fprintf(os.Stderr, "loup test: exec %s: %v\n", spec.Bin, runErr)
				return model.ExitRuntimeError
			}
		}

		cleanRaw, cleanLines := cleanRawWrapOutput(raw)
		if exitCode == 0 {
			_, _ = digest.RecordWrapOutcome(cacheDir, wrapBranch, cmdClass, "", true)
			stats := summarizeWrapPassDiagnostics(raw)
			rendered := fmt.Sprintf("loup test PASS: %s (%d raw lines%s, %s)\n", cmdStr, rawLines, stats, elapsed.Round(time.Millisecond))
			rendered, _ = applyZeroInflationPass(cleanRaw, cleanLines, rendered, false)
			if !*noRecord {
				brief := &digest.Brief{RawLines: rawLines, OutLines: max(1, strings.Count(rendered, "\n")), FailureClasses: map[model.FailureClass]int{}}
				childMs := max(1, int(elapsed.Milliseconds()))
				recordDigestEventFast(ctx, repo, &cfg, testHeadSHA, wrapBranch, "test", "test:"+cmdClass, cmdStr, brief, len(cleanRaw), rendered, false, false, digest.IsSecretBearingCommand(fullArgs), cmdTelemetryMeta{
					DurationMs:   max(1, int(time.Since(cmdStart).Milliseconds())),
					PhaseMs:      map[string]int{"child": childMs},
					BudgetTokens: *budget,
				})
			}
			fmt.Print(rendered)
			passedSuites++
			continue
		}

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
				} else if spec.Dir != "" && !strings.HasPrefix(brief.Failures[i].ReproCmd, "cd ") {
					brief.Failures[i].ReproCmd = "cd " + spec.Dir + " && " + brief.Failures[i].ReproCmd
				}
			}
		}
		shortLog := cleanLines <= wrapShortLogLineThreshold
		loopBroken := false
		primarySig := digest.BuildPrimaryThrashSignature(brief)
		if cacheDir != "" && len(raw) > 0 && !digest.IsSecretBearingCommand(fullArgs) {
			saveLastErrorLogWithBranch(cacheDir, wrapBranch, raw)
		}
		failedRecords = append(failedRecords, extractFailedSuiteRecord(spec, raw))
		rendered := cleanRaw
		if cleanLines == 0 {
			rendered = fmt.Sprintf("loup test: command exited with code %d: %s\n", exitCode, cmdStr)
		}
		logID := ""
		if !shortLog {
			brief.EnrichWithSourceSnippetsDirs(workDir, repo.TopLevel)
			rendered = brief.FormatTextWithBudget(*budget)
		}
		wouldBreak := cacheDir != "" && primarySig != "" && digest.WouldTriggerWrapThrash(cacheDir, wrapBranch, cmdClass, primarySig)
		pivotSuffix := ""
		if wouldBreak && cacheDir != "" && len(brief.Failures) > 0 {
			pivotSuffix = buildStrike3PivotBrief(repo.TopLevel, cacheDir, brief)
		}
		if !shortLog {
			if cacheDir != "" && len(brief.Failures) > 0 {
				if wouldBreak {
					rendered += "\n" + digest.WrapThrashDiagnostic + "\n" + pivotSuffix
				} else if mini := buildStrike1MiniBrief(repo.TopLevel, cacheDir, brief); mini != "" {
					rendered += "\n" + mini
				}
			}
		}
		const testRecallPlaceholder = "__LOUP_RECALL_ID__"
		recallFooter := ""
		if !shortLog && cacheDir != "" && len(raw) > 0 && !digest.IsSecretBearingCommand(fullArgs) {
			linesHint := "--tail 80"
			if len(brief.Failures) > 0 && brief.Failures[0].RawStartLine > 0 {
				lo := max(1, brief.Failures[0].RawStartLine-5)
				hi := max(lo, brief.Failures[0].RawEndLine+15)
				linesHint = fmt.Sprintf("--lines %d:%d", lo, hi)
			}
			recallFooter = fmt.Sprintf("\n[full log saved locally: `loup wrap recall %s %s` or `--grep <pattern>`]\n", testRecallPlaceholder, linesHint)
			rendered += recallFooter
		}
		var fellBackToRaw bool
		rendered, fellBackToRaw = applyZeroInflationFailureWithPivot(cleanRaw, cleanLines, rendered, wouldBreak, pivotSuffix)
		if !fellBackToRaw && recallFooter != "" {
			if savedID, sErr := digest.SaveWrapLogWithMeta(cacheDir, fullArgs, raw, exitCode); sErr == nil && savedID != "" {
				logID = savedID
				rendered = strings.Replace(rendered, testRecallPlaceholder, logID, 1)
			} else {
				rendered = strings.TrimSuffix(rendered, recallFooter)
			}
		}
		if cacheDir != "" && primarySig != "" {
			reproForThrash := cmdStr
			if digest.IsSecretBearingCommand(fullArgs) {
				reproForThrash = ""
			}
			loopBroken, _ = digest.RecordWrapOutcomeWithMeta(cacheDir, wrapBranch, cmdClass, primarySig, reproForThrash, logID, false)
		}
		if brief.RawLines < rawLines {
			brief.RawLines = rawLines
		}
		brief.OutLines = max(1, strings.Count(rendered, "\n"))
		if !*noRecord {
			childMs := max(1, int(elapsed.Milliseconds()))
			recordDigestEventFast(ctx, repo, &cfg, testHeadSHA, wrapBranch, "test", "test:"+cmdClass, cmdStr, brief, len(cleanRaw), rendered, false, loopBroken, digest.IsSecretBearingCommand(fullArgs), cmdTelemetryMeta{
				DurationMs:   max(1, int(time.Since(cmdStart).Milliseconds())),
				PhaseMs:      map[string]int{"child": childMs},
				BudgetTokens: *budget,
				Truncated:    strings.Contains(rendered, "truncated to --budget"),
			})
		}
		fmt.Print(rendered)
		failedSuites++
		if firstFailCode == 0 {
			firstFailCode = exitCode
		}
		if !*keepGoing {
			if len(failedRecords) > 0 && cacheDir != "" {
				saveLastFailedTests(cacheDir, LastFailedTestsState{Branch: wrapBranch, Suites: failedRecords})
			}
			if rem := len(specs) - specIdx - 1; rem > 0 {
				fmt.Fprintf(os.Stderr, "loup test: stopped on first failure (%d remaining suite(s) skipped; pass --keep-going to run all suites)\n", rem)
			}
			return exitCode
		}
	}
	if failedSuites > 0 {
		if len(failedRecords) > 0 && cacheDir != "" {
			saveLastFailedTests(cacheDir, LastFailedTestsState{Branch: wrapBranch, Suites: failedRecords})
		}
		fmt.Fprintf(os.Stderr, "loup test summary: %d passed, %d failed\n", passedSuites, failedSuites)
		return firstFailCode
	}
	if cacheDir != "" {
		clearLastFailedTests(cacheDir)
		clearLastErrorLog(cacheDir)
	}
	return model.ExitOK
}

func isSlowOrNonUnitTestPath(relPath string) bool {
	p := "/" + strings.ToLower(strings.ReplaceAll(filepath.ToSlash(relPath), `\`, "/"))
	if strings.HasPrefix(p, "/eval/") || strings.HasPrefix(p, "/evals/") {
		return true
	}
	for _, seg := range []string{"/bench/", "/benchmarks/", "/e2e/", "/playwright/", "/cypress/"} {
		if strings.Contains(p, seg) {
			return true
		}
	}
	base := path.Base(p)
	return strings.Contains(base, ".e2e.") || strings.Contains(base, ".playwright.") || strings.Contains(base, ".cy.")
}

// resolveUntrackedLocalVenvPytest safely resolves a local `.venv`/`venv` pytest executable strictly
// at execution time when it is a regular non-symlink file AND NOT git-tracked (preventing PR-committed
// `.venv/bin/pytest` RCE bypasses while letting local developer virtualenvs run cleanly!).
func resolveUntrackedLocalVenvPytest(ctx context.Context, repo *gitrepo.Repo, workDir, repoRoot string) string {
	var sub string
	if runtime.GOOS == "windows" {
		sub = filepath.Join("Scripts", "pytest.exe")
	} else {
		sub = filepath.Join("bin", "pytest")
	}
	checkVenvDir := func(vDir string) string {
		vInfo, err := os.Lstat(vDir)
		if err != nil || !vInfo.IsDir() || vInfo.Mode()&os.ModeSymlink != 0 {
			return ""
		}
		cand := filepath.Join(vDir, sub)
		bInfo, bErr := os.Lstat(cand)
		if bErr != nil || bInfo.IsDir() || bInfo.Mode()&os.ModeSymlink != 0 {
			return ""
		}
		// SECURITY P0: Refuse any git-tracked `.venv`/`venv` pytest binary (PR supply-chain attack vector!).
		if repo != nil {
			if rel := gitrepo.ToRepoRel(repo.TopLevel, cand); rel != "" {
				if out, gErr := gitrepo.NewCommand(ctx, repo.TopLevel, "--no-optional-locks", "ls-files", "--error-unmatch", "--", rel).CombinedOutput(); gErr == nil || len(strings.TrimSpace(string(out))) > 0 {
					return ""
				}
			}
		}
		return cand
	}
	// Honor active developer `$VIRTUAL_ENV` first (when non-symlink and not git-tracked inside repo).
	if envVenv := strings.TrimSpace(os.Getenv("VIRTUAL_ENV")); envVenv != "" {
		if cand := checkVenvDir(envVenv); cand != "" {
			return cand
		}
	}
	roots := []string{workDir}
	if repoRoot != "" && repoRoot != workDir {
		roots = append(roots, repoRoot)
	}
	for _, root := range roots {
		if root == "" {
			continue
		}
		for _, venv := range []string{".venv", "venv"} {
			if cand := checkVenvDir(filepath.Join(root, venv)); cand != "" {
				return cand
			}
		}
	}
	return ""
}

// splitShellTokensQuoted splits a trusted `verify.test_cmd` string honoring single and double quotes
// so `pytest -k "not slow" tests/` preserves `"not slow"` as a single argv token!
func splitShellTokensQuoted(s string) []string {
	var out []string
	var cur strings.Builder
	var quote byte
	inTok := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if quote != 0 {
			if c == quote {
				quote = 0
				continue
			}
			if quote == '"' && c == '\\' && i+1 < len(s) && (s[i+1] == '"' || s[i+1] == '\\') {
				i++
				cur.WriteByte(s[i])
				continue
			}
			cur.WriteByte(c)
			continue
		}
		switch c {
		case '"', '\'':
			quote = c
			inTok = true
		case ' ', '\t', '\r', '\n':
			if inTok {
				out = append(out, cur.String())
				cur.Reset()
				inTok = false
			}
		default:
			cur.WriteByte(c)
			inTok = true
		}
	}
	if inTok {
		out = append(out, cur.String())
	}
	return out
}

// isLocalWrapperCleanAgainstBase (Spec 15B P0-5) verifies that a local repo wrapper (and its
// sibling gradle/maven wrapper properties!) exists in diffBase and matches the symlink-safe
// working-tree bytes identically — preventing PR-committed backdoored wrappers in monorepos!
func isLocalWrapperCleanAgainstBase(ctx context.Context, repo *gitrepo.Repo, diffBase, specDir, bin string) bool {
	if repo == nil || diffBase == "" {
		return false
	}
	relBin := strings.TrimPrefix(filepath.ToSlash(strings.TrimSpace(bin)), "./")
	if relBin == "" || strings.Contains(relBin, "..") {
		return false
	}
	wrapperRel := path.Clean(path.Join(specDir, relBin))
	if strings.HasPrefix(wrapperRel, "..") || strings.HasPrefix(wrapperRel, "/") {
		return false
	}
	verifySame := func(rel string) bool {
		baseBytes, bErr := repo.ShowFile(ctx, diffBase, rel)
		if bErr != nil || len(baseBytes) == 0 {
			return false
		}
		workBytes, wErr := repo.ReadWorkingFile(rel)
		if wErr != nil {
			return false
		}
		return bytes.Equal(gitrepo.NormalizeLF(baseBytes), gitrepo.NormalizeLF(workBytes))
	}
	if !verifySame(wrapperRel) {
		return false
	}
	// Also verify wrapper config files if present on disk!
	lowBase := strings.ToLower(path.Base(relBin))
	if strings.HasPrefix(lowBase, "gradlew") {
		for _, sub := range []string{"gradle/wrapper/gradle-wrapper.properties", "gradle/wrapper/gradle-wrapper.jar"} {
			propRel := path.Join(specDir, sub)
			if _, err := os.Stat(filepath.Join(repo.TopLevel, filepath.FromSlash(propRel))); err == nil {
				if !verifySame(propRel) {
					return false
				}
			}
		}
	} else if strings.HasPrefix(lowBase, "mvnw") {
		propRel := path.Join(specDir, ".mvn/wrapper/maven-wrapper.properties")
		if _, err := os.Stat(filepath.Join(repo.TopLevel, filepath.FromSlash(propRel))); err == nil {
			if !verifySame(propRel) {
				return false
			}
		}
	}
	_ = runtime.GOOS
	return true
}

func isNonCodeDocOrConfigPath(rel string) bool {
	// Keep `.json`/`.toml`, manifest `.txt` (`requirements*.txt`, `CMakeLists.txt`), and test fixtures
	// (`/testdata/`, `/fixtures/`, `/__snapshots__/`) OUT of this list so tests are never skipped!
	norm := strings.ToLower(strings.ReplaceAll(filepath.ToSlash(rel), `\`, "/"))
	if strings.Contains(norm, "/testdata/") || strings.HasPrefix(norm, "testdata/") ||
		strings.Contains(norm, "/fixtures/") || strings.HasPrefix(norm, "fixtures/") ||
		strings.Contains(norm, "/__snapshots__/") {
		return false
	}
	base := strings.ToLower(filepath.Base(norm))
	ext := strings.ToLower(filepath.Ext(norm))
	if ext == ".txt" && (strings.HasPrefix(base, "requirements") || strings.HasPrefix(base, "constraints") || base == "cmakelists.txt") {
		return false
	}
	switch ext {
	case ".md", ".mdx", ".txt", ".rst", ".adoc", ".meta", ".gitignore":
		return true
	}
	return base == "license" || base == "readme" || base == "changelog"
}

// selectPairedTestTargets is the single shared test target selector used by both `loup test`
// and `loup test changed --tests` (guaranteed 100% parity between CLI execution and CI matrix output).
func selectPairedTestTargets(ctx context.Context, repo *gitrepo.Repo, changes []gitrepo.FileChange, changedPaths []string, changedSet map[string]bool, includeSlow bool) []string {
	if len(changes) == 0 {
		return nil
	}
	// 0-index fast path: when every changed code/test file is ALREADY a runnable non-helper test file
	// (never conftest.py or test helpers!), skip full repo indexing and run those surviving test files directly!
	allChangedAreTests := true
	sawTestChange := false
	var directTestPaths []string
	for _, ch := range changes {
		if isNonCodeDocOrConfigPath(ch.Path) {
			continue
		}
		if astcore.IsTestFile(ch.Path) && !astcore.IsTestHelperFile(ch.Path) && !strings.EqualFold(filepath.Base(ch.Path), "conftest.py") {
			sawTestChange = true
			if ch.Kind != gitrepo.ChangeDeleted {
				directTestPaths = append(directTestPaths, ch.Path)
			}
		} else {
			allChangedAreTests = false
			break
		}
	}
	if allChangedAreTests && sawTestChange {
		return directTestPaths
	}
	// 0-index fast path: use precomputed `<cacheDir>/jit-index.json` when HEAD matches and changed files are leaf files!
	if jitPaired, ok := selectPairedTestsFromJITFast(ctx, repo, changes, changedSet, includeSlow); ok {
		return jitPaired
	}
	parser := astcore.NewParserWithRepo(repo.TopLevel)
	files, g, workingFiles := indexRepoWithOpts(ctx, repo, parser, indexOpts{SkipJITWarm: true})
	var transitive []string
	if g != nil {
		// Keep directly changed files in Tier 1 and 1-hop symbol blast-radius dependents in Tier 2.
		transitive = g.SymbolBlastRadius(changedPaths, 1)
	}
	rawPaired := graph.FindPairedTestsTiered(g, files, workingFiles, changedPaths, transitive)
	if includeSlow {
		return rawPaired
	}
	pairedTests := make([]string, 0, len(rawPaired))
	for _, pt := range rawPaired {
		if !changedSet[filepath.ToSlash(pt)] && isSlowOrNonUnitTestPath(pt) {
			continue
		}
		pairedTests = append(pairedTests, pt)
	}
	return pairedTests
}

// expandCustomTestCmdTemplate splits `verify.test_cmd` into argv tokens and expands optional
// `{files}` (selected test file paths) and `{packages}` (unique `./dir` package dirs) placeholders.
// Returns nil if a dynamic placeholder was requested but 0 paired tests matched.
func expandCustomTestCmdTemplate(customCmd string, pairedTests []string) []string {
	parts := splitShellTokensQuoted(customCmd)
	if len(parts) == 0 {
		return nil
	}
	pkgSet := make(map[string]bool)
	var pkgs []string
	for _, pt := range pairedTests {
		dir := path.Dir(filepath.ToSlash(pt))
		pkg := "."
		if dir != "." && dir != "" && dir != "/" {
			pkg = "./" + strings.TrimPrefix(dir, "./")
		}
		if !pkgSet[pkg] {
			pkgSet[pkg] = true
			pkgs = append(pkgs, pkg)
		}
	}
	out := make([]string, 0, len(parts)+len(pairedTests))
	for _, tok := range parts {
		switch tok {
		case "{files}":
			if len(pairedTests) == 0 {
				return nil
			}
			out = append(out, pairedTests...)
		case "{packages}":
			if len(pkgs) == 0 {
				return nil
			}
			out = append(out, pkgs...)
		default:
			if strings.Contains(tok, "{files}") {
				if len(pairedTests) == 0 {
					return nil
				}
				for _, f := range pairedTests {
					out = append(out, strings.ReplaceAll(tok, "{files}", f))
				}
			} else if strings.Contains(tok, "{packages}") {
				if len(pkgs) == 0 {
					return nil
				}
				for _, p := range pkgs {
					out = append(out, strings.ReplaceAll(tok, "{packages}", p))
				}
			} else {
				out = append(out, tok)
			}
		}
	}
	return out
}

// decomposeTestSpecForMatrix classifies a structured TestCommand into polyglot CI matrix fields
// `(ecosystem, runner, targets)` so `--format github-matrix` never mixes Go/Python/JS targets in one shard.
func decomposeTestSpecForMatrix(sp graph.TestCommand) (ecosystem, runner string, targets []string) {
	bin := strings.ToLower(filepath.Base(sp.Bin))
	switch bin {
	case "go":
		if len(sp.Args) > 0 && sp.Args[0] == "test" {
			var flags []string
			for _, a := range sp.Args[1:] {
				if strings.HasPrefix(a, "-") {
					flags = append(flags, a)
				} else {
					targets = append(targets, a)
				}
			}
			runner = "go test"
			if len(flags) > 0 {
				runner += " " + strings.Join(flags, " ")
			}
			return "go", runner, targets
		}
	case "pytest":
		var flags []string
		for _, a := range sp.Args {
			if strings.HasPrefix(a, "-") {
				flags = append(flags, a)
			} else {
				targets = append(targets, a)
			}
		}
		runner = "pytest"
		if len(flags) > 0 {
			runner += " " + strings.Join(flags, " ")
		}
		return "python", runner, targets
	case "uv", "poetry":
		if len(sp.Args) >= 2 && sp.Args[0] == "run" && sp.Args[1] == "pytest" {
			var flags []string
			for _, a := range sp.Args[2:] {
				if strings.HasPrefix(a, "-") {
					flags = append(flags, a)
				} else {
					targets = append(targets, a)
				}
			}
			runner = bin + " run pytest"
			if len(flags) > 0 {
				runner += " " + strings.Join(flags, " ")
			}
			return "python", runner, targets
		}
	case "npx", "pnpm", "yarn", "bunx", "bun":
		// Find first positional test file target after runner subcommand/flags (`npx --no-install vitest run <files...>`)
		prefixEnd := 0
		for i, a := range sp.Args {
			if i == 0 && (a == "exec" || a == "x" || a == "--no-install") {
				prefixEnd = i + 1
				continue
			}
			if a == "vitest" || a == "jest" || a == "playwright" || a == "run" || a == "test" || strings.HasPrefix(a, "-") {
				prefixEnd = i + 1
				continue
			}
			break
		}
		runner = sp.Bin
		if prefixEnd > 0 {
			runner += " " + strings.Join(sp.Args[:prefixEnd], " ")
		}
		targets = append(targets, sp.Args[prefixEnd:]...)
		return "js", runner, targets
	case "node":
		prefixEnd := 0
		for i := 0; i < len(sp.Args); i++ {
			a := sp.Args[i]
			if !strings.HasPrefix(a, "-") {
				break
			}
			prefixEnd = i + 1
			// Step over 2-token Node flags (`--import tsx`, `--loader ...`, `--conditions ...`, `-r ...`, `--require ...`)!
			switch a {
			case "--import", "--loader", "--conditions", "-r", "--require":
				if i+1 < len(sp.Args) {
					i++
					prefixEnd = i + 1
				}
			}
		}
		runner = "node"
		if prefixEnd > 0 {
			runner += " " + strings.Join(sp.Args[:prefixEnd], " ")
		}
		targets = append(targets, sp.Args[prefixEnd:]...)
		return "js", runner, targets
	}
	return "generic", sp.Bin, append([]string(nil), sp.Args...)
}
