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
	keepGoing := fs.Bool("keep-going", false, "Continue running remaining test suites after a failure instead of stopping on the first failure")
	allowWrappers := fs.Bool("allow-wrappers", false, "Allow executing modified local repo wrappers (./gradlew, ./mvnw)")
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
	args = reorderFlags(args, map[string]bool{"base": true, "budget": true})
	if err := fs.Parse(args); err != nil {
		return model.ExitRuntimeError
	}

	repo, cfg, err := openRepoAndConfig(ctx)
	if err != nil {
		fmt.Fprintf(os.Stderr, "loup test: %v\n", err)
		return model.ExitRuntimeError
	}

	// Fast fail-closed early-exit for single-unit non-CLI stacks (e.g. Unity/Godot/Unreal) BEFORE DiffWorkingTree!
	// Validates `--base` and unconditionally loads trusted BaseRef `verify.test_cmd` (never gated on disk loup.toml!).
	topo := config.DiscoverWorkspace(repo.TopLevel)
	var preloadedTrustedCfg *config.Config
	if !topo.HasCLITestRunner && len(topo.Units) <= 1 {
		diffBase, _, baseCode := resolveDiffBaseOnly(ctx, repo, cfg, *baseFlag)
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

	changes, diffBase, _, _, code := resolveDiffChanges(ctx, repo, cfg, *baseFlag, false)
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
	var trustedCfg config.Config
	if preloadedTrustedCfg != nil {
		trustedCfg = *preloadedTrustedCfg
	} else {
		trustedCfg = verify.LoadTrustedPolicyConfig(ctx, repo, diffBase, cfg)
	}
	customCmd := strings.TrimSpace(trustedCfg.Verify.TestCmd)
	if customCmd == "" {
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

	// 0-index fast path: when every changed code/test file is ALREADY a test file (and customCmd is empty),
	// skip full repo indexing and directly run those surviving (non-deleted) changed test files!
	allChangedAreTests := customCmd == "" && len(changes) > 0
	sawTestChange := false
	var directTestPaths []string
	for _, ch := range changes {
		if isNonCodeDocOrConfigPath(ch.Path) {
			continue
		}
		if astcore.IsTestFile(ch.Path) {
			sawTestChange = true
			if ch.Kind != gitrepo.ChangeDeleted {
				directTestPaths = append(directTestPaths, ch.Path)
			}
		} else {
			allChangedAreTests = false
			break
		}
	}
	var pairedTests []string
	if allChangedAreTests && sawTestChange {
		pairedTests = directTestPaths
	} else {
		parser := astcore.NewParserWithRepo(repo.TopLevel)
		files, g, workingFiles := indexRepoWithOpts(ctx, repo, parser, indexOpts{SkipJITWarm: true})
		var transitive []string
		if g != nil {
			// Keep directly changed files in Tier 1 and 1-hop symbol blast-radius dependents in Tier 2!
			transitive = g.SymbolBlastRadius(changedPaths, 1)
		}
		rawPaired := graph.FindPairedTestsTiered(g, files, workingFiles, changedPaths, transitive)
		// Exclude slow eval/bench/e2e suites unless directly modified in this diff!
		pairedTests = make([]string, 0, len(rawPaired))
		for _, pt := range rawPaired {
			if !changedSet[filepath.ToSlash(pt)] && isSlowOrNonUnitTestPath(pt) {
				continue
			}
			pairedTests = append(pairedTests, pt)
		}
	}
	specs := graph.InferTestCommandSpecs(repo.TopLevel, pairedTests)
	if customCmd != "" {
		if parts := splitShellTokensQuoted(customCmd); len(parts) > 0 {
			bin := parts[0]
			isLocalScript := strings.HasPrefix(bin, "./") || strings.ContainsAny(bin, `/\`)
			specs = []graph.TestCommand{{Bin: bin, Args: parts[1:], UsesLocalWrapper: isLocalScript}}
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
		fmt.Printf("loup test: no paired tests matched %d changed file(s).\n", len(changedPaths))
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
		if spec.UsesLocalWrapper {
			// Resolve explicit path inside workDir to avoid Go's exec.ErrDot on Windows/POSIX!
			execBin = filepath.Join(workDir, filepath.FromSlash(strings.TrimPrefix(filepath.ToSlash(spec.Bin), "./")))
		} else if spec.Bin == "pytest" {
			if venvPytest := resolveUntrackedLocalVenvPytest(ctx, repo, workDir, repo.TopLevel); venvPytest != "" {
				execBin = venvPytest
			}
		}

		start := time.Now()
		cmd := exec.CommandContext(ctx, execBin, spec.Args...)
		cmd.Dir = workDir
		cmd.Env = append(os.Environ(), "LOUP_IN_WRAP=1")
		cmd.WaitDelay = 3 * time.Second
		buf := newHeadTailBuffer(16*1024*1024, 2*1024*1024)
		cmd.Stdout = buf
		cmd.Stderr = buf

		doneCh := make(chan struct{})
		go func() {
			t := time.NewTicker(10 * time.Second)
			defer t.Stop()
			for {
				select {
				case <-doneCh:
					return
				case <-t.C:
					fmt.Fprintf(os.Stderr, "[loup test running: %s (%s elapsed, %d lines)...]\n", cmdStr, time.Since(start).Round(time.Second), buf.TotalLines())
				}
			}
		}()

		runErr := gitrepo.RunCmdWithTreeKill(ctx, cmd)
		close(doneCh)
		elapsed := time.Since(start)

		raw := buf.Bytes()
		rawLines := buf.TotalLines()
		exitCode := 0
		if runErr != nil {
			var ee *exec.ExitError
			if errors.As(runErr, &ee) {
				if ee.ExitCode() > 0 {
					exitCode = ee.ExitCode()
				} else {
					exitCode = 1
				}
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
		primarySig := ""
		if len(brief.Failures) > 0 {
			primarySig = strings.TrimSpace(brief.Failures[0].Source + ":" + brief.Failures[0].Title)
			if brief.Failures[0].Source == "wrap-exit" && brief.Failures[0].Details != "" {
				if errLine := firstMeaningfulErrorLine(brief.Failures[0].Details); errLine != "" {
					primarySig += " | " + errLine
				}
			}
		}
		rendered := cleanRaw
		if cleanLines == 0 {
			rendered = fmt.Sprintf("loup test: command exited with code %d: %s\n", exitCode, cmdStr)
		}
		logID := ""
		if !shortLog {
			brief.EnrichWithSourceSnippetsDirs(workDir, repo.TopLevel)
			rendered = brief.FormatTextWithBudget(*budget)
			if cacheDir != "" && len(raw) > 0 && !digest.IsSecretBearingCommand(fullArgs) && len(rendered)+90 < len(cleanRaw) {
				logID, _ = digest.SaveWrapLogWithMeta(cacheDir, fullArgs, raw, exitCode)
			}
		}
		if cacheDir != "" && primarySig != "" {
			reproForThrash := cmdStr
			if digest.IsSecretBearingCommand(fullArgs) {
				reproForThrash = ""
			}
			loopBroken, _ = digest.RecordWrapOutcomeWithMeta(cacheDir, wrapBranch, cmdClass, primarySig, reproForThrash, logID, false)
		}
		pivotSuffix := ""
		if loopBroken && cacheDir != "" && len(brief.Failures) > 0 {
			pivotSuffix = buildStrike3PivotBrief(repo.TopLevel, cacheDir, brief)
		}
		if !shortLog {
			if cacheDir != "" && len(brief.Failures) > 0 {
				if loopBroken {
					rendered += "\n" + digest.WrapThrashDiagnostic + "\n" + pivotSuffix
				} else if mini := buildStrike1MiniBrief(repo.TopLevel, cacheDir, brief); mini != "" {
					rendered += "\n" + mini
				}
			}
			if logID != "" {
				linesHint := "--tail 80"
				if len(brief.Failures) > 0 && brief.Failures[0].RawStartLine > 0 {
					lo := max(1, brief.Failures[0].RawStartLine-5)
					hi := max(lo, brief.Failures[0].RawEndLine+15)
					linesHint = fmt.Sprintf("--lines %d:%d", lo, hi)
				}
				rendered += fmt.Sprintf("\n[full log saved locally: `loup wrap recall %s %s` or `--grep <pattern>`]\n", logID, linesHint)
			}
		}
		var fellBackToRaw bool
		rendered, fellBackToRaw = applyZeroInflationFailureWithPivot(cleanRaw, cleanLines, rendered, loopBroken, pivotSuffix)
		if fellBackToRaw && logID != "" && cacheDir != "" {
			_ = os.Remove(filepath.Join(cacheDir, "wrap-logs", logID+".log.zst"))
			_ = os.Remove(filepath.Join(cacheDir, "wrap-logs", logID+".meta.json"))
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
			if rem := len(specs) - specIdx - 1; rem > 0 {
				fmt.Fprintf(os.Stderr, "loup test: stopped on first failure (%d remaining suite(s) skipped; pass --keep-going to run all suites)\n", rem)
			}
			return exitCode
		}
	}
	if failedSuites > 0 {
		fmt.Fprintf(os.Stderr, "loup test summary: %d passed, %d failed\n", passedSuites, failedSuites)
		return firstFailCode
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
	// Keep `.json`/`.toml` OUT of this list so `server/package.json` or `server/tsconfig.json`
	// in mixed Unity+CLI monorepos never falsely skips the CLI unit!
	switch strings.ToLower(filepath.Ext(rel)) {
	case ".md", ".mdx", ".txt", ".rst", ".adoc", ".meta", ".gitignore":
		return true
	}
	base := strings.ToLower(filepath.Base(rel))
	return base == "license" || base == "readme" || base == "changelog"
}
