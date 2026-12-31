package main

import (
	"cmp"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/seaG7/Loup/internal/analytics"
	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/config"
	"github.com/seaG7/Loup/internal/digest"
	"github.com/seaG7/Loup/internal/gitrepo"
	"github.com/seaG7/Loup/internal/hooks"
	"github.com/seaG7/Loup/internal/model"
	"github.com/seaG7/Loup/internal/setup"
	"github.com/seaG7/Loup/internal/verify"
)

func cmdHook(ctx context.Context, args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: loup hook <install|uninstall|git-install|pre|post|stop|pre-compact|session-start|subagent-stop>")
		return model.ExitRuntimeError
	}
	if isHelpArg(args[0]) {
		fmt.Println("usage: loup hook <install|uninstall|git-install|pre|post|stop|pre-compact|session-start|subagent-stop> [--agent claude|codex|cursor|antigravity|all] [--scope local|repo|global] [--profile minimal|standard|full]")
		return model.ExitOK
	}
	switch args[0] {
	case "install":
		fs := flag.NewFlagSet("hook install", flag.ContinueOnError)
		agent := fs.String("agent", "all", "Target Tier-1 agent: claude | codex | cursor | antigravity | all")
		scope := fs.String("scope", "local", "Config scope: local | repo | global")
		profile := fs.String("profile", "minimal", "Hook profile: minimal (PreToolUse+Stop) | standard | full")
		dryRun := fs.Bool("dry-run", false, "Preview files without writing")
		if code, ok := parseFlags(fs, args[1:]); !ok {
			return code
		}
		root, err := resolveHookRepoRoot(ctx)
		if err != nil {
			fmt.Fprintf(os.Stderr, "loup hook install: %v\n", err)
			return model.ExitRuntimeError
		}
		res, err := hooks.InstallWithProfile(root, *agent, *scope, *profile, *dryRun)
		if err != nil {
			fmt.Fprintf(os.Stderr, "loup hook install: %v\n", err)
			return model.ExitRuntimeError
		}
		// Keep `<cacheDir>/local.toml` [hooks].profile in sync AND refresh stale Loup-managed skills
		// (skipping global installs and skipping git-tracked skill files under `--scope local`!).
		scopeNorm := strings.ToLower(strings.TrimSpace(*scope))
		if !*dryRun && scopeNorm != "global" {
			if repo, _, gErr := gitrepo.OpenFast(ctx, root); gErr == nil && repo != nil {
				syncLocalHookProfile(repo.CacheDir(), *scope, *profile)
			}
		}
		if scopeNorm != "global" {
			var skipFn func(string) bool
			if scopeNorm == "local" || scopeNorm == "" {
				skipFn = func(rel string) bool { return hooks.IsFileGitTracked(root, rel) }
			}
			if refreshed, rErr := setup.RefreshManagedSkillsFiltered(root, *dryRun, skipFn); rErr == nil && len(refreshed) > 0 {
				for _, rf := range refreshed {
					res.Files = append(res.Files, rf+" (refreshed)")
				}
			}
		}
		verb := "installed"
		if *dryRun {
			verb = "would install"
		}
		fmt.Printf("loup hook install (%s): %s native hooks (%s)\n", *profile, verb, strings.Join(res.Files, ", "))
		for _, sk := range res.Skipped {
			fmt.Printf("  ! skipped %s (%s): %s -> run `%s`\n", sk.Agent, sk.Path, sk.Reason, sk.SuggestedCmd)
		}
		return model.ExitOK

	case "uninstall":
		fs := flag.NewFlagSet("hook uninstall", flag.ContinueOnError)
		agent := fs.String("agent", "all", "Target Tier-1 agent: claude | codex | cursor | antigravity | all")
		scope := fs.String("scope", "local", "Config scope: local | repo | global")
		if code, ok := parseFlags(fs, args[1:]); !ok {
			return code
		}
		root, err := resolveHookRepoRoot(ctx)
		if err != nil {
			fmt.Fprintf(os.Stderr, "loup hook uninstall: %v\n", err)
			return model.ExitRuntimeError
		}
		res, err := hooks.UninstallWithScope(root, *agent, *scope)
		if err != nil {
			fmt.Fprintf(os.Stderr, "loup hook uninstall: %v\n", err)
			return model.ExitRuntimeError
		}
		fmt.Printf("loup hook uninstall: cleaned %d file(s)\n", len(res.Files))
		return model.ExitOK

	case "git-install":
		fs := flag.NewFlagSet("hook git-install", flag.ContinueOnError)
		dryRun := fs.Bool("dry-run", false, "Preview git pre-commit hook without writing")
		if code, ok := parseFlags(fs, args[1:]); !ok {
			return code
		}
		cwd, err := os.Getwd()
		if err != nil {
			fmt.Fprintf(os.Stderr, "loup hook git-install: %v\n", err)
			return model.ExitRuntimeError
		}
		repo, _, err := gitrepo.OpenFast(ctx, cwd)
		if err != nil {
			fmt.Fprintf(os.Stderr, "loup hook git-install: %v\n", err)
			return model.ExitRuntimeError
		}
		if hooksPath := hooks.CheckGitHooksPath(repo.TopLevel); hooksPath != "" {
			cleanHP := strings.TrimRight(filepath.ToSlash(filepath.Clean(hooksPath)), "/")
			fmt.Printf("loup hook git-install: custom git core.hooksPath=%q detected (Git ignores .git/hooks/pre-commit).\n", hooksPath)
			lowHP := strings.ToLower(cleanHP)
			switch {
			case strings.Contains(lowHP, "husky"):
				fmt.Printf("Add this line to %s/pre-commit:\n  loup check --mode fast --staged\n", cleanHP)
			case strings.Contains(lowHP, "lefthook"):
				fmt.Println("Add this command under pre-commit.commands in lefthook.yml:\n  loup:\n    run: loup check --mode fast --staged")
			default:
				fmt.Printf("Add this line to %s/pre-commit:\n  loup check --mode fast --staged\n", cleanHP)
			}
			return model.ExitOK
		}
		p, err := hooks.InstallGitHook(repo.CommonDir, *dryRun)
		if err != nil {
			fmt.Fprintf(os.Stderr, "loup hook git-install: %v\n", err)
			return model.ExitRuntimeError
		}
		fmt.Printf("loup hook git-install: configured %s\n", p)
		return model.ExitOK

	case "pre", "post", "stop", "pre-compact", "session-start", "subagent-stop":
		return runHookPhaseFailOpen(ctx, args[0], args[1:])

	default:
		fmt.Fprintf(os.Stderr, "loup hook: unknown subcommand %q (expected install|uninstall|git-install|pre|post|stop|pre-compact|session-start|subagent-stop)\n", args[0])
		return model.ExitRuntimeError
	}
}

// runHookPhaseFailOpen executes a hook phase with guaranteed panic recovery (fail-open contract,
// North Star §3/§7) and strictly diff-only Stop verification (North Star §4: zero full-repo indexing).
func runHookPhaseFailOpen(ctx context.Context, phase string, flagArgs []string) (exitCode int) {
	fs := flag.NewFlagSet("hook "+phase, flag.ContinueOnError)
	agent := fs.String("agent", "", "Host agent dialect: claude | codex | cursor | antigravity")
	if err := fs.Parse(flagArgs); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return model.ExitOK
		}
		// Fail-open on unknown host flags for live hooks (never break agent turns!).
	}

	// Read stdin BEFORE starting the hook timer so host-pipe delays never inflate in-process p95,
	// and never hang when invoked interactively on a terminal TTY (os.ModeCharDevice)!
	stdinT0 := time.Now()
	raw := readHookStdin(os.Stdin, time.Second)
	stdinMs := int(time.Since(stdinT0).Milliseconds())

	startTime := time.Now()
	var repo *gitrepo.Repo
	var cfg config.Config
	var headSHA string

	defer func() {
		if r := recover(); r != nil {
			elapsedUs := max(1, int(time.Since(startTime).Microseconds()))
			if repo != nil && cfg.Analytics.Enabled {
				analytics.AppendHookTrace(sharedRunsDir(repo), phase, *agent, "error", elapsedUs)
			}
			code, outMsg, _ := hooks.FormatAgentOutput(*agent, phase, hooks.Decision{})
			if outMsg != "" {
				fmt.Println(outMsg)
			}
			exitCode = code
		}
	}()

	ev := hooks.ParseEvent(raw)
	ev.Agent = *agent
	// North Star Law: 0ms and 0 git/disk I/O on read-only PreToolUse tools (`Read`, `Glob`, `Grep`, `LS`)
	// AND strictly read-only, non-auto-wrapped Bash commands (`git status`, `git diff`, `rg`, `loup ctx/check/doctor`, etc.)!
	if phase == "pre" {
		cmdTrim := strings.TrimSpace(ev.ExtractCommand())
		if (hooks.IsReadOnlyTool(ev.ToolName) && cmdTrim == "") ||
			(cmdTrim != "" && len(ev.ExtractFilePaths()) == 0 && hooks.IsPureReadOnlySafeShellForPreEarlyExit(cmdTrim)) {
			code, outMsg, _ := hooks.FormatAgentOutput(*agent, phase, hooks.Decision{})
			if outMsg != "" {
				fmt.Println(outMsg)
			}
			return code
		}
	}

	var stopChanges []gitrepo.FileChange
	var stopDiffErr error
	var stopDiffPreloaded bool
	var stopTimedOut bool
	hookReason := ""

	var preColdCfg bool
	if phase == "stop" {
		// Fast exit before any git subprocesses on recursive/looped Stop hooks!
		if ev.StopHookActive || ev.LoopCount > 0 {
			code, stdoutMsg, stderrMsg := hooks.FormatAgentOutput(*agent, phase, hooks.Decision{})
			if stdoutMsg != "" {
				fmt.Println(stdoutMsg)
			}
			if stderrMsg != "" {
				fmt.Fprintln(os.Stderr, stderrMsg)
			}
			return code
		}
		cfg = config.Default()
		config.NormalizeAndApplyEnv(&cfg)
		if cwd, cErr := os.Getwd(); cErr == nil {
			if r, sha, rErr := gitrepo.OpenFast(ctx, cwd); rErr == nil {
				repo = r
				headSHA = sha
				ev.HeadSHA = headSHA
				if cachedCfg, ok := hooks.TryLoadHeadConfigFromCache(repo, headSHA); ok {
					cfg = cachedCfg
				} else if hooks.IsReadOnlySubagentStop(repo, ev, false) {
					// Read-only subagent Stop: skip cold LoadHeadConfigCached + DiffWorkingTreeFast completely (0 git forks!).
					hookReason = "readonly_subagent"
				} else {
					// Cold head-config.json miss (new commit): honor local.toml/env `hooks.stop_timeout_ms` OR
					// previous HEAD's cached `head-config.json` timeout instead of hardcoded 3000ms!
					config.ApplyLocalOverrides(&cfg, repo.CacheDir())
					initBudgetMs := cfg.Hooks.StopTimeoutMs
					if initBudgetMs <= 0 {
						if prevCfg, ok := hooks.TryLoadHeadConfigForPre(repo, headSHA); ok && prevCfg.Hooks.StopTimeoutMs > 0 {
							initBudgetMs = prevCfg.Hooks.StopTimeoutMs
						}
					}
					if initBudgetMs <= 0 {
						initBudgetMs = defaultStopTimeoutMs(true)
					}
					parCtx, parCancel := context.WithDeadline(ctx, startTime.Add(time.Duration(initBudgetMs)*time.Millisecond))
					var wg sync.WaitGroup
					wg.Add(2)
					go func() {
						defer wg.Done()
						cfg = hooks.LoadHeadConfigCached(parCtx, repo, headSHA)
					}()
					go func() {
						defer wg.Done()
						stopChanges, stopDiffErr = repo.DiffWorkingTreeFast(parCtx)
						stopDiffPreloaded = true
					}()
					wg.Wait()
					if parCtx.Err() != nil {
						stopTimedOut = true
						hookReason = "timeout:diff"
					}
					parCancel()
				}
			}
		}
	} else if phase == "pre" {
		// PreToolUse hot path (North Star §4): ZERO `git.exe` spawns and ZERO JSON writes on steady-state
		// and cross-commit calls! Accepts 24h-fresh `head-config.json` from disk (refreshed in Stop/SessionStart).
		repo, cfg, headSHA, preColdCfg = openRepoTrustedForPre(ctx)
		ev.HeadSHA = headSHA
	} else {
		repo, cfg, headSHA, preColdCfg = openRepoTrustedFromHeadInfo(ctx)
		ev.HeadSHA = headSHA
	}

	prof := strings.ToLower(strings.TrimSpace(cfg.Hooks.Profile))
	var dec hooks.Decision
	switch phase {
	case "pre":
		// Symlink-safe, custom-baseline-aware fast edit path for agents that drop PreToolUse AdditionalContext
		// (e.g. Antigravity): resolve every path via gitrepo.ToRepoRel FIRST, verify against authoritative
		// IsPolicyOrHookRelPath + custom baseline_path, record session-edits & hook telemetry!
		fastEditHandled := false
		if repo != nil && !hooks.AgentSupportsAdditionalContext(*agent) && strings.TrimSpace(ev.ExtractCommand()) == "" {
			if fps := ev.ExtractFilePaths(); len(fps) > 0 {
				touchesPolicy := false
				var rels []string
				for _, fp := range fps {
					rel := gitrepo.ToRepoRel(repo.TopLevel, fp)
					if rel == "" {
						if hooks.MayTouchPolicyPath([]string{fp}) {
							touchesPolicy = true
							break
						}
						continue
					}
					if hooks.IsPolicyOrHookRelPathWithConfig(rel, cfg) {
						touchesPolicy = true
						break
					}
					rels = append(rels, rel)
				}
				if !touchesPolicy {
					if sessID := cmp.Or(strings.TrimSpace(ev.SessionID), strings.TrimSpace(ev.ConversationID)); len(rels) > 0 && sessID != "" {
						hooks.RecordSessionEditedPaths(repo.CacheDir(), sessID, rels)
					}
					hookReason = "fast_edit"
					fastEditHandled = true
				}
			}
		}
		if !fastEditHandled {
			dec = hooks.HandlePre(ctx, repo, cfg, ev, nil)
		}
	case "post":
		if prof == "full" && !hooks.IsReadOnlyTool(ev.ToolName) {
			parser := loadTrustedHookParserCached(ctx, repo, headSHA)
			dec = hooks.HandlePost(ctx, repo, cfg, parser, ev)
		}
	case "pre-compact":
		hints := collectPreCompactHints(ctx, repo)
		dec = hooks.HandlePreCompactWithHints(ctx, repo, ev, hints)
	case "session-start":
		var recentHandoffs []string
		if repo != nil {
			recentHandoffs = readRecentSessionHandoffWithFallback(sharedRunsDir(repo), repo.CacheDir(), readFastBranchName(repo), 24*time.Hour, 3)
		}
		dec = hooks.HandleSessionStartWithHandoff(ctx, repo, ev, recentHandoffs)
		// Opportunistically refresh stale kb-cache.json once per session under a tight 500ms budget
		// ONLY for agents that actually consume AdditionalContext (eliminates 1.3s noop stalls on Antigravity!).
		if repo != nil && headSHA != "" && cfg.Hooks.JITContext && hooks.AgentSupportsAdditionalContext(*agent) && hooks.IsHeadJITCacheStale(repo.CacheDir(), headSHA, cfg.Docs.KBDirs) {
			warmCtx, warmCancel := context.WithTimeout(ctx, 500*time.Millisecond)
			hooks.WarmHeadJITCacheLight(warmCtx, repo, headSHA, cfg.Docs.KBDirs)
			warmCancel()
		}
	case "subagent-stop":
		if prof == "full" && !hooks.IsReadOnlySubagentStop(repo, ev, true) {
			budgetMs := cfg.Hooks.StopTimeoutMs
			if budgetMs <= 0 {
				budgetMs = defaultStopTimeoutMs(false)
			}
			subCtx, subCancel := context.WithDeadline(ctx, startTime.Add(time.Duration(budgetMs)*time.Millisecond))
			dec = hooks.HandleSubagentStopLazy(subCtx, repo, cfg, func() astcore.Parser {
				return loadTrustedHookParserCached(subCtx, repo, headSHA)
			}, ev)
			subCancel()
		}
	case "stop":
		// Strictly diff-only Stop contour (North Star §4): ZERO full-repo indexRepoWithOpts,
		// ZERO CSR graph build, and ZERO synchronous WarmHeadJITCacheLight on Stop!
		if repo != nil && !stopTimedOut && !hooks.IsReadOnlySubagentStop(repo, ev, false) {
			// Zero-`git.exe` fast path (<2ms on Windows!): if HEAD + `.git/index` mtime + verified dirty file
			// hashes are unchanged and no non-readonly Bash command ran in this session, skip `git status`!
			sessID := cmp.Or(strings.TrimSpace(ev.SessionID), strings.TrimSpace(ev.ConversationID))
			if !stopDiffPreloaded && hooks.TryStopCleanFastNoGit(repo, headSHA, cfg, sessID) {
				hookReason = "clean_cached_nogit"
			} else {
				budgetMs := cfg.Hooks.StopTimeoutMs
				if budgetMs <= 0 {
					budgetMs = defaultStopTimeoutMs(false)
				}
				stopCtx, stopCancel := context.WithDeadline(ctx, startTime.Add(time.Duration(budgetMs)*time.Millisecond))
				changes, cErr := stopChanges, stopDiffErr
				if !stopDiffPreloaded {
					changes, cErr = repo.DiffWorkingTreeFast(stopCtx)
				}
				if cErr == nil && len(changes) > 0 {
					hookReason = fmt.Sprintf("dirty:%d", len(changes))
					// Adaptive total wall-clock headroom (never additive) for larger diffs.
					if len(changes) > 15 && cfg.Hooks.StopTimeoutMs <= 0 {
						stopCancel()
						stopCtx, stopCancel = context.WithDeadline(ctx, startTime.Add(time.Duration(defaultStopTimeoutMs(true))*time.Millisecond))
					}
					stopFP, policyHash, fileHashes, preloadedRaw := hooks.ComputeStopCleanFingerprintWithDetails(repo, headSHA, cfg, changes)
					if !hooks.IsStopCleanCachedForSession(repo.CacheDir(), headSHA, stopFP, sessID) {
						skipSet := hooks.LoadStopIncrementalSkipSet(repo.CacheDir(), headSHA, policyHash, sessID, changes, fileHashes)
						if len(skipSet) > 0 {
							hookReason = fmt.Sprintf("dirty:%d/%d", len(changes)-len(skipSet), len(changes))
						}
						decCh := make(chan hooks.Decision, 1)
						go func() {
							parser := loadTrustedHookParserCached(stopCtx, repo, headSHA)
							decCh <- hooks.HandleStopDiffOnlyWithRawAndSkip(stopCtx, repo, cfg, parser, changes, preloadedRaw, skipSet, ev)
						}()
						select {
						case dec = <-decCh:
							if !dec.Blocked && stopCtx.Err() != nil {
								dec = hooks.Decision{}
								stopTimedOut = true
								hookReason = "timeout:parse"
							} else if !dec.Blocked && !dec.HasOverride {
								// Compact BEFORE saving so StopClean metadata captures the post-compact session state!
								hooks.CompactSessionEdits(repo.CacheDir(), sessID)
								hooks.SaveStopCleanCachedWithDetails(repo, repo.CacheDir(), headSHA, policyHash, stopFP, changes, fileHashes, sessID)
							}
						case <-stopCtx.Done():
							stopTimedOut = true
							hookReason = "timeout:parse"
						}
					} else {
						hookReason = "clean_cached"
						// Skip redundant NTFS atomic rewrite if stop-clean-<sess>.json is already fresh (<30s) with matching SessionMutSeq!
						if !hooks.IsStopCleanEntryFresh(repo, repo.CacheDir(), headSHA, stopFP, sessID, 30*time.Second) {
							hooks.CompactSessionEdits(repo.CacheDir(), sessID)
							hooks.SaveStopCleanCachedWithDetails(repo, repo.CacheDir(), headSHA, policyHash, stopFP, changes, fileHashes, sessID)
						}
					}
				} else if cErr == nil {
					hookReason = "clean"
					cleanFP, cleanPolicyHash, _, _ := hooks.ComputeStopCleanFingerprintWithDetails(repo, headSHA, cfg, nil)
					if !hooks.IsStopCleanEntryFresh(repo, repo.CacheDir(), headSHA, cleanFP, sessID, 30*time.Second) {
						hooks.CompactSessionEdits(repo.CacheDir(), sessID)
						hooks.SaveStopCleanCachedWithDetails(repo, repo.CacheDir(), headSHA, cleanPolicyHash, cleanFP, nil, nil, sessID)
					}
				} else if stopCtx.Err() != nil {
					stopTimedOut = true
					hookReason = "timeout:diff"
				}
				stopCancel()
			}
		}
	}

	code, stdoutMsg, stderrMsg := hooks.FormatAgentOutput(*agent, phase, dec)

	elapsed := time.Since(startTime)
	elapsedMs := int(elapsed.Milliseconds())
	elapsedUs := max(1, int(elapsed.Microseconds()))
	if phase == "pre" && hookReason == "" && elapsedMs >= 20 {
		switch {
		case preColdCfg:
			hookReason = "cold_cfg"
		case stdinMs >= 20:
			hookReason = "stdin_wait"
		case dec.StdoutJSON != "":
			hookReason = "autowrap_lp"
		default:
			hookReason = "slow_pre"
		}
	}

	actualInjected := 0
	if dec.Blocked {
		if msg := cmp.Or(dec.Message, stderrMsg); msg != "" && (stdoutMsg != "" || stderrMsg != "") {
			actualInjected = max(1, (len(msg)+3)/4)
		}
	} else if dec.AdditionalContext != "" && stdoutMsg != "" && stdoutMsg != "{}" && stdoutMsg != `{"decision":"allow"}` {
		actualInjected = max(1, (len(dec.AdditionalContext)+3)/4)
	}

	hookOutcome := "noop"
	switch {
	case stopTimedOut:
		hookOutcome = "timeout"
	case dec.LoopBroken:
		hookOutcome = "loopbreak"
	case dec.Blocked:
		hookOutcome = "block"
	case phase == "session-start" && actualInjected > 0:
		hookOutcome = "restore"
	case phase == "pre-compact":
		hookOutcome = "snapshot"
	case actualInjected > 0:
		hookOutcome = "jit"
	case phase == "pre" && dec.StdoutJSON != "" && stdoutMsg != "" && stdoutMsg != "{}" && stdoutMsg != `{"decision":"allow"}`:
		hookOutcome = "autowrap"
	}

	if repo != nil && cfg.Analytics.Enabled {
		runsDir := sharedRunsDir(repo)
		analytics.AppendHookTraceWithReason(runsDir, phase, *agent, hookOutcome, hookReason, elapsedUs)

		if dec.Blocked || dec.LoopBroken || actualInjected > 0 || stopTimedOut || hookOutcome == "autowrap" {
			if headSHA == "" {
				headSHA, _ = repo.HeadSHA(ctx)
			}
			evRec := model.CommitRunEvent{
				SchemaVersion:     1,
				Timestamp:         time.Now().UTC(),
				Branch:            readFastBranchName(repo),
				CommitSHA:         headSHA,
				Passed:            !dec.Blocked && !dec.LoopBroken,
				Source:            "hook",
				CmdClass:          "hook:" + phase,
				Agent:             strings.ToLower(strings.TrimSpace(*agent)),
				TokensInjectedEst: actualInjected,
				HookDurationMs:    elapsedMs,
				HookDurationUs:    elapsedUs,
			}
			if dec.Blocked || dec.LoopBroken {
				byRule := make(map[string]int, len(dec.RuleIDs))
				for _, id := range dec.RuleIDs {
					byRule[id]++
				}
				evRec.HookBlocked = 1
				if dec.LoopBroken {
					evRec.LoopBreaks = 1
				}
				evRec.FindingsByRule = byRule
				evRec.FailureClasses = map[model.FailureClass]int{model.FailIntegrityBlock: max(1, len(dec.RuleIDs))}
			}
			_ = analytics.AppendRunEvent(runsDir, evRec)
		}
	}

	if stdoutMsg != "" {
		fmt.Println(stdoutMsg)
	}
	if stderrMsg != "" {
		fmt.Fprintln(os.Stderr, stderrMsg)
	}
	return code
}

func resolveHookRepoRoot(ctx context.Context) (string, error) {
	cwd, err := os.Getwd()
	if err != nil {
		return "", err
	}
	if repo, gErr := gitrepo.Open(ctx, cwd); gErr == nil {
		return repo.TopLevel, nil
	}
	return cwd, nil
}

// openRepoTrustedFromHead loads loup.toml strictly from HEAD via pure-Go OpenFast + SHA-keyed cache (<1ms!)
// and returns headSHA directly (zero redundant git rev-parse fork!).
func openRepoTrustedFromHead(ctx context.Context) (*gitrepo.Repo, config.Config, string) {
	r, c, s, _ := openRepoTrustedFromHeadInfo(ctx)
	return r, c, s
}

func openRepoTrustedForPre(ctx context.Context) (*gitrepo.Repo, config.Config, string, bool) {
	cfg := config.Default()
	config.NormalizeAndApplyEnv(&cfg)
	cwd, err := os.Getwd()
	if err != nil {
		return nil, cfg, "", false
	}
	repo, headSHA, err := gitrepo.OpenFast(ctx, cwd)
	if err != nil {
		return nil, cfg, "", false
	}
	if cached, hit := hooks.TryLoadHeadConfigForPre(repo, headSHA); hit {
		return repo, cached, headSHA, false
	}
	// Cold cache on a repo with loup.toml: bound git show strictly to PreToolUXBudget()!
	// If git.exe exceeds budget, fail open to config.Default() + local.toml (never stall PreToolUse!).
	if headSHA != "" {
		if _, sErr := os.Stat(filepath.Join(repo.TopLevel, config.DefaultFileName)); sErr == nil {
			loadCtx, cancel := context.WithTimeout(ctx, hooks.PreToolUXBudget())
			loadedCfg := hooks.LoadHeadConfigCached(loadCtx, repo, headSHA)
			timedOut := loadCtx.Err() != nil
			cancel()
			if !timedOut {
				return repo, loadedCfg, headSHA, true
			}
		}
	}
	// No loup.toml or cold budget exceeded: 0 blocking git.exe stalls in PreToolUse!
	config.ApplyLocalOverrides(&cfg, repo.CacheDir())
	return repo, cfg, headSHA, true
}

func openRepoTrustedFromHeadInfo(ctx context.Context) (*gitrepo.Repo, config.Config, string, bool) {
	cfg := config.Default()
	config.NormalizeAndApplyEnv(&cfg)
	cwd, err := os.Getwd()
	if err != nil {
		return nil, cfg, "", false
	}
	repo, headSHA, err := gitrepo.OpenFast(ctx, cwd)
	if err != nil {
		return nil, cfg, "", false
	}
	if cached, hit := hooks.TryLoadHeadConfigFromCache(repo, headSHA); hit {
		return repo, cached, headSHA, false
	}
	return repo, hooks.LoadHeadConfigCached(ctx, repo, headSHA), headSHA, true
}

// loadTrustedHookParserCached loads `.loup/languages/*.{toml,scm}` strictly from HEAD with a
// single-file SHA-keyed cache (`head-langs.json`, 0 `git ls-tree` spawns on steady-state hooks!).
func loadTrustedHookParserCached(ctx context.Context, repo *gitrepo.Repo, headSHA string) astcore.Parser {
	return verify.LoadTrustedParserCached(ctx, repo, headSHA, astcore.NewParser())
}

// readHookStdin reads up to 2 MiB from hook stdin without ever hanging on interactive terminals
// (`os.ModeCharDevice`) or stalled non-closing pipes (bounded fail-open timeout).
// Regular files read directly on the calling goroutine (no leaked goroutines in tests).
func readHookStdin(r io.Reader, timeout time.Duration) []byte {
	if r == nil {
		return nil
	}
	if f, ok := r.(*os.File); ok {
		if fi, err := f.Stat(); err == nil {
			mode := fi.Mode()
			if mode&os.ModeCharDevice != 0 {
				return nil // Interactive TTY: treat as empty `{}` immediately!
			}
			if mode.IsRegular() {
				b, _ := io.ReadAll(io.LimitReader(f, 2*1024*1024))
				return b
			}
		}
	}
	if timeout <= 0 {
		b, _ := io.ReadAll(io.LimitReader(r, 2*1024*1024))
		return b
	}
	ch := make(chan []byte, 1)
	go func() {
		b, _ := io.ReadAll(io.LimitReader(r, 2*1024*1024))
		ch <- b
	}()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case b := <-ch:
		return b
	case <-timer.C:
		return nil
	}
}

func loadTrustedParserAtRef(ctx context.Context, repo *gitrepo.Repo, ref string) astcore.Parser {
	return verify.LoadTrustedParser(ctx, repo, ref, astcore.NewParser())
}

// readFastBranchName resolves the active branch directly from `<gitDir>/HEAD` in pure Go (0 git forks!).
func readFastBranchName(repo *gitrepo.Repo) string {
	if repo == nil || repo.GitDir == "" {
		return ""
	}
	raw, err := os.ReadFile(filepath.Join(repo.GitDir, "HEAD"))
	if err != nil {
		return ""
	}
	line := strings.TrimSpace(string(raw))
	if strings.HasPrefix(line, "ref:") {
		ref := strings.TrimSpace(strings.TrimPrefix(line, "ref:"))
		return strings.TrimPrefix(ref, "refs/heads/")
	}
	return "HEAD"
}

// collectPreCompactHints gathers recent failing wrap/check context strictly in Layer 8
// so internal/hooks never imports internal/analytics or internal/digest!
func collectPreCompactHints(ctx context.Context, repo *gitrepo.Repo) hooks.PreCompactHints {
	if repo == nil {
		return hooks.PreCompactHints{}
	}
	branch := readFastBranchName(repo)
	var hints hooks.PreCompactHints
	hints.LastWrapFailure = digest.ReadLastWrapThrash(repo.CacheDir(), branch)
	hints.SessionHandoff = readBoundedSessionHandoffWithFallback(sharedRunsDir(repo), repo.CacheDir(), branch, 3)
	// Capture compact BEFORE -> AFTER exported signature deltas for top dirty code files (single BatchShowFiles, capped <=15 files, <=250ms!).
	if dirty, dErr := repo.DiffWorkingTreeFast(ctx); dErr == nil && len(dirty) > 0 {
		p := astcore.NewParser()
		var cands []gitrepo.FileChange
		var specs []string
		for _, ch := range dirty {
			if len(cands) >= 15 {
				break
			}
			if ch.Kind == gitrepo.ChangeAdded || ch.Kind == gitrepo.ChangeDeleted || ch.Untracked {
				continue
			}
			if _, ok := p.Supports(ch.Path); !ok {
				continue
			}
			cands = append(cands, ch)
			specs = append(specs, "HEAD:"+filepath.ToSlash(cmp.Or(ch.OldPath, ch.Path)))
		}
		if len(specs) > 0 {
			sigCtx, sigCancel := context.WithTimeout(ctx, 250*time.Millisecond)
			blobs, _ := repo.BatchShowFiles(sigCtx, specs)
			sigCancel()
			for i, ch := range cands {
				if len(hints.ExportedSigDeltas) >= 5 {
					break
				}
				bb := blobs[specs[i]]
				hb, hErr := repo.ReadWorkingFile(ch.Path)
				if hErr != nil || len(bb) == 0 || len(hb) == 0 || len(bb) > 256*1024 || len(hb) > 256*1024 {
					continue
				}
				bf, _ := astcore.ParseFileLight(p, ch.Path, bb)
				hf, _ := astcore.ParseFileLight(p, ch.Path, hb)
				for _, d := range diffExportedSignatures(bf, hf) {
					hints.ExportedSigDeltas = append(hints.ExportedSigDeltas, ch.Path+": "+d)
					if len(hints.ExportedSigDeltas) >= 5 {
						break
					}
				}
			}
		}
	}
	if events, err := loadRepoRunEvents(repo); err == nil {
		now := time.Now().UTC()
		for i := len(events) - 1; i >= 0; i-- {
			ev := events[i]
			if branch != "" && ev.Branch != "" && ev.Branch != branch {
				continue
			}
			if !ev.Timestamp.IsZero() && now.Sub(ev.Timestamp) > 2*time.Hour {
				break
			}
			isVerifyEv := ev.Source == "" || ev.Source == "check" || ev.Source == "ci" || ev.Source == "mcp" ||
				(ev.Source == "hook" && (ev.CmdClass == "hook:stop" || ev.CmdClass == "hook:post"))
			if !isVerifyEv {
				continue
			}
			if ev.Passed {
				break // A newer passing check/stop cleared prior blockers — never resurrect ghost blockers!
			}
			if len(ev.FindingsByRule) > 0 {
				for rid := range ev.FindingsByRule {
					hints.LastCheckBlockers = append(hints.LastCheckBlockers, rid)
					if len(hints.LastCheckBlockers) >= 5 {
						break
					}
				}
				break
			}
		}
	}
	return hints
}

// syncLocalHookProfile surgically updates `[hooks].profile` in `<cacheDir>/local.toml` without clobbering
// sibling keys (`search`, `domains`, `auto_wrap`), eliminating silent no-op after `loup hook install --profile full`.
func syncLocalHookProfile(cacheDir, scope, profile string) {
	if cacheDir == "" || profile == "" {
		return
	}
	localPath := filepath.Join(cacheDir, "local.toml")
	raw, err := os.ReadFile(localPath)
	if err != nil {
		if scope != "local" {
			return
		}
		_ = os.MkdirAll(cacheDir, 0o755)
		_ = os.WriteFile(localPath, []byte(fmt.Sprintf("[hooks]\nprofile = %q\n", profile)), 0o644)
		return
	}
	lines := strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n")
	inHooks := false
	replaced := false
	hooksHeaderIdx := -1
	for i, ln := range lines {
		t := strings.TrimSpace(ln)
		if strings.HasPrefix(t, "[") && strings.HasSuffix(t, "]") {
			inHooks = strings.EqualFold(t, "[hooks]")
			if inHooks {
				hooksHeaderIdx = i
			}
			continue
		}
		if inHooks && strings.HasPrefix(t, "profile") {
			if k, _, ok := strings.Cut(t, "="); ok && strings.TrimSpace(k) == "profile" {
				lines[i] = fmt.Sprintf("profile = %q", profile)
				replaced = true
				break
			}
		}
	}
	if !replaced {
		if hooksHeaderIdx >= 0 {
			out := make([]string, 0, len(lines)+1)
			out = append(out, lines[:hooksHeaderIdx+1]...)
			out = append(out, fmt.Sprintf("profile = %q", profile))
			out = append(out, lines[hooksHeaderIdx+1:]...)
			lines = out
		} else {
			lines = append(lines, "", "[hooks]", fmt.Sprintf("profile = %q", profile))
		}
	}
	_ = os.WriteFile(localPath, []byte(strings.Join(lines, "\n")), 0o644)
}

// defaultStopTimeoutMs returns the platform-aware cooperative timeout budget for diff-only Stop hooks.
// Windows git.exe process creation + Defender adds ~100-200ms per fork even when Go diff checks take <1ms.
func defaultStopTimeoutMs(large bool) int {
	if runtime.GOOS == "windows" {
		if large {
			return 1800
		}
		return 1200
	}
	if large {
		return 450
	}
	return 250
}
