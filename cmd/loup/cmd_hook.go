package main

import (
	"cmp"
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/seaG7/Loup/internal/analytics"
	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/config"
	"github.com/seaG7/Loup/internal/digest"
	"github.com/seaG7/Loup/internal/gitrepo"
	"github.com/seaG7/Loup/internal/graph"
	"github.com/seaG7/Loup/internal/hooks"
	"github.com/seaG7/Loup/internal/model"
	"github.com/seaG7/Loup/internal/verify"
)

func cmdHook(ctx context.Context, args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: loup hook <install|uninstall|git-install|pre|post|stop|pre-compact|session-start|subagent-stop>")
		return model.ExitRuntimeError
	}
	switch args[0] {
	case "install":
		fs := flag.NewFlagSet("hook install", flag.ContinueOnError)
		agent := fs.String("agent", "all", "Target agent: claude | codex | cursor | opencode | gemini | antigravity | windsurf | grok | all")
		scope := fs.String("scope", "local", "Config scope: local | repo | global")
		profile := fs.String("profile", "minimal", "Hook profile: minimal (PreToolUse+Stop) | standard | full")
		dryRun := fs.Bool("dry-run", false, "Preview files without writing")
		if err := fs.Parse(args[1:]); err != nil {
			return model.ExitRuntimeError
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
		// Keep `<cacheDir>/local.toml` [hooks].profile in sync so `loup hook install --profile full` takes effect immediately!
		if !*dryRun {
			if repo, _, gErr := gitrepo.OpenFast(ctx, root); gErr == nil && repo != nil {
				syncLocalHookProfile(repo.CacheDir(), *scope, *profile)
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
		agent := fs.String("agent", "all", "Target agent: claude | codex | cursor | opencode | gemini | antigravity | windsurf | grok | all")
		scope := fs.String("scope", "local", "Config scope: local | repo | global")
		if err := fs.Parse(args[1:]); err != nil {
			return model.ExitRuntimeError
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
		if err := fs.Parse(args[1:]); err != nil {
			return model.ExitRuntimeError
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
		p, err := hooks.InstallGitHook(repo.CommonDir, *dryRun)
		if err != nil {
			fmt.Fprintf(os.Stderr, "loup hook git-install: %v\n", err)
			return model.ExitRuntimeError
		}
		fmt.Printf("loup hook git-install: configured %s\n", p)
		return model.ExitOK

	case "pre", "post", "stop", "pre-compact", "session-start", "subagent-stop":
		fs := flag.NewFlagSet("hook "+args[0], flag.ContinueOnError)
		agent := fs.String("agent", "", "Host agent dialect: claude | codex | cursor | opencode | gemini | antigravity | windsurf | grok")
		_ = fs.Parse(args[1:])

		startTime := time.Now()
		raw, _ := io.ReadAll(io.LimitReader(os.Stdin, 2*1024*1024))
		ev := hooks.ParseEvent(raw)
		ev.Agent = *agent
		repo, cfg, headSHA := openRepoTrustedFromHead(ctx)
		ev.HeadSHA = headSHA

		prof := strings.ToLower(strings.TrimSpace(cfg.Hooks.Profile))
		var dec hooks.Decision
		stopTimedOut := false
		switch args[0] {
		case "pre":
			dec = hooks.HandlePre(ctx, repo, cfg, ev, nil)
		case "post":
			if prof != "minimal" {
				parser := loadTrustedHookParser(ctx, repo)
				dec = hooks.HandlePost(ctx, repo, cfg, parser, ev)
			}
		case "pre-compact":
			// Promoted to minimal (default) profile: 0ms on normal calls, fires ONLY on compaction!
			hints := collectPreCompactHints(ctx, repo)
			dec = hooks.HandlePreCompactWithHints(ctx, repo, ev, hints)
		case "session-start":
			// Promoted to minimal (default) profile: restores <=350-tok snapshot ONLY after compaction!
			dec = hooks.HandleSessionStart(ctx, repo, ev)
		case "subagent-stop":
			if prof != "minimal" {
				parser := loadTrustedHookParser(ctx, repo)
				dec = hooks.HandleSubagentStop(ctx, repo, cfg, parser, ev)
			}
		case "stop":
			// Build/load warm CSR graph + RepoFiles + KBNotes under a hard fail-open timeout budget
			// (default 150ms warm; up to 600ms once on cold cache) so Stop hooks NEVER stall the editor!
			if repo != nil && !ev.StopHookActive && ev.LoopCount == 0 {
				if changes, cErr := repo.DiffWorkingTree(ctx, "HEAD"); cErr == nil && len(changes) > 0 {
					stopFP := hooks.ComputeStopCleanFingerprint(repo, headSHA, cfg, changes)
					if hooks.IsStopCleanCached(repo.CacheDir(), headSHA, stopFP) {
						break
					}
					parser := loadTrustedHookParser(ctx, repo)
					hasCodeChange := false
					for _, ch := range changes {
						if _, ok := parser.Supports(ch.Path); ok {
							hasCodeChange = true
							break
						}
					}
					budgetMs := cfg.Hooks.StopTimeoutMs
					if budgetMs <= 0 {
						budgetMs = 150
					}
					budget := time.Duration(budgetMs) * time.Millisecond
					coldFactsMissing := false
					if _, sErr := os.Stat(filepath.Join(repo.CacheDir(), "facts.cbor.zst")); sErr != nil {
						coldFactsMissing = true
						budget = min(budget*4, 600*time.Millisecond)
					}
					idxCtx, idxCancel := context.WithTimeout(ctx, budget)
					var files []*astcore.FileFacts
					var g *graph.Graph
					if hasCodeChange {
						// Persist cold facts.cbor.zst ONLY when absent so subsequent Stop calls run warm (<150ms)!
						// Pure doc/mechanical-only diffs skip graph indexing at StageLocal (doc drift is Advisory).
						files, g, _ = indexRepoWithOpts(idxCtx, repo, parser, indexOpts{SkipSave: !coldFactsMissing})
					}
					timedOut := idxCtx.Err() != nil
					idxCancel()

					if timedOut {
						stopTimedOut = true
						// Fresh short context for diff-only core integrity fallback (never reuse expired idxCtx!).
						fbCtx, fbCancel := context.WithTimeout(ctx, 150*time.Millisecond)
						dec = hooks.HandleStopWithKB(fbCtx, repo, cfg, parser, nil, nil, nil, changes, ev)
						fbCancel()
					} else {
						dec = hooks.HandleStopWithKB(ctx, repo, cfg, parser, g, files, nil, changes, ev)
						if !dec.Blocked {
							hooks.SaveStopCleanCached(repo.CacheDir(), headSHA, stopFP)
						}
					}
				}
			}
		}

		// Format agent output FIRST so telemetry measures strictly what was ACTUALLY emitted to the host agent
		// (never billing discarded AdditionalContext on Antigravity/Windsurf/Grok, and accurately accounting for
		// compaction restores, PostToolUse notes, and block messages!).
		exitCode, stdoutMsg, stderrMsg := hooks.FormatAgentOutput(*agent, args[0], dec)

		elapsed := time.Since(startTime)
		elapsedMs := int(elapsed.Milliseconds())
		elapsedUs := max(1, int(elapsed.Microseconds()))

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
		case args[0] == "session-start" && actualInjected > 0:
			hookOutcome = "restore"
		case args[0] == "pre-compact":
			hookOutcome = "snapshot"
		case actualInjected > 0:
			hookOutcome = "jit"
		case args[0] == "pre" && dec.StdoutJSON != "" && stdoutMsg != "" && stdoutMsg != "{}" && stdoutMsg != `{"decision":"allow"}`:
			hookOutcome = "autowrap"
		}

		if repo != nil && cfg.Analytics.Enabled {
			runsDir := sharedRunsDir(repo)
			// Ultra-lightweight (<0.15ms, zero-lock, zero-JSON) TSV trace for EVERY hook call (incl. silent no-op & auto-wrap!).
			analytics.AppendHookTrace(runsDir, args[0], *agent, hookOutcome, elapsedUs)

			// High-signal events go into runs.jsonl (keeping silent no-op hooks 0-JSON-write!).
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
					CmdClass:          "hook:" + args[0],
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
		return exitCode

	default:
		fmt.Fprintf(os.Stderr, "loup hook: unknown subcommand %q (expected install|uninstall|pre|post|stop)\n", args[0])
		return model.ExitRuntimeError
	}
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
	cfg := config.Default()
	config.NormalizeAndApplyEnv(&cfg)
	cwd, err := os.Getwd()
	if err != nil {
		return nil, cfg, ""
	}
	repo, headSHA, err := gitrepo.OpenFast(ctx, cwd)
	if err != nil {
		return nil, cfg, ""
	}
	return repo, hooks.LoadHeadConfigCached(ctx, repo, headSHA), headSHA
}

// loadTrustedHookParser loads `.loup/languages/*.{toml,scm}` strictly from HEAD (NEVER untrusted working tree!).
func loadTrustedHookParser(ctx context.Context, repo *gitrepo.Repo) astcore.Parser {
	return loadTrustedParserAtRef(ctx, repo, "HEAD")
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
	hints.SessionHandoff = readBoundedSessionHandoff(repo.CacheDir(), branch, 3)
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
