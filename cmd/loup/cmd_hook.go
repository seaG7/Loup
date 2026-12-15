package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/seaG7/Loup/internal/analytics"
	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/config"
	"github.com/seaG7/Loup/internal/gitrepo"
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
		agent := fs.String("agent", "all", "Target agent: claude | codex | cursor | opencode | all")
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
		agent := fs.String("agent", "all", "Target agent: claude | codex | cursor | opencode | all")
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
		agent := fs.String("agent", "", "Host agent dialect: claude | codex | cursor | opencode")
		_ = fs.Parse(args[1:])

		raw, _ := io.ReadAll(io.LimitReader(os.Stdin, 2*1024*1024))
		ev := hooks.ParseEvent(raw)
		ev.Agent = *agent
		repo, cfg := openRepoTrustedFromHead(ctx)

		var dec hooks.Decision
		switch args[0] {
		case "pre":
			dec = hooks.HandlePre(ctx, repo, cfg, ev, nil, verify.DefaultRegistryEndpoints())
		case "post":
			parser := loadTrustedHookParser(ctx, repo)
			dec = hooks.HandlePost(ctx, repo, cfg, parser, ev)
		case "pre-compact":
			dec = hooks.HandlePreCompact(ctx, repo, ev)
		case "session-start":
			dec = hooks.HandleSessionStart(ctx, repo, ev)
		case "subagent-stop":
			parser := loadTrustedHookParser(ctx, repo)
			dec = hooks.HandleSubagentStop(ctx, repo, cfg, parser, ev)
		case "stop":
			parser := loadTrustedHookParser(ctx, repo)
			// Build/load warm CSR graph + RepoFiles + KBNotes using HEAD-trusted config/parser so
			// boundary_deny, DUPLICATE_HELPER_REUSE, KB_BROKEN_*, and cross-file cheats ALL enforce on Stop!
			if repo != nil && !ev.StopHookActive && ev.LoopCount == 0 {
				if changes, cErr := repo.DiffWorkingTree(ctx, "HEAD"); cErr == nil && len(changes) > 0 {
					files, g, workingFiles := indexRepo(ctx, repo, parser)
					var kbNotes []model.KBNote
					hasDocChange := false
					for _, ch := range changes {
						low := strings.ToLower(ch.Path)
						if strings.HasSuffix(low, ".md") || strings.HasSuffix(low, ".mdc") {
							hasDocChange = true
							break
						}
					}
					if hasDocChange {
						kbCfg := cfg
						kbCfg.Docs.KBDirs = trustedKBDirsFromRef(ctx, repo, "HEAD", cfg.Docs.KBDirs)
						kbNotes, _ = indexDocs(ctx, repo, kbCfg, workingFiles)
					}
					dec = hooks.HandleStopWithKB(ctx, repo, cfg, parser, g, files, kbNotes, changes, ev)
				}
			}
		}

		// Record blocked hooks AND loop-breaker escalations (never passing pre/post — preserves sub-20ms hot path!).
		if (dec.Blocked || dec.LoopBroken) && repo != nil && cfg.Analytics.Enabled {
			byRule := make(map[string]int, len(dec.RuleIDs))
			for _, id := range dec.RuleIDs {
				byRule[id]++
			}
			loopBreaks := 0
			if dec.LoopBroken {
				loopBreaks = 1
			}
			headSHA, _ := repo.HeadSHA(ctx)
			_ = analytics.AppendRunEvent(sharedRunsDir(repo), model.CommitRunEvent{
				SchemaVersion:  1,
				Timestamp:      time.Now().UTC(),
				Branch:         repo.CurrentBranch(ctx),
				CommitSHA:      headSHA,
				Passed:         false,
				Source:         "hook",
				HookBlocked:    1,
				LoopBreaks:     loopBreaks,
				FindingsByRule: byRule,
				FailureClasses: map[model.FailureClass]int{model.FailIntegrityBlock: max(1, len(dec.RuleIDs))},
			})
		}

		exitCode, stdoutMsg, stderrMsg := hooks.FormatAgentOutput(*agent, args[0], dec)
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
// so an agent cannot poison hooks by editing loup.toml on a clean tree first!
func openRepoTrustedFromHead(ctx context.Context) (*gitrepo.Repo, config.Config) {
	cfg := config.Default()
	config.NormalizeAndApplyEnv(&cfg)
	cwd, err := os.Getwd()
	if err != nil {
		return nil, cfg
	}
	repo, headSHA, err := gitrepo.OpenFast(ctx, cwd)
	if err != nil {
		return nil, cfg
	}
	return repo, hooks.LoadHeadConfigCached(ctx, repo, headSHA)
}

// loadTrustedHookParser loads `.loup/languages/*.{toml,scm}` strictly from HEAD (NEVER untrusted working tree!).
func loadTrustedHookParser(ctx context.Context, repo *gitrepo.Repo) astcore.Parser {
	return loadTrustedParserAtRef(ctx, repo, "HEAD")
}

func loadTrustedParserAtRef(ctx context.Context, repo *gitrepo.Repo, ref string) astcore.Parser {
	return verify.LoadTrustedParser(ctx, repo, ref, astcore.NewParser())
}
