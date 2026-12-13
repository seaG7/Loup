package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/pelletier/go-toml/v2"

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
		fmt.Fprintln(os.Stderr, "usage: loup hook <install|uninstall|pre|post|stop>")
		return model.ExitRuntimeError
	}
	switch args[0] {
	case "install":
		fs := flag.NewFlagSet("hook install", flag.ContinueOnError)
		agent := fs.String("agent", "all", "Target agent: claude | codex | cursor | opencode | all")
		dryRun := fs.Bool("dry-run", false, "Preview files without writing")
		if err := fs.Parse(args[1:]); err != nil {
			return model.ExitRuntimeError
		}
		root, err := resolveHookRepoRoot(ctx)
		if err != nil {
			fmt.Fprintf(os.Stderr, "loup hook install: %v\n", err)
			return model.ExitRuntimeError
		}
		res, err := hooks.Install(root, *agent, *dryRun)
		if err != nil {
			fmt.Fprintf(os.Stderr, "loup hook install: %v\n", err)
			return model.ExitRuntimeError
		}
		verb := "installed"
		if *dryRun {
			verb = "would install"
		}
		fmt.Printf("loup hook install: %s native hooks (%s)\n", verb, strings.Join(res.Files, ", "))
		return model.ExitOK

	case "uninstall":
		fs := flag.NewFlagSet("hook uninstall", flag.ContinueOnError)
		agent := fs.String("agent", "all", "Target agent: claude | codex | cursor | opencode | all")
		if err := fs.Parse(args[1:]); err != nil {
			return model.ExitRuntimeError
		}
		root, err := resolveHookRepoRoot(ctx)
		if err != nil {
			fmt.Fprintf(os.Stderr, "loup hook uninstall: %v\n", err)
			return model.ExitRuntimeError
		}
		res, err := hooks.Uninstall(root, *agent)
		if err != nil {
			fmt.Fprintf(os.Stderr, "loup hook uninstall: %v\n", err)
			return model.ExitRuntimeError
		}
		fmt.Printf("loup hook uninstall: cleaned %d file(s)\n", len(res.Files))
		return model.ExitOK

	case "pre", "post", "stop":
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
		case "stop":
			parser := loadTrustedHookParser(ctx, repo)
			// Build/load warm CSR graph + RepoFiles using HEAD-trusted parser so boundary_deny,
			// DUPLICATE_HELPER_REUSE, and cross-file cheats ALL enforce cleanly on Stop!
			if repo != nil && !ev.StopHookActive && ev.LoopCount == 0 {
				if changes, cErr := repo.DiffWorkingTree(ctx, "HEAD"); cErr == nil && len(changes) > 0 {
					files, g, _ := indexRepo(ctx, repo, parser)
					dec = hooks.HandleStopWithChanges(ctx, repo, cfg, parser, g, files, changes, ev)
				}
			}
		}

		// Record ONLY blocked hooks (never passing pre/post — preserves sub-20ms hot path & honest FirstGreenRate!).
		if dec.Blocked && repo != nil && cfg.Analytics.Enabled {
			byRule := make(map[string]int, len(dec.RuleIDs))
			for _, id := range dec.RuleIDs {
				byRule[id]++
			}
			headSHA, _ := repo.HeadSHA(ctx)
			_ = analytics.AppendRunEvent(repo.CacheDir(), model.CommitRunEvent{
				SchemaVersion:  1,
				Timestamp:      time.Now().UTC(),
				Branch:         repo.CurrentBranch(ctx),
				CommitSHA:      headSHA,
				Passed:         false,
				Source:         "hook",
				HookBlocked:    1,
				FindingsByRule: byRule,
				FailureClasses: map[model.FailureClass]int{model.FailIntegrityBlock: max(1, len(dec.RuleIDs))},
			})
		}

		if dec.Blocked {
			if dec.Message != "" {
				fmt.Fprintln(os.Stderr, dec.Message)
			}
			return hooks.ExitHookBlock
		}
		if dec.StdoutJSON != "" {
			fmt.Println(dec.StdoutJSON)
		} else if dec.Message != "" {
			fmt.Fprintln(os.Stderr, dec.Message)
		}
		return model.ExitOK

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

// openRepoTrustedFromHead loads loup.toml strictly from HEAD (NEVER untrusted working tree!)
// so an agent cannot poison hooks by editing loup.toml on a clean tree first!
func openRepoTrustedFromHead(ctx context.Context) (*gitrepo.Repo, config.Config) {
	cfg := config.Default()
	config.NormalizeAndApplyEnv(&cfg)
	cwd, err := os.Getwd()
	if err != nil {
		return nil, cfg
	}
	repo, err := gitrepo.Open(ctx, cwd)
	if err != nil {
		return nil, cfg
	}
	if raw, sErr := repo.ShowFile(ctx, "HEAD", config.DefaultFileName); sErr == nil && len(raw) > 0 {
		headCfg := config.Default()
		if toml.Unmarshal(raw, &headCfg) == nil {
			config.NormalizeAndApplyEnv(&headCfg)
			return repo, headCfg
		}
	}
	return repo, cfg
}

// loadTrustedHookParser loads `.loup/languages/*.{toml,scm}` strictly from HEAD (NEVER untrusted working tree!).
func loadTrustedHookParser(ctx context.Context, repo *gitrepo.Repo) astcore.Parser {
	if repo == nil {
		return astcore.NewParser()
	}
	treeFiles, err := repo.ListTreeFiles(ctx, "HEAD", astcore.CustomLangsDir)
	if err != nil || len(treeFiles) == 0 {
		return astcore.NewParser()
	}
	var specs []string
	for _, rel := range treeFiles {
		l := strings.ToLower(rel)
		if strings.HasSuffix(l, ".toml") || strings.HasSuffix(l, ".scm") {
			specs = append(specs, "HEAD:"+rel)
		}
	}
	blobs, bErr := repo.BatchShowFiles(ctx, specs)
	tomlBlobs := make(map[string][]byte)
	scmBlobs := make(map[string][]byte)
	for _, rel := range treeFiles {
		l := strings.ToLower(rel)
		if !strings.HasSuffix(l, ".toml") && !strings.HasSuffix(l, ".scm") {
			continue
		}
		var raw []byte
		if bErr == nil && blobs != nil {
			raw = blobs["HEAD:"+rel]
		} else {
			raw, _ = repo.ShowFile(ctx, "HEAD", rel)
		}
		if len(raw) == 0 {
			continue
		}
		if strings.HasSuffix(l, ".toml") {
			tomlBlobs[rel] = raw
		} else {
			scmBlobs[rel] = raw
		}
	}
	return astcore.NewParserFromBlobs(tomlBlobs, scmBlobs)
}
