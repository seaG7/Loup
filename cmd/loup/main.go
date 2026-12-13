package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"sync"
	"syscall"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/config"
	"github.com/seaG7/Loup/internal/gitrepo"
	"github.com/seaG7/Loup/internal/graph"
	"github.com/seaG7/Loup/internal/model"
)

var version = "0.3.0-dev"

const gitEmptyTree = "4b825dc642cb6eb9a060e54bf8d69288fbee4904"

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := run(ctx, os.Args[1:])
	stop()
	os.Exit(code)
}

func run(ctx context.Context, args []string) int {
	if len(args) == 0 {
		printUsage()
		return model.ExitOK
	}

	switch args[0] {
	case "version", "--version", "-v":
		fmt.Printf("loup %s\n", version)
		return model.ExitOK
	case "help", "--help", "-h":
		printUsage()
		return model.ExitOK
	case "check":
		return cmdCheck(ctx, args[1:])
	case "review":
		return cmdReview(ctx, args[1:])
	case "docs":
		return cmdDocs(ctx, args[1:])
	case "kb":
		return cmdKB(ctx, args[1:])
	case "ctx":
		return cmdCtx(ctx, args[1:])
	case "view":
		return cmdView(ctx, args[1:])
	case "map":
		return cmdMap(ctx, args[1:])
	case "digest":
		return cmdDigest(ctx, args[1:])
	case "wrap":
		return cmdWrap(ctx, args[1:])
	case "stats":
		return cmdStats(ctx, args[1:])
	case "tune":
		return cmdTune(ctx, args[1:])
	case "doctor":
		return cmdDoctor(ctx, args[1:])
	case "init":
		return cmdInit(ctx, args[1:])
	case "changed":
		return cmdChanged(ctx, args[1:])
	case "rule":
		return cmdRule(ctx, args[1:])
	case "hook":
		return cmdHook(ctx, args[1:])
	default:
		fmt.Fprintf(os.Stderr, "loup: unknown command %q\n\n", args[0])
		printUsage()
		return model.ExitRuntimeError
	}
}

func printUsage() {
	fmt.Print(`loup — Commit-First AI Integrity Gate, Zero-Token Living Docs, Brutal Analytics & Zero-Rule Self-Tuning

Usage:
  loup check   [range] [--base <ref>] [--ci] [--history N] [--worktrees] [--mutate [--mutate-cmd <cmd>]] [--no-record] [--format text|json|sarif|gitlab-codequality]
  loup review  [commit|range] [--base <ref>] [--ci] [--format text|json]
  loup docs    <update|check|sync|audit>
  loup kb      <new <slug> [--for <path|symbol|route>] | list [--tag <t>] | check>
  loup ctx     [--budget N] [--diff] [--no-inline-kb] [target1 target2 ...]
  loup view    [scope] [--flow <route|file|domain>] [--diff [range]] [--format auto|ascii|mermaid]
  loup map     [--out <path>] [--diff <working|range>] [--scope <domain>] [--max-domains N] [--open]
  loup digest  [--sarif|--junit|--go-test-json|--squawk|--oasdiff|--ast-grep|--trufflehog|--biome <file> | --from-gh <owner/repo:run_id> | stdin] [--budget N] [--no-record]
  loup wrap    [--budget N] [--no-record] -- <cmd> [args...]
  loup stats   [merge <runs.jsonl...> | --days N --open --record --format text|json|markdown]
  loup tune    [--proposals | --apply <id> | --dismiss <id> --reason <why> | rule test | rule backtest --last N]
  loup doctor  [--format text|json]
  loup init    [--dry-run] [--ci github|gitlab|none] [--uninstall [--purge]]
  loup changed [--base <ref>] [--ci] [--tests] [--format text|json|github-outputs]
  loup rule    test
  loup hook    <install|uninstall|pre|post|stop> [--agent claude|codex|cursor|opencode|all]
  loup version
`)
}

func openRepoAndConfig(ctx context.Context) (*gitrepo.Repo, config.Config, error) {
	cwd, err := os.Getwd()
	if err != nil {
		return nil, config.Config{}, err
	}
	repo, err := gitrepo.Open(ctx, cwd)
	if err != nil {
		return nil, config.Config{}, err
	}
	cfg, err := config.Load(repo.TopLevel)
	if err != nil {
		return nil, config.Config{}, err
	}
	return repo, cfg, nil
}

func indexRepo(ctx context.Context, repo *gitrepo.Repo, parser astcore.Parser) ([]*astcore.FileFacts, *graph.Graph, []string) {
	paths, err := repo.ListWorkingFiles(ctx)
	if err != nil {
		return nil, graph.Build(repo.TopLevel, nil), nil
	}
	cache := graph.LoadFactsCacheWithSpec(repo.CacheDir(), astcore.ParserSpecHash(parser))
	blobOIDs, _ := repo.ListBlobOIDs(ctx)
	dirtyMap, dirtyErr := repo.DirtyPaths(ctx)
	canUseBlobOID := dirtyErr == nil && len(blobOIDs) > 0

	type parseJob struct {
		idx int
		rel string
		oid string // non-empty when clean tracked file
	}

	supported := make([]string, 0, len(paths))
	for _, rel := range paths {
		if _, ok := parser.Supports(rel); ok {
			supported = append(supported, rel)
		}
	}

	results := make([]*astcore.FileFacts, len(supported))
	activeKeys := make(map[string]bool, len(supported))
	var jobs []parseJob

	for i, rel := range supported {
		if canUseBlobOID && !dirtyMap[rel] {
			if oid, ok := blobOIDs[rel]; ok && oid != "" {
				key := graph.BlobCacheKey(rel, oid)
				activeKeys[key] = true
				if cached, hit := cache.ByContentKey[key]; hit && cached != nil {
					results[i] = cached
					continue
				}
				jobs = append(jobs, parseJob{idx: i, rel: rel, oid: oid})
				continue
			}
		}
		jobs = append(jobs, parseJob{idx: i, rel: rel})
	}

	dirty := false
	if len(jobs) > 0 {
		type parseOut struct {
			idx   int
			key   string
			facts *astcore.FileFacts
		}
		workers := max(1, min(runtime.GOMAXPROCS(0), len(jobs)))
		jobCh := make(chan parseJob, len(jobs))
		outCh := make(chan parseOut, len(jobs))
		for _, j := range jobs {
			jobCh <- j
		}
		close(jobCh)

		var wg sync.WaitGroup
		for range workers {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for j := range jobCh {
					raw, rErr := os.ReadFile(filepath.Join(repo.TopLevel, filepath.FromSlash(j.rel)))
					if rErr != nil {
						continue
					}
					norm := gitrepo.NormalizeLF(raw)
					key := ""
					if j.oid != "" {
						key = graph.BlobCacheKey(j.rel, j.oid)
					} else {
						key = graph.CacheKey(j.rel, norm)
					}
					if cached, hit := cache.ByContentKey[key]; hit && cached != nil {
						outCh <- parseOut{idx: j.idx, key: key, facts: cached}
						continue
					}
					facts, pErr := parser.ParseFile(j.rel, norm)
					if pErr != nil || facts == nil {
						continue
					}
					if j.oid != "" {
						facts.BlobOID = j.oid
					}
					outCh <- parseOut{idx: j.idx, key: key, facts: facts}
				}
			}()
		}
		wg.Wait()
		close(outCh)

		for r := range outCh {
			activeKeys[r.key] = true
			if _, existed := cache.ByContentKey[r.key]; !existed {
				cache.ByContentKey[r.key] = r.facts
				dirty = true
			}
			results[r.idx] = r.facts
		}
	}

	files := make([]*astcore.FileFacts, 0, len(supported))
	for _, f := range results {
		if f != nil {
			files = append(files, f)
		}
	}
	if dirty || len(cache.ByContentKey) > len(activeKeys)+50 {
		cache.Prune(activeKeys)
		_ = cache.Save(repo.CacheDir())
	}
	return files, graph.Build(repo.TopLevel, files), paths
}

func resolveDiffChanges(ctx context.Context, repo *gitrepo.Repo, cfg config.Config, baseFlag string, ciFlag bool) ([]gitrepo.FileChange, string, string, string, int) {
	baseRef := repo.ResolveDefaultBranch(ctx, baseFlag, cfg.Git.DefaultBranch)
	headSHA, _ := repo.HeadSHA(ctx)

	var changes []gitrepo.FileChange
	var diffBase, headRef string
	var err error

	if ciFlag {
		headRef = "HEAD"
		prBaseEnv := os.Getenv("GITHUB_BASE_REF") != "" || os.Getenv("CI_MERGE_REQUEST_TARGET_BRANCH_NAME") != ""
		if mb, mbErr := repo.MergeBase(ctx, baseRef, "HEAD"); mbErr == nil && mb != headSHA {
			diffBase = mb
		} else if errors.Is(mbErr, gitrepo.ErrShallowNoMergeBase) {
			fmt.Fprintf(os.Stderr, "loup: %v\n", mbErr)
			return nil, "", "", "", model.ExitRuntimeError
		} else if mbErr != nil && (prBaseEnv || baseFlag != "") {
			// SECURITY P0 FIX: Never silently fall back to HEAD~1 on multi-commit PRs when base ref cannot be resolved!
			fmt.Fprintf(os.Stderr, "loup: failed to compute merge-base with %q: %v (ensure base ref is fetched with fetch-depth: 0)\n", baseRef, mbErr)
			return nil, "", "", "", model.ExitRuntimeError
		} else {
			if _, pErr := repo.ResolveCommitSHA(ctx, "HEAD~1"); pErr == nil {
				diffBase = "HEAD~1"
			} else if commits, _ := repo.RecentCommits(ctx, 2); len(commits) >= 2 {
				diffBase = commits[1].SHA
			} else {
				diffBase = gitEmptyTree
			}
		}
		changes, err = repo.DiffRange(ctx, diffBase, "HEAD")
	} else {
		curBranch := repo.CurrentBranch(ctx)
		if curBranch == baseRef || baseRef == "HEAD" {
			diffBase = "HEAD"
		} else if mb, mbErr := repo.MergeBase(ctx, baseRef, "HEAD"); mbErr == nil {
			diffBase = mb
		} else {
			diffBase = "HEAD"
		}
		changes, err = repo.DiffWorkingTree(ctx, diffBase)
	}
	if err != nil {
		if headSHA == "" {
			fmt.Println("loup: repository has no commits yet (nothing to diff)")
			return nil, "", "", "", model.ExitOK
		}
		fmt.Fprintf(os.Stderr, "loup: %v\n", err)
		return nil, "", "", "", model.ExitRuntimeError
	}
	return changes, diffBase, headRef, headSHA, -1
}
