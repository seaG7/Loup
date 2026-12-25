package main

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"slices"
	"sync"
	"syscall"
	"time"

	"github.com/seaG7/Loup/internal/analytics"
	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/config"
	"github.com/seaG7/Loup/internal/gitrepo"
	"github.com/seaG7/Loup/internal/graph"
	"github.com/seaG7/Loup/internal/hooks"
	"github.com/seaG7/Loup/internal/model"
	"github.com/seaG7/Loup/internal/rules"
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
		fmt.Printf("loup %s\n", resolveVersion())
		return model.ExitOK
	case "help", "--help", "-h":
		if len(args) > 1 && (args[1] == "--all" || args[1] == "-a" || args[1] == "all") {
			printUsageAll()
		} else {
			printUsage()
		}
		return model.ExitOK
	case "check":
		return cmdCheck(ctx, args[1:])
	case "ci":
		return cmdCI(ctx, args[1:])
	case "baseline":
		return cmdBaseline(ctx, args[1:])
	case "review":
		return cmdReview(ctx, args[1:])
	case "docs":
		return cmdDocs(ctx, args[1:])
	case "kb":
		return cmdKB(ctx, args[1:])
	case "remember":
		return cmdRemember(ctx, args[1:])
	case "mcp":
		return cmdMCP(ctx, args[1:])
	case "ctx":
		return cmdCtx(ctx, args[1:])
	case "search":
		return cmdSearch(ctx, args[1:])
	case "view":
		return cmdView(ctx, args[1:])
	case "map":
		return cmdMap(ctx, args[1:])
	case "digest":
		return cmdDigest(ctx, args[1:])
	case "wrap":
		return cmdWrap(ctx, args[1:])
	case "test":
		return cmdTest(ctx, args[1:])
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
	case "wt":
		return cmdWT(ctx, args[1:])
	default:
		fmt.Fprintf(os.Stderr, "loup: unknown command %q\n\n", args[0])
		printUsage()
		return model.ExitRuntimeError
	}
}

func printUsage() {
	fmt.Print(`loup — Deterministic AI Code Integrity Control Plane & On-Demand Graph Harness ($0 LLM)

Core Workflow (8 Commands):
  loup init      [--team] [--auto-wrap] [--full-hooks] [--with-docs] [--write-agents] [--skill] [--mcp] [--dry-run] [--uninstall]
  loup check     [range] [--ci] [--fast] [--staged|--uncommitted] [--explain] [--ingest <fmt>:<path>] [--adapters] [--fix] [--mutate] [--format text|agent|json|sarif|github-review]
  loup ci        [range] [--stage ...] [--mode ...] [--sarif-out <p>] [--review-out <p>] [--fix-packet-out <p>] [--receipt-out <p>] [--format text|agent|json|sarif|gitlab-codequality|github-review]
  loup ctx       [--task "<intent>"] [--diff] [--refs|--trace|--impact] [--budget N] [target | file#Symbol | file:line ...]
  loup test      [--base <ref>] [--dry-run] [--budget N]          (graph-targeted compressed test run)
  loup wrap      [discover | recall <id>] [--budget N] [--sarif|--junit|--stdin] -- <cmd> [args...]
  loup map       [--diff <working|range>] [--scope <domain>] [--open]
  loup stats     [--gain [--format text|json|markdown]] [--days N] [--open]

Day-0 Zero-Setup Audit & Integrations:
  loup docs audit [--strict] [--migrate [--apply]] [--format text|json]
  loup rule       <test | backtest [--last N] | pack list|install <name>>
  loup mcp        [--allow-autofix]                                (3-tool NDJSON stdio MCP server)
  loup hook       <install|uninstall|git-install|pre|post|stop> [--profile minimal|standard|full]

Run 'loup help --all' for all commands (search, remember, review, changed, docs, kb, baseline, doctor, tune, wt).
`)
}

func printUsageAll() {
	fmt.Print(`loup — Deterministic AI Code Integrity Control Plane & On-Demand Graph Harness ($0 LLM)

Core Workflow (8 Commands):
  loup init     [--team] [--local] [--auto-wrap] [--full-hooks] [--with-docs] [--write-agents] [--skill] [--mcp] [--hooks auto|all|none] [--ci auto|github|gitlab|none] [--dry-run] [--uninstall [--purge]]
  loup check    [range] [--staged] [--uncommitted] [--review] [--advisories] [--explain] [--base <ref>] [--ci] [--fast] [--stage local|draft_pr|pr|merge_queue|release] [--mode fast|balanced|strict] [--ingest <fmt>:<path>] [--ingest-scope diff|file|repo] [--adapters] [--fix] [--fix-external] [--mutate] [--worktrees] [--format text|agent|json|sarif|gitlab-codequality|github-review]
  loup ci       [range] [--base <ref>] [--stage ...] [--mode ...] [--ingest <fmt>:<path>] [--adapters] [--annotations] [--summary-out <path>] [--sarif-out <path>] [--review-out <path>] [--fix-packet-out <path>] [--receipt-out <path>] [--docs-out <dir>] [--format text|agent|json|sarif|gitlab-codequality|github-review]
  loup ctx      [--task "<intent>"] [--diff] [--refs|--trace|--impact] [--depth N] [--offset N] [--max-lines N] [--budget N] [--no-inline-kb] [--explain] [target | file#Symbol | file:line ...]
  loup test     [--base <ref>] [--dry-run] [--allow-wrappers] [--budget N] [--no-record]
  loup wrap     [discover | recall <id> | --budget N | --sarif|--junit|--go-test-json|--stdin|-] -- <cmd> [args...]
  loup map      [--out <path>] [--diff <working|range>] [--scope <domain>] [--max-domains N] [--open]
  loup stats    [--gain [--format text|json|markdown] | merge <runs.jsonl...> | --days N --open --record --export <path> --format text|json|markdown]

Advanced & Plumbing Commands:
  loup search   [--limit N] [--include-tests] [--ast "<pattern>"] [--lang <lang>] "<query>"
  loup rule     <test | backtest [--last N] | pack list | pack install <name>>
  loup remember "<decision>" --for <path|glob|domain> [--kind invariant|pitfall|term|decision|convention] [--anchor <path#Sym>] | --reverify <id> | --list [--for <scope>] | --supersede <id> "<text>" | --forget <id> | --prune
  loup doctor   [--format text|json]
  loup mcp      [--allow-autofix] (3-tool NDJSON stdio MCP: loup_impact, loup_context, loup_verify)
  loup hook     <install|uninstall|git-install|pre|post|stop|pre-compact|session-start|subagent-stop> [--agent claude|codex|cursor|opencode|gemini|antigravity|windsurf|grok|all] [--scope local|repo|global] [--profile minimal|standard|full]
  loup kb       <new <slug> [--for <path|symbol|route>] | list [--tag <t>] | check>
  loup review   [commit|range] [--base <ref>] [--ci] [--budget N] [--format text|json|markdown]
  loup docs     <audit [--format text|json] [--strict] [--migrate [--apply] [--drop-redundant] [--force]]|show [map|overview|arch|data|metrics]|update [--out <dir>]|check>
  loup baseline <capture [--base <ref>] [--repo] [--repo-kb] [--ingest <fmt>:<path>] [--adapters] [--allow-dirty] | tighten>
  loup changed  [--base <ref>] [--ci] [--tests] [--shards N] [--format text|json|github-outputs|github-matrix]
  loup tune     [--proposals | --apply <id> [--force] | --dismiss <id> --reason <why>]
  loup wt       <list | new <branch> [--base <ref>] [--copy-ignored] [--exec "<cmd>"] | merge <branch> | rm <branch> | prune | claim | release>
  loup version
`)
}

// resolveVersion returns ldflags-injected version when set, falling back to Go module build info
// (`go install ...@vX.Y.Z`) before defaulting to the dev string.
func resolveVersion() string {
	if version != "" && version != "0.3.0-dev" {
		return version
	}
	if info, ok := debug.ReadBuildInfo(); ok && info != nil {
		if v := info.Main.Version; v != "" && v != "(devel)" {
			return v
		}
	}
	return version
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
	// Apply strictly UX-only overrides from `<cacheDir>/local.toml` (created by `loup init --local`)
	// when running interactively outside CI. Security/policy fields are hard-ignored by ApplyLocalOverrides.
	if os.Getenv("CI") == "" {
		config.ApplyLocalOverrides(&cfg, repo.CacheDir())
	}
	return repo, cfg, nil
}

// sharedRunsDir returns the git-common-dir analytics directory (`<git-common-dir>/loup`) so runs.jsonl
// aggregates cleanly across all linked worktrees of the repository.
func sharedRunsDir(repo *gitrepo.Repo) string {
	if repo == nil {
		return ""
	}
	return cmp.Or(repo.SharedCacheDir(), repo.CacheDir())
}

// loadRepoRunEvents loads runs.jsonl from `<git-common-dir>/loup` and merges any legacy pre-v3
// per-worktree events from `<git-dir>/loup` when running inside a linked worktree.
func loadRepoRunEvents(repo *gitrepo.Repo) ([]model.CommitRunEvent, error) {
	if repo == nil {
		return nil, nil
	}
	shared := sharedRunsDir(repo)
	events, err := analytics.LoadRunEvents(shared)
	if err != nil {
		return nil, err
	}
	local := repo.CacheDir()
	if local != "" && !sameWorktreePath(local, shared) {
		if legacy, lErr := analytics.LoadRunEvents(local); lErr == nil && len(legacy) > 0 {
			seen := make(map[string]bool, len(events))
			for _, e := range events {
				seen[analytics.RunEventDedupKey(e)] = true
			}
			for _, e := range legacy {
				k := analytics.RunEventDedupKey(e)
				if !seen[k] {
					seen[k] = true
					events = append(events, e)
				}
			}
			slices.SortFunc(events, func(a, b model.CommitRunEvent) int {
				return a.Timestamp.Compare(b.Timestamp)
			})
		}
	}
	return events, nil
}

type repoGitSnapshot struct {
	repoRoot string
	takenAt  time.Time
	blobOIDs map[string]string
	dirtyMap map[string]bool
	dirtyErr error
}

var (
	lastSnapMu sync.Mutex
	lastSnap   *repoGitSnapshot
)

// getCachedRepoSnapshot consumes a fresh (<5s) repo snapshot at most once so subsequent writes
// or long-lived MCP sessions never observe a stale snapshot!
func getCachedRepoSnapshot(repoRoot string) (*repoGitSnapshot, bool) {
	lastSnapMu.Lock()
	defer lastSnapMu.Unlock()
	if lastSnap != nil && lastSnap.repoRoot == repoRoot && time.Since(lastSnap.takenAt) <= 5*time.Second {
		snap := lastSnap
		lastSnap = nil
		return snap, true
	}
	lastSnap = nil
	return nil, false
}

func invalidateRepoSnapshot() {
	lastSnapMu.Lock()
	lastSnap = nil
	lastSnapMu.Unlock()
}

type indexOpts struct {
	SkipSave bool
}

func indexRepo(ctx context.Context, repo *gitrepo.Repo, parser astcore.Parser) ([]*astcore.FileFacts, *graph.Graph, []string) {
	return indexRepoWithOpts(ctx, repo, parser, indexOpts{})
}

func indexRepoWithOpts(ctx context.Context, repo *gitrepo.Repo, parser astcore.Parser, opts indexOpts) ([]*astcore.FileFacts, *graph.Graph, []string) {
	// Single 2-command parallel round-trip (`ls-files --stage -z` + `status --porcelain=v1 -z`)
	// returns working files, blob OIDs, and dirty map together (eliminates 5.5s `ls-files -d -o`!).
	snap, err := repo.ListWorkingSnapshot(ctx)
	if err != nil {
		invalidateRepoSnapshot()
		return nil, graph.Build(repo.TopLevel, nil), nil
	}
	paths := snap.Files
	blobOIDs := snap.BlobOIDs
	dirtyMap := snap.DirtyMap
	dirtyErr := snap.DirtyErr
	lastSnapMu.Lock()
	lastSnap = &repoGitSnapshot{repoRoot: repo.TopLevel, takenAt: time.Now(), blobOIDs: blobOIDs, dirtyMap: dirtyMap, dirtyErr: dirtyErr}
	lastSnapMu.Unlock()
	cache := graph.LoadFactsCacheWithSpec(repo.CacheDir(), astcore.ParserSpecHash(parser))
	canUseBlobOID := dirtyErr == nil && len(blobOIDs) > 0

	type parseJob struct {
		idx int
		rel string
		oid string // non-empty when clean tracked file
	}

	arch := config.DetectArchetype(repo.TopLevel)
	var excludeGlobs []string
	excludeGlobs = append(excludeGlobs, arch.DefaultExcludeGlobs...)
	excludeGlobs = append(excludeGlobs, arch.DefaultVendoredGlobs...)
	var includeGlobs []string
	var userExcludeGlobs []string
	if loadedCfg, cErr := config.Load(repo.TopLevel); cErr == nil {
		userExcludeGlobs = loadedCfg.Git.ExcludePaths
		excludeGlobs = append(excludeGlobs, userExcludeGlobs...)
		includeGlobs = loadedCfg.Git.IncludePaths
	}

	supported := make([]string, 0, len(paths))
	for _, rel := range paths {
		if len(excludeGlobs) > 0 && rules.MatchAnyGlob(excludeGlobs, rel) {
			continue
		}
		if config.IsVendoredPath(rel) && !rules.HasNegationMatch(userExcludeGlobs, rel) {
			continue
		}
		if len(includeGlobs) > 0 && !rules.MatchAnyGlob(includeGlobs, rel) {
			continue
		}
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
	newEntries := make(map[string]*astcore.FileFacts)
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
					if ctx.Err() != nil {
						return
					}
					fullPath := filepath.Join(repo.TopLevel, filepath.FromSlash(j.rel))
					// Guard against symlinks escaping repoRoot and 50MB minified bundles / SQL dumps!
					if info, sErr := os.Lstat(fullPath); sErr != nil || info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Size() > 4*1024*1024 {
						continue
					}
					raw, rErr := os.ReadFile(fullPath)
					if rErr != nil || ctx.Err() != nil {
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

		if ctx.Err() != nil {
			// Cooperative timeout: abort cleanly WITHOUT saving a partial cache!
			invalidateRepoSnapshot()
			return nil, nil, paths
		}
		for r := range outCh {
			activeKeys[r.key] = true
			if _, existed := cache.ByContentKey[r.key]; !existed {
				cache.ByContentKey[r.key] = r.facts
				newEntries[r.key] = r.facts
				dirty = true
			}
			results[r.idx] = r.facts
		}
	}

	if ctx.Err() != nil {
		invalidateRepoSnapshot()
		return nil, nil, paths
	}
	files := make([]*astcore.FileFacts, 0, len(supported))
	for _, f := range results {
		if f != nil {
			files = append(files, f)
		}
	}
	if !opts.SkipSave {
		needsPrune := len(cache.ByContentKey) > len(activeKeys)+50
		if dirty && !needsPrune && len(newEntries) > 0 && len(newEntries) <= 32 && len(cache.ByContentKey) >= 200 {
			if err := cache.AppendDelta(repo.CacheDir(), newEntries); err != nil {
				cache.Prune(activeKeys)
				_ = cache.Save(repo.CacheDir())
			}
		} else if dirty || needsPrune {
			cache.Prune(activeKeys)
			_ = cache.Save(repo.CacheDir())
		}
	}
	g := graph.Build(repo.TopLevel, files)
	if dirty && !opts.SkipSave {
		_ = hooks.WriteJITIndex(repo.CacheDir(), g, files, paths)
	}
	if !opts.SkipSave {
		hooks.WarmHeadDesignProfile(ctx, repo, paths)
		hooks.WarmSiblingWorktreeCache(ctx, repo)
		if _, fastSHA, fErr := gitrepo.OpenFast(ctx, repo.TopLevel); fErr == nil && fastSHA != "" {
			headCfg := hooks.LoadHeadConfigCached(ctx, repo, fastSHA)
			hooks.WarmHeadJITCacheWithFiles(ctx, repo, fastSHA, headCfg.Docs.KBDirs, files)
			hooks.PruneCacheDir(repo.CacheDir(), fastSHA)
		}
	}
	return files, g, paths
}

func resolveDiffChanges(ctx context.Context, repo *gitrepo.Repo, cfg config.Config, baseFlag string, ciFlag bool) ([]gitrepo.FileChange, string, string, string, int) {
	// SECURITY P0: In --ci mode, NEVER let untrusted PR-HEAD loup.toml `git.default_branch` override diffBase!
	cfgDefaultBranch := cfg.Git.DefaultBranch
	if ciFlag {
		cfgDefaultBranch = ""
	}
	baseRef := repo.ResolveDefaultBranch(ctx, baseFlag, cfgDefaultBranch)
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
			} else if repo.IsShallow {
				fmt.Fprintf(os.Stderr, "loup: shallow clone detected (fetch-depth: 1) — cannot resolve base commit for CI diff; set `fetch-depth: 0` in actions/checkout.\n")
				return nil, "", "", "", model.ExitRuntimeError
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
			if repo.IsShallow {
				fmt.Fprintf(os.Stderr, "loup: warning: shallow clone prevents merge-base with %q; checking working-tree edits against HEAD only (run `git fetch --unshallow` for full branch diff).\n", baseRef)
			}
			diffBase = "HEAD"
		}
		if headSHA == "" {
			diffBase = gitrepo.EmptyTreeSHA
		}
		changes, err = repo.DiffWorkingTree(ctx, diffBase)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "loup: %v\n", err)
		return nil, "", "", "", model.ExitRuntimeError
	}
	return changes, diffBase, headRef, headSHA, -1
}
