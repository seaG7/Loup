package main

import (
	"cmp"
	"context"
	"crypto/sha1"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"github.com/seaG7/Loup/internal/analytics"
	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/config"
	"github.com/seaG7/Loup/internal/gitrepo"
	"github.com/seaG7/Loup/internal/graph"
	"github.com/seaG7/Loup/internal/hooks"
	"github.com/seaG7/Loup/internal/index"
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
	resetIndexTelemetry()
	if len(args) == 0 {
		printUsage()
		return model.ExitOK
	}

	switch args[0] {
	case "version", "--version", "-v":
		fmt.Printf("loup %s\n", resolveVersion())
		return model.ExitOK
	case "help", "--help", "-h":
		if len(args) > 1 {
			sub := strings.ToLower(strings.TrimSpace(args[1]))
			switch sub {
			case "--all", "-a", "all":
				printUsageAll()
				return model.ExitOK
			case "init", "doctor", "check", "ci", "ctx", "test", "wrap", "map", "review", "stats", "kb", "hook":
				return run(ctx, []string{sub, "--help"})
			}
		}
		printUsage()
		return model.ExitOK
	// 12 Canonical Commands
	case "init":
		return cmdInit(ctx, args[1:])
	case "doctor":
		return cmdDoctor(ctx, args[1:])
	case "check":
		debug.SetGCPercent(250)
		return cmdCheck(ctx, args[1:])
	case "ci":
		debug.SetGCPercent(250)
		return cmdCI(ctx, args[1:])
	case "ctx":
		debug.SetGCPercent(250)
		return cmdCtx(ctx, args[1:])
	case "test":
		return cmdTest(ctx, args[1:])
	case "wrap":
		return cmdWrap(ctx, args[1:])
	case "map":
		debug.SetGCPercent(250)
		return cmdMap(ctx, args[1:])
	case "review":
		debug.SetGCPercent(250)
		return cmdReview(ctx, args[1:])
	case "stats":
		debug.SetGCPercent(250)
		return cmdStats(ctx, args[1:])
	case "kb":
		return cmdKB(ctx, args[1:])
	case "hook":
		return cmdHook(ctx, args[1:])
	default:
		fmt.Fprintf(os.Stderr, "loup: unknown command %q\n\n", args[0])
		printUsage()
		return model.ExitRuntimeError
	}
}

func printUsage() {
	fmt.Print(`loup — Deterministic AI Code Integrity Control Plane & On-Demand Graph Harness ($0 LLM)

Core Commands (12):
  loup init      [--team] [--upgrade [--dry-run|--local|--team|--global|--reset-stats]] [--auto-wrap] [--full-hooks] [--uninstall [--team|--purge]]
  loup doctor    [--context] [--format text|json]
  loup check     [range | baseline <capture|tighten> | rule <test|backtest|pack>] [--fix] [--worktrees] [--format text|agent|json|sarif]
  loup ci        [range] [--stage ...] [--ingest <fmt>:<path>] [--adapters] [--sarif-out <p>] [--review-out <p>]
  loup ctx       [search [--ast "<pat>"] "<query>" | --impact | --diff | --refs | --trace | --impls | --from-error <p>] [target...]
  loup test      [changed | --base <ref>] [--dry-run] [--list] [--budget N]
  loup wrap      [discover | recall <id> | --digest [<fmt>:]<path|-> | --stdin | --from-gh] -- <cmd> [args...]
  loup map       [--format mermaid|ascii] [--diff <working|range>] [--scope <domain>] [--refresh-metrics] [--open]
  loup review    [commit|range] [--base <ref>] [--ci] [--budget N] [--format text|json|markdown]
  loup stats     [--gain | --health | --adapt [--apply] | --reset-window] [--days N | --all-time] [--open]
  loup kb        <add | handoff | new | list | check | prune | forget | reverify [--stale]>
  loup hook      <install|uninstall|git-install|pre|post|stop|pre-compact|session-start|subagent-stop> [--profile minimal|standard|full]

Run 'loup help --all' or 'loup help <command>' for full flags and subcommand details.
`)
}

func printUsageAll() {
	fmt.Print(`loup — Deterministic AI Code Integrity Control Plane & On-Demand Graph Harness ($0 LLM)

All Commands (12):
  loup init      [--team] [--local] [--upgrade [--global] [--reset-stats]] [--auto-wrap] [--full-hooks] [--write-agents] [--skill] [--hooks auto|all|none] [--ci auto|github|gitlab|none] [--dry-run] [--uninstall [--team|--purge]]
  loup doctor    [--context [--strict] [--migrate [--apply]]] [--format text|json]
  loup check     [range | baseline <capture|tighten> | rule <test|backtest|pack>] [--staged] [--uncommitted] [--history N] [--review] [--advisories] [--explain] [--base <ref>] [--ci] [--fast] [--stage local|draft_pr|pr|merge_queue|release] [--mode fast|balanced|strict] [--ingest <fmt>:<path>] [--ingest-scope diff|file|repo] [--adapters] [--fix] [--fix-tests] [--fix-external] [--worktrees] [--format text|agent|json|sarif|gitlab-codequality|github-review]
  loup ci        [range] [--base <ref>] [--stage ...] [--mode ...] [--ingest <fmt>:<path>] [--adapters] [--annotations] [--summary-out <path>] [--sarif-out <path>] [--review-out <path>] [--fix-packet-out <path>] [--receipt-out <path>] [--format text|agent|json|sarif|gitlab-codequality|github-review]
  loup ctx       [search [--limit N] [--include-tests] [--ast "<pattern>"] [--lang <lang>] "<query>" | --diff | --refs|--trace|--impact|--impls | --from-error <path|->] [--depth N] [--offset N] [--max-lines N] [--budget N] [--no-inline-kb] [--explain] [target | file#Symbol | file:line ...]
  loup test      [--base <ref>] [--dry-run] [--list] [--keep-going] [--allow-wrappers] [--budget N] [--no-record] | changed [--base <ref>] [--ci] [--tests] [--shards N] [--format text|json|github-outputs|github-matrix]
  loup wrap      [discover | recall <id> [--tail N|--lines A:B|--grep <pat>|--budget N] | --budget N | --digest [<fmt>:]<path|-> | --from-gh <owner/repo:id> | --stdin|-] -- <cmd> [args...]
  loup map       [--out <path>] [--format mermaid|ascii] [--diff <working|range>] [--scope <domain>] [--reaches <t>] [--deps-of <s>] [--path <from> <to>] [--flow <q>] [--max-domains N] [--refresh-metrics] [--no-abs-paths] [--ide vscode|cursor|zed|idea] [--open]
  loup review    [commit|range] [--base <ref>] [--ci] [--budget N] [--format text|json|markdown]
  loup stats     [--gain [--format text|json|markdown] | --health [--format text|json] | --adapt [--apply] [--format text|json] | --reset-window | merge <runs.jsonl...> | --days N [--all-time] --open --record --export <path> --format text|json|markdown]
  loup kb        <add "<text>" --for <scope> [--kind invariant|pitfall|term|decision|convention] [--anchor <path#Sym>] | handoff "<note>" | new <slug> [--for <target>] | list [--tag <t>] [--for <scope>] | check | prune | forget <id> | reverify [<id> | --stale [--dry-run]]>
  loup hook      <install|uninstall|git-install|pre|post|stop|pre-compact|session-start|subagent-stop> [--agent claude|codex|cursor|antigravity|all] [--scope local|repo|global] [--profile minimal|standard|full]
`)
}

// parseFlags parses a FlagSet and returns (ExitOK, false) on `-h`/`--help` (flag.ErrHelp),
// (ExitRuntimeError, false) on invalid flags, or (0, true) when parsing succeeds.
func parseFlags(fs *flag.FlagSet, args []string) (int, bool) {
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return model.ExitOK, false
		}
		return model.ExitRuntimeError, false
	}
	return 0, true
}

func isHelpArg(s string) bool {
	return s == "-h" || s == "--help" || s == "help"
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
		config.ApplyLocalOverridesWithShared(&cfg, repo.CacheDir(), repo.SharedCacheDir())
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

// sameWorktreePath reports whether two directory paths refer to the same location (case-insensitive on Windows/macOS).
func sameWorktreePath(a, b string) bool {
	if ia, ea := os.Stat(a); ea == nil {
		if ib, eb := os.Stat(b); eb == nil {
			return os.SameFile(ia, ib)
		}
	}
	ca, cb := filepath.Clean(a), filepath.Clean(b)
	if runtime.GOOS == "windows" || runtime.GOOS == "darwin" {
		return strings.EqualFold(ca, cb)
	}
	return ca == cb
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

type (
	repoGitSnapshot = index.RepoSnapshot
	indexOpts       = index.Options
)

var defaultIndexSession = index.NewSession()

func peekCachedRepoSnapshot(repoRoot string) (*repoGitSnapshot, bool) {
	return defaultIndexSession.PeekSnapshot(repoRoot)
}

func getCachedRepoSnapshot(repoRoot string) (*repoGitSnapshot, bool) {
	return defaultIndexSession.ConsumeSnapshot(repoRoot)
}

func invalidateRepoSnapshot() {
	defaultIndexSession.InvalidateSnapshot()
}

func resetIndexTelemetry() {
	defaultIndexSession.ResetTelemetry()
}

func recordIndexCacheStats(hits, misses int) {
	defaultIndexSession.RecordCacheStats("facts", hits, misses)
}

func recordCacheKindStats(kind string, hits, misses int) {
	defaultIndexSession.RecordCacheStats(kind, hits, misses)
}

func recordIndexPhaseMs(phase string, ms int) {
	defaultIndexSession.RecordPhaseMs(phase, ms)
}

func consumeLastIndexCacheStats() (int, int) {
	h, m, _, _ := defaultIndexSession.ConsumeTelemetry()
	return h, m
}

func consumeLastIndexTelemetry() (int, int, map[string]model.CacheKindStat, map[string]int) {
	return defaultIndexSession.ConsumeTelemetry()
}

func indexRepo(ctx context.Context, repo *gitrepo.Repo, parser astcore.Parser) ([]*astcore.FileFacts, *graph.Graph, []string) {
	return indexRepoWithOpts(ctx, repo, parser, indexOpts{})
}

func indexRepoWithOpts(ctx context.Context, repo *gitrepo.Repo, parser astcore.Parser, opts indexOpts) ([]*astcore.FileFacts, *graph.Graph, []string) {
	files, g, paths, _ := indexRepoFull(ctx, repo, parser, opts)
	return files, g, paths
}

func indexRepoFull(ctx context.Context, repo *gitrepo.Repo, parser astcore.Parser, opts indexOpts) ([]*astcore.FileFacts, *graph.Graph, []string, *graph.FactsCache) {
	if opts.OnIndexed == nil && !opts.SkipJITWarm && !opts.SkipSave {
		opts.OnIndexed = func(cbCtx context.Context, g *graph.Graph, files []*astcore.FileFacts, paths []string, dirty, graphCacheHit bool, fastHeadSHA string) {
			if dirty && !graphCacheHit {
				_ = hooks.WriteJITIndexWithHead(repo.CacheDir(), fastHeadSHA, g, files, paths)
			}
			if fastHeadSHA != "" {
				headCfg := hooks.LoadHeadConfigCached(cbCtx, repo, fastHeadSHA)
				if hooks.IsHeadJITCacheStaleFull(repo.CacheDir(), fastHeadSHA, headCfg.Docs.KBDirs) {
					hooks.WarmHeadJITCacheWithFiles(cbCtx, repo, fastHeadSHA, headCfg.Docs.KBDirs, files)
				}
				hooks.PruneCacheDir(repo.CacheDir(), fastHeadSHA)
				if sc := repo.SharedCacheDir(); sc != "" && sc != repo.CacheDir() {
					hooks.PruneSharedOIDCache(sc)
				}
			}
		}
	}
	return defaultIndexSession.IndexRepo(ctx, repo, parser, opts)
}

// gitBlobOID computes the exact Git SHA-1 blob object ID in pure Go (0 git forks!)
// so Base snapshots from `git cat-file --batch` hit `oid:<blobOID>` entries in `facts.cbor.zst`.
func gitBlobOID(raw []byte) string {
	h := sha1.New()
	_, _ = h.Write([]byte("blob "))
	_, _ = h.Write([]byte(strconv.Itoa(len(raw))))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write(raw)
	return hex.EncodeToString(h.Sum(nil))
}

// buildBaseFactsLookupFromCache wraps an already-loaded read-only `*graph.FactsCache` (zero duplicate
// disk reads or zstd+CBOR decodes!). Safe for concurrent read-only calls inside parallel workers.
func buildBaseFactsLookupFromCache(cache *graph.FactsCache) func(path string, baseBytes []byte) *astcore.FileFacts {
	if cache == nil || len(cache.ByContentKey) == 0 {
		return nil
	}
	return func(relPath string, baseBytes []byte) *astcore.FileFacts {
		if len(baseBytes) == 0 {
			return nil
		}
		if ff, hit := cache.ByContentKey[graph.BlobCacheKey(relPath, gitBlobOID(baseBytes))]; hit && ff != nil {
			return ff
		}
		norm := gitrepo.NormalizeLF(baseBytes)
		if ff, hit := cache.ByContentKey[graph.CacheKey(relPath, norm)]; hit && ff != nil {
			return ff
		}
		return nil
	}
}

// buildBaseFactsLookup returns a read-only cache lookup backed by `<cacheDir>/facts.cbor.zst`
// so `verify.Run` skips re-parsing unchanged Base snapshots when their Git blob OID or content key is cached.
func buildBaseFactsLookup(repo *gitrepo.Repo, parser astcore.Parser) func(path string, baseBytes []byte) *astcore.FileFacts {
	if repo == nil || repo.CacheDir() == "" {
		return nil
	}
	return buildBaseFactsLookupFromCache(graph.LoadFactsCacheWithSpec(repo.CacheDir(), astcore.ParserSpecHash(parser)))
}

// resolveDiffBaseOnly validates baseFlag and resolves diffBase/headSHA WITHOUT calling DiffWorkingTree,
// allowing non-CLI repos (e.g. Unity) to early-exit `loup test` after checking BaseRef:loup.toml!
func resolveDiffBaseOnly(ctx context.Context, repo *gitrepo.Repo, cfg config.Config, baseFlag string) (diffBase, headSHA string, code int) {
	if strings.HasPrefix(baseFlag, "-") {
		fmt.Fprintf(os.Stderr, "loup: invalid git ref starting with '-': %q\n", baseFlag)
		return "", "", model.ExitRuntimeError
	}
	// Resolve via ResolveDefaultBranch FIRST so remote-only checkouts (`origin/<ref>`) work identically to resolveDiffChanges!
	baseRef := repo.ResolveDefaultBranch(ctx, baseFlag, cfg.Git.DefaultBranch)
	if baseFlag != "" {
		if _, err := repo.ResolveCommitSHA(ctx, baseRef); err != nil {
			fmt.Fprintf(os.Stderr, "loup: invalid base ref %q: %v\n", baseFlag, err)
			return "", "", model.ExitRuntimeError
		}
	}
	headSHA, _ = repo.HeadSHA(ctx)
	curBranch := repo.CurrentBranch(ctx)
	if curBranch == baseRef || baseRef == "HEAD" {
		diffBase = "HEAD"
	} else if mb, mbErr := repo.MergeBase(ctx, baseRef, "HEAD"); mbErr == nil {
		diffBase = mb
	} else {
		diffBase = "HEAD"
	}
	if headSHA == "" {
		diffBase = gitrepo.EmptyTreeSHA
	}
	return diffBase, headSHA, -1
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
		// 0-commit repository (HEAD absent): degrade gracefully to empty-tree working-tree diff!
		if headSHA == "" {
			fmt.Fprintln(os.Stderr, "loup: warning: repository has 0 commits (HEAD absent); checking working tree against empty tree.")
			if snap, ok := peekCachedRepoSnapshot(repo.TopLevel); ok && snap.DirtyErr == nil {
				changes, err = repo.DiffWorkingTreeWithUntracked(ctx, gitrepo.EmptyTreeSHA, snap.Untracked)
			} else {
				changes, err = repo.DiffWorkingTree(ctx, gitrepo.EmptyTreeSHA)
			}
			if err != nil {
				fmt.Fprintf(os.Stderr, "loup: %v\n", err)
				return nil, "", "", "", model.ExitRuntimeError
			}
			return changes, gitrepo.EmptyTreeSHA, "", "", -1
		}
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
				fmt.Fprintln(os.Stderr, "loup: warning: shallow clone (fetch-depth: 1) has no parent commit; diffing HEAD against empty tree (set `fetch-depth: 0` in actions/checkout for incremental diffs).")
				diffBase = gitEmptyTree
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
		if snap, ok := peekCachedRepoSnapshot(repo.TopLevel); ok && snap.DirtyErr == nil {
			changes, err = repo.DiffWorkingTreeWithUntracked(ctx, diffBase, snap.Untracked)
		} else {
			changes, err = repo.DiffWorkingTree(ctx, diffBase)
		}
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "loup: %v\n", err)
		return nil, "", "", "", model.ExitRuntimeError
	}
	return changes, diffBase, headRef, headSHA, -1
}
