package main

import (
	"cmp"
	"context"
	"crypto/sha1"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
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
		if len(args) > 1 && (args[1] == "--all" || args[1] == "-a" || args[1] == "all") {
			printUsageAll()
		} else {
			printUsage()
		}
		return model.ExitOK
	// 12 Canonical Commands
	case "init":
		return cmdInit(ctx, args[1:])
	case "doctor":
		return cmdDoctor(ctx, args[1:])
	case "check":
		return cmdCheck(ctx, args[1:])
	case "ci":
		return cmdCI(ctx, args[1:])
	case "ctx":
		return cmdCtx(ctx, args[1:])
	case "test":
		return cmdTest(ctx, args[1:])
	case "wrap":
		return cmdWrap(ctx, args[1:])
	case "map":
		return cmdMap(ctx, args[1:])
	case "review":
		return cmdReview(ctx, args[1:])
	case "stats":
		return cmdStats(ctx, args[1:])
	case "kb":
		return cmdKB(ctx, args[1:])
	case "hook":
		return cmdHook(ctx, args[1:])
	// 8 Hidden Compatibility Aliases (1 minor cycle; TTY-only deprecation hint on stderr)
	case "baseline":
		warnDeprecatedAlias("baseline", "loup check baseline")
		return cmdBaseline(ctx, args[1:])
	case "rule":
		warnDeprecatedAlias("rule", "loup check rule")
		return cmdRule(ctx, args[1:])
	case "search":
		warnDeprecatedAlias("search", "loup ctx search")
		return cmdSearch(ctx, args[1:])
	case "changed":
		warnDeprecatedAlias("changed", "loup test changed")
		return cmdChanged(ctx, args[1:])
	case "digest":
		warnDeprecatedAlias("digest", "loup wrap")
		return cmdDigest(ctx, args[1:])
	case "view":
		warnDeprecatedAlias("view", "loup map")
		return cmdView(ctx, args[1:])
	case "remember":
		warnDeprecatedAlias("remember", "loup kb add")
		return cmdRemember(ctx, args[1:])
	case "docs":
		if len(args) > 1 && args[1] == "audit" {
			warnDeprecatedAlias("docs audit", "loup doctor --context")
			return cmdDocsAudit(ctx, args[2:])
		}
		fmt.Fprintln(os.Stderr, "loup docs: derived 5-file Markdown docs were removed (zero-bloat North Star). Use `loup doctor --context`, `loup ctx`, or `loup map`.")
		return model.ExitRuntimeError
	default:
		fmt.Fprintf(os.Stderr, "loup: unknown command %q\n\n", args[0])
		printUsage()
		return model.ExitRuntimeError
	}
}

func warnDeprecatedAlias(oldCmd, replacement string) {
	if fi, err := os.Stderr.Stat(); err == nil && (fi.Mode()&os.ModeCharDevice) != 0 {
		fmt.Fprintf(os.Stderr, "loup: %q is a deprecated alias; use `%s` instead.\n", oldCmd, replacement)
	}
}

func printUsage() {
	fmt.Print(`loup — Deterministic AI Code Integrity Control Plane & On-Demand Graph Harness ($0 LLM)

Core Commands:
  loup init      [--team] [--auto-wrap] [--full-hooks] [--dry-run] [--uninstall]
  loup doctor    [--context] [--format text|json]
  loup check     [range | baseline <capture|tighten> | rule <test|backtest|pack>] [--fix] [--worktrees] [--format text|agent|json|sarif]
  loup ci        [range] [--stage ...] [--ingest <fmt>:<path>] [--adapters] [--sarif-out <p>] [--review-out <p>]
  loup ctx       [search "<query>" | --impact | --diff | --refs | --trace | --task "<intent>"] [target...]
  loup test      [--base <ref>] [--dry-run] [--list] [--budget N]
  loup wrap      [recall <id> | --digest [<fmt>:]<path|-> | --stdin | --from-gh] -- <cmd> [args...]
  loup map       [--format mermaid|ascii] [--diff <working|range>] [--scope <domain>] [--refresh-metrics] [--open]
  loup review    [commit|range] [--base <ref>] [--ci] [--budget N] [--format text|json|markdown]
  loup stats     [--gain | --health | --adapt [--apply] | --reset-window] [--days N | --all-time] [--open]
  loup kb        <add | new | list | check | prune | forget | reverify [--stale]>
  loup hook      <install|uninstall|git-install|pre|post|stop|subagent-stop> [--profile minimal|standard|full]

Run 'loup help --all' for full flags and subcommand details.
`)
}

func printUsageAll() {
	fmt.Print(`loup — Deterministic AI Code Integrity Control Plane & On-Demand Graph Harness ($0 LLM)

All Commands (12):
  loup init      [--team] [--local] [--auto-wrap] [--full-hooks] [--write-agents] [--skill] [--hooks auto|all|none] [--ci auto|github|gitlab|none] [--dry-run] [--uninstall [--purge]]
  loup doctor    [--context [--strict] [--migrate [--apply]]] [--format text|json]
  loup check     [range | baseline <capture|tighten> | rule <test|backtest|pack>] [--staged] [--uncommitted] [--history N] [--review] [--advisories] [--explain] [--base <ref>] [--ci] [--fast] [--stage local|draft_pr|pr|merge_queue|release] [--mode fast|balanced|strict] [--ingest <fmt>:<path>] [--ingest-scope diff|file|repo] [--adapters] [--fix] [--fix-tests] [--fix-external] [--worktrees] [--format text|agent|json|sarif|gitlab-codequality|github-review]
  loup ci        [range] [--base <ref>] [--stage ...] [--mode ...] [--ingest <fmt>:<path>] [--adapters] [--annotations] [--summary-out <path>] [--sarif-out <path>] [--review-out <path>] [--fix-packet-out <path>] [--receipt-out <path>] [--format text|agent|json|sarif|gitlab-codequality|github-review]
  loup ctx       [search [--limit N] [--include-tests] [--ast "<pattern>"] [--lang <lang>] "<query>" | --task "<intent>" | --diff | --refs|--trace|--impact|--impls | --from-error <path|->] [--depth N] [--offset N] [--max-lines N] [--budget N] [--no-inline-kb] [--explain] [target | file#Symbol | file:line ...]
  loup test      [--base <ref>] [--dry-run] [--list] [--keep-going] [--allow-wrappers] [--budget N] [--no-record] | changed [--base <ref>] [--ci] [--tests] [--shards N] [--format text|json|github-outputs|github-matrix]
  loup wrap      [recall <id> [--tail N|--lines A:B|--grep <pat>|--budget N] | --budget N | --digest [<fmt>:]<path|-> | --from-gh <owner/repo:id> | --stdin|-] -- <cmd> [args...]
  loup map       [--out <path>] [--format mermaid|ascii] [--diff <working|range>] [--scope <domain>] [--reaches <t>] [--deps-of <s>] [--path <from> <to>] [--flow <q>] [--max-domains N] [--refresh-metrics] [--no-abs-paths] [--ide vscode|cursor|zed|idea] [--open]
  loup review    [commit|range] [--base <ref>] [--ci] [--budget N] [--format text|json|markdown]
  loup stats     [--gain [--format text|json|markdown] | --health [--format text|json] | --adapt [--apply] [--format text|json] | --reset-window | merge <runs.jsonl...> | --days N [--all-time] --open --record --export <path> --format text|json|markdown]
  loup kb        <add "<text>" --for <scope> [--kind invariant|pitfall|term|decision|convention] [--anchor <path#Sym>] | handoff "<note>" | new <slug> [--for <target>] | list [--tag <t>] [--for <scope>] | check | prune | forget <id> | reverify [<id> | --stale [--dry-run]]>
  loup hook      <install|uninstall|git-install|pre|post|stop|subagent-stop> [--agent claude|codex|cursor|antigravity|all] [--scope local|repo|global] [--profile minimal|standard|full]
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

type repoGitSnapshot struct {
	repoRoot     string
	takenAt      time.Time
	blobOIDs     map[string]string
	dirtyMap     map[string]bool
	hasUntracked bool
	dirtyErr     error
}

var (
	lastSnapMu sync.Mutex
	lastSnap   *repoGitSnapshot
)

// peekCachedRepoSnapshot reads a fresh (<5s) repo snapshot without clearing it so callers like
// `cmdMap` can share the snapshot taken by `indexRepo` with `indexDocs` in the same CLI invocation.
func peekCachedRepoSnapshot(repoRoot string) (*repoGitSnapshot, bool) {
	lastSnapMu.Lock()
	defer lastSnapMu.Unlock()
	if lastSnap != nil && lastSnap.repoRoot == repoRoot && time.Since(lastSnap.takenAt) <= 5*time.Second {
		return lastSnap, true
	}
	return nil, false
}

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
	SkipSave        bool
	SkipGraph       bool
	SkipJITWarm     bool                 // true on read-only commands (`ctx`, `review`, `test`, `map`, `stats`) to avoid blocking on PageRank/JIT warming!
	TrustedConfig   *config.Config       // SECURITY P0: BaseRef-trusted config (prevents untrusted working-tree exclude_paths from blinding verify/CI!)
	StagedOnly      bool                 // SECURITY P0: overlay Git index `:0:<path>` blobs for all dirty paths & prune untracked/staged-deleted files!
	PreindexedFiles []*astcore.FileFacts // Optional reuse from an earlier SkipGraph pass in the same command (avoids double indexing!)
	PreindexedPaths []string
	PreindexedCache *graph.FactsCache
}

var (
	lastIndexCacheMu      sync.Mutex
	lastIndexCacheByKind  map[string]model.CacheKindStat
	lastIndexPhaseMs      map[string]int
)

func resetIndexTelemetry() {
	lastIndexCacheMu.Lock()
	lastIndexCacheByKind = nil
	lastIndexPhaseMs = nil
	lastIndexCacheMu.Unlock()
}

func recordIndexCacheStats(hits, misses int) {
	recordCacheKindStats("facts", hits, misses)
}

func recordCacheKindStats(kind string, hits, misses int) {
	if kind == "" || (hits == 0 && misses == 0) {
		return
	}
	lastIndexCacheMu.Lock()
	if lastIndexCacheByKind == nil {
		lastIndexCacheByKind = make(map[string]model.CacheKindStat, 3)
	}
	cur := lastIndexCacheByKind[kind]
	cur.Hits += hits
	cur.Misses += misses
	lastIndexCacheByKind[kind] = cur
	lastIndexCacheMu.Unlock()
}

func recordIndexPhaseMs(phase string, ms int) {
	if phase == "" || ms <= 0 {
		return
	}
	lastIndexCacheMu.Lock()
	if lastIndexPhaseMs == nil {
		lastIndexPhaseMs = make(map[string]int, 4)
	}
	lastIndexPhaseMs[phase] += ms
	lastIndexCacheMu.Unlock()
}

func consumeLastIndexCacheStats() (int, int) {
	h, m, _, _ := consumeLastIndexTelemetry()
	return h, m
}

func consumeLastIndexTelemetry() (int, int, map[string]model.CacheKindStat, map[string]int) {
	lastIndexCacheMu.Lock()
	byKind := lastIndexCacheByKind
	phases := lastIndexPhaseMs
	lastIndexCacheByKind = nil
	lastIndexPhaseMs = nil
	lastIndexCacheMu.Unlock()
	totalH, totalM := 0, 0
	for _, st := range byKind {
		totalH += st.Hits
		totalM += st.Misses
	}
	return totalH, totalM, byKind, phases
}

func indexRepo(ctx context.Context, repo *gitrepo.Repo, parser astcore.Parser) ([]*astcore.FileFacts, *graph.Graph, []string) {
	return indexRepoWithOpts(ctx, repo, parser, indexOpts{})
}

func indexRepoWithOpts(ctx context.Context, repo *gitrepo.Repo, parser astcore.Parser, opts indexOpts) ([]*astcore.FileFacts, *graph.Graph, []string) {
	files, g, paths, _ := indexRepoFull(ctx, repo, parser, opts)
	return files, g, paths
}

func indexRepoFull(ctx context.Context, repo *gitrepo.Repo, parser astcore.Parser, opts indexOpts) ([]*astcore.FileFacts, *graph.Graph, []string, *graph.FactsCache) {
	if opts.PreindexedFiles != nil && !opts.SkipGraph {
		var effectiveCfg config.Config
		if opts.TrustedConfig != nil {
			effectiveCfg = *opts.TrustedConfig
		} else {
			effectiveCfg, _ = config.Load(repo.TopLevel)
		}
		graphT0 := time.Now()
		specHash := astcore.ParserSpecHash(parser)
		fastHeadSHA := ""
		if _, sha, fErr := gitrepo.OpenFast(ctx, repo.TopLevel); fErr == nil {
			fastHeadSHA = sha
		}
		var snapOIDs map[string]string
		var snapDirty map[string]bool
		lastSnapMu.Lock()
		if lastSnap != nil && lastSnap.repoRoot == repo.TopLevel && lastSnap.dirtyErr == nil {
			snapOIDs = lastSnap.blobOIDs
			snapDirty = lastSnap.dirtyMap
		}
		lastSnapMu.Unlock()
		graphFP := graph.ComputeGraphFingerprintWithSnapshot(repo.TopLevel, specHash, fastHeadSHA, opts.PreindexedFiles, &effectiveCfg, opts.PreindexedPaths, snapOIDs, snapDirty)
		g, graphCacheHit := graph.LoadGraphCache(repo.CacheDir(), graphFP, repo.TopLevel, opts.PreindexedFiles)
		if !graphCacheHit || g == nil {
			g = graph.Build(repo.TopLevel, opts.PreindexedFiles)
			if !opts.SkipSave && ctx.Err() == nil {
				_ = graph.SaveGraphCache(repo.CacheDir(), graphFP, g)
			}
		}
		recordIndexPhaseMs("graph", int(time.Since(graphT0).Milliseconds()))
		gHit, gMiss := 0, 1
		if graphCacheHit {
			gHit, gMiss = 1, 0
		}
		recordCacheKindStats("graph", gHit, gMiss)
		return opts.PreindexedFiles, g, opts.PreindexedPaths, opts.PreindexedCache
	}
	resetIndexTelemetry()
	// Single 2-command parallel round-trip (`ls-files --stage -z` + `status --porcelain=v1 -z`)
	// returns working files, blob OIDs, and dirty map together (eliminates 5.5s `ls-files -d -o`!).
	gitT0 := time.Now()
	snap, err := repo.ListWorkingSnapshot(ctx)
	recordIndexPhaseMs("git", int(time.Since(gitT0).Milliseconds()))
	if err != nil {
		invalidateRepoSnapshot()
		return nil, graph.Build(repo.TopLevel, nil), nil, nil
	}
	paths := snap.Files
	blobOIDs := snap.BlobOIDs
	dirtyMap := snap.DirtyMap
	dirtyErr := snap.DirtyErr
	if opts.StagedOnly {
		opts.SkipSave = true
		if idxPaths, idxErr := repo.ListIndexFiles(ctx); idxErr == nil {
			paths = idxPaths
		}
	}
	if !opts.StagedOnly {
		lastSnapMu.Lock()
		lastSnap = &repoGitSnapshot{
			repoRoot:     repo.TopLevel,
			takenAt:      time.Now(),
			blobOIDs:     blobOIDs,
			dirtyMap:     dirtyMap,
			hasUntracked: snap.HasUntracked,
			dirtyErr:     dirtyErr,
		}
		lastSnapMu.Unlock()
	}
	cache := graph.LoadFactsCacheWithSpec(repo.CacheDir(), astcore.ParserSpecHash(parser))
	canUseBlobOID := dirtyErr == nil && len(blobOIDs) > 0

	type parseJob struct {
		idx       int
		rel       string
		oid       string // non-empty when clean tracked file or staged index blob OID
		fromIndex bool   // true => read `:0:<rel>` from staged Git index instead of working tree!
	}

	arch := config.DetectArchetype(repo.TopLevel)
	var excludeGlobs []string
	excludeGlobs = append(excludeGlobs, arch.DefaultExcludeGlobs...)
	excludeGlobs = append(excludeGlobs, arch.DefaultVendoredGlobs...)
	var includeGlobs []string
	var userExcludeGlobs []string
	var effectiveCfg *config.Config
	if opts.TrustedConfig != nil {
		effectiveCfg = opts.TrustedConfig
		userExcludeGlobs = opts.TrustedConfig.Git.ExcludePaths
		excludeGlobs = append(excludeGlobs, userExcludeGlobs...)
		includeGlobs = opts.TrustedConfig.Git.IncludePaths
	} else if loadedCfg, cErr := config.Load(repo.TopLevel); cErr == nil {
		effectiveCfg = &loadedCfg
		userExcludeGlobs = loadedCfg.Git.ExcludePaths
		excludeGlobs = append(excludeGlobs, userExcludeGlobs...)
		includeGlobs = loadedCfg.Git.IncludePaths
	}

	excludeSet := rules.CompileGlobSet(excludeGlobs)
	userExcludeSet := rules.CompileGlobSet(userExcludeGlobs)
	includeSet := rules.CompileGlobSet(includeGlobs)

	supported := make([]string, 0, min(len(paths), 4096))
	for _, rel := range paths {
		// Fast-path extension/asset filter FIRST (skips 100k .meta/.png/.vox assets in O(1) before globs!).
		if _, ok := parser.Supports(rel); !ok {
			continue
		}
		if excludeSet != nil && excludeSet.Match(rel) {
			continue
		}
		if config.IsVendoredPath(rel) && !userExcludeSet.HasNegationMatch(rel) {
			continue
		}
		if includeSet != nil && !includeSet.Match(rel) {
			continue
		}
		supported = append(supported, rel)
	}

	results := make([]*astcore.FileFacts, len(supported))
	activeKeys := make(map[string]bool, len(supported))
	var jobs []parseJob

	var stagedBatchSpecs []string
	for i, rel := range supported {
		if opts.StagedOnly {
			// In --staged mode, `blobOIDs[rel]` from `ls-files --stage` IS the exact staged index blob OID!
			// Reuse cache when OID hits; otherwise batch-read `:0:<rel>` from the Git index (never disk working tree!).
			if oid, ok := blobOIDs[rel]; ok && oid != "" {
				key := graph.BlobCacheKey(rel, oid)
				activeKeys[key] = true
				if cached, hit := cache.ByContentKey[key]; hit && cached != nil {
					if cached.BlobOID == "" {
						cached.BlobOID = oid
					}
					results[i] = cached
					continue
				}
				if dirtyMap[rel] || dirtyErr != nil {
					stagedBatchSpecs = append(stagedBatchSpecs, ":0:"+rel)
					jobs = append(jobs, parseJob{idx: i, rel: rel, oid: oid, fromIndex: true})
					continue
				}
				jobs = append(jobs, parseJob{idx: i, rel: rel, oid: oid})
				continue
			}
			stagedBatchSpecs = append(stagedBatchSpecs, ":0:"+rel)
			jobs = append(jobs, parseJob{idx: i, rel: rel, fromIndex: true})
			continue
		}
		if canUseBlobOID && !dirtyMap[rel] {
			if oid, ok := blobOIDs[rel]; ok && oid != "" {
				key := graph.BlobCacheKey(rel, oid)
				activeKeys[key] = true
				if cached, hit := cache.ByContentKey[key]; hit && cached != nil {
					if cached.BlobOID == "" {
						cached.BlobOID = oid
					}
					results[i] = cached
					continue
				}
				jobs = append(jobs, parseJob{idx: i, rel: rel, oid: oid})
				continue
			}
		}
		jobs = append(jobs, parseJob{idx: i, rel: rel})
	}
	var stagedBlobs map[string][]byte
	if len(stagedBatchSpecs) > 0 {
		stagedBlobs, _ = repo.BatchShowFiles(ctx, stagedBatchSpecs)
	}

	dirty := false
	newEntries := make(map[string]*astcore.FileFacts)
	parseT0 := time.Now()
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
					var raw []byte
					var rErr error
					if j.fromIndex {
						if b, hit := stagedBlobs[":0:"+j.rel]; hit {
							raw = b
						} else {
							raw, rErr = repo.ShowStagedFile(ctx, j.rel)
						}
						if rErr != nil || len(raw) > 4*1024*1024 || ctx.Err() != nil {
							continue
						}
					} else {
						fullPath := filepath.Join(repo.TopLevel, filepath.FromSlash(j.rel))
						// Guard against symlinks escaping repoRoot and 50MB minified bundles / SQL dumps!
						if info, sErr := os.Lstat(fullPath); sErr != nil || info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Size() > 4*1024*1024 {
							continue
						}
						raw, rErr = os.ReadFile(fullPath)
						if rErr != nil || ctx.Err() != nil {
							continue
						}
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
			// Cooperative timeout: abort cleanly WITHOUT saving a partial cache, returning an empty non-nil Graph!
			invalidateRepoSnapshot()
			return nil, graph.Build(repo.TopLevel, nil), paths, nil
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
		recordIndexPhaseMs("parse", int(time.Since(parseT0).Milliseconds()))
	}

	if ctx.Err() != nil {
		invalidateRepoSnapshot()
		return nil, graph.Build(repo.TopLevel, nil), paths, nil
	}
	files := make([]*astcore.FileFacts, 0, len(supported))
	for _, f := range results {
		if f != nil {
			files = append(files, f)
		}
	}
	if !opts.SkipSave {
		budget := max(256, len(activeKeys)/4)
		needsPrune := len(cache.ByContentKey) > len(activeKeys)+budget
		if dirty && !needsPrune && len(newEntries) > 0 && len(newEntries) <= 64 && len(cache.ByContentKey) >= 64 {
			if err := cache.AppendDelta(repo.CacheDir(), newEntries); err != nil {
				cache.PruneHysteresis(activeKeys)
				_ = cache.Save(repo.CacheDir())
			}
		} else if dirty || needsPrune {
			cache.PruneHysteresis(activeKeys)
			_ = cache.Save(repo.CacheDir())
		}
	}
	recordCacheKindStats("facts", max(0, len(supported)-len(jobs)), len(jobs))
	if opts.SkipGraph {
		return files, nil, paths, cache
	}
	graphT0 := time.Now()
	specHash := astcore.ParserSpecHash(parser)
	fastHeadSHA := ""
	if _, sha, fErr := gitrepo.OpenFast(ctx, repo.TopLevel); fErr == nil {
		fastHeadSHA = sha
	}
	var snapOIDs map[string]string
	var snapDirty map[string]bool
	if canUseBlobOID {
		snapOIDs = blobOIDs
		snapDirty = dirtyMap
	}
	graphFP := graph.ComputeGraphFingerprintWithSnapshot(repo.TopLevel, specHash, fastHeadSHA, files, effectiveCfg, paths, snapOIDs, snapDirty)
	g, graphCacheHit := graph.LoadGraphCache(repo.CacheDir(), graphFP, repo.TopLevel, files)
	if !graphCacheHit || g == nil {
		g = graph.Build(repo.TopLevel, files)
		if !opts.SkipSave && ctx.Err() == nil {
			_ = graph.SaveGraphCache(repo.CacheDir(), graphFP, g)
		}
	}
	recordIndexPhaseMs("graph", int(time.Since(graphT0).Milliseconds()))
	gHit := 0
	gMiss := 1
	if graphCacheHit {
		gHit, gMiss = 1, 0
	}
	recordCacheKindStats("graph", gHit, gMiss)
	if !opts.SkipJITWarm && !opts.SkipSave && ctx.Err() == nil {
		if dirty && !graphCacheHit {
			_ = hooks.WriteJITIndex(repo.CacheDir(), g, files, paths)
		}
		if fastHeadSHA != "" {
			headCfg := hooks.LoadHeadConfigCached(ctx, repo, fastHeadSHA)
			if hooks.IsHeadJITCacheStaleFull(repo.CacheDir(), fastHeadSHA, headCfg.Docs.KBDirs) {
				hooks.WarmHeadJITCacheWithFiles(ctx, repo, fastHeadSHA, headCfg.Docs.KBDirs, files)
			}
			hooks.PruneCacheDir(repo.CacheDir(), fastHeadSHA)
		}
	}
	return files, g, paths, cache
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
			changes, err = repo.DiffWorkingTree(ctx, gitrepo.EmptyTreeSHA)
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
		changes, err = repo.DiffWorkingTree(ctx, diffBase)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "loup: %v\n", err)
		return nil, "", "", "", model.ExitRuntimeError
	}
	return changes, diffBase, headRef, headSHA, -1
}
