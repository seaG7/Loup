package index

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"time"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/config"
	"github.com/seaG7/Loup/internal/gitrepo"
	"github.com/seaG7/Loup/internal/graph"
	"github.com/seaG7/Loup/internal/model"
	"github.com/seaG7/Loup/internal/rules"
)

// RepoSnapshot caches the most recent Git working-tree snapshot within a Session
// so sibling phases (`indexDocs`, `map`, `resolveDiffChanges`) avoid redundant `git status` spawns.
type RepoSnapshot struct {
	RepoRoot     string
	TakenAt      time.Time
	BlobOIDs     map[string]string
	DirtyMap     map[string]bool
	Untracked    []string
	HeadSHA      string
	HasUntracked bool
	DirtyErr     error
}

// Options configures a single Session.IndexRepo invocation.
// OnIndexed is an optional callback executed after graph construction (used by Layer-7 CLI to wire
// Layer-6 JIT warming without introducing a Layer-5 -> Layer-6 dependency!).
type Options struct {
	SkipSave        bool
	SkipGraph       bool
	GraphOnly       bool // Strictly for read-only `cmdView`: loads graph.cbor.zst by CleanTreeOIDFingerprint with 0 FactsCache decode!
	SkipJITWarm     bool
	TrustedConfig   *config.Config
	StagedOnly      bool
	PreindexedFiles []*astcore.FileFacts
	PreindexedPaths []string
	PreindexedCache *graph.FactsCache
	OnIndexed       func(ctx context.Context, g *graph.Graph, files []*astcore.FileFacts, paths []string, dirty, graphCacheHit bool, headSHA string)
}

// Session encapsulates per-invocation indexing state, working-tree snapshot reuse,
// and cache/phase telemetry with zero package-level globals.
type Session struct {
	snapMu      sync.Mutex
	lastSnap    *RepoSnapshot
	telemetryMu sync.Mutex
	cacheByKind map[string]model.CacheKindStat
	phaseMs     map[string]int
}

// NewSession constructs an isolated indexing Session.
func NewSession() *Session {
	return &Session{}
}

// PeekSnapshot returns a fresh (<5s) repo snapshot without consuming it.
func (s *Session) PeekSnapshot(repoRoot string) (*RepoSnapshot, bool) {
	s.snapMu.Lock()
	defer s.snapMu.Unlock()
	if s.lastSnap != nil && s.lastSnap.RepoRoot == repoRoot && time.Since(s.lastSnap.TakenAt) <= 5*time.Second {
		return s.lastSnap, true
	}
	return nil, false
}

// ConsumeSnapshot returns and clears a fresh (<5s) repo snapshot so subsequent mutations never read stale state.
func (s *Session) ConsumeSnapshot(repoRoot string) (*RepoSnapshot, bool) {
	s.snapMu.Lock()
	defer s.snapMu.Unlock()
	if s.lastSnap != nil && s.lastSnap.RepoRoot == repoRoot && time.Since(s.lastSnap.TakenAt) <= 5*time.Second {
		snap := s.lastSnap
		s.lastSnap = nil
		return snap, true
	}
	s.lastSnap = nil
	return nil, false
}

// InvalidateSnapshot drops any cached working-tree snapshot in this Session.
func (s *Session) InvalidateSnapshot() {
	s.snapMu.Lock()
	s.lastSnap = nil
	s.snapMu.Unlock()
}

// ResetTelemetry clears accumulated cache hit/miss counters and phase timings in this Session.
func (s *Session) ResetTelemetry() {
	s.telemetryMu.Lock()
	s.cacheByKind = nil
	s.phaseMs = nil
	s.telemetryMu.Unlock()
}

// RecordCacheStats accumulates cache hits and misses for a named cache kind ("facts", "graph", "docs").
func (s *Session) RecordCacheStats(kind string, hits, misses int) {
	if kind == "" || (hits == 0 && misses == 0) {
		return
	}
	s.telemetryMu.Lock()
	if s.cacheByKind == nil {
		s.cacheByKind = make(map[string]model.CacheKindStat, 3)
	}
	cur := s.cacheByKind[kind]
	cur.Hits += hits
	cur.Misses += misses
	s.cacheByKind[kind] = cur
	s.telemetryMu.Unlock()
}

// RecordPhaseMs records elapsed milliseconds for a named indexing phase ("git", "parse", "graph").
func (s *Session) RecordPhaseMs(phase string, ms int) {
	if phase == "" || ms <= 0 {
		return
	}
	s.telemetryMu.Lock()
	if s.phaseMs == nil {
		s.phaseMs = make(map[string]int, 4)
	}
	s.phaseMs[phase] += ms
	s.telemetryMu.Unlock()
}

// ConsumeTelemetry returns and resets accumulated cache stats and phase timings.
func (s *Session) ConsumeTelemetry() (int, int, map[string]model.CacheKindStat, map[string]int) {
	s.telemetryMu.Lock()
	byKind := s.cacheByKind
	phases := s.phaseMs
	s.cacheByKind = nil
	s.phaseMs = nil
	s.telemetryMu.Unlock()
	totalH, totalM := 0, 0
	for _, st := range byKind {
		totalH += st.Hits
		totalM += st.Misses
	}
	return totalH, totalM, byKind, phases
}

// IndexRepo parses supported repository files with content/blob-OID caching, builds (or loads)
// the CSR dependency graph, and optionally invokes opts.OnIndexed.
func (s *Session) IndexRepo(ctx context.Context, repo *gitrepo.Repo, parser astcore.Parser, opts Options) ([]*astcore.FileFacts, *graph.Graph, []string, *graph.FactsCache) {
	if opts.PreindexedFiles != nil && !opts.SkipGraph {
		var effectiveCfg config.Config
		if opts.TrustedConfig != nil {
			effectiveCfg = *opts.TrustedConfig
		} else {
			effectiveCfg, _ = config.Load(repo.TopLevel)
		}
		graphT0 := time.Now()
		specHash := astcore.ParserSpecHash(parser)
		var snapOIDs map[string]string
		var snapDirty map[string]bool
		var fastHeadSHA string
		s.snapMu.Lock()
		if s.lastSnap != nil && s.lastSnap.RepoRoot == repo.TopLevel && s.lastSnap.DirtyErr == nil {
			snapOIDs = s.lastSnap.BlobOIDs
			snapDirty = s.lastSnap.DirtyMap
			fastHeadSHA = s.lastSnap.HeadSHA
		}
		s.snapMu.Unlock()
		if fastHeadSHA == "" {
			fastHeadSHA, _ = repo.HeadSHA(ctx)
		}
		graphFP := graph.ComputeGraphFingerprintWithSnapshot(repo.TopLevel, specHash, fastHeadSHA, opts.PreindexedFiles, &effectiveCfg, opts.PreindexedPaths, snapOIDs, snapDirty)
		g, graphCacheHit := graph.LoadGraphCache(repo.CacheDir(), graphFP, repo.TopLevel, opts.PreindexedFiles)
		if !graphCacheHit || g == nil {
			g = graph.Build(repo.TopLevel, opts.PreindexedFiles)
			if !opts.SkipSave && ctx.Err() == nil {
				_ = graph.SaveGraphCache(repo.CacheDir(), graphFP, g)
			}
		}
		s.RecordPhaseMs("graph", int(time.Since(graphT0).Milliseconds()))
		gHit, gMiss := 0, 1
		if graphCacheHit {
			gHit, gMiss = 1, 0
		}
		s.RecordCacheStats("graph", gHit, gMiss)
		return opts.PreindexedFiles, g, opts.PreindexedPaths, opts.PreindexedCache
	}
	s.ResetTelemetry()

	gitT0 := time.Now()
	var (
		paths     []string
		blobOIDs  map[string]string
		dirtyMap  map[string]bool
		dirtyErr  error
		snapHead  string
		snapUntr  bool
	)
	if opts.StagedOnly {
		opts.SkipSave = true
		stagedEntries, sErr := repo.ListStagedEntries(ctx)
		s.RecordPhaseMs("git", int(time.Since(gitT0).Milliseconds()))
		if sErr != nil {
			s.InvalidateSnapshot()
			return nil, graph.Build(repo.TopLevel, nil), nil, nil
		}
		paths = make([]string, 0, len(stagedEntries))
		blobOIDs = make(map[string]string, len(stagedEntries))
		for _, ent := range stagedEntries {
			paths = append(paths, ent.Path)
			blobOIDs[ent.Path] = ent.BlobOID
		}
		snapHead, _ = repo.HeadSHA(ctx)
	} else {
		snap, err := repo.ListWorkingSnapshot(ctx)
		s.RecordPhaseMs("git", int(time.Since(gitT0).Milliseconds()))
		if err != nil {
			s.InvalidateSnapshot()
			return nil, graph.Build(repo.TopLevel, nil), nil, nil
		}
		paths = snap.Files
		blobOIDs = snap.BlobOIDs
		dirtyMap = snap.DirtyMap
		dirtyErr = snap.DirtyErr
		snapHead = snap.HeadSHA
		snapUntr = snap.HasUntracked
		s.snapMu.Lock()
		s.lastSnap = &RepoSnapshot{
			RepoRoot:     repo.TopLevel,
			TakenAt:      time.Now(),
			BlobOIDs:     blobOIDs,
			DirtyMap:     dirtyMap,
			Untracked:    snap.Untracked,
			HeadSHA:      snap.HeadSHA,
			HasUntracked: snap.HasUntracked,
			DirtyErr:     dirtyErr,
		}
		s.snapMu.Unlock()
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

	specHash := astcore.ParserSpecHash(parser)
	isCleanTracked := !opts.StagedOnly && dirtyErr == nil && len(dirtyMap) == 0 && !snapUntr && len(blobOIDs) > 0
	var cleanOIDFP string
	if isCleanTracked {
		fastHead := snapHead
		if fastHead == "" {
			fastHead, _ = repo.HeadSHA(ctx)
		}
		cleanOIDFP = graph.ComputeCleanTreeOIDFingerprint(repo.TopLevel, specHash, fastHead, effectiveCfg, supported, paths, blobOIDs)
		if opts.GraphOnly && !opts.SkipGraph && cleanOIDFP != "" {
			graphT0 := time.Now()
			if g, hit := graph.LoadGraphCacheByCleanOID(repo.CacheDir(), cleanOIDFP, repo.TopLevel); hit && g != nil {
				s.RecordPhaseMs("graph", int(time.Since(graphT0).Milliseconds()))
				s.RecordCacheStats("graph", 1, 0)
				return nil, g, paths, nil
			}
		}
	}

	factsLoadT0 := time.Now()
	cache := graph.LoadFactsCacheWithSeed(repo.CacheDir(), repo.SharedCacheDir(), specHash)
	s.RecordPhaseMs("facts_load", int(time.Since(factsLoadT0).Milliseconds()))
	canUseBlobOID := dirtyErr == nil && len(blobOIDs) > 0

	type parseJob struct {
		idx       int
		rel       string
		oid       string
		fromIndex bool
	}

	results := make([]*astcore.FileFacts, len(supported))
	activeKeys := make(map[string]bool, len(supported))
	var jobs []parseJob

	var stagedBatchSpecs []string
	for i, rel := range supported {
		if opts.StagedOnly {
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
				// Always read staged cache misses from `:0:<rel>` so disk edits never leak into `--staged`!
				stagedBatchSpecs = append(stagedBatchSpecs, ":0:"+rel)
				jobs = append(jobs, parseJob{idx: i, rel: rel, oid: oid, fromIndex: true})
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

		openRoot, rootErr := os.OpenRoot(repo.TopLevel)
		if rootErr == nil {
			defer openRoot.Close()
		}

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
					} else if openRoot != nil {
						f, oErr := openRoot.Open(filepath.FromSlash(j.rel))
						if oErr != nil {
							continue
						}
						info, sErr := f.Stat()
						if sErr != nil || !info.Mode().IsRegular() || info.Size() > 4*1024*1024 {
							_ = f.Close()
							continue
						}
						raw, rErr = io.ReadAll(io.LimitReader(f, 4*1024*1024+1))
						_ = f.Close()
						if rErr != nil || len(raw) > 4*1024*1024 || ctx.Err() != nil {
							continue
						}
					} else {
						fullPath := filepath.Join(repo.TopLevel, filepath.FromSlash(j.rel))
						if info, sErr := os.Lstat(fullPath); sErr != nil || !info.Mode().IsRegular() || info.Size() > 4*1024*1024 {
							continue
						}
						raw, rErr = os.ReadFile(fullPath)
						if rErr != nil || ctx.Err() != nil {
							continue
						}
					}
					norm := gitrepo.NormalizeLF(raw)
					if config.IsMinifiedJSContent(j.rel, norm) {
						continue
					}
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
			s.InvalidateSnapshot()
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
		s.RecordPhaseMs("parse", int(time.Since(parseT0).Milliseconds()))
	}

	if ctx.Err() != nil {
		s.InvalidateSnapshot()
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
	s.RecordCacheStats("facts", max(0, len(supported)-len(jobs)), len(jobs))
	if opts.SkipGraph {
		return files, nil, paths, cache
	}
	graphT0 := time.Now()
	fastHeadSHA := snapHead
	if fastHeadSHA == "" {
		fastHeadSHA, _ = repo.HeadSHA(ctx)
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
			_ = graph.SaveGraphCacheWithCleanOID(repo.CacheDir(), graphFP, cleanOIDFP, g)
		}
	}
	s.RecordPhaseMs("graph", int(time.Since(graphT0).Milliseconds()))
	gHit := 0
	gMiss := 1
	if graphCacheHit {
		gHit, gMiss = 1, 0
	}
	s.RecordCacheStats("graph", gHit, gMiss)
	if !opts.SkipJITWarm && !opts.SkipSave && ctx.Err() == nil && opts.OnIndexed != nil {
		opts.OnIndexed(ctx, g, files, paths, dirty, graphCacheHit, fastHeadSHA)
	}
	return files, g, paths, cache
}
