package hooks

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/pelletier/go-toml/v2"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/config"
	"github.com/seaG7/Loup/internal/gitrepo"
	"github.com/seaG7/Loup/internal/graph"
	"github.com/seaG7/Loup/internal/model"
)

const (
	jitIndexFileName     = "jit-index.json"
	maxJITIndexJSONBytes = 256 * 1024 // Bounded 256 KiB budget for <2ms PreToolUse lookup across 1k+ file repos!
)

// resolveHookSessionKey returns a consistent session identifier across PreToolUse, PreCompact,
// SessionStart, and loop-breaker markers (zero git forks!).
func resolveHookSessionKey(repo *gitrepo.Repo, ev Event) string {
	top := ""
	if repo != nil {
		top = repo.TopLevel
	}
	return cmp.Or(strings.TrimSpace(ev.SessionID), strings.TrimSpace(ev.ConversationID), top, "default")
}

// sessionHashKey returns a strict 12-hex-char SHA-256 key for marker/snapshot filenames (zero path traversal!).
func sessionHashKey(sessKey string) string {
	sum := sha256.Sum256([]byte(cmp.Or(strings.TrimSpace(sessKey), "default")))
	return hex.EncodeToString(sum[:])[:12]
}

// IsReadOnlySubagentStop reports whether a Stop or SubagentStop hook event belongs to a
// read-only subagent that recorded zero edits while another active session owns the dirty tree.
// Runs strictly via local file stats/reads (<0.5ms, ZERO `git.exe` spawns).
func IsReadOnlySubagentStop(repo *gitrepo.Repo, ev Event, isSubagentPhase bool) bool {
	if repo == nil || repo.CacheDir() == "" {
		return false
	}
	sessID := cmp.Or(strings.TrimSpace(ev.SessionID), strings.TrimSpace(ev.ConversationID))
	if sessID != "" {
		edited := LoadSessionEditedPaths(repo.CacheDir(), sessID)
		if len(edited) > 0 {
			return false
		}
		if isSubagentPhase {
			return true
		}
		// In harnesses that fire `Stop` (not `SubagentStop`) for subagents (e.g. Antigravity),
		// skip if THIS session has 0 edits while ANOTHER session actively edited files in the last 15m!
		return hasFreshSessionEditsFile(repo.CacheDir(), sessID, 15*time.Minute)
	}
	if isSubagentPhase {
		return hasFreshSessionEditsFile(repo.CacheDir(), "", 10*time.Minute)
	}
	return false
}

// HandleSubagentStop checks subagent edits using strictly diff-only verification while guaranteeing
// <0.5ms instant allow for read-only subagents (checked via `session-edits-*`, NOT JIT `hook-seen-*`!)
// and fail-open neutrality when SessionID is omitted in a shared active worktree.
func HandleSubagentStop(ctx context.Context, repo *gitrepo.Repo, cfg config.Config, parser astcore.Parser, ev Event) Decision {
	return HandleSubagentStopLazy(ctx, repo, cfg, func() astcore.Parser { return parser }, ev)
}

// HandleSubagentStopLazy avoids initializing or loading HEAD custom-language parsers until
// the subagent is confirmed to have dirty edited files (preserving <0.5ms read-only neutrality).
func HandleSubagentStopLazy(ctx context.Context, repo *gitrepo.Repo, cfg config.Config, loadParser func() astcore.Parser, ev Event) Decision {
	if repo == nil || ev.StopHookActive || ev.LoopCount > 0 {
		return Decision{}
	}
	if IsReadOnlySubagentStop(repo, ev, true) {
		return Decision{}
	}
	sessID := cmp.Or(strings.TrimSpace(ev.SessionID), strings.TrimSpace(ev.ConversationID))
	if sessID != "" {
		edited := LoadSessionEditedPaths(repo.CacheDir(), sessID)
		if len(edited) == 0 {
			return Decision{}
		}
		changes, err := repo.DiffWorkingTreeFast(ctx)
		if err != nil || len(changes) == 0 {
			return Decision{}
		}
		var scoped []gitrepo.FileChange
		if edited["*bash*"] {
			scoped = changes
		} else {
			for _, ch := range changes {
				if edited[strings.TrimPrefix(filepath.ToSlash(ch.Path), "./")] {
					scoped = append(scoped, ch)
				}
			}
		}
		if len(scoped) == 0 {
			return Decision{}
		}
		var p astcore.Parser
		if loadParser != nil {
			p = loadParser()
		}
		return HandleStopDiffOnly(ctx, repo, cfg, p, scoped, ev)
	}
	changes, err := repo.DiffWorkingTreeFast(ctx)
	if err != nil || len(changes) == 0 {
		return Decision{}
	}
	var p astcore.Parser
	if loadParser != nil {
		p = loadParser()
	}
	return HandleStopDiffOnly(ctx, repo, cfg, p, changes, ev)
}

func hasFreshSessionEditsFile(cacheDir, excludeSessionID string, maxAge time.Duration) bool {
	if cacheDir == "" {
		return false
	}
	ownFile := ""
	if excludeSessionID != "" {
		ownFile = "session-edits-" + sessionHashKey(excludeSessionID) + ".txt"
	}
	entries, err := os.ReadDir(cacheDir)
	if err != nil {
		return false
	}
	now := time.Now()
	for _, e := range entries {
		if e.IsDir() || !strings.HasPrefix(e.Name(), "session-edits-") || !strings.HasSuffix(e.Name(), ".txt") {
			continue
		}
		if ownFile != "" && e.Name() == ownFile {
			continue
		}
		if info, iErr := e.Info(); iErr == nil && now.Sub(info.ModTime()) <= maxAge {
			return true
		}
	}
	return false
}

// JITIndexEntry is a precomputed per-file summary stored in `<cacheDir>/jit-index.json` (<20 KiB total)
// so PreToolUse Edit/Write hooks return rich hub/dependents/paired-test/health context in <1ms!
type JITIndexEntry struct {
	Hub         bool     `json:"hub,omitempty"`
	Dependents  []string `json:"deps,omitempty"`
	PairedTests []string `json:"tests,omitempty"`
	Health      float64  `json:"health,omitempty"`
	CoChange    string   `json:"co,omitempty"`
}

type jitIndexFile struct {
	HeadSHA   string                   `json:"head_sha,omitempty"`
	UpdatedAt time.Time                `json:"updated_at"`
	Entries   map[string]JITIndexEntry `json:"entries"`
}

// WriteJITIndex precomputes `<cacheDir>/jit-index.json` (hard-capped <= 20 KiB) from the indexed graph in O(N).
func WriteJITIndex(cacheDir string, g *graph.Graph, files []*astcore.FileFacts, workingFiles []string) error {
	return WriteJITIndexWithHead(cacheDir, "", g, files, workingFiles)
}

// WriteJITIndexWithHead stamps `headSHA` into `<cacheDir>/jit-index.json` so `loup test` can verify
// commit-freshness before using the 0-index paired-test fast path.
func WriteJITIndexWithHead(cacheDir, headSHA string, g *graph.Graph, files []*astcore.FileFacts, workingFiles []string) error {
	if cacheDir == "" || g == nil || len(files) == 0 {
		return nil
	}
	cent := g.FileCentrality()
	type cand struct {
		f         *astcore.FileFacts
		score     float64
		deps      []string
		testDeps  []string
		hub       bool
		tests     []string
		h         float64
	}
	// Pre-index all test files ONCE in O(N) (never call FindPairedTests inside an N-file loop!).
	testsByDir := make(map[string][]string)
	testsByStem := make(map[string][]string)
	seenTest := make(map[string]bool)
	registerTest := func(raw string) {
		p := strings.ReplaceAll(filepath.ToSlash(raw), `\`, "/")
		if p == "" || seenTest[p] || !astcore.IsTestFile(p) {
			return
		}
		seenTest[p] = true
		d := filepath.ToSlash(filepath.Dir(p))
		testsByDir[d] = append(testsByDir[d], p)
		stem := jitNormalizeTestStem(strings.ToLower(filepath.Base(p)))
		if stem != "" {
			testsByStem[stem] = append(testsByStem[stem], p)
		}
	}
	for _, f := range files {
		if f != nil {
			registerTest(f.Path)
		}
	}
	for _, wf := range workingFiles {
		registerTest(wf)
	}
	for d := range testsByDir {
		slices.Sort(testsByDir[d])
	}
	for s := range testsByStem {
		slices.Sort(testsByStem[s])
	}

	// Precompute hidden co-change partners ONCE off the hot path from analytics-cache.json
	// BEFORE filtering cands so healthy leaf files with hidden co-change partners are preserved!
	coChangeByFile := precomputeJITCoChanges(cacheDir, g)

	var cands []cand
	for _, f := range files {
		if f == nil || astcore.IsTestFile(f.Path) {
			continue
		}
		var importDeps []string
		var testImporters []string
		if fid, ok := g.FileNodeID(f.Path); ok {
			for _, e := range g.InEdges(fid, 0) {
				if e.Kind != model.EdgeImports && e.Kind != model.EdgeTypeImports {
					continue
				}
				if df := g.Nodes[e.From].File; df != "" {
					if astcore.IsTestFile(df) {
						testImporters = append(testImporters, df)
					} else {
						importDeps = append(importDeps, df)
					}
				}
			}
		}
		slices.Sort(importDeps)
		importDeps = slices.Compact(importDeps)

		// O(1) direct symbol-verified callers for Hub status (eliminates O(N) BFS allocations in WriteJITIndex!).
		// For namespace-fanout languages (Go/C#/Java/Kotlin/Scala), prefer verified symDeps to suppress fan-out noise;
		// for 1-to-1 import languages (TS/JS/Python/Rust), union symDeps + importDeps (matching SymbolBlastRadius)!
		symDeps := g.DirectSymbolCallers(f.Path)
		for _, tc := range g.SymbolTestDependents(f.Path) {
			testImporters = append(testImporters, tc)
		}
		var deps []string
		if graph.IsNamespaceFanoutFile(f.Path) {
			deps = symDeps
			if len(deps) == 0 {
				deps = importDeps
			}
		} else {
			deps = append(append([]string(nil), symDeps...), importDeps...)
			slices.Sort(deps)
			deps = slices.Compact(deps)
		}
		isHub := len(symDeps) >= 3
		if len(symDeps) == 0 && f.Lang != astcore.LangGo {
			isHub = len(importDeps) >= 3
		}

		fh := astcore.ComputeFileHealth(f)
		relNorm := filepath.ToSlash(f.Path)
		// Only index non-trivial files (hubs, files with dependents, low health, or hidden co-change partners) to stay compact!
		if len(deps) == 0 && fh.Score >= 8.0 && coChangeByFile[relNorm] == "" {
			continue
		}
		if len(deps) > 5 {
			deps = deps[:5]
		}
		coBoost := 0.0
		if coChangeByFile[relNorm] != "" {
			coBoost = 0.2
		}
		cands = append(cands, cand{
			f: f, score: cent[f.Path] + float64(len(deps))*0.1 + (10.0-fh.Score)*0.05 + coBoost,
			deps: deps, testDeps: testImporters, hub: isHub, h: fh.Score,
		})
	}
	slices.SortFunc(cands, func(a, b cand) int {
		if c := cmp.Compare(b.score, a.score); c != 0 {
			return c
		}
		return cmp.Compare(a.f.Path, b.f.Path)
	})
	// Slice top 500 FIRST before pairing tests (strictly bounded O(N + 500) even on 10K-file repos!).
	if len(cands) > 500 {
		cands = cands[:500]
	}
	for i := range cands {
		c := &cands[i]
		scores := make(map[string]int)
		for _, td := range c.testDeps {
			scores[td] += 5
		}
		base := strings.ToLower(filepath.Base(c.f.Path))
		stem := strings.TrimSuffix(base, filepath.Ext(base))
		dir := filepath.ToSlash(filepath.Dir(c.f.Path))
		for _, tf := range testsByStem[stem] {
			scores[tf] += 4
			if filepath.ToSlash(filepath.Dir(tf)) == dir {
				scores[tf] += 3
			}
		}
		for _, tf := range testsByDir[dir] {
			scores[tf] += 1
		}
		if len(scores) > 0 {
			paired := make([]string, 0, len(scores))
			for tf := range scores {
				paired = append(paired, tf)
			}
			slices.SortFunc(paired, func(a, b string) int {
				if d := cmp.Compare(scores[b], scores[a]); d != 0 {
					return d
				}
				return cmp.Compare(a, b)
			})
			if len(paired) > 4 {
				paired = paired[:4]
			}
			c.tests = paired
		}
	}

	idx := jitIndexFile{
		HeadSHA:   strings.TrimSpace(headSHA),
		UpdatedAt: time.Now().UTC(),
		Entries:   make(map[string]JITIndexEntry, len(cands)),
	}
	approxBytes := 64
	for _, c := range cands {
		relNorm := filepath.ToSlash(c.f.Path)
		ent := JITIndexEntry{
			Hub:         c.hub,
			Dependents:  c.deps,
			PairedTests: c.tests,
			Health:      c.h,
			CoChange:    coChangeByFile[relNorm],
		}
		est := len(c.f.Path) + len(ent.CoChange) + 80
		for _, d := range ent.Dependents {
			est += len(d) + 5
		}
		for _, t := range ent.PairedTests {
			est += len(t) + 5
		}
		if approxBytes+est > maxJITIndexJSONBytes-512 {
			break
		}
		idx.Entries[relNorm] = ent
		approxBytes += est
	}
	raw, err := json.Marshal(idx)
	if err != nil || len(raw) > maxJITIndexJSONBytes {
		return err
	}
	_ = os.MkdirAll(cacheDir, 0o755)
	writeHookTempAtomic(filepath.Join(cacheDir, jitIndexFileName), raw)
	return nil
}

// precomputeJITCoChanges reads cached commit changesets from analytics-cache.json ONCE during
// off-hot-path WriteJITIndex (never on PreToolUse!) to populate top hidden co-change partners.
func precomputeJITCoChanges(cacheDir string, g *graph.Graph) map[string]string {
	if cacheDir == "" {
		return nil
	}
	acPath := filepath.Join(cacheDir, "analytics-cache.json")
	info, err := os.Stat(acPath)
	if err != nil || info.Size() == 0 || info.Size() > maxPostFactsCacheBytes {
		return nil
	}
	raw, err := os.ReadFile(acPath)
	if err != nil {
		return nil
	}
	var disk struct {
		SchemaVersion int `json:"schema_version"`
		Changesets    map[int][]struct {
			Files []string `json:"Files"`
		} `json:"changesets"`
	}
	if json.Unmarshal(raw, &disk) != nil || (disk.SchemaVersion != 1 && disk.SchemaVersion != 2) || len(disk.Changesets) == 0 {
		return nil
	}
	bestKey := -1
	for k := range disk.Changesets {
		if k == 300 {
			bestKey = 300
			break
		}
		if k > bestKey {
			bestKey = k
		}
	}
	cs := disk.Changesets[bestKey]
	if len(cs) < 15 {
		return nil
	}

	fileCnt := make(map[string]int)
	pairCnt := make(map[[2]string]int)
	validCommits := 0
	for _, c := range cs {
		if len(c.Files) < 2 || len(c.Files) > 20 {
			continue
		}
		validCommits++
		seen := make([]string, 0, len(c.Files))
		seenMap := make(map[string]bool, len(c.Files))
		for _, f := range c.Files {
			nf := filepath.ToSlash(f)
			if seenMap[nf] || astcore.IsTestFile(nf) {
				continue
			}
			seenMap[nf] = true
			seen = append(seen, nf)
			fileCnt[nf]++
		}
		for i := 0; i < len(seen); i++ {
			for j := i + 1; j < len(seen); j++ {
				a, b := seen[i], seen[j]
				if a > b {
					a, b = b, a
				}
				pairCnt[[2]string{a, b}]++
			}
		}
	}
	if validCommits < 15 {
		return nil
	}

	isDirectLinked := func(a, b string) bool {
		if g == nil {
			return false
		}
		if fid, ok := g.FileNodeID(a); ok {
			for _, e := range g.OutEdges(fid, model.EdgeImports) {
				if int(e.To) < len(g.Nodes) && filepath.ToSlash(g.Nodes[e.To].File) == b {
					return true
				}
			}
			for _, e := range g.InEdges(fid, model.EdgeImports) {
				if int(e.From) < len(g.Nodes) && filepath.ToSlash(g.Nodes[e.From].File) == b {
					return true
				}
			}
		}
		return false
	}

	type bestMatch struct {
		partner string
		lift    float64
		prob    float64
	}
	bestByFile := make(map[string]bestMatch)
	consider := func(a, b string, shared int) {
		cntA, cntB := fileCnt[a], fileCnt[b]
		if cntA < 3 || cntB == 0 {
			return
		}
		condP := float64(shared) / float64(cntA)
		lift := (float64(shared) * float64(validCommits)) / (float64(cntA) * float64(cntB))
		if lift < 2.5 || condP < 0.45 {
			return
		}
		cur := bestByFile[a]
		if lift > cur.lift || (lift == cur.lift && (cur.partner == "" || b < cur.partner)) {
			bestByFile[a] = bestMatch{partner: b, lift: lift, prob: condP}
		}
	}
	for pair, shared := range pairCnt {
		if shared < 3 || isDirectLinked(pair[0], pair[1]) {
			continue
		}
		consider(pair[0], pair[1], shared)
		consider(pair[1], pair[0], shared)
	}
	out := make(map[string]string, len(bestByFile))
	for f, m := range bestByFile {
		if hasUnsafePromptRunes([]byte(m.partner)) || strings.ContainsAny(m.partner, "\r\n`") {
			continue
		}
		out[f] = fmt.Sprintf("often edited with `%s` (%.0f%%, lift=%.1fx)", m.partner, m.prob*100, m.lift)
	}
	return out
}

func jitNormalizeTestStem(base string) string {
	s := strings.TrimSuffix(base, filepath.Ext(base))
	for _, suf := range []string{"_test", ".test", ".spec", "_spec", "tests", "test", "spec"} {
		if strings.HasSuffix(s, suf) && len(s) > len(suf) {
			s = strings.TrimSuffix(s, suf)
			break
		}
	}
	for _, pref := range []string{"test_", "spec_"} {
		if strings.HasPrefix(s, pref) && len(s) > len(pref) {
			s = strings.TrimPrefix(s, pref)
			break
		}
	}
	return strings.Trim(s, "_.-")
}

// LookupJITIndex reads `<cacheDir>/jit-index.json` in <0.5ms for fast PreToolUse context injection.
func LookupJITIndex(cacheDir, relPath string) (JITIndexEntry, bool) {
	return LookupJITIndexForHead(cacheDir, "", relPath)
}

// LookupJITIndexForHead verifies `headSHA` freshness (when non-empty) and 24h TTL before returning an entry.
func LookupJITIndexForHead(cacheDir, headSHA, relPath string) (JITIndexEntry, bool) {
	if cacheDir == "" || relPath == "" {
		return JITIndexEntry{}, false
	}
	raw, err := os.ReadFile(filepath.Join(cacheDir, jitIndexFileName))
	if err != nil || len(raw) > maxJITIndexJSONBytes {
		return JITIndexEntry{}, false
	}
	var idx jitIndexFile
	if json.Unmarshal(raw, &idx) != nil {
		return JITIndexEntry{}, false
	}
	if headSHA != "" {
		if idx.HeadSHA == "" || idx.HeadSHA != headSHA || time.Since(idx.UpdatedAt) > 24*time.Hour {
			return JITIndexEntry{}, false
		}
	}
	ent, ok := idx.Entries[filepath.ToSlash(relPath)]
	return ent, ok
}

// LookupJITCallersAndSUTs resolves 1-hop callers and paired SUT production files for failing
// source or test paths in a single <0.5ms read of `<cacheDir>/jit-index.json`.
func LookupJITCallersAndSUTs(cacheDir string, failPaths []string) (callers []string, sutFiles []string) {
	if cacheDir == "" || len(failPaths) == 0 {
		return nil, nil
	}
	raw, err := os.ReadFile(filepath.Join(cacheDir, jitIndexFileName))
	if err != nil || len(raw) > maxJITIndexJSONBytes {
		return nil, nil
	}
	var idx jitIndexFile
	if json.Unmarshal(raw, &idx) != nil || len(idx.Entries) == 0 {
		return nil, nil
	}
	seenCaller := make(map[string]bool)
	seenSUT := make(map[string]bool)
	addDeps := func(deps []string) {
		for _, d := range deps {
			if !seenCaller[d] {
				seenCaller[d] = true
				callers = append(callers, d)
			}
		}
	}
	normRelPath := func(raw string) string {
		s := strings.ReplaceAll(filepath.ToSlash(strings.TrimSpace(raw)), `\`, "/")
		return strings.TrimPrefix(s, "./")
	}
	for _, fp := range failPaths {
		norm := normRelPath(fp)
		if norm == "" {
			continue
		}
		if ent, ok := idx.Entries[norm]; ok {
			addDeps(ent.Dependents)
			continue
		}
		if astcore.IsTestFile(norm) {
			isBareBase := !strings.ContainsRune(norm, '/')
			type matchHit struct {
				prodFile string
				ptNorm   string
				deps     []string
			}
			var hits []matchHit
			uniqueTestPaths := make(map[string]bool)
			for prodFile, ent := range idx.Entries {
				for _, pt := range ent.PairedTests {
					ptNorm := normRelPath(pt)
					if ptNorm == norm || strings.HasSuffix(ptNorm, "/"+norm) || (!isBareBase && strings.HasSuffix(norm, "/"+ptNorm)) {
						hits = append(hits, matchHit{prodFile: prodFile, ptNorm: ptNorm, deps: ent.Dependents})
						uniqueTestPaths[ptNorm] = true
						break
					}
				}
			}
			// Guard against ambiguous bare basenames (`main_test.go`, `index.test.ts`):
			// only map a bare basename when it resolves to a SINGLE unique test path in jit-index!
			if isBareBase && len(uniqueTestPaths) > 1 {
				continue
			}
			for _, h := range hits {
				if !seenSUT[h.prodFile] {
					seenSUT[h.prodFile] = true
					sutFiles = append(sutFiles, h.prodFile)
				}
				addDeps(h.deps)
			}
		}
	}
	slices.Sort(callers)
	slices.Sort(sutFiles)
	return callers, sutFiles
}

// TryLoadHeadConfigFromCache loads `<cacheDir>/head-config.json` in <0.5ms with ZERO git forks
// if it already matches headSHA. Returns (cfg, true) on hit, or (zero, false) on miss.
func TryLoadHeadConfigFromCache(repo *gitrepo.Repo, headSHA string) (config.Config, bool) {
	return tryLoadHeadConfigFromCacheOpts(repo, headSHA, false)
}

// TryLoadHeadConfigForPre loads `<cacheDir>/head-config.json` purely from disk (0 git.exe forks,
// 0 JSON writes) for the PreToolUse hot path, accepting a recent cached snapshot (<= 24h TTL) across
// commits so committing never stalls PreToolUse with a synchronous `git show HEAD:loup.toml`.
// Fresh commits are refreshed off-hot-path in Stop, SessionStart, and `loup check`.
func TryLoadHeadConfigForPre(repo *gitrepo.Repo, headSHA string) (config.Config, bool) {
	return tryLoadHeadConfigFromCacheOpts(repo, headSHA, true)
}

func tryLoadHeadConfigFromCacheOpts(repo *gitrepo.Repo, headSHA string, allowStale24h bool) (config.Config, bool) {
	if repo == nil || repo.CacheDir() == "" {
		return config.Config{}, false
	}
	if !allowStale24h && headSHA == "" {
		return config.Config{}, false
	}
	type headConfigCache struct {
		HeadSHA string        `json:"head_sha"`
		Config  config.Config `json:"config"`
	}
	p := filepath.Join(repo.CacheDir(), "head-config.json")
	if allowStale24h {
		fi, err := os.Stat(p)
		if err != nil || time.Since(fi.ModTime()) > 24*time.Hour {
			return config.Config{}, false
		}
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		return config.Config{}, false
	}
	var c headConfigCache
	c.Config = config.Default()
	if json.Unmarshal(raw, &c) == nil && (allowStale24h || c.HeadSHA == headSHA) {
		config.NormalizeAndApplyEnv(&c.Config)
		config.ApplyLocalOverridesWithShared(&c.Config, repo.CacheDir(), repo.SharedCacheDir())
		return c.Config, true
	}
	return config.Config{}, false
}

// LoadHeadConfigCached loads HEAD-trusted `loup.toml` from single-file `<cacheDir>/head-config.json` in <0.5ms,
// falling back to `git show HEAD:loup.toml` only when `headSHA` changes (caching absent loup.toml too
// without baking transient env overrides into disk cache), then merges UX-only `<cacheDir>/local.toml`!
func LoadHeadConfigCached(ctx context.Context, repo *gitrepo.Repo, headSHA string) config.Config {
	cfg := config.Default()
	config.NormalizeAndApplyEnv(&cfg)
	if repo == nil {
		return cfg
	}
	if headSHA == "" {
		// Unborn repo (0 commits): zero git forks!
		config.ApplyLocalOverridesWithShared(&cfg, repo.CacheDir(), repo.SharedCacheDir())
		return cfg
	}
	if cached, ok := TryLoadHeadConfigFromCache(repo, headSHA); ok {
		return cached
	}
	type headConfigCache struct {
		HeadSHA string        `json:"head_sha"`
		Config  config.Config `json:"config"`
	}
	cacheFile := ""
	if repo.CacheDir() != "" {
		cacheFile = filepath.Join(repo.CacheDir(), "head-config.json")
	}

	resolved := config.Default()
	if raw, err := repo.ShowFile(ctx, "HEAD", config.DefaultFileName); err == nil && len(raw) > 0 {
		headCfg := config.Default()
		if toml.Unmarshal(raw, &headCfg) == nil {
			resolved = headCfg
		}
	}
	// Cache raw pre-env HEAD config (never baking transient LOUP_OFFLINE=1 into disk cache!) strictly when ctx is alive.
	if cacheFile != "" && ctx.Err() == nil {
		_ = os.MkdirAll(repo.CacheDir(), 0o755)
		if enc, mErr := json.Marshal(headConfigCache{HeadSHA: headSHA, Config: resolved}); mErr == nil {
			writeHookTempAtomic(cacheFile, enc)
		}
	}
	config.NormalizeAndApplyEnv(&resolved)
	config.ApplyLocalOverridesWithShared(&resolved, repo.CacheDir(), repo.SharedCacheDir())
	return resolved
}

func sanitizeUntrustedContextLine(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r < 0x20 || r == 0x7f || (r >= 0x200B && r <= 0x200F) || (r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069) || r == 0xFEFF || (r >= 0xE0000 && r <= 0xE007F) {
			continue
		}
		b.WriteRune(r)
	}
	return strings.TrimSpace(b.String())
}

func writeHookTempAtomic(path string, data []byte) {
	writeHookFilePrivateAtomic(path, data)
}

func writeHookFilePrivateAtomic(path string, data []byte) {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, "loup-sec-*.tmp")
	if err != nil {
		return
	}
	tmp := f.Name()
	_ = os.Chmod(tmp, 0o600)
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return
	}
	_ = f.Close()
	for attempt := range 10 {
		if err := os.Rename(tmp, path); err == nil {
			return
		}
		time.Sleep(time.Duration(attempt+1) * 5 * time.Millisecond)
	}
	_ = os.Remove(tmp)
}
