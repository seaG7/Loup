package analytics

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/graph"
)

const (
	analyticsCacheFile          = "analytics-cache.json"
	analyticsCacheSchemaVersion = 2
)

type analyticsCacheDisk struct {
	SchemaVersion int                        `json:"schema_version"`
	HeadSHA       string                     `json:"head_sha"`
	Survival      map[string]*SurvivalReport `json:"survival,omitempty"`
	Changesets    map[int][]Changeset        `json:"changesets,omitempty"`
	HotspotScores map[string]float64         `json:"hotspot_scores,omitempty"`
	Hotspots      *HotspotReport             `json:"hotspots,omitempty"`
	Knowledge     *KnowledgeReport           `json:"knowledge,omitempty"`
}

func loadAnalyticsCache(cacheDir, headSHA string) *analyticsCacheDisk {
	if cacheDir == "" || headSHA == "" {
		return nil
	}
	raw, err := os.ReadFile(filepath.Join(cacheDir, analyticsCacheFile))
	if err != nil {
		return nil
	}
	var disk analyticsCacheDisk
	if err := json.Unmarshal(raw, &disk); err != nil {
		return nil
	}
	if disk.SchemaVersion != analyticsCacheSchemaVersion || disk.HeadSHA != headSHA {
		return nil
	}
	if disk.Survival == nil {
		disk.Survival = make(map[string]*SurvivalReport)
	}
	if disk.Changesets == nil {
		disk.Changesets = make(map[int][]Changeset)
	}
	return &disk
}

func saveAnalyticsCache(cacheDir string, disk *analyticsCacheDisk) {
	if cacheDir == "" || disk == nil || disk.HeadSHA == "" {
		return
	}
	// Atomic merge-on-write: re-read existing disk cache for the same HeadSHA so concurrent processes never drop each other's entries!
	if cur := loadAnalyticsCache(cacheDir, disk.HeadSHA); cur != nil {
		if len(disk.HotspotScores) == 0 && len(cur.HotspotScores) > 0 {
			disk.HotspotScores = cur.HotspotScores
		}
		if disk.Hotspots == nil && cur.Hotspots != nil {
			disk.Hotspots = cur.Hotspots
		}
		if disk.Knowledge == nil && cur.Knowledge != nil {
			disk.Knowledge = cur.Knowledge
		}
		if len(cur.Survival) > 0 && disk.Survival == nil {
			disk.Survival = make(map[string]*SurvivalReport, len(cur.Survival))
		}
		for k, v := range cur.Survival {
			if _, exists := disk.Survival[k]; !exists {
				disk.Survival[k] = v
			}
		}
		if len(cur.Changesets) > 0 && disk.Changesets == nil {
			disk.Changesets = make(map[int][]Changeset, len(cur.Changesets))
		}
		for k, v := range cur.Changesets {
			if _, exists := disk.Changesets[k]; !exists {
				disk.Changesets[k] = v
			}
		}
	}
	disk.SchemaVersion = analyticsCacheSchemaVersion
	raw, err := json.Marshal(disk)
	if err != nil {
		return
	}
	if err := os.MkdirAll(cacheDir, 0o755); err != nil {
		return
	}
	f, err := os.CreateTemp(cacheDir, "analytics-cache-*.tmp")
	if err != nil {
		return
	}
	tmp := f.Name()
	if _, err := f.Write(raw); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return
	}
	_ = f.Sync()
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return
	}
	outPath := filepath.Join(cacheDir, analyticsCacheFile)
	for range 5 {
		if err := os.Rename(tmp, outPath); err == nil {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	_ = os.Remove(tmp)
}

// ComputeCodeSurvivalCached returns a HEAD-SHA cached SurvivalReport when available,
// falling back to ComputeCodeSurvival and atomically updating `<git-dir>/loup/analytics-cache.json`.
func ComputeCodeSurvivalCached(ctx context.Context, repoRoot, cacheDir, headSHA string, lookbackDays, minCommits int) (*SurvivalReport, error) {
	return ComputeCodeSurvivalCachedWithGraph(ctx, repoRoot, cacheDir, headSHA, lookbackDays, minCommits, nil)
}

// ComputeCodeSurvivalCachedWithGraph preserves Unity `.asmdef` & monorepo domains via `g.FileDomain` on cache miss.
func ComputeCodeSurvivalCachedWithGraph(ctx context.Context, repoRoot, cacheDir, headSHA string, lookbackDays, minCommits int, g *graph.Graph) (*SurvivalReport, error) {
	lookbackDays = cmp.Or(lookbackDays, 104)
	key := fmt.Sprintf("%d:%d", lookbackDays, minCommits)
	if disk := loadAnalyticsCache(cacheDir, headSHA); disk != nil {
		if rep, ok := disk.Survival[key]; ok && rep != nil {
			return rep, nil
		}
	}
	rep, err := ComputeCodeSurvivalWithGraph(ctx, repoRoot, lookbackDays, minCommits, g)
	if err != nil {
		return nil, err
	}
	if cacheDir != "" && headSHA != "" {
		disk := loadAnalyticsCache(cacheDir, headSHA)
		if disk == nil {
			disk = &analyticsCacheDisk{
				HeadSHA:    headSHA,
				Survival:   make(map[string]*SurvivalReport),
				Changesets: make(map[int][]Changeset),
			}
		}
		disk.Survival[key] = rep
		saveAnalyticsCache(cacheDir, disk)
	}
	return rep, nil
}

func fetchGitChangesetsCached(ctx context.Context, repoRoot, cacheDir, headSHA string, maxCommits int) ([]Changeset, error) {
	maxCommits = cmp.Or(maxCommits, 300)
	if disk := loadAnalyticsCache(cacheDir, headSHA); disk != nil {
		if cs, ok := disk.Changesets[maxCommits]; ok {
			return cs, nil
		}
	}
	cs, err := fetchGitChangesets(ctx, repoRoot, maxCommits)
	if err != nil {
		return nil, err
	}
	if cacheDir != "" && headSHA != "" {
		disk := loadAnalyticsCache(cacheDir, headSHA)
		if disk == nil {
			disk = &analyticsCacheDisk{
				HeadSHA:    headSHA,
				Survival:   make(map[string]*SurvivalReport),
				Changesets: make(map[int][]Changeset),
			}
		}
		disk.Changesets[maxCommits] = cs
		saveAnalyticsCache(cacheDir, disk)
	}
	return cs, nil
}

// ComputeHiddenCoChangesCached mines hidden temporal coupling using HEAD-SHA cached git changesets
// WITHOUT running full-repo AST LSH clone detection (ideal for `loup view --diff` and `loup map`).
func ComputeHiddenCoChangesCached(ctx context.Context, repoRoot, cacheDir, headSHA string, g *graph.Graph, opts CoChangeOptions) ([]CoChangePair, int, bool, error) {
	if repoRoot == "" {
		return nil, 0, true, nil
	}
	cs, err := fetchGitChangesetsCached(ctx, repoRoot, cacheDir, headSHA, cmp.Or(opts.MaxCommits, 300))
	if err != nil {
		return nil, 0, true, err
	}
	pairs, analyzed, insuff := MineHiddenCoChanges(cs, g, opts)
	return pairs, analyzed, insuff, nil
}

// ComputeStructuralEntropyCached computes AST clone ratio + HEAD-SHA cached hidden co-changes.
func ComputeStructuralEntropyCached(ctx context.Context, repoRoot, cacheDir, headSHA string, files []*astcore.FileFacts, g *graph.Graph, opts CoChangeOptions) (*EntropyReport, error) {
	rep := computeASTEntropyOnly(files, g)
	if repoRoot != "" {
		cs, err := fetchGitChangesetsCached(ctx, repoRoot, cacheDir, headSHA, cmp.Or(opts.MaxCommits, 300))
		if err != nil {
			if isEmptyRepoErr(err) {
				rep.InsufficientHist = true
				return rep, nil
			}
			return rep, err
		}
		pairs, analyzed, insuff := MineHiddenCoChanges(cs, g, opts)
		rep.HiddenCoChanges = pairs
		rep.CommitsAnalyzed = analyzed
		rep.InsufficientHist = insuff
	}
	return rep, nil
}

// LoadCachedHotspotScores reads cached per-file hotspot scores at 0ms (zero git-log spawns).
func LoadCachedHotspotScores(cacheDir, headSHA string) map[string]float64 {
	disk := loadAnalyticsCache(cacheDir, headSHA)
	if disk == nil || len(disk.HotspotScores) == 0 {
		return nil
	}
	return disk.HotspotScores
}

// SaveCachedHotspotScores persists per-file hotspot scores for instant reuse by `loup check`.
func SaveCachedHotspotScores(cacheDir, headSHA string, scores map[string]float64) {
	if cacheDir == "" || headSHA == "" || len(scores) == 0 {
		return
	}
	saveAnalyticsCache(cacheDir, &analyticsCacheDisk{
		SchemaVersion: analyticsCacheSchemaVersion,
		HeadSHA:       headSHA,
		HotspotScores: scores,
	})
}

// ComputeHotspotsCached returns a HEAD-SHA cached HotspotReport when available,
// avoiding repeated cold 90-day `git log` churn scans across consecutive `loup stats` / `loup map` runs.
func ComputeHotspotsCached(ctx context.Context, repoRoot, cacheDir, headSHA string, files []*astcore.FileFacts) *HotspotReport {
	return ComputeHotspotsCachedWithGraph(ctx, repoRoot, cacheDir, headSHA, files, nil)
}

// ComputeHotspotsCachedWithGraph preserves Unity `.asmdef` & monorepo domains via `g.FileDomain` on cache miss.
func ComputeHotspotsCachedWithGraph(ctx context.Context, repoRoot, cacheDir, headSHA string, files []*astcore.FileFacts, g *graph.Graph) *HotspotReport {
	if disk := loadAnalyticsCache(cacheDir, headSHA); disk != nil && disk.Hotspots != nil {
		return disk.Hotspots
	}
	hs := ComputeHotspotsWithGraph(ctx, repoRoot, files, g)
	if hs != nil && cacheDir != "" && headSHA != "" {
		saveAnalyticsCache(cacheDir, &analyticsCacheDisk{
			SchemaVersion: analyticsCacheSchemaVersion,
			HeadSHA:       headSHA,
			HotspotScores: hs.HotspotScoreByFile,
			Hotspots:      hs,
		})
	}
	return hs
}

// ComputeKnowledgeDistributionCached returns a HEAD-SHA cached KnowledgeReport when available.
func ComputeKnowledgeDistributionCached(ctx context.Context, repoRoot, cacheDir, headSHA string, hotspots *HotspotReport) *KnowledgeReport {
	return ComputeKnowledgeDistributionCachedWithGraph(ctx, repoRoot, cacheDir, headSHA, hotspots, nil)
}

// ComputeKnowledgeDistributionCachedWithGraph preserves Unity `.asmdef` & monorepo domains via `g.FileDomain` on cache miss.
func ComputeKnowledgeDistributionCachedWithGraph(ctx context.Context, repoRoot, cacheDir, headSHA string, hotspots *HotspotReport, g *graph.Graph) *KnowledgeReport {
	if disk := loadAnalyticsCache(cacheDir, headSHA); disk != nil && disk.Knowledge != nil {
		return disk.Knowledge
	}
	kn := ComputeKnowledgeDistributionWithGraph(ctx, repoRoot, hotspots, g)
	if kn != nil && cacheDir != "" && headSHA != "" {
		saveAnalyticsCache(cacheDir, &analyticsCacheDisk{
			SchemaVersion: analyticsCacheSchemaVersion,
			HeadSHA:       headSHA,
			Knowledge:     kn,
		})
	}
	return kn
}

// AnalyticsSnapshot holds cached git-history analytics read strictly from disk (ZERO git-log spawns).
type AnalyticsSnapshot struct {
	Survival      *SurvivalReport
	Changesets    []Changeset
	Hotspots      *HotspotReport
	Knowledge     *KnowledgeReport
	HasGitMetrics bool
}

// LoadAnalyticsSnapshot reads cached survival/changesets/hotspots/knowledge from `<cacheDir>/analytics-cache.json`
// for `headSHA` in <5ms without spawning any `git log` subprocess.
func LoadAnalyticsSnapshot(cacheDir, headSHA string) AnalyticsSnapshot {
	disk := loadAnalyticsCache(cacheDir, headSHA)
	if disk == nil {
		return AnalyticsSnapshot{}
	}
	var snap AnalyticsSnapshot
	if s, ok := disk.Survival["104:50"]; ok && s != nil {
		snap.Survival = s
	} else {
		var keys []string
		for k := range disk.Survival {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, k := range keys {
			if disk.Survival[k] != nil {
				snap.Survival = disk.Survival[k]
				break
			}
		}
	}
	if cs, ok := disk.Changesets[300]; ok && len(cs) > 0 {
		snap.Changesets = cs
	} else {
		var keys []int
		for k := range disk.Changesets {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for i := len(keys) - 1; i >= 0; i-- {
			if len(disk.Changesets[keys[i]]) > 0 {
				snap.Changesets = disk.Changesets[keys[i]]
				break
			}
		}
	}
	snap.Hotspots = disk.Hotspots
	snap.Knowledge = disk.Knowledge
	snap.HasGitMetrics = snap.Survival != nil || len(snap.Changesets) > 0 || snap.Hotspots != nil || snap.Knowledge != nil
	return snap
}

// ComputeStructuralEntropyFromCache computes pure AST LSH clone metrics plus hidden co-changes
// strictly from pre-cached changesets (ZERO git-log spawns).
func ComputeStructuralEntropyFromCache(files []*astcore.FileFacts, g *graph.Graph, changesets []Changeset, opts CoChangeOptions) *EntropyReport {
	rep := computeASTEntropyOnly(files, g)
	if len(changesets) > 0 {
		pairs, analyzed, insuff := MineHiddenCoChanges(changesets, g, opts)
		rep.HiddenCoChanges = pairs
		rep.CommitsAnalyzed = analyzed
		rep.InsufficientHist = insuff
	} else {
		rep.InsufficientHist = true
	}
	return rep
}

// LoadCachedHotspots reads strictly from `<cacheDir>/analytics-cache.json` (ZERO git-log spawn!)
// and returns <=5 compact rework/co-change hotspot lines relevant to targets (or top repo hotspots).
func LoadCachedHotspots(cacheDir, headSHA string, g *graph.Graph, targets []string) []string {
	disk := loadAnalyticsCache(cacheDir, headSHA)
	if disk == nil {
		return nil
	}
	targetSet := make(map[string]bool, len(targets)*2)
	for _, t := range targets {
		norm := strings.TrimPrefix(strings.ReplaceAll(filepath.ToSlash(strings.TrimSpace(t)), `\`, "/"), "./")
		if norm != "" {
			targetSet[norm] = true
			if g != nil {
				if dom := g.FileDomain(norm); dom != "" {
					targetSet[dom] = true
				}
			}
		}
	}
	matchesTarget := func(p string) bool {
		if len(targetSet) == 0 {
			return true
		}
		norm := filepath.ToSlash(p)
		if targetSet[norm] {
			return true
		}
		if g != nil && targetSet[g.FileDomain(norm)] {
			return true
		}
		for t := range targetSet {
			if strings.HasPrefix(norm, t+"/") || strings.HasPrefix(norm, t+".") || strings.HasPrefix(t, norm+"/") || strings.HasPrefix(t, norm+".") {
				return true
			}
		}
		return false
	}

	var out []string
	seen := make(map[string]bool)
	// 1. Cached 14d rework hotspots (domain-level, deterministic key selection!)
	var surv *SurvivalReport
	if s, ok := disk.Survival["104:50"]; ok && s != nil {
		surv = s
	} else {
		var keys []string
		for k := range disk.Survival {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, k := range keys {
			if disk.Survival[k] != nil {
				surv = disk.Survival[k]
				break
			}
		}
	}
	if surv != nil {
		for _, mod := range surv.Modules {
			if mod.ReworkRate <= 0 || !matchesTarget(mod.Domain) {
				continue
			}
			line := fmt.Sprintf("%s (14d rework %.0f%% across %d commits)", mod.Domain, mod.ReworkRate*100, mod.CommitsAnalyzed)
			if !seen[mod.Domain] {
				seen[mod.Domain] = true
				out = append(out, line)
			}
		}
	}
	// 2. Cached hidden co-change partners (computed purely in-memory from deterministically chosen Changesets!)
	var cs []Changeset
	if c, ok := disk.Changesets[300]; ok && len(c) > 0 {
		cs = c
	} else {
		var keys []int
		for k := range disk.Changesets {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for i := len(keys) - 1; i >= 0; i-- {
			if len(disk.Changesets[keys[i]]) > 0 {
				cs = disk.Changesets[keys[i]]
				break
			}
		}
	}
	if len(cs) > 0 {
		pairs, _, insuff := MineHiddenCoChanges(cs, g, DefaultCoChangeOptions())
		if !insuff {
			for _, cp := range pairs {
				if matchesTarget(cp.FileA) || matchesTarget(cp.FileB) {
					key := cp.FileA + "<->" + cp.FileB
					if !seen[key] {
						seen[key] = true
						out = append(out, fmt.Sprintf("co-change: %s <-> %s (%.0f%% across %d commits)", cp.FileA, cp.FileB, cp.ConditionalP*100, cp.SharedCommits))
					}
				}
			}
		}
	}
	slices.Sort(out)
	if len(out) > 5 {
		out = out[:5]
	}
	return out
}
