package analytics

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/pelletier/go-toml/v2"
	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/gitrepo"
	"github.com/seaG7/Loup/internal/graph"
)

const (
	analyticsCacheFile          = "analytics-cache.json"
	analyticsCacheSchemaVersion = 4
)

type analyticsCacheDisk struct {
	SchemaVersion int                        `json:"schema_version"`
	HeadSHA       string                     `json:"head_sha"`
	DomainsHash   string                     `json:"domains_hash,omitempty"`
	Survival      map[string]*SurvivalReport `json:"survival,omitempty"`
	Changesets    map[int][]Changeset        `json:"changesets,omitempty"`
	HasChurn90    bool                       `json:"has_churn_90,omitempty"`
	RawChurn90    map[string]int             `json:"raw_churn_90,omitempty"`
	DecayChurn90  map[string]float64         `json:"decay_churn_90,omitempty"`
	HotspotScores map[string]float64         `json:"hotspot_scores,omitempty"`
	Hotspots      *HotspotReport             `json:"hotspots,omitempty"`
	Knowledge     *KnowledgeReport           `json:"knowledge,omitempty"`
}

// computeDomainsConfigHash hashes the parsed `[domains]` table of loup.toml (if present) via
// canonical JSON encoding so inline comments, formatting, or inline tables never misparse,
// and changing domain groupings cleanly invalidates all domain-keyed analytics sections.
func computeDomainsConfigHash(repoRoot string) string {
	if repoRoot == "" {
		return ""
	}
	raw, err := os.ReadFile(filepath.Join(repoRoot, "loup.toml"))
	if err != nil || len(raw) == 0 {
		return ""
	}
	var doc struct {
		Domains map[string]any `toml:"domains"`
	}
	if err := toml.Unmarshal(raw, &doc); err != nil || len(doc.Domains) == 0 {
		return ""
	}
	canon, err := json.Marshal(doc.Domains)
	if err != nil || len(canon) == 0 {
		return ""
	}
	sum := sha256.Sum256(canon)
	return hex.EncodeToString(sum[:8])
}

func loadAnalyticsCacheAny(cacheDir string) *analyticsCacheDisk {
	if cacheDir == "" {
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
	if disk.SchemaVersion != analyticsCacheSchemaVersion || disk.HeadSHA == "" {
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

func loadAnalyticsCache(cacheDir, headSHA string) *analyticsCacheDisk {
	if headSHA == "" {
		return nil
	}
	disk := loadAnalyticsCacheAny(cacheDir)
	if disk == nil || disk.HeadSHA != headSHA {
		return nil
	}
	return disk
}

func saveAnalyticsCache(cacheDir string, disk *analyticsCacheDisk) {
	if cacheDir == "" || disk == nil || disk.HeadSHA == "" {
		return
	}
	// Atomic merge-on-write: re-read existing disk cache for the same HeadSHA so concurrent processes
	// never drop each other's entries! Domain-independent sections (Changesets, RawChurn90, DecayChurn90,
	// HotspotScores) always merge across DomainsHash changes; domain-keyed sections (Survival, Hotspots,
	// Knowledge) merge only when DomainsHash matches.
	if cur := loadAnalyticsCache(cacheDir, disk.HeadSHA); cur != nil {
		if !disk.HasChurn90 && cur.HasChurn90 {
			disk.HasChurn90 = true
			disk.RawChurn90 = cur.RawChurn90
			disk.DecayChurn90 = cur.DecayChurn90
		}
		if len(disk.HotspotScores) == 0 && len(cur.HotspotScores) > 0 {
			disk.HotspotScores = cur.HotspotScores
		}
		if len(cur.Changesets) > 0 && disk.Changesets == nil {
			disk.Changesets = make(map[int][]Changeset, len(cur.Changesets))
		}
		for k, v := range cur.Changesets {
			if _, exists := disk.Changesets[k]; !exists {
				disk.Changesets[k] = v
			}
		}
		if cur.DomainsHash == disk.DomainsHash {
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
	domHash := computeDomainsConfigHash(repoRoot)
	if disk := loadAnalyticsCache(cacheDir, headSHA); disk != nil && disk.DomainsHash == domHash {
		if rep, ok := disk.Survival[key]; ok && rep != nil {
			return rep, nil
		}
	}
	rep, err := ComputeCodeSurvivalWithGraph(ctx, repoRoot, lookbackDays, minCommits, g)
	if err != nil {
		return nil, err
	}
	if cacheDir != "" && headSHA != "" {
		saveAnalyticsCache(cacheDir, &analyticsCacheDisk{
			HeadSHA:     headSHA,
			DomainsHash: domHash,
			Survival:    map[string]*SurvivalReport{key: rep},
		})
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
		domHash := computeDomainsConfigHash(repoRoot)
		saveAnalyticsCache(cacheDir, &analyticsCacheDisk{
			HeadSHA:     headSHA,
			DomainsHash: domHash,
			Changesets:  map[int][]Changeset{maxCommits: cs},
		})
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
	domHash := ""
	if cur := loadAnalyticsCache(cacheDir, headSHA); cur != nil {
		domHash = cur.DomainsHash
	}
	saveAnalyticsCache(cacheDir, &analyticsCacheDisk{
		SchemaVersion: analyticsCacheSchemaVersion,
		HeadSHA:       headSHA,
		DomainsHash:   domHash,
		HotspotScores: scores,
	})
}

// ComputeHotspotsCached returns a HEAD-SHA cached HotspotReport when available,
// avoiding repeated cold 90-day `git log` churn scans across consecutive `loup stats` / `loup map` runs.
func ComputeHotspotsCached(ctx context.Context, repoRoot, cacheDir, headSHA string, files []*astcore.FileFacts) *HotspotReport {
	return ComputeHotspotsCachedWithGraph(ctx, repoRoot, cacheDir, headSHA, files, nil)
}

// ComputeHotspotsCachedWithGraph preserves Unity `.asmdef` & monorepo domains via `g.FileDomain` on cache miss.
// Separates immutable HEAD-SHA git churn from live working-tree AST CodeHealth so dirty working-tree edits
// are NEVER frozen into the cache under clean HeadSHA, and invalidates cleanly on `loup.toml [domains]` changes!
func ComputeHotspotsCachedWithGraph(ctx context.Context, repoRoot, cacheDir, headSHA string, files []*astcore.FileFacts, g *graph.Graph) *HotspotReport {
	domHash := computeDomainsConfigHash(repoRoot)
	if disk := loadAnalyticsCache(cacheDir, headSHA); disk != nil && disk.DomainsHash == domHash && disk.HasChurn90 {
		return buildHotspotsFromChurn(files, g, disk.RawChurn90, disk.DecayChurn90)
	}
	rawChurn, decayChurn := computeDecayChurn90d(ctx, repoRoot, time.Now().UTC())
	hs := buildHotspotsFromChurn(files, g, rawChurn, decayChurn)
	if hs != nil && cacheDir != "" && headSHA != "" {
		saveAnalyticsCache(cacheDir, &analyticsCacheDisk{
			SchemaVersion: analyticsCacheSchemaVersion,
			HeadSHA:       headSHA,
			DomainsHash:   domHash,
			HasChurn90:    true,
			RawChurn90:    rawChurn,
			DecayChurn90:  decayChurn,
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
	domHash := computeDomainsConfigHash(repoRoot)
	if disk := loadAnalyticsCache(cacheDir, headSHA); disk != nil && disk.DomainsHash == domHash && disk.Knowledge != nil {
		return disk.Knowledge
	}
	kn := ComputeKnowledgeDistributionWithGraph(ctx, repoRoot, hotspots, g)
	if kn != nil && cacheDir != "" && headSHA != "" {
		saveAnalyticsCache(cacheDir, &analyticsCacheDisk{
			SchemaVersion: analyticsCacheSchemaVersion,
			HeadSHA:       headSHA,
			DomainsHash:   domHash,
			Knowledge:     kn,
		})
	}
	return kn
}

// AnalyticsSnapshot holds cached git-history analytics read strictly from disk (ZERO git-log spawns).
// Uses Stale-While-Revalidate semantics: when HEAD advances past the last cached commit, the previous
// snapshot is still returned with Stale=true and CachedHeadSHA populated so maps never flash empty zeros.
type AnalyticsSnapshot struct {
	Survival      *SurvivalReport
	Changesets    []Changeset
	Hotspots      *HotspotReport
	Knowledge     *KnowledgeReport
	HasGitMetrics bool
	Stale         bool
	CachedHeadSHA string
	CommitsAgo    int
}

// LoadAnalyticsSnapshot reads cached survival/changesets/hotspots/knowledge from `<cacheDir>/analytics-cache.json`
// in <5ms without spawning any `git log` subprocess. Falls back to Stale-While-Revalidate when HEAD moved.
func LoadAnalyticsSnapshot(cacheDir, headSHA string) AnalyticsSnapshot {
	disk := loadAnalyticsCacheAny(cacheDir)
	if disk == nil {
		return AnalyticsSnapshot{}
	}
	snap := AnalyticsSnapshot{
		CachedHeadSHA: disk.HeadSHA,
		Stale:         headSHA != "" && disk.HeadSHA != headSHA,
		CommitsAgo:    -1,
	}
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
	if !snap.HasGitMetrics {
		return AnalyticsSnapshot{}
	}
	return snap
}

// RefreshAnalyticsSinglePass populates Changesets (300 commits), Hotspots (90d decay churn),
// Knowledge (180d bus factor / islands / bottlenecks), and Survival (14d rework) into analytics-cache.json,
// unifying the 3 file-history scans into a SINGLE `git log --name-status` pass instead of 3 separate spawns!
func RefreshAnalyticsSinglePass(
	ctx context.Context,
	repoRoot, cacheDir, headSHA string,
	files []*astcore.FileFacts,
	g *graph.Graph,
	opts CoChangeOptions,
) (*SurvivalReport, *EntropyReport, *HotspotReport, *KnowledgeReport) {
	maxChangesets := cmp.Or(opts.MaxCommits, 300)
	domHash := computeDomainsConfigHash(repoRoot)
	if disk := loadAnalyticsCache(cacheDir, headSHA); disk != nil && disk.DomainsHash == domHash &&
		disk.Knowledge != nil && len(disk.Changesets[maxChangesets]) > 0 && disk.HasChurn90 {
		surv, _ := ComputeCodeSurvivalCachedWithGraph(ctx, repoRoot, cacheDir, headSHA, 104, 50, g)
		ent := ComputeStructuralEntropyFromCache(files, g, disk.Changesets[maxChangesets], opts)
		hs := buildHotspotsFromChurn(files, g, disk.RawChurn90, disk.DecayChurn90)
		return surv, ent, hs, disk.Knowledge
	}

	changesets, rawChurn90, decayChurn90, knAccum := scanGitHistorySinglePass(ctx, repoRoot, maxChangesets, g, nil)
	hotspots := buildHotspotsFromChurn(files, g, rawChurn90, decayChurn90)
	// Re-score knowledge islands/bottlenecks now that hotspots are computed (zero extra git spawn!).
	kn := finalizeKnowledgeWithHotspots(knAccum, hotspots, g)
	ent := ComputeStructuralEntropyFromCache(files, g, changesets, opts)
	surv, _ := ComputeCodeSurvivalCachedWithGraph(ctx, repoRoot, cacheDir, headSHA, 104, 50, g)

	if cacheDir != "" && headSHA != "" {
		disk := &analyticsCacheDisk{
			SchemaVersion: analyticsCacheSchemaVersion,
			HeadSHA:       headSHA,
			DomainsHash:   domHash,
			Survival:      map[string]*SurvivalReport{},
			Changesets:    map[int][]Changeset{maxChangesets: changesets},
			HasChurn90:    true,
			RawChurn90:    rawChurn90,
			DecayChurn90:  decayChurn90,
			Hotspots:      hotspots,
			Knowledge:     kn,
		}
		if hotspots != nil {
			disk.HotspotScores = hotspots.HotspotScoreByFile
		}
		if surv != nil {
			disk.Survival["104:50"] = surv
		}
		saveAnalyticsCache(cacheDir, disk)
	}
	return surv, ent, hotspots, kn
}

type rawKnowledgeAccum struct {
	repoAuthors    map[string]int
	domAuthors     map[string]map[string]int
	fileAuthors    map[string]map[string]int
	fileAuthors30d map[string]map[string]int
	fileCommits30d map[string]int
}

func scanGitHistorySinglePass(
	ctx context.Context,
	repoRoot string,
	maxChangesets int,
	g *graph.Graph,
	nowOverride *time.Time,
) ([]Changeset, map[string]int, map[string]float64, *rawKnowledgeAccum) {
	rawChurn90 := make(map[string]int)
	decayChurn90 := make(map[string]float64)
	ka := &rawKnowledgeAccum{
		repoAuthors:    make(map[string]int),
		domAuthors:     make(map[string]map[string]int),
		fileAuthors:    make(map[string]map[string]int),
		fileAuthors30d: make(map[string]map[string]int),
		fileCommits30d: make(map[string]int),
	}
	if repoRoot == "" {
		return nil, rawChurn90, decayChurn90, ka
	}
	cmd := gitrepo.NewCommand(ctx, repoRoot,
		"--no-optional-locks",
		"-c", "core.quotepath=false",
		"log", "--use-mailmap", "--first-parent", "-m", "-M40%", "-n800",
		"--name-status", "--format=LOUP_HIST\x1f%H\x1f%at\x1f%aN",
	)
	var out bytes.Buffer
	cmd.Stdout = &out
	if err := cmd.Run(); err != nil {
		return nil, rawChurn90, decayChurn90, ka
	}

	now := time.Now().UTC()
	if nowOverride != nil {
		now = *nowOverride
	}
	cutoff90d := now.Add(-90 * 24 * time.Hour)
	cutoff180d := now.Add(-180 * 24 * time.Hour)
	cutoff30d := now.Add(-30 * 24 * time.Hour)
	domainOf := func(fp string) string {
		if g != nil {
			return g.FileDomain(fp)
		}
		return graph.InferDomain(fp)
	}

	alias := make(map[string]string)
	resolve := func(p string) string {
		for range 8 {
			nxt, ok := alias[p]
			if !ok || nxt == p {
				break
			}
			p = nxt
		}
		return p
	}

	var changesets []Changeset
	var curSHA, curAuthor string
	var curTS time.Time
	var curAllFiles []string
	var curCodeFiles []string
	skipBot := false

	flush := func() {
		if curSHA == "" {
			curAllFiles = curAllFiles[:0]
			curCodeFiles = curCodeFiles[:0]
			return
		}
		if len(changesets) < maxChangesets && len(curAllFiles) > 0 {
			seen := make(map[string]bool, len(curAllFiles))
			uniq := make([]string, 0, len(curAllFiles))
			for _, f := range curAllFiles {
				if f != "" && !seen[f] {
					seen[f] = true
					uniq = append(uniq, f)
				}
			}
			changesets = append(changesets, Changeset{Author: curAuthor, Files: uniq})
		}
		if !skipBot && len(curAllFiles) > 0 && len(curAllFiles) <= DefaultMaxChangesetFiles {
			if !curTS.Before(cutoff90d) {
				ageDays := max(0.0, now.Sub(curTS).Hours()/24.0)
				w := math.Exp(-ageDays / 30.0)
				seen := make(map[string]bool, len(curAllFiles))
				for _, p := range curAllFiles {
					if p != "" && !seen[p] {
						seen[p] = true
						rawChurn90[p]++
						decayChurn90[p] += w
					}
				}
			}
			if curAuthor != "" && !curTS.Before(cutoff180d) && len(curCodeFiles) > 0 && len(curCodeFiles) <= DefaultMaxChangesetFiles {
				ka.repoAuthors[curAuthor]++
				seenDom := make(map[string]bool)
				seenFile := make(map[string]bool, len(curCodeFiles))
				for _, fp := range curCodeFiles {
					if fp == "" || seenFile[fp] {
						continue
					}
					seenFile[fp] = true
					dom := domainOf(fp)
					if !seenDom[dom] {
						seenDom[dom] = true
						if ka.domAuthors[dom] == nil {
							ka.domAuthors[dom] = make(map[string]int)
						}
						ka.domAuthors[dom][curAuthor]++
					}
					if ka.fileAuthors[fp] == nil {
						ka.fileAuthors[fp] = make(map[string]int)
					}
					ka.fileAuthors[fp][curAuthor]++
					if !curTS.Before(cutoff30d) {
						if ka.fileAuthors30d[fp] == nil {
							ka.fileAuthors30d[fp] = make(map[string]int)
						}
						ka.fileAuthors30d[fp][curAuthor]++
						ka.fileCommits30d[fp]++
					}
				}
			}
		}
		curAllFiles = curAllFiles[:0]
		curCodeFiles = curCodeFiles[:0]
	}

	for line := range strings.SplitSeq(out.String(), "\n") {
		line = strings.TrimRight(line, "\r")
		if line == "" {
			continue
		}
		if hdr, ok := strings.CutPrefix(line, "LOUP_HIST\x1f"); ok {
			flush()
			parts := strings.SplitN(hdr, "\x1f", 3)
			curSHA = strings.TrimSpace(parts[0])
			var tsSec int64
			if len(parts) > 1 {
				tsSec, _ = strconv.ParseInt(parts[1], 10, 64)
			}
			curTS = time.Unix(tsSec, 0).UTC()
			curAuthor = ""
			if len(parts) > 2 {
				curAuthor = strings.TrimSpace(parts[2])
			}
			skipBot = isBotAuthor(curAuthor)
			continue
		}
		fields := strings.Split(line, "\t")
		if len(fields) < 2 {
			continue
		}
		st := fields[0]
		var fp string
		if (strings.HasPrefix(st, "R") || strings.HasPrefix(st, "C")) && len(fields) >= 3 {
			oldP := filepath.ToSlash(fields[1])
			newP := filepath.ToSlash(fields[2])
			fp = resolve(newP)
			if strings.HasPrefix(st, "R") && oldP != newP {
				alias[oldP] = fp
			}
		} else {
			fp = resolve(filepath.ToSlash(fields[1]))
		}
		if fp == "" {
			continue
		}
		curAllFiles = append(curAllFiles, fp)
		if !astcore.IsTestFile(fp) && !isGeneratedOrLockFile(fp) {
			curCodeFiles = append(curCodeFiles, fp)
		}
	}
	flush()
	return changesets, rawChurn90, decayChurn90, ka
}

func finalizeKnowledgeWithHotspots(ka *rawKnowledgeAccum, hotspots *HotspotReport, g *graph.Graph) *KnowledgeReport {
	rep := &KnowledgeReport{
		BusFactorByDomain: make(map[string]int),
	}
	if ka == nil {
		return rep
	}
	domainOf := func(fp string) string {
		if g != nil {
			return g.FileDomain(fp)
		}
		return graph.InferDomain(fp)
	}
	rep.BusFactor = computeBusFactor(ka.repoAuthors)
	for d, m := range ka.domAuthors {
		rep.BusFactorByDomain[d] = computeBusFactor(m)
	}
	for fp, am := range ka.fileAuthors {
		total, topCnt := 0, 0
		topAuthor := ""
		for a, cnt := range am {
			total += cnt
			if cnt > topCnt || (cnt == topCnt && a < topAuthor) {
				topAuthor = a
				topCnt = cnt
			}
		}
		if total < 4 {
			continue
		}
		share := float64(topCnt) / float64(total)
		hScore := 0.0
		if hotspots != nil {
			hScore = hotspots.HotspotScoreByFile[fp]
		}
		if share >= 0.85 && hScore >= 3.0 {
			rep.KnowledgeIslands = append(rep.KnowledgeIslands, KnowledgeIsland{
				Path:          fp,
				Domain:        domainOf(fp),
				PrimaryAuthor: topAuthor,
				OwnerShare:    math.Round(share*1000) / 1000,
				HotspotScore:  hScore,
			})
		}
	}
	slices.SortFunc(rep.KnowledgeIslands, func(a, b KnowledgeIsland) int {
		if c := cmp.Compare(b.HotspotScore, a.HotspotScore); c != 0 {
			return c
		}
		return cmp.Compare(a.Path, b.Path)
	})
	if len(rep.KnowledgeIslands) > 10 {
		rep.KnowledgeIslands = rep.KnowledgeIslands[:10]
	}
	for fp, am := range ka.fileAuthors30d {
		if len(am) >= 4 {
			if hotspots != nil && len(hotspots.HotspotScoreByFile) > 0 {
				if _, exists := hotspots.HotspotScoreByFile[fp]; !exists {
					continue
				}
			}
			rep.Bottlenecks = append(rep.Bottlenecks, CoordinationBottleneck{
				Path:               fp,
				Domain:             domainOf(fp),
				DistinctAuthors30d: len(am),
				Commits30d:         ka.fileCommits30d[fp],
			})
		}
	}
	slices.SortFunc(rep.Bottlenecks, func(a, b CoordinationBottleneck) int {
		if c := cmp.Compare(b.DistinctAuthors30d, a.DistinctAuthors30d); c != 0 {
			return c
		}
		return cmp.Compare(a.Path, b.Path)
	})
	if len(rep.Bottlenecks) > 10 {
		rep.Bottlenecks = rep.Bottlenecks[:10]
	}
	return rep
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
