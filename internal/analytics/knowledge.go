package analytics

import (
	"bytes"
	"cmp"
	"context"
	"math"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/gitrepo"
	"github.com/seaG7/Loup/internal/graph"
)

// KnowledgeIsland flags an active hotspot where one author owns >= 85% of recent commits.
type KnowledgeIsland struct {
	Path          string  `json:"path"`
	Domain        string  `json:"domain"`
	PrimaryAuthor string  `json:"primary_author"`
	OwnerShare    float64 `json:"owner_share"`
	HotspotScore  float64 `json:"hotspot_score"`
}

// CoordinationBottleneck flags a file edited by >= 4 distinct authors in the last 30 days.
type CoordinationBottleneck struct {
	Path               string `json:"path"`
	Domain             string `json:"domain"`
	DistinctAuthors30d int    `json:"distinct_authors_30d"`
	Commits30d         int    `json:"commits_30d"`
}

// KnowledgeReport summarizes `.mailmap`-aware knowledge distribution, Bus Factor, islands, and bottlenecks.
type KnowledgeReport struct {
	BusFactor         int                      `json:"bus_factor"`
	BusFactorByDomain map[string]int           `json:"bus_factor_by_domain,omitempty"`
	KnowledgeIslands  []KnowledgeIsland        `json:"knowledge_islands,omitempty"`
	Bottlenecks       []CoordinationBottleneck `json:"bottlenecks,omitempty"`
}

// ComputeKnowledgeDistribution runs a single `.mailmap`-aware, rename-aware `git log` pass over 180 days.
func ComputeKnowledgeDistribution(ctx context.Context, repoRoot string, hotspots *HotspotReport) *KnowledgeReport {
	return ComputeKnowledgeDistributionWithGraph(ctx, repoRoot, hotspots, nil)
}

// ComputeKnowledgeDistributionWithGraph uses `g.FileDomain` (preserving Unity `.asmdef` & monorepo domains) when `g != nil`.
func ComputeKnowledgeDistributionWithGraph(ctx context.Context, repoRoot string, hotspots *HotspotReport, g *graph.Graph) *KnowledgeReport {
	domainOf := func(fp string) string {
		if g != nil {
			return g.FileDomain(fp)
		}
		return graph.InferDomain(fp)
	}
	rep := &KnowledgeReport{
		BusFactorByDomain: make(map[string]int),
	}
	if repoRoot == "" {
		return rep
	}
	cmd := gitrepo.NewCommand(ctx, repoRoot,
		"--no-optional-locks",
		"-c", "core.quotepath=false",
		"log", "--use-mailmap", "--since=180.days", "--first-parent", "-m", "-M40%", "-n800",
		"--name-status", "--format=LOUP_KN\x1f%at\x1f%aN",
	)
	var out bytes.Buffer
	cmd.Stdout = &out
	if err := cmd.Run(); err != nil {
		return rep
	}

	now := time.Now().UTC()
	cutoff30d := now.Add(-30 * 24 * time.Hour)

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

	repoAuthors := make(map[string]int)
	domAuthors := make(map[string]map[string]int)
	fileAuthors := make(map[string]map[string]int)
	fileAuthors30d := make(map[string]map[string]int)
	fileCommits30d := make(map[string]int)

	var curAuthor string
	var curTS time.Time
	skipCommit := false
	var curFiles []string

	flushCommit := func() {
		// Skip bulk formatter/migration commits (>80 files) and count repoAuthors / domAuthors ONCE per commit!
		if !skipCommit && curAuthor != "" && len(curFiles) > 0 && len(curFiles) <= DefaultMaxChangesetFiles {
			repoAuthors[curAuthor]++
			seenDom := make(map[string]bool)
			seenFile := make(map[string]bool, len(curFiles))
			for _, fp := range curFiles {
				if fp == "" || seenFile[fp] {
					continue
				}
				seenFile[fp] = true
				dom := domainOf(fp)
				if !seenDom[dom] {
					seenDom[dom] = true
					if domAuthors[dom] == nil {
						domAuthors[dom] = make(map[string]int)
					}
					domAuthors[dom][curAuthor]++
				}
				if fileAuthors[fp] == nil {
					fileAuthors[fp] = make(map[string]int)
				}
				fileAuthors[fp][curAuthor]++
				if !curTS.Before(cutoff30d) {
					if fileAuthors30d[fp] == nil {
						fileAuthors30d[fp] = make(map[string]int)
					}
					fileAuthors30d[fp][curAuthor]++
					fileCommits30d[fp]++
				}
			}
		}
		curFiles = curFiles[:0]
	}

	for line := range strings.SplitSeq(out.String(), "\n") {
		line = strings.TrimRight(line, "\r")
		if line == "" {
			continue
		}
		if hdr, ok := strings.CutPrefix(line, "LOUP_KN\x1f"); ok {
			flushCommit()
			parts := strings.SplitN(hdr, "\x1f", 2)
			tsSec, _ := strconv.ParseInt(parts[0], 10, 64)
			curTS = time.Unix(tsSec, 0).UTC()
			curAuthor = ""
			if len(parts) > 1 {
				curAuthor = strings.TrimSpace(parts[1])
			}
			skipCommit = curAuthor == "" || isBotAuthor(curAuthor)
			continue
		}
		if skipCommit {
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
		if fp == "" || astcore.IsTestFile(fp) || isGeneratedOrLockFile(fp) {
			continue
		}
		curFiles = append(curFiles, fp)
	}
	flushCommit()

	rep.BusFactor = computeBusFactor(repoAuthors)
	for d, m := range domAuthors {
		rep.BusFactorByDomain[d] = computeBusFactor(m)
	}

	// Knowledge Islands: owner share >= 85% on active hotspots (>= 4 commits, HotspotScore >= 3.0)
	for fp, am := range fileAuthors {
		total := 0
		topAuthor := ""
		topCnt := 0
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

	// Coordination Bottlenecks: >= 4 distinct authors touching an existing non-generated file within 30 days
	for fp, am := range fileAuthors30d {
		if len(am) >= 4 {
			if hotspots != nil && len(hotspots.HotspotScoreByFile) > 0 {
				if _, exists := hotspots.HotspotScoreByFile[fp]; !exists {
					continue // Skip deleted or non-code files!
				}
			}
			rep.Bottlenecks = append(rep.Bottlenecks, CoordinationBottleneck{
				Path:               fp,
				Domain:             domainOf(fp),
				DistinctAuthors30d: len(am),
				Commits30d:         fileCommits30d[fp],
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

// computeBusFactor returns the smallest number of top contributors accounting for >= 50% of edits.
func computeBusFactor(authorCounts map[string]int) int {
	if len(authorCounts) == 0 {
		return 0
	}
	counts := make([]int, 0, len(authorCounts))
	total := 0
	for _, c := range authorCounts {
		counts = append(counts, c)
		total += c
	}
	if total == 0 {
		return 0
	}
	slices.SortFunc(counts, func(a, b int) int { return cmp.Compare(b, a) })
	acc := 0
	for i, c := range counts {
		acc += c
		if acc*2 >= total {
			return i + 1
		}
	}
	return len(counts)
}

func isGeneratedOrLockFile(p string) bool {
	low := strings.ToLower(filepath.Base(p))
	switch low {
	case "go.sum", "package-lock.json", "pnpm-lock.yaml", "yarn.lock", "bun.lock", "bun.lockb",
		"uv.lock", "poetry.lock", "cargo.lock", "gemfile.lock", "composer.lock", "packages.lock.json", "gradle.lockfile":
		return true
	}
	return strings.HasSuffix(low, ".pb.go") || strings.HasSuffix(low, ".gen.go") || strings.HasSuffix(low, ".min.js") || strings.HasSuffix(low, ".min.css")
}
