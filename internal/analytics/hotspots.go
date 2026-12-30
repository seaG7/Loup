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

// FileHotspot ranks a single source file by CodeScene-style HotspotScore = decay_churn_90d * (10 - CodeHealth).
type FileHotspot struct {
	Path          string   `json:"path"`
	Domain        string   `json:"domain"`
	LOC           int      `json:"loc"`
	CodeHealth    float64  `json:"code_health"` // 1.0 .. 10.0
	HealthTier    string   `json:"health_tier"` // green | yellow | red
	Churn90d      int      `json:"churn_90d"`
	DecayChurn90d float64  `json:"decay_churn_90d"`
	HotspotScore  float64  `json:"hotspot_score"`
	Findings      []string `json:"findings,omitempty"`
}

// DomainHealthSummary aggregates LOC-weighted Code Health per logical domain.
type DomainHealthSummary struct {
	Domain     string  `json:"domain"`
	Files      int     `json:"files"`
	TotalLOC   int     `json:"total_loc"`
	CodeHealth float64 `json:"code_health"`
	HealthTier string  `json:"health_tier"`
	TopHotspot string  `json:"top_hotspot,omitempty"`
}

// HotspotReport holds repository-wide Code Health (1.0-10.0) and ranked maintenance hotspots.
type HotspotReport struct {
	RepoCodeHealth     float64               `json:"repo_code_health"`
	RepoHealthTier     string                `json:"repo_health_tier"`
	Domains            []DomainHealthSummary `json:"domains,omitempty"`
	TopHotspots        []FileHotspot         `json:"top_hotspots,omitempty"`
	HotspotScoreByFile map[string]float64    `json:"hotspot_score_by_file,omitempty"`
	Churn90dByFile     map[string]int        `json:"churn_90d_by_file,omitempty"`
}

// ComputeHotspots combines Layer-2 `astcore.ComputeFileHealth` with rename-aware 90-day exponential-decay churn.
func ComputeHotspots(ctx context.Context, repoRoot string, files []*astcore.FileFacts) *HotspotReport {
	return ComputeHotspotsWithGraph(ctx, repoRoot, files, nil)
}

// ComputeHotspotsWithGraph uses `g.FileDomain` (preserving Unity `.asmdef` & monorepo domains) when `g != nil`.
func ComputeHotspotsWithGraph(ctx context.Context, repoRoot string, files []*astcore.FileFacts, g *graph.Graph) *HotspotReport {
	if len(files) == 0 {
		return &HotspotReport{
			RepoCodeHealth:     10.0,
			RepoHealthTier:     "green",
			HotspotScoreByFile: make(map[string]float64),
			Churn90dByFile:     make(map[string]int),
		}
	}
	rawChurn, decayChurn := computeDecayChurn90d(ctx, repoRoot, time.Now().UTC())
	return buildHotspotsFromChurn(files, g, rawChurn, decayChurn)
}

func buildHotspotsFromChurn(files []*astcore.FileFacts, g *graph.Graph, rawChurn map[string]int, decayChurn map[string]float64) *HotspotReport {
	rep := &HotspotReport{
		RepoCodeHealth:     10.0,
		RepoHealthTier:     "green",
		HotspotScoreByFile: make(map[string]float64),
		Churn90dByFile:     make(map[string]int),
	}
	if len(files) == 0 {
		return rep
	}

	domWeighted := make(map[string]float64)
	domWeight := make(map[string]float64)
	domFiles := make(map[string]int)
	domLOC := make(map[string]int)
	domTopHot := make(map[string]FileHotspot)

	totalWeighted := 0.0
	totalWeight := 0.0
	var allHot []FileHotspot

	for _, f := range files {
		if f == nil || astcore.IsTestFile(f.Path) {
			continue
		}
		np := filepath.ToSlash(f.Path)
		dom := g.FileDomain(np)
		fh := astcore.ComputeFileHealth(f)
		w := float64(max(1, f.LineCount))
		totalWeighted += fh.Score * w
		totalWeight += w
		domWeighted[dom] += fh.Score * w
		domWeight[dom] += w
		domFiles[dom]++
		domLOC[dom] += f.LineCount

		dc := decayChurn[np]
		rc := rawChurn[np]
		// Even Day-1 repos with 0 git churn get a small baseline weight from structural deficit so toxic files surface!
		effChurn := dc
		if effChurn < 0.25 {
			effChurn = 0.25
		}
		score := math.Round(effChurn*(10.0-fh.Score)*100) / 100
		rep.HotspotScoreByFile[np] = score
		if rc > 0 {
			rep.Churn90dByFile[np] = rc
		}

		hs := FileHotspot{
			Path:          np,
			Domain:        dom,
			LOC:           f.LineCount,
			CodeHealth:    fh.Score,
			HealthTier:    fh.Tier,
			Churn90d:      rc,
			DecayChurn90d: math.Round(dc*100) / 100,
			HotspotScore:  score,
			Findings:      fh.Findings,
		}
		if fh.Score < 8.5 || rc >= 3 {
			allHot = append(allHot, hs)
		}
		if cur, ok := domTopHot[dom]; !ok || hs.HotspotScore > cur.HotspotScore {
			domTopHot[dom] = hs
		}
	}

	if totalWeight > 0 {
		rep.RepoCodeHealth = math.Round((totalWeighted/totalWeight)*10) / 10
		rep.RepoHealthTier = healthTier(rep.RepoCodeHealth)
	}

	slices.SortFunc(allHot, func(a, b FileHotspot) int {
		if c := cmp.Compare(b.HotspotScore, a.HotspotScore); c != 0 {
			return c
		}
		if c := cmp.Compare(a.CodeHealth, b.CodeHealth); c != 0 {
			return c
		}
		return cmp.Compare(a.Path, b.Path)
	})
	if len(allHot) > 20 {
		allHot = allHot[:20]
	}
	rep.TopHotspots = allHot

	for d, w := range domWeight {
		ch := math.Round((domWeighted[d]/w)*10) / 10
		top := ""
		if h, ok := domTopHot[d]; ok && h.HotspotScore > 0 {
			top = h.Path
		}
		rep.Domains = append(rep.Domains, DomainHealthSummary{
			Domain:     d,
			Files:      domFiles[d],
			TotalLOC:   domLOC[d],
			CodeHealth: ch,
			HealthTier: healthTier(ch),
			TopHotspot: top,
		})
	}
	slices.SortFunc(rep.Domains, func(a, b DomainHealthSummary) int {
		if c := cmp.Compare(a.CodeHealth, b.CodeHealth); c != 0 {
			return c
		}
		return cmp.Compare(a.Domain, b.Domain)
	})
	return rep
}

func healthTier(score float64) string {
	switch {
	case score >= 8.0:
		return "green"
	case score >= 5.0:
		return "yellow"
	default:
		return "red"
	}
}

// computeDecayChurn90d runs a single rename-aware `git log` pass over 90 days and weights each commit
// by exp(-ageDays/30) so recent churn weighs more heavily than stale edits!
func computeDecayChurn90d(ctx context.Context, repoRoot string, now time.Time) (map[string]int, map[string]float64) {
	raw := make(map[string]int)
	decay := make(map[string]float64)
	if repoRoot == "" {
		return raw, decay
	}
	cmd := gitrepo.NewCommand(ctx, repoRoot,
		"--no-optional-locks",
		"-c", "core.quotepath=false",
		"log", "--since=90.days", "--first-parent", "-m", "-M40%", "-n500",
		"--name-status", "--format=LOUP_HS\x1f%at\x1f%an",
	)
	var out bytes.Buffer
	cmd.Stdout = &out
	if err := cmd.Run(); err != nil {
		return raw, decay
	}

	// Track newest canonical path across renames (walking newest -> oldest commit!).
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

	curWeight := 0.0
	skipCommit := false
	var curFiles []string
	flushCommit := func() {
		if !skipCommit && len(curFiles) > 0 && len(curFiles) <= DefaultMaxChangesetFiles {
			seen := make(map[string]bool, len(curFiles))
			for _, p := range curFiles {
				if p != "" && !seen[p] {
					seen[p] = true
					raw[p]++
					decay[p] += curWeight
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
		if hdr, ok := strings.CutPrefix(line, "LOUP_HS\x1f"); ok {
			flushCommit()
			parts := strings.SplitN(hdr, "\x1f", 2)
			tsSec, _ := strconv.ParseInt(parts[0], 10, 64)
			author := ""
			if len(parts) > 1 {
				author = parts[1]
			}
			skipCommit = isBotAuthor(author)
			ageDays := max(0.0, now.Sub(time.Unix(tsSec, 0)).Hours()/24.0)
			curWeight = math.Exp(-ageDays / 30.0)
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
		if (strings.HasPrefix(st, "R") || strings.HasPrefix(st, "C")) && len(fields) >= 3 {
			oldP := filepath.ToSlash(fields[1])
			newP := filepath.ToSlash(fields[2])
			canon := resolve(newP)
			if strings.HasPrefix(st, "R") && oldP != newP {
				alias[oldP] = canon
			}
			curFiles = append(curFiles, canon)
			continue
		}
		p := resolve(filepath.ToSlash(fields[1]))
		curFiles = append(curFiles, p)
	}
	flushCommit()
	return raw, decay
}
