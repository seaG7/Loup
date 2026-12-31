package mapgen

import (
	"cmp"
	"path/filepath"
	"slices"
	"strings"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/graph"
	"github.com/seaG7/Loup/internal/layout"
	"github.com/seaG7/Loup/internal/model"
)

// CutEdgeInsight identifies the lowest-weight cross-domain edge inside a dependency cycle
// so engineers immediately see the cheapest edge to invert to break the cycle.
type CutEdgeInsight struct {
	Cycle  []string `json:"cycle"`
	From   string   `json:"from"`
	To     string   `json:"to"`
	Weight int      `json:"weight"`
}

func buildMapInsights(g *graph.Graph, files []*astcore.FileFacts, res layout.Result, churnByFile map[string]int) (cuts []CutEdgeInsight, untestedHotspots []string, orphans []string) {
	if g == nil {
		return nil, nil, nil
	}

	// 1. Cheapest Cut Edge per cycle (lowest edge weight connecting two domains inside each cycle)
	edgeWeights := make(map[[2]string]int, len(res.AllEdges))
	for _, e := range res.AllEdges {
		edgeWeights[[2]string{e.From, e.To}] = max(1, e.Weight)
	}
	for _, cyc := range res.Cycles {
		if len(cyc) < 2 {
			continue
		}
		cycSet := make(map[string]bool, len(cyc))
		for _, d := range cyc {
			cycSet[d] = true
		}
		var best *CutEdgeInsight
		for pair, w := range edgeWeights {
			if !cycSet[pair[0]] || !cycSet[pair[1]] || pair[0] == pair[1] {
				continue
			}
			if best == nil || w < best.Weight ||
				(w == best.Weight && (pair[0] < best.From || (pair[0] == best.From && pair[1] < best.To))) {
				cp := slices.Clone(cyc)
				best = &CutEdgeInsight{Cycle: cp, From: pair[0], To: pair[1], Weight: w}
			}
		}
		if best != nil {
			cuts = append(cuts, *best)
		}
	}

	// 2. Untested Hotspots & Orphan Files
	workingPaths := make([]string, 0, len(files))
	for _, f := range files {
		if f != nil {
			workingPaths = append(workingPaths, f.Path)
		}
	}
	type hotCand struct {
		path  string
		score int
	}
	var hotCands []hotCand
	for _, f := range files {
		if f == nil || astcore.IsTestFile(f.Path) || astcore.IsTestHelperFile(f.Path) {
			continue
		}
		norm := filepath.ToSlash(f.Path)
		fid, ok := g.FileNodeID(norm)
		if !ok {
			continue
		}
		inDeg := len(g.InEdges(fid, model.EdgeImports))
		outDeg := len(g.OutEdges(fid, model.EdgeImports))
		if inDeg == 0 && outDeg == 0 && !isLikelyEntrypointFile(norm) && f.LineCount >= 20 {
			orphans = append(orphans, norm)
		}
		maxC := astcore.ComputeFileHealth(f).MaxComplexity
		churn := churnByFile[norm]
		if maxC >= 12 || churn >= 5 || f.LineCount >= 400 {
			if paired := graph.FindPairedTests(g, files, workingPaths, []string{norm}); len(paired) == 0 {
				hotCands = append(hotCands, hotCand{path: norm, score: churn*10 + maxC*3 + f.LineCount/50})
			}
		}
	}
	slices.SortFunc(hotCands, func(a, b hotCand) int {
		if c := cmp.Compare(b.score, a.score); c != 0 {
			return c
		}
		return cmp.Compare(a.path, b.path)
	})
	for _, hc := range hotCands[:min(len(hotCands), 15)] {
		untestedHotspots = append(untestedHotspots, hc.path)
	}
	slices.Sort(orphans)
	if len(orphans) > 25 {
		orphans = orphans[:25]
	}
	return cuts, untestedHotspots, orphans
}

func isLikelyEntrypointFile(norm string) bool {
	low := strings.ToLower(norm)
	base := filepath.Base(low)
	switch base {
	case "main.go", "main.py", "main.ts", "main.tsx", "index.ts", "index.tsx", "index.js", "app.ts", "app.tsx", "app.py", "server.ts", "server.js", "manage.py", "cli.py", "__init__.py", "__main__.py":
		return true
	}
	return strings.HasPrefix(low, "cmd/") || strings.HasPrefix(low, "scripts/") || strings.HasPrefix(low, "bin/") || strings.Contains(low, "/migrations/")
}
