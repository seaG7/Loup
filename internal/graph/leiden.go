package graph

import (
	"cmp"
	"path"
	"slices"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/model"
)

// FunctionalCluster represents one modularity-discovered functional subsystem (pure-Go Louvain/Leiden).
type FunctionalCluster struct {
	ID    string   `json:"id"`
	Label string   `json:"label"`
	Files []string `json:"files"`
}

// FunctionalClusters runs deterministic pure-Go Louvain modularity clustering over the symbol-weighted
// undirected file graph (falling back to EdgeImports), labeling each cluster by its dominant directory.
func (g *Graph) FunctionalClusters() []FunctionalCluster {
	if g == nil || len(g.byFile) == 0 {
		return nil
	}
	var fileIDs []uint32
	for p, id := range g.byFile {
		if !astcore.IsTestFile(p) {
			fileIDs = append(fileIDs, id)
		}
	}
	if len(fileIDs) == 0 {
		return nil
	}
	slices.Sort(fileIDs)

	// Build symmetric weighted adjacency (symbol-ref weights boosted 2x over plain import edges)
	n := len(fileIDs)
	idxOf := make(map[uint32]int, n)
	for i, id := range fileIDs {
		idxOf[id] = i
	}
	adj := make([]map[int]float64, n)
	for i := range n {
		adj[i] = make(map[int]float64)
	}
	addSym := func(i, j int, w float64) {
		if i == j || w <= 0 {
			return
		}
		adj[i][j] += w
		adj[j][i] += w
	}
	for i, u := range fileIDs {
		for v, w := range g.symFileOut[u] {
			if j, ok := idxOf[v]; ok {
				addSym(i, j, w*2.0)
			}
		}
		for _, e := range g.OutEdges(u, model.EdgeImports) {
			if j, ok := idxOf[e.To]; ok {
				addSym(i, j, 0.5)
			}
		}
	}

	deg := make([]float64, n)
	totalWeight := 0.0
	for i := range n {
		for _, w := range adj[i] {
			deg[i] += w
		}
		totalWeight += deg[i]
	}
	twoM := totalWeight
	if twoM <= 1e-9 {
		// Disconnected repo: group cleanly by InferDomain
		return groupByDomainFallback(g, fileIDs)
	}

	comm := make([]int, n)
	commTot := make([]float64, n)
	for i := range n {
		comm[i] = i
		commTot[i] = deg[i]
	}

	// Deterministic Louvain phase-1 iterations (bounded <= 15 sweeps, resolution gamma = 1.0)
	for range 15 {
		moved := false
		for i := range n {
			if len(adj[i]) == 0 {
				continue
			}
			curC := comm[i]
			ki := deg[i]
			commTot[curC] -= ki

			// Sum edge weights from node i to each neighbor community
			nbrWeights := make(map[int]float64)
			var candComms []int
			for j, w := range adj[i] {
				cj := comm[j]
				if _, seen := nbrWeights[cj]; !seen {
					candComms = append(candComms, cj)
				}
				nbrWeights[cj] += w
			}
			slices.Sort(candComms)

			bestC := curC
			bestGain := 0.0
			curIn := nbrWeights[curC]
			baseScore := curIn - (commTot[curC]*ki)/twoM

			for _, c := range candComms {
				gain := (nbrWeights[c] - (commTot[c]*ki)/twoM) - baseScore
				if gain > bestGain+1e-9 {
					bestGain = gain
					bestC = c
				}
			}
			comm[i] = bestC
			commTot[bestC] += ki
			if bestC != curC {
				moved = true
			}
		}
		if !moved {
			break
		}
	}

	byComm := make(map[int][]string)
	for i, id := range fileIDs {
		byComm[comm[i]] = append(byComm[comm[i]], g.Nodes[id].File)
	}

	clusters := make([]FunctionalCluster, 0, len(byComm))
	for _, files := range byComm {
		slices.Sort(files)
		lbl := dominantDirLabel(files)
		clusters = append(clusters, FunctionalCluster{
			ID:    lbl + ":" + files[0],
			Label: lbl,
			Files: files,
		})
	}
	slices.SortFunc(clusters, func(a, b FunctionalCluster) int {
		if c := cmp.Compare(len(b.Files), len(a.Files)); c != 0 {
			return c
		}
		if c := cmp.Compare(a.Label, b.Label); c != 0 {
			return c
		}
		return cmp.Compare(a.ID, b.ID)
	})
	return clusters
}

func groupByDomainFallback(g *Graph, fileIDs []uint32) []FunctionalCluster {
	byDom := make(map[string][]string)
	for _, id := range fileIDs {
		f := g.Nodes[id].File
		d := InferDomain(f)
		byDom[d] = append(byDom[d], f)
	}
	out := make([]FunctionalCluster, 0, len(byDom))
	for d, files := range byDom {
		slices.Sort(files)
		out = append(out, FunctionalCluster{ID: d, Label: d, Files: files})
	}
	slices.SortFunc(out, func(a, b FunctionalCluster) int {
		return cmp.Compare(a.Label, b.Label)
	})
	return out
}

func dominantDirLabel(files []string) string {
	counts := make(map[string]int)
	for _, f := range files {
		d := InferDomain(f)
		if d == "" || d == "." {
			d = path.Dir(f)
		}
		counts[d]++
	}
	best := "root"
	bestN := -1
	for d, n := range counts {
		if n > bestN || (n == bestN && d < best) {
			best = d
			bestN = n
		}
	}
	return best
}
