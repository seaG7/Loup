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

// FunctionalClusters runs deterministic pure-Go 2-phase coarsened Leiden clustering
// (local modularity moves + connectivity-preserving refinement + graph aggregation)
// over the symbol-weighted undirected file graph, labeling each cluster by its dominant directory.
// Results are memoized per *Graph via sync.Once.
func (g *Graph) FunctionalClusters() []FunctionalCluster {
	if g == nil || len(g.byFile) == 0 {
		return nil
	}
	g.clustersOnce.Do(func() {
		g.cachedClusters = g.computeFunctionalClusters()
	})
	return g.cachedClusters
}

func (g *Graph) computeFunctionalClusters() []FunctionalCluster {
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
				w := 0.5
				// Downweight package/namespace-level import fan-out (Go, C#, Java, Kotlin, Scala) so symbol-call edges drive cohesive clusters!
				if isNamespaceDirImportFile(g.Nodes[u].File) {
					w = 0.08
				}
				addSym(i, j, w)
			}
		}
		for _, e := range g.OutEdges(u, model.EdgeTypeImports) {
			if j, ok := idxOf[e.To]; ok {
				addSym(i, j, 0.25)
			}
		}
	}

	deg := make([]float64, n)
	twoM := 0.0
	for i := range n {
		for _, w := range adj[i] {
			deg[i] += w
		}
		twoM += deg[i]
	}
	if twoM <= 1e-9 {
		// Disconnected repo: group cleanly by InferDomain
		return groupByDomainFallback(g, fileIDs)
	}

	// 2-phase coarsened Leiden (up to 3 aggregation levels):
	// Phase 1: local modularity moves -> Refinement: enforce intra-community connectivity -> Phase 2: coarsen super-nodes.
	curAdj := adj
	curDeg := deg
	nodeToCur := make([]int, n)
	for i := range n {
		nodeToCur[i] = i
	}
	prevQ := -1.0
	for level := range 3 {
		curN := len(curAdj)
		comm := leidenLocalMove(curAdj, curDeg, twoM)
		comm = leidenRefineConnected(curAdj, comm)
		newQ := leidenModularity(curAdj, curDeg, twoM, comm)
		if level > 0 && newQ <= prevQ+1e-6 {
			break
		}
		prevQ = newQ

		// Relabel communities compactly 0..k-1 deterministically
		relabel := make(map[int]int)
		nextID := 0
		for i := range curN {
			c := comm[i]
			id, ok := relabel[c]
			if !ok {
				id = nextID
				relabel[c] = id
				nextID++
			}
			comm[i] = id
		}
		for orig := range n {
			nodeToCur[orig] = comm[nodeToCur[orig]]
		}
		if nextID >= curN || nextID <= 1 {
			break
		}
		// Coarsen graph into super-nodes (preserving self-loop degree for exact modularity!)
		nextAdj := make([]map[int]float64, nextID)
		nextDeg := make([]float64, nextID)
		for i := range nextID {
			nextAdj[i] = make(map[int]float64)
		}
		for u := range curN {
			cu := comm[u]
			nextDeg[cu] += curDeg[u]
			for v, w := range curAdj[u] {
				cv := comm[v]
				if cu != cv {
					nextAdj[cu][cv] += w
				}
			}
		}
		curAdj = nextAdj
		curDeg = nextDeg
		// Stop once coarsened graph reaches clean executive-level cluster count (6-12 subsystems)
		if nextID <= 10 && level >= 1 {
			break
		}
	}

	byComm := make(map[int][]string)
	for i, id := range fileIDs {
		byComm[nodeToCur[i]] = append(byComm[nodeToCur[i]], g.Nodes[id].File)
	}

	clusters := make([]FunctionalCluster, 0, len(byComm))
	for _, files := range byComm {
		slices.Sort(files)
		lbl := dominantDirLabel(g, files)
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

func leidenLocalMove(adj []map[int]float64, deg []float64, twoM float64) []int {
	n := len(adj)
	comm := make([]int, n)
	commTot := make([]float64, n)
	for i := range n {
		comm[i] = i
		commTot[i] = deg[i]
	}
	for range 15 {
		moved := false
		for i := range n {
			if len(adj[i]) == 0 {
				continue
			}
			curC := comm[i]
			ki := deg[i]
			commTot[curC] -= ki

			nbrWeights := make(map[int]float64)
			var candComms []int
			for j, w := range adj[i] {
				if j == i {
					continue
				}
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
	return comm
}

// leidenRefineConnected enforces Leiden's connectivity guarantee: any community whose induced
// subgraph has multiple disconnected components is split into separate connected sub-communities.
func leidenRefineConnected(adj []map[int]float64, comm []int) []int {
	n := len(adj)
	refined := make([]int, n)
	for i := range refined {
		refined[i] = -1
	}
	nextID := 0
	var queue []int
	for i := range n {
		if refined[i] >= 0 {
			continue
		}
		origC := comm[i]
		cid := nextID
		nextID++
		refined[i] = cid
		queue = append(queue[:0], i)
		for len(queue) > 0 {
			u := queue[0]
			queue = queue[1:]
			for v := range adj[u] {
				if v != u && comm[v] == origC && refined[v] < 0 {
					refined[v] = cid
					queue = append(queue, v)
				}
			}
		}
	}
	return refined
}

func leidenModularity(adj []map[int]float64, deg []float64, twoM float64, comm []int) float64 {
	if twoM <= 1e-9 {
		return 0
	}
	commIn := make(map[int]float64)
	commTot := make(map[int]float64)
	for u := range adj {
		cu := comm[u]
		commTot[cu] += deg[u]
		for v, w := range adj[u] {
			if comm[v] == cu {
				commIn[cu] += w
			}
		}
	}
	// Self-loop weights embedded in coarsened deg[u] contribute to internal weight as well
	for u := range adj {
		ext := 0.0
		for _, w := range adj[u] {
			ext += w
		}
		if selfW := deg[u] - ext; selfW > 0 {
			commIn[comm[u]] += selfW
		}
	}
	q := 0.0
	for c, tot := range commTot {
		q += commIn[c]/twoM - (tot/twoM)*(tot/twoM)
	}
	return q
}

func groupByDomainFallback(g *Graph, fileIDs []uint32) []FunctionalCluster {
	byDom := make(map[string][]string)
	for _, id := range fileIDs {
		f := g.Nodes[id].File
		d := g.FileDomain(f)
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

func dominantDirLabel(g *Graph, files []string) string {
	counts := make(map[string]int)
	for _, f := range files {
		d := g.FileDomain(f)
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
