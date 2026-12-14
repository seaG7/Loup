package layout

import (
	"slices"
)

// assignTightSpanLayers computes a minimum-span feasible layering of a DAG:
// 1. Starts from canonical longest-path layering (rank[u] < rank[v] for every edge u -> v).
// 2. Iteratively pulls nodes with out-weight > in-weight downward toward min(rank[child]-1)
//    and pulls isolated/loose sinks upward toward max(rank[parent]+1) while strictly maintaining
//    rank[v] - rank[u] >= 1, minimizing total weighted edge span `sum(w * (rank[v]-rank[u]))`!
func assignTightSpanLayers(nodes []string, dagEdges []InputEdge) [][]string {
	if len(nodes) == 0 {
		return nil
	}
	sorted := slices.Clone(nodes)
	slices.Sort(sorted)

	outAdj := make(map[string][]InputEdge, len(sorted))
	inAdj := make(map[string][]InputEdge, len(sorted))
	inDeg := make(map[string]int, len(sorted))
	for _, e := range dagEdges {
		w := max(1, e.Weight)
		ee := InputEdge{From: e.From, To: e.To, Weight: w}
		outAdj[e.From] = append(outAdj[e.From], ee)
		inAdj[e.To] = append(inAdj[e.To], ee)
		inDeg[e.To]++
	}

	// 1. Initial feasible longest-path ranking (Kahn topological sweep)
	rank := make(map[string]int, len(sorted))
	var q []string
	for _, n := range sorted {
		if inDeg[n] == 0 {
			q = append(q, n)
		}
	}
	for len(q) > 0 {
		u := q[0]
		q = q[1:]
		for _, e := range outAdj[u] {
			if rank[u]+1 > rank[e.To] {
				rank[e.To] = rank[u] + 1
			}
			inDeg[e.To]--
			if inDeg[e.To] == 0 {
				q = append(q, e.To)
			}
		}
	}

	// 2. Network-Simplex-style feasible span tightening (up to 8 passes, strictly deterministic order)
	for range 8 {
		changed := false
		for _, u := range sorted {
			outs := outAdj[u]
			ins := inAdj[u]
			if len(outs) == 0 {
				continue
			}
			minChild := int(1e9)
			outW := 0
			for _, e := range outs {
				if rank[e.To] < minChild {
					minChild = rank[e.To]
				}
				outW += e.Weight
			}
			maxParent := -1
			inW := 0
			for _, e := range ins {
				if rank[e.From] > maxParent {
					maxParent = rank[e.From]
				}
				inW += e.Weight
			}
			// Pull down closer to children when out-weight exceeds in-weight (or node is a source!)
			if target := minChild - 1; target > rank[u] && (len(ins) == 0 || outW > inW) {
				rank[u] = target
				changed = true
			} else if len(ins) > 0 && inW > outW {
				if target := maxParent + 1; target < rank[u] {
					rank[u] = target
					changed = true
				}
			}
		}
		if !changed {
			break
		}
	}

	// 3. Re-normalize minimum rank to 0 and pack compactly into layers
	minRank := int(1e9)
	maxRank := 0
	for _, n := range sorted {
		if rank[n] < minRank {
			minRank = rank[n]
		}
	}
	if minRank == int(1e9) {
		minRank = 0
	}
	for _, n := range sorted {
		rank[n] -= minRank
		if rank[n] > maxRank {
			maxRank = rank[n]
		}
	}
	layers := make([][]string, maxRank+1)
	for _, n := range sorted {
		layers[rank[n]] = append(layers[rank[n]], n)
	}
	return layers
}
