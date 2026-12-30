package layout

import (
	"cmp"
	"slices"
)

// assignTightSpanLayers computes a minimum-span feasible layering of a DAG via
// pivot-capped Gansner Network Simplex (1993):
//  1. Initial feasible longest-path ranking (rank[v] - rank[u] >= 1).
//  2. Construct a tight spanning forest per weakly connected component.
//  3. Pivot tree edges with negative cut values (capped at max(64, 4*len(nodes))) with
//     strictly deterministic tie-breaking, minimizing total weighted span sum(w * (rank[v]-rank[u])).
//  4. Post-condition invariant pass guaranteeing rank[v] - rank[u] >= 1 for every DAG edge.
func assignTightSpanLayers(nodes []string, dagEdges []InputEdge) [][]string {
	if len(nodes) == 0 {
		return nil
	}
	sorted := slices.Clone(nodes)
	slices.Sort(sorted)
	n := len(sorted)
	idxOf := make(map[string]int, n)
	for i, id := range sorted {
		idxOf[id] = i
	}

	type nsEdge struct {
		u, v int
		w    int
	}
	var edges []nsEdge
	outAdj := make([][]int, n)
	inDeg := make([]int, n)
	for _, e := range dagEdges {
		u, okU := idxOf[e.From]
		v, okV := idxOf[e.To]
		if !okU || !okV || u == v {
			continue
		}
		ei := len(edges)
		edges = append(edges, nsEdge{u: u, v: v, w: max(1, e.Weight)})
		outAdj[u] = append(outAdj[u], ei)
		inDeg[v]++
	}
	slices.SortFunc(edges, func(a, b nsEdge) int {
		if c := cmp.Compare(a.u, b.u); c != 0 {
			return c
		}
		return cmp.Compare(a.v, b.v)
	})
	// Rebuild outAdj & inDeg after deterministic edge sort
	for i := range n {
		outAdj[i] = nil
		inDeg[i] = 0
	}
	undir := make([][]int, n)
	for ei, e := range edges {
		outAdj[e.u] = append(outAdj[e.u], ei)
		inDeg[e.v]++
		undir[e.u] = append(undir[e.u], ei)
		undir[e.v] = append(undir[e.v], ei)
	}

	// 1. Initial feasible longest-path ranking (Kahn topological sweep)
	rank := make([]int, n)
	remIn := slices.Clone(inDeg)
	var topo []int
	var q []int
	for i := range n {
		if remIn[i] == 0 {
			q = append(q, i)
		}
	}
	for len(q) > 0 {
		u := q[0]
		q = q[1:]
		topo = append(topo, u)
		for _, ei := range outAdj[u] {
			v := edges[ei].v
			if rank[u]+1 > rank[v] {
				rank[v] = rank[u] + 1
			}
			remIn[v]--
			if remIn[v] == 0 {
				q = append(q, v)
			}
		}
	}

	// 2. Build tight spanning forest across weakly connected components & run Network Simplex pivots
	if len(edges) > 0 {
		inTree := make([]bool, len(edges))
		visitedComp := make([]bool, n)
		var comps [][]int
		for i := range n {
			if visitedComp[i] {
				continue
			}
			visitedComp[i] = true
			comp := []int{i}
			for head := 0; head < len(comp); head++ {
				u := comp[head]
				for _, ei := range undir[u] {
					e := edges[ei]
					nb := e.v
					if nb == u {
						nb = e.u
					}
					if !visitedComp[nb] {
						visitedComp[nb] = true
						comp = append(comp, nb)
					}
				}
			}
			slices.Sort(comp)
			comps = append(comps, comp)
		}

		// Grow tight spanning tree per component
		for _, comp := range comps {
			if len(comp) <= 1 {
				continue
			}
			inCompTree := make([]bool, n)
			inCompTree[comp[0]] = true
			treeCount := 1
			for treeCount < len(comp) {
				// First exhaust all already-tight incident edges via BFS
				addedTight := true
				for addedTight {
					addedTight = false
					for _, u := range comp {
						if !inCompTree[u] {
							continue
						}
						for _, ei := range undir[u] {
							e := edges[ei]
							v := e.v
							if v == u {
								v = e.u
							}
							if !inCompTree[v] && rank[e.v]-rank[e.u] == 1 {
								inCompTree[v] = true
								inTree[ei] = true
								treeCount++
								addedTight = true
							}
						}
					}
				}
				if treeCount >= len(comp) {
					break
				}
				// Find incident non-tree edge with minimum slack and shift tree nodes to make it tight
				bestEI := -1
				bestSlack := int(1e9)
				bestDelta := 0
				for _, u := range comp {
					if !inCompTree[u] {
						continue
					}
					for _, ei := range undir[u] {
						e := edges[ei]
						v := e.v
						if v == u {
							v = e.u
						}
						if inCompTree[v] {
							continue
						}
						slack := (rank[e.v] - rank[e.u]) - 1
						if slack < bestSlack {
							bestSlack = slack
							bestEI = ei
							// If u == e.u (tree -> outside), shifting tree +slack makes rank[e.v]-(rank[e.u]+slack)=1.
							// If u == e.v (outside -> tree), shifting tree -slack makes (rank[e.v]-slack)-rank[e.u]=1.
							if u == e.u {
								bestDelta = slack
							} else {
								bestDelta = -slack
							}
						}
					}
				}
				if bestEI < 0 {
					break
				}
				if bestDelta != 0 {
					for _, u := range comp {
						if inCompTree[u] {
							rank[u] += bestDelta
						}
					}
				}
				e := edges[bestEI]
				inTree[bestEI] = true
				if !inCompTree[e.u] {
					inCompTree[e.u] = true
					treeCount++
				}
				if !inCompTree[e.v] {
					inCompTree[e.v] = true
					treeCount++
				}
			}
		}

		// 3. Pivot-capped Network Simplex iterations using Gansner low/lim post-order DFS
		//    and subtree-balance cut values (O(N + E) per pivot instead of O(N * E) per-edge BFS!).
		maxPivots := max(64, 4*n)
		treeAdj := make([][]int, n)
		// Net weighted balance per vertex: inWeight(v) - outWeight(v).
		// By telescoping cancellation on internal edges, for any vertex subset S:
		//   sum_{v in S} balance[v] == W(V\S -> S) - W(S -> V\S).
		nodeBalance := make([]int, n)
		for _, e := range edges {
			nodeBalance[e.u] -= e.w
			nodeBalance[e.v] += e.w
		}
		low := make([]int, n)
		lim := make([]int, n)
		parent := make([]int, n)
		parentEdge := make([]int, n)
		subBal := make([]int, n)
		compID := make([]int, n)
		postOrder := make([]int, 0, n)
		visited := make([]bool, n)

		for range maxPivots {
			for i := range n {
				treeAdj[i] = treeAdj[i][:0]
				parent[i] = -1
				parentEdge[i] = -1
				visited[i] = false
			}
			for ei, ok := range inTree {
				if ok {
					e := edges[ei]
					treeAdj[e.u] = append(treeAdj[e.u], ei)
					treeAdj[e.v] = append(treeAdj[e.v], ei)
				}
			}
			// Post-order DFS across spanning forest assigning Gansner [low[u], lim[u]] intervals & component IDs.
			postOrder = postOrder[:0]
			counter := 0
			curComp := 0
			var dfs func(u int)
			dfs = func(u int) {
				visited[u] = true
				compID[u] = curComp
				low[u] = counter + 1
				bal := nodeBalance[u]
				for _, tei := range treeAdj[u] {
					te := edges[tei]
					nb := te.v
					if nb == u {
						nb = te.u
					}
					if !visited[nb] {
						parent[nb] = u
						parentEdge[nb] = tei
						dfs(nb)
						bal += subBal[nb]
					}
				}
				counter++
				lim[u] = counter
				subBal[u] = bal
				postOrder = append(postOrder, u)
			}
			for i := range n {
				if !visited[i] {
					curComp++
					dfs(i)
				}
			}

			// Select deterministic lowest-edge-index tree edge with negative cut value.
			leaveEI := -1
			leaveChild := -1
			headIsSubtree := false
			for _, u := range postOrder {
				ei := parentEdge[u]
				if ei < 0 {
					continue
				}
				e := edges[ei]
				var cutVal int
				var childIsHead bool
				if u == e.v {
					// subtree(u) == headSide => cutVal = W(tail->head) - W(head->tail) = subBal[u]
					cutVal = subBal[u]
					childIsHead = true
				} else {
					// subtree(u) == tailSide => cutVal = W(tail->head) - W(head->tail) = -subBal[u]
					cutVal = -subBal[u]
					childIsHead = false
				}
				if cutVal < 0 && (leaveEI < 0 || ei < leaveEI) {
					leaveEI = ei
					leaveChild = u
					headIsSubtree = childIsHead
				}
			}
			if leaveEI < 0 {
				break // Optimal spanning tree!
			}
			lo, hi := low[leaveChild], lim[leaveChild]
			leaveComp := compID[leaveChild]
			inHead := func(x int) bool {
				if compID[x] != leaveComp {
					return false
				}
				inSub := lim[x] >= lo && lim[x] <= hi
				if headIsSubtree {
					return inSub
				}
				return !inSub
			}
			// Find entering non-tree edge going headSide -> tailSide (strictly inside leaveComp!) with minimum slack.
			enterEI := -1
			minSlack := int(1e9)
			for ei, e := range edges {
				if inTree[ei] || compID[e.u] != leaveComp || compID[e.v] != leaveComp {
					continue
				}
				if inHead(e.u) && !inHead(e.v) {
					slack := (rank[e.v] - rank[e.u]) - 1
					if slack < minSlack {
						minSlack = slack
						enterEI = ei
					}
				}
			}
			if enterEI < 0 {
				break
			}
			inTree[leaveEI] = false
			inTree[enterEI] = true
			if minSlack > 0 {
				for u := range n {
					if inHead(u) {
						rank[u] += minSlack
					}
				}
			}
		}
	}

	// 4. Explicit post-condition invariant pass: guarantee rank[v] - rank[u] >= 1 for every DAG edge!
	for _, u := range topo {
		for _, ei := range outAdj[u] {
			v := edges[ei].v
			if rank[v] < rank[u]+1 {
				rank[v] = rank[u] + 1
			}
		}
	}

	// 5. Re-normalize minimum rank to 0 and pack compactly into layers
	minRank := rank[0]
	for _, r := range rank[1:] {
		if r < minRank {
			minRank = r
		}
	}
	maxRank := 0
	for i := range rank {
		rank[i] -= minRank
		if rank[i] > maxRank {
			maxRank = rank[i]
		}
	}
	layers := make([][]string, maxRank+1)
	for i, id := range sorted {
		layers[rank[i]] = append(layers[rank[i]], id)
	}
	return layers
}
