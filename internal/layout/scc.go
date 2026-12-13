package layout

import (
	"cmp"
	"slices"
)

// TarjanSCC finds all strongly connected components of size >= 2 in deterministic sorted order.
func TarjanSCC(nodes []string, edges []InputEdge) [][]string {
	sortedNodes := slices.Clone(nodes)
	slices.Sort(sortedNodes)

	adj := make(map[string][]string, len(sortedNodes))
	for _, e := range edges {
		if e.From != e.To {
			adj[e.From] = append(adj[e.From], e.To)
		}
	}
	for k := range adj {
		slices.Sort(adj[k])
		adj[k] = slices.Compact(adj[k])
	}

	index := 0
	indices := make(map[string]int, len(sortedNodes))
	lowlink := make(map[string]int, len(sortedNodes))
	onStack := make(map[string]bool, len(sortedNodes))
	var stack []string
	var sccs [][]string

	var strongConnect func(v string)
	strongConnect = func(v string) {
		index++
		indices[v] = index
		lowlink[v] = index
		stack = append(stack, v)
		onStack[v] = true

		for _, w := range adj[v] {
			if indices[w] == 0 {
				strongConnect(w)
				if lowlink[w] < lowlink[v] {
					lowlink[v] = lowlink[w]
				}
			} else if onStack[w] {
				if indices[w] < lowlink[v] {
					lowlink[v] = indices[w]
				}
			}
		}

		if lowlink[v] == indices[v] {
			var comp []string
			for {
				w := stack[len(stack)-1]
				stack = stack[:len(stack)-1]
				onStack[w] = false
				comp = append(comp, w)
				if w == v {
					break
				}
			}
			if len(comp) >= 2 {
				slices.Sort(comp)
				sccs = append(sccs, comp)
			}
		}
	}

	for _, n := range sortedNodes {
		if indices[n] == 0 {
			strongConnect(n)
		}
	}
	slices.SortFunc(sccs, func(a, b []string) int {
		return cmp.Compare(a[0], b[0])
	})
	return sccs
}

// breakCyclesDeterministic guarantees a strictly acyclic DAG in <= |E| steps (ZERO ping-pong!):
// 1. Iteratively REMOVES the lowest-weight (tie-break: lexicographically greatest) edge inside active SCCs into `removed`.
// 2. Computes deterministic Kahn topological order `topo` on the remaining acyclic graph.
// 3. Re-inserts every removed edge that goes forward (`topo[u] < topo[v]`), and reverses backward edges (`topo[v] < topo[u]`)
//    marking them in `reversedSet` — provably acyclic!
func breakCyclesDeterministic(nodes []string, edges []InputEdge, sccIndex map[string]int) ([]InputEdge, map[[2]string]bool, map[[2]string]bool) {
	cycleEdgeSet := make(map[[2]string]bool)
	reversedSet := make(map[[2]string]bool)
	for _, e := range edges {
		if idx := sccIndex[e.From]; idx > 0 && idx == sccIndex[e.To] {
			cycleEdgeSet[[2]string{e.From, e.To}] = true
		}
	}
	if len(cycleEdgeSet) == 0 {
		return slices.Clone(edges), reversedSet, cycleEdgeSet
	}

	cur := slices.Clone(edges)
	var removed []InputEdge

	for len(cur) > 0 {
		activeSCCs := TarjanSCC(nodes, cur)
		if len(activeSCCs) == 0 {
			break
		}
		inActive := make(map[string]int)
		for i, comp := range activeSCCs {
			for _, id := range comp {
				inActive[id] = i + 1
			}
		}
		pickIdx := -1
		for i, e := range cur {
			idx := inActive[e.From]
			if idx == 0 || idx != inActive[e.To] {
				continue
			}
			if pickIdx == -1 {
				pickIdx = i
				continue
			}
			best := cur[pickIdx]
			if e.Weight < best.Weight ||
				(e.Weight == best.Weight && (e.From > best.From || (e.From == best.From && e.To > best.To))) {
				pickIdx = i
			}
		}
		if pickIdx == -1 {
			break
		}
		removed = append(removed, cur[pickIdx])
		cur = append(cur[:pickIdx], cur[pickIdx+1:]...)
	}

	// Deterministic topological order on acyclic `cur`
	topo := kahnTopoOrder(nodes, cur)
	existing := make(map[[2]string]bool, len(cur))
	for _, e := range cur {
		existing[[2]string{e.From, e.To}] = true
	}

	// Restore forward removed edges; flip backward removed edges so every edge strictly increases `topo`!
	for _, e := range removed {
		if topo[e.From] < topo[e.To] {
			if !existing[[2]string{e.From, e.To}] {
				existing[[2]string{e.From, e.To}] = true
				cur = append(cur, e)
			}
			continue
		}
		reversedSet[[2]string{e.From, e.To}] = true
		rev := [2]string{e.To, e.From}
		if !existing[rev] {
			existing[rev] = true
			cur = append(cur, InputEdge{From: e.To, To: e.From, Weight: e.Weight})
		}
	}

	slices.SortFunc(cur, func(a, b InputEdge) int {
		if c := cmp.Compare(a.From, b.From); c != 0 {
			return c
		}
		return cmp.Compare(a.To, b.To)
	})
	return cur, reversedSet, cycleEdgeSet
}

func kahnTopoOrder(nodes []string, dagEdges []InputEdge) map[string]int {
	sorted := slices.Clone(nodes)
	slices.Sort(sorted)
	inDeg := make(map[string]int, len(sorted))
	adj := make(map[string][]string, len(sorted))
	for _, e := range dagEdges {
		adj[e.From] = append(adj[e.From], e.To)
		inDeg[e.To]++
	}
	var q []string
	for _, n := range sorted {
		if inDeg[n] == 0 {
			q = append(q, n)
		}
	}
	order := make(map[string]int, len(sorted))
	pos := 0
	for len(q) > 0 {
		u := q[0]
		q = q[1:]
		order[u] = pos
		pos++
		for _, v := range adj[u] {
			inDeg[v]--
			if inDeg[v] == 0 {
				q = append(q, v)
			}
		}
	}
	for _, n := range sorted {
		if _, ok := order[n]; !ok {
			order[n] = pos
			pos++
		}
	}
	return order
}

// computeTransitiveEdges computes reachability in O(V*(V+E)): marks u -> v transitive iff v is reachable
// from any OTHER outgoing neighbor w of u (w != v).
func computeTransitiveEdges(nodes []string, dagEdges []InputEdge) map[[2]string]bool {
	adj := make(map[string][]string, len(nodes))
	for _, e := range dagEdges {
		adj[e.From] = append(adj[e.From], e.To)
	}
	// Precompute full reachability set per vertex (DAG -> simple BFS per vertex)
	reach := make(map[string]map[string]bool, len(nodes))
	for _, u := range nodes {
		if len(adj[u]) == 0 {
			continue
		}
		vis := make(map[string]bool)
		q := slices.Clone(adj[u])
		for _, w := range q {
			vis[w] = true
		}
		for len(q) > 0 {
			cur := q[0]
			q = q[1:]
			for _, nxt := range adj[cur] {
				if !vis[nxt] {
					vis[nxt] = true
					q = append(q, nxt)
				}
			}
		}
		reach[u] = vis
	}

	trans := make(map[[2]string]bool)
	for _, e := range dagEdges {
		for _, w := range adj[e.From] {
			if w != e.To && reach[w][e.To] {
				trans[[2]string{e.From, e.To}] = true
				break
			}
		}
	}
	return trans
}
