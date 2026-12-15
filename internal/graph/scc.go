package graph

import (
	"cmp"
	"slices"
)

// TarjanSCC finds all strongly connected components of size >= 2 in deterministic sorted order.
// Standalone implementation in Layer 3 (internal/graph) so Layer 5 (internal/verify) never needs
// to import Layer 3 presentation package internal/layout.
func TarjanSCC(nodes []string, edges [][2]string) [][]string {
	sortedNodes := slices.Clone(nodes)
	slices.Sort(sortedNodes)

	adj := make(map[string][]string, len(sortedNodes))
	for _, e := range edges {
		if e[0] != e[1] {
			adj[e[0]] = append(adj[e[0]], e[1])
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
