package view

import (
	"cmp"
	"fmt"
	"slices"
	"strings"

	"github.com/seaG7/Loup/internal/layout"
)

// renderD2 emits a clean D2 architecture diagram (`loup view --format d2`) with layered containers,
// composition roots, shared foundation band, and styled cycle edges.
func renderD2(res layout.Result, edges []layout.LayoutEdge) string {
	var b strings.Builder
	b.WriteString("direction: down\n\n")

	idMap := make(map[string]string, len(res.Nodes)+len(res.CompositionRoots)+len(res.SharedFoundations))
	nextID := 1
	reg := func(domain string) string {
		if id, ok := idMap[domain]; ok {
			return id
		}
		id := fmt.Sprintf("n%d", nextID)
		nextID++
		idMap[domain] = id
		return id
	}
	d2Quote := func(s string) string {
		return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`, `$`, `\$`, "\r", " ", "\n", " ").Replace(s) + `"`
	}

	if len(res.CompositionRoots) > 0 {
		b.WriteString("roots: \"Composition Roots\" {\n")
		for _, n := range res.CompositionRoots {
			id := reg(n.ID)
			fmt.Fprintf(&b, "  %s: %s { style.stroke: \"#0284c7\" }\n", id, d2Quote(n.Label))
		}
		b.WriteString("}\n\n")
	}

	maxLayer := 0
	for _, n := range res.Nodes {
		if n.Layer > maxLayer {
			maxLayer = n.Layer
		}
	}
	byLayer := make([][]layout.LayoutNode, maxLayer+1)
	for _, n := range res.Nodes {
		byLayer[n.Layer] = append(byLayer[n.Layer], n)
	}
	for li, row := range byLayer {
		if len(row) == 0 {
			continue
		}
		fmt.Fprintf(&b, "layer_%d: \"Layer %d\" {\n", li+1, li+1)
		for _, n := range row {
			id := reg(n.ID)
			if n.InCycle {
				fmt.Fprintf(&b, "  %s: %s { style.stroke: \"#ef4444\"; style.stroke-dash: 4 }\n", id, d2Quote(n.Label))
			} else {
				fmt.Fprintf(&b, "  %s: %s\n", id, d2Quote(n.Label))
			}
		}
		b.WriteString("}\n\n")
	}

	if len(res.SharedFoundations) > 0 {
		b.WriteString("foundations: \"Shared Foundations\" {\n")
		for _, n := range res.SharedFoundations {
			id := reg(n.ID)
			fmt.Fprintf(&b, "  %s: %s { style.stroke: \"#6366f1\" }\n", id, d2Quote(n.Label))
		}
		b.WriteString("}\n\n")
	}

	// Build container-qualified node path for D2 edge references
	qualID := make(map[string]string, len(idMap))
	for _, n := range res.CompositionRoots {
		qualID[n.ID] = "roots." + idMap[n.ID]
	}
	for _, n := range res.Nodes {
		qualID[n.ID] = fmt.Sprintf("layer_%d.%s", n.Layer+1, idMap[n.ID])
	}
	for _, n := range res.SharedFoundations {
		qualID[n.ID] = "foundations." + idMap[n.ID]
	}

	emitted := make(map[[2]string]bool, len(edges))
	writeEdge := func(e layout.LayoutEdge) {
		u, okU := qualID[e.From]
		v, okV := qualID[e.To]
		if !okU || !okV {
			return
		}
		key := [2]string{e.From, e.To}
		if emitted[key] {
			return
		}
		emitted[key] = true
		if e.IsCycle {
			fmt.Fprintf(&b, "%s -> %s: \"cycle\" { style.stroke: \"#ef4444\"; style.stroke-dash: 4 }\n", u, v)
		} else if e.Weight > 1 {
			fmt.Fprintf(&b, "%s -> %s: \"%d\"\n", u, v, e.Weight)
		} else {
			fmt.Fprintf(&b, "%s -> %s\n", u, v)
		}
	}
	for _, e := range edges {
		writeEdge(e)
	}
	// Also emit capped CompositionRoot & SharedFoundation edges from res.AllEdges so hub bands aren't disconnected islands.
	rootSet := make(map[string]bool, len(res.CompositionRoots))
	for _, n := range res.CompositionRoots {
		rootSet[n.ID] = true
	}
	foundSet := make(map[string]bool, len(res.SharedFoundations))
	for _, n := range res.SharedFoundations {
		foundSet[n.ID] = true
	}
	// Split hub edge budget fairly between CompositionRoots (<=8) and SharedFoundations (<=8),
	// sorted by weight descending so neither band is ever left as a disconnected island!
	var rootCands, foundCands []layout.LayoutEdge
	for _, e := range res.AllEdges {
		if e.Transitive {
			continue
		}
		if rootSet[e.From] {
			rootCands = append(rootCands, e)
		} else if foundSet[e.To] {
			foundCands = append(foundCands, e)
		}
	}
	sortHub := func(list []layout.LayoutEdge) {
		slices.SortFunc(list, func(a, b layout.LayoutEdge) int {
			if c := cmp.Compare(b.Weight, a.Weight); c != 0 {
				return c
			}
			if c := cmp.Compare(a.From, b.From); c != 0 {
				return c
			}
			return cmp.Compare(a.To, b.To)
		})
	}
	sortHub(rootCands)
	sortHub(foundCands)
	emitCapped := func(list []layout.LayoutEdge, capN int) {
		n := 0
		for _, e := range list {
			if n >= capN {
				break
			}
			before := len(emitted)
			writeEdge(e)
			if len(emitted) > before {
				n++
			}
		}
	}
	emitCapped(rootCands, 8)
	emitCapped(foundCands, 8)
	return b.String()
}
