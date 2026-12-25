package view

import (
	"cmp"
	"fmt"
	"slices"
	"strings"

	"github.com/seaG7/Loup/internal/graph"
)

// RenderReaches answers "what transitively depends on <target>?" (upstream impact query for `loup map --reaches`).
func RenderReaches(g *graph.Graph, target, format string) string {
	if g == nil || strings.TrimSpace(target) == "" {
		return "(no target specified)\n"
	}
	t := strings.Trim(strings.ReplaceAll(strings.TrimSpace(target), `\`, "/"), "/")
	domains, edges := g.DomainEdges()
	inAdj := make(map[string][]string)
	for pair := range edges {
		inAdj[pair[1]] = append(inAdj[pair[1]], pair[0])
	}
	for k := range inAdj {
		slices.Sort(inAdj[k])
	}

	var seeds []string
	for _, d := range domains {
		if d == t || strings.HasPrefix(d, t+"/") || strings.HasPrefix(d, t+".") || strings.HasSuffix(d, "/"+t) {
			seeds = append(seeds, d)
		}
	}
	if len(seeds) == 0 {
		if _, ok := g.FileNodeID(t); ok {
			br := g.SymbolBlastRadius([]string{t}, 3)
			if format == "mermaid" {
				var mEdges [][2]string
				for _, f := range br {
					mEdges = append(mEdges, [2]string{f, t})
				}
				return renderMermaidEdgeList(mEdges, []string{t})
			}
			var b strings.Builder
			fmt.Fprintf(&b, "=== REACHES %s (%d file(s)) ===\n", t, len(br))
			for _, f := range br {
				fmt.Fprintf(&b, "  • %s ──▶ %s\n", f, t)
			}
			return b.String()
		}
		return fmt.Sprintf("loup map --reaches: no domain or file matched %q\n", target)
	}

	visited := make(map[string]int)
	type item struct {
		d   string
		hop int
	}
	var q []item
	for _, s := range seeds {
		visited[s] = 0
		q = append(q, item{d: s, hop: 0})
	}
	var reached []string
	var bfsEdges [][2]string
	for len(q) > 0 {
		cur := q[0]
		q = q[1:]
		for _, prev := range inAdj[cur.d] {
			if _, ok := visited[prev]; ok {
				continue
			}
			visited[prev] = cur.hop + 1
			reached = append(reached, prev)
			bfsEdges = append(bfsEdges, [2]string{prev, cur.d})
			q = append(q, item{d: prev, hop: cur.hop + 1})
		}
	}
	slices.SortFunc(reached, func(a, b string) int {
		if c := cmp.Compare(visited[a], visited[b]); c != 0 {
			return c
		}
		return cmp.Compare(a, b)
	})
	if format == "mermaid" {
		return renderMermaidEdgeList(bfsEdges, seeds)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "=== UPSTREAM REACHING %s (%d domain(s)) ===\n", strings.Join(seeds, ", "), len(reached))
	for _, r := range reached {
		fmt.Fprintf(&b, "  [hop %d] %s\n", visited[r], r)
	}
	return b.String()
}

// RenderDepsOf answers "what does <source> transitively depend on?" (`loup map --deps-of`).
func RenderDepsOf(g *graph.Graph, source, format string) string {
	if g == nil || strings.TrimSpace(source) == "" {
		return "(no source specified)\n"
	}
	s := strings.Trim(strings.ReplaceAll(strings.TrimSpace(source), `\`, "/"), "/")
	domains, edges := g.DomainEdges()
	outAdj := make(map[string][]string)
	for pair := range edges {
		outAdj[pair[0]] = append(outAdj[pair[0]], pair[1])
	}
	for k := range outAdj {
		slices.Sort(outAdj[k])
	}
	var seeds []string
	for _, d := range domains {
		if d == s || strings.HasPrefix(d, s+"/") || strings.HasPrefix(d, s+".") || strings.HasSuffix(d, "/"+s) {
			seeds = append(seeds, d)
		}
	}
	if len(seeds) == 0 {
		if deps := g.DirectDependencies(s); len(deps) > 0 {
			if format == "mermaid" {
				var mEdges [][2]string
				for _, d := range deps {
					mEdges = append(mEdges, [2]string{s, d})
				}
				return renderMermaidEdgeList(mEdges, []string{s})
			}
			var b strings.Builder
			fmt.Fprintf(&b, "=== DEPENDENCIES OF %s (%d file(s)) ===\n", s, len(deps))
			for _, d := range deps {
				fmt.Fprintf(&b, "  • %s ──▶ %s\n", s, d)
			}
			return b.String()
		}
		return fmt.Sprintf("loup map --deps-of: no domain or file matched %q\n", source)
	}
	visited := make(map[string]int)
	type item struct {
		d   string
		hop int
	}
	var q []item
	for _, sd := range seeds {
		visited[sd] = 0
		q = append(q, item{d: sd, hop: 0})
	}
	var deps []string
	var bfsEdges [][2]string
	for len(q) > 0 {
		cur := q[0]
		q = q[1:]
		for _, nxt := range outAdj[cur.d] {
			if _, ok := visited[nxt]; ok {
				continue
			}
			visited[nxt] = cur.hop + 1
			deps = append(deps, nxt)
			bfsEdges = append(bfsEdges, [2]string{cur.d, nxt})
			q = append(q, item{d: nxt, hop: cur.hop + 1})
		}
	}
	slices.SortFunc(deps, func(a, b string) int {
		if c := cmp.Compare(visited[a], visited[b]); c != 0 {
			return c
		}
		return cmp.Compare(a, b)
	})
	if format == "mermaid" {
		return renderMermaidEdgeList(bfsEdges, seeds)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "=== DEPENDENCIES OF %s (%d domain(s)) ===\n", strings.Join(seeds, ", "), len(deps))
	for _, d := range deps {
		fmt.Fprintf(&b, "  [hop %d] %s\n", visited[d], d)
	}
	return b.String()
}

// RenderShortestPath computes and prints the shortest dependency path `from -> ... -> to` (`loup map --path`).
func RenderShortestPath(g *graph.Graph, from, to, format string) string {
	if g == nil || strings.TrimSpace(from) == "" || strings.TrimSpace(to) == "" {
		return "(both source and target are required for --path)\n"
	}
	fNorm := strings.Trim(strings.ReplaceAll(strings.TrimSpace(from), `\`, "/"), "/")
	tNorm := strings.Trim(strings.ReplaceAll(strings.TrimSpace(to), `\`, "/"), "/")

	if _, ok1 := g.FileNodeID(fNorm); ok1 {
		if _, ok2 := g.FileNodeID(tNorm); ok2 {
			if fNorm == tNorm {
				return formatChain([]string{fNorm}, format)
			}
			if chain, ok := g.ReachesTargetPath(fNorm, 12, func(cand string) bool { return cand == tNorm }); ok {
				return formatChain(chain, format)
			}
			return fmt.Sprintf("No dependency path from %s to %s.\n", fNorm, tNorm)
		}
	}

	domains, edges := g.DomainEdges()
	domSet := make(map[string]bool, len(domains))
	for _, d := range domains {
		domSet[d] = true
	}
	if !domSet[fNorm] || !domSet[tNorm] {
		return fmt.Sprintf("loup map --path: unknown domain or file (from=%q, to=%q)\n", from, to)
	}
	if fNorm == tNorm {
		return formatChain([]string{fNorm}, format)
	}
	outAdj := make(map[string][]string)
	for pair := range edges {
		outAdj[pair[0]] = append(outAdj[pair[0]], pair[1])
	}
	for k := range outAdj {
		slices.Sort(outAdj[k])
	}
	visited := map[string]bool{fNorm: true}
	parent := make(map[string]string)
	q := []string{fNorm}
	found := false
	for len(q) > 0 {
		cur := q[0]
		q = q[1:]
		if cur == tNorm {
			found = true
			break
		}
		for _, nxt := range outAdj[cur] {
			if visited[nxt] {
				continue
			}
			visited[nxt] = true
			parent[nxt] = cur
			q = append(q, nxt)
		}
	}
	if !found {
		return fmt.Sprintf("No dependency path from %s to %s.\n", fNorm, tNorm)
	}
	var chain []string
	for cur := tNorm; ; {
		chain = append(chain, cur)
		if cur == fNorm {
			break
		}
		cur = parent[cur]
	}
	slices.Reverse(chain)
	return formatChain(chain, format)
}

func formatChain(chain []string, format string) string {
	if format == "mermaid" {
		var b strings.Builder
		b.WriteString("```mermaid\nflowchart LR\n")
		if len(chain) == 1 {
			fmt.Fprintf(&b, "    n0[\"%s\"]\n", sanitizeMermaidLabel(chain[0]))
		}
		for i := 0; i < len(chain)-1; i++ {
			fmt.Fprintf(&b, "    n%d[\"%s\"] --> n%d[\"%s\"]\n", i, sanitizeMermaidLabel(chain[i]), i+1, sanitizeMermaidLabel(chain[i+1]))
		}
		b.WriteString("```\n")
		return b.String()
	}
	return fmt.Sprintf("=== SHORTEST PATH (%d hop(s)) ===\n  %s\n", max(0, len(chain)-1), strings.Join(chain, " ──▶ "))
}

func renderMermaidEdgeList(edges [][2]string, fallbackNodes []string) string {
	var b strings.Builder
	b.WriteString("```mermaid\nflowchart TD\n")
	idMap := make(map[string]string)
	next := 1
	reg := func(lbl string) string {
		if id, ok := idMap[lbl]; ok {
			return id
		}
		id := fmt.Sprintf("n%d", next)
		next++
		idMap[lbl] = id
		fmt.Fprintf(&b, "    %s[\"%s\"]\n", id, sanitizeMermaidLabel(lbl))
		return id
	}
	if len(edges) == 0 {
		for _, n := range fallbackNodes {
			reg(n)
		}
	} else {
		for _, e := range edges {
			u := reg(e[0])
			v := reg(e[1])
			fmt.Fprintf(&b, "    %s --> %s\n", u, v)
		}
	}
	b.WriteString("```\n")
	return b.String()
}
