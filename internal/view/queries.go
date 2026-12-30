package view

import (
	"cmp"
	"fmt"
	"slices"
	"strings"

	"github.com/seaG7/Loup/internal/graph"
	"github.com/seaG7/Loup/internal/model"
)

const maxMermaidQueryNodes = 40

// RenderReaches answers "what transitively depends on <target>?" (upstream impact query for `loup map --reaches`).
func RenderReaches(g *graph.Graph, target, format string) string {
	return RenderReachesWithOpts(g, target, format, false)
}

// RenderReachesWithOpts supports explicit `--plain` ASCII output alongside UTF-8/Mermaid.
func RenderReachesWithOpts(g *graph.Graph, target, format string, plain bool) string {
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
			// Real reverse BFS preserving exact hop depth and actual caller -> callee edges (NEVER fabricating direct edges!).
			const maxFileHops = 4
			visited := map[string]int{t: 0}
			type fItem struct {
				path string
				hop  int
			}
			q := []fItem{{path: t, hop: 0}}
			var reached []string
			var bfsEdges [][2]string
			edgeSeen := make(map[[2]string]bool)
			fileDependents := func(fp string) []string {
				seen := make(map[string]bool)
				var out []string
				for _, c := range g.DirectSymbolCallers(fp) {
					if c != "" && c != fp && !seen[c] {
						seen[c] = true
						out = append(out, c)
					}
				}
				if fid, ok := g.FileNodeID(fp); ok {
					for _, kind := range []model.EdgeKind{model.EdgeImports, model.EdgeTypeImports} {
						for _, e := range g.InEdges(fid, kind) {
							if n := g.Nodes[e.From]; n.Kind == model.NodeFile && n.File != "" && n.File != fp && !seen[n.File] {
								seen[n.File] = true
								out = append(out, n.File)
							}
						}
					}
				}
				slices.Sort(out)
				return out
			}
			for len(q) > 0 {
				cur := q[0]
				q = q[1:]
				if cur.hop >= maxFileHops {
					continue
				}
				for _, prev := range fileDependents(cur.path) {
					pair := [2]string{prev, cur.path}
					if _, seen := visited[prev]; !seen {
						visited[prev] = cur.hop + 1
						reached = append(reached, prev)
						if !edgeSeen[pair] {
							edgeSeen[pair] = true
							bfsEdges = append(bfsEdges, pair)
						}
						q = append(q, fItem{path: prev, hop: cur.hop + 1})
					} else if visited[prev] == cur.hop+1 && !edgeSeen[pair] {
						edgeSeen[pair] = true
						bfsEdges = append(bfsEdges, pair)
					}
				}
			}
			slices.SortFunc(reached, func(a, b string) int {
				if c := cmp.Compare(visited[a], visited[b]); c != 0 {
					return c
				}
				return cmp.Compare(a, b)
			})
			if format == "mermaid" {
				return renderMermaidEdgeList(bfsEdges, []string{t})
			}
			var b strings.Builder
			fmt.Fprintf(&b, "=== REACHES %s (%d file(s)) ===\n", t, len(reached))
			if len(reached) == 0 {
				b.WriteString("  (0 upstream dependents)\n")
				return b.String()
			}
			for _, f := range reached {
				fmt.Fprintf(&b, "  [hop %d] %s\n", visited[f], f)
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
	if len(reached) == 0 {
		b.WriteString("  (0 upstream dependents)\n")
		return b.String()
	}
	for _, r := range reached {
		fmt.Fprintf(&b, "  [hop %d] %s\n", visited[r], r)
	}
	return b.String()
}

// RenderDepsOf answers "what does <source> transitively depend on?" (`loup map --deps-of`).
func RenderDepsOf(g *graph.Graph, source, format string) string {
	return RenderDepsOfWithOpts(g, source, format, false)
}

// RenderDepsOfWithOpts supports explicit `--plain` ASCII output alongside UTF-8/Mermaid.
func RenderDepsOfWithOpts(g *graph.Graph, source, format string, plain bool) string {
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
		if _, ok := g.FileNodeID(s); ok {
			// Real transitive forward BFS with honest `0 dependencies` output when leaf file exists!
			const maxFileHops = 6
			visited := map[string]int{s: 0}
			type fItem struct {
				path string
				hop  int
			}
			q := []fItem{{path: s, hop: 0}}
			var deps []string
			var bfsEdges [][2]string
			edgeSeen := make(map[[2]string]bool)
			for len(q) > 0 {
				cur := q[0]
				q = q[1:]
				if cur.hop >= maxFileHops {
					continue
				}
				for _, nxt := range g.DirectDependencies(cur.path) {
					pair := [2]string{cur.path, nxt}
					if _, seen := visited[nxt]; !seen {
						visited[nxt] = cur.hop + 1
						deps = append(deps, nxt)
						if !edgeSeen[pair] {
							edgeSeen[pair] = true
							bfsEdges = append(bfsEdges, pair)
						}
						q = append(q, fItem{path: nxt, hop: cur.hop + 1})
					} else if visited[nxt] == cur.hop+1 && !edgeSeen[pair] {
						edgeSeen[pair] = true
						bfsEdges = append(bfsEdges, pair)
					}
				}
			}
			slices.SortFunc(deps, func(a, b string) int {
				if c := cmp.Compare(visited[a], visited[b]); c != 0 {
					return c
				}
				return cmp.Compare(a, b)
			})
			if format == "mermaid" {
				return renderMermaidEdgeList(bfsEdges, []string{s})
			}
			var b strings.Builder
			fmt.Fprintf(&b, "=== DEPENDENCIES OF %s (%d file(s)) ===\n", s, len(deps))
			if len(deps) == 0 {
				b.WriteString("  (0 dependencies)\n")
				return b.String()
			}
			for _, d := range deps {
				fmt.Fprintf(&b, "  [hop %d] %s\n", visited[d], d)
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
	if len(deps) == 0 {
		b.WriteString("  (0 dependencies)\n")
		return b.String()
	}
	for _, d := range deps {
		fmt.Fprintf(&b, "  [hop %d] %s\n", visited[d], d)
	}
	return b.String()
}

// RenderShortestPath computes and prints the shortest dependency path `from -> ... -> to` (`loup map --path`).
func RenderShortestPath(g *graph.Graph, from, to, format string) string {
	return RenderShortestPathWithOpts(g, from, to, format, false)
}

// RenderShortestPathWithOpts supports short domain suffix names, honest >12-hop vs disconnected reporting, and --plain ASCII.
func RenderShortestPathWithOpts(g *graph.Graph, from, to, format string, plain bool) string {
	if g == nil || strings.TrimSpace(from) == "" || strings.TrimSpace(to) == "" {
		return "(both source and target are required for --path)\n"
	}
	fNorm := strings.Trim(strings.ReplaceAll(strings.TrimSpace(from), `\`, "/"), "/")
	tNorm := strings.Trim(strings.ReplaceAll(strings.TrimSpace(to), `\`, "/"), "/")

	if _, ok1 := g.FileNodeID(fNorm); ok1 {
		if _, ok2 := g.FileNodeID(tNorm); ok2 {
			if fNorm == tNorm {
				return formatChain([]string{fNorm}, format, plain)
			}
			const maxFilePathHops = 12
			if chain, ok := g.ReachesTargetPath(fNorm, maxFilePathHops, func(cand string) bool { return cand == tNorm }); ok {
				return formatChain(chain, format, plain)
			}
			// Distinguish genuinely disconnected vs path longer than 12 hops!
			if deeper, ok := g.ReachesTargetPath(fNorm, 64, func(cand string) bool { return cand == tNorm }); ok {
				return fmt.Sprintf("No dependency path from %s to %s within %d hops (shortest path is %d hops; narrow with a closer intermediate file).\n",
					fNorm, tNorm, maxFilePathHops, max(0, len(deeper)-1))
			}
			return fmt.Sprintf("No dependency path from %s to %s (disconnected).\n", fNorm, tNorm)
		}
	}

	domains, edges := g.DomainEdges()
	resolveDom := func(q string) (string, bool) {
		for _, d := range domains {
			if d == q {
				return d, true
			}
		}
		var matches []string
		for _, d := range domains {
			if strings.HasSuffix(d, "/"+q) || strings.HasSuffix(d, "."+q) {
				matches = append(matches, d)
			}
		}
		if len(matches) == 1 {
			return matches[0], true
		}
		return "", false
	}
	fDom, okF := resolveDom(fNorm)
	tDom, okT := resolveDom(tNorm)
	if !okF || !okT {
		return fmt.Sprintf("loup map --path: unknown domain or file (from=%q, to=%q)\n", from, to)
	}
	if fDom == tDom {
		return formatChain([]string{fDom}, format, plain)
	}
	outAdj := make(map[string][]string)
	for pair := range edges {
		outAdj[pair[0]] = append(outAdj[pair[0]], pair[1])
	}
	for k := range outAdj {
		slices.Sort(outAdj[k])
	}
	visited := map[string]bool{fDom: true}
	parent := make(map[string]string)
	q := []string{fDom}
	found := false
	for len(q) > 0 {
		cur := q[0]
		q = q[1:]
		if cur == tDom {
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
		return fmt.Sprintf("No dependency path from %s to %s (disconnected).\n", fDom, tDom)
	}
	var chain []string
	for cur := tDom; ; {
		chain = append(chain, cur)
		if cur == fDom {
			break
		}
		cur = parent[cur]
	}
	slices.Reverse(chain)
	return formatChain(chain, format, plain)
}

func formatChain(chain []string, format string, plain bool) string {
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
	gl := resolveGlyphs(plain)
	return fmt.Sprintf("=== SHORTEST PATH (%d hop(s)) ===\n  %s\n", max(0, len(chain)-1), strings.Join(chain, gl.arrow))
}

func renderMermaidEdgeList(edges [][2]string, fallbackNodes []string) string {
	var b strings.Builder
	b.WriteString("```mermaid\nflowchart TD\n")
	idMap := make(map[string]string)
	omittedNodes := make(map[string]bool)
	next := 1
	reg := func(lbl string) (string, bool) {
		if id, ok := idMap[lbl]; ok {
			return id, true
		}
		if len(idMap) >= maxMermaidQueryNodes {
			omittedNodes[lbl] = true
			return "", false
		}
		id := fmt.Sprintf("n%d", next)
		next++
		idMap[lbl] = id
		fmt.Fprintf(&b, "    %s[\"%s\"]\n", id, sanitizeMermaidLabel(lbl))
		return id, true
	}
	if len(edges) == 0 {
		for _, n := range fallbackNodes {
			reg(n)
		}
	} else {
		for _, e := range edges {
			u, okU := reg(e[0])
			v, okV := reg(e[1])
			if okU && okV {
				fmt.Fprintf(&b, "    %s --> %s\n", u, v)
			}
		}
	}
	b.WriteString("```\n")
	if len(omittedNodes) > 0 {
		fmt.Fprintf(&b, "_Omitted %d node(s) beyond %d-node Mermaid readability cap._\n", len(omittedNodes), maxMermaidQueryNodes)
	}
	return b.String()
}
