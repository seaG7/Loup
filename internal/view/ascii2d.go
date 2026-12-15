package view

import (
	"cmp"
	"fmt"
	"os"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/seaG7/Loup/internal/graph"
	"github.com/seaG7/Loup/internal/layout"
	"github.com/seaG7/Loup/internal/model"
)

// renderBox2DASCII renders a 2D Unicode box-and-arrow architecture diagram (`╭─╮│╰─╯`, `▼`, `──▶`)
// respecting `opts.Width` (default 92 cols) and `NO_COLOR`-aware subtle ANSI highlights.
func renderBox2DASCII(g *graph.Graph, res layout.Result, edges []layout.LayoutEdge, opts Options) string {
	width := cmp.Or(opts.Width, 92)
	if width < 60 {
		width = 60
	}
	useANSI := opts.Color && os.Getenv("NO_COLOR") == ""

	cyan := func(s string) string {
		if !useANSI {
			return s
		}
		return "\x1b[36m" + s + "\x1b[0m"
	}
	dim := func(s string) string {
		if !useANSI {
			return s
		}
		return "\x1b[2m" + s + "\x1b[0m"
	}
	red := func(s string) string {
		if !useANSI {
			return s
		}
		return "\x1b[31m" + s + "\x1b[0m"
	}
	bold := func(s string) string {
		if !useANSI {
			return s
		}
		return "\x1b[1m" + s + "\x1b[0m"
	}

	var b strings.Builder
	title := "=== LOUP ARCHITECTURE MAP ==="
	if opts.Scope != "" {
		title = fmt.Sprintf("=== LOUP ARCHITECTURE MAP (%s) ===", strings.Trim(opts.Scope, "/"))
	}
	b.WriteString(bold(title) + "\n")

	renderBoxRow := func(label string, nodes []layout.LayoutNode, accent func(string) string) {
		if len(nodes) == 0 {
			return
		}
		b.WriteString(dim("  "+label) + "\n")
		// Pack boxes onto lines fitting within `width`
		const pad = 2
		var row []layout.LayoutNode
		curW := pad
		flush := func() {
			if len(row) == 0 {
				return
			}
			var top, mid, bot strings.Builder
			top.WriteString("  ")
			mid.WriteString("  ")
			bot.WriteString("  ")
			for i, n := range row {
				lbl := sanitizeBoxLabel(n.Label)
				if utf8.RuneCountInString(lbl) > 22 {
					rs := []rune(lbl)
					lbl = string(rs[:19]) + "..."
				}
				innerW := utf8.RuneCountInString(lbl) + 2
				if i > 0 {
					top.WriteString("  ")
					mid.WriteString("  ")
					bot.WriteString("  ")
				}
				boxTop := "╭" + strings.Repeat("─", innerW) + "╮"
				boxMid := "│ " + lbl + " │"
				boxBot := "╰" + strings.Repeat("─", innerW) + "╯"
				if n.InCycle {
					top.WriteString(red(boxTop))
					mid.WriteString(red(boxMid))
					bot.WriteString(red(boxBot))
				} else if accent != nil {
					top.WriteString(accent(boxTop))
					mid.WriteString(accent(boxMid))
					bot.WriteString(accent(boxBot))
				} else {
					top.WriteString(boxTop)
					mid.WriteString(boxMid)
					bot.WriteString(boxBot)
				}
			}
			b.WriteString(top.String() + "\n" + mid.String() + "\n" + bot.String() + "\n")
			row = nil
			curW = pad
		}
		for _, n := range nodes {
			w := min(22, utf8.RuneCountInString(n.Label)) + 6
			if len(row) > 0 && curW+w > width {
				flush()
			}
			row = append(row, n)
			curW += w
		}
		flush()
	}

	edgeSet := make(map[[2]string]bool, len(edges))
	for _, e := range edges {
		edgeSet[[2]string{e.From, e.To}] = true
	}
	hasEdgeBetween := func(src, dst []layout.LayoutNode) bool {
		for _, a := range src {
			for _, b := range dst {
				if edgeSet[[2]string{a.ID, b.ID}] {
					return true
				}
			}
		}
		return false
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

	if len(res.CompositionRoots) > 0 {
		renderBoxRow("Composition Roots", res.CompositionRoots, cyan)
		if len(byLayer) > 0 && hasEdgeBetween(res.CompositionRoots, res.Nodes) {
			b.WriteString(dim("         │\n         ▼\n"))
		}
	}
	for li, row := range byLayer {
		if len(row) == 0 {
			continue
		}
		renderBoxRow(fmt.Sprintf("Layer %d", li+1), row, nil)
		if li < maxLayer && hasEdgeBetween(row, byLayer[li+1]) {
			b.WriteString(dim("         │\n         ▼\n"))
		}
	}

	if len(res.SharedFoundations) > 0 {
		if hasEdgeBetween(res.Nodes, res.SharedFoundations) || hasEdgeBetween(res.CompositionRoots, res.SharedFoundations) {
			b.WriteString(dim("         │\n         ▼\n"))
		}
		renderBoxRow("Shared Foundations (fan-in >= 55%)", res.SharedFoundations, cyan)
	}

	// Compact edge ledger beneath the 2D boxes
	if len(edges) > 0 {
		b.WriteString("\n" + bold("  Dependencies") + "\n")
		outMap := make(map[string][]string)
		for _, e := range edges {
			tag := e.To
			if e.IsCycle {
				tag = e.To + " [CYCLE]"
			}
			outMap[e.From] = append(outMap[e.From], tag)
		}
		keys := make([]string, 0, len(outMap))
		for k := range outMap {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, k := range keys[:min(16, len(keys))] {
			fmt.Fprintf(&b, "  • %s ──▶ %s\n", k, strings.Join(outMap[k], ", "))
		}
	}

	if len(res.Cycles) > 0 {
		var cyc []string
		for _, c := range res.Cycles {
			cyc = append(cyc, strings.Join(c, " <-> "))
		}
		b.WriteString(red(fmt.Sprintf("\n  [CYCLES] %s\n", strings.Join(cyc, "; "))))
	}
	if opts.Scope != "" && g != nil {
		appendScopeDrillDown(&b, g, opts.Scope)
	}
	return b.String()
}

func appendScopeDrillDown(b *strings.Builder, g *graph.Graph, scope string) {
	norm := strings.Trim(strings.ReplaceAll(scope, `\`, "/"), "/")
	var files []string
	for _, n := range g.Nodes {
		if n.Kind == model.NodeFile && (n.Domain == norm || strings.HasPrefix(n.File, norm+"/")) {
			files = append(files, n.File)
		}
	}
	if len(files) == 0 {
		return
	}
	slices.Sort(files)
	fmt.Fprintf(b, "\n  [Files in %s] (%d)\n", norm, len(files))
	for _, f := range files[:min(12, len(files))] {
		deps := g.DirectDependencies(f)
		if len(deps) > 0 {
			fmt.Fprintf(b, "    • %s ──▶ %s\n", f, strings.Join(deps[:min(4, len(deps))], ", "))
		} else {
			fmt.Fprintf(b, "    • %s\n", f)
		}
	}
}

// RenderReaches answers "what transitively depends on <target>?" (upstream impact query for `loup view --reaches`).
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

	// Match exact domain or prefix
	var seeds []string
	for _, d := range domains {
		if d == t || strings.HasPrefix(d, t+"/") || strings.HasSuffix(d, "/"+t) {
			seeds = append(seeds, d)
		}
	}
	if len(seeds) == 0 {
		// Try file-level BlastRadius
		if _, ok := g.FileNodeID(t); ok {
			br := g.SymbolBlastRadius([]string{t}, 3)
			if format == "mermaid" {
				var edges [][2]string
				for _, f := range br {
					edges = append(edges, [2]string{f, t})
				}
				return renderMermaidEdgeList(edges, []string{t})
			}
			var b strings.Builder
			fmt.Fprintf(&b, "=== REACHES %s (%d file(s)) ===\n", t, len(br))
			for _, f := range br {
				fmt.Fprintf(&b, "  • %s ──▶ %s\n", f, t)
			}
			return b.String()
		}
		return fmt.Sprintf("loup view --reaches: no domain or file matched %q\n", target)
	}

	visited := make(map[string]int) // domain -> hop distance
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

// RenderDepsOf answers "what does <source> transitively depend on?" (`loup view --deps-of`).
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
		if d == s || strings.HasPrefix(d, s+"/") || strings.HasSuffix(d, "/"+s) {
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
		return fmt.Sprintf("loup view --deps-of: no domain or file matched %q\n", source)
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

// RenderShortestPath computes and prints the shortest dependency path `from -> ... -> to` (`loup view --path`).
func RenderShortestPath(g *graph.Graph, from, to, format string) string {
	if g == nil || strings.TrimSpace(from) == "" || strings.TrimSpace(to) == "" {
		return "(both source and target are required for --path)\n"
	}
	fNorm := strings.Trim(strings.ReplaceAll(strings.TrimSpace(from), `\`, "/"), "/")
	tNorm := strings.Trim(strings.ReplaceAll(strings.TrimSpace(to), `\`, "/"), "/")

	// Try exact file-level path first if both are indexed files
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

	// Domain-level shortest BFS path (strict membership verification!)
	domains, edges := g.DomainEdges()
	domSet := make(map[string]bool, len(domains))
	for _, d := range domains {
		domSet[d] = true
	}
	if !domSet[fNorm] || !domSet[tNorm] {
		return fmt.Sprintf("loup view --path: unknown domain or file (from=%q, to=%q)\n", from, to)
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

func sanitizeBoxLabel(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			b.WriteByte(' ')
			continue
		}
		b.WriteRune(r)
	}
	return strings.TrimSpace(b.String())
}
