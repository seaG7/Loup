package view

import (
	"cmp"
	"fmt"
	"slices"
	"strings"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/graph"
	"github.com/seaG7/Loup/internal/layout"
	"github.com/seaG7/Loup/internal/model"
)

// Options controls architecture diagram rendering.
type Options struct {
	Scope    string // optional domain prefix zoom (with file-level drill-down in ASCII!)
	Format   string // ascii | mermaid
	UseELK   bool   // opt-in Mermaid v11 ELK layout frontmatter (default false for GitHub/Obsidian portability)
	Plain    bool   // force pure 7-bit ASCII glyphs (also auto-enabled on non-UTF-8 Windows consoles)
	MaxNodes int
	MaxEdges int
}

type asciiGlyphs struct {
	topCorner string
	midTee    string
	botCorner string
	vert      string
	bullet    string
	cycle     string
	arrow     string
	horiz     string
}

func resolveGlyphs(plain bool) asciiGlyphs {
	if plain || !supportsUTF8Console() {
		return asciiGlyphs{
			topCorner: "+- ",
			midTee:    "|- ",
			botCorner: "+- ",
			vert:      "|  ",
			bullet:    "* ",
			cycle:     "! ",
			arrow:     " --> ",
			horiz:     "-",
		}
	}
	return asciiGlyphs{
		topCorner: "┌─ ",
		midTee:    "├─ ",
		botCorner: "└─ ",
		vert:      "│  ",
		bullet:    "• ",
		cycle:     "⟳ ",
		arrow:     " ──▶ ",
		horiz:     "─",
	}
}

// Render builds either a stratified Unicode box-and-flow ASCII diagram (<=80 cols, <=28 lines)
// or a Dual-Hub + Transitive-Reduction Mermaid v10 flowchart with theme-safe classDefs.
func Render(g *graph.Graph, opts Options) string {
	maxNodes := cmp.Or(opts.MaxNodes, 15)
	maxEdges := cmp.Or(opts.MaxEdges, 28)

	domains, edges := g.DomainEdges()
	if opts.Scope != "" {
		domains, edges = graph.FilterScopeDomains(domains, edges, opts.Scope)
	}
	if len(domains) == 0 {
		return "(no modules indexed)\n"
	}

	// Build layout inputs weighted by DomainCentrality.
	// Boost entrypoint domains (cmd/*, apps/*) so they NEVER collapse into `other (+N)`!
	domCent := g.DomainCentrality()
	inNodes := make([]layout.InputNode, 0, len(domains))
	for _, d := range domains {
		w := domCent[d]
		if strings.HasPrefix(d, "cmd/") || d == "cmd" || strings.HasPrefix(d, "apps/") {
			w += 1.5
		}
		inNodes = append(inNodes, layout.InputNode{
			ID:     d,
			Label:  d,
			Weight: w,
		})
	}
	inEdges := make([]layout.InputEdge, 0, len(edges))
	for pair, w := range edges {
		inEdges = append(inEdges, layout.InputEdge{From: pair[0], To: pair[1], Weight: w})
	}

	res := layout.Compute(inNodes, inEdges, layout.Options{
		MaxDomains: maxNodes,
		MaxPerRow:  5,
	})

	// Sort primary edges deterministically by weight desc, cap at maxEdges
	primaryEdges := slices.Clone(res.Edges)
	slices.SortFunc(primaryEdges, func(a, b layout.LayoutEdge) int {
		if a.IsCycle != b.IsCycle {
			if a.IsCycle {
				return -1
			}
			return 1
		}
		if c := cmp.Compare(b.Weight, a.Weight); c != 0 {
			return c
		}
		if c := cmp.Compare(a.From, b.From); c != 0 {
			return c
		}
		return cmp.Compare(a.To, b.To)
	})
	if len(primaryEdges) > maxEdges {
		primaryEdges = primaryEdges[:maxEdges]
	}

	switch opts.Format {
	case "mermaid":
		return renderMermaid(res, primaryEdges, opts.UseELK)
	default:
		return renderStratifiedASCII(g, res, primaryEdges, opts.Scope, opts.Plain)
	}
}

func renderMermaid(res layout.Result, edges []layout.LayoutEdge, useELK bool) string {
	var b strings.Builder
	b.WriteString("```mermaid\n")
	// Mermaid v11 ELK layout is opt-in (--mermaid-elk / UseELK) so GitHub Enterprise, Obsidian,
	// and standard Mermaid viewers render >=12-node graphs reliably out of the box!
	if useELK && len(res.Nodes)+len(res.CompositionRoots) >= 12 {
		b.WriteString("---\nconfig:\n  layout: elk\n---\n")
	}
	b.WriteString("flowchart TD\n")

	idMap := make(map[string]string, len(res.Nodes)+len(res.CompositionRoots))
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

	// Group active nodes by Sugiyama layer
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

	// Emit composition roots band if present
	if len(res.CompositionRoots) > 0 {
		b.WriteString("    subgraph L_roots[\"Composition Roots\"]\n")
		for _, n := range res.CompositionRoots {
			id := reg(n.ID)
			fmt.Fprintf(&b, "        %s[\"%s\"]:::root\n", id, sanitizeMermaidLabel(n.Label))
		}
		b.WriteString("    end\n")
	}

	useSubgraphs := len(res.Nodes) >= 6 && maxLayer >= 1
	for li, row := range byLayer {
		if len(row) == 0 {
			continue
		}
		if useSubgraphs {
			fmt.Fprintf(&b, "    subgraph L%d[\"Layer %d\"]\n", li, li+1)
		}
		for _, n := range row {
			id := reg(n.ID)
			cls := ""
			if n.InCycle {
				cls = ":::cycle"
			}
			indent := "    "
			if useSubgraphs {
				indent = "        "
			}
			fmt.Fprintf(&b, "%s%s[\"%s\"]%s\n", indent, id, sanitizeMermaidLabel(n.Label), cls)
		}
		if useSubgraphs {
			b.WriteString("    end\n")
		}
	}

	emitted := make(map[[2]string]bool, len(edges))
	for _, e := range edges {
		u, okU := idMap[e.From]
		v, okV := idMap[e.To]
		if !okU || !okV {
			continue
		}
		emitted[[2]string{e.From, e.To}] = true
		if e.IsCycle {
			fmt.Fprintf(&b, "    %s -.->|cycle| %s\n", u, v)
		} else {
			fmt.Fprintf(&b, "    %s --> %s\n", u, v)
		}
	}

	// Connect Composition Roots to their top-layer core targets (capped to prevent visual hairball).
	if len(res.CompositionRoots) > 0 {
		rootSet := make(map[string]bool, len(res.CompositionRoots))
		for _, r := range res.CompositionRoots {
			rootSet[r.ID] = true
		}
		layerByID := make(map[string]int, len(res.Nodes))
		for _, n := range res.Nodes {
			layerByID[n.ID] = n.Layer
		}
		var rootEdges []layout.LayoutEdge
		for _, e := range res.AllEdges {
			if !rootSet[e.From] || emitted[[2]string{e.From, e.To}] {
				continue
			}
			if _, ok := idMap[e.To]; !ok {
				continue
			}
			rootEdges = append(rootEdges, e)
		}
		slices.SortFunc(rootEdges, func(a, b layout.LayoutEdge) int {
			if c := cmp.Compare(layerByID[a.To], layerByID[b.To]); c != 0 {
				return c
			}
			if c := cmp.Compare(b.Weight, a.Weight); c != 0 {
				return c
			}
			if c := cmp.Compare(a.From, b.From); c != 0 {
				return c
			}
			return cmp.Compare(a.To, b.To)
		})
		const maxRootEdges = 12
		if len(rootEdges) > maxRootEdges {
			rootEdges = rootEdges[:maxRootEdges]
		}
		for _, e := range rootEdges {
			fmt.Fprintf(&b, "    %s --> %s\n", idMap[e.From], idMap[e.To])
		}
	}

	// Theme-safe classDefs that stay legible in BOTH GitHub Dark & Light themes!
	if len(res.CompositionRoots) > 0 {
		b.WriteString("    classDef root stroke:#0284c7,stroke-width:2px\n")
	}
	if len(res.Cycles) > 0 {
		b.WriteString("    classDef cycle stroke:#ef4444,stroke-width:2px,stroke-dasharray:4 2\n")
	}
	b.WriteString("```\n")

	if len(res.SharedFoundations) > 0 {
		names := make([]string, len(res.SharedFoundations))
		for i, n := range res.SharedFoundations {
			names[i] = n.ID
		}
		fmt.Fprintf(&b, "_Shared foundation (fan-in >= 45%%): `%s`_\n", strings.Join(names, "`, `"))
	}
	if len(res.Cycles) > 0 {
		var cycStrs []string
		for _, c := range res.Cycles {
			cycStrs = append(cycStrs, strings.Join(c, " <-> "))
		}
		fmt.Fprintf(&b, "_Cycles detected (%d): `%s`_\n", len(res.Cycles), strings.Join(cycStrs, "`, `"))
	}
	return b.String()
}

// renderStratifiedASCII renders a compact, <=80-col, <=28-line Unicode (or --plain ASCII) box-and-flow diagram
// optimized for chat windows and terminal agents, plus real file-level drill-down when Scope matches a domain.
func renderStratifiedASCII(g *graph.Graph, res layout.Result, edges []layout.LayoutEdge, scope string, plain bool) string {
	gl := resolveGlyphs(plain)
	var b strings.Builder
	title := "=== LOUP ARCHITECTURE MAP ==="
	if scope != "" {
		title = fmt.Sprintf("=== LOUP ARCHITECTURE MAP (%s) ===", strings.Trim(scope, "/"))
	}
	linesUsed := 0
	const maxLines = 28
	bodyLimit := maxLines - 1
	if len(res.Cycles) > 0 {
		bodyLimit = maxLines - 2 // Always reserve footer space for cycle warning!
	}

	writeLine := func(s string) bool {
		if linesUsed >= bodyLimit {
			return false
		}
		if runes := []rune(s); len(runes) > 80 {
			s = string(runes[:77]) + "..."
		}
		b.WriteString(s + "\n")
		linesUsed++
		return true
	}
	writeLine(title)

	// Build outgoing edge lists for both core nodes and composition roots.
	outMap := make(map[string][]string)
	for _, e := range edges {
		lbl := e.To
		if e.IsCycle {
			lbl += " (cycle!)"
		}
		outMap[e.From] = append(outMap[e.From], lbl)
	}

	truncated := false
	if len(res.CompositionRoots) > 0 {
		names := make([]string, len(res.CompositionRoots))
		rootSet := make(map[string]bool, len(res.CompositionRoots))
		for i, n := range res.CompositionRoots {
			names[i] = "[" + n.Label + "]"
			rootSet[n.ID] = true
		}
		writeLine(gl.topCorner + "Roots: " + strings.Join(names, "  "))
		// Surface top outgoing edges from Composition Roots so entry-to-core wiring is visible in ASCII!
		rootTargets := make(map[string][]string)
		layerByID := make(map[string]int, len(res.Nodes))
		for _, n := range res.Nodes {
			layerByID[n.ID] = n.Layer
		}
		var rootEdges []layout.LayoutEdge
		for _, e := range res.AllEdges {
			if rootSet[e.From] {
				if _, isCore := layerByID[e.To]; isCore {
					rootEdges = append(rootEdges, e)
				}
			}
		}
		slices.SortFunc(rootEdges, func(a, b layout.LayoutEdge) int {
			if c := cmp.Compare(layerByID[a.To], layerByID[b.To]); c != 0 {
				return c
			}
			if c := cmp.Compare(b.Weight, a.Weight); c != 0 {
				return c
			}
			if c := cmp.Compare(a.From, b.From); c != 0 {
				return c
			}
			return cmp.Compare(a.To, b.To)
		})
		for _, e := range rootEdges {
			if len(rootTargets[e.From]) < 5 && !slices.Contains(rootTargets[e.From], e.To) {
				rootTargets[e.From] = append(rootTargets[e.From], e.To)
			}
		}
		for _, r := range res.CompositionRoots {
			if deps := rootTargets[r.ID]; len(deps) > 0 {
				if !writeLine(gl.vert + gl.bullet + r.Label + gl.arrow + strings.Join(deps, ", ")) {
					truncated = true
					break
				}
			}
		}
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

	rule45 := strings.Repeat(gl.horiz, 45)
	for li, row := range byLayer {
		if truncated || len(row) == 0 {
			continue
		}
		if len(byLayer) > 1 {
			if !writeLine(fmt.Sprintf("%sL%d %s", gl.midTee, li+1, rule45)) {
				truncated = true
				break
			}
		}
		for _, n := range row {
			mark := gl.vert + gl.bullet
			if n.InCycle {
				mark = gl.vert + gl.cycle
			}
			deps := outMap[n.ID]
			if len(deps) == 0 {
				if !writeLine(mark + n.Label) {
					truncated = true
					break
				}
				continue
			}
			// Wrap dependency lists cleanly on comma boundaries (NEVER truncate a target domain name mid-word!).
			prefix := mark + n.Label + gl.arrow
			contIndent := gl.vert + "    "
			cur := prefix
			for i, d := range deps {
				sep := ""
				if i > 0 {
					sep = ", "
				}
				if len([]rune(cur+sep+d)) > 80 && cur != prefix && cur != contIndent {
					if !writeLine(cur) {
						truncated = true
						break
					}
					cur = contIndent + d
				} else {
					cur += sep + d
				}
			}
			if truncated || !writeLine(cur) {
				truncated = true
				break
			}
		}
		if truncated {
			break
		}
	}

	if len(res.SharedFoundations) > 0 && !truncated {
		names := make([]string, len(res.SharedFoundations))
		for i, n := range res.SharedFoundations {
			names[i] = n.Label
		}
		if !writeLine(gl.botCorner + "[shared foundation]: " + strings.Join(names, ", ")) {
			truncated = true
		}
	}

	if len(res.Cycles) > 0 {
		var parts []string
		for _, c := range res.Cycles {
			parts = append(parts, strings.Join(c, " <-> "))
		}
		cycLine := fmt.Sprintf("  ! %d cycle(s): %s", len(res.Cycles), strings.Join(parts, "; "))
		if runes := []rune(cycLine); len(runes) > 80 {
			cycLine = string(runes[:77]) + "..."
		}
		b.WriteString(cycLine + "\n")
	}

	// Real file-level drill-down when Scope targets a specific domain (excluding tests, ranked by FileCentrality)!
	if scope != "" && g != nil && !truncated {
		normScope := strings.Trim(strings.TrimSpace(scope), "/")
		var domainFiles []string
		for _, n := range g.Nodes {
			if n.Kind == model.NodeFile && !astcore.IsTestFile(n.File) && (n.Domain == normScope || strings.HasPrefix(n.Domain, normScope+"/") || strings.HasPrefix(n.Domain, normScope+".") || strings.HasPrefix(n.File, normScope+"/")) {
				domainFiles = append(domainFiles, n.File)
			}
		}
		fileCent := g.FileCentrality()
		slices.SortFunc(domainFiles, func(a, b string) int {
			if c := cmp.Compare(fileCent[b], fileCent[a]); c != 0 {
				return c
			}
			return cmp.Compare(a, b)
		})
		if len(domainFiles) > 0 && linesUsed < maxLines-3 {
			writeLine(fmt.Sprintf("  [files in %s (%d)]:", normScope, len(domainFiles)))
			for i, fp := range domainFiles {
				if i >= 6 || !writeLine("    - "+fp) {
					if i < len(domainFiles) {
						writeLine(fmt.Sprintf("    ... (+%d more files)", len(domainFiles)-i))
					}
					break
				}
			}
		}
	}

	if truncated {
		b.WriteString("... (narrow with `loup map --scope <scope>` or open `loup map --open`)\n")
	}
	return b.String()
}

func sanitizeMermaidLabel(s string) string {
	r := strings.NewReplacer(
		"\r", " ",
		"\n", " ",
		`\`, "&#92;",
		"`", "&#96;",
		`"`, "#quot;",
		`[`, "&#91;",
		`]`, "&#93;",
		`(`, "&#40;",
		`)`, "&#41;",
		`<`, "&lt;",
		`>`, "&gt;",
	)
	return r.Replace(s)
}
