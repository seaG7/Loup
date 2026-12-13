package view

import (
	"cmp"
	"fmt"
	"slices"
	"strings"

	"github.com/seaG7/Loup/internal/graph"
)

// Options controls architecture diagram rendering.
type Options struct {
	Scope    string // optional domain prefix zoom
	Format   string // ascii | mermaid
	MaxNodes int
	MaxEdges int
}

// Render builds either a compact terminal-native ASCII tree or a Hub-decluttered Mermaid v10 graph.
func Render(g *graph.Graph, opts Options) string {
	maxNodes := cmp.Or(opts.MaxNodes, 15)
	maxEdges := cmp.Or(opts.MaxEdges, 28)

	domains, edges := g.DomainEdges()
	if opts.Scope != "" {
		domains, edges = filterScope(domains, edges, opts.Scope)
	}
	if len(domains) == 0 {
		return "(no modules indexed)\n"
	}

	// Hub-decluttering: extract shared foundation nodes imported by >60% of other domains.
	inDeg := make(map[string]int, len(domains))
	for pair := range edges {
		inDeg[pair[1]]++
	}
	var hubs []string
	var active []string
	hubThreshold := max(3, int(float64(len(domains)-1)*0.60))
	for _, d := range domains {
		if len(domains) >= 5 && inDeg[d] >= hubThreshold {
			hubs = append(hubs, d)
		} else {
			active = append(active, d)
		}
	}
	hubSet := make(map[string]bool, len(hubs))
	for _, h := range hubs {
		hubSet[h] = true
	}

	// Sort active domains by total degree (importance) before enforcing maxNodes, then alphabetically for readability!
	if len(active) > maxNodes {
		deg := make(map[string]int, len(active))
		for pair, w := range edges {
			if !hubSet[pair[0]] && !hubSet[pair[1]] {
				deg[pair[0]] += w
				deg[pair[1]] += w
			}
		}
		slices.SortFunc(active, func(a, b string) int {
			if c := cmp.Compare(deg[b], deg[a]); c != 0 {
				return c
			}
			return cmp.Compare(a, b)
		})
		active = active[:maxNodes]
		slices.Sort(active)
	}
	activeSet := make(map[string]bool, len(active))
	for _, d := range active {
		activeSet[d] = true
	}

	type edgeRow struct {
		from, to string
		weight   int
	}
	var filteredEdges []edgeRow
	for pair, w := range edges {
		if hubSet[pair[0]] || hubSet[pair[1]] {
			continue
		}
		if activeSet[pair[0]] && activeSet[pair[1]] {
			filteredEdges = append(filteredEdges, edgeRow{from: pair[0], to: pair[1], weight: w})
		}
	}
	slices.SortFunc(filteredEdges, func(a, b edgeRow) int {
		if c := cmp.Compare(b.weight, a.weight); c != 0 {
			return c
		}
		if c := cmp.Compare(a.from, b.from); c != 0 {
			return c
		}
		return cmp.Compare(a.to, b.to)
	})
	if len(filteredEdges) > maxEdges {
		filteredEdges = filteredEdges[:maxEdges]
	}

	if opts.Format == "mermaid" {
		var b strings.Builder
		b.WriteString("```mermaid\nflowchart TD\n")
		idMap := make(map[string]string, len(active))
		for i, d := range active {
			id := fmt.Sprintf("n%d", i+1) // Synthetic IDs prevent collisions with `end`/`class`/`subgraph`!
			idMap[d] = id
			fmt.Fprintf(&b, "    %s[\"%s\"]\n", id, sanitizeMermaidLabel(d))
		}
		for _, e := range filteredEdges {
			fmt.Fprintf(&b, "    %s --> %s\n", idMap[e.from], idMap[e.to])
		}
		b.WriteString("```\n")
		if len(hubs) > 0 {
			fmt.Fprintf(&b, "_Shared foundation (fan-in > 60%%): `%s`_\n", strings.Join(hubs, "`, `"))
		}
		return b.String()
	}

	// Default TTY/CLI format: crisp ASCII map (2x fewer tokens, renders cleanly in every terminal agent).
	var b strings.Builder
	b.WriteString("=== LOUP ARCHITECTURE MAP ===\n")
	outMap := make(map[string][]string)
	for _, e := range filteredEdges {
		outMap[e.from] = append(outMap[e.from], e.to)
	}
	for _, d := range active {
		deps := outMap[d]
		if len(deps) == 0 {
			fmt.Fprintf(&b, "  • %s\n", d)
		} else {
			fmt.Fprintf(&b, "  • %s -> %s\n", d, strings.Join(deps, ", "))
		}
	}
	if len(hubs) > 0 {
		fmt.Fprintf(&b, "  [shared foundation]: %s\n", strings.Join(hubs, ", "))
	}
	return b.String()
}

func filterScope(domains []string, edges map[[2]string]int, scope string) ([]string, map[[2]string]int) {
	scope = strings.Trim(strings.TrimSpace(scope), "/")
	inScope := make(map[string]bool)
	keep := make(map[string]bool)
	for _, d := range domains {
		if d == scope || strings.HasPrefix(d, scope+"/") {
			inScope[d] = true
			keep[d] = true
		}
	}
	// Include ONLY direct 1-hop neighbors of inScope (never cascade through already-added neighbors!).
	for pair := range edges {
		if inScope[pair[0]] {
			keep[pair[1]] = true
		}
		if inScope[pair[1]] {
			keep[pair[0]] = true
		}
	}
	var outD []string
	for _, d := range domains {
		if keep[d] {
			outD = append(outD, d)
		}
	}
	outE := make(map[[2]string]int)
	for pair, w := range edges {
		if keep[pair[0]] && keep[pair[1]] {
			outE[pair] = w
		}
	}
	return outD, outE
}

func sanitizeMermaidLabel(s string) string {
	r := strings.NewReplacer(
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
