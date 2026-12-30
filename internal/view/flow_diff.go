package view

import (
	"cmp"
	"fmt"
	"slices"
	"strings"

	"github.com/seaG7/Loup/internal/graph"
)

// DiffSummaryInput carries changed paths and optional hidden co-change coupling pairs
// (passed from Layer 8 cmd/loup so Layer 5 view never imports analytics!).
type DiffSummaryInput struct {
	BaseRef         string
	HeadRef         string
	ChangedFiles    []string
	HiddenCoChanges [][2]string // optional non-import co-change pairs involving changed files
	Format          string      // ascii | mermaid
}

// RenderFlow traces an end-to-end horizontal execution flow (<= 10 nodes) for a route, CLI/file, or domain
// using the shared Layer-3 `graph.TraceExecutionFlow`.
func RenderFlow(g *graph.Graph, query, format string) string {
	if g == nil || strings.TrimSpace(query) == "" {
		return "(no flow query provided)\n"
	}
	q := strings.TrimSpace(query)
	flow := g.TraceExecutionFlow(q)
	if len(flow.EntryRoutes) == 0 && len(flow.HandlerFiles) == 0 {
		return fmt.Sprintf("loup map --flow: no route, file, symbol, or domain matched %q\n", q)
	}

	var nodes []string
	nodeSet := make(map[string]bool)
	// Reserve up to 2 of the 10 diagram slots for SQL tables so database sinks never get crowded out!
	tableReserve := min(2, len(flow.Tables))
	nonTableCap := 10 - tableReserve
	addNode := func(lbl string, limit int) {
		if lbl != "" && !nodeSet[lbl] && len(nodes) < limit {
			nodeSet[lbl] = true
			nodes = append(nodes, lbl)
		}
	}
	for _, rn := range flow.EntryRoutes {
		addNode(rn, nonTableCap)
	}
	for _, hf := range flow.HandlerFiles {
		addNode(hf, nonTableCap)
	}
	for _, d := range flow.Domains {
		addNode(d, nonTableCap)
	}
	for _, tb := range flow.Tables {
		addNode(tb, 10)
	}

	if format == "mermaid" {
		var b strings.Builder
		b.WriteString("```mermaid\nflowchart LR\n")
		idMap := make(map[string]string, len(nodes))
		for i, lbl := range nodes {
			id := fmt.Sprintf("f%d", i+1)
			idMap[lbl] = id
			if strings.HasPrefix(lbl, "db:") {
				fmt.Fprintf(&b, "    %s[(\"%s\")]\n", id, sanitizeMermaidLabel(strings.TrimPrefix(lbl, "db:")))
			} else {
				fmt.Fprintf(&b, "    %s[\"%s\"]\n", id, sanitizeMermaidLabel(lbl))
			}
		}
		for _, pair := range flow.Edges {
			u, okU := idMap[pair[0]]
			v, okV := idMap[pair[1]]
			if okU && okV {
				fmt.Fprintf(&b, "    %s --> %s\n", u, v)
			}
		}
		b.WriteString("```\n")
		return b.String()
	}

	var b strings.Builder
	fmt.Fprintf(&b, "=== LOUP EXECUTION FLOW: %s ===\n", q)
	if len(flow.EntryRoutes) > 0 {
		fmt.Fprintf(&b, "  [Entry]   %s\n", strings.Join(flow.EntryRoutes, ", "))
	}
	if len(flow.HandlerFiles) > 0 {
		fmt.Fprintf(&b, "  [Handler] %s\n", strings.Join(flow.HandlerFiles, ", "))
	}
	if len(flow.Domains) > 0 {
		fmt.Fprintf(&b, "  [Domains] %s\n", strings.Join(flow.Domains, ", "))
	}
	if len(flow.Tables) > 0 {
		cleanTables := make([]string, len(flow.Tables))
		for i, t := range flow.Tables {
			cleanTables[i] = strings.TrimPrefix(t, "db:")
		}
		fmt.Fprintf(&b, "  [Tables]  %s\n", strings.Join(cleanTables, ", "))
	}
	return b.String()
}

// RenderDiff renders a deterministic Diff & Blast-Radius Architecture Map ready for terminal chat or $GITHUB_STEP_SUMMARY.
// Uses g.FileDomain so Unity `.asmdef` assemblies and mixed monorepo units display exact manifest domain names!
func RenderDiff(g *graph.Graph, in DiffSummaryInput) string {
	if len(in.ChangedFiles) == 0 {
		return "=== LOUP DIFF MAP: 0 files changed ===\n"
	}

	changedDomainsSet := make(map[string]bool)
	for _, f := range in.ChangedFiles {
		changedDomainsSet[g.FileDomain(f)] = true
	}
	changedDomains := make([]string, 0, len(changedDomainsSet))
	for d := range changedDomainsSet {
		changedDomains = append(changedDomains, d)
	}
	slices.Sort(changedDomains)

	var blast1, blast2 []string
	if g != nil {
		b1 := g.SymbolBlastRadius(in.ChangedFiles, 1)
		b2 := g.SymbolBlastRadius(in.ChangedFiles, 2)
		b1Set := make(map[string]bool)
		for _, f := range b1 {
			d := g.FileDomain(f)
			if !changedDomainsSet[d] && !b1Set[d] {
				b1Set[d] = true
				blast1 = append(blast1, d)
			}
		}
		b2Set := make(map[string]bool)
		for _, f := range b2 {
			d := g.FileDomain(f)
			if !changedDomainsSet[d] && !b1Set[d] && !b2Set[d] {
				b2Set[d] = true
				blast2 = append(blast2, d)
			}
		}
		domCent := g.DomainCentrality()
		sortByCent := func(list []string) {
			slices.SortFunc(list, func(a, b string) int {
				if c := cmp.Compare(domCent[b], domCent[a]); c != 0 {
					return c
				}
				return cmp.Compare(a, b)
			})
		}
		sortByCent(blast1)
		sortByCent(blast2)
	}

	const maxChanged = 8
	const maxHop1 = 8
	const maxHop2 = 4

	if in.Format == "mermaid" {
		var b strings.Builder
		b.WriteString("```mermaid\nflowchart LR\n")
		idMap := make(map[string]string)
		nextID := 1
		reg := func(d, cls string) string {
			if id, ok := idMap[d]; ok {
				return id
			}
			id := fmt.Sprintf("d%d", nextID)
			nextID++
			idMap[d] = id
			fmt.Fprintf(&b, "    %s[\"%s\"]:::%s\n", id, sanitizeMermaidLabel(d), cls)
			return id
		}
		for _, d := range changedDomains[:min(len(changedDomains), maxChanged)] {
			reg(d, "changed")
		}
		for _, d := range blast1[:min(len(blast1), maxHop1)] {
			reg(d, "hop1")
		}
		for _, d := range blast2[:min(len(blast2), maxHop2)] {
			reg(d, "hop2")
		}
		hasCoChange := false
		var coEdges [][2]string
		coSeen := make(map[[2]string]bool)
		for _, cc := range in.HiddenCoChanges[:min(len(in.HiddenCoChanges), 4)] {
			da, db := g.FileDomain(cc[0]), g.FileDomain(cc[1])
			if da == db {
				continue
			}
			u := reg(da, "cochange")
			v := reg(db, "cochange")
			key := [2]string{u, v}
			if u > v {
				key = [2]string{v, u}
			}
			if !coSeen[key] {
				coSeen[key] = true
				coEdges = append(coEdges, key)
				hasCoChange = true
			}
		}
		if g != nil {
			_, domEdges := g.DomainEdges()
			changedSet := make(map[string]bool, len(changedDomains))
			for _, d := range changedDomains {
				changedSet[d] = true
			}
			hop1Set := make(map[string]bool, len(blast1))
			for _, d := range blast1 {
				hop1Set[d] = true
			}
			hop2Set := make(map[string]bool, len(blast2))
			for _, d := range blast2 {
				hop2Set[d] = true
			}
			edgePairs := make([][2]string, 0, len(domEdges))
			for pair := range domEdges {
				from, to := pair[0], pair[1]
				blastRelevant := (changedSet[from] && changedSet[to]) ||
					(hop1Set[from] && changedSet[to]) ||
					(hop2Set[from] && (hop1Set[to] || changedSet[to]))
				if !blastRelevant {
					continue
				}
				edgePairs = append(edgePairs, pair)
			}
			slices.SortFunc(edgePairs, func(a, b [2]string) int {
				if c := cmp.Compare(a[0], b[0]); c != 0 {
					return c
				}
				return cmp.Compare(a[1], b[1])
			})
			for _, pair := range edgePairs {
				u, okU := idMap[pair[0]]
				v, okV := idMap[pair[1]]
				if okU && okV {
					fmt.Fprintf(&b, "    %s --> %s\n", u, v)
				}
			}
		}
		for _, pair := range coEdges {
			fmt.Fprintf(&b, "    %s -.->|co-change| %s\n", pair[0], pair[1])
		}
		b.WriteString("    classDef changed stroke:#f59e0b,stroke-width:2.5px\n")
		b.WriteString("    classDef hop1 stroke:#0284c7,stroke-width:1.5px\n")
		b.WriteString("    classDef hop2 stroke:#64748b,stroke-dasharray:4 2\n")
		if hasCoChange {
			b.WriteString("    classDef cochange stroke:#a855f7,stroke-dasharray:5 3\n")
		}
		b.WriteString("```\n")
		var overflow []string
		if len(changedDomains) > maxChanged {
			overflow = append(overflow, fmt.Sprintf("+%d changed", len(changedDomains)-maxChanged))
		}
		if len(blast1) > maxHop1 {
			overflow = append(overflow, fmt.Sprintf("+%d 1-hop", len(blast1)-maxHop1))
		}
		if len(blast2) > maxHop2 {
			overflow = append(overflow, fmt.Sprintf("+%d 2-hop", len(blast2)-maxHop2))
		}
		if len(overflow) > 0 {
			fmt.Fprintf(&b, "_Omitted for readability: %s domain(s)_\n", strings.Join(overflow, ", "))
		}
		return b.String()
	}

	var b strings.Builder
	scope := "WORKING_TREE"
	if in.BaseRef != "" && in.HeadRef != "" {
		scope = in.BaseRef + ".." + in.HeadRef
	}
	fmt.Fprintf(&b, "=== LOUP DIFF & BLAST MAP (%s | %d file(s)) ===\n", scope, len(in.ChangedFiles))
	fmt.Fprintf(&b, "  [Changed Domains]   %s\n", strings.Join(changedDomains[:min(len(changedDomains), maxChanged)], ", "))
	if len(blast1) > 0 {
		fmt.Fprintf(&b, "  [1-Hop Blast]       %s\n", strings.Join(blast1[:min(len(blast1), maxHop1)], ", "))
	}
	if len(blast2) > 0 {
		fmt.Fprintf(&b, "  [2-Hop Blast]       %s\n", strings.Join(blast2[:min(len(blast2), maxHop2)], ", "))
	}
	if len(in.HiddenCoChanges) > 0 {
		var pairs []string
		for _, cc := range in.HiddenCoChanges[:min(len(in.HiddenCoChanges), 4)] {
			pairs = append(pairs, cc[0]+" <-> "+cc[1])
		}
		fmt.Fprintf(&b, "  [Hidden Co-Change]  %s\n", strings.Join(pairs, "; "))
	}
	return b.String()
}
