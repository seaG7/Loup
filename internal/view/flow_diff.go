package view

import (
	"cmp"
	"fmt"
	"path"
	"slices"
	"strings"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/graph"
	"github.com/seaG7/Loup/internal/model"
)

// FlowStep represents one stage in a horizontal execution flow trace.
type FlowStep struct {
	Kind  string `json:"kind"` // route | file | domain | table
	Label string `json:"label"`
}

// DiffSummaryInput carries changed paths and optional hidden co-change coupling pairs
// (passed from Layer 8 cmd/loup so Layer 5 view never imports analytics!).
type DiffSummaryInput struct {
	BaseRef         string
	HeadRef         string
	ChangedFiles    []string
	HiddenCoChanges [][2]string // optional non-import co-change pairs involving changed files
	Format          string      // ascii | mermaid
}

// RenderFlow traces an end-to-end horizontal execution flow (<= 10 nodes) for a route, CLI/file, or domain:
// Route/Entry -> Handler File -> Downstream Domains -> SQL Tables (works across all 202 languages!).
func RenderFlow(g *graph.Graph, query, format string) string {
	if g == nil || strings.TrimSpace(query) == "" {
		return "(no flow query provided)\n"
	}
	q := strings.TrimSpace(query)
	ql := strings.ToLower(q)

	var entryNodes []model.Node
	routeFiles := make(map[string][]uint32)
	var seedFiles []uint32
	seedFileSet := make(map[uint32]bool)
	addSeed := func(fid uint32) {
		if !seedFileSet[fid] {
			seedFileSet[fid] = true
			seedFiles = append(seedFiles, fid)
		}
	}

	// 1. Match Route nodes first (sorted & capped at <=3 so routes never starve handlers/domains/tables!)
	for _, n := range g.Nodes {
		if n.Kind == model.NodeRoute && (strings.EqualFold(n.Name, q) || strings.Contains(strings.ToLower(n.Name), ql)) {
			entryNodes = append(entryNodes, n)
		}
	}
	slices.SortFunc(entryNodes, func(a, b model.Node) int { return cmp.Compare(a.Name, b.Name) })
	if len(entryNodes) > 3 {
		entryNodes = entryNodes[:3]
	}
	for _, rn := range entryNodes {
		var rSeeds []uint32
		for _, e := range g.OutEdges(rn.ID, model.EdgeHandles) {
			if g.Nodes[e.To].Kind == model.NodeFile {
				addSeed(e.To)
				rSeeds = append(rSeeds, e.To)
			}
		}
		if rn.File != "" {
			if fid, ok := g.FileNodeID(rn.File); ok {
				addSeed(fid)
				if !slices.Contains(rSeeds, fid) {
					rSeeds = append(rSeeds, fid)
				}
			}
		}
		routeFiles[rn.Name] = rSeeds
	}

	// 2. Match exact file, symbol, or domain if no route matched
	if len(seedFiles) == 0 {
		for _, n := range g.Nodes {
			switch n.Kind {
			case model.NodeFile:
				if n.File == q || n.Domain == q || strings.HasPrefix(n.File, q+"/") || strings.Contains(strings.ToLower(n.File), ql) {
					addSeed(n.ID)
				}
			case model.NodeExportedSymbol:
				if strings.EqualFold(n.Name, q) {
					if fid, ok := g.FileNodeID(n.File); ok {
						addSeed(fid)
					}
				}
			}
		}
	}

	if len(seedFiles) == 0 && len(entryNodes) == 0 {
		return fmt.Sprintf("loup view --flow: no route, file, symbol, or domain matched %q\n", q)
	}

	// Rank handler seed files by real entrypoint/outgoing-flow score (NEVER pure A-Z, which picks helper files like args.go over main.go!).
	seedScore := func(fid uint32) int {
		fp := strings.ToLower(g.Nodes[fid].File)
		base := path.Base(fp)
		sc := 0
		if base == "main.go" || base == "index.ts" || base == "index.js" || base == "app.py" || base == "main.rs" {
			sc += 50
		}
		if strings.Contains(base, "handler") || strings.Contains(base, "route") || strings.Contains(base, "controller") || strings.HasPrefix(base, "cmd_") {
			sc += 20
		}
		curDom := g.Nodes[fid].Domain
		for _, e := range g.OutEdges(fid, model.EdgeImports) {
			if to := g.Nodes[e.To]; to.Kind == model.NodeFile && !astcore.IsTestFile(to.File) {
				if to.Domain != curDom {
					sc += 5
				} else {
					sc += 1
				}
			}
		}
		return sc
	}
	slices.SortFunc(seedFiles, func(a, b uint32) int {
		if c := cmp.Compare(seedScore(b), seedScore(a)); c != 0 {
			return c
		}
		return cmp.Compare(g.Nodes[a].File, g.Nodes[b].File)
	})
	if len(seedFiles) > 3 {
		seedFiles = seedFiles[:3]
	}
	keptSeedSet := make(map[uint32]bool, len(seedFiles))
	handlerFiles := make([]string, 0, len(seedFiles))
	for _, fid := range seedFiles {
		keptSeedSet[fid] = true
		handlerFiles = append(handlerFiles, g.Nodes[fid].File)
	}

	var flowEdges [][2]string
	edgeSeen := make(map[[2]string]bool)
	addEdge := func(a, b string) {
		if a == "" || b == "" || a == b {
			return
		}
		k := [2]string{a, b}
		if !edgeSeen[k] {
			edgeSeen[k] = true
			flowEdges = append(flowEdges, k)
		}
	}

	// Link each matched route strictly to ITS OWN handler file(s) (no Cartesian product!)
	for _, rn := range entryNodes {
		for _, fid := range routeFiles[rn.Name] {
			if keptSeedSet[fid] {
				addEdge(rn.Name, g.Nodes[fid].File)
			}
		}
	}

	// BFS forward along EdgeImports (up to 2 hops), keeping `anchorLabel` pointing to the emitted handler/domain
	// so intra-domain helper hops never leave downstream domains orphaned!
	type qItem struct {
		id          uint32
		hop         int
		anchorLabel string
	}
	visited := make(map[uint32]bool)
	var queue []qItem
	for _, fid := range seedFiles {
		visited[fid] = true
		queue = append(queue, qItem{id: fid, hop: 0, anchorLabel: g.Nodes[fid].File})
	}

	var domainsOrder []string
	domainSeen := make(map[string]bool)
	tableSet := make(map[string]struct{})

	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		curNode := g.Nodes[cur.id]

		for _, e := range g.OutEdges(cur.id, model.EdgeQueries) {
			tn := g.Nodes[e.To]
			if tn.Kind == model.NodeTable {
				tableSet[tn.Name] = struct{}{}
				addEdge(cur.anchorLabel, "db:"+tn.Name)
			}
		}
		if cur.hop >= 2 {
			continue
		}
		// Sort outgoing targets for deterministic BFS traversal
		outEdges := g.OutEdges(cur.id, model.EdgeImports)
		slices.SortFunc(outEdges, func(a, b model.Edge) int {
			return cmp.Compare(g.Nodes[a.To].File, g.Nodes[b.To].File)
		})
		for _, e := range outEdges {
			dn := g.Nodes[e.To]
			if dn.Kind != model.NodeFile {
				continue
			}
			nextAnchor := cur.anchorLabel
			if dn.Domain != "" && dn.Domain != curNode.Domain {
				if !domainSeen[dn.Domain] {
					domainSeen[dn.Domain] = true
					domainsOrder = append(domainsOrder, dn.Domain)
				}
				addEdge(cur.anchorLabel, dn.Domain)
				nextAnchor = dn.Domain
			}
			if !visited[e.To] {
				visited[e.To] = true
				queue = append(queue, qItem{id: e.To, hop: cur.hop + 1, anchorLabel: nextAnchor})
			}
		}
	}

	if len(domainsOrder) > 4 {
		domainsOrder = domainsOrder[:4]
	}

	tables := make([]string, 0, len(tableSet))
	for t := range tableSet {
		tables = append(tables, "db:"+t)
	}
	slices.Sort(tables)
	if len(tables) > 3 {
		tables = tables[:3]
	}

	// Build ordered <=10-node list
	var nodes []string
	nodeSet := make(map[string]bool)
	addNode := func(lbl string) {
		if lbl != "" && !nodeSet[lbl] && len(nodes) < 10 {
			nodeSet[lbl] = true
			nodes = append(nodes, lbl)
		}
	}
	for _, rn := range entryNodes {
		addNode(rn.Name)
	}
	for _, hf := range handlerFiles {
		addNode(hf)
	}
	for _, d := range domainsOrder {
		addNode(d)
	}
	for _, tb := range tables {
		addNode(tb)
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
		for _, pair := range flowEdges {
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
	if len(entryNodes) > 0 {
		names := make([]string, 0, len(entryNodes))
		for _, rn := range entryNodes {
			names = append(names, rn.Name)
		}
		fmt.Fprintf(&b, "  [Entry]   %s\n", strings.Join(names, ", "))
	}
	if len(handlerFiles) > 0 {
		fmt.Fprintf(&b, "  [Handler] %s\n", strings.Join(handlerFiles, ", "))
	}
	if len(domainsOrder) > 0 {
		fmt.Fprintf(&b, "  [Domains] %s\n", strings.Join(domainsOrder, ", "))
	}
	if len(tables) > 0 {
		cleanTables := make([]string, len(tables))
		for i, t := range tables {
			cleanTables[i] = strings.TrimPrefix(t, "db:")
		}
		fmt.Fprintf(&b, "  [Tables]  %s\n", strings.Join(cleanTables, ", "))
	}
	return b.String()
}

// RenderDiff renders a deterministic Diff & Blast-Radius Architecture Map ready for terminal chat or $GITHUB_STEP_SUMMARY.
func RenderDiff(g *graph.Graph, in DiffSummaryInput) string {
	if len(in.ChangedFiles) == 0 {
		return "=== LOUP DIFF MAP: 0 files changed ===\n"
	}

	changedDomainsSet := make(map[string]bool)
	for _, f := range in.ChangedFiles {
		changedDomainsSet[graph.InferDomain(f)] = true
	}
	changedDomains := make([]string, 0, len(changedDomainsSet))
	for d := range changedDomainsSet {
		changedDomains = append(changedDomains, d)
	}
	slices.Sort(changedDomains)

	var blast1, blast2 []string
	if g != nil {
		b1 := g.BlastRadius(in.ChangedFiles, 1)
		b2 := g.BlastRadius(in.ChangedFiles, 2)
		b1Set := make(map[string]bool)
		for _, f := range b1 {
			d := graph.InferDomain(f)
			if !changedDomainsSet[d] && !b1Set[d] {
				b1Set[d] = true
				blast1 = append(blast1, d)
			}
		}
		b2Set := make(map[string]bool)
		for _, f := range b2 {
			d := graph.InferDomain(f)
			if !changedDomainsSet[d] && !b1Set[d] && !b2Set[d] {
				b2Set[d] = true
				blast2 = append(blast2, d)
			}
		}
		// Rank blast1 & blast2 by DomainCentrality desc (never alphabetically drop critical hub dependents!)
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
		for _, d := range changedDomains[:min(len(changedDomains), 6)] {
			reg(d, "changed")
		}
		for _, d := range blast1[:min(len(blast1), 6)] {
			reg(d, "hop1")
		}
		for _, d := range blast2[:min(len(blast2), 4)] {
			reg(d, "hop2")
		}
		// Register hidden co-change partner domains so co-change arrows ALWAYS render cleanly!
		hasCoChange := false
		var coEdges [][2]string
		coSeen := make(map[[2]string]bool)
		for _, cc := range in.HiddenCoChanges[:min(len(in.HiddenCoChanges), 4)] {
			da, db := graph.InferDomain(cc[0]), graph.InferDomain(cc[1])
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
				// Keep only blast-propagating edges (dependents -> changed, hop2 -> hop1, or changed <-> changed).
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
		if len(changedDomains) > 8 {
			overflow = append(overflow, fmt.Sprintf("+%d changed", len(changedDomains)-8))
		}
		if len(blast1) > 8 {
			overflow = append(overflow, fmt.Sprintf("+%d 1-hop", len(blast1)-8))
		}
		if len(blast2) > 4 {
			overflow = append(overflow, fmt.Sprintf("+%d 2-hop", len(blast2)-4))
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
	fmt.Fprintf(&b, "  [Changed Domains]   %s\n", strings.Join(changedDomains[:min(len(changedDomains), 8)], ", "))
	if len(blast1) > 0 {
		fmt.Fprintf(&b, "  [1-Hop Blast]       %s\n", strings.Join(blast1[:min(len(blast1), 8)], ", "))
	}
	if len(blast2) > 0 {
		fmt.Fprintf(&b, "  [2-Hop Blast]       %s\n", strings.Join(blast2[:min(len(blast2), 8)], ", "))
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
