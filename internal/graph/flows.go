package graph

import (
	"cmp"
	"path"
	"slices"
	"strings"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/model"
)

// FilterScopeDomains restricts (domains, edges) to domains matching `scope` (exact or `<scope>/` prefix)
// plus their direct 1-hop incoming/outgoing neighbor domains (without cascading).
func FilterScopeDomains(domains []string, edges map[[2]string]int, scope string) ([]string, map[[2]string]int) {
	scope = strings.Trim(strings.TrimSpace(scope), "/")
	if scope == "" {
		return domains, edges
	}
	inScope := make(map[string]bool)
	keep := make(map[string]bool)
	for _, d := range domains {
		if d == scope || strings.HasPrefix(d, scope+"/") || strings.HasPrefix(d, scope+".") {
			inScope[d] = true
			keep[d] = true
		}
	}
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

// ExecutionFlow holds a deterministic horizontal execution trace (routes -> handlers -> downstream domains -> tables)
// shared by Layer 5 `view` and `mapgen` without sibling cross-imports.
type ExecutionFlow struct {
	EntryRoutes  []string
	HandlerFiles []string
	Domains      []string
	Tables       []string
	Edges        [][2]string
}

// TraceExecutionFlow traces an end-to-end execution flow for a route, file, exported symbol, or domain query.
func (g *Graph) TraceExecutionFlow(query string) ExecutionFlow {
	var res ExecutionFlow
	if g == nil || strings.TrimSpace(query) == "" {
		return res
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

	// 1. Match Route nodes first (sorted & capped at <=3)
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
		res.EntryRoutes = append(res.EntryRoutes, rn.Name)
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
				if n.File == q || n.Domain == q || strings.HasPrefix(n.Domain, q+".") || strings.HasPrefix(n.File, q+"/") || strings.Contains(strings.ToLower(n.File), ql) {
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
		return res
	}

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
	for _, fid := range seedFiles {
		keptSeedSet[fid] = true
		res.HandlerFiles = append(res.HandlerFiles, g.Nodes[fid].File)
	}

	edgeSeen := make(map[[2]string]bool)
	addEdge := func(a, b string) {
		if a == "" || b == "" || a == b {
			return
		}
		k := [2]string{a, b}
		if !edgeSeen[k] {
			edgeSeen[k] = true
			res.Edges = append(res.Edges, k)
		}
	}
	for _, rn := range entryNodes {
		for _, fid := range routeFiles[rn.Name] {
			if keptSeedSet[fid] {
				addEdge(rn.Name, g.Nodes[fid].File)
			}
		}
	}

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
					res.Domains = append(res.Domains, dn.Domain)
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
	if len(res.Domains) > 4 {
		res.Domains = res.Domains[:4]
	}
	for t := range tableSet {
		res.Tables = append(res.Tables, "db:"+t)
	}
	slices.Sort(res.Tables)
	if len(res.Tables) > 3 {
		res.Tables = res.Tables[:3]
	}
	return res
}
