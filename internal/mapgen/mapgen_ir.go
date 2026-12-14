package mapgen

import (
	"cmp"
	"encoding/json"
	"fmt"
	"path"
	"slices"
	"strings"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/graph"
	"github.com/seaG7/Loup/internal/layout"
	"github.com/seaG7/Loup/internal/model"
)

const maxMapIRBytes = 2 * 1024 * 1024 // Hard 2 MiB JSON cap for instant offline map.html load

// SubsystemFrame groups domains into a collapsible compound container on the Overview canvas.
type SubsystemFrame struct {
	ID      string   `json:"id"`
	Label   string   `json:"label"`
	Domains []string `json:"domains"`
}

// SymbolEdgeIR is a Level-2 call/inheritance edge between symbols inside or touching a domain.
type SymbolEdgeIR struct {
	FromFile string `json:"from_file"`
	FromSym  string `json:"from_sym"`
	ToFile   string `json:"to_file"`
	ToSym    string `json:"to_sym"`
	Kind     string `json:"kind"`
}

// FlowStepEdge is one ordered directed hop in a FlowTrace walkthrough.
type FlowStepEdge struct {
	Step  int    `json:"step"`
	From  string `json:"from"`
	To    string `json:"to"`
	Label string `json:"label,omitempty"`
}

// normalizeIDEScheme strictly allowlists supported local IDE URI schemes.
func normalizeIDEScheme(ide string) string {
	switch strings.ToLower(strings.TrimSpace(ide)) {
	case "cursor":
		return "cursor"
	case "zed":
		return "zed"
	case "idea", "intellij", "goland", "webstorm":
		return "idea"
	default:
		return "vscode"
	}
}

// buildSubsystems groups laid-out core domains into collapsible compound containers.
// Prefers clear directory-prefix groups (>= 2 domains); falls back to pure-Go Leiden clusters.
func buildSubsystems(g *graph.Graph, res layout.Result) []SubsystemFrame {
	if len(res.Nodes) < 3 {
		return nil
	}
	coreSet := make(map[string]bool, len(res.Nodes))
	for _, n := range res.Nodes {
		coreSet[n.ID] = true
	}

	// 1. Try top-level prefix grouping (e.g., internal/*, cmd/*, pkg/*, services/*)
	byPrefix := make(map[string][]string)
	for _, n := range res.Nodes {
		if idx := strings.IndexByte(n.ID, '/'); idx > 0 {
			pre := n.ID[:idx]
			byPrefix[pre] = append(byPrefix[pre], n.ID)
		}
	}
	// If prefix grouping creates >= 2 distinct non-trivial groups (not just one giant `internal/`), use it.
	var prefixFrames []SubsystemFrame
	for pre, doms := range byPrefix {
		if len(doms) >= 2 && len(doms) < len(res.Nodes) {
			slices.Sort(doms)
			prefixFrames = append(prefixFrames, SubsystemFrame{
				ID:      "sub:" + pre,
				Label:   pre + "/",
				Domains: doms,
			})
		}
	}
	if len(prefixFrames) >= 2 {
		slices.SortFunc(prefixFrames, func(a, b SubsystemFrame) int { return cmp.Compare(a.ID, b.ID) })
		return prefixFrames
	}

	// 2. Otherwise project Leiden functional clusters onto core domains.
	if g == nil {
		return nil
	}
	clusters := g.FunctionalClusters()
	var frames []SubsystemFrame
	usedDom := make(map[string]bool)
	for _, cl := range clusters {
		domSet := make(map[string]bool)
		for _, f := range cl.Files {
			d := graph.InferDomain(f)
			if coreSet[d] && !usedDom[d] {
				domSet[d] = true
			}
		}
		if len(domSet) < 2 || len(domSet) >= len(res.Nodes) {
			continue
		}
		doms := make([]string, 0, len(domSet))
		for d := range domSet {
			doms = append(doms, d)
			usedDom[d] = true
		}
		slices.Sort(doms)
		lbl := cl.Label
		if lbl == "" {
			lbl = cl.ID
		}
		frames = append(frames, SubsystemFrame{
			ID:      "cluster:" + cl.ID,
			Label:   lbl,
			Domains: doms,
		})
	}
	slices.SortFunc(frames, func(a, b SubsystemFrame) int { return cmp.Compare(a.ID, b.ID) })
	return frames
}

// buildSymbolEdgesByDomain extracts Level-2 call/inheritance edges per domain, scoped to
// active scope/diff domains (or top 8 domains by centrality), hard-capped at 250 edges/domain.
func buildSymbolEdgesByDomain(g *graph.Graph, scope string, changedDoms map[string]bool, domCent map[string]float64) map[string][]SymbolEdgeIR {
	if g == nil {
		return nil
	}
	allowed := make(map[string]bool)
	if scope != "" {
		sc := strings.Trim(strings.TrimSpace(scope), "/")
		for d := range domCent {
			if d == sc || strings.HasPrefix(d, sc+"/") {
				allowed[d] = true
			}
		}
	}
	for d := range changedDoms {
		allowed[d] = true
	}
	if len(allowed) == 0 {
		type dc struct {
			d string
			c float64
		}
		var ranked []dc
		for d, c := range domCent {
			ranked = append(ranked, dc{d: d, c: c})
		}
		slices.SortFunc(ranked, func(a, b dc) int {
			if c := cmp.Compare(b.c, a.c); c != 0 {
				return c
			}
			return cmp.Compare(a.d, b.d)
		})
		for _, r := range ranked[:min(len(ranked), 8)] {
			allowed[r.d] = true
		}
	}

	out := make(map[string][]SymbolEdgeIR)
	seen := make(map[string]map[string]bool)
	for _, e := range g.Edges {
		if e.Kind != model.EdgeCalls && e.Kind != model.EdgeExtends {
			continue
		}
		u := g.Nodes[e.From]
		v := g.Nodes[e.To]
		if u.File == "" || v.File == "" || u.Name == "" || v.Name == "" {
			continue
		}
		if astcore.IsTestFile(u.File) || astcore.IsTestFile(v.File) {
			continue
		}
		du := graph.InferDomain(u.File)
		dv := graph.InferDomain(v.File)
		kind := "calls"
		if e.Kind == model.EdgeExtends {
			kind = "extends"
		}
		edge := SymbolEdgeIR{
			FromFile: u.File,
			FromSym:  u.Name,
			ToFile:   v.File,
			ToSym:    v.Name,
			Kind:     kind,
		}
		key := u.File + "#" + u.Name + "->" + v.File + "#" + v.Name + ":" + kind
		for _, d := range []string{du, dv} {
			if !allowed[d] {
				continue
			}
			if seen[d] == nil {
				seen[d] = make(map[string]bool)
			}
			if seen[d][key] {
				continue
			}
			seen[d][key] = true
			out[d] = append(out[d], edge)
		}
	}
	for d, list := range out {
		slices.SortFunc(list, func(a, b SymbolEdgeIR) int {
			if c := cmp.Compare(a.FromFile, b.FromFile); c != 0 {
				return c
			}
			if c := cmp.Compare(a.FromSym, b.FromSym); c != 0 {
				return c
			}
			if c := cmp.Compare(a.ToFile, b.ToFile); c != 0 {
				return c
			}
			return cmp.Compare(a.ToSym, b.ToSym)
		})
		if len(list) > 250 {
			list = list[:250]
		}
		out[d] = list
	}
	return out
}

// computeDiffEdges compares baseGraph and headGraph domain edges to surface +NEW and -REMOVED edges.
func computeDiffEdges(baseGraph, headGraph *graph.Graph, visible map[string]bool) (added [][2]string, removed [][2]string) {
	if baseGraph == nil || headGraph == nil {
		return nil, nil
	}
	_, baseEdges := baseGraph.DomainEdges()
	_, headEdges := headGraph.DomainEdges()
	for pair := range headEdges {
		if baseEdges[pair] == 0 && (len(visible) == 0 || (visible[pair[0]] && visible[pair[1]])) {
			added = append(added, pair)
		}
	}
	for pair := range baseEdges {
		if headEdges[pair] == 0 && (len(visible) == 0 || (visible[pair[0]] && visible[pair[1]])) {
			removed = append(removed, pair)
		}
	}
	sortPairs := func(ps [][2]string) {
		slices.SortFunc(ps, func(a, b [2]string) int {
			if c := cmp.Compare(a[0], b[0]); c != 0 {
				return c
			}
			return cmp.Compare(a[1], b[1])
		})
	}
	sortPairs(added)
	sortPairs(removed)
	return added, removed
}

// buildFlowSteps computes ordered FlowStepEdge hops from seed domains along the domain dependency graph.
func buildFlowSteps(seedDoms []string, allowedDoms map[string]bool, domAdj map[string][]string) []FlowStepEdge {
	if len(seedDoms) == 0 {
		return nil
	}
	visited := make(map[string]bool, len(seedDoms))
	q := make([]string, 0, len(seedDoms))
	for _, d := range seedDoms {
		if allowedDoms[d] && !visited[d] {
			visited[d] = true
			q = append(q, d)
		}
	}
	slices.Sort(q)
	var steps []FlowStepEdge
	stepNum := 1
	for len(q) > 0 && len(steps) < 16 {
		var next []string
		for _, u := range q {
			if len(steps) >= 16 {
				break
			}
			for _, v := range domAdj[u] {
				if !allowedDoms[v] || visited[v] {
					continue
				}
				visited[v] = true
				steps = append(steps, FlowStepEdge{
					Step:  stepNum,
					From:  u,
					To:    v,
					Label: path.Base(u) + " -> " + path.Base(v),
				})
				stepNum++
				next = append(next, v)
				if len(steps) >= 16 {
					break
				}
			}
		}
		q = next
	}
	return steps
}

// capMapIRSize enforces the strict 2 MiB JSON payload cap via deterministic progressive shedding.
func capMapIRSize(ir MapIR, maxBytes int) ([]byte, error) {
	if maxBytes <= 0 {
		maxBytes = maxMapIRBytes
	}
	raw, err := json.Marshal(ir)
	if err != nil {
		return nil, fmt.Errorf("marshal map IR: %w", err)
	}
	if len(raw) <= maxBytes {
		return raw, nil
	}

	// Copy card slices before progressive mutation so caller's slices are untouched.
	cloneCards := func(src []DomainCard) []DomainCard {
		dst := make([]DomainCard, len(src))
		copy(dst, src)
		return dst
	}
	ir.Nodes = cloneCards(ir.Nodes)
	ir.CompositionRoots = cloneCards(ir.CompositionRoots)
	ir.SharedFoundations = cloneCards(ir.SharedFoundations)

	allCardSlices := func() [][]DomainCard {
		return [][]DomainCard{ir.Nodes, ir.CompositionRoots, ir.SharedFoundations}
	}

	// Stage 1: shed SymbolEdges on unchanged domains, then all SymbolEdges.
	for _, sl := range allCardSlices() {
		for i := range sl {
			if sl[i].DiffStatus == "" {
				sl[i].SymbolEdges = nil
			}
		}
	}
	if raw, err = json.Marshal(ir); err == nil && len(raw) <= maxBytes {
		return raw, nil
	}
	for _, sl := range allCardSlices() {
		for i := range sl {
			sl[i].SymbolEdges = nil
		}
	}
	if raw, err = json.Marshal(ir); err == nil && len(raw) <= maxBytes {
		return raw, nil
	}

	// Stage 2: trim TopSymbols & cap Files to top 15 + InternalEdges to 25.
	for _, sl := range allCardSlices() {
		for i := range sl {
			if len(sl[i].InternalEdges) > 25 {
				sl[i].InternalEdges = sl[i].InternalEdges[:25]
			}
			if len(sl[i].Files) > 15 {
				sl[i].TruncatedFiles += len(sl[i].Files) - 15
				fc := make([]FileCard, 15)
				copy(fc, sl[i].Files[:15])
				sl[i].Files = fc
			} else if len(sl[i].Files) > 0 {
				fc := make([]FileCard, len(sl[i].Files))
				copy(fc, sl[i].Files)
				sl[i].Files = fc
			}
			for j := range sl[i].Files {
				if len(sl[i].Files[j].TopSymbols) > 4 {
					sl[i].Files[j].TopSymbols = sl[i].Files[j].TopSymbols[:4]
				}
			}
		}
	}
	if raw, err = json.Marshal(ir); err == nil && len(raw) <= maxBytes {
		return raw, nil
	}

	// Stage 3: shed remaining file detail & KB summaries so JSON ALWAYS fits <= maxBytes.
	for _, sl := range allCardSlices() {
		for i := range sl {
			sl[i].InternalEdges = nil
			for j := range sl[i].Files {
				sl[i].Files[j].TopSymbols = nil
				sl[i].Files[j].Routes = nil
				sl[i].Files[j].Tables = nil
			}
			if len(sl[i].Files) > 8 {
				sl[i].TruncatedFiles += len(sl[i].Files) - 8
				sl[i].Files = sl[i].Files[:8]
			}
			if len(sl[i].KBNotes) > 0 {
				notes := make([]KBNoteRef, len(sl[i].KBNotes))
				copy(notes, sl[i].KBNotes)
				for j := range notes {
					notes[j].Summary = ""
				}
				sl[i].KBNotes = notes
			}
		}
	}
	if raw, err = json.Marshal(ir); err == nil && len(raw) <= maxBytes {
		return raw, nil
	}

	// Stage 4: shed non-essential metadata slices (remaining Files, KBNotes, SigDeltas, Rules, Flows, CoChanges).
	ir.ImpactedTests = nil
	ir.CoChanges = nil
	ir.Flows = nil
	ir.Subsystems = nil
	for _, sl := range allCardSlices() {
		for i := range sl {
			sl[i].TruncatedFiles += len(sl[i].Files)
			sl[i].Files = nil
			sl[i].KBNotes = nil
			sl[i].SigDeltas = nil
			sl[i].ToxicFiles = nil
			sl[i].Rules = nil
			sl[i].Summary = ""
		}
	}
	if raw, err = json.Marshal(ir); err == nil && len(raw) <= maxBytes {
		return raw, nil
	}

	// Stage 5: drop transitive/non-primary edges from AllEdges & trim Health detail.
	ir.AllEdges = slices.Clone(ir.Edges)
	ir.DiffAddedEdges = nil
	ir.DiffRemovedEdges = nil
	ir.Health = nil
	if raw, err = json.Marshal(ir); err == nil && len(raw) <= maxBytes {
		return raw, nil
	}

	// Stage 6: simplify edge polylines to 2 endpoints, then cap edges if still over budget.
	simplifyEdges := func(es []layout.LayoutEdge) []layout.LayoutEdge {
		cp := slices.Clone(es)
		for i := range cp {
			if len(cp[i].Points) > 2 {
				cp[i].Points = [][2]float64{cp[i].Points[0], cp[i].Points[len(cp[i].Points)-1]}
			}
		}
		return cp
	}
	ir.Edges = simplifyEdges(ir.Edges)
	ir.AllEdges = ir.Edges
	raw, err = json.Marshal(ir)
	if err != nil {
		return nil, fmt.Errorf("marshal capped map IR: %w", err)
	}
	if len(raw) > maxBytes {
		ir.Edges = nil
		ir.AllEdges = nil
		raw, err = json.Marshal(ir)
		if err != nil {
			return nil, fmt.Errorf("marshal minimal map IR: %w", err)
		}
	}
	if len(raw) > maxBytes {
		return nil, fmt.Errorf("map IR (%d bytes) exceeds hard cap %d bytes even after progressive shedding", len(raw), maxBytes)
	}
	return raw, nil
}

func buildFlowsForMap(g *graph.Graph, res layout.Result, limit int) []FlowTrace {
	var routes []model.Node
	for _, n := range g.Nodes {
		if n.Kind == model.NodeRoute {
			routes = append(routes, n)
		}
	}
	slices.SortFunc(routes, func(a, b model.Node) int { return cmp.Compare(a.Name, b.Name) })
	if len(routes) > limit {
		routes = routes[:limit]
	}

	domAdj := make(map[string][]string)
	for _, e := range res.AllEdges {
		if e.From != "" && e.To != "" && e.From != e.To && !slices.Contains(domAdj[e.From], e.To) {
			domAdj[e.From] = append(domAdj[e.From], e.To)
		}
	}
	for d := range domAdj {
		slices.Sort(domAdj[d])
	}

	traceFromFiles := func(seeds []uint32) ([]string, []string, []FlowStepEdge) {
		doms := make(map[string]bool)
		tbls := make(map[string]bool)
		visited := make(map[uint32]bool, len(seeds))
		var seedDoms []string
		var q []uint32
		for _, fid := range seeds {
			if !visited[fid] {
				visited[fid] = true
				q = append(q, fid)
				if d := g.Nodes[fid].Domain; d != "" && !slices.Contains(seedDoms, d) {
					seedDoms = append(seedDoms, d)
				}
			}
		}
		hops := 0
		for len(q) > 0 && hops < 3 {
			var next []uint32
			for _, u := range q {
				un := g.Nodes[u]
				if un.Domain != "" {
					doms[un.Domain] = true
				}
				for _, e := range g.OutEdges(u, model.EdgeQueries) {
					if g.Nodes[e.To].Kind == model.NodeTable {
						tbls[g.Nodes[e.To].Name] = true
					}
				}
				for _, e := range g.OutEdges(u, model.EdgeImports) {
					if g.Nodes[e.To].Kind == model.NodeFile && !visited[e.To] {
						visited[e.To] = true
						next = append(next, e.To)
					}
				}
			}
			q = next
			hops++
		}
		domList := make([]string, 0, len(doms))
		for d := range doms {
			domList = append(domList, d)
		}
		slices.Sort(domList)
		tblList := make([]string, 0, len(tbls))
		for tb := range tbls {
			tblList = append(tblList, tb)
		}
		slices.Sort(tblList)
		steps := buildFlowSteps(seedDoms, doms, domAdj)
		return domList, tblList, steps
	}

	var out []FlowTrace
	for _, rn := range routes {
		var seeds []uint32
		if rn.File != "" {
			if fid, ok := g.FileNodeID(rn.File); ok {
				seeds = append(seeds, fid)
			}
		}
		for _, e := range g.OutEdges(rn.ID, model.EdgeHandles) {
			if g.Nodes[e.To].Kind == model.NodeFile {
				seeds = append(seeds, e.To)
			}
		}
		domList, tblList, steps := traceFromFiles(seeds)
		if len(domList) > 0 {
			out = append(out, FlowTrace{
				ID:      rn.CanonicalID,
				Label:   rn.Name,
				Domains: domList,
				Steps:   steps,
				Tables:  tblList,
			})
		}
	}
	if len(out) > 0 {
		return out
	}

	var entryDoms []string
	seenDom := make(map[string]bool)
	for _, r := range res.CompositionRoots {
		if !seenDom[r.ID] {
			seenDom[r.ID] = true
			entryDoms = append(entryDoms, r.ID)
		}
	}
	for _, n := range res.Nodes {
		if (n.Layer == 0 || strings.HasPrefix(n.ID, "cmd/")) && n.OutDegree > 0 && !seenDom[n.ID] {
			seenDom[n.ID] = true
			entryDoms = append(entryDoms, n.ID)
		}
	}
	slices.Sort(entryDoms)
	if len(entryDoms) > limit {
		entryDoms = entryDoms[:limit]
	}

	filesInDom := make(map[string][]uint32)
	for _, n := range g.Nodes {
		if n.Kind == model.NodeFile && !astcore.IsTestFile(n.File) && seenDom[n.Domain] {
			filesInDom[n.Domain] = append(filesInDom[n.Domain], n.ID)
		}
	}
	for _, d := range entryDoms {
		domList, tblList, steps := traceFromFiles(filesInDom[d])
		if len(domList) >= 2 {
			out = append(out, FlowTrace{
				ID:      "entry:" + d,
				Label:   "entry: " + d,
				Domains: domList,
				Steps:   steps,
				Tables:  tblList,
			})
		}
	}
	return out
}

func filterScopeDomains(domains []string, edges map[[2]string]int, scope string) ([]string, map[[2]string]int) {
	scope = strings.Trim(strings.TrimSpace(scope), "/")
	inScope := make(map[string]bool)
	keep := make(map[string]bool)
	for _, d := range domains {
		if d == scope || strings.HasPrefix(d, scope+"/") {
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
