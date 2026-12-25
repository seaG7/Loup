package graph

import (
	"cmp"
	"fmt"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/model"
)

// AttachDocs populates NodeDocSection nodes and EdgeDocuments edges directly in the CSR graph
// using strictly Layer-0 model DTOs (zero Layer 4 docindex dependency — preserves 8-layer DAG!).
func (g *Graph) AttachDocs(sections []model.DocSection, notes []model.KBNote) {
	if g == nil || (len(sections) == 0 && len(notes) == 0) {
		return
	}

	// Build fast lookup tables for existing code nodes in the graph.
	symNodes := make(map[string][]uint32)
	routeNodes := make(map[string]uint32)
	tableNodes := make(map[string]uint32)
	fileList := make([]string, 0, len(g.byFile))
	for p := range g.byFile {
		fileList = append(fileList, p)
	}
	slices.Sort(fileList)

	for _, n := range g.Nodes {
		switch n.Kind {
		case model.NodeExportedSymbol:
			symNodes[n.Name] = append(symNodes[n.Name], n.ID)
			if n.File != "" {
				symNodes[n.File+"#"+n.Name] = append(symNodes[n.File+"#"+n.Name], n.ID)
			}
		case model.NodeRoute:
			routeNodes[strings.ToLower(n.Name)] = n.ID
		case model.NodeTable:
			tableNodes[strings.ToLower(n.Name)] = n.ID
		}
	}

	edgeSeen := make(map[[3]uint32]struct{}, len(g.Edges))
	for _, e := range g.Edges {
		edgeSeen[[3]uint32{e.From, e.To, uint32(e.Kind)}] = struct{}{}
	}
	addDocEdge := func(from, to uint32, conf model.EdgeConfidence) {
		k := [3]uint32{from, to, uint32(model.EdgeDocuments)}
		if _, exists := edgeSeen[k]; exists {
			return
		}
		edgeSeen[k] = struct{}{}
		g.Edges = append(g.Edges, model.Edge{
			From:       from,
			To:         to,
			Kind:       model.EdgeDocuments,
			Confidence: conf,
		})
	}

	linkPathOrGlob := func(docID uint32, pattern string, conf model.EdgeConfidence) {
		pat := strings.TrimPrefix(strings.ReplaceAll(filepath.ToSlash(strings.TrimSpace(pattern)), `\`, "/"), "./")
		if pat == "" {
			return
		}
		if fid, ok := g.byFile[pat]; ok {
			addDocEdge(docID, fid, conf)
			return
		}
		prefix := strings.TrimSuffix(pat, "/")
		hasGlob := strings.ContainsAny(pat, "*?[")
		if hasGlob {
			// Skip zero-literal-segment repo-wide catchall globs (`*`, `**`, `**/*`, `*.go`)
			// so catchall notes don't attach EdgeDocuments to every file and pollute `loup ctx --task`.
			litSegs := 0
			for part := range strings.SplitSeq(strings.Trim(pat, "/"), "/") {
				if part != "" && part != "." && !strings.ContainsAny(part, "*?[") {
					litSegs++
				}
			}
			if litSegs == 0 {
				return
			}
		} else if prefix == "" || prefix == "." {
			return
		}
		for _, fp := range fileList {
			if (!hasGlob && (fp == prefix || strings.HasPrefix(fp, prefix+"/"))) || (hasGlob && MatchGlobPath(pat, fp)) {
				addDocEdge(docID, g.byFile[fp], conf)
			}
		}
	}

	// 1. Attach KBNotes as first-class NodeDocSection vertices (keyed by unique File path so duplicate IDs never collide!)
	for _, note := range notes {
		cid := "kb:" + cmp.Or(note.File, note.ID)
		docID := g.addNode(model.Node{
			CanonicalID: cid,
			Kind:        model.NodeDocSection,
			Name:        cmp.Or(note.Title, note.ID),
			File:        note.File,
			Domain:      InferDomain(note.File),
		})
		for _, p := range note.AppliesPaths {
			linkPathOrGlob(docID, p, model.ConfManifest)
		}
		for _, sym := range note.AppliesSyms {
			normSym := strings.ReplaceAll(strings.TrimSpace(sym), `\`, "/")
			if ids, ok := symNodes[normSym]; ok {
				for _, tid := range ids {
					addDocEdge(docID, tid, model.ConfExact)
					if f := g.Nodes[tid].File; f != "" {
						if fid, ok := g.byFile[f]; ok {
							addDocEdge(docID, fid, model.ConfExact)
						}
					}
				}
			} else if filePart, _, hasHash := strings.Cut(normSym, "#"); hasHash {
				filePart = strings.TrimPrefix(filePart, "./")
				if fid, ok := g.byFile[filePart]; ok {
					addDocEdge(docID, fid, model.ConfAST)
				}
			}
		}
		for _, rt := range note.AppliesRoutes {
			if tid, ok := routeNodes[strings.ToLower(strings.TrimSpace(rt))]; ok {
				addDocEdge(docID, tid, model.ConfExact)
			}
		}
		for _, tbl := range note.AppliesTables {
			if tid, ok := tableNodes[strings.ToLower(strings.TrimSpace(tbl))]; ok {
				addDocEdge(docID, tid, model.ConfExact)
			}
		}
	}

	// 2. Attach Markdown DocSections (keyed by unique File + StartLine so non-ASCII headings never collide!)
	for _, sec := range sections {
		cid := fmt.Sprintf("doc:%s#L%d", sec.SourceFile, sec.StartLine)
		docID := g.addNode(model.Node{
			CanonicalID: cid,
			Kind:        model.NodeDocSection,
			Name:        sec.Heading,
			File:        sec.SourceFile,
			StartLine:   uint32(max(0, sec.StartLine)),
			EndLine:     uint32(max(0, sec.EndLine)),
			Domain:      InferDomain(sec.SourceFile),
		})
		for _, sc := range sec.ExplicitScopes {
			linkPathOrGlob(docID, sc, model.ConfManifest)
		}
		for _, rp := range sec.ReferencedPath {
			linkPathOrGlob(docID, rp, model.ConfAST)
		}
		for _, sym := range sec.ReferencedSyms {
			if ids, ok := symNodes[sym]; ok && len(ids) <= 4 {
				for _, tid := range ids {
					addDocEdge(docID, tid, model.ConfAST)
				}
			}
		}
	}

	g.buildCSR()
}

// DocsForFile returns sorted CanonicalIDs of NodeDocSection/KB nodes linked to relPath via EdgeDocuments.
func (g *Graph) DocsForFile(relPath string) []string {
	if g == nil {
		return nil
	}
	fid, ok := g.FileNodeID(relPath)
	if !ok {
		return nil
	}
	seen := make(map[string]struct{})
	for _, e := range g.InEdges(fid, model.EdgeDocuments) {
		n := g.Nodes[e.From]
		if n.Kind == model.NodeDocSection {
			seen[n.CanonicalID] = struct{}{}
		}
	}
	out := make([]string, 0, len(seen))
	for id := range seen {
		out = append(out, id)
	}
	slices.Sort(out)
	return out
}

// PersonalizedCentrality computes deterministic Query-Personalized PageRank (PPR) teleporting onto seed files
// and their immediate 1-hop non-test neighbors (test files excluded unless explicitly seeded).
func (g *Graph) PersonalizedCentrality(seeds []string) map[string]float64 {
	if g == nil || len(g.byFile) == 0 {
		return nil
	}
	if len(seeds) == 0 {
		return g.FileCentrality()
	}

	explicitSeed := make(map[uint32]bool, len(seeds))
	for _, s := range seeds {
		if id, ok := g.FileNodeID(s); ok {
			explicitSeed[id] = true
		}
	}
	if len(explicitSeed) == 0 {
		return g.FileCentrality()
	}

	included := make(map[uint32]bool, len(g.byFile))
	fileIDs := make([]uint32, 0, len(g.byFile))
	for p, id := range g.byFile {
		if astcore.IsTestFile(p) && !explicitSeed[id] {
			continue
		}
		included[id] = true
		fileIDs = append(fileIDs, id)
	}
	slices.Sort(fileIDs)

	seedWeights := make(map[uint32]float64)
	for _, id := range fileIDs {
		if !explicitSeed[id] {
			continue
		}
		seedWeights[id] += 1.0
		for _, e := range g.OutEdges(id, model.EdgeImports) {
			if included[e.To] && e.To != id {
				seedWeights[e.To] += 0.25
			}
		}
		for _, e := range g.InEdges(id, model.EdgeImports) {
			if included[e.From] && e.From != id {
				seedWeights[e.From] += 0.25
			}
		}
	}

	seedIDs := make([]uint32, 0, len(seedWeights))
	for id := range seedWeights {
		seedIDs = append(seedIDs, id)
	}
	slices.Sort(seedIDs)

	var totalSeed float64
	for _, id := range seedIDs {
		totalSeed += seedWeights[id]
	}
	for _, id := range seedIDs {
		seedWeights[id] /= totalSeed
	}

	// Precompute weighted undirected non-test neighbors (Aider-grade symbol-reference weights + import fallback!)
	type wNbr struct {
		id uint32
		w  float64
	}
	adj := make(map[uint32][]wNbr, len(fileIDs))
	adjSum := make(map[uint32]float64, len(fileIDs))
	for _, u := range fileIDs {
		weights := make(map[uint32]float64)
		for v, sw := range g.symFileOut[u] {
			if included[v] && v != u {
				weights[v] += sw * 2.0
			}
		}
		for _, v := range g.symFileIn[u] {
			if included[v] && v != u {
				sw := g.symFileOut[v][u]
				if sw <= 0 {
					sw = 0.5
				}
				weights[v] += sw * 1.5
			}
		}
		for _, e := range g.OutEdges(u, model.EdgeImports) {
			if included[e.To] && e.To != u {
				weights[e.To] += 0.35
			}
		}
		for _, e := range g.InEdges(u, model.EdgeImports) {
			if included[e.From] && e.From != u {
				weights[e.From] += 0.35
			}
		}
		if len(weights) > 0 {
			nbrs := make([]wNbr, 0, len(weights))
			tot := 0.0
			for v, w := range weights {
				nbrs = append(nbrs, wNbr{id: v, w: w})
				tot += w
			}
			slices.SortFunc(nbrs, func(a, b wNbr) int { return cmp.Compare(a.id, b.id) })
			adj[u] = nbrs
			adjSum[u] = tot
		}
	}

	rank := make(map[uint32]float64, len(fileIDs))
	next := make(map[uint32]float64, len(fileIDs))
	for _, id := range fileIDs {
		rank[id] = seedWeights[id]
	}

	const damping = 0.85
	for range 15 {
		for _, id := range fileIDs {
			next[id] = (1.0 - damping) * seedWeights[id]
		}
		for _, u := range fileIDs {
			r := rank[u]
			if r == 0 {
				continue
			}
			nbrs := adj[u]
			tot := adjSum[u]
			if len(nbrs) == 0 || tot <= 0 {
				for _, sid := range seedIDs {
					next[sid] += damping * r * seedWeights[sid]
				}
				continue
			}
			for _, nb := range nbrs {
				next[nb.id] += damping * r * (nb.w / tot)
			}
		}
		for _, id := range fileIDs {
			rank[id] = next[id]
		}
	}

	out := make(map[string]float64, len(fileIDs))
	for _, id := range fileIDs {
		out[g.Nodes[id].File] = rank[id]
	}
	return out
}

// MatchGlobPath performs segment-level glob matching supporting arbitrary `**`, `*`, and `?` segments
// (e.g. `internal/**/auth/*.go`, `**/*.sql`, `a/**/b/c.go`). Exported in Layer 3 so Layer 5 docs & verify share it!
func MatchGlobPath(pattern, target string) bool {
	p := strings.TrimPrefix(strings.ReplaceAll(filepath.ToSlash(pattern), `\`, "/"), "./")
	t := strings.TrimPrefix(strings.ReplaceAll(filepath.ToSlash(target), `\`, "/"), "./")
	if p == "**" || p == "*" {
		return true
	}
	pSegs := strings.Split(strings.Trim(p, "/"), "/")
	tSegs := strings.Split(strings.Trim(t, "/"), "/")
	pi, ti := 0, 0
	starP, starT := -1, -1
	for ti < len(tSegs) {
		if pi < len(pSegs) && pSegs[pi] == "**" {
			starP = pi
			starT = ti
			pi++
			continue
		}
		if pi < len(pSegs) {
			if ok, _ := path.Match(pSegs[pi], tSegs[ti]); ok {
				pi++
				ti++
				continue
			}
		}
		if starP != -1 {
			pi = starP + 1
			starT++
			ti = starT
			continue
		}
		return false
	}
	for pi < len(pSegs) && pSegs[pi] == "**" {
		pi++
	}
	return pi == len(pSegs)
}
