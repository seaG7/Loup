package graph

import (
	"cmp"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"

	"golang.org/x/mod/modfile"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/model"
)

func isImportEdgeKind(k model.EdgeKind) bool {
	return k == model.EdgeImports || k == model.EdgeTypeImports
}

// Graph is an Export-Only Compressed Sparse Row (CSR) dependency graph preserving EdgeKind & Confidence.
// loup:invariant: FileCentrality memoization assumes EdgeImports are immutable after graph.Build; AttachDocs only adds EdgeDocuments.
type Graph struct {
	SchemaVersion int
	ModulePath    string // Go module path from go.mod if present
	Nodes         []model.Node
	Edges         []model.Edge

	// CSR edge-index slices (indices into g.Edges, preserving EdgeKind & Confidence!)
	outOffsets []int
	outEdgeIdx []uint32
	inOffsets  []int
	inEdgeIdx  []uint32

	byCanonical map[string]uint32
	byFile      map[string]uint32

	// Two-tier symbol resolution metadata (populated by buildSymbolEdges in Layer 3)
	symCallers map[string][]SymbolCaller
	symFileOut map[uint32]map[uint32]float64
	symFileIn  map[uint32][]uint32

	resolver   *depResolver
	centOnce   sync.Once
	cachedCent map[string]float64
}

type edgeKey struct {
	from uint32
	to   uint32
	kind model.EdgeKind
}

// Build constructs an export-only CSR graph from parsed FileFacts.
func Build(repoRoot string, files []*astcore.FileFacts) *Graph {
	g := &Graph{
		SchemaVersion: model.CacheSchemaVersion,
		ModulePath:    readGoModulePath(repoRoot),
		byCanonical:   make(map[string]uint32, len(files)*2),
		byFile:        make(map[string]uint32, len(files)),
	}

	sorted := make([]*astcore.FileFacts, 0, len(files))
	for _, f := range files {
		if f != nil {
			sorted = append(sorted, f)
		}
	}
	slices.SortFunc(sorted, func(a, b *astcore.FileFacts) int {
		return cmp.Compare(a.Path, b.Path)
	})

	// Adaptive monorepo domain descent: if a single domain exceeds >35 prod files and has
	// meaningful subdirectories (>=3 prod files after stripping noise segments src/lib/app/features/modules),
	// descend one level so huge monorepo apps split cleanly (e.g. apps/web/src/features/billing -> apps/web/billing).
	domByPath := computeAdaptiveDomains(sorted)

	for _, f := range sorted {
		if f == nil {
			continue
		}
		domain := domByPath[f.Path]
		if domain == "" {
			domain = InferDomain(f.Path)
		}
		fileID := g.addNode(model.Node{
			CanonicalID: "file:" + f.Path,
			Kind:        model.NodeFile,
			Name:        path.Base(f.Path),
			File:        f.Path,
			Domain:      domain,
		})
		g.byFile[f.Path] = fileID

		for _, sym := range f.Symbols {
			if sym.Name == "" {
				continue
			}
			if sym.Exported {
				g.addNode(model.Node{
					CanonicalID: "sym:" + f.Path + "#" + sym.Name,
					Kind:        model.NodeExportedSymbol,
					Name:        sym.Name,
					File:        f.Path,
					StartLine:   uint32(sym.StartLine),
					EndLine:     uint32(sym.EndLine),
					Domain:      domain,
				})
				continue
			}
			// Index internal symbols under a distinct NodeInternalSymbol kind so Export-Only callers
			// never leak private symbols while loup_symbol(refs|trace) works on cmd/* & private helpers!
			qualName := sym.Name
			if sym.ParentSym != "" && !strings.Contains(sym.Name, ".") {
				qualName = sym.ParentSym + "." + sym.Name
			}
			g.addNode(model.Node{
				CanonicalID: "int:" + f.Path + "#" + qualName + "@" + strconv.Itoa(sym.StartLine),
				Kind:        model.NodeInternalSymbol,
				Name:        qualName,
				File:        f.Path,
				StartLine:   uint32(sym.StartLine),
				EndLine:     uint32(sym.EndLine),
				Domain:      domain,
			})
		}
		for _, rt := range f.Routes {
			rtID := g.addNode(model.Node{
				CanonicalID: "route:" + rt.Method + ":" + rt.Path,
				Kind:        model.NodeRoute,
				Name:        rt.Method + " " + rt.Path,
				File:        f.Path,
				StartLine:   uint32(rt.Line),
				Domain:      domain,
			})
			g.Edges = append(g.Edges, model.Edge{
				From:       rtID,
				To:         fileID,
				Kind:       model.EdgeHandles,
				Confidence: model.ConfExact,
			})
		}
		for _, tbl := range f.Tables {
			tblID := g.addNode(model.Node{
				CanonicalID: "table:" + tbl.Name,
				Kind:        model.NodeTable,
				Name:        tbl.Name,
				File:        f.Path,
				StartLine:   uint32(tbl.Line),
				Domain:      domain,
			})
			g.Edges = append(g.Edges, model.Edge{
				From:       fileID,
				To:         tblID,
				Kind:       model.EdgeQueries,
				Confidence: model.ConfExact,
			})
		}
	}

	// seenEdge includes EdgeKind so EdgeImports / EdgeCalls / EdgeQueries / EdgeDocuments never collide!
	seenEdge := make(map[edgeKey]struct{}, len(files)*4)
	addUniqueEdge := func(from, to uint32, kind model.EdgeKind, conf model.EdgeConfidence) {
		if from == to {
			return
		}
		k := edgeKey{from: from, to: to, kind: kind}
		if _, ok := seenEdge[k]; ok {
			return
		}
		seenEdge[k] = struct{}{}
		g.Edges = append(g.Edges, model.Edge{From: from, To: to, Kind: kind, Confidence: conf})
	}

	resolver := newDepResolver(repoRoot, sorted, g.byFile)
	g.resolver = resolver
	for _, f := range sorted {
		if f == nil {
			continue
		}
		fromID, ok := g.byFile[f.Path]
		if !ok {
			continue
		}
		for _, imp := range f.Imports {
			edgeKind := model.EdgeImports
			if imp.TypeOnly {
				edgeKind = model.EdgeTypeImports // Included in blast radius/impact/domain edges, excluded from runtime cycles!
			}
			targets, conf := resolver.resolve(f.Path, f.Lang, imp.Target)
			for _, toID := range targets {
				addUniqueEdge(fromID, toID, edgeKind, conf)
			}
		}
	}

	buildSymbolEdges(g, sorted, resolver, addUniqueEdge)
	g.overlaySCIP(repoRoot)
	g.buildCSR()
	return g
}

func (g *Graph) addNode(n model.Node) uint32 {
	if existing, ok := g.byCanonical[n.CanonicalID]; ok {
		return existing
	}
	n.ID = uint32(len(g.Nodes))
	g.Nodes = append(g.Nodes, n)
	g.byCanonical[n.CanonicalID] = n.ID
	return n.ID
}

func (g *Graph) buildCSR() {
	n := len(g.Nodes)
	outDeg := make([]int, n)
	inDeg := make([]int, n)
	for _, e := range g.Edges {
		if int(e.From) < n && int(e.To) < n {
			outDeg[e.From]++
			inDeg[e.To]++
		}
	}
	g.outOffsets = make([]int, n+1)
	g.inOffsets = make([]int, n+1)
	for i := range n {
		g.outOffsets[i+1] = g.outOffsets[i] + outDeg[i]
		g.inOffsets[i+1] = g.inOffsets[i] + inDeg[i]
	}

	g.outEdgeIdx = make([]uint32, len(g.Edges))
	g.inEdgeIdx = make([]uint32, len(g.Edges))
	outCur := slices.Clone(g.outOffsets)
	inCur := slices.Clone(g.inOffsets)
	for idx, e := range g.Edges {
		if int(e.From) < n && int(e.To) < n {
			g.outEdgeIdx[outCur[e.From]] = uint32(idx)
			outCur[e.From]++
			g.inEdgeIdx[inCur[e.To]] = uint32(idx)
			inCur[e.To]++
		}
	}
}

// FileNodeID returns the node ID for a POSIX relative file path.
func (g *Graph) FileNodeID(relPath string) (uint32, bool) {
	id, ok := g.byFile[filepath.ToSlash(relPath)]
	return id, ok
}

// OutEdges returns outgoing edges from u filtered by kind (kind == 0 returns all).
func (g *Graph) OutEdges(u uint32, kind model.EdgeKind) []model.Edge {
	if int(u) >= len(g.Nodes) {
		return nil
	}
	idxs := g.outEdgeIdx[g.outOffsets[u]:g.outOffsets[u+1]]
	out := make([]model.Edge, 0, len(idxs))
	for _, ei := range idxs {
		e := g.Edges[ei]
		if kind == 0 || e.Kind == kind {
			out = append(out, e)
		}
	}
	return out
}

// InEdges returns incoming edges into u filtered by kind (kind == 0 returns all).
func (g *Graph) InEdges(u uint32, kind model.EdgeKind) []model.Edge {
	if int(u) >= len(g.Nodes) {
		return nil
	}
	idxs := g.inEdgeIdx[g.inOffsets[u]:g.inOffsets[u+1]]
	out := make([]model.Edge, 0, len(idxs))
	for _, ei := range idxs {
		e := g.Edges[ei]
		if kind == 0 || e.Kind == kind {
			out = append(out, e)
		}
	}
	return out
}

// BlastRadius runs Reverse-BFS strictly along EdgeImports/EdgeCalls up to maxHops (ignoring Route/Doc edges!).
func (g *Graph) BlastRadius(changedFiles []string, maxHops int) []string {
	if maxHops <= 0 {
		maxHops = 1
	}
	type item struct {
		id   uint32
		hops int
	}
	visited := make(map[uint32]bool)
	var q []item
	for _, f := range changedFiles {
		if id, ok := g.FileNodeID(f); ok {
			visited[id] = true
			q = append(q, item{id: id, hops: 0})
		}
	}

	var impacted []string
	for len(q) > 0 {
		cur := q[0]
		q = q[1:]
		if cur.hops >= maxHops {
			continue
		}
		for _, e := range g.InEdges(cur.id, 0) {
			if !isImportEdgeKind(e.Kind) {
				continue
			}
			prev := e.From
			if visited[prev] {
				continue
			}
			visited[prev] = true
			if g.Nodes[prev].Kind == model.NodeFile {
				impacted = append(impacted, g.Nodes[prev].File)
			}
			q = append(q, item{id: prev, hops: cur.hops + 1})
		}
	}
	slices.Sort(impacted)
	return impacted
}

// ResolveImportFiles resolves an import target from `fromPath` using the Graph's cached workspace/tsconfig/go.mod resolver.
func (g *Graph) ResolveImportFiles(fromPath string, lang astcore.Language, target string) []string {
	if g == nil || g.resolver == nil {
		return nil
	}
	ids, _ := g.resolver.resolve(fromPath, lang, target)
	if len(ids) == 0 {
		return nil
	}
	out := make([]string, 0, len(ids))
	for _, id := range ids {
		if int(id) < len(g.Nodes) && g.Nodes[id].Kind == model.NodeFile {
			out = append(out, g.Nodes[id].File)
		}
	}
	return out
}

// ReverseReachable returns all production/source files that reach any file in `targets`
// within `maxHops` via EdgeImports (used to catch transitive boundary_deny regressions when a middle file changes!).
func (g *Graph) ReverseReachable(targets []string, maxHops int) []string {
	if g == nil || maxHops <= 0 || len(targets) == 0 {
		return nil
	}
	return g.BlastRadius(targets, maxHops)
}

// ReachesTargetPath checks whether fromFile reaches any file matching matchFn via EdgeImports within maxHops,
// returning the full witness chain [fromFile, ..., targetFile] for clear architectural diagnostics.
func (g *Graph) ReachesTargetPath(fromFile string, maxHops int, matchFn func(targetFile string) bool) ([]string, bool) {
	if g == nil {
		return nil, false
	}
	if maxHops <= 0 {
		maxHops = 1
	}
	startID, ok := g.FileNodeID(fromFile)
	if !ok {
		return nil, false
	}
	type item struct {
		id   uint32
		hops int
	}
	visited := map[uint32]bool{startID: true}
	parent := make(map[uint32]uint32)
	q := []item{{id: startID, hops: 0}}
	for len(q) > 0 {
		cur := q[0]
		q = q[1:]
		if cur.hops >= maxHops {
			continue
		}
		for _, e := range g.OutEdges(cur.id, 0) {
			if !isImportEdgeKind(e.Kind) {
				continue
			}
			nxt := e.To
			if visited[nxt] {
				continue
			}
			visited[nxt] = true
			parent[nxt] = cur.id
			if g.Nodes[nxt].Kind == model.NodeFile && matchFn(g.Nodes[nxt].File) {
				var chain []string
				for n := nxt; ; {
					chain = append(chain, g.Nodes[n].File)
					if n == startID {
						break
					}
					n = parent[n]
				}
				slices.Reverse(chain)
				return chain, true
			}
			q = append(q, item{id: nxt, hops: cur.hops + 1})
		}
	}
	return nil, false
}

// ReachesTarget checks whether fromFile reaches any file matching matchFn via EdgeImports within maxHops.
func (g *Graph) ReachesTarget(fromFile string, maxHops int, matchFn func(targetFile string) bool) (string, bool) {
	chain, ok := g.ReachesTargetPath(fromFile, maxHops, matchFn)
	if !ok || len(chain) == 0 {
		return "", false
	}
	return chain[len(chain)-1], true
}

// DomainEdges aggregates file-level EdgeImports into domain -> domain counts (excluding test files).
func (g *Graph) DomainEdges() (domains []string, edges map[[2]string]int) {
	domSet := make(map[string]struct{})
	edges = make(map[[2]string]int)
	for _, n := range g.Nodes {
		if n.Kind == model.NodeFile && n.Domain != "" && !astcore.IsTestFile(n.File) {
			domSet[n.Domain] = struct{}{}
		}
	}
	// Count unique (fromFile, toDomain) pairs so importing a 50-file Go package counts as 1 edge per importer!
	type fileToDom struct {
		fromFile uint32
		toDom    string
	}
	seenFileToDom := make(map[fileToDom]struct{})
	for _, e := range g.Edges {
		if !isImportEdgeKind(e.Kind) {
			continue
		}
		if astcore.IsTestFile(g.Nodes[e.From].File) || astcore.IsTestFile(g.Nodes[e.To].File) {
			continue
		}
		fromD := g.Nodes[e.From].Domain
		toD := g.Nodes[e.To].Domain
		if fromD == "" || toD == "" || fromD == toD {
			continue
		}
		fk := fileToDom{fromFile: e.From, toDom: toD}
		if _, dup := seenFileToDom[fk]; dup {
			continue
		}
		seenFileToDom[fk] = struct{}{}
		edges[[2]string{fromD, toD}]++
	}
	for d := range domSet {
		domains = append(domains, d)
	}
	slices.Sort(domains)
	return domains, edges
}

// DirectDependencies returns sorted internal file paths directly imported by relPath.
func (g *Graph) DirectDependencies(relPath string) []string {
	if g == nil {
		return nil
	}
	id, ok := g.FileNodeID(relPath)
	if !ok {
		return nil
	}
	seen := make(map[string]struct{})
	var out []string
	for _, e := range g.OutEdges(id, 0) {
		if !isImportEdgeKind(e.Kind) {
			continue
		}
		if int(e.To) < len(g.Nodes) && g.Nodes[e.To].Kind == model.NodeFile {
			f := g.Nodes[e.To].File
			if _, dup := seen[f]; !dup {
				seen[f] = struct{}{}
				out = append(out, f)
			}
		}
	}
	slices.Sort(out)
	return out
}

// DirectDependents returns sorted internal file paths that directly import relPath.
func (g *Graph) DirectDependents(relPath string) []string {
	if g == nil {
		return nil
	}
	id, ok := g.FileNodeID(relPath)
	if !ok {
		return nil
	}
	seen := make(map[string]struct{})
	var out []string
	for _, e := range g.InEdges(id, 0) {
		if !isImportEdgeKind(e.Kind) {
			continue
		}
		if int(e.From) < len(g.Nodes) && g.Nodes[e.From].Kind == model.NodeFile {
			f := g.Nodes[e.From].File
			if _, dup := seen[f]; !dup {
				seen[f] = struct{}{}
				out = append(out, f)
			}
		}
	}
	slices.Sort(out)
	return out
}

// FileCentrality computes deterministic PageRank + fan-in centrality over production file imports.
// Memoized once per Graph instance so repeated callers (risk, review, ctx, docs) pay zero extra PageRank passes.
func (g *Graph) FileCentrality() map[string]float64 {
	if g == nil || len(g.Nodes) == 0 {
		return map[string]float64{}
	}
	g.centOnce.Do(func() {
		g.cachedCent = g.computeFileCentrality()
	})
	return g.cachedCent
}

func (g *Graph) computeFileCentrality() map[string]float64 {
	scores := make(map[string]float64)
	var prodIDs []uint32
	idxByNode := make(map[uint32]int)
	for _, n := range g.Nodes {
		if n.Kind == model.NodeFile && !astcore.IsTestFile(n.File) {
			idxByNode[n.ID] = len(prodIDs)
			prodIDs = append(prodIDs, n.ID)
		}
	}
	n := len(prodIDs)
	if n == 0 {
		return scores
	}

	outAdj := make([][]int, n)
	fanIn := make([]int, n)
	maxFanIn := 1
	for i, nid := range prodIDs {
		for _, e := range g.OutEdges(nid, 0) {
			if !isImportEdgeKind(e.Kind) {
				continue
			}
			if toIdx, ok := idxByNode[e.To]; ok && toIdx != i {
				outAdj[i] = append(outAdj[i], toIdx)
				fanIn[toIdx]++
				if fanIn[toIdx] > maxFanIn {
					maxFanIn = fanIn[toIdx]
				}
			}
		}
	}

	const damping = 0.85
	pr := make([]float64, n)
	next := make([]float64, n)
	initVal := 1.0 / float64(n)
	for i := range n {
		pr[i] = initVal
	}
	for range 20 {
		dangling := 0.0
		for i := range n {
			next[i] = (1.0 - damping) / float64(n)
			if len(outAdj[i]) == 0 {
				dangling += pr[i]
			}
		}
		danglingShare := damping * dangling / float64(n)
		for i := range n {
			next[i] += danglingShare
			if deg := len(outAdj[i]); deg > 0 {
				share := damping * pr[i] / float64(deg)
				for _, toIdx := range outAdj[i] {
					next[toIdx] += share
				}
			}
		}
		pr, next = next, pr
	}

	maxPR := 1e-12
	for _, v := range pr {
		if v > maxPR {
			maxPR = v
		}
	}
	// Blend symbol-level caller fan-in and exported symbol density so Go/Java/C# files in the same package
	// rank by real architectural importance instead of tying on package-level EdgeImports and falling back to A-Z!
	symIn := make([]int, n)
	maxSymIn := 1
	expCnt := make([]int, n)
	maxExp := 1
	for _, node := range g.Nodes {
		if node.Kind == model.NodeExportedSymbol {
			if fid, ok := g.byFile[node.File]; ok {
				if idx, ok2 := idxByNode[fid]; ok2 {
					expCnt[idx]++
					if expCnt[idx] > maxExp {
						maxExp = expCnt[idx]
					}
				}
			}
		}
	}
	for i, nid := range prodIDs {
		if callers := g.symFileIn[nid]; len(callers) > 0 {
			symIn[i] = len(callers)
			if symIn[i] > maxSymIn {
				maxSymIn = symIn[i]
			}
		}
	}
	for i, nid := range prodIDs {
		normPR := pr[i] / maxPR
		normIn := float64(fanIn[i]) / float64(maxFanIn)
		normSym := float64(symIn[i]) / float64(maxSymIn)
		normExp := float64(expCnt[i]) / float64(maxExp)
		scores[g.Nodes[nid].File] = 0.50*normPR + 0.25*normIn + 0.22*normSym + 0.03*normExp
	}
	return scores
}

// DomainCentrality computes scale-fair centrality (max + 0.25*mean file centrality + 0.5*incoming cross-domain weight)
// so a bloated 200-file leaf domain never outranks a compact core library!
func (g *Graph) DomainCentrality() map[string]float64 {
	out := make(map[string]float64)
	if g == nil {
		return out
	}
	fileScores := g.FileCentrality()
	maxByDom := make(map[string]float64)
	sumByDom := make(map[string]float64)
	cntByDom := make(map[string]int)
	for file, sc := range fileScores {
		dom := InferDomain(file)
		if sc > maxByDom[dom] {
			maxByDom[dom] = sc
		}
		sumByDom[dom] += sc
		cntByDom[dom]++
	}
	for dom, cnt := range cntByDom {
		out[dom] = maxByDom[dom] + 0.25*(sumByDom[dom]/float64(cnt))
	}
	_, domEdges := g.DomainEdges()
	for pair, w := range domEdges {
		out[pair[1]] += 0.5 * float64(w)
	}
	return out
}

// RankedBlastRadius returns SymbolBlastRadius sorted by FileCentrality descending (tie-break by path).
func (g *Graph) RankedBlastRadius(changedFiles []string, maxHops int) []string {
	br := g.SymbolBlastRadius(changedFiles, maxHops)
	if len(br) <= 1 {
		return br
	}
	cent := g.FileCentrality()
	slices.SortFunc(br, func(a, b string) int {
		if c := cmp.Compare(cent[b], cent[a]); c != 0 {
			return c
		}
		return cmp.Compare(a, b)
	})
	return br
}

// InferDomain maps a POSIX relative file path to its logical domain name across all repo layouts.
func InferDomain(relPath string) string {
	relPath = filepath.ToSlash(relPath)
	parts := strings.Split(relPath, "/")
	if len(parts) <= 1 {
		return "root"
	}
	// Java/Kotlin/Scala Maven/Gradle standard layout:
	// src/{main,test}/{java,kotlin,scala}/[com/org/io/<company>/]<domain>/...
	if len(parts) >= 5 && parts[0] == "src" && (parts[1] == "main" || parts[1] == "test") {
		langDir := strings.ToLower(parts[2])
		if langDir == "java" || langDir == "kotlin" || langDir == "scala" {
			idx := 3
			switch strings.ToLower(parts[idx]) {
			case "com", "org", "io", "net", "dev", "edu", "gov", "me", "co":
				if idx+2 < len(parts)-1 {
					idx += 2 // skip TLD + org (e.g. com/acme) -> land on <domain>
				} else if idx+1 < len(parts)-1 {
					idx++
				}
			}
			if idx < len(parts)-1 {
				return parts[idx]
			}
		}
		return parts[2] + "/" + parts[3]
	}
	switch parts[0] {
	case "internal", "pkg", "cmd", "src", "packages", "services", "apps", "eval",
		"crates", "libs", "lib", "backend", "frontend", "modules", "components":
		if len(parts) >= 3 {
			return parts[0] + "/" + parts[1]
		}
		return parts[0]
	default:
		return parts[0]
	}
}

func readGoModulePath(repoRoot string) string {
	data, err := os.ReadFile(filepath.Join(repoRoot, "go.mod"))
	if err != nil {
		return ""
	}
	return modfile.ModulePath(data)
}

// computeAdaptiveDomains refines domains that exceed >35 production files by descending one
// meaningful directory segment (stripping noise segments src/lib/app/features/modules) when >=3 files share it.
func computeAdaptiveDomains(files []*astcore.FileFacts) map[string]string {
	out := make(map[string]string, len(files))
	domProdCount := make(map[string]int)
	for _, f := range files {
		if f == nil {
			continue
		}
		d := InferDomain(f.Path)
		out[f.Path] = d
		if !astcore.IsTestFile(f.Path) {
			domProdCount[d]++
		}
	}
	oversized := make(map[string]bool)
	for d, cnt := range domProdCount {
		if cnt > 35 {
			oversized[d] = true
		}
	}
	if len(oversized) == 0 {
		return out
	}
	subCandidate := func(fp, baseDom string) string {
		rel := strings.TrimPrefix(filepath.ToSlash(fp), baseDom+"/")
		if rel == fp {
			return ""
		}
		parts := strings.Split(rel, "/")
		if len(parts) <= 1 {
			return ""
		}
		// Strip noise directories like src/, lib/, app/, features/, modules/
		idx := 0
		for idx < len(parts)-1 {
			seg := strings.ToLower(parts[idx])
			if seg == "src" || seg == "lib" || seg == "app" || seg == "features" || seg == "modules" {
				idx++
				continue
			}
			break
		}
		if idx < len(parts)-1 && parts[idx] != "" {
			return baseDom + "/" + parts[idx]
		}
		return ""
	}
	subCounts := make(map[string]int)
	for _, f := range files {
		if f == nil || astcore.IsTestFile(f.Path) {
			continue
		}
		base := out[f.Path]
		if !oversized[base] {
			continue
		}
		if sub := subCandidate(f.Path, base); sub != "" {
			subCounts[sub]++
		}
	}
	for _, f := range files {
		if f == nil {
			continue
		}
		base := out[f.Path]
		if !oversized[base] {
			continue
		}
		if sub := subCandidate(f.Path, base); sub != "" && subCounts[sub] >= 3 {
			out[f.Path] = sub
		}
	}
	return out
}
