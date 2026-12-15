package graph

import (
	"cmp"
	"math"
	"path"
	"slices"
	"strconv"
	"strings"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/model"
)

// SymbolCaller describes one resolved caller or reference to an exported symbol.
type SymbolCaller struct {
	CallerFile string               `json:"caller_file"`
	CallerSym  string               `json:"caller_sym,omitempty"`
	Line       int                  `json:"line"`
	Kind       string               `json:"kind"` // call | type | value | extends | implements
	Confidence model.EdgeConfidence `json:"confidence"`
}

// SymbolFlowEdge describes one directed hop in a real EdgeCalls-backed execution trace.
type SymbolFlowEdge struct {
	Depth      int                  `json:"depth"`
	FromFile   string               `json:"from_file"`
	FromSym    string               `json:"from_sym"`
	ToFile     string               `json:"to_file"`
	ToSym      string               `json:"to_sym"`
	Kind       string               `json:"kind"`
	Confidence model.EdgeConfidence `json:"confidence"`
}

type symDefTarget struct {
	file     string
	fileID   uint32
	symID    uint32
	name     string
	buildTag string
}

// buildSymbolEdges populates real EdgeDefines, EdgeCalls, EdgeExtends, exact symbol callers,
// and symbol-weighted file adjacency (fixing Go package fan-out & intra-package blindness + TS/Python barrels!).
func buildSymbolEdges(
	g *Graph,
	sorted []*astcore.FileFacts,
	resolver *depResolver,
	addUniqueEdge func(uint32, uint32, model.EdgeKind, model.EdgeConfidence),
) {
	g.symCallers = make(map[string][]SymbolCaller)
	g.symFileOut = make(map[uint32]map[uint32]float64)
	g.symFileIn = make(map[uint32][]uint32)

	// 1. Index exported symbols & emit EdgeDefines (File -> ExportedSymbol)
	byFileSym := make(map[string]map[string]symDefTarget, len(sorted))
	byFileMethodLeaf := make(map[string]map[string][]symDefTarget, len(sorted))
	byGoPkgSym := make(map[string]map[string][]symDefTarget)
	byGoPkgMethodLeaf := make(map[string]map[string][]symDefTarget)
	globalByName := make(map[string][]symDefTarget)
	fileByID := make(map[uint32]*astcore.FileFacts, len(sorted))

	for _, f := range sorted {
		if f == nil {
			continue
		}
		fid, ok := g.byFile[f.Path]
		if !ok {
			continue
		}
		fileByID[fid] = f
		if byFileSym[f.Path] == nil {
			byFileSym[f.Path] = make(map[string]symDefTarget)
		}
		goDir := ""
		if f.Lang == astcore.LangGo && !astcore.IsTestFile(f.Path) {
			goDir = path.Dir(f.Path)
			if byGoPkgSym[goDir] == nil {
				byGoPkgSym[goDir] = make(map[string][]symDefTarget)
			}
			if byGoPkgMethodLeaf[goDir] == nil {
				byGoPkgMethodLeaf[goDir] = make(map[string][]symDefTarget)
			}
		}
		for _, sym := range f.Symbols {
			if sym.Name == "" {
				continue
			}
			var cid, displayName string
			displayName = sym.Name
			if sym.ParentSym != "" && !strings.Contains(sym.Name, ".") {
				displayName = sym.ParentSym + "." + sym.Name
			}
			if sym.Exported {
				cid = "sym:" + f.Path + "#" + displayName
			} else {
				cid = "int:" + f.Path + "#" + displayName + "@" + strconv.Itoa(sym.StartLine)
			}
			sid, exists := g.byCanonical[cid]
			if !exists {
				continue
			}
			addUniqueEdge(fid, sid, model.EdgeDefines, model.ConfExact)
			tgt := symDefTarget{file: f.Path, fileID: fid, symID: sid, name: displayName, buildTag: f.BuildTag}
			if _, dup := byFileSym[f.Path][displayName]; !dup || sym.Exported {
				byFileSym[f.Path][displayName] = tgt
			}
			if sym.Name != displayName {
				if _, dup := byFileSym[f.Path][sym.Name]; !dup {
					byFileSym[f.Path][sym.Name] = tgt
				}
			}
			_, methodLeaf, hasDot := strings.Cut(displayName, ".")
			if hasDot && methodLeaf != "" {
				if byFileMethodLeaf[f.Path] == nil {
					byFileMethodLeaf[f.Path] = make(map[string][]symDefTarget)
				}
				byFileMethodLeaf[f.Path][methodLeaf] = append(byFileMethodLeaf[f.Path][methodLeaf], tgt)
			}
			if goDir != "" {
				// Preserve all Go build-tag platform variants (`_windows.go` vs `_other.go` / `//go:build`) without overwriting!
				byGoPkgSym[goDir][displayName] = append(byGoPkgSym[goDir][displayName], tgt)
				if hasDot && methodLeaf != "" {
					byGoPkgMethodLeaf[goDir][methodLeaf] = append(byGoPkgMethodLeaf[goDir][methodLeaf], tgt)
				}
			}
			if sym.Exported && !astcore.IsTestFile(f.Path) {
				globalByName[displayName] = append(globalByName[displayName], tgt)
				if hasDot && methodLeaf != "" {
					globalByName[methodLeaf] = append(globalByName[methodLeaf], tgt)
				}
			}
		}
	}

	// 2. Build barrel re-export resolution table (`export { X } from './y'` / `export * from './y'`, depth <= 4)
	type reExportEdge struct {
		targetFile string
		origName   string // "*" for wildcard
	}
	reExports := make(map[string]map[string][]reExportEdge) // barrelFile -> exportedName (or "*") -> targets
	for _, f := range sorted {
		if f == nil {
			continue
		}
		for _, imp := range f.Imports {
			hasReExport := false
			for _, b := range imp.Bindings {
				if b.IsReExport {
					hasReExport = true
					break
				}
			}
			if !hasReExport {
				continue
			}
			tIDs, _ := resolver.resolve(f.Path, f.Lang, imp.Target)
			for _, tid := range tIDs {
				tf := g.Nodes[tid].File
				if reExports[f.Path] == nil {
					reExports[f.Path] = make(map[string][]reExportEdge)
				}
				for _, b := range imp.Bindings {
					if !b.IsReExport {
						continue
					}
					if b.IsNamespace || b.ImportedName == "*" {
						reExports[f.Path]["*"] = append(reExports[f.Path]["*"], reExportEdge{targetFile: tf, origName: "*"})
					} else {
						pubName := cmp.Or(b.LocalName, b.ImportedName)
						reExports[f.Path][pubName] = append(reExports[f.Path][pubName], reExportEdge{targetFile: tf, origName: b.ImportedName})
					}
				}
			}
		}
	}

	var resolveThroughBarrel func(file, symName string, depth int, visited map[string]bool) (symDefTarget, bool)
	resolveThroughBarrel = func(file, symName string, depth int, visited map[string]bool) (symDefTarget, bool) {
		if depth > 4 || visited[file] {
			return symDefTarget{}, false
		}
		visited[file] = true
		if m := byFileSym[file]; m != nil {
			if tgt, ok := m[symName]; ok {
				return tgt, true
			}
		}
		rm := reExports[file]
		if rm == nil {
			return symDefTarget{}, false
		}
		for _, re := range rm[symName] {
			if tgt, ok := resolveThroughBarrel(re.targetFile, re.origName, depth+1, visited); ok {
				return tgt, true
			}
		}
		for _, re := range rm["*"] {
			if tgt, ok := resolveThroughBarrel(re.targetFile, symName, depth+1, visited); ok {
				return tgt, true
			}
		}
		return symDefTarget{}, false
	}

	// 3. Resolve every AST SymbolRef across all files
	filePairCounts := make(map[[2]uint32]map[string]int) // (fromFileID, toFileID) -> symName -> count
	symCallerSeen := make(map[string]map[string]bool)

	for _, f := range sorted {
		if f == nil || len(f.Refs) == 0 {
			continue
		}
		fromFileID, ok := g.byFile[f.Path]
		if !ok {
			continue
		}
		// Build local import binding lookup for this file
		type resolvedBind struct {
			files        []string
			importedName string
			isNamespace  bool
			isDefault    bool
		}
		bindsByLocal := make(map[string][]resolvedBind)
		var importedFiles []string
		importedFileSeen := make(map[string]bool)
		for _, imp := range f.Imports {
			tIDs, _ := resolver.resolve(f.Path, f.Lang, imp.Target)
			if len(tIDs) == 0 {
				continue
			}
			tFiles := make([]string, 0, len(tIDs))
			for _, tid := range tIDs {
				tf := g.Nodes[tid].File
				tFiles = append(tFiles, tf)
				if !importedFileSeen[tf] {
					importedFileSeen[tf] = true
					importedFiles = append(importedFiles, tf)
				}
			}
			for _, b := range imp.Bindings {
				if b.IsReExport || b.LocalName == "" {
					continue
				}
				bindsByLocal[b.LocalName] = append(bindsByLocal[b.LocalName], resolvedBind{
					files:        tFiles,
					importedName: b.ImportedName,
					isNamespace:  b.IsNamespace,
					isDefault:    b.IsDefault,
				})
			}
		}

		goDir := ""
		if f.Lang == astcore.LangGo {
			goDir = path.Dir(f.Path)
		}

		for _, ref := range f.Refs {
			var target symDefTarget
			var extraTargets []symDefTarget
			var conf model.EdgeConfidence
			found := false

			// Priority 1: Explicit qualified import binding (`auth.Verify`, `ns.Foo`)
			// Collects all mutually-exclusive Go build-tag platform variants across `rb.files`
			// so `_windows.go` and `_other.go` both stay linked from cross-package callers!
			if ref.Qualifier != "" {
				if binds, ok := bindsByLocal[ref.Qualifier]; ok {
					for _, rb := range binds {
						for _, tf := range rb.files {
							if tgt, ok := resolveThroughBarrel(tf, ref.Name, 0, make(map[string]bool)); ok {
								if !found {
									target = tgt
									if tgt.file == tf {
										conf = model.ConfExact
									} else {
										conf = model.ConfAST
									}
									found = true
								} else if f.Lang == astcore.LangGo && tgt.symID != target.symID && (tgt.buildTag != "" || target.buildTag != "") {
									extraTargets = append(extraTargets, tgt)
								}
								if f.Lang != astcore.LangGo || (tgt.buildTag == "" && len(rb.files) == 1) {
									break
								}
							}
						}
						if found {
							break
						}
					}
				}
			}

			// Priority 2: Explicit named/default import binding (`verifyToken(...)` via `import { verifyToken } from ...`)
			if !found && ref.Qualifier == "" {
				if binds, ok := bindsByLocal[ref.Name]; ok {
					for _, rb := range binds {
						lookup := ref.Name
						if rb.importedName != "" && !rb.isDefault && !rb.isNamespace {
							lookup = rb.importedName
						}
						for _, tf := range rb.files {
							if tgt, ok := resolveThroughBarrel(tf, lookup, 0, make(map[string]bool)); ok {
								target = tgt
								if tgt.file == tf {
									conf = model.ConfExact
								} else {
									conf = model.ConfAST
								}
								found = true
								break
							}
						}
						if found {
							break
						}
					}
				}
			}

			// Priority 1b: Receiver method calls (`svc.Charge(...)`) against imported files' unique method leaves
			if !found && ref.Qualifier != "" && ref.Kind == "call" {
				var cands []symDefTarget
				for _, tf := range importedFiles {
					if m := byFileMethodLeaf[tf]; m != nil {
						for _, cand := range m[ref.Name] {
							if cand.file != f.Path {
								cands = append(cands, cand)
							}
						}
					}
				}
				if len(cands) == 1 {
					target = cands[0]
					conf = model.ConfAST
					found = true
				}
			}

			// Priority 3: Same-package Go unqualified call/type ref OR same-package receiver method call
			// Build-tag aware: prefers same-buildTag/untagged match when caller is platform-specific,
			// or links all mutually-exclusive platform variants so `_windows.go`/`_linux.go` never false-orphan!
			if !found && f.Lang == astcore.LangGo {
				if ref.Qualifier == "" {
					if pkgMap := byGoPkgSym[goDir]; pkgMap != nil {
						if cands := pkgMap[ref.Name]; len(cands) > 0 {
							var otherFiles []symDefTarget
							for _, c := range cands {
								if c.file != f.Path {
									otherFiles = append(otherFiles, c)
								}
							}
							if len(otherFiles) == 1 {
								target = otherFiles[0]
								conf = model.ConfExact
								found = true
							} else if len(otherFiles) > 1 {
								// If caller has a buildTag and a variant matches it, prefer that exact match; else link all platform variants!
								matchedTag := false
								if f.BuildTag != "" {
									for _, c := range otherFiles {
										if c.buildTag == f.BuildTag || c.buildTag == "" {
											target = c
											conf = model.ConfExact
											found = true
											matchedTag = true
											break
										}
									}
								}
								if !matchedTag {
									target = otherFiles[0]
									extraTargets = otherFiles[1:]
									conf = model.ConfExact
									found = true
								}
							}
						}
					}
				} else if ref.Kind == "call" {
					if mMap := byGoPkgMethodLeaf[goDir]; mMap != nil {
						if cands := mMap[ref.Name]; len(cands) == 1 && cands[0].file != f.Path {
							target = cands[0]
							conf = model.ConfAST
							found = true
						}
					}
				}
			}

			// Priority 3b: Intra-file call/type ref (enables loup_symbol(refs|trace) on private functions, cmd/*, inline tests!)
			if !found {
				if ref.Qualifier == "" {
					if tgt, ok := byFileSym[f.Path][ref.Name]; ok {
						target = tgt
						conf = model.ConfExact
						found = true
					}
				} else if ref.Kind == "call" {
					if cands := byFileMethodLeaf[f.Path][ref.Name]; len(cands) == 1 {
						target = cands[0]
						conf = model.ConfAST
						found = true
					}
				}
			}

			// Priority 4: Unambiguous single-definition repo-wide symbol fallback (heuristic)
			if !found && len(ref.Name) >= 5 && !isGenericSymName(ref.Name) {
				if defs := globalByName[ref.Name]; len(defs) == 1 && defs[0].file != f.Path {
					target = defs[0]
					conf = model.ConfHeuristic
					found = true
				}
			}

			if !found {
				continue
			}

			// Determine caller node (enclosing exported or internal symbol if present, else caller file node)
			callerNodeID := fromFileID
			callerSymName := ""
			if ref.EnclosingSymIdx >= 0 && int(ref.EnclosingSymIdx) < len(f.Symbols) {
				enc := f.Symbols[ref.EnclosingSymIdx]
				callerSymName = enc.Name
				if enc.Exported {
					if sid, ok := g.byCanonical["sym:"+f.Path+"#"+enc.Name]; ok {
						callerNodeID = sid
					}
				} else {
					qName := enc.Name
					if enc.ParentSym != "" && !strings.Contains(enc.Name, ".") {
						qName = enc.ParentSym + "." + enc.Name
					}
					callerSymName = qName
					if sid, ok := g.byCanonical["int:"+f.Path+"#"+qName+"@"+strconv.Itoa(enc.StartLine)]; ok {
						callerNodeID = sid
					}
				}
			}
			edgeKind := model.EdgeCalls
			if ref.Kind == "extends" || ref.Kind == "implements" {
				edgeKind = model.EdgeExtends
			}
			allTargets := append([]symDefTarget{target}, extraTargets...)
			for _, tgt := range allTargets {
				if callerNodeID == tgt.symID || (tgt.file == f.Path && callerNodeID == fromFileID) {
					continue
				}
				addUniqueEdge(callerNodeID, tgt.symID, edgeKind, conf)

				// Record caller metadata for CallersOfSymbol(file, symName)
				symKey := tgt.file + "#" + tgt.name
				if symCallerSeen[symKey] == nil {
					symCallerSeen[symKey] = make(map[string]bool)
				}
				dedupKey := f.Path + "#" + callerSymName
				if !symCallerSeen[symKey][dedupKey] {
					symCallerSeen[symKey][dedupKey] = true
					g.symCallers[symKey] = append(g.symCallers[symKey], SymbolCaller{
						CallerFile: f.Path,
						CallerSym:  callerSymName,
						Line:       ref.Line,
						Kind:       ref.Kind,
						Confidence: conf,
					})
				}

				// Accumulate cross-file symbol-reference counts per (fromFile, toFile) for Aider Weighted PPR & SymbolBlastRadius!
				if tgt.file != f.Path && !astcore.IsTestFile(f.Path) {
					pair := [2]uint32{fromFileID, tgt.fileID}
					if filePairCounts[pair] == nil {
						filePairCounts[pair] = make(map[string]int)
					}
					filePairCounts[pair][tgt.name]++
				}
			}
		}
	}

	// 4. Compute Aider-style specificity-weighted file reference adjacency:
	//    weight(u -> v) = sum_r( (1 / log2(2 + numDefs(r))) * sqrt(freq(u,r)) * genericPenalty(r) )
	inSeen := make(map[uint32]map[uint32]bool)
	for pair, symCounts := range filePairCounts {
		u, v := pair[0], pair[1]
		w := 0.0
		for name, cnt := range symCounts {
			nDefs := max(1, len(globalByName[name]))
			spec := 1.0 / math.Log2(float64(2+nDefs))
			if isGenericSymName(name) {
				spec *= 0.15
			}
			w += spec * math.Sqrt(float64(cnt))
		}
		if w <= 0 {
			continue
		}
		if g.symFileOut[u] == nil {
			g.symFileOut[u] = make(map[uint32]float64)
		}
		g.symFileOut[u][v] = w
		if inSeen[v] == nil {
			inSeen[v] = make(map[uint32]bool)
		}
		if !inSeen[v][u] {
			inSeen[v][u] = true
			g.symFileIn[v] = append(g.symFileIn[v], u)
		}
	}
	for v := range g.symFileIn {
		slices.Sort(g.symFileIn[v])
	}
	for k := range g.symCallers {
		slices.SortFunc(g.symCallers[k], func(a, b SymbolCaller) int {
			if c := cmp.Compare(b.Confidence, a.Confidence); c != 0 {
				return c
			}
			if c := cmp.Compare(a.CallerFile, b.CallerFile); c != 0 {
				return c
			}
			return cmp.Compare(a.Line, b.Line)
		})
	}
}

// CallersOfSymbol returns exact resolved callers/references to `file#symName`, sorted by confidence desc.
// If `symName` is an unqualified method leaf (e.g. "Charge") and `file#Type.Charge` exists, resolves it too.
func (g *Graph) CallersOfSymbol(file, symName string) []SymbolCaller {
	if g == nil || g.symCallers == nil {
		return nil
	}
	if exact := g.symCallers[file+"#"+symName]; len(exact) > 0 {
		return exact
	}
	if !strings.Contains(symName, ".") {
		prefix := file + "#"
		suffix := "." + symName
		var keys []string
		for k := range g.symCallers {
			if strings.HasPrefix(k, prefix) && strings.HasSuffix(k, suffix) {
				keys = append(keys, k)
			}
		}
		slices.Sort(keys)
		var matched []SymbolCaller
		for _, k := range keys {
			matched = append(matched, g.symCallers[k]...)
		}
		return matched
	}
	return nil
}

// SymbolBlastRadius runs Reverse-BFS using symbol-resolved file callers (eliminating Go package fan-out
// noise while catching intra-package Go callers!), falling back to EdgeImports for files with 0 symbol refs.
func (g *Graph) SymbolBlastRadius(changedFiles []string, maxHops int) []string {
	if g == nil {
		return nil
	}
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
		var callers []uint32
		symIn := g.symFileIn[cur.id]
		isGoFile := int(cur.id) < len(g.Nodes) && strings.HasSuffix(strings.ToLower(g.Nodes[cur.id].File), ".go")
		if isGoFile && len(symIn) > 0 {
			// On Go files with verified symbol callers, use symFileIn to eliminate package fan-out noise.
			callers = symIn
		} else {
			// Never hide EdgeImports/EdgeTypeImports dependents just because 1 SymbolRef resolved on TS/Py/Rust/Java!
			seenC := make(map[uint32]bool, len(symIn)+4)
			for _, id := range symIn {
				seenC[id] = true
				callers = append(callers, id)
			}
			for _, e := range g.InEdges(cur.id, 0) {
				if isImportEdgeKind(e.Kind) && !seenC[e.From] {
					seenC[e.From] = true
					callers = append(callers, e.From)
				}
			}
		}
		for _, prev := range callers {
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

// TraceSymbolFlow walks forward along real EdgeCalls from a starting file or `file#Symbol` up to maxDepth hops.
func (g *Graph) TraceSymbolFlow(startFile, startSym string, maxDepth int) []SymbolFlowEdge {
	if g == nil {
		return nil
	}
	if maxDepth <= 0 {
		maxDepth = 4
	}
	type qItem struct {
		nodeID uint32
		depth  int
	}
	var q []qItem
	visited := make(map[uint32]bool)
	if startSym != "" {
		if sid, ok := g.byCanonical["sym:"+startFile+"#"+startSym]; ok {
			visited[sid] = true
			q = append(q, qItem{nodeID: sid, depth: 0})
		} else {
			// Also support internal symbols (`int:file#name@line`) for private helpers & cmd/*!
			intPrefix := "int:" + startFile + "#" + startSym + "@"
			intMethodSuffix := "." + startSym + "@"
			for cid, sid := range g.byCanonical {
				if strings.HasPrefix(cid, intPrefix) || (strings.HasPrefix(cid, "int:"+startFile+"#") && strings.Contains(cid, intMethodSuffix)) {
					if !visited[sid] {
						visited[sid] = true
						q = append(q, qItem{nodeID: sid, depth: 0})
					}
				}
			}
		}
	}
	if len(q) == 0 {
		if fid, ok := g.FileNodeID(startFile); ok {
			visited[fid] = true
			q = append(q, qItem{nodeID: fid, depth: 0})
			for _, e := range g.OutEdges(fid, model.EdgeDefines) {
				if !visited[e.To] {
					visited[e.To] = true
					q = append(q, qItem{nodeID: e.To, depth: 0})
				}
			}
		}
	}

	var out []SymbolFlowEdge
	for len(q) > 0 && len(out) < 40 {
		cur := q[0]
		q = q[1:]
		if cur.depth >= maxDepth {
			continue
		}
		fromNode := g.Nodes[cur.nodeID]
		for _, e := range g.OutEdges(cur.nodeID, model.EdgeCalls) {
			toNode := g.Nodes[e.To]
			if toNode.Kind != model.NodeExportedSymbol && toNode.Kind != model.NodeInternalSymbol {
				continue
			}
			out = append(out, SymbolFlowEdge{
				Depth:      cur.depth + 1,
				FromFile:   fromNode.File,
				FromSym:    fromNode.Name,
				ToFile:     toNode.File,
				ToSym:      toNode.Name,
				Kind:       "call",
				Confidence: e.Confidence,
			})
			if !visited[e.To] {
				visited[e.To] = true
				q = append(q, qItem{nodeID: e.To, depth: cur.depth + 1})
			}
		}
	}
	return out
}

func isGenericSymName(name string) bool {
	switch strings.ToLower(name) {
	case "init", "main", "new", "get", "set", "run", "start", "stop", "close", "open",
		"read", "write", "string", "error", "len", "size", "count", "reset", "clear",
		"parse", "format", "build", "load", "save", "check", "test", "id", "name", "type", "value":
		return true
	}
	return false
}
