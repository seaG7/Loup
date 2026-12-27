package graph

import (
	"slices"
	"strings"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/model"
)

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
		g.symLeafOnce.Do(func() {
			byLeaf := make(map[string][]SymbolCaller, len(g.symCallers)/2)
			keys := make([]string, 0, len(g.symCallers))
			for k := range g.symCallers {
				keys = append(keys, k)
			}
			slices.Sort(keys)
			for _, k := range keys {
				fPart, sPart, ok := strings.Cut(k, "#")
				if !ok {
					continue
				}
				if dot := strings.LastIndexByte(sPart, '.'); dot >= 0 && dot+1 < len(sPart) {
					leafKey := fPart + "#" + sPart[dot+1:]
					byLeaf[leafKey] = append(byLeaf[leafKey], g.symCallers[k]...)
				}
			}
			g.symCallersByLeaf = byLeaf
		})
		return g.symCallersByLeaf[file+"#"+symName]
	}
	return nil
}

// SymbolTestDependents returns sorted test files that reference at least one symbol defined in relPath.
// Isolated from prod `symFileIn` so test files never inflate FileCentrality or Risk fan-in while
// FindPairedTests accurately discovers cross-directory C#/Java/Go tests!
func (g *Graph) SymbolTestDependents(relPath string) []string {
	if g == nil || g.symTestFileIn == nil {
		return nil
	}
	id, ok := g.FileNodeID(relPath)
	if !ok {
		return nil
	}
	testIDs := g.symTestFileIn[id]
	if len(testIDs) == 0 {
		return nil
	}
	out := make([]string, 0, len(testIDs))
	for _, tid := range testIDs {
		if int(tid) < len(g.Nodes) && g.Nodes[tid].Kind == model.NodeFile {
			out = append(out, g.Nodes[tid].File)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// SymbolImpl describes one concrete type implementing/extending an interface or base class.
type SymbolImpl struct {
	File       string               `json:"file"`
	Name       string               `json:"name"`
	Line       int                  `json:"line"`
	Confidence model.EdgeConfidence `json:"confidence"`
}

// MultiHopCaller describes one incoming caller edge at `Depth` (1..4) in a reverse symbol call trace.
type MultiHopCaller struct {
	Depth      int                  `json:"depth"`
	CallerFile string               `json:"caller_file"`
	CallerSym  string               `json:"caller_sym,omitempty"`
	CalleeFile string               `json:"callee_file"`
	CalleeSym  string               `json:"callee_sym"`
	Line       int                  `json:"line"`
	Kind       string               `json:"kind"`
	Confidence model.EdgeConfidence `json:"confidence"`
}

// HasSymbolLinkToAny reports whether primaryFile has at least one direct symbol-level edge
// (`symFileOut` or `symFileIn`) to another file in candidates.
func (g *Graph) HasSymbolLinkToAny(primaryFile string, candidates []string) bool {
	if g == nil || primaryFile == "" {
		return false
	}
	fid, ok := g.FileNodeID(primaryFile)
	if !ok {
		return false
	}
	outMap := g.symFileOut[fid]
	inList := g.symFileIn[fid]
	if len(outMap) == 0 && len(inList) == 0 {
		return false
	}
	inSet := make(map[uint32]bool, len(inList))
	for _, id := range inList {
		inSet[id] = true
	}
	for _, cand := range candidates {
		if cand == primaryFile {
			continue
		}
		if cid, exists := g.FileNodeID(cand); exists {
			if outMap[cid] > 0 || inSet[cid] {
				return true
			}
		}
	}
	return false
}

// CallersOfSymbolMultiHop performs a bounded reverse BFS (depth 1..4) from `file#symName`
// along resolved incoming symbol callers so agents can trace back to HTTP routes or CLI entrypoints.
func (g *Graph) CallersOfSymbolMultiHop(file, symName string, maxDepth int) []MultiHopCaller {
	if g == nil || file == "" || symName == "" {
		return nil
	}
	maxDepth = min(max(maxDepth, 1), 4)
	type qItem struct {
		file  string
		sym   string
		depth int
	}
	q := []qItem{{file: file, sym: symName, depth: 0}}
	visited := map[string]bool{file + "#" + symName: true}
	var out []MultiHopCaller
	for len(q) > 0 && len(out) < 50 {
		cur := q[0]
		q = q[1:]
		if cur.depth >= maxDepth {
			continue
		}
		callers := g.CallersOfSymbol(cur.file, cur.sym)
		for _, c := range callers {
			out = append(out, MultiHopCaller{
				Depth:      cur.depth + 1,
				CallerFile: c.CallerFile,
				CallerSym:  c.CallerSym,
				CalleeFile: cur.file,
				CalleeSym:  cur.sym,
				Line:       c.Line,
				Kind:       c.Kind,
				Confidence: c.Confidence,
			})
			if len(out) >= 50 {
				break
			}
			if c.CallerSym != "" {
				nextKey := c.CallerFile + "#" + c.CallerSym
				if !visited[nextKey] {
					visited[nextKey] = true
					q = append(q, qItem{file: c.CallerFile, sym: c.CallerSym, depth: cur.depth + 1})
				}
			}
		}
	}
	return out
}

// ImplementorsOf returns all concrete types/classes implementing or extending `relFile#symName`
// (or any matching exported/internal type named `symName` when relFile is empty) via EdgeExtends.
func (g *Graph) ImplementorsOf(relFile, symName string) []SymbolImpl {
	if g == nil || symName == "" {
		return nil
	}
	var targetIDs []uint32
	if relFile != "" {
		if sid, ok := g.byCanonical["sym:"+relFile+"#"+symName]; ok {
			targetIDs = append(targetIDs, sid)
		} else if fid, ok := g.FileNodeID(relFile); ok {
			// Deterministic O(deg(file)) lookup across defined symbols in relFile (no full byCanonical scan!)
			for _, e := range g.OutEdges(fid, model.EdgeDefines) {
				if int(e.To) < len(g.Nodes) {
					n := g.Nodes[e.To]
					if n.Name == symName || strings.HasSuffix(n.Name, "."+symName) {
						targetIDs = append(targetIDs, n.ID)
					}
				}
			}
		}
	} else {
		for _, n := range g.Nodes {
			if (n.Kind == model.NodeExportedSymbol || n.Kind == model.NodeInternalSymbol) && n.Name == symName {
				targetIDs = append(targetIDs, n.ID)
			}
		}
	}
	seen := make(map[uint32]bool)
	var out []SymbolImpl
	for _, tid := range targetIDs {
		for _, e := range g.InEdges(tid, model.EdgeExtends) {
			if seen[e.From] || int(e.From) >= len(g.Nodes) {
				continue
			}
			seen[e.From] = true
			fn := g.Nodes[e.From]
			if fn.Kind != model.NodeExportedSymbol && fn.Kind != model.NodeInternalSymbol {
				continue
			}
			out = append(out, SymbolImpl{
				File:       fn.File,
				Name:       fn.Name,
				Line:       int(fn.StartLine),
				Confidence: e.Confidence,
			})
		}
	}
	slices.SortFunc(out, func(a, b SymbolImpl) int {
		if a.File != b.File {
			return strings.Compare(a.File, b.File)
		}
		return strings.Compare(a.Name, b.Name)
	})
	return out
}

// DirectSymbolCallers returns 1-hop verified production symbol callers from `g.symFileIn[fid]` in O(deg)
// (zero BFS/map allocations — ideal for O(N) loops like `WriteJITIndex`).
func (g *Graph) DirectSymbolCallers(filePath string) []string {
	if g == nil {
		return nil
	}
	fid, ok := g.FileNodeID(filePath)
	if !ok {
		return nil
	}
	ins := g.symFileIn[fid]
	if len(ins) == 0 {
		return nil
	}
	out := make([]string, 0, len(ins))
	for _, cid := range ins {
		if int(cid) < len(g.Nodes) && g.Nodes[cid].Kind == model.NodeFile {
			if f := g.Nodes[cid].File; f != "" && f != filePath {
				out = append(out, f)
			}
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// DirectSymbolDeps returns 1-hop verified production symbol dependencies from `g.symFileOut[fid]`.
func (g *Graph) DirectSymbolDeps(filePath string) []string {
	if g == nil || g.symFileOut == nil {
		return nil
	}
	fid, ok := g.FileNodeID(filePath)
	if !ok {
		return nil
	}
	outs := g.symFileOut[fid]
	if len(outs) == 0 {
		return nil
	}
	out := make([]string, 0, len(outs))
	for tid := range outs {
		if int(tid) < len(g.Nodes) && g.Nodes[tid].Kind == model.NodeFile {
			if f := g.Nodes[tid].File; f != "" && f != filePath {
				out = append(out, f)
			}
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// IsNamespaceFanoutFile reports whether filePath uses directory/namespace imports (Go, C#, Java, Kotlin, Scala)
// where raw EdgeImports fan out across siblings and symbol-verified callers should take precedence.
func IsNamespaceFanoutFile(filePath string) bool {
	return isNamespaceDirImportFile(filePath)
}

// SymbolBlastRadius runs Reverse-BFS using symbol-resolved file callers (eliminating Go/C#/Java/Kotlin/Scala
// namespace/package fan-out noise while catching intra-package callers!), falling back to EdgeImports
// for file-specific 1-to-1 imports or files without multi-file namespace fan-out.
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
		curFile := ""
		if int(cur.id) < len(g.Nodes) {
			curFile = g.Nodes[cur.id].File
		}
		isNSFile := isNamespaceDirImportFile(curFile)
		isBarrel := cur.hops >= 1 && g.isBarrelNode(cur.id, curFile)
		if isBarrel {
			// Barrel explosion suppression (Wave 4): at hop >= 1 on a re-export barrel (`index.ts`, `__init__.py`),
			// follow ONLY direct symbol callers of the barrel itself (`symIn`), NEVER fanning out raw `EdgeImports`
			// to unrelated consumers (real consumers of the changed symbol already resolved directly via `symFileIn`)!
			callers = symIn
		} else if isNSFile && len(symIn) > 0 {
			// On Go/C#/JVM files with verified symbol callers, use symFileIn to eliminate namespace fan-out noise.
			callers = symIn
		} else if isNSFile && len(symIn) == 0 && g.isNamespaceFanout[cur.id] && g.fileHasExportedSymbols(cur.id) {
			// File received multi-file namespace directory EdgeImports (`using SampleGame.Core;`), exports symbols,
			// yet ZERO files actually reference any of its symbols -> do NOT dump 64+ unrelated namespace importers!
			callers = nil
		} else {
			// Preserve EdgeImports/EdgeTypeImports dependents for TS/Py/Rust and 1-to-1 imports (excluding test files
			// so prod SymbolBlastRadius matches symFileIn isolation; FindPairedTests uses DirectDependents/SymbolTestDependents).
			seenC := make(map[uint32]bool, len(symIn)+4)
			for _, id := range symIn {
				seenC[id] = true
				callers = append(callers, id)
			}
			for _, e := range g.InEdges(cur.id, 0) {
				if isImportEdgeKind(e.Kind) && !seenC[e.From] {
					if int(e.From) < len(g.Nodes) && astcore.IsTestFile(g.Nodes[e.From].File) {
						continue
					}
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

func (g *Graph) isBarrelNode(fileID uint32, relPath string) bool {
	if g != nil && g.barrelFiles != nil && g.barrelFiles[fileID] {
		return true
	}
	base := strings.ToLower(relPath)
	if idx := strings.LastIndexByte(base, '/'); idx >= 0 {
		base = base[idx+1:]
	}
	switch base {
	case "index.ts", "index.tsx", "index.js", "index.jsx", "index.mts", "index.mjs", "index.cjs", "__init__.py", "mod.rs":
		return true
	}
	return false
}

func (g *Graph) fileHasExportedSymbols(fileID uint32) bool {
	for _, e := range g.OutEdges(fileID, model.EdgeDefines) {
		if int(e.To) < len(g.Nodes) && g.Nodes[e.To].Kind == model.NodeExportedSymbol {
			return true
		}
	}
	return false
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
		} else if fid, ok := g.FileNodeID(startFile); ok {
			// Deterministic O(deg(file)) lookup across exported & internal symbols defined in startFile!
			for _, e := range g.OutEdges(fid, model.EdgeDefines) {
				if int(e.To) >= len(g.Nodes) {
					continue
				}
				n := g.Nodes[e.To]
				if n.Name == startSym || strings.HasSuffix(n.Name, "."+startSym) {
					if !visited[n.ID] {
						visited[n.ID] = true
						q = append(q, qItem{nodeID: n.ID, depth: 0})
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

// isGenericStdlibMethodName suppresses bare method-leaf fallback (`b.String()`, `s.Split()`, `f.Close()`,
// `r.Read()`, `w.Write()`) when receiver type was NOT resolved to an imported repo type.
func isGenericStdlibMethodName(name string) bool {
	if isGenericSymName(name) {
		return true
	}
	switch strings.ToLower(name) {
	case "split", "join", "trim", "trimspace", "trimsuffix", "trimprefix",
		"contains", "hasprefix", "hassuffix", "index", "replace", "replaceall",
		"bytes", "append", "clone", "copy", "equal", "compare", "sort",
		"keys", "values", "items", "push", "pop", "shift", "unshift", "slice", "map", "filter", "reduce",
		"next", "prev", "flush", "sync", "seek", "stat", "lock", "unlock", "wait", "done", "cancel", "err":
		return true
	}
	return false
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func isSameDirNamespaceLang(lang astcore.Language) bool {
	switch lang {
	case astcore.LangGo, "c_sharp", "java", "kotlin", "swift":
		return true
	}
	return false
}

func isNamespaceImportLang(lang astcore.Language) bool {
	switch lang {
	case "c_sharp", "java", "kotlin", "scala", "swift":
		return true
	}
	return false
}

func isNamespaceDirImportFile(relPath string) bool {
	low := strings.ToLower(relPath)
	return strings.HasSuffix(low, ".go") ||
		strings.HasSuffix(low, ".cs") ||
		strings.HasSuffix(low, ".java") ||
		strings.HasSuffix(low, ".kt") ||
		strings.HasSuffix(low, ".scala")
}
