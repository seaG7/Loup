package graph

import (
	"io"
	"math"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/config"
	"github.com/seaG7/Loup/internal/model"
)

type scipUnitDoc struct {
	doc          scipDoc
	stale        bool
	existsOnDisk bool
}

// overlaySCIP auto-detects `.loup/index.scip`, `index.scip`, and multi-unit `.loup/scip/*.scip`
// (capped at 64 MiB each, confined via os.OpenRoot), merges ALL units into ONE unified `symDefs`
// so cross-unit references (e.g. monorepo crates/services/packages) resolve cleanly, and overlays
// compiler-precision edges (`ConfCompiler`) in a single pass.
func (g *Graph) overlaySCIP(repoRoot string) int {
	if g == nil || repoRoot == "" {
		return 0
	}
	root, err := os.OpenRoot(repoRoot)
	if err != nil {
		return 0
	}
	defer root.Close()

	var candidates []string
	for _, rel := range []string{".loup/index.scip", "index.scip"} {
		if info, lErr := root.Lstat(rel); lErr == nil && !info.IsDir() && info.Mode()&os.ModeSymlink == 0 && info.Size() > 0 && info.Size() <= maxSCIPFileBytes {
			candidates = append(candidates, rel)
			break // single root index takes precedence unless multi-unit .loup/scip/*.scip also exist
		}
	}
	if scipDir, dErr := root.Open(".loup/scip"); dErr == nil {
		if entries, rErr := scipDir.ReadDir(maxSCIPMultiFiles * 2); rErr == nil {
			var multi []string
			for _, e := range entries {
				if e.IsDir() || e.Type()&os.ModeSymlink != 0 {
					continue
				}
				if strings.HasSuffix(strings.ToLower(e.Name()), ".scip") {
					multi = append(multi, ".loup/scip/"+e.Name())
				}
			}
			slices.Sort(multi)
			if len(multi) > maxSCIPMultiFiles {
				multi = multi[:maxSCIPMultiFiles]
			}
			candidates = append(candidates, multi...)
		}
		_ = scipDir.Close()
	}
	if len(candidates) == 0 {
		return 0
	}

	var merged []scipUnitDoc
	loadedUnits := 0
	headSHA := ""
	headChecked := false
	statCache := make(map[string]struct {
		exists bool
		mtime  time.Time
	})
	statFile := func(relPath string) (bool, time.Time) {
		if st, ok := statCache[relPath]; ok {
			return st.exists, st.mtime
		}
		if relPath != "" && filepath.IsLocal(filepath.FromSlash(relPath)) {
			if fi, sErr := root.Lstat(filepath.FromSlash(relPath)); sErr == nil && !fi.IsDir() && fi.Mode()&os.ModeSymlink == 0 {
				statCache[relPath] = struct {
					exists bool
					mtime  time.Time
				}{exists: true, mtime: fi.ModTime()}
				return true, fi.ModTime()
			}
		}
		statCache[relPath] = struct {
			exists bool
			mtime  time.Time
		}{}
		return false, time.Time{}
	}

	for _, rel := range candidates {
		info, lErr := root.Lstat(rel)
		if lErr != nil || info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Size() == 0 || info.Size() > maxSCIPFileBytes {
			continue
		}
		f, oErr := root.Open(rel)
		if oErr != nil {
			continue
		}
		raw, rErr := io.ReadAll(io.LimitReader(f, maxSCIPFileBytes+1))
		_ = f.Close()
		if rErr != nil || int64(len(raw)) > maxSCIPFileBytes {
			continue
		}
		shaMismatch := false
		if sf, sErr := root.Open(rel + ".sha"); sErr == nil {
			if sRaw, srErr := io.ReadAll(io.LimitReader(sf, 128)); srErr == nil {
				wantSHA := strings.TrimSpace(string(sRaw))
				if !headChecked {
					headSHA = readGitHeadSHAFast(repoRoot)
					headChecked = true
				}
				if wantSHA != "" && headSHA != "" && !scipSHAMatches(wantSHA, headSHA) {
					shaMismatch = true
				}
			}
			_ = sf.Close()
		}
		docs, projectRootURI, ok := decodeSCIPIndexWithMeta(raw)
		if !ok || len(docs) == 0 {
			continue
		}
		loadedUnits++
		prefix := scipProjectRootPrefix(projectRootURI, repoRoot)
		scipMtime := info.ModTime()
		for i := range docs {
			if prefix != "" {
				if _, exists := g.byFile[docs[i].relPath]; !exists {
					prefixed := path.Clean(path.Join(prefix, docs[i].relPath))
					if _, okPref := g.byFile[prefixed]; okPref {
						docs[i].relPath = prefixed
					} else if okDisk, _ := statFile(prefixed); okDisk {
						docs[i].relPath = prefixed
					}
				}
			}
			ex, mt := statFile(docs[i].relPath)
			stale := shaMismatch || (ex && !scipMtime.IsZero() && mt.After(scipMtime))
			merged = append(merged, scipUnitDoc{doc: docs[i], stale: stale, existsOnDisk: ex})
		}
	}
	if len(merged) == 0 {
		return 0
	}
	staleByDoc := make(map[string]bool, len(merged))
	for _, u := range merged {
		if u.doc.relPath == "" {
			continue
		}
		if u.stale {
			staleByDoc[u.doc.relPath] = true
		} else if _, seen := staleByDoc[u.doc.relPath]; !seen {
			staleByDoc[u.doc.relPath] = false
		}
	}
	staleDocs := 0
	for _, isStale := range staleByDoc {
		if isStale {
			staleDocs++
		}
	}
	g.SCIPStats = SCIPStats{
		LoadedUnits: loadedUnits,
		TotalDocs:   len(staleByDoc),
		StaleDocs:   staleDocs,
	}
	return g.overlaySCIPDocs(merged, true)
}

// OverlaySCIPBytes decodes a raw SCIP proto3 binary index and overlays compiler-precision (`ConfCompiler`)
// cross-file AND symbol-level edges onto `g`, updating `symFileOut`, `symFileIn`, `EdgeCalls`, and `symCallers`
// so SymbolBlastRadius, FileCentrality, PPR, Leiden, and `loup ctx --refs/--trace` all benefit!
func (g *Graph) OverlaySCIPBytes(raw []byte) int {
	return g.overlaySCIPBytesWithStaleness(raw, "", time.Time{}, false)
}

// OverlaySCIPMultiBytes overlays multiple raw SCIP proto3 unit payloads together with ONE unified
// `symDefs` table so cross-unit symbol references resolve in-memory and in unit/eval tests!
func (g *Graph) OverlaySCIPMultiBytes(raws [][]byte) int {
	if g == nil || len(raws) == 0 {
		return 0
	}
	var merged []scipUnitDoc
	loadedUnits := 0
	for _, raw := range raws {
		if len(raw) == 0 || int64(len(raw)) > maxSCIPFileBytes {
			continue
		}
		docs, _, ok := decodeSCIPIndexWithMeta(raw)
		if !ok || len(docs) == 0 {
			continue
		}
		loadedUnits++
		for _, d := range docs {
			merged = append(merged, scipUnitDoc{doc: d, existsOnDisk: true})
		}
	}
	if len(merged) == 0 {
		return 0
	}
	g.SCIPStats = SCIPStats{LoadedUnits: loadedUnits, TotalDocs: len(merged)}
	return g.overlaySCIPDocs(merged, false)
}

func (g *Graph) overlaySCIPBytesWithStaleness(raw []byte, repoRoot string, scipMtime time.Time, shaMismatch bool) int {
	if g == nil || len(raw) == 0 || int64(len(raw)) > maxSCIPFileBytes {
		return 0
	}
	docs, projectRootURI, ok := decodeSCIPIndexWithMeta(raw)
	if !ok || len(docs) == 0 {
		return 0
	}
	var openRoot *os.Root
	if repoRoot != "" {
		if r, rErr := os.OpenRoot(repoRoot); rErr == nil {
			openRoot = r
			defer openRoot.Close()
		}
	}
	prefix := scipProjectRootPrefix(projectRootURI, repoRoot)
	merged := make([]scipUnitDoc, 0, len(docs))
	staleDocs := 0
	for i := range docs {
		if prefix != "" {
			if _, exists := g.byFile[docs[i].relPath]; !exists {
				prefixed := path.Clean(path.Join(prefix, docs[i].relPath))
				if _, okPref := g.byFile[prefixed]; okPref {
					docs[i].relPath = prefixed
				} else if openRoot != nil {
					if st, sErr := openRoot.Lstat(filepath.FromSlash(prefixed)); sErr == nil && !st.IsDir() && st.Mode()&os.ModeSymlink == 0 {
						docs[i].relPath = prefixed
					}
				}
			}
		}
		ex := openRoot == nil
		stale := shaMismatch
		if openRoot != nil && docs[i].relPath != "" && filepath.IsLocal(filepath.FromSlash(docs[i].relPath)) {
			if st, sErr := openRoot.Lstat(filepath.FromSlash(docs[i].relPath)); sErr == nil && !st.IsDir() && st.Mode()&os.ModeSymlink == 0 {
				ex = true
				stale = shaMismatch || (!scipMtime.IsZero() && st.ModTime().After(scipMtime))
			}
		}
		if stale {
			staleDocs++
		}
		merged = append(merged, scipUnitDoc{doc: docs[i], stale: stale, existsOnDisk: ex})
	}
	g.SCIPStats.LoadedUnits++
	g.SCIPStats.TotalDocs += len(merged)
	g.SCIPStats.StaleDocs += staleDocs
	return g.overlaySCIPDocs(merged, openRoot != nil)
}

func (g *Graph) overlaySCIPDocs(unitDocs []scipUnitDoc, requireOnDisk bool) int {
	if g == nil || len(unitDocs) == 0 {
		return 0
	}
	docs := make([]scipDoc, len(unitDocs))
	staleFile := make(map[string]bool, len(unitDocs))
	existsOnDisk := make(map[string]bool, len(unitDocs))
	for i, ud := range unitDocs {
		docs[i] = ud.doc
		if ud.stale {
			staleFile[ud.doc.relPath] = true
		} else if _, seen := staleFile[ud.doc.relPath]; !seen {
			staleFile[ud.doc.relPath] = false
		}
		if ud.existsOnDisk {
			existsOnDisk[ud.doc.relPath] = true
		}
	}

	// Standalone SCIP synthesis (P0-A1): in slim Core-3 release binaries, non-Core-3 files (.rs, .cs, .java, .kt, .cpp, etc.)
	// are not parsed by tree-sitter and are absent from g.byFile. Synthesize their NodeFile & NodeExportedSymbol nodes
	// directly from SCIP Document.occurrences / SymbolInformation so Layer 1 + SCIP works 100% in slim builds!
	if g.byFile == nil {
		g.byFile = make(map[string]uint32)
	}
	if g.byCanonical == nil {
		g.byCanonical = make(map[string]uint32)
	}
	domRes := g.ensureDomRes()
	resolveDom := func(rel string) string {
		if domRes != nil {
			if d, ok := domRes.resolve(rel); ok && d != "" {
				return d
			}
		}
		return InferDomain(rel)
	}
	synthesizedAny := false
	for _, d := range docs {
		if d.relPath == "" {
			continue
		}
		if _, exists := g.byFile[d.relPath]; exists {
			continue
		}
		if config.IsVendoredPath(d.relPath) || scipPathInEngineCache(d.relPath) {
			continue
		}
		// When repoRoot is provided, require the file to actually exist on disk (no ghost nodes from stale SCIP);
		// when repoRoot == "" (unit tests calling OverlaySCIPBytes directly), allow synthesizing in-memory!
		if requireOnDisk && !existsOnDisk[d.relPath] {
			continue
		}
		fid := uint32(len(g.Nodes))
		canon := "file:" + d.relPath
		dom := resolveDom(d.relPath)
		g.Nodes = append(g.Nodes, model.Node{
			ID:          fid,
			Kind:        model.NodeFile,
			Name:        path.Base(d.relPath),
			File:        d.relPath,
			CanonicalID: canon,
			Domain:      dom,
		})
		g.byFile[d.relPath] = fid
		g.byCanonical[canon] = fid
		synthesizedAny = true

		// Synthesize symbol nodes for non-local definitions in this SCIP document.
		// Prefer `scipShortSymbolName` (preserving `Type.Method` for interface caller propagation),
		// falling back to `SymbolInformation.display_name` only when descriptor extraction is empty.
		seenSymName := make(map[string]bool)
		var synthNodeIDs []uint32
		maxDocOccLine := uint32(1)
		for _, occ := range d.occurrences {
			if uint32(max(1, int(occ.startLine))) > maxDocOccLine {
				maxDocOccLine = uint32(occ.startLine)
			}
			if occ.endLine > 0 && uint32(occ.endLine) > maxDocOccLine {
				maxDocOccLine = uint32(occ.endLine)
			}
			if occ.symbol == "" || strings.HasPrefix(occ.symbol, "local ") ||
				occ.symbolRoles&scipRoleDefinition == 0 || occ.symbolRoles&scipRoleForwardDef != 0 {
				continue
			}
			symName := scipShortSymbolName(occ.symbol)
			if symName == "" {
				symName = d.symNames[occ.symbol]
			}
			if symName == "" || seenSymName[symName] {
				continue
			}
			seenSymName[symName] = true
			sid := uint32(len(g.Nodes))
			sCanon := "sym:" + d.relPath + "#" + symName
			sl := uint32(max(1, int(occ.startLine)))
			el := sl
			if occ.endLine >= occ.startLine && occ.endLine > 0 {
				el = uint32(occ.endLine)
			}
			g.Nodes = append(g.Nodes, model.Node{
				ID:          sid,
				Kind:        model.NodeExportedSymbol,
				Name:        symName,
				File:        d.relPath,
				StartLine:   sl,
				EndLine:     el,
				CanonicalID: sCanon,
				Domain:      dom,
			})
			g.byCanonical[sCanon] = sid
			g.Edges = append(g.Edges, model.Edge{
				From:       fid,
				To:         sid,
				Kind:       model.EdgeDefines,
				Confidence: model.ConfCompiler,
			})
			synthNodeIDs = append(synthNodeIDs, sid)
		}
		// When SCIP occurrences omit `enclosing_range`, approximate each synthesized symbol's EndLine
		// from the next definition's StartLine (or maxDocOccLine) so multi-line function bodies resolve CallerSym!
		if len(synthNodeIDs) > 0 {
			slices.SortFunc(synthNodeIDs, func(a, b uint32) int {
				if g.Nodes[a].StartLine != g.Nodes[b].StartLine {
					if g.Nodes[a].StartLine < g.Nodes[b].StartLine {
						return -1
					}
					return 1
				}
				if a < b {
					return -1
				}
				return 1
			})
			for i, sid := range synthNodeIDs {
				if g.Nodes[sid].EndLine > g.Nodes[sid].StartLine {
					continue // Exact enclosing_range already decoded
				}
				if i+1 < len(synthNodeIDs) && g.Nodes[synthNodeIDs[i+1]].StartLine > g.Nodes[sid].StartLine {
					g.Nodes[sid].EndLine = g.Nodes[synthNodeIDs[i+1]].StartLine - 1
				} else if maxDocOccLine > g.Nodes[sid].StartLine {
					g.Nodes[sid].EndLine = maxDocOccLine
				}
			}
		}
	}

	// Pre-index symbol nodes per file so SCIP occurrences map cleanly to Graph symbol nodes.
	symsByFile := make(map[uint32][]model.Node)
	for _, n := range g.Nodes {
		if (n.Kind == model.NodeExportedSymbol || n.Kind == model.NodeInternalSymbol) && n.File != "" {
			if fid, ok := g.byFile[n.File]; ok {
				symsByFile[fid] = append(symsByFile[fid], n)
			}
		}
	}
	findClosestSymAtLine := func(fid uint32, line int32) (model.Node, bool) {
		cands := symsByFile[fid]
		if len(cands) == 0 || line <= 0 {
			return model.Node{}, false
		}
		ul := uint32(line)
		var best model.Node
		bestSpan := uint32(1 << 30)
		found := false
		for _, n := range cands {
			if n.StartLine == ul {
				return n, true
			}
			end := n.EndLine
			if end < n.StartLine {
				end = n.StartLine
			}
			if n.StartLine > 0 && ul >= n.StartLine && ul <= end {
				span := end - n.StartLine
				if !found || span < bestSpan {
					best = n
					bestSpan = span
					found = true
				}
			}
		}
		return best, found
	}

	type scipDef struct {
		fileID uint32
		file   string
		symID  uint32
		symKey string
		hasSym bool
	}

	// Pass 1: map every non-local SCIP symbol -> defining file & symbol node(s) in g.
	symDefs := make(map[string][]scipDef, len(docs)*8)
	for _, d := range docs {
		fid, exists := g.byFile[d.relPath]
		if !exists {
			continue
		}
		seenDef := make(map[string]bool)
		for _, occ := range d.occurrences {
			if occ.symbol == "" || strings.HasPrefix(occ.symbol, "local ") {
				continue
			}
			if occ.symbolRoles&scipRoleDefinition != 0 && occ.symbolRoles&scipRoleForwardDef == 0 && !seenDef[occ.symbol] {
				seenDef[occ.symbol] = true
				sd := scipDef{fileID: fid, file: d.relPath}
				if sn, ok := findClosestSymAtLine(fid, occ.startLine); ok {
					sd.symID = sn.ID
					sd.symKey = d.relPath + "#" + sn.Name
					sd.hasSym = true
				}
				symDefs[occ.symbol] = append(symDefs[occ.symbol], sd)
			}
		}
	}
	if len(symDefs) == 0 {
		if synthesizedAny && len(g.outOffsets) > 0 {
			g.buildCSR()
		}
		return 0
	}

	type eKey struct {
		from, to uint32
		kind     model.EdgeKind
	}
	edgeIdx := make(map[eKey]int, len(g.Edges))
	for i, e := range g.Edges {
		edgeIdx[eKey{e.From, e.To, e.Kind}] = i
	}
	if g.symFileOut == nil {
		g.symFileOut = make(map[uint32]map[uint32]float64)
	}
	if g.symFileIn == nil {
		g.symFileIn = make(map[uint32][]uint32)
	}
	if g.symTestFileIn == nil {
		g.symTestFileIn = make(map[uint32][]uint32)
	}
	if g.symCallers == nil {
		g.symCallers = make(map[string][]SymbolCaller)
	}

	freshSCIPFiles := make(map[string]bool, len(docs))
	freshSCIPFileIDs := make(map[uint32]bool, len(docs))
	for _, d := range docs {
		if fid, ok := g.byFile[d.relPath]; ok && !staleFile[d.relPath] {
			freshSCIPFiles[d.relPath] = true
			freshSCIPFileIDs[fid] = true
		}
	}
	confirmedEdges := make(map[eKey]bool)

	addOrUpgradeEdge := func(from, to uint32, kind model.EdgeKind, conf model.EdgeConfidence) bool {
		k := eKey{from: from, to: to, kind: kind}
		confirmedEdges[k] = true
		if idx, dup := edgeIdx[k]; dup {
			if g.Edges[idx].Confidence < conf {
				g.Edges[idx].Confidence = conf
				return true
			}
			return false
		}
		edgeIdx[k] = len(g.Edges)
		g.Edges = append(g.Edges, model.Edge{
			From:       from,
			To:         to,
			Kind:       kind,
			Confidence: conf,
		})
		return true
	}

	// Count cross-file occurrences per (fromID, toID), isolating test files into symTestFileIn!
	pairCount := make(map[[2]uint32]int)
	testPairs := make(map[[2]uint32]bool)
	// Keyed by (def.symKey, callerFile, callerSym) so multiple distinct callers in one file are preserved
	// AND existing lower-confidence AST callers get upgraded in-place!
	seenCallerKey := make(map[string]bool)
	added := 0

	for _, d := range docs {
		fromID, exists := g.byFile[d.relPath]
		if !exists {
			continue
		}
		fromStale := staleFile[d.relPath]
		fromIsTest := astcore.IsTestFile(d.relPath)
		// Emit EdgeExtends from SCIP `SymbolInformation.relationships` (`is_implementation == true`) for fresh docs!
		for _, ir := range d.implRels {
			implDefs := symDefs[ir.implSymbol]
			ifaceDefs := symDefs[ir.ifaceSymbol]
			for _, implD := range implDefs {
				if !implD.hasSym || staleFile[implD.file] {
					continue
				}
				for _, ifaceD := range ifaceDefs {
					if !ifaceD.hasSym || staleFile[ifaceD.file] || implD.symID == ifaceD.symID {
						continue
					}
					if addOrUpgradeEdge(implD.symID, ifaceD.symID, model.EdgeExtends, model.ConfCompiler) {
						added++
					}
				}
			}
		}
		for _, occ := range d.occurrences {
			if occ.symbol == "" || strings.HasPrefix(occ.symbol, "local ") ||
				occ.symbolRoles&scipRoleDefinition != 0 || occ.symbolRoles&scipRoleImport != 0 {
				continue
			}
			defList := symDefs[occ.symbol]
			if len(defList) == 0 {
				continue
			}
			var callerNode model.Node
			hasCallerSym := false
			if !fromStale {
				callerNode, hasCallerSym = findClosestSymAtLine(fromID, occ.startLine)
			}
			for _, def := range defList {
				isStalePair := fromStale || staleFile[def.file]
				edgeConf := model.ConfCompiler
				if isStalePair {
					edgeConf = model.ConfAST
				}
				if def.fileID != fromID {
					if fromIsTest {
						testPairs[[2]uint32{fromID, def.fileID}] = true
					} else {
						pairCount[[2]uint32{fromID, def.fileID}]++
					}
					if addOrUpgradeEdge(fromID, def.fileID, model.EdgeImports, edgeConf) {
						added++
					}
				}
				// On stale SCIP files, emit file-level edges ONLY (do not map stale line numbers to shifted current symbols!).
				if isStalePair {
					continue
				}
				if def.hasSym {
					if def.fileID == fromID && (!hasCallerSym || callerNode.ID == def.symID) {
						continue
					}
					srcID := fromID
					if hasCallerSym {
						srcID = callerNode.ID
					}
					if addOrUpgradeEdge(srcID, def.symID, model.EdgeCalls, edgeConf) {
						added++
					}
					cSym := ""
					if hasCallerSym {
						cSym = callerNode.Name
					}
					ck := def.symKey + "\x00" + d.relPath + "\x00" + cSym
					if !seenCallerKey[ck] {
						seenCallerKey[ck] = true
						// Upgrade existing AST/Heuristic caller in-place instead of appending a duplicate!
						upgraded := false
						list := g.symCallers[def.symKey]
						for idx := range list {
							if list[idx].CallerFile == d.relPath && list[idx].CallerSym == cSym {
								if list[idx].Confidence < edgeConf {
									list[idx].Confidence = edgeConf
								}
								upgraded = true
								break
							}
						}
						if !upgraded {
							g.symCallers[def.symKey] = append(g.symCallers[def.symKey], SymbolCaller{
								CallerFile: d.relPath,
								CallerSym:  cSym,
								Line:       max(1, int(occ.startLine)),
								Kind:       "call",
								Confidence: edgeConf,
							})
						}
					}
				}
			}
		}
	}

	// Prune unconfirmed `ConfHeuristic` edges & symCallers originating from fresh SCIP files!
	pruned := false
	if len(freshSCIPFiles) > 0 {
		prunedEdges := g.Edges[:0]
		for _, e := range g.Edges {
			if e.Confidence == model.ConfHeuristic && int(e.From) < len(g.Nodes) {
				fromFile := g.Nodes[e.From].File
				if freshSCIPFiles[fromFile] && !confirmedEdges[eKey{e.From, e.To, e.Kind}] {
					pruned = true
					continue
				}
			}
			prunedEdges = append(prunedEdges, e)
		}
		g.Edges = prunedEdges
		for symKey, list := range g.symCallers {
			kept := list[:0]
			for _, c := range list {
				if c.Confidence == model.ConfHeuristic && freshSCIPFiles[c.CallerFile] {
					pruned = true
					continue
				}
				kept = append(kept, c)
			}
			g.symCallers[symKey] = kept
		}
		// Build O(|g.Edges|) index of remaining non-heuristic symbol-level file pairs so pruning is O(|E|), not O(N*|E|)!
		nonHeurSymFilePair := make(map[[2]uint32]bool)
		for _, e := range g.Edges {
			if e.Confidence > model.ConfHeuristic && (e.Kind == model.EdgeCalls || e.Kind == model.EdgeExtends) &&
				int(e.From) < len(g.Nodes) && int(e.To) < len(g.Nodes) {
				fID, ok1 := g.byFile[g.Nodes[e.From].File]
				tID, ok2 := g.byFile[g.Nodes[e.To].File]
				if ok1 && ok2 && fID != tID {
					nonHeurSymFilePair[[2]uint32{fID, tID}] = true
				}
			}
		}
		// Also prune symFileIn/symFileOut pairs from fresh SCIP files that have zero remaining non-heuristic symbol edges!
		for fromID := range freshSCIPFileIDs {
			if outMap := g.symFileOut[fromID]; len(outMap) > 0 {
				for toID := range outMap {
					if pairCount[[2]uint32{fromID, toID}] > 0 || nonHeurSymFilePair[[2]uint32{fromID, toID}] {
						continue
					}
					delete(outMap, toID)
					g.symFileIn[toID] = slices.DeleteFunc(g.symFileIn[toID], func(id uint32) bool { return id == fromID })
					pruned = true
				}
			}
		}
	}

	// Update prod symFileOut/symFileIn AND test-only symTestFileIn (deduped + sorted)!
	inSets := make(map[uint32]map[uint32]bool)
	for pair, cnt := range pairCount {
		fromID, toID := pair[0], pair[1]
		if g.symFileOut[fromID] == nil {
			g.symFileOut[fromID] = make(map[uint32]float64)
		}
		g.symFileOut[fromID][toID] += math.Sqrt(float64(cnt))
		if inSets[toID] == nil {
			inSets[toID] = make(map[uint32]bool, len(g.symFileIn[toID])+2)
			for _, existing := range g.symFileIn[toID] {
				inSets[toID][existing] = true
			}
		}
		if !inSets[toID][fromID] {
			inSets[toID][fromID] = true
			g.symFileIn[toID] = append(g.symFileIn[toID], fromID)
		}
	}
	for toID := range inSets {
		slices.Sort(g.symFileIn[toID])
	}
	testInSets := make(map[uint32]map[uint32]bool)
	for pair := range testPairs {
		fromID, toID := pair[0], pair[1]
		if testInSets[toID] == nil {
			testInSets[toID] = make(map[uint32]bool, len(g.symTestFileIn[toID])+2)
			for _, existing := range g.symTestFileIn[toID] {
				testInSets[toID][existing] = true
			}
		}
		if !testInSets[toID][fromID] {
			testInSets[toID][fromID] = true
			g.symTestFileIn[toID] = append(g.symTestFileIn[toID], fromID)
		}
	}
	for toID := range testInSets {
		slices.Sort(g.symTestFileIn[toID])
	}

	// Post-SCIP interface-caller propagation: propagate SCIP/AST callers along SCIP-discovered EdgeExtends!
	propChanged := false
	if added > 0 {
		propChanged = g.propagatePostSCIPInterfaceCallers()
	}

	if added > 0 || pruned || propChanged || synthesizedAny {
		g.symLeafOnce = sync.Once{}
		g.symCallersByLeaf = nil
	}
	if (added > 0 || pruned || propChanged || synthesizedAny) && len(g.outOffsets) > 0 {
		g.buildCSR()
	}
	return added
}

func scipPathInEngineCache(rel string) bool {
	for seg := range strings.SplitSeq(rel, "/") {
		if config.IsEngineCacheDirName(seg) {
			return true
		}
	}
	return false
}

// SynthesizedFileFacts converts SCIP-synthesized file/symbol nodes (for non-Core-3 languages like
// Rust, C#, Java, Kotlin, C++) that are absent from `existing` into lightweight `*astcore.FileFacts`
// so `loup ctx`, `--refs`, `--trace`, `--impact`, and memory-anchor checks achieve full SCIP parity!
func (g *Graph) SynthesizedFileFacts(existing map[string]*astcore.FileFacts) []*astcore.FileFacts {
	if g == nil {
		return nil
	}
	byFile := make(map[string]*astcore.FileFacts)
	for _, n := range g.Nodes {
		if n.Kind != model.NodeFile || n.File == "" {
			continue
		}
		if existing != nil && existing[n.File] != nil {
			continue
		}
		byFile[n.File] = &astcore.FileFacts{
			SchemaVersion: model.CacheSchemaVersion,
			Path:          n.File,
			Lang:          inferLangFromExt(n.File),
		}
	}
	if len(byFile) == 0 {
		return nil
	}
	for _, n := range g.Nodes {
		if (n.Kind != model.NodeExportedSymbol && n.Kind != model.NodeInternalSymbol) || n.File == "" {
			continue
		}
		ff := byFile[n.File]
		if ff == nil {
			continue
		}
		sl := max(1, int(n.StartLine))
		el := max(sl, int(n.EndLine))
		symName := n.Name
		parentSym := ""
		if dot := strings.LastIndexByte(n.Name, '.'); dot > 0 && dot+1 < len(n.Name) {
			parentSym = n.Name[:dot]
			symName = n.Name[dot+1:]
		}
		ff.Symbols = append(ff.Symbols, astcore.SymbolDecl{
			Name:      symName,
			Kind:      "symbol",
			ParentSym: parentSym,
			Exported:  n.Kind == model.NodeExportedSymbol,
			Signature: n.Name,
			StartLine: sl,
			EndLine:   el,
			LineCount: el - sl + 1,
		})
	}
	out := make([]*astcore.FileFacts, 0, len(byFile))
	for _, ff := range byFile {
		out = append(out, ff)
	}
	slices.SortFunc(out, func(a, b *astcore.FileFacts) int {
		return strings.Compare(a.Path, b.Path)
	})
	return out
}

// HasSCIPFiles reports whether repoRoot contains any `.loup/index.scip`, `index.scip`, or `.loup/scip/*.scip`.
func HasSCIPFiles(repoRoot string) bool {
	units, _ := InspectSCIPFreshness(repoRoot, "")
	return units > 0
}

// InspectSCIPFreshness performs a strictly read-only check of SCIP index files and their optional `.sha` sidecars
// against headSHA (used by `loup doctor` with zero SCIP protobuf decoding overhead).
func InspectSCIPFreshness(repoRoot, headSHA string) (units int, staleUnits int) {
	if repoRoot == "" {
		return 0, 0
	}
	root, err := os.OpenRoot(repoRoot)
	if err != nil {
		return 0, 0
	}
	defer root.Close()
	var cands []string
	for _, rel := range []string{".loup/index.scip", "index.scip"} {
		if info, lErr := root.Lstat(rel); lErr == nil && !info.IsDir() && info.Mode()&os.ModeSymlink == 0 && info.Size() > 0 && info.Size() <= maxSCIPFileBytes {
			cands = append(cands, rel)
			break
		}
	}
	if scipDir, dErr := root.Open(".loup/scip"); dErr == nil {
		if entries, rErr := scipDir.ReadDir(maxSCIPMultiFiles * 2); rErr == nil {
			var multi []string
			for _, e := range entries {
				if e.IsDir() || e.Type()&os.ModeSymlink != 0 {
					continue
				}
				if strings.HasSuffix(strings.ToLower(e.Name()), ".scip") {
					multi = append(multi, ".loup/scip/"+e.Name())
				}
			}
			slices.Sort(multi)
			if len(multi) > maxSCIPMultiFiles {
				multi = multi[:maxSCIPMultiFiles]
			}
			cands = append(cands, multi...)
		}
		_ = scipDir.Close()
	}
	units = len(cands)
	if units == 0 || strings.TrimSpace(headSHA) == "" {
		return units, 0
	}
	headSHA = strings.TrimSpace(headSHA)
	for _, rel := range cands {
		if shaBytes, sErr := root.ReadFile(rel + ".sha"); sErr == nil {
			recorded := strings.TrimSpace(string(shaBytes))
			if recorded != "" && !scipSHAMatches(recorded, headSHA) {
				staleUnits++
			}
		}
	}
	return units, staleUnits
}

// scipSHAMatches checks case-insensitive exact or >=7-char prefix SHA parity between `.scip.sha` and HEAD.
func scipSHAMatches(recorded, headSHA string) bool {
	r := strings.ToLower(strings.TrimSpace(recorded))
	h := strings.ToLower(strings.TrimSpace(headSHA))
	if r == "" || h == "" {
		return true
	}
	if r == h {
		return true
	}
	if len(r) >= 7 && strings.HasPrefix(h, r) {
		return true
	}
	if len(h) >= 7 && strings.HasPrefix(r, h) {
		return true
	}
	return false
}

// FindSymbolNodes finds symbol nodes in g.Nodes matching `symName` (exact or `Parent.Leaf` suffix),
// optionally filtered by `relFile`. Works uniformly across Core-3 AST and standalone SCIP nodes.
func (g *Graph) FindSymbolNodes(relFile, symName string) []model.Node {
	if g == nil || strings.TrimSpace(symName) == "" {
		return nil
	}
	relFile = strings.TrimPrefix(filepath.ToSlash(strings.TrimSpace(relFile)), "./")
	var out []model.Node
	for _, n := range g.Nodes {
		if n.Kind != model.NodeExportedSymbol && n.Kind != model.NodeInternalSymbol {
			continue
		}
		if relFile != "" && n.File != relFile {
			continue
		}
		if n.Name == symName || strings.HasSuffix(n.Name, "."+symName) {
			out = append(out, n)
		}
	}
	return out
}

func inferLangFromExt(relPath string) astcore.Language {
	switch strings.ToLower(path.Ext(relPath)) {
	case ".rs":
		return astcore.LangRust
	case ".cs":
		return "c_sharp"
	case ".java":
		return "java"
	case ".kt", ".kts":
		return "kotlin"
	case ".cpp", ".cc", ".cxx", ".hpp", ".h", ".c":
		return "cpp"
	case ".rb":
		return "ruby"
	case ".php":
		return "php"
	case ".swift":
		return "swift"
	default:
		return astcore.Language(strings.TrimPrefix(strings.ToLower(path.Ext(relPath)), "."))
	}
}

