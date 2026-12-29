package graph

import (
	"encoding/binary"
	"io"
	"math"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/config"
	"github.com/seaG7/Loup/internal/model"
)

const (
	maxSCIPFileBytes   int64 = 64 * 1024 * 1024
	maxSCIPDocuments         = 200_000
	maxSCIPOccurrences       = 2_000_000
	maxSCIPMultiFiles        = 16
	scipRoleDefinition       = 0x1
	scipRoleImport           = 0x2
	scipRoleForwardDef       = 0x40
)

type scipDoc struct {
	relPath     string
	occurrences []scipOccurrence
	implRels    []scipImplRel
	symNames    map[string]string // scip symbol -> display_name from Document.symbols
}

type scipImplRel struct {
	implSymbol  string
	ifaceSymbol string
}

type scipOccurrence struct {
	symbol      string
	symbolRoles int32
	startLine   int32
	endLine     int32 // populated from SCIP Occurrence.enclosing_range (field 7) when present
}

// overlaySCIP auto-detects `.loup/index.scip`, `index.scip`, and multi-unit `.loup/scip/*.scip`
// (capped at 64 MiB each, confined via os.OpenRoot) and overlays compiler-precision edges (`ConfCompiler`).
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

	totalAdded := 0
	headSHA := ""
	headChecked := false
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
				if wantSHA != "" && headSHA != "" && !strings.EqualFold(wantSHA, headSHA) {
					shaMismatch = true
				}
			}
			_ = sf.Close()
		}
		totalAdded += g.overlaySCIPBytesWithStaleness(raw, repoRoot, info.ModTime(), shaMismatch)
	}
	return totalAdded
}

// readGitHeadSHAFast resolves HEAD commit SHA in pure Go without spawning git.exe (Layer 3 isolation),
// supporting linked worktrees (`commondir`), `packed-refs`, and strict ref-path validation!
func readGitHeadSHAFast(repoRoot string) string {
	gitDir := filepath.Join(repoRoot, ".git")
	if info, err := os.Stat(gitDir); err == nil && !info.IsDir() {
		if b, err := os.ReadFile(gitDir); err == nil {
			line := strings.TrimSpace(string(b))
			if strings.HasPrefix(line, "gitdir:") {
				rel := strings.TrimSpace(strings.TrimPrefix(line, "gitdir:"))
				if filepath.IsAbs(rel) {
					gitDir = filepath.Clean(rel)
				} else {
					gitDir = filepath.Clean(filepath.Join(repoRoot, rel))
				}
			}
		}
	}
	commonDir := gitDir
	if rawCommon, err := os.ReadFile(filepath.Join(gitDir, "commondir")); err == nil {
		if rel := strings.TrimSpace(string(rawCommon)); rel != "" {
			if filepath.IsAbs(rel) {
				commonDir = filepath.Clean(rel)
			} else {
				commonDir = filepath.Clean(filepath.Join(gitDir, rel))
			}
		}
	}
	headRaw, err := os.ReadFile(filepath.Join(gitDir, "HEAD"))
	if err != nil {
		return ""
	}
	head := strings.TrimSpace(string(headRaw))
	if !strings.HasPrefix(head, "ref:") {
		return head
	}
	refName := strings.TrimSpace(strings.TrimPrefix(head, "ref:"))
	if refName == "" || strings.HasPrefix(refName, "/") || strings.Contains(refName, "..") || strings.Contains(refName, `\`) {
		return ""
	}
	for _, baseDir := range []string{gitDir, commonDir} {
		if refRaw, err := os.ReadFile(filepath.Join(baseDir, filepath.FromSlash(refName))); err == nil {
			if sha := strings.TrimSpace(string(refRaw)); sha != "" {
				return sha
			}
		}
	}
	// Fallback to packed-refs in commonDir (standard after `git gc` or CI clones!)
	if packedRaw, err := os.ReadFile(filepath.Join(commonDir, "packed-refs")); err == nil {
		for line := range strings.SplitSeq(strings.ReplaceAll(string(packedRaw), "\r\n", "\n"), "\n") {
			t := strings.TrimSpace(line)
			if t == "" || strings.HasPrefix(t, "#") || strings.HasPrefix(t, "^") {
				continue
			}
			sha, name, ok := strings.Cut(t, " ")
			if ok && strings.TrimSpace(name) == refName {
				return strings.TrimSpace(sha)
			}
		}
	}
	return ""
}

// OverlaySCIPBytes decodes a raw SCIP proto3 binary index and overlays compiler-precision (`ConfCompiler`)
// cross-file AND symbol-level edges onto `g`, updating `symFileOut`, `symFileIn`, `EdgeCalls`, and `symCallers`
// so SymbolBlastRadius, FileCentrality, PPR, Leiden, and `loup_symbol(refs|trace)` all benefit!
func (g *Graph) OverlaySCIPBytes(raw []byte) int {
	return g.overlaySCIPBytesWithStaleness(raw, "", time.Time{}, false)
}

func (g *Graph) overlaySCIPBytesWithStaleness(raw []byte, repoRoot string, scipMtime time.Time, shaMismatch bool) int {
	if g == nil || len(raw) == 0 || int64(len(raw)) > maxSCIPFileBytes {
		return 0
	}
	docs, projectRootURI, ok := decodeSCIPIndexWithMeta(raw)
	if !ok || len(docs) == 0 {
		return 0
	}
	// Resolve sub-unit `project_root` (e.g. `.loup/scip/web.scip` with `file:///repo/apps/web`) into repo-relative doc paths!
	var openRoot *os.Root
	if repoRoot != "" {
		if r, rErr := os.OpenRoot(repoRoot); rErr == nil {
			openRoot = r
			defer openRoot.Close()
		}
	}
	if prefix := scipProjectRootPrefix(projectRootURI, repoRoot); prefix != "" {
		for i := range docs {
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
	}

	// Single-stat staleness & existence cache so each SCIP doc path is stat'd at most ONCE!
	// If a referenced file's mtime > index.scip mtime (or index.scip.sha mismatches HEAD), downgrade its edges to ConfAST.
	staleFile := make(map[string]bool, len(docs))
	existsOnDisk := make(map[string]bool, len(docs))
	for _, d := range docs {
		if _, checked := staleFile[d.relPath]; checked {
			continue
		}
		if openRoot != nil && d.relPath != "" && filepath.IsLocal(filepath.FromSlash(d.relPath)) {
			if st, sErr := openRoot.Lstat(filepath.FromSlash(d.relPath)); sErr == nil && !st.IsDir() && st.Mode()&os.ModeSymlink == 0 {
				existsOnDisk[d.relPath] = true
				staleFile[d.relPath] = shaMismatch || (!scipMtime.IsZero() && st.ModTime().After(scipMtime))
				continue
			}
		}
		staleFile[d.relPath] = shaMismatch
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
		if openRoot != nil && !existsOnDisk[d.relPath] {
			continue
		}
		fid := uint32(len(g.Nodes))
		canon := "file:" + d.relPath
		dom := InferDomain(d.relPath)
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

// scipShortSymbolName extracts a human-readable identifier from a SCIP symbol string
// (e.g. `scip-go gomod pkg 1.0 pkg/Auth#Validate().` -> `Auth.Validate`, `...#Foo.` -> `Foo`).
func scipShortSymbolName(sym string) string {
	s := strings.TrimSpace(sym)
	if s == "" {
		return ""
	}
	// SCIP format: `<scheme> <manager> <pkg> <ver> <descriptors>` (5 space-separated parts, descriptors last).
	if idx := strings.LastIndexByte(s, ' '); idx >= 0 && idx+1 < len(s) {
		s = s[idx+1:]
	}
	if slash := strings.LastIndexByte(s, '/'); slash >= 0 && slash+1 < len(s) {
		s = s[slash+1:]
	}
	// Strip SCIP descriptor punctuation (`().`, `.`, `#`, `:`, `!`, `()`, `[T]`) while keeping `Type.Method`.
	s = strings.TrimRight(s, ".#:!()")
	s = strings.ReplaceAll(s, "().", ".")
	s = strings.ReplaceAll(s, "()", "")
	s = strings.ReplaceAll(s, "#", ".")
	s = strings.Trim(s, ". ")
	if s == "" || len(s) > 96 {
		return ""
	}
	return s
}

// decodeSCIPIndex implements a strict, bounded pure-Go proto3 wire decoder for `scip.Index`.
func decodeSCIPIndex(buf []byte) ([]scipDoc, bool) {
	docs, _, ok := decodeSCIPIndexWithMeta(buf)
	return docs, ok
}

func decodeSCIPIndexWithMeta(buf []byte) ([]scipDoc, string, bool) {
	var docs []scipDoc
	var projectRoot string
	totalOcc := 0
	pos := 0
	for pos < len(buf) {
		tag, n := binary.Uvarint(buf[pos:])
		if n <= 0 {
			return nil, "", false
		}
		pos += n
		fieldNum := tag >> 3
		wireType := tag & 0x7
		if fieldNum == 1 && wireType == 2 {
			sub, nextPos, ok := readProtoBytes(buf, pos)
			if !ok {
				return nil, "", false
			}
			pos = nextPos
			if pr, ok := decodeSCIPMetadataProjectRoot(sub); ok && pr != "" {
				projectRoot = pr
			}
			continue
		}
		if fieldNum == 2 && wireType == 2 {
			sub, nextPos, ok := readProtoBytes(buf, pos)
			if !ok {
				return nil, "", false
			}
			pos = nextPos
			if len(docs) >= maxSCIPDocuments {
				break
			}
			d, occCount, ok := decodeSCIPDocument(sub, maxSCIPOccurrences-totalOcc)
			if !ok {
				return nil, "", false
			}
			totalOcc += occCount
			if d.relPath != "" {
				docs = append(docs, d)
			}
			continue
		}
		nextPos, ok := skipProtoField(buf, pos, wireType)
		if !ok {
			return nil, "", false
		}
		pos = nextPos
	}
	return docs, projectRoot, true
}

func decodeSCIPMetadataProjectRoot(buf []byte) (string, bool) {
	pos := 0
	for pos < len(buf) {
		tag, n := binary.Uvarint(buf[pos:])
		if n <= 0 {
			return "", false
		}
		pos += n
		fieldNum := tag >> 3
		wireType := tag & 0x7
		if fieldNum == 3 && wireType == 2 {
			sub, nextPos, ok := readProtoBytes(buf, pos)
			if !ok {
				return "", false
			}
			pos = nextPos
			return strings.TrimSpace(string(sub)), true
		}
		nextPos, ok := skipProtoField(buf, pos, wireType)
		if !ok {
			return "", false
		}
		pos = nextPos
	}
	return "", true
}

func scipProjectRootPrefix(projectRootURI, repoRoot string) string {
	if projectRootURI == "" || repoRoot == "" {
		return ""
	}
	raw := strings.TrimSpace(projectRootURI)
	if u, err := url.Parse(raw); err == nil && u.Scheme == "file" {
		p := u.Path
		// Handle Windows `file://C:/repo/sub` (Host == "C:") without turning it into UNC `//C:/...`!
		if len(u.Host) == 2 && u.Host[1] == ':' {
			p = u.Host + p
		} else if u.Host != "" && !strings.EqualFold(u.Host, "localhost") {
			p = "//" + u.Host + p
		}
		if len(p) >= 3 && p[0] == '/' && p[2] == ':' {
			p = p[1:]
		}
		raw = filepath.FromSlash(p)
	}
	cleanRepo := filepath.Clean(repoRoot)
	cleanRaw := filepath.Clean(raw)
	if rel, err := filepath.Rel(cleanRepo, cleanRaw); err == nil {
		rel = filepath.ToSlash(rel)
		if rel != "." && rel != "" && !strings.HasPrefix(rel, "..") && !strings.HasPrefix(rel, "/") {
			return strings.TrimSuffix(rel, "/")
		}
	}
	// Windows case-insensitive drive/folder mismatch fallback (`file:///d%3A/reps/loup/apps/web` vs `D:\Reps\Loup`)!
	if runtime.GOOS == "windows" {
		repoSlash := strings.TrimSuffix(filepath.ToSlash(cleanRepo), "/")
		rawSlash := strings.TrimSuffix(filepath.ToSlash(cleanRaw), "/")
		if len(rawSlash) > len(repoSlash)+1 && strings.EqualFold(rawSlash[:len(repoSlash)], repoSlash) && rawSlash[len(repoSlash)] == '/' {
			rel := strings.TrimPrefix(rawSlash[len(repoSlash)+1:], "/")
			if rel != "" && !strings.HasPrefix(rel, "..") {
				return rel
			}
		}
	}
	return ""
}

func decodeSCIPDocument(buf []byte, occBudget int) (scipDoc, int, bool) {
	var doc scipDoc
	pos := 0
	for pos < len(buf) {
		tag, n := binary.Uvarint(buf[pos:])
		if n <= 0 {
			return scipDoc{}, 0, false
		}
		pos += n
		fieldNum := tag >> 3
		wireType := tag & 0x7
		switch {
		case fieldNum == 1 && wireType == 2:
			sub, nextPos, ok := readProtoBytes(buf, pos)
			if !ok {
				return scipDoc{}, 0, false
			}
			pos = nextPos
			rel := strings.TrimPrefix(filepath.ToSlash(strings.TrimSpace(string(sub))), "./")
			if !strings.Contains(rel, "..") && !strings.HasPrefix(rel, "/") {
				doc.relPath = rel
			}
		case fieldNum == 2 && wireType == 2:
			sub, nextPos, ok := readProtoBytes(buf, pos)
			if !ok {
				return scipDoc{}, 0, false
			}
			pos = nextPos
			if len(doc.occurrences) >= occBudget {
				continue
			}
			occ, ok := decodeSCIPOccurrence(sub)
			if !ok {
				return scipDoc{}, 0, false
			}
			if occ.symbol != "" {
				doc.occurrences = append(doc.occurrences, occ)
			}
		case fieldNum == 3 && wireType == 2:
			// SCIP Document.symbols (`repeated SymbolInformation`): decode `display_name` + `is_implementation` relationships!
			sub, nextPos, ok := readProtoBytes(buf, pos)
			if !ok {
				return scipDoc{}, 0, false
			}
			pos = nextPos
			if symID, dispName, rels, ok := decodeSCIPSymbolInfo(sub); ok {
				if symID != "" && dispName != "" {
					if doc.symNames == nil {
						doc.symNames = make(map[string]string)
					}
					doc.symNames[symID] = dispName
				}
				if len(rels) > 0 {
					doc.implRels = append(doc.implRels, rels...)
				}
			}
		default:
			nextPos, ok := skipProtoField(buf, pos, wireType)
			if !ok {
				return scipDoc{}, 0, false
			}
			pos = nextPos
		}
	}
	return doc, len(doc.occurrences), true
}

func decodeSCIPOccurrence(buf []byte) (scipOccurrence, bool) {
	var occ scipOccurrence
	hasLine := false
	pos := 0
	for pos < len(buf) {
		tag, n := binary.Uvarint(buf[pos:])
		if n <= 0 {
			return scipOccurrence{}, false
		}
		pos += n
		fieldNum := tag >> 3
		wireType := tag & 0x7
		switch {
		case fieldNum == 1 && wireType == 2:
			sub, nextPos, ok := readProtoBytes(buf, pos)
			if !ok {
				return scipOccurrence{}, false
			}
			pos = nextPos
			rPos := 0
			for rPos < len(sub) {
				v, rn := binary.Uvarint(sub[rPos:])
				if rn <= 0 {
					return scipOccurrence{}, false
				}
				rPos += rn
				if !hasLine {
					occ.startLine = int32(v) + 1
					hasLine = true
				}
			}
		case fieldNum == 1 && wireType == 0:
			v, vn := binary.Uvarint(buf[pos:])
			if vn <= 0 {
				return scipOccurrence{}, false
			}
			pos += vn
			if !hasLine {
				occ.startLine = int32(v) + 1
				hasLine = true
			}
		case fieldNum == 2 && wireType == 2:
			sub, nextPos, ok := readProtoBytes(buf, pos)
			if !ok {
				return scipOccurrence{}, false
			}
			pos = nextPos
			occ.symbol = string(sub)
		case fieldNum == 3 && wireType == 0:
			v, vn := binary.Uvarint(buf[pos:])
			if vn <= 0 {
				return scipOccurrence{}, false
			}
			pos += vn
			occ.symbolRoles = int32(v)
		case fieldNum == 7 && wireType == 2:
			// SCIP Occurrence.enclosing_range (packed repeated int32): 3-elem [sLine, sChar, eChar] or 4-elem [sLine, sChar, eLine, eChar].
			sub, nextPos, ok := readProtoBytes(buf, pos)
			if !ok {
				return scipOccurrence{}, false
			}
			pos = nextPos
			var vals []int32
			for rPos := 0; rPos < len(sub); {
				v, rn := binary.Uvarint(sub[rPos:])
				if rn <= 0 {
					return scipOccurrence{}, false
				}
				rPos += rn
				vals = append(vals, int32(v))
			}
			if len(vals) == 4 {
				occ.endLine = vals[2] + 1
			} else if len(vals) == 3 {
				occ.endLine = vals[0] + 1
			}
		default:
			nextPos, ok := skipProtoField(buf, pos, wireType)
			if !ok {
				return scipOccurrence{}, false
			}
			pos = nextPos
		}
	}
	return occ, true
}

// decodeSCIPSymbolInfo extracts symbol ID, optional `display_name` (field 6), and `is_implementation`
// relationships (field 4 = repeated Relationship{field 1 = symbol, field 3 = is_implementation}).
func decodeSCIPSymbolInfo(buf []byte) (sym string, displayName string, impls []scipImplRel, ok bool) {
	var targets []string
	pos := 0
	for pos < len(buf) {
		tag, n := binary.Uvarint(buf[pos:])
		if n <= 0 {
			return "", "", nil, false
		}
		pos += n
		fieldNum := tag >> 3
		wireType := tag & 0x7
		switch {
		case fieldNum == 1 && wireType == 2:
			sub, nextPos, rOK := readProtoBytes(buf, pos)
			if !rOK {
				return "", "", nil, false
			}
			pos = nextPos
			sym = string(sub)
		case fieldNum == 4 && wireType == 2:
			sub, nextPos, rOK := readProtoBytes(buf, pos)
			if !rOK {
				return "", "", nil, false
			}
			pos = nextPos
			if tgt, isImpl, rOK2 := decodeSCIPRelationship(sub); rOK2 && isImpl && tgt != "" {
				targets = append(targets, tgt)
			}
		case fieldNum == 6 && wireType == 2:
			sub, nextPos, rOK := readProtoBytes(buf, pos)
			if !rOK {
				return "", "", nil, false
			}
			pos = nextPos
			displayName = strings.TrimSpace(string(sub))
		default:
			nextPos, rOK := skipProtoField(buf, pos, wireType)
			if !rOK {
				return "", "", nil, false
			}
			pos = nextPos
		}
	}
	if sym == "" || len(targets) == 0 {
		return sym, displayName, nil, true
	}
	out := make([]scipImplRel, 0, len(targets))
	for _, t := range targets {
		out = append(out, scipImplRel{implSymbol: sym, ifaceSymbol: t})
	}
	return sym, displayName, out, true
}

func decodeSCIPRelationship(buf []byte) (targetSym string, isImpl bool, ok bool) {
	pos := 0
	for pos < len(buf) {
		tag, n := binary.Uvarint(buf[pos:])
		if n <= 0 {
			return "", false, false
		}
		pos += n
		fieldNum := tag >> 3
		wireType := tag & 0x7
		switch {
		case fieldNum == 1 && wireType == 2:
			sub, nextPos, ok := readProtoBytes(buf, pos)
			if !ok {
				return "", false, false
			}
			pos = nextPos
			targetSym = string(sub)
		case fieldNum == 3 && wireType == 0:
			v, vn := binary.Uvarint(buf[pos:])
			if vn <= 0 {
				return "", false, false
			}
			pos += vn
			isImpl = v != 0
		default:
			nextPos, ok := skipProtoField(buf, pos, wireType)
			if !ok {
				return "", false, false
			}
			pos = nextPos
		}
	}
	return targetSym, isImpl, true
}

func readProtoBytes(buf []byte, pos int) ([]byte, int, bool) {
	length, n := binary.Uvarint(buf[pos:])
	if n <= 0 {
		return nil, pos, false
	}
	pos += n
	if length > uint64(len(buf)-pos) {
		return nil, pos, false
	}
	end := pos + int(length)
	return buf[pos:end], end, true
}

func skipProtoField(buf []byte, pos int, wireType uint64) (int, bool) {
	switch wireType {
	case 0:
		_, n := binary.Uvarint(buf[pos:])
		if n <= 0 {
			return pos, false
		}
		return pos + n, true
	case 1:
		if pos+8 > len(buf) {
			return pos, false
		}
		return pos + 8, true
	case 2:
		_, nextPos, ok := readProtoBytes(buf, pos)
		return nextPos, ok
	case 5:
		if pos+4 > len(buf) {
			return pos, false
		}
		return pos + 4, true
	default:
		return pos, false
	}
}
