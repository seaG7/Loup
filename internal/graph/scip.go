package graph

import (
	"encoding/binary"
	"io"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/seaG7/Loup/internal/model"
)

const (
	maxSCIPFileBytes   int64 = 64 * 1024 * 1024
	maxSCIPDocuments         = 200_000
	maxSCIPOccurrences       = 2_000_000
	scipRoleDefinition       = 0x1
	scipRoleImport           = 0x2
	scipRoleForwardDef       = 0x40
)

type scipDoc struct {
	relPath     string
	occurrences []scipOccurrence
}

type scipOccurrence struct {
	symbol      string
	symbolRoles int32
	startLine   int32
}

// overlaySCIP auto-detects `.loup/index.scip` or `index.scip` (capped at 64 MiB, confined via os.OpenRoot)
// and overlays compiler-precision cross-file & symbol-level edges (`ConfCompiler`) onto the CSR graph.
func (g *Graph) overlaySCIP(repoRoot string) int {
	if g == nil || repoRoot == "" {
		return 0
	}
	root, err := os.OpenRoot(repoRoot)
	if err != nil {
		return 0
	}
	defer root.Close()
	for _, rel := range []string{".loup/index.scip", "index.scip"} {
		info, lErr := os.Lstat(filepath.Join(repoRoot, filepath.FromSlash(rel)))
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
		return g.OverlaySCIPBytes(raw)
	}
	return 0
}

// OverlaySCIPBytes decodes a raw SCIP proto3 binary index and overlays compiler-precision (`ConfCompiler`)
// cross-file AND symbol-level edges onto `g`, updating `symFileOut`, `symFileIn`, `EdgeCalls`, and `symCallers`
// so SymbolBlastRadius, FileCentrality, PPR, Leiden, and `loup_symbol(refs|trace)` all benefit!
func (g *Graph) OverlaySCIPBytes(raw []byte) int {
	if g == nil || len(raw) == 0 || int64(len(raw)) > maxSCIPFileBytes {
		return 0
	}
	docs, ok := decodeSCIPIndex(raw)
	if !ok || len(docs) == 0 {
		return 0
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
	if g.symCallers == nil {
		g.symCallers = make(map[string][]SymbolCaller)
	}

	addOrUpgradeEdge := func(from, to uint32, kind model.EdgeKind) bool {
		k := eKey{from: from, to: to, kind: kind}
		if idx, dup := edgeIdx[k]; dup {
			if g.Edges[idx].Confidence < model.ConfCompiler {
				g.Edges[idx].Confidence = model.ConfCompiler
				return true
			}
			return false
		}
		edgeIdx[k] = len(g.Edges)
		g.Edges = append(g.Edges, model.Edge{
			From:       from,
			To:         to,
			Kind:       kind,
			Confidence: model.ConfCompiler,
		})
		return true
	}

	// Count cross-file occurrences per (fromID, toID) so weights use bounded sqrt(cnt) scaling!
	pairCount := make(map[[2]uint32]int)
	seenCallerKey := make(map[string]bool)
	added := 0

	for _, d := range docs {
		fromID, exists := g.byFile[d.relPath]
		if !exists {
			continue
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
			callerNode, hasCallerSym := findClosestSymAtLine(fromID, occ.startLine)
			for _, def := range defList {
				if def.fileID == fromID {
					continue
				}
				pairCount[[2]uint32{fromID, def.fileID}]++
				if addOrUpgradeEdge(fromID, def.fileID, model.EdgeImports) {
					added++
				}
				if def.hasSym {
					srcID := fromID
					if hasCallerSym {
						srcID = callerNode.ID
					}
					if addOrUpgradeEdge(srcID, def.symID, model.EdgeCalls) {
						added++
					}
					ck := def.symKey + "\x00" + d.relPath
					if !seenCallerKey[ck] {
						seenCallerKey[ck] = true
						cSym := ""
						if hasCallerSym {
							cSym = callerNode.Name
						}
						g.symCallers[def.symKey] = append(g.symCallers[def.symKey], SymbolCaller{
							CallerFile: d.relPath,
							CallerSym:  cSym,
							Line:       max(1, int(occ.startLine)),
							Kind:       "call",
							Confidence: model.ConfCompiler,
						})
					}
				}
			}
		}
	}

	// Update BOTH symFileOut (bounded sqrt weight) AND symFileIn (deduped + sorted)!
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

	if added > 0 && len(g.outOffsets) > 0 {
		g.buildCSR()
	}
	return added
}

// decodeSCIPIndex implements a strict, bounded pure-Go proto3 wire decoder for `scip.Index`.
func decodeSCIPIndex(buf []byte) ([]scipDoc, bool) {
	var docs []scipDoc
	totalOcc := 0
	pos := 0
	for pos < len(buf) {
		tag, n := binary.Uvarint(buf[pos:])
		if n <= 0 {
			return nil, false
		}
		pos += n
		fieldNum := tag >> 3
		wireType := tag & 0x7
		if fieldNum == 2 && wireType == 2 {
			sub, nextPos, ok := readProtoBytes(buf, pos)
			if !ok {
				return nil, false
			}
			pos = nextPos
			if len(docs) >= maxSCIPDocuments {
				break
			}
			d, occCount, ok := decodeSCIPDocument(sub, maxSCIPOccurrences-totalOcc)
			if !ok {
				return nil, false
			}
			totalOcc += occCount
			if d.relPath != "" {
				docs = append(docs, d)
			}
			continue
		}
		nextPos, ok := skipProtoField(buf, pos, wireType)
		if !ok {
			return nil, false
		}
		pos = nextPos
	}
	return docs, true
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
