package graph

import (
	"encoding/binary"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/seaG7/Loup/internal/model"
)

const (
	maxSCIPFileBytes   int64 = 64 * 1024 * 1024
	maxSCIPDocuments         = 200_000
	maxSCIPOccurrences       = 2_000_000
	scipRoleDefinition       = 0x1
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

// overlaySCIP auto-detects `.loup/index.scip` or `index.scip` (capped at 64 MiB) and overlays
// compiler-precision cross-file definition/reference edges (`ConfCompiler`) onto the CSR graph.
// Zero background daemon, zero external protobuf runtime dependency.
func (g *Graph) overlaySCIP(repoRoot string) int {
	if g == nil || repoRoot == "" {
		return 0
	}
	for _, rel := range []string{".loup/index.scip", "index.scip"} {
		full := filepath.Join(repoRoot, filepath.FromSlash(rel))
		info, err := os.Lstat(full)
		if err != nil || info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Size() == 0 || info.Size() > maxSCIPFileBytes {
			continue
		}
		f, err := os.Open(full)
		if err != nil {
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

// OverlaySCIPBytes decodes a raw SCIP proto3 binary index and adds compiler-precision (`ConfCompiler`)
// cross-file edges to `g`, returning the number of new/upgraded edges applied.
func (g *Graph) OverlaySCIPBytes(raw []byte) int {
	if g == nil || len(raw) == 0 || int64(len(raw)) > maxSCIPFileBytes {
		return 0
	}
	docs, ok := decodeSCIPIndex(raw)
	if !ok || len(docs) == 0 {
		return 0
	}

	// Pass 1: map every non-local SCIP symbol -> defining file node ID(s) in g.
	symDefs := make(map[string][]uint32, len(docs)*8)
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
			if occ.symbolRoles&scipRoleDefinition != 0 && !seenDef[occ.symbol] {
				seenDef[occ.symbol] = true
				symDefs[occ.symbol] = append(symDefs[occ.symbol], fid)
			}
		}
	}
	if len(symDefs) == 0 {
		return 0
	}

	// Index existing edges so we can upgrade confidence to ConfCompiler without duplicates.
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

	added := 0
	for _, d := range docs {
		fromID, exists := g.byFile[d.relPath]
		if !exists {
			continue
		}
		for _, occ := range d.occurrences {
			if occ.symbol == "" || strings.HasPrefix(occ.symbol, "local ") || occ.symbolRoles&scipRoleDefinition != 0 {
				continue
			}
			defFiles := symDefs[occ.symbol]
			for _, toID := range defFiles {
				if toID == fromID {
					continue
				}
				// Record compiler-verified symbol reference weight for PPR & Leiden!
				if g.symFileOut[fromID] == nil {
					g.symFileOut[fromID] = make(map[uint32]float64)
				}
				g.symFileOut[fromID][toID] += 1.5

				k := eKey{from: fromID, to: toID, kind: model.EdgeImports}
				if idx, dup := edgeIdx[k]; dup {
					if g.Edges[idx].Confidence < model.ConfCompiler {
						g.Edges[idx].Confidence = model.ConfCompiler
						added++
					}
				} else {
					edgeIdx[k] = len(g.Edges)
					g.Edges = append(g.Edges, model.Edge{
						From:       fromID,
						To:         toID,
						Kind:       model.EdgeImports,
						Confidence: model.ConfCompiler,
					})
					added++
				}
			}
		}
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
			// Packed repeated int32 `range` (standard proto3 encoding!).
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
			// Unpacked repeated int32 `range` (proto2 / non-packed encoder fallback).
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
	case 0: // varint
		_, n := binary.Uvarint(buf[pos:])
		if n <= 0 {
			return pos, false
		}
		return pos + n, true
	case 1: // 64-bit
		if pos+8 > len(buf) {
			return pos, false
		}
		return pos + 8, true
	case 2: // length-delimited
		_, nextPos, ok := readProtoBytes(buf, pos)
		return nextPos, ok
	case 5: // 32-bit
		if pos+4 > len(buf) {
			return pos, false
		}
		return pos + 4, true
	default:
		return pos, false
	}
}
