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

type langSymKey struct {
	family string
	name   string
}

type reExportEdge struct {
	targetFile string
	origName   string // "*" for wildcard
}

type symbolEdgeIndex struct {
	byFileSym           map[string]map[string]symDefTarget
	byFileMethodLeaf    map[string]map[string][]symDefTarget
	byGoPkgSym          map[string]map[string][]symDefTarget
	byGoTestPkgSym      map[string]map[string][]symDefTarget
	byGoPkgMethodLeaf   map[string]map[string][]symDefTarget
	globalByLangName    map[langSymKey][]symDefTarget
	globalDefCount      map[string]int
	allSymsByName       map[string][]symDefTarget
	allMethodLeafByName map[string][]symDefTarget
	reExports           map[string]map[string][]reExportEdge
	goPkgStructFields   map[string]map[string]map[string]string
}

func buildSymbolEdgeIndex(
	g *Graph,
	sorted []*astcore.FileFacts,
	resolver *depResolver,
	addUniqueEdge func(uint32, uint32, model.EdgeKind, model.EdgeConfidence),
) *symbolEdgeIndex {
	idx := &symbolEdgeIndex{
		byFileSym:           make(map[string]map[string]symDefTarget, len(sorted)),
		byFileMethodLeaf:    make(map[string]map[string][]symDefTarget, len(sorted)),
		byGoPkgSym:          make(map[string]map[string][]symDefTarget),
		byGoTestPkgSym:      make(map[string]map[string][]symDefTarget),
		byGoPkgMethodLeaf:   make(map[string]map[string][]symDefTarget),
		globalByLangName:    make(map[langSymKey][]symDefTarget),
		globalDefCount:      make(map[string]int),
		allSymsByName:       make(map[string][]symDefTarget),
		allMethodLeafByName: make(map[string][]symDefTarget),
		reExports:           make(map[string]map[string][]reExportEdge),
		goPkgStructFields:   make(map[string]map[string]map[string]string),
	}
	fileByID := make(map[uint32]*astcore.FileFacts, len(sorted))

	// 1. Index exported & internal symbols and emit EdgeDefines (File -> Symbol)
	for _, f := range sorted {
		if f == nil {
			continue
		}
		fid, ok := g.byFile[f.Path]
		if !ok {
			continue
		}
		fileByID[fid] = f
		if idx.byFileSym[f.Path] == nil {
			idx.byFileSym[f.Path] = make(map[string]symDefTarget)
		}
		goDir := ""
		isTestFile := astcore.IsTestFile(f.Path)
		if isSameDirNamespaceLang(f.Lang) {
			goDir = goPkgKey(f.Lang, f.Path, f.Package)
			if !isTestFile {
				if idx.byGoPkgSym[goDir] == nil {
					idx.byGoPkgSym[goDir] = make(map[string][]symDefTarget)
				}
				if idx.byGoPkgMethodLeaf[goDir] == nil {
					idx.byGoPkgMethodLeaf[goDir] = make(map[string][]symDefTarget)
				}
			} else if idx.byGoTestPkgSym[goDir] == nil {
				idx.byGoTestPkgSym[goDir] = make(map[string][]symDefTarget)
			}
		}
		for _, sym := range f.Symbols {
			if sym.Name == "" {
				continue
			}
			displayName := sym.Name
			if sym.ParentSym != "" && !strings.Contains(sym.Name, ".") {
				displayName = sym.ParentSym + "." + sym.Name
			}
			var cid string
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
			tgt := symDefTarget{file: f.Path, fileID: fid, symID: sid, name: displayName, kind: sym.Kind, buildTag: f.BuildTag}
			if _, dup := idx.byFileSym[f.Path][displayName]; !dup || sym.Exported {
				idx.byFileSym[f.Path][displayName] = tgt
			}
			if sym.Name != displayName {
				if _, dup := idx.byFileSym[f.Path][sym.Name]; !dup {
					idx.byFileSym[f.Path][sym.Name] = tgt
				}
			}
			if sym.IsDefaultExport {
				idx.byFileSym[f.Path]["default"] = tgt
			}
			_, methodLeaf, hasDot := strings.Cut(displayName, ".")
			if hasDot && methodLeaf != "" {
				if idx.byFileMethodLeaf[f.Path] == nil {
					idx.byFileMethodLeaf[f.Path] = make(map[string][]symDefTarget)
				}
				idx.byFileMethodLeaf[f.Path][methodLeaf] = append(idx.byFileMethodLeaf[f.Path][methodLeaf], tgt)
			}
			if goDir != "" {
				if !isTestFile {
					idx.byGoPkgSym[goDir][displayName] = append(idx.byGoPkgSym[goDir][displayName], tgt)
					if hasDot && methodLeaf != "" {
						idx.byGoPkgMethodLeaf[goDir][methodLeaf] = append(idx.byGoPkgMethodLeaf[goDir][methodLeaf], tgt)
					}
				} else {
					idx.byGoTestPkgSym[goDir][displayName] = append(idx.byGoTestPkgSym[goDir][displayName], tgt)
				}
			}
			if sym.Exported && !astcore.IsTestFile(f.Path) {
				fam := langFamily(f.Lang)
				idx.globalByLangName[langSymKey{family: fam, name: displayName}] = append(idx.globalByLangName[langSymKey{family: fam, name: displayName}], tgt)
				idx.globalDefCount[displayName]++
				if hasDot && methodLeaf != "" {
					idx.globalByLangName[langSymKey{family: fam, name: methodLeaf}] = append(idx.globalByLangName[langSymKey{family: fam, name: methodLeaf}], tgt)
					idx.globalDefCount[methodLeaf]++
				}
			}
		}
	}

	// 1b. Promote Go embedded struct methods & type-alias methods (up to 3 hops) deterministically.
	type promoItem struct {
		filePath string
		goDir    string
		dstKey   string
		tgt      symDefTarget
	}
	for range 3 {
		var pending []promoItem
		for _, f := range sorted {
			if f == nil || f.Lang != astcore.LangGo || astcore.IsTestFile(f.Path) {
				continue
			}
			goDir := goPkgKey(f.Lang, f.Path, f.Package)
			for _, ref := range f.Refs {
				if ref.Kind != "extends" || ref.EnclosingSymIdx < 0 || int(ref.EnclosingSymIdx) >= len(f.Symbols) {
					continue
				}
				enc := f.Symbols[ref.EnclosingSymIdx]
				if enc.Kind != "struct" && enc.Kind != "type" && enc.Kind != "interface" {
					continue
				}
				srcPrefix := ref.Name + "."
				var srcMaps []map[string][]symDefTarget
				if ref.Qualifier == "" {
					if m := idx.byGoPkgSym[goDir]; m != nil {
						srcMaps = append(srcMaps, m)
					}
				} else if resolver != nil {
					for _, imp := range f.Imports {
						local := imp.Alias
						if local == "" {
							local = goImportDefaultLocalName(imp.Target)
						}
						if local == ref.Qualifier {
							if tIDs, _ := resolver.resolve(f.Path, f.Lang, imp.Target); len(tIDs) > 0 {
								tf := g.Nodes[tIDs[0]].File
								if tfFacts := fileByID[tIDs[0]]; tfFacts != nil {
									if m := idx.byGoPkgSym[goPkgKey(astcore.LangGo, tf, tfFacts.Package)]; m != nil {
										srcMaps = append(srcMaps, m)
									}
								}
							}
							break
						}
					}
				}
				for _, sm := range srcMaps {
					keys := make([]string, 0, len(sm))
					for k := range sm {
						if strings.HasPrefix(k, srcPrefix) {
							keys = append(keys, k)
						}
					}
					slices.Sort(keys)
					for _, k := range keys {
						tgts := sm[k]
						meth, ok := strings.CutPrefix(k, srcPrefix)
						if !ok || meth == "" || len(tgts) == 0 {
							continue
						}
						if ref.Qualifier != "" && (meth[0] < 'A' || meth[0] > 'Z') {
							continue
						}
						dstKey := enc.Name + "." + meth
						if len(idx.byGoPkgSym[goDir][dstKey]) > 0 {
							continue
						}
						pending = append(pending, promoItem{filePath: f.Path, goDir: goDir, dstKey: dstKey, tgt: tgts[0]})
					}
				}
			}
		}
		promoted := false
		for _, item := range pending {
			if len(idx.byGoPkgSym[item.goDir][item.dstKey]) == 0 {
				idx.byGoPkgSym[item.goDir][item.dstKey] = append(idx.byGoPkgSym[item.goDir][item.dstKey], item.tgt)
				promoted = true
			}
			if _, has := idx.byFileSym[item.filePath][item.dstKey]; !has {
				idx.byFileSym[item.filePath][item.dstKey] = item.tgt
				promoted = true
			}
		}
		if !promoted {
			break
		}
	}

	// Build inverted symbol indexes across all files.
	for _, f := range sorted {
		if f == nil {
			continue
		}
		if sm := idx.byFileSym[f.Path]; sm != nil {
			for k, tgt := range sm {
				idx.allSymsByName[k] = append(idx.allSymsByName[k], tgt)
			}
		}
		if ml := idx.byFileMethodLeaf[f.Path]; ml != nil {
			for k, list := range ml {
				idx.allMethodLeafByName[k] = append(idx.allMethodLeafByName[k], list...)
			}
		}
	}

	// 2. Build barrel re-export resolution table (`export { X } from './y'` / `export * from './y'`, depth <= 6)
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
				if idx.reExports[f.Path] == nil {
					idx.reExports[f.Path] = make(map[string][]reExportEdge)
				}
				if fid, ok := g.byFile[f.Path]; ok {
					g.barrelFiles[fid] = true
				}
				for _, b := range imp.Bindings {
					if !b.IsReExport {
						continue
					}
					if b.IsNamespace && b.LocalName != "" {
						idx.reExports[f.Path][b.LocalName] = append(idx.reExports[f.Path][b.LocalName], reExportEdge{targetFile: tf, origName: "*"})
					} else if b.IsNamespace || b.ImportedName == "*" {
						idx.reExports[f.Path]["*"] = append(idx.reExports[f.Path]["*"], reExportEdge{targetFile: tf, origName: "*"})
					} else {
						pubName := cmp.Or(b.LocalName, b.ImportedName)
						orig := b.ImportedName
						if b.IsDefault {
							orig = "default"
						}
						idx.reExports[f.Path][pubName] = append(idx.reExports[f.Path][pubName], reExportEdge{targetFile: tf, origName: orig})
					}
				}
			}
		}
	}

	// Index cross-file same-package Go struct field types.
	for _, f := range sorted {
		if f == nil || f.Lang != astcore.LangGo || len(f.StructFields) == 0 {
			continue
		}
		dir := path.Dir(f.Path)
		if idx.goPkgStructFields[dir] == nil {
			idx.goPkgStructFields[dir] = make(map[string]map[string]string)
		}
		for stName, fm := range f.StructFields {
			if idx.goPkgStructFields[dir][stName] == nil {
				idx.goPkgStructFields[dir][stName] = make(map[string]string, len(fm))
			}
			for fieldName, fieldType := range fm {
				idx.goPkgStructFields[dir][stName][fieldName] = fieldType
			}
		}
	}
	return idx
}

func (idx *symbolEdgeIndex) resolveThroughBarrel(file, symName string, depth int, visited map[string]bool) (symDefTarget, bool) {
	if depth > 6 || visited[file] {
		return symDefTarget{}, false
	}
	visited[file] = true
	var localTgt symDefTarget
	hasLocal := false
	if m := idx.byFileSym[file]; m != nil {
		localTgt, hasLocal = m[symName]
	}
	if hasLocal && localTgt.kind != "const" && localTgt.kind != "var" {
		return localTgt, true
	}
	rm := idx.reExports[file]
	if rm != nil {
		for _, re := range rm[symName] {
			nextSym := re.origName
			if nextSym == "*" {
				nextSym = symName
			}
			if tgt, ok := idx.resolveThroughBarrel(re.targetFile, nextSym, depth+1, visited); ok {
				return tgt, true
			}
		}
	}
	if hasLocal {
		return localTgt, true
	}
	if rm == nil || symName == "default" {
		return symDefTarget{}, false
	}
	for _, re := range rm["*"] {
		if tgt, ok := idx.resolveThroughBarrel(re.targetFile, symName, depth+1, visited); ok {
			return tgt, true
		}
	}
	return symDefTarget{}, false
}

func (idx *symbolEdgeIndex) resolveNamespaceMemberThroughBarrel(file, nsName, memberName string) (symDefTarget, bool) {
	rm := idx.reExports[file]
	if rm == nil {
		return symDefTarget{}, false
	}
	for _, re := range rm[nsName] {
		if re.origName == "*" {
			if tgt, ok := idx.resolveThroughBarrel(re.targetFile, memberName, 1, make(map[string]bool)); ok {
				return tgt, true
			}
		}
	}
	return symDefTarget{}, false
}

func finalizeWeightedSymAdjacency(g *Graph, filePairCounts map[[2]uint32]map[string]float64, globalDefCount map[string]int) {
	inSeen := make(map[uint32]map[uint32]bool)
	for pair, symCounts := range filePairCounts {
		u, v := pair[0], pair[1]
		w := 0.0
		for name, cnt := range symCounts {
			nDefs := max(1, globalDefCount[name])
			spec := 1.0 / math.Log2(float64(2+nDefs))
			if isGenericSymName(name) {
				spec *= 0.15
			}
			w += spec * math.Sqrt(cnt)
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
	for v := range g.symTestFileIn {
		slices.Sort(g.symTestFileIn[v])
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
