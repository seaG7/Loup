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
	kind     string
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
	g.symTestFileIn = make(map[uint32][]uint32)
	g.barrelFiles = make(map[uint32]bool)

	// 1. Index exported symbols & emit EdgeDefines (File -> ExportedSymbol)
	type langSymKey struct {
		family string
		name   string
	}
	byFileSym := make(map[string]map[string]symDefTarget, len(sorted))
	byFileMethodLeaf := make(map[string]map[string][]symDefTarget, len(sorted))
	byGoPkgSym := make(map[string]map[string][]symDefTarget)
	byGoTestPkgSym := make(map[string]map[string][]symDefTarget)
	byGoPkgMethodLeaf := make(map[string]map[string][]symDefTarget)
	globalByLangName := make(map[langSymKey][]symDefTarget)
	globalDefCount := make(map[string]int)
	allSymsByName := make(map[string][]symDefTarget)
	allMethodLeafByName := make(map[string][]symDefTarget)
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
		isTestFile := astcore.IsTestFile(f.Path)
		if isSameDirNamespaceLang(f.Lang) {
			goDir = goPkgKey(f.Lang, f.Path, f.Package)
			if !isTestFile {
				if byGoPkgSym[goDir] == nil {
					byGoPkgSym[goDir] = make(map[string][]symDefTarget)
				}
				if byGoPkgMethodLeaf[goDir] == nil {
					byGoPkgMethodLeaf[goDir] = make(map[string][]symDefTarget)
				}
			} else if byGoTestPkgSym[goDir] == nil {
				byGoTestPkgSym[goDir] = make(map[string][]symDefTarget)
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
			tgt := symDefTarget{file: f.Path, fileID: fid, symID: sid, name: displayName, kind: sym.Kind, buildTag: f.BuildTag}
			if _, dup := byFileSym[f.Path][displayName]; !dup || sym.Exported {
				byFileSym[f.Path][displayName] = tgt
			}
			if sym.Name != displayName {
				if _, dup := byFileSym[f.Path][sym.Name]; !dup {
					byFileSym[f.Path][sym.Name] = tgt
				}
			}
			if sym.IsDefaultExport {
				byFileSym[f.Path]["default"] = tgt
			}
			_, methodLeaf, hasDot := strings.Cut(displayName, ".")
			if hasDot && methodLeaf != "" {
				if byFileMethodLeaf[f.Path] == nil {
					byFileMethodLeaf[f.Path] = make(map[string][]symDefTarget)
				}
				byFileMethodLeaf[f.Path][methodLeaf] = append(byFileMethodLeaf[f.Path][methodLeaf], tgt)
			}
			if goDir != "" {
				if !isTestFile {
					// Preserve all Go build-tag platform variants (`_windows.go` vs `_other.go` / `//go:build`) without overwriting!
					byGoPkgSym[goDir][displayName] = append(byGoPkgSym[goDir][displayName], tgt)
					if hasDot && methodLeaf != "" {
						byGoPkgMethodLeaf[goDir][methodLeaf] = append(byGoPkgMethodLeaf[goDir][methodLeaf], tgt)
					}
				} else {
					// Test-only package helpers (`*_test.go`) stay isolated from prod and visible ONLY to sibling `*_test.go` in the same `(dir, pkgName)`!
					byGoTestPkgSym[goDir][displayName] = append(byGoTestPkgSym[goDir][displayName], tgt)
				}
			}
			if sym.Exported && !astcore.IsTestFile(f.Path) {
				fam := langFamily(f.Lang)
				globalByLangName[langSymKey{family: fam, name: displayName}] = append(globalByLangName[langSymKey{family: fam, name: displayName}], tgt)
				globalDefCount[displayName]++
				if hasDot && methodLeaf != "" {
					globalByLangName[langSymKey{family: fam, name: methodLeaf}] = append(globalByLangName[langSymKey{family: fam, name: methodLeaf}], tgt)
					globalDefCount[methodLeaf]++
				}
			}
		}
	}

	// 1b. Promote Go embedded struct methods (`type Sub struct { Base }`) and Go type-alias methods (`type Alias = Concrete`)
	// (up to 3 hops) deterministically: collect each hop's promotions before mutating maps, and NEVER hijack
	// shadowed methods already declared anywhere in the package (`len(byGoPkgSym[goDir][dstKey]) > 0`)!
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
				if enc.Kind != "struct" && enc.Kind != "type" {
					continue
				}
				srcPrefix := ref.Name + "."
				var srcMaps []map[string][]symDefTarget
				if ref.Qualifier == "" {
					if m := byGoPkgSym[goDir]; m != nil {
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
									if m := byGoPkgSym[goPkgKey(astcore.LangGo, tf, tfFacts.Package)]; m != nil {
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
						// Never overwrite a method already defined on `enc` anywhere in the package (shadowing)!
						if len(byGoPkgSym[goDir][dstKey]) > 0 {
							continue
						}
						pending = append(pending, promoItem{filePath: f.Path, goDir: goDir, dstKey: dstKey, tgt: tgts[0]})
					}
				}
			}
		}
		promoted := false
		for _, item := range pending {
			if len(byGoPkgSym[item.goDir][item.dstKey]) == 0 {
				byGoPkgSym[item.goDir][item.dstKey] = append(byGoPkgSym[item.goDir][item.dstKey], item.tgt)
				promoted = true
			}
			if _, has := byFileSym[item.filePath][item.dstKey]; !has {
				byFileSym[item.filePath][item.dstKey] = item.tgt
				promoted = true
			}
		}
		if !promoted {
			break
		}
	}

	// Build inverted symbol indexes across all files so O(N*M) namespace lookups (e.g. Unity C# with 1000+ imported files)
	// resolve in O(1) instead of scanning importedFiles per ref!
	for _, f := range sorted {
		if f == nil {
			continue
		}
		if sm := byFileSym[f.Path]; sm != nil {
			for k, tgt := range sm {
				allSymsByName[k] = append(allSymsByName[k], tgt)
			}
		}
		if ml := byFileMethodLeaf[f.Path]; ml != nil {
			for k, list := range ml {
				allMethodLeafByName[k] = append(allMethodLeafByName[k], list...)
			}
		}
	}

	// 2. Build barrel re-export resolution table (`export { X } from './y'` / `export * from './y'`, depth <= 6)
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
				if fid, ok := g.byFile[f.Path]; ok {
					g.barrelFiles[fid] = true
				}
				for _, b := range imp.Bindings {
					if !b.IsReExport {
						continue
					}
					if b.IsNamespace && b.LocalName != "" {
						// `export * as calcNS from "./calc"` -> namespace re-export under `calcNS`!
						reExports[f.Path][b.LocalName] = append(reExports[f.Path][b.LocalName], reExportEdge{targetFile: tf, origName: "*"})
					} else if b.IsNamespace || b.ImportedName == "*" {
						reExports[f.Path]["*"] = append(reExports[f.Path]["*"], reExportEdge{targetFile: tf, origName: "*"})
					} else {
						pubName := cmp.Or(b.LocalName, b.ImportedName)
						orig := b.ImportedName
						if b.IsDefault {
							orig = "default"
						}
						reExports[f.Path][pubName] = append(reExports[f.Path][pubName], reExportEdge{targetFile: tf, origName: orig})
					}
				}
			}
		}
	}

	var resolveThroughBarrel func(file, symName string, depth int, visited map[string]bool) (symDefTarget, bool)
	resolveThroughBarrel = func(file, symName string, depth int, visited map[string]bool) (symDefTarget, bool) {
		if depth > 6 || visited[file] {
			return symDefTarget{}, false
		}
		visited[file] = true
		var localTgt symDefTarget
		hasLocal := false
		if m := byFileSym[file]; m != nil {
			localTgt, hasLocal = m[symName]
		}
		// Prefer genuine local definitions (class/func/interface/type/method) over re-exports so e.g.
		// Python `from .base import Client; class Client(Client): ...` resolves to the local subclass,
		// while letting explicit barrel alias re-exports (`export const Button = RawButton`) follow through!
		if hasLocal && localTgt.kind != "const" && localTgt.kind != "var" {
			return localTgt, true
		}
		rm := reExports[file]
		if rm != nil {
			for _, re := range rm[symName] {
				nextSym := re.origName
				if nextSym == "*" {
					nextSym = symName
				}
				if tgt, ok := resolveThroughBarrel(re.targetFile, nextSym, depth+1, visited); ok {
					return tgt, true
				}
			}
		}
		if hasLocal {
			return localTgt, true
		}
		if rm == nil || symName == "default" {
			return symDefTarget{}, false // Per ESM spec, `export * from './x'` NEVER re-exports `default`!
		}
		for _, re := range rm["*"] {
			if tgt, ok := resolveThroughBarrel(re.targetFile, symName, depth+1, visited); ok {
				return tgt, true
			}
		}
		return symDefTarget{}, false
	}

	resolveNamespaceMemberThroughBarrel := func(file, nsName, memberName string) (symDefTarget, bool) {
		rm := reExports[file]
		if rm == nil {
			return symDefTarget{}, false
		}
		for _, re := range rm[nsName] {
			if re.origName == "*" {
				if tgt, ok := resolveThroughBarrel(re.targetFile, memberName, 1, make(map[string]bool)); ok {
					return tgt, true
				}
			}
		}
		return symDefTarget{}, false
	}

	// Index cross-file same-package Go struct field types so `s.store.Save()` in `handler.go`
	// resolves `Server.store -> Store` even when `type Server struct` lives in `server.go`!
	goPkgStructFields := make(map[string]map[string]map[string]string)
	for _, f := range sorted {
		if f == nil || f.Lang != astcore.LangGo || len(f.StructFields) == 0 {
			continue
		}
		dir := path.Dir(f.Path)
		if goPkgStructFields[dir] == nil {
			goPkgStructFields[dir] = make(map[string]map[string]string)
		}
		for stName, fm := range f.StructFields {
			if goPkgStructFields[dir][stName] == nil {
				goPkgStructFields[dir][stName] = make(map[string]string, len(fm))
			}
			for fieldName, fieldType := range fm {
				goPkgStructFields[dir][stName][fieldName] = fieldType
			}
		}
	}

	// 3. Resolve every AST SymbolRef across all files
	filePairCounts := make(map[[2]uint32]map[string]float64) // (fromFileID, toFileID) -> symName -> weighted count
	testInSeen := make(map[uint32]map[uint32]bool)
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
		externalPkgQuals := make(map[string]bool)
		var importedFiles []string
		importedFileRank := make(map[string]int) // 1-based precedence rank (explicit imports -> global usings -> same/parent ns)
		for _, imp := range f.Imports {
			tIDs, _ := resolver.resolve(f.Path, f.Lang, imp.Target)
			if len(tIDs) == 0 {
				// Track ONLY actually-bound unresolved stdlib / external package qualifiers (e.g. `strings`, `os`, `fmt`,
				// `cbor` from `github.com/fxamacker/cbor/v2`) while skipping Go blank/dot imports (`_`, `.`) and
				// never poisoning unbound `path.Base` names when named bindings exist (e.g. `import { x } from "@supabase/client"`).
				if imp.Alias == "_" || imp.Alias == "." {
					continue
				}
				if len(imp.Bindings) > 0 {
					for _, b := range imp.Bindings {
						if !b.IsReExport && b.LocalName != "" {
							externalPkgQuals[b.LocalName] = true
						}
					}
					continue
				}
				if imp.Alias != "" {
					externalPkgQuals[imp.Alias] = true
				} else if t := strings.Trim(strings.TrimSpace(imp.Target), `"'`); t != "" {
					if fields := strings.Fields(t); len(fields) > 0 {
						pNorm := strings.ReplaceAll(fields[0], `\`, "/")
						base := path.Base(pNorm)
						// Go major-version suffix (`github.com/fxamacker/cbor/v2` -> `cbor`).
						if len(base) >= 2 && base[0] == 'v' && isAllDigits(base[1:]) {
							if parent := path.Base(path.Dir(pNorm)); parent != "" && parent != "." && parent != "/" {
								base = parent
							}
						}
						if base != "" && base != "." && base != "/" {
							externalPkgQuals[base] = true
						}
					}
				}
				continue
			}
			tFiles := make([]string, 0, len(tIDs))
			for _, tid := range tIDs {
				tf := g.Nodes[tid].File
				tFiles = append(tFiles, tf)
				if importedFileRank[tf] == 0 {
					importedFiles = append(importedFiles, tf)
					importedFileRank[tf] = len(importedFiles)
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
		for localName := range bindsByLocal {
			delete(externalPkgQuals, localName)
		}

		importedHasBarrel := false
		for _, tf := range importedFiles {
			if tid, ok := g.byFile[tf]; ok && g.barrelFiles[tid] {
				importedHasBarrel = true
				break
			}
		}
		useInvertedImportLookup := !importedHasBarrel && len(importedFiles) > 16

		resolveLocalOrImportedSym := func(localName string) (symDefTarget, bool) {
			if localName == "" {
				return symDefTarget{}, false
			}
			if binds, ok := bindsByLocal[localName]; ok {
				for _, rb := range binds {
					lookup := localName
					if rb.isDefault {
						lookup = "default"
					} else if rb.importedName != "" && !rb.isNamespace {
						lookup = rb.importedName
					}
					for _, tf := range rb.files {
						if tgt, ok := resolveThroughBarrel(tf, lookup, 0, make(map[string]bool)); ok {
							return tgt, true
						}
						if rb.isDefault {
							if tgt, ok := resolveThroughBarrel(tf, localName, 0, make(map[string]bool)); ok {
								return tgt, true
							}
						}
					}
				}
			}
			if m := byFileSym[f.Path]; m != nil {
				if tgt, ok := m[localName]; ok {
					return tgt, true
				}
			}
			for _, tf := range importedFiles {
				if tgt, ok := resolveThroughBarrel(tf, localName, 0, make(map[string]bool)); ok {
					return tgt, true
				}
			}
			if defs := globalByLangName[langSymKey{family: langFamily(f.Lang), name: localName}]; len(defs) == 1 {
				return defs[0], true
			}
			return symDefTarget{}, false
		}

		for _, ref := range f.Refs {
			// Resolve deferred cross-file same-package Go struct field qualifiers (`Server.store` -> `Store`),
			// preserving package-qualified receiver types (`pkg.Type`) when `stName` is an imported package!
			if f.Lang == astcore.LangGo && strings.Contains(ref.Qualifier, ".") {
				if stName, fieldName, ok := strings.Cut(ref.Qualifier, "."); ok {
					if fType := goPkgStructFields[path.Dir(f.Path)][stName][fieldName]; fType != "" {
						ref.Qualifier = fType
					} else if _, isPkg := bindsByLocal[stName]; !isPkg && !externalPkgQuals[stName] {
						ref.Qualifier = ""
					}
				}
			}
			// Cross-file Go compile-time interface assertion: `var _ Iface = (*Impl)(nil)` where Impl lives in another file of same pkg.
			if ref.Kind == "go_implements" && f.Lang == astcore.LangGo {
				nsKey := goPkgKey(f.Lang, f.Path, f.Package)
				var implTgt symDefTarget
				okImpl := false
				if cands := byGoPkgSym[nsKey][ref.Qualifier]; len(cands) > 0 {
					implTgt, okImpl = cands[0], true
				}
				var ifaceTgt symDefTarget
				okIface := false
				if iq, iname, hasDot := strings.Cut(ref.Name, "."); hasDot {
					if binds, ok := bindsByLocal[iq]; ok {
						for _, rb := range binds {
							for _, tf := range rb.files {
								if t, ok := byFileSym[tf][iname]; ok {
									ifaceTgt, okIface = t, true
									break
								}
							}
							if okIface {
								break
							}
						}
					}
				} else if cands := byGoPkgSym[nsKey][ref.Name]; len(cands) > 0 {
					ifaceTgt, okIface = cands[0], true
				}
				if okImpl && okIface && implTgt.symID != ifaceTgt.symID {
					addUniqueEdge(implTgt.symID, ifaceTgt.symID, model.EdgeExtends, model.ConfExact)
				}
				continue
			}
			// NestJS DI binding `{ provide: TOKEN, useClass/useExisting: Impl }`:
			// Link Impl -> TOKEN directly via EdgeExtends (never attaching TOKEN to the enclosing @Module class!).
			if ref.Kind == "di_implements" {
				implTgt, okImpl := resolveLocalOrImportedSym(ref.Qualifier)
				provTgt, okProv := resolveLocalOrImportedSym(ref.Name)
				if okImpl && okProv && implTgt.symID != provTgt.symID {
					addUniqueEdge(implTgt.symID, provTgt.symID, model.EdgeExtends, model.ConfAST)
				}
				continue
			}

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
							tgt, ok := resolveThroughBarrel(tf, ref.Name, 0, make(map[string]bool))
							if !ok && !rb.isNamespace {
								// Handle `import { calcNS } from "./barrel"; calcNS.formatPrice()` (`export * as calcNS`)!
								tgt, ok = resolveNamespaceMemberThroughBarrel(tf, cmp.Or(rb.importedName, ref.Qualifier), ref.Name)
							}
							if !ok && rb.importedName != "" && !rb.isNamespace {
								// Handle `Class.Method` / `Enum.Member` on imported type (`BillingService.charge_card`)
								tgt, ok = resolveThroughBarrel(tf, rb.importedName+"."+ref.Name, 0, make(map[string]bool))
							}
							if ok {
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
			// plus Go dot-imports (`import . "pkg"`).
			if !found && ref.Qualifier == "" {
				if binds, ok := bindsByLocal[ref.Name]; ok {
					for _, rb := range binds {
						lookup := ref.Name
						if rb.isDefault {
							lookup = "default"
						} else if rb.importedName != "" && !rb.isNamespace {
							lookup = rb.importedName
						}
						for _, tf := range rb.files {
							tgt, ok := resolveThroughBarrel(tf, lookup, 0, make(map[string]bool))
							if !ok && rb.isDefault {
								tgt, ok = resolveThroughBarrel(tf, ref.Name, 0, make(map[string]bool))
							}
							if ok {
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
				if !found {
					if dotBinds, ok := bindsByLocal["."]; ok {
						// In Go, `import . "pkg"` ONLY imports exported (uppercase) identifiers!
						allowDot := f.Lang != astcore.LangGo || (len(ref.Name) > 0 && ref.Name[0] >= 'A' && ref.Name[0] <= 'Z')
						if allowDot {
							for _, rb := range dotBinds {
								for _, tf := range rb.files {
									if tgt, ok := resolveThroughBarrel(tf, ref.Name, 0, make(map[string]bool)); ok {
										target = tgt
										conf = model.ConfExact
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
				}
			}

			// Priority 1b: Receiver method calls (`svc.Charge(...)` / typed `pkg.Type.Method` / `BillingService.charge_card(...)`) against imported files
			if !found && ref.Qualifier != "" && ref.Kind == "call" && !externalPkgQuals[ref.Qualifier] {
				// Package-qualified receiver (`pkg.Type` -> resolve `Type.Method` strictly inside `bindsByLocal[pkg]`)!
				if pkgPart, typePart, hasDot := strings.Cut(ref.Qualifier, "."); hasDot {
					if externalPkgQuals[pkgPart] {
						// Known external/stdlib package type (`os.File`, `http.Request`) — never fall through to unrelated repo methods!
						continue
					}
					if binds, ok := bindsByLocal[pkgPart]; ok {
						qualSym := typePart + "." + ref.Name
						for _, rb := range binds {
							for _, tf := range rb.files {
								if tgt, ok := resolveThroughBarrel(tf, qualSym, 0, make(map[string]bool)); ok {
									target = tgt
									conf = model.ConfExact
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
				// Try exact `Type.Method` resolved via intra-file `varTypes` across imported files (including through barrels!)
				if !found && !strings.Contains(ref.Qualifier, ".") {
					qualSym := ref.Qualifier + "." + ref.Name
					if useInvertedImportLookup {
						bestRank := 0
						for _, cand := range allSymsByName[qualSym] {
							if cand.file == f.Path {
								continue
							}
							if rank := importedFileRank[cand.file]; rank > 0 && (bestRank == 0 || rank < bestRank) {
								bestRank = rank
								target = cand
								conf = model.ConfAST
								found = true
							}
						}
					} else {
						for _, tf := range importedFiles {
							if tf == f.Path {
								continue
							}
							if tgt, ok := resolveThroughBarrel(tf, qualSym, 0, make(map[string]bool)); ok {
								target = tgt
								conf = model.ConfAST
								found = true
								break
							}
						}
					}
				}
				if !found && !strings.Contains(ref.Qualifier, ".") && !isGenericStdlibMethodName(ref.Name) {
					var cands []symDefTarget
					if useInvertedImportLookup {
						for _, cand := range allMethodLeafByName[ref.Name] {
							if cand.file != f.Path && importedFileRank[cand.file] > 0 {
								cands = append(cands, cand)
								if len(cands) > 1 {
									break
								}
							}
						}
					} else {
						for _, tf := range importedFiles {
							if m := byFileMethodLeaf[tf]; m != nil {
								for _, cand := range m[ref.Name] {
									if cand.file != f.Path {
										cands = append(cands, cand)
									}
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
			}

			// Priority 3: Same-package/same-directory unqualified call/type ref (Go, keyed by (lang, dir, pkgName)!)
			if !found && isSameDirNamespaceLang(f.Lang) {
				nsDir := goPkgKey(f.Lang, f.Path, f.Package)
				resolvePkgCands := func(pkgMap map[string][]symDefTarget, symKey string) bool {
					if pkgMap == nil {
						return false
					}
					cands := pkgMap[symKey]
					if len(cands) == 0 {
						return false
					}
					var otherFiles []symDefTarget
					for _, c := range cands {
						if c.file != f.Path {
							otherFiles = append(otherFiles, c)
						}
					}
					if len(otherFiles) == 1 {
						target = otherFiles[0]
						conf = model.ConfExact
						return true
					}
					if len(otherFiles) > 1 {
						if f.BuildTag != "" {
							for _, c := range otherFiles {
								if c.buildTag == f.BuildTag || c.buildTag == "" {
									target = c
									conf = model.ConfExact
									return true
								}
							}
						}
						target = otherFiles[0]
						extraTargets = otherFiles[1:]
						conf = model.ConfExact
						return true
					}
					return false
				}
				if ref.Qualifier == "" {
					found = resolvePkgCands(byGoPkgSym[nsDir], ref.Name)
					if !found && astcore.IsTestFile(f.Path) {
						found = resolvePkgCands(byGoTestPkgSym[nsDir], ref.Name)
					}
				} else if ref.Kind == "call" && !externalPkgQuals[ref.Qualifier] && !strings.Contains(ref.Qualifier, ".") {
					if pkgMap := byGoPkgSym[nsDir]; pkgMap != nil {
						for _, c := range pkgMap[ref.Qualifier+"."+ref.Name] {
							if c.file != f.Path {
								target = c
								conf = model.ConfAST
								found = true
								break
							}
						}
					}
					if !found && astcore.IsTestFile(f.Path) {
						if tPkgMap := byGoTestPkgSym[nsDir]; tPkgMap != nil {
							for _, c := range tPkgMap[ref.Qualifier+"."+ref.Name] {
								if c.file != f.Path {
									target = c
									conf = model.ConfAST
									found = true
									break
								}
							}
						}
					}
					if !found && !isGenericStdlibMethodName(ref.Name) {
						if mMap := byGoPkgMethodLeaf[nsDir]; mMap != nil {
							var cands []symDefTarget
							for _, c := range mMap[ref.Name] {
								if c.file != f.Path {
									cands = append(cands, c)
								}
							}
							if len(cands) == 1 {
								target = cands[0]
								conf = model.ConfAST
								found = true
							}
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
				} else if ref.Kind == "call" && !externalPkgQuals[ref.Qualifier] {
					if tgt, ok := byFileSym[f.Path][ref.Qualifier+"."+ref.Name]; ok {
						target = tgt
						conf = model.ConfAST
						found = true
					} else if !isGenericStdlibMethodName(ref.Name) {
						if cands := byFileMethodLeaf[f.Path][ref.Name]; len(cands) == 1 {
							target = cands[0]
							conf = model.ConfAST
							found = true
						}
					}
				}
			}

			// Priority 4: Unambiguous single-definition same-language-family symbol fallback (heuristic)
			if !found && len(ref.Name) >= 5 && !isGenericStdlibMethodName(ref.Name) && (ref.Qualifier == "" || !externalPkgQuals[ref.Qualifier]) {
				lookupFam := langFamily(f.Lang)
				if defs := globalByLangName[langSymKey{family: lookupFam, name: ref.Name}]; len(defs) > 0 {
					var reach []symDefTarget
					for _, d := range defs {
						if d.file != f.Path {
							reach = append(reach, d)
							if len(reach) > 1 {
								break
							}
						}
					}
					if len(reach) == 1 {
						target = reach[0]
						conf = model.ConfHeuristic
						found = true
					}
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
				qName := enc.Name
				if enc.ParentSym != "" && !strings.Contains(enc.Name, ".") {
					qName = enc.ParentSym + "." + enc.Name
				}
				callerSymName = qName
				if enc.Exported {
					if sid, ok := g.byCanonical["sym:"+f.Path+"#"+qName]; ok {
						callerNodeID = sid
					}
				} else {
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
				// Test-file references are stored separately in symTestFileIn so FindPairedTests discovers cross-dir tests
				// without inflating prod centrality or blast-radius fan-in!
				if tgt.file != f.Path {
					if astcore.IsTestFile(f.Path) {
						if conf != model.ConfHeuristic {
							if testInSeen[tgt.fileID] == nil {
								testInSeen[tgt.fileID] = make(map[uint32]bool)
							}
							if !testInSeen[tgt.fileID][fromFileID] {
								testInSeen[tgt.fileID][fromFileID] = true
								g.symTestFileIn[tgt.fileID] = append(g.symTestFileIn[tgt.fileID], fromFileID)
							}
						}
					} else {
						pair := [2]uint32{fromFileID, tgt.fileID}
						if filePairCounts[pair] == nil {
							filePairCounts[pair] = make(map[string]float64)
						}
						if conf == model.ConfHeuristic {
							filePairCounts[pair][tgt.name] += 0.15
						} else {
							filePairCounts[pair][tgt.name] += 1.0
						}
					}
				}
			}
		}
	}

	// 3b. Bounded Go structural interface matcher (with 1-hop embedded interface support):
	matchGoStructuralInterfaces(g, sorted, resolver, byFileSym, byGoPkgSym, symCallerSeen, filePairCounts, testInSeen, addUniqueEdge)

	// 3c. Capped nominal OOP interface dispatch propagation (TS, C#, Java, Kotlin, Python, Rust):
	// Propagates callers of `Iface.Method` to `Impl.Method` along existing EdgeExtends edges
	// (capped at <=12 implementors, skipping generic/lifecycle methods, emitted AFTER direct edges!).
	propagateNominalInterfaceCallers(g, sorted, byFileSym, symCallerSeen, filePairCounts, testInSeen, addUniqueEdge)

	// 4. Compute Aider-style specificity-weighted file reference adjacency:
	//    weight(u -> v) = sum_r( (1 / log2(2 + numDefs(r))) * sqrt(freq(u,r)) * genericPenalty(r) )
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

func goPkgKey(lang astcore.Language, filePath, pkgName string) string {
	return string(lang) + "\x00" + path.Dir(filePath) + "\x00" + pkgName
}
