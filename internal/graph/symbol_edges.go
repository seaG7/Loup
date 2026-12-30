package graph

import (
	"cmp"
	"path"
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

	idx := buildSymbolEdgeIndex(g, sorted, resolver, addUniqueEdge)
	byFileSym := idx.byFileSym
	byFileMethodLeaf := idx.byFileMethodLeaf
	byGoPkgSym := idx.byGoPkgSym
	byGoTestPkgSym := idx.byGoTestPkgSym
	byGoPkgMethodLeaf := idx.byGoPkgMethodLeaf
	globalByLangName := idx.globalByLangName
	globalDefCount := idx.globalDefCount
	allSymsByName := idx.allSymsByName
	allMethodLeafByName := idx.allMethodLeafByName
	goPkgStructFields := idx.goPkgStructFields
	resolveThroughBarrel := idx.resolveThroughBarrel
	resolveNamespaceMemberThroughBarrel := idx.resolveNamespaceMemberThroughBarrel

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
	finalizeWeightedSymAdjacency(g, filePairCounts, globalDefCount)
}

func goPkgKey(lang astcore.Language, filePath, pkgName string) string {
	return string(lang) + "\x00" + path.Dir(filePath) + "\x00" + pkgName
}
