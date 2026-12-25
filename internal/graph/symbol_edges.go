package graph

import (
	"cmp"
	"maps"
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
	g.symTestFileIn = make(map[uint32][]uint32)
	g.barrelFiles = make(map[uint32]bool)

	// 1. Index exported symbols & emit EdgeDefines (File -> ExportedSymbol)
	byFileSym := make(map[string]map[string]symDefTarget, len(sorted))
	byFileMethodLeaf := make(map[string]map[string][]symDefTarget, len(sorted))
	byGoPkgSym := make(map[string]map[string][]symDefTarget)
	byGoPkgMethodLeaf := make(map[string]map[string][]symDefTarget)
	globalByName := make(map[string][]symDefTarget)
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
		if isSameDirNamespaceLang(f.Lang) && !astcore.IsTestFile(f.Path) {
			goDir = string(f.Lang) + "\x00" + path.Dir(f.Path)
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
			nextSym := re.origName
			if nextSym == "*" {
				nextSym = symName
			}
			if tgt, ok := resolveThroughBarrel(re.targetFile, nextSym, depth+1, visited); ok {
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

	// 2b. Build C# namespace & global-using & partial-type lookup tables (filtered by Unity .asmdef reachability!)
	byCSharpNS := make(map[string][]string)        // lowercase namespace -> []file
	csGlobalUsingsByAsm := make(map[string][]string) // asmName -> []global-using target namespaces
	csPartialFiles := make(map[string][]string)    // asmName + "\x00" + ns + "\x00" + typeName -> []file
	for _, f := range sorted {
		if f == nil || f.Lang != "c_sharp" || astcore.IsTestFile(f.Path) {
			continue
		}
		ns := strings.ToLower(strings.TrimSpace(f.Package))
		if ns != "" {
			byCSharpNS[ns] = append(byCSharpNS[ns], f.Path)
		}
		asm := g.domRes.assemblyForFile(f.Path)
		for _, imp := range f.Imports {
			if imp.Alias == "global" && imp.Target != "" {
				csGlobalUsingsByAsm[asm] = append(csGlobalUsingsByAsm[asm], imp.Target)
			}
		}
		for _, s := range f.Symbols {
			if (s.Kind == "class" || s.Kind == "struct" || s.Kind == "interface") && strings.Contains(s.Signature, "partial ") {
				pk := asm + "\x00" + ns + "\x00" + s.Name
				if !slices.Contains(csPartialFiles[pk], f.Path) {
					csPartialFiles[pk] = append(csPartialFiles[pk], f.Path)
				}
			}
		}
	}

	// 3. Resolve every AST SymbolRef across all files
	filePairCounts := make(map[[2]uint32]map[string]int) // (fromFileID, toFileID) -> symName -> count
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

		// For C# files: also include global usings from same assembly + same/parent namespace files (filtered by .asmdef reachability!)
		if f.Lang == "c_sharp" {
			asm := g.domRes.assemblyForFile(f.Path)
			for _, gTarget := range csGlobalUsingsByAsm[asm] {
				if tIDs, _ := resolver.resolve(f.Path, f.Lang, gTarget); len(tIDs) > 0 {
					for _, tid := range tIDs {
						tf := g.Nodes[tid].File
						if importedFileRank[tf] == 0 && g.domRes.asmReachable(f.Path, tf) {
							importedFiles = append(importedFiles, tf)
							importedFileRank[tf] = len(importedFiles)
						}
					}
				}
			}
			// Same-namespace & parent-namespace implicit visibility (`Game.Gameplay.Actions` sees `Game.Gameplay` without `using`!)
			for ns := strings.ToLower(strings.TrimSpace(f.Package)); ns != ""; {
				for _, tf := range byCSharpNS[ns] {
					if tf != f.Path && importedFileRank[tf] == 0 && g.domRes.asmReachable(f.Path, tf) {
						importedFiles = append(importedFiles, tf)
						importedFileRank[tf] = len(importedFiles)
					}
				}
				if dot := strings.LastIndexByte(ns, '.'); dot > 0 {
					ns = ns[:dot]
				} else {
					break
				}
			}
		}

		sameDirPath := ""
		if isSameDirNamespaceLang(f.Lang) {
			sameDirPath = path.Dir(f.Path)
		}
		isNSImp := isNamespaceImportLang(f.Lang)
		csAsm := ""
		if f.Lang == "c_sharp" {
			csAsm = g.domRes.assemblyForFile(f.Path)
		}
		csAllow := func(tgtFile string) bool {
			return f.Lang != "c_sharp" || g.domRes.asmReachable(f.Path, tgtFile)
		}
		importedHasBarrel := false
		for _, tf := range importedFiles {
			if tid, ok := g.byFile[tf]; ok && g.barrelFiles[tid] {
				importedHasBarrel = true
				break
			}
		}
		useInvertedImportLookup := !importedHasBarrel && len(importedFiles) > 16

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
			}

			// Priority 1b: Receiver method calls (`svc.Charge(...)` / typed `BillingService.charge_card(...)`) against imported files
			if !found && ref.Qualifier != "" && ref.Kind == "call" && !externalPkgQuals[ref.Qualifier] {
				// First try exact `Type.Method` resolved via intra-file `varTypes` across imported files (including through barrels!)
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
				if !found && !isGenericStdlibMethodName(ref.Name) {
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

			// Priority 2a: C# partial class/struct cross-file sibling method call (`SyncHealth(hp)` / `this.SyncHealth(hp)`)
			if !found && f.Lang == "c_sharp" && (ref.Qualifier == "" || ref.Qualifier == "this") && ref.EnclosingSymIdx >= 0 && int(ref.EnclosingSymIdx) < len(f.Symbols) {
				encParent := f.Symbols[ref.EnclosingSymIdx].ParentSym
				if encParent != "" {
					pk := csAsm + "\x00" + strings.ToLower(strings.TrimSpace(f.Package)) + "\x00" + encParent
					for _, pf := range csPartialFiles[pk] {
						if pf == f.Path {
							continue
						}
						if m := byFileSym[pf]; m != nil {
							if tgt, ok := m[encParent+"."+ref.Name]; ok {
								target = tgt
								conf = model.ConfExact
								found = true
								break
							}
						}
					}
				}
			}

			// Priority 2b: Namespace-imported files (C# `using SampleGame.Core;`, parent namespaces, Java/Kotlin `import pkg.*`)
			if !found && isNSImp && len(importedFiles) > 0 {
				var cands []symDefTarget
				if ref.Qualifier != "" {
					qualFull := ref.Qualifier + "." + ref.Name
					if useInvertedImportLookup {
						matchedFile := ""
						for _, cand := range allSymsByName[qualFull] {
							if cand.file != f.Path && importedFileRank[cand.file] > 0 && csAllow(cand.file) {
								matchedFile = cand.file
								cands = append(cands, cand)
								if len(cands) > 1 {
									break
								}
							}
						}
						if len(cands) <= 1 {
							for _, cand := range allSymsByName[ref.Qualifier] {
								if cand.file != f.Path && cand.file != matchedFile && importedFileRank[cand.file] > 0 && csAllow(cand.file) {
									cands = append(cands, cand)
									if len(cands) > 1 {
										break
									}
								}
							}
						}
					} else {
						for _, tf := range importedFiles {
							if tf == f.Path || !csAllow(tf) {
								continue
							}
							if m := byFileSym[tf]; m != nil {
								if tgt, ok := m[qualFull]; ok {
									cands = append(cands, tgt)
								} else if tgt, ok := m[ref.Qualifier]; ok {
									cands = append(cands, tgt)
								}
							}
						}
					}
				} else if ref.Name != "" && !isGenericSymName(ref.Name) {
					if useInvertedImportLookup {
						for _, cand := range allSymsByName[ref.Name] {
							if cand.file != f.Path && importedFileRank[cand.file] > 0 && csAllow(cand.file) && (cand.name == ref.Name || f.Lang != "c_sharp") {
								cands = append(cands, cand)
								if len(cands) > 1 {
									break
								}
							}
						}
					} else {
						for _, tf := range importedFiles {
							if tf == f.Path || !csAllow(tf) {
								continue
							}
							if m := byFileSym[tf]; m != nil {
								// For unqualified refs in namespace languages, match top-level symbols only (`!strings.Contains(tgt.name, ".")`)
								// so sibling instance methods (`Play`, `Tick`, `Refresh`) never false-match!
								if tgt, ok := m[ref.Name]; ok && (tgt.name == ref.Name || f.Lang != "c_sharp") {
									cands = append(cands, tgt)
								}
							}
						}
					}
				}
				if !found && len(cands) == 1 {
					target = cands[0]
					conf = model.ConfManifest
					found = true
				}
			}

			// Priority 3: Same-package/same-directory unqualified call/type ref (Go, C#, Java, Kotlin, Swift)
			if !found && isSameDirNamespaceLang(f.Lang) {
				nsDir := string(f.Lang) + "\x00" + sameDirPath
				if ref.Qualifier == "" {
					if pkgMap := byGoPkgSym[nsDir]; pkgMap != nil {
						if cands := pkgMap[ref.Name]; len(cands) > 0 {
							var otherFiles []symDefTarget
							for _, c := range cands {
								if c.file != f.Path && csAllow(c.file) {
									otherFiles = append(otherFiles, c)
								}
							}
							if len(otherFiles) == 1 {
								target = otherFiles[0]
								conf = model.ConfExact
								found = true
							} else if len(otherFiles) > 1 {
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
				} else if ref.Kind == "call" && !externalPkgQuals[ref.Qualifier] {
					// First try exact same-package `Type.Method` (from varTypes), then unique method leaf!
					if pkgMap := byGoPkgSym[nsDir]; pkgMap != nil {
						for _, c := range pkgMap[ref.Qualifier+"."+ref.Name] {
							if c.file != f.Path && csAllow(c.file) {
								target = c
								conf = model.ConfAST
								found = true
								break
							}
						}
					}
					if !found && !isGenericStdlibMethodName(ref.Name) {
						if mMap := byGoPkgMethodLeaf[nsDir]; mMap != nil {
							var cands []symDefTarget
							for _, c := range mMap[ref.Name] {
								if c.file != f.Path && csAllow(c.file) {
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

			// Priority 4: Unambiguous single-definition repo-wide symbol fallback (heuristic, respecting C# .asmdef reachability!)
			if !found && len(ref.Name) >= 5 && !isGenericStdlibMethodName(ref.Name) && (ref.Qualifier == "" || !externalPkgQuals[ref.Qualifier]) {
				if defs := globalByName[ref.Name]; len(defs) > 0 {
					var reach []symDefTarget
					for _, d := range defs {
						if d.file != f.Path && csAllow(d.file) {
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
							filePairCounts[pair] = make(map[string]int)
						}
						filePairCounts[pair][tgt.name]++
					}
				}
			}
		}
	}

	// 3b. Bounded Go structural interface matcher (Wave 4, <= 120 LOC, 60d Kill Switch #5):
	matchGoStructuralInterfaces(g, sorted, byFileSym, byGoPkgSym, symCallerSeen, filePairCounts, testInSeen, addUniqueEdge)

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

func isCommonGoSingleMethod(m string) bool {
	if isGenericSymName(m) {
		return true
	}
	switch m {
	case "ServeHTTP", "Flush", "Less", "Swap", "MarshalJSON", "UnmarshalJSON",
		"MarshalText", "UnmarshalText", "Scan", "Do", "Handle", "Validate",
		"Delete", "Create", "Update", "Exec", "Apply", "Encode", "Decode",
		"Clone", "Equal", "Unwrap", "Lock", "Unlock", "Sync", "Stat", "Bytes", "Err", "Done":
		return true
	}
	return false
}

// matchGoStructuralInterfaces links concrete Go types implementing 100% of an interface's methods
// (>= 2 methods or 1 non-generic method, matching arity, <= 6 concrete matches, same-dir for unexported methods)
// with EdgeExtends(ConfAST) and propagates interface method callers + EdgeCalls (<= 115 LOC, 60d Kill Switch #5).
func matchGoStructuralInterfaces(
	g *Graph, sorted []*astcore.FileFacts,
	byFileSym map[string]map[string]symDefTarget, byGoPkgSym map[string]map[string][]symDefTarget,
	symCallerSeen map[string]map[string]bool, filePairCounts map[[2]uint32]map[string]int,
	testInSeen map[uint32]map[uint32]bool, addUniqueEdge func(uint32, uint32, model.EdgeKind, model.EdgeConfidence),
) {
	type goMethodMeta struct {
		tgt        symDefTarget
		paramCount int
	}
	type goTypeMethods struct {
		dir, name    string
		typeTgt      symDefTarget
		hasUnexpMeth bool
		methods      map[string]goMethodMeta
	}
	ifaces := make(map[string]*goTypeMethods)
	concretes := make(map[string]*goTypeMethods)
	resolveType := func(dir, name string) symDefTarget {
		if list := byGoPkgSym["go\x00"+dir][name]; len(list) > 0 {
			return list[0]
		}
		return symDefTarget{}
	}
	for _, f := range sorted {
		if f == nil || f.Lang != astcore.LangGo || astcore.IsTestFile(f.Path) {
			continue
		}
		dir := path.Dir(f.Path)
		for _, s := range f.Symbols {
			if s.Kind == "interface" {
				k := dir + "\x00" + s.Name
				if ifaces[k] == nil {
					ifaces[k] = &goTypeMethods{dir: dir, name: s.Name, typeTgt: resolveType(dir, s.Name), methods: make(map[string]goMethodMeta)}
				}
			}
		}
	}
	if len(ifaces) == 0 {
		return
	}
	for _, f := range sorted {
		if f == nil || f.Lang != astcore.LangGo || astcore.IsTestFile(f.Path) {
			continue
		}
		dir := path.Dir(f.Path)
		for _, s := range f.Symbols {
			if s.Kind != "method" || s.ParentSym == "" {
				continue
			}
			_, leaf, ok := strings.Cut(s.Name, ".")
			if !ok || leaf == "" {
				leaf = s.Name
			}
			tgt, exists := byFileSym[f.Path][s.ParentSym+"."+leaf]
			if !exists {
				continue
			}
			k := dir + "\x00" + s.ParentSym
			if iface := ifaces[k]; iface != nil {
				iface.methods[leaf] = goMethodMeta{tgt: tgt, paramCount: s.ParamCount}
				if leaf[0] < 'A' || leaf[0] > 'Z' {
					iface.hasUnexpMeth = true
				}
			} else {
				ct := concretes[k]
				if ct == nil {
					ct = &goTypeMethods{dir: dir, name: s.ParentSym, typeTgt: resolveType(dir, s.ParentSym), methods: make(map[string]goMethodMeta)}
					concretes[k] = ct
				}
				ct.methods[leaf] = goMethodMeta{tgt: tgt, paramCount: s.ParamCount}
			}
		}
	}
	concKeys := slices.Sorted(maps.Keys(concretes))
	for _, ik := range slices.Sorted(maps.Keys(ifaces)) {
		iface := ifaces[ik]
		if len(iface.methods) == 0 {
			continue
		}
		if len(iface.methods) == 1 {
			var only string
			for m := range iface.methods {
				only = m
			}
			if isCommonGoSingleMethod(only) {
				continue
			}
		}
		var matched []*goTypeMethods
		for _, ck := range concKeys {
			ct := concretes[ck]
			if len(ct.methods) < len(iface.methods) || (iface.hasUnexpMeth && ct.dir != iface.dir) {
				continue
			}
			allOK := true
			for m, im := range iface.methods {
				cm, ok := ct.methods[m]
				if !ok || (im.paramCount > 0 && cm.paramCount > 0 && im.paramCount != cm.paramCount) {
					allOK = false
					break
				}
			}
			if allOK {
				matched = append(matched, ct)
				if len(matched) > 6 {
					break
				}
			}
		}
		if len(matched) == 0 || len(matched) > 6 {
			continue
		}
		for _, ct := range matched {
			if ct.typeTgt.symID != 0 && iface.typeTgt.symID != 0 && ct.typeTgt.symID != iface.typeTgt.symID {
				addUniqueEdge(ct.typeTgt.symID, iface.typeTgt.symID, model.EdgeExtends, model.ConfAST)
			}
			for m, im := range iface.methods {
				cmTgt := ct.methods[m].tgt
				cmKey := cmTgt.file + "#" + cmTgt.name
				for _, c := range g.symCallers[im.tgt.file+"#"+im.tgt.name] {
					if symCallerSeen[cmKey] == nil {
						symCallerSeen[cmKey] = make(map[string]bool)
					}
					if symCallerSeen[cmKey][c.CallerFile+"#"+c.CallerSym] {
						continue
					}
					symCallerSeen[cmKey][c.CallerFile+"#"+c.CallerSym] = true
					g.symCallers[cmKey] = append(g.symCallers[cmKey], SymbolCaller{
						CallerFile: c.CallerFile, CallerSym: c.CallerSym, Line: c.Line, Kind: c.Kind, Confidence: model.ConfAST,
					})
					if fromID, ok := g.byFile[c.CallerFile]; ok {
						callerNodeID := fromID
						if c.CallerSym != "" {
							if sid, ok2 := g.byCanonical["sym:"+c.CallerFile+"#"+c.CallerSym]; ok2 {
								callerNodeID = sid
							}
						}
						addUniqueEdge(callerNodeID, cmTgt.symID, model.EdgeCalls, model.ConfAST)
						if cmTgt.file != c.CallerFile {
							if astcore.IsTestFile(c.CallerFile) {
								if testInSeen[cmTgt.fileID] == nil {
									testInSeen[cmTgt.fileID] = make(map[uint32]bool)
								}
								if !testInSeen[cmTgt.fileID][fromID] {
									testInSeen[cmTgt.fileID][fromID] = true
									g.symTestFileIn[cmTgt.fileID] = append(g.symTestFileIn[cmTgt.fileID], fromID)
								}
							} else {
								pair := [2]uint32{fromID, cmTgt.fileID}
								if filePairCounts[pair] == nil {
									filePairCounts[pair] = make(map[string]int)
								}
								filePairCounts[pair][cmTgt.name]++
							}
						}
					}
				}
			}
		}
	}
}
