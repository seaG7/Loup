package verify

import (
	"context"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/gitrepo"
	"github.com/seaG7/Loup/internal/graph"
	"github.com/seaG7/Loup/internal/model"
)

// CheckAlgorithmicReviewV2 runs deterministic Wave 8 structural, call-graph, and complexity gates on working tree / unit tests.
func CheckAlgorithmicReviewV2(repoRoot string, pairs []FilePair, repoFiles []*astcore.FileFacts, headGraph *graph.Graph) []model.Finding {
	return CheckAlgorithmicReviewV2AtRef(context.Background(), nil, repoRoot, "", pairs, repoFiles, headGraph)
}

// CheckAlgorithmicReviewV2AtRef runs structural and call-graph gates with strict snapshot accuracy for `--ci`/`A..B`/`--history`:
// 1. CIRCULAR_DEP_INTRODUCED (Blocker): Tarjan SCC Base vs Head (package-dir Go, file-level TS/JS/Python).
// 2. PARTIAL_REFACTOR_BROKEN_CALLER: deleted pkg-qualified, same-pkg, or named-imported functions + AdvisoryOnly arity.
// 3. DEPRECATED_SYMBOL_USED (AdvisoryOnly): newly added references to deprecated exported symbols.
func CheckAlgorithmicReviewV2AtRef(ctx context.Context, repo *gitrepo.Repo, repoRoot, headRef string, pairs []FilePair, repoFiles []*astcore.FileFacts, headGraph *graph.Graph) []model.Finding {
	if len(pairs) == 0 {
		return nil
	}

	// Build snapshot-consistent Head and Base file slices by overlaying `pairs` onto `repoFiles`!
	headFiles, baseFiles := overlaySnapshotFiles(pairs, repoFiles)

	var findings []model.Finding

	// 1. CIRCULAR_DEP_INTRODUCED (package-dir Tarjan SCC Base vs Head with subset containment check!)
	findings = append(findings, checkCircularDepIntroduced(repoRoot, headRef, pairs, baseFiles, headFiles, headGraph)...)

	// 2. PARTIAL_REFACTOR_BROKEN_CALLER (qualified + relative + workspace alias + barrel re-exports + same-pkg Go tests + deleted exported types, methods & struct fields)
	findings = append(findings, checkPartialRefactorCallers(ctx, repo, repoRoot, headRef, pairs, headFiles, headGraph)...)
	findings = append(findings, checkDeletedExportedTypes(ctx, repo, repoRoot, headRef, pairs, headFiles, headGraph)...)
	findings = append(findings, checkDeletedTypeMethods(pairs, headFiles, headGraph)...)
	findings = append(findings, checkDeletedGoStructFields(repoRoot, pairs, headFiles, headGraph)...)

	// 3. DEPRECATED_SYMBOL_USED (strictly AdvisoryOnly; noisy orphan/complexity heuristics moved out of default `loup check` in Wave 3)
	findings = append(findings, checkDeprecatedSymbolUsage(pairs, headFiles, headGraph)...)

	return findings
}

func overlaySnapshotFiles(pairs []FilePair, repoFiles []*astcore.FileFacts) (headFiles, baseFiles []*astcore.FileFacts) {
	pairMap := make(map[string]FilePair, len(pairs))
	for _, p := range pairs {
		pairMap[p.Path] = p
	}
	headFiles = make([]*astcore.FileFacts, 0, len(repoFiles)+len(pairs))
	baseFiles = make([]*astcore.FileFacts, 0, len(repoFiles)+len(pairs))
	seen := make(map[string]bool, len(repoFiles))

	for _, f := range repoFiles {
		if f == nil {
			continue
		}
		seen[f.Path] = true
		if p, changed := pairMap[f.Path]; changed {
			if p.Head != nil {
				headFiles = append(headFiles, p.Head)
			}
			if p.Base != nil {
				baseFiles = append(baseFiles, p.Base)
			}
			continue
		}
		headFiles = append(headFiles, f)
		baseFiles = append(baseFiles, f)
	}
	for _, p := range pairs {
		if !seen[p.Path] {
			if p.Head != nil {
				headFiles = append(headFiles, p.Head)
			}
			if p.Base != nil {
				baseFiles = append(baseFiles, p.Base)
			}
		}
	}
	return headFiles, baseFiles
}

func anyImportAdded(pairs []FilePair) bool {
	for _, p := range pairs {
		if p.Head == nil || len(p.Head.Imports) == 0 || astcore.IsTestFile(p.Path) {
			continue
		}
		if p.Base == nil {
			for _, imp := range p.Head.Imports {
				if !imp.TypeOnly {
					return true
				}
			}
			continue
		}
		baseSet := make(map[string]bool, len(p.Base.Imports))
		for _, imp := range p.Base.Imports {
			if !imp.TypeOnly {
				baseSet[imp.Target] = true
			}
		}
		for _, imp := range p.Head.Imports {
			if !imp.TypeOnly && !baseSet[imp.Target] {
				return true
			}
		}
	}
	return false
}

func checkCircularDepIntroduced(repoRoot, headRef string, pairs []FilePair, baseFiles, headFiles []*astcore.FileFacts, existingHeadGraph *graph.Graph) []model.Finding {
	if len(headFiles) == 0 || !anyImportAdded(pairs) {
		return nil
	}
	headGraph := existingHeadGraph
	if headGraph == nil {
		headGraph = graph.Build(repoRoot, headFiles)
	}
	// Fast path (~98% of commits): compute headSCCs FIRST! Only reconstruct baseGraph (which may
	// hydrate resolvers/manifests via NewHistoricalOverlayBuilder) when headGraph actually has a
	// cycle touching at least one changed file in `pairs`.
	headSCCs := graphPkgDirSCCs(headGraph, headFiles)
	if len(headSCCs) == 0 {
		return nil
	}
	changedKeys := make(map[string]bool, len(pairs))
	for _, p := range pairs {
		changedKeys[cycleNodeKey(p.Path, headGraph)] = true
	}
	var touchedHeadSCCs [][]string
	for _, comp := range headSCCs {
		for _, k := range comp {
			if changedKeys[k] {
				touchedHeadSCCs = append(touchedHeadSCCs, comp)
				break
			}
		}
	}
	if len(touchedHeadSCCs) == 0 {
		return nil
	}

	// Incremental O(Delta) overlay onto headGraph to reconstruct baseGraph without full-repo graph.Build!
	var baseOverrides []*astcore.FileFacts
	var addedOnly []string
	for _, p := range pairs {
		if p.Base != nil {
			baseOverrides = append(baseOverrides, p.Base)
		} else {
			addedOnly = append(addedOnly, p.Path)
		}
	}
	baseGraph := graph.NewHistoricalOverlayBuilder(repoRoot, headGraph, nil).OverlayWithDeletes(baseOverrides, addedOnly)
	baseSCCs := graphPkgDirSCCs(baseGraph, baseFiles)

	isSubsetOfAnyBaseSCC := func(comp []string) bool {
		for _, bc := range baseSCCs {
			allIn := true
			for _, d := range comp {
				if !slices.Contains(bc, d) {
					allIn = false
					break
				}
			}
			if allIn {
				return true // Shrinking `{a,b,c}` -> `{a,b}` is an improvement, NOT a new cycle!
			}
		}
		return false
	}

	var findings []model.Finding
	for _, comp := range touchedHeadSCCs {
		if isSubsetOfAnyBaseSCC(comp) {
			continue
		}
		blameFile := pairs[0].Path
		for _, p := range pairs {
			k := cycleNodeKey(p.Path, headGraph)
			if slices.Contains(comp, k) {
				blameFile = p.Path
				break
			}
		}
		display := make([]string, len(comp))
		for i, c := range comp {
			d := strings.TrimPrefix(c, "dir:")
			d = strings.TrimPrefix(d, "asm:")
			d = strings.TrimPrefix(d, "file:")
			display[i] = d
		}
		findings = append(findings, model.Finding{
			RuleID:   "CIRCULAR_DEP_INTRODUCED",
			Category: "prod-integrity",
			Severity: model.SevBlocker,
			File:     blameFile,
			Line:     1,
			Message:  fmt.Sprintf("Introduced new circular dependency cycle: %s", strings.Join(display, " <-> ")),
			FixHint:  "Invert the dependency via a lower-layer interface/DTO module so the dependency graph remains acyclic.",
		})
	}
	return findings
}

// cycleNodeKey partitions Go at package-dir granularity and other languages (TS/JS/Python) at file granularity.
func cycleNodeKey(relPath string, _ *graph.Graph) string {
	norm := filepath.ToSlash(relPath)
	if strings.HasSuffix(strings.ToLower(norm), ".go") {
		return "dir:" + path.Dir(norm)
	}
	return "file:" + norm
}

func graphPkgDirSCCs(g *graph.Graph, files []*astcore.FileFacts) [][]string {
	if g == nil {
		return nil
	}
	// Track ONLY files that contain at least one `!imp.TypeOnly && imp.Deferred` import
	// (Python lazy function-body imports AND TS/JS dynamic `import(...)`) so non-deferred files skip ResolveImportFiles in O(1)!
	deferredFiles := make(map[string]*astcore.FileFacts)
	for _, f := range files {
		if f == nil {
			continue
		}
		for _, imp := range f.Imports {
			if !imp.TypeOnly && imp.Deferred {
				deferredFiles[filepath.ToSlash(f.Path)] = f
				break
			}
		}
	}
	edgeIsDeferredOnly := func(fromFile, toFile string) bool {
		if len(deferredFiles) == 0 {
			return false
		}
		ff := deferredFiles[filepath.ToSlash(fromFile)]
		if ff == nil {
			return false
		}
		matchedDeferred := false
		for _, imp := range ff.Imports {
			if imp.TypeOnly {
				continue
			}
			resolved := g.ResolveImportFiles(fromFile, ff.Lang, imp.Target)
			hitsTarget := false
			for _, rf := range resolved {
				if filepath.ToSlash(rf) == filepath.ToSlash(toFile) {
					hitsTarget = true
					break
				}
			}
			if !hitsTarget {
				continue
			}
			if !imp.Deferred {
				return false // Has a real module-level runtime import!
			}
			matchedDeferred = true
		}
		return matchedDeferred
	}

	nodeSet := make(map[string]bool)
	edgeWeight := make(map[[2]string]int)
	for i, n := range g.Nodes {
		if n.Kind != model.NodeFile || astcore.IsTestFile(n.File) {
			continue
		}
		fromKey := cycleNodeKey(n.File, g)
		nodeSet[fromKey] = true
		for _, e := range g.OutEdges(uint32(i), model.EdgeImports) {
			if int(e.To) >= len(g.Nodes) || g.Nodes[e.To].Kind != model.NodeFile || astcore.IsTestFile(g.Nodes[e.To].File) {
				continue
			}
			toFile := g.Nodes[e.To].File
			if edgeIsDeferredOnly(n.File, toFile) {
				continue
			}
			toKey := cycleNodeKey(toFile, g)
			nodeSet[toKey] = true
			if fromKey != toKey {
				edgeWeight[[2]string{fromKey, toKey}]++
			}
		}
	}
	nodes := make([]string, 0, len(nodeSet))
	for k := range nodeSet {
		nodes = append(nodes, k)
	}
	slices.Sort(nodes)
	inEdges := make([][2]string, 0, len(edgeWeight))
	for pair := range edgeWeight {
		inEdges = append(inEdges, pair)
	}
	return graph.TarjanSCC(nodes, inEdges)
}

func checkPartialRefactorCallers(ctx context.Context, repo *gitrepo.Repo, repoRoot, headRef string, pairs []FilePair, headFiles []*astcore.FileFacts, headGraph *graph.Graph) []model.Finding {
	if len(headFiles) == 0 {
		return nil
	}
	type goModInfo struct {
		modPath string
		modDir  string
	}
	goModCache := make(map[string]goModInfo)
	goModForPkg := func(pkgDir string) (string, string) {
		if c, ok := goModCache[pkgDir]; ok {
			return c.modPath, c.modDir
		}
		mp, md := readNearestGoModule(repoRoot, pkgDir)
		goModCache[pkgDir] = goModInfo{modPath: mp, modDir: md}
		return mp, md
	}

	// Index surviving exported top-level functions by package dir so moved functions within the same package NEVER false-positive!
	pkgFuncCounts := make(map[string]map[string]int)
	for _, f := range headFiles {
		if f == nil || astcore.IsTestFile(f.Path) {
			continue
		}
		dir := path.Dir(filepath.ToSlash(f.Path))
		if pkgFuncCounts[dir] == nil {
			pkgFuncCounts[dir] = make(map[string]int)
		}
		for _, s := range f.Symbols {
			if s.Exported && astcore.IsFuncKind(s.Kind) && !strings.ContainsRune(s.Name, '.') {
				pkgFuncCounts[dir][s.Name]++
			}
		}
	}

	type deletedFunc struct {
		pkgDir  string
		pkgName string
		goPkg   string
		name    string
		srcFile string
		lang    astcore.Language
	}
	type arityChangedFunc struct {
		pkgDir  string
		pkgName string
		goPkg   string
		srcFile string
		sym     astcore.SymbolDecl
		lang    astcore.Language
	}

	var deletedFuncs []deletedFunc
	var arityFuncs []arityChangedFunc

	for _, p := range pairs {
		if p.Base == nil || astcore.IsTestFile(p.Path) {
			continue
		}
		dir := path.Dir(filepath.ToSlash(p.Path))
		pkgName := path.Base(dir)
		if pkgName == "." || pkgName == "/" || pkgName == "" {
			continue
		}

		baseTopFuncs := make(map[string]astcore.SymbolDecl)
		for _, s := range p.Base.Symbols {
			if s.Exported && astcore.IsFuncKind(s.Kind) && !strings.ContainsRune(s.Name, '.') {
				baseTopFuncs[s.Name] = s
			}
		}
		headTopFuncs := make(map[string]astcore.SymbolDecl)
		if p.Head != nil {
			for _, s := range p.Head.Symbols {
				if s.Exported && astcore.IsFuncKind(s.Kind) && !strings.ContainsRune(s.Name, '.') {
					headTopFuncs[s.Name] = s
				}
			}
		}

		// Detect Python module-to-package decomposition (`foo/bar.py` -> `foo/bar/__init__.py`):
		// when a deleted `.py` module is replaced by a package directory with the exact same import path,
		// symbols moved into `foo/bar/` or re-exported by `foo/bar/__init__.py` remain importable at the same path!
		pyDecomposedPkg := ""
		if p.Base.Lang == astcore.LangPython && p.Head == nil && strings.HasSuffix(p.Path, ".py") && !strings.HasSuffix(p.Path, "/__init__.py") {
			candPkg := strings.TrimSuffix(filepath.ToSlash(p.Path), ".py")
			for _, hf := range headFiles {
				if hf != nil && filepath.ToSlash(hf.Path) == candPkg+"/__init__.py" {
					pyDecomposedPkg = candPkg
					break
				}
			}
		}

		for name, bSym := range baseTopFuncs {
			hSym, existsInFile := headTopFuncs[name]
			if !existsInFile {
				if pyDecomposedPkg != "" && pyPackageStillProvidesSymbol(pyDecomposedPkg, name, pkgFuncCounts, headFiles) {
					continue
				}
				if isJSTSLang(p.Base.Lang) && tsFileStillReExportsSymbol(p.Head, name, false, headFiles, headGraph) {
					continue
				}
				if pkgFuncCounts[dir][name] == 0 {
					deletedFuncs = append(deletedFuncs, deletedFunc{
						pkgDir:  dir,
						pkgName: pkgName,
						goPkg:   p.Base.Package,
						name:    name,
						srcFile: p.Path,
						lang:    p.Base.Lang,
					})
				}
				continue
			}
			if bSym.HasArity && hSym.HasArity && pkgFuncCounts[dir][name] == 1 &&
				(bSym.MinArgs != hSym.MinArgs || bSym.MaxArgs != hSym.MaxArgs) {
				arityFuncs = append(arityFuncs, arityChangedFunc{pkgDir: dir, pkgName: pkgName, goPkg: p.Base.Package, srcFile: p.Path, sym: hSym, lang: p.Base.Lang})
			}
		}
	}

	if len(deletedFuncs) == 0 && len(arityFuncs) == 0 {
		return nil
	}

	importMatchesPkg := func(callerDir string, lang astcore.Language, impTarget, pkgDir string) bool {
		t := strings.ReplaceAll(strings.Trim(impTarget, `"'`), `\`, "/")
		// Resolve relative TS/JS/Python imports (`./bar`, `../auth/token`) against callerDir!
		if strings.HasPrefix(t, "./") || strings.HasPrefix(t, "../") {
			resolved := path.Clean(path.Join(callerDir, t))
			resolved = strings.TrimSuffix(resolved, path.Ext(resolved))
			return resolved == pkgDir || path.Dir(resolved) == pkgDir
		}
		t = strings.TrimPrefix(t, "./")
		if lang == astcore.LangGo {
			if modPath, modDir := goModForPkg(pkgDir); modPath != "" {
				relPkg := pkgDir
				if modDir != "" && modDir != "." {
					if pkgDir == modDir {
						relPkg = ""
					} else if after, ok := strings.CutPrefix(pkgDir, modDir+"/"); ok {
						relPkg = after
					}
				}
				if relPkg == "" || relPkg == "." {
					return t == modPath
				}
				return t == modPath+"/"+relPkg
			}
		}
		if lang == astcore.LangPython {
			fields := strings.Fields(t)
			if len(fields) > 0 {
				mod := strings.ReplaceAll(fields[0], ".", "/")
				return mod == pkgDir || strings.TrimPrefix(mod, "src/") == pkgDir || path.Dir(mod) == pkgDir
			}
		}
		if lang == astcore.LangRust {
			mod := strings.ReplaceAll(strings.TrimPrefix(t, "crate::"), "::", "/")
			return strings.HasSuffix(pkgDir, "/"+mod) || path.Dir(pkgDir) == mod
		}
		if strings.Contains(pkgDir, "/") {
			return t == pkgDir || strings.HasSuffix(t, "/"+pkgDir)
		}
		return t == pkgDir
	}

	var findings []model.Finding
	seen := make(map[string]bool)
	goPkgCache := make(map[string]string)
	headFilesByPath := make(map[string]*astcore.FileFacts, len(headFiles))
	for _, hf := range headFiles {
		if hf != nil {
			headFilesByPath[filepath.ToSlash(hf.Path)] = hf
		}
	}

	for _, caller := range headFiles {
		if caller == nil {
			continue
		}
		callerDir := path.Dir(caller.Path)
		importedPkgNames := make(map[string]string)
		allImportTargets := make([]string, 0, len(caller.Imports))
		for _, imp := range caller.Imports {
			t := strings.ReplaceAll(strings.Trim(imp.Target, `"'`), `\`, "/")
			allImportTargets = append(allImportTargets, t)
			qual := imp.Alias
			if qual == "" {
				qual = path.Base(strings.Split(t, "::")[0])
				if caller.Lang == astcore.LangGo && isGoMajorVersionSeg(qual) {
					if parent := path.Base(path.Dir(t)); parent != "" && parent != "." && parent != "/" {
						qual = parent
					}
				}
				if strings.Contains(t, "::") {
					segs := strings.Split(t, "::")
					if len(segs) >= 2 {
						qual = segs[len(segs)-2]
					}
				}
			}
			if qual != "" && qual != "_" && qual != "." {
				importedPkgNames[qual] = t
			}
		}

		localSymNames := make(map[string]bool, len(caller.Symbols))
		for _, s := range caller.Symbols {
			localSymNames[s.Name] = true
		}

		// Collect all in-function CallSites PLUS AST `caller.Refs` (`Kind == "call"`, including top-level
		// module calls and multi-line calls with exact ArgCount)!
		allCallSites := collectCallerCallSitesWithASTRefs(caller)

		for _, cs := range allCallSites {
			if cs.Qualifier == "" {
				// Unqualified calls: strictly verify same language, no local shadow, AND exact target file/package match!
				for _, df := range deletedFuncs {
					if df.srcFile == caller.Path || !isSameLangFamily(caller.Lang, df.lang) {
						continue
					}
					// For TS/JS, match AST import bindings directly (supports multi-line imports, workspace aliases,
					// and `import { oldFn as localFn }` without brittle 400-char text regexes!).
					if isJSTSLang(df.lang) {
						if !localSymNames[cs.Callee] && tsCallerASTImportsCalleeFromTargetWithFiles(caller, df.srcFile, df.name, cs.Callee, headFilesByPath, headGraph) {
							k := fmt.Sprintf("del:%s:%d:%s", caller.Path, cs.Line, df.name)
							if !seen[k] {
								seen[k] = true
								findings = append(findings, model.Finding{
									RuleID:   "PARTIAL_REFACTOR_BROKEN_CALLER",
									Category: "prod-integrity",
									Severity: model.SevBlocker,
									File:     caller.Path,
									Line:     cs.Line,
									Message:  fmt.Sprintf("Caller invokes deleted function `%s` (removed from %s)", df.name, df.srcFile),
									FixHint:  "Update or remove this caller so the refactor compiles cleanly across all packages.",
								})
							}
						}
						continue
					}
					if cs.Callee != df.name || localSymNames[df.name] {
						continue
					}
					sameGoPkg := false
					if df.lang == astcore.LangGo && callerDir == df.pkgDir {
						if !strings.HasSuffix(caller.Path, "_test.go") {
							sameGoPkg = true
						} else {
							// Same-package Go `*_test.go` caller: use Base.Package (works even when srcFile was deleted!)
							// so `package foo_test` NEVER false-positives!
							srcPkg := df.goPkg
							if srcPkg == "" {
								srcPkg = goFilePackageName(ctx, repo, repoRoot, headRef, df.srcFile, goPkgCache)
							}
							callerPkg := caller.Package
							if callerPkg == "" {
								callerPkg = goFilePackageName(ctx, repo, repoRoot, headRef, caller.Path, goPkgCache)
							}
							sameGoPkg = srcPkg != "" && callerPkg == srcPkg
						}
					}
					namedImported := false
					if !sameGoPkg && df.lang != astcore.LangGo {
						dfNoExt := strings.TrimSuffix(df.srcFile, path.Ext(df.srcFile))
						for _, it := range allImportTargets {
							if importMatchesSpecificFileOrNamedSymbol(ctx, repo, repoRoot, headRef, caller.Path, callerDir, df.lang, it, dfNoExt, df.name) {
								namedImported = true
								break
							}
							// Python `__init__.py` barrel re-export resolution (verifying barrel actually re-exports df.name!)
							if df.lang == astcore.LangPython && headGraph != nil {
								if modPart, afterImp, ok := strings.Cut(it, " import "); ok && pythonImportListBindsSymbol(afterImp, df.name) {
									for _, rf := range headGraph.ResolveImportFiles(caller.Path, caller.Lang, modPart) {
										if barrelReExportsSymbolFromTarget(rf, df.srcFile, df.name, headFilesByPath, headGraph) {
											namedImported = true
											break
										}
									}
									if namedImported {
										break
									}
								}
							}
						}
					}
					if sameGoPkg || namedImported {
						k := fmt.Sprintf("del:%s:%d:%s", caller.Path, cs.Line, cs.Callee)
						if !seen[k] {
							seen[k] = true
							findings = append(findings, model.Finding{
								RuleID:   "PARTIAL_REFACTOR_BROKEN_CALLER",
								Category: "prod-integrity",
								Severity: model.SevBlocker,
								File:     caller.Path,
								Line:     cs.Line,
								Message:  fmt.Sprintf("Caller invokes deleted function `%s` (removed from %s)", cs.Callee, df.srcFile),
								FixHint:  "Update or remove this caller so the refactor compiles cleanly.",
							})
						}
					}
				}
				// Also check arity drift on unqualified calls (same-package Go & named-imported TS/Python)!
				if !cs.HasSpread {
					for _, af := range arityFuncs {
						if caller.Path == af.srcFile || !isSameLangFamily(caller.Lang, af.lang) {
							continue
						}
						if !isJSTSLang(af.lang) && cs.Callee != af.sym.Name {
							continue
						}
						if localSymNames[cs.Callee] {
							continue
						}
						sameGoPkg := af.lang == astcore.LangGo && callerDir == af.pkgDir
						if sameGoPkg && strings.HasSuffix(caller.Path, "_test.go") {
							srcPkg := af.goPkg
							if srcPkg == "" {
								srcPkg = goFilePackageName(ctx, repo, repoRoot, headRef, af.srcFile, goPkgCache)
							}
							callerPkg := caller.Package
							if callerPkg == "" {
								callerPkg = goFilePackageName(ctx, repo, repoRoot, headRef, caller.Path, goPkgCache)
							}
							if srcPkg == "" || callerPkg != srcPkg {
								sameGoPkg = false
							}
						}
						namedImported := false
						if !sameGoPkg {
							if isJSTSLang(af.lang) {
								if tsCallerASTImportsCalleeFromTargetWithFiles(caller, af.srcFile, af.sym.Name, cs.Callee, headFilesByPath, headGraph) {
									namedImported = true
								}
							} else {
								afNoExt := strings.TrimSuffix(af.srcFile, path.Ext(af.srcFile))
								for _, it := range allImportTargets {
									if importMatchesSpecificFileOrNamedSymbol(ctx, repo, repoRoot, headRef, caller.Path, callerDir, af.lang, it, afNoExt, af.sym.Name) {
										namedImported = true
										break
									}
									if af.lang == astcore.LangPython && headGraph != nil {
										if modPart, afterImp, ok := strings.Cut(it, " import "); ok && pythonImportListBindsSymbol(afterImp, af.sym.Name) {
											for _, rf := range headGraph.ResolveImportFiles(caller.Path, caller.Lang, modPart) {
												if barrelReExportsSymbolFromTarget(rf, af.srcFile, af.sym.Name, headFilesByPath, headGraph) {
													namedImported = true
													break
												}
											}
											if namedImported {
												break
											}
										}
									}
								}
							}
						}
						if !sameGoPkg && !namedImported {
							continue
						}
						tooFew := cs.ArgCount < af.sym.MinArgs
						tooMany := af.sym.MaxArgs >= 0 && cs.ArgCount > af.sym.MaxArgs
						if tooFew || tooMany {
							k := fmt.Sprintf("arity:%s:%d:%s", caller.Path, cs.Line, cs.Callee)
							if !seen[k] {
								seen[k] = true
								expStr := fmt.Sprintf("%d..%d", af.sym.MinArgs, af.sym.MaxArgs)
								if af.sym.MaxArgs < 0 {
									expStr = fmt.Sprintf(">=%d", af.sym.MinArgs)
								} else if af.sym.MinArgs == af.sym.MaxArgs {
									expStr = fmt.Sprintf("%d", af.sym.MinArgs)
								}
								findings = append(findings, model.Finding{
									RuleID:       "PARTIAL_REFACTOR_BROKEN_CALLER",
									Category:     "prod-integrity",
									Severity:     model.SevAdvisory,
									AdvisoryOnly: true,
									File:         caller.Path,
									Line:         cs.Line,
									Message:      fmt.Sprintf("Call `%s` passes %d arg(s), but updated signature expects %s", cs.Callee, cs.ArgCount, expStr),
									FixHint:      "Verify caller arguments match the updated function signature.",
								})
							}
						}
					}
				}
				continue
			}
			impTarget, ok := importedPkgNames[cs.Qualifier]
			if !ok {
				continue // Variable method call `x.Method()` -> NEVER block at ConfExact!
			}

			for _, df := range deletedFuncs {
				if cs.Callee == df.name && importMatchesPkg(callerDir, df.lang, impTarget, df.pkgDir) {
					k := fmt.Sprintf("del:%s:%d:%s.%s", caller.Path, cs.Line, cs.Qualifier, cs.Callee)
					if !seen[k] {
						seen[k] = true
						findings = append(findings, model.Finding{
							RuleID:   "PARTIAL_REFACTOR_BROKEN_CALLER",
							Category: "prod-integrity",
							Severity: model.SevBlocker,
							File:     caller.Path,
							Line:     cs.Line,
							Message:  fmt.Sprintf("Caller invokes deleted function `%s.%s` (removed from %s)", cs.Qualifier, cs.Callee, df.srcFile),
							FixHint:  "Update or remove this caller so the refactor compiles cleanly across all packages.",
						})
					}
				}
			}

			if cs.HasSpread {
				continue
			}
			for _, af := range arityFuncs {
				if cs.Callee != af.sym.Name || !importMatchesPkg(callerDir, af.lang, impTarget, af.pkgDir) {
					continue
				}
				tooFew := cs.ArgCount < af.sym.MinArgs
				tooMany := af.sym.MaxArgs >= 0 && cs.ArgCount > af.sym.MaxArgs
				if tooFew || tooMany {
					k := fmt.Sprintf("arity:%s:%d:%s.%s", caller.Path, cs.Line, cs.Qualifier, cs.Callee)
					if !seen[k] {
						seen[k] = true
						expStr := fmt.Sprintf("%d..%d", af.sym.MinArgs, af.sym.MaxArgs)
						if af.sym.MaxArgs < 0 {
							expStr = fmt.Sprintf(">=%d", af.sym.MinArgs)
						} else if af.sym.MinArgs == af.sym.MaxArgs {
							expStr = fmt.Sprintf("%d", af.sym.MinArgs)
						}
						findings = append(findings, model.Finding{
							RuleID:       "PARTIAL_REFACTOR_BROKEN_CALLER",
							Category:     "prod-integrity",
							Severity:     model.SevAdvisory,
							AdvisoryOnly: true,
							File:         caller.Path,
							Line:         cs.Line,
							Message:      fmt.Sprintf("Call `%s.%s` passes %d arg(s), but updated signature expects %s", cs.Qualifier, cs.Callee, cs.ArgCount, expStr),
							FixHint:      "Verify caller arguments match the updated function signature.",
						})
					}
				}
			}
		}
	}
	return findings
}

func importMatchesSpecificFileOrNamedSymbol(ctx context.Context, repo *gitrepo.Repo, repoRoot, headRef, callerPath, callerDir string, lang astcore.Language, impTarget, targetNoExt, symName string) bool {
	t := strings.ReplaceAll(strings.Trim(impTarget, `"'`), `\`, "/")
	switch lang {
	case astcore.LangPython:
		// Require explicit `from <mod> import ... <symName>` (without alias shadowing) AND verify `<mod>` resolves to targetNoExt!
		modPart, afterImport, ok := strings.Cut(t, " import ")
		if !ok || !pythonImportListBindsSymbol(afterImport, symName) {
			return false
		}
		return pythonImportModuleMatchesTarget(callerDir, modPart, targetNoExt, symName)
	case astcore.LangRust:
		return strings.HasSuffix(t, "::"+symName)
	}
	return false
}

// pythonImportListBindsSymbol checks whether `afterImport` (e.g. `(foo, bar as baz)`) imports `symName`
// under its own local name (ignoring `other as symName` and `symName as alias` where local name != symName).
func isGoMajorVersionSeg(seg string) bool {
	if len(seg) < 2 || seg[0] != 'v' {
		return false
	}
	for i := 1; i < len(seg); i++ {
		if seg[i] < '0' || seg[i] > '9' {
			return false
		}
	}
	return true
}

func pythonImportListBindsSymbol(afterImport, symName string) bool {
	cleaned := strings.NewReplacer("(", "", ")", "", "\r", "", "\n", " ", "\\", " ").Replace(afterImport)
	for item := range strings.SplitSeq(cleaned, ",") {
		fields := strings.Fields(item)
		if len(fields) == 0 {
			continue
		}
		orig := fields[0]
		local := orig
		if len(fields) >= 3 && fields[1] == "as" {
			local = fields[2]
		}
		if orig == symName && local == symName {
			return true
		}
	}
	return false
}

// pythonImportModuleMatchesTarget verifies that `<modPart>` in `from <modPart> import ... <symName>`
// resolves to `targetNoExt` (handling relative `.mod`/`..mod`, package `__init__`, and `src/`/`lib/` layouts)
// so deleting `utils.parse` never false-positives on `from urllib.parse import parse`.
func pythonImportModuleMatchesTarget(callerDir, modPart, targetNoExt, symName string) bool {
	mod := strings.TrimSpace(modPart)
	if mod == "" {
		return false
	}
	normTarget := strings.TrimSuffix(strings.TrimPrefix(path.Clean(targetNoExt), "./"), "/__init__")
	if strings.HasPrefix(mod, ".") {
		dots := 0
		for dots < len(mod) && mod[dots] == '.' {
			dots++
		}
		rem := strings.TrimSpace(mod[dots:])
		baseDir := callerDir
		if baseDir == "." {
			baseDir = ""
		}
		for i := 1; i < dots; i++ {
			if baseDir == "" || baseDir == "." {
				return false // Relative dots overflowed above repo root!
			}
			baseDir = path.Dir(baseDir)
			if baseDir == "." {
				baseDir = ""
			}
		}
		if rem == "" {
			// `from . import symName` -> matches `<baseDir>/<symName>.py` OR `<baseDir>/__init__.py`
			candMod := path.Clean(path.Join(baseDir, symName))
			return normTarget == candMod || (baseDir != "" && normTarget == baseDir)
		}
		relPath := strings.ReplaceAll(rem, ".", "/")
		resolved := path.Clean(path.Join(baseDir, relPath))
		return normTarget == resolved || normTarget == path.Clean(path.Join(resolved, symName))
	}
	modPath := strings.ReplaceAll(mod, ".", "/")
	isMultiSeg := strings.Contains(modPath, "/")
	matchTarget := func(candidate string) bool {
		if normTarget == candidate {
			return true
		}
		// Standard Python source roots (`src/`, `lib/`): `src/pkg/mod.py` matches `pkg.mod` or `mod`.
		for _, root := range []string{"src/", "lib/"} {
			if strings.TrimPrefix(normTarget, root) == candidate {
				return true
			}
		}
		// Allow arbitrary nested prefix ONLY for multi-segment package paths (`pkg/sub`), never bare single segments!
		if isMultiSeg && strings.HasSuffix(normTarget, "/"+candidate) {
			return true
		}
		return false
	}
	if matchTarget(modPath) {
		return true
	}
	// Package re-export / submodule import: `from pkg.sub import mod_or_sym`
	return matchTarget(modPath + "/" + symName)
}

// readNearestGoModule walks ancestor directories of pkgDir to support multi-module Go monorepos,
// returning BOTH the module path and its repo-relative module root directory.
func readNearestGoModule(repoRoot, pkgDir string) (modPath, modDir string) {
	if repoRoot == "" {
		return "", ""
	}
	dir := filepath.ToSlash(pkgDir)
	for {
		cand := filepath.Join(repoRoot, "go.mod")
		curDir := ""
		if dir != "" && dir != "." {
			cand = filepath.Join(repoRoot, filepath.FromSlash(dir), "go.mod")
			curDir = dir
		}
		if raw, err := os.ReadFile(cand); err == nil {
			for line := range strings.SplitSeq(string(raw), "\n") {
				t := strings.TrimSpace(line)
				if rest, ok := strings.CutPrefix(t, "module "); ok {
					return strings.TrimSpace(rest), curDir
				}
			}
		}
		if dir == "" || dir == "." {
			break
		}
		next := path.Dir(dir)
		if next == dir {
			break
		}
		dir = next
	}
	return "", ""
}

// pyPackageStillProvidesSymbol checks whether a Python package's `__init__.py` (created by decomposing
// `pkgDir.py` -> `pkgDir/__init__.py`) still defines or re-exports `symName` at the package root.
func pyPackageStillProvidesSymbol(pkgDir, symName string, _ map[string]map[string]int, headFiles []*astcore.FileFacts) bool {
	initPath := pkgDir + "/__init__.py"
	for _, hf := range headFiles {
		if hf == nil || filepath.ToSlash(hf.Path) != initPath {
			continue
		}
		for _, imp := range hf.Imports {
			for _, b := range imp.Bindings {
				if b.LocalName == symName || b.ImportedName == "*" {
					return true
				}
			}
			if _, afterImport, ok := strings.Cut(imp.Target, " import "); ok {
				for part := range strings.SplitSeq(afterImport, ",") {
					tok := strings.TrimSpace(part)
					if tok == "*" {
						return true
					}
					if _, alias, hasAs := strings.Cut(tok, " as "); hasAs {
						if strings.TrimSpace(alias) == symName {
							return true
						}
					} else if tok == symName {
						return true
					}
				}
			}
		}
		for _, sym := range hf.Symbols {
			if sym.Name == symName {
				return true
			}
		}
		return false
	}
	return false
}
