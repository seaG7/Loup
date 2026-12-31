package verify

import (
	"fmt"
	"path"
	"path/filepath"
	"strings"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/graph"
	"github.com/seaG7/Loup/internal/model"
)

// collectCallerCallSitesWithASTRefs merges function-level CallSites with AST `caller.Refs` (`Kind == "call"`),
// preferring exact AST `ArgCount`/`HasSpread` whenever a regex `sym.CallSites` entry fell back to
// `HasSpread: true, ArgCount: 0` on multi-line calls (MF-5 fix!).
func collectCallerCallSitesWithASTRefs(caller *astcore.FileFacts) []astcore.CallSite {
	if caller == nil {
		return nil
	}
	type siteKey struct {
		qual   string
		callee string
		line   int
	}
	idxByKey := make(map[siteKey]int, len(caller.Symbols)*2+len(caller.Refs))
	out := make([]astcore.CallSite, 0, len(caller.Symbols)*2+4)
	for _, sym := range caller.Symbols {
		for _, cs := range sym.CallSites {
			k := siteKey{qual: cs.Qualifier, callee: cs.Callee, line: cs.Line}
			if _, exists := idxByKey[k]; !exists {
				idxByKey[k] = len(out)
				out = append(out, cs)
			}
		}
	}
	for _, ref := range caller.Refs {
		if ref.Kind != "call" || ref.Name == "" {
			continue
		}
		k := siteKey{qual: ref.Qualifier, callee: ref.Name, line: ref.Line}
		astCS := astcore.CallSite{
			Callee:    ref.Name,
			Qualifier: ref.Qualifier,
			Line:      ref.Line,
			ArgCount:  ref.ArgCount,
			HasSpread: ref.HasSpread,
		}
		if idx, exists := idxByKey[k]; exists {
			// Overwrite multi-line regex placeholder (`HasSpread && ArgCount == 0`) with exact AST arg count!
			if out[idx].HasSpread && out[idx].ArgCount == 0 && !astCS.HasSpread {
				out[idx] = astCS
			}
			continue
		}
		idxByKey[k] = len(out)
		out = append(out, astCS)
	}
	return out
}

// barrelReExportsSymbolFromTarget verifies that `barrelFile` (TS `index.ts` or Python `__init__.py`)
// genuinely re-exports `symName` from `targetFile` (within 2 barrel hops) using parsed AST import/re-export
// bindings rather than raw file-import edges (MF-4 fix: eliminates FPs when a barrel imports `targetFile`
// only for a different symbol or internal use!).
func barrelReExportsSymbolFromTarget(barrelFile, targetFile, symName string, filesByPath map[string]*astcore.FileFacts, headGraph *graph.Graph) bool {
	if barrelFile == "" || targetFile == "" || symName == "" || headGraph == nil || len(filesByPath) == 0 {
		return false
	}
	bNorm := filepath.ToSlash(strings.TrimPrefix(filepath.Clean(barrelFile), "./"))
	tNorm := filepath.ToSlash(strings.TrimPrefix(filepath.Clean(targetFile), "./"))
	if bNorm == tNorm {
		return true
	}
	if !headGraph.FileReExportsTarget(bNorm, tNorm) {
		return false
	}
	visited := map[string]bool{bNorm: true}
	var walk func(cur string, depth int) bool
	walk = func(cur string, depth int) bool {
		if depth > 2 {
			return false
		}
		ff := filesByPath[cur]
		if ff == nil {
			return false
		}
		curDir := path.Dir(cur)
		for _, imp := range ff.Imports {
			if imp.TypeOnly {
				continue
			}
			reExportsSym := false
			if ff.Lang == astcore.LangPython {
				// Python `__init__.py` re-exports via `from .mod import sym` or `from .mod import *`
				if _, afterImp, ok := strings.Cut(imp.Target, " import "); ok {
					if strings.Contains(afterImp, "*") || pythonImportListBindsSymbol(afterImp, symName) {
						reExportsSym = true
					}
				}
				for _, b := range imp.Bindings {
					if b.ImportedName == "*" || b.ImportedName == symName || b.LocalName == symName {
						reExportsSym = true
						break
					}
				}
			} else {
				// TS/JS barrel: MUST have explicit re-export binding (`export { sym } from` or `export * from`)!
				for _, b := range imp.Bindings {
					if !b.IsReExport {
						continue
					}
					if b.ImportedName == "*" || b.ImportedName == symName || b.LocalName == symName {
						reExportsSym = true
						break
					}
				}
			}
			if !reExportsSym {
				continue
			}
			spec := strings.ReplaceAll(strings.Trim(strings.TrimSpace(imp.Target), `"'`), `\`, "/")
			if ff.Lang == astcore.LangPython {
				if modPart, _, ok := strings.Cut(spec, " import "); ok {
					spec = strings.TrimSpace(modPart)
				}
			}
			for _, rf := range headGraph.ResolveImportFiles(cur, ff.Lang, spec) {
				rn := filepath.ToSlash(rf)
				if rn == tNorm {
					return true
				}
				if !visited[rn] && headGraph.FileReExportsTarget(rn, tNorm) {
					visited[rn] = true
					if walk(rn, depth+1) {
						return true
					}
				}
			}
			if isRelativeJSTSSpec(spec) {
				res := stripJSTSExt(path.Clean(path.Join(curDir, spec)))
				tNoExt := stripJSTSExt(tNorm)
				if res == tNoExt || res+"/index" == tNoExt {
					return true
				}
			}
		}
		return false
	}
	return walk(bNorm, 0)
}

// checkDeletedGoStructFields flags exact Go struct-literal (`Config{OldField: ...}`) and SCIP `Type.Field`
// references across remaining files when an exported Go struct field is removed or retyped.
// Strictly exempts purely additive struct changes via Layer-2 `astcore.IsAdditiveGoStructChange` AND
// strictly verifies `ref.Qualifier` resolves to the exact target Go package (zero cross-package FPs!).
func checkDeletedGoStructFields(repoRoot string, pairs []FilePair, headFiles []*astcore.FileFacts, headGraph *graph.Graph) []model.Finding {
	if len(pairs) == 0 || len(headFiles) == 0 {
		return nil
	}
	type brokenField struct {
		srcFile  string
		pkgDir   string
		goPkg    string
		typeName string
		field    string
	}
	var broken []brokenField
	for _, p := range pairs {
		if p.Base == nil || p.Head == nil || p.Base.Lang != astcore.LangGo || astcore.IsTestFile(p.Path) {
			continue
		}
		headByType := make(map[string]astcore.SymbolDecl)
		for _, s := range p.Head.Symbols {
			if s.Exported && s.Kind == "struct" && s.Name != "" {
				headByType[s.Name] = s
			}
		}
		for _, bs := range p.Base.Symbols {
			if !bs.Exported || bs.Kind != "struct" || bs.Name == "" {
				continue
			}
			hs, exists := headByType[bs.Name]
			if !exists {
				continue
			}
			if bs.Signature == hs.Signature || astcore.IsAdditiveGoStructChange(bs.Signature, hs.Signature) {
				continue
			}
			for _, fld := range astcore.DiffRemovedOrChangedGoStructFields(bs.Signature, hs.Signature) {
				broken = append(broken, brokenField{
					srcFile:  filepath.ToSlash(p.Path),
					pkgDir:   path.Dir(filepath.ToSlash(p.Path)),
					goPkg:    p.Head.Package,
					typeName: bs.Name,
					field:    fld,
				})
			}
		}
	}
	if len(broken) == 0 {
		return nil
	}

	type goModCacheEnt struct {
		modPath string
		modDir  string
	}
	modCache := make(map[string]goModCacheEnt)
	goImpMatchesDir := func(impTarget, pkgDir string) bool {
		t := strings.TrimPrefix(strings.ReplaceAll(strings.Trim(impTarget, `"'`), `\`, "/"), "./")
		mc, ok := modCache[pkgDir]
		if !ok {
			mp, md := readNearestGoModule(repoRoot, pkgDir)
			mc = goModCacheEnt{modPath: mp, modDir: md}
			modCache[pkgDir] = mc
		}
		if mc.modPath != "" {
			relPkg := pkgDir
			if mc.modDir != "" && mc.modDir != "." {
				if pkgDir == mc.modDir {
					relPkg = ""
				} else if after, ok := strings.CutPrefix(pkgDir, mc.modDir+"/"); ok {
					relPkg = after
				}
			}
			if relPkg == "" || relPkg == "." {
				return t == mc.modPath
			}
			return t == mc.modPath+"/"+relPkg
		}
		if strings.Contains(pkgDir, "/") {
			return t == pkgDir || strings.HasSuffix(t, "/"+pkgDir)
		}
		return t == pkgDir
	}

	var findings []model.Finding
	seen := make(map[string]bool)
	for _, bf := range broken {
		wantName := bf.typeName + "." + bf.field
		for _, caller := range headFiles {
			if caller == nil || caller.Lang != astcore.LangGo || filepath.ToSlash(caller.Path) == bf.srcFile {
				continue
			}
			callerDir := path.Dir(filepath.ToSlash(caller.Path))
			samePkg := callerDir == bf.pkgDir && (caller.Package == "" || bf.goPkg == "" || caller.Package == bf.goPkg)
			// Build exact local qualifier -> import path map for this Go file!
			impByQual := make(map[string]string, len(caller.Imports))
			for _, imp := range caller.Imports {
				t := strings.ReplaceAll(strings.Trim(imp.Target, `"'`), `\`, "/")
				q := imp.Alias
				if q == "" {
					q = path.Base(t)
					if isGoMajorVersionSeg(q) {
						if parent := path.Base(path.Dir(t)); parent != "" && parent != "." && parent != "/" {
							q = parent
						}
					}
				}
				if q != "" && q != "_" && q != "." {
					impByQual[q] = t
				}
			}
			for _, ref := range caller.Refs {
				if ref.Kind != "field" || ref.Name != wantName {
					continue
				}
				if ref.Qualifier == "" {
					if !samePkg {
						continue
					}
				} else {
					impTarget, ok := impByQual[ref.Qualifier]
					if !ok || !goImpMatchesDir(impTarget, bf.pkgDir) {
						continue // Different package with same struct name (MF-3 fix)!
					}
				}
				k := fmt.Sprintf("fld:%s:%d:%s", caller.Path, ref.Line, wantName)
				if !seen[k] {
					seen[k] = true
					findings = append(findings, model.Finding{
						RuleID:   "PARTIAL_REFACTOR_BROKEN_TYPE",
						Category: "prod-integrity",
						Severity: model.SevBlocker,
						File:     caller.Path,
						Line:     max(1, ref.Line),
						Message:  fmt.Sprintf("Struct literal initializes removed/changed field `%s` (modified in %s)", wantName, bf.srcFile),
						FixHint:  "Update or remove the field initializer to match the updated Go struct definition.",
					})
				}
			}
		}
		if headGraph != nil && headGraph.SCIPStats.TotalDocs > 0 {
			for _, c := range headGraph.CallersOfSymbol(bf.srcFile, wantName) {
				if c.Confidence < model.ConfCompiler || filepath.ToSlash(c.CallerFile) == bf.srcFile {
					continue
				}
				k := fmt.Sprintf("fld:%s:%d:%s", c.CallerFile, c.Line, wantName)
				if !seen[k] {
					seen[k] = true
					findings = append(findings, model.Finding{
						RuleID:   "PARTIAL_REFACTOR_BROKEN_TYPE",
						Category: "prod-integrity",
						Severity: model.SevBlocker,
						File:     c.CallerFile,
						Line:     max(1, c.Line),
						Message:  fmt.Sprintf("SCIP reference uses removed/changed field `%s` (modified in %s)", wantName, bf.srcFile),
						FixHint:  "Update all callers referencing the removed or retyped field.",
					})
				}
			}
		}
	}
	return findings
}
