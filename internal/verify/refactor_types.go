package verify

import (
	"context"
	"fmt"
	"os"
	"path"
	"path/filepath"

	"strings"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/gitrepo"
	"github.com/seaG7/Loup/internal/graph"
	"github.com/seaG7/Loup/internal/model"
)

var (
	goPkgDeclRe  = model.NewLazyRegexp(`(?m)^\s*package\s+([A-Za-z_][A-Za-z0-9_]*)\b`)
	tsNamedImpRe = model.NewLazyRegexp(`import\s+(?:type\s+)?\{([^}]+)\}\s+from\s+['"]([^'"]+)['"]`)
)

// goFilePackageName returns the declared `package <name>` of a Go source file (snapshot-accurate!).
func goFilePackageName(ctx context.Context, repo *gitrepo.Repo, repoRoot, headRef, relPath string, cache map[string]string) string {
	key := filepath.ToSlash(relPath)
	if pkg, ok := cache[key]; ok {
		return pkg
	}
	var raw []byte
	var err error
	if headRef != "" && repo != nil {
		raw, err = repo.ShowFile(ctx, headRef, relPath)
	} else if repo != nil {
		raw, err = repo.ReadWorkingFile(relPath)
	} else if repoRoot != "" {
		raw, err = os.ReadFile(filepath.Join(repoRoot, filepath.FromSlash(relPath)))
	}
	pkg := ""
	if err == nil && len(raw) > 0 {
		// Scan only first 4 KiB to find `package <name>` quickly.
		head := string(raw[:min(len(raw), 4096)])
		if m := goPkgDeclRe.FindStringSubmatch(head); len(m) >= 2 {
			pkg = m[1]
		}
	}
	cache[key] = pkg
	return pkg
}

func isJSTSLang(l astcore.Language) bool {
	return l == astcore.LangTypeScript || l == astcore.LangTSX || l == astcore.LangJavaScript
}

// tsFileStillReExportsSymbol reports whether a refactored TS/JS module still re-exports symName
// via `export { symName } from './sub'`, `export { x as symName } from './sub'`, or a wildcard
// `export * from './sub'` whose target module actually exports symName (never matching `export * as ns`,
// unrelated wildcard barrels, or `export type` for runtime function callers!).
func tsFileStillReExportsSymbol(head *astcore.FileFacts, symName string, allowTypeOnly bool, headFiles []*astcore.FileFacts, headGraph *graph.Graph) bool {
	if head == nil || symName == "" {
		return false
	}
	var factsByPath map[string]*astcore.FileFacts
	targetExportsSym := func(impTarget string) bool {
		if headGraph == nil || len(headFiles) == 0 {
			return false
		}
		if factsByPath == nil {
			factsByPath = make(map[string]*astcore.FileFacts, len(headFiles))
			for _, hf := range headFiles {
				if hf != nil {
					factsByPath[filepath.ToSlash(hf.Path)] = hf
				}
			}
		}
		for _, res := range headGraph.ResolveImportFiles(head.Path, head.Lang, impTarget) {
			tf := factsByPath[filepath.ToSlash(res)]
			if tf == nil {
				continue
			}
			for _, s := range tf.Symbols {
				if s.Exported && s.Name == symName {
					return true
				}
			}
			for _, ti := range tf.Imports {
				if !allowTypeOnly && ti.TypeOnly {
					continue
				}
				for _, tb := range ti.Bindings {
					if tb.IsReExport && tb.LocalName == symName {
						return true
					}
				}
			}
		}
		return false
	}
	for _, imp := range head.Imports {
		if !allowTypeOnly && imp.TypeOnly {
			continue
		}
		for _, b := range imp.Bindings {
			if !b.IsReExport {
				continue
			}
			if b.LocalName == symName && !b.IsNamespace {
				return true
			}
			if b.IsNamespace && b.ImportedName == "*" && b.LocalName == "" {
				if targetExportsSym(imp.Target) {
					return true
				}
			}
		}
	}
	return false
}

func isSameLangFamily(a, b astcore.Language) bool {
	if a == b {
		return true
	}
	return isJSTSLang(a) && isJSTSLang(b)
}

func isTypeDeclKind(kind string) bool {
	switch strings.ToLower(kind) {
	case "type", "struct", "interface", "class", "enum", "type_alias":
		return true
	}
	return false
}

// checkDeletedExportedTypes flags references in remaining files to deleted exported types
// (struct, interface, type, class, enum), using comment/string masking and strict import/graph qualification.
// Strictly AdvisoryOnly: true to guarantee 0 blocker false positives during refactors.
func checkDeletedExportedTypes(ctx context.Context, repo *gitrepo.Repo, repoRoot, headRef string, pairs []FilePair, headFiles []*astcore.FileFacts, headGraph *graph.Graph) []model.Finding {
	type deletedType struct {
		pkgDir  string
		pkgName string
		goPkg   string
		name    string
		srcFile string
		lang    astcore.Language
	}

	// Count surviving exported types per package directory so moving a type across files in the same package never FPs!
	pkgTypeCounts := make(map[string]map[string]int)
	for _, f := range headFiles {
		if f == nil || astcore.IsTestFile(f.Path) {
			continue
		}
		dir := path.Dir(filepath.ToSlash(f.Path))
		if pkgTypeCounts[dir] == nil {
			pkgTypeCounts[dir] = make(map[string]int)
		}
		for _, s := range f.Symbols {
			if s.Exported && isTypeDeclKind(s.Kind) && !strings.ContainsRune(s.Name, '.') {
				pkgTypeCounts[dir][s.Name]++
			}
		}
	}

	var deletedTypes []deletedType
	for _, p := range pairs {
		if p.Base == nil || astcore.IsTestFile(p.Path) {
			continue
		}
		dir := path.Dir(filepath.ToSlash(p.Path))
		pkgName := path.Base(dir)
		if pkgName == "." || pkgName == "/" || pkgName == "" {
			continue
		}
		headTypes := make(map[string]bool)
		if p.Head != nil {
			for _, s := range p.Head.Symbols {
				if s.Exported && isTypeDeclKind(s.Kind) {
					headTypes[s.Name] = true
				}
			}
		}
		for _, s := range p.Base.Symbols {
			if !s.Exported || !isTypeDeclKind(s.Kind) || strings.ContainsRune(s.Name, '.') || len(s.Name) < 3 {
				continue
			}
			if isJSTSLang(p.Base.Lang) && tsFileStillReExportsSymbol(p.Head, s.Name, true, headFiles, headGraph) {
				continue
			}
			if !headTypes[s.Name] && pkgTypeCounts[dir][s.Name] == 0 {
				deletedTypes = append(deletedTypes, deletedType{
					pkgDir:  dir,
					pkgName: pkgName,
					goPkg:   p.Base.Package,
					name:    s.Name,
					srcFile: filepath.ToSlash(p.Path),
					lang:    p.Base.Lang,
				})
			}
		}
	}
	if len(deletedTypes) == 0 {
		return nil
	}

	rawCache := make(map[string][]string)
	tsRawCache := make(map[string][]string)
	pkgNameCache := make(map[string]string)
	var findings []model.Finding
	seen := make(map[string]bool)

	for _, caller := range headFiles {
		if caller == nil {
			continue
		}
		callerNorm := filepath.ToSlash(caller.Path)
		callerDir := path.Dir(callerNorm)
		isTS := isJSTSLang(caller.Lang)

		for _, dt := range deletedTypes {
			if callerNorm == dt.srcFile || !isSameLangFamily(caller.Lang, dt.lang) {
				continue
			}
			switch {
			case dt.lang == astcore.LangGo:
				// Check either same Go package OR explicit import of dt.pkgDir (with qualified `pkg.Type` match).
				if callerDir == dt.pkgDir {
					srcPkg := dt.goPkg
					if srcPkg == "" {
						srcPkg = goFilePackageName(ctx, repo, repoRoot, headRef, dt.srcFile, pkgNameCache)
					}
					callerPkg := caller.Package
					if callerPkg == "" {
						callerPkg = goFilePackageName(ctx, repo, repoRoot, headRef, callerNorm, pkgNameCache)
					}
					if strings.HasSuffix(callerNorm, "_test.go") && (srcPkg == "" || callerPkg != srcPkg) {
						continue
					}
					masked := loadMaskedLinesCached(ctx, repo, repoRoot, headRef, callerNorm, rawCache)
					for i, line := range masked {
						if containsWholeWord(line, dt.name) {
							k := fmt.Sprintf("type:%s:%d:%s", callerNorm, i+1, dt.name)
							if !seen[k] {
								seen[k] = true
								findings = append(findings, model.Finding{
									RuleID:       "PARTIAL_REFACTOR_BROKEN_TYPE",
									Category:     "prod-integrity",
									Severity:     model.SevAdvisory,
									AdvisoryOnly: true,
									File:         caller.Path,
									Line:         i + 1,
									Message:      fmt.Sprintf("File references deleted type `%s` (removed from %s)", dt.name, dt.srcFile),
									FixHint:      "Update or remove stale references to this deleted type.",
								})
							}
							break
						}
					}
					continue
				}
				// Cross-package Go caller: verify import alias for dt.pkgDir and look for `alias.Type`
				qual := ""
				for _, imp := range caller.Imports {
					t := strings.Trim(strings.ReplaceAll(imp.Target, `\`, "/"), `"'`)
					if t == dt.pkgDir || strings.HasSuffix(t, "/"+dt.pkgDir) {
						qual = imp.Alias
						if qual == "" {
							qual = path.Base(t)
						}
						break
					}
				}
				if qual == "" || qual == "_" || qual == "." {
					continue
				}
				masked := loadMaskedLinesCached(ctx, repo, repoRoot, headRef, callerNorm, rawCache)
				needle := qual + "." + dt.name
				for i, line := range masked {
					if containsWholeWord(line, needle) {
						k := fmt.Sprintf("type:%s:%d:%s", callerNorm, i+1, needle)
						if !seen[k] {
							seen[k] = true
							findings = append(findings, model.Finding{
								RuleID:       "PARTIAL_REFACTOR_BROKEN_TYPE",
								Category:     "prod-integrity",
								Severity:     model.SevAdvisory,
								AdvisoryOnly: true,
								File:         caller.Path,
								Line:         i + 1,
								Message:      fmt.Sprintf("File references deleted exported type `%s` (removed from %s)", needle, dt.srcFile),
								FixHint:      "Update or remove stale references to this deleted exported type.",
							})
						}
						break
					}
				}

			case isTS:
				// Verify the EXACT specifier on the matching import statement resolves to dt.srcFile (comment-masked!).
				if lineNum, ok := findTSNamedImportLineForTarget(ctx, repo, repoRoot, headRef, caller, dt.srcFile, dt.lang, dt.name, headGraph, tsRawCache); ok {
					k := fmt.Sprintf("type:%s:%d:%s", callerNorm, lineNum, dt.name)
					if !seen[k] {
						seen[k] = true
						findings = append(findings, model.Finding{
							RuleID:       "PARTIAL_REFACTOR_BROKEN_TYPE",
							Category:     "prod-integrity",
							Severity:     model.SevAdvisory,
							AdvisoryOnly: true,
							File:         caller.Path,
							Line:         lineNum,
							Message:      fmt.Sprintf("Import references deleted exported type `%s` (removed from %s)", dt.name, dt.srcFile),
							FixHint:      "Update or remove this stale type import.",
						})
					}
				}

			case dt.lang == astcore.LangPython:
				// Check both `from pkg.mod import DeletedClass` bindings AND `import pkg.mod as m; m.DeletedClass` references!
				for _, imp := range caller.Imports {
					resolvesToTarget := false
					if headGraph != nil {
						for _, res := range headGraph.ResolveImportFiles(callerNorm, caller.Lang, imp.Target) {
							if filepath.ToSlash(res) == dt.srcFile {
								resolvesToTarget = true
								break
							}
						}
					}
					if !resolvesToTarget {
						// Fallback when target file was deleted from headGraph: match module dotted suffix or relative path
						tgtNoExt := strings.TrimSuffix(strings.TrimSuffix(dt.srcFile, ".py"), "/__init__")
						tgtDotted := strings.ReplaceAll(tgtNoExt, "/", ".")
						impClean := strings.TrimLeft(strings.TrimSpace(imp.Target), ".")
						if impClean != "" && (impClean == tgtDotted || strings.HasSuffix(tgtDotted, "."+impClean)) {
							resolvesToTarget = true
						}
					}
					if !resolvesToTarget {
						continue
					}
					foundBinding := false
					for _, b := range imp.Bindings {
						if b.ImportedName == dt.name {
							foundBinding = true
							ln := imp.Line
							if ln <= 0 {
								ln = 1
							}
							k := fmt.Sprintf("type:%s:%d:%s", callerNorm, ln, dt.name)
							if !seen[k] {
								seen[k] = true
								findings = append(findings, model.Finding{
									RuleID:       "PARTIAL_REFACTOR_BROKEN_TYPE",
									Category:     "prod-integrity",
									Severity:     model.SevAdvisory,
									AdvisoryOnly: true,
									File:         caller.Path,
									Line:         ln,
									Message:      fmt.Sprintf("Import references deleted Python class/type `%s` (removed from %s)", dt.name, dt.srcFile),
									FixHint:      "Update or remove this stale Python type import.",
								})
							}
							break
						}
					}
					if foundBinding {
						break
					}
					// Namespace/module import (`import pkg.mod` or `import pkg.mod as m`) -> look for `qual.DeletedClass`
					qual := imp.Alias
					if qual == "" && len(imp.Bindings) == 0 {
						parts := strings.Split(strings.TrimLeft(imp.Target, "."), ".")
						if len(parts) > 0 {
							qual = parts[len(parts)-1]
						}
					}
					if qual != "" {
						masked := loadMaskedLinesCached(ctx, repo, repoRoot, headRef, callerNorm, rawCache)
						needle := qual + "." + dt.name
						for i, line := range masked {
							if containsWholeWord(line, needle) {
								k := fmt.Sprintf("type:%s:%d:%s", callerNorm, i+1, needle)
								if !seen[k] {
									seen[k] = true
									findings = append(findings, model.Finding{
										RuleID:       "PARTIAL_REFACTOR_BROKEN_TYPE",
										Category:     "prod-integrity",
										Severity:     model.SevAdvisory,
										AdvisoryOnly: true,
										File:         caller.Path,
										Line:         i + 1,
										Message:      fmt.Sprintf("File references deleted Python class/type `%s` (removed from %s)", needle, dt.srcFile),
										FixHint:      "Update or remove stale references to this deleted Python type.",
									})
								}
								break
							}
						}
					}
				}
			}
		}
	}
	return findings
}

// stripJSTSExt strips ONLY known JS/TS/SFC extensions so dotted filenames like
// `auth.service.ts` normalize to `auth.service` rather than colliding with `auth.ts`!
func stripJSTSExt(p string) string {
	low := strings.ToLower(p)
	for _, ext := range []string{".tsx", ".mts", ".cts", ".jsx", ".mjs", ".cjs", ".vue", ".svelte", ".ts", ".js"} {
		if strings.HasSuffix(low, ext) {
			return p[:len(p)-len(ext)]
		}
	}
	return p
}

func isRelativeJSTSSpec(spec string) bool {
	return spec == "." || spec == ".." || strings.HasPrefix(spec, "./") || strings.HasPrefix(spec, "../")
}

// tsCallerASTImportsCalleeFromTarget checks parsed AST `caller.Imports` bindings for an exact named
// import of `symName` (bound locally as `localCallee`) whose specifier resolves to `targetFile`.
// Eliminates both Prettier multi-line import false negatives and >400-char/alias false positives!
func tsCallerASTImportsCalleeFromTarget(caller *astcore.FileFacts, targetFile, symName, localCallee string, headGraph *graph.Graph) bool {
	return tsCallerASTImportsCalleeFromTargetWithFiles(caller, targetFile, symName, localCallee, nil, headGraph)
}

func tsCallerASTImportsCalleeFromTargetWithFiles(caller *astcore.FileFacts, targetFile, symName, localCallee string, filesByPath map[string]*astcore.FileFacts, headGraph *graph.Graph) bool {
	if caller == nil || targetFile == "" || symName == "" || localCallee == "" {
		return false
	}
	callerNorm := filepath.ToSlash(caller.Path)
	callerDir := path.Dir(callerNorm)
	targetNorm := filepath.ToSlash(targetFile)
	targetNoExt := stripJSTSExt(targetNorm)
	for _, imp := range caller.Imports {
		if imp.TypeOnly {
			continue
		}
		matchedBinding := false
		for _, b := range imp.Bindings {
			if b.IsReExport || b.IsNamespace || b.IsDefault {
				continue
			}
			local := b.LocalName
			if local == "" {
				local = b.ImportedName
			}
			if b.ImportedName == symName && local == localCallee {
				matchedBinding = true
				break
			}
		}
		if !matchedBinding {
			continue
		}
		spec := strings.ReplaceAll(strings.Trim(strings.TrimSpace(imp.Target), `"'`), `\`, "/")
		if spec == "" {
			continue
		}
		if isRelativeJSTSSpec(spec) {
			res := stripJSTSExt(path.Clean(path.Join(callerDir, spec)))
			if res == targetNoExt || res+"/index" == targetNoExt {
				return true
			}
		}
		if headGraph != nil {
			for _, resolved := range headGraph.ResolveImportFiles(callerNorm, caller.Lang, spec) {
				if filepath.ToSlash(resolved) == targetNorm {
					return true
				}
				if len(filesByPath) > 0 && barrelReExportsSymbolFromTarget(resolved, targetNorm, symName, filesByPath, headGraph) {
					return true
				}
			}
		}
	}
	return false
}

// findTSNamedImportLineForTarget checks parsed AST `caller.Imports` bindings (supporting Prettier multi-line
// imports, workspace aliases, and ignoring `Other as DeletedSym` aliases!) and verifies that `imp.Target`
// resolves to targetFile (preventing FPs from unrelated imports like `date-fns`).
func findTSNamedImportLineForTarget(ctx context.Context, repo *gitrepo.Repo, repoRoot, headRef string, caller *astcore.FileFacts, targetFile string, targetLang astcore.Language, symName string, headGraph *graph.Graph, cache map[string][]string) (int, bool) {
	if caller == nil || !callerImportsTargetFile(caller, targetFile, headGraph) {
		return 0, false
	}
	callerNorm := filepath.ToSlash(caller.Path)
	callerDir := path.Dir(callerNorm)
	targetNorm := filepath.ToSlash(targetFile)
	targetNoExt := stripJSTSExt(targetNorm)

	// 1. Primary AST path: exact ImportSpec.Bindings (handles multi-line imports + aliases with 0 regex FPs!)
	hasASTBindings := false
	for _, imp := range caller.Imports {
		if len(imp.Bindings) > 0 {
			hasASTBindings = true
		}
		matched := false
		for _, b := range imp.Bindings {
			if !b.IsReExport && !b.IsNamespace && !b.IsDefault && b.ImportedName == symName {
				matched = true
				break
			}
		}
		if !matched {
			continue
		}
		spec := strings.ReplaceAll(strings.Trim(strings.TrimSpace(imp.Target), `"'`), `\`, "/")
		if spec == "" {
			continue
		}
		if isRelativeJSTSSpec(spec) {
			res := stripJSTSExt(path.Clean(path.Join(callerDir, spec)))
			if res == targetNoExt || res+"/index" == targetNoExt {
				return max(1, imp.Line), true
			}
		}
		if headGraph != nil {
			for _, resolved := range headGraph.ResolveImportFiles(callerNorm, caller.Lang, spec) {
				if filepath.ToSlash(resolved) == targetNorm {
					return max(1, imp.Line), true
				}
			}
		}
	}
	if hasASTBindings {
		return 0, false
	}

	// 2. Fallback strictly when caller.Imports has no parsed bindings (e.g. synthetic test FileFacts).
	lines, ok := cache[callerNorm]
	if !ok {
		lines = loadCommentStrippedLines(ctx, repo, repoRoot, headRef, callerNorm)
		cache[callerNorm] = lines
	}
	for i, line := range lines {
		m := tsNamedImpRe.FindStringSubmatch(line)
		if len(m) < 3 || !containsWholeWord(m[1], symName) {
			continue
		}
		spec := strings.ReplaceAll(strings.TrimSpace(m[2]), `\`, "/")
		if spec == "" {
			continue
		}
		if isRelativeJSTSSpec(spec) {
			res := stripJSTSExt(path.Clean(path.Join(callerDir, spec)))
			if res == targetNoExt || res+"/index" == targetNoExt {
				return i + 1, true
			}
			continue
		}
		// Non-relative workspace / tsconfig alias specifier: use Graph's cached resolver (zero per-line tsconfig rescans!)
		if headGraph != nil {
			for _, resolved := range headGraph.ResolveImportFiles(callerNorm, caller.Lang, spec) {
				if filepath.ToSlash(resolved) == targetNorm {
					return i + 1, true
				}
			}
		}
	}
	return 0, false
}

// loadCommentStrippedLines strips `//` and `/* ... */` comments while preserving string literals (so `from "..."` remains intact!).
func loadCommentStrippedLines(ctx context.Context, repo *gitrepo.Repo, repoRoot, headRef, relPath string) []string {
	rawLines := loadRawLinesForTSImport(ctx, repo, repoRoot, headRef, relPath)
	if len(rawLines) == 0 {
		return nil
	}
	out := make([]string, len(rawLines))
	inBlock := false
	for li, line := range rawLines {
		var b strings.Builder
		b.Grow(len(line))
		inQuote := byte(0)
		for i := 0; i < len(line); i++ {
			c := line[i]
			if inBlock {
				if c == '*' && i+1 < len(line) && line[i+1] == '/' {
					inBlock = false
					i++
				}
				continue
			}
			if inQuote != 0 {
				b.WriteByte(c)
				if c == '\\' && i+1 < len(line) {
					i++
					b.WriteByte(line[i])
					continue
				}
				if c == inQuote {
					inQuote = 0
				}
				continue
			}
			if c == '/' && i+1 < len(line) && line[i+1] == '*' {
				inBlock = true
				i++
				continue
			}
			if c == '/' && i+1 < len(line) && line[i+1] == '/' {
				break
			}
			if c == '"' || c == '\'' || c == '`' {
				inQuote = c
			}
			b.WriteByte(c)
		}
		out[li] = b.String()
	}
	return out
}

func callerImportsTargetFile(caller *astcore.FileFacts, targetFile string, headGraph *graph.Graph) bool {
	if caller == nil {
		return false
	}
	targetNorm := filepath.ToSlash(targetFile)
	if headGraph != nil {
		if cid, ok := headGraph.FileNodeID(caller.Path); ok {
			if tid, ok2 := headGraph.FileNodeID(targetNorm); ok2 {
				for _, e := range headGraph.OutEdges(cid, model.EdgeImports) {
					if e.To == tid {
						return true
					}
				}
			}
		}
	}
	// Relative fallback when headGraph doesn't have the deleted file node anymore.
	callerDir := path.Dir(filepath.ToSlash(caller.Path))
	targetNoExt := strings.TrimSuffix(targetNorm, path.Ext(targetNorm))
	for _, imp := range caller.Imports {
		t := strings.ReplaceAll(strings.Trim(imp.Target, `"'`), `\`, "/")
		if strings.HasPrefix(t, "./") || strings.HasPrefix(t, "../") {
			res := path.Clean(path.Join(callerDir, t))
			res = strings.TrimSuffix(res, path.Ext(res))
			if res == targetNoExt || res+"/index" == targetNoExt {
				return true
			}
		}
	}
	return false
}

func loadRawLinesForTSImport(ctx context.Context, repo *gitrepo.Repo, repoRoot, headRef, relPath string) []string {
	var raw []byte
	var err error
	if headRef != "" && repo != nil {
		raw, err = repo.ShowFile(ctx, headRef, relPath)
	} else if repo != nil {
		raw, err = repo.ReadWorkingFile(relPath)
	} else if repoRoot != "" {
		raw, err = os.ReadFile(filepath.Join(repoRoot, filepath.FromSlash(relPath)))
	}
	if err != nil || len(raw) == 0 {
		return nil
	}
	return strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n")
}

// checkDeletedTypeMethods tracks deleted exported `(Type, Method)` pairs (`RecvType.Method`) and emits
// an Advisory `PARTIAL_REFACTOR_BROKEN_CALLER` when an unambiguous method leaf is still called by untouched files
// importing the defining file/package!
func checkDeletedTypeMethods(pairs []FilePair, headFiles []*astcore.FileFacts, headGraph *graph.Graph) []model.Finding {
	if headGraph == nil {
		return nil
	}
	// Count surviving method leaves across the repo (handling BOTH Go `Type.Method` and TS/Python `ParentSym + "." + Name`!)
	symQualName := func(s astcore.SymbolDecl) string {
		if s.ParentSym != "" && !strings.ContainsRune(s.Name, '.') {
			return s.ParentSym + "." + s.Name
		}
		return s.Name
	}
	liveMethodLeafCount := make(map[string]int)
	for _, f := range headFiles {
		if f == nil || astcore.IsTestFile(f.Path) {
			continue
		}
		for _, s := range f.Symbols {
			if !s.Exported {
				continue
			}
			qn := symQualName(s)
			if _, leaf, ok := strings.Cut(qn, "."); ok && leaf != "" {
				liveMethodLeafCount[leaf]++
			}
		}
	}

	var findings []model.Finding
	for _, p := range pairs {
		if p.Base == nil || astcore.IsTestFile(p.Path) {
			continue
		}
		headSyms := make(map[string]bool)
		if p.Head != nil {
			for _, s := range p.Head.Symbols {
				if s.Exported {
					headSyms[symQualName(s)] = true
				}
			}
		}
		for _, bs := range p.Base.Symbols {
			qn := symQualName(bs)
			if !bs.Exported || headSyms[qn] {
				continue
			}
			recvType, leaf, isMethod := strings.Cut(qn, ".")
			if !isMethod || recvType == "" || len(leaf) < 4 || liveMethodLeafCount[leaf] > 0 {
				continue
			}
			// Check all files that import p.Path (or same Go package) for lingering `.leaf(...)` calls!
			targetNorm := filepath.ToSlash(p.Path)
			targetDir := path.Dir(targetNorm)
			for _, hf := range headFiles {
				if hf == nil || filepath.ToSlash(hf.Path) == targetNorm {
					continue
				}
				sameGoPkg := p.Base.Lang == astcore.LangGo && hf.Lang == astcore.LangGo && path.Dir(filepath.ToSlash(hf.Path)) == targetDir
				if !sameGoPkg && !callerImportsTargetFile(hf, targetNorm, headGraph) {
					continue
				}
				for _, ref := range hf.Refs {
					if ref.Kind == "call" && ref.Qualifier != "" && ref.Name == leaf {
						findings = append(findings, model.Finding{
							RuleID:       "PARTIAL_REFACTOR_BROKEN_CALLER",
							Category:     "prod-integrity",
							Severity:     model.SevAdvisory,
							AdvisoryOnly: true,
							File:         hf.Path,
							Line:         max(1, ref.Line),
							Message:      fmt.Sprintf("Caller invokes deleted method `%s` (removed from %s)", qn, p.Path),
							FixHint:      "Update this caller to match the refactored method or restore the deleted method.",
						})
						break
					}
				}
			}
		}
	}
	return findings
}

func loadMaskedLinesCached(ctx context.Context, repo *gitrepo.Repo, repoRoot, headRef, relPath string, cache map[string][]string) []string {
	key := filepath.ToSlash(relPath)
	if lines, ok := cache[key]; ok {
		return lines
	}
	var raw []byte
	var err error
	if headRef != "" && repo != nil {
		raw, err = repo.ShowFile(ctx, headRef, relPath)
	} else if repo != nil {
		raw, err = repo.ReadWorkingFile(relPath)
	} else if repoRoot != "" {
		raw, err = os.ReadFile(filepath.Join(repoRoot, filepath.FromSlash(relPath)))
	}
	if err != nil || len(raw) == 0 {
		cache[key] = nil
		return nil
	}
	lines := maskCommentsAndStringsByLine(string(raw), relPath)
	cache[key] = lines
	return lines
}

// maskCommentsAndStringsByLine strips single-line comments (`//`, `#` for py/rb/sh), `/* ... */` block comments,
// and string literal contents while preserving 1-to-1 line numbering so `// TODO remove foo` never counts as a reference.
func maskCommentsAndStringsByLine(src, relPath string) []string {
	norm := strings.ReplaceAll(src, "\r\n", "\n")
	rawLines := strings.Split(norm, "\n")
	ext := strings.ToLower(path.Ext(relPath))
	hashComment := ext == ".py" || ext == ".rb" || ext == ".sh" || ext == ".bash" || ext == ".zsh" || ext == ".yaml" || ext == ".yml" || ext == ".toml"
	dashComment := ext == ".sql" || ext == ".lua" || ext == ".hs"

	out := make([]string, len(rawLines))
	inBlockComment := false
	inBacktick := false
	for li, line := range rawLines {
		var b strings.Builder
		b.Grow(len(line))
		inQuote := byte(0)
		for i := 0; i < len(line); i++ {
			c := line[i]
			if inBlockComment {
				if c == '*' && i+1 < len(line) && line[i+1] == '/' {
					inBlockComment = false
					i++
				}
				continue
			}
			if inBacktick {
				if c == '`' {
					inBacktick = false
					b.WriteByte(' ')
				}
				continue
			}
			if inQuote != 0 {
				if c == '\\' && i+1 < len(line) {
					i++
					continue
				}
				if c == inQuote {
					inQuote = 0
					b.WriteByte(' ')
				}
				continue
			}
			if c == '/' && i+1 < len(line) && line[i+1] == '*' {
				inBlockComment = true
				i++
				b.WriteByte(' ')
				continue
			}
			if !hashComment && c == '/' && i+1 < len(line) && line[i+1] == '/' {
				break
			}
			if hashComment && c == '#' {
				break
			}
			if dashComment && c == '-' && i+1 < len(line) && line[i+1] == '-' {
				break
			}
			if c == '`' {
				inBacktick = true
				b.WriteByte(' ')
				continue
			}
			if c == '"' || (c == '\'' && !isRustLifetimeAt(line, i)) {
				inQuote = c
				b.WriteByte(' ')
				continue
			}
			b.WriteByte(c)
		}
		out[li] = b.String()
	}
	return out
}

func containsWholeWord(line, word string) bool {
	if word == "" {
		return false
	}
	isWordByte := func(b byte) bool {
		return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_'
	}
	start := 0
	for {
		idx := strings.Index(line[start:], word)
		if idx < 0 {
			return false
		}
		abs := start + idx
		leftOK := abs == 0 || !isWordByte(line[abs-1])
		rightPos := abs + len(word)
		rightOK := rightPos >= len(line) || !isWordByte(line[rightPos])
		if leftOK && rightOK {
			return true
		}
		start = abs + len(word)
	}
}

// checkDeprecatedSymbolUsage flags newly added AST references targeting `Deprecated == true` symbols
// strictly scoped to resolved imports or same-package definitions (preventing bare leaf-name FPs!).
func checkDeprecatedSymbolUsage(pairs []FilePair, headFiles []*astcore.FileFacts, headGraph *graph.Graph) []model.Finding {
	depSyms := make(map[string][]string) // symName -> defining file(s)
	for _, f := range headFiles {
		if f == nil || astcore.IsTestFile(f.Path) {
			continue
		}
		for _, s := range f.Symbols {
			if s.Exported && s.Deprecated {
				depSyms[s.Name] = append(depSyms[s.Name], f.Path)
				if _, leaf, ok := strings.Cut(s.Name, "."); ok && leaf != "" {
					depSyms[leaf] = append(depSyms[leaf], f.Path)
				}
			}
		}
	}
	if len(depSyms) == 0 {
		return nil
	}

	var findings []model.Finding
	for _, p := range pairs {
		if p.Head == nil || astcore.IsTestFile(p.Path) {
			continue
		}
		reachable := make(map[string]bool)
		if headGraph != nil {
			for _, dep := range headGraph.DirectDependencies(p.Path) {
				reachable[filepath.ToSlash(dep)] = true
			}
		}
		pDir := path.Dir(filepath.ToSlash(p.Path))
		baseRefs := make(map[string]int)
		if p.Base != nil {
			for _, r := range p.Base.Refs {
				baseRefs[r.Name]++
			}
		}
		reported := make(map[string]bool)
		for _, r := range p.Head.Refs {
			defFiles := depSyms[r.Name]
			if len(defFiles) == 0 {
				continue
			}
			matchedDef := ""
			for _, df := range defFiles {
				normDF := filepath.ToSlash(df)
				if normDF == filepath.ToSlash(p.Path) {
					continue
				}
				if reachable[normDF] || path.Dir(normDF) == pDir {
					matchedDef = normDF
					break
				}
			}
			if matchedDef == "" {
				continue
			}
			if baseRefs[r.Name] > 0 {
				baseRefs[r.Name]--
				continue
			}
			if reported[r.Name] {
				continue
			}
			reported[r.Name] = true
			findings = append(findings, model.Finding{
				RuleID:       "DEPRECATED_SYMBOL_USED",
				Category:     "code-health",
				Severity:     model.SevAdvisory,
				AdvisoryOnly: true,
				File:         p.Path,
				Line:         max(1, r.Line),
				Message:      fmt.Sprintf("Newly added reference to deprecated symbol `%s` (defined in %s)", r.Name, matchedDef),
				FixHint:      "Migrate to the replacement API documented on the deprecated symbol.",
			})
		}
	}
	return findings
}
