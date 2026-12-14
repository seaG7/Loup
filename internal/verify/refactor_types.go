package verify

import (
	"context"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/gitrepo"
	"github.com/seaG7/Loup/internal/graph"
	"github.com/seaG7/Loup/internal/model"
)

var (
	goPkgDeclRe = regexp.MustCompile(`(?m)^\s*package\s+([A-Za-z_][A-Za-z0-9_]*)\b`)
	tsNamedImpRe = regexp.MustCompile(`import\s+(?:type\s+)?\{([^}]+)\}\s+from\s+['"]([^'"]+)['"]`)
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
			}
		}
	}
	return findings
}

// findTSNamedImportLineForTarget checks comment-stripped lines of a TS/JS caller for `import [type] { ..., sym, ... } from "<spec>"`
// AND verifies that `<spec>` itself resolves to targetFile (preventing FPs from unrelated imports like `date-fns`!).
func findTSNamedImportLineForTarget(ctx context.Context, repo *gitrepo.Repo, repoRoot, headRef string, caller *astcore.FileFacts, targetFile string, targetLang astcore.Language, symName string, headGraph *graph.Graph, cache map[string][]string) (int, bool) {
	if caller == nil || !callerImportsTargetFile(caller, targetFile, headGraph) {
		return 0, false
	}
	callerNorm := filepath.ToSlash(caller.Path)
	lines, ok := cache[callerNorm]
	if !ok {
		lines = loadCommentStrippedLines(ctx, repo, repoRoot, headRef, callerNorm)
		cache[callerNorm] = lines
	}
	callerDir := path.Dir(callerNorm)
	targetNorm := filepath.ToSlash(targetFile)
	targetNoExt := strings.TrimSuffix(targetNorm, path.Ext(targetNorm))

	for i, line := range lines {
		m := tsNamedImpRe.FindStringSubmatch(line)
		if len(m) < 3 || !containsWholeWord(m[1], symName) {
			continue
		}
		spec := strings.ReplaceAll(strings.TrimSpace(m[2]), `\`, "/")
		if spec == "" {
			continue
		}
		if strings.HasPrefix(spec, "./") || strings.HasPrefix(spec, "../") {
			res := path.Clean(path.Join(callerDir, spec))
			res = strings.TrimSuffix(res, path.Ext(res))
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
	// Count surviving method leaves across the repo so we only flag UNAMBIGUOUS method leaves (0% FP on generic `.Close()`/`.Run()`!)
	liveMethodLeafCount := make(map[string]int)
	for _, f := range headFiles {
		if f == nil || astcore.IsTestFile(f.Path) {
			continue
		}
		for _, s := range f.Symbols {
			if !s.Exported {
				continue
			}
			if _, leaf, ok := strings.Cut(s.Name, "."); ok && leaf != "" {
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
					headSyms[s.Name] = true
				}
			}
		}
		for _, bs := range p.Base.Symbols {
			if !bs.Exported || headSyms[bs.Name] {
				continue
			}
			recvType, leaf, isMethod := strings.Cut(bs.Name, ".")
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
							Message:      fmt.Sprintf("Caller invokes deleted method `%s` (removed from %s)", bs.Name, p.Path),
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
