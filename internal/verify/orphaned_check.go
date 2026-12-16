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

// checkOrphanedNewPrivateSymbols flags ONLY newly added unexported (private) functions with 0 call OR
// function-value/callback references across the same file (outside its own body) and same-package files!
// Comments and string literals are masked so `// TODO remove helper` never hides dead code.
func checkOrphanedNewPrivateSymbols(ctx context.Context, repo *gitrepo.Repo, repoRoot, headRef string, pairs []FilePair, headFiles []*astcore.FileFacts) []model.Finding {
	filesByDir := groupFilesByDir(headFiles)
	rawCache := make(map[string][]string)

	var findings []model.Finding
	for _, p := range pairs {
		if p.Head == nil || astcore.IsTestFile(p.Path) || astcore.IsTestHelperFile(p.Path) {
			continue
		}
		baseNames := make(map[string]bool)
		if p.Base != nil {
			for _, s := range p.Base.Symbols {
				baseNames[s.Name] = true
			}
		}
		dir := path.Dir(filepath.ToSlash(p.Path))
		pkgFiles := filesByDir[dir]

		for _, s := range p.Head.Symbols {
			if s.Exported || !astcore.IsFuncKind(s.Kind) || baseNames[s.Name] || strings.ContainsRune(s.Name, '.') {
				continue
			}
			if s.Name == "main" || s.Name == "init" || strings.HasPrefix(s.Name, "Test") || strings.HasPrefix(s.Name, "_") || s.LineCount < 5 {
				continue
			}
			if isSymbolReferencedInFiles(ctx, repo, repoRoot, headRef, p.Path, s, pkgFiles, rawCache) {
				continue
			}
			findings = append(findings, model.Finding{
				RuleID:       "ORPHANED_NEW_SYMBOL",
				Category:     "code-health",
				Severity:     model.SevAdvisory,
				AdvisoryOnly: true,
				File:         p.Path,
				Line:         s.StartLine,
				Message:      fmt.Sprintf("Newly added private helper `%s` (%d LOC) has 0 references in package", s.Name, s.LineCount),
				FixHint:      "Wire this helper into a caller or remove unused dead code.",
			})
		}
	}
	return findings
}

// checkOrphanedInternalExports flags newly added exported package-level Go functions strictly inside
// `internal/**` packages with 0 references across same-package files AND direct graph dependents.
// Strictly AdvisoryOnly: true; excludes structs/interfaces/methods/tests/non-internal packages.
func checkOrphanedInternalExports(ctx context.Context, repo *gitrepo.Repo, repoRoot, headRef string, pairs []FilePair, headFiles []*astcore.FileFacts, headGraph *graph.Graph) []model.Finding {
	if headGraph == nil {
		return nil
	}
	filesByDir := groupFilesByDir(headFiles)
	factsByPath := make(map[string]*astcore.FileFacts, len(headFiles))
	for _, f := range headFiles {
		if f != nil {
			factsByPath[filepath.ToSlash(f.Path)] = f
		}
	}
	rawCache := make(map[string][]string)

	var findings []model.Finding
	for _, p := range pairs {
		normPath := strings.ReplaceAll(filepath.ToSlash(p.Path), `\`, "/")
		if p.Head == nil {
			continue
		}
		lowExt := strings.ToLower(path.Ext(normPath))
		if lowExt != ".go" && lowExt != ".py" && lowExt != ".rs" && lowExt != ".java" && lowExt != ".ts" && lowExt != ".tsx" {
			continue
		}
		if astcore.IsTestFile(normPath) || astcore.IsTestHelperFile(normPath) {
			continue
		}
		if !strings.HasPrefix(normPath, "internal/") && !strings.Contains(normPath, "/internal/") && !strings.Contains(normPath, "/_internal/") {
			continue
		}

		baseNames := make(map[string]bool)
		if p.Base != nil {
			for _, s := range p.Base.Symbols {
				baseNames[s.Name] = true
			}
		}

		dir := path.Dir(normPath)
		pkgFiles := filesByDir[dir]
		// Collect same-package files PLUS all direct graph dependents of any file in this Go package.
		scopeSet := make(map[string]*astcore.FileFacts, len(pkgFiles)+8)
		for _, pf := range pkgFiles {
			scopeSet[filepath.ToSlash(pf.Path)] = pf
			for _, dep := range headGraph.DirectDependents(pf.Path) {
				depNorm := filepath.ToSlash(dep)
				if df, ok := factsByPath[depNorm]; ok {
					scopeSet[depNorm] = df
				} else {
					scopeSet[depNorm] = &astcore.FileFacts{Path: depNorm}
				}
			}
		}
		scopeFiles := make([]*astcore.FileFacts, 0, len(scopeSet))
		for _, sf := range scopeSet {
			scopeFiles = append(scopeFiles, sf)
		}

		for _, s := range p.Head.Symbols {
			// Package-level exported functions ONLY (no methods, structs, DTOs, interfaces).
			if !s.Exported || s.Kind != "func" || baseNames[s.Name] || strings.ContainsRune(s.Name, '.') {
				continue
			}
			if s.Name == "main" || s.Name == "init" || strings.HasPrefix(s.Name, "Test") || strings.HasPrefix(s.Name, "Benchmark") || strings.HasPrefix(s.Name, "Example") || s.LineCount < 5 {
				continue
			}
			if isSymbolReferencedInFiles(ctx, repo, repoRoot, headRef, normPath, s, scopeFiles, rawCache) {
				continue
			}
			findings = append(findings, model.Finding{
				RuleID:       "ORPHANED_EXPORT_INTERNAL",
				Category:     "code-health",
				Severity:     model.SevAdvisory,
				AdvisoryOnly: true,
				File:         p.Path,
				Line:         s.StartLine,
				Message:      fmt.Sprintf("Newly added exported internal function `%s` (%d LOC) has 0 references across package and direct dependents", s.Name, s.LineCount),
				FixHint:      "Wire this internal function into a caller, unexport it if internal-only, or remove dead code.",
			})
		}
	}
	return findings
}

func groupFilesByDir(files []*astcore.FileFacts) map[string][]*astcore.FileFacts {
	filesByDir := make(map[string][]*astcore.FileFacts)
	for _, f := range files {
		if f != nil {
			dir := path.Dir(filepath.ToSlash(f.Path))
			filesByDir[dir] = append(filesByDir[dir], f)
		}
	}
	return filesByDir
}

func isSymbolReferencedInFiles(ctx context.Context, repo *gitrepo.Repo, repoRoot, headRef, symFile string, cand astcore.SymbolDecl, scopeFiles []*astcore.FileFacts, rawCache map[string][]string) bool {
	// 1. Check AST Calls & CallSites in every OTHER symbol across scope files.
	for _, pf := range scopeFiles {
		for _, other := range pf.Symbols {
			if filepath.ToSlash(pf.Path) == filepath.ToSlash(symFile) && other.Name == cand.Name && other.StartLine == cand.StartLine {
				continue // Ignore self-recursion!
			}
			for _, c := range other.Calls {
				if c == cand.Name || strings.HasSuffix(c, "."+cand.Name) {
					return true
				}
			}
			for _, cs := range other.CallSites {
				if cs.Callee == cand.Name || strings.HasSuffix(cs.Callee, "."+cand.Name) {
					return true
				}
			}
		}
	}
	// 2. Check function-value / callback references (`http.HandleFunc("/", myHandler)`, `slices.SortFunc(xs, cmpFn)`)
	//    strictly from HeadRef snapshot when headRef != "", with comments & string literals masked!
	//    Batch-fetch uncached HeadRef blobs in ONE git cat-file --batch call (avoids N+1 git show forks!).
	if headRef != "" && repo != nil {
		var missingSpecs, missingKeys []string
		for _, pf := range scopeFiles {
			k := filepath.ToSlash(pf.Path)
			if _, ok := rawCache[k]; !ok {
				missingSpecs = append(missingSpecs, headRef+":"+k)
				missingKeys = append(missingKeys, k)
			}
		}
		if len(missingSpecs) > 1 {
			if blobs, bErr := repo.BatchShowFiles(ctx, missingSpecs); bErr == nil {
				for i, spec := range missingSpecs {
					k := missingKeys[i]
					if raw := blobs[spec]; len(raw) > 0 {
						rawCache[k] = maskCommentsAndStringsByLine(string(raw), k)
					} else {
						rawCache[k] = nil
					}
				}
			}
		}
	}
	for _, pf := range scopeFiles {
		lines := loadMaskedLinesCached(ctx, repo, repoRoot, headRef, pf.Path, rawCache)
		for i, maskedLine := range lines {
			ln := i + 1
			if filepath.ToSlash(pf.Path) == filepath.ToSlash(symFile) && ln >= cand.StartLine && ln <= cand.EndLine {
				continue
			}
			if containsWholeWord(maskedLine, cand.Name) {
				return true
			}
		}
	}
	return false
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

// checkOrphanedNewFiles flags newly added production source files with 0 incoming graph references
// and 0 same-package Go sibling symbol references (strictly AdvisoryOnly: true, with comprehensive
// framework router, entrypoint, migration, script, config, `.d.ts`, `init()`, route, and table exemptions!).
func checkOrphanedNewFiles(pairs []FilePair, headFiles []*astcore.FileFacts, headGraph *graph.Graph) []model.Finding {
	if headGraph == nil {
		return nil
	}
	filesByDir := groupFilesByDir(headFiles)
	var findings []model.Finding

	for _, p := range pairs {
		if p.Base != nil || p.Head == nil {
			continue // newly added files ONLY
		}
		norm := strings.ReplaceAll(filepath.ToSlash(p.Path), `\`, "/")
		if isOrphanedFileExempt(norm, p.Head) {
			continue
		}
		// Check graph incoming dependents (EdgeImports or symbol callers)
		if len(headGraph.DirectDependents(norm)) > 0 {
			continue
		}
		if len(headGraph.SymbolBlastRadius([]string{norm}, 1)) > 0 {
			continue
		}
		// Same-directory sibling check: languages where files in the same directory/package share a namespace without explicit imports (Go, C#, Java, Kotlin).
		if p.Head.Lang == astcore.LangGo || p.Head.Lang == "c_sharp" || p.Head.Lang == "java" || p.Head.Lang == "kotlin" {
			dir := path.Dir(norm)
			if len(filesByDir[dir]) > 1 {
				symNames := make(map[string]bool, len(p.Head.Symbols))
				for _, s := range p.Head.Symbols {
					symNames[s.Name] = true
					if _, leaf, ok := strings.Cut(s.Name, "."); ok {
						symNames[leaf] = true
					}
				}
				usedBySib := false
				for _, sib := range filesByDir[dir] {
					if sib == nil || filepath.ToSlash(sib.Path) == norm {
						continue
					}
					for _, ref := range sib.Refs {
						if symNames[ref.Name] {
							usedBySib = true
							break
						}
					}
					if usedBySib {
						break
					}
				}
				if usedBySib {
					continue
				}
			}
		}
		findings = append(findings, model.Finding{
			RuleID:       "ORPHANED_NEW_FILE",
			Category:     "code-health",
			Severity:     model.SevAdvisory,
			AdvisoryOnly: true,
			File:         p.Path,
			Line:         1,
			Message:      fmt.Sprintf("Newly added source file `%s` has 0 incoming imports or symbol references", norm),
			FixHint:      "Wire this file into an entrypoint/caller or remove unused dead code.",
		})
	}
	return findings
}

func isOrphanedFileExempt(norm string, ff *astcore.FileFacts) bool {
	if ff == nil || astcore.IsTestFile(norm) || astcore.IsTestHelperFile(norm) || isDocOrConfigPath(norm) {
		return true
	}
	if len(ff.Routes) > 0 || len(ff.Tables) > 0 {
		return true
	}
	for _, s := range ff.Symbols {
		if s.Name == "main" || s.Name == "init" {
			return true
		}
	}
	low := strings.ToLower(norm)
	base := path.Base(low)
	if strings.HasSuffix(low, ".d.ts") || strings.HasSuffix(low, ".gd") ||
		strings.Contains(base, ".config.") || base == "main.go" || base == "index.ts" || base == "index.js" || base == "mod.rs" || base == "lib.rs" || base == "__init__.py" || base == "manage.py" || base == "wsgi.py" || base == "asgi.py" {
		return true
	}
	// Game engine scripts wired via scene/prefab/actor serialization (Unity, Unreal, Godot).
	if strings.HasPrefix(low, "assets/") || strings.HasPrefix(low, "source/") {
		return true
	}
	for _, s := range ff.Symbols {
		sig := s.Signature
		if strings.Contains(sig, "MonoBehaviour") || strings.Contains(sig, "ScriptableObject") ||
			strings.Contains(sig, "EditorWindow") || strings.Contains(sig, "NetworkBehaviour") {
			return true
		}
	}
	// Framework file-based routers (Next.js App Router, Remix, SvelteKit, Nuxt) + public entrypoints
	for _, seg := range []string{"cmd/", "pkg/", "migrations/", "scripts/", "bin/", "pages/", "routes/", "eval/"} {
		if strings.HasPrefix(low, seg) || strings.Contains(low, "/"+seg) {
			return true
		}
	}
	if strings.HasPrefix(low, "app/") || strings.Contains(low, "/app/") {
		stem := strings.TrimSuffix(base, path.Ext(base))
		switch stem {
		case "page", "layout", "route", "loading", "error", "not-found", "template", "default", "middleware", "proxy":
			return true
		}
	}
	return false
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
		// Build reachable defining-file set: direct imports (from graph) + same package directory.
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

// checkCodeHealthRegression emits advisory CODE_HEALTH_REGRESSION when a modified production file
// regresses >= 0.5 points in Code Health compared to BaseRef (highlighting hotspot amplification!).
func checkCodeHealthRegression(pairs []FilePair, hotspotByFile map[string]float64) []model.Finding {
	var out []model.Finding
	for _, p := range pairs {
		if p.Base == nil || p.Head == nil || astcore.IsTestFile(p.Path) {
			continue
		}
		bh := astcore.ComputeFileHealth(p.Base)
		hh := astcore.ComputeFileHealth(p.Head)
		drop := bh.Score - hh.Score
		if drop < 0.5 {
			continue
		}
		hotNote := ""
		if hs := hotspotByFile[p.Path]; hs >= 5.0 {
			hotNote = fmt.Sprintf(" [ACTIVE HOTSPOT score=%.1f]", hs)
		}
		out = append(out, model.Finding{
			RuleID:       "CODE_HEALTH_REGRESSION",
			Category:     "code-health",
			Severity:     model.SevAdvisory,
			AdvisoryOnly: true,
			File:         p.Path,
			Line:         1,
			Message:      fmt.Sprintf("Code Health regressed %.1f -> %.1f (-%.1f)%s (%s)", bh.Score, hh.Score, drop, hotNote, strings.Join(hh.Findings, ", ")),
			FixHint:      "Extract helper functions or reduce nesting/branch depth before merging to prevent maintenance hotspot growth.",
		})
	}
	return out
}
