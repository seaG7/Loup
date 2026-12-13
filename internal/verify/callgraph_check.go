package verify

import (
	"fmt"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/graph"
	"github.com/seaG7/Loup/internal/layout"
	"github.com/seaG7/Loup/internal/model"
)

// CheckAlgorithmicReviewV2 runs deterministic Wave 8 structural, call-graph, and complexity gates:
// 1. CIRCULAR_DEP_INTRODUCED (HardBlocker): Tarjan SCC Base vs Head — ONLY newly introduced cycles (>=2 domains; shrinking a cycle NEVER false-blocks!).
// 2. PARTIAL_REFACTOR_BROKEN_CALLER:
//    - Blocker (ConfExact): ONLY deleted, unambiguous, package/module-qualified top-level functions still called by surviving callers.
//    - Advisory (AdvisoryOnly): arity mismatch on single-line unambiguous calls without spread/forwarding.
// 3. ORPHANED_NEW_SYMBOL (AdvisoryOnly): newly added UNEXPORTED (private) function with 0 call OR value references in same file/package.
// 4. COGNITIVE_COMPLEXITY_SPIKE / DEEP_NESTING_ADDED / GOD_FUNCTION_GROWTH (strictly AdvisoryOnly, diff-delta, non-test, all languages).
func CheckAlgorithmicReviewV2(repoRoot string, pairs []FilePair, repoFiles []*astcore.FileFacts, headGraph *graph.Graph) []model.Finding {
	if len(pairs) == 0 {
		return nil
	}

	// Build snapshot-consistent Head and Base file slices by overlaying `pairs` onto `repoFiles`!
	// This prevents working-tree contamination during `--ci`, `A..B`, or `--history` checks.
	headFiles, baseFiles := overlaySnapshotFiles(pairs, repoFiles)

	var findings []model.Finding

	// 1. CIRCULAR_DEP_INTRODUCED (Tarjan SCC Base vs Head with subset containment check!)
	findings = append(findings, checkCircularDepIntroduced(repoRoot, pairs, baseFiles, headFiles, headGraph)...)

	// 2. PARTIAL_REFACTOR_BROKEN_CALLER (strict ConfExact Blocker on deleted pkg-qualified func + AdvisoryOnly arity)
	findings = append(findings, checkPartialRefactorCallers(repoRoot, pairs, headFiles)...)

	// 3. ORPHANED_NEW_SYMBOL (strictly private/unexported new funcs only, respecting function values & callbacks!)
	findings = append(findings, checkOrphanedNewPrivateSymbols(repoRoot, pairs, headFiles)...)

	// 4. Diff-delta Cognitive Complexity, Deep Nesting & God Function Growth (strictly AdvisoryOnly, polyglot!)
	findings = append(findings, checkComplexityDelta(pairs)...)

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

func checkCircularDepIntroduced(repoRoot string, pairs []FilePair, baseFiles, headFiles []*astcore.FileFacts, _ *graph.Graph) []model.Finding {
	if len(headFiles) == 0 {
		return nil
	}
	baseGraph := graph.Build(repoRoot, baseFiles)
	headGraph := graph.Build(repoRoot, headFiles)

	baseSCCs := graphDomainSCCs(baseGraph)
	headSCCs := graphDomainSCCs(headGraph)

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
	for _, comp := range headSCCs {
		if isSubsetOfAnyBaseSCC(comp) {
			continue
		}
		blameFile := pairs[0].Path
		for _, p := range pairs {
			d := graph.InferDomain(p.Path)
			if slices.Contains(comp, d) {
				blameFile = p.Path
				break
			}
		}
		findings = append(findings, model.Finding{
			RuleID:      "CIRCULAR_DEP_INTRODUCED",
			Category:    "prod-integrity",
			Severity:    model.SevBlocker,
			HardBlocker: true,
			File:        blameFile,
			Line:        1,
			Message:     fmt.Sprintf("Introduced new circular dependency cycle across domains: %s", strings.Join(comp, " <-> ")),
			FixHint:     "Invert the dependency via a lower-layer interface/DTO package so the dependency graph remains acyclic.",
		})
	}
	return findings
}

func graphDomainSCCs(g *graph.Graph) [][]string {
	if g == nil {
		return nil
	}
	domains, edges := g.DomainEdges()
	inEdges := make([]layout.InputEdge, 0, len(edges))
	for pair, w := range edges {
		inEdges = append(inEdges, layout.InputEdge{From: pair[0], To: pair[1], Weight: w})
	}
	return layout.TarjanSCC(domains, inEdges)
}

func checkPartialRefactorCallers(repoRoot string, pairs []FilePair, headFiles []*astcore.FileFacts) []model.Finding {
	if len(headFiles) == 0 {
		return nil
	}
	goModPath := readGoModulePath(repoRoot)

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
		name    string
		srcFile string
		lang    astcore.Language
	}
	type arityChangedFunc struct {
		pkgDir  string
		pkgName string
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

		for name, bSym := range baseTopFuncs {
			hSym, existsInFile := headTopFuncs[name]
			if !existsInFile {
				if pkgFuncCounts[dir][name] == 0 {
					deletedFuncs = append(deletedFuncs, deletedFunc{
						pkgDir:  dir,
						pkgName: pkgName,
						name:    name,
						srcFile: p.Path,
						lang:    p.Base.Lang,
					})
				}
				continue
			}
			if bSym.HasArity && hSym.HasArity && pkgFuncCounts[dir][name] == 1 &&
				(bSym.MinArgs != hSym.MinArgs || bSym.MaxArgs != hSym.MaxArgs) {
				arityFuncs = append(arityFuncs, arityChangedFunc{pkgDir: dir, pkgName: pkgName, sym: hSym, lang: p.Base.Lang})
			}
		}
	}

	if len(deletedFuncs) == 0 && len(arityFuncs) == 0 {
		return nil
	}

	importMatchesPkg := func(lang astcore.Language, impTarget, pkgDir string) bool {
		t := strings.TrimPrefix(strings.ReplaceAll(impTarget, `\`, "/"), "./")
		if lang == astcore.LangGo && goModPath != "" {
			return t == goModPath+"/"+pkgDir
		}
		// Require exact path match or full module-prefixed match (avoiding stdlib `net/http` colliding with `http`)
		if strings.Contains(pkgDir, "/") {
			return t == pkgDir || strings.HasSuffix(t, "/"+pkgDir)
		}
		return t == pkgDir
	}

	var findings []model.Finding
	seen := make(map[string]bool)

	for _, caller := range headFiles {
		if caller == nil {
			continue
		}
		importedPkgNames := make(map[string]string)
		for _, imp := range caller.Imports {
			t := strings.ReplaceAll(strings.Trim(imp.Target, `"'`), `\`, "/")
			qual := imp.Alias
			if qual == "" {
				qual = path.Base(t)
			}
			if qual != "" && qual != "_" && qual != "." {
				importedPkgNames[qual] = t
			}
		}
		if len(importedPkgNames) == 0 {
			continue
		}

		for _, sym := range caller.Symbols {
			for _, cs := range sym.CallSites {
				if cs.Qualifier == "" {
					continue // ConfExact ONLY checks explicit package/module-qualified calls!
				}
				impTarget, ok := importedPkgNames[cs.Qualifier]
				if !ok {
					continue // Variable method call `x.Method()` -> NEVER block at ConfExact!
				}

				for _, df := range deletedFuncs {
					if cs.Callee == df.name && importMatchesPkg(df.lang, impTarget, df.pkgDir) {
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
					if cs.Callee != af.sym.Name || !importMatchesPkg(af.lang, impTarget, af.pkgDir) {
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
	}
	return findings
}

func readGoModulePath(repoRoot string) string {
	if repoRoot == "" {
		return ""
	}
	raw, err := os.ReadFile(filepath.Join(repoRoot, "go.mod"))
	if err != nil {
		return ""
	}
	for line := range strings.SplitSeq(string(raw), "\n") {
		t := strings.TrimSpace(line)
		if rest, ok := strings.CutPrefix(t, "module "); ok {
			return strings.TrimSpace(rest)
		}
	}
	return ""
}

// checkOrphanedNewPrivateSymbols flags ONLY newly added unexported (private) functions with 0 call OR
// function-value/callback references across the same file (outside its own body) and same-package files!
func checkOrphanedNewPrivateSymbols(repoRoot string, pairs []FilePair, headFiles []*astcore.FileFacts) []model.Finding {
	filesByDir := make(map[string][]*astcore.FileFacts)
	for _, f := range headFiles {
		if f != nil {
			dir := path.Dir(filepath.ToSlash(f.Path))
			filesByDir[dir] = append(filesByDir[dir], f)
		}
	}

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

		// Collect direct call references from OTHER functions (excluding self-recursion inside the candidate!)
		for _, s := range p.Head.Symbols {
			if s.Exported || !astcore.IsFuncKind(s.Kind) || baseNames[s.Name] || strings.ContainsRune(s.Name, '.') {
				continue
			}
			if s.Name == "main" || s.Name == "init" || strings.HasPrefix(s.Name, "Test") || strings.HasPrefix(s.Name, "_") || s.LineCount < 5 {
				continue
			}
			if isPrivateSymbolReferenced(repoRoot, p.Path, s, pkgFiles) {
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

func isPrivateSymbolReferenced(repoRoot, symFile string, cand astcore.SymbolDecl, pkgFiles []*astcore.FileFacts) bool {
	// 1. Check AST Calls & CallSites in every OTHER symbol across same-package files
	for _, pf := range pkgFiles {
		for _, other := range pf.Symbols {
			if pf.Path == symFile && other.Name == cand.Name && other.StartLine == cand.StartLine {
				continue // Ignore self-recursion!
			}
			for _, c := range other.Calls {
				if c == cand.Name || strings.HasSuffix(c, "."+cand.Name) {
					return true
				}
			}
			for _, cs := range other.CallSites {
				if cs.Callee == cand.Name {
					return true
				}
			}
		}
	}
	// 2. Check function-value / callback references (`http.HandleFunc("/", myHandler)`, `slices.SortFunc(xs, cmpFn)`)
	//    outside the candidate function's own line span [StartLine..EndLine] in same-package files on disk!
	if repoRoot != "" {
		for _, pf := range pkgFiles {
			raw, err := os.ReadFile(filepath.Join(repoRoot, filepath.FromSlash(pf.Path)))
			if err != nil || len(raw) == 0 {
				continue
			}
			lines := strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n")
			for i, line := range lines {
				ln := i + 1
				if pf.Path == symFile && ln >= cand.StartLine && ln <= cand.EndLine {
					continue
				}
				if containsWholeWord(line, cand.Name) {
					return true
				}
			}
		}
	}
	return false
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

func checkComplexityDelta(pairs []FilePair) []model.Finding {
	var findings []model.Finding
	for _, p := range pairs {
		if p.Head == nil || astcore.IsTestFile(p.Path) || astcore.IsTestHelperFile(p.Path) {
			continue
		}
		baseSyms := make(map[string]astcore.SymbolDecl)
		if p.Base != nil {
			for _, s := range p.Base.Symbols {
				baseSyms[s.Kind+":"+s.Name] = s
			}
		}

		for _, s := range p.Head.Symbols {
			if !astcore.IsFuncOrMethodKind(s.Kind) {
				continue
			}
			prev, existed := baseSyms[s.Kind+":"+s.Name]

			if s.CognitiveComplexity >= 20 && (!existed || s.CognitiveComplexity >= prev.CognitiveComplexity+5) {
				findings = append(findings, model.Finding{
					RuleID:       "COGNITIVE_COMPLEXITY_SPIKE",
					Category:     "code-health",
					Severity:     model.SevAdvisory,
					AdvisoryOnly: true,
					File:         p.Path,
					Line:         s.StartLine,
					Message:      fmt.Sprintf("Function `%s` has high cognitive complexity (%d, was %d)", s.Name, s.CognitiveComplexity, prev.CognitiveComplexity),
					FixHint:      "Extract cohesive sub-helpers or flatten early returns to reduce branching depth.",
				})
			}
			if s.MaxNesting >= 5 && (!existed || s.MaxNesting > prev.MaxNesting) {
				findings = append(findings, model.Finding{
					RuleID:       "DEEP_NESTING_ADDED",
					Category:     "code-health",
					Severity:     model.SevAdvisory,
					AdvisoryOnly: true,
					File:         p.Path,
					Line:         s.StartLine,
					Message:      fmt.Sprintf("Function `%s` reaches nesting depth %d (was %d)", s.Name, s.MaxNesting, prev.MaxNesting),
					FixHint:      "Use guard clauses / early returns instead of deeply nested conditionals.",
				})
			}
			if s.LineCount > 100 && (!existed || s.LineCount >= prev.LineCount+30) {
				findings = append(findings, model.Finding{
					RuleID:       "GOD_FUNCTION_GROWTH",
					Category:     "code-health",
					Severity:     model.SevAdvisory,
					AdvisoryOnly: true,
					File:         p.Path,
					Line:         s.StartLine,
					Message:      fmt.Sprintf("Function `%s` grew to %d LOC (was %d LOC)", s.Name, s.LineCount, prev.LineCount),
					FixHint:      "Split into smaller single-responsibility functions.",
				})
			}
		}
	}
	return findings
}
