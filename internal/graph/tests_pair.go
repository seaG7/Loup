package graph

import (
	"cmp"
	"math"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/seaG7/Loup/internal/astcore"
)

// FindPairedTests discovers test files covering targetPaths across Go, TS/JS, Python, Rust, Java, C#, etc.
// Lives in Layer 3 (internal/graph) so Layer 5 (docs, verify), Layer 6 (hooks), and Layer 8 (cmd/loup)
// can all share it without violating Layer 5 sibling isolation!
func FindPairedTests(g *Graph, files []*astcore.FileFacts, workingFiles []string, targetPaths []string) []string {
	return FindPairedTestsTiered(g, files, workingFiles, targetPaths, nil)
}

// FindPairedTestsTiered ranks test files in two tiers so directly edited files (Tier 1) ALWAYS dominate
// transitive blast-radius files (Tier 2), high-fan-in hubs are attenuated (`10 / log2(2 + prodFanIn)`),
// test helper files are excluded directly, and Tier-2 never pools symbols or triggers conftest/sameDir noise.
func FindPairedTestsTiered(g *Graph, files []*astcore.FileFacts, workingFiles []string, directTargets, transitiveTargets []string) []string {
	tier1Score := make(map[string]int)
	tier2Score := make(map[string]int)
	allTestFiles := make(map[string]struct{})
	testFacts := make(map[string]*astcore.FileFacts)
	conftestFiles := make(map[string]*astcore.FileFacts)

	directSet := make(map[string]bool, len(directTargets))
	normDirect := make([]string, 0, len(directTargets))
	for _, tp := range directTargets {
		n := strings.ReplaceAll(filepath.ToSlash(tp), `\`, "/")
		if n == "" || directSet[n] {
			continue
		}
		directSet[n] = true
		normDirect = append(normDirect, n)
	}

	prodFanIn := func(tp string) int {
		if g == nil {
			return 0
		}
		n := 0
		for _, dep := range g.DirectDependents(tp) {
			if !astcore.IsTestFile(dep) {
				n++
			}
		}
		return n
	}

	transSet := make(map[string]bool, len(transitiveTargets))
	normTrans := make([]string, 0, len(transitiveTargets))
	for _, tp := range transitiveTargets {
		n := strings.ReplaceAll(filepath.ToSlash(tp), `\`, "/")
		if n == "" || directSet[n] || transSet[n] || astcore.IsTestFile(n) {
			continue
		}
		// Skip high-fan-in hub files in Tier 2 so touching a core type never drags unrelated transitive tests!
		if prodFanIn(n) >= 15 {
			continue
		}
		transSet[n] = true
		normTrans = append(normTrans, n)
	}

	directSyms := make(map[string]bool)
	transSyms := make(map[string]bool)
	addFileSyms := func(f *astcore.FileFacts, dst map[string]bool) {
		for _, s := range f.Symbols {
			if len(s.Name) >= 3 && !isGenericTestPairSymbol(s.Name) {
				dst[s.Name] = true
				if dot := strings.LastIndexByte(s.Name, '.'); dot >= 0 && dot+1 < len(s.Name) {
					leaf := s.Name[dot+1:]
					if len(leaf) >= 3 && !isGenericTestPairSymbol(leaf) {
						dst[leaf] = true
					}
				}
			}
		}
	}

	for _, f := range files {
		if f == nil {
			continue
		}
		if strings.ToLower(path.Base(f.Path)) == "conftest.py" {
			conftestFiles[f.Path] = f
		}
		if astcore.IsTestFile(f.Path) {
			if !astcore.IsTestHelperFile(f.Path) && isRunnableTestCodeFile(f.Path) {
				allTestFiles[f.Path] = struct{}{}
				testFacts[f.Path] = f
			}
		} else if directSet[f.Path] {
			addFileSyms(f, directSyms)
		} else if transSet[f.Path] {
			addFileSyms(f, transSyms)
		}
	}
	for _, wf := range workingFiles {
		w := strings.ReplaceAll(filepath.ToSlash(wf), `\`, "/")
		if astcore.IsTestFile(w) && !astcore.IsTestHelperFile(w) && isRunnableTestCodeFile(w) {
			allTestFiles[w] = struct{}{}
		}
	}

	type scopedStem struct {
		fam  string
		dom  string
		stem string
	}
	fileDom := func(p string) string {
		if g != nil {
			return g.FileDomain(p)
		}
		return InferDomain(p)
	}

	directDirs := make(map[string]bool)
	directScopedStems := make(map[scopedStem]bool)
	directFamStems := make(map[[2]string]bool)
	conftestDirectHit := make(map[string]bool)
	modifiedTestCount := 0

	for _, tp := range normDirect {
		if _, isCF := conftestFiles[tp]; isCF {
			conftestDirectHit[tp] = true
			continue
		}
		if astcore.IsTestFile(tp) {
			if _, exists := allTestFiles[tp]; exists {
				tier1Score[tp] += 100
				modifiedTestCount++
			}
			continue
		}
		dir := path.Dir(tp)
		directDirs[dir] = true
		base := path.Base(tp)
		stem := strings.ToLower(strings.TrimSuffix(base, path.Ext(base)))
		if stem != "" && !isGenericTestPairStem(stem) {
			fam := testPathLangFamily(tp)
			directScopedStems[scopedStem{fam: fam, dom: fileDom(tp), stem: stem}] = true
			directFamStems[[2]string{fam, stem}] = true
		}
		// 1. Direct test importers in CSR graph with hub attenuation: `10 / log2(2 + prodFanIn)`.
		if g != nil {
			fanIn := prodFanIn(tp)
			impScore := max(1, int(math.Round(10.0/math.Log2(2.0+float64(fanIn)))))
			deps := g.SymbolTestDependents(tp)
			if !isNamespaceDirImportFile(tp) {
				deps = append(deps, g.DirectDependents(tp)...)
			}
			seenDep := make(map[string]bool, len(deps))
			for _, dep := range deps {
				if seenDep[dep] {
					continue
				}
				seenDep[dep] = true
				if _, isCF := conftestFiles[dep]; isCF {
					conftestDirectHit[dep] = true
					continue
				}
				if _, ok := allTestFiles[dep]; ok {
					tier1Score[dep] += impScore
				}
			}
		}
	}

	// Build Tier-2 stem & direct-dependent indices separately (never pooled into Tier-1!).
	transScopedStems := make(map[scopedStem]bool)
	transFamStems := make(map[[2]string]bool)
	transTestDeps := make(map[string]bool)
	for _, tp := range normTrans {
		base := path.Base(tp)
		stem := strings.ToLower(strings.TrimSuffix(base, path.Ext(base)))
		if stem != "" && !isGenericTestPairStem(stem) {
			fam := testPathLangFamily(tp)
			transScopedStems[scopedStem{fam: fam, dom: fileDom(tp), stem: stem}] = true
			transFamStems[[2]string{fam, stem}] = true
		}
		if g != nil {
			deps := g.SymbolTestDependents(tp)
			if !isNamespaceDirImportFile(tp) {
				deps = append(deps, g.DirectDependents(tp)...)
			}
			for _, dep := range deps {
				if _, ok := allTestFiles[dep]; ok {
					transTestDeps[dep] = true
				}
			}
		}
	}

	countSymHits := func(ff *astcore.FileFacts, syms map[string]bool) int {
		if ff == nil || len(syms) == 0 {
			return 0
		}
		hits := 0
		for _, r := range ff.Refs {
			if syms[r.Name] {
				hits++
			}
		}
		for _, tc := range ff.Tests {
			for _, c := range tc.Calls {
				leaf := c
				if dot := strings.LastIndexByte(c, '.'); dot >= 0 && dot+1 < len(c) {
					leaf = c[dot+1:]
				}
				if syms[c] || syms[leaf] {
					hits++
				}
			}
		}
		return hits
	}

	// 2. Tier-1 stem match (+18/+14) and direct symbol-ref (+20..+40), plus Tier-2 (+3 sym / +2 stem).
	dirTestCount := make(map[string]int, len(allTestFiles))
	for tf := range allTestFiles {
		dirTestCount[path.Dir(tf)]++
	}
	dirHasStrongMatch := make(map[string]bool)
	for tf := range allTestFiles {
		tDir := path.Dir(tf)
		tBase := strings.ToLower(path.Base(tf))
		tStem := normalizeTestStem(tBase)
		tFam := testPathLangFamily(tf)
		isMirrorTree := strings.HasPrefix(tDir, "tests") || strings.HasPrefix(tDir, "test") ||
			strings.Contains(tDir, "/tests") || strings.Contains(tDir, "/__tests__")

		strong := tier1Score[tf] > 0
		if tStem != "" && !isGenericTestPairStem(tStem) {
			if directScopedStems[scopedStem{fam: tFam, dom: fileDom(tf), stem: tStem}] {
				tier1Score[tf] += 18
				strong = true
			} else if directFamStems[[2]string{tFam, tStem}] && isMirrorTree {
				tier1Score[tf] += 14
				strong = true
			}
		}
		if len(directSyms) > 0 {
			if symHits := countSymHits(testFacts[tf], directSyms); symHits > 0 && (strong || directDirs[tDir]) {
				tier1Score[tf] += min(40, 10+symHits*10)
				strong = true
			}
		}
		if strong {
			dirHasStrongMatch[tDir] = true
			continue
		}

		// Tier 2: strictly symbol-ref (+3) or exact stem match (+2) — NEVER conftest or sameDir!
		if len(normTrans) > 0 {
			if tStem != "" && !isGenericTestPairStem(tStem) {
				if transScopedStems[scopedStem{fam: tFam, dom: fileDom(tf), stem: tStem}] ||
					(transFamStems[[2]string{tFam, tStem}] && isMirrorTree) {
					tier2Score[tf] += 2
				}
			}
			if len(transSyms) > 0 && (transTestDeps[tf] || tier2Score[tf] > 0) {
				if countSymHits(testFacts[tf], transSyms) > 0 {
					tier2Score[tf] += 3
				}
			}
		}
	}

	// 2b. Pytest `conftest.py` fixture transitivity strictly on Tier-1 direct imports (cap +4, max 10 tests per conftest!).
	if len(conftestDirectHit) > 0 {
		sortedCFs := make([]string, 0, len(conftestDirectHit))
		for cf := range conftestDirectHit {
			sortedCFs = append(sortedCFs, cf)
		}
		slices.Sort(sortedCFs)
		sortedTests := make([]string, 0, len(allTestFiles))
		for tf := range allTestFiles {
			if strings.HasSuffix(strings.ToLower(tf), ".py") {
				sortedTests = append(sortedTests, tf)
			}
		}
		slices.Sort(sortedTests)

		for _, cf := range sortedCFs {
			cfDir := path.Dir(cf)
			cfFacts := conftestFiles[cf]
			isDirectlyModifiedCF := directSet[cf]
			hasAutouse := false
			var fixtures []string
			if cfFacts != nil {
				for _, s := range cfFacts.Symbols {
					if (s.Kind == "func" || s.Kind == "function") && s.ParentSym == "" {
						// Check autouse=True BEFORE skipping `_`-prefixed helpers because pytest autouse
						// fixtures are routinely named `_reset_db` / `_clean_env`!
						if strings.Contains(strings.ReplaceAll(s.Signature, " ", ""), "autouse=True") {
							hasAutouse = true
						}
						if strings.HasPrefix(s.Name, "_") {
							continue
						}
						// When `conftest.py` itself is directly modified, allow ALL fixtures genuinely declared in it
						// (including common names like `client`, `db`, `app`!) instead of suppressing them via generic blacklist!
						if isDirectlyModifiedCF && len(s.Name) >= 2 {
							fixtures = append(fixtures, s.Name)
						} else if len(s.Name) >= 4 && !isGenericPyFixtureName(s.Name) {
							fixtures = append(fixtures, s.Name)
						}
					}
				}
			}
			if len(fixtures) == 0 && !hasAutouse {
				continue
			}
			addedForCF := 0
			for _, tf := range sortedTests {
				if addedForCF >= 10 {
					break
				}
				if tf == cf {
					continue
				}
				tBase := strings.ToLower(path.Base(tf))
				if tBase == "conftest.py" || tBase == "__init__.py" {
					continue
				}
				tfDir := path.Dir(tf)
				if cfDir != "." && tfDir != cfDir && !strings.HasPrefix(tfDir, cfDir+"/") {
					continue
				}
				if hasAutouse || pyTestUsesAnyFixture(testFacts[tf], fixtures) {
					tier1Score[tf] += 4
					dirHasStrongMatch[tfDir] = true
					addedForCF++
				}
			}
		}
	}

	// 3. Bounded same-directory fallback (+1) strictly for Tier-1 direct target directories!
	for tf := range allTestFiles {
		tDir := path.Dir(tf)
		if !directDirs[tDir] {
			continue
		}
		if dirTestCount[tDir] > 5 && dirHasStrongMatch[tDir] {
			continue
		}
		tier1Score[tf] += 1
	}

	evalEdited := false
	for p := range directSet {
		low := strings.ToLower(p)
		if strings.HasPrefix(low, "eval/") || strings.Contains(low, "/eval/") ||
			strings.HasPrefix(path.Base(low), "bench_") || strings.HasSuffix(low, "_bench_test.go") {
			evalEdited = true
			break
		}
	}
	isHeavyEvalOrBenchTest := func(tf string) bool {
		if evalEdited || directSet[tf] {
			return false
		}
		low := strings.ToLower(tf)
		base := path.Base(low)
		return strings.HasPrefix(low, "eval/") || strings.Contains(low, "/eval/") ||
			strings.HasPrefix(base, "bench_") || strings.HasSuffix(base, "_bench_test.go")
	}

	// Always emit ALL Tier-1 matched tests before Tier-2-only tests, up to cap 40 (never dropping modified tests!).
	tier1Out := make([]string, 0, len(tier1Score))
	for tf, sc := range tier1Score {
		if sc > 0 && !isHeavyEvalOrBenchTest(tf) {
			tier1Out = append(tier1Out, tf)
		}
	}
	slices.SortFunc(tier1Out, func(a, b string) int {
		if c := cmp.Compare(tier1Score[b], tier1Score[a]); c != 0 {
			return c
		}
		return cmp.Compare(a, b)
	})

	tier2Out := make([]string, 0, len(tier2Score))
	for tf, sc := range tier2Score {
		if sc > 0 && tier1Score[tf] == 0 && !isHeavyEvalOrBenchTest(tf) {
			tier2Out = append(tier2Out, tf)
		}
	}
	slices.SortFunc(tier2Out, func(a, b string) int {
		if c := cmp.Compare(tier2Score[b], tier2Score[a]); c != 0 {
			return c
		}
		return cmp.Compare(a, b)
	})

	capLimit := max(40, modifiedTestCount)
	out := make([]string, 0, min(capLimit, len(tier1Out)+len(tier2Out)))
	for _, tf := range tier1Out {
		if len(out) >= capLimit {
			break
		}
		out = append(out, tf)
	}
	for _, tf := range tier2Out {
		if len(out) >= capLimit {
			break
		}
		out = append(out, tf)
	}
	return out
}

func isGenericPyFixtureName(name string) bool {
	switch strings.ToLower(name) {
	case "app", "client", "data", "cfg", "config", "tmp", "temp", "db", "ctx", "env",
		"req", "res", "user", "item", "mock", "fake", "stub", "setup", "teardown",
		"helper", "utils", "main", "run", "get", "set", "make", "init", "close", "reset",
		"session", "engine", "conn", "connection", "pool", "store", "repo", "service",
		"server", "api", "http", "http_client", "test_client", "async_client", "auth",
		"token", "headers", "logger", "log", "cache", "redis", "queue", "worker",
		"settings", "options", "params", "payload", "request", "response", "event",
		"clock", "time", "now", "id", "uid", "uuid", "path", "dir", "tmp_dir", "work_dir",
		"workspace", "factory", "builder", "context", "state", "loop", "event_loop":
		return true
	}
	return false
}

// pyTestUsesAnyFixture checks ONLY parameter names inside `def test_...(<params>)` of test functions
// AND class methods (`TestX.test_y`), ignoring type annotations, default values, and arbitrary member calls!
func pyTestUsesAnyFixture(ff *astcore.FileFacts, fixtures []string) bool {
	if ff == nil || len(fixtures) == 0 {
		return false
	}
	fixSet := make(map[string]bool, len(fixtures))
	for _, fn := range fixtures {
		fixSet[fn] = true
	}
	for _, s := range ff.Symbols {
		leaf := s.Name
		if dot := strings.LastIndexByte(leaf, '.'); dot >= 0 && dot+1 < len(leaf) {
			leaf = leaf[dot+1:]
		}
		if !strings.HasPrefix(leaf, "test_") {
			continue
		}
		if pySigParamUsesAny(s.Signature, fixSet) {
			return true
		}
	}
	return false
}

func pySigParamUsesAny(sig string, idents map[string]bool) bool {
	open := strings.IndexByte(sig, '(')
	if open < 0 {
		return false
	}
	closeIdx := len(sig)
	pDepth := 0
	for i := open; i < len(sig); i++ {
		if sig[i] == '(' {
			pDepth++
		} else if sig[i] == ')' {
			pDepth--
			if pDepth == 0 {
				closeIdx = i
				break
			}
		}
	}
	params := sig[open+1 : closeIdx]
	depth := 0
	start := 0
	for i := 0; i <= len(params); i++ {
		if i < len(params) {
			switch params[i] {
			case '(', '[', '{':
				depth++
				continue
			case ')', ']', '}':
				if depth > 0 {
					depth--
				}
				continue
			case ',':
				if depth > 0 {
					continue
				}
			default:
				continue
			}
		}
		seg := strings.TrimSpace(params[start:i])
		start = i + 1
		if seg == "" || seg == "/" || seg == "*" {
			continue
		}
		seg = strings.TrimLeft(seg, "*")
		// Strip `: type` annotation and `= default` value so only the parameter identifier is checked!
		if colon := strings.IndexByte(seg, ':'); colon >= 0 {
			seg = seg[:colon]
		}
		if eq := strings.IndexByte(seg, '='); eq >= 0 {
			seg = seg[:eq]
		}
		paramName := strings.TrimSpace(seg)
		if paramName != "" && idents[paramName] {
			return true
		}
	}
	return false
}

func normalizeTestStem(lowerBase string) string {
	s := strings.TrimSuffix(lowerBase, path.Ext(lowerBase))
	s = strings.TrimPrefix(s, "test_")
	s = strings.TrimPrefix(s, "test.")
	for _, suf := range []string{"_test", ".test", ".spec", "_spec", "tests", "test", "spec"} {
		if before, ok := strings.CutSuffix(s, suf); ok && before != "" {
			return before
		}
	}
	return s
}

func testPathLangFamily(p string) string {
	switch strings.ToLower(path.Ext(p)) {
	case ".go":
		return "go"
	case ".ts", ".tsx", ".js", ".jsx", ".mts", ".cts", ".mjs", ".cjs", ".vue", ".svelte":
		return "js"
	case ".py":
		return "py"
	case ".rs":
		return "rs"
	case ".cs":
		return "cs"
	case ".java", ".kt", ".kts", ".scala":
		return "jvm"
	case ".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp":
		return "c"
	default:
		return strings.ToLower(path.Ext(p))
	}
}

func isGenericTestPairStem(stem string) bool {
	switch strings.ToLower(stem) {
	case "index", "main", "service", "utils", "util", "types", "type",
		"controller", "handler", "model", "models", "config", "client", "server",
		"app", "helper", "helpers", "common", "constants", "errors", "error",
		"schema", "router", "routes", "middleware", "store", "mod", "lib":
		return true
	}
	return false
}

func isGenericTestPairSymbol(name string) bool {
	switch strings.ToLower(name) {
	case "run", "new", "get", "set", "init", "load", "close", "error", "config",
		"do", "start", "stop", "open", "read", "write", "string", "parse",
		"build", "save", "check", "test", "reset", "clear", "main", "len", "size":
		return true
	}
	return false
}

func isRunnableTestCodeFile(relPath string) bool {
	switch strings.ToLower(path.Ext(relPath)) {
	case ".json", ".yaml", ".yml", ".toml", ".xml", ".csv", ".txt", ".md", ".snap":
		return false
	}
	return true
}
