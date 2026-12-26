package graph

import (
	"cmp"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/config"
)

// FindPairedTests discovers test files covering targetPaths across Go, TS/JS, Python, Rust, Java, C#, etc.
// Lives in Layer 3 (internal/graph) so Layer 5 (docs, verify), Layer 6 (hooks), and Layer 8 (cmd/loup)
// can all share it without violating Layer 5 sibling isolation!
func FindPairedTests(g *Graph, files []*astcore.FileFacts, workingFiles []string, targetPaths []string) []string {
	testScore := make(map[string]int)
	allTestFiles := make(map[string]struct{})
	testFacts := make(map[string]*astcore.FileFacts)
	conftestFiles := make(map[string]*astcore.FileFacts)
	targetSyms := make(map[string]bool)
	targetSet := make(map[string]bool, len(targetPaths))
	for _, tp := range targetPaths {
		targetSet[strings.ReplaceAll(filepath.ToSlash(tp), `\`, "/")] = true
	}
	for _, f := range files {
		if f == nil {
			continue
		}
		if strings.ToLower(path.Base(f.Path)) == "conftest.py" {
			conftestFiles[f.Path] = f
		}
		if astcore.IsTestFile(f.Path) {
			allTestFiles[f.Path] = struct{}{}
			testFacts[f.Path] = f
		} else if targetSet[f.Path] {
			for _, s := range f.Symbols {
				if len(s.Name) >= 3 && !isGenericTestPairSymbol(s.Name) {
					targetSyms[s.Name] = true
					if dot := strings.LastIndexByte(s.Name, '.'); dot >= 0 && dot+1 < len(s.Name) {
						leaf := s.Name[dot+1:]
						if len(leaf) >= 3 && !isGenericTestPairSymbol(leaf) {
							targetSyms[leaf] = true
						}
					}
				}
			}
		}
	}
	for _, wf := range workingFiles {
		w := strings.ReplaceAll(filepath.ToSlash(wf), `\`, "/")
		if astcore.IsTestFile(w) && isRunnableTestCodeFile(w) {
			allTestFiles[w] = struct{}{}
		}
	}

	type scopedStem struct {
		fam  string
		dom  string
		stem string
	}
	targetDirs := make(map[string]bool)
	targetScopedStems := make(map[scopedStem]bool)
	targetFamStems := make(map[[2]string]bool)
	fileDom := func(p string) string {
		if g != nil {
			return g.FileDomain(p)
		}
		return InferDomain(p)
	}
	for _, tp := range targetPaths {
		tp = strings.ReplaceAll(filepath.ToSlash(tp), `\`, "/")
		if astcore.IsTestFile(tp) {
			if _, exists := allTestFiles[tp]; exists {
				testScore[tp] += 100
			}
			continue
		}
		dir := path.Dir(tp)
		targetDirs[dir] = true
		base := path.Base(tp)
		stem := strings.ToLower(strings.TrimSuffix(base, path.Ext(base)))
		if stem != "" && !isGenericTestPairStem(stem) {
			fam := testPathLangFamily(tp)
			targetScopedStems[scopedStem{fam: fam, dom: fileDom(tp), stem: stem}] = true
			targetFamStems[[2]string{fam, stem}] = true
		}
		// 1. Direct test importers in CSR graph: for namespace-import languages (Go, C#, Java, Kotlin, Scala),
		// use exact SymbolTestDependents + SymbolBlastRadius so importing a shared namespace does not drag
		// unrelated consumer tests into `loup test` / `loup review`!
		if g != nil {
			deps := g.SymbolTestDependents(tp)
			if !isNamespaceDirImportFile(tp) {
				deps = append(deps, g.DirectDependents(tp)...)
			}
			for _, dep := range deps {
				if astcore.IsTestFile(dep) && isRunnableTestCodeFile(dep) {
					testScore[dep] += 5
				}
			}
		}
	}

	// 2. Symbol-overlap ranking (highest signal!), stem match, and bounded same-directory fallback!
	// For large packages (>5 test files, e.g. Go internal/verify or internal/billing), suppress blanket `+1`
	// sameDir fallback whenever at least one test in that directory matched by stem, symbol overlap, or graph!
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
		strong := testScore[tf] > 0
		if tStem != "" && !isGenericTestPairStem(tStem) {
			if targetScopedStems[scopedStem{fam: tFam, dom: fileDom(tf), stem: tStem}] {
				testScore[tf] += 8
				strong = true
			} else if targetFamStems[[2]string{tFam, tStem}] && (strings.HasPrefix(tDir, "tests") || strings.HasPrefix(tDir, "test") || strings.Contains(tDir, "/tests") || strings.Contains(tDir, "/__tests__")) {
				// Separate mirror `tests/` tree in same language family (e.g. `src/billing.py` <-> `tests/test_billing.py`)
				testScore[tf] += 6
				strong = true
			}
		}
		if len(targetSyms) > 0 {
			if ff := testFacts[tf]; ff != nil {
				symHits := 0
				for _, r := range ff.Refs {
					if targetSyms[r.Name] {
						symHits++
					}
				}
				for _, tc := range ff.Tests {
					for _, c := range tc.Calls {
						leaf := c
						if dot := strings.LastIndexByte(c, '.'); dot >= 0 && dot+1 < len(c) {
							leaf = c[dot+1:]
						}
						if targetSyms[c] || targetSyms[leaf] {
							symHits++
						}
					}
				}
				if symHits > 0 && (strong || targetDirs[tDir]) {
					testScore[tf] += min(40, symHits*10)
					strong = true
				}
			}
		}
		if strong {
			dirHasStrongMatch[tDir] = true
		}
	}

	// 2b. Pytest `conftest.py` fixture transitivity (works for root, test/, tests/, and nested conftest.py!):
	// when a `conftest.py` directly depends on a changed target file, propagate scores ONLY to descendant
	// runnable `test_*.py` / `*_test.py` files whose `test_*` parameter list consumes a non-generic top-level fixture!
	matchedConftests := make(map[string]bool)
	for cf := range conftestFiles {
		if testScore[cf] >= 5 {
			matchedConftests[cf] = true
		}
	}
	if g != nil {
		for _, tp := range targetPaths {
			normTP := strings.ReplaceAll(filepath.ToSlash(tp), `\`, "/")
			for _, dep := range g.DirectDependents(normTP) {
				if _, ok := conftestFiles[dep]; ok {
					matchedConftests[dep] = true
				}
			}
		}
	}
	for cf := range matchedConftests {
		cfDir := path.Dir(cf)
		cfFacts := conftestFiles[cf]
		var fixtures []string
		if cfFacts != nil {
			for _, s := range cfFacts.Symbols {
				if (s.Kind == "func" || s.Kind == "function") && s.ParentSym == "" && len(s.Name) >= 4 && !strings.HasPrefix(s.Name, "_") && !isGenericPyFixtureName(s.Name) {
					fixtures = append(fixtures, s.Name)
				}
			}
		}
		if len(fixtures) == 0 {
			continue
		}
		for tf := range allTestFiles {
			if tf == cf || !strings.HasSuffix(strings.ToLower(tf), ".py") {
				continue
			}
			tBase := strings.ToLower(path.Base(tf))
			if tBase == "conftest.py" || tBase == "__init__.py" || astcore.IsTestHelperFile(tf) {
				continue
			}
			tfDir := path.Dir(tf)
			if cfDir != "." && tfDir != cfDir && !strings.HasPrefix(tfDir, cfDir+"/") {
				continue
			}
			if pyTestUsesAnyFixture(testFacts[tf], fixtures) {
				testScore[tf] += 6
				dirHasStrongMatch[tfDir] = true
			}
		}
	}

	for tf := range allTestFiles {
		tDir := path.Dir(tf)
		if !targetDirs[tDir] {
			continue
		}
		if dirTestCount[tDir] > 5 && dirHasStrongMatch[tDir] {
			continue
		}
		testScore[tf] += 1
	}

	out := make([]string, 0, len(testScore))
	for tf, sc := range testScore {
		if sc > 0 {
			out = append(out, tf)
		}
	}
	slices.SortFunc(out, func(a, b string) int {
		if c := cmp.Compare(testScore[b], testScore[a]); c != 0 {
			return c
		}
		return cmp.Compare(a, b)
	})
	return out
}

func isGenericPyFixtureName(name string) bool {
	switch strings.ToLower(name) {
	case "app", "client", "data", "cfg", "config", "tmp", "temp", "db", "ctx", "env",
		"req", "res", "user", "item", "mock", "fake", "stub", "setup", "teardown",
		"helper", "utils", "main", "run", "get", "set", "make", "init", "close", "reset":
		return true
	}
	return false
}

// pyTestUsesAnyFixture checks ONLY parameter names inside `def test_...(<params>)` of test functions
// (ignoring function names, type annotations, default values, and arbitrary member calls in ff.Refs!).
func pyTestUsesAnyFixture(ff *astcore.FileFacts, fixtures []string) bool {
	if ff == nil || len(fixtures) == 0 {
		return false
	}
	fixSet := make(map[string]bool, len(fixtures))
	for _, fn := range fixtures {
		fixSet[fn] = true
	}
	for _, s := range ff.Symbols {
		if !strings.HasPrefix(s.Name, "test_") {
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

// InferTestCommands translates a set of paired/affected test files into compact, runnable test commands
// tailored to the repository's language runners (Go, Vitest/Jest, Pytest, Cargo).
// TestCommand is a structured, shell-free executable test invocation returned by InferTestCommandSpecs.
type TestCommand struct {
	Dir              string   `json:"dir,omitempty"` // Repo-relative working directory ("" = repo root) for monorepo sub-packages
	Bin              string   `json:"bin"`
	Args             []string `json:"args"`
	UsesLocalWrapper bool     `json:"uses_local_wrapper,omitempty"`
}

// ShellString formats a TestCommand safely with POSIX quoting for display or GitHub outputs.
func (tc TestCommand) ShellString() string {
	parts := make([]string, 0, 1+len(tc.Args))
	parts = append(parts, shellQuote(tc.Bin))
	for _, a := range tc.Args {
		if strings.HasPrefix(a, "-") {
			if k, v, ok := strings.Cut(a, "="); ok && shellQuote(k) == k {
				parts = append(parts, k+"="+shellQuote(v))
				continue
			}
		}
		parts = append(parts, shellQuote(a))
	}
	cmd := strings.Join(parts, " ")
	if tc.Dir != "" {
		return "cd " + shellQuote(tc.Dir) + " && " + cmd
	}
	return cmd
}

// InferTestCommands formats InferTestCommandSpecs as POSIX-quoted shell strings for display/CI outputs.
func InferTestCommands(repoRoot string, testFiles []string) []string {
	specs := InferTestCommandSpecs(repoRoot, testFiles)
	if len(specs) == 0 {
		return nil
	}
	cmds := make([]string, len(specs))
	for i, s := range specs {
		cmds[i] = s.ShellString()
	}
	return cmds
}

// InferTestCommandSpecs builds structured, shell-free test commands for paired test files.
func InferTestCommandSpecs(repoRoot string, testFiles []string) []TestCommand {
	if len(testFiles) == 0 {
		return nil
	}
	goPkgs := make(map[string]struct{})
	var tsTests, pyTests, rustTests, rustIntegrationTests, jvmTestFiles, dotnetTestClasses, cppTests []string
	hasRust := false

	topo := config.DiscoverWorkspace(repoRoot)
	var dotnetTestFiles []string
	for _, tf := range testFiles {
		tf = strings.ReplaceAll(filepath.ToSlash(tf), `\`, "/")
		if strings.ContainsAny(tf, "\x00\r\n") || astcore.IsTestHelperFile(tf) {
			continue
		}
		l := strings.ToLower(tf)
		base := path.Base(l)
		if base == "__init__.py" {
			continue
		}
		switch {
		case strings.HasSuffix(l, "_test.go"):
			dir := path.Dir(tf)
			if dir == "." || dir == "" {
				goPkgs["."] = struct{}{}
			} else {
				goPkgs["./"+dir] = struct{}{}
			}
		case isJSTestFilePath(l):
			if isJSE2ETestFile(l) {
				continue // Exclude Playwright/Cypress E2E specs from Vitest/Jest unit test invocations!
			}
			tsTests = append(tsTests, tf)
		case strings.HasSuffix(l, ".py"):
			pyTests = append(pyTests, tf)
		case strings.HasSuffix(l, ".rs"):
			hasRust = true
			rustTests = append(rustTests, tf)
			if path.Base(path.Dir(l)) == "tests" {
				stem := strings.TrimSuffix(path.Base(tf), ".rs")
				if stem != "" && stem != "mod" && stem != "common" && !slices.Contains(rustIntegrationTests, stem) {
					rustIntegrationTests = append(rustIntegrationTests, stem)
				}
			}
		case strings.HasSuffix(l, ".java"), strings.HasSuffix(l, ".kt"):
			jvmTestFiles = append(jvmTestFiles, tf)
		case strings.HasSuffix(l, ".cs"):
			// Skip dotnet test ONLY for C# tests belonging to a Unity unit (supports mixed .NET + Unity monorepos!)
			if u, ok := topo.UnitForPath(tf); ok && u.Kind == config.ArchetypeUnity {
				continue
			}
			cls := strings.TrimSuffix(path.Base(tf), path.Ext(tf))
			if cls != "" {
				dotnetTestClasses = append(dotnetTestClasses, cls)
				dotnetTestFiles = append(dotnetTestFiles, tf)
			}
		case strings.HasSuffix(l, ".cpp"), strings.HasSuffix(l, ".cc"), strings.HasSuffix(l, ".c"):
			cppTests = append(cppTests, tf)
		}
	}

	var cmds []TestCommand
	if len(goPkgs) > 0 {
		// Group Go packages by nearest `go.mod` directory when no root `go.work` exists (monorepo Go sub-modules!).
		hasGoWork := repoRoot != "" && fileExistsSimple(filepath.Join(repoRoot, "go.work"))
		byModDir := make(map[string][]string)
		for p := range goPkgs {
			cleanP := strings.TrimPrefix(p, "./")
			if cleanP == "." {
				cleanP = ""
			}
			modDir := ""
			if repoRoot != "" && !hasGoWork {
				modDir = findNearestManifestDir(repoRoot, cleanP, "go.mod")
			}
			relPkg := p
			if modDir != "" {
				if cleanP == modDir {
					relPkg = "."
				} else if sub, ok := strings.CutPrefix(cleanP, modDir+"/"); ok {
					relPkg = "./" + sub
				}
			}
			byModDir[modDir] = append(byModDir[modDir], relPkg)
		}
		modDirs := make([]string, 0, len(byModDir))
		for md := range byModDir {
			modDirs = append(modDirs, md)
		}
		slices.Sort(modDirs)
		for _, md := range modDirs {
			pkgs := byModDir[md]
			slices.Sort(pkgs)
			pkgs = slices.Compact(pkgs)
			if len(pkgs) > 12 {
				pkgs = []string{"./..."}
			}
			cmds = append(cmds, TestCommand{Dir: md, Bin: "go", Args: append([]string{"test"}, pkgs...)})
		}
	}
	if len(tsTests) > 0 {
		// Group JS/TS tests by nearest `package.json` directory so monorepo apps/packages use their own runner & config!
		byPkgDir := make(map[string][]string)
		for _, tf := range tsTests {
			pkgDir := ""
			if repoRoot != "" {
				pkgDir = findNearestManifestDir(repoRoot, path.Dir(tf), "package.json")
			}
			relTest := tf
			if pkgDir != "" {
				relTest = strings.TrimPrefix(tf, pkgDir+"/")
			}
			byPkgDir[pkgDir] = append(byPkgDir[pkgDir], relTest)
		}
		pkgDirs := make([]string, 0, len(byPkgDir))
		for pd := range byPkgDir {
			pkgDirs = append(pkgDirs, pd)
		}
		slices.Sort(pkgDirs)
		for _, pd := range pkgDirs {
			tests := capTargetedTestsPreservingRelevance(byPkgDir[pd], 40, 4000)
			effRoot := repoRoot
			if pd != "" && repoRoot != "" {
				effRoot = filepath.Join(repoRoot, filepath.FromSlash(pd))
			}
			bin, baseArgs := detectJSTestRunnerSpec(effRoot, repoRoot)
			args := slices.Clone(baseArgs)
			if len(tests) > 0 {
				args = append(args, tests...)
			}
			cmds = append(cmds, TestCommand{Dir: pd, Bin: bin, Args: args})
		}
	}
	if len(pyTests) > 0 {
		// Group Python tests by nearest `pyproject.toml` / `setup.cfg` and detect `uv` / `poetry` cleanly!
		byPyDir := make(map[string][]string)
		for _, tf := range pyTests {
			pyDir := ""
			if repoRoot != "" {
				pyDir = findNearestManifestDir(repoRoot, path.Dir(tf), "pyproject.toml", "setup.cfg")
			}
			relTest := tf
			if pyDir != "" {
				relTest = strings.TrimPrefix(tf, pyDir+"/")
			}
			byPyDir[pyDir] = append(byPyDir[pyDir], relTest)
		}
		pyDirs := make([]string, 0, len(byPyDir))
		for pd := range byPyDir {
			pyDirs = append(pyDirs, pd)
		}
		slices.Sort(pyDirs)
		for _, pd := range pyDirs {
			tests := capTargetedTestsPreservingRelevance(byPyDir[pd], 40, 4000)
			effRoot := repoRoot
			if pd != "" && repoRoot != "" {
				effRoot = filepath.Join(repoRoot, filepath.FromSlash(pd))
			}
			bin, baseArgs := detectPythonTestRunnerSpec(effRoot, repoRoot)
			args := slices.Clone(baseArgs)
			if len(tests) > 0 {
				args = append(args, tests...)
			}
			cmds = append(cmds, TestCommand{Dir: pd, Bin: bin, Args: args})
		}
	}
	if hasRust {
		// Group Rust tests by nearest workspace/crate root `Cargo.toml` so nested Cargo projects get the right Dir!
		hasRootCargo := repoRoot != "" && fileExistsSimple(filepath.Join(repoRoot, "Cargo.toml"))
		byCargoRoot := make(map[string][]string)
		for _, tf := range rustTests {
			cDir := ""
			if repoRoot != "" && !hasRootCargo {
				cDir = findNearestManifestDir(repoRoot, path.Dir(tf), "Cargo.toml")
			}
			byCargoRoot[cDir] = append(byCargoRoot[cDir], tf)
		}
		cargoDirs := make([]string, 0, len(byCargoRoot))
		for cd := range byCargoRoot {
			cargoDirs = append(cargoDirs, cd)
		}
		slices.Sort(cargoDirs)
		for _, cd := range cargoDirs {
			args := []string{"test"}
			if repoRoot != "" {
				crateSet := make(map[string]bool)
				for _, tf := range byCargoRoot[cd] {
					manifestDir := findNearestManifestDir(repoRoot, path.Dir(tf), "Cargo.toml")
					if cName := readCargoPackageName(filepath.Join(repoRoot, filepath.FromSlash(manifestDir), "Cargo.toml")); cName != "" {
						crateSet[cName] = true
					}
				}
				if len(crateSet) > 0 && len(crateSet) <= 4 {
					crates := make([]string, 0, len(crateSet))
					for cn := range crateSet {
						crates = append(crates, cn)
					}
					slices.Sort(crates)
					for _, cn := range crates {
						args = append(args, "-p", cn)
					}
				}
			}
			if len(rustIntegrationTests) > 0 && len(rustIntegrationTests) <= 4 && len(cargoDirs) == 1 {
				slices.Sort(rustIntegrationTests)
				for _, st := range rustIntegrationTests {
					args = append(args, "--test", st)
				}
			}
			cmds = append(cmds, TestCommand{Dir: cd, Bin: "cargo", Args: args})
		}
	}
	if len(jvmTestFiles) > 0 {
		// Group JVM tests by nearest Gradle/Maven project root so nested monorepo sub-projects resolve `Dir` cleanly!
		byJVMDir := make(map[string][]string)
		for _, tf := range jvmTestFiles {
			jDir := ""
			if repoRoot != "" {
				jDir = findNearestManifestDir(repoRoot, path.Dir(tf), "gradlew", "build.gradle", "build.gradle.kts", "mvnw", "pom.xml")
			}
			cls := strings.TrimSuffix(path.Base(tf), path.Ext(tf))
			if cls != "" && !slices.Contains(byJVMDir[jDir], cls) {
				byJVMDir[jDir] = append(byJVMDir[jDir], cls)
			}
		}
		jDirs := make([]string, 0, len(byJVMDir))
		for jd := range byJVMDir {
			jDirs = append(jDirs, jd)
		}
		slices.Sort(jDirs)
		for _, jd := range jDirs {
			classes := byJVMDir[jd]
			slices.Sort(classes)
			effRoot := repoRoot
			if jd != "" && repoRoot != "" {
				effRoot = filepath.Join(repoRoot, filepath.FromSlash(jd))
			}
			spec := inferJVMTestCommandSpec(effRoot, classes)
			spec.Dir = jd
			cmds = append(cmds, spec)
		}
	}
	if len(dotnetTestClasses) > 0 {
		// Group .NET tests by nearest `.csproj` / `.sln` directory so mixed monorepos pass the right `Dir`!
		byDotnetDir := make(map[string][]string)
		for i, cls := range dotnetTestClasses {
			projDir := ""
			if repoRoot != "" && i < len(dotnetTestFiles) {
				projDir = findNearestDotnetManifestDir(repoRoot, path.Dir(dotnetTestFiles[i]))
			}
			byDotnetDir[projDir] = append(byDotnetDir[projDir], cls)
		}
		dirs := make([]string, 0, len(byDotnetDir))
		for d := range byDotnetDir {
			dirs = append(dirs, d)
		}
		slices.Sort(dirs)
		for _, d := range dirs {
			classes := byDotnetDir[d]
			slices.Sort(classes)
			classes = slices.Compact(classes)
			args := []string{"test"}
			if len(classes) <= 6 {
				var parts []string
				for _, cls := range classes {
					parts = append(parts, "FullyQualifiedName~"+cls)
				}
				args = append(args, "--filter", strings.Join(parts, "|"))
			}
			cmds = append(cmds, TestCommand{Dir: d, Bin: "dotnet", Args: args})
		}
	}
	if len(cppTests) > 0 && repoRoot != "" {
		seenCMake := make(map[string]bool)
		for _, tf := range cppTests {
			cDir := findNearestManifestDir(repoRoot, path.Dir(tf), "CMakeLists.txt")
			cmPath := filepath.Join(repoRoot, filepath.FromSlash(cDir), "CMakeLists.txt")
			if fileExistsSimple(cmPath) && !seenCMake[cDir] {
				seenCMake[cDir] = true
				cmds = append(cmds, TestCommand{Dir: cDir, Bin: "ctest", Args: []string{"--output-on-failure"}})
			}
		}
	}
	return cmds
}

func inferJVMTestCommandSpec(repoRoot string, classes []string) TestCommand {
	hasGradle := false
	hasGradlew := false
	if repoRoot != "" {
		if _, err := os.Stat(filepath.Join(repoRoot, "gradlew")); err == nil {
			hasGradle = true
			hasGradlew = true
		} else if _, err := os.Stat(filepath.Join(repoRoot, "build.gradle")); err == nil {
			hasGradle = true
		} else if _, err := os.Stat(filepath.Join(repoRoot, "build.gradle.kts")); err == nil {
			hasGradle = true
		}
	}
	if hasGradle {
		bin := "gradle"
		localWrap := false
		if hasGradlew {
			localWrap = true
			if runtime.GOOS == "windows" {
				if _, err := os.Stat(filepath.Join(repoRoot, "gradlew.bat")); err == nil {
					bin = "gradlew.bat"
				} else {
					bin = "./gradlew"
				}
			} else {
				bin = "./gradlew"
			}
		}
		taskName := "test"
		if isAndroidGradleProject(repoRoot) {
			taskName = "testDebugUnitTest"
		}
		args := []string{taskName}
		if len(classes) <= 6 {
			for _, c := range classes {
				args = append(args, "--tests", "*"+c)
			}
		}
		return TestCommand{Bin: bin, Args: args, UsesLocalWrapper: localWrap}
	}
	bin := "mvn"
	localWrap := false
	if repoRoot != "" {
		if runtime.GOOS == "windows" && fileExistsSimple(filepath.Join(repoRoot, "mvnw.cmd")) {
			bin = "mvnw.cmd"
			localWrap = true
		} else if fileExistsSimple(filepath.Join(repoRoot, "mvnw")) {
			bin = "./mvnw"
			localWrap = true
		}
	}
	args := []string{"test"}
	if len(classes) <= 8 {
		args = append(args, "-Dtest="+strings.Join(classes, ","))
	}
	return TestCommand{Bin: bin, Args: args, UsesLocalWrapper: localWrap}
}

func isAndroidGradleProject(repoRoot string) bool {
	if repoRoot == "" {
		return false
	}
	for _, rel := range []string{"build.gradle", "build.gradle.kts", "app/build.gradle", "app/build.gradle.kts"} {
		if raw, err := os.ReadFile(filepath.Join(repoRoot, filepath.FromSlash(rel))); err == nil {
			s := string(raw)
			if strings.Contains(s, "com.android.application") || strings.Contains(s, "com.android.library") || strings.Contains(s, "android {") {
				return true
			}
		}
	}
	return false
}

// shellQuote POSIX-quotes any argument containing shell metacharacters, spaces, or parens/brackets
// (preventing shell injection AND Next.js/SvelteKit `app/(auth)/page.test.tsx` syntax crashes).
func shellQuote(s string) string {
	safe := true
	for i := 0; i < len(s); i++ {
		c := s[i]
		isSafe := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
			c == '.' || c == '_' || c == '/' || c == '@' || c == ':' || c == '-' || c == '+'
		if !isSafe {
			safe = false
			break
		}
	}
	if safe && s != "" {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func detectJSTestRunnerSpec(pkgRoot, repoRoot string) (string, []string) {
	if pkgRoot == "" {
		return "npx", []string{"jest"}
	}
	hasBun := fileExistsSimple(filepath.Join(pkgRoot, "bun.lock")) || fileExistsSimple(filepath.Join(pkgRoot, "bun.lockb")) ||
		(repoRoot != "" && (fileExistsSimple(filepath.Join(repoRoot, "bun.lock")) || fileExistsSimple(filepath.Join(repoRoot, "bun.lockb"))))
	hasPkgVitestCfg := hasVitestConfigInDir(pkgRoot)
	hasPkgJestCfg := fileExistsSimple(filepath.Join(pkgRoot, "jest.config.ts")) ||
		fileExistsSimple(filepath.Join(pkgRoot, "jest.config.js")) ||
		fileExistsSimple(filepath.Join(pkgRoot, "jest.config.mjs")) ||
		fileExistsSimple(filepath.Join(pkgRoot, "jest.config.cjs"))
	pkgStr := ""
	pkgTestScript := ""
	if raw, err := os.ReadFile(filepath.Join(pkgRoot, "package.json")); err == nil {
		pkgStr = strings.ToLower(string(raw))
		pkgTestScript = extractPackageJSONTestScript(raw)
	}
	if strings.Contains(pkgTestScript, "node --test") {
		return "node", []string{"--test"}
	}
	if strings.Contains(pkgTestScript, "bun test") {
		return "bun", []string{"test"}
	}
	pkgPrefersJest := hasPkgJestCfg || strings.Contains(pkgTestScript, "jest") || (strings.Contains(pkgStr, `"jest"`) && !strings.Contains(pkgStr, `"vitest"`))
	hasVitestCfg := hasPkgVitestCfg || (!pkgPrefersJest && repoRoot != "" && repoRoot != pkgRoot && hasVitestConfigInDir(repoRoot))
	if hasBun && !hasVitestCfg && !strings.Contains(pkgStr, `"vitest"`) && !strings.Contains(pkgStr, `"jest"`) {
		return "bun", []string{"test"}
	}
	isVitest := hasVitestCfg || strings.Contains(pkgTestScript, "vitest") || strings.Contains(pkgStr, `"vitest"`)
	if !isVitest && !pkgPrefersJest && repoRoot != "" && repoRoot != pkgRoot {
		if raw, err := os.ReadFile(filepath.Join(repoRoot, "package.json")); err == nil && strings.Contains(strings.ToLower(string(raw)), `"vitest"`) {
			isVitest = true
		}
	}
	runner := "npx"
	execPrefix := []string{}
	if fileExistsSimple(filepath.Join(pkgRoot, "pnpm-lock.yaml")) || (repoRoot != "" && fileExistsSimple(filepath.Join(repoRoot, "pnpm-lock.yaml"))) {
		runner = "pnpm"
		execPrefix = []string{"exec"}
	} else if fileExistsSimple(filepath.Join(pkgRoot, "yarn.lock")) || (repoRoot != "" && fileExistsSimple(filepath.Join(repoRoot, "yarn.lock"))) {
		runner = "yarn"
	}
	if isVitest {
		return runner, append(execPrefix, "vitest", "run")
	}
	return runner, append(execPrefix, "jest")
}

func hasVitestConfigInDir(dir string) bool {
	if dir == "" {
		return false
	}
	for _, name := range []string{"vitest.config.ts", "vitest.config.mts", "vitest.config.js", "vitest.config.mjs", "vitest.config.cjs"} {
		if fileExistsSimple(filepath.Join(dir, name)) {
			return true
		}
	}
	// Vite projects often configure `test: { ... }` inside `vite.config.{ts,mts,js,mjs}`!
	for _, name := range []string{"vite.config.ts", "vite.config.mts", "vite.config.js", "vite.config.mjs"} {
		if raw, err := os.ReadFile(filepath.Join(dir, name)); err == nil {
			s := string(raw)
			if strings.Contains(s, "vitest") || strings.Contains(s, "test:") || strings.Contains(s, "test :") {
				return true
			}
		}
	}
	return false
}

func isJSTestFilePath(l string) bool {
	for _, suf := range []string{
		".test.ts", ".test.tsx", ".test.js", ".test.jsx",
		".test.mts", ".test.cts", ".test.mjs", ".test.cjs",
		".spec.ts", ".spec.tsx", ".spec.js", ".spec.jsx",
		".spec.mts", ".spec.cts", ".spec.mjs", ".spec.cjs",
	} {
		if strings.HasSuffix(l, suf) {
			return true
		}
	}
	if strings.Contains(l, "/__tests__/") || strings.HasPrefix(l, "__tests__/") {
		switch path.Ext(l) {
		case ".ts", ".tsx", ".js", ".jsx", ".mts", ".cts", ".mjs", ".cjs":
			return true
		}
	}
	return false
}

func extractPackageJSONTestScript(raw []byte) string {
	// Lightweight scan for `"scripts": { ... "test": "..." }` without extra json import.
	s := string(raw)
	idx := strings.Index(s, `"scripts"`)
	if idx < 0 {
		return ""
	}
	sub := s[idx:]
	if len(sub) > 4096 {
		sub = sub[:4096]
	}
	tIdx := strings.Index(sub, `"test"`)
	if tIdx < 0 {
		return ""
	}
	rest := sub[tIdx+len(`"test"`):]
	colon := strings.IndexByte(rest, ':')
	if colon < 0 {
		return ""
	}
	rest = strings.TrimSpace(rest[colon+1:])
	if len(rest) == 0 || rest[0] != '"' {
		return ""
	}
	rest = rest[1:]
	if end := strings.IndexByte(rest, '"'); end > 0 {
		return strings.ToLower(strings.TrimSpace(rest[:end]))
	}
	return ""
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

func isJSE2ETestFile(lowerPath string) bool {
	p := "/" + lowerPath
	for _, seg := range []string{"/e2e/", "/playwright/", "/cypress/"} {
		if strings.Contains(p, seg) {
			return true
		}
	}
	base := path.Base(lowerPath)
	return strings.Contains(base, ".e2e.") || strings.Contains(base, ".playwright.") || strings.Contains(base, ".cy.")
}

func detectPythonTestRunnerSpec(pkgRoot, repoRoot string) (string, []string) {
	if pkgRoot != "" {
		if fileExistsSimple(filepath.Join(pkgRoot, "uv.lock")) || (repoRoot != "" && fileExistsSimple(filepath.Join(repoRoot, "uv.lock"))) {
			return "uv", []string{"run", "pytest"}
		}
		if fileExistsSimple(filepath.Join(pkgRoot, "poetry.lock")) || (repoRoot != "" && fileExistsSimple(filepath.Join(repoRoot, "poetry.lock"))) {
			return "poetry", []string{"run", "pytest"}
		}
	}
	// Keep TestCommand portable (never leak absolute host `.venv` paths into ctx/review/ci/runs.jsonl!);
	// `cmd_test_runner.go` safely resolves untracked local `.venv/pytest` at execution time.
	return "pytest", nil
}

// capTargetedTestsPreservingRelevance preserves FindPairedTests relevance ordering BEFORE sorting
// alphabetically, deduplicating and capping to maxFiles (and <= maxChars total command-line length).
// If the input already exceeds maxFiles, returns nil ONLY when > 2*maxFiles so large repo-wide refactors
// fall back to the package suite while 25..40 paired tests stay laser-targeted!
func capTargetedTestsPreservingRelevance(tests []string, maxFiles, maxChars int) []string {
	if len(tests) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(tests))
	dedup := make([]string, 0, len(tests))
	for _, t := range tests {
		if t == "" || seen[t] {
			continue
		}
		seen[t] = true
		dedup = append(dedup, t)
	}
	if maxFiles > 0 && len(dedup) > maxFiles*2 {
		return nil
	}
	if maxFiles > 0 && len(dedup) > maxFiles {
		dedup = dedup[:maxFiles]
	}
	if maxChars > 0 {
		selected := make([]string, 0, len(dedup))
		used := 0
		for _, t := range dedup {
			add := len(t) + 1
			if len(selected) > 0 && used+add > maxChars {
				break
			}
			selected = append(selected, t)
			used += add
		}
		dedup = selected
	}
	slices.Sort(dedup)
	return dedup
}

func findNearestManifestDir(repoRoot, relDir string, filenames ...string) string {
	cur := strings.Trim(filepath.ToSlash(strings.TrimSpace(relDir)), "/")
	if cur == "." {
		cur = ""
	}
	for {
		dirPath := repoRoot
		if cur != "" {
			dirPath = filepath.Join(repoRoot, filepath.FromSlash(cur))
		}
		for _, fn := range filenames {
			if fileExistsSimple(filepath.Join(dirPath, fn)) {
				return cur
			}
		}
		if cur == "" {
			return ""
		}
		parent := path.Dir(cur)
		if parent == "." || parent == cur {
			cur = ""
		} else {
			cur = parent
		}
	}
}

func readCargoPackageName(cargoPath string) string {
	raw, err := os.ReadFile(cargoPath)
	if err != nil {
		return ""
	}
	inPkg := false
	for line := range strings.SplitSeq(string(raw), "\n") {
		t := strings.TrimSpace(line)
		if strings.HasPrefix(t, "[") {
			inPkg = t == "[package]"
			continue
		}
		if inPkg && strings.HasPrefix(t, "name") {
			if _, v, ok := strings.Cut(t, "="); ok {
				return strings.Trim(strings.TrimSpace(v), `"'`)
			}
		}
	}
	return ""
}

func fileExistsSimple(p string) bool {
	info, err := os.Stat(p)
	return err == nil && !info.IsDir()
}

func findNearestDotnetManifestDir(repoRoot, startDir string) string {
	cur := strings.TrimPrefix(filepath.ToSlash(path.Clean(startDir)), "./")
	if cur == "." {
		cur = ""
	}
	for {
		dirPath := repoRoot
		if cur != "" {
			dirPath = filepath.Join(repoRoot, filepath.FromSlash(cur))
		}
		if entries, err := os.ReadDir(dirPath); err == nil {
			for _, e := range entries {
				if e.IsDir() {
					continue
				}
				low := strings.ToLower(e.Name())
				if strings.HasSuffix(low, ".csproj") || strings.HasSuffix(low, ".fsproj") || strings.HasSuffix(low, ".sln") {
					return cur
				}
			}
		}
		if cur == "" {
			return ""
		}
		parent := path.Dir(cur)
		if parent == "." || parent == cur {
			cur = ""
		} else {
			cur = parent
		}
	}
}

func isRunnableTestCodeFile(relPath string) bool {
	switch strings.ToLower(path.Ext(relPath)) {
	case ".json", ".yaml", ".yml", ".toml", ".xml", ".csv", ".txt", ".md", ".snap":
		return false
	}
	return true
}
