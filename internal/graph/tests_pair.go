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
	targetSyms := make(map[string]bool)
	targetSet := make(map[string]bool, len(targetPaths))
	for _, tp := range targetPaths {
		targetSet[strings.ReplaceAll(filepath.ToSlash(tp), `\`, "/")] = true
	}
	for _, f := range files {
		if f == nil {
			continue
		}
		if astcore.IsTestFile(f.Path) {
			allTestFiles[f.Path] = struct{}{}
			testFacts[f.Path] = f
		} else if targetSet[f.Path] {
			for _, s := range f.Symbols {
				if len(s.Name) >= 3 {
					targetSyms[s.Name] = true
					if dot := strings.LastIndexByte(s.Name, '.'); dot >= 0 && dot+1 < len(s.Name) {
						targetSyms[s.Name[dot+1:]] = true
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

	targetDirs := make(map[string]bool)
	targetStems := make(map[string]bool)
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
		stem := strings.TrimSuffix(base, path.Ext(base))
		if stem != "" {
			targetStems[strings.ToLower(stem)] = true
		}
		// 1. Direct test importers in CSR graph: for namespace-import languages (Go, C#, Java, Kotlin, Scala),
		// use exact SymbolTestDependents + SymbolBlastRadius so importing a shared namespace does not drag
		// unrelated consumer tests into `loup test` / `loup review`!
		if g != nil {
			var deps []string
			if isNamespaceDirImportFile(tp) {
				deps = append(deps, g.SymbolTestDependents(tp)...)
				deps = append(deps, g.SymbolBlastRadius([]string{tp}, 1)...)
			} else {
				deps = g.DirectDependents(tp)
			}
			for _, dep := range deps {
				if astcore.IsTestFile(dep) && isRunnableTestCodeFile(dep) {
					testScore[dep] += 5
				}
			}
		}
	}

	// 2. Symbol-overlap ranking (highest signal!), stem match, and same-directory fallback!
	for tf := range allTestFiles {
		tDir := path.Dir(tf)
		tBase := strings.ToLower(path.Base(tf))
		tStem := normalizeTestStem(tBase)
		matched := testScore[tf] > 0
		if tStem != "" && targetStems[tStem] {
			testScore[tf] += 8
			matched = true
		}
		if targetDirs[tDir] {
			testScore[tf] += 1
			matched = true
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
				if symHits > 0 && (matched || targetDirs[tDir] || testScore[tf] > 0) {
					testScore[tf] += min(40, symHits*10)
				}
			}
		}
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
	var tsTests, pyTests, rustIntegrationTests, jvmTestClasses, dotnetTestClasses []string
	var rubySpecTests, rubyMinitests, phpTests, cppTests, swiftTestClasses, dartTests, elixirTests, zigTests []string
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
		case strings.HasSuffix(l, ".test.ts"), strings.HasSuffix(l, ".test.tsx"),
			strings.HasSuffix(l, ".test.js"), strings.HasSuffix(l, ".test.jsx"),
			strings.HasSuffix(l, ".spec.ts"), strings.HasSuffix(l, ".spec.tsx"),
			strings.HasSuffix(l, ".spec.js"), strings.HasSuffix(l, ".spec.jsx"),
			(strings.Contains(l, "/__tests__/") || strings.HasPrefix(l, "__tests__/")) &&
				(strings.HasSuffix(l, ".ts") || strings.HasSuffix(l, ".tsx") || strings.HasSuffix(l, ".js") || strings.HasSuffix(l, ".jsx")):
			tsTests = append(tsTests, tf)
		case strings.HasSuffix(l, ".py"):
			pyTests = append(pyTests, tf)
		case strings.HasSuffix(l, ".rs"):
			hasRust = true
			if path.Base(path.Dir(l)) == "tests" {
				stem := strings.TrimSuffix(path.Base(tf), ".rs")
				if stem != "" && stem != "mod" && stem != "common" && !slices.Contains(rustIntegrationTests, stem) {
					rustIntegrationTests = append(rustIntegrationTests, stem)
				}
			}
		case strings.HasSuffix(l, ".java"), strings.HasSuffix(l, ".kt"):
			cls := strings.TrimSuffix(path.Base(tf), path.Ext(tf))
			if cls != "" && !slices.Contains(jvmTestClasses, cls) {
				jvmTestClasses = append(jvmTestClasses, cls)
			}
		case strings.HasSuffix(l, ".cs"):
			// Skip dotnet test ONLY for C# tests belonging to a Unity unit (supports mixed .NET + Unity monorepos!)
			if u, ok := topo.UnitForPath(tf); ok && u.Kind == config.ArchetypeUnity {
				continue
			}
			cls := strings.TrimSuffix(path.Base(tf), path.Ext(tf))
			if cls != "" && !slices.Contains(dotnetTestClasses, cls) {
				dotnetTestClasses = append(dotnetTestClasses, cls)
				dotnetTestFiles = append(dotnetTestFiles, tf)
			}
		case strings.HasSuffix(l, "_spec.rb"):
			rubySpecTests = append(rubySpecTests, tf)
		case strings.HasSuffix(l, "_test.rb"):
			rubyMinitests = append(rubyMinitests, tf)
		case strings.HasSuffix(l, "test.php"), strings.HasSuffix(l, "tests.php"):
			phpTests = append(phpTests, tf)
		case strings.HasSuffix(l, ".cpp"), strings.HasSuffix(l, ".cc"), strings.HasSuffix(l, ".c"):
			cppTests = append(cppTests, tf)
		case strings.HasSuffix(l, ".swift"):
			cls := strings.TrimSuffix(path.Base(tf), ".swift")
			if cls != "" && !slices.Contains(swiftTestClasses, cls) {
				swiftTestClasses = append(swiftTestClasses, cls)
			}
		case strings.HasSuffix(l, "_test.dart"):
			dartTests = append(dartTests, tf)
		case strings.HasSuffix(l, "_test.exs"):
			elixirTests = append(elixirTests, tf)
		case strings.HasSuffix(l, ".zig"):
			zigTests = append(zigTests, tf)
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
			tests := byPkgDir[pd]
			slices.Sort(tests)
			effRoot := repoRoot
			if pd != "" && repoRoot != "" {
				effRoot = filepath.Join(repoRoot, filepath.FromSlash(pd))
			}
			bin, baseArgs := detectJSTestRunnerSpec(effRoot, repoRoot)
			args := slices.Clone(baseArgs)
			if len(tests) <= 8 {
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
			tests := byPyDir[pd]
			slices.Sort(tests)
			effRoot := repoRoot
			if pd != "" && repoRoot != "" {
				effRoot = filepath.Join(repoRoot, filepath.FromSlash(pd))
			}
			bin, baseArgs := detectPythonTestRunnerSpec(effRoot, repoRoot)
			args := slices.Clone(baseArgs)
			if len(tests) <= 8 {
				args = append(args, tests...)
			}
			cmds = append(cmds, TestCommand{Dir: pd, Bin: bin, Args: args})
		}
	}
	if hasRust {
		args := []string{"test"}
		// Scope Rust workspace runs to affected crate(s) via `-p <crate>` when Cargo.toml package names exist!
		if repoRoot != "" {
			crateSet := make(map[string]bool)
			for _, tf := range testFiles {
				if strings.HasSuffix(strings.ToLower(tf), ".rs") {
					cDir := findNearestManifestDir(repoRoot, path.Dir(tf), "Cargo.toml")
					if cName := readCargoPackageName(filepath.Join(repoRoot, filepath.FromSlash(cDir), "Cargo.toml")); cName != "" {
						crateSet[cName] = true
					}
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
		if len(rustIntegrationTests) > 0 && len(rustIntegrationTests) <= 4 {
			slices.Sort(rustIntegrationTests)
			for _, st := range rustIntegrationTests {
				args = append(args, "--test", st)
			}
		}
		cmds = append(cmds, TestCommand{Bin: "cargo", Args: args})
	}
	if len(jvmTestClasses) > 0 {
		slices.Sort(jvmTestClasses)
		cmds = append(cmds, inferJVMTestCommandSpec(repoRoot, jvmTestClasses))
	}
	if len(dotnetTestClasses) > 0 && topo.Kind != config.ArchetypeUnity {
		_ = dotnetTestFiles
		slices.Sort(dotnetTestClasses)
		args := []string{"test"}
		if len(dotnetTestClasses) <= 6 {
			var parts []string
			for _, cls := range dotnetTestClasses {
				parts = append(parts, "FullyQualifiedName~"+cls)
			}
			args = append(args, "--filter", strings.Join(parts, "|"))
		}
		cmds = append(cmds, TestCommand{Bin: "dotnet", Args: args})
	}
	if len(rubySpecTests) > 0 {
		slices.Sort(rubySpecTests)
		bin := "rspec"
		var args []string
		if repoRoot != "" {
			if _, err := os.Stat(filepath.Join(repoRoot, "Gemfile")); err == nil {
				bin = "bundle"
				args = []string{"exec", "rspec"}
			}
		}
		if len(rubySpecTests) <= 8 {
			args = append(args, rubySpecTests...)
		}
		cmds = append(cmds, TestCommand{Bin: bin, Args: args})
	}
	if len(rubyMinitests) > 0 {
		slices.Sort(rubyMinitests)
		bin := "ruby"
		args := []string{"-Itest"}
		if repoRoot != "" && fileExistsSimple(filepath.Join(repoRoot, "Gemfile")) {
			bin = "bundle"
			args = []string{"exec", "ruby", "-Itest"}
		}
		if len(rubyMinitests) == 1 {
			args = append(args, rubyMinitests[0])
		} else {
			args = append(args, "-e", "ARGV.each { |f| require File.expand_path(f) }")
			args = append(args, rubyMinitests[:min(len(rubyMinitests), 8)]...)
		}
		cmds = append(cmds, TestCommand{Bin: bin, Args: args})
	}
	if len(phpTests) > 0 {
		slices.Sort(phpTests)
		bin := "phpunit"
		localWrap := false
		if repoRoot != "" {
			if runtime.GOOS == "windows" && fileExistsSimple(filepath.Join(repoRoot, "vendor", "bin", "phpunit.bat")) {
				bin = "./vendor/bin/phpunit.bat"
				localWrap = true
			} else if fileExistsSimple(filepath.Join(repoRoot, "vendor", "bin", "phpunit")) {
				bin = "./vendor/bin/phpunit"
				localWrap = true
			}
		}
		var args []string
		if len(phpTests) <= 8 {
			args = append(args, phpTests...)
		}
		cmds = append(cmds, TestCommand{Bin: bin, Args: args, UsesLocalWrapper: localWrap})
	}
	if len(cppTests) > 0 && repoRoot != "" && fileExistsSimple(filepath.Join(repoRoot, "CMakeLists.txt")) {
		cmds = append(cmds, TestCommand{Bin: "ctest", Args: []string{"--output-on-failure"}})
	}
	if len(swiftTestClasses) > 0 && repoRoot != "" && fileExistsSimple(filepath.Join(repoRoot, "Package.swift")) {
		slices.Sort(swiftTestClasses)
		args := []string{"test"}
		if len(swiftTestClasses) <= 6 {
			args = append(args, "--filter", strings.Join(swiftTestClasses, "|"))
		}
		cmds = append(cmds, TestCommand{Bin: "swift", Args: args})
	}
	if len(dartTests) > 0 {
		slices.Sort(dartTests)
		bin := "dart"
		if repoRoot != "" {
			if raw, err := os.ReadFile(filepath.Join(repoRoot, "pubspec.yaml")); err == nil && strings.Contains(string(raw), "sdk: flutter") {
				bin = "flutter"
			}
		}
		args := []string{"test"}
		if len(dartTests) <= 8 {
			args = append(args, dartTests...)
		}
		cmds = append(cmds, TestCommand{Bin: bin, Args: args})
	}
	if len(elixirTests) > 0 && repoRoot != "" && fileExistsSimple(filepath.Join(repoRoot, "mix.exs")) {
		slices.Sort(elixirTests)
		args := []string{"test"}
		if len(elixirTests) <= 8 {
			args = append(args, elixirTests...)
		}
		cmds = append(cmds, TestCommand{Bin: "mix", Args: args})
	}
	if len(zigTests) > 0 {
		slices.Sort(zigTests)
		if repoRoot != "" && fileExistsSimple(filepath.Join(repoRoot, "build.zig")) {
			cmds = append(cmds, TestCommand{Bin: "zig", Args: []string{"build", "test"}})
		} else {
			cmds = append(cmds, TestCommand{Bin: "zig", Args: []string{"test", zigTests[0]}})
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
	hasVitestCfg := fileExistsSimple(filepath.Join(pkgRoot, "vitest.config.ts")) ||
		fileExistsSimple(filepath.Join(pkgRoot, "vitest.config.mts")) ||
		fileExistsSimple(filepath.Join(pkgRoot, "vitest.config.js"))
	pkgStr := ""
	if raw, err := os.ReadFile(filepath.Join(pkgRoot, "package.json")); err == nil {
		pkgStr = strings.ToLower(string(raw))
	}
	if hasBun && !hasVitestCfg && !strings.Contains(pkgStr, `"vitest"`) && !strings.Contains(pkgStr, `"jest"`) {
		return "bun", []string{"test"}
	}
	isVitest := hasVitestCfg || strings.Contains(pkgStr, `"vitest"`)
	if !isVitest && repoRoot != "" && repoRoot != pkgRoot {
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

func detectPythonTestRunnerSpec(pkgRoot, repoRoot string) (string, []string) {
	if pkgRoot != "" {
		if fileExistsSimple(filepath.Join(pkgRoot, "uv.lock")) || (repoRoot != "" && fileExistsSimple(filepath.Join(repoRoot, "uv.lock"))) {
			return "uv", []string{"run", "pytest"}
		}
		if fileExistsSimple(filepath.Join(pkgRoot, "poetry.lock")) || (repoRoot != "" && fileExistsSimple(filepath.Join(repoRoot, "poetry.lock"))) {
			return "poetry", []string{"run", "pytest"}
		}
	}
	return "pytest", nil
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

func isRunnableTestCodeFile(relPath string) bool {
	switch strings.ToLower(path.Ext(relPath)) {
	case ".json", ".yaml", ".yml", ".toml", ".xml", ".csv", ".txt", ".md", ".snap":
		return false
	}
	return true
}
