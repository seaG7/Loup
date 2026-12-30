package graph

import (
	"encoding/json"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/config"
)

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
	return InferTestCommandSpecsWithDirect(repoRoot, testFiles, nil)
}

// InferTestCommandSpecsWithDirect builds structured test commands, additionally emitting
// `playwright test <specs>` for E2E specs that were directly modified in `directChanged`.
func InferTestCommandSpecsWithDirect(repoRoot string, testFiles []string, directChanged map[string]bool) []TestCommand {
	if len(testFiles) == 0 {
		return nil
	}
	goPkgs := make(map[string]struct{})
	var tsTests, e2eTests, pyTests, rustTests, rustIntegrationTests, jvmTestFiles, dotnetTestClasses, cppTests []string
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
				if directChanged[tf] {
					e2eTests = append(e2eTests, tf)
				}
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
		// ALWAYS group Go packages by nearest `go.mod` directory (even when root `go.work` exists!)
		// and NEVER replace >12 packages with `./...` in a directory that lacks its own `go.mod`!
		byModDir := make(map[string][]string)
		for p := range goPkgs {
			cleanP := strings.TrimPrefix(p, "./")
			if cleanP == "." {
				cleanP = ""
			}
			modDir := ""
			if repoRoot != "" {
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
			effModRoot := repoRoot
			if md != "" && repoRoot != "" {
				effModRoot = filepath.Join(repoRoot, filepath.FromSlash(md))
			}
			if len(pkgs) > 12 && (effModRoot == "" || fileExistsSimple(filepath.Join(effModRoot, "go.mod"))) {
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
	if len(e2eTests) > 0 {
		byE2EDir := make(map[string][]string)
		for _, tf := range e2eTests {
			pkgDir := ""
			if repoRoot != "" {
				pkgDir = findNearestManifestDir(repoRoot, path.Dir(tf), "playwright.config.ts", "playwright.config.js", "playwright.config.mjs", "package.json")
			}
			relTest := tf
			if pkgDir != "" {
				relTest = strings.TrimPrefix(tf, pkgDir+"/")
			}
			byE2EDir[pkgDir] = append(byE2EDir[pkgDir], relTest)
		}
		e2eDirs := make([]string, 0, len(byE2EDir))
		for pd := range byE2EDir {
			e2eDirs = append(e2eDirs, pd)
		}
		slices.Sort(e2eDirs)
		for _, pd := range e2eDirs {
			effRoot := repoRoot
			if pd != "" && repoRoot != "" {
				effRoot = filepath.Join(repoRoot, filepath.FromSlash(pd))
			}
			if !hasPlaywrightConfigOrDep(effRoot, repoRoot) {
				continue
			}
			tests := capTargetedTestsPreservingRelevance(byE2EDir[pd], 20, 4000)
			runner, execPrefix := detectJSExecRunner(effRoot, repoRoot)
			args := append(slices.Clone(execPrefix), "playwright", "test")
			args = append(args, tests...)
			cmds = append(cmds, TestCommand{Dir: pd, Bin: runner, Args: args})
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

func detectJSExecRunner(pkgRoot, repoRoot string) (string, []string) {
	if fileExistsSimple(filepath.Join(pkgRoot, "pnpm-lock.yaml")) || (repoRoot != "" && fileExistsSimple(filepath.Join(repoRoot, "pnpm-lock.yaml"))) {
		return "pnpm", []string{"exec"}
	}
	if fileExistsSimple(filepath.Join(pkgRoot, "yarn.lock")) || (repoRoot != "" && fileExistsSimple(filepath.Join(repoRoot, "yarn.lock"))) {
		// Yarn Berry (v2+, `.yarnrc.yml`) supports `yarn exec`; Yarn Classic (v1) rejects `yarn exec`
		// whereas bare `yarn <bin>` works on BOTH Yarn v1 and Yarn Berry!
		if fileExistsSimple(filepath.Join(pkgRoot, ".yarnrc.yml")) || (repoRoot != "" && fileExistsSimple(filepath.Join(repoRoot, ".yarnrc.yml"))) {
			return "yarn", []string{"exec"}
		}
		return "yarn", nil
	}
	return "npx", []string{"--no-install"}
}

type parsedPkgJSON struct {
	Scripts         map[string]string `json:"scripts"`
	Dependencies    map[string]string `json:"dependencies"`
	DevDependencies map[string]string `json:"devDependencies"`
}

func readParsedPackageJSON(dir string) parsedPkgJSON {
	var out parsedPkgJSON
	if dir == "" {
		return out
	}
	raw, err := os.ReadFile(filepath.Join(dir, "package.json"))
	if err != nil {
		return out
	}
	_ = json.Unmarshal(raw, &out)
	return out
}

func (p parsedPkgJSON) hasDep(name string) bool {
	if _, ok := p.Dependencies[name]; ok {
		return true
	}
	_, ok := p.DevDependencies[name]
	return ok
}

func hasPlaywrightConfigOrDep(pkgRoot, repoRoot string) bool {
	for _, d := range []string{pkgRoot, repoRoot} {
		if d == "" {
			continue
		}
		for _, cfg := range []string{"playwright.config.ts", "playwright.config.js", "playwright.config.mjs", "playwright.config.cjs"} {
			if fileExistsSimple(filepath.Join(d, cfg)) {
				return true
			}
		}
		pj := readParsedPackageJSON(d)
		if pj.hasDep("@playwright/test") || pj.hasDep("playwright") {
			return true
		}
	}
	return false
}

func detectJSTestRunnerSpec(pkgRoot, repoRoot string) (string, []string) {
	if pkgRoot == "" {
		return "npx", []string{"--no-install", "jest"}
	}
	hasBun := fileExistsSimple(filepath.Join(pkgRoot, "bun.lock")) || fileExistsSimple(filepath.Join(pkgRoot, "bun.lockb")) ||
		(repoRoot != "" && (fileExistsSimple(filepath.Join(repoRoot, "bun.lock")) || fileExistsSimple(filepath.Join(repoRoot, "bun.lockb"))))
	hasPkgVitestCfg := hasVitestConfigInDir(pkgRoot)
	hasPkgJestCfg := fileExistsSimple(filepath.Join(pkgRoot, "jest.config.ts")) ||
		fileExistsSimple(filepath.Join(pkgRoot, "jest.config.js")) ||
		fileExistsSimple(filepath.Join(pkgRoot, "jest.config.mjs")) ||
		fileExistsSimple(filepath.Join(pkgRoot, "jest.config.cjs"))

	pj := readParsedPackageJSON(pkgRoot)
	pkgTestScript := strings.TrimSpace(pj.Scripts["test"])
	lowTestScript := strings.ToLower(pkgTestScript)
	if strings.Contains(lowTestScript, "node --test") || strings.Contains(lowTestScript, "node ") && strings.Contains(lowTestScript, "--test") {
		if nodeArgs := extractNodeTestFlags(pkgTestScript); len(nodeArgs) > 0 {
			return "node", nodeArgs
		}
		return "node", []string{"--test"}
	}
	if strings.Contains(lowTestScript, "bun test") {
		return "bun", []string{"test"}
	}
	pkgHasVitest := pj.hasDep("vitest")
	pkgHasJest := pj.hasDep("jest")
	pkgPrefersJest := hasPkgJestCfg || strings.Contains(lowTestScript, "jest") || (pkgHasJest && !pkgHasVitest)
	hasVitestCfg := hasPkgVitestCfg || (!pkgPrefersJest && repoRoot != "" && repoRoot != pkgRoot && hasVitestConfigInDir(repoRoot))
	if hasBun && !hasVitestCfg && !pkgHasVitest && !pkgHasJest {
		return "bun", []string{"test"}
	}
	isVitest := hasVitestCfg || strings.Contains(lowTestScript, "vitest") || pkgHasVitest
	if !isVitest && !pkgPrefersJest && repoRoot != "" && repoRoot != pkgRoot {
		rootPJ := readParsedPackageJSON(repoRoot)
		if rootPJ.hasDep("vitest") {
			isVitest = true
		}
	}
	runner, execPrefix := detectJSExecRunner(pkgRoot, repoRoot)
	if isVitest {
		return runner, append(slices.Clone(execPrefix), "vitest", "run")
	}
	return runner, append(slices.Clone(execPrefix), "jest")
}

// extractNodeTestFlags preserves safe runtime flags (e.g. `--experimental-strip-types`, `--import tsx`, `--loader ...`)
// from `package.json` `"test": "node --experimental-strip-types --test"` while stripping positional globs.
func extractNodeTestFlags(script string) []string {
	toks := strings.Fields(script)
	start := -1
	for i, t := range toks {
		if strings.EqualFold(t, "node") {
			start = i + 1
			break
		}
	}
	if start < 0 {
		return nil
	}
	var flags []string
	sawTest := false
	for i := start; i < len(toks); i++ {
		t := toks[i]
		if t == "&&" || t == ";" || t == "|" {
			break
		}
		if t == "--test" {
			sawTest = true
			flags = append(flags, t)
			continue
		}
		if strings.HasPrefix(t, "--experimental-") || strings.HasPrefix(t, "--enable-source-maps") ||
			strings.HasPrefix(t, "--import=") || strings.HasPrefix(t, "--loader=") || strings.HasPrefix(t, "--conditions=") {
			flags = append(flags, t)
			continue
		}
		if (t == "--import" || t == "--loader" || t == "--conditions" || t == "-r" || t == "--require") && i+1 < len(toks) {
			flags = append(flags, t, toks[i+1])
			i++
		}
	}
	if !sawTest {
		return nil
	}
	return flags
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
