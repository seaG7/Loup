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
		if astcore.IsTestFile(w) {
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
		// 1. Direct test importers in CSR graph: for Go files, prefer symbol-resolved callers over raw
		// package-wide EdgeImports so importing a package does not drag every unrelated consumer test into `go test ./...`!
		if g != nil {
			var deps []string
			if strings.HasSuffix(strings.ToLower(tp), ".go") {
				deps = g.SymbolBlastRadius([]string{tp}, 1)
			} else {
				deps = g.DirectDependents(tp)
			}
			for _, dep := range deps {
				if astcore.IsTestFile(dep) {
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
func InferTestCommands(repoRoot string, testFiles []string) []string {
	if len(testFiles) == 0 {
		return nil
	}
	goPkgs := make(map[string]struct{})
	var tsTests, pyTests, rustIntegrationTests, jvmTestClasses, dotnetTestClasses, rubyTests, phpTests []string
	hasRust := false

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
			cls := strings.TrimSuffix(path.Base(tf), path.Ext(tf))
			if cls != "" && !slices.Contains(dotnetTestClasses, cls) {
				dotnetTestClasses = append(dotnetTestClasses, cls)
			}
		case strings.HasSuffix(l, "_spec.rb"), strings.HasSuffix(l, "_test.rb"):
			rubyTests = append(rubyTests, tf)
		case strings.HasSuffix(l, "test.php"):
			phpTests = append(phpTests, tf)
		}
	}

	var cmds []string
	if len(goPkgs) > 0 {
		pkgs := make([]string, 0, len(goPkgs))
		for p := range goPkgs {
			pkgs = append(pkgs, shellQuote(p))
		}
		slices.Sort(pkgs)
		if len(pkgs) > 12 {
			pkgs = []string{"./..."}
		}
		cmds = append(cmds, "go test "+strings.Join(pkgs, " "))
	}
	if len(tsTests) > 0 {
		slices.Sort(tsTests)
		runner := detectJSTestRunner(repoRoot)
		if len(tsTests) > 8 {
			cmds = append(cmds, runner)
		} else {
			quoted := make([]string, len(tsTests))
			for i, t := range tsTests {
				quoted[i] = shellQuote(t)
			}
			cmds = append(cmds, runner+" "+strings.Join(quoted, " "))
		}
	}
	if len(pyTests) > 0 {
		slices.Sort(pyTests)
		if len(pyTests) > 8 {
			cmds = append(cmds, "pytest")
		} else {
			quoted := make([]string, len(pyTests))
			for i, t := range pyTests {
				quoted[i] = shellQuote(t)
			}
			cmds = append(cmds, "pytest "+strings.Join(quoted, " "))
		}
	}
	if hasRust {
		if len(rustIntegrationTests) > 0 && len(rustIntegrationTests) <= 4 {
			slices.Sort(rustIntegrationTests)
			var flags []string
			for _, st := range rustIntegrationTests {
				flags = append(flags, "--test "+shellQuote(st))
			}
			cmds = append(cmds, "cargo test "+strings.Join(flags, " "))
		} else {
			cmds = append(cmds, "cargo test")
		}
	}
	if len(jvmTestClasses) > 0 {
		slices.Sort(jvmTestClasses)
		cmds = append(cmds, inferJVMTestCommand(repoRoot, jvmTestClasses))
	}
	if len(dotnetTestClasses) > 0 {
		slices.Sort(dotnetTestClasses)
		if len(dotnetTestClasses) > 6 {
			cmds = append(cmds, "dotnet test")
		} else {
			var parts []string
			for _, cls := range dotnetTestClasses {
				parts = append(parts, "FullyQualifiedName~"+cls)
			}
			cmds = append(cmds, "dotnet test --filter "+shellQuote(strings.Join(parts, "|")))
		}
	}
	if len(rubyTests) > 0 {
		slices.Sort(rubyTests)
		runner := "rspec"
		if repoRoot != "" {
			if _, err := os.Stat(filepath.Join(repoRoot, "Gemfile")); err == nil {
				runner = "bundle exec rspec"
			}
		}
		if len(rubyTests) > 8 {
			cmds = append(cmds, runner)
		} else {
			quoted := make([]string, len(rubyTests))
			for i, t := range rubyTests {
				quoted[i] = shellQuote(t)
			}
			cmds = append(cmds, runner+" "+strings.Join(quoted, " "))
		}
	}
	if len(phpTests) > 0 {
		slices.Sort(phpTests)
		runner := "phpunit"
		if repoRoot != "" {
			if _, err := os.Stat(filepath.Join(repoRoot, "vendor", "bin", "phpunit")); err == nil {
				runner = "./vendor/bin/phpunit"
			}
		}
		if len(phpTests) > 8 {
			cmds = append(cmds, runner)
		} else {
			quoted := make([]string, len(phpTests))
			for i, t := range phpTests {
				quoted[i] = shellQuote(t)
			}
			cmds = append(cmds, runner+" "+strings.Join(quoted, " "))
		}
	}
	return cmds
}

func inferJVMTestCommand(repoRoot string, classes []string) string {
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
		if hasGradlew {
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
		if len(classes) > 6 {
			return bin + " test"
		}
		var flags []string
		for _, c := range classes {
			flags = append(flags, "--tests "+shellQuote("*"+c))
		}
		return bin + " test " + strings.Join(flags, " ")
	}
	if len(classes) > 8 {
		return "mvn test"
	}
	return "mvn test -Dtest=" + shellQuote(strings.Join(classes, ","))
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

func detectJSTestRunner(repoRoot string) string {
	if repoRoot != "" {
		if raw, err := os.ReadFile(filepath.Join(repoRoot, "package.json")); err == nil {
			s := strings.ToLower(string(raw))
			if strings.Contains(s, `"vitest"`) {
				return "npx vitest run"
			}
		}
	}
	return "npx jest"
}
