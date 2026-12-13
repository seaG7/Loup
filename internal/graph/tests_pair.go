package graph

import (
	"os"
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
	testSet := make(map[string]struct{})
	allTestFiles := make(map[string]struct{})
	for _, f := range files {
		if f != nil && astcore.IsTestFile(f.Path) {
			allTestFiles[f.Path] = struct{}{}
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
				testSet[tp] = struct{}{}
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
		// 1. Direct test importers in CSR graph
		if g != nil {
			for _, dep := range g.DirectDependents(tp) {
				if astcore.IsTestFile(dep) {
					testSet[dep] = struct{}{}
				}
			}
		}
	}

	// 2. Same-directory tests (e.g., Go `*_test.go`, colocated `foo.test.ts`) + stem-matched tests (`tests/test_foo.py`, `FooTest.java`)
	for tf := range allTestFiles {
		tDir := path.Dir(tf)
		tBase := strings.ToLower(path.Base(tf))
		if targetDirs[tDir] {
			testSet[tf] = struct{}{}
			continue
		}
		tStem := normalizeTestStem(tBase)
		if tStem != "" && targetStems[tStem] {
			testSet[tf] = struct{}{}
		}
	}

	out := make([]string, 0, len(testSet))
	for tf := range testSet {
		out = append(out, tf)
	}
	slices.Sort(out)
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
	var tsTests, pyTests, rustIntegrationTests []string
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
			strings.HasSuffix(l, ".spec.js"), strings.HasSuffix(l, ".spec.jsx"):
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
	return cmds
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
