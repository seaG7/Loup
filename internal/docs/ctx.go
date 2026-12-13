package docs

import (
	"cmp"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/docindex"
	"github.com/seaG7/Loup/internal/graph"
	"github.com/seaG7/Loup/internal/model"
)

// ContextOptions configures 1-shot `loup ctx <target>` output discipline.
type ContextOptions struct {
	BudgetTokens int // Default 2000 (~8000 chars); strictly enforced so directory queries never blow context!
}

// ContextSlice returns sterile, targeted graph+doc context for a file, module, symbol, route, or SQL table.
func ContextSlice(repoRoot string, g *graph.Graph, files []*astcore.FileFacts, workingFiles []string, target string) string {
	return ContextSliceWithOptions(repoRoot, g, files, workingFiles, target, ContextOptions{BudgetTokens: 2000})
}

// ContextSliceWithOptions returns 1-shot structured context with line ranges, Go struct/interface signatures,
// non-exported fallback, outgoing imports, direct dependents, paired tests, routes, SQL tables, env keys,
// and matching doc sections — strictly bounded within BudgetTokens.
func ContextSliceWithOptions(repoRoot string, g *graph.Graph, files []*astcore.FileFacts, workingFiles []string, target string, opts ContextOptions) string {
	target = strings.ReplaceAll(filepath.ToSlash(strings.TrimSpace(target)), `\`, "/")
	target = strings.TrimPrefix(target, "./")
	if target != "/" {
		target = strings.TrimSuffix(target, "/")
	}
	budgetTokens := max(200, cmp.Or(opts.BudgetTokens, 2000))
	budgetChars := budgetTokens * 4
	targetIsTest := astcore.IsTestFile(target)
	targetLower := strings.ToLower(target)

	var b strings.Builder
	fmt.Fprintf(&b, "=== LOUP CONTEXT: %s ===\n", target)

	var matchedFiles []*astcore.FileFacts
	for _, f := range files {
		if f == nil {
			continue
		}
		if !targetIsTest && astcore.IsTestFile(f.Path) {
			continue
		}
		if fileMatchesCtxTarget(f, target, targetLower) {
			matchedFiles = append(matchedFiles, f)
		}
	}

	// Rank matched files by PageRank centrality (exact match first, then highest centrality, tie-break by path).
	var centrality map[string]float64
	if g != nil {
		centrality = g.FileCentrality()
	}
	slices.SortFunc(matchedFiles, func(a, b *astcore.FileFacts) int {
		aExact := a.Path == target
		bExact := b.Path == target
		if aExact != bExact {
			if aExact {
				return -1
			}
			return 1
		}
		if c := cmp.Compare(centrality[b.Path], centrality[a.Path]); c != 0 {
			return c
		}
		return cmp.Compare(a.Path, b.Path)
	})

	// Reserve headroom for graph edges, paired tests, and doc sections so they are never starved by file listings.
	filesCharCap := max(budgetChars*65/100, 400)
	if len(matchedFiles) > 0 {
		var paths []string
		for _, f := range matchedFiles {
			paths = append(paths, f.Path)
		}

		truncatedFiles := 0
		for i, f := range matchedFiles {
			if i > 0 && b.Len() >= filesCharCap {
				truncatedFiles = len(matchedFiles) - i
				break
			}
			writeFileContextBlock(&b, f, target, filesCharCap)
		}
		if truncatedFiles > 0 {
			fmt.Fprintf(&b, "... (+%d more files truncated to fit --budget %d; narrow target path)\n", truncatedFiles, budgetTokens)
		}

		// Outgoing internal imports
		if g != nil && b.Len() < budgetChars-200 {
			outDeps := collectUniqueDeps(g, paths)
			if len(outDeps) > 0 {
				if len(outDeps) > 12 {
					outDeps = append(outDeps[:12], fmt.Sprintf("+%d more", len(outDeps)-12))
				}
				fmt.Fprintf(&b, "[Outgoing Imports] %s\n", strings.Join(outDeps, ", "))
			}
		}

		// Direct dependents (ranked by centrality!)
		if g != nil && b.Len() < budgetChars-200 {
			br := g.RankedBlastRadius(paths, 1)
			if len(br) > 0 {
				if len(br) > 12 {
					br = append(br[:12], fmt.Sprintf("+%d more", len(br)-12))
				}
				fmt.Fprintf(&b, "[Direct Dependents (1-hop)] %s\n", strings.Join(br, ", "))
			}
		}

		// Paired test files (same-package Go *_test.go, adjacent *.test.*/test_*.py/*Test.*, or tests importing target!)
		if !targetIsTest && b.Len() < budgetChars-180 {
			paired := findPairedTests(g, files, workingFiles, paths)
			if len(paired) > 0 {
				if len(paired) > 10 {
					paired = append(paired[:10], fmt.Sprintf("+%d more", len(paired)-10))
				}
				fmt.Fprintf(&b, "[Paired Tests] %s\n", strings.Join(paired, ", "))
			}
		}
	}

	// Scan only .gitignore-respected markdown files
	if b.Len() < budgetChars-120 {
		var docHits []model.DocSection
		for _, rel := range workingFiles {
			if !strings.HasSuffix(strings.ToLower(rel), ".md") || docindex.IsExcludedDocPath(rel) {
				continue
			}
			raw, err := os.ReadFile(filepath.Join(repoRoot, filepath.FromSlash(rel)))
			if err != nil {
				continue
			}
			for _, sec := range docindex.ParseMarkdown(rel, raw) {
				if sectionMatchesTarget(sec, target) {
					docHits = append(docHits, sec)
				}
			}
		}
		if len(docHits) > 0 {
			b.WriteString("[Relevant Doc Sections]\n")
			for i, sec := range docHits {
				if b.Len() >= budgetChars-80 {
					fmt.Fprintf(&b, "- ...(+%d more doc sections)\n", len(docHits)-i)
					break
				}
				fmt.Fprintf(&b, "- %s#L%d-L%d (%s, ~%d tok)\n", sec.SourceFile, sec.StartLine, sec.EndLine, sec.Heading, sec.TokenCount)
			}
		}
	}

	out := b.String()
	if len(out) > budgetChars {
		const suffix = "\n... (truncated to --budget token limit)\n"
		out = truncateUTF8Doc(out, max(0, budgetChars-len(suffix))) + suffix
	}
	return out
}

func truncateUTF8Doc(s string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	if len(s) <= maxBytes {
		return s
	}
	i := maxBytes
	for i > 0 && !utf8.RuneStart(s[i]) {
		i--
	}
	return s[:i]
}

func fileMatchesCtxTarget(f *astcore.FileFacts, target, targetLower string) bool {
	if f.Path == target || strings.HasPrefix(f.Path, target+"/") || graph.InferDomain(f.Path) == target {
		return true
	}
	for _, s := range f.Symbols {
		if s.Name == target {
			return true
		}
	}
	for _, r := range f.Routes {
		if r.Path == target || strings.EqualFold(r.Method+" "+r.Path, target) || strings.Contains(strings.ToLower(r.Path), targetLower) && strings.HasPrefix(target, "/") {
			return true
		}
	}
	for _, tbl := range f.Tables {
		if strings.EqualFold(tbl.Name, target) {
			return true
		}
	}
	for _, env := range f.EnvKeys {
		if env == target {
			return true
		}
	}
	return false
}

func writeFileContextBlock(b *strings.Builder, f *astcore.FileFacts, target string, charCap int) {
	fmt.Fprintf(b, "[File] %s (%d LOC, %s)\n", f.Path, f.LineCount, f.Lang)

	var exported, internal, exactInternal []astcore.SymbolDecl
	for _, s := range f.Symbols {
		if s.Exported {
			exported = append(exported, s)
		} else {
			internal = append(internal, s)
			if s.Name == target {
				exactInternal = append(exactInternal, s)
			}
		}
	}

	// If querying a specific internal symbol in a file that also has exports, ALWAYS show it first!
	for _, s := range exactInternal {
		if b.Len() >= charCap {
			break
		}
		writeSymLine(b, "internal", s)
	}

	shown := exported
	label := "export"
	if len(shown) == 0 && len(exactInternal) == 0 && len(internal) > 0 {
		// Non-exported fallback (e.g., cmd/loup/cmd_verify.go or private helpers) — NEVER return empty output!
		shown = internal
		label = "internal"
	}
	for i, s := range shown {
		if b.Len() >= charCap {
			fmt.Fprintf(b, "  ...(+%d more %s symbols)\n", len(shown)-i, label)
			break
		}
		writeSymLine(b, label, s)
	}

	if len(f.Routes) > 0 && b.Len() < charCap {
		var rParts []string
		for _, r := range f.Routes {
			rParts = append(rParts, fmt.Sprintf("%s %s (L%d)", r.Method, r.Path, r.Line))
		}
		fmt.Fprintf(b, "  routes: %s\n", strings.Join(rParts, ", "))
	}
	if len(f.Tables) > 0 && b.Len() < charCap {
		for _, tbl := range f.Tables {
			if len(tbl.Columns) > 0 {
				cols := tbl.Columns
				if len(cols) > 8 {
					// Full slice expression prevents mutating caller's FileFacts.Tables backing array!
					cols = append(cols[:8:8], fmt.Sprintf("+%d", len(cols)-8))
				}
				fmt.Fprintf(b, "  table %s (L%d): %s\n", tbl.Name, tbl.Line, strings.Join(cols, ", "))
			} else {
				fmt.Fprintf(b, "  table %s (L%d)\n", tbl.Name, tbl.Line)
			}
		}
	}
	if len(f.EnvKeys) > 0 && b.Len() < charCap {
		fmt.Fprintf(b, "  env: %s\n", strings.Join(f.EnvKeys, ", "))
	}
}

func writeSymLine(b *strings.Builder, label string, s astcore.SymbolDecl) {
	sig := cmp.Or(s.Signature, s.Name)
	if s.StartLine > 0 && s.EndLine >= s.StartLine {
		fmt.Fprintf(b, "  %s [%s L%d-%d]: %s\n", label, shortSymKind(s.Kind), s.StartLine, s.EndLine, sig)
	} else {
		fmt.Fprintf(b, "  %s [%s]: %s\n", label, shortSymKind(s.Kind), sig)
	}
}

func collectUniqueDeps(g *graph.Graph, matchedPaths []string) []string {
	inMatched := make(map[string]bool, len(matchedPaths))
	for _, p := range matchedPaths {
		inMatched[p] = true
	}
	seen := make(map[string]struct{})
	var out []string
	for _, p := range matchedPaths {
		for _, dep := range g.DirectDependencies(p) {
			if inMatched[dep] {
				continue
			}
			if _, dup := seen[dep]; !dup {
				seen[dep] = struct{}{}
				out = append(out, dep)
			}
		}
	}
	slices.Sort(out)
	return out
}

func findPairedTests(g *graph.Graph, files []*astcore.FileFacts, workingFiles []string, targetPaths []string) []string {
	testSet := make(map[string]struct{})
	allTestFiles := make(map[string]struct{})
	for _, f := range files {
		if f != nil && astcore.IsTestFile(f.Path) {
			allTestFiles[f.Path] = struct{}{}
		}
	}
	for _, wf := range workingFiles {
		w := filepath.ToSlash(wf)
		if astcore.IsTestFile(w) {
			allTestFiles[w] = struct{}{}
		}
	}

	targetDirs := make(map[string]bool)
	targetStems := make(map[string]bool)
	for _, tp := range targetPaths {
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

func shortSymKind(k string) string {
	switch strings.ToLower(k) {
	case "interface":
		return "iface"
	case "struct":
		return "struct"
	case "function", "func":
		return "fn"
	case "method":
		return "method"
	case "class":
		return "class"
	case "enum":
		return "enum"
	case "trait":
		return "trait"
	case "const":
		return "const"
	case "var":
		return "var"
	default:
		return cmp.Or(k, "sym")
	}
}
