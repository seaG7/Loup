package main

import (
	"cmp"
	"fmt"
	"os"
	"path/filepath"

	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/seaG7/Loup/internal/analytics"
	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/gitrepo"
	"github.com/seaG7/Loup/internal/graph"
	"github.com/seaG7/Loup/internal/model"
)

var lineRangeAnchorRe = model.NewLazyRegexp(`^(?:[Ll]\d+(?:-[Ll]?\d+)?|\d+(?:-\d+)?)$`)

type symbolTarget struct {
	RelFile string
	SymName string
}

// parseSymbolTarget parses `<file>#<Symbol>` (or `#<Symbol>`) using LastIndexByte('#'),
// rejects `#L10-L20` line-range anchors (P1-1), normalizes slashes, and confines `file` inside repoRoot.
func parseSymbolTarget(repoRoot, raw string) (symbolTarget, bool) {
	trimmed := strings.TrimSpace(raw)
	idx := strings.LastIndexByte(trimmed, '#')
	if idx < 0 {
		return symbolTarget{}, false
	}
	filePart := strings.TrimSpace(trimmed[:idx])
	symPart := strings.TrimSpace(trimmed[idx+1:])
	if symPart == "" || lineRangeAnchorRe.MatchString(symPart) {
		return symbolTarget{}, false
	}
	relFile := ""
	if filePart != "" {
		norm := strings.ReplaceAll(filePart, `\`, "/")
		relFile = gitrepo.ToRepoRel(repoRoot, norm)
		if relFile == "" {
			// Also allow plain relative paths without leading ./
			relFile = strings.TrimPrefix(filepath.ToSlash(filepath.Clean(norm)), "./")
			if strings.HasPrefix(relFile, "/") || strings.HasPrefix(relFile, "../") || relFile == ".." {
				return symbolTarget{}, false
			}
		}
	}
	return symbolTarget{RelFile: relFile, SymName: symPart}, true
}

type lineRangeTarget struct {
	RelFile   string
	StartLine int
	EndLine   int
}

// parseLineRangeTarget parses `<file>#L10-L40` or `<file>#L10` (or `<file>#10-40`) for surgical range reads.
func parseLineRangeTarget(repoRoot, raw string) (lineRangeTarget, bool) {
	trimmed := strings.TrimSpace(raw)
	idx := strings.LastIndexByte(trimmed, '#')
	if idx <= 0 {
		return lineRangeTarget{}, false
	}
	filePart := strings.TrimSpace(trimmed[:idx])
	rangePart := strings.TrimSpace(trimmed[idx+1:])
	if !lineRangeAnchorRe.MatchString(rangePart) {
		return lineRangeTarget{}, false
	}
	norm := strings.ReplaceAll(filePart, `\`, "/")
	relFile := gitrepo.ToRepoRel(repoRoot, norm)
	if relFile == "" {
		relFile = strings.TrimPrefix(filepath.ToSlash(filepath.Clean(norm)), "./")
		if strings.HasPrefix(relFile, "/") || strings.HasPrefix(relFile, "../") || relFile == ".." {
			return lineRangeTarget{}, false
		}
	}
	parseNum := func(s string) int {
		s = strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(s), "L"), "l")
		n, _ := strconv.Atoi(s)
		return n
	}
	startStr, endStr, hasDash := strings.Cut(rangePart, "-")
	start := parseNum(startStr)
	if start <= 0 {
		return lineRangeTarget{}, false
	}
	end := start + 60
	if hasDash {
		end = parseNum(endStr)
	}
	if end < start {
		end = start
	}
	return lineRangeTarget{RelFile: relFile, StartLine: start, EndLine: end}, true
}

func renderLineRangeRead(repoRoot string, files []*astcore.FileFacts, target lineRangeTarget, maxLines int) (string, int, int, int, error) {
	return renderLineRangeReadWithCache(repoRoot, files, nil, target, maxLines)
}

func renderLineRangeReadWithCache(repoRoot string, files []*astcore.FileFacts, preloaded map[string][]byte, target lineRangeTarget, maxLines int) (string, int, int, int, error) {
	if maxLines <= 0 {
		maxLines = 250
	}
	maxLines = min(maxLines, 250)
	raw, ok := preloaded[target.RelFile]
	if !ok {
		root, err := os.OpenRoot(repoRoot)
		if err != nil {
			return "", 0, 0, 0, err
		}
		defer root.Close()
		var rErr error
		raw, rErr = root.ReadFile(filepath.FromSlash(target.RelFile))
		if rErr != nil {
			return "", 0, 0, 0, rErr
		}
	}
	lines := strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n")
	rawLines := len(lines)
	start := max(1, min(target.StartLine, rawLines))
	end := min(rawLines, min(target.EndLine, start+maxLines-1))

	var b strings.Builder
	fmt.Fprintf(&b, "=== %s#L%d-L%d (file: %d lines) ===\n", target.RelFile, start, end, rawLines)
	for _, f := range files {
		if f != nil && filepath.ToSlash(f.Path) == target.RelFile && len(f.Imports) > 0 {
			imps := make([]string, 0, min(len(f.Imports), 12))
			for _, imp := range f.Imports {
				if len(imps) >= 12 {
					break
				}
				imps = append(imps, imp.Target)
			}
			fmt.Fprintf(&b, "imports: %s\n", strings.Join(imps, ", "))
			break
		}
	}
	for ln := start; ln <= end; ln++ {
		fmt.Fprintf(&b, "%4d | %s\n", ln, lines[ln-1])
	}
	outLines := end - start + 1
	return b.String(), len(raw), rawLines, outLines, nil
}

type fileLineTarget struct {
	RelFile string
	Line    int
}

// parseFileLineTarget parses compiler/test error locations (`path/file.go:142` or `src/app.ts:88:12`),
// rejecting Windows drive letters without a trailing `:line` (e.g. `C:\foo.go`).
func parseFileLineTarget(repoRoot, raw string) (fileLineTarget, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || strings.ContainsRune(trimmed, '#') {
		return fileLineTarget{}, false
	}
	parts := strings.Split(trimmed, ":")
	if len(parts) < 2 {
		return fileLineTarget{}, false
	}
	// Strip optional `:col` suffix when last two segments are both positive integers (`file.ts:88:12`).
	lineIdx := len(parts) - 1
	if len(parts) >= 3 {
		if _, errCol := strconv.Atoi(parts[len(parts)-1]); errCol == nil {
			if _, errLn := strconv.Atoi(parts[len(parts)-2]); errLn == nil {
				lineIdx = len(parts) - 2
			}
		}
	}
	ln, err := strconv.Atoi(parts[lineIdx])
	if err != nil || ln <= 0 {
		return fileLineTarget{}, false
	}
	filePart := strings.Join(parts[:lineIdx], ":")
	if filePart == "" || !strings.ContainsRune(filepath.Base(filePart), '.') {
		return fileLineTarget{}, false
	}
	norm := strings.ReplaceAll(filePart, `\`, "/")
	relFile := gitrepo.ToRepoRel(repoRoot, norm)
	if relFile == "" {
		relFile = strings.TrimPrefix(filepath.ToSlash(filepath.Clean(norm)), "./")
		if strings.HasPrefix(relFile, "/") || strings.HasPrefix(relFile, "../") || relFile == ".." {
			return fileLineTarget{}, false
		}
	}
	return fileLineTarget{RelFile: relFile, Line: ln}, true
}

// renderFileLineTarget resolves `file:line` to its enclosing AST symbol body (plus imports) when available,
// or falls back cleanly to a ±25-line surgical window centered on `line`.
func renderFileLineTarget(repoRoot string, files []*astcore.FileFacts, target fileLineTarget, maxLines int) (string, int, int, int, error) {
	return renderFileLineTargetWithCache(repoRoot, files, nil, target, maxLines)
}

func renderFileLineTargetWithCache(repoRoot string, files []*astcore.FileFacts, preloaded map[string][]byte, target fileLineTarget, maxLines int) (string, int, int, int, error) {
	var bestSym *astcore.SymbolDecl
	for _, f := range files {
		if f == nil || filepath.ToSlash(f.Path) != target.RelFile {
			continue
		}
		for i := range f.Symbols {
			s := &f.Symbols[i]
			if s.StartLine <= target.Line && s.EndLine >= target.Line {
				if bestSym == nil || (s.EndLine-s.StartLine) < (bestSym.EndLine-bestSym.StartLine) {
					bestSym = s
				}
			}
		}
		break
	}
	if bestSym != nil && bestSym.Name != "" {
		symName := bestSym.Name
		if bestSym.ParentSym != "" && !strings.Contains(symName, ".") {
			symName = bestSym.ParentSym + "." + symName
		}
		return renderSymbolReadBatchWithCache(repoRoot, files, preloaded, []symbolTarget{{RelFile: target.RelFile, SymName: symName}}, 0, maxLines, true, false)
	}
	return renderLineRangeReadWithCache(repoRoot, files, preloaded, lineRangeTarget{
		RelFile:   target.RelFile,
		StartLine: max(1, target.Line-25),
		EndLine:   target.Line + 25,
	}, maxLines)
}

func allTargetsAreSymbols(repoRoot string, args []string) ([]symbolTarget, bool) {
	if len(args) == 0 {
		return nil, false
	}
	out := make([]symbolTarget, 0, len(args))
	for _, a := range args {
		st, ok := parseSymbolTarget(repoRoot, a)
		if !ok {
			return nil, false
		}
		out = append(out, st)
	}
	return out, true
}

// renderSymbolReadBatch reads 1..6 symbols surgically via os.OpenRoot (symlink-safe!) with compact
// 1-line imports summary and paginated AST bodies. Lists all ambiguous matches instead of guessing (P1-1).
func renderSymbolReadBatch(
	repoRoot string,
	files []*astcore.FileFacts,
	targets []symbolTarget,
	offsetLine, maxLines int,
	includeImports bool,
	isMCP bool,
) (rendered string, rawBytes int, rawLines int, totalOutLines int, err error) {
	return renderSymbolReadBatchWithCache(repoRoot, files, nil, targets, offsetLine, maxLines, includeImports, isMCP)
}

func renderSymbolReadBatchWithCache(
	repoRoot string,
	files []*astcore.FileFacts,
	preloaded map[string][]byte,
	targets []symbolTarget,
	offsetLine, maxLines int,
	includeImports bool,
	isMCP bool,
) (rendered string, rawBytes int, rawLines int, totalOutLines int, err error) {
	if len(targets) == 0 {
		return "", 0, 0, 0, fmt.Errorf("at least one file#Symbol target is required")
	}
	if len(targets) > 6 {
		targets = targets[:6]
	}
	if maxLines <= 0 {
		maxLines = 250
	}
	maxLines = min(maxLines, 250)

	var root *os.Root
	defer func() {
		if root != nil {
			_ = root.Close()
		}
	}()
	readTargetFile := func(rel string) ([]byte, error) {
		if raw, ok := preloaded[rel]; ok {
			return raw, nil
		}
		if root == nil {
			var openErr error
			root, openErr = os.OpenRoot(repoRoot)
			if openErr != nil {
				return nil, openErr
			}
		}
		return root.ReadFile(filepath.FromSlash(rel))
	}

	type symMatch struct {
		file *astcore.FileFacts
		sym  *astcore.SymbolDecl
	}
	rawCache := make(map[string][]byte)
	linesCache := make(map[string][]string)
	var b strings.Builder

	for ti, t := range targets {
		if ti > 0 {
			b.WriteByte('\n')
		}
		var matches []symMatch
		for _, f := range files {
			if f == nil || (t.RelFile != "" && f.Path != t.RelFile) {
				continue
			}
			for i := range f.Symbols {
				s := &f.Symbols[i]
				qual := s.Name
				if s.ParentSym != "" && !strings.Contains(s.Name, ".") {
					qual = s.ParentSym + "." + s.Name
				}
				if s.Name == t.SymName || qual == t.SymName || strings.HasSuffix(qual, "."+t.SymName) {
					matches = append(matches, symMatch{file: f, sym: s})
				}
			}
		}
		if len(matches) == 0 {
			if t.RelFile != "" {
				fmt.Fprintf(&b, "Symbol %q not found in %s.\n", t.SymName, t.RelFile)
			} else {
				fmt.Fprintf(&b, "Symbol %q not found.\n", t.SymName)
			}
			continue
		}
		// P1-1: Disambiguate whenever >1 symbol matches (even inside the same file, e.g. overloaded methods/structs!).
		if len(matches) > 1 {
			exact := make([]symMatch, 0, len(matches))
			for _, m := range matches {
				qual := m.sym.Name
				if m.sym.ParentSym != "" && !strings.Contains(m.sym.Name, ".") {
					qual = m.sym.ParentSym + "." + m.sym.Name
				}
				if qual == t.SymName || (t.RelFile != "" && m.sym.Name == t.SymName && m.sym.ParentSym == "") {
					exact = append(exact, m)
				}
			}
			if len(exact) == 1 {
				matches = exact
			} else {
				fmt.Fprintf(&b, "Multiple symbols match %q (%d matches); qualify as <file>#<Parent.Method>:\n", t.SymName, len(matches))
				for _, m := range matches[:min(15, len(matches))] {
					qual := m.sym.Name
					if m.sym.ParentSym != "" && !strings.Contains(m.sym.Name, ".") {
						qual = m.sym.ParentSym + "." + m.sym.Name
					}
					fmt.Fprintf(&b, "- %s#%s (L%d-L%d, %s): %s\n", m.file.Path, qual, m.sym.StartLine, m.sym.EndLine, m.sym.Kind, cmp.Or(m.sym.Signature, qual))
				}
				continue
			}
		}

		targetFile := matches[0].file
		targetSym := matches[0].sym
		lines, cached := linesCache[targetFile.Path]
		if !cached {
			raw, rErr := readTargetFile(targetFile.Path)
			if rErr != nil {
				return "", 0, 0, 0, rErr
			}
			rawCache[targetFile.Path] = raw
			rawBytes += len(raw)
			lines = strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n")
			rawLines += len(lines)
			linesCache[targetFile.Path] = lines
		}

		symStart := max(1, targetSym.StartLine)
		symEnd := min(len(lines), max(symStart, targetSym.EndLine))
		sl := symStart
		if offsetLine > sl {
			sl = min(offsetLine, symEnd)
		}
		el := min(symEnd, sl+maxLines-1)
		fmt.Fprintf(&b, "=== %s#%s (L%d-L%d of L%d-L%d) ===\n", targetFile.Path, targetSym.Name, sl, el, symStart, symEnd)
		if includeImports && len(targetFile.Imports) > 0 {
			imps := make([]string, 0, min(len(targetFile.Imports), 10))
			seenImp := make(map[string]bool)
			for _, imp := range targetFile.Imports {
				if imp.Target != "" && !seenImp[imp.Target] {
					seenImp[imp.Target] = true
					imps = append(imps, imp.Target)
					if len(imps) >= 10 {
						break
					}
				}
			}
			if len(imps) > 0 {
				more := ""
				if len(targetFile.Imports) > len(imps) {
					more = fmt.Sprintf(" (+%d)", len(targetFile.Imports)-len(imps))
				}
				fmt.Fprintf(&b, "Imports: %s%s\n", strings.Join(imps, ", "), more)
			}
		}
		for ln := sl; ln <= el; ln++ {
			fmt.Fprintf(&b, "%4d | %s\n", ln, lines[ln-1])
		}
		totalOutLines += el - sl + 1
		if el < symEnd {
			_ = isMCP
			fmt.Fprintf(&b, "... (%d more lines; run `loup ctx %s#%s --offset %d` to continue)\n",
				symEnd-el, targetFile.Path, targetSym.Name, el+1)
		}
	}
	return b.String(), rawBytes, rawLines, totalOutLines, nil
}

// renderSymbolRefs lists symbol-resolved 1-hop callers & references across the CSR graph.
func renderSymbolRefs(g *graph.Graph, files []*astcore.FileFacts, filesByPath map[string]*astcore.FileFacts, relFile, symName string) string {
	return renderSymbolRefsDepth(g, files, filesByPath, relFile, symName, 1)
}

// renderSymbolRefsDepth lists symbol-resolved incoming callers up to `depth` (1..4) hops,
// matching `ParentSym.Method` cleanly as well as bare symbol names.
func renderSymbolRefsDepth(g *graph.Graph, files []*astcore.FileFacts, filesByPath map[string]*astcore.FileFacts, relFile, symName string, depth int) string {
	depth = min(max(depth, 1), 4)
	type refTarget struct {
		file string
		sym  string
	}
	canonicalSymName := func(s astcore.SymbolDecl) string {
		if s.ParentSym != "" && !strings.Contains(s.Name, ".") {
			return s.ParentSym + "." + s.Name
		}
		return s.Name
	}
	matchesSym := func(s astcore.SymbolDecl) bool {
		qual := canonicalSymName(s)
		return s.Name == symName || qual == symName || strings.HasSuffix(qual, "."+symName)
	}
	var targets []refTarget
	if relFile != "" {
		matchedCanonical := false
		if ff := filesByPath[relFile]; ff != nil {
			for _, s := range ff.Symbols {
				if matchesSym(s) {
					targets = append(targets, refTarget{file: relFile, sym: canonicalSymName(s)})
					matchedCanonical = true
				}
			}
		}
		if !matchedCanonical && g != nil {
			for _, sn := range g.FindSymbolNodes(relFile, symName) {
				targets = append(targets, refTarget{file: sn.File, sym: sn.Name})
				matchedCanonical = true
			}
		}
		if !matchedCanonical {
			targets = append(targets, refTarget{file: relFile, sym: symName})
		}
	} else {
		seenTgt := make(map[refTarget]bool)
		for _, f := range files {
			if f == nil {
				continue
			}
			for _, s := range f.Symbols {
				if matchesSym(s) {
					rt := refTarget{file: f.Path, sym: canonicalSymName(s)}
					if !seenTgt[rt] {
						seenTgt[rt] = true
						targets = append(targets, rt)
					}
				}
			}
		}
		if g != nil {
			for _, sn := range g.FindSymbolNodes("", symName) {
				rt := refTarget{file: sn.File, sym: sn.Name}
				if !seenTgt[rt] {
					seenTgt[rt] = true
					targets = append(targets, rt)
				}
			}
		}
	}
	if len(targets) == 0 {
		return fmt.Sprintf("No symbol %q found.\n", symName)
	}
	var b strings.Builder
	total := 0
	for _, mt := range targets[:min(5, len(targets))] {
		if depth <= 1 {
			callers := g.CallersOfSymbol(mt.file, mt.sym)
			fmt.Fprintf(&b, "=== REFS TO %s#%s (%d caller(s)) ===\n", mt.file, mt.sym, len(callers))
			for _, c := range callers[:min(25, len(callers))] {
				enc := ""
				if c.CallerSym != "" {
					enc = " in " + c.CallerSym
				}
				fmt.Fprintf(&b, "- %s:%d%s [%s, conf=%s]\n", c.CallerFile, c.Line, enc, c.Kind, c.Confidence.Label())
				total++
			}
		} else {
			hops := g.CallersOfSymbolMultiHop(mt.file, mt.sym, depth)
			fmt.Fprintf(&b, "=== REFS TO %s#%s (depth <= %d, %d edge(s)) ===\n", mt.file, mt.sym, depth, len(hops))
			for _, h := range hops[:min(40, len(hops))] {
				enc := ""
				if h.CallerSym != "" {
					enc = " in " + h.CallerSym
				}
				fmt.Fprintf(&b, "  [d=%d] %s:%d%s -> %s#%s [%s, conf=%s]\n", h.Depth, h.CallerFile, h.Line, enc, h.CalleeFile, h.CalleeSym, h.Kind, h.Confidence.Label())
				total++
			}
		}
	}
	if total == 0 {
		b.WriteString("(0 resolved callers)\n")
	}
	seenSurf := make(map[string]bool)
	for _, mt := range targets[:min(5, len(targets))] {
		if seenSurf[mt.file] {
			continue
		}
		seenSurf[mt.file] = true
		if surf := formatFileSurfaceSummary(filesByPath[mt.file]); surf != "" {
			fmt.Fprintf(&b, "Surface (%s): %s\n", mt.file, surf)
		}
	}
	return b.String()
}

// renderSymbolImpls lists concrete types implementing/extending an interface or base class.
func renderSymbolImpls(g *graph.Graph, files []*astcore.FileFacts, filesByPath map[string]*astcore.FileFacts, relFile, symName string) string {
	impls := g.ImplementorsOf(relFile, symName)
	label := symName
	if relFile != "" {
		label = relFile + "#" + symName
	}
	var b strings.Builder
	fmt.Fprintf(&b, "=== IMPLEMENTORS OF %s (%d) ===\n", label, len(impls))
	if len(impls) == 0 {
		b.WriteString("(0 resolved implementors)\n")
		return b.String()
	}
	for _, im := range impls[:min(30, len(impls))] {
		fmt.Fprintf(&b, "- %s#%s (L%d, conf=%s)\n", im.File, im.Name, im.Line, im.Confidence.Label())
	}
	return b.String()
}

// renderSymbolTrace traces outgoing call chains from a symbol up to `depth` hops.
func renderSymbolTrace(g *graph.Graph, files []*astcore.FileFacts, relFile, symName string, depth int) string {
	startFile := relFile
	startSym := strings.TrimSpace(symName)
	canonicalSymName := func(s astcore.SymbolDecl) string {
		if s.ParentSym != "" && !strings.Contains(s.Name, ".") {
			return s.ParentSym + "." + s.Name
		}
		return s.Name
	}
	if startFile == "" {
		for _, f := range files {
			if f == nil {
				continue
			}
			for _, s := range f.Symbols {
				qual := canonicalSymName(s)
				if s.Name == startSym || qual == startSym || strings.HasSuffix(qual, "."+startSym) {
					startFile = f.Path
					startSym = qual
					break
				}
			}
			if startFile != "" {
				break
			}
		}
		if startFile == "" && g != nil {
			if sn := g.FindSymbolNodes("", startSym); len(sn) > 0 {
				startFile = sn[0].File
				startSym = sn[0].Name
			}
		}
	} else {
		matched := false
		for _, f := range files {
			if f == nil || f.Path != startFile {
				continue
			}
			for _, s := range f.Symbols {
				qual := canonicalSymName(s)
				if s.Name == startSym || qual == startSym || strings.HasSuffix(qual, "."+startSym) {
					startSym = qual
					matched = true
					break
				}
			}
			break
		}
		if !matched && g != nil {
			if sn := g.FindSymbolNodes(startFile, startSym); len(sn) > 0 {
				startSym = sn[0].Name
			}
		}
	}
	depth = min(max(cmp.Or(depth, 4), 1), 6)
	edges := g.TraceSymbolFlow(startFile, startSym, depth)
	if len(edges) == 0 {
		return fmt.Sprintf("No outgoing call chain resolved from %s#%s.\n", startFile, startSym)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "=== CALL TRACE: %s#%s (depth <= %d) ===\n", startFile, startSym, depth)
	for _, e := range edges {
		fmt.Fprintf(&b, "  [d=%d] %s#%s -> %s#%s (%s)\n", e.Depth, e.FromFile, e.FromSym, e.ToFile, e.ToSym, e.Confidence.Label())
	}
	for _, f := range files {
		if f != nil && f.Path == startFile {
			if surf := formatFileSurfaceSummary(f); surf != "" {
				fmt.Fprintf(&b, "Surface (%s): %s\n", startFile, surf)
			}
			break
		}
	}
	return b.String()
}

func dedupSymbolCallers(in []graph.SymbolCaller) []graph.SymbolCaller {
	if len(in) <= 1 {
		return slices.Clone(in)
	}
	type key struct {
		file string
		line int
	}
	seen := make(map[key]bool, len(in))
	out := make([]graph.SymbolCaller, 0, len(in))
	for _, c := range in {
		k := key{file: c.CallerFile, line: c.Line}
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, c)
	}
	return out
}

func readCallSiteLinePreview(repoRoot, relFile string, lineNum int) string {
	return readCallSiteLinePreviewCached(repoRoot, relFile, lineNum, nil)
}

func readCallSiteLinePreviewCached(repoRoot, relFile string, lineNum int, cache map[string][]string) string {
	if repoRoot == "" || relFile == "" || lineNum <= 0 {
		return ""
	}
	rel := filepath.ToSlash(strings.TrimPrefix(filepath.Clean(relFile), "./"))
	if !filepath.IsLocal(filepath.FromSlash(rel)) {
		return ""
	}
	var lines []string
	var ok bool
	if cache != nil {
		lines, ok = cache[rel]
	}
	if !ok {
		root, err := os.OpenRoot(repoRoot)
		if err != nil {
			return ""
		}
		raw, rErr := root.ReadFile(filepath.FromSlash(rel))
		_ = root.Close()
		if rErr != nil || len(raw) == 0 || len(raw) > 1024*1024 {
			if cache != nil {
				cache[rel] = nil
			}
			return ""
		}
		lines = strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n")
		if cache != nil {
			cache[rel] = lines
		}
	}
	if lineNum > len(lines) {
		return ""
	}
	tr := strings.TrimSpace(lines[lineNum-1])
	if rs := []rune(tr); len(rs) > 96 {
		tr = string(rs[:93]) + "..."
	}
	return tr
}

func formatFileSurfaceSummary(f *astcore.FileFacts) string {
	if f == nil {
		return ""
	}
	var parts []string
	if len(f.Routes) > 0 {
		rs := make([]string, 0, min(4, len(f.Routes)))
		for _, r := range f.Routes[:min(4, len(f.Routes))] {
			rs = append(rs, strings.TrimSpace(r.Method+" "+r.Path))
		}
		if len(f.Routes) > 4 {
			rs = append(rs, fmt.Sprintf("+%d", len(f.Routes)-4))
		}
		parts = append(parts, "routes=["+strings.Join(rs, ", ")+"]")
	}
	if len(f.Tables) > 0 {
		ts := make([]string, 0, min(4, len(f.Tables)))
		for _, t := range f.Tables[:min(4, len(f.Tables))] {
			ts = append(ts, t.Name)
		}
		if len(f.Tables) > 4 {
			ts = append(ts, fmt.Sprintf("+%d", len(f.Tables)-4))
		}
		parts = append(parts, "tables=["+strings.Join(ts, ", ")+"]")
	}
	if len(f.EnvKeys) > 0 {
		es := f.EnvKeys[:min(5, len(f.EnvKeys))]
		extra := ""
		if len(f.EnvKeys) > 5 {
			extra = fmt.Sprintf(", +%d", len(f.EnvKeys)-5)
		}
		parts = append(parts, "env=["+strings.Join(es, ", ")+extra+"]")
	}
	return strings.Join(parts, " | ")
}

func recordSymbolReadSavings(runsDir, branch, headSHA, source, cmdClass string, rawBytes, rawLines int, rendered string, outLines, offsetLine int, metaOpt ...cmdTelemetryMeta) {
	if runsDir == "" || len(rendered) == 0 {
		return
	}
	var meta cmdTelemetryMeta
	if len(metaOpt) > 0 {
		meta = metaOpt[0]
	}
	cacheHits, cacheMisses, cacheByKind, indexPhases := consumeLastIndexTelemetry()
	// Never double-credit full-file savings on paginated `--offset` follow-up reads!
	saved := 0
	if offsetLine <= 1 && rawBytes > len(rendered) {
		saved = (rawBytes - len(rendered)) / 4
	}
	if rawLines <= 0 {
		rawLines = max(outLines, rawBytes/40)
	}
	_ = analytics.AppendRunEvent(runsDir, model.CommitRunEvent{
		SchemaVersion:    1,
		Timestamp:        time.Now().UTC(),
		Branch:           branch,
		CommitSHA:        headSHA,
		Source:           source,
		CmdClass:         cmdClass,
		Passed:           true,
		DigestRawLines:   rawLines,
		DigestOutLines:   max(1, outLines),
		TokensSavedEst:   saved,
		DurationMs:       meta.DurationMs,
		PhaseMs:          mergePhaseMaps(indexPhases, meta.PhaseMs),
		CacheHits:        cacheHits,
		CacheMisses:      cacheMisses,
		CacheStatsByKind: cacheByKind,
		BudgetTokens:     meta.BudgetTokens,
		Truncated:        meta.Truncated,
	})
}

func buildFilesByPathMap(files []*astcore.FileFacts) map[string]*astcore.FileFacts {
	out := make(map[string]*astcore.FileFacts, len(files))
	for _, f := range files {
		if f != nil {
			out[f.Path] = f
		}
	}
	return out
}

func sortSymbolMatchesByFile(files []*astcore.FileFacts) []*astcore.FileFacts {
	cp := slices.Clone(files)
	slices.SortFunc(cp, func(a, b *astcore.FileFacts) int {
		if a == nil || b == nil {
			return 0
		}
		return cmp.Compare(a.Path, b.Path)
	})
	return cp
}
