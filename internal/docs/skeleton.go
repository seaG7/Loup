package docs

import (
	"cmp"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/docindex"
	"github.com/seaG7/Loup/internal/graph"
)

// isAlwaysLoadedAgentContextFile returns true for root agent instruction/rule files that coding
// harnesses already inject at session startup (re-injecting them as `[KB Note]` wastes tokens).
func isAlwaysLoadedAgentContextFile(rel string) bool {
	norm := strings.TrimPrefix(strings.ReplaceAll(rel, `\`, "/"), "./")
	low := strings.ToLower(norm)
	switch low {
	case "agents.md", "claude.md", "gemini.md", ".cursorrules", ".github/copilot-instructions.md":
		return true
	}
	return strings.HasPrefix(low, ".claude/rules/") ||
		strings.HasPrefix(low, ".agents/rules/") ||
		strings.HasPrefix(low, ".cursor/rules/")
}

// summaryDuplicatesBody reports whether a KB note's Summary is already repeated verbatim at the
// beginning of its body preview (ignoring minor markdown punctuation/bolding).
func summaryDuplicatesBody(summary, bodyPreview string) bool {
	norm := func(s string) string {
		s = strings.TrimSpace(s)
		s = strings.TrimSuffix(s, "...")
		s = strings.NewReplacer("**", "", "__", "", "`", "", "\r", "", "\n", " ").Replace(s)
		return strings.ToLower(strings.Join(strings.Fields(s), " "))
	}
	ns := norm(summary)
	nb := norm(bodyPreview)
	if len(ns) < 16 || len(nb) < min(len(ns), 48) {
		return false
	}
	cmpLen := min(len(ns), 48)
	return ns[:cmpLen] == nb[:cmpLen]
}

// writeFileSkeletonBlockHunkScoped renders ONLY the symbols overlapping modified diff lines
// (plus their enclosing ParentSym class/struct/interface container) for large files in `loup ctx --diff`,
// avoiding dumping hundreds of untouched top-of-file symbols on a 15-line function edit!
func writeFileSkeletonBlockHunkScoped(b *strings.Builder, f *astcore.FileFacts, changedLines map[int]bool, charCap int, maxSyms int) {
	symHitsChanged := func(s astcore.SymbolDecl) bool {
		if s.StartLine <= 0 {
			return false
		}
		end := max(s.EndLine, s.StartLine)
		for ln := range changedLines {
			if ln >= s.StartLine && ln <= end {
				return true
			}
		}
		return false
	}

	parentByName := make(map[string]astcore.SymbolDecl)
	for _, s := range f.Symbols {
		if s.ParentSym == "" && s.Name != "" {
			parentByName[s.Name] = s
		}
	}
	neededParents := make(map[string]bool)
	touchedMethodsByParent := make(map[string][]astcore.SymbolDecl)
	var touchedTop []astcore.SymbolDecl
	for _, s := range f.Symbols {
		if !symHitsChanged(s) {
			continue
		}
		if s.ParentSym != "" {
			neededParents[s.ParentSym] = true
			touchedMethodsByParent[s.ParentSym] = append(touchedMethodsByParent[s.ParentSym], s)
		} else {
			touchedTop = append(touchedTop, s)
		}
	}
	if len(touchedTop) == 0 && len(neededParents) == 0 {
		// Fallback to compact non-hunk skeleton BEFORE writing any header (zero duplicate `[File]` headers!).
		writeFileSkeletonBlock(b, f, "", charCap, max(4, maxSyms))
		return
	}

	health := astcore.ComputeFileHealth(f)
	healthTag := ""
	if health.Score < 7.5 {
		healthTag = fmt.Sprintf(", health=%.1f", health.Score)
	}
	fmt.Fprintf(b, "[File] %s (%d LOC, %s%s, hunk-scoped)\n", f.Path, f.LineCount, f.Lang, healthTag)

	emittedParents := make(map[string]bool)
	emitted := 0
	for _, s := range touchedTop {
		if b.Len() >= charCap || (maxSyms > 0 && emitted >= maxSyms) {
			break
		}
		lbl := "internal"
		if s.Exported {
			lbl = "export"
		}
		writeSkeletonSymLine(b, "  ", lbl, s)
		emitted++
		emittedParents[s.Name] = true
		for _, m := range touchedMethodsByParent[s.Name] {
			if b.Len() >= charCap || (maxSyms > 0 && emitted >= maxSyms) {
				break
			}
			mlbl := "internal"
			if m.Exported {
				mlbl = "export"
			}
			writeSkeletonSymLine(b, "    ", mlbl, m)
			emitted++
		}
	}
	// Emit any enclosing parent headers whose child method was modified without modifying the parent header itself.
	parentNames := make([]string, 0, len(neededParents))
	for pn := range neededParents {
		if !emittedParents[pn] {
			parentNames = append(parentNames, pn)
		}
	}
	slices.Sort(parentNames)
	for _, pn := range parentNames {
		if b.Len() >= charCap || (maxSyms > 0 && emitted >= maxSyms) {
			break
		}
		if p, ok := parentByName[pn]; ok {
			lbl := "internal"
			if p.Exported {
				lbl = "export"
			}
			writeSkeletonSymLine(b, "  ", lbl, p)
			emitted++
		}
		for _, m := range touchedMethodsByParent[pn] {
			if b.Len() >= charCap || (maxSyms > 0 && emitted >= maxSyms) {
				break
			}
			mlbl := "internal"
			if m.Exported {
				mlbl = "export"
			}
			writeSkeletonSymLine(b, "    ", mlbl, m)
			emitted++
		}
	}
	if untouched := len(f.Symbols) - emitted; untouched > 0 && b.Len() < charCap-40 {
		fmt.Fprintf(b, "  ...(%d untouched symbols omitted)\n", untouched)
	}
}

// writeFileSkeletonBlock renders a TreeContext-style AST code skeleton for a file:
// groups methods under their ParentSym container, surfaces DocSummary & [DEPRECATED] tags,
// and elides bodies with line ranges so agents see class/struct structure without reading the whole file.
func writeFileSkeletonBlock(b *strings.Builder, f *astcore.FileFacts, target string, charCap int, maxSyms int) {
	writeFileSkeletonBlockLazy(b, "", f, target, charCap, maxSyms, nil)
}

// writeFileSkeletonBlockLazy renders the file skeleton AND (when repoRoot != "" and *memberBudget > 0)
// lazily extracts Aider-style AST-elided struct/interface/enum/class member declarations directly from disk
// via os.OpenRoot for the top primary files (zero facts.cbor.zst bloat, capped at <=8 members/type!).
func writeFileSkeletonBlockLazy(b *strings.Builder, repoRoot string, f *astcore.FileFacts, target string, charCap int, maxSyms int, memberBudget *int) {
	health := astcore.ComputeFileHealth(f)
	healthTag := ""
	if health.Score < 7.5 {
		healthTag = fmt.Sprintf(", health=%.1f", health.Score)
	}
	fmt.Fprintf(b, "[File] %s (%d LOC, %s%s)\n", f.Path, f.LineCount, f.Lang, healthTag)

	var lazyLines []string
	if repoRoot != "" && memberBudget != nil && *memberBudget > 80 {
		lazyLines = loadLazyFileLines(repoRoot, f.Path)
	}

	var exported, internal, exactInternal []astcore.SymbolDecl
	for _, s := range f.Symbols {
		if s.Exported {
			exported = append(exported, s)
		} else {
			internal = append(internal, s)
			if s.Name == target || strings.HasSuffix(s.Name, "."+target) {
				exactInternal = append(exactInternal, s)
			}
		}
	}

	for _, s := range exactInternal {
		if b.Len() >= charCap {
			break
		}
		writeSkeletonSymLine(b, "  ", "internal", s)
	}

	shown := exported
	label := "export"
	if len(shown) == 0 && len(exactInternal) == 0 && len(internal) > 0 {
		shown = internal
		label = "internal"
	}

	// Group methods by ParentSym so classes/structs render hierarchically!
	methodsByParent := make(map[string][]astcore.SymbolDecl)
	parentExists := make(map[string]bool)
	for _, s := range shown {
		if s.ParentSym == "" {
			parentExists[s.Name] = true
		}
	}
	var topLevel []astcore.SymbolDecl
	for _, s := range shown {
		if s.ParentSym != "" && parentExists[s.ParentSym] {
			methodsByParent[s.ParentSym] = append(methodsByParent[s.ParentSym], s)
		} else {
			topLevel = append(topLevel, s)
		}
	}

	emitted := 0
	for i, s := range topLevel {
		if b.Len() >= charCap || (maxSyms > 0 && emitted >= maxSyms) {
			fmt.Fprintf(b, "  ...(+%d more %s symbols)\n", len(topLevel)-i, label)
			break
		}
		writeSkeletonSymLine(b, "  ", label, s)
		emitted++
		if len(lazyLines) > 0 && memberBudget != nil && *memberBudget > 60 && b.Len() < charCap-60 && isElidableContainerKind(s.Kind) {
			// Skip Go structs/interfaces whose compact signature ALREADY embeds exported fields (`type Foo struct { ... }`)!
			if !(f.Lang == astcore.LangGo && strings.Contains(s.Signature, "{")) {
				// Methods never live inside `enum` bodies, nor inside Go/Rust `struct` bodies!
				skipMethods := len(methodsByParent[s.Name]) > 0 &&
					s.Kind != "enum" &&
					!(s.Kind == "struct" && (f.Lang == astcore.LangGo || f.Lang == astcore.LangRust))
				writeLazyContainerMembers(b, lazyLines, f.Lang, s, charCap, memberBudget, skipMethods)
			}
		}
		if kids := methodsByParent[s.Name]; len(kids) > 0 {
			for j, m := range kids {
				if b.Len() >= charCap || (maxSyms > 0 && emitted >= maxSyms) {
					fmt.Fprintf(b, "    ...(+%d more methods on %s)\n", len(kids)-j, s.Name)
					break
				}
				writeSkeletonSymLine(b, "    ", label, m)
				emitted++
			}
		}
	}

	for _, r := range f.Routes {
		if b.Len() >= charCap {
			break
		}
		fmt.Fprintf(b, "  route %s %s (L%d)\n", r.Method, r.Path, r.Line)
	}
	for _, tbl := range f.Tables {
		if b.Len() >= charCap {
			break
		}
		if len(tbl.Columns) > 0 {
			cols := tbl.Columns
			if len(cols) > 10 {
				cols = append(cols[:10:10], fmt.Sprintf("+%d", len(cols)-10))
			}
			fmt.Fprintf(b, "  table %s (L%d): %s\n", tbl.Name, tbl.Line, strings.Join(cols, ", "))
		} else {
			fmt.Fprintf(b, "  table %s (L%d)\n", tbl.Name, tbl.Line)
		}
	}
	if len(f.EnvKeys) > 0 && b.Len() < charCap {
		shownEnv := f.EnvKeys
		if len(shownEnv) > 10 {
			shownEnv = append(shownEnv[:10:10], fmt.Sprintf("+%d", len(f.EnvKeys)-10))
		}
		fmt.Fprintf(b, "  env: %s\n", strings.Join(shownEnv, ", "))
	}
}

func writeSkeletonSymLine(b *strings.Builder, indent, label string, s astcore.SymbolDecl) {
	sig := s.Signature
	if sig == "" {
		sig = s.Kind + " " + s.Name
	}
	kind := shortSymKind(s.Kind)
	depTag := ""
	if s.Deprecated {
		depTag = " [DEPRECATED]"
	}
	docTag := ""
	if s.DocSummary != "" && len(sig) < 120 {
		docTag = " // " + truncateUTF8Doc(s.DocSummary, 80)
	}
	if s.StartLine > 0 && s.EndLine >= s.StartLine {
		fmt.Fprintf(b, "%s%s [%s L%d-%d]%s: %s%s\n", indent, label, kind, s.StartLine, s.EndLine, depTag, sig, docTag)
	} else {
		fmt.Fprintf(b, "%s%s [%s]%s: %s%s\n", indent, label, kind, depTag, sig, docTag)
	}
}

func isElidableContainerKind(kind string) bool {
	switch strings.ToLower(kind) {
	case "struct", "interface", "enum", "trait", "class", "type":
		return true
	}
	return false
}

func loadLazyFileLines(repoRoot, relPath string) []string {
	rel := filepath.ToSlash(relPath)
	if !filepath.IsLocal(filepath.FromSlash(rel)) {
		return nil
	}
	if info, err := os.Lstat(filepath.Join(repoRoot, filepath.FromSlash(rel))); err != nil || info.Mode()&os.ModeSymlink != 0 || info.Size() > 512*1024 {
		return nil
	}
	root, err := os.OpenRoot(repoRoot)
	if err != nil {
		return nil
	}
	defer root.Close()
	raw, err := root.ReadFile(rel)
	if err != nil || len(raw) == 0 {
		return nil
	}
	return strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n")
}

// writeLazyContainerMembers extracts up to 8 top-level member lines (struct fields, interface methods,
// enum variants, Python class attributes) from a container's StartLine..EndLine span with body elision.
// When skipMethods is true, method declarations already emitted via methodsByParent are skipped to avoid duplication.
func writeLazyContainerMembers(b *strings.Builder, lines []string, lang astcore.Language, s astcore.SymbolDecl, charCap int, memberBudget *int, skipMethods bool) {
	if s.StartLine <= 0 || s.EndLine <= s.StartLine || int(s.StartLine) >= len(lines) {
		return
	}
	end := min(int(s.EndLine), len(lines))
	var members []string

	if lang == astcore.LangPython {
		members = extractPythonClassMembers(lines, s, end)
	} else {
		// Brace-based languages (Go/TS/Rust/Java/C#): advance to the opening `{` (handles multi-line headers/where clauses!)
		// and strip inline strings/comments before counting brace depth so struct tags never corrupt depth.
		startLn := int(s.StartLine) - 1
		foundOpen := false
		for ln := startLn; ln < end; ln++ {
			if strings.Contains(stripBracesInStringsAndComments(lines[ln]), "{") {
				startLn = ln + 1
				foundOpen = true
				break
			}
		}
		if !foundOpen || startLn >= end {
			return
		}
		braceDepth := 0
		for ln := startLn; ln < end; ln++ {
			t := strings.TrimSpace(lines[ln])
			if t == "" || strings.HasPrefix(t, "//") || strings.HasPrefix(t, "/*") || strings.HasPrefix(t, "*") || strings.HasPrefix(t, "#") {
				continue
			}
			if t == "}" || t == "};" || t == "})" {
				if braceDepth == 0 {
					break
				}
				braceDepth--
				continue
			}
			clean := stripBracesInStringsAndComments(t)
			if braceDepth == 0 {
				if skipMethods && isBraceMethodDeclLine(clean, lang) {
					braceDepth += strings.Count(clean, "{") - strings.Count(clean, "}")
					if braceDepth < 0 {
						braceDepth = 0
					}
					continue
				}
				line := t
				// Elide multi-line method/block bodies (`foo() {` without closing `}` on the same line)
				if idx := strings.IndexByte(clean, '{'); idx > 0 && !strings.Contains(clean[idx:], "}") {
					if rawIdx := strings.IndexByte(line, '{'); rawIdx > 0 {
						line = strings.TrimSpace(line[:rawIdx]) + " { ... }"
					}
				}
				if len(line) > 96 {
					line = truncateUTF8Doc(line, 93) + "..."
				}
				members = append(members, line)
			}
			braceDepth += strings.Count(clean, "{") - strings.Count(clean, "}")
			if braceDepth < 0 {
				braceDepth = 0
			}
		}
	}
	if len(members) == 0 {
		return
	}
	const maxMembers = 8
	shown := members[:min(maxMembers, len(members))]
	for _, m := range shown {
		entry := "    " + m + "\n"
		if b.Len()+len(entry) >= charCap || *memberBudget-len(entry) < 0 {
			return
		}
		b.WriteString(entry)
		*memberBudget -= len(entry)
	}
	if len(members) > maxMembers {
		tail := fmt.Sprintf("    // ...(+%d more)\n", len(members)-maxMembers)
		if b.Len()+len(tail) < charCap && *memberBudget-len(tail) >= 0 {
			b.WriteString(tail)
			*memberBudget -= len(tail)
		}
	}
}

// isBraceMethodDeclLine identifies method declarations inside a class/interface/trait body
// while preserving Go func-typed struct fields, Rust enum tuple variants / `pub(crate)` fields,
// C# tuple fields (`public (int X, int Y) Pos;`), and TS callback properties (`onClick: (e) => void`).
func isBraceMethodDeclLine(clean string, lang astcore.Language) bool {
	openP := strings.IndexByte(clean, '(')
	if openP <= 0 {
		return false
	}
	before := strings.TrimSpace(clean[:openP])
	if lang == astcore.LangRust {
		// In Rust traits, methods ALWAYS contain the `fn ` keyword before `(`.
		return strings.HasPrefix(before, "fn ") || strings.Contains(before, " fn ")
	}
	// Exclude field initializers (`x = foo(...)`), TS callback properties (`onClick: (...) => void`), and decorators (`@Attr(...)`).
	if strings.HasPrefix(before, "@") || strings.HasPrefix(before, "[") || strings.ContainsAny(before, "=:") {
		return false
	}
	// Exclude Go func-typed fields (`OnRetry func(...)`), Rust `pub(crate)`, and C# tuple fields (`public (int X, int Y) Pos;`).
	fields := strings.Fields(before)
	if len(fields) == 0 {
		return false
	}
	switch strings.ToLower(fields[len(fields)-1]) {
	case "func", "pub", "public", "private", "protected", "internal", "readonly", "static", "const", "ref", "out", "in", "return", "new":
		return false
	}
	return true
}

func pyBracketDelta(s string) int {
	return strings.Count(s, "(") + strings.Count(s, "[") + strings.Count(s, "{") -
		(strings.Count(s, ")") + strings.Count(s, "]") + strings.Count(s, "}"))
}

// extractPythonClassMembers emits real Python class attributes while skipping multi-line
// class inheritance lists, docstrings, decorators, and multi-line `def`/`Field(...)` continuations.
func extractPythonClassMembers(lines []string, s astcore.SymbolDecl, end int) []string {
	startLn := int(s.StartLine)
	hdrParen := pyBracketDelta(lines[s.StartLine-1])
	for startLn < end && hdrParen > 0 {
		hdrParen += pyBracketDelta(lines[startLn])
		startLn++
	}
	var members []string
	bodyIndent := -1
	inDoc, docDelim := false, ""
	parenDepth := 0
	for ln := startLn; ln < end; ln++ {
		raw := lines[ln]
		t := strings.TrimSpace(raw)
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		if inDoc {
			if strings.Contains(t, docDelim) {
				inDoc = false
			}
			continue
		}
		if parenDepth > 0 {
			parenDepth = max(0, parenDepth+pyBracketDelta(t))
			continue
		}
		indent := countLeadingIndent(raw)
		if bodyIndent < 0 {
			bodyIndent = indent
		}
		if indent != bodyIndent {
			continue
		}
		if strings.HasPrefix(t, `"""`) || strings.HasPrefix(t, `'''`) {
			if d := t[:3]; strings.Count(t, d) < 2 {
				inDoc, docDelim = true, d
			}
			continue
		}
		parenDepth = max(0, pyBracketDelta(t))
		if strings.HasPrefix(t, "def ") || strings.HasPrefix(t, "async def ") ||
			strings.HasPrefix(t, "@") || strings.HasPrefix(t, "class ") ||
			strings.HasPrefix(t, ")") || strings.HasPrefix(t, "]") || strings.HasPrefix(t, "}") {
			continue
		}
		if len(t) > 96 {
			t = truncateUTF8Doc(t, 93) + "..."
		}
		members = append(members, t)
	}
	return members
}

func countLeadingIndent(s string) int {
	n := 0
	for _, r := range s {
		if r == ' ' {
			n++
		} else if r == '\t' {
			n += 4
		} else {
			break
		}
	}
	return n
}

func stripBracesInStringsAndComments(line string) string {
	var b strings.Builder
	b.Grow(len(line))
	inQ := byte(0)
	for i := 0; i < len(line); i++ {
		c := line[i]
		if inQ != 0 {
			if c == '\\' && inQ != '`' && i+1 < len(line) {
				i++
				continue
			}
			if c == inQ {
				inQ = 0
			}
			continue
		}
		if c == '/' && i+1 < len(line) && line[i+1] == '/' {
			break
		}
		if c == '"' || c == '\'' || c == '`' {
			inQ = c
			continue
		}
		b.WriteByte(c)
	}
	return b.String()
}

// compactKBBodyHeadingAware splits a KB note body by `##` headings and inlines the highest-relevance
// subsection VERBATIM (preserving fenced code blocks & Markdown tables!) instead of flattening into `|`.
func compactKBBodyHeadingAware(body, query string, maxBytes int) string {
	if maxBytes <= 40 || strings.TrimSpace(body) == "" {
		return ""
	}
	type kbSec struct {
		heading string
		text    string
		score   int
	}
	var secs []kbSec
	curHead := ""
	var curLines []string
	flush := func() {
		txt := strings.TrimSpace(strings.Join(curLines, "\n"))
		if txt != "" {
			secs = append(secs, kbSec{heading: curHead, text: txt})
		}
		curLines = nil
	}
	openFence := ""
	for line := range strings.SplitSeq(strings.ReplaceAll(body, "\r\n", "\n"), "\n") {
		t := strings.TrimSpace(line)
		if openFence == "" {
			if strings.HasPrefix(t, "```") {
				openFence = "```"
			} else if strings.HasPrefix(t, "~~~") {
				openFence = "~~~"
			}
		} else if strings.HasPrefix(t, openFence) {
			openFence = ""
		}
		if openFence == "" && strings.HasPrefix(t, "## ") {
			flush()
			curHead = strings.TrimSpace(strings.TrimPrefix(t, "## "))
			continue
		}
		if openFence == "" && (strings.HasPrefix(t, "# ") || strings.HasPrefix(t, "<!--")) {
			continue
		}
		curLines = append(curLines, line)
	}
	flush()
	if len(secs) == 0 {
		return ""
	}

	// Score sections by stemmed query overlap (falling back to section 0 when query is empty)
	qSet := make(map[string]bool)
	for _, qt := range docindex.TokenizeStemmed(query) {
		qSet[qt] = true
	}
	bestIdx := 0
	if len(qSet) > 0 {
		bestScore := -1
		for i := range secs {
			sc := 0
			for _, tok := range docindex.TokenizeStemmed(secs[i].heading + " " + secs[i].text) {
				if qSet[tok] {
					sc++
				}
			}
			secs[i].score = sc
			if sc > bestScore {
				bestScore = sc
				bestIdx = i
			}
		}
	}

	chosen := secs[bestIdx]
	var out strings.Builder
	if chosen.heading != "" {
		fmt.Fprintf(&out, "## %s\n", chosen.heading)
	}
	out.WriteString(chosen.text)

	if len(secs) > 1 {
		var others []string
		for i, s := range secs {
			if i != bestIdx && s.heading != "" {
				others = append(others, "## "+s.heading)
			}
		}
		if len(others) > 0 {
			fmt.Fprintf(&out, "\n  Other sections: %s", strings.Join(others[:min(5, len(others))], ", "))
		}
	}

	res := strings.TrimSpace(out.String())
	if len(res) <= maxBytes {
		return res
	}
	return truncateMarkdownFenceSafe(res, maxBytes)
}

// truncateMarkdownFenceSafe truncates markdown on line boundaries within maxBytes
// and automatically closes any open fenced code block so downstream sections are never swallowed.
func truncateMarkdownFenceSafe(s string, maxBytes int) string {
	if maxBytes <= 8 {
		return truncateUTF8Doc(s, max(0, maxBytes))
	}
	var out strings.Builder
	openFence := ""
	reserve := 12 // room for closing fence + "\n..."
	for line := range strings.SplitSeq(s, "\n") {
		need := len(line) + 1
		if out.Len()+need+reserve > maxBytes {
			break
		}
		if out.Len() > 0 {
			out.WriteByte('\n')
		}
		out.WriteString(line)
		t := strings.TrimSpace(line)
		if openFence == "" {
			if strings.HasPrefix(t, "```") {
				openFence = "```"
			} else if strings.HasPrefix(t, "~~~") {
				openFence = "~~~"
			}
		} else if strings.HasPrefix(t, openFence) {
			openFence = ""
		}
	}
	if out.Len() == 0 {
		return truncateUTF8Doc(s, max(0, maxBytes-4)) + "..."
	}
	if openFence != "" {
		out.WriteByte('\n')
		out.WriteString(openFence)
	}
	out.WriteString("\n...")
	return out.String()
}

// writeCoreAbstractionsSection appends a ~120-token Core Abstractions micro-section to REPO_MAP.md
// listing the top 8 highest-PageRank exported types/entrypoints so cold-start sessions orient in 1 turn.
func writeCoreAbstractionsSection(b *strings.Builder, g *graph.Graph, cleanFiles []*astcore.FileFacts, budgetTokens int) {
	if g == nil || len(cleanFiles) == 0 || b.Len()/4 >= budgetTokens-140 {
		return
	}
	cent := g.FileCentrality()
	type coreSym struct {
		file  string
		name  string
		kind  string
		doc   string
		score float64
	}
	var cands []coreSym
	for _, f := range cleanFiles {
		fc := cent[f.Path]
		if fc <= 0 {
			continue
		}
		for _, s := range f.Symbols {
			if !s.Exported || s.ParentSym != "" {
				continue
			}
			if s.Kind != "type" && s.Kind != "struct" && s.Kind != "class" && s.Kind != "interface" && s.Kind != "trait" && s.Kind != "enum" && s.Kind != "func" {
				continue
			}
			boost := 1.0
			if s.Kind == "type" || s.Kind == "struct" || s.Kind == "class" || s.Kind == "interface" || s.Kind == "trait" {
				boost = 1.30
			}
			callers := len(g.CallersOfSymbol(f.Path, s.Name))
			symScore := fc * boost * (1.0 + math.Log2(1.0+float64(callers)))
			cands = append(cands, coreSym{
				file:  f.Path,
				name:  s.Name,
				kind:  shortSymKind(s.Kind),
				doc:   s.DocSummary,
				score: symScore,
			})
		}
	}
	if len(cands) == 0 {
		return
	}
	slices.SortFunc(cands, func(a, b coreSym) int {
		if c := cmp.Compare(b.score, a.score); c != 0 {
			return c
		}
		if c := cmp.Compare(a.file, b.file); c != 0 {
			return c
		}
		return cmp.Compare(a.name, b.name)
	})

	b.WriteString("\n## Core Abstractions\n")
	secStart := b.Len()
	seenFile := make(map[string]int)
	shown := 0
	for _, c := range cands {
		if shown >= 8 || (b.Len()-secStart)/4 >= 130 || b.Len()/4 >= budgetTokens-90 {
			break
		}
		if seenFile[c.file] >= 2 {
			continue
		}
		seenFile[c.file]++
		if c.doc != "" {
			fmt.Fprintf(b, "- `%s`: `%s` [%s] — %s\n", c.file, c.name, c.kind, truncateWordSafeDoc(c.doc, 68))
		} else {
			fmt.Fprintf(b, "- `%s`: `%s` [%s]\n", c.file, c.name, c.kind)
		}
		shown++
	}
}

func truncateWordSafeDoc(s string, maxRunes int) string {
	r := []rune(strings.TrimSpace(s))
	if len(r) <= maxRunes {
		return string(r)
	}
	cut := maxRunes - 1
	for cut > maxRunes/2 && r[cut] != ' ' {
		cut--
	}
	return strings.TrimRight(string(r[:cut]), " ,;:-") + "…"
}

// formatPrimaryLeidenCluster returns a compact 1-line `[Subsystem Cluster]` summary for the
// Leiden functional community containing `primaryFile` (suppressing noisy mega-clusters >20 files across >3 domains,
// suppressing raw-import-only clusters >12 files on tight `--task` briefs, and ranking peers by true `FileDomain` & centrality).
func formatPrimaryLeidenCluster(g *graph.Graph, primaryFile string, tightTaskMode bool) string {
	if g == nil || primaryFile == "" {
		return ""
	}
	clusters := g.FunctionalClusters()
	primDom := g.FileDomain(primaryFile)
	cent := g.FileCentrality()
	for _, cl := range clusters {
		if len(cl.Files) < 2 || !slices.Contains(cl.Files, primaryFile) {
			continue
		}
		if tightTaskMode {
			if len(cl.Files) > 12 {
				return ""
			}
			// Require actual symbol-level connection (`symFileOut`/`symFileIn`) between primaryFile and a peer!
			if !g.HasSymbolLinkToAny(primaryFile, cl.Files) {
				return ""
			}
		}
		doms := make(map[string]bool)
		var peers []string
		for _, pf := range cl.Files {
			doms[g.FileDomain(pf)] = true
			if pf != primaryFile {
				peers = append(peers, pf)
			}
		}
		if len(cl.Files) > 20 && len(doms) > 3 {
			return ""
		}
		if len(peers) == 0 {
			return ""
		}
		slices.SortFunc(peers, func(a, b string) int {
			aSame := g.FileDomain(a) == primDom
			bSame := g.FileDomain(b) == primDom
			if aSame != bSame {
				if aSame {
					return -1
				}
				return 1
			}
			if c := cmp.Compare(cent[b], cent[a]); c != 0 {
				return c
			}
			return cmp.Compare(a, b)
		})
		shown := peers[:min(5, len(peers))]
		more := ""
		if len(peers) > len(shown) {
			more = fmt.Sprintf(", +%d more", len(peers)-len(shown))
		}
		return fmt.Sprintf("[Subsystem Cluster] %s (%d files): %s%s\n", cl.Label, len(cl.Files), strings.Join(shown, ", "), more)
	}
	return ""
}
