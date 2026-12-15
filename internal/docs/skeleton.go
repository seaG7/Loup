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
			writeLazyContainerMembers(b, lazyLines, s, charCap, memberBudget)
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
// enum variants) from a container's StartLine..EndLine span with Aider-style body elision.
func writeLazyContainerMembers(b *strings.Builder, lines []string, s astcore.SymbolDecl, charCap int, memberBudget *int) {
	if s.StartLine <= 0 || s.EndLine <= s.StartLine || int(s.StartLine) >= len(lines) {
		return
	}
	end := min(int(s.EndLine), len(lines))
	var members []string
	braceDepth := 0
	for ln := int(s.StartLine); ln < end; ln++ {
		raw := lines[ln]
		t := strings.TrimSpace(raw)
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
		if braceDepth == 0 {
			line := t
			// Strip inline struct/method body blocks `{ ... }` -> `{ ... }`
			if idx := strings.IndexByte(line, '{'); idx > 0 && !strings.HasSuffix(line, "}") {
				line = strings.TrimSpace(line[:idx]) + " { ... }"
			}
			if len(line) > 96 {
				line = truncateUTF8Doc(line, 93) + "..."
			}
			members = append(members, line)
		}
		braceDepth += strings.Count(t, "{") - strings.Count(t, "}")
		if braceDepth < 0 {
			braceDepth = 0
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
// Leiden functional community containing `primaryFile` (when cluster has >=2 files).
func formatPrimaryLeidenCluster(g *graph.Graph, primaryFile string) string {
	if g == nil || primaryFile == "" {
		return ""
	}
	clusters := g.FunctionalClusters()
	for _, cl := range clusters {
		if len(cl.Files) < 2 || !slices.Contains(cl.Files, primaryFile) {
			continue
		}
		var peers []string
		for _, pf := range cl.Files {
			if pf != primaryFile {
				peers = append(peers, pf)
			}
			if len(peers) >= 5 {
				break
			}
		}
		if len(peers) == 0 {
			return ""
		}
		more := ""
		if len(cl.Files)-1 > len(peers) {
			more = fmt.Sprintf(", +%d more", len(cl.Files)-1-len(peers))
		}
		return fmt.Sprintf("[Subsystem Cluster] %s (%d files): %s%s\n", cl.Label, len(cl.Files), strings.Join(peers, ", "), more)
	}
	return ""
}
