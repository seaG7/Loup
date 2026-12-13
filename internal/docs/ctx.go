package docs

import (
	"cmp"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/docindex"
	"github.com/seaG7/Loup/internal/graph"
	"github.com/seaG7/Loup/internal/model"
)

// ContextOptions configures 1-shot `loup ctx` v2 output discipline.
type ContextOptions struct {
	BudgetTokens int                // Default 2000 (~8000 chars); strictly enforced so directory queries never blow context!
	Targets      []string           // Optional multi-targets (paths, symbols, routes, tables, or free-text concepts)
	Seeds        []string           // Optional extra PPR seeds (e.g. 1-hop Base dependents of deleted files in --diff)
	DiffNote     string             // Optional 1-line diff scope banner (e.g. fallback to HEAD~1..HEAD)
	NoInlineKB   bool               // Disable inlining full bodies of top 1-2 active KB notes
	KBDirs        []string           // Configured KB directories (defaults to docs/kb, docs/adr)
	Notes         []model.KBNote     // Pre-indexed KB notes (from docs.cbor.zst cache when available)
	Sections      []model.DocSection // Pre-indexed doc sections (from docs.cbor.zst cache when available)
	DocsPreloaded bool               // True when caller already ran indexDocs (avoids re-scanning disk on 0-doc repos)
}

// ContextSlice returns sterile, targeted graph+doc context for a file, module, symbol, route, or SQL table.
func ContextSlice(repoRoot string, g *graph.Graph, files []*astcore.FileFacts, workingFiles []string, target string) string {
	return ContextSliceWithOptions(repoRoot, g, files, workingFiles, target, ContextOptions{BudgetTokens: 2000})
}

// ContextSliceWithOptions returns 1-shot structured context for a single target (backwards-compatible wrapper).
func ContextSliceWithOptions(repoRoot string, g *graph.Graph, files []*astcore.FileFacts, workingFiles []string, target string, opts ContextOptions) string {
	if len(opts.Targets) == 0 && strings.TrimSpace(target) != "" {
		opts.Targets = []string{target}
	}
	return ContextSliceMulti(repoRoot, g, files, workingFiles, opts)
}

// ContextSliceMulti returns 1-shot structured context for one or more targets (or concept queries via BM25):
// Query-Personalized PageRank ranking, line ranges, exported/internal signatures, outgoing imports,
// direct dependents, paired tests + runnable test commands, top 1-2 inline KB notes (<=25% budget),
// backlinks, and remaining retrievable doc/ADR pointers — strictly bounded within BudgetTokens.
func ContextSliceMulti(repoRoot string, g *graph.Graph, files []*astcore.FileFacts, workingFiles []string, opts ContextOptions) string {
	targets := make([]string, 0, len(opts.Targets))
	for _, t := range opts.Targets {
		nt := normalizeCtxTarget(t)
		if nt != "" {
			targets = append(targets, nt)
		}
	}
	budgetTokens := max(200, cmp.Or(opts.BudgetTokens, 2000))
	budgetChars := budgetTokens * 4

	headerLabel := strings.Join(targets, ", ")
	if headerLabel == "" {
		headerLabel = "(empty)"
	}

	var b strings.Builder
	fmt.Fprintf(&b, "=== LOUP CONTEXT: %s ===\n", headerLabel)
	if opts.DiffNote != "" {
		fmt.Fprintf(&b, "[Scope] %s\n", opts.DiffNote)
	}

	// Ensure notes & sections are available (use pre-indexed cache when passed, otherwise parse on the fly).
	notes, sections := opts.Notes, opts.Sections
	if !opts.DocsPreloaded && len(notes) == 0 && len(sections) == 0 && repoRoot != "" {
		notes, sections = loadDocsOnDemand(repoRoot, workingFiles, opts.KBDirs)
	}

	// Match code files against all targets
	anyTargetIsTest := false
	for _, t := range targets {
		if astcore.IsTestFile(t) {
			anyTargetIsTest = true
			break
		}
	}

	exactSet := make(map[string]bool, len(targets))
	for _, t := range targets {
		exactSet[t] = true
	}

	var matchedFiles []*astcore.FileFacts
	matchedSeen := make(map[string]bool)
	for _, f := range files {
		if f == nil {
			continue
		}
		if !anyTargetIsTest && astcore.IsTestFile(f.Path) {
			continue
		}
		for _, t := range targets {
			if fileMatchesCtxTarget(f, t, strings.ToLower(t)) {
				if !matchedSeen[f.Path] {
					matchedSeen[f.Path] = true
					matchedFiles = append(matchedFiles, f)
				}
				break
			}
		}
	}

	// If no code files matched (e.g., concept query like `loup ctx "token rotation"`), use pure-Go BM25
	// over KB notes & doc sections and pull in any code files anchored by the top BM25 KB hits!
	var bm25Hits []docindex.BM25Hit
	if len(matchedFiles) == 0 && len(targets) > 0 {
		bm25Hits = docindex.SearchBM25(strings.Join(targets, " "), notes, sections, 8)
		byFile := make(map[string]*astcore.FileFacts, len(files))
		for _, f := range files {
			if f != nil {
				byFile[f.Path] = f
			}
		}
		for _, hit := range bm25Hits {
			if !hit.IsNote {
				continue
			}
			for _, ap := range hit.Note.AppliesPaths {
				for _, f := range files {
					if f != nil && !astcore.IsTestFile(f.Path) && !matchedSeen[f.Path] && pathMatchesScope(f.Path, ap) {
						matchedSeen[f.Path] = true
						matchedFiles = append(matchedFiles, f)
					}
				}
			}
			for _, as := range hit.Note.AppliesSyms {
				if fp, _, ok := strings.Cut(as, "#"); ok {
					if f, exists := byFile[fp]; exists && !matchedSeen[f.Path] {
						matchedSeen[f.Path] = true
						matchedFiles = append(matchedFiles, f)
					}
				}
			}
		}
	}

	// Query-Personalized PageRank (PPR) seeded on matched files + explicit seeds!
	var ppr map[string]float64
	if g != nil {
		seeds := make([]string, 0, len(matchedFiles)+len(opts.Seeds))
		for _, f := range matchedFiles {
			seeds = append(seeds, f.Path)
		}
		seeds = append(seeds, opts.Seeds...)
		ppr = g.PersonalizedCentrality(seeds)
	}

	slices.SortFunc(matchedFiles, func(a, b *astcore.FileFacts) int {
		aExact := exactSet[a.Path]
		bExact := exactSet[b.Path]
		if aExact != bExact {
			if aExact {
				return -1
			}
			return 1
		}
		if c := cmp.Compare(ppr[b.Path], ppr[a.Path]); c != 0 {
			return c
		}
		return cmp.Compare(a.Path, b.Path)
	})

	// Reserve budget slices: <=58% code, <=25% inline KB notes, remainder for graph edges, tests & doc pointers!
	kbInlineCap := budgetChars * 25 / 100
	filesCharCap := max(budgetChars*58/100, 380)
	if opts.NoInlineKB {
		filesCharCap = max(budgetChars*68/100, 420)
	}

	var matchedPaths []string
	if len(matchedFiles) > 0 {
		for _, f := range matchedFiles {
			matchedPaths = append(matchedPaths, f.Path)
		}
		truncatedFiles := 0
		primaryTarget := ""
		if len(targets) == 1 {
			primaryTarget = targets[0]
		}
		for i, f := range matchedFiles {
			if i > 0 && b.Len() >= filesCharCap {
				truncatedFiles = len(matchedFiles) - i
				break
			}
			writeFileContextBlock(&b, f, primaryTarget, filesCharCap)
		}
		if truncatedFiles > 0 {
			fmt.Fprintf(&b, "... (+%d more files truncated to fit --budget %d; narrow target path)\n", truncatedFiles, budgetTokens)
		}

		// Outgoing internal imports
		if g != nil && b.Len() < budgetChars-200 {
			outDeps := collectUniqueDeps(g, matchedPaths)
			if len(outDeps) > 0 {
				if len(outDeps) > 12 {
					outDeps = append(outDeps[:12], fmt.Sprintf("+%d more", len(outDeps)-12))
				}
				fmt.Fprintf(&b, "[Outgoing Imports] %s\n", strings.Join(outDeps, ", "))
			}
		}

		// Direct dependents (ranked by centrality!)
		if g != nil && b.Len() < budgetChars-200 {
			br := g.RankedBlastRadius(matchedPaths, 1)
			if len(br) > 0 {
				if len(br) > 12 {
					br = append(br[:12], fmt.Sprintf("+%d more", len(br)-12))
				}
				fmt.Fprintf(&b, "[Direct Dependents (1-hop)] %s\n", strings.Join(br, ", "))
			}
		}

		// Paired test files + runnable test command (via Layer 3 graph.FindPairedTests!)
		if !anyTargetIsTest && b.Len() < budgetChars-180 {
			paired := graph.FindPairedTests(g, files, workingFiles, matchedPaths)
			if len(paired) > 0 {
				testCmds := graph.InferTestCommands(repoRoot, paired)
				shown := paired
				if len(shown) > 10 {
					shown = append(shown[:10:10], fmt.Sprintf("+%d more", len(shown)-10))
				}
				fmt.Fprintf(&b, "[Paired Tests] %s\n", strings.Join(shown, ", "))
				if len(testCmds) > 0 && b.Len() < budgetChars-140 {
					fmt.Fprintf(&b, "[Run Tests] %s\n", strings.Join(testCmds, " ; "))
				}
			}
		}
	}

	// Collect matching KB notes (structural applies_to match + BM25 concept match)
	matchedNotes := selectRelevantKBNotes(notes, targets, matchedPaths, bm25Hits)
	inlinedNoteFiles := make(map[string]bool)
	if len(matchedNotes) > 0 && b.Len() < budgetChars-120 {
		inlineUsed := 0
		inlinedCount := 0
		var remainingNotes []model.KBNote
		for _, n := range matchedNotes {
			if !opts.NoInlineKB && inlinedCount < 2 && inlineUsed < kbInlineCap && b.Len() < budgetChars-140 {
				tag := ""
				if n.Status == "archival" || docindex.IsArchivalKBPath(n.File) {
					tag = " [ADR]"
				} else if n.Status != "" && n.Status != "active" {
					tag = " [" + strings.ToUpper(n.Status) + "]"
				}
				var noteBuf strings.Builder
				fmt.Fprintf(&noteBuf, "[KB Note%s] %s (%s)\n", tag, n.Title, n.File)
				if n.Summary != "" {
					fmt.Fprintf(&noteBuf, "  Summary: %s\n", n.Summary)
				}
				if len(n.Backlinks) > 0 {
					fmt.Fprintf(&noteBuf, "  Backlinks: [[%s]]\n", strings.Join(n.Backlinks, "]], [["))
				}
				remForBody := min(kbInlineCap-inlineUsed-noteBuf.Len(), budgetChars-b.Len()-noteBuf.Len()-120)
				if remForBody > 60 && n.Body != "" {
					bodyPreview := compactKBBody(n.Body, remForBody)
					if bodyPreview != "" {
						fmt.Fprintf(&noteBuf, "  %s\n", bodyPreview)
					}
				}
				noteStr := noteBuf.String()
				remTotal := min(kbInlineCap-inlineUsed, budgetChars-b.Len()-100)
				if remTotal > 0 {
					if len(noteStr) > remTotal {
						noteStr = truncateUTF8Doc(noteStr, max(0, remTotal-4)) + "...\n"
					}
					b.WriteString(noteStr)
					inlineUsed += len(noteStr)
					inlinedCount++
					inlinedNoteFiles[n.File] = true
					continue
				}
			}
			remainingNotes = append(remainingNotes, n)
		}
		if len(remainingNotes) > 0 && b.Len() < budgetChars-100 {
			b.WriteString("[Related KB Notes]\n")
			for i, n := range remainingNotes {
				if b.Len() >= budgetChars-80 {
					fmt.Fprintf(&b, "- ...(+%d more KB notes)\n", len(remainingNotes)-i)
					break
				}
				tag := ""
				if n.Status == "archival" || docindex.IsArchivalKBPath(n.File) {
					tag = "[ADR] "
				}
				fmt.Fprintf(&b, "- %s%s (%s, ~%d tok)\n", tag, n.Title, n.File, n.TokenCount)
			}
		}
	}

	// Remaining relevant Markdown sections (retrievable docs including docs/adr/, skipping already-inlined KB notes)
	hasDocHits := false
	if b.Len() < budgetChars-100 {
		docHits := selectRelevantDocSections(sections, targets, matchedPaths, bm25Hits, inlinedNoteFiles)
		if len(docHits) > 0 {
			hasDocHits = true
			b.WriteString("[Relevant Doc Sections]\n")
			for i, sec := range docHits {
				if b.Len() >= budgetChars-80 {
					fmt.Fprintf(&b, "- ...(+%d more doc sections)\n", len(docHits)-i)
					break
				}
				adrTag := ""
				if docindex.IsArchivalKBPath(sec.SourceFile) {
					adrTag = "[ADR] "
				}
				fmt.Fprintf(&b, "- %s%s#L%d-L%d (%s, ~%d tok)\n", adrTag, sec.SourceFile, sec.StartLine, sec.EndLine, sec.Heading, sec.TokenCount)
			}
		}
	}

	if len(matchedFiles) == 0 && len(matchedNotes) == 0 && !hasDocHits {
		b.WriteString("(no matching files, symbols, or KB notes found)\n")
	}

	out := b.String()
	if len(out) > budgetChars {
		const suffix = "\n... (truncated to --budget token limit)\n"
		out = truncateUTF8Doc(out, max(0, budgetChars-len(suffix))) + suffix
	}
	return out
}

func normalizeCtxTarget(target string) string {
	t := strings.ReplaceAll(filepath.ToSlash(strings.TrimSpace(target)), `\`, "/")
	t = strings.TrimPrefix(t, "./")
	if t != "/" {
		t = strings.TrimSuffix(t, "/")
	}
	return t
}

func loadDocsOnDemand(repoRoot string, workingFiles, kbDirs []string) ([]model.KBNote, []model.DocSection) {
	var notes []model.KBNote
	var sections []model.DocSection
	for _, rel := range workingFiles {
		if !docindex.IsRetrievableDoc(rel) {
			continue
		}
		cleanRel := filepath.Clean(filepath.FromSlash(strings.ReplaceAll(rel, `\`, "/")))
		if filepath.IsAbs(cleanRel) || cleanRel == ".." || strings.HasPrefix(cleanRel, ".."+string(filepath.Separator)) {
			continue
		}
		full := filepath.Join(repoRoot, cleanRel)
		info, sErr := os.Lstat(full)
		if sErr != nil || info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Size() > 2*1024*1024 {
			continue
		}
		raw, err := os.ReadFile(full)
		if err != nil || len(raw) == 0 {
			continue
		}
		if note, ok := docindex.ParseKBNote(rel, raw, kbDirs); ok {
			notes = append(notes, note)
		}
		sections = append(sections, docindex.ParseMarkdown(rel, raw)...)
	}
	docindex.ComputeBacklinks(notes)
	return notes, sections
}

func selectRelevantKBNotes(notes []model.KBNote, targets, matchedPaths []string, bm25Hits []docindex.BM25Hit) []model.KBNote {
	if len(notes) == 0 {
		return nil
	}
	scores := make(map[string]float64)
	byFile := make(map[string]model.KBNote, len(notes))
	for _, n := range notes {
		byFile[n.File] = n
	}

	for _, n := range notes {
		var s float64
		for _, t := range targets {
			tl := strings.ToLower(t)
			if strings.EqualFold(n.ID, t) || n.File == t {
				s += 10.0
			}
			for _, tag := range n.Tags {
				if tag == tl {
					s += 4.0
				}
			}
			for _, ap := range n.AppliesPaths {
				if pathMatchesScope(t, ap) || strings.HasPrefix(ap, t+"/") {
					s += 6.0
				}
			}
			for _, as := range n.AppliesSyms {
				_, sym, hasHash := strings.Cut(as, "#")
				if as == t || (hasHash && (sym == t || strings.HasSuffix(sym, "."+t))) {
					s += 8.0
				}
			}
			for _, ar := range n.AppliesRoutes {
				if strings.EqualFold(ar, t) || (strings.HasPrefix(t, "/") && strings.Contains(strings.ToLower(ar), tl)) {
					s += 7.0
				}
			}
			for _, at := range n.AppliesTables {
				if strings.EqualFold(at, t) {
					s += 7.0
				}
			}
			for _, ae := range n.AppliesEnv {
				if ae == t {
					s += 7.0
				}
			}
		}
		// Score matchedPaths ONCE per note (weighted by specificity so broad `internal/**` never evicts specific notes!)
		bestPathScore := 0.0
		bestSymScore := 0.0
		for _, mp := range matchedPaths {
			for _, ap := range n.AppliesPaths {
				if pathMatchesScope(mp, ap) {
					w := 5.0
					if strings.Contains(ap, "**") {
						w = 3.5
					} else if ap == mp {
						w = 7.0
					}
					if w > bestPathScore {
						bestPathScore = w
					}
				}
			}
			for _, as := range n.AppliesSyms {
				if fp, _, ok := strings.Cut(as, "#"); ok && fp == mp {
					bestSymScore = 8.0
				}
			}
		}
		s += bestPathScore + bestSymScore
		if s > 0 {
			if n.Status == "active" {
				s *= 1.25
			}
			scores[n.File] = s
		}
	}

	for _, hit := range bm25Hits {
		if hit.IsNote {
			scores[hit.Note.File] += hit.Score
			byFile[hit.Note.File] = hit.Note
		}
	}

	out := make([]model.KBNote, 0, len(scores))
	for f := range scores {
		out = append(out, byFile[f])
	}
	slices.SortFunc(out, func(a, b model.KBNote) int {
		if c := cmp.Compare(scores[b.File], scores[a.File]); c != 0 {
			return c
		}
		return cmp.Compare(a.File, b.File)
	})
	return out
}

func selectRelevantDocSections(sections []model.DocSection, targets, matchedPaths []string, bm25Hits []docindex.BM25Hit, skipFiles map[string]bool) []model.DocSection {
	seen := make(map[string]bool)
	var out []model.DocSection
	add := func(sec model.DocSection) {
		if skipFiles[sec.SourceFile] || seen[sec.ID] {
			return
		}
		seen[sec.ID] = true
		out = append(out, sec)
	}
	for _, hit := range bm25Hits {
		if !hit.IsNote {
			add(hit.Section)
		}
	}
	for _, sec := range sections {
		if skipFiles[sec.SourceFile] || seen[sec.ID] {
			continue
		}
		matched := false
		for _, t := range targets {
			if sectionMatchesTarget(sec, t) {
				matched = true
				break
			}
		}
		if !matched {
			for _, mp := range matchedPaths {
				if sectionMatchesTarget(sec, mp) {
					matched = true
					break
				}
			}
		}
		if matched {
			add(sec)
		}
	}
	return out
}

func pathMatchesScope(relPath, scope string) bool {
	p := strings.TrimPrefix(strings.ReplaceAll(filepath.ToSlash(relPath), `\`, "/"), "./")
	sc := strings.TrimPrefix(strings.ReplaceAll(filepath.ToSlash(scope), `\`, "/"), "./")
	if p == "" || sc == "" {
		return false
	}
	if p == sc {
		return true
	}
	if strings.ContainsAny(sc, "*?[") {
		return graph.MatchGlobPath(sc, p)
	}
	prefix := strings.TrimSuffix(sc, "/")
	return prefix != "" && (p == prefix || strings.HasPrefix(p, prefix+"/"))
}

func compactKBBody(body string, maxBytes int) string {
	var lines []string
	inFence := false
	for line := range strings.SplitSeq(body, "\n") {
		t := strings.TrimSpace(line)
		if strings.HasPrefix(t, "```") || strings.HasPrefix(t, "~~~") {
			inFence = !inFence
			continue
		}
		if inFence || t == "" || strings.HasPrefix(t, "# ") || strings.HasPrefix(t, "<!--") {
			continue
		}
		lines = append(lines, t)
		if len(strings.Join(lines, " | ")) >= maxBytes {
			break
		}
	}
	joined := strings.Join(lines, " | ")
	if len(joined) > maxBytes {
		return truncateUTF8Doc(joined, max(0, maxBytes-3)) + "..."
	}
	return joined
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
		if r.Path == target || strings.EqualFold(r.Method+" "+r.Path, target) || (strings.Contains(strings.ToLower(r.Path), targetLower) && strings.HasPrefix(target, "/")) {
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

func writeSymLine(b *strings.Builder, label string, s astcore.SymbolDecl) {
	sig := s.Signature
	if sig == "" {
		sig = s.Kind + " " + s.Name
	}
	kind := shortSymKind(s.Kind)
	if s.StartLine > 0 && s.EndLine >= s.StartLine {
		fmt.Fprintf(b, "  %s [%s L%d-%d]: %s\n", label, kind, s.StartLine, s.EndLine, sig)
	} else {
		fmt.Fprintf(b, "  %s [%s]: %s\n", label, kind, sig)
	}
}

func collectUniqueDeps(g *graph.Graph, paths []string) []string {
	selfSet := make(map[string]bool, len(paths))
	for _, p := range paths {
		selfSet[p] = true
	}
	depSet := make(map[string]struct{})
	for _, p := range paths {
		fid, ok := g.FileNodeID(p)
		if !ok {
			continue
		}
		for _, e := range g.OutEdges(fid, model.EdgeImports) {
			n := g.Nodes[e.To]
			if n.Kind == model.NodeFile && !selfSet[n.File] {
				depSet[n.File] = struct{}{}
			}
		}
	}
	out := make([]string, 0, len(depSet))
	for d := range depSet {
		out = append(out, d)
	}
	slices.Sort(out)
	return out
}

func shortSymKind(k string) string {
	switch k {
	case "func":
		return "fn"
	case "method":
		return "m"
	case "class":
		return "cls"
	case "type":
		return "T"
	default:
		return k
	}
}
