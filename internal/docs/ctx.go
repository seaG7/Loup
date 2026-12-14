package docs

import (
	"cmp"
	"fmt"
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
	ActiveRules   []model.RuleSpec          // Shift-Left: `.loup/rules/*.toml` matching target scopes
	MemoryNotes   []MemoryEntry             // Legacy `.loup/memory.md` entries (backwards-compat)
	MemoryRecords []model.MemoryRecord      // Canonical `.loup/memory.jsonl` + `.loup/memory.md` records
	SearchIndex   *docindex.CodeSearchIndex // Optional persistent BM25F + Trigram index (`search.cbor.zst`)
	Hotspots      []string                  // Shift-Left: cached 14d rework / hidden co-change partners
	TaskQuery     string                    // Shift-Left: `--task "<intent>"` natural-language pre-flight query
	BranchHandoff []string                  // 1-shot session handoff bullets (branch, recent commits, exported sig deltas, untouched callers)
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
	targets := make([]string, 0, len(opts.Targets)+1)
	for _, t := range opts.Targets {
		nt := normalizeCtxTarget(t)
		if nt != "" {
			targets = append(targets, nt)
		}
	}
	if q := strings.TrimSpace(opts.TaskQuery); q != "" && len(targets) == 0 {
		targets = append(targets, q)
	}
	budgetTokens := max(200, cmp.Or(opts.BudgetTokens, 2000))
	budgetChars := budgetTokens * 4

	headerLabel := "(empty)"
	if len(targets) > 0 {
		if len(targets) > 5 {
			headerLabel = strings.Join(targets[:5], ", ") + fmt.Sprintf(" (+%d more)", len(targets)-5)
		} else {
			headerLabel = strings.Join(targets, ", ")
		}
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

	// Run pure-Go BM25 over KB notes & doc sections on EVERY non-empty query!
	// When no code files matched (concept query like `loup ctx "token rotation"`), pull in code files anchored
	// by top BM25 KB hits (paths, symbols, routes, tables, AND env keys!).
	var bm25Hits []docindex.BM25Hit
	if len(targets) > 0 && (len(notes) > 0 || len(sections) > 0) {
		bm25Hits = docindex.SearchBM25(strings.Join(targets, " "), notes, sections, 8)
		if len(matchedFiles) == 0 {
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
				for _, f := range files {
					if f == nil || astcore.IsTestFile(f.Path) || matchedSeen[f.Path] {
						continue
					}
					if fileMatchesKBAnchors(f, hit.Note) {
						matchedSeen[f.Path] = true
						matchedFiles = append(matchedFiles, f)
					}
				}
			}
		}
	}

	// Fielded BM25F + ASCII Trigram code & memory search (with RRF!) so concept / `--task` / error-string
	// queries work cleanly even in repos with 0 Markdown/KB docs!
	bm25List := make([]string, 0, 8)
	queryText := cmp.Or(strings.TrimSpace(opts.TaskQuery), strings.Join(targets, " "))
	byFileMap := make(map[string]*astcore.FileFacts, len(files))
	for _, f := range files {
		if f != nil {
			byFileMap[f.Path] = f
		}
	}
	if (len(matchedFiles) == 0 || opts.TaskQuery != "") && queryText != "" {
		searchIdx := opts.SearchIndex
		if searchIdx == nil {
			allMems := mergeMemoryRecords(opts.MemoryRecords, opts.MemoryNotes)
			searchIdx = docindex.BuildCodeSearchIndex(repoRoot, files, allMems, false)
		}
		for _, hit := range searchIdx.Search(queryText, 8) {
			bm25List = append(bm25List, hit.Path)
			if cf, ok := byFileMap[hit.Path]; ok && !matchedSeen[cf.Path] {
				matchedSeen[cf.Path] = true
				matchedFiles = append(matchedFiles, cf)
			}
		}
		// Pull in code files anchored by scoped BM25-matched institutional memories (skip global `*` wildcards so unrelated files don't pollute PPR seeds)!
		for _, mhit := range searchIdx.SearchMemories(queryText, 3) {
			if docindex.MemoryScopeSpecificity(mhit.Scope) == 0 {
				continue
			}
			for _, f := range files {
				if f != nil && !astcore.IsTestFile(f.Path) && !matchedSeen[f.Path] && docindex.MemoryScopeMatchesPath(f.Path, mhit.Scope) {
					matchedSeen[f.Path] = true
					matchedFiles = append(matchedFiles, f)
					if len(matchedFiles) >= 12 {
						break
					}
				}
			}
		}
	}

	// Query-Personalized PageRank (Aider-weighted symbol-ref PPR) + Reciprocal Rank Fusion (RRF, k=60)!
	var ppr map[string]float64
	if g != nil {
		seeds := make([]string, 0, len(matchedFiles)+len(opts.Seeds))
		for _, f := range matchedFiles {
			seeds = append(seeds, f.Path)
		}
		seeds = append(seeds, opts.Seeds...)
		ppr = g.PersonalizedCentrality(seeds)
	}
	pprRanked := make([]string, 0, len(matchedFiles))
	for _, f := range matchedFiles {
		pprRanked = append(pprRanked, f.Path)
	}
	slices.SortFunc(pprRanked, func(a, b string) int {
		if c := cmp.Compare(ppr[b], ppr[a]); c != 0 {
			return c
		}
		return cmp.Compare(a, b)
	})
	rrfScores := docindex.ReciprocalRankFusion(60.0, bm25List, pprRanked)

	slices.SortFunc(matchedFiles, func(a, b *astcore.FileFacts) int {
		aExact := exactSet[a.Path]
		bExact := exactSet[b.Path]
		if aExact != bExact {
			if aExact {
				return -1
			}
			return 1
		}
		if c := cmp.Compare(rrfScores[b.Path], rrfScores[a.Path]); c != 0 {
			return c
		}
		return cmp.Compare(a.Path, b.Path)
	})

	// Focus subset for Shift-Left constraints, blast radius, and tests (avoid dragging noise from low-ranked files).
	focusLimit := min(len(matchedFiles), 6)
	if len(exactSet) > focusLimit {
		focusLimit = min(len(matchedFiles), len(exactSet))
	}
	focusFiles := matchedFiles[:focusLimit]
	focusPaths := make([]string, 0, len(focusFiles))
	for _, f := range focusFiles {
		focusPaths = append(focusPaths, f.Path)
	}

	// Reserve guaranteed floor for `[File]` contracts + tail reserve so Constraints/KB/Blast never starve code signatures.
	tailReserve := 0
	if len(matchedFiles) > 0 && (g != nil || len(notes) > 0 || len(sections) > 0) {
		tailReserve = 180
	}
	minFileChars := 0
	if len(matchedFiles) > 0 {
		minFileChars = max(budgetChars*38/100, 320)
		if opts.NoInlineKB {
			minFileChars = max(budgetChars*45/100, 360)
		}
		if minFileChars+tailReserve > budgetChars-120 {
			minFileChars = max(0, budgetChars-tailReserve-120)
		}
	}
	preFileCeiling := max(b.Len(), budgetChars-minFileChars-tailReserve)

	// 1. Constraints FIRST: Active Rules + Code Invariants + `.loup/memory.md` (<=25% budget, respecting file floor).
	constraintsCap := min(b.Len()+max(budgetChars*25/100, 260), preFileCeiling)
	renderConstraintsSections(&b, constraintsCap, g, files, focusFiles, focusPaths, opts)

	// 2. Top 1-2 inline active KB notes (<=22% budget) BEFORE file contracts so architectural constraints are read first.
	matchedNotes := selectRelevantKBNotes(g, notes, targets, focusFiles, focusPaths, bm25Hits)
	inlinedNoteFiles := make(map[string]bool)
	var remainingNotes []model.KBNote
	if len(matchedNotes) > 0 {
		kbInlineCap := budgetChars * 22 / 100
		if len(matchedFiles) == 0 {
			kbInlineCap = budgetChars * 60 / 100
		}
		inlineUsed := 0
		inlinedCount := 0
		for _, n := range matchedNotes {
			if !opts.NoInlineKB && inlinedCount < 2 && inlineUsed < kbInlineCap && b.Len() < preFileCeiling-100 {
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
				remForBody := min(kbInlineCap-inlineUsed-noteBuf.Len(), preFileCeiling-b.Len()-noteBuf.Len()-80)
				if remForBody > 60 && n.Body != "" {
					// Account for 2-space indent added per line so noteBuf never exceeds remTotal after indenting!
					bodyCap := max(40, remForBody*85/100)
					bodyPreview := compactKBBodyHeadingAware(n.Body, queryText, bodyCap)
					if bodyPreview != "" {
						fmt.Fprintf(&noteBuf, "  %s\n", strings.ReplaceAll(bodyPreview, "\n", "\n  "))
					}
				}
				noteStr := noteBuf.String()
				remTotal := min(kbInlineCap-inlineUsed, preFileCeiling-b.Len()-60)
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
	}

	// 3. 1-Shot Branch Handoff (when `--diff` / MCP `diff: true` supplies branch summary + sig deltas, <=150 tok).
	if len(opts.BranchHandoff) > 0 {
		handoffCap := min(b.Len()+600, preFileCeiling)
		renderBranchHandoff(&b, handoffCap, opts.BranchHandoff)
	}

	// 4. Blast Radius, Paired Tests, & Hotspots (<=20% budget, respecting file floor).
	blastCap := min(b.Len()+max(budgetChars*20/100, 260), preFileCeiling)
	if len(focusPaths) > 0 {
		if g != nil && b.Len() < blastCap-60 {
			br := g.RankedBlastRadius(focusPaths, 1)
			if len(br) > 0 {
				if len(br) > 12 {
					br = append(br[:12], fmt.Sprintf("+%d more", len(br)-12))
				}
				fmt.Fprintf(&b, "[Direct Dependents (1-hop)] %s\n", strings.Join(br, ", "))
			}
		}
		if !anyTargetIsTest && b.Len() < blastCap-60 {
			paired := graph.FindPairedTests(g, files, workingFiles, focusPaths)
			if len(paired) > 0 {
				testCmds := graph.InferTestCommands(repoRoot, paired)
				shown := paired
				if len(shown) > 10 {
					shown = append(shown[:10:10], fmt.Sprintf("+%d more", len(shown)-10))
				}
				fmt.Fprintf(&b, "[Paired Tests] %s\n", strings.Join(shown, ", "))
				if len(testCmds) > 0 && b.Len() < blastCap-40 {
					fmt.Fprintf(&b, "[Run Tests] %s\n", strings.Join(testCmds, " ; "))
				}
			}
		}
	}
	renderHotspotsSection(&b, blastCap, opts.Hotspots)

	// 5. BM25-Ranked Reusable Domain Helpers (<=15% budget, respecting file floor).
	helpersCap := min(b.Len()+max(budgetChars*15/100, 220), preFileCeiling)
	renderReusableHelpers(&b, helpersCap, files, focusFiles, focusPaths, queryText)

	// 6. File Contracts (uses ALL remaining budget minus compact tail reserve for imports & doc pointers!).
	var shownPaths []string
	if len(matchedFiles) > 0 {
		tailReserve := 180
		if g == nil && len(remainingNotes) == 0 && len(sections) == 0 {
			tailReserve = 0
		}
		filesCharCap := max(b.Len()+minFileChars, budgetChars-tailReserve)
		if filesCharCap > budgetChars-tailReserve && b.Len() < budgetChars-tailReserve {
			filesCharCap = budgetChars - tailReserve
		}
		truncatedFiles := 0
		primaryTarget := ""
		if len(targets) == 1 {
			primaryTarget = targets[0]
		}
		maxSymsPerFile := 0
		if len(matchedFiles) > 6 {
			maxSymsPerFile = 6
		} else if len(matchedFiles) > 3 {
			maxSymsPerFile = 8
		}
		for i, f := range matchedFiles {
			if i > 0 && b.Len() >= filesCharCap {
				truncatedFiles = len(matchedFiles) - i
				break
			}
			shownPaths = append(shownPaths, f.Path)
			writeFileSkeletonBlock(&b, f, primaryTarget, filesCharCap, maxSymsPerFile)
		}
		if truncatedFiles > 0 {
			fmt.Fprintf(&b, "... (+%d more files truncated to fit --budget %d; narrow target path)\n", truncatedFiles, budgetTokens)
		}

		// 7. Outgoing internal imports ONLY for actually-shown files, with Go package fan-out collapsing!
		if g != nil && len(shownPaths) > 0 && b.Len() < budgetChars-120 {
			outDeps := collapseGoPackageDeps(collectUniqueDeps(g, shownPaths))
			if len(outDeps) > 0 {
				if len(outDeps) > 12 {
					outDeps = append(outDeps[:12], fmt.Sprintf("+%d more", len(outDeps)-12))
				}
				fmt.Fprintf(&b, "[Outgoing Imports] %s\n", strings.Join(outDeps, ", "))
			}
		}
	}

	// 8. Remaining un-inlined KB Note pointers & Doc Sections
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

	docPaths := shownPaths
	if len(docPaths) == 0 {
		docPaths = focusPaths
	}
	hasDocHits := false
	if b.Len() < budgetChars-100 {
		docHits := selectRelevantDocSections(sections, targets, docPaths, bm25Hits, inlinedNoteFiles)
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
		if s.Name == target || strings.HasSuffix(s.Name, "."+target) {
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

func writeFileContextBlock(b *strings.Builder, f *astcore.FileFacts, target string, charCap int, maxSyms int) {
	fmt.Fprintf(b, "[File] %s (%d LOC, %s)\n", f.Path, f.LineCount, f.Lang)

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
		if b.Len() >= charCap || (maxSyms > 0 && i >= maxSyms) {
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

// collapseGoPackageDeps collapses Go package fan-out in `[Outgoing Imports]`:
// when >= 3 `.go` files come from the same package directory, emit `<dir>/ (N files)` as 1 entry
// so one imported Go package does not crowd out all other dependencies.
func collapseGoPackageDeps(deps []string) []string {
	goByDir := make(map[string][]string)
	var other []string
	for _, d := range deps {
		if strings.HasSuffix(d, ".go") {
			dir := filepath.ToSlash(filepath.Dir(d))
			if dir != "." && dir != "" {
				goByDir[dir] = append(goByDir[dir], d)
				continue
			}
		}
		other = append(other, d)
	}
	out := make([]string, 0, len(deps))
	out = append(out, other...)
	for dir, files := range goByDir {
		if len(files) >= 3 {
			out = append(out, fmt.Sprintf("%s/ (%d files)", dir, len(files)))
		} else {
			out = append(out, files...)
		}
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
