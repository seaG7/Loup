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
	ActiveRules   []model.RuleSpec          // Shift-Left: `.loup/rules/*.toml` matching target scopes
	MemoryNotes   []MemoryEntry             // Legacy `.loup/memory.md` entries (backwards-compat)
	MemoryRecords  []model.MemoryRecord      // Canonical `.loup/memory.jsonl` + `.loup/memory.md` records
	SearchIndex    *docindex.CodeSearchIndex // Optional persistent BM25F + Trigram index (`search.cbor.zst`)
	DocSearchIndex *docindex.DocSearchIndex  // Optional pre-tokenized KB/Doc BM25 index (avoids per-call re-tokenization in MCP)
	Hotspots       []string                  // Shift-Left: cached 14d rework / hidden co-change partners
	TaskQuery     string                  // Shift-Left: `--task "<intent>"` natural-language pre-flight query
	BranchHandoff []string                // 1-shot session handoff bullets (branch, recent commits, exported sig deltas, untouched callers)
	DiffMode      bool                    // True for `loup ctx --diff`: skips full-repo Leiden/PPR and uses hunk-scoped rendering
	ChangedLines  map[string]map[int]bool // Optional per-file 1-based changed Head line numbers for hunk-scoped `--diff` skeletons
	RawLookup     func(path string) []byte // Optional lazy confined raw file loader for memory AnchorBodyHashes parity
	Explain       bool                     // Print deterministic budget allocation & ranking rationale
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

// ContextStats reports exact file/line/byte counts selected by ContextSliceMultiWithStats
// for honest `loup stats --gain` telemetry across file, directory, `--diff`, `--task`, and concept queries.
type ContextStats struct {
	SelectedFiles    []string
	SelectedRawLines int
	SelectedRawBytes int
}

// ContextSliceMulti returns 1-shot structured context for one or more targets (or concept queries via BM25):
// Query-Personalized PageRank ranking, line ranges, exported/internal signatures, outgoing imports,
// direct dependents, paired tests + runnable test commands, top 1-2 inline KB notes (<=25% budget),
// backlinks, and remaining retrievable doc/ADR pointers — strictly bounded within BudgetTokens.
func ContextSliceMulti(repoRoot string, g *graph.Graph, files []*astcore.FileFacts, workingFiles []string, opts ContextOptions) string {
	out, _ := ContextSliceMultiWithStats(repoRoot, g, files, workingFiles, opts)
	return out
}

// ContextSliceMultiWithStats returns the rendered context slice along with exact selected-file stats.
func ContextSliceMultiWithStats(repoRoot string, g *graph.Graph, files []*astcore.FileFacts, workingFiles []string, opts ContextOptions) (string, ContextStats) {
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
			if fileMatchesCtxTarget(g, f, t, strings.ToLower(t)) {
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
	if len(targets) > 0 && (opts.DocSearchIndex != nil || len(notes) > 0 || len(sections) > 0) {
		if opts.DocSearchIndex != nil {
			bm25Hits = opts.DocSearchIndex.Search(strings.Join(targets, " "), 8)
		} else {
			bm25Hits = docindex.SearchBM25(strings.Join(targets, " "), notes, sections, 8)
		}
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
					if !isSpecificKBScope(ap) {
						continue // Skip broad globs (`*`, `**`, `internal/**`) so --task doesn't flood with unrelated files!
					}
					var globMatches []*astcore.FileFacts
					for _, f := range files {
						if f != nil && !astcore.IsTestFile(f.Path) && !matchedSeen[f.Path] && pathMatchesScope(f.Path, ap) {
							globMatches = append(globMatches, f)
							if len(globMatches) > 12 {
								break
							}
						}
					}
					if len(globMatches) > 12 {
						continue // Broad glob matches too many files to be a crisp concept anchor
					}
					for _, f := range globMatches {
						matchedSeen[f.Path] = true
						matchedFiles = append(matchedFiles, f)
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
	// In `--diff` mode with exact diff targets, skip full-repo 15-iteration PPR (saves seconds on large repos!).
	var ppr map[string]float64
	if g != nil && !(opts.DiffMode && len(exactSet) > 0) {
		seeds := make([]string, 0, len(matchedFiles)+len(opts.Seeds))
		if opts.TaskQuery != "" && len(bm25List) > 0 {
			seeds = append(seeds, bm25List...)
		} else {
			for _, f := range matchedFiles {
				seeds = append(seeds, f.Path)
			}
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
	var rrfScores map[string]float64
	if opts.TaskQuery != "" && len(bm25List) > 0 {
		rrfScores = docindex.ReciprocalRankFusion(60.0, bm25List, bm25List, pprRanked)
	} else {
		rrfScores = docindex.ReciprocalRankFusion(60.0, bm25List, pprRanked)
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
	renderConstraintsSections(&b, constraintsCap, repoRoot, g, files, focusFiles, focusPaths, opts)

	// 2. Top 1-2 inline active KB notes (<=15% on --task, <=22% on file targets) BEFORE file contracts.
	// On --task queries, only inline KB notes that have positive BM25 query overlap OR exact non-wildcard
	// file/symbol/route/table anchor match (demote broad directory-glob notes like `apps/api/**` to 1-line pointers!).
	matchedNotes := selectRelevantKBNotes(g, notes, targets, focusFiles, focusPaths, bm25Hits)
	bm25NoteHit := make(map[string]bool, len(bm25Hits))
	for _, h := range bm25Hits {
		if h.IsNote && h.Score > 0 {
			bm25NoteHit[h.Note.File] = true
		}
	}
	inlinedNoteFiles := make(map[string]bool)
	var remainingNotes []model.KBNote
	if len(matchedNotes) > 0 {
		kbInlineCap := budgetChars * 22 / 100
		if opts.TaskQuery != "" {
			kbInlineCap = budgetChars * 15 / 100
		}
		if len(matchedFiles) == 0 {
			kbInlineCap = budgetChars * 60 / 100
		}
		inlineUsed := 0
		inlinedCount := 0
		for _, n := range matchedNotes {
			// Never re-inject always-loaded root agent instruction/rule files into inline `[KB Note]`!
			if isAlwaysLoadedAgentContextFile(n.File) {
				continue
			}
			allowInline := true
			if opts.TaskQuery != "" && !bm25NoteHit[n.File] && !noteHasExactNonWildcardAnchor(n, focusFiles, focusPaths) {
				allowInline = false
			}
			remTotal := min(kbInlineCap-inlineUsed, preFileCeiling-b.Len()-60)
			if allowInline && !opts.NoInlineKB && inlinedCount < 2 && remTotal >= 180 {
				tag := ""
				if n.Status == "archival" || docindex.IsArchivalKBPath(n.File) {
					tag = " [ADR]"
				} else if n.Status != "" && n.Status != "active" {
					tag = " [" + strings.ToUpper(n.Status) + "]"
				}
				var noteBuf strings.Builder
				fmt.Fprintf(&noteBuf, "[KB Note%s] %s (%s)\n", tag, n.Title, n.File)
				remForBody := min(kbInlineCap-inlineUsed-noteBuf.Len(), preFileCeiling-b.Len()-noteBuf.Len()-80)
				bodyPreview := ""
				if remForBody > 60 && n.Body != "" {
					bodyCap := max(40, remForBody*85/100)
					bodyPreview = compactKBBodyHeadingAware(n.Body, queryText, bodyCap)
				}
				// Deduplicate `Summary:` when the body preview already begins with the exact same text!
				if n.Summary != "" && !summaryDuplicatesBody(n.Summary, bodyPreview) {
					fmt.Fprintf(&noteBuf, "  Summary: %s\n", n.Summary)
				}
				if len(n.Backlinks) > 0 {
					fmt.Fprintf(&noteBuf, "  Backlinks: [[%s]]\n", strings.Join(n.Backlinks, "]], [["))
				}
				if bodyPreview != "" {
					fmt.Fprintf(&noteBuf, "  %s\n", strings.ReplaceAll(bodyPreview, "\n", "\n  "))
				}
				noteStr := noteBuf.String()
				if len(noteStr) > remTotal {
					noteStr = truncateUTF8Doc(noteStr, max(0, remTotal-4)) + "...\n"
				}
				b.WriteString(noteStr)
				inlineUsed += len(noteStr)
				inlinedCount++
				inlinedNoteFiles[n.File] = true
				continue
			}
			remainingNotes = append(remainingNotes, n)
		}
	}

	// 3. 1-Shot Branch Handoff (when `--diff` / MCP `diff: true` supplies branch summary + sig deltas, <=150 tok).
	if len(opts.BranchHandoff) > 0 {
		handoffCap := min(b.Len()+600, preFileCeiling)
		renderBranchHandoff(&b, handoffCap, opts.BranchHandoff)
	}

	renderBlastAndHelpers := func(blastLimit, helpersLimit int) {
		if len(focusPaths) > 0 {
			// Skip full-repo Leiden community detection in `--diff` mode (diff already has exact file scope!).
			if g != nil && !opts.DiffMode && b.Len() < blastLimit-60 {
				tightTask := opts.TaskQuery != "" && budgetTokens <= 1000
				if clusLine := formatPrimaryLeidenCluster(g, focusPaths[0], tightTask); clusLine != "" {
					b.WriteString(clusLine)
				}
			}
			if g != nil && b.Len() < blastLimit-60 {
				br := g.RankedBlastRadius(focusPaths, 1)
				if len(br) > 0 {
					if len(br) > 12 {
						br = append(br[:12], fmt.Sprintf("+%d more", len(br)-12))
					}
					fmt.Fprintf(&b, "[Direct Dependents (1-hop)] %s\n", strings.Join(br, ", "))
				}
			}
			if !anyTargetIsTest && b.Len() < blastLimit-60 {
				paired := graph.FindPairedTests(g, files, workingFiles, focusPaths)
				if len(paired) > 0 {
					topForCmd := paired
					if len(topForCmd) > 10 {
						topForCmd = topForCmd[:10]
					}
					testCmds := graph.InferTestCommands(repoRoot, topForCmd)
					joinedCmds := strings.Join(testCmds, " ; ")
					// Deduplicate: when `[Run Tests]` already lists the exact test files, don't repeat them in `[Paired Tests]`!
					allNamedInCmd := len(testCmds) > 0
					for _, tf := range topForCmd {
						normTF := filepath.ToSlash(tf)
						if !strings.Contains(joinedCmds, normTF) && !strings.Contains(joinedCmds, " "+filepath.Base(normTF)) {
							allNamedInCmd = false
							break
						}
					}
					if allNamedInCmd {
						extraSuffix := ""
						if len(paired) > len(topForCmd) {
							extraSuffix = fmt.Sprintf(" (+%d more paired tests)", len(paired)-len(topForCmd))
						}
						fmt.Fprintf(&b, "[Run Tests] %s%s\n", joinedCmds, extraSuffix)
					} else {
						shown := paired
						if len(shown) > 10 {
							shown = append(shown[:10:10], fmt.Sprintf("+%d more", len(shown)-10))
						}
						fmt.Fprintf(&b, "[Paired Tests] %s\n", strings.Join(shown, ", "))
						if len(testCmds) > 0 && b.Len() < blastLimit-40 {
							fmt.Fprintf(&b, "[Run Tests] %s\n", joinedCmds)
						}
					}
				}
			}
		}
		renderHotspotsSection(&b, blastLimit, opts.Hotspots)
		// Omit [Reusable Domain Helpers] in `--diff` mode unless `--task` is explicitly set (keeps diff briefs laser-focused).
		if !opts.DiffMode || strings.TrimSpace(opts.TaskQuery) != "" {
			renderReusableHelpers(&b, helpersLimit, g, files, focusFiles, focusPaths, queryText)
		}
	}

	// Tight-budget mode (<=1000 tok, e.g. `--task` 800-tok brief): prioritize target `[File]` skeletons
	// BEFORE `[Subsystem Cluster]` & `[Reusable Helpers]` so exact signatures/lines are never crowded out!
	tightFileFirst := budgetTokens <= 1000 && len(matchedFiles) > 0
	if !tightFileFirst {
		// 4. Blast Radius, Paired Tests, & Hotspots (<=20% budget, respecting file floor).
		blastCap := min(b.Len()+max(budgetChars*20/100, 260), preFileCeiling)
		// 5. BM25-Ranked Reusable Domain Helpers (<=15% budget, respecting file floor).
		helpersCap := min(blastCap+max(budgetChars*15/100, 220), preFileCeiling)
		renderBlastAndHelpers(blastCap, helpersCap)
	}

	// 6. File Contracts (uses ALL remaining budget minus compact tail reserve for imports & doc pointers!).
	var shownPaths []string
	if len(matchedFiles) > 0 {
		tailReserve := 180
		if tightFileFirst {
			tailReserve = max(240, budgetChars*22/100)
		}
		if g == nil && len(remainingNotes) == 0 && len(sections) == 0 && !tightFileFirst {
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
		primaryFileCap := filesCharCap
		neighborBudget := 0
		if g != nil && len(ppr) > 0 && filesCharCap-b.Len() >= 600 {
			neighborBudget = (filesCharCap - b.Len()) * 20 / 100
			primaryFileCap = filesCharCap - neighborBudget
		}
		lazyMemberBudget := budgetChars * 40 / 100
		availFileChars := max(240, primaryFileCap-b.Len())
		fairShare := 0
		if opts.DiffMode && len(matchedFiles) > 1 {
			fairShare = max(280, availFileChars/min(len(matchedFiles), 6))
		}
		for i, f := range matchedFiles {
			if i > 0 && b.Len() >= primaryFileCap {
				truncatedFiles = len(matchedFiles) - i
				break
			}
			shownPaths = append(shownPaths, f.Path)
			fileCap := primaryFileCap
			if fairShare > 0 && i < len(matchedFiles)-1 {
				fileCap = min(primaryFileCap, b.Len()+fairShare)
			}
			changedLns := opts.ChangedLines[f.Path]
			if opts.DiffMode && len(changedLns) > 0 && f.LineCount > 120 {
				writeFileSkeletonBlockHunkScoped(&b, f, changedLns, fileCap, maxSymsPerFile)
			} else if i < 3 && repoRoot != "" {
				writeFileSkeletonBlockLazy(&b, repoRoot, f, primaryTarget, fileCap, maxSymsPerFile, &lazyMemberBudget)
			} else {
				writeFileSkeletonBlock(&b, f, primaryTarget, fileCap, maxSymsPerFile)
			}
		}
		if truncatedFiles > 0 {
			fmt.Fprintf(&b, "... (+%d more files truncated to fit --budget %d; narrow target path)\n", truncatedFiles, budgetTokens)
		}
		if neighborBudget > 0 {
			renderPPRNeighborContracts(&b, filesCharCap, g, byFileMap, shownPaths, ppr)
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
	if tightFileFirst && b.Len() < budgetChars-100 {
		blastCap := min(b.Len()+max(budgetChars*20/100, 220), budgetChars-80)
		helpersCap := min(budgetChars-80, blastCap+180)
		renderBlastAndHelpers(blastCap, helpersCap)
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
	truncated := false
	if len(out) > budgetChars {
		truncated = true
		const suffix = "\n... (truncated to --budget token limit)\n"
		out = truncateUTF8Doc(out, max(0, budgetChars-len(suffix))) + suffix
	}
	if opts.Explain {
		usedTok := max(1, (len(out)+3)/4)
		var exp strings.Builder
		exp.WriteString("\n[Explain]\n")
		fmt.Fprintf(&exp, "- budget: ~%d / %d tokens (truncated=%t)\n", usedTok, budgetTokens, truncated)
		fmt.Fprintf(&exp, "- ranking: targets=%d matched_files=%d matched_kb=%d rules=%d memory=%d\n",
			len(targets), len(matchedFiles), len(matchedNotes), len(opts.ActiveRules), len(opts.MemoryRecords))
		out += exp.String()
	}
	var stats ContextStats
	seenStats := make(map[string]bool, len(shownPaths))
	for _, sp := range shownPaths {
		if seenStats[sp] {
			continue
		}
		seenStats[sp] = true
		stats.SelectedFiles = append(stats.SelectedFiles, sp)
		if f := byFileMap[sp]; f != nil && f.LineCount > 0 {
			stats.SelectedRawLines += f.LineCount
		}
		if repoRoot != "" {
			if info, err := os.Stat(filepath.Join(repoRoot, filepath.FromSlash(sp))); err == nil && !info.IsDir() && info.Size() > 0 {
				stats.SelectedRawBytes += int(info.Size())
			}
		}
	}
	return out, stats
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

func fileMatchesCtxTarget(g *graph.Graph, f *astcore.FileFacts, target, targetLower string) bool {
	dom := graph.InferDomain(f.Path)
	if g != nil {
		dom = g.FileDomain(f.Path)
	}
	if f.Path == target || strings.HasPrefix(f.Path, target+"/") || dom == target {
		return true
	}
	for _, s := range f.Symbols {
		if s.Name == target || strings.HasSuffix(s.Name, "."+target) || (s.ParentSym != "" && s.ParentSym+"."+s.Name == target) {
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

// noteHasExactNonWildcardAnchor returns true iff a KB note explicitly anchors an exact file path
// (without `*` wildcards), exact symbol (`file#Sym`), route, or SQL table present in focusFiles.
func noteHasExactNonWildcardAnchor(n model.KBNote, focusFiles []*astcore.FileFacts, focusPaths []string) bool {
	focusSet := make(map[string]bool, len(focusPaths))
	for _, fp := range focusPaths {
		focusSet[fp] = true
	}
	for _, ap := range n.AppliesPaths {
		clean := strings.TrimPrefix(strings.ReplaceAll(strings.TrimSpace(ap), `\`, "/"), "./")
		if clean == "" || strings.ContainsAny(clean, "*?") {
			continue
		}
		if focusSet[clean] {
			return true
		}
	}
	for _, as := range n.AppliesSyms {
		if fp, _, ok := strings.Cut(as, "#"); ok && focusSet[fp] {
			return true
		}
	}
	for _, f := range focusFiles {
		if f != nil && fileMatchesKBAnchors(f, n) {
			return true
		}
	}
	return false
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
		for _, e := range g.OutEdges(fid, 0) {
			if e.Kind != model.EdgeImports && e.Kind != model.EdgeTypeImports {
				continue
			}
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
