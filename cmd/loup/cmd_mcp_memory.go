package main

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unicode"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/config"
	"github.com/seaG7/Loup/internal/docindex"
	"github.com/seaG7/Loup/internal/gitrepo"
	"github.com/seaG7/Loup/internal/model"
	"github.com/seaG7/Loup/internal/rules"
)

func runMCPSearch(ctx context.Context, rawArgs json.RawMessage, cache *mcpSessionCache) (string, error) {
	var args struct {
		Query        string `json:"query"`
		ASTPattern   string `json:"ast_pattern"`
		Lang         string `json:"lang"`
		IncludeTests bool   `json:"include_tests"`
		Limit        int    `json:"limit"`
	}
	if err := json.Unmarshal(rawArgs, &args); err != nil {
		return "", fmt.Errorf("invalid loup_search arguments")
	}
	if strings.TrimSpace(args.Query) == "" && strings.TrimSpace(args.ASTPattern) == "" {
		return "", fmt.Errorf("query or ast_pattern is required")
	}
	snap, err := cache.getSnapshot(ctx)
	if err != nil {
		return "", err
	}
	limit := min(max(cmp.Or(args.Limit, 10), 1), 25)
	if strings.TrimSpace(args.ASTPattern) != "" {
		return runStructuralASTSearch(snap.repoRoot, args.ASTPattern, args.Lang, limit, snap.files), nil
	}
	var extraRankings [][]string
	if emb := docindex.RankByLocalEmbeddings(ctx, snap.cfg, snap.repo.CacheDir(), snap.searchIdx, snap.files, args.Query, limit); len(emb) > 0 {
		extraRankings = append(extraRankings, emb)
	}
	return formatUnifiedSearchOutput(snap.repoRoot, args.Query, limit, args.IncludeTests, extraRankings, snap.searchIdx, snap.docSearchIdx, snap.filesByPath, snap.notes, snap.sections), nil
}

func formatUnifiedSearchOutput(
	repoRoot, query string,
	limit int,
	includeTests bool,
	extraRankings [][]string,
	searchIdx *docindex.CodeSearchIndex,
	docSearchIdx *docindex.DocSearchIndex,
	filesByPath map[string]*astcore.FileFacts,
	notes []model.KBNote,
	sections []model.DocSection,
) string {
	var b strings.Builder
	fmt.Fprintf(&b, "=== LOUP SEARCH: %s ===\n", query)

	if searchIdx != nil {
		codeHits := searchIdx.SearchWithOptions(query, docindex.SearchOptions{
			TopK:          limit,
			IncludeTests:  includeTests,
			ExtraRankings: extraRankings,
		})
		if len(codeHits) > 0 {
			b.WriteString("[Code Files]\n")
			for _, h := range codeHits {
				loc := 0
				if ff := filesByPath[h.Path]; ff != nil {
					loc = ff.LineCount
				}
				line, snippet := docindex.FindBestSnippetLine(repoRoot, h.Path, query)
				if line > 0 && snippet != "" {
					fmt.Fprintf(&b, "- %s:%d (%d LOC, score=%.4f) | %s\n", h.Path, line, loc, h.Score, snippet)
				} else {
					fmt.Fprintf(&b, "- %s (%d LOC, score=%.4f) -> use loup_context or loup_symbol(read)\n", h.Path, loc, h.Score)
				}
			}
		}
		memHits := searchIdx.SearchMemories(query, 5)
		if len(memHits) > 0 {
			b.WriteString("[Project Memory]\n")
			for _, m := range memHits {
				staleTag := ""
				if stale, _ := docindex.MemoryAnchorDriftStatus(m, filesByPath); stale {
					staleTag = " [STALE: anchored symbol changed]"
				}
				fmt.Fprintf(&b, "- [%s:%s] (%s)%s %s\n", m.Kind, m.Scope, m.ID, staleTag, m.Text)
			}
		}
	}
	var docHits []docindex.BM25Hit
	if docSearchIdx != nil {
		docHits = docSearchIdx.Search(query, 6)
	} else if len(notes) > 0 || len(sections) > 0 {
		docHits = docindex.SearchBM25(query, notes, sections, 6)
	}
	if len(docHits) > 0 {
		b.WriteString("[KB & Docs]\n")
		for _, dh := range docHits {
			if dh.IsNote {
				fmt.Fprintf(&b, "- [KB] %s (%s, ~%d tok)\n", dh.Note.Title, dh.Note.File, dh.Note.TokenCount)
			} else {
				fmt.Fprintf(&b, "- [Doc] %s#L%d-L%d (%s, ~%d tok)\n", dh.Section.SourceFile, dh.Section.StartLine, dh.Section.EndLine, dh.Section.Heading, dh.Section.TokenCount)
			}
		}
	}
	return b.String()
}

// cmdSearch exposes `loup search "<query>" [--limit N] [--include-tests] [--ast "<pattern>"] [--lang <lang>]`.
func cmdSearch(ctx context.Context, args []string) int {
	fs := flag.NewFlagSet("search", flag.ContinueOnError)
	limit := fs.Int("limit", 10, "Maximum number of results")
	includeTests := fs.Bool("include-tests", false, "Rank test files equally with production files (default: 0.35x weight)")
	astPattern := fs.String("ast", "", "Run structural CST pattern search (e.g. 'fmt.Errorf($MSG)') across repo files")
	langFlag := fs.String("lang", "", "Optional language filter for --ast (e.g. go, ts, py, rs)")
	args = reorderFlags(args, map[string]bool{"limit": true, "ast": true, "lang": true})
	if err := fs.Parse(args); err != nil {
		return model.ExitRuntimeError
	}
	query := strings.TrimSpace(strings.Join(fs.Args(), " "))
	if query == "" && strings.TrimSpace(*astPattern) == "" {
		fmt.Fprintln(os.Stderr, "usage: loup search [--limit N] [--include-tests] [--ast \"<pattern>\"] [--lang <lang>] \"<query>\"")
		return model.ExitRuntimeError
	}
	repo, cfg, err := openRepoAndConfig(ctx)
	if err != nil {
		fmt.Fprintf(os.Stderr, "loup search: %v\n", err)
		return model.ExitRuntimeError
	}
	parser := astcore.NewParserWithRepo(repo.TopLevel)
	files, _, workingFiles := indexRepo(ctx, repo, parser)
	lim := min(max(*limit, 1), 25)
	if strings.TrimSpace(*astPattern) != "" {
		fmt.Print(runStructuralASTSearch(repo.TopLevel, *astPattern, *langFlag, lim, files))
		return model.ExitOK
	}
	notes, sections := indexDocs(ctx, repo, cfg, workingFiles)
	memRecs := docindex.LoadMemoryRecords(repo.TopLevel)
	searchIdx := loadRepoSearchIndex(repo, files, memRecs)
	byPath := make(map[string]*astcore.FileFacts, len(files))
	for _, f := range files {
		if f != nil {
			byPath[f.Path] = f
		}
	}
	var extraRankings [][]string
	if emb := docindex.RankByLocalEmbeddings(ctx, cfg, repo.CacheDir(), searchIdx, files, query, lim); len(emb) > 0 {
		extraRankings = append(extraRankings, emb)
	}
	fmt.Print(formatUnifiedSearchOutput(repo.TopLevel, query, lim, *includeTests, extraRankings, searchIdx, nil, byPath, notes, sections))
	return model.ExitOK
}

// runStructuralASTSearch reuses internal/rules' gotreesitter CST engine for instant read-only `loup search --ast`.
func runStructuralASTSearch(repoRoot, pattern, lang string, limit int, files []*astcore.FileFacts) string {
	var b strings.Builder
	fmt.Fprintf(&b, "=== LOUP AST SEARCH: %s ===\n", pattern)
	root, err := os.OpenRoot(repoRoot)
	if err != nil {
		return b.String()
	}
	defer root.Close()

	spec := model.RuleSpec{
		ID:        "AST_SEARCH",
		Kind:      model.RuleASTPattern,
		Scope:     []string{"**"},
		ScopeMode: "file",
		Lang:      strings.TrimSpace(lang),
		Pattern:   pattern,
		Severity:  model.SevAdvisory,
	}
	literals := extractPatternLiterals(pattern)
	rawByPath := make(map[string][]byte, min(64, len(files)))
	changed := make([]string, 0, min(64, len(files)))
	for _, f := range files {
		if f == nil {
			continue
		}
		if spec.Lang != "" && !rules.FileMatchesLang(f.Path, spec.Lang) {
			continue
		}
		if !filepath.IsLocal(filepath.FromSlash(f.Path)) {
			continue
		}
		if raw, rErr := root.ReadFile(f.Path); rErr == nil && len(raw) > 0 && len(raw) <= 512*1024 {
			if !rawMatchesAllLiterals(raw, literals) {
				continue // Fast literal pre-filter skips 95%+ of non-matching files before CST parsing!
			}
			rawByPath[f.Path] = gitrepo.NormalizeLF(raw)
			changed = append(changed, f.Path)
		}
	}
	hits := rules.Evaluate([]model.RuleSpec{spec}, rules.EvalContext{
		RepoFiles:    files,
		ChangedFiles: changed,
		RawByPath:    rawByPath,
	})
	if len(hits) == 0 {
		b.WriteString("(no structural CST matches)\n")
		return b.String()
	}
	shown := min(limit, len(hits))
	for _, h := range hits[:shown] {
		ev := strings.TrimSpace(h.Evidence)
		if runes := []rune(ev); len(runes) > 100 {
			ev = string(runes[:97]) + "..."
		}
		if ev != "" {
			fmt.Fprintf(&b, "- %s:%d | %s\n", h.File, h.Line, ev)
		} else {
			fmt.Fprintf(&b, "- %s:%d\n", h.File, h.Line)
		}
	}
	if len(hits) > shown {
		fmt.Fprintf(&b, "...(+%d more matches)\n", len(hits)-shown)
	}
	return b.String()
}

func extractPatternLiterals(pattern string) [][]byte {
	var out [][]byte
	seen := make(map[string]bool)
	var cur strings.Builder
	isMeta := false
	flush := func() {
		if !isMeta && cur.Len() >= 2 {
			tok := cur.String()
			if !seen[tok] {
				seen[tok] = true
				out = append(out, []byte(tok))
			}
		}
		cur.Reset()
		isMeta = false
	}
	for _, r := range pattern {
		if r == '$' {
			flush()
			isMeta = true
			continue
		}
		if unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_' {
			cur.WriteRune(r)
		} else {
			flush()
		}
	}
	flush()
	return out
}

func rawMatchesAllLiterals(raw []byte, literals [][]byte) bool {
	for _, lit := range literals {
		if !bytes.Contains(raw, lit) {
			return false
		}
	}
	return true
}

var _ config.Config

func runMCPMemory(ctx context.Context, rawArgs json.RawMessage, cache *mcpSessionCache) (string, error) {
	var args struct {
		Action     string   `json:"action"`
		Query      string   `json:"query"`
		ID         string   `json:"id"`
		Scope      string   `json:"scope"`
		Kind       string   `json:"kind"`
		Text       string   `json:"text"`
		Supersedes string   `json:"supersedes"`
		Anchors    []string `json:"anchors"`
	}
	if err := json.Unmarshal(rawArgs, &args); err != nil {
		return "", fmt.Errorf("invalid loup_memory arguments")
	}
	snap, err := cache.getSnapshot(ctx)
	if err != nil {
		return "", err
	}
	switch strings.ToLower(strings.TrimSpace(args.Action)) {
	case "search":
		q := strings.TrimSpace(args.Query)
		var hits []model.MemoryRecord
		if q != "" && snap.searchIdx != nil {
			hits = snap.searchIdx.SearchMemories(q, 10)
		} else {
			hits = docindex.SortMemoriesBySpecificity(snap.memRecords)
		}
		if len(hits) == 0 {
			savedNotes := readBoundedSessionHandoff(snap.repo.CacheDir(), snap.repo.CurrentBranch(ctx), 5)
			if len(savedNotes) == 0 {
				return "(no matching memory records)", nil
			}
			var sb strings.Builder
			sb.WriteString("[Session Handoff Notes]\n")
			for _, sn := range savedNotes {
				fmt.Fprintf(&sb, "- [handoff] %s\n", sn)
			}
			return sb.String(), nil
		}
		filesByPath := make(map[string]*astcore.FileFacts, len(snap.files))
		for _, ff := range snap.files {
			if ff != nil {
				filesByPath[filepath.ToSlash(ff.Path)] = ff
			}
		}
		var b strings.Builder
		for _, m := range hits[:min(12, len(hits))] {
			staleTag := ""
			if stale, _ := docindex.MemoryAnchorDriftStatus(m, filesByPath); stale {
				staleTag = " [STALE: anchored symbol changed]"
			}
			fmt.Fprintf(&b, "- [%s:%s] (%s)%s %s\n", m.Kind, m.Scope, m.ID, staleTag, m.Text)
		}
		if savedNotes := readBoundedSessionHandoff(snap.repo.CacheDir(), snap.repo.CurrentBranch(ctx), 3); len(savedNotes) > 0 {
			b.WriteString("[Session Handoff Notes]\n")
			for _, sn := range savedNotes {
				fmt.Fprintf(&b, "- [handoff] %s\n", sn)
			}
		}
		return b.String(), nil

	case "handoff":
		note := docindex.SanitizeMemoryText(args.Text)
		if note == "" || docindex.HasUnsafePromptRunes([]byte(args.Text)) {
			return "", fmt.Errorf("safe non-empty text is required for handoff")
		}
		if runes := []rune(note); len(runes) > 240 {
			note = string(runes[:237]) + "..."
		}
		if err := appendBoundedSessionHandoff(snap.repo.CacheDir(), snap.repo.CurrentBranch(ctx), note); err != nil {
			return "", err
		}
		return "Saved ephemeral session handoff note.", nil

	case "save":
		// SECURITY: repo writes via MCP are strictly opt-in (--allow-memory-write)!
		if !cache.allowMemoryWrite {
			return "", fmt.Errorf("loup_memory(action:\"save\") is disabled in default read-only MCP mode; restart with `loup mcp --allow-memory-write` or run `loup remember`")
		}
		var cleanAnchors []string
		var anchorHashes map[string]string
		if len(args.Anchors) > 0 {
			var aErr error
			cleanAnchors, aErr = docindex.ValidateMemoryAnchors(args.Anchors)
			if aErr != nil {
				return "", aErr
			}
			anchorHashes, _ = docindex.ComputeAnchorHashes(cleanAnchors, snap.files)
		}
		saved, dup, aErr := docindex.AppendMemoryRecord(snap.repoRoot, model.MemoryRecord{
			Kind:         args.Kind,
			Scope:        args.Scope,
			Text:         args.Text,
			Supersedes:   strings.TrimSpace(args.Supersedes),
			Anchors:      cleanAnchors,
			AnchorHashes: anchorHashes,
		})
		if aErr != nil {
			return "", aErr
		}
		if dup {
			return fmt.Sprintf("Memory already recorded (%s for `%s`).", saved.ID, saved.Scope), nil
		}
		return fmt.Sprintf("Saved %s %s for `%s` in %s.", saved.Kind, saved.ID, saved.Scope, docindex.MemoryJSONLRelPath), nil

	case "reverify":
		if !cache.allowMemoryWrite {
			return "", fmt.Errorf("loup_memory(action:\"reverify\") is disabled in default read-only MCP mode; restart with `loup mcp --allow-memory-write` or run `loup remember --reverify`")
		}
		targetID := strings.TrimSpace(args.ID)
		if targetID == "" {
			return "", fmt.Errorf("id is required for action=reverify")
		}
		raw, _ := os.ReadFile(filepath.Join(snap.repoRoot, filepath.FromSlash(docindex.MemoryJSONLRelPath)))
		recs := docindex.ParseMemoryJSONL(raw)
		idx := -1
		for i, r := range recs {
			if r.ID == targetID {
				idx = i
				break
			}
		}
		if idx < 0 {
			return "", fmt.Errorf("memory record %q not found in %s", targetID, docindex.MemoryJSONLRelPath)
		}
		if len(args.Anchors) > 0 {
			clean, aErr := docindex.ValidateMemoryAnchors(args.Anchors)
			if aErr != nil {
				return "", aErr
			}
			recs[idx].Anchors = clean
		}
		hashes, missing := docindex.ComputeAnchorHashes(recs[idx].Anchors, snap.files)
		if len(missing) > 0 {
			return "", fmt.Errorf("anchor(s) not found in live AST: %s", strings.Join(missing, ", "))
		}
		recs[idx].AnchorHashes = hashes
		if wErr := docindex.WriteMemoryJSONL(snap.repoRoot, recs); wErr != nil {
			return "", wErr
		}
		return fmt.Sprintf("Reverified %d AST anchor(s) for record %s.", len(hashes), targetID), nil

	default:
		return "", fmt.Errorf("unknown action %q (expected search | handoff | save | reverify)", args.Action)
	}
}
