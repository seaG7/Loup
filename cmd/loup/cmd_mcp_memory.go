package main

import (
	"bytes"
	"context"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unicode"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/docindex"
	"github.com/seaG7/Loup/internal/gitrepo"
	"github.com/seaG7/Loup/internal/model"
	"github.com/seaG7/Loup/internal/rules"
)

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
					fmt.Fprintf(&b, "- %s (%d LOC, score=%.4f) -> run `loup ctx %s`\n", h.Path, loc, h.Score, h.Path)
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
