package main

import (
	"bytes"
	"cmp"
	"context"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"unicode"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/config"
	"github.com/seaG7/Loup/internal/docindex"
	"github.com/seaG7/Loup/internal/gitrepo"
	"github.com/seaG7/Loup/internal/model"
	"github.com/seaG7/Loup/internal/rules"
)

func formatUnifiedSearchOutput(
	repoRoot, query string,
	limit int,
	memRecs []model.MemoryRecord,
	docSearchIdx *docindex.DocSearchIndex,
	filesByPath map[string]*astcore.FileFacts,
	notes []model.KBNote,
	sections []model.DocSection,
) string {
	memHits := docindex.SearchMemories(query, memRecs, min(5, max(1, limit)))
	return formatUnifiedSearchOutputPrecomputed(repoRoot, query, limit, memHits, nil, docSearchIdx, filesByPath, notes, sections)
}

func formatUnifiedSearchOutputPrecomputed(
	repoRoot, query string,
	limit int,
	memHits []model.MemoryRecord,
	unparsedExisting map[string]bool,
	docSearchIdx *docindex.DocSearchIndex,
	filesByPath map[string]*astcore.FileFacts,
	notes []model.KBNote,
	sections []model.DocSection,
) string {
	var b strings.Builder
	fmt.Fprintf(&b, "=== LOUP SEARCH: %s ===\n", query)

	if len(memHits) > 0 {
		b.WriteString("[Project Memory]\n")
		rawLookup := diskRawLookup(repoRoot)
		for _, m := range memHits {
			staleTag := ""
			// Skip drift verification for anchors whose file exists on disk but was excluded by the
			// 5-file cap or lacks a Core-3 local parser (SCIP-only files) to prevent false `[STALE: missing]`!
			canCheckDrift := true
			if len(unparsedExisting) > 0 {
				for _, anc := range m.Anchors {
					if fp, _, ok := strings.Cut(anc, "#"); ok {
						norm := filepath.ToSlash(strings.TrimPrefix(filepath.Clean(strings.TrimSpace(fp)), "./"))
						if unparsedExisting[norm] {
							canCheckDrift = false
							break
						}
					}
				}
			}
			if canCheckDrift {
				if stale, reason := docindex.MemoryAnchorDriftStatusWithRaw(m, filesByPath, rawLookup); stale {
					staleTag = " [STALE: " + cmp.Or(reason, "anchored symbol changed") + "]"
				}
			}
			fmt.Fprintf(&b, "- [%s:%s] (%s)%s %s\n", m.Kind, m.Scope, m.ID, staleTag, m.Text)
		}
	}
	var rawDocHits []docindex.BM25Hit
	docLimit := min(max(limit, 1), 15)
	if docSearchIdx != nil {
		rawDocHits = docSearchIdx.Search(query, docLimit*2)
	} else if len(notes) > 0 || len(sections) > 0 {
		rawDocHits = docindex.SearchBM25(query, notes, sections, docLimit*2)
	}
	// Scale BM25 relevance floor by corpus size so small repos (2-9 sections) keep exact doc matches,
	// while large repos filter weak incidental single-token README/CHANGELOG noise; also deduplicate
	// localized README mirrors (e.g. README.ru.md) regardless of score ordering whenever README.md matched.
	minDocScore := 0.0
	if len(sections) >= 10 {
		minDocScore = 1.5
	}
	hasRootREADME := false
	for _, dh := range rawDocHits {
		if !dh.IsNote && dh.Score < minDocScore {
			continue
		}
		srcFile := dh.Section.SourceFile
		if dh.IsNote {
			srcFile = dh.Note.File
		}
		if strings.EqualFold(filepath.Base(srcFile), "readme.md") {
			hasRootREADME = true
			break
		}
	}
	var docHits []docindex.BM25Hit
	for _, dh := range rawDocHits {
		if !dh.IsNote && dh.Score < minDocScore {
			continue
		}
		srcFile := dh.Section.SourceFile
		if dh.IsNote {
			srcFile = dh.Note.File
		}
		lowBase := strings.ToLower(filepath.Base(srcFile))
		if hasRootREADME && strings.HasPrefix(lowBase, "readme.") && strings.HasSuffix(lowBase, ".md") && lowBase != "readme.md" {
			continue
		}
		docHits = append(docHits, dh)
		if len(docHits) >= docLimit {
			break
		}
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
	if len(memHits) == 0 && len(docHits) == 0 {
		b.WriteString("(no matching KB notes, docs, or project memory; use --ast \"<pattern>\" for structural code search or native ripgrep/grep for text search)\n")
	}
	return b.String()
}

// cmdSearch exposes `loup ctx search [--limit N] [--include-tests] [--ast "<pattern>"] [--lang <lang>] "<query>"`.
func cmdSearch(ctx context.Context, args []string) int {
	fs := flag.NewFlagSet("ctx search", flag.ContinueOnError)
	limit := fs.Int("limit", 10, "Maximum number of results")
	includeTests := fs.Bool("include-tests", false, "Include test files in structural --ast search")
	astPattern := fs.String("ast", "", "Run structural CST pattern search (e.g. 'fmt.Errorf($MSG)') across repo files")
	langFlag := fs.String("lang", "", "Optional language filter for --ast (e.g. go, ts, py)")
	args = reorderFlags(args, map[string]bool{"limit": true, "ast": true, "lang": true})
	if err := fs.Parse(args); err != nil {
		return model.ExitRuntimeError
	}
	query := strings.TrimSpace(strings.Join(fs.Args(), " "))
	if query == "" && strings.TrimSpace(*astPattern) == "" {
		fmt.Fprintln(os.Stderr, "usage: loup ctx search [--limit N] [--include-tests] [--ast \"<pattern>\"] [--lang <lang>] \"<query>\"")
		return model.ExitRuntimeError
	}
	repo, cfg, err := openRepoAndConfig(ctx)
	if err != nil {
		fmt.Fprintf(os.Stderr, "loup ctx search: %v\n", err)
		return model.ExitRuntimeError
	}
	lim := min(max(*limit, 1), 25)
	if strings.TrimSpace(*astPattern) != "" {
		out, astErr := runStructuralASTSearchFast(ctx, repo, cfg, *astPattern, *langFlag, lim, *includeTests)
		if astErr != nil {
			fmt.Fprintf(os.Stderr, "loup ctx search --ast: %v\n", astErr)
			return model.ExitRuntimeError
		}
		fmt.Print(out)
		return model.ExitOK
	}
	// Zero full-repo AST indexing for text search! Parse locally ONLY the <=5 files anchored by matched memories.
	workingFiles, _ := repo.ListWorkingFiles(ctx)
	notes, sections := indexDocs(ctx, repo, cfg, workingFiles)
	memRecs := docindex.LoadMemoryRecords(repo.TopLevel)
	memHits := docindex.SearchMemories(query, memRecs, min(5, max(1, lim)))
	byPath, unparsedExisting := parseAnchoredMemoryFilesLimited(repo.TopLevel, memHits, 5)
	fmt.Print(formatUnifiedSearchOutputPrecomputed(repo.TopLevel, query, lim, memHits, unparsedExisting, nil, byPath, notes, sections))
	return model.ExitOK
}

// parseAnchoredMemoryFilesLimited locally parses at most `maxFiles` unique source files referenced
// by matched memory anchors (eliminating full-repo `indexRepoWithOpts` in `loup ctx search "<query>"`!).
// Also returns `unparsedExisting` for anchor files that exist on disk but were capped or lack a local AST parser
// so callers never falsely tag fresh SCIP/capped memories as `[STALE: anchored file ... missing]`.
func parseAnchoredMemoryFilesLimited(repoRoot string, memHits []model.MemoryRecord, maxFiles int) (map[string]*astcore.FileFacts, map[string]bool) {
	if repoRoot == "" || len(memHits) == 0 || maxFiles <= 0 {
		return nil, nil
	}
	root, err := os.OpenRoot(repoRoot)
	if err != nil {
		return nil, nil
	}
	defer root.Close()

	seen := make(map[string]bool, maxFiles*2)
	relPaths := make([]string, 0, maxFiles)
	unparsedExisting := make(map[string]bool)
	for _, m := range memHits {
		for _, anc := range m.Anchors {
			fp, _, ok := strings.Cut(anc, "#")
			if !ok {
				continue
			}
			norm := filepath.ToSlash(strings.TrimPrefix(filepath.Clean(strings.TrimSpace(fp)), "./"))
			if norm == "" || seen[norm] || !filepath.IsLocal(filepath.FromSlash(norm)) {
				continue
			}
			seen[norm] = true
			if info, sErr := root.Stat(filepath.FromSlash(norm)); sErr != nil || info.IsDir() {
				continue // Truly missing on disk -> let MemoryAnchorDriftStatusWithRaw flag it!
			}
			if len(relPaths) < maxFiles {
				relPaths = append(relPaths, norm)
			} else {
				unparsedExisting[norm] = true
			}
		}
	}
	if len(relPaths) == 0 {
		return nil, unparsedExisting
	}
	allBuiltin := true
	for _, rp := range relPaths {
		if !astcore.IsCoreBuiltinPath(rp) {
			allBuiltin = false
			break
		}
	}
	var parser astcore.Parser
	if allBuiltin {
		parser = astcore.NewParser()
	} else {
		parser = astcore.NewParserWithRepo(repoRoot)
	}
	localFiles, _ := parseLocalFilesForSurgicalRead(repoRoot, parser, relPaths)
	byPath := make(map[string]*astcore.FileFacts, len(localFiles))
	for _, f := range localFiles {
		if f != nil {
			byPath[filepath.ToSlash(f.Path)] = f
		}
	}
	for _, rp := range relPaths {
		if byPath[rp] == nil {
			unparsedExisting[rp] = true
		}
	}
	return byPath, unparsedExisting
}

var astSearchMetaVarRe = model.NewLazyRegexp(`\$\$\$[A-Z0-9_]*|\$[A-Z0-9_]+`)

// runStructuralASTSearchFast pre-compiles *rules.CompiledPattern ONCE per language and scans candidate
// files in parallel worker goroutines over ordered chunks for early exit + deterministic sorted output.
func runStructuralASTSearchFast(ctx context.Context, repo *gitrepo.Repo, cfg config.Config, pattern, lang string, limit int, includeTests bool) (string, error) {
	lang = strings.TrimSpace(lang)
	compiledByLang := make(map[string]*rules.CompiledPattern)
	defer func() {
		for _, cp := range compiledByLang {
			cp.Close()
		}
	}()
	if lang != "" {
		cp, err := rules.CompileStructuralPattern(lang, pattern)
		if err != nil {
			return "", err
		}
		compiledByLang[strings.ToLower(lang)] = cp
	}

	workingFiles, err := repo.ListWorkingFiles(ctx)
	if err != nil {
		return "", err
	}
	arch := config.DetectArchetype(repo.TopLevel)
	excludeGlobs := make([]string, 0, len(arch.DefaultExcludeGlobs)+len(arch.DefaultVendoredGlobs)+len(cfg.Git.ExcludePaths))
	excludeGlobs = append(excludeGlobs, arch.DefaultExcludeGlobs...)
	excludeGlobs = append(excludeGlobs, arch.DefaultVendoredGlobs...)
	excludeGlobs = append(excludeGlobs, cfg.Git.ExcludePaths...)
	excludeSet := rules.CompileGlobSet(excludeGlobs)
	userExcludeSet := rules.CompileGlobSet(cfg.Git.ExcludePaths)
	includeSet := rules.CompileGlobSet(cfg.Git.IncludePaths)

	type candidateFile struct {
		rel     string
		langKey string
	}
	slices.Sort(workingFiles)
	candidates := make([]candidateFile, 0, min(len(workingFiles), 512))
	for _, rel := range workingFiles {
		rel = filepath.ToSlash(rel)
		if !includeTests && astcore.IsTestFile(rel) {
			continue
		}
		if lang != "" {
			if !rules.FileMatchesLang(rel, lang) {
				continue
			}
		} else if !rules.SupportsStructFile(rel) {
			continue
		}
		if !filepath.IsLocal(filepath.FromSlash(rel)) {
			continue
		}
		if excludeSet != nil && excludeSet.Match(rel) {
			continue
		}
		if config.IsVendoredPath(rel) && !userExcludeSet.HasNegationMatch(rel) {
			continue
		}
		if includeSet != nil && !includeSet.Match(rel) {
			continue
		}
		lk := strings.ToLower(lang)
		if lk == "" {
			lk = rules.InferStructLang(rel)
		} else if strings.HasSuffix(strings.ToLower(rel), ".tsx") && (lk == "ts" || lk == "typescript") {
			lk = "tsx"
		}
		if lk == "" {
			continue
		}
		candidates = append(candidates, candidateFile{rel: rel, langKey: lk})
	}

	// Pre-compile pattern ONCE per distinct language present in candidates!
	var firstCompileErr error
	compileAttempted := make(map[string]bool)
	for _, c := range candidates {
		if _, ok := compiledByLang[c.langKey]; ok || compileAttempted[c.langKey] {
			continue
		}
		compileAttempted[c.langKey] = true
		cp, cErr := rules.CompileStructuralPattern(c.langKey, pattern)
		if cErr != nil {
			if firstCompileErr == nil {
				firstCompileErr = cErr
			}
			continue
		}
		compiledByLang[c.langKey] = cp
	}
	if len(compiledByLang) == 0 && firstCompileErr != nil {
		return "", firstCompileErr
	}

	root, err := os.OpenRoot(repo.TopLevel)
	if err != nil {
		return "", err
	}
	defer root.Close()

	literals := extractPatternLiterals(pattern)
	type astHit struct {
		file string
		line int
		ev   string
	}
	var allHits []astHit
	extraCount := 0
	stoppedEarly := false
	// Scan in deterministic ordered chunks with a goroutine worker pool so we can stop early
	// once we have `limit + 1` hits while preserving exact lexicographic file+line order!
	workers := max(1, min(runtime.GOMAXPROCS(0), len(candidates)))
	chunkSize := max(workers*4, 16)
	for start := 0; start < len(candidates) && ctx.Err() == nil; start += chunkSize {
		end := min(start+chunkSize, len(candidates))
		chunk := candidates[start:end]
		perFileHits := make([][]astHit, len(chunk))
		idxCh := make(chan int, len(chunk))
		for i := range chunk {
			idxCh <- i
		}
		close(idxCh)
		var wg sync.WaitGroup
		for range min(workers, len(chunk)) {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for i := range idxCh {
					if ctx.Err() != nil {
						return
					}
					c := chunk[i]
					cp := compiledByLang[c.langKey]
					if cp == nil {
						continue
					}
					info, lErr := root.Lstat(c.rel)
					if lErr != nil || info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Size() == 0 || info.Size() > 4*1024*1024 {
						continue
					}
					raw, rErr := root.ReadFile(c.rel)
					if rErr != nil || len(raw) == 0 || !rawMatchesAllLiterals(raw, literals) {
						continue
					}
					norm := gitrepo.NormalizeLF(raw)
					matches := rules.MatchCompiledSource(cp, norm)
					if len(matches) == 0 {
						continue
					}
					local := make([]astHit, 0, len(matches))
					for _, m := range matches {
						ev := ""
						if m.StartByte >= 0 && m.EndByte > m.StartByte && m.EndByte <= len(norm) {
							ev = strings.Join(strings.Fields(string(norm[m.StartByte:m.EndByte])), " ")
						}
						local = append(local, astHit{file: c.rel, line: m.StartLine, ev: ev})
					}
					perFileHits[i] = local
				}
			}()
		}
		wg.Wait()
		for _, fh := range perFileHits {
			if len(fh) > 0 {
				allHits = append(allHits, fh...)
			}
		}
		if len(allHits) > limit {
			extraCount = len(allHits) - limit
			stoppedEarly = end < len(candidates)
			break
		}
	}

	var b strings.Builder
	fmt.Fprintf(&b, "=== LOUP AST SEARCH: %s ===\n", pattern)
	if len(allHits) == 0 {
		b.WriteString("(no structural CST matches)\n")
		return b.String(), nil
	}
	shown := min(limit, len(allHits))
	for _, h := range allHits[:shown] {
		ev := strings.TrimSpace(h.ev)
		if runes := []rune(ev); len(runes) > 100 {
			ev = string(runes[:97]) + "..."
		}
		if ev != "" {
			fmt.Fprintf(&b, "- %s:%d | %s\n", h.file, h.line, ev)
		} else {
			fmt.Fprintf(&b, "- %s:%d\n", h.file, h.line)
		}
	}
	if extraCount > 0 || len(allHits) > shown {
		more := max(extraCount, len(allHits)-shown)
		if stoppedEarly {
			fmt.Fprintf(&b, "...(+%d+ more matches)\n", more)
		} else {
			fmt.Fprintf(&b, "...(+%d more matches)\n", more)
		}
	}
	return b.String(), nil
}

// runStructuralASTSearch preserves compatibility for unit tests passing pre-parsed FileFacts.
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
		if raw, rErr := root.ReadFile(f.Path); rErr == nil && len(raw) > 0 && len(raw) <= 4*1024*1024 {
			if !rawMatchesAllLiterals(raw, literals) {
				continue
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

// extractPatternLiterals strips ONLY true uppercase/wildcard meta-variables matching `metaVarRe`
// (`$VAR`, `$_`, `$$$`, `$$$ARGS`) so lowercase `$scope`/`$state` in JS/Svelte/PHP stay intact!
func extractPatternLiterals(pattern string) [][]byte {
	stripped := astSearchMetaVarRe.ReplaceAllString(pattern, " ")
	var out [][]byte
	seen := make(map[string]bool)
	var cur strings.Builder
	flush := func() {
		if cur.Len() >= 2 {
			tok := cur.String()
			if !seen[tok] {
				seen[tok] = true
				out = append(out, []byte(tok))
			}
		}
		cur.Reset()
	}
	for _, r := range stripped {
		if unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_' || r == '$' {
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
