package main

import (
	"context"
	"fmt"
	"io"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/config"
	"github.com/seaG7/Loup/internal/digest"
	"github.com/seaG7/Loup/internal/docindex"
	"github.com/seaG7/Loup/internal/gitrepo"
	"github.com/seaG7/Loup/internal/hooks"
	"github.com/seaG7/Loup/internal/model"
)

var (
	errFrameGoFailPkgRe = model.NewLazyRegexp(`(?m)^FAIL\t(\S+)`)
	errFrameGoBaseRe    = model.NewLazyRegexp(`(?m)^\s+([A-Za-z0-9_.-]+\.go):(\d+):`)
	errFrameGoStackRe   = model.NewLazyRegexp(`(?m)^\s+((?:[A-Za-z]:[/\\]|/)[^\r\n:]+?\.go):(\d+)(?:\s|$)`)
	errFrameNodeParenRe = model.NewLazyRegexp(`at\s+(?:[^\r\n(]+\s+)?\(((?:file://(?:localhost)?/(?:[A-Za-z]:[/\\])?|(?:[A-Za-z]:[/\\]|/)?)[^\r\n]+?\.(?:ts|tsx|js|jsx|mts|cts|mjs|cjs|vue|svelte)):(\d+)(?::\d+)?\)`)
	errFrameNodeBareRe  = model.NewLazyRegexp(`(?:at\s+|❯\s+)((?:file://(?:localhost)?/(?:[A-Za-z]:[/\\])?|(?:[A-Za-z]:[/\\]|/)?)[^\r\n:]+?\.(?:ts|tsx|js|jsx|mts|cts|mjs|cjs|vue|svelte)):(\d+)(?::\d+)?`)
	errFramePythonRe    = model.NewLazyRegexp(`File\s+"([^"]+\.py)",\s+line\s+(\d+)`)
	errFramePyShortRe   = model.NewLazyRegexp(`(?m)^\s*((?:[A-Za-z]:[/\\])?[^\s:]+\.py):(\d+):\s+(?:in\s+\S+|[A-Za-z_][A-Za-z0-9_]*(?:Error|Exception|Failure)\b|E\s+)`)
	errFrameCSharpRe       = model.NewLazyRegexp(`\bin\s+((?:[A-Za-z]:[/\\])?[^\r\n:]+\.cs):line\s+(\d+)`)
	errFrameParenLineColRe = model.NewLazyRegexp(`(?m)^\s*((?:[A-Za-z]:[/\\])?[^\r\n]+?\.(?:ts|tsx|js|jsx|mts|cts|mjs|cjs|vue|svelte|cs|go|py))\((\d+),\d+\):\s*(?:error|warning)\b`)
	errFrameGenericRe      = model.NewLazyRegexp(`((?:[A-Za-z]:[/\\])?[A-Za-z0-9_./\\()\[\]%+-]+\.(?:go|ts|tsx|js|jsx|mts|cts|mjs|cjs|py|rs|cs|java|kt|kts|c|cc|cpp|cxx|h|hpp|rb|php|swift|dart|vue|svelte)):(\d+)(?::\d+)?`)
)

// runCtxFromError implements `loup ctx --from-error <path|last|<recall-id>|->`: parses repo-local file:line frames
// from Go/Node/TS/Vitest/Python/C#/generic errors or stacktraces (strictly read-only!), deduplicates
// by `(RelFile, EnclosingSymName)` with combined `hit lines: ...`, and prints `[Error]`, bounded enclosing symbols,
// and `[Callers & Invariants]` from precomputed local caches (zero full-repo graph build!).
func runCtxFromError(ctx context.Context, repo *gitrepo.Repo, cfg config.Config, source string, budgetTokens, maxLines int) int {
	return runCtxFromErrorWithPrompt(ctx, repo, cfg, source, budgetTokens, maxLines, false)
}

func runCtxFromErrorWithPrompt(ctx context.Context, repo *gitrepo.Repo, cfg config.Config, source string, budgetTokens, maxLines int, promptMode bool) int {
	const maxErrInputBytes = 256 * 1024
	var raw []byte
	var err error
	trimmedSrc := strings.TrimSpace(source)
	switch {
	case trimmedSrc == "-":
		raw, err = io.ReadAll(io.LimitReader(os.Stdin, maxErrInputBytes))
	case strings.EqualFold(trimmedSrc, "last"):
		raw, err = readLastErrorLog(repo.CacheDir())
		if err != nil {
			// Fallback to latest saved wrap recall log if last-error.log.zst does not exist yet
			if latestID, lErr := digest.LatestWrapLogID(repo.CacheDir()); lErr == nil && latestID != "" {
				if recalled, rErr := digest.RecallWrapLogWithContext(repo.CacheDir(), latestID, 0, 0, "", 0, 200, maxErrInputBytes); rErr == nil && recalled != "" {
					raw = []byte(recalled)
					err = nil
				}
			}
		}
	case isRecallLogID(trimmedSrc) && !fileExistsUnderRepo(repo.TopLevel, trimmedSrc):
		var recalled string
		recalled, err = digest.RecallWrapLogWithContext(repo.CacheDir(), trimmedSrc, 0, 0, "", 0, 250, maxErrInputBytes)
		if err == nil {
			raw = []byte(recalled)
		}
	default:
		relSrc := gitrepo.ToRepoRel(repo.TopLevel, trimmedSrc)
		if relSrc == "" {
			clean := strings.TrimPrefix(filepath.ToSlash(filepath.Clean(strings.ReplaceAll(trimmedSrc, `\`, "/"))), "./")
			if clean != "" && !strings.HasPrefix(clean, "/") && filepath.IsLocal(filepath.FromSlash(clean)) {
				relSrc = clean
			}
		}
		if relSrc == "" || !filepath.IsLocal(filepath.FromSlash(relSrc)) {
			fmt.Fprintf(os.Stderr, "loup ctx --from-error: path %q must be inside repository root (or pass 'last', <recall-id>, or '-' for stdin)\n", source)
			return model.ExitRuntimeError
		}
		root, oErr := os.OpenRoot(repo.TopLevel)
		if oErr != nil {
			fmt.Fprintf(os.Stderr, "loup ctx --from-error: %v\n", oErr)
			return model.ExitRuntimeError
		}
		f, fErr := root.Open(filepath.FromSlash(relSrc))
		if fErr != nil {
			_ = root.Close()
			fmt.Fprintf(os.Stderr, "loup ctx --from-error: %v\n", fErr)
			return model.ExitRuntimeError
		}
		raw, err = io.ReadAll(io.LimitReader(f, maxErrInputBytes))
		_ = f.Close()
		_ = root.Close()
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "loup ctx --from-error: %v\n", err)
		return model.ExitRuntimeError
	}
	frames := extractRepoLocalErrorFrames(repo.TopLevel, string(raw), 64)
	if len(frames) == 0 {
		fmt.Println("loup ctx --from-error: no repository-local file:line frames found in input.")
		return model.ExitOK
	}
	relPaths := make([]string, 0, len(frames))
	seenRel := make(map[string]bool, len(frames))
	for _, fr := range frames {
		if !seenRel[fr.RelFile] {
			seenRel[fr.RelFile] = true
			relPaths = append(relPaths, fr.RelFile)
		}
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
		parser = astcore.NewParserWithRepo(repo.TopLevel)
	}
	localFiles, preloaded := parseLocalFilesForSurgicalRead(repo.TopLevel, parser, relPaths)
	errSummary := buildCompactErrorHeader(raw)
	callersAndInvs := buildErrorCallersAndInvariants(repo, relPaths)
	outStr, totalRawBytes, totalRawLines, totalOutLines := renderDeduplicatedErrorFramesWithExtras(repo.TopLevel, localFiles, preloaded, frames, errSummary, callersAndInvs, budgetTokens, maxLines)
	if promptMode {
		outStr = wrapPromptContext("from-error", outStr)
	}
	fmt.Print(outStr)
	if cfg.Analytics.Enabled && totalRawBytes > 0 {
		headSHA, _ := repo.HeadSHA(ctx)
		recordSymbolReadSavings(sharedRunsDir(repo), resolveTelemetryBranch(repo), headSHA, "ctx", "ctx_error", totalRawBytes, totalRawLines, outStr, totalOutLines, 0)
	}
	return model.ExitOK
}

func isRecallLogID(s string) bool {
	if len(s) < 8 || len(s) > 16 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

func fileExistsUnderRepo(repoRoot, p string) bool {
	if p == "" || strings.Contains(p, "..") {
		return false
	}
	_, err := os.Stat(filepath.Join(repoRoot, filepath.FromSlash(p)))
	return err == nil
}

func buildCompactErrorHeader(raw []byte) string {
	brief := digest.ParseRawLog(raw)
	if brief == nil || len(brief.Failures) == 0 {
		return ""
	}
	f0 := brief.Failures[0]
	var b strings.Builder
	b.WriteString("[Error]\n")
	fmt.Fprintf(&b, "- %s (%s)\n", strings.TrimSpace(f0.Title), f0.FailureClass)
	if f0.Details != "" {
		lines := 0
		for ln := range strings.SplitSeq(strings.ReplaceAll(f0.Details, "\r\n", "\n"), "\n") {
			tr := strings.TrimSpace(ln)
			if tr == "" || tr == strings.TrimSpace(f0.Title) {
				continue
			}
			if rs := []rune(tr); len(rs) > 160 {
				tr = string(rs[:157]) + "..."
			}
			b.WriteString("  " + tr + "\n")
			lines++
			if lines >= 3 {
				break
			}
		}
	}
	return b.String()
}

func buildErrorCallersAndInvariants(repo *gitrepo.Repo, relPaths []string) string {
	if repo == nil || len(relPaths) == 0 {
		return ""
	}
	cacheDir := repo.CacheDir()
	var lines []string
	seenDep := make(map[string]bool)
	for _, rp := range relPaths[:min(len(relPaths), 6)] {
		if ent, ok := hooks.LookupJITIndex(cacheDir, rp); ok {
			var deps []string
			for _, d := range ent.Dependents {
				if !seenDep[d] {
					seenDep[d] = true
					deps = append(deps, d)
				}
				if len(deps) >= 4 {
					break
				}
			}
			if len(deps) > 0 {
				lines = append(lines, fmt.Sprintf("- Callers of %s: %s", rp, strings.Join(deps, ", ")))
			}
			if len(ent.PairedTests) > 0 {
				lines = append(lines, fmt.Sprintf("- Tests for %s: %s", rp, strings.Join(ent.PairedTests[:min(len(ent.PairedTests), 3)], ", ")))
			}
		}
	}
	relSet := make(map[string]bool, len(relPaths))
	for _, rp := range relPaths {
		relSet[filepath.ToSlash(rp)] = true
	}
	for _, rec := range docindex.LoadMemoryRecords(repo.TopLevel) {
		if rec.Kind == "" || rec.Text == "" || (rec.Status != "" && rec.Status != "active") {
			continue
		}
		matched := false
		if sc := filepath.ToSlash(strings.TrimSpace(rec.Scope)); sc != "" {
			for rp := range relSet {
				if rp == sc || strings.HasPrefix(rp, strings.TrimSuffix(sc, "/")+"/") {
					matched = true
					break
				}
			}
		}
		if !matched {
			for _, a := range rec.Anchors {
				filePart, _, _ := strings.Cut(a, "#")
				if relSet[filepath.ToSlash(strings.TrimSpace(filePart))] {
					matched = true
					break
				}
			}
		}
		if matched {
			txt := strings.TrimSpace(rec.Text)
			if rs := []rune(txt); len(rs) > 160 {
				txt = string(rs[:157]) + "..."
			}
			lines = append(lines, fmt.Sprintf("- Memory (%s): %s", rec.Kind, txt))
			if len(lines) >= 10 {
				break
			}
		}
	}
	if len(lines) == 0 {
		return ""
	}
	return "[Callers & Invariants]\n" + strings.Join(lines, "\n") + "\n"
}

func renderDeduplicatedErrorFrames(
	repoRoot string,
	localFiles []*astcore.FileFacts,
	preloaded map[string][]byte,
	frames []fileLineTarget,
	budgetTokens, maxLines int,
) (outStr string, totalRawBytes, totalRawLines, totalOutLines int) {
	return renderDeduplicatedErrorFramesWithExtras(repoRoot, localFiles, preloaded, frames, "", "", budgetTokens, maxLines)
}

// renderDeduplicatedErrorFramesWithExtras groups stacktrace frames by `(RelFile, EnclosingSymName)` so a function
// hit on multiple lines (e.g. 42, 48, 55) is printed ONCE with `[hit lines: 42, 48, 55]` in its header,
// prefixed with `[Error]` summary and suffixed with `[Callers & Invariants]`.
func renderDeduplicatedErrorFramesWithExtras(
	repoRoot string,
	localFiles []*astcore.FileFacts,
	preloaded map[string][]byte,
	frames []fileLineTarget,
	errSummary, callersAndInvs string,
	budgetTokens, maxLines int,
) (outStr string, totalRawBytes, totalRawLines, totalOutLines int) {
	filesByPath := buildFilesByPathMap(localFiles)
	type symGroupKey struct {
		relFile string
		symName string
	}
	type frameGroup struct {
		relFile  string
		symName  string
		hitLines []int
		fallback fileLineTarget
	}
	var groups []*frameGroup
	byKey := make(map[symGroupKey]*frameGroup)
	for _, fr := range frames {
		symName := findEnclosingSymName(filesByPath[fr.RelFile], fr.Line)
		if symName != "" {
			k := symGroupKey{relFile: fr.RelFile, symName: symName}
			if g, exists := byKey[k]; exists {
				if !slices.Contains(g.hitLines, fr.Line) {
					g.hitLines = append(g.hitLines, fr.Line)
				}
				continue
			}
			if len(groups) >= 6 {
				continue
			}
			g := &frameGroup{relFile: fr.RelFile, symName: symName, hitLines: []int{fr.Line}, fallback: fr}
			byKey[k] = g
			groups = append(groups, g)
			continue
		}
		if len(groups) >= 6 {
			continue
		}
		groups = append(groups, &frameGroup{relFile: fr.RelFile, hitLines: []int{fr.Line}, fallback: fr})
	}

	var b strings.Builder
	fmt.Fprintf(&b, "=== LOUP ERROR CONTEXT (%d unique symbol/frame(s) from %d frame(s)) ===\n", len(groups), len(frames))
	if errSummary != "" {
		b.WriteString(errSummary)
	}
	counted := make(map[string]bool, len(groups))
	perFrameLines := min(max(maxLines, 40), 120)
	emitted := 0
	for _, g := range groups {
		slices.Sort(g.hitLines)
		lineStrs := make([]string, len(g.hitLines))
		for j, ln := range g.hitLines {
			lineStrs[j] = strconv.Itoa(ln)
		}
		var out string
		var rb, rl, ol int
		var fErr error
		var hdr string
		if g.symName != "" {
			hdr = fmt.Sprintf("[Frame: %s#%s | hit lines: %s]\n", g.relFile, g.symName, strings.Join(lineStrs, ", "))
			out, rb, rl, ol, fErr = renderSymbolReadBatchWithCache(repoRoot, localFiles, preloaded, []symbolTarget{{RelFile: g.relFile, SymName: g.symName}}, 0, perFrameLines, true, false)
		} else {
			hdr = fmt.Sprintf("[Frame: %s | hit lines: %s]\n", g.relFile, strings.Join(lineStrs, ", "))
			out, rb, rl, ol, fErr = renderFileLineTargetWithCache(repoRoot, localFiles, preloaded, g.fallback, perFrameLines)
		}
		if fErr != nil {
			continue
		}
		if emitted > 0 {
			b.WriteByte('\n')
		}
		emitted++
		b.WriteString(hdr)
		b.WriteString(out)
		if !counted[g.relFile] {
			counted[g.relFile] = true
			totalRawBytes += rb
			totalRawLines += rl
		}
		totalOutLines += ol
	}
	if callersAndInvs != "" {
		b.WriteByte('\n')
		b.WriteString(callersAndInvs)
	}
	outStr = b.String()
	if budgetTokens > 0 && len(outStr) > budgetTokens*4 {
		cut := budgetTokens * 4
		for cut > 0 && !utf8.RuneStart(outStr[cut]) {
			cut--
		}
		if nl := strings.LastIndexByte(outStr[:cut], '\n'); nl > cut/2 {
			cut = nl
		}
		outStr = outStr[:cut] + fmt.Sprintf("\n... (truncated to --budget %d tok)\n", budgetTokens)
	}
	return outStr, totalRawBytes, totalRawLines, totalOutLines
}

func findEnclosingSymName(ff *astcore.FileFacts, line int) string {
	if ff == nil || line <= 0 {
		return ""
	}
	var best *astcore.SymbolDecl
	for i := range ff.Symbols {
		s := &ff.Symbols[i]
		if s.StartLine <= line && s.EndLine >= line {
			if best == nil || (s.EndLine-s.StartLine) < (best.EndLine-best.StartLine) {
				best = s
			}
		}
	}
	if best == nil || best.Name == "" {
		return ""
	}
	if best.ParentSym != "" && !strings.Contains(best.Name, ".") {
		return best.ParentSym + "." + best.Name
	}
	return best.Name
}

func readGoModPath(repoRoot string) string {
	raw, err := os.ReadFile(filepath.Join(repoRoot, "go.mod"))
	if err != nil {
		return ""
	}
	for line := range strings.SplitSeq(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n") {
		tr := strings.TrimSpace(line)
		if rest, ok := strings.CutPrefix(tr, "module "); ok {
			return strings.Trim(strings.TrimSpace(rest), `"`)
		}
	}
	return ""
}

func normalizeErrorFramePath(rawPath string) string {
	p := strings.TrimSpace(rawPath)
	if strings.HasPrefix(strings.ToLower(p), "file://") {
		if u, err := url.Parse(p); err == nil && u.Path != "" {
			if dec, dErr := url.PathUnescape(u.Path); dErr == nil {
				p = dec
			} else {
				p = u.Path
			}
			// Windows file URI: `file:///D:/Reps/app/src/a.ts` -> u.Path is `/D:/Reps/app/src/a.ts` -> strip leading `/`!
			if len(p) >= 3 && p[0] == '/' && ((p[1] >= 'A' && p[1] <= 'Z') || (p[1] >= 'a' && p[1] <= 'z')) && p[2] == ':' {
				p = p[1:]
			}
		} else {
			p = strings.TrimPrefix(p, "file://")
			if len(p) >= 3 && p[0] == '/' && p[2] == ':' {
				p = p[1:]
			}
		}
	}
	norm := strings.ReplaceAll(strings.TrimSpace(p), `\`, "/")
	// Trim unbalanced leading `(` / `[` prefixes while preserving balanced Next.js `(group)` and `[id]`!
	for strings.Count(norm, "(") > strings.Count(norm, ")") {
		idx := strings.IndexByte(norm, '(')
		if idx < 0 {
			break
		}
		norm = norm[idx+1:]
	}
	for strings.Count(norm, "[") > strings.Count(norm, "]") {
		idx := strings.IndexByte(norm, '[')
		if idx < 0 {
			break
		}
		norm = norm[idx+1:]
	}
	return norm
}

func extractRepoLocalErrorFrames(repoRoot, text string, maxFrames int) []fileLineTarget {
	if repoRoot == "" || strings.TrimSpace(text) == "" {
		return nil
	}
	root, err := os.OpenRoot(repoRoot)
	if err != nil {
		return nil
	}
	defer root.Close()
	var out []fileLineTarget
	seen := make(map[string]bool)
	tryAdd := func(rawPath, lineStr string) {
		if len(out) >= maxFrames {
			return
		}
		ln, aErr := strconv.Atoi(strings.TrimSpace(lineStr))
		if aErr != nil || ln <= 0 {
			return
		}
		norm := normalizeErrorFramePath(rawPath)
		rel := gitrepo.ToRepoRel(repoRoot, norm)
		if rel == "" {
			clean := strings.TrimPrefix(filepath.ToSlash(filepath.Clean(norm)), "./")
			if clean == "" || strings.HasPrefix(clean, "/") || strings.HasPrefix(clean, "../") || clean == ".." {
				return
			}
			rel = clean
		}
		if !filepath.IsLocal(filepath.FromSlash(rel)) {
			return
		}
		if info, sErr := root.Stat(filepath.FromSlash(rel)); sErr != nil || info.IsDir() {
			return
		}
		key := rel + ":" + strconv.Itoa(ln)
		if seen[key] {
			return
		}
		seen[key] = true
		out = append(out, fileLineTarget{RelFile: rel, Line: ln})
	}

	// 1. Python tracebacks print outermost entrypoint first and root-cause LAST -> iterate bottom-up!
	pyMatches := errFramePythonRe.FindAllStringSubmatch(text, -1)
	for i := len(pyMatches) - 1; i >= 0; i-- {
		tryAdd(pyMatches[i][1], pyMatches[i][2])
	}
	for _, m := range errFramePyShortRe.FindAllStringSubmatch(text, -1) {
		tryAdd(m[1], m[2])
	}

	// 2. Node/TS/Vitest/Playwright frames (handles `file:///D:/...`, `%20`, Windows drive paths with spaces!)
	for _, m := range errFrameNodeParenRe.FindAllStringSubmatch(text, -1) {
		tryAdd(m[1], m[2])
	}
	for _, m := range errFrameNodeBareRe.FindAllStringSubmatch(text, -1) {
		tryAdd(m[1], m[2])
	}

	// 3. Go stack traces AND `go test` package-relative basenames (`FAIL\tmod/pkg` + `foo_test.go:42:`)!
	for _, m := range errFrameGoStackRe.FindAllStringSubmatch(text, -1) {
		tryAdd(m[1], m[2])
	}
	goModPath := readGoModPath(repoRoot)
	var goFailDirs []string
	for _, fm := range errFrameGoFailPkgRe.FindAllStringSubmatch(text, -1) {
		pkg := strings.TrimSpace(fm[1])
		if goModPath != "" && (pkg == goModPath || strings.HasPrefix(pkg, goModPath+"/")) {
			relDir := strings.TrimPrefix(strings.TrimPrefix(pkg, goModPath), "/")
			if !slices.Contains(goFailDirs, relDir) {
				goFailDirs = append(goFailDirs, relDir)
			}
		}
	}
	if len(goFailDirs) > 0 {
		for _, bm := range errFrameGoBaseRe.FindAllStringSubmatch(text, -1) {
			for _, d := range goFailDirs {
				cand := bm[1]
				if d != "" {
					cand = path.Join(d, bm[1])
				}
				tryAdd(cand, bm[2])
			}
		}
	}

	// 4. C# stack traces & non-TTY `tsc`/MSBuild `file(line,col): error` frames
	for _, m := range errFrameCSharpRe.FindAllStringSubmatch(text, -1) {
		tryAdd(m[1], m[2])
	}
	for _, m := range errFrameParenLineColRe.FindAllStringSubmatch(text, -1) {
		tryAdd(m[1], m[2])
	}

	// 5. Windows-compatible generic `path:line[:col]` fallback
	for _, m := range errFrameGenericRe.FindAllStringSubmatch(text, -1) {
		tryAdd(m[1], m[2])
	}
	return out
}

// recentCommitIntentForPaths returns up to `limit` compact `<shortSHA> (<YYYY-MM-DD>) <subject>` lines
// via *gitrepo.Repo (direct git binary, Job Object tree-kill, WaitDelay=50ms, neutral locale).
func recentCommitIntentForPaths(ctx context.Context, repo *gitrepo.Repo, rels []string, limit int) []string {
	if repo == nil {
		return nil
	}
	return repo.RecentCommitSubjectsForPaths(ctx, rels, limit)
}
