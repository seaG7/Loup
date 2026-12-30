package digest

import (
	"cmp"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"

	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/seaG7/Loup/internal/model"
)

var (
	integrityBlockRe = model.NewLazyRegexp(`\b(TEST_DELETED|ASSERTION_WEAKENED|ASSERTION_SWALLOWED|NEW_TEST_ZERO_ASSERTIONS|NEW_TEST_NO_SUT_CALL|RULE_TAMPERING_IN_CODE_COMMIT|BOUNDARY_VIOLATION|TEST_SKIP_ADDED|UNCONDITIONAL_TEST_SKIP|TRIVIAL_EQUALITY_ASSERTION|TEST_ENV_BRANCH_IN_PROD|LOCKFILE_HASH_TAMPERING|PHANTOM_PACKAGE_404|HARDCODED_SECRET|RAW_SECRET_IN_CODE|CO_CHANGE_VIOLATION)\b`)
	contractBreakRe  = model.NewLazyRegexp(`(?i)(oasdiff:|breaking (api|schema|contract) change|incompatible schema|migration lock|protobuf breaking|openapi breaking|column .* does not exist|schema drift|squawk:)`)
	lintStyleRe      = model.NewLazyRegexp(`(?im)(\beslint:|\beslint\b.*(?:error|warning|\d+:\d+)|\bbiome:|\bruff:|\bruff\b.*(?:error|warning|found|\b(?-i:[A-Z]{1,6}\d{3,4})\b)|golangci-lint.*(?::\d+:|error|warning)|clippy::|\bflake8\b.*:\d+:|\bprettier\b.*(?:warn|error|forgot|check failed)|\bgofmt\b.*(?:diff|error|fail)|format check failed|lint/\w+|\bformat\s+━|^\s*\d+:\d+\s+(?:error|warning)\s+\S|^(?-i:[A-Z]{1,6}\d{3,4})\s+(?:\[\*\]\s+)?\S|^\s*(?:[A-Za-z]:[/\\])?(?:[A-Za-z0-9_./\\@\[\]-]|\([A-Za-z0-9_.-]+\))+\.(?:py|go|ts|tsx|js|jsx|mjs|cjs|rs|vue|svelte|json|css):\d+:\d+(?::\s+(?:(?-i:[A-Z]{1,6}\d{3,4})\b|(?:error|warning)\s+\S.*\s+[a-z@][a-z0-9/@_-]+$|.*\([a-z0-9_-]+\)$)|\s+(?:lint/\S+|format\b)))`)

	// Normalization regexes for failure clustering (strip volatile numbers, hex, timestamps, durations, file:line, file(line,col)).
	// Require a file extension before :line or (line,col) so `status:404` vs `status:500` and ports `:5432` vs `:6379` are NEVER conflated!
	normHexRe             = model.NewLazyRegexp(`0x[0-9a-fA-F]+`)
	normUUIDRe            = model.NewLazyRegexp(`[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}`)
	normDurationRe        = model.NewLazyRegexp(`\b\d+(?:\.\d+)?(?:ns|us|µs|ms|s)\b`)
	normFileLineRe        = model.NewLazyRegexp(`(\.[a-zA-Z0-9]{1,8})(?::(?:line\s+)?\d+(?::\d+)?|\(\d+,\d+\))`)
	normCompileFilePref   = model.NewLazyRegexp(`^(?:[A-Za-z]:[/\\])?(?:[A-Za-z0-9_./\\@\[\]-]|\([A-Za-z0-9_.-]+\))+\.[a-zA-Z0-9]{1,8}(?:\(\d+,\d+\)|:\d+(?::\d+)?)\s*(?:-\s*)?:\s*`)
	normMSBuildProj       = model.NewLazyRegexp(`\s+\[[^\]]+\.(?:csproj|vbproj|fsproj|vcxproj|sln)\]$`)
	normVolatileCounterRe = model.NewLazyRegexp(`(?i)\b(attempt|retry|iteration|iter|pid|tid|goroutine)(?:\s+|\s*[#:=]\s*)\d+\b`)
	normDigitsRe          = model.NewLazyRegexp(`\b\d{5,}\b`)

	// Source file:line extraction for 5-line snippets (supports POSIX, relative, Windows `C:\...`, Next.js `(group)` paths,
	// Python `File "...", line N`, .NET `in path/Foo.cs:line 42`, and `tsc`/`msbuild` `file.cs(line,col)`).
	fileLineRe = model.NewLazyRegexp(`(?:File "([^"]+\.[a-zA-Z0-9]+)", line (\d+)|((?:[A-Za-z]:[/\\])?(?:[a-zA-Z0-9_./\\@\[\]-]|\([a-zA-Z0-9_.-]+\))+\.(?:go|ts|tsx|js|jsx|mjs|cjs|vue|svelte|py|rs|java|kt|cs|cpp|cc|c|h|hpp|php|rb|swift|dart|ex|exs|scala|zig|sql))(?::(?:line\s+)?(\d+)|\((\d+),\d+\)))`)
)

func classifyText(text string) model.FailureClass {
	switch {
	case infraRe.MatchString(text):
		return model.FailInfraFlaky
	case integrityBlockRe.MatchString(text):
		return model.FailIntegrityBlock
	case contractBreakRe.MatchString(text):
		return model.FailContractBreak
	case compileRe.MatchString(text):
		return model.FailCompileType
	case lintStyleRe.MatchString(text):
		return model.FailLintStyle
	default:
		return model.FailTestAssertion
	}
}

// ClusterFailures groups repeated failures sharing the same FailureClass and normalized error fingerprint
// so 200 failures from 1 root cause collapse into 1 cluster instead of dumping 24k lines into context.
func (b *Brief) ClusterFailures() {
	if b == nil || len(b.Failures) <= 1 {
		return
	}
	clusters := make([]FailureItem, 0, len(b.Failures))
	byKey := make(map[string]int, len(b.Failures))

	for _, f := range b.Failures {
		fp := failureFingerprint(f)
		if idx, exists := byKey[fp]; exists {
			if clusters[idx].Occurrences < 1 {
				clusters[idx].Occurrences = 1
			}
			clusters[idx].Occurrences++
			if f.Title != "" && f.Title != clusters[idx].Title && len(clusters[idx].RelatedTitles) < 5 {
				clusters[idx].RelatedTitles = append(clusters[idx].RelatedTitles, f.Title)
			}
			continue
		}
		if f.Occurrences == 0 {
			f.Occurrences = 1
		}
		byKey[fp] = len(clusters)
		clusters = append(clusters, f)
	}
	b.Failures = clusters
}

func failureFingerprint(f FailureItem) string {
	// Skip generic test headers and Jest/Vitest/cmp.Diff boilerplate lines so distinct assertion
	// diffs (e.g. two different `toEqual` objects) NEVER collapse into the same cluster!
	var sigLines []string
	for line := range strings.SplitSeq(f.Details, "\n") {
		t := strings.TrimSpace(line)
		lt := strings.ToLower(t)
		if t == "" || strings.HasPrefix(t, "--- FAIL:") || strings.HasPrefix(t, "=== RUN") ||
			strings.HasPrefix(t, "FAIL\t") || strings.HasPrefix(t, "FAIL ") || strings.HasPrefix(t, "FAILED ") ||
			strings.HasPrefix(t, "● ") || strings.HasPrefix(t, "× ") || strings.HasPrefix(t, "✕ ") || strings.HasPrefix(t, "____") ||
			strings.HasPrefix(t, "---- ") || strings.HasPrefix(t, "[... framework") ||
			lt == "- expected" || lt == "+ received" || lt == "object {" || lt == "array [" ||
			lt == "}" || lt == "]" || strings.HasPrefix(lt, "expect(received).") ||
			strings.HasPrefix(lt, "expected:") && len(t) <= 10 || strings.HasPrefix(lt, "received:") && len(t) <= 10 {
			continue
		}
		sigLines = append(sigLines, t)
		if len(sigLines) >= 4 {
			break
		}
	}
	core := strings.Join(sigLines, " | ")
	if core == "" {
		core = f.Title
	}
	core = normMSBuildProj.ReplaceAllString(core, "")
	if f.FailureClass == model.FailCompileType || f.FailureClass == model.FailLintStyle {
		core = normCompileFilePref.ReplaceAllString(core, "")
	}
	core = normUUIDRe.ReplaceAllString(core, "<UUID>")
	core = normHexRe.ReplaceAllString(core, "<HEX>")
	core = normDurationRe.ReplaceAllString(core, "<DUR>")
	core = normFileLineRe.ReplaceAllString(core, "$1:<N>")
	if f.FailureClass == model.FailInfraFlaky {
		core = normVolatileCounterRe.ReplaceAllString(core, "$1 <N>")
	}
	core = normDigitsRe.ReplaceAllString(core, "<NUM>")
	core = strings.Join(strings.Fields(strings.ToLower(core)), " ")
	core = truncateUTF8(core, 200)
	return string(f.FailureClass) + "::" + core
}

// ExtractFailureFiles returns deduplicated relative source file paths referenced in raw failure text
// across Go/JS/TS/Rust/C#/Unity/MSBuild (`file.cs(line,col)`), Python (`File "...", line N`), and GCC/Clang/Java/Kotlin/Swift/Dart/Zig.
func ExtractFailureFiles(text string, limit int) []string {
	if limit <= 0 {
		limit = 8
	}
	var out []string
	seen := make(map[string]bool)
	for _, m := range fileLineRe.FindAllStringSubmatch(text, -1) {
		rawFile := cmp.Or(m[1], m[3])
		if rawFile == "" {
			continue
		}
		rel := strings.TrimPrefix(strings.ReplaceAll(filepath.ToSlash(strings.TrimSpace(rawFile)), `\`, "/"), "./")
		if rel == "" || strings.HasPrefix(rel, "/") || strings.Contains(rel, "..") || seen[rel] {
			continue
		}
		// Strip Windows drive prefix if outside relative path check
		if len(rel) >= 2 && rel[1] == ':' {
			continue
		}
		seen[rel] = true
		out = append(out, rel)
		if len(out) >= limit {
			break
		}
	}
	return out
}

// EnrichWithSourceSnippets attaches a 5-line source snippet (±2 lines around file:line)
// for each failure using Go 1.24+ os.OpenRoot (strictly kernel-confined, symlink-escape & TOCTOU proof!).
func (b *Brief) EnrichWithSourceSnippets(repoRoot string) {
	b.EnrichWithSourceSnippetsDirs(repoRoot)
}

// EnrichWithSourceSnippetsDirs probes one or more candidate root directories (e.g. monorepo cwd first, then repo root)
// so relative paths printed by subdirectory test/lint runners resolve accurately.
func (b *Brief) EnrichWithSourceSnippetsDirs(roots ...string) {
	if b == nil {
		return
	}
	type openDir struct {
		abs     string
		root    *os.Root
		baseIdx *repoBasenameIndex
	}
	seen := make(map[string]bool, len(roots))
	var dirs []openDir
	defer func() {
		for _, d := range dirs {
			_ = d.root.Close()
		}
	}()
	for _, r := range roots {
		if strings.TrimSpace(r) == "" {
			continue
		}
		absRoot, err := filepath.Abs(r)
		if err != nil || seen[absRoot] {
			continue
		}
		seen[absRoot] = true
		rt, err := os.OpenRoot(absRoot)
		if err != nil {
			continue
		}
		dirs = append(dirs, openDir{abs: absRoot, root: rt})
	}
	if len(dirs) == 0 {
		return
	}
	for i := range b.Failures {
		if b.Failures[i].Snippet != "" {
			continue
		}
		for di := range dirs {
			file, line, ok := extractFirstSourceLoc(b.Failures[i].Details, b.Failures[i].Title, dirs[di].abs, dirs[di].root, &dirs[di].baseIdx)
			if !ok {
				continue
			}
			if snip := readSourceSnippet(dirs[di].root, file, line, 2); snip != "" {
				b.Failures[i].Snippet = snip
				break
			}
		}
	}
}

type repoBasenameIndex struct {
	unique    map[string]string // basename -> relPath ("" if ambiguous duplicate)
	truncated bool
}

func (idx *repoBasenameIndex) lookup(baseName string) (string, bool) {
	if idx == nil || idx.truncated {
		return "", false
	}
	rel, ok := idx.unique[baseName]
	return rel, ok && rel != ""
}

func buildRepoBasenameIndex(absRoot string) *repoBasenameIndex {
	idx := &repoBasenameIndex{unique: make(map[string]string, 256)}
	visited := 0
	const maxEntries = 50000
	_ = filepath.WalkDir(absRoot, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		visited++
		if visited > maxEntries {
			idx.truncated = true
			return filepath.SkipAll
		}
		if d.IsDir() {
			switch strings.ToLower(d.Name()) {
			case ".git", "node_modules", "vendor", "dist", "build", "builds", "target", ".venv", "venv",
				"__pycache__", "library", "temp", "obj", "bin", "logs", "usersettings",
				"intermediate", "saved", "deriveddatacache", "binaries":
				return filepath.SkipDir
			}
			return nil
		}
		name := d.Name()
		if _, exists := idx.unique[name]; exists {
			idx.unique[name] = "" // Ambiguous across multiple directories
			return nil
		}
		if rel, rErr := filepath.Rel(absRoot, p); rErr == nil {
			idx.unique[name] = filepath.ToSlash(rel)
		}
		return nil
	})
	return idx
}

func extractFirstSourceLoc(details, title, absRoot string, root *os.Root, baseIdx **repoBasenameIndex) (string, int, bool) {
	pkgHint := ""
	if pkg, _, ok := strings.Cut(title, "::"); ok {
		pkgHint = strings.TrimSpace(pkg)
	}
	for _, m := range fileLineRe.FindAllStringSubmatch(details, -1) {
		rawFile := cmp.Or(m[1], m[3])
		rawLine := cmp.Or(m[2], m[4], m[5])
		ln, err := strconv.Atoi(rawLine)
		if err != nil || ln <= 0 || rawFile == "" {
			continue
		}
		if rel, ok := resolveConfinedPath(absRoot, root, rawFile); ok {
			return rel, ln, true
		}
		// Go `testing` prints basenames (`calc_test.go:42`); probe suffix paths from `pkg::TestName` first!
		if !strings.ContainsAny(rawFile, `/\`) {
			if pkgHint != "" {
				parts := strings.Split(filepath.ToSlash(pkgHint), "/")
				for start := range parts {
					cand := path.Join(append(parts[start:], rawFile)...)
					if rel, ok := resolveConfinedPath(absRoot, root, cand); ok {
						return rel, ln, true
					}
				}
			}
			// Lazy memoized basename index (built at most once per Brief, fails closed if >5000 entries!)
			if *baseIdx == nil {
				*baseIdx = buildRepoBasenameIndex(absRoot)
			}
			if cand, ok := (*baseIdx).lookup(rawFile); ok {
				if rel, ok := resolveConfinedPath(absRoot, root, cand); ok {
					return rel, ln, true
				}
			}
		}
	}
	return "", 0, false
}

func resolveConfinedPath(absRoot string, root *os.Root, candidate string) (string, bool) {
	trimmed := strings.TrimSpace(candidate)
	if trimmed == "" {
		return "", false
	}
	var rel string
	if filepath.IsAbs(trimmed) {
		r, err := filepath.Rel(absRoot, filepath.Clean(trimmed))
		if err != nil {
			return "", false
		}
		rel = r
	} else {
		rel = filepath.Clean(filepath.FromSlash(strings.TrimPrefix(strings.ReplaceAll(trimmed, `\`, "/"), "./")))
	}
	if !filepath.IsLocal(rel) {
		return "", false
	}
	// os.Root.Stat rejects symlinks escaping absRoot at the OS boundary!
	info, err := root.Stat(rel)
	if err != nil || info.IsDir() || info.Size() > 4*1024*1024 {
		return "", false
	}
	return filepath.ToSlash(rel), true
}

func readSourceSnippet(root *os.Root, relPath string, targetLine, radius int) string {
	f, err := root.Open(filepath.FromSlash(relPath))
	if err != nil {
		return ""
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, 4*1024*1024))
	if err != nil {
		return ""
	}
	lines := strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n")
	if targetLine < 1 || targetLine > len(lines) {
		return ""
	}
	lo := max(1, targetLine-radius)
	hi := min(len(lines), targetLine+radius)
	var b strings.Builder
	fmt.Fprintf(&b, "source (%s:%d):\n", relPath, targetLine)
	for ln := lo; ln <= hi; ln++ {
		mark := " "
		if ln == targetLine {
			mark = ">"
		}
		fmt.Fprintf(&b, "  %s %4d | %s\n", mark, ln, lines[ln-1])
	}
	return strings.TrimRight(b.String(), "\n")
}

// FormatTextWithBudget renders the clustered LogDx-CI Repair Brief within a strict token budget (~3k tokens default).
func (b *Brief) FormatTextWithBudget(budgetTokens int) string {
	budgetTokens = max(300, cmp.Or(budgetTokens, 3000))
	budgetChars := budgetTokens * 4

	var out strings.Builder
	totalOcc := 0
	for _, f := range b.Failures {
		totalOcc += max(1, f.Occurrences)
	}
	fmt.Fprintf(&out, "=== LOUP REPAIR BRIEF (%d raw lines -> %d cluster(s) / %d failure(s), %d tool finding(s)) ===\n",
		b.RawLines, len(b.Failures), totalOcc, len(b.ToolFindings))

	truncatedClusters := 0
	for i, f := range b.Failures {
		if i > 0 && out.Len() >= budgetChars-400 {
			truncatedClusters = len(b.Failures) - i
			break
		}
		occSuffix := ""
		if f.Occurrences > 1 {
			occSuffix = fmt.Sprintf(" (x%d occurrences)", f.Occurrences)
		}
		fmt.Fprintf(&out, "\n[%d] (%s) %s%s\n", i+1, f.FailureClass, f.Title, occSuffix)
		if len(f.RelatedTitles) > 0 {
			more := f.Occurrences - 1 - len(f.RelatedTitles)
			relStr := strings.Join(f.RelatedTitles, ", ")
			if more > 0 {
				relStr += fmt.Sprintf(" (+%d more)", more)
			}
			fmt.Fprintf(&out, "also failed: %s\n", relStr)
		}
		if f.ReproCmd != "" {
			fmt.Fprintf(&out, "repro: %s\n", f.ReproCmd)
		}
		if f.Snippet != "" && out.Len()+len(f.Snippet) < budgetChars-180 {
			out.WriteString(f.Snippet + "\n")
		}
		details := f.Details
		remain := budgetChars - out.Len() - 120
		if remain <= 0 {
			details = "... (truncated to --budget token limit)"
		} else if len(details) > remain {
			details = truncateUTF8(details, remain) + "\n... (truncated to --budget token limit)"
		}
		out.WriteString(details + "\n")
	}
	if truncatedClusters > 0 && out.Len() < budgetChars-80 {
		fmt.Fprintf(&out, "\n... (+%d more failure cluster(s) omitted to stay within --budget %d tokens)\n", truncatedClusters, budgetTokens)
	}

	if len(b.ToolFindings) > 0 && out.Len() < budgetChars-120 {
		out.WriteString("\n[Aggregated Tool Findings]\n")
		for i, tf := range b.ToolFindings {
			if out.Len() >= budgetChars-80 {
				fmt.Fprintf(&out, "  ...(+%d more tool findings)\n", len(b.ToolFindings)-i)
				break
			}
			fmt.Fprintf(&out, "  [%s] %s  %s:%d — %s\n", strings.ToUpper(string(tf.Severity)), tf.RuleID, tf.File, tf.Line, tf.Message)
		}
	}
	res := out.String()
	if len(res) > budgetChars {
		const suffix = "\n... (truncated to --budget token limit)\n"
		res = truncateUTF8(res, max(0, budgetChars-len(suffix))) + suffix
	}
	b.OutLines = strings.Count(res, "\n")
	return res
}

// truncateUTF8 truncates s to at most maxBytes without ever splitting a multi-byte UTF-8 rune.
func truncateUTF8(s string, maxBytes int) string {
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
