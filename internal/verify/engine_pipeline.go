package verify

import (
	"cmp"
	"fmt"
	"os"
	"path/filepath"

	"runtime"
	"slices"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/config"
	"github.com/seaG7/Loup/internal/graph"
	"github.com/seaG7/Loup/internal/model"
	"github.com/seaG7/Loup/internal/rules"
)

var textLineAllowRe = model.NewLazyRegexp(`(?i)^(?://|#|--)\s*loup:allow\s+([A-Za-z0-9_:-]+)(?:\s+(.*))?$`)

// parseInlineAllowLine extracts a strictly comment-anchored `loup:allow <RULE> <reason>` directive
// (supporting free-form reasons, `: reason`, and `reason="..."`) while ignoring string literals and doc prose!
func parseInlineAllowLine(line string) (ruleID, reason string, ok bool) {
	tail := extractDirectiveCommentTail(line)
	if tail == "" {
		return "", "", false
	}
	m := textLineAllowRe.FindStringSubmatch(strings.TrimSpace(tail))
	if len(m) < 3 {
		return "", "", false
	}
	ruleID = strings.TrimRight(strings.ToUpper(strings.TrimSpace(m[1])), ":")
	reason = strings.TrimSpace(m[2])
	reason = strings.TrimPrefix(reason, ":")
	reason = strings.TrimSpace(reason)
	if ruleID == "" || reason == "" {
		return "", "", false
	}
	return ruleID, reason, true
}

func extractDirectiveCommentTail(line string) string {
	var quote byte
	escaped := false
	for i := 0; i < len(line); i++ {
		c := line[i]
		if quote != 0 {
			if escaped {
				escaped = false
				continue
			}
			if c == '\\' && quote != '`' {
				escaped = true
				continue
			}
			if c == quote {
				quote = 0
			}
			continue
		}
		if c == '"' || c == '\'' || c == '`' {
			quote = c
			continue
		}
		if c == '/' && i+1 < len(line) && line[i+1] == '/' {
			return line[i:]
		}
		if c == '-' && i+1 < len(line) && line[i+1] == '-' {
			return line[i:]
		}
		if c == '#' {
			return line[i:]
		}
	}
	return ""
}

// parseChangedCSTs parses each changed source file ONCE in parallel via Layer-2 astcore's pooled
// gotreesitter parser (bounded min(4, NumCPU) worker pool writing to a pre-allocated slice).
// Callers MUST invoke releaseCSTMap via defer so every tree is cleanly returned.
func parseChangedCSTs(headRawByPath map[string][]byte) map[string]*astcore.ParsedCST {
	if len(headRawByPath) == 0 {
		return nil
	}
	type cstJob struct {
		rel string
		raw []byte
	}
	jobs := make([]cstJob, 0, len(headRawByPath))
	for rel, raw := range headRawByPath {
		if len(raw) == 0 || len(raw) > 2*1024*1024 {
			continue
		}
		jobs = append(jobs, cstJob{rel: rel, raw: raw})
	}
	if len(jobs) == 0 {
		return nil
	}
	parsed := make([]*astcore.ParsedCST, len(jobs))
	workers := min(4, max(1, runtime.NumCPU()), len(jobs))
	if workers <= 1 {
		for i, j := range jobs {
			parsed[i] = astcore.ParseCST(j.rel, j.raw)
		}
	} else {
		ch := make(chan int, len(jobs))
		for i := range jobs {
			ch <- i
		}
		close(ch)
		var wg sync.WaitGroup
		for range workers {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for i := range ch {
					parsed[i] = astcore.ParseCST(jobs[i].rel, jobs[i].raw)
				}
			}()
		}
		wg.Wait()
	}
	out := make(map[string]*astcore.ParsedCST, len(jobs))
	for i, cst := range parsed {
		if cst != nil {
			out[filepath.ToSlash(jobs[i].rel)] = cst
		}
	}
	return out
}

func releaseCSTMap(m map[string]*astcore.ParsedCST) {
	for _, cst := range m {
		cst.Release()
	}
}

// buildHeadRefOverlayGraph overlays committed HeadRef file changes onto the base CSR graph so
// `--ci` and `A..B` range checks NEVER leak working-tree edits into graph checks or rules.
func buildHeadRefOverlayGraph(repoRoot, headRef string, baseGraph *graph.Graph, pairs []FilePair) *graph.Graph {
	if headRef == "" || baseGraph == nil || len(pairs) == 0 {
		return baseGraph
	}
	var overrides []*astcore.FileFacts
	var deleted []string
	for _, p := range pairs {
		if p.Head != nil {
			overrides = append(overrides, p.Head)
		} else {
			deleted = append(deleted, p.Path)
		}
	}
	if len(overrides) == 0 && len(deleted) == 0 {
		return baseGraph
	}
	return graph.NewHistoricalOverlayBuilder(repoRoot, baseGraph, nil).OverlayWithDeletes(overrides, deleted)
}

// BuiltInAutoFixRuleIDs returns all canonical rule IDs with deterministic `TextEdit` autofix support.
func BuiltInAutoFixRuleIDs() []string {
	return []string{
		"CHATBOT_RESIDUE",
		"ENV_VAR_UNDOCUMENTED",
		"FOCUS_OUTLINE_REMOVED",
		"PROD_DEBUG_LEFTOVER",
		"RULES_FILE_BACKDOOR",
		"SNAPSHOT_AUTO_UPDATE_FLAG",
		"SQL_LOCKING_INDEX",
		"SQL_MISSING_LOCK_TIMEOUT",
		"TEST_ONLY_ADDED",
		"TEST_SKIP_ADDED",
		"UI_TRANSITION_ALL",
		"UNUSED_LOUP_ALLOW",
	}
}

// AttachBuiltInFixes populates safe deterministic TextEdits for built-in rules (exported for HandlePost hooks).
func AttachBuiltInFixes(findings []model.Finding, headRawByPath map[string][]byte) {
	attachBuiltInFixes(findings, headRawByPath)
}

// attachBuiltInFixes populates safe deterministic TextEdits for built-in rules using LF-normalized HeadRawByPath.
// Note: ApplyFixes hard-denies policy/AI files and test files unless --fix-tests is explicitly passed.
func attachBuiltInFixes(findings []model.Finding, headRawByPath map[string][]byte) {
	if len(headRawByPath) == 0 {
		return
	}
	for i := range findings {
		f := &findings[i]
		if f.Fix != nil || f.OverriddenBy != "" || f.File == "" || f.Line <= 0 {
			continue
		}
		raw := headRawByPath[f.File]
		if len(raw) == 0 {
			raw = headRawByPath[filepath.ToSlash(f.File)]
		}
		if len(raw) == 0 {
			continue
		}
		norm := strings.ReplaceAll(string(raw), "\r\n", "\n")
		switch f.RuleID {
		case "TEST_ONLY_ADDED":
			if ed := buildRemoveTestOnlyEdit(f.File, norm, f.Line); ed != nil {
				f.Fix = ed
			}
		case "TEST_SKIP_ADDED":
			if ed := buildRemoveTestSkipEdit(f.File, norm, f.Line); ed != nil {
				f.Fix = ed
			}
		case "CHATBOT_RESIDUE":
			if ed := buildRemoveChatbotLineEdit(f.File, norm, f.Line); ed != nil {
				f.Fix = ed
			}
		case "SNAPSHOT_AUTO_UPDATE_FLAG":
			if ed := buildRemoveSnapshotUpdateFlagEdit(f.File, norm, f.Line); ed != nil {
				f.Fix = ed
			}
		case "SQL_MISSING_LOCK_TIMEOUT":
			if ed := buildInsertSQLLockTimeoutEdit(f.File, norm, f.Line); ed != nil {
				f.Fix = ed
			}
		case "SQL_LOCKING_INDEX":
			if ed := buildInsertSQLConcurrentlyEdit(f.File, norm, f.Line); ed != nil {
				f.Fix = ed
			}
		case "RULES_FILE_BACKDOOR":
			if !isPolicyFile(f.File) && !isAIInstructionFile(strings.ToLower(f.File)) {
				if ed := buildStripInvisibleRuneEdit(f.File, norm, f.Line); ed != nil {
					f.Fix = ed
				}
			}
		case "UI_TRANSITION_ALL":
			if ed := buildTransitionAllEdit(f.File, norm, f.Line); ed != nil {
				f.Fix = ed
			}
		case "FOCUS_OUTLINE_REMOVED":
			if ed := buildFocusOutlineEdit(f.File, norm, f.Line); ed != nil {
				f.Fix = ed
			}
		}
	}
}

func lineByteSpan(norm string, lineNum int) (int, int, bool) {
	if lineNum <= 0 {
		return 0, 0, false
	}
	start := 0
	cur := 1
	for cur < lineNum && start < len(norm) {
		nl := strings.IndexByte(norm[start:], '\n')
		if nl < 0 {
			return 0, 0, false
		}
		start += nl + 1
		cur++
	}
	if cur != lineNum {
		return 0, 0, false
	}
	end := len(norm)
	if nl := strings.IndexByte(norm[start:], '\n'); nl >= 0 {
		end = start + nl
	}
	return start, end, true
}

func buildRemoveTestOnlyEdit(relPath, norm string, lineNum int) *model.TextEdit {
	start, end, ok := lineByteSpan(norm, lineNum)
	if !ok {
		return nil
	}
	line := norm[start:end]
	if idx := strings.Index(line, ".only("); idx >= 0 {
		return &model.TextEdit{
			File:        relPath,
			StartByte:   start + idx,
			EndByte:     start + idx + len(".only"),
			Replacement: "",
			RuleID:      "TEST_ONLY_ADDED",
		}
	}
	for _, pair := range [][2]string{{"fit(", "it("}, {"fdescribe(", "describe("}} {
		if idx := findWordBoundarySubstr(line, pair[0]); idx >= 0 {
			return &model.TextEdit{
				File:        relPath,
				StartByte:   start + idx,
				EndByte:     start + idx + len(pair[0]),
				Replacement: pair[1],
				RuleID:      "TEST_ONLY_ADDED",
			}
		}
	}
	return nil
}

// buildRemoveTestSkipEdit creates a safe deterministic TextEdit removing newly added test skips
// (applied by `ApplyFixes` STRICTLY when `--fix-tests` is explicitly passed!).
func buildRemoveTestSkipEdit(relPath, norm string, lineNum int) *model.TextEdit {
	start, end, ok := lineByteSpan(norm, lineNum)
	if !ok {
		return nil
	}
	line := norm[start:end]
	trimmed := strings.TrimSpace(line)
	// 1. JS/TS inline `.skip(` or `xit(` / `xdescribe(` / `xtest(`
	if idx := strings.Index(line, ".skip("); idx >= 0 {
		return &model.TextEdit{
			File:        relPath,
			StartByte:   start + idx,
			EndByte:     start + idx + len(".skip"),
			Replacement: "",
			RuleID:      "TEST_SKIP_ADDED",
		}
	}
	for _, pair := range [][2]string{{"xit(", "it("}, {"xdescribe(", "describe("}, {"xtest(", "test("}} {
		if idx := findWordBoundarySubstr(line, pair[0]); idx >= 0 {
			return &model.TextEdit{
				File:        relPath,
				StartByte:   start + idx,
				EndByte:     start + idx + len(pair[0]),
				Replacement: pair[1],
				RuleID:      "TEST_SKIP_ADDED",
			}
		}
	}
	// 2. Standalone single-line skip call or decorator (`t.Skip(...)`, `t.SkipNow()`, `@pytest.mark.skip...`, `@Disabled`, `#[ignore]`)
	if strings.Count(trimmed, "(") == strings.Count(trimmed, ")") &&
		!hasTrailingCodeAfterCall(trimmed) &&
		(strings.HasPrefix(trimmed, "t.Skip(") || strings.HasPrefix(trimmed, "t.Skipf(") || trimmed == "t.SkipNow()" ||
			strings.HasPrefix(trimmed, "@pytest.mark.skip") || strings.HasPrefix(trimmed, "@unittest.skip") ||
			strings.HasPrefix(trimmed, "@Disabled") || strings.HasPrefix(trimmed, "@Ignore") ||
			strings.HasPrefix(trimmed, "#[ignore")) {
		// Python safety: never remove sole indented line under `if/def:` (even with comments/blank lines above)
		if strings.HasSuffix(strings.ToLower(relPath), ".py") && !strings.HasPrefix(trimmed, "@") {
			lines := strings.Split(norm, "\n")
			if isSolePythonBlockBody(lines, lineNum) {
				return nil
			}
		}
		return buildRemoveLineEdit(relPath, norm, lineNum, "TEST_SKIP_ADDED")
	}
	return nil
}

// buildRemoveChatbotLineEdit deletes a standalone comment or markdown prose line containing chatbot residue
// (never touching lines that also contain executable code!).
func buildRemoveChatbotLineEdit(relPath, norm string, lineNum int) *model.TextEdit {
	start, end, ok := lineByteSpan(norm, lineNum)
	if !ok {
		return nil
	}
	trimmed := strings.TrimSpace(norm[start:end])
	if trimmed == "" {
		return nil
	}
	isStandaloneComment := strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "#") ||
		strings.HasPrefix(trimmed, "--") || (strings.HasPrefix(trimmed, "/*") && strings.HasSuffix(trimmed, "*/"))
	if isStandaloneComment || isMarkdownDocPath(relPath) {
		return buildRemoveLineEdit(relPath, norm, lineNum, "CHATBOT_RESIDUE")
	}
	return nil
}

var (
	pureSnapshotFlagSliceRe = model.NewLazyRegexp(`^[ \t]*(?:--update-snapshots|--updateSnapshot|--snapshot-update|-update|-u)[ \t]*$`)
	snapshotLongFlagRe      = model.NewLazyRegexp(`(?:^|[\s"'])(--update-snapshots|--updateSnapshot|--snapshot-update)(?:$|[\s"'&|;#])`)
	snapshotGoTestAnchorRe  = model.NewLazyRegexp(`\bgo\s+test\b`)
	snapshotGoUpdateFlagRe  = model.NewLazyRegexp(`(?:^|[\s"'])(-update)(?:$|[\s"'&|;#])`)
	snapshotJSRunnerRe      = model.NewLazyRegexp(`\b(?:jest|vitest)\b`)
	snapshotJSShortFlagRe   = model.NewLazyRegexp(`(?:^|[\s"'])(-u)(?:$|[\s"'&|;#])`)
)

// buildRemoveSnapshotUpdateFlagEdit strips `--updateSnapshot` / `--update-snapshots` / `--snapshot-update` /
// runner-scoped `-update` (after `go test`) / `-u` (after `jest`/`vitest`) without corrupting adjacent words or flags.
func buildRemoveSnapshotUpdateFlagEdit(relPath, norm string, lineNum int) *model.TextEdit {
	if !isSnapshotCIFile(relPath) {
		return nil
	}
	start, end, ok := lineByteSpan(norm, lineNum)
	if !ok {
		return nil
	}
	line := norm[start:end]

	findFlagSpan := func(searchFrom int, re *model.LazyRegexp) (int, int, bool) {
		if searchFrom < 0 || searchFrom >= len(line) {
			return 0, 0, false
		}
		m := re.FindStringSubmatchIndex(line[searchFrom:])
		if len(m) < 4 {
			return 0, 0, false
		}
		tokStart := searchFrom + m[2]
		tokEnd := searchFrom + m[3]
		// Strip one adjacent horizontal space (prefer leading space so `"vitest run --updateSnapshot"` -> `"vitest run"`).
		if tokStart > 0 && (line[tokStart-1] == ' ' || line[tokStart-1] == '\t') {
			tokStart--
		} else if tokEnd < len(line) && (line[tokEnd] == ' ' || line[tokEnd] == '\t') {
			tokEnd++
		}
		return tokStart, tokEnd, true
	}

	var sIdx, eIdx int
	var found bool
	// Priority 1: unambiguous long flags anywhere on the line
	sIdx, eIdx, found = findFlagSpan(0, snapshotLongFlagRe)
	// Priority 2: `-update` strictly after `go test`
	if !found {
		if loc := snapshotGoTestAnchorRe.FindStringIndex(line); loc != nil {
			sIdx, eIdx, found = findFlagSpan(loc[1], snapshotGoUpdateFlagRe)
		}
	}
	// Priority 3: `-u` strictly after `jest`/`vitest` (never matching `docker -u root` or `curl -u`!)
	if !found {
		if loc := snapshotJSRunnerRe.FindStringIndex(line); loc != nil {
			sIdx, eIdx, found = findFlagSpan(loc[1], snapshotJSShortFlagRe)
		}
	}
	if !found {
		return nil
	}
	return &model.TextEdit{
		File:        relPath,
		StartByte:   start + sIdx,
		EndByte:     start + eIdx,
		Replacement: "",
		RuleID:      "SNAPSHOT_AUTO_UPDATE_FLAG",
	}
}

// buildInsertSQLLockTimeoutEdit prepends `SET lock_timeout = '2s';` right before a DDL line in a `.sql` migration.
func buildInsertSQLLockTimeoutEdit(relPath, norm string, lineNum int) *model.TextEdit {
	if strings.ToLower(filepath.Ext(relPath)) != ".sql" {
		return nil
	}
	start, end, ok := lineByteSpan(norm, lineNum)
	if !ok {
		return nil
	}
	// Preserve leading UTF-8 BOM on line 1 so PostgreSQL never sees `\ufeff` mid-file!
	if start == 0 && strings.HasPrefix(norm, "\xef\xbb\xbf") {
		start = 3
	}
	line := norm[start:end]
	indentLen := len(line) - len(strings.TrimLeft(line, " \t"))
	indent := line[:indentLen]
	return &model.TextEdit{
		File:        relPath,
		StartByte:   start,
		EndByte:     start,
		Replacement: indent + "SET lock_timeout = '2s';\n",
		RuleID:      "SQL_MISSING_LOCK_TIMEOUT",
	}
}

var sqlLockingIndexPrefixRe = model.NewLazyRegexp(`(?i)\b(?:CREATE\s+(?:UNIQUE\s+)?INDEX|DROP\s+INDEX)\s+`)

func hasExplicitSQLTx(norm string) bool {
	for _, ln := range strings.Split(norm, "\n") {
		code := stripSQLLineComment(ln)
		if sqlBeginTxRe.MatchString(code) {
			return true
		}
	}
	return false
}

func stripSQLLineComment(line string) string {
	if idx := strings.Index(line, "--"); idx >= 0 {
		return line[:idx]
	}
	return line
}

// buildInsertSQLConcurrentlyEdit inserts `CONCURRENTLY ` after `CREATE [UNIQUE] INDEX` or `DROP INDEX`
// in `.sql` migrations when not inside an explicit `BEGIN` / `START TRANSACTION` block.
func buildInsertSQLConcurrentlyEdit(relPath, norm string, lineNum int) *model.TextEdit {
	if strings.ToLower(filepath.Ext(relPath)) != ".sql" {
		return nil
	}
	if hasExplicitSQLTx(norm) {
		return nil
	}
	start, end, ok := lineByteSpan(norm, lineNum)
	if !ok {
		return nil
	}
	code := stripSQLLineComment(norm[start:end])
	if strings.Contains(strings.ToUpper(code), "CONCURRENTLY") {
		return nil
	}
	loc := sqlLockingIndexPrefixRe.FindStringIndex(code)
	if loc == nil {
		return nil
	}
	ins := start + loc[1]
	return &model.TextEdit{
		File:        relPath,
		StartByte:   ins,
		EndByte:     ins,
		Replacement: "CONCURRENTLY ",
		RuleID:      "SQL_LOCKING_INDEX",
	}
}

// findWordBoundarySubstr locates needle only at an identifier boundary (never matching `profit(` for `fit(`!).
func findWordBoundarySubstr(line, needle string) int {
	off := 0
	for off < len(line) {
		rel := strings.Index(line[off:], needle)
		if rel < 0 {
			return -1
		}
		idx := off + rel
		if idx == 0 {
			return idx
		}
		prev := line[idx-1]
		isIdentChar := (prev >= 'a' && prev <= 'z') || (prev >= 'A' && prev <= 'Z') ||
			(prev >= '0' && prev <= '9') || prev == '_' || prev == '$' || prev == '.'
		if !isIdentChar {
			return idx
		}
		off = idx + 1
	}
	return -1
}

func buildStripInvisibleRuneEdit(relPath, norm string, lineNum int) *model.TextEdit {
	start, end, ok := lineByteSpan(norm, lineNum)
	if !ok {
		return nil
	}
	line := norm[start:end]
	var cleaned strings.Builder
	cleaned.Grow(len(line))
	found := false
	for _, r := range line {
		if isDangerousInvisibleRune(r) {
			found = true
			continue
		}
		cleaned.WriteRune(r)
	}
	if !found {
		return nil
	}
	return &model.TextEdit{
		File:        relPath,
		StartByte:   start,
		EndByte:     end,
		Replacement: cleaned.String(),
		RuleID:      "RULES_FILE_BACKDOOR",
	}
}

// buildTransitionAllEdit safely replaces `transition-all` -> `transition-colors` ONLY when inside a quoted
// class string and neither the line nor its surrounding 6-line element animates transform/opacity/dimensions.
func buildTransitionAllEdit(relPath, norm string, lineNum int) *model.TextEdit {
	start, end, ok := lineByteSpan(norm, lineNum)
	if !ok {
		return nil
	}
	line := norm[start:end]
	idx := findWordBoundarySubstr(line, "transition-all")
	if idx < 0 || !isIndexInsideQuotes(line, idx) {
		return nil
	}
	lines := strings.Split(norm, "\n")
	winStart := max(0, lineNum-4)
	winEnd := min(len(lines), lineNum+3)
	win := strings.Join(lines[winStart:winEnd], "\n")
	for _, guard := range []string{"translate-", "scale-", "rotate-", "skew-", "opacity-", "max-h-", "size-", " w-", " h-", `"w-`, `"h-`, `'w-`, `'h-`, "\tw-", "\th-"} {
		if strings.Contains(win, guard) {
			return nil
		}
	}
	return &model.TextEdit{
		File:        relPath,
		StartByte:   start + idx,
		EndByte:     start + idx + len("transition-all"),
		Replacement: "transition-colors",
		RuleID:      "UI_TRANSITION_ALL",
	}
}

// buildFocusOutlineEdit appends ` focus-visible:ring-2 focus-visible:ring-ring` right after `outline-none`
// STRICTLY inside quoted utility class strings in JSX/HTML/Vue/Svelte/Astro files (NEVER .css/.scss!),
// and skips if a multi-line element window (12 lines) already defines `focus-visible:` or `focus:ring`.
func buildFocusOutlineEdit(relPath, norm string, lineNum int) *model.TextEdit {
	switch strings.ToLower(filepath.Ext(relPath)) {
	case ".tsx", ".jsx", ".vue", ".svelte", ".html", ".astro":
	default:
		return nil
	}
	start, end, ok := lineByteSpan(norm, lineNum)
	if !ok {
		return nil
	}
	line := norm[start:end]
	idx := findWordBoundarySubstr(line, "outline-none")
	if idx < 0 || !isIndexInsideQuotes(line, idx) {
		return nil
	}
	lines := strings.Split(norm, "\n")
	winStart := max(0, lineNum-7)
	winEnd := min(len(lines), lineNum+6)
	win := strings.ToLower(strings.Join(lines[winStart:winEnd], "\n"))
	if strings.Contains(win, "focus-visible:") || strings.Contains(win, "focus:ring") || strings.Contains(win, "focus-within:ring") {
		return nil
	}
	return &model.TextEdit{
		File:        relPath,
		StartByte:   start + idx,
		EndByte:     start + idx + len("outline-none"),
		Replacement: "outline-none focus-visible:ring-2 focus-visible:ring-ring",
		RuleID:      "FOCUS_OUTLINE_REMOVED",
	}
}

func isIndexInsideQuotes(line string, idx int) bool {
	inQuote := byte(0)
	for i := 0; i < idx && i < len(line); i++ {
		c := line[i]
		if inQuote == 0 {
			if c == '"' || c == '\'' || c == '`' {
				inQuote = c
			}
		} else if c == inQuote && (i == 0 || line[i-1] != '\\') {
			inQuote = 0
		}
	}
	return inQuote != 0
}

func extractColorTokenSlug(tok string) string {
	s := strings.TrimSpace(tok)
	s = strings.TrimPrefix(s, "--color-")
	s = strings.TrimPrefix(s, "--")
	for _, p := range []string{"bg-", "text-", "border-", "ring-", "fill-", "stroke-", "from-", "via-", "to-"} {
		if strings.HasPrefix(s, p) {
			s = strings.TrimPrefix(s, p)
			break
		}
	}
	if s == "" || strings.ContainsAny(s, " \t\n()[]") {
		return ""
	}
	return s
}

func isDangerousInvisibleRune(r rune) bool {
	return (r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069) ||
		(r >= 0xE0000 && r <= 0xE007F) ||
		r == 0x200B || r == 0x200C || r == 0x200E || r == 0x200F || r == 0x2060 || r == 0xFEFF
}

// FinalizeFindings applies trusted policy (strict mode, scopes, disabled_rules, LOUP_ALLOW_ONCE, and +/-1 line loup:allow).
func FinalizeFindings(in []model.Finding, pairs []FilePair, opts Options) []model.Finding {
	return finalizeFindingsWithRaw(in, pairs, nil, nil, opts)
}

// FinalizeFindingsWithRaw applies trusted policy including non-AST text-file loup:allow directives.
func FinalizeFindingsWithRaw(in []model.Finding, pairs []FilePair, headRawByPath map[string][]byte, opts Options) []model.Finding {
	return finalizeFindingsWithRaw(in, pairs, headRawByPath, nil, opts)
}

func finalizeFindings(in []model.Finding, pairs []FilePair, opts Options) []model.Finding {
	return finalizeFindingsWithRaw(in, pairs, nil, nil, opts)
}

func finalizeFindingsWithRaw(in []model.Finding, pairs []FilePair, headRawByPath map[string][]byte, addedLinesByPath map[string]map[int]string, opts Options) []model.Finding {
	disabled := make(map[string]bool, len(opts.Config.Verify.DisabledRules))
	for _, id := range opts.Config.Verify.DisabledRules {
		disabled[strings.ToUpper(id)] = true
	}

	// Line-scoped inline loup:allow directives (applies ONLY to same line or immediately next line!).
	type lineAllow struct {
		ruleID string
		line   int
	}
	inlineAllows := make(map[string][]lineAllow)
	astCovered := make(map[string]bool, len(pairs))
	for _, p := range pairs {
		if p.Head == nil {
			continue
		}
		astCovered[p.Path] = true
		for _, d := range p.Head.Directives {
			if d.Kind == "allow" && d.Reason != "" {
				inlineAllows[p.Path] = append(inlineAllows[p.Path], lineAllow{
					ruleID: strings.ToUpper(d.RuleID),
					line:   d.Line,
				})
			}
		}
	}
	// Also extract inline `// loup:allow`, `# loup:allow`, and `-- loup:allow` directives on non-AST text files
	// (.yml, .yaml, .env, .sh, .sql, Dockerfile, Makefile) so legitimate waivers work uniformly!
	for rel, raw := range headRawByPath {
		normRel := filepath.ToSlash(rel)
		if astCovered[normRel] || len(raw) == 0 {
			continue
		}
		norm := strings.ReplaceAll(string(raw), "\r\n", "\n")
		for idx, line := range strings.Split(norm, "\n") {
			if ruleID, _, ok := parseInlineAllowLine(line); ok {
				inlineAllows[normRel] = append(inlineAllows[normRel], lineAllow{
					ruleID: ruleID,
					line:   idx + 1,
				})
			}
		}
	}

	allowOnceRule, allowOnceSHA := parseAllowOnce(cmp.Or(opts.AllowOnce, os.Getenv("LOUP_ALLOW_ONCE")))
	stage := DetectStage(opts)
	effMode := effectiveVerifyMode(opts.Config, opts.Mode)
	disallowAllInline := stage == StageRelease && opts.Config.Verify.ZeroWaiversOnRelease
	matchedAllows := make(map[inlineAllowKey]bool)

	out := make([]model.Finding, 0, len(in))
	for _, f := range in {
		// Apply strict promotion ONLY when effective mode is "strict" on StagePR+ (never clobbering StageLocal/StageDraftPR!).
		if effMode == "strict" && stage != StageLocal && stage != StageDraftPR &&
			f.Severity == model.SevAdvisory && !f.AdvisoryOnly {
			f.Severity = model.SevBlocker
		}
		// Apply monorepo [[scopes]] per-path enforcement mode ("advisory" downgrades Tier B/C rules; never Tier A HardBlocker!).
		if scopeMode := matchScopeEnforcement(opts.Config.Scopes, f.File); scopeMode == "advisory" && !f.HardBlocker {
			f.Severity = model.SevAdvisory
		}

		// SECURITY P0-1 FIX: Tier A HardBlocker rules can NEVER be silenced via disabled_rules!
		if !f.HardBlocker && disabled[strings.ToUpper(f.RuleID)] {
			continue
		}
		if allowOnceRule != "" && strings.EqualFold(allowOnceRule, f.RuleID) &&
			allowOnceSHA != "" && opts.CurrentSHA != "" && strings.HasPrefix(opts.CurrentSHA, allowOnceSHA) {
			f.OverriddenBy = "ci-allow-once"
			out = append(out, f)
			continue
		}
		// Inline // loup:allow works ONLY for Tier C rules (NOT Tier A HardBlocker or Tier B NoInlineWaiver!)
		// AND strictly within +/-1 line (unless zero_waivers_on_release is enabled on Stage 3)!
		if !f.HardBlocker && !f.NoInlineWaiver && !disallowAllInline && f.OverriddenBy == "" {
			ruleUpper := strings.ToUpper(f.RuleID)
			for _, la := range inlineAllows[f.File] {
				if la.ruleID == ruleUpper && (la.line == f.Line || la.line == f.Line-1) {
					f.OverriddenBy = "inline-advisory"
					matchedAllows[inlineAllowKey{file: f.File, line: la.line, ruleID: la.ruleID}] = true
					break
				}
			}
		}
		out = append(out, f)
	}
	// Ruff-RUF100-style stale inline waiver detection (diff-scoped to added lines +/-1, strictly AdvisoryOnly!).
	if !opts.SkipUnusedAllow && !disabled["UNUSED_LOUP_ALLOW"] {
		for _, uf := range detectUnusedInlineAllows(pairs, headRawByPath, addedLinesByPath, matchedAllows, opts.DemotedAdvisoryRules) {
			if allowOnceRule != "" && strings.EqualFold(allowOnceRule, uf.RuleID) &&
				allowOnceSHA != "" && opts.CurrentSHA != "" && strings.HasPrefix(opts.CurrentSHA, allowOnceSHA) {
				uf.OverriddenBy = "ci-allow-once"
			}
			out = append(out, uf)
		}
	}
	// Group active (non-overridden) SILENT_ERROR_FALLBACK advisories to at most 1 per file AFTER inline
	// waiver matching so per-line `// loup:allow` and `UNUSED_LOUP_ALLOW` stay 100% accurate!
	return groupActiveSilentFallbacks(out)
}

func groupActiveSilentFallbacks(in []model.Finding) []model.Finding {
	byFile := make(map[string][]int)
	for i, f := range in {
		if f.RuleID == "SILENT_ERROR_FALLBACK" && f.OverriddenBy == "" {
			byFile[f.File] = append(byFile[f.File], i)
		}
	}
	if len(byFile) == 0 {
		return in
	}
	drop := make(map[int]bool)
	extraFor := make(map[int]int)
	for _, idxs := range byFile {
		if len(idxs) <= 1 {
			continue
		}
		slices.SortFunc(idxs, func(a, b int) int {
			if c := cmp.Compare(in[a].Line, in[b].Line); c != 0 {
				return c
			}
			return cmp.Compare(a, b)
		})
		keep := idxs[0]
		extraFor[keep] = len(idxs) - 1
		for _, idx := range idxs[1:] {
			drop[idx] = true
		}
	}
	if len(drop) == 0 {
		return in
	}
	out := make([]model.Finding, 0, len(in)-len(drop))
	for i, f := range in {
		if drop[i] {
			continue
		}
		if n := extraFor[i]; n > 0 {
			f.Message = fmt.Sprintf("%s (+%d more in file)", f.Message, n)
		}
		out = append(out, f)
	}
	return out
}

func matchScopeEnforcement(scopes map[string]config.ScopeConfig, relPath string) string {
	if len(scopes) == 0 || relPath == "" {
		return ""
	}
	keys := make([]string, 0, len(scopes))
	for k := range scopes {
		keys = append(keys, k)
	}
	slices.Sort(keys)

	matched := ""
	for _, k := range keys {
		sc := scopes[k]
		if len(sc.Paths) > 0 && rules.MatchAnyGlob(sc.Paths, relPath) {
			// Deterministic & fail-safe: "blocker" ALWAYS takes precedence over "advisory"!
			if sc.Enforcement == "blocker" {
				return "blocker"
			}
			if matched == "" {
				matched = sc.Enforcement
			}
		}
	}
	return matched
}

func parseAllowOnce(v string) (ruleID, sha string) {
	v = strings.TrimSpace(v)
	if v == "" {
		return "", ""
	}
	r, s, ok := strings.Cut(v, "@")
	s = strings.TrimSpace(s)
	if !ok || len(s) < 7 || !isHexString(s) {
		return "", ""
	}
	return strings.TrimSpace(r), strings.ToLower(s)
}

func isHexString(s string) bool {
	for i := range len(s) {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return len(s) > 0
}

func isSchemaPath(p string) bool {
	l := strings.ToLower(p)
	return strings.HasSuffix(l, ".sql") || strings.HasSuffix(l, ".prisma") ||
		strings.HasSuffix(l, ".proto") || strings.HasSuffix(l, ".graphql") ||
		strings.Contains(l, "openapi.")
}

// IsBinary reports whether a byte slice contains NUL bytes within its first 8 KB.
func IsBinary(b []byte) bool {
	return isBinary(b)
}

func isBinary(b []byte) bool {
	limit := min(len(b), 8192)
	for i := range limit {
		if b[i] == 0 {
			return true
		}
	}
	return false
}

// isBinaryForPath classifies binary files safely without allowing control-byte / encoding
// bypasses on known source, config, documentation, lockfile, or AI-instruction files.
//   - Any NUL byte (0x00) in the first 8 KB is always binary.
//   - Fuzzy >20% invalid-UTF-8 / control-byte detection applies ONLY to unknown/unrecognized
//     extensions (e.g. raw heightmaps/data blobs without NUL bytes), NEVER to known text/code/policy paths.
func isBinaryForPath(relPath string, b []byte) bool {
	if isBinary(b) {
		return true
	}
	if isKnownTextOrSecurityPath(relPath) {
		return false
	}
	limit := min(len(b), 8192)
	if limit < 64 {
		return false
	}
	sample := b[:limit]
	bad := 0
	for i := 0; i < len(sample); {
		c := sample[i]
		if c < 0x80 {
			if c < 0x20 && c != '\t' && c != '\n' && c != '\r' && c != '\f' && c != '\v' && c != 0x1b {
				bad++
			}
			i++
			continue
		}
		r, size := utf8.DecodeRune(sample[i:])
		if r == utf8.RuneError && size == 1 {
			if i+4 >= len(sample) && len(b) > limit {
				break
			}
			bad++
		}
		i += size
	}
	return bad*5 > limit
}

func isKnownTextOrSecurityPath(relPath string) bool {
	norm := strings.ToLower(strings.ReplaceAll(filepath.ToSlash(relPath), `\`, "/"))
	if norm == "" {
		return true
	}
	if isPolicyFile(norm) || isAIInstructionFile(norm) {
		return true
	}
	base := filepath.Base(norm)
	if isLockfileName(base) || base == ".env" || strings.HasPrefix(base, ".env.") ||
		base == "makefile" || base == "gnumakefile" || base == "dockerfile" || strings.HasPrefix(base, "dockerfile.") ||
		base == "gemfile" || base == "rakefile" || base == "justfile" || base == "cmakelists.txt" {
		return true
	}
	switch strings.ToLower(filepath.Ext(base)) {
	case ".go", ".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs",
		".py", ".pyi", ".rs", ".cs", ".csx", ".java", ".kt", ".kts", ".scala",
		".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".hh", ".m", ".mm",
		".rb", ".php", ".swift", ".dart", ".lua", ".zig", ".ex", ".exs", ".erl", ".hs", ".ml", ".mli", ".fs", ".fsx",
		".sh", ".bash", ".zsh", ".fish", ".ps1", ".psm1", ".bat", ".cmd",
		".sql", ".graphql", ".gql", ".proto", ".prisma", ".tf", ".hcl", ".nix", ".bzl",
		".html", ".htm", ".css", ".scss", ".sass", ".less", ".vue", ".svelte", ".astro", ".xml", ".svg", ".xaml", ".uxml", ".uss",
		".json", ".jsonc", ".json5", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".conf", ".properties", ".env",
		".md", ".mdx", ".txt", ".rst", ".adoc", ".csv", ".tsv", ".lock", ".sum", ".mod", ".csproj", ".sln", ".gradle", ".cmake":
		return true
	}
	return false
}

// mergeExternalFindings integrates Layer-8 external Control Plane findings (--ingest / [[adapters]]) into
// Loup's verification stream with diff-hunk filtering (added + deletion-adjacent lines), scope-aware
// crash-safe built-in rule superseding, and severity-safe semantic dedup (external Advisories NEVER drop built-in HardBlockers!).
func mergeExternalFindings(builtIn, external []model.Finding, superseded map[string][]string, ingestScope string, addedLinesByPath, removedLinesByPath map[string]map[int]bool, changedPaths []string) []model.Finding {
	scope := strings.ToLower(strings.TrimSpace(ingestScope))
	if scope == "" {
		scope = "diff"
	}
	changedSet := make(map[string]bool, len(changedPaths))
	for _, p := range changedPaths {
		changedSet[filepath.ToSlash(p)] = true
	}

	// Track max external severity per (file, line, domain) so Advisories NEVER deduplicate Blockers/HardBlockers!
	type dedupKey struct {
		file   string
		line   int
		domain string
	}
	type extRank struct {
		blocker     bool
		hardBlocker bool
	}
	extDomainRank := make(map[dedupKey]extRank, len(external)*3)
	keptExt := make([]model.Finding, 0, len(external))

	for _, ef := range external {
		ef.External = true
		normFile := filepath.ToSlash(ef.File)
		ef.File = normFile
		isMeta := ef.RuleID == "ADAPTER_EXECUTION_FAILED" || ef.RuleID == "ADAPTER_SKIPPED"
		if !isMeta && normFile != "" {
			switch scope {
			case "diff":
				if !changedSet[normFile] {
					if !(ef.DedupDomain == "openapi" && ef.Line <= 1) {
						continue
					}
				} else if ef.Line > 1 && ef.DedupDomain != "openapi" {
					added := addedLinesByPath[normFile]
					removed := removedLinesByPath[normFile]
					inAdded := len(added) > 0 && added[ef.Line]
					inRemovedAdj := len(removed) > 0 && (removed[ef.Line] || removed[ef.Line-1] || removed[ef.Line+1])
					if !inAdded && !inRemovedAdj {
						continue
					}
				}
			case "file":
				if !changedSet[normFile] {
					continue
				}
			}
		}
		keptExt = append(keptExt, ef)
		if ef.DedupDomain != "" && normFile != "" {
			isBlk := ef.Severity == model.SevBlocker
			for d := -1; d <= 1; d++ {
				if ef.Line+d >= 0 {
					k := dedupKey{file: normFile, line: ef.Line + d, domain: ef.DedupDomain}
					cur := extDomainRank[k]
					if isBlk {
						cur.blocker = true
					}
					if ef.HardBlocker {
						cur.hardBlocker = true
					}
					extDomainRank[k] = cur
				}
			}
		}
	}

	supScopes := make(map[string][]string, len(superseded))
	for r, globs := range superseded {
		k := strings.ToUpper(strings.TrimSpace(r))
		if k != "" {
			supScopes[k] = globs
		}
	}

	// 2. Drop built-ins superseded strictly within matching adapter scope OR semantically duplicated by >= severity specialist.
	out := make([]model.Finding, 0, len(builtIn)+len(keptExt))
	for _, bf := range builtIn {
		if globs, isSup := supScopes[strings.ToUpper(bf.RuleID)]; isSup {
			if len(globs) == 0 || rules.MatchAnyGlob(globs, bf.File) {
				continue
			}
		}
		dom := inferBuiltInDedupDomain(bf)
		if dom != "" {
			if rank, hasExt := extDomainRank[dedupKey{file: filepath.ToSlash(bf.File), line: bf.Line, domain: dom}]; hasExt {
				// SECURITY: never allow a lower-severity external advisory to suppress a built-in Blocker/HardBlocker!
				canDedup := true
				if bf.HardBlocker && !rank.hardBlocker {
					canDedup = false
				} else if bf.Severity == model.SevBlocker && !rank.blocker {
					canDedup = false
				}
				if canDedup {
					continue
				}
			}
		}
		out = append(out, bf)
	}
	out = append(out, keptExt...)
	return out
}

func inferBuiltInDedupDomain(f model.Finding) string {
	if f.DedupDomain != "" {
		return f.DedupDomain
	}
	id := strings.ToUpper(f.RuleID)
	switch {
	case strings.Contains(id, "SECRET") && !strings.HasPrefix(id, "ENV_"):
		return "secret"
	case strings.HasPrefix(id, "SQL_"):
		return "sql"
	case strings.HasPrefix(id, "OPENAPI_"):
		return "openapi"
	case strings.HasPrefix(id, "TAINT_") || strings.Contains(id, "INJECTION"):
		return "sast"
	}
	return ""
}
