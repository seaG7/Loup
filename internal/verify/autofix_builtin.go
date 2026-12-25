package verify

import (
	"path/filepath"
	"strings"

	"github.com/seaG7/Loup/internal/model"
)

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
	i18nFile := isI18nOrCopyFile(relPath)
	var cleaned strings.Builder
	cleaned.Grow(len(line))
	found := false
	for idx, r := range line {
		// Preserve legitimate leading UTF-8 BOM at byte 0 of file, and preserve valid RTL/ZWNJ/SHY in i18n/locale files!
		if r == 0xFEFF && start == 0 && idx == 0 {
			cleaned.WriteRune(r)
			continue
		}
		if i18nFile && (r == 0x200C || r == 0x200E || r == 0x200F || r == 0x00AD) {
			cleaned.WriteRune(r)
			continue
		}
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
		(r >= 0xE0100 && r <= 0xE01EF) ||
		(r >= 0xFE00 && r <= 0xFE0E) ||
		r == 0x200B || r == 0x200C || r == 0x200E || r == 0x200F || r == 0x2060 || r == 0x00AD || r == 0xFEFF
}
