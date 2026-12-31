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
		"GHA_PERMISSIONS_WRITE_ALL",
		"PROD_DEBUG_LEFTOVER",
		"RULES_FILE_BACKDOOR",
		"SNAPSHOT_AUTO_UPDATE_FLAG",
		"SQL_LOCKING_FK",
		"SQL_LOCKING_INDEX",
		"SQL_MISSING_LOCK_TIMEOUT",
		"TEST_ONLY_ADDED",
		"TEST_SKIP_ADDED",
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
		case "PROD_DEBUG_LEFTOVER":
			if ed := buildRemoveDebugBreakpointEdit(f.File, norm, f.Line); ed != nil {
				f.Fix = ed
			}
		case "GHA_PERMISSIONS_WRITE_ALL":
			if ed := buildFixGHAPermissionsWriteAllEdit(f.File, norm, f.Line); ed != nil {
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
			} else if ed := buildInsertSQLCheckNotValidEdit(f.File, norm, f.Line); ed != nil {
				f.Fix = ed
			}
		case "SQL_LOCKING_FK":
			if ed := buildInsertSQLNotValidEdit(f.File, norm, f.Line); ed != nil {
				f.Fix = ed
			}
		case "RULES_FILE_BACKDOOR":
			if !isPolicyFile(f.File) && !isToolchainIgnoreFile(f.File) && !isAIInstructionFile(strings.ToLower(f.File)) {
				if ed := buildStripInvisibleRuneEdit(f.File, norm, f.Line); ed != nil {
					f.Fix = ed
				}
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
	if ed := buildRemoveNodeTestOptionFlagEdit(relPath, norm, start, line, "only", "TEST_ONLY_ADDED"); ed != nil {
		return ed
	}
	return nil
}

var (
	nodeTestSkipOptRe = model.NewLazyRegexp(`(?:,\s*\{\s*skip\s*:\s*true\s*\}|\{\s*skip\s*:\s*true\s*\}\s*,\s*)`)
	nodeTestOnlyOptRe = model.NewLazyRegexp(`(?:,\s*\{\s*only\s*:\s*true\s*\}|\{\s*only\s*:\s*true\s*\}\s*,\s*)`)
)

func buildRemoveNodeTestOptionFlagEdit(relPath, _ string, lineStart int, line, key, ruleID string) *model.TextEdit {
	re := nodeTestSkipOptRe
	if key == "only" {
		re = nodeTestOnlyOptRe
	}
	loc := re.FindStringIndex(line)
	if loc == nil {
		return nil
	}
	return &model.TextEdit{
		File:        relPath,
		StartByte:   lineStart + loc[0],
		EndByte:     lineStart + loc[1],
		Replacement: "",
		RuleID:      ruleID,
	}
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
	// 1. Standalone inside-body JS/TS skip call (`test.skip()`, `it.skip()`, `ctx.skip()`, `t.skip()`, `test.fixme()`)
	// MUST remove the whole statement line rather than stripping `.skip` (which would corrupt `test.skip()` -> `test()`!).
	isStandaloneJSSkipStmt := strings.Count(trimmed, "(") == strings.Count(trimmed, ")") &&
		!hasTrailingCodeAfterCall(trimmed) &&
		!strings.Contains(trimmed, "=>") && !strings.Contains(trimmed, "function") && !strings.Contains(trimmed, "{") &&
		(strings.HasPrefix(trimmed, "test.skip(") || strings.HasPrefix(trimmed, "it.skip(") ||
			strings.HasPrefix(trimmed, "ctx.skip(") || strings.HasPrefix(trimmed, "context.skip(") ||
			strings.HasPrefix(trimmed, "t.skip(") || strings.HasPrefix(trimmed, "test.fixme(") ||
			strings.HasPrefix(trimmed, "it.fixme("))
	if isStandaloneJSSkipStmt {
		return buildRemoveLineEdit(relPath, norm, lineNum, "TEST_SKIP_ADDED")
	}
	// 2. JS/TS inline declaration `.skip(` (`test.skip("name", () => {`) or `xit(` / `xdescribe(` / `xtest(`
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
	if ed := buildRemoveNodeTestOptionFlagEdit(relPath, norm, start, line, "skip", "TEST_SKIP_ADDED"); ed != nil {
		return ed
	}
	// 3. Standalone single-line skip/xfail call or decorator (`t.Skip(...)`, `t.SkipNow()`, `@pytest.mark.skip...`, `@pytest.mark.xfail...`, `pytest.skip(...)`, `@Disabled`, `#[ignore]`)
	if strings.Count(trimmed, "(") == strings.Count(trimmed, ")") &&
		!hasTrailingCodeAfterCall(trimmed) &&
		(strings.HasPrefix(trimmed, "t.Skip(") || strings.HasPrefix(trimmed, "t.Skipf(") || trimmed == "t.SkipNow()" ||
			strings.HasPrefix(trimmed, "@pytest.mark.skip") || strings.HasPrefix(trimmed, "@pytest.mark.xfail") ||
			strings.HasPrefix(trimmed, "pytest.skip(") || strings.HasPrefix(trimmed, "@unittest.skip") ||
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

// buildRemoveDebugBreakpointEdit removes standalone `debugger;`, `breakpoint()`, `pdb.set_trace()`,
// and `import pdb; pdb.set_trace()` lines safely (never leaving an empty Python block).
func buildRemoveDebugBreakpointEdit(relPath, norm string, lineNum int) *model.TextEdit {
	start, end, ok := lineByteSpan(norm, lineNum)
	if !ok {
		return nil
	}
	trimmed := strings.TrimSpace(norm[start:end])
	if trimmed == "" || strings.Count(trimmed, "(") != strings.Count(trimmed, ")") {
		return nil
	}
	isStandalone := trimmed == "debugger" || trimmed == "debugger;" ||
		strings.HasPrefix(trimmed, "breakpoint(") ||
		strings.HasPrefix(trimmed, "pdb.set_trace(") ||
		strings.HasPrefix(trimmed, "import pdb; pdb.set_trace(")
	if !isStandalone {
		return nil
	}
	if strings.HasPrefix(trimmed, "import pdb;") {
		if hasTrailingCodeAfterCall(strings.TrimSpace(strings.TrimPrefix(trimmed, "import pdb;"))) {
			return nil
		}
	} else if hasTrailingCodeAfterCall(trimmed) {
		return nil
	}
	if strings.HasSuffix(strings.ToLower(relPath), ".py") {
		lines := strings.Split(norm, "\n")
		if isSolePythonBlockBody(lines, lineNum) {
			return nil
		}
	}
	return buildRemoveLineEdit(relPath, norm, lineNum, "PROD_DEBUG_LEFTOVER")
}

// buildFixGHAPermissionsWriteAllEdit replaces `permissions: write-all` with least-privilege `permissions:\n  contents: read`.
func buildFixGHAPermissionsWriteAllEdit(relPath, norm string, lineNum int) *model.TextEdit {
	if !isGitHubWorkflowPath(relPath) {
		return nil
	}
	start, end, ok := lineByteSpan(norm, lineNum)
	if !ok {
		return nil
	}
	line := norm[start:end]
	code := stripLineCommentsPreservingStrings(line, true, false)
	if !ghaPermWriteAllRe.MatchString(code) {
		return nil
	}
	indentLen := len(line) - len(strings.TrimLeft(line, " \t"))
	indent := line[:indentLen]
	return &model.TextEdit{
		File:        relPath,
		StartByte:   start,
		EndByte:     end,
		Replacement: indent + "permissions:\n" + indent + "  contents: read",
		RuleID:      "GHA_PERMISSIONS_WRITE_ALL",
	}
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

var (
	sqlLockingIndexPrefixRe = model.NewLazyRegexp(`(?i)\b(?:CREATE\s+(?:UNIQUE\s+)?INDEX|DROP\s+INDEX)\s+`)
	sqlAddCheckConstraintRe = model.NewLazyRegexp(`(?i)\bADD\s+(?:CONSTRAINT\s+\S+\s+)?CHECK\s*\(`)
)

func stripSQLCommentsAndLiterals(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	inSingle, inBlock, inLine := false, false, false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if inLine {
			if c == '\n' {
				inLine = false
				b.WriteByte('\n')
			}
			continue
		}
		if inBlock {
			if c == '*' && i+1 < len(s) && s[i+1] == '/' {
				inBlock = false
				i++
			}
			continue
		}
		if inSingle {
			if c == '\'' {
				if i+1 < len(s) && s[i+1] == '\'' {
					i++
				} else {
					inSingle = false
				}
			}
			continue
		}
		if c == '-' && i+1 < len(s) && s[i+1] == '-' {
			inLine = true
			i++
			continue
		}
		if c == '/' && i+1 < len(s) && s[i+1] == '*' {
			inBlock = true
			i++
			continue
		}
		if c == '\'' {
			inSingle = true
			continue
		}
		b.WriteByte(c)
	}
	return b.String()
}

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
// in `.sql` migrations when not inside an explicit transaction OR transactional migrator (Prisma/Atlas/Goose).
func buildInsertSQLConcurrentlyEdit(relPath, norm string, lineNum int) *model.TextEdit {
	if strings.ToLower(filepath.Ext(relPath)) != ".sql" {
		return nil
	}
	if hasExplicitSQLTx(norm) || sqlMigrationRunsInImplicitTx(relPath, norm) {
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

// buildInsertSQLNotValidEdit appends ` NOT VALID` before the terminating `;` of an
// `ALTER TABLE ... ADD [CONSTRAINT ...] FOREIGN KEY ...;` statement in a `.sql` migration.
func buildInsertSQLNotValidEdit(relPath, norm string, lineNum int) *model.TextEdit {
	return buildInsertSQLConstraintNotValidEdit(relPath, norm, lineNum, "FOREIGN KEY", "SQL_LOCKING_FK")
}

// buildInsertSQLCheckNotValidEdit appends ` NOT VALID` before the terminating `;` of a single-action
// `ALTER TABLE ... ADD [CONSTRAINT ...] CHECK (...);` statement in a `.sql` migration.
func buildInsertSQLCheckNotValidEdit(relPath, norm string, lineNum int) *model.TextEdit {
	return buildInsertSQLConstraintNotValidEdit(relPath, norm, lineNum, "CHECK", "SQL_LOCKING_INDEX")
}

func buildInsertSQLConstraintNotValidEdit(relPath, norm string, lineNum int, keyword, ruleID string) *model.TextEdit {
	if strings.ToLower(filepath.Ext(relPath)) != ".sql" {
		return nil
	}
	start, _, ok := lineByteSpan(norm, lineNum)
	if !ok {
		return nil
	}
	// Scan forward from start of statement to find its terminating `;` outside comments and single quotes,
	// rejecting multi-action ALTER TABLE statements (top-level `,` outside parentheses)!
	inSingle := false
	inBlock := false
	inLine := false
	parenDepth := 0
	semiPos := -1
	for i := start; i < len(norm) && i < start+4096; i++ {
		c := norm[i]
		if inLine {
			if c == '\n' {
				inLine = false
			}
			continue
		}
		if inBlock {
			if c == '*' && i+1 < len(norm) && norm[i+1] == '/' {
				inBlock = false
				i++
			}
			continue
		}
		if inSingle {
			if c == '\'' {
				if i+1 < len(norm) && norm[i+1] == '\'' {
					i++
				} else {
					inSingle = false
				}
			}
			continue
		}
		if c == '-' && i+1 < len(norm) && norm[i+1] == '-' {
			inLine = true
			i++
			continue
		}
		if c == '/' && i+1 < len(norm) && norm[i+1] == '*' {
			inBlock = true
			i++
			continue
		}
		if c == '\'' {
			inSingle = true
			continue
		}
		switch c {
		case '(':
			parenDepth++
		case ')':
			if parenDepth > 0 {
				parenDepth--
			}
		case ',':
			if parenDepth == 0 {
				return nil // Multi-action ALTER TABLE: refuse to blindly append NOT VALID at statement end!
			}
		case ';':
			semiPos = i
		}
		if semiPos >= 0 {
			break
		}
	}
	if semiPos < 0 {
		return nil
	}
	stmt := norm[start:semiPos]
	up := strings.ToUpper(stmt)
	if !strings.Contains(up, "ALTER TABLE") || strings.Contains(up, "NOT VALID") {
		return nil
	}
	if keyword == "CHECK" {
		if !sqlAddCheckConstraintRe.MatchString(stripSQLCommentsAndLiterals(stmt)) {
			return nil
		}
	} else if !strings.Contains(up, keyword) {
		return nil
	}
	ins := semiPos
	for ins > start && (norm[ins-1] == ' ' || norm[ins-1] == '\t') {
		ins--
	}
	return &model.TextEdit{
		File:        relPath,
		StartByte:   ins,
		EndByte:     ins,
		Replacement: " NOT VALID",
		RuleID:      ruleID,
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
	runes := []rune(line)
	for i, r := range runes {
		// Preserve legitimate leading UTF-8 BOM at byte 0 of file, and preserve valid RTL/ZWNJ/SHY in i18n/locale files!
		if r == 0xFEFF && start == 0 && i == 0 {
			cleaned.WriteRune(r)
			continue
		}
		if i18nFile && (r == 0x200C || r == 0x200E || r == 0x200F || r == 0x00AD) {
			cleaned.WriteRune(r)
			continue
		}
		// Strip stray U+FE0F (Emoji Variation Selector-16) when NOT immediately preceded by an emoji base rune.
		if r == 0xFE0F {
			if i == 0 || !isEmojiBaseRune(runes[i-1]) {
				found = true
				continue
			}
			cleaned.WriteRune(r)
			continue
		}
		// Strip stray U+200D (Zero-Width Joiner) outside emoji sequences (unless i18n file).
		if r == 0x200D && !i18nFile {
			prevEmoji := i > 0 && (isEmojiBaseRune(runes[i-1]) || runes[i-1] == 0xFE0F)
			nextEmoji := i+1 < len(runes) && isEmojiBaseRune(runes[i+1])
			if !(prevEmoji && nextEmoji) {
				found = true
				continue
			}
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

func isDangerousInvisibleRune(r rune) bool {
	return (r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069) ||
		(r >= 0xE0000 && r <= 0xE007F) ||
		(r >= 0xE0100 && r <= 0xE01EF) ||
		(r >= 0xFE00 && r <= 0xFE0E) ||
		r == 0x200B || r == 0x200C || r == 0x200E || r == 0x200F || r == 0x2060 || r == 0x00AD || r == 0xFEFF
}
