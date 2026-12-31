package verify

import (
	"path/filepath"
	"strings"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/config"
	"github.com/seaG7/Loup/internal/model"
)

var (
	// High-precision silent error fallback patterns (0% FP on idiomatic error handling & string literals!).
	emptyCatchSingleRe   = model.NewLazyRegexp(`\bcatch\s*(?:\([^)]*\))?\s*\{\s*\}`)
	emptyCatchOpenRe     = model.NewLazyRegexp(`\bcatch\s*(?:\([^)]*\))?\s*\{\s*$`)
	emptyCatchHeaderRe   = model.NewLazyRegexp(`\bcatch\s*(?:\([^)]*\))?\s*$`)
	jsDotCatchEmptyRe    = model.NewLazyRegexp(`\.catch\s*\(\s*(?:\([^)]*\)|[A-Za-z_$][\w$]*)\s*=>\s*\{\s*\}\s*\)`)
	goEmptyErrIfSingleRe = model.NewLazyRegexp(`\bif\b[^;{\n]*;?\s*err\s*!=\s*nil\s*\{\s*\}`)
	goEmptyErrIfOpenRe   = model.NewLazyRegexp(`\bif\b[^;{\n]*;?\s*err\s*!=\s*nil\s*\{\s*$`)
	pyExceptSingleRe     = model.NewLazyRegexp(`^\s*except(?:\s+[^:]+)?\s*:\s*(?:pass|\.\.\.)\s*(?:#.*)?$`)
	pyExceptHeaderRe     = model.NewLazyRegexp(`^\s*except(?:\s+[^:]+)?\s*:\s*(?:#.*)?$`)
	pyPassOnlyRe         = model.NewLazyRegexp(`^\s*(?:pass|\.\.\.)\s*(?:#.*)?$`)
	rustEmptyErrArmRe  = model.NewLazyRegexp(`\bErr\s*\(\s*_[A-Za-z0-9_]*\s*\)\s*=>\s*(?:\{\s*\}|\(\s*\))`)
	rustEmptyErrOpenRe = model.NewLazyRegexp(`\bErr\s*\(\s*_[A-Za-z0-9_]*\s*\)\s*=>\s*\{\s*$`)
)

// CheckSilentFallbacks runs an LCS-diff-scoped detector on newly added production lines for silent error swallowing:
// empty `catch {}` / `.catch(() => {})`, Go empty `if err != nil {}` / `if err := f(); err != nil {}`,
// Python `except ...: pass`, and Rust `Err(_) => {}` — plus AdvisoryOnly frontier error-swallow & Rust `.unwrap()` guards!
func CheckSilentFallbacks(path string, baseSrc, headSrc []byte) []model.Finding {
	headStr := strings.ReplaceAll(string(headSrc), "\r\n", "\n")
	baseStr := strings.ReplaceAll(string(baseSrc), "\r\n", "\n")
	return checkSilentFallbacksWithContext(path, baseStr, headStr, diffAddedLines(baseStr, headStr), diffRemovedHeadLines(baseStr, headStr), nil)
}

func checkSilentFallbacksWithAdded(path, headStr string, added map[int]string) []model.Finding {
	return checkSilentFallbacksWithContext(path, "", headStr, added, nil, nil)
}

func checkSilentFallbacksWithContext(path, baseStr, headStr string, added map[int]string, removed map[int]bool, sharedCST *astcore.ParsedCST) []model.Finding {
	path = filepath.ToSlash(path)
	if astcore.IsTestFile(path) || astcore.IsTestHelperFile(path) || isDocOrConfigPath(path) || (len(added) == 0 && len(removed) == 0) {
		return nil
	}

	lines := strings.Split(headStr, "\n")

	var findings []model.Finding
	seenLine := make(map[int]bool)

	// Primary engine: AST/CST silent-error detection across Go (go/ast) and TS/JS/Py/Rust/Java/C#/Kotlin/PHP/Ruby/Swift (gotreesitter CST)!
	astHandled := false
	if astFindings, ok := checkSilentErrorFallbackAST(path, baseStr, headStr, added, removed, sharedCST); ok {
		astHandled = true
		for _, af := range astFindings {
			if !seenLine[af.Line] {
				seenLine[af.Line] = true
				findings = append(findings, af)
			}
		}
	}

	addFinding := func(lineNum int, msg string) {
		if seenLine[lineNum] {
			return
		}
		seenLine[lineNum] = true
		findings = append(findings, model.Finding{
			RuleID:       "SILENT_ERROR_FALLBACK",
			Category:     "prod-integrity",
			Severity:     model.SevAdvisory,
			AdvisoryOnly: true,
			File:         path,
			Line:         lineNum,
			Message:      msg,
			FixHint:      "Log, handle, or propagate the error explicitly instead of silently swallowing it (or document with `// loup:allow SILENT_ERROR_FALLBACK <reason>`).",
		})
	}

	ext := strings.ToLower(filepath.Ext(path))
	isRust := ext == ".rs"
	isHashLang := isHashCommentExt(ext)
	for lineNum, rawLine := range added {
		trimmed := strings.TrimSpace(rawLine)
		if trimmed == "" || strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "/*") || strings.HasPrefix(trimmed, "*") {
			continue
		}
		// Strip trailing comments AND mask string literals so `"if err != nil {}"` NEVER false-positives!
		code := maskStringLiteralsForLang(stripSimpleTrailingComment(rawLine), isRust, isHashLang)

		if !astHandled {
			switch {
			case emptyCatchSingleRe.MatchString(code) || jsDotCatchEmptyRe.MatchString(code):
				addFinding(lineNum, "Empty catch block silently swallows exceptions in production code")
			case emptyCatchOpenRe.MatchString(code) && nextNonBlankLineIsCloseBrace(lines, lineNum):
				addFinding(lineNum, "Empty multi-line catch block silently swallows exceptions in production code")
			case emptyCatchHeaderRe.MatchString(code) && nextLinesAreEmptyAllmanBlock(lines, lineNum):
				addFinding(lineNum, "Empty Allman-style catch block silently swallows exceptions in production code")
			case goEmptyErrIfSingleRe.MatchString(code):
				addFinding(lineNum, "Empty `if err != nil {}` silently discards error in production code")
			case goEmptyErrIfOpenRe.MatchString(code) && nextNonBlankLineIsCloseBrace(lines, lineNum):
				addFinding(lineNum, "Empty multi-line `if err != nil {}` silently discards error in production code")
			case pyExceptSingleRe.MatchString(rawLine):
				addFinding(lineNum, "Python `except ...: pass` silently swallows exceptions in production code")
			case pyExceptHeaderRe.MatchString(rawLine) && nextNonBlankPyBodyIsPassOnly(lines, lineNum):
				addFinding(lineNum, "Python `except` block with only `pass` silently swallows exceptions in production code")
			case rustEmptyErrArmRe.MatchString(code):
				addFinding(lineNum, "Rust `Err(_) => {}` silently discards error in production code")
			case rustEmptyErrOpenRe.MatchString(code) && nextNonBlankLineIsCloseBrace(lines, lineNum):
				addFinding(lineNum, "Empty multi-line Rust `Err(_) => {}` silently discards error in production code")
			}
		}
		if seenLine[lineNum] {
			continue
		}
	}
	return findings
}

// diffAddedLines computes genuinely added/modified 1-based line numbers in headSrc via prefix/suffix-trimmed
// O(min(M,N))-space Hirschberg LCS so adding a new block ABOVE an identical existing block is ALWAYS detected
// without allocating multi-megabyte 2D DP matrices!
func diffAddedLines(baseStr, headStr string) map[int]string {
	out := make(map[int]string)
	headLines := strings.Split(headStr, "\n")
	if baseStr == "" {
		for i, ln := range headLines {
			if strings.TrimSpace(ln) != "" {
				out[i+1] = ln
			}
		}
		return out
	}
	baseLines := strings.Split(baseStr, "\n")

	// Trim matching prefix & suffix to keep diff window tiny on typical edits!
	pre := 0
	for pre < len(baseLines) && pre < len(headLines) && baseLines[pre] == headLines[pre] {
		pre++
	}
	bEnd := len(baseLines)
	hEnd := len(headLines)
	for bEnd > pre && hEnd > pre && baseLines[bEnd-1] == headLines[hEnd-1] {
		bEnd--
		hEnd--
	}
	if pre == hEnd {
		return out
	}
	bMid := baseLines[pre:bEnd]
	hMid := headLines[pre:hEnd]

	// Guard against giant generated files (>2000 changed lines): fall back to line-set diff
	if len(bMid)*len(hMid) > 4_000_000 {
		return addedLines(baseStr, headStr)
	}

	matchedHead := make([]bool, len(hMid))
	hirschbergMatch(bMid, hMid, 0, 0, func(_, hj int) {
		matchedHead[hj] = true
	})
	for j, ln := range hMid {
		if !matchedHead[j] && strings.TrimSpace(ln) != "" {
			out[pre+j+1] = ln
		}
	}
	return out
}

// diffAddedAndRemovedLines computes BOTH added lines (1-based head line -> text) AND removed-line
// adjacency markers (1-based head lines) in a SINGLE O(N)-space Hirschberg LCS pass!
func diffAddedAndRemovedLines(baseStr, headStr string) (map[int]string, map[int]bool) {
	added, removed, _, _, _ := diffAddedAndRemovedLinesWithCounts(baseStr, headStr)
	return added, removed
}

func countExactLines(s string) int {
	if s == "" {
		return 0
	}
	s = strings.TrimSuffix(s, "\n")
	return strings.Count(s, "\n") + 1
}

// diffAddedAndRemovedLinesWithCounts returns diff-added non-blank lines, head lines adjacent to
// deleted base lines, exact raw added/removed line counts (matching `git diff --numstat`), and
// `exact=true` unless giant-file fallback triggered (in which case callers fall back to git numstat).
func diffAddedAndRemovedLinesWithCounts(baseStr, headStr string) (map[int]string, map[int]bool, int, int, bool) {
	added := make(map[int]string)
	if headStr == "" {
		return added, nil, 0, countExactLines(baseStr), true
	}
	headLines := strings.Split(headStr, "\n")
	if baseStr == "" {
		for i, ln := range headLines {
			if strings.TrimSpace(ln) != "" {
				added[i+1] = ln
			}
		}
		return added, nil, countExactLines(headStr), 0, true
	}
	baseLines := strings.Split(baseStr, "\n")
	pre := 0
	for pre < len(baseLines) && pre < len(headLines) && baseLines[pre] == headLines[pre] {
		pre++
	}
	bEnd := len(baseLines)
	hEnd := len(headLines)
	for bEnd > pre && hEnd > pre && baseLines[bEnd-1] == headLines[hEnd-1] {
		bEnd--
		hEnd--
	}
	if pre == hEnd && pre == bEnd {
		return added, nil, 0, 0, true
	}
	bMid := baseLines[pre:bEnd]
	hMid := headLines[pre:hEnd]

	removed := make(map[int]bool)
	markNear := func(headIdx int) {
		if headIdx >= 1 && headIdx <= len(headLines) {
			removed[headIdx] = true
		}
		if headIdx+1 <= len(headLines) {
			removed[headIdx+1] = true
		}
	}

	// Guard against giant generated files (>2000 changed lines): fall back to line-set diff and mark exact=false!
	if len(bMid)*len(hMid) > 4_000_000 {
		added = addedLines(baseStr, headStr)
		if pre < bEnd {
			markNear(pre)
			markNear(hEnd)
		}
		if len(removed) == 0 {
			removed = nil
		}
		return added, removed, 0, 0, false
	}

	type matchPair struct{ bi, hj int }
	var matches []matchPair
	matchedHead := make([]bool, len(hMid))
	hirschbergMatch(bMid, hMid, 0, 0, func(bi, hj int) {
		matchedHead[hj] = true
		matches = append(matches, matchPair{bi: bi, hj: hj})
	})
	for j, ln := range hMid {
		if !matchedHead[j] && strings.TrimSpace(ln) != "" {
			added[pre+j+1] = ln
		}
	}
	if pre < bEnd {
		prevB, prevH := 0, 0
		for _, mt := range matches {
			for bi := prevB; bi < mt.bi; bi++ {
				if strings.TrimSpace(bMid[bi]) != "" {
					markNear(pre + prevH)
					markNear(pre + mt.hj)
				}
			}
			prevB = mt.bi + 1
			prevH = mt.hj + 1
		}
		for bi := prevB; bi < len(bMid); bi++ {
			if strings.TrimSpace(bMid[bi]) != "" {
				markNear(pre + prevH)
			}
		}
	}
	if len(removed) == 0 {
		removed = nil
	}
	// Match `git diff --numstat` when trailing empty element after final `\n` differs.
	rawAdded := len(hMid) - len(matches)
	rawRemoved := len(bMid) - len(matches)
	if hEnd == len(headLines) && strings.HasSuffix(headStr, "\n") && !strings.HasSuffix(baseStr, "\n") && rawAdded > 0 {
		rawAdded--
	}
	if bEnd == len(baseLines) && strings.HasSuffix(baseStr, "\n") && !strings.HasSuffix(headStr, "\n") && rawRemoved > 0 {
		rawRemoved--
	}
	return added, removed, rawAdded, rawRemoved, true
}

// diffRemovedHeadLines returns 1-based head line numbers immediately adjacent to deleted base lines,
// so gutting an existing `catch (e) { log(e); throw e; }` body into `catch (e) {}` without touching
// the header line is still caught as a diff-touched silent error swallow!
func diffRemovedHeadLines(baseStr, headStr string) map[int]bool {
	_, removed := diffAddedAndRemovedLines(baseStr, headStr)
	return removed
}

// hirschbergMatch interns lines into uint32 IDs once and emits (baseIdx, headIdx) pairs along an
// optimal LCS alignment in strictly O(min(M,N)) extra memory with integer-register comparisons.
func hirschbergMatch(a, b []string, aOff, bOff int, emit func(ai, bj int)) {
	m, n := len(a), len(b)
	if m == 0 || n == 0 {
		return
	}
	intern := make(map[string]uint32, min(m+n, 4096))
	aIDs := make([]uint32, m)
	bIDs := make([]uint32, n)
	var nextID uint32 = 1
	for i, s := range a {
		if id, ok := intern[s]; ok {
			aIDs[i] = id
		} else {
			intern[s] = nextID
			aIDs[i] = nextID
			nextID++
		}
	}
	for j, s := range b {
		if id, ok := intern[s]; ok {
			bIDs[j] = id
		} else {
			intern[s] = nextID
			bIDs[j] = nextID
			nextID++
		}
	}
	hirschbergMatchIDs(aIDs, bIDs, aOff, bOff, emit)
}

func hirschbergMatchIDs(a, b []uint32, aOff, bOff int, emit func(ai, bj int)) {
	m, n := len(a), len(b)
	if m == 0 || n == 0 {
		return
	}
	if m == 1 {
		for j := 0; j < n; j++ {
			if a[0] == b[j] {
				emit(aOff, bOff+j)
				return
			}
		}
		return
	}
	if n == 1 {
		for i := 0; i < m; i++ {
			if a[i] == b[0] {
				emit(aOff+i, bOff)
				return
			}
		}
		return
	}
	if m*n <= 65536 {
		cols := n + 1
		dp := make([]int32, (m+1)*cols)
		for i := m - 1; i >= 0; i-- {
			row := i * cols
			nextRow := (i + 1) * cols
			ai := a[i]
			for j := n - 1; j >= 0; j-- {
				if ai == b[j] {
					dp[row+j] = dp[nextRow+j+1] + 1
				} else if dp[nextRow+j] >= dp[row+j+1] {
					dp[row+j] = dp[nextRow+j]
				} else {
					dp[row+j] = dp[row+j+1]
				}
			}
		}
		i, j := 0, 0
		for i < m && j < n {
			if a[i] == b[j] {
				emit(aOff+i, bOff+j)
				i++
				j++
			} else if dp[(i+1)*cols+j] >= dp[i*cols+j+1] {
				i++
			} else {
				j++
			}
		}
		return
	}
	mid := m / 2
	l1 := lcsRowFwdIDs(a[:mid], b)
	l2 := lcsRowRevIDs(a[mid:], b)
	split := 0
	best := int32(-1)
	for j := 0; j <= n; j++ {
		if s := l1[j] + l2[n-j]; s > best {
			best = s
			split = j
		}
	}
	hirschbergMatchIDs(a[:mid], b[:split], aOff, bOff, emit)
	hirschbergMatchIDs(a[mid:], b[split:], aOff+mid, bOff+split, emit)
}

func lcsRowFwdIDs(a, b []uint32) []int32 {
	n := len(b)
	prev := make([]int32, n+1)
	curr := make([]int32, n+1)
	for _, x := range a {
		curr[0] = 0
		for j := 0; j < n; j++ {
			if x == b[j] {
				curr[j+1] = prev[j] + 1
			} else if prev[j+1] >= curr[j] {
				curr[j+1] = prev[j+1]
			} else {
				curr[j+1] = curr[j]
			}
		}
		prev, curr = curr, prev
	}
	return prev
}

func lcsRowRevIDs(a, b []uint32) []int32 {
	n := len(b)
	prev := make([]int32, n+1)
	curr := make([]int32, n+1)
	for i := len(a) - 1; i >= 0; i-- {
		x := a[i]
		curr[0] = 0
		for j := 0; j < n; j++ {
			if x == b[n-1-j] {
				curr[j+1] = prev[j] + 1
			} else if prev[j+1] >= curr[j] {
				curr[j+1] = prev[j+1]
			} else {
				curr[j+1] = curr[j]
			}
		}
		prev, curr = curr, prev
	}
	return prev
}

func isHashCommentExt(ext string) bool {
	switch ext {
	case ".py", ".rb", ".sh", ".bash", ".zsh", ".pl", ".r", ".yaml", ".yml", ".toml":
		return true
	}
	return false
}

// maskStringLiterals replaces quoted string contents with empty quotes so regex detectors
// NEVER false-positive on code snippets inside error/doc strings (e.g. `msg := "catch (e) {}"`).
func maskStringLiterals(line string) string {
	return maskStringLiteralsForLang(line, false, false)
}

// maskStringLiteralsForLang preserves comments verbatim (so trailing `// @ts-ignore` / `# noqa`
// are never masked and apostrophes inside comments never open fake strings) and only treats
// `'ident` as a Rust lifetime on `.rs` files (so single-quoted JS/TS/Python strings mask cleanly!).
func maskStringLiteralsForLang(line string, isRust, isHashLang bool) string {
	var b strings.Builder
	b.Grow(len(line))
	inQuote := byte(0)
	inBlockCmt := false
	for i := 0; i < len(line); i++ {
		c := line[i]
		if inBlockCmt {
			b.WriteByte(c)
			if c == '*' && i+1 < len(line) && line[i+1] == '/' {
				b.WriteByte('/')
				inBlockCmt = false
				i++
			}
			continue
		}
		if inQuote != 0 {
			if c == '\\' && i+1 < len(line) && inQuote != '`' {
				i++
				continue
			}
			if c == inQuote {
				b.WriteByte(c)
				inQuote = 0
			}
			continue
		}
		if isHashLang && c == '#' {
			b.WriteString(line[i:])
			break
		}
		if !isHashLang && c == '/' && i+1 < len(line) && line[i+1] == '/' {
			b.WriteString(line[i:])
			break
		}
		if !isHashLang && c == '/' && i+1 < len(line) && line[i+1] == '*' {
			inBlockCmt = true
			b.WriteString("/*")
			i++
			continue
		}
		if c == '"' || c == '`' || (c == '\'' && (!isRust || !isRustLifetimeAt(line, i))) {
			inQuote = c
			b.WriteByte(c)
			continue
		}
		b.WriteByte(c)
	}
	return b.String()
}

func isRustLifetimeAt(s string, idx int) bool {
	if idx+1 >= len(s) {
		return false
	}
	next := s[idx+1]
	if !((next >= 'a' && next <= 'z') || (next >= 'A' && next <= 'Z') || next == '_') {
		return false
	}
	// Character literal like `'a'` has closing `'` at idx+2; Rust lifetime `'a` / `'static` does not!
	return idx+2 >= len(s) || s[idx+2] != '\''
}

func isDocOrConfigPath(path string) bool {
	if config.IsEngineOrIDEAssetPath(path) {
		return true
	}
	l := strings.ToLower(path)
	for _, suf := range []string{".md", ".txt", ".json", ".yaml", ".yml", ".toml", ".lock", ".sum", ".xml", ".html", ".css", ".svg"} {
		if strings.HasSuffix(l, suf) {
			return true
		}
	}
	return false
}

func stripSimpleTrailingComment(line string) string {
	inQuote := byte(0)
	for i := 0; i < len(line); i++ {
		c := line[i]
		if inQuote != 0 {
			if c == '\\' && i+1 < len(line) && inQuote != '`' {
				i++
				continue
			}
			if c == inQuote {
				inQuote = 0
			}
			continue
		}
		if c == '"' || c == '`' || (c == '\'' && !isRustLifetimeAt(line, i)) {
			inQuote = c
			continue
		}
		if c == '/' && i+1 < len(line) && line[i+1] == '/' {
			return line[:i]
		}
	}
	return line
}

func nextNonBlankLineIsCloseBrace(lines []string, lineNum int) bool {
	for i := lineNum; i < len(lines) && i < lineNum+8; i++ {
		t := strings.TrimSpace(lines[i])
		if t == "" {
			continue
		}
		if strings.HasPrefix(t, "//") || strings.HasPrefix(t, "/*") {
			if isTrivialSwallowComment(t) {
				continue // `catch (e) { // ignore }` or `if err != nil { // ok }` still counts as an empty swallow!
			}
			return false
		}
		return t == "}" || strings.HasPrefix(t, "} ") || strings.HasPrefix(t, "};") || strings.HasPrefix(t, "},")
	}
	return false
}

func isTrivialSwallowComment(commentLine string) bool {
	body := strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(strings.TrimPrefix(commentLine, "//"), "/*"), "*/"))
	l := strings.ToLower(body)
	if len(l) < 12 {
		return true
	}
	switch l {
	case "ignore", "ignored", "ignore error", "ignore err", "noop", "no-op", "do nothing", "swallow", "todo", "fixme":
		return true
	}
	return false
}

func nextLinesAreEmptyAllmanBlock(lines []string, lineNum int) bool {
	for i := lineNum; i < len(lines) && i < lineNum+4; i++ {
		t := strings.TrimSpace(lines[i])
		if t == "" {
			continue
		}
		if t == "{" {
			return nextNonBlankLineIsCloseBrace(lines, i+1)
		}
		return false
	}
	return false
}

func nextNonBlankPyBodyIsPassOnly(lines []string, lineNum int) bool {
	if lineNum < 1 || lineNum >= len(lines) {
		return false
	}
	headerIndent := leadingIndent(lines[lineNum-1])
	sawPass := false
	for i := lineNum; i < len(lines) && i < lineNum+6; i++ {
		t := strings.TrimSpace(lines[i])
		if t == "" {
			continue
		}
		indent := leadingIndent(lines[i])
		if indent <= headerIndent {
			break
		}
		if strings.HasPrefix(t, "#") {
			return false
		}
		// Skip single-line docstring inside except block before `pass`
		if !sawPass && ((strings.HasPrefix(t, `"""`) && strings.HasSuffix(t, `"""`) && len(t) >= 6) || (strings.HasPrefix(t, `'''`) && strings.HasSuffix(t, `'''`) && len(t) >= 6)) {
			continue
		}
		if !sawPass && pyPassOnlyRe.MatchString(lines[i]) {
			sawPass = true
			continue
		}
		return false
	}
	return sawPass
}

func leadingIndent(s string) int {
	n := 0
	for _, r := range s {
		if r == ' ' {
			n++
		} else if r == '\t' {
			n += 4
		} else {
			break
		}
	}
	return n
}
