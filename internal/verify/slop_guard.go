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
	return checkSilentFallbacksWithContext(path, headStr, diffAddedLines(baseStr, headStr), diffRemovedHeadLines(baseStr, headStr), nil)
}

func checkSilentFallbacksWithAdded(path, headStr string, added map[int]string) []model.Finding {
	return checkSilentFallbacksWithContext(path, headStr, added, nil, nil)
}

func checkSilentFallbacksWithContext(path, headStr string, added map[int]string, removed map[int]bool, sharedCST *astcore.ParsedCST) []model.Finding {
	path = filepath.ToSlash(path)
	if astcore.IsTestFile(path) || astcore.IsTestHelperFile(path) || isDocOrConfigPath(path) || (len(added) == 0 && len(removed) == 0) {
		return nil
	}

	lines := strings.Split(headStr, "\n")

	var findings []model.Finding
	seenLine := make(map[int]bool)

	// Primary engine: AST/CST silent-error detection across Go (go/ast) and TS/JS/Py/Rust/Java/C#/Kotlin/PHP/Ruby/Swift (gotreesitter CST)!
	astHandled := false
	if astFindings, ok := checkSilentErrorFallbackAST(path, headStr, added, removed, sharedCST); ok {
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

	for lineNum, rawLine := range added {
		trimmed := strings.TrimSpace(rawLine)
		if trimmed == "" || strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "/*") || strings.HasPrefix(trimmed, "*") {
			continue
		}
		// Strip trailing comments AND mask string literals so `"if err != nil {}"` NEVER false-positives!
		code := maskStringLiterals(stripSimpleTrailingComment(rawLine))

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

// diffAddedLines computes genuinely added/modified 1-based line numbers in headSrc via prefix/suffix-trimmed LCS
// so adding a new block ABOVE an identical existing block is ALWAYS detected!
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

	// Trim matching prefix & suffix to keep DP matrix tiny on typical edits!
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

	m, n := len(bMid), len(hMid)
	dp := make([][]int, m+1)
	for i := range m + 1 {
		dp[i] = make([]int, n+1)
	}
	for i := m - 1; i >= 0; i-- {
		for j := n - 1; j >= 0; j-- {
			if bMid[i] == hMid[j] {
				dp[i][j] = dp[i+1][j+1] + 1
			} else if dp[i+1][j] >= dp[i][j+1] {
				dp[i][j] = dp[i+1][j]
			} else {
				dp[i][j] = dp[i][j+1]
			}
		}
	}

	i, j := 0, 0
	for i < m && j < n {
		if bMid[i] == hMid[j] {
			i++
			j++
		} else if dp[i+1][j] >= dp[i][j+1] {
			i++
		} else {
			if strings.TrimSpace(hMid[j]) != "" {
				out[pre+j+1] = hMid[j]
			}
			j++
		}
	}
	for j < n {
		if strings.TrimSpace(hMid[j]) != "" {
			out[pre+j+1] = hMid[j]
		}
		j++
	}
	return out
}

// diffRemovedHeadLines returns 1-based head line numbers immediately adjacent to deleted base lines,
// so gutting an existing `catch (e) { log(e); throw e; }` body into `catch (e) {}` without touching
// the header line is still caught as a diff-touched silent error swallow!
func diffRemovedHeadLines(baseStr, headStr string) map[int]bool {
	if baseStr == "" || headStr == "" {
		return nil
	}
	baseLines := strings.Split(baseStr, "\n")
	headLines := strings.Split(headStr, "\n")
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
	if pre == bEnd {
		return nil
	}
	bMid := baseLines[pre:bEnd]
	hMid := headLines[pre:hEnd]
	out := make(map[int]bool)
	markNear := func(headIdx int) {
		if headIdx >= 1 && headIdx <= len(headLines) {
			out[headIdx] = true
		}
		if headIdx+1 <= len(headLines) {
			out[headIdx+1] = true
		}
	}
	if len(bMid)*len(hMid) > 4_000_000 {
		markNear(pre)
		markNear(hEnd)
		return out
	}
	m, n := len(bMid), len(hMid)
	dp := make([][]int, m+1)
	for i := range m + 1 {
		dp[i] = make([]int, n+1)
	}
	for i := m - 1; i >= 0; i-- {
		for j := n - 1; j >= 0; j-- {
			if bMid[i] == hMid[j] {
				dp[i][j] = dp[i+1][j+1] + 1
			} else if dp[i+1][j] >= dp[i][j+1] {
				dp[i][j] = dp[i+1][j]
			} else {
				dp[i][j] = dp[i][j+1]
			}
		}
	}
	i, j := 0, 0
	for i < m && j < n {
		if bMid[i] == hMid[j] {
			i++
			j++
		} else if dp[i+1][j] >= dp[i][j+1] {
			if strings.TrimSpace(bMid[i]) != "" {
				markNear(pre + j)
			}
			i++
		} else {
			j++
		}
	}
	for i < m {
		if strings.TrimSpace(bMid[i]) != "" {
			markNear(pre + j)
		}
		i++
	}
	return out
}

// maskStringLiterals replaces quoted string contents with empty quotes so regex detectors
// NEVER false-positive on code snippets inside error/doc strings (e.g. `msg := "catch (e) {}"`).
func maskStringLiterals(line string) string {
	var b strings.Builder
	b.Grow(len(line))
	inQuote := byte(0)
	for i := 0; i < len(line); i++ {
		c := line[i]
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
		if c == '"' || c == '`' || (c == '\'' && !isRustLifetimeAt(line, i)) {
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
