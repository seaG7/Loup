package astcore

import (
	"github.com/seaG7/Loup/internal/model"
	"strings"
)

var (
	callSiteLineRe = model.NewLazyRegexp(`(?:^|[^.:\w])(?:([A-Za-z_][A-Za-z0-9_]*)(?:\.|::))?([A-Za-z_][A-Za-z0-9_]*)\s*\(`)
	controlWordRe  = model.NewLazyRegexp(`\b(if|else\s+if|elif|elsif|for|while|switch|match|catch|except|rescue)\b`)
	goControlRe    = model.NewLazyRegexp(`\b(if|else\s+if|for|switch|select)\b`)
	jsControlRe    = model.NewLazyRegexp(`\b(if|else\s+if|for|while|switch|catch)\b`)
	pyControlRe    = model.NewLazyRegexp(`\b(if|elif|for|while|match|except)\b`)
	rsControlRe    = model.NewLazyRegexp(`\b(if|else\s+if|for|while|loop|match)\b`)
	cStyleBoolOpRe = model.NewLazyRegexp(`(&&|\|\|)`)
	pyBoolOpRe     = model.NewLazyRegexp(`\b(and|or)\b`)
)

// IsFuncKind reports whether a SymbolDecl.Kind denotes a top-level function across Go, TS/JS, Python, Rust, and 202 grammars.
func IsFuncKind(kind string) bool {
	switch strings.ToLower(kind) {
	case "func", "function":
		return true
	}
	return false
}

// IsFuncOrMethodKind reports whether a SymbolDecl.Kind denotes a function or method across all supported languages.
func IsFuncOrMethodKind(kind string) bool {
	switch strings.ToLower(kind) {
	case "func", "function", "method", "method_definition":
		return true
	}
	return false
}

// enrichSymbolMetrics computes Sonar-standard Cognitive Complexity (`switch`/`match` = +1 total),
// MaxNesting (strictly control-structure depth, NOT struct/map literals!), polyglot parameter arity,
// and string-masked CallSites (including single-line functions!) across all 202 languages.
func enrichSymbolMetrics(ff *FileFacts, src []byte) {
	if ff == nil || len(ff.Symbols) == 0 || len(src) == 0 {
		return
	}
	norm := strings.ReplaceAll(string(src), "\r\n", "\n")
	lines := strings.Split(norm, "\n")
	langLow := strings.ToLower(string(ff.Lang))
	isIndentLang := ff.Lang == LangPython || langLow == "nim" || langLow == "coffeescript" || langLow == "haskell"
	isDoEndLang := langLow == "ruby" || langLow == "elixir" || langLow == "lua"
	isHashComment := ff.Lang == LangPython || langLow == "ruby" || langLow == "elixir" || langLow == "bash" || langLow == "sh" || langLow == "yaml" || langLow == "nim" || langLow == "coffeescript"
	isRust := ff.Lang == LangRust
	isGo := ff.Lang == LangGo
	isJS := ff.Lang == LangTypeScript || ff.Lang == LangTSX || ff.Lang == LangJavaScript

	for i := range ff.Symbols {
		s := &ff.Symbols[i]
		if !IsFuncOrMethodKind(s.Kind) {
			continue
		}
		isMethod := strings.Contains(strings.ToLower(s.Kind), "method")
		declStart := s.StartLine
		isStatic := false
		if ff.Lang == LangPython {
			// Advance past leading `@decorator` lines (including multiline `@app.get(\n...\n)`)
			// so arity & CallSites analyze `def`/`async def`, never decorator arguments!
			if s.StartLine >= 2 && s.StartLine-2 < len(lines) {
				if strings.HasPrefix(strings.TrimSpace(lines[s.StartLine-2]), "@staticmethod") {
					isStatic = true
				}
			}
			declStart, isStatic = advancePastPyDecorators(lines, s.StartLine, s.EndLine, isStatic)
		}
		if !s.HasArity {
			// Compute arity on raw pre-truncated header from source lines first (avoids 240-char truncation loss!).
			rawHdr := extractRawDeclHeader(lines, declStart, s.EndLine, isRust)
			if rawHdr == "" {
				rawHdr = s.Signature
			}
			if rawHdr != "" {
				if minA, maxA, ok := ParseSignatureArity(ff.Lang, rawHdr, isMethod, isStatic); ok {
					s.MinArgs = minA
					s.MaxArgs = maxA
					s.HasArity = true
				}
			}
		}

		if declStart < 1 || s.EndLine < declStart || declStart > len(lines) {
			continue
		}
		end := min(s.EndLine, len(lines))
		bodyLines := lines[declStart-1 : end]

		needCalls := len(s.CallSites) == 0 && len(bodyLines) <= 2000
		cc, maxNest, calls := analyzeFuncMetricsSinglePass(bodyLines, declStart, needCalls, isIndentLang, isDoEndLang, isHashComment, isRust, isGo, isJS)
		s.CognitiveComplexity = cc
		s.MaxNesting = maxNest
		if needCalls {
			s.CallSites = calls
		}
	}
}

func advancePastPyDecorators(lines []string, startLine, endLine int, isStatic bool) (int, bool) {
	if startLine < 1 || startLine > len(lines) {
		return startLine, isStatic
	}
	limit := min(len(lines), endLine)
	parenDepth := 0
	for ln := startLine; ln <= limit; ln++ {
		t := strings.TrimSpace(lines[ln-1])
		if parenDepth == 0 {
			if strings.HasPrefix(t, "def ") || strings.HasPrefix(t, "async def ") || strings.HasPrefix(t, "class ") {
				return ln, isStatic
			}
			if strings.HasPrefix(t, "@staticmethod") {
				isStatic = true
			}
			if !strings.HasPrefix(t, "@") && t != "" && !strings.HasPrefix(t, "#") {
				return ln, isStatic
			}
		}
		masked, _ := maskStringsAndCommentsState(t, true, false, false, false, maskState{})
		for i := 0; i < len(masked); i++ {
			switch masked[i] {
			case '(', '[', '{':
				parenDepth++
			case ')', ']', '}':
				if parenDepth > 0 {
					parenDepth--
				}
			}
		}
	}
	return startLine, isStatic
}

func extractRawDeclHeader(lines []string, startLine, endLine int, isRust bool) string {
	if startLine < 1 || startLine > len(lines) {
		return ""
	}
	limit := min(len(lines), min(endLine, startLine+12))
	var b strings.Builder
	for i := startLine - 1; i < limit; i++ {
		if b.Len() > 0 {
			b.WriteByte(' ')
		}
		b.WriteString(strings.TrimSpace(lines[i]))
		cur := b.String()
		if open := strings.IndexByte(cur, '('); open >= 0 {
			if closePos := findMatchingParen(cur, open, isRust); closePos > open {
				// For Go methods `func (r *Recv) Foo(a, b int)`, continue until the second `(...)`!
				if strings.HasPrefix(cur, "func (") {
					rest := cur[closePos+1:]
					if open2 := strings.IndexByte(rest, '('); open2 >= 0 {
						if findMatchingParen(rest, open2, isRust) > open2 {
							return cur
						}
						continue
					}
					continue
				}
				return cur
			}
		}
		if strings.ContainsRune(cur, '{') {
			break
		}
	}
	return b.String()
}

// ParseSignatureArity extracts (minArgs, maxArgs, ok) from a function/method signature string.
// maxArgs == -1 indicates variadic/unbounded parameters.
// Handles Go `chan<-`/`<-chan`, TS `=>`, Rust `->`, quoted default parens `sep=")"`, and strips self/cls/this.
func ParseSignatureArity(lang Language, sig string, isMethod, isStaticMethod bool) (int, int, bool) {
	work := sig
	if lang == LangGo && strings.HasPrefix(strings.TrimSpace(work), "func (") {
		if closeRecv := findMatchingParen(work, strings.IndexByte(work, '('), false); closeRecv >= 0 {
			work = work[closeRecv+1:]
		}
	}
	openIdx := strings.IndexByte(work, '(')
	if openIdx < 0 {
		return 0, 0, false
	}
	closeIdx := findMatchingParen(work, openIdx, lang == LangRust)
	if closeIdx < openIdx {
		return 0, 0, false
	}
	paramStr := strings.TrimSpace(work[openIdx+1 : closeIdx])
	if paramStr == "" {
		return 0, 0, true
	}

	params := splitTopLevelCSV(paramStr, lang == LangRust)
	minArgs, maxArgs := 0, 0
	variadic := false

	for idx, rawP := range params {
		p := strings.TrimSpace(rawP)
		if p == "" || p == "/" || p == "*" {
			continue
		}
		if idx == 0 {
			pl := strings.ToLower(p)
			if lang == LangPython && isMethod && !isStaticMethod && (pl == "self" || pl == "cls" || strings.HasPrefix(pl, "self:") || strings.HasPrefix(pl, "cls:")) {
				continue
			}
			if (lang == LangTypeScript || lang == LangTSX) && (pl == "this" || strings.HasPrefix(pl, "this:")) {
				continue
			}
			if lang == LangRust && (pl == "self" || pl == "&self" || pl == "&mut self" || pl == "mut self" || strings.HasPrefix(pl, "self:")) {
				continue
			}
		}
		if strings.Contains(p, "...") || strings.HasPrefix(p, "*") {
			variadic = true
			continue
		}
		// Optional/default parameter check (ignore `=>` arrow type annotations!)
		noArrow := strings.ReplaceAll(p, "=>", "  ")
		if strings.Contains(noArrow, "=") || strings.Contains(p, "?:") || strings.HasSuffix(strings.TrimSpace(strings.Split(p, ":")[0]), "?") {
			maxArgs++
			continue
		}
		minArgs++
		maxArgs++
	}
	if variadic {
		maxArgs = -1
	}
	return minArgs, maxArgs, true
}

func findMatchingParen(s string, openPos int, isRust bool) int {
	if openPos < 0 || openPos >= len(s) || s[openPos] != '(' {
		return -1
	}
	depth := 0
	inQuote := byte(0)
	for i := openPos; i < len(s); i++ {
		c := s[i]
		if inQuote != 0 {
			if c == '\\' && i+1 < len(s) && inQuote != '`' {
				i++
				continue
			}
			if c == inQuote {
				inQuote = 0
			}
			continue
		}
		if c == '"' || c == '`' || (c == '\'' && !(isRust && isRustLifetimePos(s, i))) {
			inQuote = c
			continue
		}
		switch c {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
			if depth == 0 && c == ')' {
				return i
			}
		}
	}
	return -1
}

// analyzeFuncMetricsSinglePass runs ONE string/comment masking pass over bodyLines to compute
// Sonar-standard Cognitive Complexity, MaxNesting, and (when needCalls) CallSites in a single scan.
func analyzeFuncMetricsSinglePass(bodyLines []string, startLine int, needCalls, isIndentLang, isDoEndLang, isHashComment, isRust, isGo, isJS bool) (complexity, maxNesting int, calls []CallSite) {
	baseIndent := -1
	braceDepth := 0
	var controlBraceStack []int
	var indentStack []int
	doEndDepth := 0
	var state maskState

	for idx, raw := range bodyLines {
		work := raw
		if idx == 0 {
			if isIndentLang {
				baseIndent = leadingSpaces(raw)
				if needCalls {
					// Slice after signature's closing `):` (not first `:` inside default strings!) and never leak line-0 maskState!
					colonStart := 0
					if op := strings.IndexByte(work, '('); op >= 0 {
						if cp := findMatchingParen(work, op, false); cp > op {
							colonStart = cp + 1
						}
					}
					if ci := strings.IndexByte(work[colonStart:], ':'); ci >= 0 && colonStart+ci+1 < len(work) {
						line0Masked, _ := maskStringsAndCommentsState(work[colonStart+ci+1:], isHashComment, isRust, isGo, isJS, maskState{})
						if strings.ContainsRune(line0Masked, '(') {
							calls = appendCallSitesFromMaskedLine(calls, line0Masked, startLine, isRust)
						}
					}
				}
				continue
			} else if isDoEndLang {
				continue
			} else {
				if bi := strings.IndexByte(work, '{'); bi >= 0 {
					work = work[bi+1:]
				} else {
					continue
				}
			}
		}

		masked, nextState := maskStringsAndCommentsState(work, isHashComment, isRust, isGo, isJS, state)
		state = nextState

		if needCalls && strings.ContainsRune(masked, '(') {
			calls = appendCallSitesFromMaskedLine(calls, masked, startLine+idx, isRust)
		}
		trimmed := strings.TrimSpace(masked)
		if trimmed == "" {
			continue
		}

		var curControlNest int
		if isIndentLang {
			ind := leadingSpaces(raw)
			if baseIndent < 0 {
				baseIndent = ind
			}
			for len(indentStack) > 0 && ind <= indentStack[len(indentStack)-1] {
				indentStack = indentStack[:len(indentStack)-1]
			}
			curControlNest = len(indentStack)
		} else if isDoEndLang {
			if trimmed == "end" || strings.HasPrefix(trimmed, "end ") || strings.HasPrefix(trimmed, "end)") || strings.HasPrefix(trimmed, "end,") {
				if doEndDepth > 0 {
					doEndDepth--
				}
			}
			curControlNest = doEndDepth
		} else {
			leadingClose := 0
			for _, r := range trimmed {
				if r == '}' {
					leadingClose++
				} else {
					break
				}
			}
			effDepth := max(0, braceDepth-leadingClose)
			for len(controlBraceStack) > 0 && controlBraceStack[len(controlBraceStack)-1] >= effDepth {
				controlBraceStack = controlBraceStack[:len(controlBraceStack)-1]
			}
			curControlNest = len(controlBraceStack)
		}

		ctrlRe := controlWordRe
		switch {
		case isGo:
			ctrlRe = goControlRe
		case isJS:
			ctrlRe = jsControlRe
		case isIndentLang:
			ctrlRe = pyControlRe
		case isRust:
			ctrlRe = rsControlRe
		}
		pushedBraceThisLine := false
		if locs := ctrlRe.FindAllStringIndex(trimmed, -1); len(locs) > 0 {
			for _, loc := range locs {
				if loc[0] > 0 && (trimmed[loc[0]-1] == '.' || trimmed[loc[0]-1] == ':') {
					continue
				}
				ml := strings.ToLower(trimmed[loc[0]:loc[1]])
				if strings.HasPrefix(ml, "else") || ml == "elif" || ml == "elsif" {
					complexity += 1
					if isIndentLang {
						indentStack = append(indentStack, leadingSpaces(raw))
					} else if !isDoEndLang && !pushedBraceThisLine && strings.ContainsRune(masked, '{') {
						controlBraceStack = append(controlBraceStack, max(0, braceDepth-leadingCloseCount(trimmed)))
						pushedBraceThisLine = true
					}
				} else {
					complexity += 1 + curControlNest
					if curControlNest+1 > maxNesting {
						maxNesting = curControlNest + 1
					}
					if isIndentLang {
						indentStack = append(indentStack, leadingSpaces(raw))
					} else if isDoEndLang {
						if strings.HasPrefix(trimmed, ml) && !strings.HasSuffix(trimmed, " end") {
							doEndDepth++
						}
					} else if !pushedBraceThisLine && strings.ContainsRune(masked, '{') {
						controlBraceStack = append(controlBraceStack, max(0, braceDepth-leadingCloseCount(trimmed)))
						pushedBraceThisLine = true
					}
				}
			}
		} else if strings.HasPrefix(trimmed, "else:") || trimmed == "else {" || trimmed == "} else {" || (isDoEndLang && trimmed == "else") {
			complexity += 1
			if isIndentLang {
				indentStack = append(indentStack, leadingSpaces(raw))
			} else if !isDoEndLang && strings.ContainsRune(masked, '{') {
				controlBraceStack = append(controlBraceStack, max(0, braceDepth-leadingCloseCount(trimmed)))
			}
		}

		var ops []string
		if isIndentLang || isDoEndLang || isHashComment {
			ops = pyBoolOpRe.FindAllString(trimmed, -1)
		} else {
			ops = cStyleBoolOpRe.FindAllString(trimmed, -1)
		}
		prevOp := ""
		for _, op := range ops {
			if op != prevOp {
				complexity++
				prevOp = op
			}
		}

		if !isIndentLang && !isDoEndLang {
			for i := 0; i < len(masked); i++ {
				if masked[i] == '{' {
					braceDepth++
				} else if masked[i] == '}' {
					if braceDepth > 0 {
						braceDepth--
					}
					for len(controlBraceStack) > 0 && controlBraceStack[len(controlBraceStack)-1] >= braceDepth {
						controlBraceStack = controlBraceStack[:len(controlBraceStack)-1]
					}
				}
			}
		}
	}
	return complexity, maxNesting, calls
}

func computeCognitiveComplexity(bodyLines []string, isIndentLang, isDoEndLang, isHashComment, isRust, isGo, isJS bool) (complexity, maxNesting int) {
	c, m, _ := analyzeFuncMetricsSinglePass(bodyLines, 1, false, isIndentLang, isDoEndLang, isHashComment, isRust, isGo, isJS)
	return c, m
}

func leadingCloseCount(trimmed string) int {
	n := 0
	for _, r := range trimmed {
		if r == '}' {
			n++
		} else {
			break
		}
	}
	return n
}

func extractCallSites(bodyLines []string, startLine int, isIndentLang, isDoEndLang, isHashComment, isRust, isGo, isJS bool) []CallSite {
	var sites []CallSite
	var state maskState
	for idx, raw := range bodyLines {
		work := raw
		if idx == 0 {
			// Support single-line functions like `func Run() int { return a.Helper(1) }` or `def f(): return g(1)`!
			if isIndentLang {
				if ci := strings.IndexByte(work, ':'); ci >= 0 && ci+1 < len(work) {
					work = work[ci+1:]
				} else {
					continue
				}
			} else if isDoEndLang {
				continue
			} else {
				if bi := strings.IndexByte(work, '{'); bi >= 0 && bi+1 < len(work) {
					work = work[bi+1:]
				} else {
					continue
				}
			}
		}
		masked, nextState := maskStringsAndCommentsState(work, isHashComment, isRust, isGo, isJS, state)
		state = nextState
		if !strings.ContainsRune(masked, '(') {
			continue
		}
		sites = appendCallSitesFromMaskedLine(sites, masked, startLine+idx, isRust)
		if len(sites) >= 512 {
			return sites
		}
	}
	return sites
}

func appendCallSitesFromMaskedLine(sites []CallSite, masked string, lineNum int, isRust bool) []CallSite {
	if len(sites) >= 512 {
		return sites
	}
	locs := callSiteLineRe.FindAllStringSubmatchIndex(masked, -1)
	for _, loc := range locs {
		qual := ""
		if loc[2] >= 0 && loc[3] > loc[2] {
			qual = masked[loc[2]:loc[3]]
		}
		callee := masked[loc[4]:loc[5]]
		if isControlKeyword(callee) {
			continue
		}
		openPos := loc[1] - 1
		argCount, hasSpread, ok := countCallArgs(masked, openPos, isRust)
		if !ok {
			// Multi-line call: still record CallSite with HasSpread=true so deleted-function checks fire without arity FPs!
			argCount = 0
			hasSpread = true
		}
		sites = append(sites, CallSite{
			Qualifier: qual,
			Callee:    callee,
			ArgCount:  argCount,
			HasSpread: hasSpread,
			Line:      lineNum,
		})
		if len(sites) >= 512 {
			return sites
		}
	}
	return sites
}

func countCallArgs(code string, openPos int, isRust bool) (int, bool, bool) {
	closePos := findMatchingParen(code, openPos, isRust)
	if closePos < 0 {
		return 0, false, false // Multi-line call: skip arity guess to avoid FP!
	}
	inner := strings.TrimSpace(code[openPos+1 : closePos])
	if inner == "" {
		return 0, false, true
	}
	parts := splitTopLevelCSV(inner, isRust)
	hasSpread := false
	for _, p := range parts {
		tp := strings.TrimSpace(p)
		if strings.Contains(tp, "...") || strings.HasPrefix(tp, "*") {
			hasSpread = true
		}
	}
	if len(parts) == 1 && strings.ContainsRune(parts[0], '(') {
		hasSpread = true
	}
	return len(parts), hasSpread, true
}

func splitTopLevelCSV(s string, isRust bool) []string {
	var out []string
	depth := 0
	inQuote := byte(0)
	start := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if inQuote != 0 {
			if c == '\\' && i+1 < len(s) && inQuote != '`' {
				i++
				continue
			}
			if c == inQuote {
				inQuote = 0
			}
			continue
		}
		if c == '"' || c == '`' || (c == '\'' && !(isRust && isRustLifetimePos(s, i))) {
			inQuote = c
			continue
		}
		switch c {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			if depth > 0 {
				depth--
			}
		case ',':
			if depth == 0 {
				out = append(out, s[start:i])
				start = i + 1
			}
		}
	}
	if start < len(s) {
		out = append(out, s[start:])
	}
	return out
}

type maskState struct {
	inBlock     bool
	inBacktick  bool
	tripleQuote byte // '"' or '\'' for Python `"""..."""` / `'''...'''`
}

// maskStringsAndCommentsState replaces string literal contents (including Go raw “ `...` “, JS template “ `...` “ with “ \` “ escape,
// Python triple-quoted strings, and language-gated comments!) with spaces while preserving byte indices.
// Never truncates Python `a // 2` floor division as a comment, and never treats “ ` “ as a string in Rust/Python/Java/C!
func maskStringsAndCommentsState(s string, isHashComment, isRust, isGo, isJS bool, st maskState) (string, maskState) {
	buf := make([]byte, len(s))
	inQuote := byte(0)
	allowBacktick := isGo || isJS
	for i := 0; i < len(s); i++ {
		c := s[i]
		if st.inBlock {
			buf[i] = ' '
			if c == '*' && i+1 < len(s) && s[i+1] == '/' {
				buf[i+1] = ' '
				i++
				st.inBlock = false
			}
			continue
		}
		if st.inBacktick {
			buf[i] = ' '
			if isJS && c == '\\' && i+1 < len(s) {
				buf[i+1] = ' '
				i++
				continue
			}
			if c == '`' {
				st.inBacktick = false
			}
			continue
		}
		if st.tripleQuote != 0 {
			buf[i] = ' '
			if c == '\\' && i+1 < len(s) {
				buf[i+1] = ' '
				i++
				continue
			}
			if c == st.tripleQuote && i+2 < len(s) && s[i+1] == st.tripleQuote && s[i+2] == st.tripleQuote {
				buf[i+1] = ' '
				buf[i+2] = ' '
				i += 2
				st.tripleQuote = 0
			}
			continue
		}
		if inQuote != 0 {
			buf[i] = ' '
			if c == '\\' && i+1 < len(s) {
				buf[i+1] = ' '
				i++
				continue
			}
			if c == inQuote {
				inQuote = 0
			}
			continue
		}
		if !isHashComment && c == '/' && i+1 < len(s) && s[i+1] == '/' {
			for j := i; j < len(s); j++ {
				buf[j] = ' '
			}
			return string(buf), st
		}
		if !isHashComment && c == '/' && i+1 < len(s) && s[i+1] == '*' {
			buf[i] = ' '
			buf[i+1] = ' '
			i++
			st.inBlock = true
			continue
		}
		if isHashComment && c == '#' {
			for j := i; j < len(s); j++ {
				buf[j] = ' '
			}
			return string(buf), st
		}
		if allowBacktick && c == '`' {
			buf[i] = ' '
			st.inBacktick = true
			continue
		}
		if isHashComment && (c == '"' || c == '\'') && i+2 < len(s) && s[i+1] == c && s[i+2] == c {
			buf[i] = ' '
			buf[i+1] = ' '
			buf[i+2] = ' '
			i += 2
			st.tripleQuote = c
			continue
		}
		if c == '"' || (c == '\'' && !(isRust && isRustLifetimePos(s, i))) {
			inQuote = c
			buf[i] = ' '
			continue
		}
		buf[i] = c
	}
	return string(buf), st
}

func isRustLifetimePos(s string, i int) bool {
	if i+1 >= len(s) {
		return false
	}
	nxt := s[i+1]
	isLetter := (nxt >= 'a' && nxt <= 'z') || (nxt >= 'A' && nxt <= 'Z') || nxt == '_'
	if !isLetter {
		return false
	}
	// Character literal `'a'` has closing `'` at i+2; Rust lifetime `'a` or `'static` does not!
	if i+2 < len(s) && s[i+2] == '\'' {
		return false
	}
	return true
}

func leadingSpaces(s string) int {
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

func isControlKeyword(w string) bool {
	switch strings.ToLower(w) {
	case "if", "for", "while", "switch", "match", "return", "catch", "except", "func", "function", "def", "fn", "make", "new", "len", "cap", "append", "delete", "close", "panic", "recover", "print", "println", "typeof", "sizeof":
		return true
	}
	return false
}
