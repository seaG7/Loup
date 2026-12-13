package astcore

import (
	"regexp"
	"strings"
)

var (
	callSiteLineRe = regexp.MustCompile(`(?:^|[^.\w])(?:([A-Za-z_][A-Za-z0-9_]*)\.)?([A-Za-z_][A-Za-z0-9_]*)\s*\(`)
	controlWordRe  = regexp.MustCompile(`\b(if|else\s+if|elif|for|while|switch|match|catch|except|rescue)\b`)
	cStyleBoolOpRe = regexp.MustCompile(`(&&|\|\|)`)
	pyBoolOpRe     = regexp.MustCompile(`\b(and|or)\b`)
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
	isIndentLang := ff.Lang == LangPython
	isHashComment := ff.Lang == LangPython || ff.Lang == "ruby" || ff.Lang == "bash" || ff.Lang == "sh" || ff.Lang == "yaml"
	isRust := ff.Lang == LangRust

	for i := range ff.Symbols {
		s := &ff.Symbols[i]
		if !IsFuncOrMethodKind(s.Kind) {
			continue
		}
		isMethod := strings.Contains(strings.ToLower(s.Kind), "method")
		if s.Signature != "" && !s.HasArity {
			isStatic := false
			if ff.Lang == LangPython && s.StartLine >= 2 && s.StartLine-2 < len(lines) {
				prev := strings.TrimSpace(lines[s.StartLine-2])
				if strings.HasPrefix(prev, "@staticmethod") {
					isStatic = true
				}
			}
			minA, maxA, ok := ParseSignatureArity(ff.Lang, s.Signature, isMethod, isStatic)
			if ok {
				s.MinArgs = minA
				s.MaxArgs = maxA
				s.HasArity = true
			}
		}

		if s.StartLine < 1 || s.EndLine < s.StartLine || s.StartLine > len(lines) {
			continue
		}
		end := min(s.EndLine, len(lines))
		bodyLines := lines[s.StartLine-1 : end]

		cc, maxNest := computeCognitiveComplexity(bodyLines, isIndentLang, isHashComment, isRust)
		s.CognitiveComplexity = cc
		s.MaxNesting = maxNest

		if len(s.CallSites) == 0 && len(bodyLines) <= 400 {
			s.CallSites = extractCallSites(bodyLines, s.StartLine, isIndentLang, isHashComment, isRust)
		}
	}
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

// computeCognitiveComplexity implements Sonar-standard cognitive complexity with masked string literals
// and control-structure-only nesting tracking (so struct/map composite literals NEVER trigger DEEP_NESTING_ADDED!).
func computeCognitiveComplexity(bodyLines []string, isIndentLang, isHashComment, isRust bool) (complexity, maxNesting int) {
	baseIndent := -1
	braceDepth := 0
	var controlBraceStack []int // stores braceDepth at entry of each active control structure
	var indentStack []int
	inBlockComment := false

	for idx, raw := range bodyLines {
		if idx == 0 {
			if isIndentLang {
				baseIndent = leadingSpaces(raw)
			} else {
				// Single-line function body after first `{`
				if bi := strings.IndexByte(raw, '{'); bi >= 0 {
					raw = raw[bi+1:]
				} else {
					continue
				}
			}
			if isIndentLang {
				continue
			}
		}

		masked, stillInBlock := maskStringsAndComments(raw, isHashComment, isRust, inBlockComment)
		inBlockComment = stillInBlock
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
		} else {
			// Pop closed control blocks for leading `}` on this line before evaluating control structures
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

		// Control structures (switch/match = +1 total, NOT per case!)
		if matches := controlWordRe.FindAllString(trimmed, -1); len(matches) > 0 {
			for _, m := range matches {
				ml := strings.ToLower(m)
				if strings.HasPrefix(ml, "else") || ml == "elif" {
					complexity += 1
				} else {
					complexity += 1 + curControlNest
					if curControlNest+1 > maxNesting {
						maxNesting = curControlNest + 1
					}
					if isIndentLang {
						indentStack = append(indentStack, leadingSpaces(raw))
					} else {
						controlBraceStack = append(controlBraceStack, braceDepth)
					}
				}
			}
		} else if strings.HasPrefix(trimmed, "else:") || trimmed == "else {" || trimmed == "} else {" {
			complexity += 1
		}

		// Boolean operator sequence changes (`&&`/`||` for C-style, `and`/`or` ONLY for Python/Ruby!)
		var ops []string
		if isIndentLang || isHashComment {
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

		if !isIndentLang {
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
	return complexity, maxNesting
}

func extractCallSites(bodyLines []string, startLine int, isIndentLang, isHashComment, isRust bool) []CallSite {
	var sites []CallSite
	inBlockComment := false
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
			} else {
				if bi := strings.IndexByte(work, '{'); bi >= 0 && bi+1 < len(work) {
					work = work[bi+1:]
				} else {
					continue
				}
			}
		}
		masked, stillInBlock := maskStringsAndComments(work, isHashComment, isRust, inBlockComment)
		inBlockComment = stillInBlock
		if !strings.ContainsRune(masked, '(') {
			continue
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
				continue
			}
			sites = append(sites, CallSite{
				Qualifier: qual,
				Callee:    callee,
				ArgCount:  argCount,
				HasSpread: hasSpread,
				Line:      startLine + idx,
			})
			if len(sites) >= 64 {
				return sites
			}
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

// maskStringsAndComments replaces string literal contents and comments with spaces while preserving byte indices.
// Only treats `#` as a comment when `isHashComment == true` (never truncating Rust `#[cfg]` or JS `this.#x`!).
func maskStringsAndComments(s string, isHashComment, isRust, inBlock bool) (string, bool) {
	buf := make([]byte, len(s))
	inQuote := byte(0)
	for i := 0; i < len(s); i++ {
		c := s[i]
		if inBlock {
			buf[i] = ' '
			if c == '*' && i+1 < len(s) && s[i+1] == '/' {
				buf[i+1] = ' '
				i++
				inBlock = false
			}
			continue
		}
		if inQuote != 0 {
			buf[i] = ' '
			if c == '\\' && i+1 < len(s) && inQuote != '`' {
				buf[i+1] = ' '
				i++
				continue
			}
			if c == inQuote {
				inQuote = 0
			}
			continue
		}
		if c == '/' && i+1 < len(s) && s[i+1] == '/' {
			for j := i; j < len(s); j++ {
				buf[j] = ' '
			}
			return string(buf), false
		}
		if c == '/' && i+1 < len(s) && s[i+1] == '*' {
			buf[i] = ' '
			buf[i+1] = ' '
			i++
			inBlock = true
			continue
		}
		if isHashComment && c == '#' {
			for j := i; j < len(s); j++ {
				buf[j] = ' '
			}
			return string(buf), false
		}
		if c == '"' || c == '`' || (c == '\'' && !(isRust && isRustLifetimePos(s, i))) {
			inQuote = c
			buf[i] = ' '
			continue
		}
		buf[i] = c
	}
	return string(buf), inBlock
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
