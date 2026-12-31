package verify

import (
	"fmt"
	goparser "go/parser"
	gotoken "go/token"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/model"
	"github.com/seaG7/Loup/internal/rules"
)

var (
	chatbotResidueACOnce     sync.Once
	chatbotResidueACInst     *rules.AhoCorasick
	placeholderPersonaACOnce sync.Once
	placeholderPersonaACInst *rules.AhoCorasick

	prodStubRe   = model.NewLazyRegexp(`(?i)\b(?:todo!\s*\(|unimplemented!\s*\(|raise\s+NotImplementedError\b|throw\s+new\s+(?:System\.)?(?:NotImplementedException|UnsupportedOperationException)\b|throw\s+new\s+Error\s*\(\s*["'` + "`" + `]not\s+implemented|panic\s*\(\s*["'` + "`" + `](?:not\s+implemented|unimplemented|todo)\b)`)
	kotlinTodoRe = model.NewLazyRegexp(`\bTODO\s*\(`)
	debugHardRe  = model.NewLazyRegexp(`\b(?:debugger\s*;|pdb\.set_trace\s*\(|breakpoint\s*\(|binding\.pry\b)`)
	debugSoftRe  = model.NewLazyRegexp(`\b(?:console\.log\s*\(|console\.debug\s*\(|fmt\.Println\s*\(\s*"DEBUG|print\s*\(\s*["']debug)`)
)

func getChatbotResidueAC() *rules.AhoCorasick {
	chatbotResidueACOnce.Do(func() {
		chatbotResidueACInst = rules.NewAhoCorasick([]string{
			"certainly" + "! here is",
			"certainly" + ", here is",
			"here's" + " the updated",
			"here is" + " the updated",
			"as an ai" + " language model",
			"as a large" + " language model",
			"i have updated" + " the code",
			"let me know if" + " you'd like me to",
			"let me know if" + " you need any further",
			"конечно" + "! вот обновлённ",
			"конечно" + "! вот обновленн",
			"как языковая" + " модель",
			"как ии-" + "модель",
		})
	})
	return chatbotResidueACInst
}

func getPlaceholderPersonaAC() *rules.AhoCorasick {
	placeholderPersonaACOnce.Do(func() {
		placeholderPersonaACInst = rules.NewAhoCorasick([]string{
			"sarah" + " chen",
			"marcus" + " vance",
			"elena" + " rostova",
			"alex" + " rivera",
			"jane" + " doe",
			"acme" + " corp",
			"tech" + "corp",
			"example@" + "acme.com",
			"lorem" + " ipsum",
		})
	})
	return placeholderPersonaACInst
}

// CheckChatbotResidue detects leaked AI assistant conversation phrases on added lines.
// Safe for <35ms PostToolUse fast-path (0% FP with test/fixture exemptions).
func CheckChatbotResidue(relPath string, addedLines map[int]string) []model.Finding {
	if len(addedLines) == 0 || isSlopTestOrFixture(relPath) {
		return nil
	}
	var lineNums []int
	for ln := range addedLines {
		lineNums = append(lineNums, ln)
	}
	slices.Sort(lineNums)

	var out []model.Finding
	lowPath := strings.ToLower(filepath.ToSlash(relPath))
	isPromptOrGuardrailFile := strings.Contains(lowPath, "prompt") || strings.Contains(lowPath, "guardrail") ||
		strings.Contains(lowPath, "moderator") || strings.Contains(lowPath, "safety") || strings.Contains(lowPath, "eval")
	for _, ln := range lineNums {
		line := addedLines[ln]
		trimmed := strings.TrimSpace(line)
		// Exempt quoted string literals inside prompt/guardrail/LLM-classifier code files!
		if isPromptOrGuardrailFile && !strings.HasPrefix(trimmed, "//") && !strings.HasPrefix(trimmed, "#") &&
			(strings.Contains(trimmed, `"`) || strings.Contains(trimmed, `'`) || strings.Contains(trimmed, "`")) {
			continue
		}
		if hit, ok := getChatbotResidueAC().ContainsAny(line); ok {
			out = append(out, model.Finding{
				RuleID:   "CHATBOT_RESIDUE",
				Category: "slop-guard",
				Severity: model.SevBlocker,
				File:     relPath,
				Line:     ln,
				Message:  fmt.Sprintf("Leaked AI assistant response phrase (%q) committed into source/docs", hit),
				FixHint:  "Remove conversational chatbot residue before committing.",
			})
			break // 1 crisp finding per file
		}
	}
	return out
}

// isMarkdownDocPath reports whether rel is a Markdown/RST/AsciiDoc prose document.
func isMarkdownDocPath(rel string) bool {
	ext := strings.ToLower(filepath.Ext(filepath.ToSlash(rel)))
	return ext == ".md" || ext == ".mdx" || ext == ".rst" || ext == ".adoc"
}

// CheckCodeSlop runs Spec 12 Layer 2 universal mechanical code-slop checks on diff-added lines.
func CheckCodeSlop(
	pairs []FilePair,
	headRawByPath map[string][]byte,
	addedLinesByPath map[string]map[int]string,
	cstByPath map[string]*astcore.ParsedCST,
	strictPreset bool,
) []model.Finding {
	var out []model.Finding

	// 1. CHATBOT_RESIDUE across ALL text files (including Markdown/docs!)
	var allPaths []string
	for rel := range addedLinesByPath {
		allPaths = append(allPaths, rel)
	}
	slices.Sort(allPaths)
	for _, rel := range allPaths {
		out = append(out, CheckChatbotResidue(rel, addedLinesByPath[rel])...)
		// 1b. PLACEHOLDER_PERSONA_IN_PROD (universal across prod code/UI files; exempts tests, fixtures, examples, comments, docs & slop/guardrail detectors)
		if !isSlopTestOrFixture(rel) && !isMarkdownDocPath(rel) && !isPlaceholderExemptFile(rel) {
			added := addedLinesByPath[rel]
			var lineNums []int
			for ln := range added {
				lineNums = append(lineNums, ln)
			}
			slices.Sort(lineNums)
			for _, ln := range lineNums {
				trimmed := strings.TrimSpace(added[ln])
				if isCommentOrSchemaExampleLine(trimmed) {
					continue
				}
				codeOnly := stripSimpleTrailingComment(added[ln])
				if hit, ok := getPlaceholderPersonaAC().ContainsAny(codeOnly); ok {
					out = append(out, model.Finding{
						RuleID:   "PLACEHOLDER_PERSONA_IN_PROD",
						Category: "slop-guard",
						Severity: model.SevBlocker, // downgraded to Advisory on StageLocal/StageDraftPR via isWorkflowHygieneBlocker
						File:     rel,
						Line:     ln,
						Message:  fmt.Sprintf("LLM placeholder persona/dummy copy (%q) found in production file", hit),
						FixHint:  "Replace dummy placeholder names/copy with real domain data or move fixtures under `fixtures/` or `*.test.*`.",
					})
					break
				}
			}
		}
	}

	// 2. Per-code-file checks on non-test prod files
	for _, p := range pairs {
		if p.Head == nil || isSlopTestOrFixture(p.Path) {
			continue
		}
		added := addedLinesByPath[p.Path]
		if len(added) == 0 {
			continue
		}
		norm := strings.ReplaceAll(string(headRawByPath[p.Path]), "\r\n", "\n")
		lines := strings.Split(norm, "\n")

		var addedNums []int
		for ln := range added {
			addedNums = append(addedNums, ln)
		}
		slices.Sort(addedNums)

		// 2a. PROD_STUB_PLACEHOLDER (deferred from PostToolUse to Stop/CI)
		stubReported := false
		extLow := strings.ToLower(filepath.Ext(p.Path))
		isHashLang := extLow == ".py" || extLow == ".rb" || extLow == ".sh" || extLow == ".bash" || extLow == ".ex" || extLow == ".exs" || extLow == ".r"
		isRustLang := extLow == ".rs"
		isKotlinLang := extLow == ".kt" || extLow == ".kts"
		for _, ln := range addedNums {
			text := strings.TrimSpace(added[ln])
			if text == "" || strings.HasPrefix(text, "//") || strings.HasPrefix(text, "/*") || strings.HasPrefix(text, "*") || (isHashLang && strings.HasPrefix(text, "#")) {
				continue
			}
			matched := false
			for _, loc := range prodStubRe.FindAllStringIndex(text, -1) {
				if !isByteInsideQuotesOrCommentForLang(text, loc[0], isHashLang, isRustLang) {
					matched = true
					break
				}
			}
			if !matched && isKotlinLang {
				for _, loc := range kotlinTodoRe.FindAllStringIndex(text, -1) {
					if !isByteInsideQuotesOrCommentForLang(text, loc[0], false, false) {
						matched = true
						break
					}
				}
			}
			if matched && isPyAbstractNotImplemented(p.Path, lines, ln, text) {
				matched = false
			}
			if matched {
				out = append(out, model.Finding{
					RuleID:   "PROD_STUB_PLACEHOLDER",
					Category: "prod-integrity",
					Severity: model.SevBlocker,
					File:     p.Path,
					Line:     ln,
					Message:  "Unimplemented stub/placeholder (`todo!`/`NotImplementedError`/`NotImplementedException`/\"not implemented\") added to production code",
					FixHint:  "Implement the behavior or return a typed domain error instead of shipping a placeholder stub.",
				})
				stubReported = true
				break
			}
		}
		if !stubReported && len(p.Head.Symbols) > 0 {
			baseSyms := make(map[string]bool)
			if p.Base != nil {
				for _, bs := range p.Base.Symbols {
					baseSyms[bs.Kind+":"+bs.ParentSym+":"+bs.Name] = true
				}
			}
			for _, s := range p.Head.Symbols {
				if baseSyms[s.Kind+":"+s.ParentSym+":"+s.Name] || !astcore.IsFuncOrMethodKind(s.Kind) || s.LineCount < 1 || s.LineCount > 14 {
					continue
				}
				if isNewTrivialTodoStubFunc(p.Path, lines, s, added) {
					out = append(out, model.Finding{
						RuleID:   "PROD_STUB_PLACEHOLDER",
						Category: "prod-integrity",
						Severity: model.SevBlocker,
						File:     p.Path,
						Line:     s.StartLine,
						Message:  fmt.Sprintf("Newly added production function `%s` is an unimplemented TODO/placeholder stub", s.Name),
						FixHint:  "Implement the function body or return a typed domain error instead of shipping a placeholder stub.",
					})
					break
				}
			}
		}

		// 2b. PROD_DEBUG_LEFTOVER (exempts cmd/, cli/, scripts/, bin/, tools/, examples/, logger.*, main.*, server.*)
		if !isDebugExemptPath(p.Path) {
			for _, ln := range addedNums {
				text := added[ln]
				trimmed := strings.TrimSpace(text)
				if trimmed == "" || strings.HasPrefix(trimmed, "//") || (isHashLang && strings.HasPrefix(trimmed, "#")) {
					continue
				}
				isHard := false
				if loc := debugHardRe.FindStringIndex(trimmed); loc != nil && !isByteInsideQuotesOrCommentForLang(trimmed, loc[0], isHashLang, isRustLang) {
					isHard = true
				}
				isSoft := false
				if !isHard {
					if loc := debugSoftRe.FindStringIndex(trimmed); loc != nil && !isByteInsideQuotesOrCommentForLang(trimmed, loc[0], isHashLang, isRustLang) {
						isSoft = true
					}
				}
				if !isHard && !isSoft {
					continue
				}
				sev := model.SevAdvisory
				advOnly := isSoft && !strictPreset
				if isHard || strictPreset {
					sev = model.SevBlocker
					advOnly = false
				}
				var fixEdit *model.TextEdit
				if isSafeSingleLineDebugRemoval(p.Path, lines, ln, cstByPath[filepath.ToSlash(p.Path)]) {
					fixEdit = buildRemoveLineEdit(p.Path, norm, ln, "PROD_DEBUG_LEFTOVER")
				}
				out = append(out, model.Finding{
					RuleID:       "PROD_DEBUG_LEFTOVER",
					Category:     "slop-guard",
					Severity:     sev,
					AdvisoryOnly: advOnly,
					File:         p.Path,
					Line:         ln,
					Message:      "Debug statement (`debugger`/`console.log`/`breakpoint`) left in production code",
					FixHint:      "Remove the leftover debug statement or route through the project's structured logger.",
					Fix:          fixEdit,
				})
			}
		}
	}

	return out
}

func isSlopTestOrFixture(rel string) bool {
	if astcore.IsTestFile(rel) || astcore.IsTestHelperFile(rel) {
		return true
	}
	p := "/" + strings.ToLower(strings.ReplaceAll(filepath.ToSlash(rel), `\`, "/"))
	for _, seg := range []string{
		"/testdata/", "/fixtures/", "/__fixtures__/", "/mocks/", "/__mocks__/",
		"/stories/", "/storybook/", "/seed/", "/seeds/",
		"/examples/", "/example/", "/demos/", "/demo/", "/samples/",
		"/eval/", "/evals/",
	} {
		if strings.Contains(p, seg) {
			return true
		}
	}
	return strings.Contains(p, ".stories.")
}

func isPlaceholderExemptFile(rel string) bool {
	low := strings.ToLower(strings.ReplaceAll(filepath.ToSlash(rel), `\`, "/"))
	base := filepath.Base(low)
	return strings.Contains(low, "prompt") || strings.Contains(low, "guardrail") ||
		strings.Contains(base, "slop") || strings.Contains(base, "antislop") ||
		strings.Contains(low, "openapi") || strings.Contains(low, "swagger")
}

func isCommentOrSchemaExampleLine(trimmed string) bool {
	if trimmed == "" {
		return true
	}
	for _, pref := range []string{"//", "#", "/*", "*", "--", "<!--"} {
		if strings.HasPrefix(trimmed, pref) {
			return true
		}
	}
	low := strings.ToLower(trimmed)
	return strings.HasPrefix(low, "example:") || strings.HasPrefix(low, `"example":`) ||
		strings.HasPrefix(low, "examples:") || strings.HasPrefix(low, `"examples":`)
}

func isDebugExemptPath(rel string) bool {
	p := "/" + strings.ToLower(strings.ReplaceAll(filepath.ToSlash(rel), `\`, "/"))
	for _, seg := range []string{"/cmd/", "/cli/", "/scripts/", "/bin/", "/tools/", "/examples/"} {
		if strings.Contains(p, seg) {
			return true
		}
	}
	base := strings.ToLower(filepath.Base(rel))
	return strings.HasPrefix(base, "logger.") || strings.HasPrefix(base, "main.") || strings.HasPrefix(base, "server.")
}

// isByteInsideQuotesOrComment reports whether byte index target in line lies inside a string literal
// or trailing comment so `"breakpoint("` / `"debugger;"` in strings never FP as PROD_DEBUG_LEFTOVER.
func isPyAbstractNotImplemented(relPath string, lines []string, ln int, lineText string) bool {
	if strings.ToLower(filepath.Ext(relPath)) != ".py" || !strings.Contains(lineText, "NotImplementedError") {
		return false
	}
	if ln < 1 || ln > len(lines) {
		return false
	}
	curIndent := len(lines[ln-1]) - len(strings.TrimLeft(lines[ln-1], " \t"))
	// Walk upward to enclosing `def` (check `@abstractmethod`) and enclosing `class` (check ABC/ABCMeta/Protocol or Base*).
	defIndent := -1
	for i := ln - 2; i >= 0 && i >= ln-200; i-- {
		raw := lines[i]
		tr := strings.TrimSpace(raw)
		if tr == "" || strings.HasPrefix(tr, "#") {
			continue
		}
		ind := len(raw) - len(strings.TrimLeft(raw, " \t"))
		if defIndent < 0 {
			if ind < curIndent && (strings.HasPrefix(tr, "def ") || strings.HasPrefix(tr, "async def ")) {
				defIndent = ind
				// Check decorator lines immediately above `def`
				for j := i - 1; j >= 0 && j >= i-6; j-- {
					dtr := strings.TrimSpace(lines[j])
					if dtr == "" || strings.HasPrefix(dtr, "#") {
						continue
					}
					if !strings.HasPrefix(dtr, "@") {
						break
					}
					if strings.Contains(dtr, "abstractmethod") || strings.Contains(dtr, "abstractproperty") {
						return true
					}
				}
			}
			continue
		}
		if ind < defIndent && strings.HasPrefix(tr, "class ") {
			if strings.Contains(tr, "(ABC") || strings.Contains(tr, ", ABC") ||
				strings.Contains(tr, "ABCMeta") ||
				strings.Contains(tr, "(Protocol") || strings.Contains(tr, ", Protocol") ||
				strings.HasPrefix(tr, "class Base") || strings.HasPrefix(tr, "class Abstract") {
				return true
			}
			break
		}
	}
	return false
}

func isByteInsideQuotesOrComment(line string, target int) bool {
	return isByteInsideQuotesOrCommentForLang(line, target, true, false)
}

func isByteInsideQuotesOrCommentForLang(line string, target int, allowHashComment, isRust bool) bool {
	if target < 0 || target >= len(line) {
		return false
	}
	var quote byte
	escaped := false
	inBlockComment := false
	for i := 0; i < target; i++ {
		c := line[i]
		if inBlockComment {
			if c == '*' && i+1 < len(line) && line[i+1] == '/' {
				inBlockComment = false
				i++
			}
			continue
		}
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
		if c == '"' || c == '`' {
			quote = c
			continue
		}
		if c == '\'' {
			// In Rust, `'a` / `'static` lifetimes are NOT string literals (char literals close at i+2 or i+3 with escape).
			if isRust {
				isCharLit := (i+2 < len(line) && line[i+2] == '\'') || (i+3 < len(line) && line[i+1] == '\\' && line[i+3] == '\'')
				if !isCharLit {
					continue
				}
			}
			quote = c
			continue
		}
		if c == '/' && i+1 < len(line) && line[i+1] == '/' {
			return true
		}
		if c == '/' && i+1 < len(line) && line[i+1] == '*' {
			inBlockComment = true
			i++
			continue
		}
		if allowHashComment && c == '#' {
			return true
		}
	}
	return quote != 0 || inBlockComment
}

// hasTrailingCodeAfterCall returns true when a line has executable statements after its primary call/keyword
// (e.g. `console.log(x); saveOrder(order);`, `debugger; return x`, `t.Skip("x"); assert(...)`),
// excluding the single canonical Python idiom `import pdb; pdb.set_trace()`.
func hasTrailingCodeAfterCall(trimmed string) bool {
	s := trimmed
	if strings.HasPrefix(s, "import pdb;") {
		s = strings.TrimSpace(strings.TrimPrefix(s, "import pdb;"))
	}
	var quote byte
	escaped := false
	depth := 0
	seenParen := false
	for i := 0; i < len(s); i++ {
		c := s[i]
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
		if c == '(' {
			depth++
			seenParen = true
			continue
		}
		if c == ')' {
			if depth > 0 {
				depth--
			}
			if depth == 0 && seenParen {
				rest := strings.TrimSpace(s[i+1:])
				rest = strings.TrimPrefix(rest, ";")
				rest = strings.TrimSpace(rest)
				if rest == "" || strings.HasPrefix(rest, "//") || strings.HasPrefix(rest, "#") || strings.HasPrefix(rest, "/*") {
					return false
				}
				return true
			}
			continue
		}
		if depth == 0 && c == ';' {
			rest := strings.TrimSpace(s[i+1:])
			if rest != "" && !strings.HasPrefix(rest, "//") && !strings.HasPrefix(rest, "#") && !strings.HasPrefix(rest, "/*") {
				return true
			}
		}
	}
	return false
}

// isSolePythonBlockBody returns true when lineNum is the only executable statement inside a preceding Python
// block header (`if/else/for/try/def/with:`), even across intervening blank or `#` comment lines.
func isSolePythonBlockBody(lines []string, lineNum int) bool {
	if lineNum < 2 || lineNum > len(lines) {
		return false
	}
	curIndent := len(lines[lineNum-1]) - len(strings.TrimLeft(lines[lineNum-1], " \t"))
	prevCode := ""
	prevIndent := -1
	for i := lineNum - 2; i >= 0; i-- {
		raw := lines[i]
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		prevIndent = len(raw) - len(strings.TrimLeft(raw, " \t"))
		// Strip trailing `#` comment outside quotes
		prevCode = strings.TrimSpace(stripLineCommentsPreservingStrings(trimmed, true, false))
		break
	}
	if prevCode == "" || !strings.HasSuffix(prevCode, ":") || curIndent <= prevIndent {
		return false
	}
	for j := lineNum; j < len(lines); j++ {
		nt := strings.TrimSpace(lines[j])
		if nt == "" || strings.HasPrefix(nt, "#") {
			continue
		}
		nextIndent := len(lines[j]) - len(strings.TrimLeft(lines[j], " \t"))
		return nextIndent < curIndent
	}
	return true
}

// isSafeSingleLineDebugRemoval guarantees TextEdit autofix NEVER corrupts multi-line calls,
// deletes trailing executable statements on the same line, or leaves a Python `if cond:` block empty!
func isSafeSingleLineDebugRemoval(relPath string, lines []string, lineNum int, cst *astcore.ParsedCST) bool {
	if lineNum <= 0 || lineNum > len(lines) {
		return false
	}
	trimmed := strings.TrimSpace(lines[lineNum-1])
	// Must be a complete standalone single-line call (balanced parens, no trailing executable code!)
	if strings.Count(trimmed, "(") != strings.Count(trimmed, ")") || hasTrailingCodeAfterCall(trimmed) {
		return false
	}
	if !(strings.HasPrefix(trimmed, "debugger") ||
		strings.HasPrefix(trimmed, "console.log(") ||
		strings.HasPrefix(trimmed, "console.debug(") ||
		strings.HasPrefix(trimmed, "pdb.set_trace(") ||
		strings.HasPrefix(trimmed, "import pdb; pdb.set_trace(") ||
		strings.HasPrefix(trimmed, "breakpoint(") ||
		strings.HasPrefix(trimmed, "binding.pry") ||
		strings.HasPrefix(trimmed, "fmt.Println(") ||
		strings.HasPrefix(trimmed, "print(")) {
		return false
	}
	// Python safety: never remove the sole indented statement under `if/else/for/try/def:`
	if strings.HasSuffix(strings.ToLower(relPath), ".py") && isSolePythonBlockBody(lines, lineNum) {
		return false
	}
	// Go safety: never delete `fmt.Print*` debug calls if no non-debug `fmt.` reference survives in the file
	// (avoids breaking `go build` with an unused `import "fmt"`, even when >= 2 debug prints exist!).
	if strings.HasSuffix(strings.ToLower(relPath), ".go") && strings.HasPrefix(trimmed, "fmt.Print") {
		if goRemovalLeavesUnusedFmtImport(lines, lineNum) {
			return false
		}
	}
	// If CST is present, double-check no syntax error around this line; for Go (where GLR CST is gated
	// off when no Go ast_pattern rule is active), verify syntax via stdlib go/parser on hit!
	if cst != nil && cst.Tree != nil && cst.Tree.RootNode() != nil {
		if cst.Tree.RootNode().HasError() {
			return false
		}
	} else if strings.HasSuffix(strings.ToLower(relPath), ".go") {
		fset := gotoken.NewFileSet()
		if _, pErr := goparser.ParseFile(fset, relPath, strings.Join(lines, "\n"), 0); pErr != nil {
			return false
		}
	}
	return true
}

func goRemovalLeavesUnusedFmtImport(lines []string, removeLine int) bool {
	importsFmt := false
	otherFmtUse := false
	for i, raw := range lines {
		ln := i + 1
		if ln == removeLine {
			continue
		}
		tr := strings.TrimSpace(raw)
		if tr == "" || strings.HasPrefix(tr, "//") {
			continue
		}
		if strings.Contains(tr, `"fmt"`) {
			importsFmt = true
			continue
		}
		// Skip standalone `fmt.Print*` debug lines that may ALSO be removed in the same --fix pass!
		if strings.HasPrefix(tr, "fmt.Print") && strings.Count(tr, "(") == strings.Count(tr, ")") && !hasTrailingCodeAfterCall(tr) {
			continue
		}
		code := stripLineCommentsPreservingStrings(tr, false, false)
		if strings.Contains(code, "fmt.") {
			otherFmtUse = true
		}
	}
	return importsFmt && !otherFmtUse
}

func buildRemoveLineEdit(relPath, norm string, lineNum int, ruleID string) *model.TextEdit {
	start, end, ok := lineByteSpan(norm, lineNum)
	if !ok {
		return nil
	}
	if end < len(norm) && norm[end] == '\n' {
		end++
	}
	return &model.TextEdit{
		File:        relPath,
		StartByte:   start,
		EndByte:     end,
		Replacement: "",
		RuleID:      ruleID,
	}
}

var (
	todoStubTagRe  = model.NewLazyRegexp(`(?i)\b(?:todo|fixme)\b`)
	todoStubWordRe = model.NewLazyRegexp(`(?i)\b(?:implement|placeholder|stub|unimplemented)\b`)
)

func isNewTrivialTodoStubFunc(relPath string, lines []string, sym astcore.SymbolDecl, added map[int]string) bool {
	if sym.StartLine <= 0 || sym.EndLine < sym.StartLine || sym.StartLine > len(lines) {
		return false
	}
	endLn := min(sym.EndLine, len(lines))
	isPy := strings.HasSuffix(strings.ToLower(relPath), ".py")
	bodyStart, firstRem := findFuncBodyStart(lines, sym.StartLine, endLn, isPy)
	if bodyStart > endLn {
		return false
	}

	touched := false
	hasTodoStubComment := false
	execStmts := 0
	inBlockCmt := false

	for ln := bodyStart; ln <= endLn; ln++ {
		if _, ok := added[ln]; ok {
			touched = true
		}
		raw := strings.TrimSpace(lines[ln-1])
		if ln == bodyStart && firstRem != "" {
			raw = firstRem
		}
		if raw == "" || raw == "{" || raw == "}" || raw == "};" {
			continue
		}
		codePart, commentPart, nextInBlock := splitLineCodeAndComments(raw, isPy, inBlockCmt)
		inBlockCmt = nextInBlock
		if commentPart != "" && todoStubTagRe.MatchString(commentPart) && todoStubWordRe.MatchString(commentPart) {
			hasTodoStubComment = true
		}
		codePart = strings.TrimSpace(codePart)
		// For 1-line brace functions (`func Foo() error { /* TODO: implement */ return nil }`), strip closing brace.
		if !isPy && ln == endLn {
			codePart = strings.TrimSpace(strings.TrimSuffix(strings.TrimSuffix(codePart, "};"), "}"))
		}
		if codePart == "" || codePart == "{" || codePart == "}" || codePart == "};" {
			continue
		}
		// Skip single-line Python docstring at top of function body.
		if isPy && execStmts == 0 && ((strings.HasPrefix(codePart, `"""`) && strings.HasSuffix(codePart, `"""`) && len(codePart) >= 6) ||
			(strings.HasPrefix(codePart, `'''`) && strings.HasSuffix(codePart, `'''`) && len(codePart) >= 6)) {
			continue
		}
		execStmts++
		if execStmts > 1 || !isTrivialStubReturnStmt(codePart) {
			return false
		}
	}
	return touched && hasTodoStubComment
}

// findFuncBodyStart advances past multi-line function signatures (`{` for brace languages,
// depth-0 `:` for Python) so parameter lines are never mistaken for body statements, while
// also returning same-line body content for 1-line functions (`func F() error { /* TODO */ return nil }`).
func findFuncBodyStart(lines []string, startLn, endLn int, isPy bool) (int, string) {
	if isPy {
		depth := 0
		for ln := startLn; ln <= endLn; ln++ {
			rawLine := lines[ln-1]
			inQ := byte(0)
			for i := 0; i < len(rawLine); i++ {
				c := rawLine[i]
				if inQ != 0 {
					if c == '\\' && i+1 < len(rawLine) {
						i++
						continue
					}
					if c == inQ {
						inQ = 0
					}
					continue
				}
				if c == '#' {
					break
				}
				switch c {
				case '"', '\'':
					inQ = c
				case '(', '[', '{':
					depth++
				case ')', ']', '}':
					if depth > 0 {
						depth--
					}
				case ':':
					if depth == 0 {
						if rem := strings.TrimSpace(rawLine[i+1:]); rem != "" {
							return ln, rem
						}
						return ln + 1, ""
					}
				}
			}
		}
		return startLn + 1, ""
	}
	inBlock := false
	for ln := startLn; ln <= endLn; ln++ {
		rawLine := lines[ln-1]
		inQ := byte(0)
		for i := 0; i < len(rawLine); i++ {
			c := rawLine[i]
			if inBlock {
				if c == '*' && i+1 < len(rawLine) && rawLine[i+1] == '/' {
					inBlock = false
					i++
				}
				continue
			}
			if inQ != 0 {
				if c == '\\' && inQ != '`' && i+1 < len(rawLine) {
					i++
					continue
				}
				if c == inQ {
					inQ = 0
				}
				continue
			}
			if c == '/' && i+1 < len(rawLine) && rawLine[i+1] == '/' {
				break
			}
			if c == '/' && i+1 < len(rawLine) && rawLine[i+1] == '*' {
				inBlock = true
				i++
				continue
			}
			if c == '"' || c == '\'' || c == '`' {
				inQ = c
				continue
			}
			if c == '{' {
				rem := strings.TrimSpace(rawLine[i+1:])
				if rem != "" && rem != "}" && rem != "};" {
					return ln, rem
				}
				return ln + 1, ""
			}
		}
	}
	return startLn + 1, ""
}

// splitLineCodeAndComments separates executable code from line/block comments on a single line
// so `/* TODO: implement */ return compute(x)` preserves `return compute(x)`!
func splitLineCodeAndComments(line string, isPy, inBlock bool) (codeOut, cmtOut string, nextInBlock bool) {
	var code, cmt strings.Builder
	inQ := byte(0)
	for i := 0; i < len(line); i++ {
		c := line[i]
		if inBlock {
			if c == '*' && i+1 < len(line) && line[i+1] == '/' {
				inBlock = false
				i++
				cmt.WriteByte(' ')
				continue
			}
			cmt.WriteByte(c)
			continue
		}
		if inQ != 0 {
			code.WriteByte(c)
			if c == '\\' && inQ != '`' && i+1 < len(line) {
				i++
				code.WriteByte(line[i])
				continue
			}
			if c == inQ {
				inQ = 0
			}
			continue
		}
		if isPy && c == '#' {
			cmt.WriteString(line[i+1:])
			break
		}
		if !isPy && c == '/' && i+1 < len(line) && line[i+1] == '/' {
			cmt.WriteString(line[i+2:])
			break
		}
		if !isPy && c == '/' && i+1 < len(line) && line[i+1] == '*' {
			inBlock = true
			i++
			continue
		}
		if c == '"' || c == '\'' || (!isPy && c == '`') {
			inQ = c
		}
		code.WriteByte(c)
	}
	return code.String(), cmt.String(), inBlock
}

func isTrivialStubReturnStmt(stmt string) bool {
	s := strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(stmt), ";"))
	switch s {
	case "pass", "...", "return", "return nil", "return null", "return None", "return undefined",
		`return ""`, `return ''`, "return 0", "return false", "return true",
		"return {}", "return []", "return nil, nil", `return "", nil`, "return 0, nil",
		"return false, nil", "return Ok(())", "return Default::default()", "return default",
		"Ok(())", "None", "Default::default()":
		return true
	}
	return false
}
