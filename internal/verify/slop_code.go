package verify

import (
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"unicode"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/model"
	"github.com/seaG7/Loup/internal/rules"
)

var (
	chatbotResidueAC = rules.NewAhoCorasick([]string{
		"certainly! here is",
		"certainly, here is",
		"here's the updated",
		"here is the updated",
		"as an ai language model",
		"as a large language model",
		"i have updated the code",
		"let me know if you'd like me to",
		"let me know if you need any further",
		"конечно! вот обновлённ",
		"конечно! вот обновленн",
		"как языковая модель",
		"как ии-модель",
	})
	prodStubRe = regexp.MustCompile(`(?i)\b(?:todo!\s*\(|unimplemented!\s*\(|raise\s+NotImplementedError\b|throw\s+new\s+Error\s*\(\s*["']not\s+implemented|panic\s*\(\s*["']not\s+implemented)`)
	debugHardRe = regexp.MustCompile(`\b(?:debugger\s*;|pdb\.set_trace\s*\(|breakpoint\s*\(|binding\.pry)\b`)
	debugSoftRe = regexp.MustCompile(`\b(?:console\.log\s*\(|console\.debug\s*\(|fmt\.Println\s*\(\s*"DEBUG|print\s*\(\s*["']debug)`)
	identTokRe  = regexp.MustCompile(`[A-Za-z_][A-Za-z0-9_]{2,}`)
	// Free-function passthrough signatures (Go / JS / TS / Python)
	goFreeFuncRe = regexp.MustCompile(`^func\s+([a-z][A-Za-z0-9_]*)\s*\(([^)]*)\)[^{]*\{\s*$`)
	jsFreeFuncRe = regexp.MustCompile(`^(?:function\s+([a-z][A-Za-z0-9_]*)\s*\(([^)]*)\)|const\s+([a-z][A-Za-z0-9_]*)\s*=\s*\(([^)]*)\)\s*=>)\s*\{\s*$`)
	pyFreeFuncRe = regexp.MustCompile(`^def\s+(_?[a-z][A-Za-z0-9_]*)\s*\(([^)]*)\)\s*(?:->[^:]+)?:\s*$`)
	directCallRe = regexp.MustCompile(`^(?:return\s+)?([A-Za-z_][A-Za-z0-9_.]*)\s*\(([^()]*)\)\s*;?\s*$`)
)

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
		if hit, ok := chatbotResidueAC.ContainsAny(line); ok {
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

// CheckCodeSlop runs Spec 12 Layer 2 universal mechanical code-slop checks on diff-added lines.
func CheckCodeSlop(
	pairs []FilePair,
	baseRawByPath, headRawByPath map[string][]byte,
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
		for _, ln := range addedNums {
			text := strings.TrimSpace(added[ln])
			if text == "" || strings.HasPrefix(text, "//") || strings.HasPrefix(text, "#") {
				continue
			}
			if prodStubRe.MatchString(text) {
				out = append(out, model.Finding{
					RuleID:   "PROD_STUB_PLACEHOLDER",
					Category: "prod-integrity",
					Severity: model.SevBlocker,
					File:     p.Path,
					Line:     ln,
					Message:  "Unimplemented stub/placeholder (`todo!`/`NotImplementedError`/\"not implemented\") added to production code",
					FixHint:  "Implement the behavior or return a typed domain error instead of shipping a placeholder stub.",
				})
				break
			}
		}

		// 2b. PROD_DEBUG_LEFTOVER (exempts cmd/, cli/, scripts/, bin/, tools/, examples/, logger.*, main.*, server.*)
		if !isDebugExemptPath(p.Path) {
			for _, ln := range addedNums {
				text := added[ln]
				trimmed := strings.TrimSpace(text)
				if trimmed == "" || strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "#") {
					continue
				}
				isHard := debugHardRe.MatchString(trimmed)
				isSoft := !isHard && debugSoftRe.MatchString(trimmed)
				if !isHard && !isSoft {
					continue
				}
				sev := model.SevAdvisory
				advOnly := isSoft && !strictPreset
				if strictPreset {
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

		// 2c. NARRATING_COMMENT_SLOP (cluster-gated: >=2 per file, or >=1 under strictPreset)
		narrMin := 2
		if strictPreset {
			narrMin = 1
		}
		if narrLine, narrCount := detectNarratingComments(lines, addedNums); narrCount >= narrMin {
			out = append(out, model.Finding{
				RuleID:       "NARRATING_COMMENT_SLOP",
				Category:     "slop-guard",
				Severity:     model.SevAdvisory,
				AdvisoryOnly: true,
				File:         p.Path,
				Line:         narrLine,
				Message:      fmt.Sprintf("%d added comment(s) merely restate the next line of code without explaining WHY", narrCount),
				FixHint:      "Delete narrating comments and keep only non-obvious invariants, edge cases, or rationale.",
			})
		}

		// 2d. TRIVIAL_PASSTHROUGH_WRAPPER (unexported free functions only; intra-file reference count!)
		if wLine, wName := detectTrivialPassthroughWrapper(p.Path, lines, added); wLine > 0 {
			out = append(out, model.Finding{
				RuleID:       "TRIVIAL_PASSTHROUGH_WRAPPER",
				Category:     "slop-guard",
				Severity:     model.SevAdvisory,
				AdvisoryOnly: true,
				File:         p.Path,
				Line:         wLine,
				Message:      fmt.Sprintf("Unexported free function `%s` is a single-caller pass-through wrapper adding no logic", wName),
				FixHint:      "Call the target function directly unless this wrapper adds error context, domain naming, or reuse.",
			})
		}
	}

	// 3. DIFF_CHURN_BLOAT (computed directly from base/head raw bytes of modified non-test code files — NEVER risk.MechanicalLOC!)
	churnThresh := 0.70
	if strictPreset {
		churnThresh = 0.60
	}
	if f, ok := detectDiffChurnBloat(pairs, baseRawByPath, headRawByPath, churnThresh); ok {
		out = append(out, f)
	}

	return out
}

func isSlopTestOrFixture(rel string) bool {
	if astcore.IsTestFile(rel) || astcore.IsTestHelperFile(rel) {
		return true
	}
	p := "/" + strings.ToLower(strings.ReplaceAll(filepath.ToSlash(rel), `\`, "/"))
	for _, seg := range []string{"/testdata/", "/fixtures/", "/__fixtures__/", "/mocks/", "/__mocks__/", "/stories/", "/seed/"} {
		if strings.Contains(p, seg) {
			return true
		}
	}
	return strings.Contains(p, ".stories.")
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

// isSafeSingleLineDebugRemoval guarantees TextEdit autofix NEVER corrupts multi-line calls
// or leaves a Python `if cond:` block with an empty body!
func isSafeSingleLineDebugRemoval(relPath string, lines []string, lineNum int, cst *astcore.ParsedCST) bool {
	if lineNum <= 0 || lineNum > len(lines) {
		return false
	}
	trimmed := strings.TrimSpace(lines[lineNum-1])
	// Must be a complete standalone single-line call (balanced parens on that line)
	if strings.Count(trimmed, "(") != strings.Count(trimmed, ")") {
		return false
	}
	if !(strings.HasPrefix(trimmed, "debugger") ||
		strings.HasPrefix(trimmed, "console.log(") ||
		strings.HasPrefix(trimmed, "console.debug(") ||
		strings.HasPrefix(trimmed, "pdb.set_trace(") ||
		strings.HasPrefix(trimmed, "breakpoint(") ||
		strings.HasPrefix(trimmed, "binding.pry") ||
		strings.HasPrefix(trimmed, "fmt.Println(") ||
		strings.HasPrefix(trimmed, "print(")) {
		return false
	}
	// Python safety: never remove the sole indented statement under `if/else/for/try/def:`
	if strings.HasSuffix(strings.ToLower(relPath), ".py") {
		if lineNum >= 2 && strings.HasSuffix(strings.TrimSpace(lines[lineNum-2]), ":") {
			return false
		}
	}
	// If CST is present, double-check no syntax error around this line
	if cst != nil && cst.Tree != nil && cst.Tree.RootNode() != nil {
		if cst.Tree.RootNode().HasError() {
			return false
		}
	}
	return true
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

func detectNarratingComments(lines []string, addedNums []int) (int, int) {
	firstLine := 0
	count := 0
	for _, ln := range addedNums {
		if ln <= 0 || ln >= len(lines) {
			continue
		}
		cur := strings.TrimSpace(lines[ln-1])
		var commentBody string
		switch {
		case strings.HasPrefix(cur, "//") && !strings.HasPrefix(cur, "///"):
			commentBody = strings.TrimSpace(strings.TrimPrefix(cur, "//"))
		case strings.HasPrefix(cur, "#") && !strings.HasPrefix(cur, "#!"):
			commentBody = strings.TrimSpace(strings.TrimPrefix(cur, "#"))
		default:
			continue
		}
		if commentBody == "" || hasRationaleMarker(commentBody) {
			continue
		}
		next := strings.TrimSpace(lines[ln])
		if next == "" || strings.HasPrefix(next, "//") || strings.HasPrefix(next, "#") || strings.HasPrefix(next, "/*") {
			continue
		}
		// Exempt exported Go/TS/Python doc comments immediately above declarations
		if isExportedDocHeader(commentBody, next) {
			continue
		}
		cToks := extractCodeWords(commentBody)
		if len(cToks) < 2 {
			continue
		}
		nSet := make(map[string]bool)
		for _, w := range extractCodeWords(next) {
			nSet[w] = true
		}
		if len(nSet) == 0 {
			continue
		}
		overlap := 0
		for _, w := range cToks {
			if nSet[w] {
				overlap++
			}
		}
		if float64(overlap)/float64(len(cToks)) >= 0.65 {
			if firstLine == 0 {
				firstLine = ln
			}
			count++
		}
	}
	return firstLine, count
}

func hasRationaleMarker(s string) bool {
	low := strings.ToLower(s)
	for _, kw := range []string{"why", "because", "invariant", "safety", "workaround", "hack", "note:", "todo", "fixme", "see ", "http://", "https://", "loup:", "nolint", "eslint-disable", "type: ignore", "#"} {
		if strings.Contains(low, kw) {
			return true
		}
	}
	return false
}

func isExportedDocHeader(commentBody, nextLine string) bool {
	// Go doc comment: starts with capitalized exported identifier matching `func Foo` / `type Foo`
	words := strings.Fields(commentBody)
	if len(words) >= 2 && len(words[0]) > 1 && unicode.IsUpper(rune(words[0][0])) {
		if strings.Contains(nextLine, "func "+words[0]) || strings.Contains(nextLine, "type "+words[0]) || strings.Contains(nextLine, "const "+words[0]) || strings.Contains(nextLine, "var "+words[0]) {
			return true
		}
	}
	return strings.HasPrefix(nextLine, "export ")
}

func extractCodeWords(s string) []string {
	stop := map[string]bool{
		"the": true, "and": true, "for": true, "with": true, "from": true, "into": true,
		"this": true, "that": true, "then": true, "new": true, "get": true, "set": true,
		"var": true, "let": true, "const": true, "return": true, "func": true, "def": true,
	}
	var out []string
	var cur []rune
	flush := func() {
		if len(cur) >= 3 {
			w := strings.ToLower(string(cur))
			if !stop[w] {
				out = append(out, w)
			}
		}
		cur = cur[:0]
	}
	for _, r := range s {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			if len(cur) > 0 && unicode.IsUpper(r) && unicode.IsLower(cur[len(cur)-1]) {
				flush()
			}
			cur = append(cur, r)
		} else {
			flush()
		}
	}
	flush()
	return out
}

func detectTrivialPassthroughWrapper(relPath string, lines []string, added map[int]string) (int, string) {
	fullSrc := strings.Join(lines, "\n")
	ext := strings.ToLower(filepath.Ext(relPath))
	for i := 0; i < len(lines)-1; i++ {
		ln := i + 1
		if _, isAdded := added[ln]; !isAdded {
			continue
		}
		sig := strings.TrimSpace(lines[i])
		var fnName, paramsRaw string
		switch ext {
		case ".go":
			// Free functions ONLY (exempts Go methods `(r *Recv)` due to implicit interfaces!)
			if m := goFreeFuncRe.FindStringSubmatch(sig); len(m) == 3 {
				fnName, paramsRaw = m[1], m[2]
			}
		case ".js", ".ts", ".jsx", ".tsx":
			if strings.HasPrefix(sig, "export ") {
				continue
			}
			if m := jsFreeFuncRe.FindStringSubmatch(sig); len(m) == 5 {
				if m[1] != "" {
					fnName, paramsRaw = m[1], m[2]
				} else {
					fnName, paramsRaw = m[3], m[4]
				}
			}
		case ".py":
			if m := pyFreeFuncRe.FindStringSubmatch(sig); len(m) == 3 && strings.HasPrefix(m[1], "_") {
				fnName, paramsRaw = m[1], m[2]
			}
		}
		if fnName == "" || fnName == "main" || fnName == "init" {
			continue
		}
		// Inspect <=3 non-empty body lines until closing brace (or dedent for Python)
		var bodyLines []string
		for j := i + 1; j < min(len(lines), i+5); j++ {
			bt := strings.TrimSpace(lines[j])
			if bt == "" {
				continue
			}
			if bt == "}" || bt == "};" {
				break
			}
			if ext == ".py" && !strings.HasPrefix(lines[j], " ") && !strings.HasPrefix(lines[j], "\t") {
				break
			}
			bodyLines = append(bodyLines, bt)
		}
		if len(bodyLines) != 1 {
			continue
		}
		cm := directCallRe.FindStringSubmatch(bodyLines[0])
		if len(cm) != 3 || cm[1] == fnName {
			continue
		}
		paramNames := extractParamNames(paramsRaw, ext)
		callArgs := splitSimpleArgs(cm[2])
		if len(paramNames) == 0 || !slices.Equal(paramNames, callArgs) {
			continue
		}
		// Count intra-file identifier references (def + calls): <= 2 total means <= 1 caller!
		re := regexp.MustCompile(`\b` + regexp.QuoteMeta(fnName) + `\b`)
		if len(re.FindAllStringIndex(fullSrc, 4)) <= 2 {
			return ln, fnName
		}
	}
	return 0, ""
}

func extractParamNames(paramsRaw, ext string) []string {
	if strings.TrimSpace(paramsRaw) == "" {
		return nil
	}
	var out []string
	for part := range strings.SplitSeq(paramsRaw, ",") {
		p := strings.TrimSpace(part)
		if p == "" {
			continue
		}
		if strings.Contains(p, "=") {
			return nil // default arg => adds behavior
		}
		if ext == ".go" {
			fields := strings.Fields(p)
			if len(fields) == 0 {
				return nil
			}
			out = append(out, fields[0])
		} else {
			name, _, _ := strings.Cut(p, ":")
			name = strings.TrimSpace(name)
			if !identTokRe.MatchString(name) && len(name) == 0 {
				return nil
			}
			out = append(out, name)
		}
	}
	return out
}

func splitSimpleArgs(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	var out []string
	for part := range strings.SplitSeq(raw, ",") {
		out = append(out, strings.TrimSpace(part))
	}
	return out
}

// detectDiffChurnBloat compares normalized whitespace-stripped lines of modified prod code files
// to detect diffs dominated (>70%) by unsolicited formatting/reordering mixed into a feature edit.
func detectDiffChurnBloat(pairs []FilePair, baseRawByPath, headRawByPath map[string][]byte, threshold float64) (model.Finding, bool) {
	totalChanged := 0
	formattingOnly := 0
	worstFile := ""
	worstChurn := 0

	for _, p := range pairs {
		if p.Base == nil || p.Head == nil || isSlopTestOrFixture(p.Path) {
			continue
		}
		baseRaw := baseRawByPath[p.Path]
		headRaw := headRawByPath[p.Path]
		if len(baseRaw) == 0 || len(headRaw) == 0 {
			continue
		}
		bLines := strings.Split(strings.ReplaceAll(string(baseRaw), "\r\n", "\n"), "\n")
		hLines := strings.Split(strings.ReplaceAll(string(headRaw), "\r\n", "\n"), "\n")
		baseExact := make(map[string]int, len(bLines))
		baseCollapsed := make(map[string]int, len(bLines))
		for _, bl := range bLines {
			baseExact[bl]++
			if c := collapseSpace(bl); c != "" {
				baseCollapsed[c]++
			}
		}
		fileChanged := 0
		fileFmt := 0
		for _, hl := range hLines {
			if baseExact[hl] > 0 {
				baseExact[hl]--
				continue
			}
			fileChanged++
			c := collapseSpace(hl)
			if c == "" || baseCollapsed[c] > 0 {
				if c != "" {
					baseCollapsed[c]--
				}
				fileFmt++
			}
		}
		totalChanged += fileChanged
		formattingOnly += fileFmt
		if fileFmt > worstChurn {
			worstChurn = fileFmt
			worstFile = p.Path
		}
	}
	semanticChanged := totalChanged - formattingOnly
	if totalChanged <= 60 || semanticChanged <= 0 {
		return model.Finding{}, false // exempt small diffs and dedicated format-only commits!
	}
	ratio := float64(formattingOnly) / float64(totalChanged)
	if ratio <= threshold {
		return model.Finding{}, false
	}
	return model.Finding{
		RuleID:       "DIFF_CHURN_BLOAT",
		Category:     "slop-guard",
		Severity:     model.SevAdvisory,
		AdvisoryOnly: true,
		File:         worstFile,
		Line:         1,
		Message:      fmt.Sprintf("%.0f%% of changed production lines (%d/%d LOC) are formatting/whitespace churn mixed with behavioral edits", ratio*100, formattingOnly, totalChanged),
		FixHint:      "Keep formatting-only rewrites in a separate commit so behavioral changes stay easy to review.",
	}, true
}

func collapseSpace(s string) string {
	return strings.Join(strings.Fields(s), " ")
}
