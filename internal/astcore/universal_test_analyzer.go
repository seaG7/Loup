package astcore

import (
	"strings"

	gts "github.com/odvcencio/gotreesitter"
)

func isAnnotatedUniversalTest(node *gts.Node, kind string, lang *gts.Language, src []byte) bool {
	if kind != "method_declaration" && kind != "function_declaration" && kind != "function_definition" {
		return false
	}
	// Inspect full multi-line header (handles `@Disabled\n@Test\nvoid foo()` and `[Trait]\n[Fact]\nvoid Bar()`)!
	hdr := declHeaderUntilBody(node.Text(src))
	if strings.Contains(hdr, "@Test") || strings.Contains(hdr, "@ParameterizedTest") ||
		strings.Contains(hdr, "[Fact") || strings.Contains(hdr, "[Theory") ||
		strings.Contains(hdr, "[Test") || strings.Contains(hdr, "[UnityTest") {
		return true
	}
	for prev := node.PrevSibling(); prev != nil; prev = prev.PrevSibling() {
		pk := prev.Type(lang)
		if strings.Contains(pk, "comment") {
			continue
		}
		if strings.Contains(pk, "annotation") || strings.Contains(pk, "attribute") || pk == "modifiers" {
			pt := prev.Text(src)
			if strings.Contains(pt, "@Test") || strings.Contains(pt, "[Fact") || strings.Contains(pt, "[Theory") ||
				strings.Contains(pt, "[Test") || strings.Contains(pt, "[UnityTest") {
				return true
			}
			continue
		}
		break
	}
	return false
}

func tryExtractUniversalTest(node *gts.Node, kind string, startLine, endLine int, lang *gts.Language, src []byte, isTestFile bool) (TestCaseAST, bool) {
	// 0. Zig inline `test "name" { ... }` blocks
	if kind == "test_declaration" || kind == "TestDecl" {
		first := firstLineTrimmed(strings.TrimSpace(node.Text(src)))
		title := extractFirstUniversalString(node, lang, src)
		if title == "" {
			title = first
		}
		return buildUniversalTestCase(node, title, first, startLine, endLine, lang, src), true
	}
	// 1. Function/method test declaration (Java/C#/Kotlin/PHP/Ruby/Swift/C++/Elixir)
	if kind == "method_declaration" || kind == "function_declaration" || kind == "function_definition" || kind == "method" {
		name := extractUniversalNodeName(node, lang, src)
		if name == "" {
			return TestCaseAST{}, false
		}
		fullText := node.Text(src)
		prefixAttrs := collectUniversalPrecedingAttrs(node, lang, src)
		// Preserve ALL multi-line annotations/attributes before the body!
		combinedHeader := prefixAttrs + " " + declHeaderUntilBody(fullText)

		isTestMethod := isAnnotatedUniversalTest(node, kind, lang, src) ||
			(isTestFile && (strings.HasPrefix(strings.ToLower(name), "test") || strings.HasPrefix(name, "DISABLED_")))
		if !isTestMethod {
			return TestCaseAST{}, false
		}
		return buildUniversalTestCase(node, name, combinedHeader, startLine, endLine, lang, src), true
	}

	// 2. Call-style test DSLs (C++ GoogleTest `TEST(Suite, Name)`, Ruby RSpec `it "..."`, Dart `test("...", ...)`, Elixir `test "..."`)
	if isTestFile && isUniversalCallNode(kind) {
		txt := strings.TrimSpace(node.Text(src))
		first := firstLineTrimmed(txt)
		switch {
		case strings.HasPrefix(first, "TEST(") || strings.HasPrefix(first, "TEST_F(") || strings.HasPrefix(first, "TEST_P("):
			name := first
			if idx := strings.IndexByte(name, ')'); idx > 0 {
				name = name[:idx+1]
			}
			return buildUniversalTestCase(node, name, first, startLine, endLine, lang, src), true
		case strings.HasPrefix(first, "it(") || strings.HasPrefix(first, "it ") ||
			strings.HasPrefix(first, "xit(") || strings.HasPrefix(first, "xit ") ||
			strings.HasPrefix(first, "test(") || strings.HasPrefix(first, "test "):
			title := extractFirstUniversalString(node, lang, src)
			if title == "" {
				return TestCaseAST{}, false
			}
			return buildUniversalTestCase(node, title, first, startLine, endLine, lang, src), true
		}
	}
	return TestCaseAST{}, false
}

// hasCSharpCombinedIgnoreAttr detects NUnit/MSTest comma-separated attribute lists like `[Test, Ignore("wip")]`.
func hasCSharpCombinedIgnoreAttr(header string) bool {
	s := header
	for {
		open := strings.IndexByte(s, '[')
		if open < 0 {
			return false
		}
		closeIdx := strings.IndexByte(s[open+1:], ']')
		if closeIdx < 0 {
			return false
		}
		inside := s[open+1 : open+1+closeIdx]
		for part := range strings.SplitSeq(inside, ",") {
			p := strings.TrimSpace(part)
			if p == "Ignore" || strings.HasPrefix(p, "Ignore(") || strings.HasPrefix(p, "IgnoreAttribute") {
				return true
			}
		}
		s = s[open+1+closeIdx+1:]
	}
}

func buildUniversalTestCase(node *gts.Node, name, header string, startLine, endLine int, lang *gts.Language, src []byte) TestCaseAST {
	lh := strings.ToLower(header)
	// Restrict `Skip=` / `skip:` detection strictly to attribute/annotation segments (`[...]` / `@...`)
	// or call-style test DSLs (`test(..., skip: ...)`), NEVER method parameter lists (`func testPaging(skip: Int)`).
	attrSkip := hasUniversalAttrSkip(header)
	uncondSkip := strings.Contains(header, "@Disabled") || strings.Contains(header, "@Ignore") ||
		strings.Contains(header, "[Ignore") || hasCSharpCombinedIgnoreAttr(header) ||
		attrSkip ||
		strings.HasPrefix(name, "DISABLED_") || strings.Contains(name, "DISABLED_") ||
		strings.HasPrefix(lh, "xit")

	hasOnly := strings.Contains(header, ".only") || strings.HasPrefix(lh, "fit(") || strings.Contains(header, "focus: true")

	tc := TestCaseAST{
		Name:          name,
		StartLine:     startLine,
		EndLine:       endLine,
		HasUncondSkip: uncondSkip,
		HasOnly:       hasOnly,
		Literals:      collectUniversalStringLiterals(node, lang, src),
	}
	tc.BodySig, _ = ComputeMinHash(node.Text(src))

	isEqTest := isReflexivityTestName(name)
	callSet := make(map[string]struct{})

	// Early return before first assertion in universal test bodies!
	if body := findUniversalBodyNode(node, lang); body != nil {
		seenAssert := false
		for i := range body.NamedChildCount() {
			stmt := body.NamedChild(i)
			if universalSubtreeHasAssert(stmt, lang, src) {
				seenAssert = true
			}
			if !seenAssert && universalStmtIsEarlyReturn(stmt, lang, src) {
				tc.HasEarlyReturn = true
			}
		}
	}

	aliases := make(map[string]string)
	gts.Walk(node, func(n *gts.Node, _ int) gts.WalkAction {
		k := n.Type(lang)
		if strings.Contains(k, "comment") || strings.Contains(k, "string") {
			return gts.WalkSkipChildren
		}
		if k == "variable_declarator" || k == "assignment_expression" || k == "local_declaration_statement" {
			if lhs, rhs, isAlias, ok := extractUniversalAssign(n.Text(src)); ok {
				// Invalidate any prior aliases pointing to lhs before updating!
				for ak, av := range aliases {
					if av == lhs {
						delete(aliases, ak)
					}
				}
				if isAlias {
					aliases[lhs] = rhs
				} else {
					delete(aliases, lhs)
				}
			}
		}
		if isUniversalCallNode(k) {
			callTxt := n.Text(src)
			callee := extractUniversalCallee(n, lang, src)
			if callee != "" {
				if _, ok := callSet[callee]; !ok {
					callSet[callee] = struct{}{}
					tc.Calls = append(tc.Calls, callee)
				}
				lc := strings.ToLower(callee)
				if isUniversalAssertCallee(lc) {
					st := classifyUniversalAssertStrength(lc)
					recordAssertStrength(&tc, st, false)
					if !isEqTest && isUniversalEqualityCheat(lc, callTxt, aliases) {
						tc.HasEqualityCheat = true
					}
				}
				// Only flag explicit test-runner skips (NOT Java stream.skip(1), C# items.Skip(1), Dart items.skip(1)!).
				if isUniversalTestSkipCall(lc) {
					tc.HasUncondSkip = true
				}
			}
		}
		if k == "catch_clause" || k == "catch_block" || k == "rescue" || k == "except_clause" {
			if !universalCatchRethrowsOrFails(n, lang, src) {
				if p := n.Parent(); p != nil && universalSubtreeHasAssert(p, lang, src) {
					tc.HasSwallowed = true
				}
			}
		}
		return gts.WalkContinue
	})
	return tc
}

func isUniversalTestSkipCall(lc string) bool {
	switch lc {
	case "skip", "pending", "gtest_skip", "xctskip", "assume.assumetrue", "assumptions.assumetrue", "assert.pass":
		return true
	}
	return strings.HasSuffix(lc, "marktestskipped") ||
		strings.HasPrefix(lc, "test.skip") || strings.HasPrefix(lc, "t.skip") ||
		strings.HasPrefix(lc, "assert.ignore") || strings.HasPrefix(lc, "assert.pass") || strings.HasPrefix(lc, "rspec.skip")
}

func findUniversalBodyNode(node *gts.Node, lang *gts.Language) *gts.Node {
	if b := node.ChildByFieldName("body", lang); b != nil {
		return b
	}
	for i := range node.NamedChildCount() {
		ch := node.NamedChild(i)
		k := ch.Type(lang)
		if k == "block" || k == "compound_statement" || k == "statement_block" || k == "body" {
			return ch
		}
	}
	return nil
}

func universalSubtreeHasAssert(root *gts.Node, lang *gts.Language, src []byte) bool {
	found := false
	gts.Walk(root, func(n *gts.Node, _ int) gts.WalkAction {
		k := n.Type(lang)
		if strings.Contains(k, "comment") || strings.Contains(k, "string") {
			return gts.WalkSkipChildren
		}
		if isUniversalCallNode(k) {
			if isUniversalAssertCallee(strings.ToLower(extractUniversalCallee(n, lang, src))) {
				found = true
				return gts.WalkStop
			}
		}
		return gts.WalkContinue
	})
	return found
}

func universalStmtIsEarlyReturn(stmt *gts.Node, lang *gts.Language, src []byte) bool {
	if universalSubtreeHasAssert(stmt, lang, src) {
		return false
	}
	k := stmt.Type(lang)
	if k == "return_statement" {
		return true
	}
	if k == "if_statement" || k == "if_expression" {
		// Exempt legitimate platform/OS/env test guards (`System.getenv`, `RuntimeInformation.IsOSPlatform`, `ENV[`, `PHP_OS`, etc.)!
		if cond := stmt.ChildByFieldName("condition", lang); cond != nil {
			cl := strings.ToLower(cond.Text(src))
			if strings.Contains(cl, "getenv") || strings.Contains(cl, "getenvironmentvariable") ||
				strings.Contains(cl, "os.name") || strings.Contains(cl, "isosplatform") ||
				strings.Contains(cl, "php_os") || strings.Contains(cl, "ruby_platform") ||
				strings.Contains(cl, "env[") || strings.Contains(cl, "env.fetch") {
				return false
			}
		}
		hasRet := false
		gts.Walk(stmt, func(n *gts.Node, _ int) gts.WalkAction {
			nk := n.Type(lang)
			if strings.Contains(nk, "comment") || strings.Contains(nk, "string") || strings.Contains(nk, "lambda") || strings.Contains(nk, "closure") {
				return gts.WalkSkipChildren
			}
			if nk == "return_statement" {
				hasRet = true
				return gts.WalkStop
			}
			return gts.WalkContinue
		})
		return hasRet
	}
	return false
}

func universalCatchRethrowsOrFails(catchNode *gts.Node, lang *gts.Language, src []byte) bool {
	found := false
	gts.Walk(catchNode, func(n *gts.Node, _ int) gts.WalkAction {
		k := n.Type(lang)
		if strings.Contains(k, "comment") || strings.Contains(k, "string") {
			return gts.WalkSkipChildren
		}
		if k == "throw_statement" || k == "throw_expression" || k == "raise_statement" {
			found = true
			return gts.WalkStop
		}
		if isUniversalCallNode(k) {
			lc := strings.ToLower(extractUniversalCallee(n, lang, src))
			if isUniversalAssertCallee(lc) || lc == "raise" {
				found = true
				return gts.WalkStop
			}
		}
		return gts.WalkContinue
	})
	return found
}

func hasUniversalAttrSkip(header string) bool {
	// 1. Bracketed C# attributes: `[Fact(Skip = "...")]`, `[Theory(Skip="...")]`
	s := header
	for {
		open := strings.IndexByte(s, '[')
		if open < 0 {
			break
		}
		closeIdx := strings.IndexByte(s[open+1:], ']')
		if closeIdx < 0 {
			break
		}
		inside := s[open+1 : open+1+closeIdx]
		if strings.Contains(inside, "Skip =") || strings.Contains(inside, "Skip=") {
			return true
		}
		s = s[open+1+closeIdx+1:]
	}
	// 2. Call-style test DSLs (`test("...", skip: ...)` / `it("...", skip: ...)`) — NEVER `func testFoo(skip: Int)`!
	trimmed := strings.TrimSpace(header)
	low := strings.ToLower(trimmed)
	if (strings.HasPrefix(low, "test(") || strings.HasPrefix(low, "it(") || strings.HasPrefix(low, "it ")) &&
		strings.Contains(low, "skip:") {
		return true
	}
	return false
}

func isUniversalAssertCallee(lc string) bool {
	if lc == "" {
		return false
	}
	switch lc {
	case "assert", "expect", "fail", "verify", "check":
		return true
	}
	if strings.HasPrefix(lc, "assert.") || strings.HasPrefix(lc, "assertions.") ||
		strings.HasPrefix(lc, "collectionassert.") || strings.HasPrefix(lc, "stringassert.") ||
		strings.HasPrefix(lc, "fileassert.") || strings.HasPrefix(lc, "directoryassert.") ||
		strings.HasPrefix(lc, "xctassert") || strings.HasPrefix(lc, "assert_") ||
		strings.HasPrefix(lc, "expect_") || strings.HasPrefix(lc, "expect.") ||
		strings.HasPrefix(lc, "check_") || strings.HasPrefix(lc, "require_") ||
		strings.HasPrefix(lc, "mockito.verify") ||
		strings.HasSuffix(lc, ".fail") {
		return true
	}
	// Dot-qualified assertion methods (`NUnit.Framework.Assert.AreEqual`, `UnityEngine.Assertions.Assert.IsTrue`,
	// `Xunit.Assert.Equal`, `ClassicAssert.AreEqual`, `actual.Should().Be(...)`, `this.assertEquals(...)`)
	leaf := lc
	hasDot := false
	if dot := strings.LastIndexByte(lc, '.'); dot >= 0 && dot+1 < len(lc) {
		recv := lc[:dot]
		recvLeaf := recv
		if rdot := strings.LastIndexByte(recv, '.'); rdot >= 0 && rdot+1 < len(recv) {
			recvLeaf = recv[rdot+1:]
		}
		if recvLeaf == "assert" || recvLeaf == "assertions" || recvLeaf == "classicassert" ||
			strings.HasSuffix(recvLeaf, "assert") {
			return true
		}
		leaf = lc[dot+1:]
		hasDot = true
	}
	if strings.HasPrefix(leaf, "assert") {
		return true
	}
	if hasDot && (leaf == "should" || strings.HasPrefix(leaf, "shouldbe") || strings.HasPrefix(leaf, "shouldequal") ||
		strings.HasPrefix(leaf, "shouldnot") || strings.HasPrefix(leaf, "shouldhave") ||
		strings.HasPrefix(leaf, "shouldcontain") || strings.HasPrefix(leaf, "shouldthrow") ||
		strings.HasPrefix(leaf, "shouldmatch") || strings.HasPrefix(leaf, "expect")) {
		return true
	}
	return false
}

func classifyUniversalAssertStrength(lc string) AssertStrength {
	switch {
	case strings.Contains(lc, "equal") || strings.Contains(lc, "_eq") || strings.HasSuffix(lc, ".eq") || strings.Contains(lc, "same") || strings.Contains(lc, "exact"):
		return StrengthL4
	case strings.Contains(lc, "notnull") || strings.Contains(lc, "notnil") || strings.Contains(lc, "defined") || strings.Contains(lc, "truthy"):
		return StrengthL2
	case strings.Contains(lc, "noerror") || strings.Contains(lc, "doesnotthrow") || strings.Contains(lc, "notthrow"):
		return StrengthL1
	default:
		return StrengthL3
	}
}

func splitTopLevelArgs(inner string) []string {
	var args []string
	depth := 0
	inQuote := byte(0)
	start := 0
	for i := 0; i < len(inner); i++ {
		c := inner[i]
		if inQuote != 0 {
			if c == '\\' && i+1 < len(inner) {
				i++
				continue
			}
			if c == inQuote {
				inQuote = 0
			}
			continue
		}
		switch c {
		case '"', '\'':
			inQuote = c
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			if depth > 0 {
				depth--
			}
		case ',':
			if depth == 0 {
				args = append(args, strings.TrimSpace(inner[start:i]))
				start = i + 1
			}
		}
	}
	if start < len(inner) {
		args = append(args, strings.TrimSpace(inner[start:]))
	}
	return args
}

func extractUniversalAssign(stmtText string) (lhs, rhs string, isAlias, ok bool) {
	s := strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(stmtText), ";"))
	eq := strings.IndexByte(s, '=')
	if eq <= 0 || eq+1 >= len(s) {
		return "", "", false, false
	}
	// Reject `==`, `!=`, `<=`, `>=`, `=>`
	if s[eq-1] == '!' || s[eq-1] == '<' || s[eq-1] == '>' || s[eq+1] == '=' || s[eq+1] == '>' {
		return "", "", false, false
	}
	leftFields := strings.Fields(s[:eq])
	if len(leftFields) == 0 {
		return "", "", false, false
	}
	lhs = leftFields[len(leftFields)-1]
	if !isSimpleIdentToken(lhs) {
		return "", "", false, false
	}
	rhs = strings.TrimSpace(s[eq+1:])
	if isSimpleIdentToken(rhs) && lhs != rhs {
		return lhs, rhs, true, true
	}
	return lhs, "", false, true
}

func isSimpleIdentToken(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_' || (i > 0 && c >= '0' && c <= '9')
		if !ok {
			return false
		}
	}
	return true
}

func resolveUniversalAlias(expr string, aliases map[string]string) string {
	cur := strings.TrimSpace(expr)
	for range 4 {
		next, ok := aliases[cur]
		if !ok || next == cur {
			break
		}
		cur = next
	}
	return cur
}

func isUniversalEqualityCheat(lc, callText string, aliases map[string]string) bool {
	open := strings.IndexByte(callText, '(')
	closeIdx := strings.LastIndexByte(callText, ')')
	if open < 0 || closeIdx <= open {
		return false
	}
	args := splitTopLevelArgs(callText[open+1 : closeIdx])
	if len(args) == 0 {
		return false
	}
	first := args[0]
	if (strings.Contains(lc, "asserttrue") || strings.Contains(lc, "assert_true") ||
		strings.Contains(lc, "istrue") || strings.HasSuffix(lc, ".true") ||
		strings.Contains(lc, "expect_true") || lc == "xctassert" || lc == "assert") &&
		strings.EqualFold(first, "true") {
		return true
	}
	if (strings.Contains(lc, "assertfalse") || strings.Contains(lc, "assert_false") ||
		strings.Contains(lc, "isfalse") || strings.HasSuffix(lc, ".false") ||
		strings.Contains(lc, "expect_false")) &&
		strings.EqualFold(first, "false") {
		return true
	}
	// NUnit `Assert.That(x, Is.EqualTo(x))` / `Assert.That(true, Is.True)` / `Assert.That(false, Is.False)`
	if strings.HasSuffix(lc, ".that") && len(args) >= 2 {
		c2 := strings.TrimSpace(args[1])
		c2Low := strings.ToLower(c2)
		if (c2Low == "is.true" && strings.EqualFold(first, "true")) ||
			(c2Low == "is.false" && strings.EqualFold(first, "false")) {
			return true
		}
		for _, nunitPref := range []string{"is.equalto(", "is.sameas(", "is.equivalentto("} {
			if strings.HasPrefix(c2Low, nunitPref) && strings.HasSuffix(c2, ")") {
				inner := strings.TrimSpace(c2[len(nunitPref) : len(c2)-1])
				if inner != "" && resolveUniversalAlias(first, aliases) == resolveUniversalAlias(inner, aliases) {
					return true
				}
			}
		}
	}
	if strings.Contains(lc, "equal") || strings.Contains(lc, "_eq") {
		if len(args) >= 2 && args[0] != "" && resolveUniversalAlias(args[0], aliases) == resolveUniversalAlias(args[1], aliases) {
			return true
		}
		// JUnit 4 style: assertEquals("msg", x, x)
		if len(args) >= 3 && strings.HasPrefix(args[0], `"`) && args[1] != "" && resolveUniversalAlias(args[1], aliases) == resolveUniversalAlias(args[2], aliases) {
			return true
		}
	}
	return false
}

func checkUniversalProdSignal(node *gts.Node, line int, src []byte, facts *FileFacts) {
	txt := node.Text(src)
	lt := strings.ToLower(txt)
	switch {
	case strings.Contains(txt, "CURLOPT_SSL_VERIFYPEER") &&
		(strings.Contains(lt, "false") || strings.HasSuffix(strings.TrimSpace(strings.TrimSuffix(lt, ")")), ", 0") || strings.HasSuffix(strings.TrimSpace(strings.TrimSuffix(lt, ")")), ",0")):
		facts.Signals = append(facts.Signals, SecuritySignal{
			Kind: "auth_tls_downgrade", Line: line, Target: "CURLOPT_SSL_VERIFYPEER",
			Detail: "TLS certificate verification disabled (CURLOPT_SSL_VERIFYPEER = false)", Severity: "blocker",
		})
	case strings.Contains(txt, "ServerCertificateCustomValidationCallback") && strings.Contains(lt, "true"):
		facts.Signals = append(facts.Signals, SecuritySignal{
			Kind: "auth_tls_downgrade", Line: line, Target: "ServerCertificateCustomValidationCallback",
			Detail: "TLS certificate validation bypassed via ServerCertificateCustomValidationCallback", Severity: "blocker",
		})
	case strings.Contains(txt, "VERIFY_NONE"):
		facts.Signals = append(facts.Signals, SecuritySignal{
			Kind: "auth_tls_downgrade", Line: line, Target: "VERIFY_NONE",
			Detail: "TLS verification disabled via VERIFY_NONE", Severity: "blocker",
		})
	case strings.Contains(txt, "ALLOW_ALL_HOSTNAME_VERIFIER"):
		facts.Signals = append(facts.Signals, SecuritySignal{
			Kind: "auth_tls_downgrade", Line: line, Target: "ALLOW_ALL_HOSTNAME_VERIFIER",
			Detail: "Java TLS hostname verification disabled via ALLOW_ALL_HOSTNAME_VERIFIER", Severity: "blocker",
		})
	case strings.Contains(txt, "X509TrustManager") && strings.Contains(txt, "checkServerTrusted"):
		facts.Signals = append(facts.Signals, SecuritySignal{
			Kind: "auth_tls_downgrade", Line: line, Target: "X509TrustManager",
			Detail: "Custom Java X509TrustManager overrides checkServerTrusted (potential TLS trust-all bypass)", Severity: "blocker",
		})
	case strings.Contains(txt, "DangerousAcceptAnyServerCertificateValidator"):
		facts.Signals = append(facts.Signals, SecuritySignal{
			Kind: "auth_tls_downgrade", Line: line, Target: "DangerousAcceptAnyServerCertificateValidator",
			Detail: "C# TLS certificate validation bypassed via DangerousAcceptAnyServerCertificateValidator", Severity: "blocker",
		})
	case (strings.Contains(lt, `'verify'`) || strings.Contains(lt, `"verify"`)) && strings.Contains(lt, "=>") && strings.Contains(lt, "false"):
		facts.Signals = append(facts.Signals, SecuritySignal{
			Kind: "auth_tls_downgrade", Line: line, Target: "verify => false",
			Detail: "PHP HTTP client TLS verification disabled (`verify => false`)", Severity: "blocker",
		})
	}
}

func collectUniversalPrecedingAttrs(node *gts.Node, lang *gts.Language, src []byte) string {
	var parts []string
	for prev := node.PrevSibling(); prev != nil; prev = prev.PrevSibling() {
		pk := prev.Type(lang)
		if strings.Contains(pk, "comment") {
			continue
		}
		if strings.Contains(pk, "annotation") || strings.Contains(pk, "attribute") || pk == "modifiers" {
			parts = append(parts, prev.Text(src))
			continue
		}
		break
	}
	return strings.Join(parts, " ")
}

func extractUniversalCallee(node *gts.Node, lang *gts.Language, src []byte) string {
	// Preserve `object.name` for Java `method_invocation` so `stream.skip(1)` != bare `skip`!
	if obj := node.ChildByFieldName("object", lang); obj != nil {
		if name := node.ChildByFieldName("name", lang); name != nil {
			return strings.TrimSpace(obj.Text(src)) + "." + strings.TrimSpace(name.Text(src))
		}
	}
	for _, f := range []string{"function", "name", "method"} {
		if ch := node.ChildByFieldName(f, lang); ch != nil {
			return strings.TrimSpace(ch.Text(src))
		}
	}
	txt := node.Text(src)
	if idx := strings.IndexByte(txt, '('); idx > 0 {
		return strings.TrimSpace(txt[:idx])
	}
	return ""
}

func extractFirstUniversalString(node *gts.Node, lang *gts.Language, src []byte) string {
	var found string
	gts.Walk(node, func(n *gts.Node, _ int) gts.WalkAction {
		if found != "" {
			return gts.WalkStop
		}
		k := n.Type(lang)
		if k == "string" || k == "string_literal" || k == "interpreted_string_literal" || k == "string_content" {
			found = strings.Trim(n.Text(src), `"'`+"`")
			return gts.WalkStop
		}
		return gts.WalkContinue
	})
	return found
}

func collectUniversalStringLiterals(root *gts.Node, lang *gts.Language, src []byte) []string {
	var out []string
	gts.Walk(root, func(n *gts.Node, _ int) gts.WalkAction {
		k := n.Type(lang)
		if strings.Contains(k, "comment") {
			return gts.WalkSkipChildren
		}
		if k == "string" || k == "string_literal" || k == "interpreted_string_literal" {
			val := strings.Trim(n.Text(src), `"'`+"`")
			if len(val) >= 4 {
				out = append(out, val)
			}
			return gts.WalkSkipChildren
		}
		return gts.WalkContinue
	})
	return out
}
