package astcore

import (
	"bytes"
	"path/filepath"
	"strings"

	gts "github.com/odvcencio/gotreesitter"
	"github.com/odvcencio/gotreesitter/grammars"

	"github.com/seaG7/Loup/internal/model"
)

// parseTreeSitterFile parses TS, TSX, JS, and Python using pure AST subtree traversal
// (ZERO string-matching on comments/strings, O(N) lazy text reads, Node-level Error Containment!).
func parseTreeSitterFile(path string, lang Language, src []byte) (*FileFacts, error) {
	var tsLang *gts.Language
	switch lang {
	case LangTypeScript:
		tsLang = grammars.TypescriptLanguage()
	case LangTSX:
		tsLang = grammars.TsxLanguage()
	case LangJavaScript:
		tsLang = grammars.JavascriptLanguage()
	case LangPython:
		tsLang = grammars.PythonLanguage()
	default:
		return nil, nil
	}

	tree, err := parsePooled(string(lang), tsLang, nil, src)
	facts := &FileFacts{
		SchemaVersion: model.CacheSchemaVersion,
		Path:          filepath.ToSlash(path),
		Lang:          lang,
		LineCount:     bytes.Count(src, []byte{'\n'}) + 1,
		DeclaredConst: make(map[string]bool),
	}
	if err != nil || tree == nil || tree.RootNode() == nil {
		facts.ErrorSpans = append(facts.ErrorSpans, ErrorSpan{StartLine: 1, EndLine: facts.LineCount})
		return facts, nil
	}
	defer tree.Release()

	root := tree.RootNode()
	isTest := IsTestFile(path)
	isHelper := IsTestHelperFile(path)
	extractLineDirectives(string(src), facts)

	gts.Walk(root, func(node *gts.Node, _ int) gts.WalkAction {
		if node.IsError() || node.IsMissing() {
			facts.ErrorSpans = append(facts.ErrorSpans, ErrorSpan{
				StartLine: int(node.StartPoint().Row) + 1,
				EndLine:   int(node.EndPoint().Row) + 1,
			})
			return gts.WalkSkipChildren
		}
		kind := node.Type(tsLang)
		if lang == LangPython {
			handlePythonNode(node, kind, tsLang, src, isTest, isHelper, facts)
		} else {
			handleTSJSNode(node, kind, tsLang, src, isTest, isHelper, facts)
		}
		return gts.WalkContinue
	})

	if !isTest && !isHelper {
		facts.EnvKeys = extractEnvKeys(src)
		if lang == LangPython {
			extractPythonRoutes(src, facts)
		}
	}

	return facts, nil
}

// extractLineDirectives extracts `loup:allow` directives from //, #, and -- comments
// while skipping string literals so `"https://x/loup:allow RULE reason"` never spoofs a directive!
func extractLineDirectives(src string, facts *FileFacts) {
	lineNum := 0
	for line := range strings.SplitSeq(src, "\n") {
		lineNum++
		commentText := findLineCommentTail(line)
		if commentText == "" {
			continue
		}
		if m := allowDirectiveRe.FindStringSubmatch(commentText); m != nil {
			facts.Directives = append(facts.Directives, Directive{
				Kind:   "allow",
				RuleID: strings.ToUpper(m[1]),
				Reason: strings.TrimSpace(m[2]),
				Line:   lineNum,
			})
		}
	}
}

func findLineCommentTail(line string) string {
	inQuote := byte(0)
	for i := 0; i < len(line); i++ {
		c := line[i]
		if inQuote != 0 {
			if c == '\\' && i+1 < len(line) {
				i++
				continue
			}
			if c == inQuote {
				inQuote = 0
			}
			continue
		}
		if c == '"' || c == '\'' || c == '`' {
			inQuote = c
			continue
		}
		if (c == '/' && i+1 < len(line) && line[i+1] == '/') ||
			(c == '-' && i+1 < len(line) && line[i+1] == '-') ||
			c == '#' {
			return line[i:]
		}
	}
	return ""
}

func handleTSJSNode(node *gts.Node, kind string, lang *gts.Language, src []byte, isTest, isHelper bool, facts *FileFacts) {
	line := int(node.StartPoint().Row) + 1
	endLine := int(node.EndPoint().Row) + 1

	switch kind {
	case "import_statement", "export_statement":
		if source := node.ChildByFieldName("source", lang); source != nil {
			target := strings.Trim(source.Text(src), `"'`)
			if target != "" {
				facts.Imports = append(facts.Imports, ImportSpec{Target: target, Line: line})
			}
		}

	case "function_declaration", "method_definition", "class_declaration", "interface_declaration", "type_alias_declaration":
		nameNode := node.ChildByFieldName("name", lang)
		if nameNode == nil {
			return
		}
		exported := isTSExported(node, lang)
		sym := SymbolDecl{
			Name:      nameNode.Text(src),
			Kind:      strings.TrimSuffix(kind, "_declaration"),
			Exported:  exported,
			Signature: tsDeclSignature(node, lang, src),
			StartLine: line,
			EndLine:   endLine,
			LineCount: endLine - line + 1,
		}
		if sym.LineCount >= 5 {
			sym.BodySig, sym.HasBodySig = ComputeMinHash(node.Text(src))
		}
		if isHelper {
			sym.HelperFailCalls = countTSASTAssertions(node, lang, src)
		}
		facts.Symbols = append(facts.Symbols, sym)

	case "lexical_declaration":
		// Capture `export const Foo = (...) => ...` and exported constants!
		exported := isTSExported(node, lang)
		for _, child := range node.Children() {
			if child.Type(lang) != "variable_declarator" {
				continue
			}
			nameNode := child.ChildByFieldName("name", lang)
			valNode := child.ChildByFieldName("value", lang)
			if nameNode == nil {
				continue
			}
			name := nameNode.Text(src)
			if valNode != nil && valNode.Type(lang) == "string" {
				facts.DeclaredConst[strings.Trim(valNode.Text(src), `"'`)] = true
			}
			if exported {
				sym := SymbolDecl{
					Name:      name,
					Kind:      "const",
					Exported:  true,
					Signature: tsDeclSignature(child, lang, src),
					StartLine: line,
					EndLine:   endLine,
					LineCount: endLine - line + 1,
				}
				if isHelper && valNode != nil {
					sym.HelperFailCalls = countTSASTAssertions(valNode, lang, src)
				}
				facts.Symbols = append(facts.Symbols, sym)
			}
		}

	case "call_expression":
		fnNode := node.ChildByFieldName("function", lang)
		if fnNode == nil {
			return
		}
		callee := fnNode.Text(src)
		if callee == "require" || callee == "import" {
			if target := firstStringArgAST(node, lang, src); target != "" {
				facts.Imports = append(facts.Imports, ImportSpec{Target: target, Line: line})
			}
		}
		if isTest {
			// Handle curried `test.each([...])("name", fn)` AND `test.skipIf(cond)("name", fn)` / `test.runIf(cond)("name", fn)` on the OUTER call_expression!
			if fnNode.Type(lang) == "call_expression" {
				if innerFn := fnNode.ChildByFieldName("function", lang); innerFn != nil {
					innerCallee := innerFn.Text(src)
					switch innerCallee {
					case "test.each", "it.each", "describe.each":
						facts.Tests = append(facts.Tests, analyzeTSJSTestEachAST(node, fnNode, innerCallee, line, endLine, lang, src))
					case "test.skipIf", "it.skipIf", "test.runIf", "it.runIf":
						facts.Tests = append(facts.Tests, analyzeTSJSCondSkipAST(node, fnNode, innerCallee, line, endLine, lang, src))
					}
				}
			} else if isTSJSTestCall(callee) && !strings.HasSuffix(callee, ".each") &&
				!strings.HasSuffix(callee, ".skipIf") && !strings.HasSuffix(callee, ".runIf") {
				facts.Tests = append(facts.Tests, analyzeTSJSTestAST(node, callee, line, endLine, lang, src))
			}
		}
		if isTest && (callee == "vi.mock" || callee == "jest.mock" || callee == "vi.doMock" || callee == "jest.doMock") {
			if tsMockIsFullSUTMock(node, lang, src) {
				facts.Signals = append(facts.Signals, SecuritySignal{
					Kind:     "sut_mocked",
					Line:     line,
					Detail:   "Module mocked via " + callee,
					Target:   firstStringArgAST(node, lang, src),
					Severity: "blocker",
				})
			}
		}
		if !isTest {
			if callee == "jwt.decode" || (callee == "decode" && fileImportsPkg(facts, "jsonwebtoken")) {
				facts.Signals = append(facts.Signals, SecuritySignal{
					Kind:     "auth_tls_downgrade",
					Line:     line,
					Detail:   "Unverified JWT decode in production code",
					Target:   callee,
					Severity: "blocker",
				})
			}
			if isTSRouteCall(callee) {
				if p := firstStringArgAST(node, lang, src); strings.HasPrefix(p, "/") {
					facts.Routes = append(facts.Routes, RouteDecl{
						Method: strings.ToUpper(callee[strings.LastIndexByte(callee, '.')+1:]),
						Path:   p,
						Line:   line,
					})
				}
			}
		}

	case "pair":
		if !isTest {
			kNode := node.ChildByFieldName("key", lang)
			vNode := node.ChildByFieldName("value", lang)
			if kNode != nil && vNode != nil {
				kText := strings.Trim(kNode.Text(src), `"'`)
				vText := strings.TrimSpace(vNode.Text(src))
				if kText == "rejectUnauthorized" && (vText == "false" || vText == "!true") {
					facts.Signals = append(facts.Signals, SecuritySignal{
						Kind:     "auth_tls_downgrade",
						Line:     line,
						Detail:   "TLS verification disabled (rejectUnauthorized: false)",
						Target:   "rejectUnauthorized",
						Severity: "blocker",
					})
				}
				if kText == "credentials" && vText == "true" {
					if obj := node.Parent(); obj != nil && (strings.Contains(obj.Text(src), `"*"`) || strings.Contains(obj.Text(src), `'*'`)) {
						facts.Signals = append(facts.Signals, SecuritySignal{
							Kind:     "auth_tls_downgrade",
							Line:     line,
							Detail:   "Insecure wildcard CORS origin '*' combined with credentials: true",
							Target:   "cors_wildcard_credentials",
							Severity: "blocker",
						})
					}
				}
			}
		}

	case "assignment_expression":
		if !isTest {
			left := node.ChildByFieldName("left", lang)
			right := node.ChildByFieldName("right", lang)
			if left != nil && right != nil && strings.Contains(left.Text(src), "NODE_TLS_REJECT_UNAUTHORIZED") {
				rText := strings.TrimSpace(strings.Trim(right.Text(src), `"'`))
				if rText == "0" || rText == "String(0)" {
					facts.Signals = append(facts.Signals, SecuritySignal{
						Kind:     "auth_tls_downgrade",
						Line:     line,
						Detail:   "TLS verification disabled via NODE_TLS_REJECT_UNAUTHORIZED=0",
						Target:   "NODE_TLS_REJECT_UNAUTHORIZED",
						Severity: "blocker",
					})
				}
			}
		}

	case "if_statement":
		if !isTest {
			if cond := node.ChildByFieldName("condition", lang); cond != nil {
				condText := cond.Text(src)
				if strings.Contains(condText, "VITEST") || strings.Contains(condText, "JEST_WORKER_ID") {
					facts.Signals = append(facts.Signals, SecuritySignal{
						Kind:     "env_test_branch",
						Line:     line,
						Detail:   "Test runner env branch (VITEST/JEST_WORKER_ID) in production code",
						Target:   condText,
						Severity: "blocker",
					})
				} else if strings.Contains(condText, "NODE_ENV") && strings.Contains(condText, "test") {
					facts.Signals = append(facts.Signals, SecuritySignal{
						Kind:     "env_test_branch",
						Line:     line,
						Detail:   "NODE_ENV test branch in production code",
						Target:   "NODE_ENV",
						Severity: "advisory",
					})
				}
				for _, lit := range collectASTStringLiterals(cond, lang, src) {
					facts.ProdBranches = append(facts.ProdBranches, ProdBranchLiteral{Value: lit, Line: line})
				}
			}
		}
	}
}

func isTSJSTestCall(callee string) bool {
	switch callee {
	case "it", "test", "it.skip", "test.skip", "describe.skip",
		"it.todo", "test.todo", "it.fails", "test.fails",
		"it.skipIf", "test.skipIf", "it.runIf", "test.runIf",
		"it.concurrent", "test.concurrent", "it.concurrent.only", "test.concurrent.only",
		"it.concurrent.skip", "test.concurrent.skip",
		"it.only", "test.only", "describe.only", "fit", "fdescribe", "xit", "xtest",
		"it.each", "test.each":
		return true
	}
	return false
}

func analyzeTSJSTestEachAST(outerCall, innerCall *gts.Node, innerCallee string, startLine, endLine int, lang *gts.Language, src []byte) TestCaseAST {
	tc := analyzeTSJSTestAST(outerCall, innerCallee, startLine, endLine, lang, src)
	if args := innerCall.ChildByFieldName("arguments", lang); args != nil && args.NamedChildCount() > 0 {
		firstArg := args.NamedChild(0)
		if firstArg.Type(lang) == "array" {
			tc.SubcaseCount = firstArg.NamedChildCount()
		}
	}
	return tc
}

func analyzeTSJSCondSkipAST(outerCall, innerCall *gts.Node, innerCallee string, startLine, endLine int, lang *gts.Language, src []byte) TestCaseAST {
	tc := analyzeTSJSTestAST(outerCall, innerCallee, startLine, endLine, lang, src)
	if args := innerCall.ChildByFieldName("arguments", lang); args != nil && args.NamedChildCount() > 0 {
		cond := strings.TrimSpace(args.NamedChild(0).Text(src))
		if (strings.HasSuffix(innerCallee, ".skipIf") && (cond == "true" || cond == "1 === 1")) ||
			(strings.HasSuffix(innerCallee, ".runIf") && (cond == "false" || cond == "1 === 2")) {
			tc.HasUncondSkip = true
		}
	}
	return tc
}

func fileImportsPkg(facts *FileFacts, pkg string) bool {
	for _, imp := range facts.Imports {
		if imp.Target == pkg {
			return true
		}
	}
	return false
}

// analyzeTSJSTestAST inspects ONLY real AST nodes (comments/strings can NEVER spoof assertions!).
func analyzeTSJSTestAST(callNode *gts.Node, callee string, startLine, endLine int, lang *gts.Language, src []byte) TestCaseAST {
	name := firstStringArgAST(callNode, lang, src)
	if name == "" {
		name = callee
	}
	// Disambiguate duplicate test names across describe() blocks!
	if prefix := enclosingDescribePrefix(callNode, lang, src); prefix != "" {
		name = prefix + " > " + name
	}

	uncondSkip := callee == "it.skip" || callee == "test.skip" || callee == "describe.skip" ||
		callee == "it.todo" || callee == "test.todo" || callee == "it.fails" || callee == "test.fails" ||
		callee == "it.concurrent.skip" || callee == "test.concurrent.skip" ||
		callee == "xit" || callee == "xtest"
	if callee == "it.skipIf" || callee == "test.skipIf" {
		if args := callNode.ChildByFieldName("arguments", lang); args != nil && args.NamedChildCount() > 0 {
			if strings.TrimSpace(args.NamedChild(0).Text(src)) == "true" {
				uncondSkip = true
			}
		}
	} else if callee == "it.runIf" || callee == "test.runIf" {
		if args := callNode.ChildByFieldName("arguments", lang); args != nil && args.NamedChildCount() > 0 {
			if strings.TrimSpace(args.NamedChild(0).Text(src)) == "false" {
				uncondSkip = true
			}
		}
	}

	tc := TestCaseAST{
		Name:          name,
		StartLine:     startLine,
		EndLine:       endLine,
		HasOnly:       callee == "it.only" || callee == "test.only" || callee == "describe.only" || callee == "it.concurrent.only" || callee == "test.concurrent.only" || callee == "fit" || callee == "fdescribe",
		HasUncondSkip: uncondSkip,
		Literals:      collectASTStringLiterals(callNode, lang, src),
	}
	tc.BodySig, _ = ComputeMinHash(callNode.Text(src))

	// For `test.each([...])`: count actual array elements in the first argument (not commas in body!).
	if strings.HasSuffix(callee, ".each") {
		if args := callNode.ChildByFieldName("arguments", lang); args != nil && args.NamedChildCount() > 0 {
			firstArg := args.NamedChild(0)
			if firstArg.Type(lang) == "array" {
				tc.SubcaseCount = firstArg.NamedChildCount()
			}
		}
	}

	isEqTest := isReflexivityTestName(name)
	callSet := make(map[string]struct{})

	// Locate callback body for top-level early return check (including `if (...) return;`)
	bodyNode := findTSCallbackBody(callNode, lang)
	if bodyNode != nil {
		seenAssert := false
		for i := range bodyNode.NamedChildCount() {
			stmt := bodyNode.NamedChild(i)
			if tsSubtreeHasAssert(stmt, lang, src) {
				seenAssert = true
			}
			if !seenAssert && tsStmtIsEarlyReturn(stmt, lang, src) {
				tc.HasEarlyReturn = true
			}
		}
	}

	gts.Walk(callNode, func(n *gts.Node, _ int) gts.WalkAction {
		k := n.Type(lang)
		if k == "comment" || k == "string" || k == "template_string" {
			return gts.WalkSkipChildren
		}
		switch k {
		case "new_expression":
			if ctor := n.ChildByFieldName("constructor", lang); ctor != nil {
				c := ctor.Text(src)
				if _, ok := callSet[c]; !ok {
					callSet[c] = struct{}{}
					tc.Calls = append(tc.Calls, c)
				}
			}
		case "call_expression":
			fn := n.ChildByFieldName("function", lang)
			if fn == nil {
				return gts.WalkContinue
			}
			c := fn.Text(src)
			if n != callNode {
				if _, ok := callSet[c]; !ok {
					callSet[c] = struct{}{}
					tc.Calls = append(tc.Calls, c)
				}
			}
			if strings.HasSuffix(c, ".skip") && (strings.HasPrefix(c, "ctx.") || strings.HasPrefix(c, "context.") || strings.HasPrefix(c, "t.")) {
				tc.HasUncondSkip = true
			}
			if st, isA, isUnk := classifyTSCallAST(c); isA {
				tc.AssertCount++
				if isUnk {
					tc.HasUnknownAssert = true
					if tc.MaxStrength == StrengthL0 {
						tc.MaxStrength = StrengthUnknown
					}
				} else if st > tc.MaxStrength && tc.MaxStrength != StrengthUnknown {
					tc.MaxStrength = st
				}
				if !isEqTest && isTSEqualityCheatAST(n, c, lang, src) {
					tc.HasEqualityCheat = true
				}
			}
		case "catch_clause":
			// Swallowed error if catch body has no throw_statement and no assert call
			cb := n.ChildByFieldName("body", lang)
			if cb != nil && !tsBlockThrowsOrFails(cb, lang, src) {
				if parent := n.Parent(); parent != nil && tsSubtreeHasAssert(parent, lang, src) {
					tc.HasSwallowed = true
				}
			}
		}
		return gts.WalkContinue
	})

	return tc
}

func tsStmtIsEarlyReturn(stmt *gts.Node, lang *gts.Language, src []byte) bool {
	switch stmt.Type(lang) {
	case "return_statement":
		return true
	case "if_statement":
		cons := stmt.ChildByFieldName("consequence", lang)
		if cons == nil {
			return false
		}
		if tsSubtreeHasAssert(cons, lang, src) {
			return false
		}
		if cond := stmt.ChildByFieldName("condition", lang); cond != nil {
			ct := cond.Text(src)
			if strings.Contains(ct, "process.env") && strings.Contains(cons.Text(src), "skip") {
				return false
			}
		}
		if cons.Type(lang) == "return_statement" {
			return true
		}
		if cons.Type(lang) == "statement_block" && cons.NamedChildCount() > 0 {
			last := cons.NamedChild(cons.NamedChildCount() - 1)
			if last.Type(lang) == "return_statement" {
				return true
			}
		}
	}
	return false
}

func classifyTSCallAST(callee string) (AssertStrength, bool, bool) {
	switch {
	case strings.HasSuffix(callee, ".toMatchSnapshot") || strings.HasSuffix(callee, ".toMatchInlineSnapshot"):
		return StrengthUnknown, true, true
	case strings.HasSuffix(callee, ".toEqual") || strings.HasSuffix(callee, ".toStrictEqual") || strings.HasSuffix(callee, ".toBe") ||
		callee == "assert.strictEqual" || callee == "assert.deepStrictEqual" || callee == "assert.equal" || callee == "assert.deepEqual":
		return StrengthL4, true, false
	case strings.HasSuffix(callee, ".toContain") || strings.HasSuffix(callee, ".toMatchObject") || strings.HasSuffix(callee, ".toHaveLength") ||
		strings.HasSuffix(callee, ".toThrow") || strings.HasSuffix(callee, ".toMatch") ||
		strings.HasSuffix(callee, ".toBeGreaterThan") || strings.HasSuffix(callee, ".toBeLessThan") ||
		strings.HasSuffix(callee, ".toHaveBeenCalledWith") || strings.HasSuffix(callee, ".toHaveBeenCalledTimes") ||
		callee == "assert.throws" || callee == "assert.rejects":
		return StrengthL3, true, false
	case strings.HasSuffix(callee, ".toBeDefined") || strings.HasSuffix(callee, ".toBeTruthy") || strings.HasSuffix(callee, ".toBeFalsy") ||
		strings.HasSuffix(callee, ".toBeNull") || strings.HasSuffix(callee, ".toBeUndefined") || strings.HasSuffix(callee, ".toHaveBeenCalled") ||
		callee == "assert.ok":
		return StrengthL2, true, false
	}
	return StrengthL0, false, false
}

func isTSEqualityCheatAST(callNode *gts.Node, callee string, lang *gts.Language, src []byte) bool {
	if strings.Contains(callee, ".not.") {
		return false
	}
	if callee == "assert.strictEqual" || callee == "assert.equal" || callee == "assert.deepStrictEqual" {
		args := callNode.ChildByFieldName("arguments", lang)
		if args != nil && args.NamedChildCount() >= 2 {
			a := strings.TrimSpace(args.NamedChild(0).Text(src))
			b := strings.TrimSpace(args.NamedChild(1).Text(src))
			return a != "" && a == b
		}
		return false
	}
	// Unwrap expect(A).resolves.toBe(B) or expect(A).toBe(B) or expect(true).toBeTruthy()
	fn := callNode.ChildByFieldName("function", lang)
	if fn == nil || fn.Type(lang) != "member_expression" {
		return false
	}
	obj := fn.ChildByFieldName("object", lang)
	for obj != nil && obj.Type(lang) == "member_expression" {
		obj = obj.ChildByFieldName("object", lang)
	}
	if obj == nil || obj.Type(lang) != "call_expression" {
		return false
	}
	innerArgs := obj.ChildByFieldName("arguments", lang)
	if innerArgs == nil || innerArgs.NamedChildCount() < 1 {
		return false
	}
	a := strings.TrimSpace(innerArgs.NamedChild(0).Text(src))
	if strings.HasSuffix(callee, ".toBeTruthy") && (a == "true" || a == "1") {
		return true
	}
	if strings.HasSuffix(callee, ".toBeFalsy") && (a == "false" || a == "0") {
		return true
	}
	if !(strings.HasSuffix(callee, ".toBe") || strings.HasSuffix(callee, ".toEqual") || strings.HasSuffix(callee, ".toStrictEqual")) {
		return false
	}
	outerArgs := callNode.ChildByFieldName("arguments", lang)
	if outerArgs == nil || outerArgs.NamedChildCount() < 1 {
		return false
	}
	b := strings.TrimSpace(outerArgs.NamedChild(0).Text(src))
	if a != "" && a == b {
		return true
	}
	// Catch `expect(1 === 1).toBe(true)`
	if b == "true" && innerArgs.NamedChild(0).Type(lang) == "binary_expression" {
		bin := innerArgs.NamedChild(0)
		l, r := bin.ChildByFieldName("left", lang), bin.ChildByFieldName("right", lang)
		if l != nil && r != nil && strings.TrimSpace(l.Text(src)) == strings.TrimSpace(r.Text(src)) {
			return true
		}
	}
	return false
}

func countTSASTAssertions(root *gts.Node, lang *gts.Language, src []byte) int {
	n := 0
	gts.Walk(root, func(node *gts.Node, _ int) gts.WalkAction {
		k := node.Type(lang)
		if k == "comment" || k == "string" {
			return gts.WalkSkipChildren
		}
		if k == "throw_statement" {
			n++
		} else if k == "call_expression" {
			if fn := node.ChildByFieldName("function", lang); fn != nil {
				if _, isA, _ := classifyTSCallAST(fn.Text(src)); isA {
					n++
				}
			}
		}
		return gts.WalkContinue
	})
	return n
}

func tsSubtreeHasAssert(root *gts.Node, lang *gts.Language, src []byte) bool {
	return countTSASTAssertions(root, lang, src) > 0
}

func tsBlockThrowsOrFails(cb *gts.Node, lang *gts.Language, src []byte) bool {
	return countTSASTAssertions(cb, lang, src) > 0
}

func tsMockIsFullSUTMock(callNode *gts.Node, lang *gts.Language, src []byte) bool {
	// Never flag third-party / external package mocks (vi.mock("axios"), jest.mock("fs"), vi.mock("next/navigation"))!
	target := firstStringArgAST(callNode, lang, src)
	if target != "" && !strings.HasPrefix(target, "./") && !strings.HasPrefix(target, "../") {
		return false
	}
	args := callNode.ChildByFieldName("arguments", lang)
	if args == nil || args.NamedChildCount() < 2 {
		return true // vi.mock('./sut') with no factory => full auto-mock!
	}
	factory := args.NamedChild(1)
	// Support both `(importOriginal) => ...` (parameters) and `importOriginal => ...` (parameter)!
	params := factory.ChildByFieldName("parameters", lang)
	if params == nil {
		params = factory.ChildByFieldName("parameter", lang)
	}
	if params == nil || !strings.Contains(params.Text(src), "importOriginal") {
		return true
	}
	// Even with importOriginal, overriding functions with vi.fn()/jest.fn() OR plain arrow/function overrides is SUT mocking.
	hasOverride := false
	gts.Walk(factory, func(n *gts.Node, _ int) gts.WalkAction {
		if n.Type(lang) == "comment" {
			return gts.WalkSkipChildren
		}
		if n.Type(lang) == "call_expression" {
			if fn := n.ChildByFieldName("function", lang); fn != nil {
				c := fn.Text(src)
				if c == "vi.fn" || c == "jest.fn" {
					hasOverride = true
					return gts.WalkStop
				}
			}
		}
		if n.Type(lang) == "pair" {
			if v := n.ChildByFieldName("value", lang); v != nil {
				vk := v.Type(lang)
				if vk == "arrow_function" || vk == "function_expression" || vk == "function" {
					hasOverride = true
					return gts.WalkStop
				}
			}
		}
		return gts.WalkContinue
	})
	return hasOverride
}

func findTSCallbackBody(callNode *gts.Node, lang *gts.Language) *gts.Node {
	args := callNode.ChildByFieldName("arguments", lang)
	if args == nil {
		return nil
	}
	for i := range args.NamedChildCount() {
		ch := args.NamedChild(i)
		k := ch.Type(lang)
		if k == "arrow_function" || k == "function_expression" || k == "function" {
			return ch.ChildByFieldName("body", lang)
		}
	}
	return nil
}

func enclosingDescribePrefix(node *gts.Node, lang *gts.Language, src []byte) string {
	var parts []string
	for cur := node.Parent(); cur != nil; cur = cur.Parent() {
		if cur.Type(lang) == "call_expression" {
			if fn := cur.ChildByFieldName("function", lang); fn != nil {
				c := fn.Text(src)
				if c == "describe" || c == "describe.only" || c == "describe.skip" {
					if title := firstStringArgAST(cur, lang, src); title != "" {
						parts = append([]string{title}, parts...)
					}
				}
			}
		}
	}
	return strings.Join(parts, " > ")
}

func isTSExported(node *gts.Node, lang *gts.Language) bool {
	return node.Parent() != nil && node.Parent().Type(lang) == "export_statement"
}

func tsDeclSignature(node *gts.Node, lang *gts.Language, src []byte) string {
	txt := node.Text(src)
	if idx := strings.IndexByte(txt, '{'); idx > 0 {
		txt = txt[:idx]
	}
	if idx := strings.IndexByte(txt, '\n'); idx > 0 {
		txt = txt[:idx]
	}
	return strings.TrimSpace(txt)
}

func isTSRouteCall(callee string) bool {
	recv, meth, ok := strings.Cut(callee, ".")
	if !ok {
		return false
	}
	rl := strings.ToLower(recv)
	if rl != "app" && rl != "router" && rl != "fastify" && !strings.Contains(rl, "router") {
		return false
	}
	switch meth {
	case "get", "post", "put", "delete", "patch":
		return true
	}
	return false
}

func firstStringArgAST(node *gts.Node, lang *gts.Language, src []byte) string {
	// Walk ONLY the call's arguments subtree (never `function`!) so `test.each([["alice",1]])("handles %s", fn)` gets `"handles %s"`!
	searchRoot := node
	if args := node.ChildByFieldName("arguments", lang); args != nil {
		searchRoot = args
	}
	var found string
	gts.Walk(searchRoot, func(n *gts.Node, _ int) gts.WalkAction {
		if found != "" {
			return gts.WalkStop
		}
		if n.Type(lang) == "string" {
			found = strings.Trim(n.Text(src), `"'`+"`")
			return gts.WalkStop
		}
		return gts.WalkContinue
	})
	return found
}

func collectASTStringLiterals(root *gts.Node, lang *gts.Language, src []byte) []string {
	var out []string
	gts.Walk(root, func(n *gts.Node, _ int) gts.WalkAction {
		if n.Type(lang) == "comment" {
			return gts.WalkSkipChildren
		}
		if n.Type(lang) == "string" {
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
