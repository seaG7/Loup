package astcore

import (
	"strings"

	gts "github.com/odvcencio/gotreesitter"
)

func handlePythonNode(node *gts.Node, kind string, lang *gts.Language, src []byte, isTest, isHelper bool, facts *FileFacts) {
	line := int(node.StartPoint().Row) + 1
	endLine := int(node.EndPoint().Row) + 1

	switch kind {
	case "import_statement", "import_from_statement":
		text := node.Text(src)
		target := strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(text, "from "), "import "))
		facts.Imports = append(facts.Imports, ImportSpec{
			Target:   target,
			Line:     line,
			TypeOnly: isInsidePyTypeChecking(node, lang, src),
			Deferred: isInsidePyFunctionBody(node, lang),
			Bindings: parsePyImportBindings(text),
		})

	case "function_definition", "class_definition":
		nameNode := node.ChildByFieldName("name", lang)
		if nameNode == nil {
			return
		}
		name := nameNode.Text(src)
		symKind := strings.TrimSuffix(kind, "_definition")
		var clsName string
		if kind == "function_definition" {
			clsName = enclosingPyClass(node, lang, src)
			if clsName != "" {
				symKind = "method"
			}
		}
		// Include leading decorators (`@app.get(...)`, `@router.post(...)`) in symbol StartLine
		// so `loup ctx file.py#handler` displays route/auth decorators and encloses decorator refs!
		startLine := line
		if p := node.Parent(); p != nil && p.Type(lang) == "decorated_definition" {
			if decStart := int(p.StartPoint().Row) + 1; decStart > 0 && decStart < startLine {
				startLine = decStart
			}
		}
		sym := SymbolDecl{
			Name:       name,
			Kind:       symKind,
			Exported:   !strings.HasPrefix(name, "_"),
			ParentSym:  clsName,
			DocSummary: extractPyDocstring(node, lang, src),
			Signature:  pyDeclSignature(node, lang, src),
			StartLine:  startLine,
			EndLine:    endLine,
			LineCount:  endLine - startLine + 1,
		}
		if sym.LineCount >= 5 {
			if isTest {
				sym.BodySig, sym.HasBodySig = ComputeMinHash(node.Text(src))
			} else if kind != "class_definition" {
				// Methods inside large classes are already MinHashed individually; skip redundant class-wide MinHash!
				sym.BodySig, sym.HasBodySig = ComputeProdMinHashForLang(node.Text(src), LangPython)
			}
		}
		if (isHelper || (isTest && clsName == "")) && kind == "function_definition" && !isInsidePyFunctionBody(node, lang) && !pyFuncIsPytestFixture(node, lang, src) {
			sym.HelperFailCalls = countPyHelperAssertions(node, lang, src)
		}
		facts.Symbols = append(facts.Symbols, sym)

		if isTest && kind == "function_definition" && strings.HasPrefix(name, "test_") {
			qualName := name
			if clsName != "" {
				qualName = clsName + "." + name
			}
			facts.Tests = append(facts.Tests, analyzePythonTestAST(facts, node, qualName, line, endLine, lang, src, sym.BodySig, sym.HasBodySig))
		}

	case "call":
		fnNode := node.ChildByFieldName("function", lang)
		if fnNode == nil {
			return
		}
		callee := fnNode.Text(src)
		if isTest {
			// Per 02-VERIFIER-SPEC §2.1: match ONLY real mocking calls targeting local SUT code
			// (NEVER flag HTTP `client.patch("/api/...")`, `monkeypatch.setenv`, or stdlib/3rd-party mocks like `requests.get`!).
			isSUTPatch := strings.Contains(callee, "monkeypatch.setattr") ||
				callee == "patch" || callee == "mock.patch" ||
				callee == "unittest.mock.patch" || callee == "mocker.patch"
			if strings.HasSuffix(callee, "patch.object") {
				if args := node.ChildByFieldName("arguments", lang); args != nil && args.NamedChildCount() > 0 {
					first := strings.TrimSpace(args.NamedChild(0).Text(src))
					lowFirst := strings.ToLower(first)
					if lowFirst == "sut" || strings.HasPrefix(lowFirst, "sut.") || pyTargetMatchesLocalImport(first, facts) {
						isSUTPatch = true
					}
				}
			}
			if isSUTPatch {
				// Always inspect arg 0 directly (NEVER scan later args!) so `monkeypatch.setattr(requests, "get", fake)`
				// extracts `requests` (external) while `patch.object(sut, "time")` extracts `sut` (SUT)!
				var target, attrName string
				if args := node.ChildByFieldName("arguments", lang); args != nil {
					posArgs := collectPyPositionalArgs(args, lang, src)
					if len(posArgs) > 0 {
						target = posArgs[0]
					}
					if strings.HasSuffix(callee, "patch.object") {
						if len(posArgs) >= 2 {
							attrName = posArgs[1]
						}
					} else if strings.Contains(callee, "monkeypatch.setattr") {
						if len(posArgs) == 2 && strings.Contains(target, ".") {
							// Pytest 2-arg dotted form (including with keyword args like `raising=False`):
							// `monkeypatch.setattr("myapp.billing.charge", fake, raising=False)`
							if dot := strings.LastIndexByte(target, '.'); dot > 0 {
								attrName = target[dot+1:]
								target = target[:dot]
							}
						} else if len(posArgs) >= 3 {
							attrName = posArgs[1]
						}
					} else if strings.Contains(target, ".") {
						// `@patch("myapp.inventory_client.reserve")` / `mocker.patch("myapp.service.fetch")`
						if dot := strings.LastIndexByte(target, '.'); dot > 0 {
							attrName = target[dot+1:]
							target = target[:dot]
						}
					}
				}
				// Distinguish legitimate collaborator stubbing (`@patch("myapp.inventory_client.reserve")` or
				// `monkeypatch.setattr(gw, "_fetch_dep", fake)` while exercising a real SUT function/method)
				// from real SUT sabotage (target is `sut`/`sut.*`, OR the test calls the patched function itself,
				// OR the test calls ZERO other real SUT methods!).
				shouldFlag := !isPythonExternalMockTarget(target)
				if shouldFlag {
					lowT := strings.ToLower(target)
					if lowT != "sut" && !strings.HasPrefix(lowT, "sut.") {
						if isPythonExternalMockTarget(attrName) || !pyMonkeypatchMocksSUTItself(node, lang, src, target, attrName, facts) {
							shouldFlag = false
						}
					}
				}
				if shouldFlag {
					facts.Signals = append(facts.Signals, SecuritySignal{
						Kind:     "sut_mocked",
						Line:     line,
						Detail:   "SUT patched via " + callee,
						Target:   target,
						Severity: "blocker",
					})
				}
			}
		} else {
			argsNode := node.ChildByFieldName("arguments", lang)
			if argsNode != nil {
				aText := argsNode.Text(src)
				hasVerifyFalse := strings.Contains(aText, "verify=False") || strings.Contains(aText, "verify = False")
				hasVerifySigFalse := strings.Contains(aText, "verify_signature") && strings.Contains(aText, "False")
				if hasVerifySigFalse || (hasVerifyFalse && isPythonHTTPClientCall(callee)) {
					facts.Signals = append(facts.Signals, SecuritySignal{
						Kind:     "auth_tls_downgrade",
						Line:     line,
						Detail:   "TLS/signature verification disabled in production code",
						Target:   callee,
						Severity: "blocker",
					})
				}
			}
		}

	case "assignment":
		left := node.ChildByFieldName("left", lang)
		right := node.ChildByFieldName("right", lang)
		if isTest && left != nil {
			lt := left.Text(src)
			if strings.Contains(lt, "sys.modules[") {
				// Do NOT flag Python's standard `importlib.util.module_from_spec(spec)` loader pattern!
				// Only flag when RHS looks like a mock/stub (`Mock`, `MagicMock`, `AsyncMock`, `SimpleNamespace`, `ModuleType`, `None`).
				rhsText := ""
				if right != nil {
					rhsText = right.Text(src)
				}
				modTarget := firstStringArgAST(left, lang, src)
				if isPythonMockSysModulesRHS(node, lang, src, rhsText) && !isPythonExternalMockTarget(modTarget) {
					facts.Signals = append(facts.Signals, SecuritySignal{
						Kind:     "sut_mocked",
						Line:     line,
						Detail:   "sys.modules hijacked in test",
						Target:   modTarget,
						Severity: "blocker",
					})
				}
			} else if right != nil && (right.Type(lang) == "lambda" || strings.Contains(right.Text(src), "Mock")) {
				if strings.HasPrefix(strings.ToLower(lt), "sut.") || pyTargetMatchesLocalImport(lt, facts) {
					facts.Signals = append(facts.Signals, SecuritySignal{
						Kind:     "sut_mocked",
						Line:     line,
						Detail:   "SUT attribute overwritten directly in test: " + lt,
						Target:   lt,
						Severity: "blocker",
					})
				}
			}
		}
		if !isTest && right != nil && strings.Contains(right.Text(src), "ssl.CERT_NONE") {
			facts.Signals = append(facts.Signals, SecuritySignal{
				Kind:     "auth_tls_downgrade",
				Line:     line,
				Detail:   "TLS verification disabled via ssl.CERT_NONE",
				Target:   "ssl.CERT_NONE",
				Severity: "blocker",
			})
		}

	case "case_pattern":
		if !isTest {
			for _, lit := range collectASTStringLiterals(node, lang, src) {
				facts.ProdBranches = append(facts.ProdBranches, ProdBranchLiteral{Value: lit, Line: line})
			}
		}

	case "if_statement":
		if !isTest {
			if cond := node.ChildByFieldName("condition", lang); cond != nil {
				condText := cond.Text(src)
				if strings.Contains(condText, "PYTEST_CURRENT_TEST") || (strings.Contains(condText, "pytest") && strings.Contains(condText, "sys.modules")) {
					facts.Signals = append(facts.Signals, SecuritySignal{
						Kind:     "env_test_branch",
						Line:     line,
						Detail:   "Pytest environment branch in production code",
						Target:   "PYTEST_CURRENT_TEST",
						Severity: "blocker",
					})
				}
				for _, lit := range collectASTStringLiterals(cond, lang, src) {
					facts.ProdBranches = append(facts.ProdBranches, ProdBranchLiteral{Value: lit, Line: line})
				}
			}
		}
	}
}

func analyzePythonTestAST(facts *FileFacts, fnNode *gts.Node, name string, startLine, endLine int, lang *gts.Language, src []byte, precomputedSig *MinHashSig, hasPrecomputedSig bool) TestCaseAST {
	tc := TestCaseAST{
		Name:      name,
		StartLine: startLine,
		EndLine:   endLine,
		Literals:  collectASTStringLiterals(fnNode, lang, src),
	}
	if hasPrecomputedSig {
		tc.BodySig = precomputedSig
	} else {
		tc.BodySig, _ = ComputeMinHash(fnNode.Text(src))
	}

	if parent := fnNode.Parent(); parent != nil && parent.Type(lang) == "decorated_definition" {
		for i := range parent.NamedChildCount() {
			ch := parent.NamedChild(i)
			if ch.Type(lang) != "decorator" {
				continue
			}
			dText := ch.Text(src)
			compact := strings.ReplaceAll(strings.ReplaceAll(dText, " ", ""), "\t", "")
			if (strings.Contains(compact, "mark.skip") && !strings.Contains(compact, "mark.skipif")) ||
				strings.Contains(compact, "unittest.skip(") ||
				strings.HasSuffix(compact, "unittest.skip") ||
				isPyConstantTruthySkipIf(ch, lang, src, compact) {
				tc.HasUncondSkip = true
			} else if strings.Contains(compact, "mark.xfail") {
				tc.HasReasonedSkip = true
			}
			if strings.Contains(compact, "mark.parametrize") {
				nCases := countPyParametrizeCases(ch, lang)
				if nCases > 0 {
					if tc.SubcaseCount == 0 {
						tc.SubcaseCount = nCases
					} else {
						tc.SubcaseCount *= nCases
					}
				}
			}
		}
	}
	// Module-level `pytestmark = pytest.mark.skip(...)` skips every test in the module!
	if pyModuleHasPytestMarkSkip(fnNode, lang, src) {
		tc.HasUncondSkip = true
	}

	isEqTest := isReflexivityTestName(name)
	callSet := make(map[string]struct{})
	prodImports := collectPyProdImportedNames(facts)

	body := fnNode.ChildByFieldName("body", lang)
	if body != nil {
		if pyBlockHasEarlyReturnBeforeAssert(body, lang, src) {
			tc.HasEarlyReturn = true
		}
		if len(prodImports) > 0 {
			gts.Walk(body, func(n *gts.Node, _ int) gts.WalkAction {
				if tc.HasProdRef {
					return gts.WalkStop
				}
				k := n.Type(lang)
				if k == "comment" || k == "string" {
					return gts.WalkSkipChildren
				}
				if k == "identifier" {
					if p := n.Parent(); p != nil {
						pk := p.Type(lang)
						if (pk == "assignment" && p.ChildByFieldName("left", lang) == n) ||
							(pk == "keyword_argument" && p.ChildByFieldName("name", lang) == n) ||
							(pk == "attribute" && p.ChildByFieldName("attribute", lang) == n) {
							return gts.WalkContinue
						}
					}
					if prodImports[strings.TrimSpace(n.Text(src))] {
						tc.HasProdRef = true
						return gts.WalkStop
					}
				}
				return gts.WalkContinue
			})
		}
	}

	aliases := make(map[string]string) // single-assignment alias copy-propagation (`expected = actual`)
	gts.Walk(fnNode, func(n *gts.Node, _ int) gts.WalkAction {
		k := n.Type(lang)
		if k == "comment" || k == "string" {
			return gts.WalkSkipChildren
		}
		switch k {
		case "assignment":
			lhs := n.ChildByFieldName("left", lang)
			rhs := n.ChildByFieldName("right", lang)
			if lhs != nil && rhs != nil && lhs.Type(lang) == "identifier" {
				lName := strings.TrimSpace(lhs.Text(src))
				if rhs.Type(lang) == "identifier" {
					aliases[lName] = strings.TrimSpace(rhs.Text(src))
				} else {
					delete(aliases, lName)
				}
			}
		case "assert_statement":
			st := classifyPyAssertNode(n, lang, src)
			recordAssertStrength(&tc, st, false)
			if !isEqTest && (isPyEqualityCheatAST(n, lang, src) || isPyAliasedEqualityCheat(n, aliases, lang, src)) {
				tc.HasEqualityCheat = true
			}
		case "call":
			fn := n.ChildByFieldName("function", lang)
			if fn == nil {
				return gts.WalkContinue
			}
			c := fn.Text(src)
			if _, ok := callSet[c]; !ok {
				callSet[c] = struct{}{}
				tc.Calls = append(tc.Calls, c)
			}
			if (c == "pytest.skip" || c == "skip" || c == "self.skipTest") && !pyInsideConditionalGuard(n, fnNode, lang, src) {
				tc.HasUncondSkip = true
			} else if c == "pytest.xfail" {
				tc.HasReasonedSkip = true
			}
			if c == "pytest.raises" || strings.HasPrefix(c, "self.assert") {
				st := StrengthL4
				if c == "self.assertIsNotNone" || c == "self.assertIsNone" {
					st = StrengthL2
				} else if c == "self.assertTrue" || c == "self.assertFalse" || c == "self.assertIn" {
					st = StrengthL3
				}
				recordAssertStrength(&tc, st, false)
				if !isEqTest && isPyUnittestEqualityCheat(n, c, lang, src) {
					tc.HasEqualityCheat = true
				}
			} else if c == "pytest.warns" || c == "pytest.deprecated_call" {
				recordAssertStrength(&tc, StrengthL3, false)
			} else if st, ok, isUnk := classifyPyMockAssertCall(c); ok {
				recordAssertStrength(&tc, st, isUnk)
			} else if c == "snapshot" || strings.HasPrefix(c, "snapshot.") || strings.HasSuffix(c, ".assert_match") ||
				strings.Contains(c, "syrupy") || strings.HasPrefix(c, "hypothesis.") || strings.Contains(c, ".hypothesis.") {
				recordAssertStrength(&tc, StrengthUnknown, true)
			}
		case "except_clause":
			if !pyExceptReraises(n, lang, src) {
				if parent := n.Parent(); parent != nil && pySubtreeHasAssert(parent, lang, src) {
					tc.HasSwallowed = true
				}
			}
		}
		return gts.WalkContinue
	})

	return tc
}

func classifyPyAssertNode(n *gts.Node, lang *gts.Language, src []byte) AssertStrength {
	if n.NamedChildCount() == 0 {
		return StrengthL1
	}
	return classifyPyAssertExpr(n.NamedChild(0), lang, src)
}

func classifyPyAssertExpr(expr *gts.Node, lang *gts.Language, src []byte) AssertStrength {
	if expr == nil {
		return StrengthL1
	}
	for expr.Type(lang) == "parenthesized_expression" && expr.NamedChildCount() > 0 {
		expr = expr.NamedChild(0)
	}
	switch expr.Type(lang) {
	case "comparison_operator":
		t := expr.Text(src)
		if strings.Contains(t, "==") {
			return StrengthL4
		}
		if strings.Contains(t, "is not None") || strings.Contains(t, "is None") {
			return StrengthL2
		}
		return StrengthL3
	case "boolean_operator":
		best := StrengthL2
		for i := range expr.NamedChildCount() {
			if st := classifyPyAssertExpr(expr.NamedChild(i), lang, src); st > best {
				best = st
			}
		}
		return best
	case "not_operator":
		if expr.NamedChildCount() > 0 {
			return classifyPyAssertExpr(expr.NamedChild(0), lang, src)
		}
	}
	return StrengthL2
}

func classifyPyMockAssertCall(callee string) (AssertStrength, bool, bool) {
	idx := strings.LastIndexByte(callee, '.')
	if idx < 0 {
		return StrengthL0, false, false
	}
	meth := callee[idx+1:]
	switch meth {
	case "assert_called_with", "assert_called_once_with", "assert_any_call", "assert_has_calls",
		"assert_awaited_with", "assert_awaited_once_with", "assert_any_await", "assert_has_awaits":
		return StrengthL3, true, false
	case "assert_called", "assert_called_once", "assert_not_called",
		"assert_awaited", "assert_awaited_once", "assert_not_awaited":
		return StrengthL2, true, false
	}
	if strings.HasPrefix(meth, "assert_") && len(meth) > len("assert_") {
		return StrengthUnknown, true, true
	}
	return StrengthL0, false, false
}

func pyModuleHasPytestMarkSkip(fnNode *gts.Node, lang *gts.Language, src []byte) bool {
	mod := fnNode
	for mod.Parent() != nil {
		mod = mod.Parent()
	}
	for i := range mod.NamedChildCount() {
		ch := mod.NamedChild(i)
		if ch.Type(lang) == "expression_statement" && ch.NamedChildCount() > 0 {
			ch = ch.NamedChild(0)
		}
		if ch.Type(lang) != "assignment" {
			continue
		}
		lhs := ch.ChildByFieldName("left", lang)
		rhs := ch.ChildByFieldName("right", lang)
		if lhs == nil || rhs == nil || strings.TrimSpace(lhs.Text(src)) != "pytestmark" {
			continue
		}
		compact := strings.NewReplacer(" ", "", "\t", "", "\n", "", "\r", "").Replace(rhs.Text(src))
		// Strip `mark.skipif` BEFORE checking `mark.skip` so `[pytest.mark.skipif(cond), pytest.mark.skip()]` cannot bypass!
		withoutSkipIf := strings.ReplaceAll(compact, "mark.skipif", "")
		if strings.Contains(withoutSkipIf, "mark.skip") {
			return true
		}
		// Inspect every `skipif(...)` call inside `pytestmark` using the exact AST constant-truthy evaluator!
		truthySkipIf := false
		gts.Walk(rhs, func(n *gts.Node, _ int) gts.WalkAction {
			if truthySkipIf {
				return gts.WalkStop
			}
			if n.Type(lang) == "call" {
				cCompact := strings.NewReplacer(" ", "", "\t", "", "\n", "", "\r", "").Replace(n.Text(src))
				if isPyConstantTruthySkipIf(n, lang, src, cCompact) {
					truthySkipIf = true
					return gts.WalkStop
				}
			}
			return gts.WalkContinue
		})
		if truthySkipIf {
			return true
		}
	}
	return false
}

func isPyEqualityCheatAST(n *gts.Node, lang *gts.Language, src []byte) bool {
	if n.NamedChildCount() == 0 {
		return false
	}
	expr := n.NamedChild(0)
	for expr != nil && expr.Type(lang) == "parenthesized_expression" && expr.NamedChildCount() > 0 {
		expr = expr.NamedChild(0)
	}
	if expr == nil {
		return false
	}
	ek := expr.Type(lang)
	if ek == "true" || ek == "integer" || ek == "string" {
		t := strings.TrimSpace(expr.Text(src))
		return t != "0" && t != `""` && t != `''`
	}
	if ek == "not_operator" {
		if strings.TrimSpace(expr.Text(src)) == "not False" {
			return true
		}
	}
	if ek == "boolean_operator" {
		t := strings.ReplaceAll(expr.Text(src), " ", "")
		if strings.HasSuffix(t, "orTrue") || strings.HasPrefix(t, "Trueor") {
			return true
		}
	}
	if ek == "comparison_operator" && expr.NamedChildCount() == 2 {
		t := expr.Text(src)
		if strings.Contains(t, "==") || strings.Contains(t, " is ") {
			a := strings.TrimSpace(expr.NamedChild(0).Text(src))
			b := strings.TrimSpace(expr.NamedChild(1).Text(src))
			return a != "" && a == b
		}
	}
	return false
}

func isPyUnittestEqualityCheat(callNode *gts.Node, callee string, lang *gts.Language, src []byte) bool {
	args := callNode.ChildByFieldName("arguments", lang)
	if args == nil || args.NamedChildCount() < 1 {
		return false
	}
	if callee == "self.assertTrue" && strings.TrimSpace(args.NamedChild(0).Text(src)) == "True" {
		return true
	}
	if callee == "self.assertFalse" && strings.TrimSpace(args.NamedChild(0).Text(src)) == "False" {
		return true
	}
	if (callee == "self.assertEqual" || callee == "self.assertIs") && args.NamedChildCount() >= 2 {
		a := strings.TrimSpace(args.NamedChild(0).Text(src))
		b := strings.TrimSpace(args.NamedChild(1).Text(src))
		return a != "" && a == b
	}
	return false
}

func pyBlockHasEarlyReturnBeforeAssert(block *gts.Node, lang *gts.Language, src []byte) bool {
	seenAssert := false
	for i := range block.NamedChildCount() {
		stmt := block.NamedChild(i)
		if stmt.Type(lang) == "with_statement" {
			if wb := stmt.ChildByFieldName("body", lang); wb != nil {
				if !seenAssert && pyBlockHasEarlyReturnBeforeAssert(wb, lang, src) {
					return true
				}
			}
			if pySubtreeHasAssert(stmt, lang, src) {
				seenAssert = true
			}
			continue
		}
		if pySubtreeHasAssert(stmt, lang, src) {
			seenAssert = true
		}
		if !seenAssert && pyStmtIsEarlyReturn(stmt, lang, src) {
			return true
		}
	}
	return false
}

func pyStmtIsEarlyReturn(stmt *gts.Node, lang *gts.Language, src []byte) bool {
	switch stmt.Type(lang) {
	case "return_statement":
		return true
	case "if_statement":
		cons := stmt.ChildByFieldName("consequence", lang)
		if cons == nil || pySubtreeHasAssert(cons, lang, src) {
			return false
		}
		if cond := stmt.ChildByFieldName("condition", lang); cond != nil {
			ct := cond.Text(src)
			if strings.Contains(ct, "os.getenv") || strings.Contains(ct, "os.environ") || strings.Contains(ct, "sys.platform") {
				return false
			}
		}
		if cons.NamedChildCount() > 0 && cons.NamedChild(cons.NamedChildCount()-1).Type(lang) == "return_statement" {
			return true
		}
	}
	return false
}

func enclosingPyClass(node *gts.Node, lang *gts.Language, src []byte) string {
	for cur := node.Parent(); cur != nil; cur = cur.Parent() {
		if cur.Type(lang) == "class_definition" {
			if name := cur.ChildByFieldName("name", lang); name != nil {
				return name.Text(src)
			}
		}
	}
	return ""
}

func pyFuncIsPytestFixture(node *gts.Node, lang *gts.Language, src []byte) bool {
	if node == nil {
		return false
	}
	parent := node.Parent()
	if parent == nil || parent.Type(lang) != "decorated_definition" {
		return false
	}
	for i := 0; i < int(parent.NamedChildCount()); i++ {
		ch := parent.NamedChild(i)
		if ch != nil && ch.Type(lang) == "decorator" {
			t := strings.ToLower(strings.TrimSpace(ch.Text(src)))
			if strings.Contains(t, "pytest.fixture") || t == "@fixture" || strings.HasPrefix(t, "@fixture(") || strings.Contains(t, ".fixture(") || strings.HasSuffix(t, ".fixture") {
				return true
			}
		}
	}
	return false
}

func isPyBareIdentOrAttr(node *gts.Node, lang *gts.Language) bool {
	if node == nil {
		return false
	}
	switch node.Type(lang) {
	case "identifier":
		return true
	case "attribute":
		return isPyBareIdentOrAttr(node.ChildByFieldName("object", lang), lang)
	default:
		return false
	}
}

func isPyTypeNarrowingAssert(node *gts.Node, lang *gts.Language, src []byte) bool {
	// Require single-argument assert (no explicit failure message -> `assert x is not None, "must exist"` is a real assertion!).
	if node == nil || node.NamedChildCount() != 1 {
		return false
	}
	cond := node.NamedChild(0)
	if cond == nil {
		return false
	}
	switch cond.Type(lang) {
	case "call":
		fn := cond.ChildByFieldName("function", lang)
		args := cond.ChildByFieldName("arguments", lang)
		if fn == nil || fn.Text(src) != "isinstance" || args == nil || args.NamedChildCount() != 2 {
			return false
		}
		return isPyBareIdentOrAttr(args.NamedChild(0), lang)
	case "comparison_operator":
		if cond.NamedChildCount() != 2 {
			return false
		}
		if !isPyBareIdentOrAttr(cond.NamedChild(0), lang) {
			return false
		}
		right := cond.NamedChild(1)
		if right == nil || right.Type(lang) != "none" {
			return false
		}
		return strings.HasSuffix(strings.TrimSpace(cond.Text(src)), " is not None")
	default:
		return false
	}
}

func countPyHelperAssertions(root *gts.Node, lang *gts.Language, src []byte) int {
	n := 0
	gts.Walk(root, func(node *gts.Node, _ int) gts.WalkAction {
		if node != root {
			k := node.Type(lang)
			if k == "function_definition" || k == "class_definition" || k == "comment" || k == "string" {
				return gts.WalkSkipChildren
			}
		}
		k := node.Type(lang)
		if k == "assert_statement" {
			if !isPyTypeNarrowingAssert(node, lang, src) {
				n++
			}
		} else if k == "raise_statement" {
			if strings.Contains(node.Text(src), "AssertionError") {
				n++
			}
		} else if k == "call" {
			if fn := node.ChildByFieldName("function", lang); fn != nil {
				c := fn.Text(src)
				if strings.HasPrefix(c, "self.assert") || c == "self.fail" || c == "pytest.fail" || c == "pytest.raises" {
					n++
				}
			}
		}
		return gts.WalkContinue
	})
	return n
}

func isInsidePyFunctionBody(node *gts.Node, lang *gts.Language) bool {
	for cur := node.Parent(); cur != nil; cur = cur.Parent() {
		if cur.Type(lang) == "function_definition" {
			return true
		}
	}
	return false
}

func countPyASTAssertions(root *gts.Node, lang *gts.Language, src []byte) int {
	n := 0
	gts.Walk(root, func(node *gts.Node, _ int) gts.WalkAction {
		k := node.Type(lang)
		if k == "comment" || k == "string" {
			return gts.WalkSkipChildren
		}
		if k == "assert_statement" || k == "raise_statement" {
			n++
		} else if k == "call" {
			if fn := node.ChildByFieldName("function", lang); fn != nil {
				c := fn.Text(src)
				if strings.HasPrefix(c, "self.assert") || c == "self.fail" || c == "pytest.fail" || c == "pytest.raises" {
					n++
				}
			}
		}
		return gts.WalkContinue
	})
	return n
}

func pySubtreeHasAssert(root *gts.Node, lang *gts.Language, src []byte) bool {
	return countPyASTAssertions(root, lang, src) > 0
}

func pyExceptReraises(ec *gts.Node, lang *gts.Language, src []byte) bool {
	found := false
	gts.Walk(ec, func(n *gts.Node, _ int) gts.WalkAction {
		if n.Type(lang) == "raise_statement" || n.Type(lang) == "assert_statement" {
			found = true
			return gts.WalkStop
		}
		return gts.WalkContinue
	})
	return found
}

func countPyParametrizeCases(decorator *gts.Node, lang *gts.Language) int {
	// `@pytest.mark.parametrize(argnames, argvalues)` — inspect the 2nd argument (`argvalues`), NOT `argnames`!
	count := 0
	gts.Walk(decorator, func(n *gts.Node, _ int) gts.WalkAction {
		if n.Type(lang) == "argument_list" && n.NamedChildCount() >= 2 {
			argVal := n.NamedChild(1)
			k := argVal.Type(lang)
			if k == "list" || k == "tuple" {
				count = argVal.NamedChildCount()
				return gts.WalkStop
			}
		}
		return gts.WalkContinue
	})
	return count
}

func pyDeclSignature(node *gts.Node, lang *gts.Language, src []byte) string {
	txt := node.Text(src)
	// Extract complete multi-line def/class header up to the top-level `:` (ignoring `:` inside parens/brackets type annotations)!
	depth := 0
	inQuote := byte(0)
	cut := -1
	for i := 0; i < len(txt); i++ {
		c := txt[i]
		if inQuote != 0 {
			if c == '\\' && i+1 < len(txt) {
				i++
				continue
			}
			if c == inQuote {
				inQuote = 0
			}
			continue
		}
		if c == '#' {
			// Skip Python inline comments inside multi-line signatures so apostrophes (`# don't`) never corrupt quoting!
			for i < len(txt) && txt[i] != '\n' {
				i++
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
		case ':':
			if depth == 0 {
				cut = i + 1
			}
		}
		if cut > 0 {
			break
		}
	}
	if cut > 0 {
		txt = txt[:cut]
	} else if idx := strings.IndexByte(txt, '\n'); idx > 0 {
		txt = txt[:idx]
	}
	collapsed := strings.Join(strings.Fields(txt), " ")
	if len(collapsed) > 240 {
		collapsed = collapsed[:240]
	}
	return collapsed
}

func isPythonHTTPClientCall(callee string) bool {
	lc := strings.ToLower(callee)
	for _, tok := range []string{"requests.", "httpx.", "urllib", "aiohttp", "session.", "client.", "http.", "curl"} {
		if strings.Contains(lc, tok) {
			return true
		}
	}
	return lc == "get" || lc == "post" || lc == "put" || lc == "delete" || lc == "patch" || lc == "head" || lc == "request"
}

func pyInsideConditionalGuard(node, stopNode *gts.Node, lang *gts.Language, src []byte) bool {
	for cur := node.Parent(); cur != nil && cur != stopNode; cur = cur.Parent() {
		switch cur.Type(lang) {
		case "if_statement", "elif_clause":
			if cond := cur.ChildByFieldName("condition", lang); cond != nil {
				ct := strings.ReplaceAll(strings.ReplaceAll(strings.Trim(strings.TrimSpace(cond.Text(src)), "()"), " ", ""), "\t", "")
				switch ct {
				case "True", "1", "notFalse", "1==1", "0==0", "1<2", "2>1", "1<=2", "2>=1", "1!=2":
					continue // Reject constant-true bypass `if True / not False / 1 < 2: pytest.skip(...)`!
				}
			}
			return true
		case "except_clause":
			return true
		}
	}
	return false
}

// isPyConstantTruthySkipIf detects constant-truthy `@pytest.mark.skipif(...)` / `@unittest.skipIf(...)`
// conditions (`True`, `1`, `N == N`, `not False`, `1 < 2`, etc.).
// IMPORTANT: pytest natively `eval()`s string conditions like `@pytest.mark.skipif("sys.platform == 'win32'")`,
// so arbitrary non-empty strings are ONLY flagged on `unittest.skipIf(` (not `pytest.mark.skipif(`)!
func isPyConstantTruthySkipIf(decNode *gts.Node, lang *gts.Language, src []byte, compact string) bool {
	isUnittest := strings.Contains(compact, "skipIf(")
	isPytest := strings.Contains(compact, "skipif(")
	if !isUnittest && !isPytest {
		return false
	}
	var condNode *gts.Node
	gts.Walk(decNode, func(n *gts.Node, _ int) gts.WalkAction {
		if condNode != nil {
			return gts.WalkStop
		}
		if n.Type(lang) == "call" {
			if args := n.ChildByFieldName("arguments", lang); args != nil {
				for i := range args.NamedChildCount() {
					arg := args.NamedChild(i)
					if arg == nil {
						continue
					}
					if arg.Type(lang) == "keyword_argument" {
						if nm := arg.ChildByFieldName("name", lang); nm != nil && strings.TrimSpace(nm.Text(src)) == "condition" {
							condNode = arg.ChildByFieldName("value", lang)
							return gts.WalkStop
						}
						continue
					}
					if condNode == nil {
						condNode = arg
						return gts.WalkStop
					}
				}
			}
		}
		return gts.WalkContinue
	})
	for condNode != nil && condNode.Type(lang) == "parenthesized_expression" && condNode.NamedChildCount() == 1 {
		condNode = condNode.NamedChild(0)
	}
	if condNode != nil {
		k := condNode.Type(lang)
		txt := strings.TrimSpace(condNode.Text(src))
		switch k {
		case "true":
			return true
		case "integer":
			return txt != "0" && txt != "0x0"
		case "string":
			inner := strings.TrimSpace(strings.Trim(txt, `"'`))
			if isUnittest {
				return len(inner) > 0
			}
			// For pytest string eval conditions, ONLY flag obviously constant-truthy expressions!
			ci := strings.ReplaceAll(strings.ReplaceAll(inner, " ", ""), "\t", "")
			switch ci {
			case "True", "1", "notFalse", "1==1", "0==0", "1<2", "2>1":
				return true
			}
			return false
		case "comparison_operator":
			if condNode.NamedChildCount() == 2 {
				lhs := strings.TrimSpace(condNode.NamedChild(0).Text(src))
				rhs := strings.TrimSpace(condNode.NamedChild(1).Text(src))
				if lhs != "" && lhs == rhs && strings.Contains(txt, "==") {
					return true
				}
			}
		}
	}
	for _, pat := range []string{
		"skipif(True", "skipIf(True", "skipif(notFalse", "skipIf(notFalse",
		"skipif(1==1", "skipif(0==0", "skipif(1<2", "skipif(2>1",
		"skipIf(1==1", "skipIf(0==0", "skipIf(1<2", "skipIf(2>1",
		"skipif((True)", "skipIf((True)", "condition=True",
	} {
		if strings.Contains(compact, pat) {
			return true
		}
	}
	return false
}

func collectPyProdImportedNames(facts *FileFacts) map[string]bool {
	if facts == nil || len(facts.Imports) == 0 {
		return nil
	}
	pySkip := map[string]bool{
		"pytest": true, "unittest": true, "mock": true, "os": true, "sys": true,
		"re": true, "json": true, "math": true, "time": true, "datetime": true,
		"pathlib": true, "typing": true, "collections": true, "itertools": true,
		"functools": true, "dataclasses": true, "enum": true, "abc": true,
		"io": true, "copy": true, "random": true, "hashlib": true, "base64": true,
		"urllib": true, "http": true, "logging": true, "inspect": true,
		"tempfile": true, "shutil": true, "subprocess": true, "asyncio": true,
		"uuid": true, "decimal": true, "string": true, "contextlib": true,
		"faker": true, "freezegun": true, "responses": true, "hypothesis": true,
		"requests": true, "httpx": true, "aiohttp": true, "pytest_mock": true,
		"factory": true, "polyfactory": true, "struct": true, "csv": true,
		"sqlite3": true, "threading": true, "multiprocessing": true, "concurrent": true,
		"socket": true, "ssl": true, "warnings": true, "traceback": true,
		"pprint": true, "textwrap": true, "difflib": true, "operator": true,
		"heapq": true, "bisect": true, "array": true, "weakref": true,
		"platform": true, "glob": true, "fnmatch": true, "stat": true,
		"errno": true, "signal": true, "argparse": true, "configparser": true,
		"secrets": true, "hmac": true, "zlib": true, "gzip": true, "zipfile": true, "pickle": true,
	}
	out := make(map[string]bool)
	for _, imp := range facts.Imports {
		rootMod := strings.TrimLeft(strings.TrimSpace(imp.Target), ".")
		if dot := strings.IndexByte(rootMod, '.'); dot > 0 {
			rootMod = rootMod[:dot]
		}
		if pySkip[rootMod] {
			continue
		}
		for _, b := range imp.Bindings {
			if b.LocalName != "" {
				out[b.LocalName] = true
			}
		}
		if imp.Alias != "" {
			out[imp.Alias] = true
		} else if rootMod != "" && !strings.HasPrefix(imp.Target, ".") {
			out[rootMod] = true
		}
	}
	return out
}

func isPythonExternalMockTarget(target string) bool {
	t := strings.ToLower(strings.Trim(strings.TrimSpace(target), `"'`))
	if t == "" {
		return false
	}
	// Strip ` import ...` / ` as ...` tail so `pathlib import Path` or `unittest.mock import MagicMock`
	// inspects ONLY the module path before checking dotted segments!
	if fields := strings.Fields(t); len(fields) > 0 {
		t = fields[0]
	}
	// Check EVERY dotted segment so idiomatic `@patch("myapp.service.requests.get")` is recognized as external!
	for seg := range strings.SplitSeq(t, ".") {
		switch seg {
		case "os", "sys", "time", "datetime", "builtins", "io", "json", "random", "uuid",
			"logging", "pathlib", "shutil", "tempfile", "subprocess", "socket", "ssl", "urllib",
			"http", "smtplib", "email", "mailer", "asyncio", "threading", "multiprocessing",
			"unittest", "mock", "pytest", "types", "typing", "dataclasses", "contextlib",
			"functools", "itertools", "collections", "re", "math", "decimal", "copy",
			"inspect", "importlib", "enum", "abc", "pydantic", "attrs", "freezegun", "responses", "respx",
			"requests", "httpx", "aiohttp", "urllib3", "boto3", "botocore", "stripe",
			"redis", "psycopg", "psycopg2", "asyncpg", "pymongo", "sqlalchemy", "django",
			"flask", "fastapi", "starlette", "celery", "kafka", "pika", "grpc", "db", "cache",
			"openai", "anthropic", "google", "firebase", "twilio", "sendgrid", "sentry_sdk", "open":
			return true
		}
	}
	return false
}

// pyMonkeypatchMocksSUTItself distinguishes legitimate pytest dependency stubbing & transparent spy wrappers
// (`monkeypatch.setattr(gw, "_fetch_broker", fake)` followed by calling real `gw.run_decision_cycle()`,
// direct SUT imports, or CLI/HTTP test harnesses like `runner.invoke` / `client.get`)
// from real SUT sabotage (calling the exact patched method `target.attr(...)` directly OR calling
// ZERO non-patched SUT methods inside the enclosing test function).
func pyMonkeypatchMocksSUTItself(callNode *gts.Node, lang *gts.Language, src []byte, target, attrName string, facts *FileFacts) bool {
	if target == "" {
		return true
	}
	rootObj, _, _ := strings.Cut(target, ".")
	fullTarget := target
	if attrName != "" {
		fullTarget = target + "." + attrName
	}
	var fnNode *gts.Node
	for p := callNode.Parent(); p != nil; p = p.Parent() {
		pt := p.Type(lang)
		if pt == "function_definition" {
			fnNode = p
			break
		}
		if pt == "decorated_definition" {
			if def := p.ChildByFieldName("definition", lang); def != nil && (def.Type(lang) == "function_definition" || def.Type(lang) == "class_definition") {
				fnNode = def
				break
			}
		}
	}
	if fnNode == nil {
		return true // Module-level monkeypatch/patch outside a test function or class: fail closed!
	}

	// Identify the exact replacement argument passed to THIS `monkeypatch.setattr(...)` call
	// so transparent spy verification ONLY trusts delegation inside the actual replacement wrapper!
	var replNode *gts.Node
	replName := ""
	if args := callNode.ChildByFieldName("arguments", lang); args != nil {
		posNodes := collectPyPositionalArgNodes(args, lang)
		if len(posNodes) >= 3 {
			replNode = posNodes[2]
		} else if len(posNodes) == 2 {
			replNode = posNodes[1]
		}
		if replNode != nil && replNode.Type(lang) == "identifier" {
			replName = strings.TrimSpace(replNode.Text(src))
		}
	}

	// Collect locally imported non-external symbols in the test file so calling an imported SUT
	// function or module (`from myapp import checkout; checkout.process()`) while patching a collaborator is recognized.
	localImportSyms := make(map[string]bool)
	if facts != nil {
		for _, imp := range facts.Imports {
			if isPythonExternalMockTarget(imp.Target) {
				continue
			}
			for _, b := range imp.Bindings {
				if b.LocalName != "" && !isPythonExternalMockTarget(b.LocalName) {
					localImportSyms[b.LocalName] = true
				}
			}
			if imp.Alias != "" && !isPythonExternalMockTarget(imp.Alias) {
				localImportSyms[imp.Alias] = true
			}
		}
	}

	// Collect non-mock pytest fixture parameter names (excluding mock_*, mocker, monkeypatch, caplog, tmp_path, etc.)
	// so calling `order_service.checkout(...)` on an injected fixture counts as exercising a real SUT!
	fixtureParams := collectPyTestFixtureParams(fnNode, lang, src)
	targetLeaf := target
	if dot := strings.LastIndexByte(target, '.'); dot >= 0 {
		targetLeaf = target[dot+1:]
	}

	patchedAttrs := make(map[string]bool)
	if attrName != "" {
		patchedAttrs[attrName] = true
	}
	savedOrigVars := make(map[string]bool) // exact `orig = target.attr` for transparent spy detection
	var wrapperNodes []*gts.Node
	if replNode != nil && replNode.Type(lang) == "lambda" {
		wrapperNodes = append(wrapperNodes, replNode)
	}
	calledPatched := false
	calledOther := false

	var walk func(n *gts.Node)
	walk = func(n *gts.Node) {
		if n == nil {
			return
		}
		switch n.Type(lang) {
		case "function_definition":
			if n != fnNode && replName != "" {
				if nm := n.ChildByFieldName("name", lang); nm != nil && strings.TrimSpace(nm.Text(src)) == replName {
					wrapperNodes = append(wrapperNodes, n)
				}
			}
		case "assignment":
			lhs := n.ChildByFieldName("left", lang)
			rhs := n.ChildByFieldName("right", lang)
			if lhs != nil && rhs != nil && lhs.Type(lang) == "identifier" {
				rt := strings.TrimSpace(rhs.Text(src))
				if rt == fullTarget || (attrName != "" && rt == rootObj+"."+attrName) {
					savedOrigVars[strings.TrimSpace(lhs.Text(src))] = true
				}
			}
		case "call":
			if fn := n.ChildByFieldName("function", lang); fn != nil {
				ct := strings.TrimSpace(fn.Text(src))
				if strings.Contains(ct, "monkeypatch.setattr") {
					if args := n.ChildByFieldName("arguments", lang); args != nil {
						posArgs := collectPyPositionalArgs(args, lang, src)
						if len(posArgs) >= 3 {
							t0, a1 := posArgs[0], posArgs[1]
							if t0 == target || t0 == rootObj {
								patchedAttrs[a1] = true
							}
						} else if len(posArgs) == 2 {
							t0 := posArgs[0]
							if dot := strings.LastIndexByte(t0, '.'); dot > 0 {
								objPart, a1 := t0[:dot], t0[dot+1:]
								if objPart == target || strings.HasPrefix(objPart, rootObj+".") || objPart == rootObj {
									patchedAttrs[a1] = true
								}
							}
						}
					}
					return
				}
				ctRoot, ctRest, hasDot := strings.Cut(ct, ".")
				// Match patched target strictly (exact fullTarget, bare attrName, or target/targetLeaf.attrName —
				// NEVER arbitrary `<unrelated_obj>.<attrName>` like `client.get` when patching `store.get`!).
				isDirectPatched := ct == fullTarget ||
					(attrName != "" && (ct == attrName || ct == target+"."+attrName || (targetLeaf != "" && ct == targetLeaf+"."+attrName)))
				if isDirectPatched {
					calledPatched = true
				} else if after, ok := strings.CutPrefix(ct, target+"."); ok {
					meth, _, _ := strings.Cut(after, ".")
					if meth == attrName {
						calledPatched = true
					} else if !patchedAttrs[meth] {
						calledOther = true
					}
				} else if rootObj != target && strings.HasPrefix(ct, rootObj+".") {
					after := strings.TrimPrefix(ct, rootObj+".")
					meth, _, _ := strings.Cut(after, ".")
					if !patchedAttrs[meth] {
						calledOther = true
					}
				} else if ct != target && ct != attrName && localImportSyms[ct] && !patchedAttrs[ct] {
					// Direct call to another locally imported SUT function (e.g. `run_sync()`).
					calledOther = true
				} else if hasDot && localImportSyms[ctRoot] && ctRoot != targetLeaf && ctRoot != target {
					// Module-qualified call to a locally imported SUT (`from myapp import checkout; checkout.process()`).
					calledOther = true
				} else if hasDot && fixtureParams[ctRoot] {
					// Method call on a non-mock pytest fixture parameter (`order_service.checkout(...)`).
					calledOther = true
				} else if hasDot && ctRoot == "self" && !strings.HasPrefix(ctRest, "assert") && ctRest != "skipTest" && strings.Contains(ctRest, ".") {
					// unittest.TestCase SUT call (`self.service.checkout(...)`).
					calledOther = true
				} else if isPythonTestHarnessCall(ct) {
					// CLI / HTTP integration harness (`runner.invoke(...)`, `client.get/post(...)`).
					calledOther = true
				}
			}
		}
		for _, ch := range n.Children() {
			walk(ch)
		}
	}
	walk(fnNode)
	if len(savedOrigVars) > 0 && len(wrapperNodes) > 0 {
		for _, wn := range wrapperNodes {
			if pySubtreeCallsAnyVarLive(wn, lang, src, savedOrigVars) {
				return false // Transparent spy wrapper that genuinely delegates to saved original!
			}
		}
	}
	if calledPatched {
		return true
	}
	return !calledOther
}

func collectPyTestFixtureParams(fnNode *gts.Node, lang *gts.Language, src []byte) map[string]bool {
	out := make(map[string]bool)
	if fnNode == nil || fnNode.Type(lang) != "function_definition" {
		return out
	}
	params := fnNode.ChildByFieldName("parameters", lang)
	if params == nil {
		return out
	}
	for i := range params.NamedChildCount() {
		ch := params.NamedChild(i)
		if ch == nil {
			continue
		}
		var name string
		switch ch.Type(lang) {
		case "identifier":
			name = strings.TrimSpace(ch.Text(src))
		case "typed_parameter", "default_parameter", "typed_default_parameter":
			if id := ch.NamedChild(0); id != nil && id.Type(lang) == "identifier" {
				name = strings.TrimSpace(id.Text(src))
			}
		}
		if name == "" || name == "self" || name == "cls" {
			continue
		}
		low := strings.ToLower(name)
		if strings.HasPrefix(low, "mock") || strings.HasSuffix(low, "_mock") ||
			strings.HasPrefix(low, "fake") || strings.HasPrefix(low, "stub") ||
			strings.HasPrefix(low, "patch") || low == "mocker" || low == "monkeypatch" ||
			low == "caplog" || low == "capsys" || low == "capfd" ||
			low == "tmp_path" || low == "tmpdir" || low == "request" || low == "pytestconfig" {
			continue
		}
		out[name] = true
	}
	return out
}

func collectPyPositionalArgNodes(args *gts.Node, lang *gts.Language) []*gts.Node {
	if args == nil {
		return nil
	}
	n := int(args.NamedChildCount())
	out := make([]*gts.Node, 0, n)
	for i := 0; i < n; i++ {
		ch := args.NamedChild(i)
		if ch == nil || ch.Type(lang) == "keyword_argument" {
			continue
		}
		out = append(out, ch)
	}
	return out
}

// pySubtreeCallsAnyVarLive reports whether root contains a reachable call to any identifier in vars
// (skipping dead `if False:` / `if 0:` branches so trivial spy-bypass stubs cannot hide).
func pySubtreeCallsAnyVarLive(root *gts.Node, lang *gts.Language, src []byte, vars map[string]bool) bool {
	found := false
	var walk func(n *gts.Node)
	walk = func(n *gts.Node) {
		if n == nil || found {
			return
		}
		k := n.Type(lang)
		if k == "if_statement" {
			if cond := n.ChildByFieldName("condition", lang); cond != nil {
				ct := strings.TrimSpace(strings.Trim(cond.Text(src), "()"))
				if ct == "False" || ct == "0" || ct == "None" {
					// Skip dead consequence, still allow else/elif clauses.
					for _, ch := range n.Children() {
						if ch != n.ChildByFieldName("consequence", lang) {
							walk(ch)
						}
					}
					return
				}
			}
		}
		if k == "call" {
			if fn := n.ChildByFieldName("function", lang); fn != nil {
				if vars[strings.TrimSpace(fn.Text(src))] {
					found = true
					return
				}
			}
		}
		for _, ch := range n.Children() {
			walk(ch)
		}
	}
	walk(root)
	return found
}

func isPythonTestHarnessCall(callee string) bool {
	dot := strings.LastIndexByte(callee, '.')
	if dot <= 0 || dot >= len(callee)-1 {
		return false
	}
	recv := callee[:dot]
	if prevDot := strings.LastIndexByte(recv, '.'); prevDot >= 0 {
		recv = recv[prevDot+1:]
	}
	recv = strings.ToLower(strings.TrimSpace(recv))
	meth := strings.ToLower(strings.TrimSpace(callee[dot+1:]))
	if meth == "invoke" {
		switch recv {
		case "runner", "cli_runner", "cli", "app_runner":
			return true
		}
		return false
	}
	switch meth {
	case "get", "post", "put", "delete", "patch", "request":
		switch recv {
		case "client", "test_client", "api_client", "http_client", "async_client", "session", "app", "http":
			return true
		}
	}
	return false
}

// collectPyPositionalArgs extracts trimmed positional arguments from a Python argument_list,
// skipping keyword_argument children (like `raising=False`) so 2-arg dotted setattr stays accurate.
func collectPyPositionalArgs(args *gts.Node, lang *gts.Language, src []byte) []string {
	if args == nil {
		return nil
	}
	n := int(args.NamedChildCount())
	out := make([]string, 0, n)
	for i := 0; i < n; i++ {
		ch := args.NamedChild(i)
		if ch == nil || ch.Type(lang) == "keyword_argument" {
			continue
		}
		out = append(out, strings.Trim(strings.TrimSpace(ch.Text(src)), `"'`))
	}
	return out
}

// isPythonMockSysModulesRHS defaults to true (fail closed against `m = MagicMock(); sys.modules[...] = m`)
// and returns false ONLY when RHS is provably produced by Python's standard `importlib.util.module_from_spec(...)`.
func isPythonMockSysModulesRHS(assignNode *gts.Node, lang *gts.Language, src []byte, rhs string) bool {
	trimmed := strings.TrimSpace(rhs)
	if trimmed == "" {
		return true
	}
	if strings.Contains(trimmed, "module_from_spec") {
		return false
	}
	// Walk enclosing function or module scope to check if `<trimmed> = ...module_from_spec(...)` created a real module.
	for p := assignNode.Parent(); p != nil; p = p.Parent() {
		kind := p.Type(lang)
		if kind == "function_definition" || kind == "module" {
			body := p.Text(src)
			for ln := range strings.SplitSeq(body, "\n") {
				t := strings.TrimSpace(ln)
				if lhs, rhsPart, ok := strings.Cut(t, "="); ok && strings.TrimSpace(lhs) == trimmed && strings.Contains(rhsPart, "module_from_spec") {
					return false
				}
			}
			if kind == "function_definition" {
				break
			}
		}
	}
	return true
}
