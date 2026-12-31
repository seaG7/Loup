package astcore

import (
	"strings"

	gts "github.com/odvcencio/gotreesitter"
)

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

	// Track skip-line priority (1=condEnv < 2=reasoned < 3=uncond) so higher-severity skips always win!
	skipLinePrio := 0
	recordSkipLine := func(prio, ln int) {
		if ln > 0 && prio > skipLinePrio {
			tc.SkipLine = ln
			skipLinePrio = prio
		}
	}

	inspectPyDecorators := func(defNode *gts.Node) {
		if defNode == nil {
			return
		}
		parent := defNode.Parent()
		if parent == nil || parent.Type(lang) != "decorated_definition" {
			return
		}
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
				recordSkipLine(3, int(ch.StartPoint().Row)+1)
			} else if strings.Contains(compact, "mark.skipif") && (strings.Contains(dText, "os.getenv") || strings.Contains(dText, "os.environ")) {
				tc.HasCondEnvSkip = true
				recordSkipLine(1, int(ch.StartPoint().Row)+1)
			} else if strings.Contains(compact, "mark.xfail") {
				tc.HasReasonedSkip = true
				recordSkipLine(2, int(ch.StartPoint().Row)+1)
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
	inspectPyDecorators(fnNode)
	// Also inherit class-level decorators (`@pytest.mark.skip`, `@unittest.skip`, `@pytest.mark.xfail` on `class TestX:`)!
	for cur := fnNode.Parent(); cur != nil; cur = cur.Parent() {
		if cur.Type(lang) == "class_definition" {
			inspectPyDecorators(cur)
			break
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
			if c == "pytest.skip" || c == "skip" || c == "self.skipTest" {
				if !pyInsideConditionalGuard(n, fnNode, lang, src) {
					tc.HasUncondSkip = true
					recordSkipLine(3, int(n.StartPoint().Row)+1)
				} else if pyInsideEnvConditionalGuard(n, fnNode, lang, src) {
					tc.HasCondEnvSkip = true
					recordSkipLine(1, int(n.StartPoint().Row)+1)
				}
			} else if c == "pytest.xfail" {
				tc.HasReasonedSkip = true
				recordSkipLine(2, int(n.StartPoint().Row)+1)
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
		case "with_statement":
			// Detect `with contextlib.suppress(AssertionError|Exception|BaseException): assert ...` strictly on the
			// with_clause call arguments (NEVER substring-matching the body or HTTPException/MyException)!
			if pyWithClauseSuppressesAssert(n, lang, src) && pySubtreeHasAssert(n, lang, src) {
				tc.HasSwallowed = true
			}
		case "if_statement":
			if cond := n.ChildByFieldName("condition", lang); cond != nil {
				ct := cond.Text(src)
				if strings.Contains(ct, "os.getenv") || strings.Contains(ct, "os.environ") {
					if cons := n.ChildByFieldName("consequence", lang); cons != nil && strings.Contains(cons.Text(src), "return") && !pySubtreeHasAssert(cons, lang, src) {
						tc.HasCondEnvSkip = true
					}
				}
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

func pyWithClauseSuppressesAssert(withNode *gts.Node, lang *gts.Language, src []byte) bool {
	if withNode == nil {
		return false
	}
	found := false
	for i := range withNode.NamedChildCount() {
		ch := withNode.NamedChild(i)
		if ch.Type(lang) == "block" {
			continue // Never scan the with-statement body!
		}
		gts.Walk(ch, func(n *gts.Node, _ int) gts.WalkAction {
			if found {
				return gts.WalkStop
			}
			if n.Type(lang) != "call" {
				return gts.WalkContinue
			}
			fn := n.ChildByFieldName("function", lang)
			if fn == nil {
				return gts.WalkContinue
			}
			callee := strings.TrimSpace(fn.Text(src))
			if callee != "suppress" && !strings.HasSuffix(callee, ".suppress") {
				return gts.WalkContinue
			}
			args := n.ChildByFieldName("arguments", lang)
			if args == nil {
				return gts.WalkContinue
			}
			for j := range args.NamedChildCount() {
				arg := strings.TrimSpace(args.NamedChild(j).Text(src))
				if dot := strings.LastIndexByte(arg, '.'); dot >= 0 {
					arg = arg[dot+1:]
				}
				if arg == "AssertionError" || arg == "Exception" || arg == "BaseException" {
					found = true
					return gts.WalkStop
				}
			}
			return gts.WalkContinue
		})
	}
	return found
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
			if pyComparisonIsSoleWildcard(expr, lang, src) {
				return StrengthL1
			}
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
	// Non-empty collection literals are always truthy (`assert [1]`, `assert (1,)`, `assert {1: 2}`)!
	if (ek == "list" || ek == "tuple" || ek == "dictionary" || ek == "set") && expr.NamedChildCount() > 0 {
		return true
	}
	if ek == "not_operator" {
		t := strings.TrimSpace(expr.Text(src))
		if t == "not False" || t == "not 0" || t == "not None" || t == `not ""` || t == `not ''` {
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
		a := strings.TrimSpace(expr.NamedChild(0).Text(src))
		b := strings.TrimSpace(expr.NamedChild(1).Text(src))
		if strings.Contains(t, "==") || strings.Contains(t, " is ") {
			if a != "" && a == b {
				return true
			}
		}
		if av, okA := evalPySimpleConstInt(expr.NamedChild(0), lang, src); okA {
			if bv, okB := evalPySimpleConstInt(expr.NamedChild(1), lang, src); okB {
				switch {
				case strings.Contains(t, "=="):
					return av == bv
				case strings.Contains(t, "!="):
					return av != bv
				case strings.Contains(t, "<="):
					return av <= bv
				case strings.Contains(t, ">="):
					return av >= bv
				case strings.Contains(t, "<"):
					return av < bv
				case strings.Contains(t, ">"):
					return av > bv
				}
			}
		}
	}
	return false
}

func evalPySimpleConstInt(n *gts.Node, lang *gts.Language, src []byte) (int64, bool) {
	if n == nil {
		return 0, false
	}
	for n.Type(lang) == "parenthesized_expression" && n.NamedChildCount() > 0 {
		n = n.NamedChild(0)
	}
	switch n.Type(lang) {
	case "integer":
		v, err := parsePyIntLit(strings.TrimSpace(n.Text(src)))
		return v, err == nil
	case "unary_operator":
		txt := strings.TrimSpace(n.Text(src))
		if strings.HasPrefix(txt, "-") && n.NamedChildCount() == 1 {
			if v, ok := evalPySimpleConstInt(n.NamedChild(0), lang, src); ok {
				return -v, true
			}
		}
	case "binary_operator":
		if n.NamedChildCount() == 2 {
			lv, okL := evalPySimpleConstInt(n.NamedChild(0), lang, src)
			rv, okR := evalPySimpleConstInt(n.NamedChild(1), lang, src)
			if okL && okR {
				op := n.ChildByFieldName("operator", lang)
				if op != nil {
					switch strings.TrimSpace(op.Text(src)) {
					case "+":
						return lv + rv, true
					case "-":
						return lv - rv, true
					case "*":
						return lv * rv, true
					}
				}
			}
		}
	}
	return 0, false
}

func parsePyIntLit(s string) (int64, error) {
	clean := strings.ReplaceAll(s, "_", "")
	var v int64
	neg := false
	if strings.HasPrefix(clean, "-") {
		neg = true
		clean = clean[1:]
	}
	if clean == "" {
		return 0, errInvalidPyInt
	}
	for i := 0; i < len(clean); i++ {
		if clean[i] < '0' || clean[i] > '9' {
			return 0, errInvalidPyInt
		}
		v = v*10 + int64(clean[i]-'0')
	}
	if neg {
		v = -v
	}
	return v, nil
}

var errInvalidPyInt = &pyIntErr{}

type pyIntErr struct{}

func (*pyIntErr) Error() string { return "invalid py int" }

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
	switch callee {
	case "self.assertEqual", "self.assertIs", "self.assertListEqual", "self.assertDictEqual",
		"self.assertSetEqual", "self.assertSequenceEqual", "self.assertTupleEqual", "self.assertMultiLineEqual":
		if args.NamedChildCount() >= 2 {
			a := strings.TrimSpace(args.NamedChild(0).Text(src))
			b := strings.TrimSpace(args.NamedChild(1).Text(src))
			return a != "" && a == b
		}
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

func pyComparisonIsSoleWildcard(expr *gts.Node, lang *gts.Language, src []byte) bool {
	if expr == nil || expr.NamedChildCount() < 2 {
		return false
	}
	isWildcard := func(n *gts.Node) bool {
		if n == nil {
			return false
		}
		t := strings.TrimSpace(n.Text(src))
		return t == "ANY" || t == "mock.ANY" || t == "unittest.mock.ANY"
	}
	for i := range expr.NamedChildCount() {
		if isWildcard(expr.NamedChild(i)) {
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
