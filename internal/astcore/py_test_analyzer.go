package astcore

import (
	"crypto/sha256"
	"encoding/hex"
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
			} else if strings.Contains(compact, "mark.skipif") && (strings.Contains(dText, "os.getenv") || strings.Contains(dText, "os.environ")) {
				tc.HasCondEnvSkip = true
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
			if (c == "pytest.skip" || c == "skip" || c == "self.skipTest") {
				if !pyInsideConditionalGuard(n, fnNode, lang, src) {
					tc.HasUncondSkip = true
				} else if pyInsideEnvConditionalGuard(n, fnNode, lang, src) {
					tc.HasCondEnvSkip = true
				}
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

func pyFuncIsAutouseFixture(node *gts.Node, lang *gts.Language, src []byte) bool {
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
			raw := strings.TrimSpace(ch.Text(src))
			low := strings.ToLower(raw)
			if strings.Contains(low, "pytest.fixture") || strings.HasPrefix(low, "@fixture(") || strings.Contains(low, ".fixture(") {
				compact := strings.NewReplacer(" ", "", "\t", "", "\n", "", "\r", "").Replace(raw)
				if strings.Contains(compact, "autouse=True") {
					return true
				}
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
		if n.Type(lang) == "raise_statement" {
			found = true
			return gts.WalkStop
		}
		if n.Type(lang) == "assert_statement" {
			// Tautological `assert True` / `assert 1` inside `except AssertionError:` does NOT propagate failure!
			if !isPyEqualityCheatAST(n, lang, src) {
				found = true
				return gts.WalkStop
			}
		}
		return gts.WalkContinue
	})
	return found
}

func pyInsideEnvConditionalGuard(node, stopNode *gts.Node, lang *gts.Language, src []byte) bool {
	for cur := node.Parent(); cur != nil && cur != stopNode; cur = cur.Parent() {
		if cur.Type(lang) == "if_statement" || cur.Type(lang) == "elif_clause" {
			if cond := cur.ChildByFieldName("condition", lang); cond != nil {
				ct := cond.Text(src)
				if strings.Contains(ct, "os.getenv") || strings.Contains(ct, "os.environ") {
					return true
				}
			}
		}
	}
	return false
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
	if node.Type(lang) == "class_definition" {
		if modelSig := pyStructuredClassSignature(node, lang, src, collapsed); modelSig != "" {
			return modelSig
		}
	}
	if len(collapsed) > 240 {
		collapsed = truncateUTF8Bytes(collapsed, 240)
	}
	return collapsed
}

// pyStructuredClassSignature enriches Python Pydantic BaseModel, @dataclass, TypedDict, NamedTuple,
// and Enum class signatures with their annotated attributes / enum members (up to 24 + SHA-256 tail digest)
// so breaking schema field edits appear directly in External Surface Delta!
func pyStructuredClassSignature(node *gts.Node, lang *gts.Language, src []byte, header string) string {
	hasDataclassDec := false
	var keptDecs []string
	if p := node.Parent(); p != nil && p.Type(lang) == "decorated_definition" {
		for i := range p.NamedChildCount() {
			ch := p.NamedChild(i)
			if ch != nil && ch.Type(lang) == "decorator" {
				dt := strings.Join(strings.Fields(ch.Text(src)), " ")
				low := strings.ToLower(dt)
				if strings.Contains(low, "dataclass") {
					hasDataclassDec = true
					keptDecs = append(keptDecs, dt)
				} else if strings.Contains(low, "model_validator") || strings.Contains(low, "pydantic") {
					keptDecs = append(keptDecs, dt)
				}
			}
		}
	}
	isModelBase := false
	if super := node.ChildByFieldName("superclasses", lang); super != nil {
		st := super.Text(src)
		for _, base := range []string{"BaseModel", "TypedDict", "NamedTuple", "Enum", "IntEnum", "StrEnum", "Flag", "IntFlag", "BaseSettings", "SQLModel"} {
			if strings.Contains(st, base) {
				isModelBase = true
				break
			}
		}
	}
	if !hasDataclassDec && !isModelBase {
		return ""
	}
	body := node.ChildByFieldName("body", lang)
	if body == nil {
		return ""
	}
	var fields []string
	for i := range body.NamedChildCount() {
		stmt := body.NamedChild(i)
		if stmt == nil {
			continue
		}
		if stmt.Type(lang) == "expression_statement" && stmt.NamedChildCount() == 1 {
			stmt = stmt.NamedChild(0)
		}
		if stmt.Type(lang) != "assignment" {
			continue
		}
		left := stmt.ChildByFieldName("left", lang)
		if left == nil || left.Type(lang) != "identifier" {
			continue
		}
		name := strings.TrimSpace(left.Text(src))
		if name == "" || strings.HasPrefix(name, "_") {
			continue
		}
		// Include typed annotations (`email: str`, `nick: Optional[str] = None`) and Enum values (`RED = "red"`)
		hasType := stmt.ChildByFieldName("type", lang) != nil
		if !hasType && !strings.Contains(header, "Enum") && !strings.Contains(header, "Flag") {
			continue
		}
		fTxt := strings.Join(strings.Fields(stmt.Text(src)), " ")
		if len(fTxt) > 96 {
			fTxt = truncateUTF8Bytes(fTxt, 93) + "..."
		}
		fields = append(fields, fTxt)
	}
	prefix := ""
	if len(keptDecs) > 0 {
		prefix = strings.Join(keptDecs, " ") + " "
	}
	hdr := strings.TrimSuffix(header, ":")
	if len(fields) == 0 {
		return prefix + hdr + " {}"
	}
	if len(fields) > 24 {
		tailSum := sha256.Sum256([]byte(strings.Join(fields[24:], "\x00")))
		fields = append(fields[:24:24], "+more[h:"+hex.EncodeToString(tailSum[:4])+"]")
	}
	return prefix + hdr + " { " + strings.Join(fields, "; ") + " }"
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
