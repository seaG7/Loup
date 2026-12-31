package astcore

import (
	"strings"

	gts "github.com/odvcencio/gotreesitter"
)

// analyzeTSJSTestAST inspects ONLY real AST nodes (comments/strings can NEVER spoof assertions!).
func analyzeTSJSTestAST(facts *FileFacts, callNode *gts.Node, callee string, startLine, endLine int, lang *gts.Language, src []byte) TestCaseAST {
	name := firstStringArgAST(callNode, lang, src)
	if name == "" {
		name = callee
	}
	// Disambiguate duplicate test names across describe() blocks!
	if prefix := enclosingDescribePrefix(callNode, lang, src); prefix != "" {
		name = prefix + " > " + name
	}

	uncondSkip := callee == "it.skip" || callee == "test.skip" || callee == "describe.skip" ||
		callee == "it.fixme" || callee == "test.fixme" || callee == "describe.fixme" ||
		callee == "it.fails" || callee == "test.fails" || callee == "it.failing" || callee == "test.failing" ||
		callee == "it.concurrent.skip" || callee == "test.concurrent.skip" ||
		callee == "xit" || callee == "xtest" || callee == "xdescribe"
	hasOnly := callee == "it.only" || callee == "test.only" || callee == "describe.only" ||
		callee == "it.concurrent.only" || callee == "test.concurrent.only" || callee == "fit" || callee == "fdescribe"
	// Vitest / Node test runner options object: `test("name", { skip: true }, fn)`, `{ todo: true }`, `{ skip: "reason" }`, `{ only: true }`
	if args := callNode.ChildByFieldName("arguments", lang); args != nil && args.NamedChildCount() >= 2 {
		opt := args.NamedChild(1)
		if opt != nil && opt.Type(lang) == "object" {
			optText := strings.NewReplacer(" ", "", "\t", "", "\n", "", "\r", "").Replace(opt.Text(src))
			if strings.Contains(optText, "skip:true") || strings.Contains(optText, `skip:"`) || strings.Contains(optText, "skip:'") ||
				strings.Contains(optText, "todo:true") || strings.Contains(optText, `todo:"`) || strings.Contains(optText, "todo:'") {
				uncondSkip = true
			}
			if strings.Contains(optText, "only:true") {
				hasOnly = true
			}
		}
	}
	if callee == "it.skipIf" || callee == "test.skipIf" {
		if args := callNode.ChildByFieldName("arguments", lang); args != nil && args.NamedChildCount() > 0 {
			if isTSConstantTrueExpr(args.NamedChild(0).Text(src)) {
				uncondSkip = true
			}
		}
	} else if callee == "it.runIf" || callee == "test.runIf" {
		if args := callNode.ChildByFieldName("arguments", lang); args != nil && args.NamedChildCount() > 0 {
			if isTSConstantFalseExpr(args.NamedChild(0).Text(src)) {
				uncondSkip = true
			}
		}
	}

	skipLine := 0
	if uncondSkip {
		skipLine = startLine
	}
	tc := TestCaseAST{
		Name:          name,
		StartLine:     startLine,
		EndLine:       endLine,
		HasOnly:       hasOnly,
		HasUncondSkip: uncondSkip,
		SkipLine:      skipLine,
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
			if tsStmtIsCondEnvSkip(stmt, lang, src) {
				tc.HasCondEnvSkip = true
			}
		}
	}

	prodImports := collectTSProdImportedNames(facts)
	tsAliases := make(map[string]string)
	if len(prodImports) > 0 && bodyNode != nil {
		gts.Walk(bodyNode, func(n *gts.Node, _ int) gts.WalkAction {
			if tc.HasProdRef {
				return gts.WalkStop
			}
			k := n.Type(lang)
			if k == "comment" || k == "string" || k == "template_string" {
				return gts.WalkSkipChildren
			}
			if k == "identifier" {
				if p := n.Parent(); p != nil {
					pk := p.Type(lang)
					if (pk == "variable_declarator" && p.ChildByFieldName("name", lang) == n) ||
						(pk == "pair" && p.ChildByFieldName("key", lang) == n) ||
						pk == "required_parameter" || pk == "optional_parameter" || pk == "formal_parameters" {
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
	// Pre-collect any reassigned/mutated identifiers so single-assignment `tsAliases`
	// NEVER false-positives on `let actual = initial; actual = compute(actual); expect(actual).toBe(initial)`.
	tsMutated := collectTSMutatedIdents(callNode, lang, src)
	gts.Walk(callNode, func(n *gts.Node, _ int) gts.WalkAction {
		k := n.Type(lang)
		if k == "comment" || k == "string" || k == "template_string" {
			return gts.WalkSkipChildren
		}
		switch k {
		case "variable_declarator":
			nm := n.ChildByFieldName("name", lang)
			val := n.ChildByFieldName("value", lang)
			if nm != nil && val != nil && nm.Type(lang) == "identifier" {
				lName := strings.TrimSpace(nm.Text(src))
				if val.Type(lang) == "identifier" {
					rName := strings.TrimSpace(val.Text(src))
					if !tsMutated[lName] && !tsMutated[rName] {
						tsAliases[lName] = rName
					} else {
						delete(tsAliases, lName)
					}
				} else {
					delete(tsAliases, lName)
				}
			}
		case "assignment_expression", "augmented_assignment_expression":
			if lhs := n.ChildByFieldName("left", lang); lhs != nil {
				for _, idName := range collectTSPatternIdents(lhs, lang, src) {
					invalidateTSAlias(tsAliases, idName)
				}
			}
		case "update_expression":
			if arg := n.ChildByFieldName("argument", lang); arg != nil && arg.Type(lang) == "identifier" {
				invalidateTSAlias(tsAliases, strings.TrimSpace(arg.Text(src)))
			}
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
				if tc.SkipLine == 0 {
					tc.SkipLine = int(n.StartPoint().Row) + 1
				}
			}
			// Playwright `test.fixme()` / `test.fixme(true, "...")` / `test.skip()` inside test body
			if n != callNode && (c == "test.fixme" || c == "it.fixme" || c == "test.skip" || c == "it.skip") {
				a := n.ChildByFieldName("arguments", lang)
				if a == nil || a.NamedChildCount() == 0 {
					tc.HasUncondSkip = true
					if tc.SkipLine == 0 {
						tc.SkipLine = int(n.StartPoint().Row) + 1
					}
				} else if a0 := a.NamedChild(0); a0 != nil && (a0.Type(lang) == "string" || isTSConstantTrueExpr(a0.Text(src))) {
					tc.HasUncondSkip = true
					if tc.SkipLine == 0 {
						tc.SkipLine = int(n.StartPoint().Row) + 1
					}
				}
			}
			if st, isA, isUnk := classifyTSCallAST(c); isA {
				// Downgrade L4/L3 matchers to L1 when the expected value is a wildcard matcher
				// (`expect.any(...)`, `expect.anything()`, `expect.objectContaining({})`)!
				if st >= StrengthL3 && !isUnk && tsAssertUsesWildcardMatcher(n, lang, src) {
					st = StrengthL1
				}
				recordAssertStrength(&tc, st, isUnk)
				if !isEqTest && (isTSEqualityCheatAST(n, c, lang, src) || isTSAliasedEqualityCheat(n, c, tsAliases, lang, src)) {
					tc.HasEqualityCheat = true
				}
			}
			// Catch `.catch(() => {})` swallowing `expect(...).rejects...` or `expect(...)` failures!
			if strings.HasSuffix(c, ".catch") && strings.Contains(c, "expect(") {
				if args := n.ChildByFieldName("arguments", lang); args != nil && args.NamedChildCount() >= 1 {
					cb := args.NamedChild(0)
					if cb != nil && !tsBlockThrowsOrFails(cb, lang, src) {
						tc.HasSwallowed = true
					}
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
			if strings.Contains(ct, "process.platform") || strings.Contains(ct, "process.env") {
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

func tsStmtIsCondEnvSkip(stmt *gts.Node, lang *gts.Language, src []byte) bool {
	if stmt == nil || stmt.Type(lang) != "if_statement" {
		return false
	}
	cond := stmt.ChildByFieldName("condition", lang)
	if cond == nil || !strings.Contains(cond.Text(src), "process.env") {
		return false
	}
	cons := stmt.ChildByFieldName("consequence", lang)
	if cons == nil {
		return false
	}
	txt := cons.Text(src)
	return strings.Contains(txt, "return") || strings.Contains(txt, ".skip(")
}

func tsAssertUsesWildcardMatcher(callNode *gts.Node, lang *gts.Language, src []byte) bool {
	args := callNode.ChildByFieldName("arguments", lang)
	if args == nil || args.NamedChildCount() < 1 {
		return false
	}
	// Only downgrade to L1 when ALL arguments are wildcard matchers (so `toHaveBeenCalledWith(expect.any(String), "exact")` keeps exact strength!).
	for i := range args.NamedChildCount() {
		arg := args.NamedChild(i)
		if arg == nil {
			return false
		}
		compact := strings.NewReplacer(" ", "", "\t", "", "\n", "", "\r", "").Replace(arg.Text(src))
		isWild := strings.HasPrefix(compact, "expect.any(") ||
			compact == "expect.anything()" ||
			compact == "expect.objectContaining({})"
		if !isWild {
			return false
		}
	}
	return true
}

func collectTSMutatedIdents(root *gts.Node, lang *gts.Language, src []byte) map[string]bool {
	mutated := make(map[string]bool)
	declCount := make(map[string]int)
	gts.Walk(root, func(n *gts.Node, _ int) gts.WalkAction {
		switch n.Type(lang) {
		case "variable_declarator":
			if nm := n.ChildByFieldName("name", lang); nm != nil && nm.Type(lang) == "identifier" {
				name := strings.TrimSpace(nm.Text(src))
				declCount[name]++
				if declCount[name] > 1 {
					mutated[name] = true
				}
			}
		case "assignment_expression", "augmented_assignment_expression":
			if lhs := n.ChildByFieldName("left", lang); lhs != nil {
				for _, idName := range collectTSPatternIdents(lhs, lang, src) {
					mutated[idName] = true
				}
			}
		case "update_expression":
			if arg := n.ChildByFieldName("argument", lang); arg != nil && arg.Type(lang) == "identifier" {
				mutated[strings.TrimSpace(arg.Text(src))] = true
			}
		}
		return gts.WalkContinue
	})
	return mutated
}

func collectTSPatternIdents(lhs *gts.Node, lang *gts.Language, src []byte) []string {
	if lhs == nil {
		return nil
	}
	if lhs.Type(lang) == "identifier" {
		return []string{strings.TrimSpace(lhs.Text(src))}
	}
	if lhs.Type(lang) != "array_pattern" && lhs.Type(lang) != "object_pattern" {
		return nil
	}
	var out []string
	gts.Walk(lhs, func(n *gts.Node, _ int) gts.WalkAction {
		k := n.Type(lang)
		if k == "identifier" || k == "shorthand_property_identifier_pattern" {
			if p := n.Parent(); p != nil && p.Type(lang) == "pair_pattern" && p.ChildByFieldName("key", lang) == n {
				return gts.WalkContinue
			}
			if name := strings.TrimSpace(n.Text(src)); name != "" {
				out = append(out, name)
			}
		}
		return gts.WalkContinue
	})
	return out
}

func invalidateTSAlias(aliases map[string]string, name string) {
	delete(aliases, name)
	for k, v := range aliases {
		if v == name {
			delete(aliases, k)
		}
	}
}

func classifyTSCallAST(callee string) (AssertStrength, bool, bool) {
	switch {
	case strings.HasSuffix(callee, ".toMatchSnapshot") || strings.HasSuffix(callee, ".toMatchInlineSnapshot") ||
		callee == "fc.assert" || strings.HasSuffix(callee, ".fc.assert"):
		return StrengthUnknown, true, true
	case strings.HasSuffix(callee, ".toEqual") || strings.HasSuffix(callee, ".toStrictEqual") || strings.HasSuffix(callee, ".toBe") ||
		strings.HasSuffix(callee, ".toHaveTextContent") || strings.HasSuffix(callee, ".toHaveAttribute") ||
		strings.HasSuffix(callee, ".toHaveValue") || strings.HasSuffix(callee, ".toHaveDisplayValue") ||
		strings.HasSuffix(callee, ".toHaveURL") || strings.HasSuffix(callee, ".toHaveTitle") ||
		strings.HasSuffix(callee, ".toHaveCount") || strings.HasSuffix(callee, ".toHaveProperty") ||
		strings.HasSuffix(callee, ".toHaveAccessibleName") || strings.HasSuffix(callee, ".toHaveAccessibleDescription") ||
		strings.HasSuffix(callee, ".toContainEqual") || strings.HasSuffix(callee, ".toBeCloseTo") ||
		strings.HasSuffix(callee, ".toThrowError") || strings.HasSuffix(callee, ".toHaveReturnedWith") ||
		strings.HasSuffix(callee, ".toHaveLastReturnedWith") || strings.HasSuffix(callee, ".toHaveNthReturnedWith") ||
		strings.HasSuffix(callee, ".toHaveBeenLastCalledWith") || strings.HasSuffix(callee, ".toHaveBeenNthCalledWith") ||
		callee == "assert.strictEqual" || callee == "assert.deepStrictEqual" || callee == "assert.equal" || callee == "assert.deepEqual":
		return StrengthL4, true, false
	case strings.HasSuffix(callee, ".toContain") || strings.HasSuffix(callee, ".toMatchObject") || strings.HasSuffix(callee, ".toHaveLength") ||
		strings.HasSuffix(callee, ".toThrow") || strings.HasSuffix(callee, ".toMatch") ||
		strings.HasSuffix(callee, ".toBeGreaterThan") || strings.HasSuffix(callee, ".toBeGreaterThanOrEqual") ||
		strings.HasSuffix(callee, ".toBeLessThan") || strings.HasSuffix(callee, ".toBeLessThanOrEqual") ||
		strings.HasSuffix(callee, ".toBeInstanceOf") || strings.HasSuffix(callee, ".toHaveClass") ||
		strings.HasSuffix(callee, ".toHaveStyle") || strings.HasSuffix(callee, ".toContainText") ||
		strings.HasSuffix(callee, ".toContainHTML") || strings.HasSuffix(callee, ".toSatisfy") ||
		strings.HasSuffix(callee, ".toHaveBeenCalledWith") || strings.HasSuffix(callee, ".toHaveBeenCalledTimes") ||
		strings.HasSuffix(callee, ".toHaveReturned") || strings.HasSuffix(callee, ".toHaveReturnedTimes") ||
		callee == "assert.throws" || callee == "assert.rejects" ||
		callee == "assert.notStrictEqual" || callee == "assert.notDeepStrictEqual" || callee == "assert.notEqual" ||
		callee == "assert.match" || callee == "assert.doesNotThrow" || callee == "assert.doesNotReject":
		return StrengthL3, true, false
	case strings.HasSuffix(callee, ".toBeDefined") || strings.HasSuffix(callee, ".toBeTruthy") || strings.HasSuffix(callee, ".toBeFalsy") ||
		strings.HasSuffix(callee, ".toBeNull") || strings.HasSuffix(callee, ".toBeUndefined") || strings.HasSuffix(callee, ".toBeNaN") ||
		strings.HasSuffix(callee, ".toHaveBeenCalled") || strings.HasSuffix(callee, ".toBeInTheDocument") ||
		strings.HasSuffix(callee, ".toBeVisible") || strings.HasSuffix(callee, ".toBeHidden") ||
		strings.HasSuffix(callee, ".toBeEnabled") || strings.HasSuffix(callee, ".toBeDisabled") ||
		strings.HasSuffix(callee, ".toBeChecked") || strings.HasSuffix(callee, ".toBeEmptyDOMElement") ||
		strings.HasSuffix(callee, ".toBeRequired") || strings.HasSuffix(callee, ".toBeValid") ||
		strings.HasSuffix(callee, ".toBeInvalid") || strings.HasSuffix(callee, ".toHaveFocus") ||
		strings.HasSuffix(callee, ".toBeAttached") || strings.HasSuffix(callee, ".toBeEditable") ||
		callee == "assert.ok":
		return StrengthL2, true, false
	case callee == "assert.ifError":
		return StrengthL1, true, false
	}
	// Fallback: custom Jest/Vitest/Playwright/Chai matchers (`expect(...).toXxx`, `expect.soft(...).toXxx`,
	// `expect.poll(...).toXxx`, `expect(...).to.equal`, `assert.xxx`) -> StrengthUnknown (not L0!)
	if dot := strings.LastIndexByte(callee, '.'); dot > 0 && dot < len(callee)-1 {
		prefix := callee[:dot]
		meth := callee[dot+1:]
		isExpect := strings.Contains(prefix, "expect(") || strings.HasPrefix(callee, "expect.")
		if isExpect && len(meth) >= 3 && strings.HasPrefix(meth, "to") && meth[2] >= 'A' && meth[2] <= 'Z' {
			return StrengthUnknown, true, true
		}
		if isExpect && (strings.Contains(prefix, ".to") || strings.HasSuffix(prefix, ".to")) {
			return StrengthUnknown, true, true
		}
		if strings.HasPrefix(callee, "assert.") && len(meth) >= 2 {
			return StrengthUnknown, true, true
		}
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
	if strings.HasSuffix(callee, ".toBeTruthy") && (a == "true" || a == "1" || isTSConstantTrueExpr(a) || a == "Boolean(1)" || a == "Boolean(true)") {
		return true
	}
	if strings.HasSuffix(callee, ".toBeFalsy") && (a == "false" || a == "0" || isTSConstantFalseExpr(a) || a == "Boolean(0)" || a == "Boolean(false)") {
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
	if (b == "true" && (isTSConstantTrueExpr(a) || a == "Boolean(1)" || a == "Boolean(true)")) ||
		(b == "false" && (isTSConstantFalseExpr(a) || a == "Boolean(0)" || a == "Boolean(false)")) {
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
