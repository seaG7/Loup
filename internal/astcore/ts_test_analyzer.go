package astcore

import (
	"crypto/sha256"
	"encoding/hex"
	"path/filepath"
	"strings"
	"unicode/utf8"

	gts "github.com/odvcencio/gotreesitter"
)

func tsSubtreeHasAssert(root *gts.Node, lang *gts.Language, src []byte) bool {
	return countTSASTAssertions(root, lang, src) > 0
}

func tsBlockThrowsOrFails(cb *gts.Node, lang *gts.Language, src []byte) bool {
	if cb == nil {
		return false
	}
	throwsOrFails := false
	gts.Walk(cb, func(n *gts.Node, _ int) gts.WalkAction {
		if n == nil {
			return gts.WalkContinue
		}
		k := n.Type(lang)
		if k == "comment" || k == "string" || k == "function_declaration" || k == "function_expression" || k == "arrow_function" {
			return gts.WalkSkipChildren
		}
		if k == "throw_statement" {
			throwsOrFails = true
			return gts.WalkStop
		}
		if k == "call_expression" {
			if fn := n.ChildByFieldName("function", lang); fn != nil {
				if _, isA, _ := classifyTSCallAST(fn.Text(src)); isA {
					throwsOrFails = true
					return gts.WalkStop
				}
			}
		}
		return gts.WalkContinue
	})
	return throwsOrFails
}

func tsMockIsFullSUTMock(testPath string, callNode *gts.Node, lang *gts.Language, src []byte) bool {
	// Flag relative mocks (`./`, `../`) AND project path-alias mocks (`@/`, `~/`, `#/`) whose stem
	// matches the test's own SUT stem (including multi-dot stems like `checkout.integration.test.ts` -> `checkout`).
	target := firstStringArgAST(callNode, lang, src)
	if target == "" {
		return false
	}
	isLocalOrAlias := strings.HasPrefix(target, "./") || strings.HasPrefix(target, "../") ||
		strings.HasPrefix(target, "@/") || strings.HasPrefix(target, "~/") || strings.HasPrefix(target, "#/")
	if !isLocalOrAlias {
		return false
	}
	if !tsTargetMatchesSUT(testPath, target) {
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

func tsTargetMatchesSUT(testPath, target string) bool {
	tBase := strings.ToLower(filepath.Base(strings.ReplaceAll(target, `\`, "/")))
	tBase = strings.TrimSuffix(tBase, filepath.Ext(tBase))
	if tBase == "" {
		return false
	}
	if tBase == "sut" || tBase == "index" {
		return true
	}
	testBase := strings.ToLower(filepath.Base(strings.ReplaceAll(testPath, `\`, "/")))
	testBase = strings.TrimPrefix(testBase, "test_")
	stem := strings.TrimSuffix(testBase, filepath.Ext(testBase))
	for _, suf := range []string{".test.tsx", ".test.ts", ".test.jsx", ".test.js", ".spec.tsx", ".spec.ts", ".spec.jsx", ".spec.js"} {
		if before, ok := strings.CutSuffix(testBase, suf); ok {
			stem = before
			break
		}
	}
	if tBase == stem {
		return true
	}
	// Multi-dot test stems: `checkout.integration.test.ts` / `checkout.unit.spec.ts` -> primary stem `checkout`!
	if firstSeg, _, hasDot := strings.Cut(stem, "."); hasDot && len(firstSeg) >= 3 && tBase == firstSeg {
		return true
	}
	return false
}

// tsSpyOnHasMockStubChain reports whether `vi.spyOn(sut, 'fn')` is chained with a stubbing method
// (`.mockReturnValue`, `.mockImplementation`, `.mockResolvedValue`, `.mockRejectedValue`, etc.).
func tsSpyOnHasMockStubChain(spyCall *gts.Node, lang *gts.Language, src []byte) bool {
	for cur := spyCall.Parent(); cur != nil; cur = cur.Parent() {
		k := cur.Type(lang)
		if k == "member_expression" {
			if prop := cur.ChildByFieldName("property", lang); prop != nil {
				switch strings.TrimSpace(prop.Text(src)) {
				case "mockReturnValue", "mockReturnValueOnce", "mockResolvedValue", "mockResolvedValueOnce",
					"mockRejectedValue", "mockRejectedValueOnce", "mockImplementation", "mockImplementationOnce":
					return true
				}
			}
			continue
		}
		if k == "call_expression" {
			continue
		}
		break
	}
	return false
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
	switch node.Type(lang) {
	case "interface_declaration":
		return tsInterfaceSignature(node, lang, src)
	case "type_alias_declaration":
		return tsTypeAliasSignature(node, lang, src)
	case "enum_declaration":
		return tsEnumSignature(node, lang, src)
	}
	var body *gts.Node
	if node.Type(lang) == "variable_declarator" {
		if val := node.ChildByFieldName("value", lang); val != nil {
			body = val.ChildByFieldName("body", lang)
		}
	} else {
		body = node.ChildByFieldName("body", lang)
	}
	var txt string
	if body != nil && body.StartByte() > node.StartByte() && int(body.StartByte()) <= len(src) {
		txt = string(src[node.StartByte():body.StartByte()])
	} else {
		txt = node.Text(src)
		if idx := strings.IndexByte(txt, '{'); idx > 0 {
			txt = txt[:idx]
		}
	}
	collapsed := strings.Join(strings.Fields(txt), " ")
	if len(collapsed) > 240 {
		collapsed = collapsed[:240]
	}
	return collapsed
}

func tsStripCommentsCompact(node *gts.Node, lang *gts.Language, src []byte) string {
	if node == nil {
		return ""
	}
	start := int(node.StartByte())
	end := int(node.EndByte())
	if start < 0 || end > len(src) || start >= end {
		return ""
	}
	var comments [][2]int
	gts.Walk(node, func(n *gts.Node, _ int) gts.WalkAction {
		if n == nil {
			return gts.WalkContinue
		}
		if n.Type(lang) == "comment" {
			cs, ce := int(n.StartByte()), int(n.EndByte())
			if cs >= start && ce <= end && cs < ce {
				comments = append(comments, [2]int{cs, ce})
			}
			return gts.WalkSkipChildren
		}
		return gts.WalkContinue
	})
	if len(comments) == 0 {
		return strings.Join(strings.Fields(string(src[start:end])), " ")
	}
	var sb strings.Builder
	cur := start
	for _, c := range comments {
		if c[0] > cur {
			sb.Write(src[cur:c[0]])
			sb.WriteByte(' ')
		}
		if c[1] > cur {
			cur = c[1]
		}
	}
	if cur < end {
		sb.Write(src[cur:end])
	}
	return strings.Join(strings.Fields(sb.String()), " ")
}

func tsInterfaceSignature(node *gts.Node, lang *gts.Language, src []byte) string {
	body := node.ChildByFieldName("body", lang)
	header := ""
	if body != nil && body.StartByte() > node.StartByte() && int(body.StartByte()) <= len(src) {
		header = strings.Join(strings.Fields(string(src[node.StartByte():body.StartByte()])), " ")
	} else {
		header = tsStripCommentsCompact(node, lang, src)
	}
	if body == nil {
		return header
	}
	var members []string
	for i := range body.NamedChildCount() {
		ch := body.NamedChild(i)
		if ch == nil || ch.Type(lang) == "comment" {
			continue
		}
		m := strings.TrimRight(strings.TrimSpace(tsStripCommentsCompact(ch, lang, src)), ";,")
		if m != "" {
			members = append(members, m)
		}
	}
	if len(members) == 0 {
		return header + " {}"
	}
	const maxPreview = 24
	if len(members) <= maxPreview {
		return header + " { " + strings.Join(members, "; ") + " }"
	}
	h := sha256.Sum256([]byte(strings.Join(members, "\n")))
	return header + " { " + strings.Join(members[:maxPreview], "; ") + "; +more[h:" + hex.EncodeToString(h[:4]) + "] }"
}

func tsTypeAliasSignature(node *gts.Node, lang *gts.Language, src []byte) string {
	full := strings.TrimRight(strings.TrimSpace(tsStripCommentsCompact(node, lang, src)), ";")
	if len(full) <= 240 {
		return full
	}
	h := sha256.Sum256([]byte(full))
	cut := 216
	for cut > 0 && !utf8.RuneStart(full[cut]) {
		cut--
	}
	return strings.TrimSpace(full[:cut]) + " ... [h:" + hex.EncodeToString(h[:4]) + "]"
}

func tsEnumSignature(node *gts.Node, lang *gts.Language, src []byte) string {
	body := node.ChildByFieldName("body", lang)
	header := ""
	if body != nil && body.StartByte() > node.StartByte() && int(body.StartByte()) <= len(src) {
		header = strings.Join(strings.Fields(string(src[node.StartByte():body.StartByte()])), " ")
	} else {
		header = tsStripCommentsCompact(node, lang, src)
	}
	if body == nil {
		return header
	}
	var members []string
	for i := range body.NamedChildCount() {
		ch := body.NamedChild(i)
		if ch == nil || ch.Type(lang) == "comment" {
			continue
		}
		m := strings.TrimRight(strings.TrimSpace(tsStripCommentsCompact(ch, lang, src)), ",;")
		if m != "" {
			members = append(members, m)
		}
	}
	if len(members) == 0 {
		return header + " {}"
	}
	const maxPreview = 24
	if len(members) <= maxPreview {
		return header + " { " + strings.Join(members, ", ") + " }"
	}
	h := sha256.Sum256([]byte(strings.Join(members, "\n")))
	return header + " { " + strings.Join(members[:maxPreview], ", ") + ", +more[h:" + hex.EncodeToString(h[:4]) + "] }"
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

func isTSJSTestCall(callee string) bool {
	switch callee {
	case "it", "test", "it.skip", "test.skip", "describe.skip",
		"it.fixme", "test.fixme", "describe.fixme",
		"it.todo", "test.todo", "it.fails", "test.fails", "it.failing", "test.failing",
		"it.skipIf", "test.skipIf", "it.runIf", "test.runIf",
		"it.concurrent", "test.concurrent", "it.concurrent.only", "test.concurrent.only",
		"it.concurrent.skip", "test.concurrent.skip",
		"it.only", "test.only", "describe.only", "fit", "fdescribe", "xit", "xtest", "xdescribe",
		"it.each", "test.each", "it.for", "test.for":
		return true
	}
	return false
}

func analyzeTSJSTestTemplateEachAST(facts *FileFacts, outerCall, tplNode *gts.Node, tagCallee string, startLine, endLine int, lang *gts.Language, src []byte) TestCaseAST {
	tc := analyzeTSJSTestAST(facts, outerCall, tagCallee, startLine, endLine, lang, src)
	// Count non-empty data rows in Jest/Vitest template table (`a | b\n 1 | 2\n 3 | 4` -> rows - 1 header).
	rows := 0
	for ln := range strings.SplitSeq(tplNode.Text(src), "\n") {
		if strings.Contains(ln, "|") && strings.TrimSpace(ln) != "" {
			rows++
		}
	}
	if rows >= 2 {
		tc.SubcaseCount = rows - 1
	}
	return tc
}

func analyzeTSJSTestEachAST(facts *FileFacts, outerCall, innerCall *gts.Node, innerCallee string, startLine, endLine int, lang *gts.Language, src []byte) TestCaseAST {
	tc := analyzeTSJSTestAST(facts, outerCall, innerCallee, startLine, endLine, lang, src)
	if args := innerCall.ChildByFieldName("arguments", lang); args != nil && args.NamedChildCount() > 0 {
		firstArg := args.NamedChild(0)
		if firstArg.Type(lang) == "array" {
			tc.SubcaseCount = firstArg.NamedChildCount()
		} else if firstArg.Type(lang) == "identifier" {
			// Variable-backed `const cases = [...]; test.each(cases)(...)`
			tc.SubcaseCount = resolveTSArrayVarLen(outerCall, strings.TrimSpace(firstArg.Text(src)), lang, src)
		}
	}
	return tc
}

func resolveTSArrayVarLen(fromNode *gts.Node, varName string, lang *gts.Language, src []byte) int {
	if fromNode == nil || varName == "" {
		return 0
	}
	root := fromNode
	for root.Parent() != nil {
		root = root.Parent()
	}
	count := 0
	gts.Walk(root, func(n *gts.Node, _ int) gts.WalkAction {
		if count > 0 {
			return gts.WalkStop
		}
		if n.Type(lang) == "variable_declarator" {
			nm := n.ChildByFieldName("name", lang)
			val := n.ChildByFieldName("value", lang)
			if nm != nil && val != nil && strings.TrimSpace(nm.Text(src)) == varName {
				if val.Type(lang) == "as_expression" || val.Type(lang) == "satisfies_expression" {
					if val.NamedChildCount() > 0 {
						val = val.NamedChild(0)
					}
				}
				if val.Type(lang) == "array" {
					count = val.NamedChildCount()
					return gts.WalkStop
				}
			}
		}
		return gts.WalkContinue
	})
	return count
}

func analyzeTSJSCondSkipAST(facts *FileFacts, outerCall, innerCall *gts.Node, innerCallee string, startLine, endLine int, lang *gts.Language, src []byte) TestCaseAST {
	tc := analyzeTSJSTestAST(facts, outerCall, innerCallee, startLine, endLine, lang, src)
	if args := innerCall.ChildByFieldName("arguments", lang); args != nil && args.NamedChildCount() > 0 {
		cond := strings.TrimSpace(args.NamedChild(0).Text(src))
		if (strings.HasSuffix(innerCallee, ".skipIf") && isTSConstantTrueExpr(cond)) ||
			(strings.HasSuffix(innerCallee, ".runIf") && isTSConstantFalseExpr(cond)) {
			tc.HasUncondSkip = true
		} else if strings.Contains(cond, "process.env") {
			tc.HasCondEnvSkip = true
		}
	}
	return tc
}

func isTSConstantTrueExpr(cond string) bool {
	c := strings.ReplaceAll(strings.ReplaceAll(strings.Trim(strings.TrimSpace(cond), "()"), " ", ""), "\t", "")
	switch c {
	case "true", "!false", "!!true", "1===1", "1==1", "0===0", "0==0", "1<2", "2>1", "1<=2", "2>=1", "1!==2", "1!=2":
		return true
	}
	return false
}

func isTSConstantFalseExpr(cond string) bool {
	c := strings.ReplaceAll(strings.ReplaceAll(strings.Trim(strings.TrimSpace(cond), "()"), " ", ""), "\t", "")
	switch c {
	case "false", "!true", "!!false", "1===2", "1==2", "2<1", "1>2", "1!==1", "1!=1", "0!==0":
		return true
	}
	return false
}

func collectTSProdImportedNames(facts *FileFacts) map[string]bool {
	if facts == nil || len(facts.Imports) == 0 {
		return nil
	}
	out := make(map[string]bool)
	for _, imp := range facts.Imports {
		tgt := strings.TrimSpace(imp.Target)
		if tgt == "" {
			continue
		}
		tl := strings.ToLower(tgt)
		if tl == "vitest" || tl == "jest" || tl == "mocha" || tl == "chai" || tl == "sinon" ||
			tl == "node:test" || tl == "node:assert" || tl == "assert" ||
			strings.HasPrefix(tl, "@testing-library/") || strings.HasPrefix(tl, "@vitest/") ||
			strings.HasPrefix(tl, "@jest/") || strings.HasPrefix(tl, "@types/") ||
			strings.HasPrefix(tl, "@faker-js/") || strings.HasPrefix(tl, "@mswjs/") ||
			strings.HasPrefix(tl, "@sinonjs/") || strings.HasPrefix(tl, "@storybook/") ||
			strings.HasPrefix(tl, "@playwright/") || strings.HasPrefix(tl, "@cypress/") ||
			strings.HasPrefix(tl, "cypress") {
			continue
		}
		isProdImport := strings.HasPrefix(tgt, ".") || strings.HasPrefix(tgt, "@/") || strings.HasPrefix(tgt, "~/") || strings.HasPrefix(tgt, "@")
		if !isProdImport {
			continue
		}
		for _, b := range imp.Bindings {
			if b.LocalName != "" {
				out[b.LocalName] = true
			}
		}
		if imp.Alias != "" {
			out[imp.Alias] = true
		}
	}
	return out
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

	tc := TestCaseAST{
		Name:          name,
		StartLine:     startLine,
		EndLine:       endLine,
		HasOnly:       hasOnly,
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
			}
			// Playwright `test.fixme()` / `test.fixme(true, "...")` / `test.skip()` inside test body
			if n != callNode && (c == "test.fixme" || c == "it.fixme" || c == "test.skip" || c == "it.skip") {
				a := n.ChildByFieldName("arguments", lang)
				if a == nil || a.NamedChildCount() == 0 {
					tc.HasUncondSkip = true
				} else if a0 := a.NamedChild(0); a0 != nil && (a0.Type(lang) == "string" || isTSConstantTrueExpr(a0.Text(src))) {
					tc.HasUncondSkip = true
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
