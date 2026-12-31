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
			tc.SkipLine = startLine
		} else if strings.Contains(cond, "process.env") {
			tc.HasCondEnvSkip = true
			if tc.SkipLine == 0 {
				tc.SkipLine = startLine
			}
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
