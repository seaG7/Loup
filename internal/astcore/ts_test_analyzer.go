package astcore

import (
	"path/filepath"
	"strings"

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
	// Never flag third-party / external package mocks OR sibling dependencies (`./db`, `../stripe`, `./mailer`)!
	// Only flag relative mocks whose stem matches the test's own SUT stem (e.g. `fee.test.ts` -> `./fee`, `../fee`, `./sut`).
	target := firstStringArgAST(callNode, lang, src)
	if target == "" || (!strings.HasPrefix(target, "./") && !strings.HasPrefix(target, "../")) {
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
	for _, suf := range []string{".test.tsx", ".test.ts", ".test.jsx", ".test.js", ".spec.tsx", ".spec.ts", ".spec.jsx", ".spec.js"} {
		if before, ok := strings.CutSuffix(testBase, suf); ok {
			return tBase == before
		}
	}
	return tBase == strings.TrimSuffix(testBase, filepath.Ext(testBase))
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
