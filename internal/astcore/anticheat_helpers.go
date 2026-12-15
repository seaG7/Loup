package astcore

import (
	"strings"

	gts "github.com/odvcencio/gotreesitter"
)

func resolveAliasChain(name string, aliases map[string]string) string {
	cur := strings.TrimSpace(name)
	for range 4 {
		next, ok := aliases[cur]
		if !ok || next == "" || next == cur {
			break
		}
		cur = next
	}
	return cur
}

// pyTargetMatchesLocalImport checks whether a mocked Python object/target (e.g. `billing.charge`)
// refers to a non-stdlib locally imported module/symbol in `facts.Imports`.
func pyTargetMatchesLocalImport(target string, facts *FileFacts) bool {
	if target == "" || facts == nil {
		return false
	}
	root := target
	if before, _, ok := strings.Cut(root, "."); ok {
		root = before
	}
	root = strings.TrimSpace(root)
	if root == "" || isPythonExternalMockTarget(root) {
		return false
	}
	for _, imp := range facts.Imports {
		for _, b := range imp.Bindings {
			if b.LocalName == root && !isPythonExternalMockTarget(imp.Target) {
				return true
			}
		}
		// Match `import billing` or `from app import billing`
		if imp.Target == root || strings.HasSuffix(imp.Target, "."+root) || strings.HasSuffix(imp.Target, " "+root) {
			if !isPythonExternalMockTarget(imp.Target) {
				return true
			}
		}
	}
	return false
}

// tsSpyTargetIsLocalSUT reports whether `vi.spyOn(targetObj, ...)` targets an identifier bound from
// a relative local import (`./...` or `../...`) rather than an external/global mock object.
func tsSpyTargetIsLocalSUT(targetObj string, facts *FileFacts) bool {
	if targetObj == "" || facts == nil {
		return false
	}
	root := targetObj
	if before, _, ok := strings.Cut(root, "."); ok {
		root = before
	}
	root = strings.TrimSpace(root)
	if root == "" || root == "console" || root == "window" || root == "global" || root == "globalThis" || root == "process" || root == "Date" || root == "Math" {
		return false
	}
	for _, imp := range facts.Imports {
		if !strings.HasPrefix(imp.Target, "./") && !strings.HasPrefix(imp.Target, "../") && !strings.HasPrefix(imp.Target, "@/") {
			continue
		}
		for _, b := range imp.Bindings {
			if b.LocalName == root {
				return true
			}
		}
	}
	return false
}

func isPyAliasedEqualityCheat(assertNode *gts.Node, aliases map[string]string, lang *gts.Language, src []byte) bool {
	if len(aliases) == 0 || assertNode == nil || assertNode.NamedChildCount() == 0 {
		return false
	}
	expr := assertNode.NamedChild(0)
	if expr.Type(lang) != "comparison_operator" || expr.NamedChildCount() < 2 {
		return false
	}
	if !strings.Contains(expr.Text(src), "==") {
		return false
	}
	lhs := resolveAliasChain(expr.NamedChild(0).Text(src), aliases)
	rhs := resolveAliasChain(expr.NamedChild(1).Text(src), aliases)
	return lhs != "" && lhs == rhs
}

func isTSAliasedEqualityCheat(callNode *gts.Node, callee string, aliases map[string]string, lang *gts.Language, src []byte) bool {
	if len(aliases) == 0 || callNode == nil || strings.Contains(callee, ".not.") {
		return false
	}
	if !(strings.HasSuffix(callee, ".toBe") || strings.HasSuffix(callee, ".toEqual") || strings.HasSuffix(callee, ".toStrictEqual")) {
		return false
	}
	// expect(actual).toBe(expected) -> callNode's function is member_expression `expect(actual).toBe`
	fn := callNode.ChildByFieldName("function", lang)
	if fn == nil || fn.Type(lang) != "member_expression" {
		return false
	}
	obj := fn.ChildByFieldName("object", lang)
	if obj == nil || obj.Type(lang) != "call_expression" {
		return false
	}
	expArgs := obj.ChildByFieldName("arguments", lang)
	matArgs := callNode.ChildByFieldName("arguments", lang)
	if expArgs == nil || matArgs == nil || expArgs.NamedChildCount() < 1 || matArgs.NamedChildCount() < 1 {
		return false
	}
	lhs := resolveAliasChain(expArgs.NamedChild(0).Text(src), aliases)
	rhs := resolveAliasChain(matArgs.NamedChild(0).Text(src), aliases)
	return lhs != "" && lhs == rhs
}

func isRustAliasedEqualityCheat(macroNode *gts.Node, shortMac string, aliases map[string]string, lang *gts.Language, src []byte) bool {
	if len(aliases) == 0 || (shortMac != "assert_eq" && shortMac != "debug_assert_eq") {
		return false
	}
	txt := macroNode.Text(src)
	open := strings.IndexByte(txt, '(')
	closeIdx := strings.LastIndexByte(txt, ')')
	if open < 0 || closeIdx <= open {
		return false
	}
	args := splitTopLevelArgs(txt[open+1 : closeIdx])
	if len(args) < 2 {
		return false
	}
	lhs := resolveAliasChain(strings.TrimPrefix(strings.TrimSpace(args[0]), "&"), aliases)
	rhs := resolveAliasChain(strings.TrimPrefix(strings.TrimSpace(args[1]), "&"), aliases)
	return lhs != "" && lhs == rhs
}

func countRustHelperFailCalls(fnNode *gts.Node, lang *gts.Language, src []byte) int {
	cnt := 0
	gts.Walk(fnNode, func(n *gts.Node, _ int) gts.WalkAction {
		if n.Type(lang) == "macro_invocation" {
			if mac := n.ChildByFieldName("macro", lang); mac != nil {
				m := mac.Text(src)
				if idx := strings.LastIndex(m, "::"); idx >= 0 {
					m = m[idx+2:]
				}
				switch m {
				case "assert", "assert_eq", "assert_ne", "debug_assert", "debug_assert_eq", "debug_assert_ne", "panic", "unreachable":
					cnt++
				}
			}
		}
		return gts.WalkContinue
	})
	return cnt
}
