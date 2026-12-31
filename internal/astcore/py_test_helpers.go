package astcore

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"

	gts "github.com/odvcencio/gotreesitter"
)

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
			// Allow specific optional-dep / OS / network availability skips, while ALWAYS flagging
			// bare `except:` or broad `except Exception` / `except BaseException` / `except AssertionError`!
			et := cur.Text(src)
			header := et
			if nl := strings.IndexByte(header, '\n'); nl >= 0 {
				header = header[:nl]
			}
			for _, okExc := range []string{
				"ImportError", "ModuleNotFoundError", "FileNotFoundError", "PermissionError",
				"ConnectionError", "ConnectionRefusedError", "TimeoutError", "OSError", "NotImplementedError",
			} {
				if strings.Contains(header, okExc) {
					return true
				}
			}
			return false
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
