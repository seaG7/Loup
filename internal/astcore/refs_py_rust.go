package astcore

import (
	"strings"

	gts "github.com/odvcencio/gotreesitter"
)

// extractPyASTRefs walks a Python gotreesitter CST once to capture module-level & function-body calls,
// FastAPI `Depends(fn)` / callback value-refs (strictly for known imported/local names -> 0 noise),
// bounded intra-file `varTypes`, decorator references, and class inheritance (`EdgeExtends`).
func extractPyASTRefs(root *gts.Node, lang *gts.Language, src []byte, facts *FileFacts) {
	if root == nil || lang == nil || facts == nil {
		return
	}
	knownNames := make(map[string]bool, len(facts.Imports)*2+len(facts.Symbols))
	for _, imp := range facts.Imports {
		for _, b := range imp.Bindings {
			if !b.IsReExport && b.LocalName != "" {
				knownNames[b.LocalName] = true
			}
		}
	}
	for _, s := range facts.Symbols {
		if s.Name != "" {
			knownNames[s.Name] = true
		}
	}
	impLocals := make(map[string]bool, len(facts.Imports)*2)
	for _, imp := range facts.Imports {
		for _, b := range imp.Bindings {
			if !b.IsReExport && b.LocalName != "" {
				impLocals[b.LocalName] = true
			}
		}
	}
	symIdx := newSymSpanIndex(facts.Symbols)
	varTypes := collectPyLocalVarTypes(root, lang, src, symIdx, facts.Symbols)
	classIdxByName := make(map[string]int16)
	for i, s := range facts.Symbols {
		if s.Kind == "class" && s.Name != "" {
			classIdxByName[s.Name] = int16(i)
		}
	}

	var rawRefs []SymbolRef
	var typeRefs []SymbolRef
	gts.Walk(root, func(node *gts.Node, _ int) gts.WalkAction {
		k := node.Type(lang)
		switch k {
		case "call":
			fnNode := node.ChildByFieldName("function", lang)
			if fnNode == nil {
				return gts.WalkContinue
			}
			ln := int(node.StartPoint().Row) + 1
			q, name := pyCalleeQualName(fnNode, lang, src)
			encIdx := symIdx.find(ln)
			if strings.HasPrefix(q, "self.") {
				resolvedSelf := ""
				if cls := enclosingPyClass(node, lang, src); cls != "" {
					if cIdx, ok := classIdxByName[cls]; ok {
						if ty, ok := varTypes[scopedVarKey{enc: cIdx, name: q}]; ok {
							resolvedSelf = ty
						}
					}
				}
				q = resolvedSelf
			} else if q != "" {
				if ty, ok := varTypes[scopedVarKey{enc: encIdx, name: q}]; ok {
					q = ty
				} else if !impLocals[q] {
					if ty, ok := varTypes[scopedVarKey{enc: -1, name: q}]; ok {
						q = ty
					}
				}
			}
			if name != "" {
				rawRefs = append(rawRefs, SymbolRef{
					Name:            name,
					Qualifier:       q,
					Kind:            "call",
					EnclosingSymIdx: encIdx,
					Line:            ln,
				})
			}
			// Callback / FastAPI Depends(get_current_user) value-refs (strictly for known imported/local names!)
			if args := node.ChildByFieldName("arguments", lang); args != nil && len(knownNames) > 0 {
				for i := range args.NamedChildCount() {
					arg := args.NamedChild(i)
					if arg.Type(lang) == "keyword_argument" {
						arg = arg.ChildByFieldName("value", lang)
						if arg == nil {
							continue
						}
					}
					switch arg.Type(lang) {
					case "identifier":
						nm := strings.TrimSpace(arg.Text(src))
						if knownNames[nm] {
							rawRefs = append(rawRefs, SymbolRef{
								Name:            nm,
								Kind:            "value",
								EnclosingSymIdx: encIdx,
								Line:            int(arg.StartPoint().Row) + 1,
							})
						}
					case "attribute":
						aq, an := pyCalleeQualName(arg, lang, src)
						if aq != "" && an != "" && knownNames[aq] {
							rawRefs = append(rawRefs, SymbolRef{
								Name:            an,
								Qualifier:       aq,
								Kind:            "value",
								EnclosingSymIdx: encIdx,
								Line:            int(arg.StartPoint().Row) + 1,
							})
						}
					}
				}
			}
		case "decorator":
			ln := int(node.StartPoint().Row) + 1
			enclosing := symIdx.find(ln)
			for _, ch := range node.Children() {
				ck := ch.Type(lang)
				if ck == "identifier" || ck == "attribute" {
					q, name := pyCalleeQualName(ch, lang, src)
					if name != "" {
						rawRefs = append(rawRefs, SymbolRef{
							Name:            name,
							Qualifier:       q,
							Kind:            "call",
							EnclosingSymIdx: enclosing,
							Line:            ln,
						})
					}
				}
			}
		case "class_definition":
			if supers := node.ChildByFieldName("superclasses", lang); supers != nil {
				ln := int(node.StartPoint().Row) + 1
				enclosing := symIdx.find(ln)
				for _, ch := range supers.Children() {
					emitPySuperclassRefs(ch, lang, src, enclosing, ln, &rawRefs, &typeRefs)
				}
			}
		case "type":
			// Skip nested `type` nodes (already walked by outermost `type` node!), and collect into
			// `typeRefs` appended AFTER `rawRefs` so calls/extends always have priority under 512-ref cap!
			if p := node.Parent(); p != nil && (p.Type(lang) == "type" || p.Type(lang) == "generic_type" || p.Type(lang) == "union_type" || p.Type(lang) == "subscript") {
				return gts.WalkContinue
			}
			ln := int(node.StartPoint().Row) + 1
			encIdx := symIdx.find(ln)
			emitPyTypeAnnotationRefs(node, lang, src, encIdx, ln, &typeRefs)
			return gts.WalkSkipChildren
		}
		return gts.WalkContinue
	})
	rawRefs = append(rawRefs, typeRefs...)
	facts.Refs = compactSymbolRefs(append(facts.Refs, rawRefs...))
}

func emitPySuperclassRefs(ch *gts.Node, lang *gts.Language, src []byte, enclosing int16, ln int, rawRefs, typeRefs *[]SymbolRef) {
	if ch == nil {
		return
	}
	switch ch.Type(lang) {
	case "identifier", "attribute":
		q, name := pyCalleeQualName(ch, lang, src)
		if name != "" && !isPyBuiltinSuperOrType(name) {
			*rawRefs = append(*rawRefs, SymbolRef{
				Name:            name,
				Qualifier:       q,
				Kind:            "extends",
				EnclosingSymIdx: enclosing,
				Line:            ln,
			})
		}
	case "subscript":
		// Unwrap `class OrderRepo(BaseRepo[Order]):` -> extends `BaseRepo` + type ref `Order`!
		if val := ch.ChildByFieldName("value", lang); val != nil {
			emitPySuperclassRefs(val, lang, src, enclosing, ln, rawRefs, typeRefs)
		}
		for i := range ch.NamedChildCount() {
			sub := ch.NamedChild(i)
			if sub != nil && sub != ch.ChildByFieldName("value", lang) {
				emitPyTypeAnnotationRefs(sub, lang, src, enclosing, ln, typeRefs)
			}
		}
	}
}

func emitPyTypeAnnotationRefs(node *gts.Node, lang *gts.Language, src []byte, encIdx int16, ln int, rawRefs *[]SymbolRef) {
	if node == nil {
		return
	}
	gts.Walk(node, func(n *gts.Node, _ int) gts.WalkAction {
		if n == nil {
			return gts.WalkSkipChildren
		}
		switch n.Type(lang) {
		case "attribute":
			q, name := pyCalleeQualName(n, lang, src)
			if len(name) >= 2 && name[0] >= 'A' && name[0] <= 'Z' && !isPyBuiltinSuperOrType(name) {
				*rawRefs = append(*rawRefs, SymbolRef{
					Name:            name,
					Qualifier:       q,
					Kind:            "type",
					EnclosingSymIdx: encIdx,
					Line:            ln,
				})
			}
			return gts.WalkSkipChildren
		case "identifier":
			name := strings.TrimSpace(n.Text(src))
			if len(name) >= 2 && name[0] >= 'A' && name[0] <= 'Z' && !isPyBuiltinSuperOrType(name) {
				*rawRefs = append(*rawRefs, SymbolRef{
					Name:            name,
					Kind:            "type",
					EnclosingSymIdx: encIdx,
					Line:            ln,
				})
			}
		}
		return gts.WalkContinue
	})
}

func isPyBuiltinSuperOrType(name string) bool {
	switch name {
	case "object", "Exception", "BaseException", "ValueError", "TypeError", "KeyError", "RuntimeError",
		"BaseModel", "Enum", "IntEnum", "StrEnum", "ABC", "ABCMeta", "Protocol", "Generic",
		"Optional", "Union", "List", "Dict", "Set", "FrozenSet", "Tuple", "Any", "Callable",
		"Sequence", "MutableSequence", "Mapping", "MutableMapping", "Iterable", "Iterator", "AsyncIterator",
		"Generator", "AsyncGenerator", "Awaitable", "Coroutine", "ClassVar", "Final", "Literal",
		"Annotated", "Type", "TypeVar", "ParamSpec", "TypeAlias", "TypedDict", "NamedTuple",
		"Self", "Never", "NoReturn", "None", "True", "False", "Path", "UUID", "Decimal",
		"Pattern", "Match", "IO", "TextIO", "BinaryIO", "Collection", "Container", "Sized", "Hashable":
		return true
	}
	return false
}

func isInsidePyTypeChecking(node *gts.Node, lang *gts.Language, src []byte) bool {
	for cur := node.Parent(); cur != nil; cur = cur.Parent() {
		if cur.Type(lang) == "else_clause" || cur.Type(lang) == "elif_clause" {
			return false
		}
		if cur.Type(lang) == "if_statement" {
			if cond := cur.ChildByFieldName("condition", lang); cond != nil {
				if strings.Contains(cond.Text(src), "TYPE_CHECKING") {
					return true
				}
			}
		}
	}
	return false
}

// markPyInitReExports marks `from ... import Sym` bindings inside `__init__.py` as package re-exports
// (strictly respecting `__all__ = [...]` when defined!).
func markPyInitReExports(root *gts.Node, lang *gts.Language, src []byte, facts *FileFacts) {
	if facts == nil || !strings.HasSuffix(strings.ToLower(facts.Path), "/__init__.py") && strings.ToLower(facts.Path) != "__init__.py" {
		return
	}
	var allNames map[string]bool
	gts.Walk(root, func(n *gts.Node, _ int) gts.WalkAction {
		if n.Type(lang) == "assignment" {
			lhs := n.ChildByFieldName("left", lang)
			rhs := n.ChildByFieldName("right", lang)
			if lhs != nil && rhs != nil && strings.TrimSpace(lhs.Text(src)) == "__all__" {
				allNames = make(map[string]bool)
				for _, lit := range collectASTStringLiterals(rhs, lang, src) {
					allNames[lit] = true
				}
				return gts.WalkStop
			}
		}
		return gts.WalkContinue
	})
	for i := range facts.Imports {
		for j := range facts.Imports[i].Bindings {
			b := &facts.Imports[i].Bindings[j]
			if b.IsNamespace && b.ImportedName == "*" {
				b.IsReExport = true
				continue
			}
			if b.LocalName != "" && !strings.HasPrefix(b.LocalName, "_") {
				if allNames == nil || allNames[b.LocalName] {
					b.IsReExport = true
				}
			}
		}
	}
}

// collectPyLocalVarTypes builds a function-scoped & class-attr-scoped bounded map of `svc = BillingService()`,
// `svc: BillingService`, `self.svc = BillingService()`, and class-body `svc: BillingService` annotations
// so both `svc.charge()` and `self.svc.charge()` resolve cleanly without cross-class/function shadowing.
func collectPyLocalVarTypes(root *gts.Node, lang *gts.Language, src []byte, symIdx symSpanIndex, syms []SymbolDecl) map[scopedVarKey]string {
	out := make(map[scopedVarKey]string)
	classIdxByName := make(map[string]int16)
	for i, s := range syms {
		if s.Kind == "class" && s.Name != "" {
			classIdxByName[s.Name] = int16(i)
		}
	}
	gts.Walk(root, func(n *gts.Node, _ int) gts.WalkAction {
		if len(out) >= 128 {
			return gts.WalkStop
		}
		switch n.Type(lang) {
		case "assignment":
			lhs := n.ChildByFieldName("left", lang)
			rhs := n.ChildByFieldName("right", lang)
			if lhs != nil && lhs.Type(lang) == "identifier" {
				vName := strings.TrimSpace(lhs.Text(src))
				enc := symIdx.find(int(n.StartPoint().Row) + 1)
				// Class-body attribute type annotation (`class Order: pricing: PricingService`)
				isClassBodyAttr := false
				var classIdx int16 = -1
				if cls := enclosingPyClass(n, lang, src); cls != "" {
					if cIdx, ok := classIdxByName[cls]; ok && enc == cIdx {
						isClassBodyAttr = true
						classIdx = cIdx
					}
				}
				if tyNode := n.ChildByFieldName("type", lang); tyNode != nil {
					if ty := extractPySimpleTypeName(tyNode.Text(src)); ty != "" {
						out[scopedVarKey{enc: enc, name: vName}] = ty
						if isClassBodyAttr {
							out[scopedVarKey{enc: classIdx, name: "self." + vName}] = ty
						}
						return gts.WalkContinue
					}
				}
				if rhs != nil && rhs.Type(lang) == "call" {
					if fn := rhs.ChildByFieldName("function", lang); fn != nil {
						if _, cName := pyCalleeQualName(fn, lang, src); len(cName) >= 2 && cName[0] >= 'A' && cName[0] <= 'Z' {
							out[scopedVarKey{enc: enc, name: vName}] = cName
							if isClassBodyAttr {
								out[scopedVarKey{enc: classIdx, name: "self." + vName}] = cName
							}
						}
					}
				}
			} else if lhs != nil && lhs.Type(lang) == "attribute" {
				// `self.<attr> = ClassName(...)` or `self.<attr>: ClassName = ...` inside `__init__`/methods
				obj := lhs.ChildByFieldName("object", lang)
				attr := lhs.ChildByFieldName("attribute", lang)
				if obj != nil && attr != nil && strings.TrimSpace(obj.Text(src)) == "self" {
					if cls := enclosingPyClass(n, lang, src); cls != "" {
						if cIdx, ok := classIdxByName[cls]; ok {
							attrKey := "self." + strings.TrimSpace(attr.Text(src))
							if tyNode := n.ChildByFieldName("type", lang); tyNode != nil {
								if ty := extractPySimpleTypeName(tyNode.Text(src)); ty != "" {
									out[scopedVarKey{enc: cIdx, name: attrKey}] = ty
									return gts.WalkContinue
								}
							}
							if rhs != nil && rhs.Type(lang) == "call" {
								if fn := rhs.ChildByFieldName("function", lang); fn != nil {
									if _, cName := pyCalleeQualName(fn, lang, src); len(cName) >= 2 && cName[0] >= 'A' && cName[0] <= 'Z' {
										out[scopedVarKey{enc: cIdx, name: attrKey}] = cName
									}
								}
							}
						}
					}
				}
			}
		case "typed_parameter", "typed_default_parameter":
			var vName string
			for i := range n.NamedChildCount() {
				if ch := n.NamedChild(i); ch.Type(lang) == "identifier" {
					vName = strings.TrimSpace(ch.Text(src))
					break
				}
			}
			if tyNode := n.ChildByFieldName("type", lang); vName != "" && tyNode != nil {
				if ty := extractPySimpleTypeName(tyNode.Text(src)); ty != "" {
					enc := symIdx.find(int(n.StartPoint().Row) + 1)
					out[scopedVarKey{enc: enc, name: vName}] = ty
				}
			}
		}
		return gts.WalkContinue
	})
	return out
}

func extractPySimpleTypeName(raw string) string {
	s := strings.TrimSpace(raw)
	if idx := strings.IndexAny(s, "[| "); idx > 0 {
		s = strings.TrimSpace(s[:idx])
	}
	if dot := strings.LastIndexByte(s, '.'); dot >= 0 && dot+1 < len(s) {
		s = s[dot+1:]
	}
	if len(s) >= 2 && s[0] >= 'A' && s[0] <= 'Z' {
		return s
	}
	return ""
}

func pyCalleeQualName(fnNode *gts.Node, lang *gts.Language, src []byte) (qual, name string) {
	switch fnNode.Type(lang) {
	case "identifier":
		return "", strings.TrimSpace(fnNode.Text(src))
	case "attribute":
		obj := fnNode.ChildByFieldName("object", lang)
		attr := fnNode.ChildByFieldName("attribute", lang)
		if attr != nil {
			q := ""
			if obj != nil {
				if obj.Type(lang) == "attribute" {
					innerObj := obj.ChildByFieldName("object", lang)
					innerAttr := obj.ChildByFieldName("attribute", lang)
					if innerObj != nil && innerAttr != nil && strings.TrimSpace(innerObj.Text(src)) == "self" {
						return "self." + strings.TrimSpace(innerAttr.Text(src)), strings.TrimSpace(attr.Text(src))
					}
				}
				q = strings.TrimSpace(obj.Text(src))
				if q == "self" || q == "cls" {
					q = ""
				}
			}
			return q, strings.TrimSpace(attr.Text(src))
		}
	}
	return "", ""
}

// extractRustASTRefs walks a Rust gotreesitter CST once to capture calls, scoped calls (`mod::fn`),
// macro invocations, and `impl Trait for Type` inheritance (`EdgeExtends`).
func extractRustASTRefs(root *gts.Node, lang *gts.Language, src []byte, facts *FileFacts) {
	if root == nil || lang == nil || facts == nil {
		return
	}
	var rawRefs []SymbolRef
	gts.Walk(root, func(node *gts.Node, _ int) gts.WalkAction {
		k := node.Type(lang)
		ln := int(node.StartPoint().Row) + 1
		switch k {
		case "call_expression":
			fnNode := node.ChildByFieldName("function", lang)
			if fnNode == nil {
				return gts.WalkContinue
			}
			q, name := rustCalleeQualName(fnNode, lang, src)
			if name != "" {
				rawRefs = append(rawRefs, SymbolRef{
					Name:            name,
					Qualifier:       q,
					Kind:            "call",
					EnclosingSymIdx: findEnclosingSymIdx(facts.Symbols, ln),
					Line:            ln,
				})
			}
		case "impl_item":
			traitNode := node.ChildByFieldName("trait", lang)
			typeNode := node.ChildByFieldName("type", lang)
			if traitNode != nil {
				tName := normalizeRustImplTypePath(traitNode.Text(src))
				implName := ""
				if typeNode != nil {
					implName = normalizeRustImplTypePath(typeNode.Text(src))
				}
				if tName != "" && implName != "" {
					// Emit `di_implements` carrying (Qualifier=implStruct, Name=trait) so symbol_edges
					// resolves `MyStruct` -> `Trait` directly via EdgeExtends even when `impl` is top-level!
					rawRefs = append(rawRefs, SymbolRef{
						Name:            tName,
						Qualifier:       implName,
						Kind:            "di_implements",
						EnclosingSymIdx: findEnclosingSymIdx(facts.Symbols, ln),
						Line:            ln,
					})
				} else if tName != "" {
					rawRefs = append(rawRefs, SymbolRef{
						Name:            tName,
						Kind:            "implements",
						EnclosingSymIdx: findEnclosingSymIdx(facts.Symbols, ln),
						Line:            ln,
					})
				}
			}
		}
		return gts.WalkContinue
	})
	facts.Refs = compactSymbolRefs(append(facts.Refs, rawRefs...))
}

func normalizeRustImplTypePath(raw string) string {
	s := strings.TrimSpace(raw)
	for strings.HasPrefix(s, "&") || strings.HasPrefix(s, "'") || strings.HasPrefix(s, "mut ") {
		if strings.HasPrefix(s, "&") {
			s = strings.TrimSpace(strings.TrimPrefix(s, "&"))
			continue
		}
		if strings.HasPrefix(s, "'") {
			// Strip Rust lifetime token (`'a`, `'static`) before `mut` / type name!
			if sp := strings.IndexAny(s, " \t"); sp > 0 {
				s = strings.TrimSpace(s[sp+1:])
				continue
			}
			break
		}
		if strings.HasPrefix(s, "mut ") {
			s = strings.TrimSpace(strings.TrimPrefix(s, "mut "))
		}
	}
	if idx := strings.IndexByte(s, '<'); idx > 0 {
		s = s[:idx]
	}
	s = strings.TrimSpace(s)
	// Keep at most `mod::Type` for scoped traits (stripping crate::/self::/super::), or bare `Type`.
	for _, pref := range []string{"crate::", "self::", "super::"} {
		for strings.HasPrefix(s, pref) {
			s = strings.TrimPrefix(s, pref)
		}
	}
	if parts := strings.Split(s, "::"); len(parts) > 2 {
		s = parts[len(parts)-2] + "::" + parts[len(parts)-1]
	}
	return strings.TrimSpace(s)
}

func rustCalleeQualName(fnNode *gts.Node, lang *gts.Language, src []byte) (qual, name string) {
	switch fnNode.Type(lang) {
	case "identifier":
		return "", strings.TrimSpace(fnNode.Text(src))
	case "scoped_identifier":
		pathNode := fnNode.ChildByFieldName("path", lang)
		nameNode := fnNode.ChildByFieldName("name", lang)
		if nameNode != nil {
			q := ""
			if pathNode != nil {
				q = strings.TrimSpace(pathNode.Text(src))
			}
			return q, strings.TrimSpace(nameNode.Text(src))
		}
	case "field_expression":
		valNode := fnNode.ChildByFieldName("value", lang)
		fieldNode := fnNode.ChildByFieldName("field", lang)
		if fieldNode != nil {
			q := ""
			if valNode != nil {
				q = strings.TrimSpace(valNode.Text(src))
				if q == "self" {
					q = ""
				}
			}
			return q, strings.TrimSpace(fieldNode.Text(src))
		}
	}
	return "", ""
}

// extractPyDocstring extracts the first-line summary of a Python function/class body docstring.
func extractPyDocstring(node *gts.Node, lang *gts.Language, src []byte) string {
	body := node.ChildByFieldName("body", lang)
	if body == nil {
		for i := range node.NamedChildCount() {
			if ch := node.NamedChild(i); ch != nil && ch.Type(lang) == "block" {
				body = ch
				break
			}
		}
	}
	if body == nil || body.NamedChildCount() == 0 {
		return ""
	}
	first := body.NamedChild(0)
	if first == nil {
		return ""
	}
	if first.Type(lang) == "expression_statement" && first.NamedChildCount() > 0 {
		first = first.NamedChild(0)
	}
	fk := first.Type(lang)
	if fk != "string" && fk != "concatenated_string" {
		return ""
	}
	raw := strings.TrimSpace(first.Text(src))
	raw = strings.TrimLeft(raw, "rRuUfFbB")
	raw = strings.TrimPrefix(strings.TrimPrefix(raw, `"""`), `'''`)
	raw = strings.TrimSuffix(strings.TrimSuffix(raw, `"""`), `'''`)
	raw = strings.Trim(raw, `"'`)
	for line := range strings.SplitSeq(raw, "\n") {
		if t := strings.TrimSpace(line); t != "" {
			return t
		}
	}
	return ""
}
