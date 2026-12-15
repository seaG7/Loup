package astcore

import (
	"strings"

	gts "github.com/odvcencio/gotreesitter"
)

// extractPyASTRefs walks a Python gotreesitter CST once to capture module-level & function-body calls,
// decorator references (`@Depends(get_db)`), and class inheritance (`class A(Base)` -> EdgeExtends).
func extractPyASTRefs(root *gts.Node, lang *gts.Language, src []byte, facts *FileFacts) {
	if root == nil || lang == nil || facts == nil {
		return
	}
	var rawRefs []SymbolRef
	gts.Walk(root, func(node *gts.Node, _ int) gts.WalkAction {
		k := node.Type(lang)
		ln := int(node.StartPoint().Row) + 1
		switch k {
		case "call":
			fnNode := node.ChildByFieldName("function", lang)
			if fnNode == nil {
				return gts.WalkContinue
			}
			q, name := pyCalleeQualName(fnNode, lang, src)
			if name != "" {
				rawRefs = append(rawRefs, SymbolRef{
					Name:            name,
					Qualifier:       q,
					Kind:            "call",
					EnclosingSymIdx: findEnclosingSymIdx(facts.Symbols, ln),
					Line:            ln,
				})
			}
		case "decorator":
			for _, ch := range node.Children() {
				ck := ch.Type(lang)
				if ck == "identifier" || ck == "attribute" {
					q, name := pyCalleeQualName(ch, lang, src)
					if name != "" {
						rawRefs = append(rawRefs, SymbolRef{
							Name:            name,
							Qualifier:       q,
							Kind:            "call",
							EnclosingSymIdx: findEnclosingSymIdx(facts.Symbols, ln),
							Line:            ln,
						})
					}
				}
			}
		case "class_definition":
			if supers := node.ChildByFieldName("superclasses", lang); supers != nil {
				symIdx := findEnclosingSymIdx(facts.Symbols, ln)
				for _, ch := range supers.Children() {
					ck := ch.Type(lang)
					if ck == "identifier" || ck == "attribute" {
						q, name := pyCalleeQualName(ch, lang, src)
						if name != "" && name != "object" && name != "Exception" && name != "BaseModel" {
							rawRefs = append(rawRefs, SymbolRef{
								Name:            name,
								Qualifier:       q,
								Kind:            "extends",
								EnclosingSymIdx: symIdx,
								Line:            ln,
							})
						}
					}
				}
			}
		}
		return gts.WalkContinue
	})
	facts.Refs = compactSymbolRefs(append(facts.Refs, rawRefs...))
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
			if traitNode != nil {
				tName := strings.TrimSpace(traitNode.Text(src))
				if idx := strings.IndexByte(tName, '<'); idx > 0 {
					tName = tName[:idx]
				}
				if idx := strings.LastIndex(tName, "::"); idx >= 0 {
					tName = tName[idx+2:]
				}
				if tName != "" {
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
