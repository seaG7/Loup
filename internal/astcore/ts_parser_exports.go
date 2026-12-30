package astcore

import (
	"strings"

	gts "github.com/odvcencio/gotreesitter"
)

func countTSASTAssertions(root *gts.Node, lang *gts.Language, src []byte) int {
	n := 0
	gts.Walk(root, func(node *gts.Node, _ int) gts.WalkAction {
		k := node.Type(lang)
		if k == "comment" || k == "string" {
			return gts.WalkSkipChildren
		}
		if k == "throw_statement" {
			n++
		} else if k == "call_expression" {
			if fn := node.ChildByFieldName("function", lang); fn != nil {
				if _, isA, _ := classifyTSCallAST(fn.Text(src)); isA {
					n++
				}
			}
		}
		return gts.WalkContinue
	})
	return n
}

func enclosingTSClass(node *gts.Node, lang *gts.Language) *gts.Node {
	for cur := node.Parent(); cur != nil; cur = cur.Parent() {
		t := cur.Type(lang)
		if t == "class_declaration" || t == "abstract_class_declaration" {
			return cur
		}
		if t == "program" || t == "function_declaration" || t == "arrow_function" {
			return nil
		}
	}
	return nil
}

func isTSPrivateOrProtectedMethod(node *gts.Node, lang *gts.Language, src []byte) bool {
	for _, ch := range node.Children() {
		if ch.Type(lang) == "accessibility_modifier" {
			mod := strings.TrimSpace(ch.Text(src))
			if mod == "private" || mod == "protected" {
				return true
			}
		}
	}
	return false
}

func hasTSChildKind(node *gts.Node, lang *gts.Language, want string) bool {
	for i := range node.NamedChildCount() {
		if ch := node.NamedChild(i); ch != nil && ch.Type(lang) == want {
			return true
		}
	}
	return false
}

func tsBareDefaultIdentExportName(node *gts.Node, lang *gts.Language, src []byte) string {
	var found string
	for i := range node.NamedChildCount() {
		ch := node.NamedChild(i)
		if ch == nil || ch.Type(lang) == "comment" {
			continue
		}
		if ch.Type(lang) != "identifier" || found != "" {
			return ""
		}
		found = strings.TrimSpace(ch.Text(src))
	}
	return found
}

func isTSDefaultExport(node *gts.Node, lang *gts.Language, src []byte) bool {
	p := node.Parent()
	if p == nil || p.Type(lang) != "export_statement" {
		return false
	}
	for i := range p.ChildCount() {
		ch := p.Child(i)
		if ch != nil && ch.Text(src) == "default" {
			return true
		}
	}
	return false
}

func extractCJSRequireBindings(callNode *gts.Node, lang *gts.Language, src []byte) []ImportBinding {
	p := callNode.Parent()
	if p == nil || p.Type(lang) != "variable_declarator" {
		return nil
	}
	nm := p.ChildByFieldName("name", lang)
	if nm == nil {
		return nil
	}
	switch nm.Type(lang) {
	case "identifier":
		if id := strings.TrimSpace(nm.Text(src)); id != "" {
			return []ImportBinding{{LocalName: id, ImportedName: "*", IsNamespace: true}}
		}
	case "object_pattern":
		var out []ImportBinding
		for i := range nm.NamedChildCount() {
			ch := nm.NamedChild(i)
			switch ch.Type(lang) {
			case "shorthand_property_identifier_pattern":
				if id := strings.TrimSpace(ch.Text(src)); id != "" {
					out = append(out, ImportBinding{LocalName: id, ImportedName: id})
				}
			case "pair_pattern":
				k := ch.ChildByFieldName("key", lang)
				v := ch.ChildByFieldName("value", lang)
				if k != nil && v != nil && v.Type(lang) == "identifier" {
					out = append(out, ImportBinding{
						LocalName:    strings.TrimSpace(v.Text(src)),
						ImportedName: strings.TrimSpace(k.Text(src)),
					})
				}
			}
		}
		return out
	}
	return nil
}

func markCJSExportedSymbols(leftText string, right *gts.Node, lang *gts.Language, src []byte, facts *FileFacts) {
	markName := func(nm string, isDef bool) {
		if nm == "" {
			return
		}
		exportedClass := false
		for i := range facts.Symbols {
			if facts.Symbols[i].ParentSym != "" {
				continue
			}
			if facts.Symbols[i].Name == nm {
				facts.Symbols[i].Exported = true
				if isDef {
					facts.Symbols[i].IsDefaultExport = true
				}
				if facts.Symbols[i].Kind == "class" {
					exportedClass = true
				}
			}
		}
		if exportedClass {
			markTSClassPublicMethodsExported(nm, facts)
		}
	}
	if right.Type(lang) == "identifier" {
		markName(strings.TrimSpace(right.Text(src)), leftText == "module.exports")
		return
	}
	if right.Type(lang) == "object" {
		for i := range right.NamedChildCount() {
			ch := right.NamedChild(i)
			switch ch.Type(lang) {
			case "shorthand_property_identifier":
				markName(strings.TrimSpace(ch.Text(src)), false)
			case "pair":
				if v := ch.ChildByFieldName("value", lang); v != nil && v.Type(lang) == "identifier" {
					markName(strings.TrimSpace(v.Text(src)), false)
				}
			}
		}
		return
	}
	if idx := strings.LastIndexByte(leftText, '.'); idx >= 0 && idx+1 < len(leftText) {
		markName(strings.TrimSpace(leftText[idx+1:]), false)
	}
}

func markTSClassPublicMethodsExported(className string, facts *FileFacts) {
	for i := range facts.Symbols {
		s := &facts.Symbols[i]
		if s.ParentSym != className {
			continue
		}
		if strings.HasPrefix(s.Name, "#") {
			continue
		}
		sig := strings.TrimSpace(s.Signature)
		if strings.HasPrefix(sig, "private ") || strings.HasPrefix(sig, "protected ") {
			continue
		}
		s.Exported = true
	}
}

// applyTSDeferredExports runs a fast second pass over top-level `export_statement` and CJS
// `module.exports`/`exports` assignments AFTER all top-level declarations are collected,
// fixing hoisted exports (`export { fn }; function fn() {}`), deferred default exports
// (`const Card = React.memo(...); export default Card;`), and 2-step barrel re-exports!
func applyTSDeferredExports(root *gts.Node, lang *gts.Language, src []byte, facts *FileFacts) {
	if root == nil || lang == nil || facts == nil {
		return
	}
	markSymExported := func(orig, pub string) {
		if orig == "" {
			return
		}
		var origSym *SymbolDecl
		hasPubSym := false
		for i := range facts.Symbols {
			if facts.Symbols[i].ParentSym != "" {
				continue
			}
			if facts.Symbols[i].Name == pub {
				hasPubSym = true
			}
			if facts.Symbols[i].Name == orig {
				facts.Symbols[i].Exported = true
				origSym = &facts.Symbols[i]
				if pub == "default" {
					facts.Symbols[i].IsDefaultExport = true
				}
				if facts.Symbols[i].Kind == "class" {
					markTSClassPublicMethodsExported(orig, facts)
				}
			}
		}
		if pub != orig && pub != "default" && origSym != nil && !hasPubSym {
			aliasSym := *origSym
			aliasSym.Name = pub
			aliasSym.Exported = true
			facts.Symbols = append(facts.Symbols, aliasSym)
		}
		if origSym == nil {
			for i := range facts.Imports {
				for _, b := range facts.Imports[i].Bindings {
					if !b.IsReExport && b.LocalName == orig {
						facts.Imports[i].Bindings = append(facts.Imports[i].Bindings, ImportBinding{
							LocalName:    pub,
							ImportedName: b.ImportedName,
							IsDefault:    b.IsDefault,
							IsNamespace:  b.IsNamespace,
							IsReExport:   true,
						})
						return
					}
				}
			}
		}
	}

	for ci := range root.NamedChildCount() {
		node := root.NamedChild(ci)
		if node == nil {
			continue
		}
		switch node.Type(lang) {
		case "export_statement":
			if node.ChildByFieldName("source", lang) != nil {
				continue
			}
			if clause := findTSDirectChildKind(node, lang, "export_clause"); clause != nil {
				for i := range clause.NamedChildCount() {
					spec := clause.NamedChild(i)
					if spec == nil || spec.Type(lang) != "export_specifier" {
						continue
					}
					nm := spec.ChildByFieldName("name", lang)
					if nm == nil {
						continue
					}
					orig := strings.TrimSpace(nm.Text(src))
					pub := orig
					if al := spec.ChildByFieldName("alias", lang); al != nil {
						pub = strings.TrimSpace(al.Text(src))
					}
					markSymExported(orig, pub)
				}
			} else if ident := tsBareDefaultIdentExportName(node, lang, src); ident != "" {
				markSymExported(ident, "default")
			} else if decl := node.ChildByFieldName("declaration", lang); decl != nil && decl.Type(lang) == "lexical_declaration" && strings.HasPrefix(strings.TrimSpace(decl.Text(src)), "const ") {
				// 2-statement alias barrel re-export: `import { Foo } from './foo'; export const Bar = Foo;`
				for vi := range decl.NamedChildCount() {
					vd := decl.NamedChild(vi)
					if vd == nil || vd.Type(lang) != "variable_declarator" {
						continue
					}
					nm := vd.ChildByFieldName("name", lang)
					val := vd.ChildByFieldName("value", lang)
					if nm == nil || val == nil || nm.Type(lang) != "identifier" || val.Type(lang) != "identifier" {
						continue
					}
					pub := strings.TrimSpace(nm.Text(src))
					orig := strings.TrimSpace(val.Text(src))
					if pub == "" || orig == "" {
						continue
					}
					shadowedLocal := false
					for _, s := range facts.Symbols {
						if s.ParentSym == "" && s.Name == orig {
							shadowedLocal = true
							break
						}
					}
					if shadowedLocal {
						continue
					}
					for i := range facts.Imports {
						if facts.Imports[i].TypeOnly {
							continue
						}
						for _, b := range facts.Imports[i].Bindings {
							if !b.IsReExport && b.LocalName == orig {
								facts.Imports[i].Bindings = append(facts.Imports[i].Bindings, ImportBinding{
									LocalName:    pub,
									ImportedName: b.ImportedName,
									IsDefault:    b.IsDefault,
									IsNamespace:  b.IsNamespace,
									IsReExport:   true,
								})
								break
							}
						}
					}
				}
			}
		case "expression_statement":
			if node.NamedChildCount() > 0 {
				expr := node.NamedChild(0)
				if expr != nil && expr.Type(lang) == "assignment_expression" {
					left := expr.ChildByFieldName("left", lang)
					right := expr.ChildByFieldName("right", lang)
					if left != nil && right != nil {
						lt := strings.TrimSpace(left.Text(src))
						if lt == "module.exports" || lt == "exports" || strings.HasPrefix(lt, "exports.") || strings.HasPrefix(lt, "module.exports.") {
							markCJSExportedSymbols(lt, right, lang, src, facts)
						}
					}
				}
			}
		}
	}
}

func findTSDirectChildKind(node *gts.Node, lang *gts.Language, want string) *gts.Node {
	for i := range node.NamedChildCount() {
		if ch := node.NamedChild(i); ch != nil && ch.Type(lang) == want {
			return ch
		}
	}
	return nil
}

// extractTSDynamicImportBindings extracts bindings from `const mod = await import('./x')` and
// `const { foo, bar: baz } = await import('./x')`.
func extractTSDynamicImportBindings(callNode *gts.Node, lang *gts.Language, src []byte) []ImportBinding {
	p := callNode.Parent()
	if p != nil && p.Type(lang) == "await_expression" {
		p = p.Parent()
	}
	if p == nil || p.Type(lang) != "variable_declarator" {
		return nil
	}
	nm := p.ChildByFieldName("name", lang)
	if nm == nil {
		return nil
	}
	switch nm.Type(lang) {
	case "identifier":
		if id := strings.TrimSpace(nm.Text(src)); id != "" {
			return []ImportBinding{{LocalName: id, ImportedName: "*", IsNamespace: true}}
		}
	case "object_pattern":
		var out []ImportBinding
		for i := range nm.NamedChildCount() {
			ch := nm.NamedChild(i)
			switch ch.Type(lang) {
			case "shorthand_property_identifier_pattern":
				if id := strings.TrimSpace(ch.Text(src)); id != "" {
					out = append(out, ImportBinding{LocalName: id, ImportedName: id})
				}
			case "pair_pattern":
				k := ch.ChildByFieldName("key", lang)
				v := ch.ChildByFieldName("value", lang)
				if k != nil && v != nil && v.Type(lang) == "identifier" {
					orig := strings.TrimSpace(k.Text(src))
					out = append(out, ImportBinding{
						LocalName:    strings.TrimSpace(v.Text(src)),
						ImportedName: orig,
						IsDefault:    orig == "default",
					})
				}
			}
		}
		return out
	}
	return nil
}

func extractTSRouteHandler(args *gts.Node, lang *gts.Language, src []byte) string {
	if args == nil || args.NamedChildCount() < 1 {
		return ""
	}
	last := args.NamedChild(args.NamedChildCount() - 1)
	if last == nil {
		return ""
	}
	switch last.Type(lang) {
	case "identifier", "member_expression":
		h := strings.TrimSpace(last.Text(src))
		if len(h) <= 64 {
			return h
		}
	}
	return ""
}

func extractFastifyRouteObject(callNode *gts.Node, line int, lang *gts.Language, src []byte, facts *FileFacts) {
	args := callNode.ChildByFieldName("arguments", lang)
	if args == nil || args.NamedChildCount() < 1 {
		return
	}
	obj := args.NamedChild(0)
	if obj == nil || obj.Type(lang) != "object" {
		return
	}
	var methods []string
	var urlPath, handler string
	for i := range obj.NamedChildCount() {
		ch := obj.NamedChild(i)
		if ch == nil || ch.Type(lang) != "pair" {
			continue
		}
		kn := ch.ChildByFieldName("key", lang)
		vn := ch.ChildByFieldName("value", lang)
		if kn == nil || vn == nil {
			continue
		}
		k := strings.Trim(strings.TrimSpace(kn.Text(src)), `"'`)
		switch k {
		case "url", "path":
			if vn.Type(lang) == "string" {
				urlPath = strings.Trim(vn.Text(src), `"'`+"`")
			}
		case "method":
			switch vn.Type(lang) {
			case "string":
				if m := strings.ToUpper(strings.Trim(vn.Text(src), `"'`+"`")); m != "" {
					methods = append(methods, m)
				}
			case "array":
				for j := range vn.NamedChildCount() {
					el := vn.NamedChild(j)
					if el != nil && el.Type(lang) == "string" {
						if m := strings.ToUpper(strings.Trim(el.Text(src), `"'`+"`")); m != "" {
							methods = append(methods, m)
						}
					}
				}
			}
		case "handler":
			if vn.Type(lang) == "identifier" || vn.Type(lang) == "member_expression" {
				handler = strings.TrimSpace(vn.Text(src))
			}
		}
	}
	if !strings.HasPrefix(urlPath, "/") || strings.Contains(urlPath, "${") || len(methods) == 0 {
		return
	}
	for _, m := range methods {
		facts.Routes = append(facts.Routes, RouteDecl{Method: m, Path: urlPath, Handler: handler, Line: line})
	}
}

func extractChainedTSRoute(callNode, fnNode *gts.Node, line int, lang *gts.Language, src []byte, facts *FileFacts) {
	prop := fnNode.ChildByFieldName("property", lang)
	if prop == nil {
		return
	}
	verb := strings.ToLower(strings.TrimSpace(prop.Text(src)))
	switch verb {
	case "get", "post", "put", "delete", "patch", "head", "options", "all":
	default:
		return
	}
	// Walk receiver chain `app.route('/users').get(...).post(...)` to find the originating `.route('/users')` call.
	cur := fnNode.ChildByFieldName("object", lang)
	routePath := ""
	for depth := 0; cur != nil && depth < 8; depth++ {
		if cur.Type(lang) != "call_expression" {
			break
		}
		innerFn := cur.ChildByFieldName("function", lang)
		if innerFn == nil {
			break
		}
		if innerFn.Type(lang) == "member_expression" {
			ip := innerFn.ChildByFieldName("property", lang)
			if ip != nil && strings.TrimSpace(ip.Text(src)) == "route" {
				if p := firstStringArgAST(cur, lang, src); strings.HasPrefix(p, "/") && !strings.Contains(p, "${") {
					routePath = p
				}
				break
			}
			cur = innerFn.ChildByFieldName("object", lang)
			continue
		}
		break
	}
	if routePath == "" {
		return
	}
	args := callNode.ChildByFieldName("arguments", lang)
	facts.Routes = append(facts.Routes, RouteDecl{
		Method:  strings.ToUpper(verb),
		Path:    routePath,
		Handler: extractTSRouteHandler(args, lang, src),
		Line:    line,
	})
}

func extractDrizzleTableAST(callNode *gts.Node, callee string, line int, lang *gts.Language, src []byte, facts *FileFacts) {
	leaf := callee
	if dot := strings.LastIndexByte(leaf, '.'); dot >= 0 && dot+1 < len(leaf) {
		leaf = leaf[dot+1:]
	}
	switch leaf {
	case "pgTable", "mysqlTable", "sqliteTable", "singlestoreTable":
	default:
		return
	}
	args := callNode.ChildByFieldName("arguments", lang)
	if args == nil || args.NamedChildCount() < 1 {
		return
	}
	first := args.NamedChild(0)
	if first == nil || first.Type(lang) != "string" {
		return
	}
	tblName := strings.ToLower(strings.TrimSpace(strings.Trim(first.Text(src), `"'`+"`")))
	if tblName == "" || strings.Contains(tblName, "${") {
		return
	}
	var cols []string
	if args.NamedChildCount() >= 2 {
		if obj := args.NamedChild(1); obj != nil && obj.Type(lang) == "object" {
			for i := range obj.NamedChildCount() {
				ch := obj.NamedChild(i)
				if ch != nil && ch.Type(lang) == "pair" {
					if kn := ch.ChildByFieldName("key", lang); kn != nil {
						col := strings.Trim(strings.TrimSpace(kn.Text(src)), `"'`)
						if col != "" {
							cols = append(cols, col)
						}
					}
				}
			}
		}
	}
	facts.Tables = append(facts.Tables, TableDecl{Name: tblName, Columns: cols, Line: line})
}
