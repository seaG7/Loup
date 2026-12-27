package astcore

import (
	"slices"
	"strings"

	gts "github.com/odvcencio/gotreesitter"
	"github.com/seaG7/Loup/internal/model"
)

const maxCachedRefsPerFile = 512

var (
	tsNamedImportRe = model.NewLazyRegexp(`(?s)\{([^}]*)\}`)
	tsStarAsRe      = model.NewLazyRegexp(`\*\s+as\s+([A-Za-z_$][A-Za-z0-9_$]*)`)
	tsDefaultImpRe  = model.NewLazyRegexp(`^import\s+(?:type\s+)?([A-Za-z_$][A-Za-z0-9_$]*)\s*(?:,|from\b)`)
	pyFromImportRe  = model.NewLazyRegexp(`^from\s+\S+\s+import\s+(.+)$`)
	pyDirectImpRe   = model.NewLazyRegexp(`^import\s+(.+)$`)
)

// extractTSASTRefs walks a TS/JS/TSX gotreesitter CST once to capture call/new/extends/implements refs,
// callback value-refs (strictly for known imported/local names -> 0 noise), bounded intra-file varTypes,
// and ParentSym class containment without relying on line regexes.
func extractTSASTRefs(root *gts.Node, lang *gts.Language, src []byte, facts *FileFacts) {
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
	symIdx := newSymSpanIndex(facts.Symbols)
	varTypes := collectTSLocalVarTypes(root, lang, src, symIdx, facts.Symbols)
	impLocals := make(map[string]bool, len(facts.Imports)*2)
	for _, imp := range facts.Imports {
		for _, b := range imp.Bindings {
			if !b.IsReExport && b.LocalName != "" {
				impLocals[b.LocalName] = true
			}
		}
	}
	classIdxByName := make(map[string]int16)
	for i, s := range facts.Symbols {
		if s.Kind == "class" && s.Name != "" {
			classIdxByName[s.Name] = int16(i)
		}
	}

	var rawRefs []SymbolRef
	gts.Walk(root, func(node *gts.Node, _ int) gts.WalkAction {
		k := node.Type(lang)
		switch k {
		case "call_expression", "new_expression":
			fnNode := node.ChildByFieldName("function", lang)
			if fnNode == nil && k == "new_expression" {
				fnNode = node.ChildByFieldName("constructor", lang)
			}
			if fnNode == nil {
				return gts.WalkContinue
			}
			ln := int(node.StartPoint().Row) + 1
			q, name := tsCalleeQualName(fnNode, lang, src)
			encIdx := symIdx.find(ln)
			if strings.HasPrefix(q, "this.") {
				resolvedThis := ""
				if encClass := findAncestorClass(node, lang, src); encClass != "" {
					if cIdx, ok := classIdxByName[encClass]; ok {
						if ty, ok := varTypes[scopedVarKey{enc: cIdx, name: q}]; ok {
							resolvedThis = ty
						}
					}
				}
				q = resolvedThis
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
				argCount, hasSpread := tsArgsInfo(node.ChildByFieldName("arguments", lang), lang)
				rawRefs = append(rawRefs, SymbolRef{
					Name:            name,
					Qualifier:       q,
					Kind:            "call",
					EnclosingSymIdx: encIdx,
					Line:            ln,
					ArgCount:        argCount,
					HasSpread:       hasSpread,
				})
			}
			// Callback value-refs (e.g. `prices.map(formatPrice)`, `router.get("/x", ctrl.handle)`),
			// plus NestJS `@Module({ imports, providers, controllers })` & `{ provide: TOKEN, useClass: Impl }` DI wiring!
			if args := node.ChildByFieldName("arguments", lang); args != nil && len(knownNames) > 0 {
				inDecorator := node.Parent() != nil && node.Parent().Type(lang) == "decorator"
				isNestModule := inDecorator && (name == "Module" || (q == "" && strings.HasSuffix(fnNode.Text(src), "Module")))
				for i := range args.NamedChildCount() {
					arg := args.NamedChild(i)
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
					case "member_expression":
						aq, an := tsCalleeQualName(arg, lang, src)
						if aq != "" && an != "" && knownNames[aq] {
							rawRefs = append(rawRefs, SymbolRef{
								Name:            an,
								Qualifier:       aq,
								Kind:            "value",
								EnclosingSymIdx: encIdx,
								Line:            int(arg.StartPoint().Row) + 1,
							})
						}
					case "object":
						if isNestModule {
							collectNestJSModuleRefs(arg, lang, src, knownNames, encIdx, &rawRefs)
						}
					}
				}
			}
		case "jsx_opening_element", "jsx_self_closing_element":
			if nameNode := node.ChildByFieldName("name", lang); nameNode != nil {
				q, name := tsCalleeQualName(nameNode, lang, src)
				if name != "" && name[0] >= 'A' && name[0] <= 'Z' {
					ln := int(node.StartPoint().Row) + 1
					rawRefs = append(rawRefs, SymbolRef{
						Name:            name,
						Qualifier:       q,
						Kind:            "call",
						EnclosingSymIdx: symIdx.find(ln),
						Line:            ln,
					})
				}
			}
		case "type_identifier":
			if name := strings.TrimSpace(node.Text(src)); len(name) >= 2 && name[0] >= 'A' && name[0] <= 'Z' {
				if p := node.Parent(); p != nil {
					pk := p.Type(lang)
					if pk != "interface_declaration" && pk != "type_alias_declaration" && pk != "class_declaration" && pk != "enum_declaration" {
						ln := int(node.StartPoint().Row) + 1
						rawRefs = append(rawRefs, SymbolRef{
							Name:            name,
							Kind:            "type",
							EnclosingSymIdx: symIdx.find(ln),
							Line:            ln,
						})
					}
				}
			}
		case "extends_clause", "extends_type_clause", "implements_clause":
			refKind := "extends"
			if k == "implements_clause" {
				refKind = "implements"
			}
			ln := int(node.StartPoint().Row) + 1
			enclosing := symIdx.find(ln)
			for _, ch := range node.Children() {
				collectTSHeritageTypeRefs(ch, refKind, enclosing, ln, lang, src, &rawRefs)
			}
		case "method_definition":
			ln := int(node.StartPoint().Row) + 1
			if parent := findAncestorClass(node, lang, src); parent != "" {
				for i := range facts.Symbols {
					if facts.Symbols[i].StartLine == ln && facts.Symbols[i].ParentSym == "" {
						facts.Symbols[i].ParentSym = parent
						break
					}
				}
			}
		}
		return gts.WalkContinue
	})
	facts.Refs = compactSymbolRefs(append(facts.Refs, rawRefs...))
}

func collectTSHeritageTypeRefs(ch *gts.Node, refKind string, enclosing int16, ln int, lang *gts.Language, src []byte, out *[]SymbolRef) {
	if ch == nil || !ch.IsNamed() {
		return
	}
	switch ch.Type(lang) {
	case "identifier", "type_identifier":
		if nm := strings.TrimSpace(ch.Text(src)); nm != "" {
			*out = append(*out, SymbolRef{Name: nm, Kind: refKind, EnclosingSymIdx: enclosing, Line: ln})
		}
	case "nested_type_identifier", "member_expression":
		txt := strings.TrimSpace(ch.Text(src))
		if dot := strings.LastIndexByte(txt, '.'); dot > 0 && dot+1 < len(txt) {
			qual := strings.TrimSpace(txt[:dot])
			if qdot := strings.LastIndexByte(qual, '.'); qdot >= 0 && qdot+1 < len(qual) {
				qual = qual[qdot+1:]
			}
			*out = append(*out, SymbolRef{Name: strings.TrimSpace(txt[dot+1:]), Qualifier: qual, Kind: refKind, EnclosingSymIdx: enclosing, Line: ln})
		}
	case "generic_type":
		if nm := ch.ChildByFieldName("name", lang); nm != nil {
			collectTSHeritageTypeRefs(nm, refKind, enclosing, ln, lang, src, out)
		} else if ch.NamedChildCount() > 0 {
			collectTSHeritageTypeRefs(ch.NamedChild(0), refKind, enclosing, ln, lang, src, out)
		}
		if ta := ch.ChildByFieldName("type_arguments", lang); ta != nil {
			for i := range ta.NamedChildCount() {
				collectTSHeritageTypeRefs(ta.NamedChild(i), "type", enclosing, ln, lang, src, out)
			}
		}
	case "expression_with_type_arguments":
		if ch.NamedChildCount() > 0 {
			collectTSHeritageTypeRefs(ch.NamedChild(0), refKind, enclosing, ln, lang, src, out)
		}
		if ta := ch.ChildByFieldName("type_arguments", lang); ta != nil {
			for i := range ta.NamedChildCount() {
				collectTSHeritageTypeRefs(ta.NamedChild(i), "type", enclosing, ln, lang, src, out)
			}
		}
	}
}

type scopedVarKey struct {
	enc  int16
	name string
}

// collectTSLocalVarTypes builds a function-scoped & class-field-scoped bounded map of `const svc = new Foo()`,
// `svc: Foo`, class fields (`private readonly svc: PricingService`), and TS constructor parameter properties
// (`constructor(private readonly svc: PricingService)`) so `this.svc.calc()` resolves cleanly to `PricingService.calc`.
func collectTSLocalVarTypes(root *gts.Node, lang *gts.Language, src []byte, symIdx symSpanIndex, syms []SymbolDecl) map[scopedVarKey]string {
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
		case "variable_declarator":
			nm := n.ChildByFieldName("name", lang)
			if nm == nil || nm.Type(lang) != "identifier" {
				return gts.WalkContinue
			}
			vName := strings.TrimSpace(nm.Text(src))
			if vName == "" {
				return gts.WalkContinue
			}
			if val := n.ChildByFieldName("value", lang); val != nil && val.Type(lang) == "new_expression" {
				if ctor := val.ChildByFieldName("constructor", lang); ctor != nil {
					if _, cName := tsCalleeQualName(ctor, lang, src); cName != "" && cName[0] >= 'A' && cName[0] <= 'Z' {
						enc := symIdx.find(int(n.StartPoint().Row) + 1)
						out[scopedVarKey{enc: enc, name: vName}] = cName
						return gts.WalkContinue
					}
				}
			}
			if ty := extractTSTypeAnnotationIdent(n.ChildByFieldName("type", lang), lang, src); ty != "" {
				enc := symIdx.find(int(n.StartPoint().Row) + 1)
				out[scopedVarKey{enc: enc, name: vName}] = ty
			}
		case "public_field_definition", "field_definition":
			nm := n.ChildByFieldName("name", lang)
			if nm == nil {
				return gts.WalkContinue
			}
			fName := strings.TrimSpace(nm.Text(src))
			if fName == "" {
				return gts.WalkContinue
			}
			encClass := findAncestorClass(n, lang, src)
			cIdx, ok := classIdxByName[encClass]
			if !ok {
				return gts.WalkContinue
			}
			if ty := extractTSTypeAnnotationIdent(n.ChildByFieldName("type", lang), lang, src); ty != "" {
				out[scopedVarKey{enc: cIdx, name: "this." + fName}] = ty
			} else if val := n.ChildByFieldName("value", lang); val != nil && val.Type(lang) == "new_expression" {
				if ctor := val.ChildByFieldName("constructor", lang); ctor != nil {
					if _, cName := tsCalleeQualName(ctor, lang, src); cName != "" && cName[0] >= 'A' && cName[0] <= 'Z' {
						out[scopedVarKey{enc: cIdx, name: "this." + fName}] = cName
					}
				}
			}
		case "required_parameter", "optional_parameter":
			pat := n.ChildByFieldName("pattern", lang)
			if pat != nil && pat.Type(lang) == "identifier" {
				if ty := extractTSTypeAnnotationIdent(n.ChildByFieldName("type", lang), lang, src); ty != "" {
					pName := strings.TrimSpace(pat.Text(src))
					enc := symIdx.find(int(n.StartPoint().Row) + 1)
					out[scopedVarKey{enc: enc, name: pName}] = ty
					// TS constructor parameter property (`constructor(private readonly svc: PricingService)`)
					// binds `this.svc` across the entire enclosing class!
					if isTSConstructorParamProp(n, lang, src) {
						if encClass := findAncestorClass(n, lang, src); encClass != "" {
							if cIdx, ok := classIdxByName[encClass]; ok {
								out[scopedVarKey{enc: cIdx, name: "this." + pName}] = ty
							}
						}
					}
				}
			}
		}
		return gts.WalkContinue
	})
	return out
}

func isTSConstructorParamProp(paramNode *gts.Node, lang *gts.Language, src []byte) bool {
	// Must have an accessibility/readonly modifier AND sit inside a `constructor` method_definition!
	hasMod := false
	for i := range paramNode.ChildCount() {
		ch := paramNode.Child(i)
		if ch == nil {
			continue
		}
		ck := ch.Type(lang)
		if ck == "accessibility_modifier" || ck == "readonly" || ch.Text(src) == "readonly" {
			hasMod = true
			break
		}
	}
	if !hasMod {
		return false
	}
	for cur := paramNode.Parent(); cur != nil; cur = cur.Parent() {
		if cur.Type(lang) == "method_definition" {
			if nm := cur.ChildByFieldName("name", lang); nm != nil && strings.TrimSpace(nm.Text(src)) == "constructor" {
				return true
			}
			return false
		}
	}
	return false
}

// collectNestJSModuleRefs captures known provider/controller/import/export symbol references inside
// `@Module({ imports: [...], providers: [..., { provide: TOKEN, useClass: Impl }], controllers: [...] })`
// and links `{ provide: TOKEN, useClass/useExisting: Impl }` with `implements` (`EdgeExtends`)!
func collectNestJSModuleRefs(objNode *gts.Node, lang *gts.Language, src []byte, knownNames map[string]bool, encIdx int16, rawRefs *[]SymbolRef) {
	if objNode == nil {
		return
	}
	gts.Walk(objNode, func(n *gts.Node, _ int) gts.WalkAction {
		k := n.Type(lang)
		if k == "object" && n != objNode {
			var provideSym, implSym string
			var implLine int
			for i := range n.NamedChildCount() {
				ch := n.NamedChild(i)
				if ch.Type(lang) != "pair" {
					continue
				}
				kn := ch.ChildByFieldName("key", lang)
				vn := ch.ChildByFieldName("value", lang)
				if kn == nil || vn == nil {
					continue
				}
				kTxt := strings.Trim(strings.TrimSpace(kn.Text(src)), `"'`)
				if vn.Type(lang) == "identifier" {
					vTxt := strings.TrimSpace(vn.Text(src))
					if knownNames[vTxt] {
						switch kTxt {
						case "provide":
							provideSym = vTxt
						case "useClass", "useExisting":
							implSym = vTxt
							implLine = int(vn.StartPoint().Row) + 1
						}
					}
				}
			}
			if provideSym != "" && implSym != "" && provideSym != implSym {
				*rawRefs = append(*rawRefs, SymbolRef{
					Name:            provideSym,
					Qualifier:       implSym,
					Kind:            "di_implements",
					EnclosingSymIdx: encIdx,
					Line:            implLine,
				})
			}
			return gts.WalkContinue
		}
		if k == "identifier" {
			// Skip pair keys (e.g. `providers:`, `controllers:`, `useClass:`)
			if p := n.Parent(); p != nil && p.Type(lang) == "pair" && p.ChildByFieldName("key", lang) == n {
				return gts.WalkContinue
			}
			nm := strings.TrimSpace(n.Text(src))
			if knownNames[nm] {
				*rawRefs = append(*rawRefs, SymbolRef{
					Name:            nm,
					Kind:            "value",
					EnclosingSymIdx: encIdx,
					Line:            int(n.StartPoint().Row) + 1,
				})
			}
		}
		return gts.WalkContinue
	})
}

func extractTSTypeAnnotationIdent(ann *gts.Node, lang *gts.Language, src []byte) string {
	if ann == nil {
		return ""
	}
	var found string
	gts.Walk(ann, func(n *gts.Node, _ int) gts.WalkAction {
		if n.Type(lang) == "type_identifier" {
			t := strings.TrimSpace(n.Text(src))
			if len(t) >= 2 && t[0] >= 'A' && t[0] <= 'Z' {
				found = t
				return gts.WalkStop
			}
		}
		return gts.WalkContinue
	})
	return found
}

func tsCalleeQualName(fnNode *gts.Node, lang *gts.Language, src []byte) (qual, name string) {
	switch fnNode.Type(lang) {
	case "identifier":
		return "", fnNode.Text(src)
	case "member_expression":
		obj := fnNode.ChildByFieldName("object", lang)
		prop := fnNode.ChildByFieldName("property", lang)
		if prop != nil {
			if obj != nil {
				switch obj.Type(lang) {
				case "identifier":
					return obj.Text(src), prop.Text(src)
				case "member_expression":
					// Unwrap `this.<field>.method()` -> qual="this.<field>", name="method"
					innerObj := obj.ChildByFieldName("object", lang)
					innerProp := obj.ChildByFieldName("property", lang)
					if innerObj != nil && innerProp != nil && innerObj.Type(lang) == "this" {
						return "this." + strings.TrimSpace(innerProp.Text(src)), prop.Text(src)
					}
				}
			}
			return "", prop.Text(src)
		}
	}
	return "", ""
}

func tsArgsInfo(argsNode *gts.Node, lang *gts.Language) (count int, hasSpread bool) {
	if argsNode == nil {
		return 0, false
	}
	for _, ch := range argsNode.Children() {
		if !ch.IsNamed() {
			continue
		}
		if ch.Type(lang) == "spread_element" {
			hasSpread = true
		}
		count++
	}
	return count, hasSpread
}

func findAncestorClass(node *gts.Node, lang *gts.Language, src []byte) string {
	for cur := node.Parent(); cur != nil; cur = cur.Parent() {
		if cur.Type(lang) == "class_declaration" || cur.Type(lang) == "class" {
			if nm := cur.ChildByFieldName("name", lang); nm != nil {
				return nm.Text(src)
			}
			return ""
		}
	}
	return ""
}

// parseTSImportBindings extracts named, default, namespace, and re-export bindings from a TS/JS import/export statement.
func parseTSImportBindings(stmt string) []ImportBinding {
	t := strings.TrimSpace(stmt)
	isReExport := strings.HasPrefix(t, "export ")
	var out []ImportBinding
	if m := tsStarAsRe.FindStringSubmatch(t); m != nil {
		out = append(out, ImportBinding{LocalName: m[1], ImportedName: "*", IsNamespace: true, IsReExport: isReExport})
	} else if isReExport && strings.HasPrefix(t, "export *") {
		out = append(out, ImportBinding{ImportedName: "*", IsNamespace: true, IsReExport: true})
	}
	if !isReExport {
		if m := tsDefaultImpRe.FindStringSubmatch(t); m != nil && m[1] != "type" {
			out = append(out, ImportBinding{LocalName: m[1], ImportedName: "default", IsDefault: true})
		}
	}
	if m := tsNamedImportRe.FindStringSubmatch(t); m != nil {
		for part := range strings.SplitSeq(m[1], ",") {
			p := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(part), "type "))
			if p == "" {
				continue
			}
			if lhs, rhs, ok := strings.Cut(p, " as "); ok {
				out = append(out, ImportBinding{
					LocalName:    strings.TrimSpace(rhs),
					ImportedName: strings.TrimSpace(lhs),
					IsReExport:   isReExport,
				})
			} else {
				out = append(out, ImportBinding{LocalName: p, ImportedName: p, IsReExport: isReExport})
			}
		}
	}
	return out
}

// parsePyImportBindings parses `from mod import a as b, c` and `import mod as m`,
// stripping inline `#` comments and backslash line continuations before collapsing newlines!
func parsePyImportBindings(stmt string) []ImportBinding {
	var cleanLines strings.Builder
	for line := range strings.SplitSeq(stmt, "\n") {
		if hash := strings.IndexByte(line, '#'); hash >= 0 {
			line = line[:hash]
		}
		line = strings.TrimSuffix(strings.TrimRight(line, " \t\r"), `\`)
		cleanLines.WriteString(line)
		cleanLines.WriteByte(' ')
	}
	t := strings.TrimSpace(cleanLines.String())
	var out []ImportBinding
	if m := pyFromImportRe.FindStringSubmatch(t); m != nil {
		rhs := strings.Trim(strings.TrimSpace(m[1]), "()")
		for part := range strings.SplitSeq(rhs, ",") {
			p := strings.TrimSpace(part)
			if p == "" {
				continue
			}
			if p == "*" {
				out = append(out, ImportBinding{ImportedName: "*", IsNamespace: true})
				continue
			}
			if orig, alias, ok := strings.Cut(p, " as "); ok {
				out = append(out, ImportBinding{LocalName: strings.TrimSpace(alias), ImportedName: strings.TrimSpace(orig)})
			} else {
				out = append(out, ImportBinding{LocalName: p, ImportedName: p})
			}
		}
		return out
	}
	if m := pyDirectImpRe.FindStringSubmatch(t); m != nil {
		for part := range strings.SplitSeq(m[1], ",") {
			p := strings.TrimSpace(part)
			if p == "" {
				continue
			}
			if orig, alias, ok := strings.Cut(p, " as "); ok {
				out = append(out, ImportBinding{LocalName: strings.TrimSpace(alias), ImportedName: strings.TrimSpace(orig), IsNamespace: true})
			} else {
				// For `import core.crypto`, Python code invokes `core.crypto.sign_payload(...)`!
				out = append(out, ImportBinding{LocalName: p, ImportedName: p, IsNamespace: true})
				if dot := strings.LastIndexByte(p, '.'); dot >= 0 && dot+1 < len(p) {
					out = append(out, ImportBinding{LocalName: p[dot+1:], ImportedName: p, IsNamespace: true})
				}
			}
		}
	}
	return out
}

// parseRustImportBindings parses `use a::b::{c as d, e};` and `pub use ...;`.
func parseRustImportBindings(stmt string) []ImportBinding {
	t := strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(stmt), ";"))
	isReExport := strings.HasPrefix(t, "pub ")
	idx := strings.Index(t, "use ")
	if idx < 0 {
		return nil
	}
	body := strings.TrimSpace(t[idx+4:])
	var out []ImportBinding
	if open := strings.IndexByte(body, '{'); open >= 0 {
		if closeIdx := strings.IndexByte(body[open+1:], '}'); closeIdx >= 0 {
			for part := range strings.SplitSeq(body[open+1:open+1+closeIdx], ",") {
				p := strings.TrimSpace(part)
				if p == "" || p == "self" {
					continue
				}
				if orig, alias, ok := strings.Cut(p, " as "); ok {
					out = append(out, ImportBinding{LocalName: strings.TrimSpace(alias), ImportedName: strings.TrimSpace(orig), IsReExport: isReExport})
				} else {
					out = append(out, ImportBinding{LocalName: p, ImportedName: p, IsReExport: isReExport})
				}
			}
			return out
		}
	}
	if orig, alias, ok := strings.Cut(body, " as "); ok {
		seg := orig
		if col := strings.LastIndex(seg, "::"); col >= 0 {
			seg = seg[col+2:]
		}
		out = append(out, ImportBinding{LocalName: strings.TrimSpace(alias), ImportedName: strings.TrimSpace(seg), IsReExport: isReExport})
	} else if col := strings.LastIndex(body, "::"); col >= 0 {
		seg := strings.TrimSpace(body[col+2:])
		if seg != "" {
			out = append(out, ImportBinding{LocalName: seg, ImportedName: seg, IsNamespace: seg == "*", IsReExport: isReExport})
		}
	}
	return out
}

func rustBindingFromExpanded(expanded string, isReExport bool) (ImportBinding, bool) {
	item := strings.TrimSpace(expanded)
	if item == "" {
		return ImportBinding{}, false
	}
	if left, alias, hasAs := strings.Cut(item, " as "); hasAs {
		imp := strings.TrimSpace(left)
		if idx := strings.LastIndex(imp, "::"); idx >= 0 {
			imp = imp[idx+2:]
		}
		al := strings.TrimSpace(alias)
		if al != "" && al != "_" {
			return ImportBinding{LocalName: al, ImportedName: imp, IsReExport: isReExport}, true
		}
		return ImportBinding{}, false
	}
	seg := item
	if idx := strings.LastIndex(seg, "::"); idx >= 0 {
		seg = seg[idx+2:]
	}
	seg = strings.TrimSpace(seg)
	if seg == "" || seg == "self" || strings.ContainsAny(seg, "{}") {
		return ImportBinding{}, false
	}
	return ImportBinding{LocalName: seg, ImportedName: seg, IsNamespace: seg == "*", IsReExport: isReExport}, true
}

// enrichRefsAndMeta finalizes FileFacts for ALL languages:
// - populates Python/Rust import bindings when absent
// - bridges SymbolDecl.CallSites into compact FileFacts.Refs for languages without dedicated AST ref walkers
// - extracts leading DocSummary / Deprecated / ParamCount / BranchCount fallback from source lines.
func enrichRefsAndMeta(facts *FileFacts, src []byte) {
	if facts == nil || len(src) == 0 {
		return
	}
	lines := strings.Split(strings.ReplaceAll(string(src), "\r\n", "\n"), "\n")

	// 1. Populate Python/Rust bindings if not yet populated (fallback for custom/legacy inputs)
	if facts.Lang == LangPython || facts.Lang == LangRust {
		for i := range facts.Imports {
			if len(facts.Imports[i].Bindings) > 0 {
				continue
			}
			if facts.Lang == LangPython {
				facts.Imports[i].Bindings = parsePyImportBindings(facts.Imports[i].Target)
			} else if b, ok := rustBindingFromExpanded(facts.Imports[i].Target, false); ok {
				facts.Imports[i].Bindings = []ImportBinding{b}
			}
		}
	}

	// 2. Enrich symbol DocSummary, Deprecated, ParamCount, BranchCount when not already set by Go AST
	for i := range facts.Symbols {
		s := &facts.Symbols[i]
		// Go AST already computes exact ParamCount (including 0-arg methods where receiver would confuse regex!)
		if facts.Lang != LangGo && s.ParamCount == 0 && IsFuncOrMethodKind(s.Kind) && s.Signature != "" {
			s.ParamCount = inferParamCountFromSig(s.Signature)
		}
		if s.BranchCount == 0 && s.CognitiveComplexity > 0 {
			s.BranchCount = max(1, s.CognitiveComplexity/2)
		}
		if s.StartLine > 1 && s.StartLine <= len(lines) && (s.DocSummary == "" || !s.Deprecated) {
			doc := extractLeadingCommentBlock(lines, s.StartLine-1)
			if doc != "" {
				if s.Exported && s.DocSummary == "" {
					s.DocSummary = firstDocSentence(doc, 120)
				}
				low := strings.ToLower(doc)
				if strings.Contains(low, "@deprecated") || strings.Contains(low, "deprecated:") || strings.Contains(low, "#[deprecated") {
					s.Deprecated = true
				}
			}
		}
	}

	// 3. Bridge CallSites into compact SymbolRef when AST refs weren't populated (e.g. Python/Rust/custom)
	if len(facts.Refs) == 0 {
		var bridged []SymbolRef
		for idx, s := range facts.Symbols {
			for _, cs := range s.CallSites {
				if cs.Callee == "" {
					continue
				}
				bridged = append(bridged, SymbolRef{
					Name:            cs.Callee,
					Qualifier:       cs.Qualifier,
					Kind:            "call",
					EnclosingSymIdx: int16(idx),
					Line:            cs.Line,
					ArgCount:        cs.ArgCount,
					HasSpread:       cs.HasSpread,
				})
			}
		}
		if len(bridged) > 0 {
			facts.Refs = compactSymbolRefs(bridged)
		}
	} else {
		facts.Refs = compactSymbolRefs(facts.Refs)
	}
}

type symSpanEntry struct {
	start   int
	end     int
	origIdx int16
	parent  int // index into symSpanIndex.entries of nearest stack ancestor (-1 if root)
}

// symSpanIndex answers innermost-enclosing-symbol lookups in O(log S + nestingDepth)
// instead of O(S) per call, preserving exact parity with linear findEnclosingSymIdx.
type symSpanIndex struct {
	entries []symSpanEntry
}

func newSymSpanIndex(syms []SymbolDecl) symSpanIndex {
	if len(syms) == 0 {
		return symSpanIndex{}
	}
	entries := make([]symSpanEntry, len(syms))
	for i, s := range syms {
		entries[i] = symSpanEntry{
			start:   s.StartLine,
			end:     s.EndLine,
			origIdx: int16(i),
			parent:  -1,
		}
	}
	slices.SortFunc(entries, func(a, b symSpanEntry) int {
		if a.start != b.start {
			if a.start < b.start {
				return -1
			}
			return 1
		}
		if a.end != b.end {
			if a.end > b.end {
				return -1
			}
			return 1
		}
		if a.origIdx < b.origIdx {
			return -1
		}
		if a.origIdx > b.origIdx {
			return 1
		}
		return 0
	})
	stack := make([]int, 0, 8)
	for i := range entries {
		for len(stack) > 0 && entries[stack[len(stack)-1]].end < entries[i].start {
			stack = stack[:len(stack)-1]
		}
		if len(stack) > 0 {
			entries[i].parent = stack[len(stack)-1]
		}
		stack = append(stack, i)
	}
	return symSpanIndex{entries: entries}
}

func (idx symSpanIndex) find(line int) int16 {
	n := len(idx.entries)
	if n == 0 {
		return -1
	}
	// Binary search last entry with start <= line.
	lo, hi := 0, n
	for lo < hi {
		mid := int(uint(lo+hi) >> 1)
		if idx.entries[mid].start <= line {
			lo = mid + 1
		} else {
			hi = mid
		}
	}
	cur := lo - 1
	bestIdx := int16(-1)
	bestSpan := int(1e9)
	for cur >= 0 {
		e := idx.entries[cur]
		if line >= e.start && line <= e.end {
			span := e.end - e.start
			if span < bestSpan || (span == bestSpan && e.origIdx < bestIdx) {
				bestSpan = span
				bestIdx = e.origIdx
			}
		}
		cur = e.parent
	}
	return bestIdx
}

func findEnclosingSymIdx(syms []SymbolDecl, line int) int16 {
	bestIdx := int16(-1)
	bestSpan := int(1e9)
	for i, s := range syms {
		if line >= s.StartLine && line <= s.EndLine {
			span := s.EndLine - s.StartLine
			if span < bestSpan {
				bestSpan = span
				bestIdx = int16(i)
			}
		}
	}
	return bestIdx
}

func compactSymbolRefs(refs []SymbolRef) []SymbolRef {
	if len(refs) == 0 {
		return nil
	}
	type refKey struct {
		name string
		qual string
		kind string
		enc  int16
	}
	seen := make(map[refKey]bool, min(len(refs), maxCachedRefsPerFile))
	out := make([]SymbolRef, 0, min(len(refs), maxCachedRefsPerFile))
	for _, r := range refs {
		if r.Name == "" || len(r.Name) > 96 {
			continue
		}
		k := refKey{name: r.Name, qual: r.Qualifier, kind: r.Kind, enc: r.EnclosingSymIdx}
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, r)
		if len(out) >= maxCachedRefsPerFile {
			break
		}
	}
	return out
}

func extractLeadingCommentBlock(lines []string, idx int) string {
	var collected []string
	for j := idx - 1; j >= 0 && idx-j <= 6; j-- {
		t := strings.TrimSpace(lines[j])
		if t == "" {
			if len(collected) > 0 {
				break
			}
			continue
		}
		if strings.HasPrefix(t, "//") || strings.HasPrefix(t, "#") || strings.HasPrefix(t, "*") || strings.HasPrefix(t, "/*") || strings.HasPrefix(t, "*/") {
			c := strings.TrimSpace(strings.TrimLeft(t, "/*# "))
			c = strings.TrimSpace(strings.TrimSuffix(c, "*/"))
			if c != "" && !strings.HasPrefix(strings.ToLower(c), "loup:") {
				collected = append([]string{c}, collected...)
			}
			continue
		}
		break
	}
	return strings.Join(collected, " ")
}

func firstDocSentence(doc string, maxRunes int) string {
	s := strings.Join(strings.Fields(doc), " ")
	if s == "" {
		return ""
	}
	if dot := strings.Index(s, ". "); dot > 8 && dot < maxRunes {
		s = s[:dot+1]
	}
	runes := []rune(s)
	if len(runes) > maxRunes && maxRunes > 3 {
		return string(runes[:maxRunes-3]) + "..."
	}
	return s
}

func inferParamCountFromSig(sig string) int {
	open := strings.IndexByte(sig, '(')
	if open < 0 {
		return 0
	}
	closeIdx := strings.IndexByte(sig[open+1:], ')')
	if closeIdx <= 0 {
		return 0
	}
	inner := strings.TrimSpace(sig[open+1 : open+1+closeIdx])
	if inner == "" || inner == "self" || inner == "&self" || inner == "&mut self" {
		return 0
	}
	depth := 0
	commas := 0
	for i := 0; i < len(inner); i++ {
		switch inner[i] {
		case '(', '[', '<', '{':
			depth++
		case ')', ']', '>', '}':
			if depth > 0 {
				depth--
			}
		case ',':
			if depth == 0 {
				commas++
			}
		}
	}
	return commas + 1
}
