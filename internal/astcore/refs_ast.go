package astcore

import (
	"go/ast"
	"go/token"
	"path"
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

// extractGoASTRefsAndMeta performs a single-pass go/ast walk over an already-parsed Go file to populate:
// - ImportSpec.Bindings (package alias/default basename)
// - Compact AST SymbolRef list (calls, qualified selectors, type refs, embedded structs, callback values)
// - SymbolDecl metadata (ParentSym for methods, DocSummary for exports, Deprecated, ParamCount, BranchCount).
func extractGoASTRefsAndMeta(fset *token.FileSet, file *ast.File, facts *FileFacts) {
	if file == nil || facts == nil {
		return
	}
	// 1. Populate ImportSpec.Bindings for Go imports
	for i := range facts.Imports {
		imp := &facts.Imports[i]
		local := imp.Alias
		if local == "" {
			local = path.Base(imp.Target)
		}
		if local != "" && local != "_" && local != "." {
			imp.Bindings = []ImportBinding{{
				LocalName:    local,
				ImportedName: path.Base(imp.Target),
				IsNamespace:  true,
			}}
		}
	}

	// Build line-range lookup for EnclosingSymIdx (first symbol on a line wins so single-line interfaces keep their own index!)
	symByStart := make(map[int]int, len(facts.Symbols))
	for i, s := range facts.Symbols {
		if _, exists := symByStart[s.StartLine]; !exists {
			symByStart[s.StartLine] = i
		}
		if dot := strings.IndexByte(s.Name, '.'); dot > 0 && s.Kind == "method" {
			facts.Symbols[i].ParentSym = s.Name[:dot]
		}
	}

	var rawRefs []SymbolRef
	appendRef := func(ref SymbolRef) {
		if ref.Name == "" || isGoBuiltinOrTrivial(ref.Name) {
			return
		}
		rawRefs = append(rawRefs, ref)
	}

	// Collect import local names & intra-file struct field types for bounded `varTypes` receiver resolution!
	impLocals := make(map[string]bool, len(facts.Imports))
	for _, imp := range facts.Imports {
		for _, b := range imp.Bindings {
			if b.LocalName != "" {
				impLocals[b.LocalName] = true
			}
		}
	}
	structFields := collectGoStructFieldTypes(file)

	for _, decl := range file.Decls {
		switch d := decl.(type) {
		case *ast.FuncDecl:
			sl := fset.Position(d.Pos()).Line
			symIdx := int16(-1)
			if idx, ok := symByStart[sl]; ok {
				symIdx = int16(idx)
				if d.Doc != nil {
					docTxt := d.Doc.Text()
					if facts.Symbols[idx].Exported {
						facts.Symbols[idx].DocSummary = firstDocSentence(docTxt, 120)
					}
					if strings.Contains(docTxt, "Deprecated:") {
						facts.Symbols[idx].Deprecated = true
					}
				}
				if d.Type != nil && d.Type.Params != nil {
					facts.Symbols[idx].ParamCount = countGoFieldList(d.Type.Params)
				}
				if d.Body != nil {
					facts.Symbols[idx].BranchCount = countGoBranches(d.Body)
				}
			}
			// Extract signature type refs (params & results)
			if d.Type != nil {
				collectGoTypeRefs(fset, d.Type, symIdx, appendRef)
			}
			if d.Body != nil {
				varTypes := collectGoFuncVarTypes(d)
				collectGoBodyRefs(fset, d.Body, symIdx, impLocals, structFields, varTypes, appendRef)
			}

		case *ast.GenDecl:
			genDoc := ""
			if d.Doc != nil {
				genDoc = d.Doc.Text()
			}
			for _, spec := range d.Specs {
				switch s := spec.(type) {
				case *ast.TypeSpec:
					sl := fset.Position(s.Pos()).Line
					symIdx := int16(-1)
					if idx, ok := symByStart[sl]; ok {
						symIdx = int16(idx)
						docTxt := genDoc
						if s.Doc != nil {
							docTxt = s.Doc.Text()
						}
						if docTxt != "" {
							if facts.Symbols[idx].Exported {
								facts.Symbols[idx].DocSummary = firstDocSentence(docTxt, 120)
							}
							if strings.Contains(docTxt, "Deprecated:") {
								facts.Symbols[idx].Deprecated = true
							}
						}
					}
					// Embedded struct / interface composition -> `extends`
					switch t := s.Type.(type) {
					case *ast.StructType:
						if t.Fields != nil {
							for _, fld := range t.Fields.List {
								if len(fld.Names) == 0 {
									q, n := goExprQualName(fld.Type)
									if n != "" {
										appendRef(SymbolRef{Name: n, Qualifier: q, Kind: "extends", EnclosingSymIdx: symIdx, Line: fset.Position(fld.Pos()).Line})
									}
								} else {
									collectGoTypeRefs(fset, fld.Type, symIdx, appendRef)
								}
							}
						}
					case *ast.InterfaceType:
						if t.Methods != nil {
							for _, m := range t.Methods.List {
								if len(m.Names) == 0 {
									q, n := goExprQualName(m.Type)
									if n != "" {
										appendRef(SymbolRef{Name: n, Qualifier: q, Kind: "extends", EnclosingSymIdx: symIdx, Line: fset.Position(m.Pos()).Line})
									}
								}
							}
						}
					}
				case *ast.ValueSpec:
					for _, v := range s.Values {
						collectGoBodyRefs(fset, v, -1, impLocals, structFields, nil, appendRef)
					}
				}
			}
		}
	}

	facts.Refs = compactSymbolRefs(append(facts.Refs, rawRefs...))
}

func collectGoTypeRefs(fset *token.FileSet, node ast.Node, symIdx int16, emit func(SymbolRef)) {
	ast.Inspect(node, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.SelectorExpr:
			if id, ok := x.X.(*ast.Ident); ok && x.Sel != nil {
				emit(SymbolRef{Name: x.Sel.Name, Qualifier: id.Name, Kind: "type", EnclosingSymIdx: symIdx, Line: fset.Position(x.Pos()).Line})
				return false
			}
		case *ast.Ident:
			if len(x.Name) >= 2 && x.Name[0] >= 'A' && x.Name[0] <= 'Z' {
				emit(SymbolRef{Name: x.Name, Kind: "type", EnclosingSymIdx: symIdx, Line: fset.Position(x.Pos()).Line})
			}
		}
		return true
	})
}

type goVarType struct {
	typ     string
	declEnd token.Pos
}

func collectGoBodyRefs(
	fset *token.FileSet,
	node ast.Node,
	symIdx int16,
	impLocals map[string]bool,
	structFields map[string]map[string]string,
	varTypes map[string]goVarType,
	emit func(SymbolRef),
) {
	ast.Inspect(node, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.CallExpr:
			ln := fset.Position(x.Pos()).Line
			hasSpread := x.Ellipsis.IsValid()
			argCount := len(x.Args)
			switch fn := x.Fun.(type) {
			case *ast.SelectorExpr:
				q := resolveGoSelectorReceiver(fn.X, impLocals, structFields, varTypes)
				emit(SymbolRef{Name: fn.Sel.Name, Qualifier: q, Kind: "call", EnclosingSymIdx: symIdx, Line: ln, ArgCount: argCount, HasSpread: hasSpread})
			case *ast.Ident:
				emit(SymbolRef{Name: fn.Name, Kind: "call", EnclosingSymIdx: symIdx, Line: ln, ArgCount: argCount, HasSpread: hasSpread})
			case *ast.IndexExpr:
				q, name := goExprQualName(fn.X)
				if name != "" {
					emit(SymbolRef{Name: name, Qualifier: q, Kind: "call", EnclosingSymIdx: symIdx, Line: ln, ArgCount: argCount, HasSpread: hasSpread})
				}
			case *ast.IndexListExpr:
				q, name := goExprQualName(fn.X)
				if name != "" {
					emit(SymbolRef{Name: name, Qualifier: q, Kind: "call", EnclosingSymIdx: symIdx, Line: ln, ArgCount: argCount, HasSpread: hasSpread})
				}
			}
			// Also capture callback function values passed as arguments (e.g. `router.Get("/x", myHandler)`)!
			for _, arg := range x.Args {
				switch a := arg.(type) {
				case *ast.SelectorExpr:
					if id, ok := a.X.(*ast.Ident); ok && a.Sel != nil && ast.IsExported(a.Sel.Name) {
						emit(SymbolRef{Name: a.Sel.Name, Qualifier: id.Name, Kind: "value", EnclosingSymIdx: symIdx, Line: fset.Position(a.Pos()).Line})
					}
				case *ast.Ident:
					if len(a.Name) >= 3 && ast.IsExported(a.Name) {
						emit(SymbolRef{Name: a.Name, Kind: "value", EnclosingSymIdx: symIdx, Line: fset.Position(a.Pos()).Line})
					}
				}
			}
		case *ast.CompositeLit:
			if x.Type != nil {
				q, name := goExprQualName(x.Type)
				if name != "" {
					emit(SymbolRef{Name: name, Qualifier: q, Kind: "type", EnclosingSymIdx: symIdx, Line: fset.Position(x.Pos()).Line})
				}
			}
		}
		return true
	})
}

func collectGoStructFieldTypes(file *ast.File) map[string]map[string]string {
	out := make(map[string]map[string]string)
	for _, decl := range file.Decls {
		gd, ok := decl.(*ast.GenDecl)
		if !ok {
			continue
		}
		for _, spec := range gd.Specs {
			ts, ok := spec.(*ast.TypeSpec)
			if !ok {
				continue
			}
			st, ok := ts.Type.(*ast.StructType)
			if !ok || st.Fields == nil {
				continue
			}
			fm := make(map[string]string)
			for _, fld := range st.Fields.List {
				_, tn := goExprQualName(fld.Type)
				if tn == "" {
					continue
				}
				if len(fld.Names) == 0 {
					fm[tn] = tn
				} else {
					for _, nm := range fld.Names {
						fm[nm.Name] = tn
					}
				}
			}
			if len(fm) > 0 {
				out[ts.Name.Name] = fm
			}
		}
	}
	return out
}

func collectGoFuncVarTypes(fn *ast.FuncDecl) map[string]goVarType {
	out := make(map[string]goVarType)
	addList := func(fl *ast.FieldList) {
		if fl == nil {
			return
		}
		for _, f := range fl.List {
			if _, tn := goExprQualName(f.Type); tn != "" {
				for _, nm := range f.Names {
					out[nm.Name] = goVarType{typ: tn}
				}
			}
		}
	}
	addList(fn.Recv)
	if fn.Type != nil {
		addList(fn.Type.Params)
	}
	if fn.Body != nil {
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			if len(out) >= 48 {
				return false
			}
			switch s := n.(type) {
			case *ast.ValueSpec:
				if _, tn := goExprQualName(s.Type); tn != "" {
					for _, nm := range s.Names {
						out[nm.Name] = goVarType{typ: tn, declEnd: s.End()}
					}
				}
			case *ast.AssignStmt:
				for i, lhs := range s.Lhs {
					if i >= len(s.Rhs) {
						break
					}
					if id, ok := lhs.(*ast.Ident); ok && id.Name != "_" {
						rhs := s.Rhs[i]
						if u, ok := rhs.(*ast.UnaryExpr); ok && u.Op == token.AND {
							rhs = u.X
						}
						if cl, ok := rhs.(*ast.CompositeLit); ok {
							if _, tn := goExprQualName(cl.Type); tn != "" {
								out[id.Name] = goVarType{typ: tn, declEnd: s.End()}
							}
						}
					}
				}
			}
			return true
		})
	}
	return out
}

func resolveGoSelectorReceiver(expr ast.Expr, impLocals map[string]bool, structFields map[string]map[string]string, varTypes map[string]goVarType) string {
	switch e := expr.(type) {
	case *ast.Ident:
		if vt, ok := varTypes[e.Name]; ok && e.Pos() > vt.declEnd {
			return vt.typ
		}
		if impLocals[e.Name] {
			return e.Name
		}
		return e.Name
	case *ast.SelectorExpr:
		if id, ok := e.X.(*ast.Ident); ok && e.Sel != nil {
			if vt, ok := varTypes[id.Name]; ok && id.Pos() > vt.declEnd {
				if fType := structFields[vt.typ][e.Sel.Name]; fType != "" {
					return fType
				}
			}
		}
	}
	return ""
}

func goExprQualName(expr ast.Expr) (qual, name string) {
	switch t := expr.(type) {
	case *ast.StarExpr:
		return goExprQualName(t.X)
	case *ast.IndexExpr:
		return goExprQualName(t.X)
	case *ast.IndexListExpr:
		return goExprQualName(t.X)
	case *ast.SelectorExpr:
		if id, ok := t.X.(*ast.Ident); ok && t.Sel != nil {
			return id.Name, t.Sel.Name
		}
	case *ast.Ident:
		return "", t.Name
	}
	return "", ""
}

func countGoFieldList(fl *ast.FieldList) int {
	if fl == nil {
		return 0
	}
	total := 0
	for _, f := range fl.List {
		if len(f.Names) == 0 {
			total++
		} else {
			total += len(f.Names)
		}
	}
	return total
}

func countGoBranches(body *ast.BlockStmt) int {
	branches := 0
	ast.Inspect(body, func(n ast.Node) bool {
		switch n.(type) {
		case *ast.IfStmt, *ast.ForStmt, *ast.RangeStmt, *ast.CaseClause, *ast.CommClause:
			branches++
		}
		return true
	})
	return branches
}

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
	varTypes := collectTSLocalVarTypes(root, lang, src, facts.Symbols)
	impLocals := make(map[string]bool, len(facts.Imports)*2)
	for _, imp := range facts.Imports {
		for _, b := range imp.Bindings {
			if !b.IsReExport && b.LocalName != "" {
				impLocals[b.LocalName] = true
			}
		}
	}

	var rawRefs []SymbolRef
	gts.Walk(root, func(node *gts.Node, _ int) gts.WalkAction {
		k := node.Type(lang)
		ln := int(node.StartPoint().Row) + 1
		switch k {
		case "call_expression", "new_expression":
			fnNode := node.ChildByFieldName("function", lang)
			if fnNode == nil && k == "new_expression" {
				fnNode = node.ChildByFieldName("constructor", lang)
			}
			if fnNode == nil {
				return gts.WalkContinue
			}
			q, name := tsCalleeQualName(fnNode, lang, src)
			encIdx := findEnclosingSymIdx(facts.Symbols, ln)
			if q != "" {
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
			// Callback value-refs (e.g. `prices.map(formatPrice)`, `router.get("/x", ctrl.handle)`):
			// strictly limited to imported or locally declared names so arbitrary variables never add noise!
			if args := node.ChildByFieldName("arguments", lang); args != nil && len(knownNames) > 0 {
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
					}
				}
			}
		case "jsx_opening_element", "jsx_self_closing_element":
			if nameNode := node.ChildByFieldName("name", lang); nameNode != nil {
				q, name := tsCalleeQualName(nameNode, lang, src)
				if name != "" && name[0] >= 'A' && name[0] <= 'Z' {
					rawRefs = append(rawRefs, SymbolRef{
						Name:            name,
						Qualifier:       q,
						Kind:            "call",
						EnclosingSymIdx: findEnclosingSymIdx(facts.Symbols, ln),
						Line:            ln,
					})
				}
			}
		case "type_identifier":
			if name := strings.TrimSpace(node.Text(src)); len(name) >= 2 && name[0] >= 'A' && name[0] <= 'Z' {
				if p := node.Parent(); p != nil {
					pk := p.Type(lang)
					if pk != "interface_declaration" && pk != "type_alias_declaration" && pk != "class_declaration" && pk != "enum_declaration" {
						rawRefs = append(rawRefs, SymbolRef{
							Name:            name,
							Kind:            "type",
							EnclosingSymIdx: findEnclosingSymIdx(facts.Symbols, ln),
							Line:            ln,
						})
					}
				}
			}
		case "extends_clause", "implements_clause":
			refKind := "extends"
			if k == "implements_clause" {
				refKind = "implements"
			}
			symIdx := findEnclosingSymIdx(facts.Symbols, ln)
			for _, ch := range node.Children() {
				ck := ch.Type(lang)
				if ck == "identifier" || ck == "type_identifier" {
					rawRefs = append(rawRefs, SymbolRef{Name: ch.Text(src), Kind: refKind, EnclosingSymIdx: symIdx, Line: ln})
				}
			}
		case "method_definition":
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

type scopedVarKey struct {
	enc  int16
	name string
}

// collectTSLocalVarTypes builds a function-scoped bounded map of `const svc = new Foo()` and `svc: Foo`
// so `svc.bar()` resolves against `Foo.bar` without cross-function variable shadowing.
func collectTSLocalVarTypes(root *gts.Node, lang *gts.Language, src []byte, syms []SymbolDecl) map[scopedVarKey]string {
	out := make(map[scopedVarKey]string)
	gts.Walk(root, func(n *gts.Node, _ int) gts.WalkAction {
		if len(out) >= 64 {
			return gts.WalkStop
		}
		enc := findEnclosingSymIdx(syms, int(n.StartPoint().Row)+1)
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
						out[scopedVarKey{enc: enc, name: vName}] = cName
						return gts.WalkContinue
					}
				}
			}
			if ty := extractTSTypeAnnotationIdent(n.ChildByFieldName("type", lang), lang, src); ty != "" {
				out[scopedVarKey{enc: enc, name: vName}] = ty
			}
		case "required_parameter", "optional_parameter":
			pat := n.ChildByFieldName("pattern", lang)
			if pat != nil && pat.Type(lang) == "identifier" {
				if ty := extractTSTypeAnnotationIdent(n.ChildByFieldName("type", lang), lang, src); ty != "" {
					out[scopedVarKey{enc: enc, name: strings.TrimSpace(pat.Text(src))}] = ty
				}
			}
		}
		return gts.WalkContinue
	})
	return out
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
			if obj != nil && obj.Type(lang) == "identifier" {
				return obj.Text(src), prop.Text(src)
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

// parsePyImportBindings parses `from mod import a as b, c` and `import mod as m`.
func parsePyImportBindings(stmt string) []ImportBinding {
	t := strings.TrimSpace(strings.ReplaceAll(stmt, "\n", " "))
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

func isGoBuiltinOrTrivial(name string) bool {
	switch name {
	case "len", "cap", "make", "new", "append", "copy", "delete", "close", "panic", "recover",
		"min", "max", "clear", "print", "println", "error", "string", "int", "int64", "uint32",
		"float64", "bool", "byte", "rune", "any", "true", "false", "nil":
		return true
	}
	return false
}
