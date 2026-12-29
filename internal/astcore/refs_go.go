package astcore

import (
	"go/ast"
	"go/token"
	"path"
	"strings"
)

// extractGoASTRefsAndMeta performs a single-pass go/ast walk over an already-parsed Go file to populate:
// - ImportSpec.Bindings (package alias/default basename)
// - Compact AST SymbolRef list (calls, qualified selectors, type refs, generic constraints/args, embedded structs, callback values)
// - SymbolDecl metadata (ParentSym for methods, DocSummary for exports, Deprecated, ParamCount, BranchCount).
func extractGoASTRefsAndMeta(fset *token.FileSet, file *ast.File, facts *FileFacts) {
	if file == nil || facts == nil {
		return
	}
	// 1. Populate ImportSpec.Bindings for Go imports (handling v2+ major version suffixes like `pkg/v2` -> `pkg`!)
	for i := range facts.Imports {
		imp := &facts.Imports[i]
		local := imp.Alias
		if local == "" {
			local = goDefaultImportPkgName(imp.Target)
		}
		if local != "" && local != "_" && local != "." {
			imp.Bindings = []ImportBinding{{
				LocalName:    local,
				ImportedName: goDefaultImportPkgName(imp.Target),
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
	if len(structFields) > 0 {
		facts.StructFields = structFields
	}
	typeSymIdxByName := make(map[string]int16, len(facts.Symbols))
	for i, s := range facts.Symbols {
		if s.Kind == "struct" || s.Kind == "type" {
			typeSymIdxByName[s.Name] = int16(i)
		}
	}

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
			// Extract signature type refs (params, results & generic type-param constraints)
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
					// Generic type-parameter constraints on types (`type Repo[T store.Entity] struct`)
					// Walk ONLY `tp.Type` (not `tp.Names`) so capitalized type params like `Key`/`Item` don't emit false refs!
					if s.TypeParams != nil {
						for _, tp := range s.TypeParams.List {
							if tp.Type != nil {
								collectGoTypeRefs(fset, tp.Type, symIdx, appendRef)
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
									collectGoGenericTypeArgs(fset, fld.Type, symIdx, appendRef)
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
										collectGoGenericTypeArgs(fset, m.Type, symIdx, appendRef)
									} else {
										// Type-set union constraints like `~model.Order | model.Invoice`
										collectGoTypeRefs(fset, m.Type, symIdx, appendRef)
									}
								} else {
									collectGoTypeRefs(fset, m.Type, symIdx, appendRef)
								}
							}
						}
					default:
						collectGoTypeRefs(fset, s.Type, symIdx, appendRef)
					}
				case *ast.ValueSpec:
					if s.Type != nil {
						collectGoTypeRefs(fset, s.Type, -1, appendRef)
						// Capture compile-time interface assertions: `var _ Iface = (*Impl)(nil)` / `var _ Iface = Impl{}`
						if len(s.Names) == 1 && s.Names[0].Name == "_" && len(s.Values) == 1 {
							if ifaceQ, ifaceN := goExprQualName(s.Type); ifaceN != "" {
								if implN := extractGoInterfaceAssertImpl(s.Values[0]); implN != "" {
									if implSymIdx, ok := typeSymIdxByName[implN]; ok {
										appendRef(SymbolRef{
											Name:            ifaceN,
											Qualifier:       ifaceQ,
											Kind:            "implements",
											EnclosingSymIdx: implSymIdx,
											Line:            fset.Position(s.Pos()).Line,
										})
									}
								}
							}
						}
					}
					for _, v := range s.Values {
						collectGoBodyRefs(fset, v, -1, impLocals, structFields, nil, appendRef)
					}
				}
			}
		}
	}

	facts.Refs = compactSymbolRefs(append(facts.Refs, rawRefs...))
}

func collectGoGenericTypeArgs(fset *token.FileSet, expr ast.Expr, symIdx int16, emit func(SymbolRef)) {
	switch e := expr.(type) {
	case *ast.StarExpr:
		collectGoGenericTypeArgs(fset, e.X, symIdx, emit)
	case *ast.IndexExpr:
		collectGoTypeRefs(fset, e.Index, symIdx, emit)
	case *ast.IndexListExpr:
		for _, idx := range e.Indices {
			collectGoTypeRefs(fset, idx, symIdx, emit)
		}
	}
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
				if sel, isSel := fn.X.(*ast.SelectorExpr); isSel && sel.Sel != nil {
					q := resolveGoSelectorReceiver(sel.X, impLocals, structFields, varTypes)
					emit(SymbolRef{Name: sel.Sel.Name, Qualifier: q, Kind: "call", EnclosingSymIdx: symIdx, Line: ln, ArgCount: argCount, HasSpread: hasSpread})
				} else if q, name := goExprQualName(fn.X); name != "" {
					emit(SymbolRef{Name: name, Qualifier: q, Kind: "call", EnclosingSymIdx: symIdx, Line: ln, ArgCount: argCount, HasSpread: hasSpread})
				}
				collectGoTypeRefs(fset, fn.Index, symIdx, emit)
			case *ast.IndexListExpr:
				if sel, isSel := fn.X.(*ast.SelectorExpr); isSel && sel.Sel != nil {
					q := resolveGoSelectorReceiver(sel.X, impLocals, structFields, varTypes)
					emit(SymbolRef{Name: sel.Sel.Name, Qualifier: q, Kind: "call", EnclosingSymIdx: symIdx, Line: ln, ArgCount: argCount, HasSpread: hasSpread})
				} else if q, name := goExprQualName(fn.X); name != "" {
					emit(SymbolRef{Name: name, Qualifier: q, Kind: "call", EnclosingSymIdx: symIdx, Line: ln, ArgCount: argCount, HasSpread: hasSpread})
				}
				for _, idx := range fn.Indices {
					collectGoTypeRefs(fset, idx, symIdx, emit)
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
				collectGoGenericTypeArgs(fset, x.Type, symIdx, emit)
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
						switch rv := rhs.(type) {
						case *ast.CompositeLit:
							if _, tn := goExprQualName(rv.Type); tn != "" {
								out[id.Name] = goVarType{typ: tn, declEnd: s.End()}
							}
						case *ast.TypeAssertExpr:
							// `x, ok := v.(*Service)` / `x := v.(Service)`
							if rv.Type != nil {
								if _, tn := goExprQualName(rv.Type); tn != "" {
									out[id.Name] = goVarType{typ: tn, declEnd: s.End()}
								}
							}
						case *ast.CallExpr:
							// Idiomatic Go constructor `svc := NewService(...)` / `svc, err := pkg.NewService(...)`
							if _, fnName := goExprQualName(rv.Fun); strings.HasPrefix(fnName, "New") && len(fnName) >= 5 && fnName[3] >= 'A' && fnName[3] <= 'Z' {
								out[id.Name] = goVarType{typ: fnName[3:], declEnd: s.End()}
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
				// Defer cross-file same-package struct field resolution (`Server.store`) to graph builder!
				if vt.typ != "" {
					return vt.typ + "." + e.Sel.Name
				}
			}
		}
	}
	return ""
}

func goDefaultImportPkgName(target string) string {
	base := path.Base(target)
	if len(base) >= 2 && base[0] == 'v' {
		allDigits := true
		for i := 1; i < len(base); i++ {
			if base[i] < '0' || base[i] > '9' {
				allDigits = false
				break
			}
		}
		if allDigits {
			if parent := path.Base(path.Dir(target)); parent != "" && parent != "." && parent != "/" {
				return parent
			}
		}
	}
	return base
}

func extractGoInterfaceAssertImpl(expr ast.Expr) string {
	expr = unwrapParen(expr)
	switch e := expr.(type) {
	case *ast.CallExpr:
		// `(*Impl)(nil)`
		if _, n := goExprQualName(unwrapParen(e.Fun)); n != "" {
			return n
		}
	case *ast.UnaryExpr:
		// `&Impl{}`
		if e.Op == token.AND {
			if cl, ok := unwrapParen(e.X).(*ast.CompositeLit); ok {
				_, n := goExprQualName(cl.Type)
				return n
			}
		}
	case *ast.CompositeLit:
		_, n := goExprQualName(e.Type)
		return n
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

func isGoBuiltinOrTrivial(name string) bool {
	switch name {
	case "len", "cap", "make", "new", "append", "copy", "delete", "close", "panic", "recover",
		"min", "max", "clear", "print", "println", "error", "comparable",
		"string", "int", "int8", "int16", "int32", "int64",
		"uint", "uint8", "uint16", "uint32", "uint64", "uintptr",
		"float32", "float64", "complex64", "complex128",
		"bool", "byte", "rune", "any", "true", "false", "nil":
		return true
	}
	return false
}
