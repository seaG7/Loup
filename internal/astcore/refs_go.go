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
		if local == "." {
			imp.Bindings = []ImportBinding{{
				LocalName:    ".",
				ImportedName: "*",
				IsNamespace:  true,
			}}
		} else if local != "" && local != "_" {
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
			// Extract signature type refs (params, results & generic type-param constraints),
			// skipping generic type parameter identifiers (`T`, `Item`, `Key`) so they never emit false refs!
			if d.Type != nil {
				var typeParamNames map[string]bool
				if d.Type.TypeParams != nil {
					typeParamNames = make(map[string]bool, len(d.Type.TypeParams.List))
					// Collect ALL type param names first so `[S ~[]Elem, Elem any]` skips forward-referenced params too!
					for _, tp := range d.Type.TypeParams.List {
						for _, nm := range tp.Names {
							typeParamNames[nm.Name] = true
						}
					}
					for _, tp := range d.Type.TypeParams.List {
						if tp.Type != nil {
							collectGoTypeRefsSkipping(fset, tp.Type, symIdx, typeParamNames, appendRef)
						}
					}
				}
				if d.Type.Params != nil {
					collectGoTypeRefsSkipping(fset, d.Type.Params, symIdx, typeParamNames, appendRef)
				}
				if d.Type.Results != nil {
					collectGoTypeRefsSkipping(fset, d.Type.Results, symIdx, typeParamNames, appendRef)
				}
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
					var typeSpecParams map[string]bool
					if s.TypeParams != nil {
						typeSpecParams = make(map[string]bool, len(s.TypeParams.List))
						for _, tp := range s.TypeParams.List {
							for _, nm := range tp.Names {
								typeSpecParams[nm.Name] = true
							}
						}
						for _, tp := range s.TypeParams.List {
							if tp.Type != nil {
								collectGoTypeRefsSkipping(fset, tp.Type, symIdx, typeSpecParams, appendRef)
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
									if n != "" && !typeSpecParams[n] {
										appendRef(SymbolRef{Name: n, Qualifier: q, Kind: "extends", EnclosingSymIdx: symIdx, Line: fset.Position(fld.Pos()).Line})
									}
									collectGoGenericTypeArgs(fset, fld.Type, symIdx, appendRef)
								} else {
									collectGoTypeRefsSkipping(fset, fld.Type, symIdx, typeSpecParams, appendRef)
								}
							}
						}
					case *ast.InterfaceType:
						if t.Methods != nil {
							for _, m := range t.Methods.List {
								if len(m.Names) == 0 {
									q, n := goExprQualName(m.Type)
									if n != "" && !typeSpecParams[n] {
										appendRef(SymbolRef{Name: n, Qualifier: q, Kind: "extends", EnclosingSymIdx: symIdx, Line: fset.Position(m.Pos()).Line})
										collectGoGenericTypeArgs(fset, m.Type, symIdx, appendRef)
									} else {
										// Type-set union constraints like `~model.Order | model.Invoice`
										collectGoTypeRefsSkipping(fset, m.Type, symIdx, typeSpecParams, appendRef)
									}
								} else {
									collectGoTypeRefsSkipping(fset, m.Type, symIdx, typeSpecParams, appendRef)
								}
							}
						}
					default:
						if s.Assign.IsValid() {
							// Go type alias (`type Alias = Concrete` / `type Alias = pkg.Concrete`) -> emit `extends` so method resolution follows alias!
							if aq, an := goExprQualName(s.Type); an != "" {
								appendRef(SymbolRef{Name: an, Qualifier: aq, Kind: "extends", EnclosingSymIdx: symIdx, Line: fset.Position(s.Pos()).Line})
							}
							collectGoGenericTypeArgs(fset, s.Type, symIdx, appendRef)
						} else {
							collectGoTypeRefs(fset, s.Type, symIdx, appendRef)
						}
					}
				case *ast.ValueSpec:
					if s.Type != nil {
						collectGoTypeRefs(fset, s.Type, -1, appendRef)
						// Capture compile-time interface assertions: `var _ Iface = (*Impl)(nil)` / `var _ Iface = Impl{}`
						// including cross-file same-package `Impl` declarations via `go_implements`!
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
									} else {
										targetName := ifaceN
										if ifaceQ != "" {
											targetName = ifaceQ + "." + ifaceN
										}
										appendRef(SymbolRef{
											Name:            targetName,
											Qualifier:       implN,
											Kind:            "go_implements",
											EnclosingSymIdx: -1,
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
	collectGoTypeRefsSkipping(fset, node, symIdx, nil, emit)
}

func collectGoTypeRefsSkipping(fset *token.FileSet, node ast.Node, symIdx int16, skipNames map[string]bool, emit func(SymbolRef)) {
	ast.Inspect(node, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.SelectorExpr:
			if id, ok := x.X.(*ast.Ident); ok && x.Sel != nil {
				emit(SymbolRef{Name: x.Sel.Name, Qualifier: id.Name, Kind: "type", EnclosingSymIdx: symIdx, Line: fset.Position(x.Pos()).Line})
				return false
			}
		case *ast.Ident:
			if skipNames[x.Name] {
				return true
			}
			if len(x.Name) >= 2 && x.Name[0] >= 'A' && x.Name[0] <= 'Z' {
				emit(SymbolRef{Name: x.Name, Kind: "type", EnclosingSymIdx: symIdx, Line: fset.Position(x.Pos()).Line})
			}
		}
		return true
	})
}

type goVarScope struct {
	typ      string
	declEnd  token.Pos
	scopeEnd token.Pos
}

func goQualTypeName(q, tn string) string {
	if tn == "" {
		return ""
	}
	if q != "" {
		return q + "." + tn
	}
	return tn
}

func lookupGoVarType(varTypes map[string][]goVarScope, name string, pos token.Pos) (string, bool) {
	scopes := varTypes[name]
	best := ""
	bestSpan := token.Pos(0)
	found := false
	for _, sc := range scopes {
		if pos <= sc.declEnd {
			continue
		}
		if sc.scopeEnd.IsValid() && pos > sc.scopeEnd {
			continue
		}
		span := sc.scopeEnd - sc.declEnd
		if !found || (sc.scopeEnd.IsValid() && (!bestSpan.IsValid() || span < bestSpan)) {
			best = sc.typ
			bestSpan = span
			found = true
		}
	}
	return best, found
}

func collectGoBodyRefs(
	fset *token.FileSet,
	node ast.Node,
	symIdx int16,
	impLocals map[string]bool,
	structFields map[string]map[string]string,
	varTypes map[string][]goVarScope,
	emit func(SymbolRef),
) {
	ast.Inspect(node, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.CallExpr:
			ln := fset.Position(x.Pos()).Line
			hasSpread := x.Ellipsis.IsValid()
			argCount := len(x.Args)
			// Go multi-return forwarding `foo(bar())` passes multiple values from 1 CallExpr arg!
			if !hasSpread && argCount == 1 {
				if _, isCall := x.Args[0].(*ast.CallExpr); isCall {
					hasSpread = true
				}
			}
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
			// Capture callback function values passed as arguments (e.g. `http.HandleFunc("/x", handleLogin)`
			// including unexported same-package handlers when not shadowed by a local variable!).
			for _, arg := range x.Args {
				switch a := arg.(type) {
				case *ast.SelectorExpr:
					if _, ok := a.X.(*ast.Ident); ok && a.Sel != nil {
						if ast.IsExported(a.Sel.Name) {
							q := resolveGoSelectorReceiver(a.X, impLocals, structFields, varTypes)
							emit(SymbolRef{Name: a.Sel.Name, Qualifier: q, Kind: "value", EnclosingSymIdx: symIdx, Line: fset.Position(a.Pos()).Line})
						}
					}
				case *ast.Ident:
					if len(a.Name) >= 3 && !isGoBuiltinOrTrivial(a.Name) {
						if _, isLocal := lookupGoVarType(varTypes, a.Name, a.Pos()); !isLocal {
							emit(SymbolRef{Name: a.Name, Kind: "value", EnclosingSymIdx: symIdx, Line: fset.Position(a.Pos()).Line})
						}
					}
				}
			}
		case *ast.CompositeLit:
			if x.Type != nil {
				q, name := goExprQualName(x.Type)
				if name != "" {
					emit(SymbolRef{Name: name, Qualifier: q, Kind: "type", EnclosingSymIdx: symIdx, Line: fset.Position(x.Pos()).Line})
					// Emit exact `Type.Field` references for keyed Go struct literals (`Config{Timeout: 5}`)!
					for _, elt := range x.Elts {
						if kv, ok := elt.(*ast.KeyValueExpr); ok {
							if keyID, ok := kv.Key.(*ast.Ident); ok && keyID.Name != "" && ast.IsExported(keyID.Name) {
								emit(SymbolRef{Name: name + "." + keyID.Name, Qualifier: q, Kind: "field", EnclosingSymIdx: symIdx, Line: fset.Position(keyID.Pos()).Line})
							}
						}
					}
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
				q, tn := goExprQualName(fld.Type)
				qt := goQualTypeName(q, tn)
				if qt == "" {
					continue
				}
				if len(fld.Names) == 0 {
					fm[tn] = qt
				} else {
					for _, nm := range fld.Names {
						fm[nm.Name] = qt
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

func collectGoFuncVarTypes(fn *ast.FuncDecl) map[string][]goVarScope {
	out := make(map[string][]goVarScope)
	fnEnd := token.NoPos
	if fn.Body != nil {
		fnEnd = fn.Body.End()
	}
	addBinding := func(name, typ string, declEnd, scopeEnd token.Pos) {
		if name == "" || name == "_" || typ == "" || len(out) >= 64 {
			return
		}
		out[name] = append(out[name], goVarScope{typ: typ, declEnd: declEnd, scopeEnd: scopeEnd})
	}
	addList := func(fl *ast.FieldList) {
		if fl == nil {
			return
		}
		for _, f := range fl.List {
			if q, tn := goExprQualName(f.Type); tn != "" {
				qt := goQualTypeName(q, tn)
				for _, nm := range f.Names {
					addBinding(nm.Name, qt, token.NoPos, fnEnd)
				}
			}
		}
	}
	addList(fn.Recv)
	if fn.Type != nil {
		addList(fn.Type.Params)
	}
	if fn.Body != nil {
		// Block-scoped walk so inner `if`/`for`/`switch`/`select`/closure variables stay tightly scoped!
		var walkBlock func(n ast.Node, scopeEnd token.Pos)
		walkExprFuncLits := func(expr ast.Expr) {
			if expr == nil || len(out) >= 64 {
				return
			}
			ast.Inspect(expr, func(n ast.Node) bool {
				if len(out) >= 64 {
					return false
				}
				if fl, ok := n.(*ast.FuncLit); ok && fl.Body != nil {
					if fl.Type != nil && fl.Type.Params != nil {
						for _, f := range fl.Type.Params.List {
							if q, tn := goExprQualName(f.Type); tn != "" {
								qt := goQualTypeName(q, tn)
								for _, nm := range f.Names {
									addBinding(nm.Name, qt, fl.Body.Pos(), fl.Body.End())
								}
							}
						}
					}
					walkBlock(fl.Body, fl.Body.End())
					return false // walkBlock handles nested FuncLits inside fl.Body
				}
				return true
			})
		}
		walkBlock = func(n ast.Node, scopeEnd token.Pos) {
			if n == nil || len(out) >= 64 {
				return
			}
			switch s := n.(type) {
			case *ast.BlockStmt:
				for _, st := range s.List {
					walkBlock(st, s.End())
				}
			case *ast.LabeledStmt:
				walkBlock(s.Stmt, scopeEnd)
			case *ast.IfStmt:
				if s.Init != nil {
					walkBlock(s.Init, s.End())
				}
				walkExprFuncLits(s.Cond)
				walkBlock(s.Body, s.Body.End())
				if s.Else != nil {
					walkBlock(s.Else, s.End())
				}
			case *ast.ForStmt:
				if s.Init != nil {
					walkBlock(s.Init, s.End())
				}
				walkBlock(s.Body, s.Body.End())
			case *ast.RangeStmt:
				walkExprFuncLits(s.X)
				walkBlock(s.Body, s.Body.End())
			case *ast.SwitchStmt:
				if s.Init != nil {
					walkBlock(s.Init, s.End())
				}
				if s.Body != nil {
					for _, st := range s.Body.List {
						walkBlock(st, st.End())
					}
				}
			case *ast.TypeSwitchStmt:
				if s.Init != nil {
					walkBlock(s.Init, s.End())
				}
				if s.Body != nil {
					for _, st := range s.Body.List {
						walkBlock(st, st.End())
					}
				}
			case *ast.SelectStmt:
				if s.Body != nil {
					for _, st := range s.Body.List {
						walkBlock(st, st.End())
					}
				}
			case *ast.CaseClause:
				for _, st := range s.Body {
					walkBlock(st, s.End())
				}
			case *ast.CommClause:
				if s.Comm != nil {
					walkBlock(s.Comm, s.End())
				}
				for _, st := range s.Body {
					walkBlock(st, s.End())
				}
			case *ast.ExprStmt:
				walkExprFuncLits(s.X)
			case *ast.GoStmt:
				walkExprFuncLits(s.Call)
			case *ast.DeferStmt:
				walkExprFuncLits(s.Call)
			case *ast.ReturnStmt:
				for _, r := range s.Results {
					walkExprFuncLits(r)
				}
			case *ast.DeclStmt:
				if gd, ok := s.Decl.(*ast.GenDecl); ok {
					for _, sp := range gd.Specs {
						if vs, ok := sp.(*ast.ValueSpec); ok {
							if q, tn := goExprQualName(vs.Type); tn != "" {
								qt := goQualTypeName(q, tn)
								for _, nm := range vs.Names {
									addBinding(nm.Name, qt, vs.End(), scopeEnd)
								}
							}
							for _, val := range vs.Values {
								walkExprFuncLits(val)
							}
						}
					}
				}
			case *ast.AssignStmt:
				for _, rhs := range s.Rhs {
					walkExprFuncLits(rhs)
				}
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
							if q, tn := goExprQualName(rv.Type); tn != "" {
								addBinding(id.Name, goQualTypeName(q, tn), s.End(), scopeEnd)
							}
						case *ast.TypeAssertExpr:
							if rv.Type != nil {
								if q, tn := goExprQualName(rv.Type); tn != "" {
									addBinding(id.Name, goQualTypeName(q, tn), s.End(), scopeEnd)
								}
							}
						case *ast.CallExpr:
							if q, fnName := goExprQualName(rv.Fun); strings.HasPrefix(fnName, "New") && len(fnName) >= 5 && fnName[3] >= 'A' && fnName[3] <= 'Z' {
								addBinding(id.Name, goQualTypeName(q, fnName[3:]), s.End(), scopeEnd)
							}
						}
					}
				}
			}
		}
		walkBlock(fn.Body, fn.Body.End())
	}
	return out
}

func resolveGoSelectorReceiver(expr ast.Expr, impLocals map[string]bool, structFields map[string]map[string]string, varTypes map[string][]goVarScope) string {
	switch e := expr.(type) {
	case *ast.Ident:
		if vt, ok := lookupGoVarType(varTypes, e.Name, e.Pos()); ok {
			return vt
		}
		if impLocals[e.Name] {
			return e.Name
		}
		return e.Name
	case *ast.SelectorExpr:
		if id, ok := e.X.(*ast.Ident); ok && e.Sel != nil {
			if vt, ok := lookupGoVarType(varTypes, id.Name, id.Pos()); ok {
				if fType := structFields[vt][e.Sel.Name]; fType != "" {
					return fType
				}
				// Defer cross-file same-package struct field resolution (`Server.store`) to graph builder!
				if vt != "" && !strings.Contains(vt, ".") {
					return vt + "." + e.Sel.Name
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
