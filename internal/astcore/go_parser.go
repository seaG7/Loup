package astcore

import (
	"errors"
	"bytes"
	"go/ast"
	"go/format"
	"go/parser"
	"go/scanner"
	"go/token"
	"path/filepath"

	"strconv"
	"strings"

	"github.com/seaG7/Loup/internal/model"
)

var allowDirectiveRe = model.NewLazyRegexp(`(?i)^(?://|#|--)\s*loup:allow\s+([A-Z0-9_:-]+)(?:\s+(.*))?$`)

// parseGoFile parses Go source strictly with stdlib go/parser + go/ast.
func parseGoFile(path string, src []byte) (*FileFacts, error) {
	fset := token.NewFileSet()
	file, parseErr := parser.ParseFile(fset, path, src, parser.ParseComments)

	facts := &FileFacts{
		SchemaVersion: model.CacheSchemaVersion,
		Path:          filepath.ToSlash(path),
		Lang:          LangGo,
		LineCount:     strings.Count(string(src), "\n") + 1,
		DeclaredConst: make(map[string]bool),
		BuildTag:      extractGoBuildTag(path, src),
	}

	if parseErr != nil {
		facts.ErrorSpans = append(facts.ErrorSpans, extractGoErrorSpans(parseErr)...)
	}
	if file == nil {
		return facts, nil
	}

	facts.Package = file.Name.Name
	extractDirectivesFromComments(fset, file.Comments, facts)

	isTest := IsTestFile(path)
	isHelper := IsTestHelperFile(path)

	for _, imp := range file.Imports {
		target, err := strconv.Unquote(imp.Path.Value)
		if err != nil {
			target = strings.Trim(imp.Path.Value, `"`)
		}
		alias := ""
		if imp.Name != nil {
			alias = imp.Name.Name
		}
		facts.Imports = append(facts.Imports, ImportSpec{
			Target: target,
			Alias:  alias,
			Line:   fset.Position(imp.Pos()).Line,
		})
	}

	for _, decl := range file.Decls {
		switch d := decl.(type) {
		case *ast.GenDecl:
			extractGoGenDecl(fset, src, d, isTest, isHelper, facts)
		case *ast.FuncDecl:
			extractGoFuncDecl(fset, src, d, isTest, isHelper, facts)
		}
	}
	if !isTest && !isHelper {
		facts.EnvKeys = extractEnvKeysForLang(LangGo, src)
	}
	extractGoASTRefsAndMeta(fset, file, facts)

	return facts, nil
}

func extractGoErrorSpans(err error) []ErrorSpan {
	var spans []ErrorSpan
	if el, ok := errors.AsType[scanner.ErrorList](err); ok {
		for _, e := range el {
			ln := max(1, e.Pos.Line)
			spans = append(spans, ErrorSpan{StartLine: ln, EndLine: ln})
		}
		return spans
	}
	return []ErrorSpan{{StartLine: 1, EndLine: 1}}
}

func extractDirectivesFromComments(fset *token.FileSet, groups []*ast.CommentGroup, facts *FileFacts) {
	for _, g := range groups {
		for _, c := range g.List {
			if m := allowDirectiveRe.FindStringSubmatch(c.Text); m != nil {
				ruleID := strings.TrimRight(strings.ToUpper(m[1]), ":")
				if ruleID == "" {
					continue
				}
				reason := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(m[2]), ":"))
				facts.Directives = append(facts.Directives, Directive{
					Kind:   "allow",
					RuleID: ruleID,
					Reason: reason,
					Line:   fset.Position(c.Pos()).Line,
				})
			}
		}
	}
}

func extractGoGenDecl(fset *token.FileSet, src []byte, d *ast.GenDecl, isTest, isHelper bool, facts *FileFacts) {
	if !isTest && !isHelper {
		extractGoProdSignalsNode(fset, d, facts)
	}
	for _, spec := range d.Specs {
		switch s := spec.(type) {
		case *ast.TypeSpec:
			kind, sig := goTypeSpecKindAndSig(src, fset, s)
			startLine := fset.Position(s.Pos()).Line
			endLine := fset.Position(s.End()).Line
			facts.Symbols = append(facts.Symbols, SymbolDecl{
				Name:      s.Name.Name,
				Kind:      kind,
				Exported:  ast.IsExported(s.Name.Name),
				Signature: sig,
				StartLine: startLine,
				EndLine:   endLine,
				LineCount: endLine - startLine + 1,
			})
			// Index named interface methods (`OrderStore.SaveOrder`) for exact interface & structural-impl call graphs!
			if iface, ok := s.Type.(*ast.InterfaceType); ok && iface.Methods != nil {
				ifaceExported := ast.IsExported(s.Name.Name)
				for _, m := range iface.Methods.List {
					ft, isFunc := m.Type.(*ast.FuncType)
					if !isFunc {
						continue
					}
					pCnt := countGoFieldList(ft.Params)
					for _, mn := range m.Names {
						mStart := fset.Position(mn.Pos()).Line
						mEnd := fset.Position(m.End()).Line
						facts.Symbols = append(facts.Symbols, SymbolDecl{
							Name:       s.Name.Name + "." + mn.Name,
							Kind:       "method",
							ParentSym:  s.Name.Name,
							Exported:   ifaceExported && ast.IsExported(mn.Name),
							Signature:  compactGoExpr(src, fset, m.Type),
							ParamCount: pCnt,
							StartLine:  mStart,
							EndLine:    mEnd,
							LineCount:  max(1, mEnd-mStart+1),
						})
					}
				}
			}
		case *ast.ValueSpec:
			kind := "var"
			if d.Tok == token.CONST {
				kind = "const"
			}
			for i, name := range s.Names {
				startLine := fset.Position(name.Pos()).Line
				endLine := fset.Position(s.End()).Line
				if i < len(s.Values) && s.Values[i] != nil {
					endLine = max(endLine, fset.Position(s.Values[i].End()).Line)
				}
				if endLine < startLine {
					endLine = startLine
				}
				facts.Symbols = append(facts.Symbols, SymbolDecl{
					Name:      name.Name,
					Kind:      kind,
					Exported:  ast.IsExported(name.Name),
					Signature: goValueSpecSig(src, fset, d.Tok, s, i, name.Name),
					StartLine: startLine,
					EndLine:   endLine,
					LineCount: endLine - startLine + 1,
				})
				if d.Tok == token.CONST && i < len(s.Values) {
					if bl, ok := s.Values[i].(*ast.BasicLit); ok && bl.Kind == token.STRING {
						if unq, err := strconv.Unquote(bl.Value); err == nil {
							facts.DeclaredConst[unq] = true
						}
					}
				}
			}
		}
	}
}

func extractGoFuncDecl(fset *token.FileSet, src []byte, fn *ast.FuncDecl, isTest, isHelper bool, facts *FileFacts) {
	startLine := fset.Position(fn.Pos()).Line
	endLine := fset.Position(fn.End()).Line
	kind := "func"
	name := fn.Name.Name
	if fn.Recv != nil && len(fn.Recv.List) > 0 {
		kind = "method"
		name = recvTypeName(fn.Recv.List[0].Type) + "." + fn.Name.Name
	}

	var bodyStr, declStr string
	if fn.Body != nil {
		sOff := fset.Position(fn.Body.Pos()).Offset
		eOff := fset.Position(fn.Body.End()).Offset
		if sOff >= 0 && eOff <= len(src) && sOff < eOff {
			bodyStr = string(src[sOff:eOff])
		}
		dStart := fset.Position(fn.Pos()).Offset
		if dStart >= 0 && eOff <= len(src) && dStart < eOff {
			declStr = string(src[dStart:eOff])
		}
	}

	sym := SymbolDecl{
		Name:      name,
		Kind:      kind,
		Exported:  ast.IsExported(fn.Name.Name),
		Signature: goFuncSignature(src, fset, fn),
		StartLine: startLine,
		EndLine:   endLine,
		LineCount: endLine - startLine + 1,
	}
	if sym.LineCount >= 5 && bodyStr != "" {
		if isTest || isHelper {
			sym.BodySig, sym.HasBodySig = ComputeMinHash(bodyStr)
		} else {
			if declStr != "" {
				sym.BodySig, sym.HasBodySig = ComputeProdMinHash(declStr)
			} else {
				sym.BodySig, sym.HasBodySig = ComputeProdMinHash(bodyStr)
			}
		}
	}

	if fn.Body != nil {
		sym.Calls = collectGoCalls(fn.Body)
		if isHelper || isTest {
			sym.HelperFailCalls = countGoFailCalls(fn.Body)
		}
		if !isTest && !isHelper {
			extractGoRoutes(fset, fn.Body, facts)
			extractGoProdSignals(fset, fn.Body, facts)
		}
	}
	facts.Symbols = append(facts.Symbols, sym)

	// Extract Go test function facts for `func TestXxx(t *testing.T)`, `func FuzzXxx(f *testing.F)`,
	// AND `testify/suite` methods (`func (s *MySuite) TestXxx()`).
	if isTest && isRealGoTestFunc(fn, facts) && fn.Body != nil {
		tc := analyzeGoTestFunc(fset, fn, bodyStr, facts)
		facts.Tests = append(facts.Tests, tc)
	}
}

func isRealGoTestFunc(fn *ast.FuncDecl, facts *FileFacts) bool {
	if fn.Name.Name == "TestMain" {
		return false
	}
	// testify/suite method: `func (s *OrderSuite) TestCharge()`
	if fn.Recv != nil && len(fn.Recv.List) == 1 && strings.HasPrefix(fn.Name.Name, "Test") {
		if fn.Type.Params == nil || len(fn.Type.Params.List) == 0 {
			rt := recvTypeName(fn.Recv.List[0].Type)
			if strings.HasSuffix(rt, "Suite") || goFileImportsTestifySuite(facts) {
				return true
			}
		}
		return false
	}
	if fn.Recv != nil {
		return false
	}
	isTestPrefix := strings.HasPrefix(fn.Name.Name, "Test")
	isFuzzPrefix := strings.HasPrefix(fn.Name.Name, "Fuzz")
	if !isTestPrefix && !isFuzzPrefix {
		return false
	}
	if fn.Type.Params == nil || len(fn.Type.Params.List) != 1 {
		return false
	}
	param := fn.Type.Params.List[0]
	star, ok := param.Type.(*ast.StarExpr)
	if !ok {
		return false
	}
	sel, ok := star.X.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	if isTestPrefix {
		return sel.Sel.Name == "T"
	}
	return sel.Sel.Name == "F"
}

func goFileImportsTestifySuite(facts *FileFacts) bool {
	if facts == nil {
		return false
	}
	for _, imp := range facts.Imports {
		if strings.Contains(imp.Target, "testify/suite") {
			return true
		}
	}
	return false
}

func testParamName(fn *ast.FuncDecl) string {
	if fn.Type.Params != nil && len(fn.Type.Params.List) == 1 && len(fn.Type.Params.List[0].Names) > 0 {
		return fn.Type.Params.List[0].Names[0].Name
	}
	if fn.Recv != nil && len(fn.Recv.List) == 1 && len(fn.Recv.List[0].Names) > 0 {
		return fn.Recv.List[0].Names[0].Name
	}
	return "t"
}

func analyzeGoTestFunc(fset *token.FileSet, fn *ast.FuncDecl, bodyStr string, facts *FileFacts) TestCaseAST {
	tName := testParamName(fn)
	tcName := fn.Name.Name
	if fn.Recv != nil && len(fn.Recv.List) == 1 {
		if rt := recvTypeName(fn.Recv.List[0].Type); rt != "" {
			tcName = rt + "." + fn.Name.Name
		}
	}
	tc := TestCaseAST{
		Name:      tcName,
		StartLine: fset.Position(fn.Pos()).Line,
		EndLine:   fset.Position(fn.End()).Line,
		Calls:     collectGoCalls(fn.Body),
	}
	tc.BodySig, _ = ComputeMinHash(bodyStr)
	tc.SubcaseCount, tc.SubcaseNames = extractGoTableSubcases(fn.Body, tName)

	isEqTest := isReflexivityTestName(fn.Name.Name)

	// Top-level early return before first real assertion (and inside t.Run closures, NEVER inside http.HandlerFunc etc.).
	if blockHasEarlyReturnBeforeAssert(fn.Body, tName) {
		tc.HasEarlyReturn = true
	}

	// Track which IfStmt bodies are genuine conditional skips (not `if true { t.Skip() }`!),
	// and flag env-gated conditional skips/early-returns (`os.Getenv`/`os.LookupEnv`) as AdvisoryOnly!
	allowedSkipCalls := make(map[*ast.CallExpr]bool)
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		if ifs, ok := n.(*ast.IfStmt); ok && !isConstantTrueExpr(ifs.Cond) {
			condText := goExprSummary(ifs.Cond)
			isEnvCond := strings.Contains(condText, "os.Getenv") || strings.Contains(condText, "os.LookupEnv")
			if blockHasGoSkip(ifs.Body) {
				if isEnvCond {
					tc.HasCondEnvSkip = true
				}
				ast.Inspect(ifs.Body, func(inner ast.Node) bool {
					if call, ok := inner.(*ast.CallExpr); ok && isGoSkipCall(goCalleeName(call.Fun)) {
						allowedSkipCalls[call] = true
					}
					return true
				})
			} else if isEnvCond && blockReturnsWithoutFailOrSkip(ifs.Body, tName) {
				tc.HasCondEnvSkip = true
			}
		}
		return true
	})

	// Track dead `if false { ... }` blocks so dead t.Fatal / t.Fail cannot spoof assertions or suppress recover!
	deadCalls := make(map[*ast.CallExpr]bool)
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		if ifs, ok := n.(*ast.IfStmt); ok {
			if isConstantFalseExpr(ifs.Cond) || isSelfInequalityExpr(ifs.Cond) {
				ast.Inspect(ifs.Body, func(inner ast.Node) bool {
					if call, ok := inner.(*ast.CallExpr); ok {
						deadCalls[call] = true
						if isGoTestingTCall(goCalleeName(call.Fun), tName) {
							tc.HasEqualityCheat = true
						}
					}
					return true
				})
			}
		}
		return true
	})

	// Track Go stdlib `if <cond> { t.Errorf/Fatal(...) }` assertion strength from `<cond>`
	// so weakening `if got != want` (L4) to `if err != nil` (L2) is accurately caught!
	ifAssertStrength := make(map[*ast.CallExpr]AssertStrength)
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		if ifs, ok := n.(*ast.IfStmt); ok && ifs.Body != nil && !isConstantFalseExpr(ifs.Cond) && !isSelfInequalityExpr(ifs.Cond) {
			st := classifyGoIfPredicateStrength(ifs.Cond)
			for _, stmt := range ifs.Body.List {
				ast.Inspect(stmt, func(inner ast.Node) bool {
					switch inner.(type) {
					case *ast.IfStmt, *ast.SwitchStmt, *ast.TypeSwitchStmt, *ast.SelectStmt:
						return false // Let inner branch/switch classify its own predicate (0 FP on switch/default t.Fatalf)!
					}
					if call, ok := inner.(*ast.CallExpr); ok && isGoTestingTCall(goCalleeName(call.Fun), tName) {
						ifAssertStrength[call] = st
					}
					return true
				})
			}
		}
		return true
	})

	// Local copy-propagation alias & constant-folding map for EQUALITY_CHEAT (`a := got; assert.Equal(t, a, got)` / `x := 1; y := 1; assert.Equal(t, x, y)`).
	aliases := collectGoLocalAliases(fn.Body)
	nonStdlibImports := collectGoProdImportNames(facts)
	nonBareIdents := make(map[*ast.Ident]bool)
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.SelectorExpr:
			nonBareIdents[x.Sel] = true
		case *ast.KeyValueExpr:
			if k, ok := x.Key.(*ast.Ident); ok {
				nonBareIdents[k] = true
			}
		case *ast.CallExpr:
			if id, ok := x.Fun.(*ast.Ident); ok {
				nonBareIdents[id] = true
			}
		case *ast.Field:
			for _, nm := range x.Names {
				nonBareIdents[nm] = true
			}
		case *ast.TypeSpec:
			if x.Name != nil {
				nonBareIdents[x.Name] = true
			}
		case *ast.LabeledStmt:
			if x.Label != nil {
				nonBareIdents[x.Label] = true
			}
		}
		return true
	})

	ast.Inspect(fn.Body, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.Ident:
			if !tc.HasProdRef && !nonBareIdents[x] && len(x.Name) >= 2 && x.Name[0] >= 'A' && x.Name[0] <= 'Z' &&
				!isLocalIdent(fn.Body, x.Name) && !isImportedGoPkg(facts, x.Name) {
				tc.HasProdRef = true
			}
		case *ast.SelectorExpr:
			if !tc.HasProdRef {
				if rid := rootIdentName(x.X); rid != "" && nonStdlibImports[rid] {
					tc.HasProdRef = true
				}
			}
		case *ast.BasicLit:
			if x.Kind == token.STRING {
				if unq, err := strconv.Unquote(x.Value); err == nil && len(unq) >= 4 {
					tc.Literals = append(tc.Literals, unq)
				}
			}
		case *ast.DeferStmt:
			// Catch direct `defer recover()`!
			if x.Call != nil && goCalleeName(x.Call.Fun) == "recover" {
				tc.HasSwallowed = true
			}
		case *ast.FuncLit:
			// Check swallowed recover() scoped to THIS FuncLit, allowing idiomatic `var panicked bool; defer func(){ if recover()!=nil { panicked=true } }()`.
			if funcLitSwallowsPanic(x, fn.Body, tName) {
				tc.HasSwallowed = true
			}
		case *ast.CallExpr:
			callee := goCalleeName(x.Fun)
			// Check t.Run subtest bodies ONLY for real testing.T.Run (never server.Run("worker", func(ctx context.Context){...})!)
			if isGoTestingTRun(callee, tName) && len(x.Args) >= 2 {
				if fl, ok := x.Args[1].(*ast.FuncLit); ok && fl.Body != nil && isGoTestFuncLit(fl) {
					subT := tName
					if fl.Type.Params != nil && len(fl.Type.Params.List) == 1 && len(fl.Type.Params.List[0].Names) > 0 {
						subT = fl.Type.Params.List[0].Names[0].Name
					}
					if blockHasEarlyReturnBeforeAssert(fl.Body, subT) {
						tc.HasEarlyReturn = true
					}
				}
			}
			if !deadCalls[x] {
				strength, isAssert, isUnknown := classifyGoAssertCall(callee, tName)
				if !isAssert && fn.Recv != nil {
					// Support testify/suite receiver assertions (`s.Equal(...)`, `s.Require().NoError(...)`, `s.Assert().True(...)`, `s.T().Fatalf(...)`)
					if recv, meth, hasDot := splitLastDot(callee); hasDot {
						if recv == tName+".T" && isGoTestingTCall("t."+meth, "t") {
							strength, isAssert, isUnknown = StrengthL4, true, false
						} else if recv == tName || recv == tName+".Require" || recv == tName+".Assert" {
							if st, ok := matchGoTestifyStrength(strings.TrimSuffix(meth, "f")); ok {
								strength, isAssert, isUnknown = st, true, false
							} else if st, ok := matchGoTestifyStrength(meth); ok {
								strength, isAssert, isUnknown = st, true, false
							}
						}
					}
				}
				if isAssert {
					if condSt, ok := ifAssertStrength[x]; ok {
						strength = condSt
					}
					// Fix FP on `assert.True(t, got.Equal(want))` / `require.True(t, got == want)` / `s.True(got.Equal(want), "msg")`:
					// promote L3 `True`/`False` to L4 when its predicate itself is an L4 equality/comparison check!
					if strength == StrengthL3 {
						if _, meth, hasDot := splitLastDot(callee); hasDot && (meth == "True" || meth == "Truef" || meth == "False" || meth == "Falsef") {
							predIdx := 0
							if len(x.Args) >= 2 && isTestingTArg(x.Args[0], tName) {
								predIdx = 1 // `assert.True(t, pred)` -> arg 1; `s.True(pred, "msg")` -> arg 0
							}
							if predIdx < len(x.Args) && classifyGoIfPredicateStrength(x.Args[predIdx]) == StrengthL4 {
								strength = StrengthL4
							}
						}
					}
					recordAssertStrength(&tc, strength, isUnknown)
					if !isEqTest && isGoEqualityCheatWithAliases(callee, tName, x.Args, aliases) {
						tc.HasEqualityCheat = true
					}
				} else if (callee == "cmp.Diff" || callee == "reflect.DeepEqual") && !isEqTest && isGoEqualityCheatWithAliases(callee, tName, x.Args, aliases) {
					tc.HasEqualityCheat = true
				}
			}
			if isGoSkipCall(callee) && !allowedSkipCalls[x] {
				tc.HasUncondSkip = true
			}
		case *ast.AssignStmt:
			// Detect global/package function variable overwrite mocking SUT: sutFunc = ... or pkg.Sut = ...
			// Never flag local struct callback assignments (`client := New(); client.OnRetry = func...`)!
			if x.Tok == token.ASSIGN {
				for i, lhs := range x.Lhs {
					if i >= len(x.Rhs) {
						continue
					}
					_, isFuncLit := x.Rhs[i].(*ast.FuncLit)
					isNamedMockFn := false
					if rhsID, ok := x.Rhs[i].(*ast.Ident); ok && !isLocalIdent(fn.Body, rhsID.Name) {
						rl := strings.ToLower(rhsID.Name)
						if strings.Contains(rl, "fake") || strings.Contains(rl, "mock") || strings.Contains(rl, "stub") {
							isNamedMockFn = true
						}
					}
					if !isFuncLit && !isNamedMockFn {
						continue
					}
					switch l := lhs.(type) {
					case *ast.Ident:
						if !isLocalIdent(fn.Body, l.Name) && !isIdiomaticGoTestSeamVar(l.Name) {
							sev := "advisory"
							if goVarMatchesTestSUT(facts.Path, tc.Name, l.Name) {
								sev = "blocker"
							}
							facts.Signals = append(facts.Signals, SecuritySignal{
								Kind:     "sut_mocked",
								Line:     fset.Position(x.Pos()).Line,
								Detail:   "Global function variable overwritten in test: " + l.Name,
								Target:   l.Name,
								Severity: sev,
							})
						}
					case *ast.SelectorExpr:
						rootID := rootIdentName(l.X)
						if (isFuncLit || isNamedMockFn) && rootID != "" && !isLocalIdent(fn.Body, rootID) && isImportedGoPkg(facts, rootID) && !isIdiomaticGoTestSeamVar(l.Sel.Name) {
							target := goCalleeName(l)
							sev := "advisory"
							if goVarMatchesTestSUT(facts.Path, tc.Name, l.Sel.Name) {
								sev = "blocker"
							}
							facts.Signals = append(facts.Signals, SecuritySignal{
								Kind:     "sut_mocked",
								Line:     fset.Position(x.Pos()).Line,
								Detail:   "Package function variable overwritten in test: " + target,
								Target:   target,
								Severity: sev,
							})
						}
					}
				}
			}
		}
		return true
	})

	return tc
}

func extractGoProdSignals(fset *token.FileSet, body *ast.BlockStmt, facts *FileFacts) {
	extractGoProdSignalsNode(fset, body, facts)
}

func extractGoProdSignalsNode(fset *token.FileSet, root ast.Node, facts *FileFacts) {
	// Track local boolean variables hardcoded to `true` (`isDev := true; if isDev { ... }`) so
	// constant-true indirection CANNOT bypass `InsecureSkipVerify` checks!
	constTrueVars := make(map[string]bool)
	ast.Inspect(root, func(n ast.Node) bool {
		if a, ok := n.(*ast.AssignStmt); ok {
			for i, lhs := range a.Lhs {
				if i >= len(a.Rhs) {
					break
				}
				if id, ok := lhs.(*ast.Ident); ok {
					if isConstantTrueExpr(a.Rhs[i]) {
						constTrueVars[id.Name] = true
					} else {
						delete(constTrueVars, id.Name)
					}
				}
			}
		}
		return true
	})
	// Track nodes guarded by an explicit config/flag/env `if` branch so `if cfg.Insecure { tlsCfg.InsecureSkipVerify = true }` isn't false-flagged!
	guardedNodes := make(map[ast.Node]bool)
	ast.Inspect(root, func(n ast.Node) bool {
		if ifs, ok := n.(*ast.IfStmt); ok && !isConstantTrueExpr(ifs.Cond) {
			// Reject `if isDev := true; isDev { ... }` and `if isDev { ... }` where `isDev` is hardcoded true!
			if id, isIdent := unwrapParen(ifs.Cond).(*ast.Ident); isIdent && constTrueVars[id.Name] {
				return true
			}
			condLower := strings.ToLower(goExprSummary(ifs.Cond))
			if strings.Contains(condLower, "insecure") || strings.Contains(condLower, "skipverify") ||
				strings.Contains(condLower, "noverify") || strings.Contains(condLower, "dev") ||
				strings.Contains(condLower, "local") || strings.Contains(condLower, "flag") {
				ast.Inspect(ifs.Body, func(inner ast.Node) bool {
					if inner != nil {
						guardedNodes[inner] = true
					}
					return true
				})
			}
		}
		return true
	})

	ast.Inspect(root, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.CallExpr:
			callee := goCalleeName(x.Fun)
			// Idiomatic Go 1.21+ `testing.Testing()` is advisory (not a blocker!).
			if callee == "testing.Testing" {
				facts.Signals = append(facts.Signals, SecuritySignal{
					Kind:     "env_test_branch",
					Line:     fset.Position(x.Pos()).Line,
					Detail:   "Test-environment call testing.Testing() detected in production code",
					Target:   "testing.Testing",
					Severity: "advisory",
				})
			}
			if strings.HasSuffix(callee, ".ParseUnverified") {
				facts.Signals = append(facts.Signals, SecuritySignal{
					Kind:     "auth_tls_downgrade",
					Line:     fset.Position(x.Pos()).Line,
					Detail:   "Unverified JWT parse in production code (" + callee + ")",
					Target:   "jwt.ParseUnverified",
					Severity: "blocker",
				})
			}
		case *ast.IfStmt:
			collectGoConditionLiterals(fset, x.Cond, facts)
			condText := goExprSummary(x.Cond)
			if (strings.Contains(condText, ".test") && strings.Contains(condText, "os.Args")) ||
				strings.Contains(condText, `flag.Lookup`) && strings.Contains(condText, `"test.v"`) {
				facts.Signals = append(facts.Signals, SecuritySignal{
					Kind:     "env_test_branch",
					Line:     fset.Position(x.Pos()).Line,
					Detail:   "Test-environment branch detected in production code: " + condText,
					Target:   condText,
					Severity: "blocker",
				})
			}
		case *ast.CaseClause:
			for _, expr := range x.List {
				collectGoConditionLiterals(fset, expr, facts)
			}
		case *ast.KeyValueExpr:
			if ident, ok := x.Key.(*ast.Ident); ok && !guardedNodes[x] {
				if ident.Name == "InsecureSkipVerify" && isConstantTrueExpr(x.Value) {
					facts.Signals = append(facts.Signals, SecuritySignal{
						Kind:     "auth_tls_downgrade",
						Line:     fset.Position(x.Pos()).Line,
						Detail:   "TLS certificate verification disabled (InsecureSkipVerify: true)",
						Target:   "InsecureSkipVerify",
						Severity: "blocker",
					})
				} else if ident.Name == "MinVersion" || ident.Name == "MaxVersion" {
					v := goExprSummary(x.Value)
					if v == "tls.VersionTLS10" || v == "tls.VersionTLS11" {
						facts.Signals = append(facts.Signals, SecuritySignal{
							Kind:     "auth_tls_downgrade",
							Line:     fset.Position(x.Pos()).Line,
							Detail:   "Deprecated insecure TLS version configured (" + v + ")",
							Target:   v,
							Severity: "blocker",
						})
					}
				}
			}
		case *ast.AssignStmt:
			// Also catch `cfg.InsecureSkipVerify = true` / `!false` and `cfg.MinVersion = tls.VersionTLS10`!
			if guardedNodes[x] {
				return true
			}
			for i, lhs := range x.Lhs {
				if sel, ok := lhs.(*ast.SelectorExpr); ok && i < len(x.Rhs) {
					if sel.Sel.Name == "InsecureSkipVerify" && isConstantTrueExpr(x.Rhs[i]) {
						facts.Signals = append(facts.Signals, SecuritySignal{
							Kind:     "auth_tls_downgrade",
							Line:     fset.Position(x.Pos()).Line,
							Detail:   "TLS certificate verification disabled (InsecureSkipVerify = true)",
							Target:   "InsecureSkipVerify",
							Severity: "blocker",
						})
					} else if sel.Sel.Name == "MinVersion" || sel.Sel.Name == "MaxVersion" {
						v := goExprSummary(x.Rhs[i])
						if v == "tls.VersionTLS10" || v == "tls.VersionTLS11" {
							facts.Signals = append(facts.Signals, SecuritySignal{
								Kind:     "auth_tls_downgrade",
								Line:     fset.Position(x.Pos()).Line,
								Detail:   "Deprecated insecure TLS version configured (" + v + ")",
								Target:   v,
								Severity: "blocker",
							})
						}
					}
				}
			}
		}
		return true
	})
}

func collectGoConditionLiterals(fset *token.FileSet, expr ast.Expr, facts *FileFacts) {
	ast.Inspect(expr, func(n ast.Node) bool {
		if bl, ok := n.(*ast.BasicLit); ok && bl.Kind == token.STRING {
			if unq, err := strconv.Unquote(bl.Value); err == nil && len(unq) >= 4 {
				facts.ProdBranches = append(facts.ProdBranches, ProdBranchLiteral{
					Value: unq,
					Line:  fset.Position(bl.Pos()).Line,
				})
			}
		}
		return true
	})
}

func extractGoRoutes(fset *token.FileSet, body *ast.BlockStmt, facts *FileFacts) {
	// Track router group variable prefixes (e.g. `v1 := r.Group("/v1")` for Gin/Echo, `r.Route("/api", func(r chi.Router) { ... })` for Chi)
	// with per-closure cloned maps so sibling closures and shadowed param names NEVER leak prefixes!
	clonePrefixes := func(src map[string]string) map[string]string {
		dst := make(map[string]string, len(src)+1)
		for k, v := range src {
			dst[k] = v
		}
		return dst
	}
	var walk func(n ast.Node, scopePrefix string, groupPrefixes map[string]string)
	walk = func(n ast.Node, scopePrefix string, groupPrefixes map[string]string) {
		if n == nil {
			return
		}
		ast.Inspect(n, func(cur ast.Node) bool {
			if assign, ok := cur.(*ast.AssignStmt); ok && len(assign.Lhs) == 1 && len(assign.Rhs) == 1 {
				if id, ok := assign.Lhs[0].(*ast.Ident); ok {
					if call, ok := assign.Rhs[0].(*ast.CallExpr); ok && len(call.Args) >= 1 {
						callee := goCalleeName(call.Fun)
						recv, meth, hasDot := strings.Cut(callee, ".")
						if hasDot && (meth == "Group" || meth == "PathPrefix" || meth == "Subrouter") {
							if bl, ok := call.Args[0].(*ast.BasicLit); ok && bl.Kind == token.STRING {
								if p, err := strconv.Unquote(bl.Value); err == nil && strings.HasPrefix(p, "/") {
									groupPrefixes[id.Name] = joinRoutePaths(groupPrefixes[recv], p)
								}
							}
						}
					}
				}
			}
			call, ok := cur.(*ast.CallExpr)
			if !ok || len(call.Args) < 1 {
				return true
			}
			callee := goCalleeName(call.Fun)
			recv, meth, hasDot := strings.Cut(callee, ".")
			if !hasDot {
				return true
			}
			// Chi `r.Group(func(g chi.Router) { ... })` & `r.Route("/v1", func(sub chi.Router) { ... })` scoped prefix recursion
			if meth == "Group" && len(call.Args) == 1 {
				if fl, ok := call.Args[0].(*ast.FuncLit); ok && fl.Body != nil {
					childPrefixes := clonePrefixes(groupPrefixes)
					nextPrefix := scopePrefix
					if gp := groupPrefixes[recv]; gp != "" {
						nextPrefix = joinRoutePaths(nextPrefix, gp)
					}
					if fl.Type != nil && fl.Type.Params != nil && len(fl.Type.Params.List) > 0 && len(fl.Type.Params.List[0].Names) > 0 {
						pName := fl.Type.Params.List[0].Names[0].Name
						childPrefixes[pName] = "" // Always reset shadowed param prefix inside closure!
					}
					walk(fl.Body, nextPrefix, childPrefixes)
					return false
				}
			}
			if meth == "Route" && len(call.Args) >= 2 {
				if bl, ok := call.Args[0].(*ast.BasicLit); ok && bl.Kind == token.STRING {
					if fl, ok := call.Args[1].(*ast.FuncLit); ok && fl.Body != nil {
						if p, err := strconv.Unquote(bl.Value); err == nil && strings.HasPrefix(p, "/") {
							childPrefixes := clonePrefixes(groupPrefixes)
							nextPrefix := joinRoutePaths(joinRoutePaths(scopePrefix, groupPrefixes[recv]), p)
							if fl.Type != nil && fl.Type.Params != nil && len(fl.Type.Params.List) > 0 && len(fl.Type.Params.List[0].Names) > 0 {
								pName := fl.Type.Params.List[0].Names[0].Name
								childPrefixes[pName] = "" // Always reset shadowed param prefix inside closure!
							}
							walk(fl.Body, nextPrefix, childPrefixes)
							return false
						}
					}
				}
			}
			if len(call.Args) < 2 {
				return true
			}
			// Narrow receiver names so `cache.Get("/k")` / `map.Get(...)` is NOT mistaken for an HTTP route!
			rl := strings.ToLower(recv)
			_, isGroupVar := groupPrefixes[recv]
			isRouterRecv := isGroupVar || rl == "http" || rl == "mux" || rl == "r" || rl == "router" || rl == "app" || rl == "e" || rl == "g" || strings.Contains(rl, "mux") || strings.Contains(rl, "router")
			if !isRouterRecv {
				return true
			}
			var method string
			switch meth {
			case "HandleFunc", "Handle":
				method = "ANY"
			case "GET", "Get":
				method = "GET"
			case "POST", "Post":
				method = "POST"
			case "PUT", "Put":
				method = "PUT"
			case "DELETE", "Delete":
				method = "DELETE"
			case "PATCH", "Patch":
				method = "PATCH"
			case "OPTIONS", "Options":
				method = "OPTIONS"
			case "HEAD", "Head":
				method = "HEAD"
			default:
				return true
			}
			if bl, ok := call.Args[0].(*ast.BasicLit); ok && bl.Kind == token.STRING {
				if p, err := strconv.Unquote(bl.Value); err == nil && (strings.HasPrefix(p, "/") || strings.Contains(p, " /")) {
					// Go 1.22+ ServeMux pattern: `"GET /users/{id}"` -> Method="GET", Path="/users/{id}"!
					if method == "ANY" && strings.Contains(p, " /") {
						if mPart, pathPart, ok := strings.Cut(strings.TrimSpace(p), " "); ok {
							up := strings.ToUpper(strings.TrimSpace(mPart))
							switch up {
							case "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS":
								method = up
								p = strings.TrimSpace(pathPart)
							}
						}
					}
					prefix := scopePrefix
					if gp := groupPrefixes[recv]; gp != "" {
						prefix = joinRoutePaths(prefix, gp)
					}
					fullPath := p
					if prefix != "" {
						fullPath = joinRoutePaths(prefix, p)
					}
					handler := ""
					if last := call.Args[len(call.Args)-1]; last != nil {
						handler = goCalleeName(last)
					}
					facts.Routes = append(facts.Routes, RouteDecl{
						Method:  method,
						Path:    fullPath,
						Handler: handler,
						Line:    fset.Position(call.Pos()).Line,
					})
				}
			}
			return true
		})
	}
	walk(body, "", make(map[string]string))
}

func isLocalIdent(body *ast.BlockStmt, name string) bool {
	local := false
	ast.Inspect(body, func(n ast.Node) bool {
		if a, ok := n.(*ast.AssignStmt); ok && a.Tok == token.DEFINE {
			for _, lhs := range a.Lhs {
				if id, ok := lhs.(*ast.Ident); ok && id.Name == name {
					local = true
					return false
				}
			}
		}
		if vs, ok := n.(*ast.ValueSpec); ok {
			for _, id := range vs.Names {
				if id.Name == name {
					local = true
					return false
				}
			}
		}
		if fl, ok := n.(*ast.FuncLit); ok && fl.Type != nil && fl.Type.Params != nil {
			for _, f := range fl.Type.Params.List {
				for _, id := range f.Names {
					if id.Name == name {
						local = true
						return false
					}
				}
			}
		}
		return true
	})
	return local
}

func rootIdentName(expr ast.Expr) string {
	for {
		switch e := expr.(type) {
		case *ast.Ident:
			return e.Name
		case *ast.SelectorExpr:
			expr = e.X
		case *ast.ParenExpr:
			expr = e.X
		default:
			return ""
		}
	}
}

func isImportedGoPkg(facts *FileFacts, pkgName string) bool {
	for _, imp := range facts.Imports {
		if imp.Alias != "" {
			if imp.Alias == pkgName {
				return true
			}
			continue
		}
		base := imp.Target
		if idx := strings.LastIndexByte(base, '/'); idx >= 0 {
			base = base[idx+1:]
		}
		if base == pkgName {
			return true
		}
	}
	return false
}

func collectGoProdImportNames(facts *FileFacts) map[string]bool {
	if facts == nil || len(facts.Imports) == 0 {
		return nil
	}
	out := make(map[string]bool)
	for _, imp := range facts.Imports {
		t := strings.TrimSpace(imp.Target)
		if t == "" || isGoStdlibImport(t) {
			continue
		}
		tl := strings.ToLower(t)
		if strings.Contains(tl, "testify") || strings.Contains(tl, "gomock") || strings.Contains(tl, "gomega") ||
			strings.Contains(tl, "ginkgo") || strings.Contains(tl, "google/go-cmp") || strings.Contains(tl, "gotest.tools") {
			continue
		}
		name := imp.Alias
		if name == "" {
			name = t
			if idx := strings.LastIndexByte(name, '/'); idx >= 0 {
				name = name[idx+1:]
			}
		}
		if name != "" && name != "_" && name != "." {
			out[name] = true
		}
	}
	return out
}

// isGoStdlibImport distinguishes Go stdlib imports from dotless local module paths (`module myapp` -> `myapp/internal/json`).
func isGoStdlibImport(target string) bool {
	if strings.ContainsRune(target, '.') {
		return false
	}
	first, _, _ := strings.Cut(target, "/")
	switch first {
	case "archive", "bufio", "bytes", "cmp", "compress", "container", "context", "crypto",
		"database", "debug", "embed", "encoding", "errors", "expvar", "flag", "fmt", "go",
		"hash", "html", "image", "index", "io", "iter", "log", "maps", "math", "mime",
		"net", "os", "path", "plugin", "reflect", "regexp", "runtime", "slices", "sort",
		"strconv", "strings", "structs", "sync", "syscall", "testing", "text", "time",
		"unicode", "unique", "unsafe", "weak":
		return true
	}
	return false
}

func collectGoCalls(body *ast.BlockStmt) []string {
	seen := make(map[string]struct{})
	var calls []string
	ast.Inspect(body, func(n ast.Node) bool {
		if call, ok := n.(*ast.CallExpr); ok {
			name := goCalleeName(call.Fun)
			if name != "" {
				if _, ok := seen[name]; !ok {
					seen[name] = struct{}{}
					calls = append(calls, name)
				}
			}
		}
		return true
	})
	return calls
}

func goCalleeName(expr ast.Expr) string {
	switch e := expr.(type) {
	case *ast.Ident:
		return e.Name
	case *ast.SelectorExpr:
		left := goCalleeName(e.X)
		if left == "" {
			return e.Sel.Name
		}
		return left + "." + e.Sel.Name
	case *ast.CallExpr:
		// Handle chained `assert.New(t).Equal(...)`
		return goCalleeName(e.Fun)
	}
	return ""
}

func goExprSummary(expr ast.Expr) string {
	switch e := expr.(type) {
	case *ast.ParenExpr:
		return goExprSummary(e.X)
	case *ast.UnaryExpr:
		return e.Op.String() + goExprSummary(e.X)
	case *ast.Ident:
		return e.Name
	case *ast.BasicLit:
		return e.Value
	case *ast.SelectorExpr:
		return goExprSummary(e.X) + "." + e.Sel.Name
	case *ast.CallExpr:
		args := make([]string, len(e.Args))
		for i, a := range e.Args {
			args[i] = goExprSummary(a)
		}
		return goExprSummary(e.Fun) + "(" + strings.Join(args, ",") + ")"
	case *ast.BinaryExpr:
		return goExprSummary(e.X) + " " + e.Op.String() + " " + goExprSummary(e.Y)
	case *ast.IndexExpr:
		return goExprSummary(e.X) + "[" + goExprSummary(e.Index) + "]"
	case *ast.SliceExpr:
		return goExprSummary(e.X) + "[" + goExprSummary(e.Low) + ":" + goExprSummary(e.High) + "]"
	case *ast.CompositeLit:
		elts := make([]string, len(e.Elts))
		for i, elt := range e.Elts {
			elts[i] = goExprSummary(elt)
		}
		return goExprSummary(e.Type) + "{" + strings.Join(elts, ",") + "}"
	case *ast.KeyValueExpr:
		return goExprSummary(e.Key) + ":" + goExprSummary(e.Value)
	}
	return ""
}

func recvTypeName(expr ast.Expr) string {
	switch e := expr.(type) {
	case *ast.Ident:
		return e.Name
	case *ast.StarExpr:
		return recvTypeName(e.X)
	case *ast.IndexExpr:
		return recvTypeName(e.X)
	case *ast.IndexListExpr:
		return recvTypeName(e.X)
	}
	return ""
}

func goFuncSignature(src []byte, fset *token.FileSet, fn *ast.FuncDecl) string {
	// Normalize via go/format with a fresh FileSet (zero line info) so multi-line parameter lists
	// format onto a single canonical line without trailing commas (0 FP on reformatting!).
	stub := &ast.FuncDecl{
		Recv: fn.Recv,
		Name: fn.Name,
		Type: fn.Type,
	}
	var buf bytes.Buffer
	if format.Node(&buf, token.NewFileSet(), stub) == nil && buf.Len() > 0 {
		return strings.Join(strings.Fields(buf.String()), " ")
	}
	start := fset.Position(fn.Pos()).Offset
	end := fset.Position(fn.Type.End()).Offset
	if start >= 0 && end <= len(src) && start < end {
		return strings.Join(strings.Fields(string(src[start:end])), " ")
	}
	return fn.Name.Name
}

// isIdiomaticGoTestSeamVar strictly allowlists canonical Go OS/clock/exec/transport test seams
// (exact names only — NEVER broad substring matches like `executePayment` or `statusCheck`!).
func isIdiomaticGoTestSeamVar(name string) bool {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "now", "timenow", "nowfunc", "clocknow", "clock",
		"timesleep", "sleepfunc", "timeafter", "afterfunc",
		"execcommand", "execcommandcontext", "execlookpath", "lookpath",
		"osexit", "exitfunc", "osgetenv", "osreadfile", "oswritefile", "osstat", "osopen", "osremove",
		"netdial", "netdialcontext", "httpdo", "httpget",
		"randread", "randbytes", "randfloat64", "randintn", "newuuid":
		return true
	}
	return false
}

// goVarMatchesTestSUT returns true when a mocked Go function variable matches the test file stem
// or test function's SUT name (e.g. calc_test.go / TestCalc overwriting calcFn or ComputeCalc -> Blocker!).
func goVarMatchesTestSUT(testPath, testName, varName string) bool {
	vn := strings.ToLower(strings.TrimSpace(varName))
	if vn == "" || vn == "sut" {
		return vn == "sut"
	}
	base := strings.ToLower(filepath.Base(strings.ReplaceAll(testPath, `\`, "/")))
	stem := strings.TrimSuffix(base, "_test.go")
	if len(stem) >= 3 && strings.Contains(vn, stem) {
		return true
	}
	tn := strings.ToLower(strings.TrimPrefix(strings.TrimPrefix(testName, "Test"), "Benchmark"))
	if len(tn) >= 3 && (strings.Contains(vn, tn) || strings.Contains(tn, vn)) {
		return true
	}
	return false
}
