package astcore

import (
	"errors"

	"go/ast"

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
	return parseGoFileWithMode(path, src, false)
}

func parseGoFileWithMode(path string, src []byte, light bool) (*FileFacts, error) {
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
	if !light {
		if !isTest && !isHelper {
			facts.EnvKeys = extractEnvKeysForLang(LangGo, src)
		}
		extractGoASTRefsAndMeta(fset, file, facts)
	}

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
	// Track skip-line priority (1=condEnv < 3=uncond) so unconditional t.Skip always wins over condEnv!
	skipLinePrio := 0
	recordSkipLine := func(prio, ln int) {
		if ln > 0 && prio > skipLinePrio {
			tc.SkipLine = ln
			skipLinePrio = prio
		}
	}
	// Map each IfStmt to its immediate preceding statement in the enclosing BlockStmt so
	// 2-line Go env probes (`_, err := exec.LookPath("docker"); if err != nil { t.Skip() }`) are recognized!
	prevStmtByIf := make(map[*ast.IfStmt]ast.Stmt)
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		if blk, ok := n.(*ast.BlockStmt); ok {
			for i := 1; i < len(blk.List); i++ {
				if ifs, ok := blk.List[i].(*ast.IfStmt); ok {
					prevStmtByIf[ifs] = blk.List[i-1]
				}
			}
		}
		return true
	})

	allowedSkipCalls := make(map[*ast.CallExpr]bool)
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		if ifs, ok := n.(*ast.IfStmt); ok && !isConstantTrueExpr(ifs.Cond) {
			condText := goExprSummary(ifs.Cond)
			isEnvCond := strings.Contains(condText, "os.Getenv") || strings.Contains(condText, "os.LookupEnv")
			if blockHasGoSkip(ifs.Body) {
				if isEnvCond {
					tc.HasCondEnvSkip = true
					firstCallLine := 0
					ast.Inspect(ifs.Body, func(inner ast.Node) bool {
						if call, ok := inner.(*ast.CallExpr); ok && isGoSkipCall(goCalleeName(call.Fun)) {
							allowedSkipCalls[call] = true
							if firstCallLine == 0 {
								firstCallLine = fset.Position(call.Pos()).Line
							}
						}
						return true
					})
					if firstCallLine > 0 {
						recordSkipLine(1, firstCallLine)
					} else {
						recordSkipLine(1, fset.Position(ifs.Pos()).Line)
					}
				} else if !isGoErrorTriggeredSkipIf(ifs, prevStmtByIf[ifs]) {
					ast.Inspect(ifs.Body, func(inner ast.Node) bool {
						if call, ok := inner.(*ast.CallExpr); ok && isGoSkipCall(goCalleeName(call.Fun)) {
							allowedSkipCalls[call] = true
						}
						return true
					})
				}
			} else if isEnvCond && blockReturnsWithoutFailOrSkip(ifs.Body, tName) {
				tc.HasCondEnvSkip = true
				recordSkipLine(1, fset.Position(ifs.Pos()).Line)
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
					if (strength > StrengthL1 || isUnknown) && goAssertUsesOnlyWildcardArgs(x, callee, tName) {
						strength = StrengthL1
						isUnknown = false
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
				recordSkipLine(3, fset.Position(x.Pos()).Line)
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

// isGoErrorTriggeredSkipIf reports whether `if err != nil { t.Skip(...) }` is an error-triggered skip
// on a SUT/test operation rather than a legitimate platform/env/tool-availability probe
// (`os.Stat`, `os.IsNotExist`, `exec.LookPath`, `net.Dial`, `sql.Open`, `testing.Short`, `runtime.GOOS`, `has*`, `check*`).
func isGoErrorTriggeredSkipIf(ifs *ast.IfStmt, prevStmt ast.Stmt) bool {
	if ifs == nil || ifs.Cond == nil {
		return false
	}
	if !goCondChecksErrNotNil(ifs.Cond) {
		return false
	}
	var parts []string
	collectCalls := func(node ast.Node) {
		if node == nil {
			return
		}
		ast.Inspect(node, func(n ast.Node) bool {
			if call, ok := n.(*ast.CallExpr); ok {
				parts = append(parts, goCalleeName(call.Fun))
			}
			return true
		})
	}
	collectCalls(ifs.Cond)
	if ifs.Init != nil {
		collectCalls(ifs.Init)
	} else if prevStmt != nil {
		collectCalls(prevStmt)
	}
	combined := strings.ToLower(strings.Join(parts, " "))
	for _, safeProbe := range []string{
		"os.stat", "os.lstat", "os.open", "os.symlink", "os.isnotexist", "errors.is",
		"exec.lookpath", "exec.command", "net.dial", "net.listen", "sql.open", ".ping",
		"os.getenv", "os.lookupenv", "os.geteuid", "testing.short", "runtime.goos", "runtime.goarch",
	} {
		if strings.Contains(combined, safeProbe) {
			return false
		}
	}
	for _, tok := range strings.Fields(combined) {
		leaf := tok
		if dot := strings.LastIndexByte(leaf, '.'); dot >= 0 {
			leaf = leaf[dot+1:]
		}
		if strings.HasPrefix(leaf, "has") || strings.HasPrefix(leaf, "check") || strings.HasPrefix(leaf, "require") || strings.HasPrefix(leaf, "skip") || strings.HasPrefix(leaf, "is") {
			return false
		}
	}
	return true
}

func goCondChecksErrNotNil(cond ast.Expr) bool {
	isErrIdent := func(e ast.Expr) bool {
		id, ok := e.(*ast.Ident)
		if !ok {
			return false
		}
		return id.Name == "err" || id.Name == "e" || strings.HasSuffix(id.Name, "Err")
	}
	isNilIdent := func(e ast.Expr) bool {
		id, ok := e.(*ast.Ident)
		return ok && id.Name == "nil"
	}
	found := false
	ast.Inspect(cond, func(n ast.Node) bool {
		if found {
			return false
		}
		bin, ok := n.(*ast.BinaryExpr)
		if !ok || bin.Op != token.NEQ {
			return true
		}
		if (isErrIdent(bin.X) && isNilIdent(bin.Y)) || (isNilIdent(bin.X) && isErrIdent(bin.Y)) {
			found = true
			return false
		}
		return true
	})
	return found
}

// goAssertUsesOnlyWildcardArgs detects `assert.Equal(t, mock.Anything, got)` / `m.EXPECT().Fn(gomock.Any())`
// ONLY when a wildcard is the sole asserted value or EVERY non-context argument is a wildcard
// (preserving idiomatic `m.EXPECT().Save(gomock.Any(), wantOrder)` and Go 1.18+ `any(42)` type conversions!).
func goAssertUsesOnlyWildcardArgs(call *ast.CallExpr, callee, tName string) bool {
	if call == nil || len(call.Args) == 0 {
		return false
	}
	isWildcardExpr := func(e ast.Expr) bool {
		c, ok := e.(*ast.CallExpr)
		if ok {
			nm := strings.ToLower(goCalleeName(c.Fun))
			// `any(expr)` in Go 1.18+ is a type conversion (len(c.Args) == 1), NEVER a gomock.Any() wildcard!
			if len(c.Args) == 0 && (nm == "any" || strings.HasSuffix(nm, ".any")) {
				return true
			}
			return strings.HasSuffix(nm, ".anything") || strings.HasSuffix(nm, ".anythingoftype")
		}
		if sel, ok := e.(*ast.SelectorExpr); ok {
			nm := strings.ToLower(goCalleeName(sel))
			return strings.HasSuffix(nm, ".anything")
		}
		return false
	}
	// Check testify `assert.Equal(t, mock.Anything, got)` / `require.EqualValues(t, got, mock.Anything)`
	args := call.Args
	if len(args) >= 2 {
		if id, ok := args[0].(*ast.Ident); ok && id.Name == tName {
			args = args[1:]
		}
	}
	_, meth, hasDot := splitLastDot(callee)
	if hasDot {
		switch strings.TrimSuffix(meth, "f") {
		case "Equal", "EqualValues", "Exactly", "Same":
			if len(args) >= 2 && (isWildcardExpr(args[0]) || isWildcardExpr(args[1])) {
				return true
			}
			return false
		case "AssertCalled":
			// First arg after `t` is the mocked method name string literal (e.g. "Save").
			if len(args) >= 2 {
				if bl, ok := args[0].(*ast.BasicLit); ok && bl.Kind == token.STRING {
					args = args[1:]
				}
			}
		}
	}
	// For mock expectation matchers: downgrade ONLY if >= 1 wildcard and ALL args are wildcards!
	wildcards := 0
	for _, a := range args {
		if isWildcardExpr(a) {
			wildcards++
		}
	}
	return wildcards > 0 && wildcards == len(args)
}
