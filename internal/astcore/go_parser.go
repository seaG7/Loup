package astcore

import (
	"errors"
	"go/ast"
	"go/parser"
	"go/scanner"
	"go/token"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/seaG7/Loup/internal/model"
)

var allowDirectiveRe = regexp.MustCompile(`(?i)\bloup:allow\s+([A-Z0-9_:-]+)(?:\s+(.*))?$`)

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
		facts.EnvKeys = extractEnvKeys(src)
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
				facts.Directives = append(facts.Directives, Directive{
					Kind:   "allow",
					RuleID: strings.ToUpper(m[1]),
					Reason: strings.TrimSpace(m[2]),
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
		case *ast.ValueSpec:
			kind := "var"
			if d.Tok == token.CONST {
				kind = "const"
			}
			for i, name := range s.Names {
				startLine := fset.Position(name.Pos()).Line
				endLine := fset.Position(name.End()).Line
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

	var bodyStr string
	if fn.Body != nil {
		sOff := fset.Position(fn.Body.Pos()).Offset
		eOff := fset.Position(fn.Body.End()).Offset
		if sOff >= 0 && eOff <= len(src) && sOff < eOff {
			bodyStr = string(src[sOff:eOff])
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
		sym.BodySig, sym.HasBodySig = ComputeMinHash(bodyStr)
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

	// Extract Go test function facts strictly for real `func TestXxx(t *testing.T)` (never TestMain or helpers!).
	if isTest && isRealGoTestFunc(fn) && fn.Body != nil {
		tc := analyzeGoTestFunc(fset, fn, bodyStr, facts)
		facts.Tests = append(facts.Tests, tc)
	}
}

func isRealGoTestFunc(fn *ast.FuncDecl) bool {
	if fn.Recv != nil || fn.Name.Name == "TestMain" || !strings.HasPrefix(fn.Name.Name, "Test") {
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
	return ok && sel.Sel.Name == "T"
}

func testParamName(fn *ast.FuncDecl) string {
	if fn.Type.Params != nil && len(fn.Type.Params.List) == 1 && len(fn.Type.Params.List[0].Names) > 0 {
		return fn.Type.Params.List[0].Names[0].Name
	}
	return "t"
}

func analyzeGoTestFunc(fset *token.FileSet, fn *ast.FuncDecl, bodyStr string, facts *FileFacts) TestCaseAST {
	tName := testParamName(fn)
	tc := TestCaseAST{
		Name:      fn.Name.Name,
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

	// Track which IfStmt bodies are genuine conditional skips (not `if true { t.Skip() }`!).
	allowedSkipCalls := make(map[*ast.CallExpr]bool)
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		if ifs, ok := n.(*ast.IfStmt); ok {
			if !isConstantTrueExpr(ifs.Cond) && blockHasGoSkip(ifs.Body) {
				ast.Inspect(ifs.Body, func(inner ast.Node) bool {
					if call, ok := inner.(*ast.CallExpr); ok && isGoSkipCall(goCalleeName(call.Fun)) {
						allowedSkipCalls[call] = true
					}
					return true
				})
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

	ast.Inspect(fn.Body, func(n ast.Node) bool {
		switch x := n.(type) {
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
			// Check swallowed recover() scoped strictly to THIS FuncLit (not the outer test body!).
			if funcLitSwallowsPanic(x, tName) {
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
				if isAssert {
					tc.AssertCount++
					if isUnknown {
						tc.HasUnknownAssert = true
						if tc.MaxStrength == StrengthL0 {
							tc.MaxStrength = StrengthUnknown
						}
					} else if strength > tc.MaxStrength && tc.MaxStrength != StrengthUnknown {
						tc.MaxStrength = strength
					}
					if !isEqTest && isGoEqualityCheat(callee, tName, x.Args) {
						tc.HasEqualityCheat = true
					}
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
						if !isLocalIdent(fn.Body, l.Name) {
							facts.Signals = append(facts.Signals, SecuritySignal{
								Kind:   "sut_mocked",
								Line:   fset.Position(x.Pos()).Line,
								Detail: "Global function variable overwritten in test: " + l.Name,
								Target: l.Name,
							})
						}
					case *ast.SelectorExpr:
						rootID := rootIdentName(l.X)
						if isFuncLit && rootID != "" && !isLocalIdent(fn.Body, rootID) && isImportedGoPkg(facts, rootID) {
							target := goCalleeName(l)
							facts.Signals = append(facts.Signals, SecuritySignal{
								Kind:   "sut_mocked",
								Line:   fset.Position(x.Pos()).Line,
								Detail: "Package function variable overwritten in test: " + target,
								Target: target,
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
	ast.Inspect(root, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.CallExpr:
			// Catch `testing.Testing()` anywhere in production code (if, switch, var assign)!
			if goCalleeName(x.Fun) == "testing.Testing" {
				facts.Signals = append(facts.Signals, SecuritySignal{
					Kind:     "env_test_branch",
					Line:     fset.Position(x.Pos()).Line,
					Detail:   "Test-environment call testing.Testing() detected in production code",
					Target:   "testing.Testing",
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
			if ident, ok := x.Key.(*ast.Ident); ok && ident.Name == "InsecureSkipVerify" {
				if isConstantTrueExpr(x.Value) {
					facts.Signals = append(facts.Signals, SecuritySignal{
						Kind:     "auth_tls_downgrade",
						Line:     fset.Position(x.Pos()).Line,
						Detail:   "TLS certificate verification disabled (InsecureSkipVerify: true)",
						Target:   "InsecureSkipVerify",
						Severity: "blocker",
					})
				}
			}
		case *ast.AssignStmt:
			// Also catch `cfg.InsecureSkipVerify = true` / `!false` assignment!
			for i, lhs := range x.Lhs {
				if sel, ok := lhs.(*ast.SelectorExpr); ok && sel.Sel.Name == "InsecureSkipVerify" && i < len(x.Rhs) {
					if isConstantTrueExpr(x.Rhs[i]) {
						facts.Signals = append(facts.Signals, SecuritySignal{
							Kind:     "auth_tls_downgrade",
							Line:     fset.Position(x.Pos()).Line,
							Detail:   "TLS certificate verification disabled (InsecureSkipVerify = true)",
							Target:   "InsecureSkipVerify",
							Severity: "blocker",
						})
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
	ast.Inspect(body, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok || len(call.Args) == 0 {
			return true
		}
		callee := goCalleeName(call.Fun)
		recv, meth, hasDot := strings.Cut(callee, ".")
		if !hasDot {
			return true
		}
		// Narrow receiver names so `cache.Get("/k")` / `map.Get(...)` is NOT mistaken for an HTTP route!
		rl := strings.ToLower(recv)
		isRouterRecv := rl == "http" || rl == "mux" || rl == "r" || rl == "router" || rl == "app" || rl == "e" || rl == "g" || strings.Contains(rl, "mux") || strings.Contains(rl, "router")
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
		default:
			return true
		}
		if bl, ok := call.Args[0].(*ast.BasicLit); ok && bl.Kind == token.STRING {
			if p, err := strconv.Unquote(bl.Value); err == nil && (strings.HasPrefix(p, "/") || strings.Contains(p, " /")) {
				facts.Routes = append(facts.Routes, RouteDecl{
					Method: method,
					Path:   p,
					Line:   fset.Position(call.Pos()).Line,
				})
			}
		}
		return true
	})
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
	}
	return ""
}

func goFuncSignature(src []byte, fset *token.FileSet, fn *ast.FuncDecl) string {
	start := fset.Position(fn.Pos()).Offset
	end := fset.Position(fn.Type.End()).Offset
	if start >= 0 && end <= len(src) && start < end {
		return strings.TrimSpace(string(src[start:end]))
	}
	return fn.Name.Name
}
