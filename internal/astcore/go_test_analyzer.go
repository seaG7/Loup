package astcore

import (
	"go/ast"
	"go/token"
	"strconv"
	"strings"
)

func extractGoTableSubcases(body *ast.BlockStmt, tName string) (int, []string) {
	rangedNames := make(map[string]bool)
	ast.Inspect(body, func(n ast.Node) bool {
		if rs, ok := n.(*ast.RangeStmt); ok {
			if id, ok := rs.X.(*ast.Ident); ok {
				rangedNames[id.Name] = true
			}
		}
		return true
	})

	var count int
	var names []string
	ast.Inspect(body, func(n ast.Node) bool {
		if ifs, ok := n.(*ast.IfStmt); ok && (isConstantFalseExpr(ifs.Cond) || isSelfInequalityExpr(ifs.Cond)) {
			return false // Never count dead `if false { t.Run(...) }` subcases!
		}
		switch x := n.(type) {
		case *ast.ValueSpec:
			for i, id := range x.Names {
				if rangedNames[id.Name] && i < len(x.Values) {
					if cl, ok := x.Values[i].(*ast.CompositeLit); ok {
						nSub, subNames := extractCompositeTableItems(cl)
						count += nSub
						names = append(names, subNames...)
					}
				}
			}
		case *ast.AssignStmt:
			if len(x.Lhs) == 1 && len(x.Rhs) == 1 {
				if id, ok := x.Lhs[0].(*ast.Ident); ok && rangedNames[id.Name] {
					if cl, ok := x.Rhs[0].(*ast.CompositeLit); ok {
						nSub, subNames := extractCompositeTableItems(cl)
						count += nSub
						names = append(names, subNames...)
					}
				}
			}
		case *ast.RangeStmt:
			if cl, ok := x.X.(*ast.CompositeLit); ok {
				nSub, subNames := extractCompositeTableItems(cl)
				count += nSub
				names = append(names, subNames...)
			}
		case *ast.CallExpr:
			if isGoTestingTRun(goCalleeName(x.Fun), tName) && len(x.Args) >= 1 {
				if bl, ok := x.Args[0].(*ast.BasicLit); ok && bl.Kind == token.STRING {
					count++
					if unq, err := strconv.Unquote(bl.Value); err == nil {
						names = append(names, unq)
					}
				}
			}
		}
		return true
	})
	return count, names
}

func extractCompositeTableItems(cl *ast.CompositeLit) (int, []string) {
	switch cl.Type.(type) {
	case *ast.ArrayType, *ast.MapType:
		if len(cl.Elts) >= 2 && compositeHasStructElements(cl.Elts) {
			var names []string
			for _, elt := range cl.Elts {
				if kv, ok := elt.(*ast.KeyValueExpr); ok {
					if bl, ok := kv.Key.(*ast.BasicLit); ok && bl.Kind == token.STRING {
						if unq, err := strconv.Unquote(bl.Value); err == nil {
							names = append(names, unq)
						}
					}
				}
			}
			return len(cl.Elts), names
		}
	}
	return 0, nil
}

func compositeHasStructElements(elts []ast.Expr) bool {
	for _, e := range elts {
		switch v := e.(type) {
		case *ast.CompositeLit:
			return true
		case *ast.UnaryExpr:
			if v.Op == token.AND {
				if _, ok := v.X.(*ast.CompositeLit); ok {
					return true
				}
			}
		case *ast.KeyValueExpr:
			if _, ok := v.Value.(*ast.CompositeLit); ok {
				return true
			}
			if u, ok := v.Value.(*ast.UnaryExpr); ok && u.Op == token.AND {
				if _, ok2 := u.X.(*ast.CompositeLit); ok2 {
					return true
				}
			}
		}
	}
	return false
}

func blockHasEarlyReturnBeforeAssert(b *ast.BlockStmt, tName string) bool {
	if b == nil {
		return false
	}
	seenAssert := false
	for _, stmt := range b.List {
		if stmtContainsGoAssert(stmt, tName) {
			seenAssert = true
		}
		if !seenAssert && stmtIsEarlyReturn(stmt, tName) {
			return true
		}
	}
	return false
}

func isGoTestingTRun(callee, tName string) bool {
	recv, meth, ok := strings.Cut(callee, ".")
	if !ok || meth != "Run" {
		return false
	}
	rl := strings.ToLower(recv)
	return recv == tName || rl == "t" || rl == "tb" || rl == "b" || rl == "tt" || rl == "subt"
}

func isGoTestFuncLit(fl *ast.FuncLit) bool {
	if fl == nil || fl.Type == nil || fl.Type.Params == nil || len(fl.Type.Params.List) != 1 {
		return false
	}
	star, ok := fl.Type.Params.List[0].Type.(*ast.StarExpr)
	if !ok {
		return false
	}
	sel, ok := star.X.(*ast.SelectorExpr)
	return ok && (sel.Sel.Name == "T" || sel.Sel.Name == "B")
}

func stmtIsEarlyReturn(stmt ast.Stmt, tName string) bool {
	switch s := stmt.(type) {
	case *ast.ReturnStmt:
		return true
	case *ast.IfStmt:
		if blockReturnsWithoutFailOrSkip(s.Body, tName) {
			cond := goExprSummary(s.Cond)
			if !strings.Contains(cond, "testing.Short") && !strings.Contains(cond, "runtime.GOOS") && !strings.Contains(cond, "os.Getenv") {
				return true
			}
		}
		if s.Else != nil && stmtIsEarlyReturn(s.Else, tName) {
			return true
		}
	case *ast.BlockStmt:
		return blockReturnsWithoutFailOrSkip(s, tName)
	case *ast.ForStmt:
		if s.Body != nil && len(s.Body.List) > 0 {
			if _, isRet := s.Body.List[0].(*ast.ReturnStmt); isRet {
				return true
			}
		}
	case *ast.RangeStmt:
		if s.Body != nil && len(s.Body.List) > 0 {
			if _, isRet := s.Body.List[0].(*ast.ReturnStmt); isRet {
				return true
			}
		}
	case *ast.SwitchStmt:
		if s.Body != nil {
			for _, st := range s.Body.List {
				if cc, ok := st.(*ast.CaseClause); ok && len(cc.List) == 0 && len(cc.Body) > 0 {
					if _, isRet := cc.Body[len(cc.Body)-1].(*ast.ReturnStmt); isRet && !blockHasGoTestingFail(&ast.BlockStmt{List: cc.Body}, tName) {
						return true
					}
				}
			}
		}
	}
	return false
}

func blockReturnsWithoutFailOrSkip(b *ast.BlockStmt, tName string) bool {
	if b == nil || len(b.List) == 0 {
		return false
	}
	if blockHasGoTestingFail(b, tName) || blockHasGoSkip(b) {
		return false
	}
	last := b.List[len(b.List)-1]
	if _, isRet := last.(*ast.ReturnStmt); isRet {
		return true
	}
	if nestedIf, ok := last.(*ast.IfStmt); ok {
		return stmtIsEarlyReturn(nestedIf, tName)
	}
	return false
}

func funcLitSwallowsPanic(fl *ast.FuncLit, outerBody *ast.BlockStmt, tName string) bool {
	if fl.Body == nil {
		return false
	}
	hasRecover := false
	hasFail := false
	assignedOuter := make(map[string]bool)
	ast.Inspect(fl.Body, func(n ast.Node) bool {
		if ifs, ok := n.(*ast.IfStmt); ok && isConstantFalseExpr(ifs.Cond) {
			return false // Never count dead `if false { t.Fail() }`!
		}
		switch x := n.(type) {
		case *ast.CallExpr:
			c := goCalleeName(x.Fun)
			if c == "recover" {
				hasRecover = true
			}
			if _, isA, _ := classifyGoAssertCall(c, tName); isA {
				hasFail = true
			}
		case *ast.AssignStmt:
			if x.Tok == token.ASSIGN {
				for _, lhs := range x.Lhs {
					if id, ok := lhs.(*ast.Ident); ok && id.Name != "_" {
						assignedOuter[id.Name] = true
					}
				}
			}
		}
		return true
	})
	if !hasRecover || hasFail {
		return false
	}
	// Idiomatic Go panic test: `var panicked bool; defer func() { if recover() != nil { panicked = true } }(); ...; if !panicked { t.Fatal(...) }`
	// Ignore declaration (`ValueSpec.Names`) and pure write LHS (`AssignStmt.Lhs`) so unread `var x bool; x = true` NEVER bypasses!
	if len(assignedOuter) > 0 && outerBody != nil && blockHasGoTestingFail(outerBody, tName) {
		declOrWriteIdents := make(map[*ast.Ident]bool)
		ast.Inspect(outerBody, func(n ast.Node) bool {
			if n == fl {
				return false
			}
			switch x := n.(type) {
			case *ast.ValueSpec:
				for _, nm := range x.Names {
					declOrWriteIdents[nm] = true
				}
			case *ast.AssignStmt:
				for _, lhs := range x.Lhs {
					if id, ok := lhs.(*ast.Ident); ok {
						declOrWriteIdents[id] = true
					}
				}
			}
			return true
		})
		usedOutside := false
		ast.Inspect(outerBody, func(n ast.Node) bool {
			if n == fl {
				return false
			}
			if id, ok := n.(*ast.Ident); ok && assignedOuter[id.Name] && !declOrWriteIdents[id] {
				usedOutside = true
				return false
			}
			return true
		})
		if usedOutside {
			return false
		}
	}
	return true
}

func stmtContainsGoAssert(stmt ast.Stmt, tName string) bool {
	found := false
	ast.Inspect(stmt, func(n ast.Node) bool {
		if found {
			return false
		}
		if call, ok := n.(*ast.CallExpr); ok {
			_, isAssert, _ := classifyGoAssertCall(goCalleeName(call.Fun), tName)
			if isAssert {
				found = true
				return false
			}
		}
		return true
	})
	return found
}

func blockHasGoTestingFail(b *ast.BlockStmt, tName string) bool {
	if b == nil {
		return false
	}
	found := false
	ast.Inspect(b, func(n ast.Node) bool {
		if call, ok := n.(*ast.CallExpr); ok {
			if isGoTestingTCall(goCalleeName(call.Fun), tName) {
				found = true
				return false
			}
		}
		return true
	})
	return found
}

func blockHasGoSkip(b *ast.BlockStmt) bool {
	if b == nil {
		return false
	}
	found := false
	ast.Inspect(b, func(n ast.Node) bool {
		if call, ok := n.(*ast.CallExpr); ok && isGoSkipCall(goCalleeName(call.Fun)) {
			found = true
			return false
		}
		return true
	})
	return found
}

func isGoSkipCall(callee string) bool {
	return strings.HasSuffix(callee, ".Skip") || strings.HasSuffix(callee, ".Skipf") || strings.HasSuffix(callee, ".SkipNow")
}

func unwrapParen(expr ast.Expr) ast.Expr {
	for {
		p, ok := expr.(*ast.ParenExpr)
		if !ok {
			return expr
		}
		expr = p.X
	}
}

func isConstantTrueExpr(expr ast.Expr) bool {
	expr = unwrapParen(expr)
	switch e := expr.(type) {
	case *ast.Ident:
		return e.Name == "true"
	case *ast.UnaryExpr:
		return e.Op == token.NOT && isConstantFalseExpr(e.X)
	case *ast.BinaryExpr:
		if e.Op == token.EQL {
			a, b := goExprSummary(e.X), goExprSummary(e.Y)
			return a != "" && a == b
		}
		if av, okA := goConstIntLit(e.X); okA {
			if bv, okB := goConstIntLit(e.Y); okB {
				switch e.Op {
				case token.LSS:
					return av < bv
				case token.GTR:
					return av > bv
				case token.LEQ:
					return av <= bv
				case token.GEQ:
					return av >= bv
				case token.NEQ:
					return av != bv
				}
			}
		}
	}
	return false
}

func isConstantFalseExpr(expr ast.Expr) bool {
	expr = unwrapParen(expr)
	switch e := expr.(type) {
	case *ast.Ident:
		return e.Name == "false"
	case *ast.UnaryExpr:
		return e.Op == token.NOT && isConstantTrueExpr(e.X)
	case *ast.BinaryExpr:
		if e.Op == token.EQL {
			a, okA := unwrapParen(e.X).(*ast.BasicLit)
			b, okB := unwrapParen(e.Y).(*ast.BasicLit)
			if okA && okB && a.Kind == b.Kind && a.Value != b.Value {
				return true
			}
		}
		if av, okA := goConstIntLit(e.X); okA {
			if bv, okB := goConstIntLit(e.Y); okB {
				switch e.Op {
				case token.LSS:
					return !(av < bv)
				case token.GTR:
					return !(av > bv)
				case token.LEQ:
					return !(av <= bv)
				case token.GEQ:
					return !(av >= bv)
				case token.NEQ:
					return av == bv
				}
			}
		}
	}
	return false
}

func goConstIntLit(expr ast.Expr) (int64, bool) {
	expr = unwrapParen(expr)
	if u, ok := expr.(*ast.UnaryExpr); ok && u.Op == token.SUB {
		if v, ok2 := goConstIntLit(u.X); ok2 {
			return -v, true
		}
		return 0, false
	}
	bl, ok := expr.(*ast.BasicLit)
	if !ok || bl.Kind != token.INT {
		return 0, false
	}
	v, err := strconv.ParseInt(bl.Value, 0, 64)
	if err != nil {
		return 0, false
	}
	return v, true
}

func isSelfInequalityExpr(expr ast.Expr) bool {
	expr = unwrapParen(expr)
	if be, ok := expr.(*ast.BinaryExpr); ok && be.Op == token.NEQ {
		a, b := goExprSummary(be.X), goExprSummary(be.Y)
		return a != "" && a == b
	}
	return false
}

func countGoFailCalls(b *ast.BlockStmt) int {
	n := 0
	ast.Inspect(b, func(node ast.Node) bool {
		if ifs, ok := node.(*ast.IfStmt); ok && (isConstantFalseExpr(ifs.Cond) || isSelfInequalityExpr(ifs.Cond)) {
			return false // Never count dead `if false { t.Fatal(...) }` calls as live assertions!
		}
		if call, ok := node.(*ast.CallExpr); ok {
			c := goCalleeName(call.Fun)
			if isGoTestingTCall(c, "t") || strings.HasPrefix(c, "require.") || strings.HasPrefix(c, "assert.") {
				n++
			}
		}
		return true
	})
	return n
}

func isGoTestingTCall(callee, tName string) bool {
	recv, meth, ok := strings.Cut(callee, ".")
	if !ok {
		return false
	}
	rl := strings.ToLower(recv)
	isT := recv == tName || rl == "t" || rl == "tb" || rl == "b" || strings.HasSuffix(rl, "t") && len(rl) <= 5
	if !isT {
		return false
	}
	switch meth {
	case "Error", "Errorf", "Fatal", "Fatalf", "Fail", "FailNow":
		return true
	}
	return false
}

func splitLastDot(callee string) (recv, meth string, ok bool) {
	idx := strings.LastIndexByte(callee, '.')
	if idx < 0 {
		return "", callee, false
	}
	return callee[:idx], callee[idx+1:], true
}

func classifyGoIfPredicateStrength(cond ast.Expr) AssertStrength {
	cond = unwrapParen(cond)
	if be, ok := cond.(*ast.BinaryExpr); ok {
		lhs := strings.TrimSpace(goExprSummary(be.X))
		rhs := strings.TrimSpace(goExprSummary(be.Y))
		if be.Op == token.EQL || be.Op == token.NEQ {
			if lhs == "nil" || rhs == "nil" {
				return StrengthL2
			}
			return StrengthL4
		}
		if be.Op == token.LSS || be.Op == token.GTR || be.Op == token.LEQ || be.Op == token.GEQ {
			return StrengthL3
		}
		if be.Op == token.LAND || be.Op == token.LOR {
			return max(classifyGoIfPredicateStrength(be.X), classifyGoIfPredicateStrength(be.Y))
		}
	}
	if u, ok := cond.(*ast.UnaryExpr); ok && u.Op == token.NOT {
		return classifyGoIfPredicateStrength(u.X)
	}
	s := goExprSummary(cond)
	if strings.Contains(s, "DeepEqual") || strings.Contains(s, "Equal") || strings.Contains(s, "cmp.Diff") ||
		strings.Contains(s, "errors.Is(") || strings.Contains(s, "errors.As(") {
		return StrengthL4
	}
	if strings.Contains(s, "Contains") || strings.Contains(s, "HasPrefix") || strings.Contains(s, "HasSuffix") || strings.Contains(s, "Match") {
		return StrengthL3
	}
	return StrengthL2
}

func matchGoTestifyStrength(meth string) (AssertStrength, bool) {
	switch meth {
	case "Equal", "EqualValues", "Exactly", "JSONEq", "YAMLEq",
		"Error", "ErrorIs", "ErrorContains", "ErrorAs",
		"NotEqual", "NotEqualValues", "Same", "NotSame",
		"WithinDuration", "InDelta", "InEpsilon", "Fail", "FailNow":
		return StrengthL4, true
	case "Contains", "NotContains", "Len", "Greater", "GreaterOrEqual", "Less", "LessOrEqual",
		"Regexp", "NotRegexp", "Subset", "NotSubset", "ElementsMatch", "True", "False",
		"IsType", "Implements", "Panics", "PanicsWithValue", "PanicsWithError",
		"Eventually", "EventuallyWithT", "Never", "Condition",
		"FileExists", "DirExists", "NoFileExists", "NoDirExists":
		return StrengthL3, true
	case "NotNil", "Nil", "NotEmpty", "Empty", "Zero", "NotZero", "Positive", "Negative":
		return StrengthL2, true
	case "NoError", "NotPanics":
		return StrengthL1, true
	}
	return StrengthL0, false
}

func classifyGoAssertCall(callee, tName string) (AssertStrength, bool, bool) {
	if isGoTestingTCall(callee, tName) {
		return StrengthL4, true, false
	}
	recv, meth, hasDot := splitLastDot(callee)
	if hasDot && isAssertPkgOrVar(recv) {
		if meth == "New" {
			return StrengthL0, false, false
		}
		if st, ok := matchGoTestifyStrength(meth); ok {
			return st, true, false
		}
		// Formatted testify variants (`assert.Equalf`, `require.ErrorIsf`, `assert.NoErrorf`, etc.)
		if len(meth) > 2 && strings.HasSuffix(meth, "f") {
			if st, ok := matchGoTestifyStrength(strings.TrimSuffix(meth, "f")); ok {
				return st, true, false
			}
		}
		// Unknown custom assertion helper on assert/require/is (e.g. require.HTTPStatusCode) -> StrengthUnknown (not L0!)
		if len(meth) > 0 && meth[0] >= 'A' && meth[0] <= 'Z' {
			return StrengthUnknown, true, true
		}
	}
	switch {
	case strings.HasSuffix(callee, ".AssertCalled") || strings.HasSuffix(callee, ".AssertNumberOfCalls"):
		return StrengthL3, true, false
	case callee == "Expect" || callee == "g.Expect" || strings.HasPrefix(callee, "gomega.Expect") ||
		strings.HasPrefix(callee, "mock.Expect") || strings.HasSuffix(callee, ".AssertExpectations") ||
		strings.Contains(callee, "goldie.") || strings.Contains(callee, "autogold.") ||
		strings.Contains(callee, "cupaloy.") || strings.Contains(callee, "snaps.") ||
		strings.Contains(callee, "rapid.Check") || strings.Contains(callee, "quick.Check"):
		return StrengthUnknown, true, true
	}
	return StrengthL0, false, false
}

func isAssertPkgOrVar(recv string) bool {
	r := strings.ToLower(recv)
	return r == "assert" || r == "require" || r == "is" || strings.HasPrefix(r, "assert.") || strings.HasPrefix(r, "require.")
}

// collectGoLocalAliases builds a single-assignment copy-propagation & constant-folding map
// inside a test function (invalidating any variable that is reassigned, mutated via `&x`, or incremented via `x++`/`x--`)
// so alias/const equality cheats are caught with 0% FP on `json.Unmarshal(b, &got)` / `row.Scan(&n)`!
func collectGoLocalAliases(body *ast.BlockStmt) map[string]string {
	aliases := make(map[string]string)
	assignedCount := make(map[string]int)
	mutated := make(map[string]bool)
	ast.Inspect(body, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.UnaryExpr:
			if x.Op == token.AND {
				if id, ok := unwrapParen(x.X).(*ast.Ident); ok {
					mutated[id.Name] = true
				}
			}
		case *ast.IncDecStmt:
			if id, ok := unwrapParen(x.X).(*ast.Ident); ok {
				mutated[id.Name] = true
			}
		case *ast.AssignStmt:
			for i, lhs := range x.Lhs {
				id, ok := lhs.(*ast.Ident)
				if !ok || id.Name == "_" {
					continue
				}
				assignedCount[id.Name]++
				if assignedCount[id.Name] > 1 || x.Tok != token.DEFINE && x.Tok != token.ASSIGN {
					delete(aliases, id.Name)
					mutated[id.Name] = true
					continue
				}
				if i < len(x.Rhs) {
					rhs := unwrapParen(x.Rhs[i])
					switch r := rhs.(type) {
					case *ast.Ident:
						aliases[id.Name] = r.Name
					case *ast.BasicLit:
						aliases[id.Name] = "lit:" + r.Value
					}
				}
			}
		case *ast.ValueSpec:
			for i, id := range x.Names {
				if id.Name == "_" {
					continue
				}
				assignedCount[id.Name]++
				if assignedCount[id.Name] > 1 {
					delete(aliases, id.Name)
					mutated[id.Name] = true
					continue
				}
				if i < len(x.Values) {
					rhs := unwrapParen(x.Values[i])
					switch r := rhs.(type) {
					case *ast.Ident:
						aliases[id.Name] = r.Name
					case *ast.BasicLit:
						aliases[id.Name] = "lit:" + r.Value
					}
				}
			}
		}
		return true
	})
	for name := range mutated {
		delete(aliases, name)
	}
	return aliases
}

func resolveGoExprAlias(expr ast.Expr, aliases map[string]string) string {
	s := goExprSummary(expr)
	if s == "" {
		return ""
	}
	if bl, ok := unwrapParen(expr).(*ast.BasicLit); ok {
		return "lit:" + bl.Value
	}
	cur := s
	for range 4 {
		nxt, ok := aliases[cur]
		if !ok || nxt == cur {
			break
		}
		cur = nxt
	}
	return cur
}

func isAssertPkgOrSuiteRecv(recv, tName string) bool {
	if isAssertPkgOrVar(recv) {
		return true
	}
	return tName != "" && (recv == tName || recv == tName+".Require" || recv == tName+".Assert")
}

func isGoEqualityCheatWithAliases(callee, tName string, args []ast.Expr, aliases map[string]string) bool {
	if isGoEqualityCheat(callee, tName, args) {
		return true
	}
	if len(aliases) == 0 {
		return false
	}
	recv, meth, hasDot := splitLastDot(callee)
	baseMeth := strings.TrimSuffix(meth, "f")
	if hasDot && isAssertPkgOrSuiteRecv(recv, tName) {
		switch baseMeth {
		case "Equal", "EqualValues", "Exactly", "JSONEq", "Same":
			var e1, e2 ast.Expr
			if len(args) >= 3 && isTestingTArg(args[0], tName) {
				e1, e2 = args[1], args[2]
			} else if len(args) >= 2 {
				e1, e2 = args[0], args[1]
			}
			if e1 != nil && e2 != nil {
				a := resolveGoExprAlias(e1, aliases)
				b := resolveGoExprAlias(e2, aliases)
				return a != "" && a == b
			}
		}
	}
	if (callee == "cmp.Diff" || callee == "reflect.DeepEqual") && len(args) >= 2 {
		a := resolveGoExprAlias(args[0], aliases)
		b := resolveGoExprAlias(args[1], aliases)
		return a != "" && a == b
	}
	return false
}

func isGoEqualityCheat(callee, tName string, args []ast.Expr) bool {
	recv, meth, hasDot := splitLastDot(callee)
	baseMeth := strings.TrimSuffix(meth, "f")
	if hasDot && isAssertPkgOrSuiteRecv(recv, tName) {
		switch baseMeth {
		case "True":
			valIdx := 0
			if len(args) >= 2 && isTestingTArg(args[0], tName) {
				valIdx = 1
			}
			if valIdx < len(args) && isConstantTrueExpr(args[valIdx]) {
				return true
			}
		case "False":
			valIdx := 0
			if len(args) >= 2 && isTestingTArg(args[0], tName) {
				valIdx = 1
			}
			if valIdx < len(args) && isConstantFalseExpr(args[valIdx]) {
				return true
			}
		case "Equal", "EqualValues", "Exactly", "JSONEq", "Same":
			// Testify signature: assert.Equal(t, expected, actual, msgAndArgs...) or s.Equal(expected, actual, ...)
			if len(args) >= 3 && isTestingTArg(args[0], tName) {
				a := goExprSummary(args[1])
				b := goExprSummary(args[2])
				return a != "" && a == b
			}
			if len(args) >= 2 {
				a := goExprSummary(args[0])
				b := goExprSummary(args[1])
				return a != "" && a == b
			}
		}
		return false
	}
	if (callee == "cmp.Diff" || callee == "reflect.DeepEqual") && len(args) >= 2 {
		a := goExprSummary(args[0])
		b := goExprSummary(args[1])
		return a != "" && a == b
	}
	return false
}

func isTestingTArg(expr ast.Expr, tName string) bool {
	id, ok := unwrapParen(expr).(*ast.Ident)
	if !ok {
		return false
	}
	if tName != "" && id.Name == tName {
		return true
	}
	l := strings.ToLower(id.Name)
	return l == "t" || l == "tb" || l == "b" || l == "tt" || l == "subt"
}

func isReflexivityTestName(name string) bool {
	l := strings.ToLower(name)
	return strings.Contains(l, "reflexiv") || strings.Contains(l, "partialeq") || strings.Contains(l, "equalsmethod")
}
