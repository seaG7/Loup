package verify

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"maps"
	"path/filepath"
	"strings"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/model"
)

// CheckIntrafileTaint runs precision-gated intraprocedural reaching-definitions taint analysis
// strictly on newly added/modified production code (<15ms, 0 external deps):
//   - `TAINT_SQL_OR_CMD_INJECTION` (SevBlocker): direct HTTP request input flowing via string concat /
//     fmt.Sprintf / template literal into SQL 1st arg or shell command with ZERO true sanitizer or switch allowlist!
//   - `TAINT_FLOW_ADVISORY` (SevAdvisory, AdvisoryOnly: true): indirect/CLI/SSRF/path-traversal flows.
func CheckIntrafileTaint(relPath string, baseBytes, headBytes []byte) []model.Finding {
	return checkIntrafileTaintWithCST(relPath, baseBytes, headBytes, nil)
}

func checkIntrafileTaintWithCST(relPath string, baseBytes, headBytes []byte, sharedCST *astcore.ParsedCST) []model.Finding {
	relPath = strings.ReplaceAll(filepath.ToSlash(relPath), `\`, "/")
	if len(headBytes) == 0 || astcore.IsTestFile(relPath) || astcore.IsTestHelperFile(relPath) || isDocOrConfigPath(relPath) {
		return nil
	}
	headNorm := strings.ReplaceAll(string(headBytes), "\r\n", "\n")
	baseNorm := strings.ReplaceAll(string(baseBytes), "\r\n", "\n")
	return checkIntrafileTaintWithAdded(relPath, headNorm, diffAddedLines(baseNorm, headNorm), sharedCST)
}

func checkIntrafileTaintWithAdded(relPath, headNorm string, added map[int]string, sharedCST *astcore.ParsedCST) []model.Finding {
	relPath = strings.ReplaceAll(filepath.ToSlash(relPath), `\`, "/")
	if headNorm == "" || len(added) == 0 || astcore.IsTestFile(relPath) || astcore.IsTestHelperFile(relPath) || isDocOrConfigPath(relPath) {
		return nil
	}

	ext := strings.ToLower(filepath.Ext(relPath))
	switch ext {
	case ".go":
		return checkGoIntrafileTaint(relPath, []byte(headNorm), added)
	case ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".py", ".rs", ".java", ".cs":
		return checkCSTIntrafileTaint(relPath, ext, []byte(headNorm), added, sharedCST)
	}
	return nil
}

type taintInfo struct {
	source   string // "http" | "cli"
	direct   bool   // true = direct HTTP input without true sanitizer / switch allowlist
	builtStr bool   // true = passed through string concat / fmt.Sprintf / template literal
}

func checkGoIntrafileTaint(relPath string, src []byte, added map[int]string) []model.Finding {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, relPath, src, 0)
	if err != nil || file == nil {
		return nil
	}
	var findings []model.Finding
	seen := make(map[string]bool)

	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			continue
		}
		startLine := fset.Position(fn.Pos()).Line
		endLine := fset.Position(fn.End()).Line
		hasAdded := false
		for ln := range added {
			if ln >= startLine && ln <= endLine {
				hasAdded = true
				break
			}
		}
		if !hasAdded {
			continue
		}

		tainted := make(map[string]taintInfo)
		allowlisted := make(map[string]bool)

		walkGoStmtsTaint(fset, fn.Body.List, tainted, allowlisted, added, func(ln int, ruleID string, sev model.Severity, advOnly bool, msg, hint string) {
			key := fmt.Sprintf("%s:%d", ruleID, ln)
			if seen[key] {
				return
			}
			seen[key] = true
			findings = append(findings, model.Finding{
				RuleID:       ruleID,
				Category:     "agent-sec",
				Severity:     sev,
				AdvisoryOnly: advOnly,
				File:         relPath,
				Line:         ln,
				Message:      msg,
				FixHint:      hint,
			})
		})
	}
	return findings
}

func walkGoStmtsTaint(fset *token.FileSet, stmts []ast.Stmt, tainted map[string]taintInfo, allowlisted map[string]bool, added map[int]string, emit func(int, string, model.Severity, bool, string, string)) {
	for _, stmt := range stmts {
		switch s := stmt.(type) {
		case *ast.DeclStmt:
			if gd, ok := s.Decl.(*ast.GenDecl); ok && gd.Tok == token.VAR {
				for _, spec := range gd.Specs {
					vs, ok := spec.(*ast.ValueSpec)
					if !ok {
						continue
					}
					for i, id := range vs.Names {
						if id.Name == "_" || i >= len(vs.Values) {
							continue
						}
						if ti, ok := evalGoExprTaint(vs.Values[i], tainted, allowlisted); ok {
							tainted[id.Name] = ti
						} else {
							delete(tainted, id.Name)
						}
						checkGoExprSinksDeep(fset, vs.Values[i], tainted, allowlisted, added, emit)
					}
				}
			}
		case *ast.AssignStmt:
			for i, lhs := range s.Lhs {
				id, ok := lhs.(*ast.Ident)
				if !ok || id.Name == "_" || i >= len(s.Rhs) {
					continue
				}
				if ti, ok := evalGoExprTaint(s.Rhs[i], tainted, allowlisted); ok {
					tainted[id.Name] = ti
				} else {
					delete(tainted, id.Name)
				}
			}
			for _, rhs := range s.Rhs {
				checkGoExprSinksDeep(fset, rhs, tainted, allowlisted, added, emit)
			}
		case *ast.IfStmt:
			if s.Init != nil {
				walkGoStmtsTaint(fset, []ast.Stmt{s.Init}, tainted, allowlisted, added, emit)
			}
			// Branch-scoped allowlist: ONLY a positive allowlist map/set guard (`if allowed[id]`) clears taint
			// strictly inside the `then` branch (never leaking into `else` or post-`if` statements!).
			// If negated (`if !allowed[id] { return }`), only clear post-`if` when the body unconditionally returns!
			thenAllow := allowlisted
			if guarded, negated := extractGoAllowlistGuardVars(s.Cond, tainted); len(guarded) > 0 {
				if !negated {
					thenAllow = maps.Clone(allowlisted)
					for _, nm := range guarded {
						thenAllow[nm] = true
					}
				} else if goBlockAlwaysReturns(s.Body) {
					for _, nm := range guarded {
						allowlisted[nm] = true
					}
				}
			}
			if s.Body != nil {
				walkGoStmtsTaint(fset, s.Body.List, tainted, thenAllow, added, emit)
			}
			if s.Else != nil {
				switch els := s.Else.(type) {
				case *ast.BlockStmt:
					walkGoStmtsTaint(fset, els.List, tainted, allowlisted, added, emit)
				case *ast.IfStmt:
					walkGoStmtsTaint(fset, []ast.Stmt{els}, tainted, allowlisted, added, emit)
				}
			}
		case *ast.SwitchStmt:
			if s.Init != nil {
				walkGoStmtsTaint(fset, []ast.Stmt{s.Init}, tainted, allowlisted, added, emit)
			}
			var switchVar string
			if s.Tag != nil {
				if id, ok := s.Tag.(*ast.Ident); ok {
					switchVar = id.Name
				}
			}
			if s.Body != nil {
				for _, cl := range s.Body.List {
					if cc, ok := cl.(*ast.CaseClause); ok {
						armAllow := allowlisted
						// Only explicit non-default case arms allowlist the switched variable (NEVER `default:` or post-switch!).
						if switchVar != "" && len(cc.List) > 0 {
							armAllow = maps.Clone(allowlisted)
							armAllow[switchVar] = true
						}
						walkGoStmtsTaint(fset, cc.Body, tainted, armAllow, added, emit)
					}
				}
			}
		case *ast.ForStmt:
			if s.Body != nil {
				walkGoStmtsTaint(fset, s.Body.List, tainted, allowlisted, added, emit)
			}
		case *ast.RangeStmt:
			if s.Body != nil {
				walkGoStmtsTaint(fset, s.Body.List, tainted, allowlisted, added, emit)
			}
		case *ast.BlockStmt:
			walkGoStmtsTaint(fset, s.List, tainted, allowlisted, added, emit)
		case *ast.GoStmt:
			if s.Call != nil {
				checkGoExprSinksDeep(fset, s.Call, tainted, allowlisted, added, emit)
			}
		case *ast.DeferStmt:
			if s.Call != nil {
				checkGoExprSinksDeep(fset, s.Call, tainted, allowlisted, added, emit)
			}
		case *ast.ExprStmt:
			checkGoExprSinksDeep(fset, s.X, tainted, allowlisted, added, emit)
		case *ast.ReturnStmt:
			for _, r := range s.Results {
				checkGoExprSinksDeep(fset, r, tainted, allowlisted, added, emit)
			}
		}
	}
}

func extractGoAllowlistGuardVars(cond ast.Expr, tainted map[string]taintInfo) ([]string, bool) {
	if cond == nil {
		return nil, false
	}
	negated := false
	inner := cond
	for {
		if p, ok := inner.(*ast.ParenExpr); ok {
			inner = p.X
			continue
		}
		if u, ok := inner.(*ast.UnaryExpr); ok && u.Op == token.NOT {
			negated = !negated
			inner = u.X
			continue
		}
		break
	}
	var vars []string
	ast.Inspect(inner, func(n ast.Node) bool {
		if u, ok := n.(*ast.UnaryExpr); ok && u.Op == token.NOT {
			return false // do not treat nested negated terms as positive allowlist
		}
		if idx, ok := n.(*ast.IndexExpr); ok {
			if mapID, ok2 := idx.X.(*ast.Ident); ok2 {
				low := strings.ToLower(mapID.Name)
				if strings.Contains(low, "allow") || strings.Contains(low, "valid") || strings.Contains(low, "white") || strings.Contains(low, "known") {
					if keyID, ok3 := idx.Index.(*ast.Ident); ok3 {
						if _, isT := tainted[keyID.Name]; isT {
							vars = append(vars, keyID.Name)
						}
					}
				}
			}
		}
		return true
	})
	return vars, negated
}

func goBlockAlwaysReturns(b *ast.BlockStmt) bool {
	if b == nil || len(b.List) == 0 {
		return false
	}
	_, ok := b.List[len(b.List)-1].(*ast.ReturnStmt)
	return ok
}

func checkGoExprSinksDeep(fset *token.FileSet, expr ast.Expr, tainted map[string]taintInfo, allowlisted map[string]bool, added map[int]string, emit func(int, string, model.Severity, bool, string, string)) {
	if expr == nil {
		return
	}
	ast.Inspect(expr, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.FuncLit:
			if x.Body != nil {
				subT := make(map[string]taintInfo, len(tainted))
				for k, v := range tainted {
					subT[k] = v
				}
				subA := make(map[string]bool, len(allowlisted))
				for k, v := range allowlisted {
					subA[k] = v
				}
				walkGoStmtsTaint(fset, x.Body.List, subT, subA, added, emit)
			}
			return false
		case *ast.CallExpr:
			checkGoCallSink(fset, x, tainted, allowlisted, added, emit)
		}
		return true
	})
}

func evalGoExprTaint(expr ast.Expr, tainted map[string]taintInfo, allowlisted map[string]bool) (taintInfo, bool) {
	if expr == nil {
		return taintInfo{}, false
	}
	switch e := expr.(type) {
	case *ast.ParenExpr:
		return evalGoExprTaint(e.X, tainted, allowlisted)
	case *ast.Ident:
		if ti, ok := tainted[e.Name]; ok {
			if allowlisted[e.Name] {
				ti.direct = false
			}
			return ti, true
		}
	case *ast.BinaryExpr:
		if e.Op == token.ADD {
			if ti, ok := evalGoExprTaint(e.X, tainted, allowlisted); ok {
				ti.builtStr = true
				return ti, true
			}
			if ti, ok := evalGoExprTaint(e.Y, tainted, allowlisted); ok {
				ti.builtStr = true
				return ti, true
			}
		}
	case *ast.CallExpr:
		callee := goTaintCallee(e.Fun)
		low := strings.ToLower(callee)
		// Only TRUE sanitizers / strict type conversions clear taint (NO generic `sanitize()` or `validate()` bypass!)
		if strings.Contains(low, "strconv.atoi") || strings.Contains(low, "strconv.parse") ||
			strings.Contains(low, "filepath.base") || strings.Contains(low, "path.base") ||
			strings.Contains(low, "url.queryescape") || strings.Contains(low, "html.escapestring") ||
			strings.Contains(low, "regexp.quotemeta") || strings.Contains(low, "uuid.parse") ||
			strings.Contains(low, "netip.parse") {
			return taintInfo{}, false
		}
		if strings.HasSuffix(callee, ".FormValue") || strings.HasSuffix(callee, ".PostFormValue") ||
			strings.HasSuffix(callee, ".PathValue") || strings.HasSuffix(callee, ".Header.Get") ||
			strings.HasSuffix(callee, ".URL.Query") || strings.Contains(callee, ".URL.Query().Get") ||
			strings.HasSuffix(callee, ".QueryParam") || strings.HasSuffix(callee, ".Param") ||
			strings.HasSuffix(callee, ".URLParam") || callee == "mux.Vars" ||
			((callee == "io.ReadAll" || callee == "ioutil.ReadAll") && len(e.Args) > 0 && strings.HasSuffix(goTaintCallee(e.Args[0]), ".Body")) {
			return taintInfo{source: "http", direct: true}, true
		}
		if sel, ok := e.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "Get" {
			if ti, ok := evalGoExprTaint(sel.X, tainted, allowlisted); ok {
				return ti, true
			}
		}
		if callee == "os.Getenv" || callee == "flag.Arg" {
			return taintInfo{source: "cli", direct: false}, true
		}
		if callee == "fmt.Sprintf" || callee == "strings.Join" || callee == "strings.ReplaceAll" {
			for _, arg := range e.Args {
				if ti, ok := evalGoExprTaint(arg, tainted, allowlisted); ok {
					ti.builtStr = true
					return ti, true
				}
			}
		}
	case *ast.IndexExpr:
		if sel, ok := e.X.(*ast.SelectorExpr); ok && goTaintCallee(sel) == "os.Args" {
			return taintInfo{source: "cli", direct: false}, true
		}
	}
	return taintInfo{}, false
}

func checkGoCallSink(fset *token.FileSet, expr ast.Expr, tainted map[string]taintInfo, allowlisted map[string]bool, added map[int]string, emit func(int, string, model.Severity, bool, string, string)) {
	call, ok := expr.(*ast.CallExpr)
	if !ok {
		return
	}
	ln := fset.Position(call.Pos()).Line
	endLn := fset.Position(call.End()).Line
	if !goLinesOverlapAdded(ln, endLn, added) {
		return
	}
	callee := goTaintCallee(call.Fun)
	sqlArgIdx := -1
	switch {
	case strings.HasSuffix(callee, ".Query") || strings.HasSuffix(callee, ".Exec") || strings.HasSuffix(callee, ".QueryRow"):
		sqlArgIdx = 0
		// pgx v5 / context-first DB drivers: `pool.Query(ctx, "SELECT " + id)` puts SQL in arg 1!
		if len(call.Args) >= 2 {
			arg0 := strings.TrimSuffix(strings.ToLower(goTaintCallee(call.Args[0])), "()")
			if arg0 == "ctx" || strings.HasSuffix(arg0, ".context") || strings.HasPrefix(arg0, "context.") || strings.Contains(arg0, "ctx") {
				sqlArgIdx = 1
			}
		}
	case strings.HasSuffix(callee, ".QueryContext") || strings.HasSuffix(callee, ".ExecContext") || strings.HasSuffix(callee, ".QueryRowContext"):
		sqlArgIdx = 1
	}
	if sqlArgIdx >= 0 && len(call.Args) > sqlArgIdx {
		if ti, ok := evalGoExprTaint(call.Args[sqlArgIdx], tainted, allowlisted); ok && ti.builtStr {
			if ti.source == "http" && ti.direct {
				emit(ln, "TAINT_SQL_OR_CMD_INJECTION", model.SevBlocker, false,
					fmt.Sprintf("Direct HTTP input flows into dynamic SQL query via `%s` without parameterization", callee),
					"Use parameterized placeholders ($1 / ?) instead of string concatenation or fmt.Sprintf.")
			} else {
				emit(ln, "TAINT_FLOW_ADVISORY", model.SevAdvisory, true,
					fmt.Sprintf("Dynamic SQL query in `%s` uses tainted input (%s)", callee, ti.source),
					"Prefer parameterized SQL placeholders.")
			}
			return
		}
	}

	if callee == "exec.Command" || callee == "exec.CommandContext" {
		baseIdx := 0
		if callee == "exec.CommandContext" {
			baseIdx = 1
		}
		if len(call.Args) > baseIdx {
			// Tainted binary argument directly in exec.Command(userCmd, ...)!
			if ti, ok := evalGoExprTaint(call.Args[baseIdx], tainted, allowlisted); ok {
				if ti.source == "http" && ti.direct {
					emit(ln, "TAINT_SQL_OR_CMD_INJECTION", model.SevBlocker, false,
						fmt.Sprintf("Direct HTTP input controls executable name in `%s(...)`", callee),
						"Use a fixed allowlisted executable path instead of user-controlled command names.")
				} else {
					emit(ln, "TAINT_FLOW_ADVISORY", model.SevAdvisory, true,
						fmt.Sprintf("Tainted input controls executable name in `%s(...)`", callee),
						"Validate executable name against an allowlist.")
				}
				return
			}
		}
		if len(call.Args) >= baseIdx+3 {
			binLit := strings.ToLower(filepath.Base(strings.Trim(goBasicStr(call.Args[baseIdx]), `"`)))
			binLit = strings.TrimSuffix(binLit, ".exe")
			flagLit := strings.ToLower(strings.Trim(goBasicStr(call.Args[baseIdx+1]), `"`))
			if (binLit == "sh" || binLit == "bash" || binLit == "zsh" || binLit == "cmd" || binLit == "powershell" || binLit == "pwsh") &&
				(flagLit == "-c" || flagLit == "-lc" || flagLit == "/c" || flagLit == "-command") {
				if ti, ok := evalGoExprTaint(call.Args[baseIdx+2], tainted, allowlisted); ok {
					if ti.source == "http" && ti.direct {
						emit(ln, "TAINT_SQL_OR_CMD_INJECTION", model.SevBlocker, false,
							fmt.Sprintf("Direct HTTP input flows into shell execution `%s(%q, %q, ...)`", callee, binLit, flagLit),
							"Pass arguments directly to exec.Command without invoking a shell (`sh -c`).")
					} else {
						emit(ln, "TAINT_FLOW_ADVISORY", model.SevAdvisory, true,
							fmt.Sprintf("Tainted input flows into shell execution `%s(%q, %q, ...)`", callee, binLit, flagLit),
							"Avoid shell interpolation; pass fixed binary and arg slice directly.")
					}
					return
				}
			}
		}
	}

	if callee == "http.Get" || callee == "http.Post" {
		if len(call.Args) > 0 {
			if ti, ok := evalGoExprTaint(call.Args[0], tainted, allowlisted); ok {
				emit(ln, "TAINT_FLOW_ADVISORY", model.SevAdvisory, true,
					fmt.Sprintf("Tainted %s input flows into outbound HTTP request `%s` (potential SSRF)", ti.source, callee),
					"Validate destination host against an allowlist and block private/link-local IPs.")
			}
		}
	}
	if callee == "os.ReadFile" || callee == "os.Open" || callee == "os.WriteFile" {
		if len(call.Args) > 0 {
			if ti, ok := evalGoExprTaint(call.Args[0], tainted, allowlisted); ok && ti.source == "http" {
				emit(ln, "TAINT_FLOW_ADVISORY", model.SevAdvisory, true,
					fmt.Sprintf("HTTP input flows into filesystem call `%s` (potential path traversal)", callee),
					"Confine filesystem access with `os.OpenRoot` or validate with `filepath.IsLocal`.")
			}
		}
	}
}

func goLinesOverlapAdded(startLn, endLn int, added map[int]string) bool {
	if endLn < startLn {
		endLn = startLn
	}
	for ln := startLn; ln <= endLn; ln++ {
		if _, ok := added[ln]; ok {
			return true
		}
	}
	return false
}

func goTaintCallee(expr ast.Expr) string {
	switch e := expr.(type) {
	case *ast.Ident:
		return e.Name
	case *ast.SelectorExpr:
		left := goTaintCallee(e.X)
		if left == "" {
			return e.Sel.Name
		}
		return left + "." + e.Sel.Name
	case *ast.CallExpr:
		return goTaintCallee(e.Fun) + "()"
	}
	return ""
}

func goBasicStr(expr ast.Expr) string {
	if bl, ok := expr.(*ast.BasicLit); ok && bl.Kind == token.STRING {
		return bl.Value
	}
	return ""
}
