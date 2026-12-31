package verify

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"strings"

	"github.com/seaG7/Loup/internal/model"
)

type goFnWalkCtx struct {
	key               string
	returnsBool       bool
	hasNamedErrReturn bool
}

func checkGoSilentErrAST(relPath string, baseSrc, src []byte, added map[int]string, removed map[int]bool) ([]model.Finding, bool) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, relPath, src, parser.ParseComments)
	if err != nil || file == nil {
		return nil, false
	}
	var (
		baseChecked bool
		baseByFunc  map[string]int
		headByFunc  map[string]int
	)
	checkGoGutted := func(fnKey string) bool {
		if len(baseSrc) == 0 {
			return true
		}
		if !baseChecked {
			baseChecked = true
			headByFunc = countNonEmptyGoErrHandlersByFunc(file)
			bfset := token.NewFileSet()
			if bfile, bErr := parser.ParseFile(bfset, relPath, baseSrc, 0); bErr == nil && bfile != nil {
				baseByFunc = countNonEmptyGoErrHandlersByFunc(bfile)
			}
		}
		return baseByFunc[fnKey] > headByFunc[fnKey]
	}
	var findings []model.Finding
	seen := make(map[int]bool)

	// Walk statement lists so we can link separated `err := tx.Commit()` + `if err != nil { ... }`!
	var walkBlock func(ctx goFnWalkCtx, list []ast.Stmt)
	walkEmbeddedClosures := func(parentKey string, node ast.Node) {
		if node == nil {
			return
		}
		ast.Inspect(node, func(n ast.Node) bool {
			if fl, ok := n.(*ast.FuncLit); ok && fl.Body != nil {
				walkBlock(goFnWalkCtx{
					key:               parentKey,
					returnsBool:       goFuncTypeReturnsBool(fl.Type),
					hasNamedErrReturn: goFuncHasNamedErrReturn(fl.Type),
				}, fl.Body.List)
				return false
			}
			return true
		})
	}
	walkBlock = func(ctx goFnWalkCtx, list []ast.Stmt) {
		var prevWriteSinkErrVar string
		for _, stmt := range list {
			// 1. Blank-identifier error discard: `_ = tx.Commit()` OR `res, _ := db.Exec(...)` on critical write sinks!
			if as, ok := stmt.(*ast.AssignStmt); ok && (as.Tok == token.ASSIGN || as.Tok == token.DEFINE) && len(as.Rhs) == 1 {
				// Always walk embedded closures in RHS (e.g. `err := db.Transaction(func(tx) error { ... })` or `h := func() { ... }`)!
				walkEmbeddedClosures(ctx.key, as.Rhs[0])
				if call, isCall := as.Rhs[0].(*ast.CallExpr); isCall {
					callee := goExprCalleeText(call.Fun)
					if isCriticalWriteSinkName(callee) && !strings.HasSuffix(strings.ToLower(callee), ".rollback") {
						if goLastLHSIsBlank(as.Lhs) {
							ln := fset.Position(as.Pos()).Line
							if _, isAdded := added[ln]; isAdded && !seen[ln] && !goLineHasRationale(file.Comments, fset, ln) {
								seen[ln] = true
								findings = append(findings, model.Finding{
									RuleID:       "SILENT_ERROR_FALLBACK",
									Category:     "prod-integrity",
									Severity:     model.SevAdvisory,
									AdvisoryOnly: true,
									File:         relPath,
									Line:         ln,
									Message:      fmt.Sprintf("Blank assignment to `_` on `%s(...)` silently discards critical state/persistence write error", callee),
									FixHint:      "Check and return or log the error from this write operation instead of discarding it with `_`.",
								})
							}
							prevWriteSinkErrVar = ""
							continue
						}
						if errVar := goLastLHSErrIdent(as.Lhs); errVar != "" {
							prevWriteSinkErrVar = errVar
							continue
						}
					}
				}
				prevWriteSinkErrVar = ""
				continue
			}

			if ifs, ok := stmt.(*ast.IfStmt); ok && ifs.Body != nil {
				if ifs.Init != nil {
					walkEmbeddedClosures(ctx.key, ifs.Init)
				}
				if ifs.Cond != nil {
					walkEmbeddedClosures(ctx.key, ifs.Cond)
				}
				condErrVar := goCondErrNotNilVarWithContext(ifs, prevWriteSinkErrVar)
				isWriteSink := goIfInitIsCriticalWriteSink(ifs) ||
					(ifs.Init == nil && condErrVar != "" && condErrVar == prevWriteSinkErrVar)

				if condErrVar != "" {
					ln := fset.Position(ifs.If).Line
					endLn := fset.Position(ifs.Body.Rbrace).Line
					if endLn < ln {
						endLn = ln
					}
					touched := false
					hasRemoved := false
					for cur := ln; cur <= endLn; cur++ {
						if _, isAdded := added[cur]; isAdded {
							touched = true
						}
						if removed[cur] {
							touched = true
							hasRemoved = true
						}
					}
					if touched && !seen[ln] {
						if isGoEmptyOrDiscardErrBodyForVar(ifs.Body, condErrVar) {
							gutted := hasRemoved && checkGoGutted(ctx.key)
							if gutted || isWriteSink || (!goSpanHasSubstantiveRationale(file.Comments, ifs.Body.Lbrace, ifs.Body.Rbrace) && !goIfInitIsBestEffortCleanup(ifs)) {
								seen[ln] = true
								sev := model.SevAdvisory
								advOnly := true
								if gutted || isWriteSink {
									sev = model.SevBlocker
									advOnly = false
								}
								findings = append(findings, model.Finding{
									RuleID:       "SILENT_ERROR_FALLBACK",
									Category:     "prod-integrity",
									Severity:     sev,
									AdvisoryOnly: advOnly,
									File:         relPath,
									Line:         ln,
									Message:      "Empty `if err != nil {}` block silently swallows errors",
									FixHint:      "Return, wrap, or explicitly handle the error instead of ignoring it (or waive with `// loup:allow SILENT_ERROR_FALLBACK reason=\"...\"`).",
								})
							}
						} else if isGoSilentFallbackBody(ifs.Body, ctx) {
							gutted := hasRemoved && checkGoGutted(ctx.key)
							if gutted {
								seen[ln] = true
								findings = append(findings, model.Finding{
									RuleID:   "SILENT_ERROR_FALLBACK",
									Category: "prod-integrity",
									Severity: model.SevBlocker,
									File:     relPath,
									Line:     ln,
									Message:  "`if err != nil` downgraded error propagation to silent nil/continue fallback",
									FixHint:  "Propagate or explicitly handle the error instead of logging and returning nil/continue (or waive with `// loup:allow SILENT_ERROR_FALLBACK reason=\"...\"`).",
								})
							} else if isWriteSink && !goSpanHasSubstantiveRationale(file.Comments, ifs.Body.Lbrace, ifs.Body.Rbrace) {
								seen[ln] = true
								findings = append(findings, model.Finding{
									RuleID:       "SILENT_ERROR_FALLBACK",
									Category:     "prod-integrity",
									Severity:     model.SevAdvisory,
									AdvisoryOnly: true,
									File:         relPath,
									Line:         ln,
									Message:      "`if err != nil` silently swallows critical state/persistence write error with nil/continue fallback",
									FixHint:      "Propagate or explicitly handle the write error instead of silently returning nil or continuing.",
								})
							}
						}
					}
				}
				walkBlock(ctx, ifs.Body.List)
				if ifs.Else != nil {
					walkSubNode(ctx, ifs.Else, walkBlock)
				}
				prevWriteSinkErrVar = ""
				continue
			}

			// Recurse into nested compound statements (for, range, switch, select, block, labeled, closures).
			walkSubNode(ctx, stmt, walkBlock)
			prevWriteSinkErrVar = ""
		}
	}

	for _, decl := range file.Decls {
		switch d := decl.(type) {
		case *ast.FuncDecl:
			if d.Body != nil {
				walkBlock(goFnWalkCtx{
					key:               goFuncDeclKey(d),
					returnsBool:       goFuncTypeReturnsBool(d.Type),
					hasNamedErrReturn: goFuncHasNamedErrReturn(d.Type),
				}, d.Body.List)
			}
		case *ast.GenDecl:
			walkEmbeddedClosures("<top>", d)
		}
	}
	return findings, true
}

func walkSubNode(ctx goFnWalkCtx, node ast.Node, walkBlock func(goFnWalkCtx, []ast.Stmt)) {
	switch s := node.(type) {
	case *ast.BlockStmt:
		if s != nil {
			walkBlock(ctx, s.List)
		}
	case *ast.LabeledStmt:
		if s != nil && s.Stmt != nil {
			walkSubNode(ctx, s.Stmt, walkBlock)
		}
	case *ast.IfStmt:
		if s != nil {
			walkBlock(ctx, []ast.Stmt{s})
		}
	case *ast.ForStmt:
		if s != nil && s.Body != nil {
			walkBlock(ctx, s.Body.List)
		}
	case *ast.RangeStmt:
		if s != nil && s.Body != nil {
			walkBlock(ctx, s.Body.List)
		}
	case *ast.SwitchStmt:
		if s != nil && s.Body != nil {
			for _, cc := range s.Body.List {
				if cl, ok := cc.(*ast.CaseClause); ok {
					walkBlock(ctx, cl.Body)
				}
			}
		}
	case *ast.TypeSwitchStmt:
		if s != nil && s.Body != nil {
			for _, cc := range s.Body.List {
				if cl, ok := cc.(*ast.CaseClause); ok {
					walkBlock(ctx, cl.Body)
				}
			}
		}
	case *ast.SelectStmt:
		if s != nil && s.Body != nil {
			for _, cc := range s.Body.List {
				if cl, ok := cc.(*ast.CommClause); ok {
					walkBlock(ctx, cl.Body)
				}
			}
		}
	default:
		// Also walk closures (`func() { ... }`) embedded in expressions/calls/go/defer statements.
		ast.Inspect(node, func(n ast.Node) bool {
			if fl, ok := n.(*ast.FuncLit); ok && fl.Body != nil {
				walkBlock(goFnWalkCtx{
					key:               ctx.key,
					returnsBool:       goFuncTypeReturnsBool(fl.Type),
					hasNamedErrReturn: goFuncHasNamedErrReturn(fl.Type),
				}, fl.Body.List)
				return false
			}
			return true
		})
	}
}

func goFuncHasNamedErrReturn(ft *ast.FuncType) bool {
	if ft == nil || ft.Results == nil {
		return false
	}
	for _, field := range ft.Results.List {
		if len(field.Names) == 0 {
			continue
		}
		if id, ok := field.Type.(*ast.Ident); ok && id.Name == "error" {
			return true
		}
		for _, nm := range field.Names {
			if nm.Name == "err" || strings.HasSuffix(nm.Name, "Err") {
				return true
			}
		}
	}
	return false
}

func goFuncTypeReturnsBool(ft *ast.FuncType) bool {
	if ft == nil || ft.Results == nil || len(ft.Results.List) != 1 {
		return false
	}
	id, ok := ft.Results.List[0].Type.(*ast.Ident)
	return ok && id.Name == "bool"
}

func goFuncDeclKey(fn *ast.FuncDecl) string {
	if fn == nil || fn.Name == nil {
		return "<top>"
	}
	if fn.Recv != nil && len(fn.Recv.List) > 0 {
		t := fn.Recv.List[0].Type
		if st, ok := t.(*ast.StarExpr); ok {
			t = st.X
		}
		if id, ok := t.(*ast.Ident); ok {
			return id.Name + "." + fn.Name.Name
		}
	}
	return fn.Name.Name
}

func countNonEmptyGoErrHandlersByFunc(file *ast.File) map[string]int {
	out := make(map[string]int)
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			continue
		}
		key := goFuncDeclKey(fn)
		fnCtx := goFnWalkCtx{
			key:               key,
			returnsBool:       goFuncTypeReturnsBool(fn.Type),
			hasNamedErrReturn: goFuncHasNamedErrReturn(fn.Type),
		}
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			if ifs, ok := n.(*ast.IfStmt); ok && ifs.Body != nil && goCondIsErrNotNil(ifs.Cond) &&
				!isGoEmptyOrDiscardErrBody(ifs.Body) && !isGoSilentFallbackBody(ifs.Body, fnCtx) {
				out[key]++
			}
			return true
		})
	}
	return out
}

func goCondIsErrNotNil(expr ast.Expr) bool {
	return goCondErrNotNilVar(expr) != ""
}

func goCondErrNotNilVar(expr ast.Expr) string {
	bin, ok := expr.(*ast.BinaryExpr)
	if !ok || bin.Op != token.NEQ {
		return ""
	}
	errIdentName := func(e ast.Expr) string {
		id, ok := e.(*ast.Ident)
		if !ok {
			return ""
		}
		if id.Name == "err" || id.Name == "e" || strings.HasSuffix(id.Name, "Err") || strings.HasPrefix(id.Name, "err") {
			return id.Name
		}
		return ""
	}
	isNilIdent := func(e ast.Expr) bool {
		id, ok := e.(*ast.Ident)
		return ok && id.Name == "nil"
	}
	if nm := errIdentName(bin.X); nm != "" && isNilIdent(bin.Y) {
		return nm
	}
	if nm := errIdentName(bin.Y); nm != "" && isNilIdent(bin.X) {
		return nm
	}
	return ""
}

// goCondErrNotNilVarWithContext also recognizes arbitrary error variable names bound in `if e := fn(); e != nil {}`
// or assigned on the immediately preceding write-sink call (`prevErrVar`).
func goCondErrNotNilVarWithContext(ifs *ast.IfStmt, prevErrVar string) string {
	if nm := goCondErrNotNilVar(ifs.Cond); nm != "" {
		return nm
	}
	bin, ok := ifs.Cond.(*ast.BinaryExpr)
	if !ok || bin.Op != token.NEQ {
		return ""
	}
	var cand string
	if id, ok := bin.X.(*ast.Ident); ok {
		if rid, ok2 := bin.Y.(*ast.Ident); ok2 && rid.Name == "nil" {
			cand = id.Name
		}
	} else if id, ok := bin.Y.(*ast.Ident); ok {
		if lid, ok2 := bin.X.(*ast.Ident); ok2 && lid.Name == "nil" {
			cand = id.Name
		}
	}
	if cand == "" {
		return ""
	}
	if cand == prevErrVar {
		return cand
	}
	if as, ok := ifs.Init.(*ast.AssignStmt); ok && len(as.Lhs) >= 1 && len(as.Rhs) == 1 {
		if _, isCall := as.Rhs[0].(*ast.CallExpr); isCall {
			if lastID, ok := as.Lhs[len(as.Lhs)-1].(*ast.Ident); ok && lastID.Name == cand {
				return cand
			}
		}
	}
	return ""
}

func isGoEmptyOrDiscardErrBody(body *ast.BlockStmt) bool {
	return isGoEmptyOrDiscardErrBodyForVar(body, "")
}

func isGoEmptyOrDiscardErrBodyForVar(body *ast.BlockStmt, errVar string) bool {
	if body == nil || len(body.List) == 0 {
		return true
	}
	if len(body.List) != 1 {
		return false
	}
	as, ok := body.List[0].(*ast.AssignStmt)
	if !ok || as.Tok != token.ASSIGN || len(as.Lhs) != 1 || len(as.Rhs) != 1 {
		return false
	}
	lhs, ok1 := as.Lhs[0].(*ast.Ident)
	rhs, ok2 := as.Rhs[0].(*ast.Ident)
	return ok1 && ok2 && lhs.Name == "_" && (rhs.Name == "err" || rhs.Name == errVar || strings.HasSuffix(rhs.Name, "Err"))
}

// isGoSilentFallbackBody detects single-statement `{ return nil }` / `{ return }` / `{ continue }`
// OR 2-statement `{ log.Printf(...); return nil }` swallowing an error without returning `err`
// (exempting naked `return` with named error return!).
func isGoSilentFallbackBody(body *ast.BlockStmt, ctx goFnWalkCtx) bool {
	if body == nil || len(body.List) == 0 || len(body.List) > 2 {
		return false
	}
	var fallback ast.Stmt
	if len(body.List) == 1 {
		fallback = body.List[0]
	} else {
		if !isGoPureLogStmt(body.List[0]) {
			return false
		}
		fallback = body.List[1]
	}
	switch st := fallback.(type) {
	case *ast.BranchStmt:
		return st.Tok == token.CONTINUE
	case *ast.ReturnStmt:
		if len(st.Results) == 0 {
			return !ctx.hasNamedErrReturn
		}
		for _, res := range st.Results {
			id, ok := res.(*ast.Ident)
			if !ok {
				return false
			}
			if ctx.returnsBool && id.Name == "false" {
				return false
			}
			if id.Name != "nil" && id.Name != "false" {
				return false
			}
		}
		return true
	}
	return false
}

func isGoPureLogStmt(stmt ast.Stmt) bool {
	es, ok := stmt.(*ast.ExprStmt)
	if !ok {
		return false
	}
	call, ok := es.X.(*ast.CallExpr)
	if !ok {
		return false
	}
	low := strings.ToLower(goExprCalleeText(call.Fun))
	if low == "println" || low == "print" {
		return true
	}
	if strings.HasPrefix(low, "fmt.print") {
		return true
	}
	if strings.HasPrefix(low, "fmt.fprint") {
		if len(call.Args) > 0 {
			w := strings.ToLower(goExprCalleeText(call.Args[0]))
			return w == "os.stderr" || w == "os.stdout"
		}
		return false
	}
	dot := strings.LastIndexByte(low, '.')
	if dot <= 0 || dot >= len(low)-1 {
		return false
	}
	recvPath := low[:dot]
	meth := low[dot+1:]
	recvLeaf := recvPath
	if rdot := strings.LastIndexByte(recvLeaf, '.'); rdot >= 0 {
		recvLeaf = recvLeaf[rdot+1:]
	}
	isLoggerRecv := false
	switch recvLeaf {
	case "log", "slog", "logger", "zap", "zerolog", "logrus", "klog", "glog", "hclog", "l", "lg":
		isLoggerRecv = true
	default:
		if strings.HasSuffix(recvLeaf, "logger") || strings.HasSuffix(recvLeaf, "log") {
			isLoggerRecv = true
		}
	}
	if !isLoggerRecv {
		return false
	}
	switch meth {
	case "error", "errorf", "errorw", "warn", "warnf", "warnw", "warning", "warningf",
		"info", "infof", "infow", "debug", "debugf", "debugw",
		"print", "printf", "println":
		return true
	}
	return false
}

func goSpanHasSubstantiveRationale(groups []*ast.CommentGroup, startPos, endPos token.Pos) bool {
	seen := make(map[string]bool)
	for _, cg := range groups {
		if cg == nil {
			continue
		}
		for _, c := range cg.List {
			if c.Pos() >= startPos && c.Pos() <= endPos {
				if collectRationaleWords(c.Text, seen) {
					return true
				}
			}
		}
	}
	return false
}

func goLastLHSIsBlank(lhs []ast.Expr) bool {
	if len(lhs) == 0 {
		return false
	}
	id, ok := lhs[len(lhs)-1].(*ast.Ident)
	return ok && id.Name == "_"
}

func goLastLHSErrIdent(lhs []ast.Expr) string {
	if len(lhs) == 0 {
		return ""
	}
	id, ok := lhs[len(lhs)-1].(*ast.Ident)
	if ok && (id.Name == "err" || strings.HasSuffix(id.Name, "Err")) {
		return id.Name
	}
	return ""
}

func goExprCalleeText(expr ast.Expr) string {
	switch x := expr.(type) {
	case *ast.Ident:
		return x.Name
	case *ast.SelectorExpr:
		if p := goExprCalleeText(x.X); p != "" {
			return p + "." + x.Sel.Name
		}
		return x.Sel.Name
	}
	return ""
}

func goIfInitIsCriticalWriteSink(ifs *ast.IfStmt) bool {
	if ifs == nil || ifs.Init == nil {
		return false
	}
	as, ok := ifs.Init.(*ast.AssignStmt)
	if !ok || len(as.Rhs) != 1 {
		return false
	}
	call, ok := as.Rhs[0].(*ast.CallExpr)
	if !ok {
		return false
	}
	return isCriticalWriteSinkName(goExprCalleeText(call.Fun))
}

func goIfInitIsBestEffortCleanup(ifs *ast.IfStmt) bool {
	if ifs == nil || ifs.Init == nil {
		return false
	}
	as, ok := ifs.Init.(*ast.AssignStmt)
	if !ok || len(as.Rhs) != 1 {
		return false
	}
	call, ok := as.Rhs[0].(*ast.CallExpr)
	if !ok {
		return false
	}
	low := strings.ToLower(goExprCalleeText(call.Fun))
	return low == "os.remove" || low == "os.removeall" || strings.HasSuffix(low, ".close") || strings.HasSuffix(low, ".flush")
}

func goLineHasRationale(groups []*ast.CommentGroup, fset *token.FileSet, line int) bool {
	seen := make(map[string]bool)
	for _, cg := range groups {
		if cg == nil {
			continue
		}
		for _, c := range cg.List {
			if fset.Position(c.Pos()).Line == line {
				if collectRationaleWords(c.Text, seen) {
					return true
				}
			}
		}
	}
	return false
}
