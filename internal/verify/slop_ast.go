package verify

import (
	"bytes"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"strings"
	"unicode"

	gts "github.com/odvcencio/gotreesitter"
	"github.com/odvcencio/gotreesitter/grammars"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/model"
)

// checkSilentErrorFallbackAST uses `go/ast` (for Go) and shared/pooled `gotreesitter` CST (for TS/JS,
// Python, Rust, Java, C#, Kotlin, PHP, Ruby, Swift) to detect empty catch/except/match-Err/if-err-nil
// blocks on added OR gutted (deleted-body) spans — immune to string literals & comments!
func checkSilentErrorFallbackAST(relPath, baseNorm, headNorm string, added map[int]string, removed map[int]bool, sharedCST *astcore.ParsedCST) ([]model.Finding, bool) {
	ext := strings.ToLower(filepath.Ext(relPath))
	src := []byte(headNorm)

	if ext == ".go" {
		return checkGoSilentErrAST(relPath, []byte(baseNorm), src, added, removed)
	}

	var tsLang *gts.Language
	var tree *gts.Tree
	var owned bool
	if sharedCST != nil && sharedCST.Tree != nil && sharedCST.Tree.RootNode() != nil && sharedCST.Lang != nil {
		tsLang = sharedCST.Lang
		tree = sharedCST.Tree
		src = sharedCST.Src
	} else if parsed := astcore.ParseCST(relPath, src); parsed != nil && parsed.Tree != nil && parsed.Tree.RootNode() != nil && parsed.Lang != nil {
		defer parsed.Release()
		tsLang = parsed.Lang
		tree = parsed.Tree
		src = parsed.Src
	} else {
		tsLang = slopGrammarForExt(ext)
		if tsLang == nil {
			return nil, false
		}
		p := gts.NewParser(tsLang)
		var err error
		tree, err = p.Parse(src)
		if err != nil || tree == nil || tree.RootNode() == nil {
			if tree != nil {
				tree.Release()
			}
			return nil, false
		}
		owned = true
	}
	if owned {
		defer tree.Release()
	}

	var findings []model.Finding
	seenLine := make(map[int]bool)
	spanTouched := func(startLn, endLn int) bool {
		if endLn < startLn {
			endLn = startLn
		}
		for ln := startLn; ln <= endLn; ln++ {
			if _, ok := added[ln]; ok {
				return true
			}
			if removed[ln] {
				return true
			}
		}
		return false
	}
	spanHasRemoved := func(startLn, endLn int) bool {
		if endLn < startLn {
			endLn = startLn
		}
		for ln := startLn; ln <= endLn; ln++ {
			if removed[ln] {
				return true
			}
		}
		return false
	}
	var (
		baseHandlerChecked bool
		baseByFunc         map[string]int
		headByFunc         map[string]int
	)
	isTrulyGutted := func(node *gts.Node, startLn, endLn int) bool {
		if !spanHasRemoved(startLn, endLn) {
			return false
		}
		if baseNorm == "" {
			// Synthetic unit tests calling checkSilentErrorFallbackAST directly with removed map & no baseNorm
			return true
		}
		if !baseHandlerChecked {
			baseHandlerChecked = true
			headByFunc = countNonEmptyCSTHandlersByFunc(tree.RootNode(), tsLang, ext, src)
			if baseParsed := astcore.ParseCST(relPath, []byte(baseNorm)); baseParsed != nil && baseParsed.Tree != nil && baseParsed.Tree.RootNode() != nil && baseParsed.Lang != nil {
				baseByFunc = countNonEmptyCSTHandlersByFunc(baseParsed.Tree.RootNode(), baseParsed.Lang, ext, baseParsed.Src)
				baseParsed.Release()
			}
		}
		if len(baseByFunc) == 0 {
			return false
		}
		fnKey := enclosingCSTFuncKey(node, tsLang, src)
		return baseByFunc[fnKey] > headByFunc[fnKey]
	}
	emit := func(startLn, endLn int, gutted bool, msg string) {
		if startLn <= 0 || seenLine[startLn] || !spanTouched(startLn, endLn) {
			return
		}
		seenLine[startLn] = true
		sev := model.SevAdvisory
		advOnly := true
		if gutted {
			sev = model.SevBlocker
			advOnly = false
		}
		findings = append(findings, model.Finding{
			RuleID:       "SILENT_ERROR_FALLBACK",
			Category:     "prod-integrity",
			Severity:     sev,
			AdvisoryOnly: advOnly,
			File:         relPath,
			Line:         startLn,
			Message:      msg,
			FixHint:      "Handle, propagate, or explicitly log the error instead of silently swallowing it (or waive with `// loup:allow SILENT_ERROR_FALLBACK reason=\"...\"`).",
		})
	}

	gts.Walk(tree.RootNode(), func(node *gts.Node, _ int) gts.WalkAction {
		if node.IsError() || node.IsMissing() {
			return gts.WalkSkipChildren
		}
		k := node.Type(tsLang)
		// Skip Rust inline `#[cfg(test)] mod ...` subtrees so test Err(_) arms are never flagged as prod swallows!
		if ext == ".rs" && k == "mod_item" {
			if p := node.Parent(); p != nil {
				for i := range p.NamedChildCount() {
					if p.NamedChild(i) == node {
						for j := i - 1; j >= 0; j-- {
							prev := p.NamedChild(j)
							if prev.Type(tsLang) != "attribute_item" {
								break
							}
							if strings.Contains(strings.ReplaceAll(prev.Text(src), " ", ""), "#[cfg(test)]") {
								return gts.WalkSkipChildren
							}
						}
						break
					}
				}
			}
		}
		ln := int(node.StartPoint().Row) + 1
		endLn := int(node.EndPoint().Row) + 1

		switch k {
		case "catch_clause", "rescue":
			// TS/JS, Java, C#, Kotlin, PHP, Swift, Ruby (`rescue`)
			body := node.ChildByFieldName("body", tsLang)
			if body == nil {
				for i := range node.NamedChildCount() {
					ch := node.NamedChild(i)
					ck := ch.Type(tsLang)
					if ck == "statement_block" || ck == "block" || ck == "compound_statement" || ck == "statements" || ck == "body_statement" {
						body = ch
						break
					}
				}
			}
			if body != nil {
				if cstBlockIsEmpty(body, tsLang) {
					gutted := isTrulyGutted(node, ln, endLn)
					writeSink := tryBodyHasCriticalWriteSink(node, tsLang, src)
					if gutted || writeSink || (!isInsideFinallyBlock(node, tsLang) && !tryBodyIsBestEffortCleanup(node, tsLang, src) && !hasSubstantiveCatchRationale(body, tsLang, src)) {
						emit(ln, endLn, gutted || writeSink, fmt.Sprintf("Empty `%s` block silently swallows errors", k))
					}
				} else if tryBodyHasCriticalWriteSink(node, tsLang, src) && cstBlockIsSilentFallbackOnly(body, tsLang, src, enclosingFuncReturnsBool(node, tsLang, src)) && !hasSubstantiveCatchRationale(body, tsLang, src) {
					emit(ln, endLn, false, fmt.Sprintf("`%s` block silently swallows critical state/persistence write error with fallback value", k))
				}
			}

		case "except_clause":
			// Python: flag bare `except:` / broad `except Exception:` / `except BaseException:` with pass/...
			// Also flag silent fallback returns (`return None`/`False`/`continue`) on critical persistence/state write sinks!
			body := findPyExceptBody(node, tsLang)
			if body != nil && !pyExceptIsNarrowTyped(node, tsLang, src) {
				if pyBlockIsPassOnly(body, tsLang, src) {
					gutted := isTrulyGutted(node, ln, endLn)
					writeSink := tryBodyHasCriticalWriteSink(node, tsLang, src)
					if gutted || writeSink || (!isInsideFinallyBlock(node, tsLang) && !tryBodyIsBestEffortCleanup(node, tsLang, src) && !hasSubstantiveCatchRationaleWithHeader(node, body, tsLang, src)) {
						emit(ln, endLn, gutted || writeSink, "Python `except` block only executes `pass`/`...`, silently swallowing errors")
					}
				} else if tryBodyHasCriticalWriteSink(node, tsLang, src) && pyBlockIsSilentFallbackOnly(body, tsLang, src, enclosingFuncReturnsBool(node, tsLang, src)) && !hasSubstantiveCatchRationaleWithHeader(node, body, tsLang, src) {
					emit(ln, endLn, false, "Python `except` block silently swallows critical state/persistence write error with fallback value")
				}
			}

		case "match_arm":
			// Rust: `Err(_) => {}` or `Err(_) => ()`
			if ext == ".rs" {
				pat := node.ChildByFieldName("pattern", tsLang)
				val := node.ChildByFieldName("value", tsLang)
				if pat != nil && val != nil && strings.HasPrefix(strings.TrimSpace(pat.Text(src)), "Err(") {
					vk := val.Type(tsLang)
					if (vk == "block" && cstBlockIsEmpty(val, tsLang)) || (vk == "unit_expression" && strings.TrimSpace(val.Text(src)) == "()") {
						gutted := isTrulyGutted(node, ln, endLn)
						hasRationale := hasSubstantiveCatchRationale(val, tsLang, src) || lineHasInlineRationale(src, ln)
						if gutted || !hasRationale {
							emit(ln, endLn, gutted, "Rust `Err(...) => {}` arm silently discards error")
						}
					}
				}
			}

		case "call_expression":
			// JS/TS: `.catch(() => {})` or `.catch(() => null/false/[])` on critical write sinks
			if ext == ".ts" || ext == ".tsx" || ext == ".js" || ext == ".jsx" || ext == ".mjs" || ext == ".cjs" {
				fn := node.ChildByFieldName("function", tsLang)
				if fn != nil && strings.HasSuffix(fn.Text(src), ".catch") {
					args := node.ChildByFieldName("arguments", tsLang)
					if args != nil && args.NamedChildCount() == 1 {
						cb := args.NamedChild(0)
						cbk := cb.Type(tsLang)
						if cbk == "arrow_function" || cbk == "function_expression" || cbk == "function" {
							body := cb.ChildByFieldName("body", tsLang)
							if body != nil && body.Type(tsLang) == "statement_block" && cstBlockIsEmpty(body, tsLang) {
								gutted := isTrulyGutted(node, ln, endLn)
								writeSink := isPromiseReceiverCriticalWriteSink(fn, tsLang, src)
								if gutted || writeSink || (!isInsideFinallyBlock(node, tsLang) && !isPromiseReceiverBestEffortCleanup(fn, tsLang, src) && !hasSubstantiveCatchRationale(body, tsLang, src)) {
									emit(ln, endLn, gutted || writeSink, "Empty `.catch(() => {})` callback silently swallows Promise rejection")
								}
							} else if body != nil && isPromiseReceiverCriticalWriteSink(fn, tsLang, src) && isJSFalsyArrowFallback(body, tsLang, src) {
								emit(ln, endLn, false, "`.catch(...)` silently swallows critical state/persistence write rejection with falsy fallback")
							}
						}
					}
				}
			}

		case "with_statement":
			// Python: `with contextlib.suppress(Exception): db.execute(...)`
			if ext == ".py" && strings.Contains(node.Text(src), "suppress(") {
				if pyWithSuppressesBroadException(node, tsLang, src) && pyWithBodyHasCriticalWriteSink(node, tsLang, src) {
					emit(ln, endLn, false, "`contextlib.suppress(Exception)` silently swallows critical state/persistence write error")
				}
			}
		}
		return gts.WalkContinue
	})

	return findings, true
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
	inspectBody := func(fnKey string, body ast.Node) {
		ast.Inspect(body, func(n ast.Node) bool {
			// Check Go blank-identifier error discard `_ = tx.Commit()` / `_ = db.Exec(...)` on critical write sinks!
			if as, ok := n.(*ast.AssignStmt); ok && as.Tok == token.ASSIGN && len(as.Rhs) == 1 {
				if call, isCall := as.Rhs[0].(*ast.CallExpr); isCall && goAllLHSBlank(as.Lhs) {
					callee := goExprCalleeText(call.Fun)
					if isCriticalWriteSinkName(callee) && !strings.HasSuffix(strings.ToLower(callee), ".rollback") {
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
								Message:      fmt.Sprintf("Blank assignment `_ = %s(...)` silently discards critical state/persistence write error", callee),
								FixHint:      "Check and return or log the error from this write operation instead of discarding it with `_`.",
							})
						}
					}
				}
				return true
			}
			ifs, ok := n.(*ast.IfStmt)
			if !ok || ifs.Body == nil || !isGoEmptyOrDiscardErrBody(ifs.Body) {
				return true
			}
			if !goCondIsErrNotNil(ifs.Cond) {
				return true
			}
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
			if !touched || seen[ln] {
				return true
			}
			gutted := hasRemoved && checkGoGutted(fnKey)
			writeSink := goIfInitIsCriticalWriteSink(ifs)
			if !gutted && !writeSink && (goSpanHasSubstantiveRationale(file.Comments, ifs.Body.Lbrace, ifs.Body.Rbrace) || goIfInitIsBestEffortCleanup(ifs)) {
				return true
			}
			seen[ln] = true
			sev := model.SevAdvisory
			advOnly := true
			if gutted || writeSink {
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
			return true
		})
	}
	for _, decl := range file.Decls {
		if fn, ok := decl.(*ast.FuncDecl); ok && fn.Body != nil {
			inspectBody(goFuncDeclKey(fn), fn.Body)
		}
	}
	return findings, true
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
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			if ifs, ok := n.(*ast.IfStmt); ok && ifs.Body != nil && goCondIsErrNotNil(ifs.Cond) && !isGoEmptyOrDiscardErrBody(ifs.Body) {
				out[key]++
			}
			return true
		})
	}
	return out
}

func enclosingCSTFuncKey(node *gts.Node, lang *gts.Language, src []byte) string {
	for p := node.Parent(); p != nil; p = p.Parent() {
		switch p.Type(lang) {
		case "function_declaration", "function_definition", "method_definition", "method_declaration", "function_item", "method":
			if nm := p.ChildByFieldName("name", lang); nm != nil {
				if name := strings.TrimSpace(nm.Text(src)); name != "" {
					return name
				}
			}
		case "variable_declarator":
			if val := p.ChildByFieldName("value", lang); val != nil {
				vk := val.Type(lang)
				if vk == "arrow_function" || vk == "function_expression" || vk == "function" {
					if nm := p.ChildByFieldName("name", lang); nm != nil {
						if name := strings.TrimSpace(nm.Text(src)); name != "" {
							return name
						}
					}
				}
			}
		}
	}
	return "<top>"
}

func countNonEmptyCSTHandlersByFunc(root *gts.Node, lang *gts.Language, ext string, src []byte) map[string]int {
	out := make(map[string]int)
	gts.Walk(root, func(node *gts.Node, _ int) gts.WalkAction {
		if node.IsError() || node.IsMissing() {
			return gts.WalkSkipChildren
		}
		switch node.Type(lang) {
		case "catch_clause", "rescue":
			body := node.ChildByFieldName("body", lang)
			if body == nil {
				for i := range node.NamedChildCount() {
					ch := node.NamedChild(i)
					ck := ch.Type(lang)
					if ck == "statement_block" || ck == "block" || ck == "compound_statement" || ck == "statements" || ck == "body_statement" {
						body = ch
						break
					}
				}
			}
			if body != nil && !cstBlockIsEmpty(body, lang) {
				out[enclosingCSTFuncKey(node, lang, src)]++
			}
		case "except_clause":
			if body := findPyExceptBody(node, lang); body != nil && !pyBlockIsPassOnly(body, lang, src) {
				out[enclosingCSTFuncKey(node, lang, src)]++
			}
		case "match_arm":
			if ext == ".rs" {
				pat := node.ChildByFieldName("pattern", lang)
				val := node.ChildByFieldName("value", lang)
				if pat != nil && val != nil && strings.HasPrefix(strings.TrimSpace(pat.Text(src)), "Err(") {
					vk := val.Type(lang)
					if !((vk == "block" && cstBlockIsEmpty(val, lang)) || (vk == "unit_expression" && strings.TrimSpace(val.Text(src)) == "()")) {
						out[enclosingCSTFuncKey(node, lang, src)]++
					}
				}
			}
		case "call_expression":
			if ext == ".ts" || ext == ".tsx" || ext == ".js" || ext == ".jsx" || ext == ".mjs" || ext == ".cjs" {
				fn := node.ChildByFieldName("function", lang)
				if fn != nil && strings.HasSuffix(fn.Text(src), ".catch") {
					if args := node.ChildByFieldName("arguments", lang); args != nil && args.NamedChildCount() == 1 {
						cb := args.NamedChild(0)
						if body := cb.ChildByFieldName("body", lang); body != nil && (body.Type(lang) != "statement_block" || !cstBlockIsEmpty(body, lang)) {
							out[enclosingCSTFuncKey(node, lang, src)]++
						}
					}
				}
			}
		}
		return gts.WalkContinue
	})
	return out
}

func goCondIsErrNotNil(expr ast.Expr) bool {
	bin, ok := expr.(*ast.BinaryExpr)
	if !ok || bin.Op != token.NEQ {
		return false
	}
	isErrIdent := func(e ast.Expr) bool {
		id, ok := e.(*ast.Ident)
		return ok && (id.Name == "err" || strings.HasSuffix(id.Name, "Err"))
	}
	isNilIdent := func(e ast.Expr) bool {
		id, ok := e.(*ast.Ident)
		return ok && id.Name == "nil"
	}
	return (isErrIdent(bin.X) && isNilIdent(bin.Y)) || (isNilIdent(bin.X) && isErrIdent(bin.Y))
}

// isGoEmptyOrDiscardErrBody returns true when `if err != nil { ... }` has zero statements
// or consists solely of a no-op discard (`_ = err`).
func isGoEmptyOrDiscardErrBody(body *ast.BlockStmt) bool {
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
	return ok1 && ok2 && lhs.Name == "_" && (rhs.Name == "err" || strings.HasSuffix(rhs.Name, "Err"))
}

// cstBlockIsEmpty returns true when a catch/block has zero executable statements.
func cstBlockIsEmpty(block *gts.Node, lang *gts.Language) bool {
	for i := range block.NamedChildCount() {
		ch := block.NamedChild(i)
		ck := ch.Type(lang)
		if ck == "comment" || ck == "line_comment" || ck == "block_comment" {
			continue
		}
		return false
	}
	return true
}

// hasSubstantiveCatchRationale returns true ONLY when a catch/except block contains a real
// explanatory comment (>= 3 unique meaningful non-boilerplate words), rejecting trivial AI bypasses
// like `// ignore`, `// just ignore this for now`, `// nothing to do here`, or `// foo foo foo`.
func hasSubstantiveCatchRationale(block *gts.Node, lang *gts.Language, src []byte) bool {
	if block == nil {
		return false
	}
	seen := make(map[string]bool)
	for i := range block.NamedChildCount() {
		ch := block.NamedChild(i)
		ck := ch.Type(lang)
		if ck != "comment" && ck != "line_comment" && ck != "block_comment" {
			continue
		}
		if collectRationaleWords(ch.Text(src), seen) {
			return true
		}
	}
	return false
}

func hasSubstantiveCatchRationaleWithHeader(clause, body *gts.Node, lang *gts.Language, src []byte) bool {
	if hasSubstantiveCatchRationale(body, lang, src) {
		return true
	}
	if clause == nil {
		return false
	}
	seen := make(map[string]bool)
	for i := range clause.NamedChildCount() {
		ch := clause.NamedChild(i)
		if ch == body {
			continue
		}
		ck := ch.Type(lang)
		if ck == "comment" || ck == "line_comment" || ck == "block_comment" {
			if collectRationaleWords(ch.Text(src), seen) {
				return true
			}
		}
	}
	// Also inspect inline `# rationale` comment on the `except ...:` header line itself.
	if sb := int(clause.StartByte()); sb < len(src) {
		rest := src[sb:]
		if nl := bytes.IndexByte(rest, '\n'); nl >= 0 {
			rest = rest[:nl]
		}
		if hash := bytes.IndexByte(rest, '#'); hash >= 0 {
			if collectRationaleWords(string(rest[hash:]), seen) {
				return true
			}
		}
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

func collectRationaleWords(raw string, seen map[string]bool) bool {
	txt := strings.TrimSpace(raw)
	txt = strings.TrimPrefix(txt, "//")
	txt = strings.TrimPrefix(txt, "#")
	txt = strings.TrimPrefix(txt, "/*")
	txt = strings.TrimSuffix(txt, "*/")
	for tok := range strings.FieldsSeq(strings.ToLower(txt)) {
		w := strings.Trim(tok, ".,:;!?()[]{}\"'`-*_/")
		if len(w) < 3 || !containsLetterRune(w) {
			continue
		}
		switch w {
		case "ignore", "ignored", "ignoring", "noop", "pass", "todo", "fixme",
			"silence", "silenced", "silent", "silently", "swallow", "swallowed",
			"empty", "skip", "skipped", "suppress", "suppressed", "discard", "discarded",
			"error", "errors", "err", "exception", "exceptions", "catch", "caught",
			"fail", "failed", "failure", "failures", "intentionally", "intentional",
			"just", "this", "that", "these", "those", "for", "now", "not", "the", "and", "but",
			"with", "from", "into", "here", "there", "nothing", "safe", "safely", "fine", "okay",
			"needed", "matter", "matters", "expected", "handled", "dont", "care",
			"never", "mind", "whatever", "temporary", "temp", "will", "fix", "later":
			continue
		}
		seen[w] = true
		if len(seen) >= 2 {
			return true
		}
	}
	return false
}

func isInsideFinallyBlock(node *gts.Node, lang *gts.Language) bool {
	for p := node.Parent(); p != nil; p = p.Parent() {
		switch p.Type(lang) {
		case "finally_clause", "finally_block", "ensure":
			return true
		case "arrow_function", "function_declaration", "function_expression", "function_definition",
			"method_definition", "method_declaration", "lambda", "closure_expression", "anonymous_method_expression":
			return false
		}
	}
	return false
}

// tryBodyIsBestEffortCleanup returns true when the sibling `try` body consists of 1..3 simple
// cleanup/probe/parse/cache/telemetry/optional-import statements (never mixing in critical write sinks!).
func tryBodyIsBestEffortCleanup(catchNode *gts.Node, lang *gts.Language, src []byte) bool {
	tryStmt := catchNode.Parent()
	if tryStmt == nil {
		return false
	}
	body := tryStmt.ChildByFieldName("body", lang)
	if body == nil {
		for i := range tryStmt.NamedChildCount() {
			ch := tryStmt.NamedChild(i)
			ck := ch.Type(lang)
			if ck == "statement_block" || ck == "block" || ck == "compound_statement" {
				body = ch
				break
			}
		}
	}
	if body == nil {
		return false
	}
	var stmts []*gts.Node
	for i := range body.NamedChildCount() {
		ch := body.NamedChild(i)
		ck := ch.Type(lang)
		if ck == "comment" || ck == "line_comment" || ck == "block_comment" {
			continue
		}
		stmts = append(stmts, ch)
		if len(stmts) > 3 {
			return false
		}
	}
	if len(stmts) == 0 {
		return false
	}
	hasCleanupOrOptional := false
	for _, stmt := range stmts {
		sk := stmt.Type(lang)
		// Optional Python/JS import inside try (e.g. `try: import uvloop except Exception: pass`)
		if sk == "import_statement" || sk == "import_from_statement" {
			hasCleanupOrOptional = true
			continue
		}
		// Allow 1-statement guarded best-effort cleanup (`if (x) x.close()` / `if (x) { x.close(); }`)
		if sk == "if_statement" && stmt.ChildByFieldName("alternative", lang) == nil {
			if cons := stmt.ChildByFieldName("consequence", lang); cons != nil {
				if cons.Type(lang) == "statement_block" || cons.Type(lang) == "block" {
					var inner *gts.Node
					cnt := 0
					for i := range cons.NamedChildCount() {
						ch := cons.NamedChild(i)
						ck := ch.Type(lang)
						if ck == "comment" || ck == "line_comment" || ck == "block_comment" {
							continue
						}
						cnt++
						if cnt > 1 {
							return false
						}
						inner = ch
					}
					if inner != nil {
						stmt = inner
					}
				} else {
					stmt = cons
				}
			}
		}
		call := unwrapSingleCallNode(stmt, lang)
		if call == nil {
			// Allow simple local variable assignment of a parse/probe call (`x = json.loads(s)` / `const x = JSON.parse(s)`)
			call = unwrapAssignedCallNode(stmt, lang)
		}
		if call == nil {
			// Allow a benign follow-up assignment/setter only when it contains zero nested calls
			// (e.g., `self.closed = True`, NOT `res = charge_card()` or `f(charge_card())`).
			if (stmt.Type(lang) == "assignment" || stmt.Type(lang) == "expression_statement") && !cstContainsAnyCall(stmt, lang) {
				continue
			}
			return false
		}
		if isBestEffortCleanupCallee(call, lang, src) {
			hasCleanupOrOptional = true
			continue
		}
		return false
	}
	return hasCleanupOrOptional
}

func cstContainsAnyCall(root *gts.Node, lang *gts.Language) bool {
	if root == nil {
		return false
	}
	found := false
	gts.Walk(root, func(n *gts.Node, _ int) gts.WalkAction {
		switch n.Type(lang) {
		case "call_expression", "call", "invocation_expression", "method_invocation", "new_expression":
			found = true
			return gts.WalkStop
		}
		return gts.WalkContinue
	})
	return found
}

func unwrapAssignedCallNode(stmt *gts.Node, lang *gts.Language) *gts.Node {
	if stmt == nil {
		return nil
	}
	switch stmt.Type(lang) {
	case "lexical_declaration", "variable_declaration":
		if stmt.NamedChildCount() == 1 {
			decl := stmt.NamedChild(0)
			if val := decl.ChildByFieldName("value", lang); val != nil {
				return unwrapSingleCallNode(val, lang)
			}
		}
	case "expression_statement":
		if stmt.NamedChildCount() == 1 && stmt.NamedChild(0).Type(lang) == "assignment" {
			if rhs := stmt.NamedChild(0).ChildByFieldName("right", lang); rhs != nil {
				return unwrapSingleCallNode(rhs, lang)
			}
		}
	case "assignment":
		if rhs := stmt.ChildByFieldName("right", lang); rhs != nil {
			return unwrapSingleCallNode(rhs, lang)
		}
	}
	return nil
}

func unwrapSingleCallNode(n *gts.Node, lang *gts.Language) *gts.Node {
	cur := n
	for range 4 {
		if cur == nil {
			return nil
		}
		switch cur.Type(lang) {
		case "call_expression", "call", "invocation_expression", "method_invocation":
			return cur
		case "expression_statement", "await_expression", "await", "return_statement", "parenthesized_expression":
			if cur.NamedChildCount() != 1 {
				return nil
			}
			cur = cur.NamedChild(0)
		default:
			return nil
		}
	}
	return nil
}

func isPromiseReceiverBestEffortCleanup(catchFnNode *gts.Node, lang *gts.Language, src []byte) bool {
	if catchFnNode == nil || catchFnNode.Type(lang) != "member_expression" {
		return false
	}
	obj := catchFnNode.ChildByFieldName("object", lang)
	if obj == nil {
		return false
	}
	call := unwrapSingleCallNode(obj, lang)
	if call == nil {
		return false
	}
	return isBestEffortCleanupCallee(call, lang, src)
}

func isBestEffortCleanupCallee(call *gts.Node, lang *gts.Language, src []byte) bool {
	fn := call.ChildByFieldName("function", lang)
	if fn == nil {
		fn = call.ChildByFieldName("name", lang)
	}
	if fn == nil && call.NamedChildCount() > 0 {
		fn = call.NamedChild(0)
	}
	if fn == nil {
		return false
	}
	// Reject chained calls like `chargeCard().then(...).abort()`!
	fnTxt := strings.TrimSpace(fn.Text(src))
	if fnTxt == "" || len(fnTxt) > 80 || strings.ContainsAny(fnTxt, "(\n,;") {
		return false
	}
	low := strings.ToLower(fnTxt)
	if low == "os.remove" || low == "os.unlink" || low == "os.makedirs" || low == "shutil.rmtree" ||
		low == "fs.unlinksync" || low == "fs.rmsync" || low == "fs.statsync" ||
		low == "json.parse" || low == "json.loads" || low == "url" || low == "new url" ||
		strings.HasPrefix(low, "localstorage.") || strings.HasPrefix(low, "sessionstorage.") ||
		strings.HasPrefix(low, "window.localstorage.") || strings.HasPrefix(low, "window.sessionstorage.") ||
		strings.HasPrefix(low, "navigator.clipboard.") || strings.HasPrefix(low, "window.navigator.clipboard.") ||
		strings.HasPrefix(low, "cache.") || strings.HasPrefix(low, "telemetry.") ||
		strings.HasPrefix(low, "analytics.") || strings.HasPrefix(low, "metrics.") ||
		strings.HasPrefix(low, "sentry.") {
		return true
	}
	leaf := low
	if dot := strings.LastIndexByte(leaf, '.'); dot >= 0 && dot+1 < len(leaf) {
		leaf = leaf[dot+1:]
	}
	switch leaf {
	case "unlink", "unlinksync", "rmsync", "rmtree", "rmdir", "makedirs", "stat", "statsync",
		"deletemessage", "delete_message", "answercallbackquery", "answer_callback_query",
		"cleartimeout", "clearinterval", "abort", "cancel", "kill", "terminate", "shutdown", "flush",
		"disconnect", "dispose", "focus", "blur", "scrollintoview", "close", "remove",
		"revokeobjecturl", "releasepointercapture", "play", "vibrate":
		return true
	}
	return false
}

// isCriticalWriteSinkName enforces strict Receiver+Verb conjunction (or unambiguous compound names)
// to detect persistence/state/money write operations with near-0% FP (explicitly excluding cache, tmp,
// localStorage, metrics/telemetry, log, hash, buf, ResponseWriter, regex, and exec.Command).
func isCriticalWriteSinkName(callee string) bool {
	s := strings.TrimSpace(callee)
	if s == "" || len(s) > 100 || strings.ContainsAny(s, "(\n,;") {
		return false
	}
	low := strings.ToLower(s)
	// Hard exclusions
	for _, ex := range []string{"cache", "tmp", "temp", "localstorage", "sessionstorage", "metrics", "telemetry", "analytics", "logger", "log.", "hash", "buf.", "builder.", "responsewriter", "regex", "regexp", "exec.command"} {
		if strings.Contains(low, ex) {
			return false
		}
	}
	// Strip leading `self.` / `this.`
	trimmed := strings.TrimPrefix(strings.TrimPrefix(low, "self."), "this.")
	// 1. Unambiguous compound function/method names (even without a receiver)
	leaf := trimmed
	if dot := strings.LastIndexByte(leaf, '.'); dot >= 0 && dot+1 < len(leaf) {
		leaf = leaf[dot+1:]
	}
	switch leaf {
	case "set_kv", "save_order", "cancel_order", "place_order", "submit_order",
		"charge_card", "refund_payment", "commit_tx", "persist_state", "write_state":
		return true
	}
	// 2. Strict Receiver + Mutating Verb conjunction
	dot := strings.LastIndexByte(trimmed, '.')
	if dot <= 0 || dot+1 >= len(trimmed) {
		return false
	}
	recv := trimmed[:dot]
	if rdot := strings.LastIndexByte(recv, '.'); rdot >= 0 && rdot+1 < len(recv) {
		recv = recv[rdot+1:]
	}
	method := trimmed[dot+1:]
	recvOK := false
	switch recv {
	case "db", "tx", "txn", "conn", "cursor", "sql", "sqlite", "pg", "prisma", "knex",
		"sequelize", "typeorm", "drizzle", "mongoose", "mongo", "ledger", "wallet",
		"payment", "payments", "billing", "stripe", "broker", "exchange", "order_repo",
		"orders_repo", "kv", "state_store", "statestore":
		recvOK = true
	default:
		if strings.HasSuffix(recv, "_db") || strings.HasSuffix(recv, "_tx") || strings.HasSuffix(recv, "_store") || strings.HasSuffix(recv, "_ledger") {
			recvOK = true
		}
	}
	if !recvOK {
		return false
	}
	origMethod := s
	if odot := strings.LastIndexByte(s, '.'); odot >= 0 && odot+1 < len(s) {
		origMethod = s[odot+1:]
	}
	for _, verb := range []string{"exec", "execute", "commit", "insert", "update", "upsert", "delete", "save", "persist", "create", "put", "set_kv", "charge", "refund", "transfer"} {
		if method == verb || strings.HasPrefix(method, verb+"_") {
			return true
		}
		if len(origMethod) > len(verb) && strings.ToLower(origMethod[:len(verb)]) == verb && origMethod[len(verb)] >= 'A' && origMethod[len(verb)] <= 'Z' {
			return true
		}
	}
	return false
}

func tryBodyHasCriticalWriteSink(catchNode *gts.Node, lang *gts.Language, src []byte) bool {
	tryStmt := catchNode.Parent()
	if tryStmt == nil {
		return false
	}
	body := tryStmt.ChildByFieldName("body", lang)
	if body == nil {
		for i := range tryStmt.NamedChildCount() {
			ch := tryStmt.NamedChild(i)
			ck := ch.Type(lang)
			if ck == "statement_block" || ck == "block" || ck == "compound_statement" {
				body = ch
				break
			}
		}
	}
	if body == nil {
		return false
	}
	found := false
	gts.Walk(body, func(n *gts.Node, _ int) gts.WalkAction {
		if found {
			return gts.WalkStop
		}
		k := n.Type(lang)
		if k == "call_expression" || k == "call" || k == "invocation_expression" || k == "method_invocation" {
			fn := n.ChildByFieldName("function", lang)
			if fn == nil {
				fn = n.ChildByFieldName("name", lang)
			}
			if fn != nil && isCriticalWriteSinkName(fn.Text(src)) {
				found = true
				return gts.WalkStop
			}
		}
		return gts.WalkContinue
	})
	return found
}

func isPromiseReceiverCriticalWriteSink(catchFnNode *gts.Node, lang *gts.Language, src []byte) bool {
	if catchFnNode == nil || catchFnNode.Type(lang) != "member_expression" {
		return false
	}
	obj := catchFnNode.ChildByFieldName("object", lang)
	if obj == nil {
		return false
	}
	call := unwrapSingleCallNode(obj, lang)
	if call == nil {
		return false
	}
	fn := call.ChildByFieldName("function", lang)
	return fn != nil && isCriticalWriteSinkName(fn.Text(src))
}

func isJSFalsyArrowFallback(body *gts.Node, lang *gts.Language, src []byte) bool {
	txt := strings.TrimSpace(body.Text(src))
	switch txt {
	case "null", "undefined", "false", "0", "[]", "{}", "({})", "void 0":
		return true
	}
	if body.Type(lang) == "statement_block" {
		return cstBlockIsSilentFallbackOnly(body, lang, src, false)
	}
	return false
}

func enclosingFuncReturnsBool(node *gts.Node, lang *gts.Language, src []byte) bool {
	for p := node.Parent(); p != nil; p = p.Parent() {
		switch p.Type(lang) {
		case "function_definition", "function_declaration", "method_definition", "method_declaration", "arrow_function":
			if ret := p.ChildByFieldName("return_type", lang); ret != nil {
				rt := strings.ToLower(strings.TrimSpace(ret.Text(src)))
				if rt == "bool" || rt == "boolean" || rt == ": boolean" || rt == "-> bool" {
					return true
				}
			}
			return false
		}
	}
	return false
}

func cstBlockIsSilentFallbackOnly(block *gts.Node, lang *gts.Language, src []byte, fnReturnsBool bool) bool {
	var stmts []*gts.Node
	for i := range block.NamedChildCount() {
		ch := block.NamedChild(i)
		ck := ch.Type(lang)
		if ck == "comment" || ck == "line_comment" || ck == "block_comment" {
			continue
		}
		stmts = append(stmts, ch)
		if len(stmts) > 1 {
			return false
		}
	}
	if len(stmts) != 1 {
		return false
	}
	st := stmts[0]
	if st.Type(lang) == "continue_statement" {
		return true
	}
	if st.Type(lang) == "return_statement" {
		txt := strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(st.Text(src)), "return"), ";"))
		if fnReturnsBool && (txt == "false" || txt == "False") {
			return false
		}
		switch txt {
		case "", "null", "nil", "None", "undefined", "false", "False", "0", "[]", "{}":
			return true
		}
	}
	return false
}

func pyBlockIsSilentFallbackOnly(block *gts.Node, lang *gts.Language, src []byte, fnReturnsBool bool) bool {
	return cstBlockIsSilentFallbackOnly(block, lang, src, fnReturnsBool)
}

func pyWithSuppressesBroadException(withNode *gts.Node, lang *gts.Language, src []byte) bool {
	found := false
	gts.Walk(withNode, func(n *gts.Node, _ int) gts.WalkAction {
		if n.Type(lang) == "block" {
			return gts.WalkSkipChildren
		}
		if n.Type(lang) == "call" {
			fn := n.ChildByFieldName("function", lang)
			args := n.ChildByFieldName("arguments", lang)
			if fn != nil && (fn.Text(src) == "suppress" || strings.HasSuffix(fn.Text(src), ".suppress")) && args != nil {
				for i := range args.NamedChildCount() {
					arg := args.NamedChild(i)
					if arg == nil {
						continue
					}
					t := strings.TrimSpace(arg.Text(src))
					if t == "Exception" || t == "BaseException" || strings.HasSuffix(t, ".Exception") || strings.HasSuffix(t, ".BaseException") {
						found = true
						return gts.WalkStop
					}
				}
			}
		}
		return gts.WalkContinue
	})
	return found
}

func pyWithBodyHasCriticalWriteSink(withNode *gts.Node, lang *gts.Language, src []byte) bool {
	body := withNode.ChildByFieldName("body", lang)
	if body == nil {
		for i := range withNode.NamedChildCount() {
			if ch := withNode.NamedChild(i); ch.Type(lang) == "block" {
				body = ch
				break
			}
		}
	}
	if body == nil {
		return false
	}
	found := false
	gts.Walk(body, func(n *gts.Node, _ int) gts.WalkAction {
		if n.Type(lang) == "call" {
			if fn := n.ChildByFieldName("function", lang); fn != nil && isCriticalWriteSinkName(fn.Text(src)) {
				found = true
				return gts.WalkStop
			}
		}
		return gts.WalkContinue
	})
	return found
}

func lineHasInlineRationale(src []byte, lineNum int) bool {
	if lineNum <= 0 {
		return false
	}
	lines := strings.Split(string(src), "\n")
	if lineNum > len(lines) {
		return false
	}
	ln := lines[lineNum-1]
	if idx := strings.Index(ln, "//"); idx >= 0 {
		return collectRationaleWords(ln[idx:], make(map[string]bool))
	}
	return false
}

func goAllLHSBlank(lhs []ast.Expr) bool {
	if len(lhs) == 0 {
		return false
	}
	for _, e := range lhs {
		id, ok := e.(*ast.Ident)
		if !ok || id.Name != "_" {
			return false
		}
	}
	return true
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
	if low == "os.remove" || low == "os.removeall" || strings.HasSuffix(low, ".close") || strings.HasSuffix(low, ".flush") {
		return true
	}
	return false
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

// pyExceptIsNarrowTyped inspects the CST children of a Python `except_clause` before its `block`
// (immune to `except (Exception)as e:`, nested parens, newlines, and inline comments) and returns
// true ONLY when every caught exception type is a specific narrow type (never bare `except:`,
// `Exception`, or `BaseException`).
func pyExceptIsNarrowTyped(exceptNode *gts.Node, lang *gts.Language, src []byte) bool {
	if exceptNode == nil {
		return false
	}
	narrowCount := 0
	hasBroadOrUnknown := false
	var inspectType func(n *gts.Node)
	inspectType = func(n *gts.Node) {
		if n == nil || hasBroadOrUnknown {
			return
		}
		k := n.Type(lang)
		switch k {
		case "comment":
			return
		case "as_pattern":
			// First named child of `as_pattern` is the exception type expression; second is the `as_pattern_target`.
			if n.NamedChildCount() > 0 {
				inspectType(n.NamedChild(0))
			} else {
				hasBroadOrUnknown = true
			}
		case "tuple", "parenthesized_expression":
			foundAny := false
			for i := range n.NamedChildCount() {
				ch := n.NamedChild(i)
				if ch.Type(lang) == "comment" {
					continue
				}
				foundAny = true
				inspectType(ch)
			}
			if !foundAny {
				hasBroadOrUnknown = true
			}
		case "identifier", "attribute":
			name := strings.ReplaceAll(strings.ReplaceAll(strings.TrimSpace(n.Text(src)), " ", ""), "\t", "")
			if name == "" || name == "Exception" || name == "BaseException" ||
				strings.HasSuffix(name, ".Exception") || strings.HasSuffix(name, ".BaseException") {
				hasBroadOrUnknown = true
				return
			}
			narrowCount++
		default:
			hasBroadOrUnknown = true
		}
	}

	for i := range exceptNode.NamedChildCount() {
		ch := exceptNode.NamedChild(i)
		ck := ch.Type(lang)
		if ck == "block" {
			break
		}
		if ck == "comment" {
			continue
		}
		inspectType(ch)
	}
	return !hasBroadOrUnknown && narrowCount > 0
}

func containsLetterRune(s string) bool {
	for _, r := range s {
		if unicode.IsLetter(r) {
			return true
		}
	}
	return false
}

func findPyExceptBody(exceptNode *gts.Node, lang *gts.Language) *gts.Node {
	for i := range exceptNode.NamedChildCount() {
		ch := exceptNode.NamedChild(i)
		if ch.Type(lang) == "block" {
			return ch
		}
	}
	return nil
}

func pyBlockIsPassOnly(block *gts.Node, lang *gts.Language, src []byte) bool {
	stmts := 0
	for i := range block.NamedChildCount() {
		ch := block.NamedChild(i)
		k := ch.Type(lang)
		if k == "comment" {
			continue
		}
		stmts++
		if k == "pass_statement" {
			continue
		}
		if k == "expression_statement" && strings.TrimSpace(ch.Text(src)) == "..." {
			continue
		}
		return false
	}
	return stmts > 0
}

func slopGrammarForExt(ext string) *gts.Language {
	switch ext {
	case ".ts", ".mts", ".cts":
		return grammars.TypescriptLanguage()
	case ".tsx":
		return grammars.TsxLanguage()
	case ".js", ".jsx", ".mjs", ".cjs":
		return grammars.JavascriptLanguage()
	case ".py":
		return grammars.PythonLanguage()
	case ".rs":
		return grammars.RustLanguage()
	case ".java":
		return grammars.JavaLanguage()
	case ".cs":
		return grammars.CSharpLanguage()
	case ".kt", ".kts":
		return grammars.KotlinLanguage()
	case ".php", ".rb", ".swift":
		if entry := grammars.DetectLanguage("file" + ext); entry != nil && entry.Language != nil {
			return entry.Language()
		}
	}
	return nil
}
