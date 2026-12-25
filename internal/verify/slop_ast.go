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
func checkSilentErrorFallbackAST(relPath, headNorm string, added map[int]string, removed map[int]bool, sharedCST *astcore.ParsedCST) ([]model.Finding, bool) {
	ext := strings.ToLower(filepath.Ext(relPath))
	src := []byte(headNorm)

	if ext == ".go" {
		return checkGoSilentErrAST(relPath, src, added, removed)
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
	emit := func(startLn, endLn int, msg string) {
		if startLn <= 0 || seenLine[startLn] || !spanTouched(startLn, endLn) {
			return
		}
		seenLine[startLn] = true
		findings = append(findings, model.Finding{
			RuleID:       "SILENT_ERROR_FALLBACK",
			Category:     "prod-integrity",
			Severity:     model.SevAdvisory,
			AdvisoryOnly: true,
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
			if body != nil && cstBlockIsEmpty(body, tsLang) {
				gutted := spanHasRemoved(ln, endLn)
				if gutted || (!isInsideFinallyBlock(node, tsLang) && !tryBodyIsBestEffortCleanup(node, tsLang, src) && !hasSubstantiveCatchRationale(body, tsLang, src)) {
					emit(ln, endLn, fmt.Sprintf("Empty `%s` block silently swallows errors", k))
				}
			}

		case "except_clause":
			// Python: flag bare `except:` / broad `except Exception:` / `except BaseException:` with pass/...
			// Exempt narrow typed ignores, finally-nested cleanups, single best-effort cleanup calls, and
			// substantive rationale comments (in body OR on the `except` header line), unless gutted!
			body := findPyExceptBody(node, tsLang)
			if body != nil && pyBlockIsPassOnly(body, tsLang, src) && !pyExceptIsNarrowTyped(node, tsLang, src) {
				gutted := spanHasRemoved(ln, endLn)
				if gutted || (!isInsideFinallyBlock(node, tsLang) && !tryBodyIsBestEffortCleanup(node, tsLang, src) && !hasSubstantiveCatchRationaleWithHeader(node, body, tsLang, src)) {
					emit(ln, endLn, "Python `except` block only executes `pass`/`...`, silently swallowing errors")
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
						if spanHasRemoved(ln, endLn) || (vk != "block" || !hasSubstantiveCatchRationale(val, tsLang, src)) {
							emit(ln, endLn, "Rust `Err(...) => {}` arm silently discards error")
						}
					}
				}
			}

		case "call_expression":
			// JS/TS: `.catch(() => {})` or `.catch(e => {})`
			if ext == ".ts" || ext == ".tsx" || ext == ".js" || ext == ".jsx" || ext == ".mjs" || ext == ".cjs" {
				fn := node.ChildByFieldName("function", tsLang)
				if fn != nil && strings.HasSuffix(fn.Text(src), ".catch") {
					args := node.ChildByFieldName("arguments", tsLang)
					if args != nil && args.NamedChildCount() == 1 {
						cb := args.NamedChild(0)
						cbk := cb.Type(tsLang)
						if cbk == "arrow_function" || cbk == "function_expression" || cbk == "function" {
							if body := cb.ChildByFieldName("body", tsLang); body != nil && body.Type(tsLang) == "statement_block" && cstBlockIsEmpty(body, tsLang) {
								gutted := spanHasRemoved(ln, endLn)
								if gutted || (!isInsideFinallyBlock(node, tsLang) && !isPromiseReceiverBestEffortCleanup(fn, tsLang, src) && !hasSubstantiveCatchRationale(body, tsLang, src)) {
									emit(ln, endLn, "Empty `.catch(() => {})` callback silently swallows Promise rejection")
								}
							}
						}
					}
				}
			}
		}
		return gts.WalkContinue
	})

	return findings, true
}

func checkGoSilentErrAST(relPath string, src []byte, added map[int]string, removed map[int]bool) ([]model.Finding, bool) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, relPath, src, parser.ParseComments)
	if err != nil || file == nil {
		return nil, false
	}
	var findings []model.Finding
	seen := make(map[int]bool)
	ast.Inspect(file, func(n ast.Node) bool {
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
		gutted := false
		for cur := ln; cur <= endLn; cur++ {
			if _, isAdded := added[cur]; isAdded {
				touched = true
			}
			if removed[cur] {
				touched = true
				gutted = true
			}
		}
		if !touched || seen[ln] {
			return true
		}
		if !gutted && goSpanHasSubstantiveRationale(file.Comments, ifs.Body.Lbrace, ifs.Body.Rbrace) {
			return true
		}
		seen[ln] = true
		findings = append(findings, model.Finding{
			RuleID:       "SILENT_ERROR_FALLBACK",
			Category:     "prod-integrity",
			Severity:     model.SevAdvisory,
			AdvisoryOnly: true,
			File:         relPath,
			Line:         ln,
			Message:      "Empty `if err != nil {}` block silently swallows errors",
			FixHint:      "Return, wrap, or explicitly handle the error instead of ignoring it (or waive with `// loup:allow SILENT_ERROR_FALLBACK reason=\"...\"`).",
		})
		return true
	})
	return findings, true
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
			"needed", "matter", "matters", "expected", "already", "handled", "dont", "care",
			"never", "mind", "whatever", "temporary", "temp", "will", "fix", "later":
			continue
		}
		seen[w] = true
		if len(seen) >= 3 {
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

// tryBodyIsBestEffortCleanup returns true ONLY when the sibling `try` body consists of a single
// simple expression call statement (never `if`/`for`/comma/chained business calls) whose direct callee
// is an explicit best-effort cleanup primitive (unlink, deleteMessage, clearTimeout, abort, dispose, etc.).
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
	var stmt *gts.Node
	stmtCount := 0
	for i := range body.NamedChildCount() {
		ch := body.NamedChild(i)
		ck := ch.Type(lang)
		if ck == "comment" || ck == "line_comment" || ck == "block_comment" {
			continue
		}
		stmtCount++
		if stmtCount > 1 {
			return false
		}
		stmt = ch
	}
	if stmt == nil {
		return false
	}
	call := unwrapSingleCallNode(stmt, lang)
	if call == nil {
		return false
	}
	return isBestEffortCleanupCallee(call, lang, src)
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
	if low == "os.remove" || low == "os.unlink" || low == "fs.unlinksync" || low == "fs.rmsync" {
		return true
	}
	leaf := low
	if dot := strings.LastIndexByte(leaf, '.'); dot >= 0 && dot+1 < len(leaf) {
		leaf = leaf[dot+1:]
	}
	switch leaf {
	case "unlink", "unlinksync", "rmsync", "deletemessage", "delete_message",
		"answercallbackquery", "answer_callback_query",
		"cleartimeout", "clearinterval", "abort", "disconnect", "dispose":
		return true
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
