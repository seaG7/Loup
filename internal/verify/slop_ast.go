package verify

import (
	"fmt"
	"path/filepath"
	"strings"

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
		ln := int(node.StartPoint().Row) + 1
		endLn := int(node.EndPoint().Row) + 1

		switch k {
		case "catch_clause", "rescue":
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
				} else {
					fallback := cstBlockIsSilentFallbackOnly(body, tsLang, src, enclosingFuncReturnsBool(node, tsLang, src))
					writeSink := tryBodyHasCriticalWriteSink(node, tsLang, src)
					gutted := fallback && isTrulyGutted(node, ln, endLn)
					if gutted {
						emit(ln, endLn, true, fmt.Sprintf("`%s` block downgraded error propagation to silent fallback", k))
					} else if writeSink && fallback && !hasSubstantiveCatchRationale(body, tsLang, src) {
						emit(ln, endLn, false, fmt.Sprintf("`%s` block silently swallows critical state/persistence write error with fallback value", k))
					}
				}
			}

		case "except_clause":
			body := findPyExceptBody(node, tsLang)
			if body != nil && !pyExceptIsNarrowTyped(node, tsLang, src) {
				if pyBlockIsPassOnly(body, tsLang, src) {
					gutted := isTrulyGutted(node, ln, endLn)
					writeSink := tryBodyHasCriticalWriteSink(node, tsLang, src)
					if gutted || writeSink || (!isInsideFinallyBlock(node, tsLang) && !tryBodyIsBestEffortCleanup(node, tsLang, src) && !hasSubstantiveCatchRationaleWithHeader(node, body, tsLang, src)) {
						emit(ln, endLn, gutted || writeSink, "Python `except` block only executes `pass`/`...`, silently swallowing errors")
					}
				} else {
					fallback := pyBlockIsSilentFallbackOnly(body, tsLang, src, enclosingFuncReturnsBool(node, tsLang, src))
					writeSink := tryBodyHasCriticalWriteSink(node, tsLang, src)
					gutted := fallback && isTrulyGutted(node, ln, endLn)
					if gutted {
						emit(ln, endLn, true, "Python `except` block downgraded error propagation to silent fallback")
					} else if writeSink && fallback && !hasSubstantiveCatchRationaleWithHeader(node, body, tsLang, src) {
						emit(ln, endLn, false, "Python `except` block silently swallows critical state/persistence write error with fallback value")
					}
				}
			}

		case "call_expression":
			// JS/TS: `.catch(() => {})` or `.catch(() => null/false/[])` on critical write sinks
			if ext == ".ts" || ext == ".tsx" || ext == ".js" || ext == ".jsx" || ext == ".mjs" || ext == ".cjs" || ext == ".vue" || ext == ".svelte" {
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
			if body != nil && !cstBlockIsEmpty(body, lang) && (cstBlockPropagatesError(body, lang, src) || !cstBlockIsSilentFallbackOnly(body, lang, src, enclosingFuncReturnsBool(node, lang, src))) {
				out[enclosingCSTFuncKey(node, lang, src)]++
			}
		case "except_clause":
			if body := findPyExceptBody(node, lang); body != nil && !pyBlockIsPassOnly(body, lang, src) && (cstBlockPropagatesError(body, lang, src) || !pyBlockIsSilentFallbackOnly(body, lang, src, enclosingFuncReturnsBool(node, lang, src))) {
				out[enclosingCSTFuncKey(node, lang, src)]++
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
	}
	return nil
}
