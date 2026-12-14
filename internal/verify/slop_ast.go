package verify

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"strings"

	gts "github.com/odvcencio/gotreesitter"
	"github.com/odvcencio/gotreesitter/grammars"

	"github.com/seaG7/Loup/internal/model"
)

// checkSilentErrorFallbackAST uses `go/ast` (for Go) and `gotreesitter` CST (for TS/JS, Python, Rust,
// Java, C#, Kotlin, PHP, Ruby, Swift) to detect empty catch/except/match-Err/if-err-nil blocks strictly
// on newly added lines — immune to string literals, comments, and multi-line formatting!
func checkSilentErrorFallbackAST(relPath, headNorm string, added map[int]string) ([]model.Finding, bool) {
	ext := strings.ToLower(filepath.Ext(relPath))
	src := []byte(headNorm)

	if ext == ".go" {
		return checkGoSilentErrAST(relPath, src, added)
	}

	tsLang := slopGrammarForExt(ext)
	if tsLang == nil {
		return nil, false
	}
	p := gts.NewParser(tsLang)
	tree, err := p.Parse(src)
	if err != nil || tree == nil || tree.RootNode() == nil {
		if tree != nil {
			tree.Release()
		}
		return nil, false
	}
	defer tree.Release()

	var findings []model.Finding
	seenLine := make(map[int]bool)
	emit := func(ln int, msg string) {
		if ln <= 0 || seenLine[ln] {
			return
		}
		if _, isAdded := added[ln]; !isAdded {
			return
		}
		seenLine[ln] = true
		findings = append(findings, model.Finding{
			RuleID:   "SILENT_ERROR_FALLBACK",
			Category: "prod-integrity",
			Severity: model.SevAdvisory,
			File:     relPath,
			Line:     ln,
			Message:  msg,
			FixHint:  "Handle, propagate, or explicitly log the error instead of silently swallowing it (or document with `// loup:allow SILENT_ERROR_FALLBACK <reason>`).",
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
			if body != nil && cstBlockIsEmptyOrTrivial(body, tsLang, src) {
				emit(ln, fmt.Sprintf("Empty `%s` block silently swallows errors", k))
			}

		case "except_clause":
			// Python: `except ...: pass` or `except ...: ...`
			body := findPyExceptBody(node, tsLang)
			if body != nil && pyBlockIsPassOnly(node, body, tsLang, src) {
				emit(ln, "Python `except` block only executes `pass`/`...`, silently swallowing errors")
			}

		case "match_arm":
			// Rust: `Err(_) => {}` or `Err(_) => ()`
			if ext == ".rs" {
				pat := node.ChildByFieldName("pattern", tsLang)
				val := node.ChildByFieldName("value", tsLang)
				if pat != nil && val != nil && strings.HasPrefix(strings.TrimSpace(pat.Text(src)), "Err(") {
					vk := val.Type(tsLang)
					if (vk == "block" && cstBlockIsEmptyOrTrivial(val, tsLang, src)) || (vk == "unit_expression" && strings.TrimSpace(val.Text(src)) == "()") {
						emit(ln, "Rust `Err(...) => {}` arm silently discards error")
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
							if body := cb.ChildByFieldName("body", tsLang); body != nil && body.Type(tsLang) == "statement_block" && cstBlockIsEmptyOrTrivial(body, tsLang, src) {
								emit(ln, "Empty `.catch(() => {})` callback silently swallows Promise rejection")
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

func checkGoSilentErrAST(relPath string, src []byte, added map[int]string) ([]model.Finding, bool) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, relPath, src, parser.ParseComments)
	if err != nil || file == nil {
		return nil, false
	}
	var findings []model.Finding
	seen := make(map[int]bool)
	ast.Inspect(file, func(n ast.Node) bool {
		ifs, ok := n.(*ast.IfStmt)
		if !ok || ifs.Body == nil || len(ifs.Body.List) != 0 {
			return true
		}
		if !goCondIsErrNotNil(ifs.Cond) {
			return true
		}
		// Respect substantive explanatory comments inside `if err != nil { // explanation }` (consistent with TS/Py/Rust!)
		lbrace, rbrace := ifs.Body.Lbrace, ifs.Body.Rbrace
		hasSubstantiveComment := false
		for _, cg := range file.Comments {
			if cg.Pos() > lbrace && cg.End() < rbrace {
				for _, c := range cg.List {
					if !isTrivialSwallowComment(c.Text) {
						hasSubstantiveComment = true
						break
					}
				}
			}
			if hasSubstantiveComment {
				break
			}
		}
		if hasSubstantiveComment {
			return true
		}
		ln := fset.Position(ifs.If).Line
		if _, isAdded := added[ln]; !isAdded || seen[ln] {
			return true
		}
		seen[ln] = true
		findings = append(findings, model.Finding{
			RuleID:   "SILENT_ERROR_FALLBACK",
			Category: "prod-integrity",
			Severity: model.SevAdvisory,
			File:     relPath,
			Line:     ln,
			Message:  "Empty `if err != nil {}` block silently swallows errors",
			FixHint:  "Return, wrap, or explicitly handle the error instead of ignoring it (or document with `// loup:allow SILENT_ERROR_FALLBACK <reason>`).",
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

// cstBlockIsEmptyOrTrivial returns true when a catch/block has zero executable statements
// and either zero comments or ONLY trivial `// ignore` / `// todo` comments!
func cstBlockIsEmptyOrTrivial(block *gts.Node, lang *gts.Language, src []byte) bool {
	for i := range block.NamedChildCount() {
		ch := block.NamedChild(i)
		ck := ch.Type(lang)
		if ck == "comment" || ck == "line_comment" || ck == "block_comment" {
			if !isTrivialSwallowComment(ch.Text(src)) {
				return false
			}
			continue
		}
		return false
	}
	return true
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

func pyBlockIsPassOnly(exceptNode, block *gts.Node, lang *gts.Language, src []byte) bool {
	// If the except clause contains a non-trivial `# explanation` comment between `except:` and `pass`, respect it!
	for line := range strings.SplitSeq(exceptNode.Text(src), "\n") {
		if _, after, ok := strings.Cut(line, "#"); ok {
			if !isTrivialSwallowComment("// " + strings.TrimSpace(after)) {
				return false
			}
		}
	}
	stmts := 0
	for i := range block.NamedChildCount() {
		ch := block.NamedChild(i)
		k := ch.Type(lang)
		if k == "comment" {
			if !isTrivialSwallowComment("// " + strings.TrimPrefix(strings.TrimSpace(ch.Text(src)), "#")) {
				return false
			}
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
	case ".php":
		return grammars.PhpLanguage()
	case ".rb":
		return grammars.RubyLanguage()
	case ".swift":
		return grammars.SwiftLanguage()
	}
	return nil
}
