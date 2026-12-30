package docindex

import (
	"crypto/sha256"
	"encoding/hex"

	"go/ast"
	"go/parser"
	"go/scanner"
	"go/token"
	"path/filepath"

	"strings"

	gts "github.com/odvcencio/gotreesitter"

	"github.com/seaG7/Loup/internal/astcore"
)

// ComputeAnchorBodyHashes computes comment- and formatting-immune semantic body hashes for leaf symbols
// (`func`, `method`, `const`, `var`, <= 400 LOC) so semantic drift inside anchored functions is caught
// without false-staling on container classes or comment/whitespace edits.
func ComputeAnchorBodyHashes(anchors []string, files []*astcore.FileFacts, rawLookup func(path string) []byte) map[string]string {
	if len(anchors) == 0 || rawLookup == nil {
		return nil
	}
	byFile := make(map[string]*astcore.FileFacts, len(files))
	for _, f := range files {
		if f != nil {
			byFile[filepath.ToSlash(f.Path)] = f
		}
	}
	out := make(map[string]string, len(anchors))
	for _, anchor := range anchors {
		fp, sym, ok := strings.Cut(anchor, "#")
		if !ok {
			continue
		}
		normFP := filepath.ToSlash(fp)
		ff := byFile[normFP]
		if ff == nil {
			continue
		}
		decl, found := findSymbolDeclInFacts(ff, sym)
		if !found || !isBodyHashableSymbol(decl) {
			continue
		}
		raw := rawLookup(normFP)
		if len(raw) == 0 {
			continue
		}
		bodySlice := extractSymbolSourceSlice(raw, decl)
		if bodySlice == "" {
			continue
		}
		if h := HashAnchorBody(ff.Lang, normFP, bodySlice); h != "" {
			out[anchor] = h
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func isBodyHashableSymbol(decl astcore.SymbolDecl) bool {
	if decl.LineCount > 400 || decl.StartLine <= 0 {
		return false
	}
	if astcore.IsFuncOrMethodKind(decl.Kind) {
		return true
	}
	switch strings.ToLower(decl.Kind) {
	case "const", "var", "constant", "variable", "symbol":
		return true
	}
	return false
}

func extractSymbolSourceSlice(raw []byte, decl astcore.SymbolDecl) string {
	norm := strings.ReplaceAll(string(raw), "\r\n", "\n")
	lines := strings.Split(norm, "\n")
	if decl.StartLine < 1 || decl.StartLine > len(lines) {
		return ""
	}
	end := decl.EndLine
	if end < decl.StartLine {
		end = decl.StartLine
	}
	if end > len(lines) {
		end = len(lines)
	}
	return strings.Join(lines[decl.StartLine-1:end], "\n")
}

// HashAnchorBody computes a 12-hex SHA-256 semantic token digest of a symbol's body, stripping
// comments, docstrings, whitespace, and formatting-only punctuation while preserving exact
// identifiers, operators, numeric literals, booleans, and string literals.
func HashAnchorBody(lang astcore.Language, relPath, symSrc string) string {
	trimmed := strings.TrimSpace(symSrc)
	if trimmed == "" {
		return ""
	}
	var canonical string
	switch lang {
	case astcore.LangGo:
		canonical = canonicalizeGoAnchorBody(trimmed)
	case astcore.LangPython:
		canonical = canonicalizePythonAnchorBody(relPath, trimmed)
	default:
		canonical = canonicalizeCSTAnchorBody(relPath, trimmed)
	}
	if canonical == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(canonical))
	return hex.EncodeToString(sum[:6])
}

func canonicalizeGoAnchorBody(symSrc string) string {
	// Use go/parser to isolate FuncDecl.Body cleanly (handles `func Foo(x interface{}) struct{ A int } { ... }`)
	// while keeping `const`/`var` declarations intact (`var Default = Config{...}`, `const sep = "a{b"`).
	body := symSrc
	parseSrc := symSrc
	if !strings.HasPrefix(strings.TrimSpace(symSrc), "package ") {
		parseSrc = "package p\n" + symSrc
	}
	pfset := token.NewFileSet()
	if f, err := parser.ParseFile(pfset, "", parseSrc, 0); err == nil && len(f.Decls) > 0 {
		if fn, ok := f.Decls[0].(*ast.FuncDecl); ok && fn.Body != nil {
			start := pfset.Position(fn.Body.Lbrace).Offset
			end := pfset.Position(fn.Body.Rbrace).Offset + 1
			if start >= 0 && end > start && end <= len(parseSrc) {
				body = parseSrc[start:end]
			}
		}
	}
	var s scanner.Scanner
	fset := token.NewFileSet()
	file := fset.AddFile("", fset.Base(), len(body))
	s.Init(file, []byte(body), nil, 0)
	var toks []string
	for {
		_, tok, lit := s.Scan()
		if tok == token.EOF {
			break
		}
		if tok == token.COMMENT || tok == token.SEMICOLON {
			continue
		}
		if lit != "" {
			toks = append(toks, lit)
		} else {
			toks = append(toks, tok.String())
		}
	}
	return stripTrailingCommas(toks)
}

func dedentLines(src string) string {
	lines := strings.Split(src, "\n")
	minIndent := -1
	for _, ln := range lines {
		if strings.TrimSpace(ln) == "" {
			continue
		}
		ind := 0
		for ind < len(ln) && (ln[ind] == ' ' || ln[ind] == '\t') {
			ind++
		}
		if minIndent < 0 || ind < minIndent {
			minIndent = ind
		}
	}
	if minIndent <= 0 {
		return src
	}
	for i, ln := range lines {
		if len(ln) >= minIndent {
			lines[i] = ln[minIndent:]
		} else {
			lines[i] = strings.TrimLeft(ln, " \t")
		}
	}
	return strings.Join(lines, "\n")
}

func canonicalizePythonAnchorBody(relPath, symSrc string) string {
	// Dedent indented class methods so Python CST parses cleanly without syntax errors.
	dedented := dedentLines(symSrc)
	p := astcore.ParseCST(relPath, []byte(dedented))
	if p == nil || p.Tree == nil || p.Tree.RootNode() == nil || p.Tree.RootNode().HasError() {
		if p != nil {
			p.Release()
		}
		// Fallback: locate top-level `:` after matching `)` (skipping parameter type annotations)
		body := slicePythonBodyFallback(dedented)
		body = anchorLineCommentRe.ReplaceAllString(body, "")
		return strings.TrimSpace(anchorSpaceRe.ReplaceAllString(body, " "))
	}
	defer p.Release()
	src := []byte(dedented)
	tsLang := p.Lang
	root := p.Tree.RootNode()
	// Locate function_definition body `block` when present; otherwise walk root (e.g. module const).
	target := root
	gts.Walk(root, func(n *gts.Node, _ int) gts.WalkAction {
		if n.Type(tsLang) == "function_definition" {
			if blk := n.ChildByFieldName("body", tsLang); blk != nil {
				target = blk
				return gts.WalkStop
			}
		}
		return gts.WalkContinue
	})
	var toks []string
	var walkPy func(n *gts.Node)
	walkPy = func(n *gts.Node) {
		if n == nil {
			return
		}
		k := n.Type(tsLang)
		if k == "comment" {
			return
		}
		if k == "block" {
			toks = append(toks, "{")
			firstStmt := true
			for i := 0; i < int(n.ChildCount()); i++ {
				ch := n.Child(i)
				if ch == nil {
					continue
				}
				ck := ch.Type(tsLang)
				if ck == "comment" {
					continue
				}
				// Skip ONLY leading docstring (`string`/`concatenated_string` or `expression_statement(string)`) inside a block!
				if firstStmt && (ck == "string" || ck == "concatenated_string" ||
					(ck == "expression_statement" && ch.NamedChildCount() > 0 &&
						(ch.NamedChild(0).Type(tsLang) == "string" || ch.NamedChild(0).Type(tsLang) == "concatenated_string"))) {
					firstStmt = false
					continue
				}
				if ch.IsNamed() {
					firstStmt = false
				}
				walkPy(ch)
			}
			toks = append(toks, "}")
			return
		}
		if n.ChildCount() == 0 {
			if k == "string_content" || k == "escape_sequence" {
				// Preserve exact string literal contents (including spaces like " " vs "")!
				toks = append(toks, n.Text(src))
				return
			}
			t := strings.TrimSpace(n.Text(src))
			if t != "" {
				toks = append(toks, t)
			}
			return
		}
		for i := 0; i < int(n.ChildCount()); i++ {
			walkPy(n.Child(i))
		}
	}
	walkPy(target)
	return stripTrailingCommas(toks)
}

func slicePythonBodyFallback(symSrc string) string {
	depth := 0
	seenParen := false
	inStr := byte(0)
	for i := 0; i < len(symSrc); i++ {
		c := symSrc[i]
		if inStr != 0 {
			if c == '\\' && i+1 < len(symSrc) {
				i++
				continue
			}
			if c == inStr {
				inStr = 0
			}
			continue
		}
		switch c {
		case '"', '\'':
			inStr = c
		case '(':
			depth++
			seenParen = true
		case ')':
			if depth > 0 {
				depth--
			}
		case ':':
			if depth == 0 && seenParen {
				return symSrc[i+1:]
			}
		}
	}
	return symSrc
}

func canonicalizeCSTAnchorBody(relPath, symSrc string) string {
	// Parse full dedented declaration via CST so TS/JS destructured params (`({ id }: { id: string }) { ... }`),
	// object return types, and const/var object literals (`const CFG = { a: 1 }`) never break on `{`!
	dedented := dedentLines(symSrc)
	src := []byte(dedented)
	p := astcore.ParseCST(relPath, src)
	if p != nil && p.Tree != nil && p.Tree.RootNode() != nil && p.Tree.RootNode().HasError() {
		// Retry wrapping class methods (`async save(x: T) { ... }` / `public void Save() { ... }`) in a dummy class.
		wrapped := []byte("class _LoupWrap {\n" + dedented + "\n}")
		if pw := astcore.ParseCST(relPath, wrapped); pw != nil && pw.Tree != nil && pw.Tree.RootNode() != nil && !pw.Tree.RootNode().HasError() {
			p.Release()
			p = pw
			src = wrapped
		} else if pw != nil {
			pw.Release()
		}
	}
	if p == nil || p.Tree == nil || p.Tree.RootNode() == nil {
		if p != nil {
			p.Release()
		}
		clean := anchorBlockCommentRe.ReplaceAllString(dedented, "")
		clean = anchorLineCommentRe.ReplaceAllString(clean, "")
		return strings.TrimSpace(anchorSpaceRe.ReplaceAllString(clean, " "))
	}
	defer p.Release()
	tsLang := p.Lang
	target := p.Tree.RootNode()
	gts.Walk(target, func(n *gts.Node, _ int) gts.WalkAction {
		switch n.Type(tsLang) {
		case "function_declaration", "function_definition", "method_definition", "method_declaration",
			"arrow_function", "function_item", "constructor_declaration", "local_function_statement":
			if body := n.ChildByFieldName("body", tsLang); body != nil {
				target = body
				return gts.WalkStop
			}
			for i := 0; i < int(n.NamedChildCount()); i++ {
				ch := n.NamedChild(i)
				if ch == nil {
					continue
				}
				ck := ch.Type(tsLang)
				if ck == "statement_block" || ck == "block" || ck == "compound_statement" {
					target = ch
					return gts.WalkStop
				}
			}
		}
		return gts.WalkContinue
	})
	var toks []string
	var walk func(n *gts.Node)
	walk = func(n *gts.Node) {
		if n == nil {
			return
		}
		k := n.Type(tsLang)
		if k == "comment" || k == "line_comment" || k == "block_comment" {
			return
		}
		if n.ChildCount() == 0 {
			if k == "string_fragment" || k == "string_content" || k == "template_chars" || k == "escape_sequence" {
				toks = append(toks, n.Text(src))
				return
			}
			t := strings.TrimSpace(n.Text(src))
			if t == "" || t == ";" {
				return
			}
			toks = append(toks, t)
			return
		}
		for i := 0; i < int(n.ChildCount()); i++ {
			walk(n.Child(i))
		}
	}
	walk(target)
	return stripTrailingCommas(toks)
}

func stripTrailingCommas(toks []string) string {
	if len(toks) == 0 {
		return ""
	}
	out := make([]string, 0, len(toks))
	for i, t := range toks {
		if t == "," && i+1 < len(toks) && (toks[i+1] == ")" || toks[i+1] == "]" || toks[i+1] == "}") {
			continue
		}
		out = append(out, t)
	}
	return strings.Join(out, " ")
}

// findPossibleRenamedSymbol inspects live symbols in the same file when an anchored symbol is missing
// and returns a unique likely replacement name (matching body hash first, then signature hash, then
// unambiguous case-insensitive prefix/suffix overlap) to help agents re-anchor cleanly.
func findPossibleRenamedSymbol(ff *astcore.FileFacts, missingSym, wantBodyHash, normFP string, rawLookup func(string) []byte) string {
	if ff == nil || len(ff.Symbols) == 0 {
		return ""
	}
	qualNameOf := func(s astcore.SymbolDecl) string {
		if s.ParentSym != "" && !strings.Contains(s.Name, ".") {
			return s.ParentSym + "." + s.Name
		}
		return s.Name
	}
	// 1. Exact semantic body hash match (strongest rename signal!)
	if wantBodyHash != "" && rawLookup != nil {
		if raw := rawLookup(normFP); len(raw) > 0 {
			var bodyHits []string
			for _, s := range ff.Symbols {
				if !isBodyHashableSymbol(s) {
					continue
				}
				if slice := extractSymbolSourceSlice(raw, s); slice != "" {
					if HashAnchorBody(ff.Lang, normFP, slice) == wantBodyHash {
						bodyHits = append(bodyHits, qualNameOf(s))
					}
				}
			}
			if len(bodyHits) == 1 {
				return bodyHits[0]
			}
		}
	}
	// 2. Unambiguous name prefix/suffix match on leaf symbol name (e.g. `ChargeCard` -> `ChargeCardV2`).
	missLeaf := missingSym
	if dot := strings.LastIndexByte(missLeaf, '.'); dot >= 0 && dot+1 < len(missLeaf) {
		missLeaf = missLeaf[dot+1:]
	}
	lowMiss := strings.ToLower(missLeaf)
	if len(lowMiss) >= 4 {
		var nameHits []string
		for _, s := range ff.Symbols {
			qn := qualNameOf(s)
			leaf := qn
			if dot := strings.LastIndexByte(leaf, '.'); dot >= 0 && dot+1 < len(leaf) {
				leaf = leaf[dot+1:]
			}
			lowLeaf := strings.ToLower(leaf)
			if len(lowLeaf) < 4 || lowLeaf == lowMiss {
				continue
			}
			if strings.HasPrefix(lowLeaf, lowMiss) || strings.HasPrefix(lowMiss, lowLeaf) ||
				strings.HasSuffix(lowLeaf, lowMiss) || strings.HasSuffix(lowMiss, lowLeaf) {
				nameHits = append(nameHits, qn)
			}
		}
		if len(nameHits) == 1 {
			return nameHits[0]
		}
	}
	return ""
}

func findSymbolDeclInFacts(ff *astcore.FileFacts, symName string) (astcore.SymbolDecl, bool) {
	for _, s := range ff.Symbols {
		if s.Name == symName || (s.ParentSym != "" && s.ParentSym+"."+s.Name == symName) {
			return s, true
		}
	}
	var suffixHits []astcore.SymbolDecl
	for _, s := range ff.Symbols {
		if strings.HasSuffix(s.Name, "."+symName) {
			suffixHits = append(suffixHits, s)
		}
	}
	if len(suffixHits) == 1 {
		return suffixHits[0], true
	}
	return astcore.SymbolDecl{}, false
}

func findSymbolSignatureInFacts(ff *astcore.FileFacts, symName string) (string, bool) {
	s, ok := findSymbolDeclInFacts(ff, symName)
	if !ok {
		return "", false
	}
	sig := strings.TrimSpace(s.Signature)
	if sig == "" {
		sig = s.Kind + " " + s.Name
	}
	return sig, true
}
