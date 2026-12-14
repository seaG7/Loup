package rules

import (
	"cmp"
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	gts "github.com/odvcencio/gotreesitter"
	"github.com/odvcencio/gotreesitter/grammars"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/model"
)

var (
	metaVarRe = regexp.MustCompile(`\$\$\$[A-Z0-9_]+|\$[A-Z0-9_]+`)
)

// CompiledPattern holds a pre-parsed, error-free gotreesitter CST pattern with meta-variable bindings.
type CompiledPattern struct {
	Raw          string
	Lang         astcore.Language
	TSLang       *gts.Language
	PatternSrc   []byte
	Tree         *gts.Tree
	Root         *gts.Node
	MetaBySent   map[string]metaVarSpec // sentinel ident -> meta-var spec
}

type metaVarSpec struct {
	Name     string // e.g. "$VAR" or "$$$ARGS"
	Variadic bool
}

// Close releases the underlying gotreesitter tree.
func (cp *CompiledPattern) Close() {
	if cp != nil && cp.Tree != nil {
		cp.Tree.Release()
		cp.Tree = nil
	}
}

// ResolveStructLang maps a rule `lang` string (or file path extension) to (astcore.Language, *gts.Language).
func ResolveStructLang(langName string) (astcore.Language, *gts.Language) {
	switch strings.ToLower(strings.TrimSpace(langName)) {
	case "go", "golang":
		return astcore.LangGo, grammars.GoLanguage()
	case "ts", "typescript":
		return astcore.LangTypeScript, grammars.TypescriptLanguage()
	case "tsx":
		return astcore.LangTypeScript, grammars.TsxLanguage()
	case "js", "javascript", "jsx":
		return astcore.LangJavaScript, grammars.JavascriptLanguage()
	case "py", "python":
		return astcore.LangPython, grammars.PythonLanguage()
	case "rs", "rust":
		return astcore.LangRust, grammars.RustLanguage()
	case "java":
		return astcore.Language("java"), grammars.JavaLanguage()
	case "cs", "csharp", "c_sharp":
		return astcore.Language("csharp"), grammars.CSharpLanguage()
	case "kt", "kotlin":
		return astcore.Language("kotlin"), grammars.KotlinLanguage()
	case "php":
		return astcore.Language("php"), grammars.PhpLanguage()
	case "rb", "ruby":
		return astcore.Language("ruby"), grammars.RubyLanguage()
	case "swift":
		return astcore.Language("swift"), grammars.SwiftLanguage()
	default:
		return "", nil
	}
}

func resolveStructLangForFile(relPath, ruleLang string) (astcore.Language, *gts.Language) {
	ext := strings.ToLower(filepath.Ext(relPath))
	if ruleLang != "" {
		l, ts := ResolveStructLang(ruleLang)
		if ts == nil {
			return "", nil
		}
		if !fileMatchesRuleLang(relPath, ruleLang) {
			return "", nil
		}
		if ext == ".tsx" && l == astcore.LangTypeScript {
			return astcore.LangTypeScript, grammars.TsxLanguage()
		}
		return l, ts
	}
	switch ext {
	case ".go":
		return astcore.LangGo, grammars.GoLanguage()
	case ".ts", ".mts", ".cts":
		return astcore.LangTypeScript, grammars.TypescriptLanguage()
	case ".tsx":
		return astcore.LangTypeScript, grammars.TsxLanguage()
	case ".js", ".mjs", ".cjs", ".jsx":
		return astcore.LangJavaScript, grammars.JavascriptLanguage()
	case ".py":
		return astcore.LangPython, grammars.PythonLanguage()
	case ".rs":
		return astcore.LangRust, grammars.RustLanguage()
	case ".java":
		return astcore.Language("java"), grammars.JavaLanguage()
	case ".cs":
		return astcore.Language("csharp"), grammars.CSharpLanguage()
	case ".kt", ".kts":
		return astcore.Language("kotlin"), grammars.KotlinLanguage()
	case ".php":
		return astcore.Language("php"), grammars.PhpLanguage()
	case ".rb":
		return astcore.Language("ruby"), grammars.RubyLanguage()
	case ".swift":
		return astcore.Language("swift"), grammars.SwiftLanguage()
	}
	return "", nil
}

func fileMatchesRuleLang(relPath, ruleLang string) bool {
	ext := strings.ToLower(filepath.Ext(relPath))
	switch strings.ToLower(strings.TrimSpace(ruleLang)) {
	case "go", "golang":
		return ext == ".go"
	case "ts", "typescript", "tsx":
		return ext == ".ts" || ext == ".tsx" || ext == ".mts" || ext == ".cts"
	case "js", "javascript", "jsx":
		return ext == ".js" || ext == ".jsx" || ext == ".mjs" || ext == ".cjs"
	case "py", "python":
		return ext == ".py"
	case "rs", "rust":
		return ext == ".rs"
	case "java":
		return ext == ".java"
	case "cs", "csharp", "c_sharp":
		return ext == ".cs"
	case "kt", "kotlin":
		return ext == ".kt" || ext == ".kts"
	case "php":
		return ext == ".php"
	case "rb", "ruby":
		return ext == ".rb"
	case "swift":
		return ext == ".swift"
	}
	return false
}

// CompileStructuralPattern compiles a pattern with `$VAR`/`$$$ARGS` meta-variables using
// language-specific parse wrappers, failing closed if ANY node is IsError()/IsMissing().
func CompileStructuralPattern(langName, pattern string) (*CompiledPattern, error) {
	pat := strings.TrimSpace(pattern)
	if pat == "" {
		return nil, fmt.Errorf("empty structural pattern")
	}
	astLang, tsLang := ResolveStructLang(langName)
	if tsLang == nil {
		return nil, fmt.Errorf("unsupported structural rule language %q", langName)
	}

	metaBySent := make(map[string]metaVarSpec)
	metaToSent := make(map[string]string)
	idx := 0
	rewritten := metaVarRe.ReplaceAllStringFunc(pat, func(tok string) string {
		if sent, ok := metaToSent[tok]; ok {
			return sent
		}
		sent := fmt.Sprintf("__LOUP_MV_%d__", idx)
		idx++
		metaToSent[tok] = sent
		metaBySent[sent] = metaVarSpec{
			Name:     tok,
			Variadic: strings.HasPrefix(tok, "$$$"),
		}
		return sent
	})

	wrappers := patternWrappers(strings.ToLower(strings.TrimSpace(langName)), rewritten)
	parser := gts.NewParser(tsLang)
	for _, w := range wrappers {
		src := []byte(w.code)
		tree, err := parser.Parse(src)
		if err != nil || tree == nil || tree.RootNode() == nil {
			if tree != nil {
				tree.Release()
			}
			continue
		}
		if treeHasParseError(tree.RootNode()) {
			tree.Release()
			continue
		}
		target := extractWrappedPatternNode(tree.RootNode(), tsLang, w.startByte, w.endByte)
		if target == nil {
			tree.Release()
			continue
		}
		return &CompiledPattern{
			Raw:        pat,
			Lang:       astLang,
			TSLang:     tsLang,
			PatternSrc: src,
			Tree:       tree,
			Root:       target,
			MetaBySent: metaBySent,
		}, nil
	}
	return nil, fmt.Errorf("failed to parse structural pattern %q for %s without CST errors", pat, langName)
}

type patternWrapper struct {
	code      string
	startByte uint32
	endByte   uint32
}

func patternWrappers(langKey, body string) []patternWrapper {
	mk := func(prefix, suffix string) patternWrapper {
		return patternWrapper{
			code:      prefix + body + suffix,
			startByte: uint32(len(prefix)),
			endByte:   uint32(len(prefix) + len(body)),
		}
	}
	switch langKey {
	case "go", "golang":
		return []patternWrapper{
			mk("package _\nfunc _() {\n", "\n}\n"),
			mk("package _\nfunc _() { _ = ", " }\n"),
			mk("package _\n", "\n"),
		}
	case "rs", "rust":
		return []patternWrapper{
			mk("fn _() {\n", ";\n}\n"),
			mk("fn _() {\n", "\n}\n"),
			mk("", "\n"),
		}
	case "java", "cs", "csharp", "c_sharp":
		return []patternWrapper{
			mk("class _ { void _() { ", "; } }\n"),
			mk("class _ { void _() { ", " } }\n"),
			mk("", "\n"),
		}
	case "php":
		return []patternWrapper{
			mk("<?php\n", ";\n"),
			mk("<?php\n", "\n"),
		}
	default:
		// TS, JS, Python, Kotlin, Ruby, Swift support expression & statement top-level parsing
		return []patternWrapper{
			mk("", "\n"),
			mk("(", ")\n"),
		}
	}
}

func treeHasParseError(root *gts.Node) bool {
	bad := false
	gts.Walk(root, func(n *gts.Node, _ int) gts.WalkAction {
		if n.IsError() || n.IsMissing() {
			bad = true
			return gts.WalkStop
		}
		return gts.WalkContinue
	})
	return bad
}

func extractWrappedPatternNode(root *gts.Node, lang *gts.Language, startByte, endByte uint32) *gts.Node {
	var best *gts.Node
	gts.Walk(root, func(n *gts.Node, _ int) gts.WalkAction {
		if !n.IsNamed() {
			return gts.WalkContinue
		}
		// Find the deepest/tightest named node spanning [startByte, endByte] (unwrapping expression_statement wrappers)
		if n.StartByte() <= startByte && n.EndByte() >= endByte {
			k := n.Type(lang)
			if k != "source_file" && k != "program" && k != "module" && k != "block" && k != "statement_block" && k != "function_declaration" && k != "function_item" && k != "class_declaration" && k != "method_declaration" && k != "expression_statement" {
				best = n
			} else if best == nil && k == "expression_statement" && n.NamedChildCount() == 1 {
				best = n.NamedChild(0)
			}
			return gts.WalkContinue
		}
		return gts.WalkSkipChildren
	})
	return best
}

// StructMatch captures one CST match plus meta-variable bindings and exact byte offsets.
type StructMatch struct {
	StartByte int
	EndByte   int
	StartLine int
	EndLine   int
	Bindings  map[string]string
}

// MatchStructuralSource runs a compiled pattern (plus optional relational predicates) on source bytes.
func MatchStructuralSource(r model.RuleSpec, relPath string, src []byte) ([]StructMatch, error) {
	if len(src) == 0 {
		return nil, nil
	}
	langName := cmp.Or(r.Lang, inferLangNameFromExt(relPath))
	if langName == "" {
		return nil, nil
	}
	_, tsLang := resolveStructLangForFile(relPath, r.Lang)
	if tsLang == nil {
		return nil, nil
	}

	// Primary pattern(s): either r.Pattern, or r.All[0], or any of r.Any
	var primaries []*CompiledPattern
	defer func() {
		for _, cp := range primaries {
			cp.Close()
		}
	}()

	compileOne := func(p string) (*CompiledPattern, error) {
		if strings.TrimSpace(p) == "" {
			return nil, nil
		}
		return CompileStructuralPattern(langName, p)
	}

	if r.Pattern != "" {
		cp, err := compileOne(r.Pattern)
		if err != nil {
			return nil, err
		}
		primaries = append(primaries, cp)
	} else if len(r.All) > 0 {
		cp, err := compileOne(r.All[0])
		if err != nil {
			return nil, err
		}
		primaries = append(primaries, cp)
	} else if len(r.Any) > 0 {
		for _, ap := range r.Any {
			cp, err := compileOne(ap)
			if err != nil {
				return nil, err
			}
			primaries = append(primaries, cp)
		}
	} else {
		return nil, fmt.Errorf("ast_pattern rule %q requires pattern, all, or any", r.ID)
	}

	var allExtra []*CompiledPattern
	var notPat, insidePat, hasPat, followsPat, precedesPat *CompiledPattern
	defer func() {
		for _, cp := range allExtra {
			cp.Close()
		}
		notPat.Close()
		insidePat.Close()
		hasPat.Close()
		followsPat.Close()
		precedesPat.Close()
	}()

	if len(r.All) > 0 && (r.Pattern != "" || len(r.All) > 1) {
		startIdx := 1
		if r.Pattern != "" {
			startIdx = 0
		}
		for _, p := range r.All[startIdx:] {
			cp, err := compileOne(p)
			if err != nil {
				return nil, err
			}
			allExtra = append(allExtra, cp)
		}
	}
	var err error
	if notPat, err = compileOne(r.Not); err != nil {
		return nil, err
	}
	if insidePat, err = compileOne(r.Inside); err != nil {
		return nil, err
	}
	if hasPat, err = compileOne(r.Has); err != nil {
		return nil, err
	}
	if followsPat, err = compileOne(r.Follows); err != nil {
		return nil, err
	}
	if precedesPat, err = compileOne(r.Precedes); err != nil {
		return nil, err
	}

	parser := gts.NewParser(tsLang)
	tree, err := parser.Parse(src)
	if err != nil || tree == nil || tree.RootNode() == nil {
		if tree != nil {
			tree.Release()
		}
		return nil, nil
	}
	defer tree.Release()

	var matches []StructMatch
	seenSpan := make(map[[2]uint32]bool)

	gts.Walk(tree.RootNode(), func(node *gts.Node, _ int) gts.WalkAction {
		if node.IsError() || node.IsMissing() {
			return gts.WalkSkipChildren
		}
		for _, cp := range primaries {
			binds := make(map[string]string)
			budget := 4096
			if !matchCSTNode(cp, cp.Root, node, tsLang, src, binds, &budget) {
				continue
			}
			// Check `all` extra patterns against same node
			okAll := true
			for _, extra := range allExtra {
				b2 := 4096
				if !matchCSTNode(extra, extra.Root, node, tsLang, src, binds, &b2) {
					okAll = false
					break
				}
			}
			if !okAll {
				continue
			}
			// Check `not` (must NOT match this node or any descendant)
			if notPat != nil && subtreeMatchesPattern(notPat, node, tsLang, src) {
				continue
			}
			// Check `inside` (at least one ancestor matches insidePat)
			if insidePat != nil && !ancestorMatchesPattern(insidePat, node, tsLang, src) {
				continue
			}
			// Check `has` (at least one descendant matches hasPat)
			if hasPat != nil && !subtreeMatchesPattern(hasPat, node, tsLang, src) {
				continue
			}
			// Check `follows` (some preceding sibling of node or its statement wrapper matches followsPat)
			if followsPat != nil && !siblingMatchesPattern(followsPat, node, tsLang, src, true) {
				continue
			}
			// Check `precedes` (some following sibling matches precedesPat)
			if precedesPat != nil && !siblingMatchesPattern(precedesPat, node, tsLang, src, false) {
				continue
			}

			span := [2]uint32{node.StartByte(), node.EndByte()}
			if seenSpan[span] {
				continue
			}
			seenSpan[span] = true
			matches = append(matches, StructMatch{
				StartByte: int(node.StartByte()),
				EndByte:   int(node.EndByte()),
				StartLine: int(node.StartPoint().Row) + 1,
				EndLine:   int(node.EndPoint().Row) + 1,
				Bindings:  binds,
			})
			break
		}
		return gts.WalkContinue
	})

	slices.SortFunc(matches, func(a, b StructMatch) int {
		return cmp.Compare(a.StartByte, b.StartByte)
	})
	return matches, nil
}

func matchCSTNode(cp *CompiledPattern, patNode, cand *gts.Node, lang *gts.Language, src []byte, binds map[string]string, budget *int) bool {
	if *budget <= 0 {
		return false
	}
	*budget--
	if patNode == nil || cand == nil {
		return patNode == cand
	}
	patText := strings.TrimSpace(patNode.Text(cp.PatternSrc))
	// Single-node meta-variable capture (`$VAR` or `$$$ARGS`)
	if mv, isMeta := cp.MetaBySent[patText]; isMeta {
		candText := cand.Text(src)
		if prev, bound := binds[mv.Name]; bound {
			return prev == candText
		}
		binds[mv.Name] = candText
		return true
	}

	if patNode.Type(cp.TSLang) != cand.Type(lang) {
		return false
	}

	pCount := patNode.NamedChildCount()
	cCount := cand.NamedChildCount()
	if pCount == 0 {
		if cCount != 0 {
			return false
		}
		return patText == strings.TrimSpace(cand.Text(src))
	}

	// Compare anonymous/unnamed operator & keyword tokens (e.g. `==` vs `!=`, `const` vs `let`, `!` vs `-`)
	// when no variadic `$$$` child alters child punctuation counts!
	pKids := make([]*gts.Node, pCount)
	hasVariadic := false
	for i := range pCount {
		pKids[i] = patNode.NamedChild(i)
		if mv, ok := cp.MetaBySent[strings.TrimSpace(pKids[i].Text(cp.PatternSrc))]; ok && mv.Variadic {
			hasVariadic = true
		}
	}
	if !hasVariadic {
		pAnon := significantAnonTokens(patNode, cp.TSLang, cp.PatternSrc)
		cAnon := significantAnonTokens(cand, lang, src)
		if !slices.Equal(pAnon, cAnon) {
			return false
		}
	}

	cKids := make([]*gts.Node, cCount)
	for i := range cCount {
		cKids[i] = cand.NamedChild(i)
	}
	return matchNamedChildren(cp, pKids, cKids, lang, src, binds, budget)
}

func significantAnonTokens(node *gts.Node, lang *gts.Language, src []byte) []string {
	var toks []string
	for i := range node.ChildCount() {
		ch := node.Child(i)
		if ch.IsNamed() {
			continue
		}
		k := ch.Type(lang)
		if k == "comment" || k == "line_comment" || k == "block_comment" || k == ";" {
			continue
		}
		t := strings.TrimSpace(ch.Text(src))
		if t != "" {
			toks = append(toks, t)
		}
	}
	return toks
}

func matchNamedChildren(cp *CompiledPattern, pKids, cKids []*gts.Node, lang *gts.Language, src []byte, binds map[string]string, budget *int) bool {
	if *budget <= 0 {
		return false
	}
	*budget--
	if len(pKids) == 0 {
		return len(cKids) == 0
	}
	firstText := strings.TrimSpace(pKids[0].Text(cp.PatternSrc))
	if mv, ok := cp.MetaBySent[firstText]; ok && mv.Variadic {
		// Try consuming 0..len(cKids) candidate nodes for `$$$ARGS` (strictly bounded by *budget!)
		for take := 0; take <= len(cKids) && *budget > 0; take++ {
			snap := cloneStringMap(binds)
			var captured string
			if take > 0 {
				sb := cKids[0].StartByte()
				eb := cKids[take-1].EndByte()
				if int(eb) <= len(src) && sb <= eb {
					captured = string(src[sb:eb])
				}
			}
			if prev, exists := snap[mv.Name]; exists && prev != captured {
				continue
			}
			snap[mv.Name] = captured
			if matchNamedChildren(cp, pKids[1:], cKids[take:], lang, src, snap, budget) {
				for k, v := range snap {
					binds[k] = v
				}
				return true
			}
		}
		return false
	}
	if len(cKids) == 0 {
		return false
	}
	if !matchCSTNode(cp, pKids[0], cKids[0], lang, src, binds, budget) {
		return false
	}
	return matchNamedChildren(cp, pKids[1:], cKids[1:], lang, src, binds, budget)
}

func subtreeMatchesPattern(cp *CompiledPattern, root *gts.Node, lang *gts.Language, src []byte) bool {
	found := false
	gts.Walk(root, func(n *gts.Node, _ int) gts.WalkAction {
		if found {
			return gts.WalkStop
		}
		b := 2048
		if matchCSTNode(cp, cp.Root, n, lang, src, make(map[string]string), &b) {
			found = true
			return gts.WalkStop
		}
		return gts.WalkContinue
	})
	return found
}

func ancestorMatchesPattern(cp *CompiledPattern, node *gts.Node, lang *gts.Language, src []byte) bool {
	for cur := node.Parent(); cur != nil; cur = cur.Parent() {
		b := 2048
		if matchCSTNode(cp, cp.Root, cur, lang, src, make(map[string]string), &b) {
			return true
		}
	}
	return false
}

func siblingMatchesPattern(cp *CompiledPattern, node *gts.Node, lang *gts.Language, src []byte, preceding bool) bool {
	// Lift expression up to enclosing statement if parent is an expression_statement
	cur := node
	if p := cur.Parent(); p != nil && p.Type(lang) == "expression_statement" {
		cur = p
	}
	parent := cur.Parent()
	if parent == nil {
		return false
	}
	myIdx := -1
	for i := range parent.NamedChildCount() {
		if parent.NamedChild(i) == cur {
			myIdx = i
			break
		}
	}
	if myIdx < 0 {
		return false
	}
	if preceding {
		for i := myIdx - 1; i >= 0; i-- {
			if subtreeMatchesPattern(cp, parent.NamedChild(i), lang, src) {
				return true
			}
		}
	} else {
		for i := myIdx + 1; i < parent.NamedChildCount(); i++ {
			if subtreeMatchesPattern(cp, parent.NamedChild(i), lang, src) {
				return true
			}
		}
	}
	return false
}

// ExpandFixTemplate substitutes captured `$VAR` / `$$$ARGS` meta-variables into a rule's `fix` template.
func ExpandFixTemplate(tmpl string, binds map[string]string) string {
	if tmpl == "" {
		return ""
	}
	return metaVarRe.ReplaceAllStringFunc(tmpl, func(tok string) string {
		if val, ok := binds[tok]; ok {
			return val
		}
		return tok
	})
}

// EvaluateStructuralRules executes `kind = "ast_pattern"` rules against changed source files,
// populating `Finding.Fix` (`*model.TextEdit`) whenever the rule specifies a `fix` template.
func EvaluateStructuralRules(specs []model.RuleSpec, ctx EvalContext) []model.Finding {
	if len(ctx.RawByPath) == 0 {
		return nil
	}
	var findings []model.Finding
	for _, r := range specs {
		if r.Kind != model.RuleASTPattern {
			continue
		}
		for _, rawF := range ctx.ChangedFiles {
			f := filepath.ToSlash(rawF)
			if len(r.Scope) > 0 && !MatchAnyGlob(r.Scope, f) {
				continue
			}
			src := ctx.RawByPath[f]
			if len(src) == 0 {
				continue
			}
			matches, err := MatchStructuralSource(r, f, src)
			if err != nil || len(matches) == 0 {
				continue
			}
			for _, m := range matches {
				finding := model.Finding{
					RuleID:         "CUSTOM:" + r.ID,
					Category:       "custom-rule",
					Severity:       r.Severity,
					NoInlineWaiver: r.Severity == model.SevBlocker,
					File:           f,
					Line:           m.StartLine,
					EndLine:        m.EndLine,
					Message:        cmp.Or(r.Message, r.Description, fmt.Sprintf("Matched structural rule %s", r.ID)),
				}
				if r.Fix != "" && m.StartByte >= 0 && m.EndByte <= len(src) && m.StartByte < m.EndByte {
					finding.Fix = &model.TextEdit{
						File:        f,
						StartByte:   m.StartByte,
						EndByte:     m.EndByte,
						Replacement: ExpandFixTemplate(r.Fix, m.Bindings),
						RuleID:      "CUSTOM:" + r.ID,
					}
				}
				findings = append(findings, finding)
			}
		}
	}
	return findings
}

func inferLangNameFromExt(relPath string) string {
	switch strings.ToLower(filepath.Ext(relPath)) {
	case ".go":
		return "go"
	case ".ts", ".mts", ".cts":
		return "ts"
	case ".tsx":
		return "tsx"
	case ".js", ".mjs", ".cjs", ".jsx":
		return "js"
	case ".py":
		return "py"
	case ".rs":
		return "rs"
	case ".java":
		return "java"
	case ".cs":
		return "cs"
	case ".kt", ".kts":
		return "kt"
	case ".php":
		return "php"
	case ".rb":
		return "rb"
	case ".swift":
		return "swift"
	}
	return ""
}

func cloneStringMap(m map[string]string) map[string]string {
	cp := make(map[string]string, len(m))
	for k, v := range m {
		cp[k] = v
	}
	return cp
}
