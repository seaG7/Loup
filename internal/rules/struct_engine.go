package rules

import (
	"cmp"
	"fmt"
	"path/filepath"

	"slices"
	"strings"

	gts "github.com/odvcencio/gotreesitter"
	"github.com/odvcencio/gotreesitter/grammars"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/model"
)

var (
	metaVarRe = model.NewLazyRegexp(`\$\$\$[A-Z0-9_]*|\$[A-Z0-9_]+`)
)

// CompiledPattern holds a pre-parsed, error-free gotreesitter CST pattern with meta-variable bindings.
type CompiledPattern struct {
	Raw        string
	Lang       astcore.Language
	TSLang     *gts.Language
	PatternSrc []byte
	Tree       *gts.Tree
	Root       *gts.Node
	MetaBySent map[string]metaVarSpec // sentinel ident -> meta-var spec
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
		return astcore.LangRust, detectCompiledGrammar("file.rs")
	case "java":
		return astcore.Language("java"), detectCompiledGrammar("file.java")
	case "cs", "csharp", "c_sharp":
		return astcore.Language("csharp"), detectCompiledGrammar("file.cs")
	case "kt", "kotlin":
		return astcore.Language("kotlin"), detectCompiledGrammar("file.kt")
	case "php":
		return astcore.Language("php"), detectCompiledGrammar("file.php")
	case "rb", "ruby":
		return astcore.Language("ruby"), detectCompiledGrammar("file.rb")
	case "swift":
		return astcore.Language("swift"), detectCompiledGrammar("file.swift")
	default:
		return "", nil
	}
}

// detectCompiledGrammar looks up an optional Tier-3 grammar via the active registry so
// slim builds (`grammar_subset`) never panic on excluded grammars while full builds retain them.
func detectCompiledGrammar(fakeFile string) *gts.Language {
	if entry := grammars.DetectLanguage(fakeFile); entry != nil && entry.Language != nil {
		return entry.Language()
	}
	return nil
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
		return astcore.LangRust, detectCompiledGrammar("file.rs")
	case ".java":
		return astcore.Language("java"), detectCompiledGrammar("file.java")
	case ".cs":
		return astcore.Language("csharp"), detectCompiledGrammar("file.cs")
	case ".kt", ".kts":
		return astcore.Language("kotlin"), detectCompiledGrammar("file.kt")
	case ".php":
		return astcore.Language("php"), detectCompiledGrammar("file.php")
	case ".rb":
		return astcore.Language("ruby"), detectCompiledGrammar("file.rb")
	case ".swift":
		return astcore.Language("swift"), detectCompiledGrammar("file.swift")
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
		if astLang != "" {
			return nil, fmt.Errorf("language %q is not embedded in slim build (rebuild with -tags gotreesitter_no_copyleft)", langName)
		}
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
		// Find the deepest/tightest named node spanning [startByte, endByte].
		// Skip ONLY synthetic wrapper containers (strictly wider than [startByte, endByte]!)
		// so user patterns that ARE function/class/method declarations match cleanly!
		if n.StartByte() <= startByte && n.EndByte() >= endByte {
			k := n.Type(lang)
			isSyntheticWrapper := n.StartByte() < startByte || n.EndByte() > endByte
			isRootContainer := k == "source_file" || k == "program" || k == "module"
			if !isRootContainer && !(isSyntheticWrapper && (k == "block" || k == "statement_block" || k == "function_declaration" || k == "function_item" || k == "class_declaration" || k == "method_declaration")) {
				if k == "expression_statement" && n.NamedChildCount() == 1 {
					best = n.NamedChild(0)
				} else {
					best = n
				}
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

// MatchStructuralSource runs a compiled pattern (plus optional relational predicates & regex constraints) on source bytes.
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
	rs, err := compileRuleSet(r, langName)
	if err != nil {
		return nil, err
	}
	defer rs.Close()

	parser := gts.NewParser(tsLang)
	tree, err := parser.Parse(src)
	if err != nil || tree == nil || tree.RootNode() == nil {
		if tree != nil {
			tree.Release()
		}
		return nil, nil
	}
	defer tree.Release()

	return rs.matchTree(tree.RootNode(), tsLang, src), nil
}

func isAnonymousMetaVar(name string) bool {
	return name == "$_" || name == "$$$" || name == "$$$_"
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
	// Single-node meta-variable capture (`$VAR`, `$$$ARGS`, or anonymous wildcards `$_`, `$$$`, `$$$_`)
	if mv, isMeta := cp.MetaBySent[patText]; isMeta {
		if isAnonymousMetaVar(mv.Name) {
			return true
		}
		candText := cand.Text(src)
		if prev, bound := binds[mv.Name]; bound {
			return prev == candText
		}
		binds[mv.Name] = candText
		return true
	}

	pType := patNode.Type(cp.TSLang)
	cType := cand.Type(lang)
	if pType != cType {
		// Allow leaf identifier-family equivalence (`identifier` <-> `field_identifier` / `type_identifier` /
		// `property_identifier` / `shorthand_property_identifier`) so `loup search --ast "MethodName"` matches
		// method declarations, selector calls, and type references cleanly!
		if !(patNode.NamedChildCount() == 0 && cand.NamedChildCount() == 0 && isIdentFamilyNodeType(pType) && isIdentFamilyNodeType(cType)) {
			return false
		}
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
		anon := isAnonymousMetaVar(mv.Name)
		// Try consuming 0..len(cKids) candidate nodes for `$$$ARGS` / `$$$` / `$$$_` (strictly bounded by *budget!)
		for take := 0; take <= len(cKids) && *budget > 0; take++ {
			snap := cloneStringMap(binds)
			if !anon {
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
			}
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

// FileMatchesLang reports whether filePath matches a user-supplied language alias (go, ts, py, rs, etc.).
func FileMatchesLang(filePath, ruleLang string) bool {
	if strings.TrimSpace(ruleLang) == "" {
		return true
	}
	return fileMatchesRuleLang(filePath, ruleLang)
}

// SupportsStructFile reports whether filePath has a compiled structural CST grammar in this build.
func SupportsStructFile(relPath string) bool {
	_, tsLang := resolveStructLangForFile(relPath, "")
	return tsLang != nil
}

func isIdentFamilyNodeType(t string) bool {
	switch t {
	case "identifier", "field_identifier", "type_identifier", "property_identifier", "shorthand_property_identifier", "shorthand_property_identifier_pattern":
		return true
	}
	return false
}
