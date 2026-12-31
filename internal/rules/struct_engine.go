package rules

import (
	"bytes"
	"cmp"
	"fmt"
	"path/filepath"

	"slices"
	"strings"
	"sync"
	"sync/atomic"

	gts "github.com/odvcencio/gotreesitter"
	"github.com/odvcencio/gotreesitter/grammars"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/model"
)

var (
	metaVarRe               = model.NewLazyRegexp(`\$\$\$[A-Z0-9_]*|\$[A-Z0-9_]+`)
	compiledStructPatCache  sync.Map // map[string]*CompiledPattern (keyed by lang+"\x00"+pat)
	compiledStructPatCount  atomic.Int32
)

const maxCompiledStructPatCache = 512

// CompiledPattern holds a pre-parsed, error-free gotreesitter CST pattern with meta-variable bindings.
type CompiledPattern struct {
	Raw        string
	Lang       astcore.Language
	TSLang     *gts.Language
	PatternSrc []byte
	Tree       *gts.Tree
	Root       *gts.Node
	MetaBySent map[string]metaVarSpec // sentinel ident -> meta-var spec
	cached     bool                   // true => shared in compiledStructPatCache (Close is a no-op!)
}

type metaVarSpec struct {
	Name     string // e.g. "$VAR" or "$$$ARGS"
	Variadic bool
}

// Close releases the underlying gotreesitter tree (no-op for process-cached immutable patterns).
func (cp *CompiledPattern) Close() {
	if cp != nil && !cp.cached && cp.Tree != nil {
		cp.Tree.Release()
		cp.Tree = nil
	}
}

// ResolveStructLang maps a Core-3 rule `lang` string (go, ts, tsx, js, py, vue, svelte) to (astcore.Language, *gts.Language).
func ResolveStructLang(langName string) (astcore.Language, *gts.Language) {
	switch strings.ToLower(strings.TrimSpace(langName)) {
	case "go", "golang":
		return astcore.LangGo, grammars.GoLanguage()
	case "ts", "typescript", "vue", "svelte":
		return astcore.LangTypeScript, grammars.TypescriptLanguage()
	case "tsx":
		return astcore.LangTypeScript, grammars.TsxLanguage()
	case "js", "javascript", "jsx":
		return astcore.LangJavaScript, grammars.JavascriptLanguage()
	case "py", "python":
		return astcore.LangPython, grammars.PythonLanguage()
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
	case ".tsx", ".vue", ".svelte":
		return astcore.LangTypeScript, grammars.TsxLanguage()
	case ".js", ".mjs", ".cjs", ".jsx":
		return astcore.LangJavaScript, grammars.JavascriptLanguage()
	case ".py":
		return astcore.LangPython, grammars.PythonLanguage()
	}
	return "", nil
}

func fileMatchesRuleLang(relPath, ruleLang string) bool {
	ext := strings.ToLower(filepath.Ext(relPath))
	switch strings.ToLower(strings.TrimSpace(ruleLang)) {
	case "go", "golang":
		return ext == ".go"
	case "ts", "typescript", "tsx":
		return ext == ".ts" || ext == ".tsx" || ext == ".mts" || ext == ".cts" || ext == ".vue" || ext == ".svelte"
	case "js", "javascript", "jsx":
		return ext == ".js" || ext == ".jsx" || ext == ".mjs" || ext == ".cjs" || ext == ".vue" || ext == ".svelte"
	case "vue":
		return ext == ".vue"
	case "svelte":
		return ext == ".svelte"
	case "py", "python":
		return ext == ".py"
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
		return nil, fmt.Errorf("unsupported structural rule language %q (supported: go, ts, tsx, js, py)", langName)
	}
	cacheKey := string(astLang) + "\x00" + tsLang.Name + "\x00" + pat
	if v, ok := compiledStructPatCache.Load(cacheKey); ok {
		return v.(*CompiledPattern), nil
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
		// Materialize all children single-threaded so gotreesitter clears finalChildSidecars
		// and switches cp.Root's entire subtree to the read-only slice fast path for concurrent MatchCompiledSource!
		gts.Walk(target, func(n *gts.Node, _ int) gts.WalkAction {
			_ = n.Children()
			return gts.WalkContinue
		})
		cp := &CompiledPattern{
			Raw:        pat,
			Lang:       astLang,
			TSLang:     tsLang,
			PatternSrc: src,
			Tree:       tree,
			Root:       target,
			MetaBySent: metaBySent,
		}
		if compiledStructPatCount.Load() < maxCompiledStructPatCache {
			cp.cached = true
			if actual, loaded := compiledStructPatCache.LoadOrStore(cacheKey, cp); loaded {
				cp.cached = false
				cp.Close()
				return actual.(*CompiledPattern), nil
			}
			compiledStructPatCount.Add(1)
		}
		return cp, nil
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

var structParserPools sync.Map // *gts.Language -> *sync.Pool of *gts.Parser

func acquireStructParser(tsLang *gts.Language) (*gts.Parser, *sync.Pool) {
	v, ok := structParserPools.Load(tsLang)
	if !ok {
		p := &sync.Pool{New: func() any { return gts.NewParser(tsLang) }}
		v, _ = structParserPools.LoadOrStore(tsLang, p)
	}
	pool := v.(*sync.Pool)
	return pool.Get().(*gts.Parser), pool
}

// InferStructLang maps a source file extension to its canonical structural language key (`go`, `ts`, `tsx`, `js`, `py`, ...).
func InferStructLang(relPath string) string {
	return inferLangNameFromExt(relPath)
}

// MatchCompiledSource runs a pre-compiled *CompiledPattern against source bytes using a pooled
// gotreesitter parser (safe for concurrent goroutines and 10x faster than recompiling per file!).
func MatchCompiledSource(cp *CompiledPattern, src []byte) []StructMatch {
	if cp == nil || cp.Root == nil || cp.TSLang == nil || len(src) == 0 {
		return nil
	}
	if bytes.Contains(src, []byte("\r\n")) {
		src = bytes.ReplaceAll(src, []byte("\r\n"), []byte("\n"))
	}
	parser, pool := acquireStructParser(cp.TSLang)
	tree, err := parser.Parse(src)
	pool.Put(parser)
	if err != nil || tree == nil || tree.RootNode() == nil {
		if tree != nil {
			tree.Release()
		}
		return nil
	}
	defer tree.Release()

	root := tree.RootNode()
	var matches []StructMatch
	seen := make(map[[2]uint32]bool)
	gts.Walk(root, func(cand *gts.Node, _ int) gts.WalkAction {
		if !cand.IsNamed() {
			return gts.WalkContinue
		}
		binds := make(map[string]string, len(cp.MetaBySent))
		budget := 10000
		if matchCSTNode(cp, cp.Root, cand, cp.TSLang, src, binds, &budget) {
			span := [2]uint32{cand.StartByte(), cand.EndByte()}
			if !seen[span] {
				seen[span] = true
				matches = append(matches, StructMatch{
					StartByte: int(cand.StartByte()),
					EndByte:   int(cand.EndByte()),
					StartLine: int(cand.StartPoint().Row) + 1,
					EndLine:   int(cand.EndPoint().Row) + 1,
					Bindings:  binds,
				})
			}
		}
		return gts.WalkContinue
	})
	return matches
}

// MatchStructuralSource runs a compiled pattern (plus optional relational predicates & regex constraints) on source bytes.
func MatchStructuralSource(r model.RuleSpec, relPath string, src []byte) ([]StructMatch, error) {
	if len(src) == 0 {
		return nil, nil
	}
	if bytes.Contains(src, []byte("\r\n")) {
		src = bytes.ReplaceAll(src, []byte("\r\n"), []byte("\n"))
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

	ext := strings.ToLower(filepath.Ext(relPath))
	if ext == ".vue" || ext == ".svelte" {
		cst := astcore.ParseCST(relPath, src)
		if cst == nil || cst.Tree == nil || cst.Tree.RootNode() == nil {
			if cst != nil {
				cst.Release()
			}
			return nil, nil
		}
		defer cst.Release()
		return rs.matchTree(cst.Tree.RootNode(), cst.Lang, cst.Src), nil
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

	// Filter named CST comment nodes (`comment`, `line_comment`, `block_comment`) so inline comments
	// inside calls/blocks (`foo(/* note */ x)`, `eval(/* note */)`, `if (ok) { /* noop */ }`) NEVER break matching!
	pKids := nonCommentNamedChildren(patNode, cp.TSLang)
	cKids := nonCommentNamedChildren(cand, lang)
	if len(pKids) == 0 {
		if len(cKids) != 0 {
			return false
		}
		if patNode.NamedChildCount() > 0 || cand.NamedChildCount() > 0 {
			return slices.Equal(
				significantAnonTokens(patNode, cp.TSLang, cp.PatternSrc, false),
				significantAnonTokens(cand, lang, src, false),
			)
		}
		return patText == strings.TrimSpace(cand.Text(src))
	}

	// Compare anonymous/unnamed operator & keyword tokens (e.g. `==` vs `!=`, `const` vs `let`, `!` vs `-`)
	// when no variadic `$$$` child alters child punctuation counts!
	hasVariadic := false
	for _, pk := range pKids {
		if mv, ok := cp.MetaBySent[strings.TrimSpace(pk.Text(cp.PatternSrc))]; ok && mv.Variadic {
			hasVariadic = true
			break
		}
	}
	if !hasVariadic {
		pAnon := significantAnonTokens(patNode, cp.TSLang, cp.PatternSrc, false)
		cAnon := significantAnonTokens(cand, lang, src, false)
		if !slices.Equal(pAnon, cAnon) {
			return false
		}
	} else {
		// Even with variadic `$$$`, still enforce operator/keyword anonymous tokens (ignoring delimiters/commas)!
		pAnon := significantAnonTokens(patNode, cp.TSLang, cp.PatternSrc, true)
		cAnon := significantAnonTokens(cand, lang, src, true)
		if !slices.Equal(pAnon, cAnon) {
			return false
		}
	}

	return matchNamedChildren(cp, pKids, cKids, lang, src, binds, budget)
}

func isCSTCommentNodeType(k string) bool {
	return k == "comment" || k == "line_comment" || k == "block_comment"
}

func nonCommentNamedChildren(node *gts.Node, lang *gts.Language) []*gts.Node {
	n := node.NamedChildCount()
	if n == 0 {
		return nil
	}
	out := make([]*gts.Node, 0, n)
	for i := range n {
		ch := node.NamedChild(i)
		if ch != nil && !isCSTCommentNodeType(ch.Type(lang)) {
			out = append(out, ch)
		}
	}
	return out
}

func significantAnonTokens(node *gts.Node, lang *gts.Language, src []byte, variadicMode bool) []string {
	var toks []string
	n := node.ChildCount()
	for i := range n {
		ch := node.Child(i)
		if ch.IsNamed() {
			continue
		}
		k := ch.Type(lang)
		if k == "comment" || k == "line_comment" || k == "block_comment" || k == ";" {
			continue
		}
		t := strings.TrimSpace(ch.Text(src))
		if t == "" {
			continue
		}
		// Normalize single/double quote tokens in string literals (`'a'` == `"a"`).
		if t == "'" || t == `"` {
			t = `"`
		}
		// Ignore trailing comma immediately before closing `)` / `]` / `}`!
		if t == "," {
			if variadicMode {
				continue
			}
			isTrailing := false
			for j := i + 1; j < n; j++ {
				nxt := node.Child(j)
				nk := nxt.Type(lang)
				if nk == "comment" || nk == "line_comment" || nk == "block_comment" {
					continue
				}
				if !nxt.IsNamed() {
					nt := strings.TrimSpace(nxt.Text(src))
					if nt == ")" || nt == "]" || nt == "}" {
						isTrailing = true
					}
				}
				break
			}
			if isTrailing {
				continue
			}
		}
		if variadicMode {
			// In variadic mode, keep operators & keywords while skipping list/block delimiters whose counts vary.
			switch t {
			case ",", ";", "(", ")", "[", "]", "{", "}":
				continue
			}
		}
		toks = append(toks, t)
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
	case ".tsx", ".vue", ".svelte":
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
