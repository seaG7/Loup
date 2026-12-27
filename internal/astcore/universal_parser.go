package astcore

import (
	"bytes"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	gts "github.com/odvcencio/gotreesitter"
	"github.com/odvcencio/gotreesitter/grammars"

	"github.com/seaG7/Loup/internal/model"
)

// nonCodeGrammarNames excludes pure prose/data/config formats from code-graph indexing
// while keeping ALL real programming, scripting, IaC, and schema languages (200+ languages!).
var nonCodeGrammarNames = map[string]bool{
	"markdown": true, "markdown_inline": true, "json": true, "json5": true, "jsonc": true,
	"yaml": true, "toml": true, "ini": true, "xml": true, "csv": true, "tsv": true,
	"diff": true, "gitcommit": true, "gitignore": true, "gitattributes": true, "git_rebase": true,
	"git_config": true, "text": true, "rst": true, "org": true, "bibtex": true, "latex": true,
	"css": true, "scss": true, "less": true, "html": true, "svg": true, "comment": true,
	"requirements": true, "properties": true, "dotenv": true, "editorconfig": true,
	"robots": true, "ssh_config": true, "hosts": true,
	"godot_resource": true, "pem": true, "hyprlang": true, "desktop": true,
	"mermaid": true, "dot": true, "djot": true, "norg": true, "todotxt": true,
	"vimdoc": true, "beancount": true, "ledger": true, "cooklang": true,
	"ron": true, "textproto": true, "gomod": true,
}

// isSupportedUniversalEntry reports whether a gotreesitter LangEntry represents a real code/schema language.
func isSupportedUniversalEntry(entry *grammars.LangEntry) bool {
	if entry == nil || entry.Language == nil {
		return false
	}
	if nonCodeGrammarNames[strings.ToLower(entry.Name)] {
		return false
	}
	return true
}

// parseUniversalTreeSitterFile parses ANY of the 202 languages in gotreesitter using ONE unified
// AST + TagsQuery + semantic node-family extractor (Java, C#, C, C++, PHP, Ruby, Kotlin, Swift,
// Dart, Elixir, Scala, Bash, HCL, GraphQL, Protobuf, Lua, Zig, OCaml, Haskell, Solidity, etc.)
// plus optional per-repo `.loup/languages/<lang>.scm` overrides.
func parseUniversalTreeSitterFile(path string, entry *grammars.LangEntry, src []byte, scmOverlay string) (*FileFacts, error) {
	tsLang := entry.Language()
	if tsLang == nil {
		return nil, nil
	}

	tree, err := parsePooled(entry.Name, tsLang, entry.TokenSourceFactory, src)
	facts := &FileFacts{
		SchemaVersion: model.CacheSchemaVersion,
		Path:          filepath.ToSlash(path),
		Lang:          Language(strings.ToLower(entry.Name)),
		LineCount:     bytes.Count(src, []byte{'\n'}) + 1,
		DeclaredConst: make(map[string]bool),
	}
	if err != nil || tree == nil || tree.RootNode() == nil {
		facts.ErrorSpans = append(facts.ErrorSpans, ErrorSpan{StartLine: 1, EndLine: facts.LineCount})
		return facts, nil
	}
	defer tree.Release()

	srcStr := string(src)
	extractLineDirectives(srcStr, facts)
	isTest := IsTestFile(path)
	root := tree.RootNode()

	// 1. Symbol & Reference extraction via gotreesitter's built-in ResolveTagsQuery (84+ languages out of the box!).
	seenSym := make(map[string]bool)
	var tagRefs []SymbolRef
	tagsQ := resolveUniversalTagsQuery(*entry)
	for _, tag := range tagTreePooled(entry.Name, tsLang, tagsQ, tree) {
		if tag.Name == "" {
			continue
		}
		if strings.HasPrefix(tag.Kind, "reference.") {
			refKind := "call"
			if strings.Contains(tag.Kind, "type") || strings.Contains(tag.Kind, "class") {
				refKind = "type"
			}
			tagRefs = append(tagRefs, SymbolRef{
				Name:            tag.Name,
				Kind:            refKind,
				EnclosingSymIdx: -1,
				Line:            int(tag.Range.StartPoint.Row) + 1,
			})
			continue
		}
		if !strings.HasPrefix(tag.Kind, "definition.") {
			continue
		}
		startLine := int(tag.Range.StartPoint.Row) + 1
		endLine := int(tag.Range.EndPoint.Row) + 1
		symKey := tag.Name + ":" + strconv.Itoa(startLine)
		if seenSym[symKey] {
			continue
		}
		seenSym[symKey] = true

		spanText := ""
		if int(tag.Range.StartByte) < len(src) && int(tag.Range.EndByte) <= len(src) && tag.Range.StartByte < tag.Range.EndByte {
			spanText = string(src[tag.Range.StartByte:tag.Range.EndByte])
		}
		kind := strings.TrimPrefix(tag.Kind, "definition.")
		sig := firstLineTrimmed(spanText)
		if strings.EqualFold(entry.Name, "c_sharp") {
			sig = csharpDeclHeader(spanText)
		}
		sym := SymbolDecl{
			Name:      tag.Name,
			Kind:      kind,
			Exported:  inferUniversalExported(entry.Name, tag.Name, spanText),
			Signature: sig,
			StartLine: startLine,
			EndLine:   endLine,
			LineCount: max(1, endLine-startLine+1),
		}
		if sym.LineCount >= 5 && spanText != "" && IsFuncOrMethodKind(sym.Kind) {
			if isTest {
				sym.BodySig, sym.HasBodySig = ComputeMinHash(spanText)
			} else {
				sym.BodySig, sym.HasBodySig = ComputeProdMinHashForLang(spanText, facts.Lang)
			}
		}
		facts.Symbols = append(facts.Symbols, sym)
	}

	// 2. Optional user `.loup/languages/<lang>.scm` overlay (zero-recompile custom queries, sync.Map cached!).
	if scmOverlay != "" {
		applyUserSCMOverlay(entry.Name, scmOverlay, tsLang, root, src, facts, seenSym)
	}

	// 3. ONE unified semantic AST-family walker across ALL 202 languages:
	//    - Node-level Error Containment (ErrorSpans)
	//    - Imports / includes / using / use / require
	//    - Fallback symbol extraction for languages without ResolveTagsQuery
	//    - Universal Test Anti-Cheat (tests, skips, focus, tautologies, empty catch, early returns)
	//    - Universal Production Security Signals (TLS/cert bypass)
	seenTests := make(map[string]bool)
	isCSharp := strings.EqualFold(entry.Name, "c_sharp")
	// O(1) file-level byte pre-checks eliminate per-node node.Text(src)+strings.ToLower churn on 99% of files!
	hasProdSignalKw := !isTest && hasUniversalProdSignalBytes(src)
	hasTestAttrKw := hasUniversalTestAttrBytes(src)
	canHaveRequireCall := !isCSharp && !strings.EqualFold(entry.Name, "java") && !strings.EqualFold(entry.Name, "kotlin") &&
		!strings.EqualFold(entry.Name, "c") && !strings.EqualFold(entry.Name, "cpp") &&
		(bytes.Contains(src, []byte("require")) || bytes.Contains(src, []byte("include")) ||
			bytes.Contains(src, []byte("alias ")) || bytes.Contains(src, []byte("import ")) || bytes.Contains(src, []byte("use ")))
	var csVarDecls []csVarTypeDecl
	var csMemberCallIdx []int
	gts.Walk(root, func(node *gts.Node, _ int) gts.WalkAction {
		if node.IsError() || node.IsMissing() {
			facts.ErrorSpans = append(facts.ErrorSpans, ErrorSpan{
				StartLine: int(node.StartPoint().Row) + 1,
				EndLine:   int(node.EndPoint().Row) + 1,
			})
			return gts.WalkSkipChildren
		}
		kind := node.Type(tsLang)
		line := int(node.StartPoint().Row) + 1
		endLine := int(node.EndPoint().Row) + 1

		if isCSharp && (kind == "namespace_declaration" || kind == "file_scoped_namespace_declaration") {
			if ns := extractCSharpNamespace(node, tsLang, src); ns != "" && facts.Package == "" {
				facts.Package = ns
			}
		}
		if isCSharp {
			collectCSharpRefs(node, kind, line, tsLang, src, &tagRefs, facts)
			collectCSharpLocalVarDecl(node, kind, line, tsLang, src, &csVarDecls)
		}
		if isCSharp && kind == "using_directive" {
			if spec, ok := extractCSharpUsingSpec(node, line, src); ok {
				facts.Imports = append(facts.Imports, spec)
			}
			return gts.WalkSkipChildren
		}
		if isUniversalImportNode(kind) {
			for _, target := range extractUniversalImportTargets(kind, node, tsLang, src) {
				facts.Imports = append(facts.Imports, ImportSpec{
					Target:   target,
					Line:     line,
					Bindings: universalImportBindings(target),
				})
			}
			return gts.WalkSkipChildren
		}
		// Zig `@import("foo.zig")` builtin calls
		if kind == "builtin_function" || kind == "builtin_call_expr" {
			if target, ok := extractZigBuiltinImport(node, tsLang, src); ok {
				facts.Imports = append(facts.Imports, ImportSpec{Target: target, Line: line})
			}
		}
		// Ruby/Lua/JS/PHP require/include + Elixir alias/import/use/require + universal member-call refs + TLS checks
		if isUniversalCallNode(kind) {
			if canHaveRequireCall {
				if target, ok := extractRequireCallTarget(node, tsLang, src); ok {
					facts.Imports = append(facts.Imports, ImportSpec{Target: target, Line: line, Bindings: universalImportBindings(target)})
				}
			}
			if ref, ok := extractUniversalMemberCallRef(node, tsLang, src, line); ok {
				if isCSharp && ref.Qualifier != "" {
					csMemberCallIdx = append(csMemberCallIdx, len(tagRefs))
				}
				tagRefs = append(tagRefs, ref)
			}
			if hasProdSignalKw {
				checkUniversalProdSignal(node, line, src, facts)
			}
		}
		// Dart function_signature + sibling function_body expansion (fixes 1-line truncated Dart functions!)
		if kind == "function_signature" && strings.EqualFold(entry.Name, "dart") {
			var next *gts.Node
			for sib := node.NextSibling(); sib != nil; sib = sib.NextSibling() {
				if sib.IsNamed() {
					next = sib
					break
				}
			}
			if next != nil && next.Type(tsLang) == "function_body" {
				fnEnd := int(next.EndPoint().Row) + 1
				fnName := extractUniversalNodeName(node, tsLang, src)
				for idx := range facts.Symbols {
					if facts.Symbols[idx].Name == fnName && facts.Symbols[idx].StartLine == line && facts.Symbols[idx].EndLine < fnEnd {
						facts.Symbols[idx].EndLine = fnEnd
						facts.Symbols[idx].LineCount = max(1, fnEnd-line+1)
						sb, eb := int(node.StartByte()), int(next.EndByte())
						if sb < len(src) && eb <= len(src) && sb < eb && facts.Symbols[idx].LineCount >= 5 {
							fullSpan := string(src[sb:eb])
							if isTest {
								facts.Symbols[idx].BodySig, facts.Symbols[idx].HasBodySig = ComputeMinHash(fullSpan)
							} else {
								facts.Symbols[idx].BodySig, facts.Symbols[idx].HasBodySig = ComputeProdMinHashForLang(fullSpan, facts.Lang)
							}
						}
						break
					}
				}
			}
		}
		if hasProdSignalKw && (kind == "assignment_expression" || kind == "assignment" || kind == "init_declarator" || kind == "array_element_initializer" || kind == "object_creation_expression" || kind == "class_declaration") {
			checkUniversalProdSignal(node, line, src, facts)
		}

		// 3b. Fallback symbols when ResolveTagsQuery didn't emit a symbol for this declaration
		if isUniversalSymbolNode(kind) {
			if name := extractUniversalNodeName(node, tsLang, src); name != "" {
				symKey := name + ":" + strconv.Itoa(line)
				if !seenSym[symKey] {
					seenSym[symKey] = true
					txt := node.Text(src)
					sym := SymbolDecl{
						Name:      name,
						Kind:      normalizeUniversalSymKind(kind),
						Exported:  inferUniversalExported(entry.Name, name, txt),
						Signature: firstLineTrimmed(txt),
						StartLine: line,
						EndLine:   endLine,
						LineCount: max(1, endLine-line+1),
					}
					if sym.LineCount >= 5 && IsFuncOrMethodKind(sym.Kind) {
						if isTest {
							sym.BodySig, sym.HasBodySig = ComputeMinHash(txt)
						} else {
							sym.BodySig, sym.HasBodySig = ComputeProdMinHashForLang(txt, facts.Lang)
						}
					}
					facts.Symbols = append(facts.Symbols, sym)
				}
			}
		}

		// 3c. Universal Test Function/Method Extraction (Java @Test, C# [Fact]/[Theory], C++ TEST(...),
		//     PHP test*, Ruby it/def test_, Kotlin @Test, Swift func test*, Dart test(...), Elixir test "...")
		if isTest || kind == "test_declaration" || kind == "TestDecl" || (hasTestAttrKw && isAnnotatedUniversalTest(node, kind, tsLang, src)) {
			if tc, ok := tryExtractUniversalTest(node, kind, line, endLine, tsLang, src, isTest); ok {
				testKey := tc.Name + ":" + strconv.Itoa(line)
				if !seenTests[testKey] {
					seenTests[testKey] = true
					facts.Tests = append(facts.Tests, tc)
				}
			}
		}

		// 3d. Production if-condition literals (for cross-file TEST_LITERAL_LEAKED_TO_PROD)
		if !isTest && (kind == "if_statement" || kind == "if_expression") {
			if cond := node.ChildByFieldName("condition", tsLang); cond != nil {
				for _, lit := range collectUniversalStringLiterals(cond, tsLang, src) {
					facts.ProdBranches = append(facts.ProdBranches, ProdBranchLiteral{Value: lit, Line: line})
				}
			}
		}

		return gts.WalkContinue
	})

	assignUniversalParentSyms(facts.Symbols)
	if len(tagRefs) > 0 {
		symIdx := newSymSpanIndex(facts.Symbols)
		for i := range tagRefs {
			tagRefs[i].EnclosingSymIdx = symIdx.find(tagRefs[i].Line)
		}
		if isCSharp && len(csMemberCallIdx) > 0 {
			var csVarTypes map[scopedVarKey]string
			var classEncBySym []int16
			if len(csVarDecls) > 0 {
				// Map each method/member symbol index to its enclosing class/struct symbol index
				// so C# instance field & property calls like `_health.TakeDamage()` / `Armor.Absorb()`
				// resolve to `HealthService.TakeDamage` / `ArmorService.Absorb`!
				classEncBySym = buildEnclosingContainerIdx(facts.Symbols)
				csVarTypes = make(map[scopedVarKey]string, min(len(csVarDecls), 128))
				for _, d := range csVarDecls {
					enc := symIdx.find(d.line)
					if enc >= 0 && int(enc) < len(facts.Symbols) && !IsFuncOrMethodKind(facts.Symbols[enc].Kind) && classEncBySym[enc] >= 0 {
						enc = classEncBySym[enc]
					}
					k := scopedVarKey{enc: enc, name: d.varName}
					if _, exists := csVarTypes[k]; !exists && len(csVarTypes) >= 128 {
						continue
					}
					csVarTypes[k] = d.tyName
				}
			}
			var extraTypeRefs []SymbolRef
			for _, idx := range csMemberCallIdx {
				ref := &tagRefs[idx]
				if csVarTypes != nil {
					if ty, ok := csVarTypes[scopedVarKey{enc: ref.EnclosingSymIdx, name: ref.Qualifier}]; ok {
						ref.Qualifier = ty
					} else {
						resolved := false
						if ref.EnclosingSymIdx >= 0 && int(ref.EnclosingSymIdx) < len(classEncBySym) {
							for c := classEncBySym[ref.EnclosingSymIdx]; c >= 0; c = classEncBySym[c] {
								if ty, ok := csVarTypes[scopedVarKey{enc: c, name: ref.Qualifier}]; ok {
									ref.Qualifier = ty
									resolved = true
									break
								}
							}
						}
						if !resolved {
							if ty, ok := csVarTypes[scopedVarKey{enc: -1, name: ref.Qualifier}]; ok {
								ref.Qualifier = ty
							}
						}
					}
				}
				if isCSharpCustomTypeIdent(ref.Qualifier) {
					extraTypeRefs = append(extraTypeRefs, SymbolRef{
						Name:            ref.Qualifier,
						Kind:            "type",
						Line:            ref.Line,
						EnclosingSymIdx: ref.EnclosingSymIdx,
					})
				}
			}
			if len(extraTypeRefs) > 0 {
				tagRefs = append(tagRefs, extraTypeRefs...)
			}
		}
		facts.Refs = compactSymbolRefs(append(facts.Refs, tagRefs...))
	}
	markOOPInterfaceMethodsExported(facts)
	if !isTest {
		facts.EnvKeys = extractEnvKeysForLang(facts.Lang, src)
	}

	return facts, nil
}

var scmQueryCache sync.Map // key: langName+"\x00"+scm -> *gts.Query

func applyUserSCMOverlay(langName, scm string, tsLang *gts.Language, root *gts.Node, src []byte, facts *FileFacts, seenSym map[string]bool) {
	cacheKey := langName + "\x00" + scm
	var q *gts.Query
	if cached, ok := scmQueryCache.Load(cacheKey); ok {
		q, _ = cached.(*gts.Query)
	} else {
		compiled, err := gts.NewQuery(scm, tsLang)
		if err != nil {
			return
		}
		q = compiled
		scmQueryCache.Store(cacheKey, q)
	}
	if q == nil {
		return
	}
	for _, m := range q.ExecuteNode(root, tsLang, src) {
		for _, cap := range m.Captures {
			if cap.Node == nil {
				continue
			}
			line := int(cap.Node.StartPoint().Row) + 1
			endLine := int(cap.Node.EndPoint().Row) + 1
			txt := strings.TrimSpace(cap.Text(src))
			if txt == "" {
				continue
			}
			switch {
			case strings.HasPrefix(cap.Name, "definition."):
				key := txt + ":" + strconv.Itoa(line)
				if !seenSym[key] {
					seenSym[key] = true
					facts.Symbols = append(facts.Symbols, SymbolDecl{
						Name:      txt,
						Kind:      strings.TrimPrefix(cap.Name, "definition."),
						Exported:  true,
						Signature: firstLineTrimmed(txt),
						StartLine: line,
						EndLine:   endLine,
						LineCount: max(1, endLine-line+1),
					})
				}
			case cap.Name == "import.source":
				clean := strings.Trim(txt, `"'<>`)
				if clean != "" {
					facts.Imports = append(facts.Imports, ImportSpec{Target: clean, Line: line})
				}
			}
		}
	}
}

func isUniversalImportNode(kind string) bool {
	switch kind {
	case "import_declaration", "import_statement", "import_header", "import_directive",
		"import_spec", "import_from_statement", "import_or_export", "part_directive", "part_of_directive",
		"using_directive", "preproc_include", "namespace_use_declaration",
		"use_declaration", "open_statement", "open_module":
		return true
	}
	return false
}

func extractUniversalImportTargets(kind string, node *gts.Node, lang *gts.Language, src []byte) []string {
	txt := strings.TrimSpace(node.Text(src))
	if kind == "preproc_include" {
		if idx := strings.IndexAny(txt, `"<`); idx >= 0 {
			rest := txt[idx+1:]
			if end := strings.IndexAny(rest, `">`); end > 0 {
				return []string{strings.TrimSpace(rest[:end])}
			}
		}
		return nil
	}
	if kind == "part_directive" || kind == "part_of_directive" {
		if s := extractFirstUniversalString(node, lang, src); s != "" {
			return []string{s}
		}
		return nil
	}
	txt = strings.TrimSuffix(txt, ";")
	for _, kw := range []string{
		"global using static ", "global using ", "using static ", "using ",
		"import static ", "import ",
		"use function ", "use const ", "use ",
		"open ", "include ",
	} {
		if after, ok := strings.CutPrefix(txt, kw); ok {
			txt = strings.TrimSpace(after)
			break
		}
	}
	// C# alias `using Alias = Foo.Bar.Baz`
	if _, rhs, ok := strings.Cut(txt, "="); ok {
		txt = strings.TrimSpace(rhs)
	}
	// PHP grouped `use App\Services\{Billing, Auth}` -> expand each member!
	if ob := strings.IndexByte(txt, '{'); ob > 0 {
		if cb := strings.IndexByte(txt[ob:], '}'); cb > 1 {
			prefix := strings.TrimSpace(txt[:ob])
			inner := txt[ob+1 : ob+cb]
			var out []string
			for part := range strings.SplitSeq(inner, ",") {
				p := strings.TrimSpace(part)
				if before, _, ok := strings.Cut(p, " as "); ok {
					p = strings.TrimSpace(before)
				}
				if p != "" {
					out = append(out, prefix+p)
				}
			}
			if len(out) > 0 {
				return out
			}
		}
	}
	// Dart `import 'package:app/foo.dart' show Bar hide Baz`
	for _, clause := range []string{" show ", " hide ", " deferred as ", " as "} {
		if before, _, ok := strings.Cut(txt, clause); ok {
			txt = strings.TrimSpace(before)
		}
	}
	txt = strings.Trim(txt, `"'`)
	if nl := strings.IndexByte(txt, '\n'); nl > 0 {
		txt = strings.TrimSpace(txt[:nl])
	}
	if txt == "" {
		return nil
	}
	return []string{txt}
}

func extractZigBuiltinImport(node *gts.Node, lang *gts.Language, src []byte) (string, bool) {
	txt := strings.TrimSpace(node.Text(src))
	if !strings.HasPrefix(txt, "@import") {
		return "", false
	}
	// Search inside node OR parent call expression for string literal argument.
	if s := extractFirstUniversalString(node, lang, src); s != "" {
		return s, true
	}
	if p := node.Parent(); p != nil {
		if s := extractFirstUniversalString(p, lang, src); s != "" {
			return s, true
		}
	}
	return "", false
}

func isUniversalCallNode(kind string) bool {
	return kind == "call_expression" || kind == "call" || kind == "method_invocation" ||
		kind == "invocation_expression" || kind == "function_call_expression" ||
		kind == "member_call_expression" || kind == "scoped_call_expression" ||
		kind == "include_expression" || kind == "include_once_expression" ||
		kind == "require_expression" || kind == "require_once_expression"
}

func extractRequireCallTarget(node *gts.Node, lang *gts.Language, src []byte) (string, bool) {
	txt := strings.TrimSpace(node.Text(src))
	// Elixir module imports: `alias MyApp.OrderItem`, `import MyApp.Helpers`, `use GenServer`, `require Logger`
	for _, kw := range []string{"alias ", "import ", "use ", "require "} {
		if after, ok := strings.CutPrefix(txt, kw); ok {
			first := strings.TrimSpace(strings.Split(after, "\n")[0])
			if before, _, hasComma := strings.Cut(first, ","); hasComma {
				first = strings.TrimSpace(before)
			}
			if first != "" && first[0] >= 'A' && first[0] <= 'Z' && !strings.ContainsAny(first, `"'()`) {
				return first, true
			}
		}
	}
	if !(strings.HasPrefix(txt, "require_relative") || strings.HasPrefix(txt, "require(") || strings.HasPrefix(txt, "require ") ||
		strings.HasPrefix(txt, "require_once") || strings.HasPrefix(txt, "include_once") || strings.HasPrefix(txt, "include(")) {
		return "", false
	}
	if s := extractFirstUniversalString(node, lang, src); s != "" {
		return s, true
	}
	return "", false
}

func isUniversalSymbolNode(kind string) bool {
	switch kind {
	case "function_declaration", "function_definition", "function_item",
		"method_declaration", "method_definition", "constructor_declaration",
		"class_declaration", "class_definition", "class_specifier",
		"struct_declaration", "struct_specifier", "struct_item",
		"interface_declaration", "trait_declaration", "trait_item", "protocol_declaration",
		"enum_declaration", "enum_specifier", "enum_item",
		"type_declaration", "type_alias_declaration", "record_declaration",
		"object_declaration", "module_declaration", "message":
		return true
	}
	return false
}

func normalizeUniversalSymKind(kind string) string {
	switch {
	case strings.Contains(kind, "method"):
		return "method"
	case strings.Contains(kind, "class"):
		return "class"
	case strings.Contains(kind, "struct"):
		return "struct"
	case strings.Contains(kind, "interface") || strings.Contains(kind, "trait") || strings.Contains(kind, "protocol"):
		return "interface"
	case strings.Contains(kind, "enum"):
		return "enum"
	case strings.Contains(kind, "type") || strings.Contains(kind, "record") || strings.Contains(kind, "message"):
		return "type"
	default:
		return "func"
	}
}

func extractUniversalNodeName(node *gts.Node, lang *gts.Language, src []byte) string {
	if n := node.ChildByFieldName("name", lang); n != nil {
		return strings.TrimSpace(n.Text(src))
	}
	if k := node.Type(lang); k == "method_declaration" || k == "property_declaration" || k == "constructor_declaration" {
		if nm := extractCSharpMethodOrMemberName(node, lang, src); nm != "" {
			return nm
		}
	}
	if d := node.ChildByFieldName("declarator", lang); d != nil {
		// Unwrap nested C/C++ pointer/reference/function declarators (`char *foo()`, `void Foo::bar()`)!
		cur := d
		for range 4 {
			if inner := cur.ChildByFieldName("declarator", lang); inner != nil {
				cur = inner
				continue
			}
			break
		}
		name := strings.TrimSpace(cur.Text(src))
		if idx := strings.LastIndex(name, "::"); idx >= 0 && idx+2 < len(name) {
			name = strings.TrimSpace(name[idx+2:])
		}
		name = strings.TrimLeft(name, "*&")
		if name != "" {
			return name
		}
	}
	for i := range node.NamedChildCount() {
		ch := node.NamedChild(i)
		k := ch.Type(lang)
		if k == "identifier" || k == "simple_identifier" || k == "type_identifier" || k == "constant" {
			return strings.TrimSpace(ch.Text(src))
		}
	}
	return ""
}

// declHeaderUntilBody returns the full multi-line declaration header (including all multi-line
// annotations like `@Service\npublic class Foo` or `@Test\n@Disabled\nvoid bar()`) up to `{`, `=>`, or `;`!
func declHeaderUntilBody(text string) string {
	for i := range len(text) {
		if text[i] == '{' || text[i] == ';' {
			return strings.TrimSpace(text[:i])
		}
		if text[i] == '=' && i+1 < len(text) && text[i+1] == '>' {
			return strings.TrimSpace(text[:i])
		}
	}
	return strings.TrimSpace(text)
}

func inferUniversalExported(langName, name, text string) bool {
	if name == "" || strings.HasPrefix(name, "_") {
		return false
	}
	// Use full multi-line header so `@Service\npublic class BillingService` sees `public`!
	header := declHeaderUntilBody(text)
	lh := strings.ToLower(header)
	switch strings.ToLower(langName) {
	case "java", "c_sharp", "php", "kotlin", "swift", "scala":
		if strings.Contains(lh, "private ") || strings.Contains(lh, "protected ") || strings.Contains(lh, "internal ") {
			return false
		}
		if strings.Contains(lh, "public ") || strings.Contains(lh, "open ") || strings.Contains(lh, "export ") {
			return true
		}
		return langName == "kotlin" || langName == "scala" || langName == "swift"
	case "c", "cpp":
		return !strings.HasPrefix(lh, "static ")
	case "zig":
		return strings.Contains(lh, "pub ")
	case "elixir":
		return !strings.HasPrefix(lh, "defp ")
	default:
		return !strings.Contains(lh, "private ")
	}
}

// markOOPInterfaceMethodsExported marks methods/properties enclosed inside exported C# or Java
// interfaces as Exported: true (they are implicitly public in both languages!) and fills ParentSym.
func markOOPInterfaceMethodsExported(facts *FileFacts) {
	if facts == nil || (facts.Lang != "c_sharp" && facts.Lang != "java") || len(facts.Symbols) < 2 {
		return
	}
	for i := range facts.Symbols {
		s := &facts.Symbols[i]
		if s.Kind == "interface" || s.Kind == "class" || s.Kind == "struct" || s.Kind == "enum" || s.Kind == "type" {
			continue
		}
		if strings.Contains(strings.ToLower(s.Signature), "private ") {
			continue
		}
		for j := range facts.Symbols {
			iface := &facts.Symbols[j]
			if iface.Kind == "interface" && iface.Exported && iface.StartLine < s.StartLine && s.EndLine <= iface.EndLine {
				s.Exported = true
				if s.ParentSym == "" {
					s.ParentSym = iface.Name
				}
				break
			}
		}
	}
}

// universalImportBindings extracts the imported class/type leaf name from Java/C#/Kotlin/PHP/Swift/Scala imports
// (e.g. `com.acme.billing.InvoiceService` -> Binding{Local: "InvoiceService", Imported: "InvoiceService"}).
func universalImportBindings(target string) []ImportBinding {
	t := strings.TrimSpace(target)
	if t == "" || strings.HasSuffix(t, ".*") || strings.HasSuffix(t, "::*") {
		return nil
	}
	// Strip alias if still present
	local := ""
	if before, after, ok := strings.Cut(t, " as "); ok {
		t = strings.TrimSpace(before)
		local = strings.TrimSpace(after)
	}
	leaf := t
	for _, sep := range []string{".", "::", `\`, "/"} {
		if idx := strings.LastIndex(leaf, sep); idx >= 0 && idx+len(sep) < len(leaf) {
			leaf = leaf[idx+len(sep):]
		}
	}
	leaf = strings.TrimSuffix(leaf, ".h")
	leaf = strings.TrimSuffix(leaf, ".hpp")
	if leaf == "" || !isIdentifierToken(leaf) {
		return nil
	}
	if local == "" {
		local = leaf
	}
	// Bind PascalCase symbols OR explicit multi-segment imports (handles Java `import static` & Kotlin top-level functions)
	if strings.ContainsAny(t, `.:\`) && ((leaf[0] >= 'A' && leaf[0] <= 'Z') || strings.Count(t, ".") >= 2) {
		return []ImportBinding{{LocalName: local, ImportedName: leaf}}
	}
	return nil
}

func isIdentifierToken(s string) bool {
	if s == "" {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '$') {
			return false
		}
		if i == 0 && c >= '0' && c <= '9' {
			return false
		}
	}
	return true
}

// extractUniversalMemberCallRef extracts `Qualifier` + `Name` from Java/C#/Kotlin/PHP/Ruby/C++ member calls
// like `billingService.charge(...)` or `BillingService::charge(...)`.
func extractUniversalMemberCallRef(node *gts.Node, lang *gts.Language, src []byte, line int) (SymbolRef, bool) {
	// Java method_invocation has `object` + `name` fields
	if obj := node.ChildByFieldName("object", lang); obj != nil {
		if name := node.ChildByFieldName("name", lang); name != nil {
			q := lastIdentSegment(obj.Text(src))
			n := strings.TrimSpace(name.Text(src))
			if q != "" && n != "" && isIdentifierToken(n) {
				return SymbolRef{Name: n, Qualifier: q, Kind: "call", Line: line, EnclosingSymIdx: -1}, true
			}
		}
	}
	// Generic call_expression / invocation_expression: check first child for member_access / field_expression / scoped
	fn := node.ChildByFieldName("function", lang)
	if fn == nil && node.NamedChildCount() > 0 {
		fn = node.NamedChild(0)
	}
	if fn == nil {
		return SymbolRef{}, false
	}
	txt := strings.TrimSpace(fn.Text(src))
	if len(txt) > 120 || strings.ContainsAny(txt, "(\n") {
		return SymbolRef{}, false
	}
	// Strip balanced generic type arguments across segments BEFORE splitting on `.`
	// so `svc.Resolve<Models.Order>` splits cleanly into receiver `svc` and method `Resolve`!
	cleanTxt := stripBalancedAngleArgs(txt)
	for _, sep := range []string{".", "->", "::"} {
		if idx := strings.LastIndex(cleanTxt, sep); idx > 0 && idx+len(sep) < len(cleanTxt) {
			q := lastIdentSegment(cleanTxt[:idx])
			n := strings.TrimSpace(cleanTxt[idx+len(sep):])
			if q != "" && n != "" && isIdentifierToken(n) {
				return SymbolRef{Name: n, Qualifier: q, Kind: "call", Line: line, EnclosingSymIdx: -1}, true
			}
		}
	}
	return SymbolRef{}, false
}

func stripBalancedAngleArgs(s string) string {
	if !strings.ContainsRune(s, '<') {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	depth := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '<':
			depth++
		case '>':
			if depth > 0 {
				depth--
			}
		default:
			if depth == 0 {
				b.WriteByte(s[i])
			}
		}
	}
	return strings.TrimSpace(b.String())
}

func lastIdentSegment(s string) string {
	s = strings.TrimSpace(s)
	for _, sep := range []string{".", "->", "::"} {
		if idx := strings.LastIndex(s, sep); idx >= 0 && idx+len(sep) < len(s) {
			s = s[idx+len(sep):]
		}
	}
	s = strings.TrimSpace(s)
	if isIdentifierToken(s) {
		return s
	}
	return ""
}

// assignUniversalParentSyms populates ParentSym for methods/functions nested inside a class/struct/interface/enum.
func assignUniversalParentSyms(syms []SymbolDecl) {
	for i := range syms {
		if syms[i].ParentSym != "" {
			continue
		}
		if syms[i].Kind == "class" || syms[i].Kind == "struct" || syms[i].Kind == "interface" || syms[i].Kind == "enum" {
			continue
		}
		bestSpan := 1 << 30
		bestParent := ""
		for j := range syms {
			if i == j {
				continue
			}
			k := syms[j].Kind
			if k != "class" && k != "struct" && k != "interface" && k != "enum" {
				continue
			}
			if syms[j].StartLine <= syms[i].StartLine && syms[i].EndLine <= syms[j].EndLine {
				span := syms[j].EndLine - syms[j].StartLine
				if span < bestSpan {
					bestSpan = span
					bestParent = syms[j].Name
				}
			}
		}
		if bestParent != "" {
			syms[i].ParentSym = bestParent
			if syms[i].Kind == "func" || syms[i].Kind == "function" {
				syms[i].Kind = "method"
			}
		}
	}
}

// buildEnclosingContainerIdx maps each symbol index to its innermost enclosing class/struct/interface/enum index (-1 if none).
func buildEnclosingContainerIdx(syms []SymbolDecl) []int16 {
	out := make([]int16, len(syms))
	for i := range out {
		out[i] = -1
	}
	var containers []int
	for i, s := range syms {
		if s.Kind == "class" || s.Kind == "struct" || s.Kind == "interface" || s.Kind == "enum" {
			containers = append(containers, i)
		}
	}
	if len(containers) == 0 {
		return out
	}
	for i, s := range syms {
		bestSpan := 1 << 30
		bestIdx := int16(-1)
		for _, ci := range containers {
			if ci == i {
				continue
			}
			c := syms[ci]
			if c.StartLine <= s.StartLine && s.EndLine <= c.EndLine {
				span := c.EndLine - c.StartLine
				if span < bestSpan {
					bestSpan = span
					bestIdx = int16(ci)
				}
			}
		}
		out[i] = bestIdx
	}
	return out
}

func hasUniversalProdSignalBytes(src []byte) bool {
	return bytes.Contains(src, []byte("CURLOPT_SSL_VERIFYPEER")) ||
		bytes.Contains(src, []byte("ServerCertificateCustomValidationCallback")) ||
		bytes.Contains(src, []byte("VERIFY_NONE")) ||
		bytes.Contains(src, []byte("ALLOW_ALL_HOSTNAME_VERIFIER")) ||
		bytes.Contains(src, []byte("X509TrustManager")) ||
		bytes.Contains(src, []byte("DangerousAcceptAnyServerCertificateValidator")) ||
		(bytes.Contains(src, []byte("=>")) && (bytes.Contains(src, []byte("verify")) || bytes.Contains(src, []byte("Verify")) || bytes.Contains(src, []byte("VERIFY"))))
}

func hasUniversalTestAttrBytes(src []byte) bool {
	return bytes.Contains(src, []byte("@Test")) ||
		bytes.Contains(src, []byte("@ParameterizedTest")) ||
		bytes.Contains(src, []byte("[Fact")) ||
		bytes.Contains(src, []byte("[Theory")) ||
		bytes.Contains(src, []byte("[Test")) ||
		bytes.Contains(src, []byte("[UnityTest"))
}
