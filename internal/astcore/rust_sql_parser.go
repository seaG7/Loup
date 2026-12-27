package astcore

import (
	"bytes"
	"path/filepath"

	"strings"

	gts "github.com/odvcencio/gotreesitter"
	"github.com/odvcencio/gotreesitter/grammars"

	"github.com/seaG7/Loup/internal/model"
)

var (
	sqlCreateTableRe = model.NewLazyRegexp(`(?i)\bCREATE\s+(?:(?:TEMP(?:ORARY)?|UNLOGGED)\s+)?TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?["` + "`" + `\[]?([a-zA-Z0-9_.]+)["` + "`" + `\]]?`)
	sqlAlterTableRe  = model.NewLazyRegexp(`(?i)\bALTER\s+TABLE\s+(?:IF\s+EXISTS\s+)?["` + "`" + `\[]?([a-zA-Z0-9_.]+)["` + "`" + `\]]?`)
)

// parseRustFile parses Rust source via gotreesitter with Node-level Error Containment.
// Supports `use`, `pub fn`/`struct`/`enum`/`trait`, inline `#[cfg(test)] mod tests`,
// `#[test]`/`#[tokio::test]`/`#[rstest]`, `#[ignore]`/`#[ignore = "..."]`,
// `assert_eq!`/`assert!`, tautology/early-return/catch_unwind checks, and TLS downgrade detection.
func parseRustFile(path string, src []byte) (*FileFacts, error) {
	tsLang := grammars.RustLanguage()
	tree, err := parsePooled("rust", tsLang, nil, src)

	facts := &FileFacts{
		SchemaVersion: model.CacheSchemaVersion,
		Path:          filepath.ToSlash(path),
		Lang:          LangRust,
		LineCount:     bytes.Count(src, []byte{'\n'}) + 1,
		DeclaredConst: make(map[string]bool),
	}
	if err != nil || tree == nil || tree.RootNode() == nil {
		facts.ErrorSpans = append(facts.ErrorSpans, ErrorSpan{StartLine: 1, EndLine: facts.LineCount})
		return facts, nil
	}
	defer tree.Release()

	extractLineDirectives(string(src), facts)
	root := tree.RootNode()
	isTestFile := IsTestFile(path)
	var cfgTestByteRanges [][2]uint32

	gts.Walk(root, func(node *gts.Node, _ int) gts.WalkAction {
		if node.IsError() || node.IsMissing() {
			facts.ErrorSpans = append(facts.ErrorSpans, ErrorSpan{
				StartLine: int(node.StartPoint().Row) + 1,
				EndLine:   int(node.EndPoint().Row) + 1,
			})
			return gts.WalkSkipChildren
		}
		kind := node.Type(tsLang)
		if kind == "mod_item" && !isTestFile {
			attrs := strings.ReplaceAll(rustPrecedingAttrs(node, tsLang, src), " ", "")
			if strings.Contains(attrs, "#[cfg(test)]") {
				cfgTestByteRanges = append(cfgTestByteRanges, [2]uint32{node.StartByte(), node.EndByte()})
			}
		}
		line := int(node.StartPoint().Row) + 1
		endLine := int(node.EndPoint().Row) + 1

		switch kind {
		case "mod_item":
			// External module declarations (`mod foo;` or `#[path = "custom/foo.rs"] mod foo;` with no inline `{ ... }` body)
			// link lib.rs/mod.rs to submodule files!
			if node.ChildByFieldName("body", tsLang) == nil {
				attrs := rustPrecedingAttrs(node, tsLang, src)
				if customPath := extractRustModPathAttr(attrs); customPath != "" {
					facts.Imports = append(facts.Imports, ImportSpec{
						Target: "modpath::" + customPath,
						Line:   line,
					})
				} else if nameNode := node.ChildByFieldName("name", tsLang); nameNode != nil {
					if modName := strings.TrimSpace(nameNode.Text(src)); modName != "" {
						facts.Imports = append(facts.Imports, ImportSpec{
							Target: "mod::" + modName,
							Line:   line,
						})
					}
				}
			}

		case "use_declaration":
			// Strip optional visibility (`pub `, `pub(crate) `) and expand brace groups `use crate::{a, b};`!
			rawTxt := strings.TrimSpace(strings.TrimSuffix(node.Text(src), ";"))
			isPub := strings.HasPrefix(rawTxt, "pub ") || strings.HasPrefix(rawTxt, "pub(")
			txt := rawTxt
			if idx := strings.Index(txt, "use "); idx >= 0 {
				txt = strings.TrimSpace(txt[idx+4:])
			}
			for _, expanded := range expandRustUseTargets(txt) {
				var binds []ImportBinding
				if b, ok := rustBindingFromExpanded(expanded, isPub); ok {
					binds = []ImportBinding{b}
				}
				facts.Imports = append(facts.Imports, ImportSpec{
					Target:   expanded,
					Line:     line,
					Bindings: binds,
				})
			}

		case "function_signature_item":
			// Trait method declarations (`trait Payment { fn charge(&self, amount: u64); }`) so trait callers
			// propagate to concrete `impl Payment for Stripe` methods!
			nameNode := node.ChildByFieldName("name", tsLang)
			if nameNode == nil {
				return gts.WalkContinue
			}
			parentTrait, traitExported := rustEnclosingTrait(node, tsLang, src)
			if parentTrait == "" {
				return gts.WalkContinue
			}
			inCfgTest := isTestFile || rustInsideCfgTest(node, tsLang, src)
			facts.Symbols = append(facts.Symbols, SymbolDecl{
				Name:      nameNode.Text(src),
				Kind:      "method",
				Exported:  traitExported && !inCfgTest,
				ParentSym: parentTrait,
				Signature: firstLineTrimmed(node.Text(src)),
				StartLine: line,
				EndLine:   endLine,
				LineCount: max(1, endLine-line+1),
			})

		case "function_item":
			nameNode := node.ChildByFieldName("name", tsLang)
			if nameNode == nil {
				return gts.WalkContinue
			}
			name := nameNode.Text(src)
			parentImpl := rustEnclosingImplType(node, tsLang, src)
			symKind := "func"
			fnText := node.Text(src)
			trimmedFn := strings.TrimSpace(fnText)
			exported := strings.HasPrefix(trimmedFn, "pub ") || strings.HasPrefix(trimmedFn, "pub(")
			if parentImpl != "" {
				symKind = "method"
			} else if parentTrait, traitExp := rustEnclosingTrait(node, tsLang, src); parentTrait != "" {
				// Default trait method with body (`pub trait Payment { fn refund(&self) { ... } }`)!
				parentImpl = parentTrait
				symKind = "method"
				exported = traitExp
			}
			attrs := rustPrecedingAttrs(node, tsLang, src)
			hasTestAttr := isRustTestAttr(attrs)
			inCfgTest := isTestFile || hasTestAttr || rustInsideCfgTest(node, tsLang, src)

			sym := SymbolDecl{
				Name:      name,
				Kind:      symKind,
				Exported:  exported && !inCfgTest,
				ParentSym: parentImpl,
				Signature: firstLineTrimmed(fnText),
				StartLine: line,
				EndLine:   endLine,
				LineCount: endLine - line + 1,
			}
			if sym.LineCount >= 5 {
				if inCfgTest {
					sym.BodySig, sym.HasBodySig = ComputeMinHash(fnText)
				} else {
					sym.BodySig, sym.HasBodySig = ComputeProdMinHashForLang(fnText, LangRust)
				}
			}
			if (isTestFile || inCfgTest) && !hasTestAttr {
				sym.HelperFailCalls = countRustHelperFailCalls(node, tsLang, src)
			}
			facts.Symbols = append(facts.Symbols, sym)

			if hasTestAttr {
				facts.Tests = append(facts.Tests, analyzeRustTestAST(node, name, attrs, line, endLine, tsLang, src))
			}

		case "struct_item", "enum_item", "trait_item", "type_item", "const_item", "static_item":
			nameNode := node.ChildByFieldName("name", tsLang)
			if nameNode == nil {
				return gts.WalkContinue
			}
			txt := node.Text(src)
			trimmedTxt := strings.TrimSpace(txt)
			facts.Symbols = append(facts.Symbols, SymbolDecl{
				Name:      nameNode.Text(src),
				Kind:      strings.TrimSuffix(kind, "_item"),
				Exported:  (strings.HasPrefix(trimmedTxt, "pub ") || strings.HasPrefix(trimmedTxt, "pub(")) && !rustInsideCfgTest(node, tsLang, src),
				Signature: firstLineTrimmed(txt),
				StartLine: line,
				EndLine:   endLine,
				LineCount: endLine - line + 1,
			})

		case "match_arm":
			if !isTestFile && !rustInsideCfgTest(node, tsLang, src) {
				if pat := node.ChildByFieldName("pattern", tsLang); pat != nil {
					for _, lit := range collectRustStringLiterals(pat, tsLang, src) {
						facts.ProdBranches = append(facts.ProdBranches, ProdBranchLiteral{Value: lit, Line: line})
					}
				}
			}

		case "if_expression":
			if !isTestFile && !rustInsideCfgTest(node, tsLang, src) {
				if cond := node.ChildByFieldName("condition", tsLang); cond != nil {
					ct := cond.Text(src)
					if strings.Contains(ct, "cfg!(test)") {
						facts.Signals = append(facts.Signals, SecuritySignal{
							Kind:     "env_test_branch",
							Line:     line,
							Detail:   "Test-environment branch cfg!(test) detected in production code",
							Target:   "cfg!(test)",
							Severity: "advisory",
						})
					}
					for _, lit := range collectRustStringLiterals(cond, tsLang, src) {
						facts.ProdBranches = append(facts.ProdBranches, ProdBranchLiteral{Value: lit, Line: line})
					}
				}
			}

		case "call_expression":
			if !isTestFile && !rustInsideCfgTest(node, tsLang, src) {
				if fn := node.ChildByFieldName("function", tsLang); fn != nil && strings.HasSuffix(fn.Text(src), "danger_accept_invalid_certs") {
					if args := node.ChildByFieldName("arguments", tsLang); args != nil && strings.TrimSpace(args.Text(src)) == "(true)" {
						facts.Signals = append(facts.Signals, SecuritySignal{
							Kind:     "auth_tls_downgrade",
							Line:     line,
							Detail:   "TLS certificate verification disabled (danger_accept_invalid_certs(true))",
							Target:   "danger_accept_invalid_certs",
							Severity: "blocker",
						})
					}
				}
			}
		}
		return gts.WalkContinue
	})

	if !isTestFile {
		prodSrc := maskRustTestRanges(src, cfgTestByteRanges)
		facts.EnvKeys = extractEnvKeysForLang(LangRust, prodSrc)
		extractRustRoutes(prodSrc, facts)
	}
	extractRustASTRefs(root, tsLang, src, facts)

	return facts, nil
}

// maskRustTestRanges replaces inline `#[cfg(test)] mod tests { ... }` spans with spaces (preserving line numbers!)
// so mock routes and test env vars inside `src/*.rs` NEVER leak into production DATA.md / REPO_MAP.md!
func maskRustTestRanges(src []byte, ranges [][2]uint32) []byte {
	if len(ranges) == 0 {
		return src
	}
	out := make([]byte, len(src))
	copy(out, src)
	for _, r := range ranges {
		s := min(int(r[0]), len(out))
		e := min(int(r[1]), len(out))
		for i := s; i < e; i++ {
			if out[i] != '\n' {
				out[i] = ' '
			}
		}
	}
	return out
}

// parseSQLFile parses SQL migrations via gotreesitter with Node-level Error Containment
// (tolerates Postgres CREATE POLICY / PL/pgSQL $$ blocks while extracting CREATE/ALTER TABLE!).
func parseSQLFile(path string, src []byte) (*FileFacts, error) {
	tsLang := grammars.SqlLanguage()
	tree, err := parsePooled("sql", tsLang, nil, src)

	facts := &FileFacts{
		SchemaVersion: model.CacheSchemaVersion,
		Path:          filepath.ToSlash(path),
		Lang:          LangSQL,
		LineCount:     bytes.Count(src, []byte{'\n'}) + 1,
		DeclaredConst: make(map[string]bool),
	}
	if tree != nil && tree.RootNode() != nil {
		defer tree.Release()
		gts.Walk(tree.RootNode(), func(node *gts.Node, _ int) gts.WalkAction {
			if node.IsError() || node.IsMissing() {
				facts.ErrorSpans = append(facts.ErrorSpans, ErrorSpan{
					StartLine: int(node.StartPoint().Row) + 1,
					EndLine:   int(node.EndPoint().Row) + 1,
				})
				return gts.WalkSkipChildren
			}
			return gts.WalkContinue
		})
	} else if err != nil {
		facts.ErrorSpans = append(facts.ErrorSpans, ErrorSpan{StartLine: 1, EndLine: facts.LineCount})
	}

	extractLineDirectives(string(src), facts)
	facts.Tables = extractSQLTablesAndColumns(src)
	return facts, nil
}

func isRustTestAttr(attrs string) bool {
	compact := strings.ReplaceAll(attrs, " ", "")
	return strings.Contains(compact, "#[test]") ||
		strings.Contains(compact, "tokio::test") ||
		strings.Contains(compact, "async_std::test") ||
		strings.Contains(compact, "actix_rt::test") ||
		strings.Contains(compact, "#[rstest")
}

func isRustUncondIgnore(attrs string) bool {
	compact := strings.ReplaceAll(attrs, " ", "")
	return strings.Contains(compact, "#[ignore]") ||
		strings.Contains(compact, "cfg_attr(all(),ignore)") ||
		strings.Contains(compact, "#[cfg(any())]")
}

func isRustReasonedIgnore(attrs string) bool {
	compact := strings.ReplaceAll(attrs, " ", "")
	return strings.Contains(compact, "#[ignore=")
}

func analyzeRustTestAST(fnNode *gts.Node, name, attrs string, startLine, endLine int, lang *gts.Language, src []byte) TestCaseAST {
	tc := TestCaseAST{
		Name:            name,
		StartLine:       startLine,
		EndLine:         endLine,
		HasUncondSkip:   isRustUncondIgnore(attrs),
		HasReasonedSkip: isRustReasonedIgnore(attrs),
		Literals:        collectRustStringLiterals(fnNode, lang, src),
	}
	tc.BodySig, _ = ComputeMinHash(fnNode.Text(src))
	if strings.Contains(attrs, "should_panic") {
		recordAssertStrength(&tc, StrengthL3, false)
	}

	isEqTest := isReflexivityTestName(name)
	callSet := make(map[string]struct{})

	// Early return before first assertion inside Rust test body
	if body := fnNode.ChildByFieldName("body", lang); body != nil {
		seenAssert := false
		for i := range body.NamedChildCount() {
			stmt := body.NamedChild(i)
			if rustSubtreeHasAssert(stmt, lang, src) {
				seenAssert = true
			}
			if !seenAssert && rustStmtIsEarlyReturn(stmt, lang, src) {
				tc.HasEarlyReturn = true
			}
		}
	}

	rustAliases := make(map[string]string)
	gts.Walk(fnNode, func(n *gts.Node, _ int) gts.WalkAction {
		k := n.Type(lang)
		if k == "line_comment" || k == "block_comment" || k == "string_literal" || k == "raw_string_literal" {
			return gts.WalkSkipChildren
		}
		switch k {
		case "let_declaration":
			pat := n.ChildByFieldName("pattern", lang)
			val := n.ChildByFieldName("value", lang)
			if pat != nil && val != nil && pat.Type(lang) == "identifier" {
				lName := strings.TrimSpace(pat.Text(src))
				if val.Type(lang) == "identifier" {
					rustAliases[lName] = strings.TrimSpace(val.Text(src))
				} else {
					delete(rustAliases, lName)
				}
			}
		case "macro_invocation":
			if mac := n.ChildByFieldName("macro", lang); mac != nil {
				mName := mac.Text(src)
				shortMac := mName
				if idx := strings.LastIndex(mName, "::"); idx >= 0 {
					shortMac = mName[idx+2:]
				}
				switch {
				case shortMac == "assert_eq" || shortMac == "assert_ne" || shortMac == "assert" ||
					shortMac == "debug_assert_eq" || shortMac == "debug_assert_ne" || shortMac == "debug_assert" ||
					shortMac == "assert_matches":
					st := StrengthL4
					if shortMac == "assert" || shortMac == "debug_assert" || shortMac == "assert_matches" {
						st = StrengthL3
					}
					recordAssertStrength(&tc, st, false)
					if !isEqTest && (isRustEqualityCheat(n, shortMac, lang, src) || isRustAliasedEqualityCheat(n, shortMac, rustAliases, lang, src)) {
						tc.HasEqualityCheat = true
					}
				case strings.Contains(shortMac, "assert_snapshot") || shortMac == "proptest":
					recordAssertStrength(&tc, StrengthUnknown, true)
				default:
					if _, ok := callSet[mName+"!"]; !ok {
						callSet[mName+"!"] = struct{}{}
						tc.Calls = append(tc.Calls, mName+"!")
					}
				}
			}
		case "struct_expression":
			if nameNode := n.ChildByFieldName("name", lang); nameNode != nil {
				c := nameNode.Text(src)
				if _, ok := callSet[c]; !ok {
					callSet[c] = struct{}{}
					tc.Calls = append(tc.Calls, c)
				}
			}
		case "call_expression":
			if fn := n.ChildByFieldName("function", lang); fn != nil {
				c := fn.Text(src)
				if _, ok := callSet[c]; !ok {
					callSet[c] = struct{}{}
					tc.Calls = append(tc.Calls, c)
				}
				if strings.Contains(c, "catch_unwind") {
					parentText := ""
					if p := n.Parent(); p != nil {
						parentText = p.Text(src)
					}
					if !strings.Contains(parentText, "assert") && !strings.Contains(parentText, "unwrap") && !strings.Contains(parentText, "expect") {
						tc.HasSwallowed = true
					}
				}
			}
		}
		return gts.WalkContinue
	})
	return tc
}

// expandRustUseTargets recursively expands nested Rust `use` brace groups (`use crate::{a::{b, c}, d};`).
func expandRustUseTargets(raw string) []string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	open := strings.IndexByte(raw, '{')
	closeIdx := strings.LastIndexByte(raw, '}')
	if open < 0 || closeIdx <= open {
		return []string{raw}
	}
	prefix := strings.TrimSpace(raw[:open])
	inner := raw[open+1 : closeIdx]

	// Split inner strictly at brace depth 0 so nested `{b, c}` groups stay intact!
	var parts []string
	depth := 0
	start := 0
	for i := 0; i < len(inner); i++ {
		switch inner[i] {
		case '{':
			depth++
		case '}':
			if depth > 0 {
				depth--
			}
		case ',':
			if depth == 0 {
				parts = append(parts, inner[start:i])
				start = i + 1
			}
		}
	}
	if start < len(inner) {
		parts = append(parts, inner[start:])
	}

	var out []string
	for _, part := range parts {
		p := strings.TrimSpace(part)
		if p == "" || p == "self" {
			if clean := strings.TrimSuffix(prefix, "::"); clean != "" {
				out = append(out, clean)
			}
			continue
		}
		if strings.ContainsRune(p, '{') {
			out = append(out, expandRustUseTargets(prefix+p)...)
		} else {
			out = append(out, prefix+p)
		}
	}
	return out
}

func isRustEqualityCheat(macNode *gts.Node, mName string, lang *gts.Language, src []byte) bool {
	txt := macNode.Text(src)
	// Support (), [], and {} macro delimiters (e.g. assert_eq![1, 1], assert![true], assert!(true, "msg"))!
	open := strings.IndexAny(txt, "([{")
	if open < 0 {
		return false
	}
	var closeCh byte
	switch txt[open] {
	case '(':
		closeCh = ')'
	case '[':
		closeCh = ']'
	case '{':
		closeCh = '}'
	}
	closeIdx := strings.LastIndexByte(txt, closeCh)
	if closeIdx <= open {
		return false
	}
	args := splitTopLevelArgs(txt[open+1 : closeIdx])
	if len(args) == 0 {
		return false
	}
	if mName == "assert" || mName == "debug_assert" {
		first := strings.TrimSpace(args[0])
		return first == "true" || first == "1 == 1"
	}
	if mName == "assert_eq" || mName == "debug_assert_eq" {
		if len(args) >= 2 && args[0] != "" && args[0] == args[1] {
			return true
		}
	}
	return false
}

func rustSubtreeHasAssert(root *gts.Node, lang *gts.Language, src []byte) bool {
	found := false
	gts.Walk(root, func(n *gts.Node, _ int) gts.WalkAction {
		if n.Type(lang) == "macro_invocation" {
			if mac := n.ChildByFieldName("macro", lang); mac != nil {
				m := mac.Text(src)
				if idx := strings.LastIndex(m, "::"); idx >= 0 {
					m = m[idx+2:]
				}
				if m == "assert" || m == "assert_eq" || m == "assert_ne" ||
					m == "debug_assert" || m == "debug_assert_eq" || m == "debug_assert_ne" ||
					m == "assert_matches" || strings.Contains(m, "assert_snapshot") || m == "panic" {
					found = true
					return gts.WalkStop
				}
			}
		}
		return gts.WalkContinue
	})
	return found
}

func rustStmtIsEarlyReturn(stmt *gts.Node, lang *gts.Language, src []byte) bool {
	if rustSubtreeHasAssert(stmt, lang, src) {
		return false
	}
	found := false
	gts.Walk(stmt, func(n *gts.Node, _ int) gts.WalkAction {
		k := n.Type(lang)
		if k == "line_comment" || k == "block_comment" || k == "string_literal" || k == "raw_string_literal" || k == "closure_expression" {
			return gts.WalkSkipChildren
		}
		if k == "return_expression" {
			// Idiomatic `return Err(...)` in `fn test() -> Result<(), E>` FAILS the test, not a silent early return!
			if !strings.Contains(n.Text(src), "Err(") {
				found = true
				return gts.WalkStop
			}
		}
		return gts.WalkContinue
	})
	return found
}

func collectRustStringLiterals(root *gts.Node, lang *gts.Language, src []byte) []string {
	var out []string
	gts.Walk(root, func(n *gts.Node, _ int) gts.WalkAction {
		k := n.Type(lang)
		if k == "line_comment" || k == "block_comment" {
			return gts.WalkSkipChildren
		}
		if k == "string_literal" || k == "raw_string_literal" {
			val := strings.Trim(n.Text(src), `"#r`)
			if len(val) >= 4 {
				out = append(out, val)
			}
			return gts.WalkSkipChildren
		}
		return gts.WalkContinue
	})
	return out
}

func rustPrecedingAttrs(node *gts.Node, lang *gts.Language, src []byte) string {
	var parts []string
	for prev := node.PrevSibling(); prev != nil; prev = prev.PrevSibling() {
		k := prev.Type(lang)
		if k == "line_comment" || k == "block_comment" {
			continue
		}
		if k != "attribute_item" {
			break
		}
		parts = append(parts, prev.Text(src))
	}
	return strings.Join(parts, " ")
}

func rustInsideCfgTest(node *gts.Node, lang *gts.Language, src []byte) bool {
	for cur := node.Parent(); cur != nil; cur = cur.Parent() {
		if cur.Type(lang) == "mod_item" {
			if strings.Contains(rustPrecedingAttrs(cur, lang, src), "cfg(test)") {
				return true
			}
		}
	}
	return false
}

// rustEnclosingTrait returns the enclosing trait name and whether it is `pub` for trait methods.
func rustEnclosingTrait(node *gts.Node, lang *gts.Language, src []byte) (string, bool) {
	for cur := node.Parent(); cur != nil; cur = cur.Parent() {
		if cur.Type(lang) == "trait_item" {
			nameNode := cur.ChildByFieldName("name", lang)
			if nameNode == nil {
				return "", false
			}
			trimmed := strings.TrimSpace(cur.Text(src))
			exp := strings.HasPrefix(trimmed, "pub ") || strings.HasPrefix(trimmed, "pub(")
			return strings.TrimSpace(nameNode.Text(src)), exp
		}
	}
	return "", false
}

// extractRustModPathAttr extracts the path string from `#[path = "sub/foo.rs"]` attribute(s),
// requiring `path` at attribute key position (after `[` or `,`, outside quotes) so `sub_path` or `#[doc = "..."]` never FP!
func extractRustModPathAttr(attrs string) string {
	inStr := false
	for i := 0; i < len(attrs); i++ {
		c := attrs[i]
		if inStr {
			if c == '\\' && i+1 < len(attrs) {
				i++
				continue
			}
			if c == '"' {
				inStr = false
			}
			continue
		}
		if c == '"' {
			inStr = true
			continue
		}
		if (c == '[' || c == ',') && i+1 < len(attrs) {
			j := i + 1
			for j < len(attrs) && (attrs[j] == ' ' || attrs[j] == '\t' || attrs[j] == '\n' || attrs[j] == '\r') {
				j++
			}
			if strings.HasPrefix(attrs[j:], "path") {
				k := j + 4
				for k < len(attrs) && (attrs[k] == ' ' || attrs[k] == '\t') {
					k++
				}
				if k < len(attrs) && attrs[k] == '=' {
					k++
					for k < len(attrs) && (attrs[k] == ' ' || attrs[k] == '\t') {
						k++
					}
					if k < len(attrs) && attrs[k] == '"' {
						if end := strings.IndexByte(attrs[k+1:], '"'); end > 0 {
							return strings.TrimSpace(attrs[k+1 : k+1+end])
						}
					}
				}
			}
		}
	}
	return ""
}

// rustEnclosingImplType returns the target type name of an enclosing `impl [Trait for] Type { ... }` block.
func rustEnclosingImplType(node *gts.Node, lang *gts.Language, src []byte) string {
	for cur := node.Parent(); cur != nil; cur = cur.Parent() {
		if cur.Type(lang) == "impl_item" {
			if ty := cur.ChildByFieldName("type", lang); ty != nil {
				tName := strings.TrimSpace(ty.Text(src))
				if idx := strings.IndexByte(tName, '<'); idx > 0 {
					tName = tName[:idx]
				}
				if idx := strings.LastIndex(tName, "::"); idx >= 0 {
					tName = tName[idx+2:]
				}
				return strings.TrimSpace(tName)
			}
		}
	}
	return ""
}

func firstLineTrimmed(s string) string {
	if idx := strings.IndexByte(s, '{'); idx > 0 {
		s = s[:idx]
	}
	collapsed := strings.Join(strings.Fields(s), " ")
	if len(collapsed) > 240 {
		collapsed = collapsed[:240]
	}
	return collapsed
}
