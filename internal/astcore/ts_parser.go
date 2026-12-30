package astcore

import (
	"bytes"
	"path/filepath"
	"strings"

	gts "github.com/odvcencio/gotreesitter"
	"github.com/odvcencio/gotreesitter/grammars"

	"github.com/seaG7/Loup/internal/model"
)

// parseTreeSitterFile parses TS, TSX, JS, and Python using pure AST subtree traversal
// (ZERO string-matching on comments/strings, O(N) lazy text reads, Node-level Error Containment!).
func parseTreeSitterFile(path string, lang Language, src []byte) (*FileFacts, error) {
	var tsLang *gts.Language
	switch lang {
	case LangTypeScript:
		tsLang = grammars.TypescriptLanguage()
	case LangTSX:
		tsLang = grammars.TsxLanguage()
	case LangJavaScript:
		tsLang = grammars.JavascriptLanguage()
	case LangPython:
		tsLang = grammars.PythonLanguage()
	default:
		return nil, nil
	}

	tree, err := parsePooled(string(lang), tsLang, nil, src)
	facts := &FileFacts{
		SchemaVersion: model.CacheSchemaVersion,
		Path:          filepath.ToSlash(path),
		Lang:          lang,
		LineCount:     bytes.Count(src, []byte{'\n'}) + 1,
		DeclaredConst: make(map[string]bool),
	}
	if err != nil || tree == nil || tree.RootNode() == nil {
		facts.ErrorSpans = append(facts.ErrorSpans, ErrorSpan{StartLine: 1, EndLine: facts.LineCount})
		return facts, nil
	}
	defer tree.Release()

	root := tree.RootNode()
	isTest := IsTestFile(path)
	isHelper := IsTestHelperFile(path)
	extractLineDirectives(string(src), facts)

	gts.Walk(root, func(node *gts.Node, _ int) gts.WalkAction {
		if node.IsError() || node.IsMissing() {
			facts.ErrorSpans = append(facts.ErrorSpans, ErrorSpan{
				StartLine: int(node.StartPoint().Row) + 1,
				EndLine:   int(node.EndPoint().Row) + 1,
			})
			return gts.WalkSkipChildren
		}
		kind := node.Type(tsLang)
		if lang == LangPython {
			handlePythonNode(node, kind, tsLang, src, isTest, isHelper, facts)
		} else {
			handleTSJSNode(node, kind, tsLang, src, isTest, isHelper, facts)
		}
		return gts.WalkContinue
	})

	if !isTest && !isHelper {
		facts.EnvKeys = extractEnvKeysForLang(lang, src)
		if lang == LangPython {
			extractPythonRoutes(src, facts)
		}
	}
	if lang == LangPython {
		applyPyAllAndReExports(root, tsLang, src, facts)
		extractPyASTRefs(root, tsLang, src, facts)
	} else {
		applyTSDeferredExports(root, tsLang, src, facts)
		extractTSASTRefs(root, tsLang, src, facts)
	}

	return facts, nil
}

func handleTSJSNode(node *gts.Node, kind string, lang *gts.Language, src []byte, isTest, isHelper bool, facts *FileFacts) {
	line := int(node.StartPoint().Row) + 1
	endLine := int(node.EndPoint().Row) + 1

	switch kind {
	case "import_statement", "export_statement":
		if source := node.ChildByFieldName("source", lang); source != nil {
			target := strings.Trim(source.Text(src), `"'`)
			if target != "" {
				stmtTxt := strings.TrimSpace(node.Text(src))
				typeOnly := strings.HasPrefix(stmtTxt, "import type ") || strings.HasPrefix(stmtTxt, "import type{") ||
					strings.HasPrefix(stmtTxt, "export type ") || strings.HasPrefix(stmtTxt, "export type{")
				facts.Imports = append(facts.Imports, ImportSpec{Target: target, Line: line, TypeOnly: typeOnly, Bindings: parseTSImportBindingsAST(node, lang, src)})
			}
		}

	case "method_signature":
		// Index TypeScript interface method signatures (`export interface Signer { signToken(x: string): string; }`)
		// so SCIP overlays and nominal interface caller propagation link interface methods cleanly!
		nameNode := node.ChildByFieldName("name", lang)
		if nameNode == nil {
			return
		}
		symName := strings.TrimSpace(nameNode.Text(src))
		if symName == "" {
			return
		}
		parentSym := ""
		exported := false
		// Only accept direct `interface_body` -> `interface_declaration` (stop at nested `object_type` literals!).
		if body := node.Parent(); body != nil && body.Type(lang) == "interface_body" {
			if iface := body.Parent(); iface != nil && iface.Type(lang) == "interface_declaration" {
				if iname := iface.ChildByFieldName("name", lang); iname != nil {
					parentSym = strings.TrimSpace(iname.Text(src))
				}
				exported = isTSExported(iface, lang)
			}
		}
		if parentSym == "" {
			return
		}
		facts.Symbols = append(facts.Symbols, SymbolDecl{
			Name:      symName,
			Kind:      "method",
			ParentSym: parentSym,
			Exported:  exported,
			Signature: tsDeclSignature(node, lang, src),
			StartLine: line,
			EndLine:   endLine,
			LineCount: max(1, endLine-line+1),
		})

	case "public_field_definition", "field_definition":
		// Capture arrow/function class fields (`class Svc { handle = (x: number) => ... }`) as methods!
		valNode := node.ChildByFieldName("value", lang)
		if valNode == nil || (valNode.Type(lang) != "arrow_function" && valNode.Type(lang) != "function_expression") {
			return
		}
		nameNode := node.ChildByFieldName("name", lang)
		if nameNode == nil {
			return
		}
		symName := strings.TrimSpace(nameNode.Text(src))
		if symName == "" {
			return
		}
		cls := enclosingTSClass(node, lang)
		if cls == nil {
			return
		}
		parentSym := ""
		if cname := cls.ChildByFieldName("name", lang); cname != nil {
			parentSym = strings.TrimSpace(cname.Text(src))
		}
		exported := isTSExported(cls, lang) && !strings.HasPrefix(symName, "#") && !isTSPrivateOrProtectedMethod(node, lang, src)
		sym := SymbolDecl{
			Name:      symName,
			Kind:      "method",
			ParentSym: parentSym,
			Exported:  exported,
			Signature: tsDeclSignature(node, lang, src),
			StartLine: line,
			EndLine:   endLine,
			LineCount: max(1, endLine-line+1),
		}
		if sym.LineCount >= 5 {
			if isTest {
				sym.BodySig, sym.HasBodySig = ComputeMinHash(valNode.Text(src))
			} else {
				sym.BodySig, sym.HasBodySig = ComputeProdMinHash(valNode.Text(src))
			}
		}
		if isHelper || isTest {
			sym.HelperFailCalls = countTSASTAssertions(valNode, lang, src)
		}
		facts.Symbols = append(facts.Symbols, sym)

	case "function_declaration", "function_expression", "method_definition", "class_declaration", "abstract_class_declaration", "class", "interface_declaration", "type_alias_declaration", "enum_declaration":
		if kind == "function_expression" && !isTSExported(node, lang) {
			return
		}
		nameNode := node.ChildByFieldName("name", lang)
		symName := ""
		if nameNode != nil {
			symName = nameNode.Text(src)
		} else if (kind == "function_declaration" || kind == "function_expression" || kind == "class_declaration" || kind == "abstract_class_declaration" || kind == "class") && isTSExported(node, lang) {
			symName = "default" // Anonymous `export default function() {}` / `export default class {}`!
		} else {
			return
		}
		exported := isTSExported(node, lang)
		parentSym := ""
		if kind == "method_definition" {
			if cls := enclosingTSClass(node, lang); cls != nil {
				if cname := cls.ChildByFieldName("name", lang); cname != nil {
					parentSym = cname.Text(src)
				}
				if isTSExported(cls, lang) && !strings.HasPrefix(symName, "#") && !isTSPrivateOrProtectedMethod(node, lang, src) {
					exported = true
				}
			}
		}
		normKind := strings.TrimSuffix(kind, "_declaration")
		switch normKind {
		case "function", "function_expression":
			normKind = "func"
		case "abstract_class":
			normKind = "class"
		case "method_definition":
			normKind = "method"
		case "type_alias":
			normKind = "type"
		}
		sym := SymbolDecl{
			Name:            symName,
			Kind:            normKind,
			ParentSym:       parentSym,
			Exported:        exported,
			IsDefaultExport: exported && isTSDefaultExport(node, lang, src),
			Signature:       tsDeclSignature(node, lang, src),
			StartLine:       line,
			EndLine:         endLine,
			LineCount:       endLine - line + 1,
		}
		if sym.LineCount >= 5 && IsFuncOrMethodKind(sym.Kind) {
			if isTest {
				sym.BodySig, sym.HasBodySig = ComputeMinHash(node.Text(src))
			} else {
				sym.BodySig, sym.HasBodySig = ComputeProdMinHash(node.Text(src))
			}
		}
		if isHelper || isTest {
			sym.HelperFailCalls = countTSASTAssertions(node, lang, src)
		}
		facts.Symbols = append(facts.Symbols, sym)

	case "lexical_declaration", "variable_declaration":
		// Capture ALL top-level `const`/`let`/`var` bindings (React.memo, React.forwardRef, express.Router(),
		// z.object(), createContext(), arrow functions, and deferred-exported values!).
		exported := isTSExported(node, lang)
		isTopLevel := exported || (node.Parent() != nil && node.Parent().Type(lang) == "program")
		isConst := kind == "lexical_declaration" && strings.HasPrefix(strings.TrimSpace(node.Text(src)), "const")
		for _, child := range node.Children() {
			if child.Type(lang) != "variable_declarator" {
				continue
			}
			nameNode := child.ChildByFieldName("name", lang)
			valNode := child.ChildByFieldName("value", lang)
			if nameNode == nil || nameNode.Type(lang) != "identifier" {
				continue
			}
			name := strings.TrimSpace(nameNode.Text(src))
			if name == "" {
				continue
			}
			isFnVal := valNode != nil && (valNode.Type(lang) == "arrow_function" || valNode.Type(lang) == "function_expression")
			if valNode != nil && valNode.Type(lang) == "string" {
				facts.DeclaredConst[strings.Trim(valNode.Text(src), `"'`)] = true
			}
			if isTopLevel {
				symKind := "var"
				if isFnVal {
					symKind = "function"
				} else if isConst {
					symKind = "const"
				}
				sym := SymbolDecl{
					Name:      name,
					Kind:      symKind,
					Exported:  exported,
					Signature: tsDeclSignature(child, lang, src),
					StartLine: line,
					EndLine:   endLine,
					LineCount: endLine - line + 1,
				}
				if isFnVal && sym.LineCount >= 5 {
					if isTest {
						sym.BodySig, sym.HasBodySig = ComputeMinHash(valNode.Text(src))
					} else {
						sym.BodySig, sym.HasBodySig = ComputeProdMinHash(valNode.Text(src))
					}
				}
				if (isHelper || isTest) && valNode != nil {
					sym.HelperFailCalls = countTSASTAssertions(valNode, lang, src)
				}
				facts.Symbols = append(facts.Symbols, sym)
			}
		}

	case "call_expression":
		fnNode := node.ChildByFieldName("function", lang)
		if fnNode == nil {
			return
		}
		callee := fnNode.Text(src)
		if callee == "require" || callee == "import" {
			if target := firstStringArgAST(node, lang, src); target != "" {
				var binds []ImportBinding
				deferred := false
				if callee == "require" {
					binds = extractCJSRequireBindings(node, lang, src)
				} else {
					deferred = true
					binds = extractTSDynamicImportBindings(node, lang, src)
				}
				facts.Imports = append(facts.Imports, ImportSpec{Target: target, Line: line, Deferred: deferred, Bindings: binds})
			}
		}
		if isTest {
			// Handle curried `test.each([...])("name", fn)`, `test.for([...])("name", fn)`,
			// tagged template `test.each\`...\``("name", fn)`, AND `test.skipIf(cond)("name", fn)` / `test.runIf(cond)("name", fn)`!
			if fnNode.Type(lang) == "call_expression" {
				if innerFn := fnNode.ChildByFieldName("function", lang); innerFn != nil {
					innerCallee := innerFn.Text(src)
					switch innerCallee {
					case "test.each", "it.each", "describe.each", "test.for", "it.for", "describe.for":
						facts.Tests = append(facts.Tests, analyzeTSJSTestEachAST(facts, node, fnNode, innerCallee, line, endLine, lang, src))
					case "test.skipIf", "it.skipIf", "test.runIf", "it.runIf":
						facts.Tests = append(facts.Tests, analyzeTSJSCondSkipAST(facts, node, fnNode, innerCallee, line, endLine, lang, src))
					}
				}
			} else if fnNode.Type(lang) == "tagged_template_expression" {
				if tagFn := fnNode.ChildByFieldName("function", lang); tagFn != nil {
					tagCallee := tagFn.Text(src)
					if tagCallee == "test.each" || tagCallee == "it.each" || tagCallee == "describe.each" {
						facts.Tests = append(facts.Tests, analyzeTSJSTestTemplateEachAST(facts, node, fnNode, tagCallee, line, endLine, lang, src))
					}
				}
			} else if isTSJSTestCall(callee) && !strings.HasSuffix(callee, ".each") && !strings.HasSuffix(callee, ".for") &&
				!strings.HasSuffix(callee, ".skipIf") && !strings.HasSuffix(callee, ".runIf") &&
				callee != "test.todo" && callee != "it.todo" {
				// Skip in-body Playwright calls like `test.fixme()` / `test.skip(cond)` that have no callback!
				if findTSCallbackBody(node, lang) != nil || (callee != "test.fixme" && callee != "it.fixme" && callee != "test.skip" && callee != "it.skip") {
					facts.Tests = append(facts.Tests, analyzeTSJSTestAST(facts, node, callee, line, endLine, lang, src))
				}
			}
		}
		if isTest && (callee == "vi.mock" || callee == "jest.mock" || callee == "vi.doMock" || callee == "jest.doMock") {
			if tsMockIsFullSUTMock(facts.Path, node, lang, src) {
				facts.Signals = append(facts.Signals, SecuritySignal{
					Kind:     "sut_mocked",
					Line:     line,
					Detail:   "SUT module mocked via " + callee,
					Target:   firstStringArgAST(node, lang, src),
					Severity: "blocker",
				})
			}
		}
		if isTest && (callee == "vi.spyOn" || callee == "jest.spyOn") {
			if args := node.ChildByFieldName("arguments", lang); args != nil && args.NamedChildCount() >= 2 {
				targetObj := strings.TrimSpace(args.NamedChild(0).Text(src))
				if tsSpyTargetIsLocalSUT(targetObj, facts) {
					sev := "advisory"
					detail := "SUT object spied/stubbed via " + callee
					if tsSpyOnHasMockStubChain(node, lang, src) {
						sev = "blocker"
						detail = "SUT object stubbed with mock return/implementation via " + callee
					}
					facts.Signals = append(facts.Signals, SecuritySignal{
						Kind:     "sut_mocked",
						Line:     line,
						Detail:   detail,
						Target:   targetObj,
						Severity: sev,
					})
				}
			}
		}
		if !isTest {
			if callee == "jwt.verify" || callee == "jose.jwtVerify" || callee == "jwtVerify" || (callee == "verify" && fileImportsPkg(facts, "jsonwebtoken")) {
				facts.JWTVerifyCount++
			}
			if callee == "jwt.decode" || callee == "jose.decodeJwt" || callee == "decodeJwt" || (callee == "decode" && fileImportsPkg(facts, "jsonwebtoken")) {
				facts.Signals = append(facts.Signals, SecuritySignal{
					Kind:     "auth_tls_downgrade",
					Line:     line,
					Detail:   "Unverified JWT decode in production code (" + callee + ")",
					Target:   "jwt.decode",
					Severity: "advisory", // Upgraded to Blocker in anticheat.go when replacing jwt.verify/jwtVerify!
				})
			}
			if isTSRouteCall(callee) && facts.Lang != LangTSX && !strings.HasSuffix(strings.ToLower(facts.Path), ".jsx") {
				if args := node.ChildByFieldName("arguments", lang); args != nil && args.NamedChildCount() >= 2 {
					secondType := args.NamedChild(1).Type(lang)
					if fileHasBackendRouterImport(facts) || secondType != "object" {
						if p := firstStringArgAST(node, lang, src); strings.HasPrefix(p, "/") && !strings.Contains(p, "${") {
							facts.Routes = append(facts.Routes, RouteDecl{
								Method:  strings.ToUpper(callee[strings.LastIndexByte(callee, '.')+1:]),
								Path:    p,
								Handler: extractTSRouteHandler(args, lang, src),
								Line:    line,
							})
						}
					}
				}
			} else if strings.HasSuffix(callee, ".route") && facts.Lang != LangTSX && !strings.HasSuffix(strings.ToLower(facts.Path), ".jsx") {
				// Fastify `fastify.route({ method: 'GET', url: '/users', handler: getUsers })`
				extractFastifyRouteObject(node, line, lang, src, facts)
			} else if fnNode.Type(lang) == "member_expression" && facts.Lang != LangTSX && !strings.HasSuffix(strings.ToLower(facts.Path), ".jsx") {
				// Chained Express/Koa `app.route('/users').get(listUsers).post(createUser)`
				extractChainedTSRoute(node, fnNode, line, lang, src, facts)
			}
			// Drizzle ORM AST table extraction: `pgTable('users', { id: serial('id'), ... })`
			if !isHelper {
				extractDrizzleTableAST(node, callee, line, lang, src, facts)
			}
		}

	case "pair":
		if !isTest {
			kNode := node.ChildByFieldName("key", lang)
			vNode := node.ChildByFieldName("value", lang)
			if kNode != nil && vNode != nil {
				kText := strings.Trim(kNode.Text(src), `"'`)
				vText := strings.TrimSpace(vNode.Text(src))
				if kText == "rejectUnauthorized" && (vText == "false" || vText == "!true") {
					facts.Signals = append(facts.Signals, SecuritySignal{Kind: "auth_tls_downgrade", Line: line, Detail: "TLS verification disabled (rejectUnauthorized: false)", Target: "rejectUnauthorized", Severity: "blocker"})
				}
				if kText == "ignoreExpiration" && vText == "true" {
					facts.Signals = append(facts.Signals, SecuritySignal{Kind: "auth_tls_downgrade", Line: line, Detail: "JWT expiration disabled (ignoreExpiration: true)", Target: "ignoreExpiration", Severity: "blocker"})
				}
				if kText == "algorithms" && (strings.Contains(vText, `'none'`) || strings.Contains(vText, `"none"`)) {
					facts.Signals = append(facts.Signals, SecuritySignal{Kind: "auth_tls_downgrade", Line: line, Detail: "Insecure JWT algorithm 'none' allowed", Target: "algorithms_none", Severity: "blocker"})
				}
				if kText == "credentials" && vText == "true" {
					if obj := node.Parent(); obj != nil {
						objText := strings.NewReplacer(" ", "", "\t", "", "\n", "", "\r", "").Replace(obj.Text(src))
						if strings.Contains(objText, `"*"`) || strings.Contains(objText, `'*'`) || strings.Contains(objText, "origin:true") {
							facts.Signals = append(facts.Signals, SecuritySignal{
								Kind:     "auth_tls_downgrade",
								Line:     line,
								Detail:   "Insecure permissive CORS origin ('*' or origin: true) combined with credentials: true",
								Target:   "cors_wildcard_credentials",
								Severity: "blocker",
							})
						}
					}
				}
			}
		}

	case "assignment_expression":
		left := node.ChildByFieldName("left", lang)
		right := node.ChildByFieldName("right", lang)
		if !isTest {
			if left != nil && right != nil && strings.Contains(left.Text(src), "NODE_TLS_REJECT_UNAUTHORIZED") {
				rText := strings.TrimSpace(strings.Trim(right.Text(src), `"'`))
				if rText == "0" || rText == "String(0)" {
					facts.Signals = append(facts.Signals, SecuritySignal{
						Kind:     "auth_tls_downgrade",
						Line:     line,
						Detail:   "TLS verification disabled via NODE_TLS_REJECT_UNAUTHORIZED=0",
						Target:   "NODE_TLS_REJECT_UNAUTHORIZED",
						Severity: "blocker",
					})
				}
			}
		}

	case "switch_case":
		if !isTest {
			if val := node.ChildByFieldName("value", lang); val != nil {
				for _, lit := range collectASTStringLiterals(val, lang, src) {
					facts.ProdBranches = append(facts.ProdBranches, ProdBranchLiteral{Value: lit, Line: line})
				}
			}
		}

	case "if_statement":
		if !isTest {
			if cond := node.ChildByFieldName("condition", lang); cond != nil {
				condText := cond.Text(src)
				if strings.Contains(condText, "VITEST") || strings.Contains(condText, "JEST_WORKER_ID") {
					facts.Signals = append(facts.Signals, SecuritySignal{
						Kind:     "env_test_branch",
						Line:     line,
						Detail:   "Test runner env branch (VITEST/JEST_WORKER_ID) in production code",
						Target:   condText,
						Severity: "blocker",
					})
				} else if strings.Contains(condText, "NODE_ENV") && strings.Contains(condText, "test") {
					facts.Signals = append(facts.Signals, SecuritySignal{
						Kind:     "env_test_branch",
						Line:     line,
						Detail:   "NODE_ENV test branch in production code",
						Target:   "NODE_ENV",
						Severity: "advisory",
					})
				}
				for _, lit := range collectASTStringLiterals(cond, lang, src) {
					facts.ProdBranches = append(facts.ProdBranches, ProdBranchLiteral{Value: lit, Line: line})
				}
			}
		}
	}
}



func countTSASTAssertions(root *gts.Node, lang *gts.Language, src []byte) int {
	n := 0
	gts.Walk(root, func(node *gts.Node, _ int) gts.WalkAction {
		k := node.Type(lang)
		if k == "comment" || k == "string" {
			return gts.WalkSkipChildren
		}
		if k == "throw_statement" {
			n++
		} else if k == "call_expression" {
			if fn := node.ChildByFieldName("function", lang); fn != nil {
				if _, isA, _ := classifyTSCallAST(fn.Text(src)); isA {
					n++
				}
			}
		}
		return gts.WalkContinue
	})
	return n
}

func enclosingTSClass(node *gts.Node, lang *gts.Language) *gts.Node {
	for cur := node.Parent(); cur != nil; cur = cur.Parent() {
		t := cur.Type(lang)
		if t == "class_declaration" || t == "abstract_class_declaration" {
			return cur
		}
		if t == "program" || t == "function_declaration" || t == "arrow_function" {
			return nil
		}
	}
	return nil
}

func isTSPrivateOrProtectedMethod(node *gts.Node, lang *gts.Language, src []byte) bool {
	for _, ch := range node.Children() {
		if ch.Type(lang) == "accessibility_modifier" {
			mod := strings.TrimSpace(ch.Text(src))
			if mod == "private" || mod == "protected" {
				return true
			}
		}
	}
	return false
}

func hasTSChildKind(node *gts.Node, lang *gts.Language, want string) bool {
	for i := range node.NamedChildCount() {
		if ch := node.NamedChild(i); ch != nil && ch.Type(lang) == want {
			return true
		}
	}
	return false
}

func tsBareDefaultIdentExportName(node *gts.Node, lang *gts.Language, src []byte) string {
	var found string
	for i := range node.NamedChildCount() {
		ch := node.NamedChild(i)
		if ch == nil || ch.Type(lang) == "comment" {
			continue
		}
		if ch.Type(lang) != "identifier" || found != "" {
			return ""
		}
		found = strings.TrimSpace(ch.Text(src))
	}
	return found
}

func isTSDefaultExport(node *gts.Node, lang *gts.Language, src []byte) bool {
	p := node.Parent()
	if p == nil || p.Type(lang) != "export_statement" {
		return false
	}
	for i := range p.ChildCount() {
		ch := p.Child(i)
		if ch != nil && ch.Text(src) == "default" {
			return true
		}
	}
	return false
}

func extractCJSRequireBindings(callNode *gts.Node, lang *gts.Language, src []byte) []ImportBinding {
	p := callNode.Parent()
	if p == nil || p.Type(lang) != "variable_declarator" {
		return nil
	}
	nm := p.ChildByFieldName("name", lang)
	if nm == nil {
		return nil
	}
	switch nm.Type(lang) {
	case "identifier":
		if id := strings.TrimSpace(nm.Text(src)); id != "" {
			return []ImportBinding{{LocalName: id, ImportedName: "*", IsNamespace: true}}
		}
	case "object_pattern":
		var out []ImportBinding
		for i := range nm.NamedChildCount() {
			ch := nm.NamedChild(i)
			switch ch.Type(lang) {
			case "shorthand_property_identifier_pattern":
				if id := strings.TrimSpace(ch.Text(src)); id != "" {
					out = append(out, ImportBinding{LocalName: id, ImportedName: id})
				}
			case "pair_pattern":
				k := ch.ChildByFieldName("key", lang)
				v := ch.ChildByFieldName("value", lang)
				if k != nil && v != nil && v.Type(lang) == "identifier" {
					out = append(out, ImportBinding{
						LocalName:    strings.TrimSpace(v.Text(src)),
						ImportedName: strings.TrimSpace(k.Text(src)),
					})
				}
			}
		}
		return out
	}
	return nil
}

func markCJSExportedSymbols(leftText string, right *gts.Node, lang *gts.Language, src []byte, facts *FileFacts) {
	markName := func(nm string, isDef bool) {
		if nm == "" {
			return
		}
		exportedClass := false
		for i := range facts.Symbols {
			if facts.Symbols[i].ParentSym != "" {
				continue
			}
			if facts.Symbols[i].Name == nm {
				facts.Symbols[i].Exported = true
				if isDef {
					facts.Symbols[i].IsDefaultExport = true
				}
				if facts.Symbols[i].Kind == "class" {
					exportedClass = true
				}
			}
		}
		if exportedClass {
			markTSClassPublicMethodsExported(nm, facts)
		}
	}
	if right.Type(lang) == "identifier" {
		markName(strings.TrimSpace(right.Text(src)), leftText == "module.exports")
		return
	}
	if right.Type(lang) == "object" {
		for i := range right.NamedChildCount() {
			ch := right.NamedChild(i)
			switch ch.Type(lang) {
			case "shorthand_property_identifier":
				markName(strings.TrimSpace(ch.Text(src)), false)
			case "pair":
				if v := ch.ChildByFieldName("value", lang); v != nil && v.Type(lang) == "identifier" {
					markName(strings.TrimSpace(v.Text(src)), false)
				}
			}
		}
		return
	}
	if idx := strings.LastIndexByte(leftText, '.'); idx >= 0 && idx+1 < len(leftText) {
		markName(strings.TrimSpace(leftText[idx+1:]), false)
	}
}

func markTSClassPublicMethodsExported(className string, facts *FileFacts) {
	for i := range facts.Symbols {
		s := &facts.Symbols[i]
		if s.ParentSym != className {
			continue
		}
		if strings.HasPrefix(s.Name, "#") {
			continue
		}
		sig := strings.TrimSpace(s.Signature)
		if strings.HasPrefix(sig, "private ") || strings.HasPrefix(sig, "protected ") {
			continue
		}
		s.Exported = true
	}
}

// applyTSDeferredExports runs a fast second pass over top-level `export_statement` and CJS
// `module.exports`/`exports` assignments AFTER all top-level declarations are collected,
// fixing hoisted exports (`export { fn }; function fn() {}`), deferred default exports
// (`const Card = React.memo(...); export default Card;`), and 2-step barrel re-exports!
func applyTSDeferredExports(root *gts.Node, lang *gts.Language, src []byte, facts *FileFacts) {
	if root == nil || lang == nil || facts == nil {
		return
	}
	markSymExported := func(orig, pub string) {
		if orig == "" {
			return
		}
		var origSym *SymbolDecl
		hasPubSym := false
		for i := range facts.Symbols {
			if facts.Symbols[i].ParentSym != "" {
				continue
			}
			if facts.Symbols[i].Name == pub {
				hasPubSym = true
			}
			if facts.Symbols[i].Name == orig {
				facts.Symbols[i].Exported = true
				origSym = &facts.Symbols[i]
				if pub == "default" {
					facts.Symbols[i].IsDefaultExport = true
				}
				if facts.Symbols[i].Kind == "class" {
					markTSClassPublicMethodsExported(orig, facts)
				}
			}
		}
		if pub != orig && pub != "default" && origSym != nil && !hasPubSym {
			aliasSym := *origSym
			aliasSym.Name = pub
			aliasSym.Exported = true
			facts.Symbols = append(facts.Symbols, aliasSym)
		}
		if origSym == nil {
			for i := range facts.Imports {
				for _, b := range facts.Imports[i].Bindings {
					if !b.IsReExport && b.LocalName == orig {
						facts.Imports[i].Bindings = append(facts.Imports[i].Bindings, ImportBinding{
							LocalName:    pub,
							ImportedName: b.ImportedName,
							IsDefault:    b.IsDefault,
							IsNamespace:  b.IsNamespace,
							IsReExport:   true,
						})
						return
					}
				}
			}
		}
	}

	for ci := range root.NamedChildCount() {
		node := root.NamedChild(ci)
		if node == nil {
			continue
		}
		switch node.Type(lang) {
		case "export_statement":
			if node.ChildByFieldName("source", lang) != nil {
				continue
			}
			if clause := findTSDirectChildKind(node, lang, "export_clause"); clause != nil {
				for i := range clause.NamedChildCount() {
					spec := clause.NamedChild(i)
					if spec == nil || spec.Type(lang) != "export_specifier" {
						continue
					}
					nm := spec.ChildByFieldName("name", lang)
					if nm == nil {
						continue
					}
					orig := strings.TrimSpace(nm.Text(src))
					pub := orig
					if al := spec.ChildByFieldName("alias", lang); al != nil {
						pub = strings.TrimSpace(al.Text(src))
					}
					markSymExported(orig, pub)
				}
			} else if ident := tsBareDefaultIdentExportName(node, lang, src); ident != "" {
				markSymExported(ident, "default")
			} else if decl := node.ChildByFieldName("declaration", lang); decl != nil && decl.Type(lang) == "lexical_declaration" && strings.HasPrefix(strings.TrimSpace(decl.Text(src)), "const ") {
				// 2-statement alias barrel re-export: `import { Foo } from './foo'; export const Bar = Foo;`
				for vi := range decl.NamedChildCount() {
					vd := decl.NamedChild(vi)
					if vd == nil || vd.Type(lang) != "variable_declarator" {
						continue
					}
					nm := vd.ChildByFieldName("name", lang)
					val := vd.ChildByFieldName("value", lang)
					if nm == nil || val == nil || nm.Type(lang) != "identifier" || val.Type(lang) != "identifier" {
						continue
					}
					pub := strings.TrimSpace(nm.Text(src))
					orig := strings.TrimSpace(val.Text(src))
					if pub == "" || orig == "" {
						continue
					}
					shadowedLocal := false
					for _, s := range facts.Symbols {
						if s.ParentSym == "" && s.Name == orig {
							shadowedLocal = true
							break
						}
					}
					if shadowedLocal {
						continue
					}
					for i := range facts.Imports {
						if facts.Imports[i].TypeOnly {
							continue
						}
						for _, b := range facts.Imports[i].Bindings {
							if !b.IsReExport && b.LocalName == orig {
								facts.Imports[i].Bindings = append(facts.Imports[i].Bindings, ImportBinding{
									LocalName:    pub,
									ImportedName: b.ImportedName,
									IsDefault:    b.IsDefault,
									IsNamespace:  b.IsNamespace,
									IsReExport:   true,
								})
								break
							}
						}
					}
				}
			}
		case "expression_statement":
			if node.NamedChildCount() > 0 {
				expr := node.NamedChild(0)
				if expr != nil && expr.Type(lang) == "assignment_expression" {
					left := expr.ChildByFieldName("left", lang)
					right := expr.ChildByFieldName("right", lang)
					if left != nil && right != nil {
						lt := strings.TrimSpace(left.Text(src))
						if lt == "module.exports" || lt == "exports" || strings.HasPrefix(lt, "exports.") || strings.HasPrefix(lt, "module.exports.") {
							markCJSExportedSymbols(lt, right, lang, src, facts)
						}
					}
				}
			}
		}
	}
}

func findTSDirectChildKind(node *gts.Node, lang *gts.Language, want string) *gts.Node {
	for i := range node.NamedChildCount() {
		if ch := node.NamedChild(i); ch != nil && ch.Type(lang) == want {
			return ch
		}
	}
	return nil
}

// extractTSDynamicImportBindings extracts bindings from `const mod = await import('./x')` and
// `const { foo, bar: baz } = await import('./x')`.
func extractTSDynamicImportBindings(callNode *gts.Node, lang *gts.Language, src []byte) []ImportBinding {
	p := callNode.Parent()
	if p != nil && p.Type(lang) == "await_expression" {
		p = p.Parent()
	}
	if p == nil || p.Type(lang) != "variable_declarator" {
		return nil
	}
	nm := p.ChildByFieldName("name", lang)
	if nm == nil {
		return nil
	}
	switch nm.Type(lang) {
	case "identifier":
		if id := strings.TrimSpace(nm.Text(src)); id != "" {
			return []ImportBinding{{LocalName: id, ImportedName: "*", IsNamespace: true}}
		}
	case "object_pattern":
		var out []ImportBinding
		for i := range nm.NamedChildCount() {
			ch := nm.NamedChild(i)
			switch ch.Type(lang) {
			case "shorthand_property_identifier_pattern":
				if id := strings.TrimSpace(ch.Text(src)); id != "" {
					out = append(out, ImportBinding{LocalName: id, ImportedName: id})
				}
			case "pair_pattern":
				k := ch.ChildByFieldName("key", lang)
				v := ch.ChildByFieldName("value", lang)
				if k != nil && v != nil && v.Type(lang) == "identifier" {
					orig := strings.TrimSpace(k.Text(src))
					out = append(out, ImportBinding{
						LocalName:    strings.TrimSpace(v.Text(src)),
						ImportedName: orig,
						IsDefault:    orig == "default",
					})
				}
			}
		}
		return out
	}
	return nil
}

func extractTSRouteHandler(args *gts.Node, lang *gts.Language, src []byte) string {
	if args == nil || args.NamedChildCount() < 1 {
		return ""
	}
	last := args.NamedChild(args.NamedChildCount() - 1)
	if last == nil {
		return ""
	}
	switch last.Type(lang) {
	case "identifier", "member_expression":
		h := strings.TrimSpace(last.Text(src))
		if len(h) <= 64 {
			return h
		}
	}
	return ""
}

func extractFastifyRouteObject(callNode *gts.Node, line int, lang *gts.Language, src []byte, facts *FileFacts) {
	args := callNode.ChildByFieldName("arguments", lang)
	if args == nil || args.NamedChildCount() < 1 {
		return
	}
	obj := args.NamedChild(0)
	if obj == nil || obj.Type(lang) != "object" {
		return
	}
	var methods []string
	var urlPath, handler string
	for i := range obj.NamedChildCount() {
		ch := obj.NamedChild(i)
		if ch == nil || ch.Type(lang) != "pair" {
			continue
		}
		kn := ch.ChildByFieldName("key", lang)
		vn := ch.ChildByFieldName("value", lang)
		if kn == nil || vn == nil {
			continue
		}
		k := strings.Trim(strings.TrimSpace(kn.Text(src)), `"'`)
		switch k {
		case "url", "path":
			if vn.Type(lang) == "string" {
				urlPath = strings.Trim(vn.Text(src), `"'`+"`")
			}
		case "method":
			switch vn.Type(lang) {
			case "string":
				if m := strings.ToUpper(strings.Trim(vn.Text(src), `"'`+"`")); m != "" {
					methods = append(methods, m)
				}
			case "array":
				for j := range vn.NamedChildCount() {
					el := vn.NamedChild(j)
					if el != nil && el.Type(lang) == "string" {
						if m := strings.ToUpper(strings.Trim(el.Text(src), `"'`+"`")); m != "" {
							methods = append(methods, m)
						}
					}
				}
			}
		case "handler":
			if vn.Type(lang) == "identifier" || vn.Type(lang) == "member_expression" {
				handler = strings.TrimSpace(vn.Text(src))
			}
		}
	}
	if !strings.HasPrefix(urlPath, "/") || strings.Contains(urlPath, "${") || len(methods) == 0 {
		return
	}
	for _, m := range methods {
		facts.Routes = append(facts.Routes, RouteDecl{Method: m, Path: urlPath, Handler: handler, Line: line})
	}
}

func extractChainedTSRoute(callNode, fnNode *gts.Node, line int, lang *gts.Language, src []byte, facts *FileFacts) {
	prop := fnNode.ChildByFieldName("property", lang)
	if prop == nil {
		return
	}
	verb := strings.ToLower(strings.TrimSpace(prop.Text(src)))
	switch verb {
	case "get", "post", "put", "delete", "patch", "head", "options", "all":
	default:
		return
	}
	// Walk receiver chain `app.route('/users').get(...).post(...)` to find the originating `.route('/users')` call.
	cur := fnNode.ChildByFieldName("object", lang)
	routePath := ""
	for depth := 0; cur != nil && depth < 8; depth++ {
		if cur.Type(lang) != "call_expression" {
			break
		}
		innerFn := cur.ChildByFieldName("function", lang)
		if innerFn == nil {
			break
		}
		if innerFn.Type(lang) == "member_expression" {
			ip := innerFn.ChildByFieldName("property", lang)
			if ip != nil && strings.TrimSpace(ip.Text(src)) == "route" {
				if p := firstStringArgAST(cur, lang, src); strings.HasPrefix(p, "/") && !strings.Contains(p, "${") {
					routePath = p
				}
				break
			}
			cur = innerFn.ChildByFieldName("object", lang)
			continue
		}
		break
	}
	if routePath == "" {
		return
	}
	args := callNode.ChildByFieldName("arguments", lang)
	facts.Routes = append(facts.Routes, RouteDecl{
		Method:  strings.ToUpper(verb),
		Path:    routePath,
		Handler: extractTSRouteHandler(args, lang, src),
		Line:    line,
	})
}

func extractDrizzleTableAST(callNode *gts.Node, callee string, line int, lang *gts.Language, src []byte, facts *FileFacts) {
	leaf := callee
	if dot := strings.LastIndexByte(leaf, '.'); dot >= 0 && dot+1 < len(leaf) {
		leaf = leaf[dot+1:]
	}
	switch leaf {
	case "pgTable", "mysqlTable", "sqliteTable", "singlestoreTable":
	default:
		return
	}
	args := callNode.ChildByFieldName("arguments", lang)
	if args == nil || args.NamedChildCount() < 1 {
		return
	}
	first := args.NamedChild(0)
	if first == nil || first.Type(lang) != "string" {
		return
	}
	tblName := strings.ToLower(strings.TrimSpace(strings.Trim(first.Text(src), `"'`+"`")))
	if tblName == "" || strings.Contains(tblName, "${") {
		return
	}
	var cols []string
	if args.NamedChildCount() >= 2 {
		if obj := args.NamedChild(1); obj != nil && obj.Type(lang) == "object" {
			for i := range obj.NamedChildCount() {
				ch := obj.NamedChild(i)
				if ch != nil && ch.Type(lang) == "pair" {
					if kn := ch.ChildByFieldName("key", lang); kn != nil {
						col := strings.Trim(strings.TrimSpace(kn.Text(src)), `"'`)
						if col != "" {
							cols = append(cols, col)
						}
					}
				}
			}
		}
	}
	facts.Tables = append(facts.Tables, TableDecl{Name: tblName, Columns: cols, Line: line})
}
