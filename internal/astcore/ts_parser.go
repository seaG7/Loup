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
	return parseTreeSitterFileWithMode(path, lang, src, false)
}

func parseTreeSitterFileWithMode(path string, lang Language, src []byte, light bool) (*FileFacts, error) {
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

	// Always run lightweight deferred-export passes so ParseFileLight matches full ParseFile
	// Exported flags for CheckASTIntegrity across cross-directory TS/Python files!
	if lang == LangPython {
		applyPyAllAndReExports(root, tsLang, src, facts)
	} else {
		applyTSDeferredExports(root, tsLang, src, facts)
	}
	if !light {
		if !isTest && !isHelper {
			facts.EnvKeys = extractEnvKeysForLang(lang, src)
			if lang == LangPython {
				extractPythonRoutes(src, facts)
			}
		}
		if lang == LangPython {
			extractPyASTRefs(root, tsLang, src, facts)
		} else {
			extractTSASTRefs(root, tsLang, src, facts)
		}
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
