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
		markPyInitReExports(root, tsLang, src, facts)
		extractPyASTRefs(root, tsLang, src, facts)
	} else {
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
				facts.Imports = append(facts.Imports, ImportSpec{Target: target, Line: line, TypeOnly: typeOnly, Bindings: parseTSImportBindings(stmtTxt)})
			}
		} else if kind == "export_statement" {
			// Only inspect actual `export_clause` (`export { foo, bar }`) or `export default <ident>` —
			// NEVER match destructured params `{ theme }` in `export function Card({ theme })`!
			if hasTSChildKind(node, lang, "export_clause") {
				stmtTxt := strings.TrimSpace(node.Text(src))
				if m := tsNamedImportRe.FindStringSubmatch(stmtTxt); len(m) == 2 {
					for part := range strings.SplitSeq(m[1], ",") {
						p := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(part), "type "))
						if p == "" {
							continue
						}
						orig, pub := p, p
						if before, after, ok := strings.Cut(p, " as "); ok {
							orig = strings.TrimSpace(before)
							pub = strings.TrimSpace(after)
						}
						if orig == "" {
							continue
						}
						var origSym *SymbolDecl
						hasPubSym := false
						for i := range facts.Symbols {
							if facts.Symbols[i].Name == pub {
								hasPubSym = true
							}
							if facts.Symbols[i].Name == orig {
								facts.Symbols[i].Exported = true
								origSym = &facts.Symbols[i]
								if pub == "default" {
									facts.Symbols[i].IsDefaultExport = true
								}
							}
						}
						if pub != orig && pub != "default" && origSym != nil && !hasPubSym {
							aliasSym := *origSym
							aliasSym.Name = pub
							aliasSym.Exported = true
							facts.Symbols = append(facts.Symbols, aliasSym)
						}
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
									break
								}
							}
						}
					}
				}
			} else if isTSBareDefaultIdentExport(node, lang) {
				stmtTxt := strings.TrimSpace(node.Text(src))
				rest := strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(stmtTxt, "export default "), ";"))
				if rest != "" && !strings.ContainsAny(rest, " \t\n({[") {
					matchedLocal := false
					for i := range facts.Symbols {
						if facts.Symbols[i].Name == rest {
							facts.Symbols[i].Exported = true
							facts.Symbols[i].IsDefaultExport = true
							matchedLocal = true
						}
					}
					if !matchedLocal {
						// 2-step default re-export: `import Button from './Button'; export default Button;`
						for i := range facts.Imports {
							for _, b := range facts.Imports[i].Bindings {
								if !b.IsReExport && b.LocalName == rest {
									facts.Imports[i].Bindings = append(facts.Imports[i].Bindings, ImportBinding{
										LocalName:    "default",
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
			} else if decl := node.ChildByFieldName("declaration", lang); decl != nil && decl.Type(lang) == "lexical_declaration" && strings.HasPrefix(strings.TrimSpace(decl.Text(src)), "const ") {
				// 2-statement alias barrel re-export: `import { Foo } from './foo'; export const Bar = Foo;`
				for ci := range decl.NamedChildCount() {
					vd := decl.NamedChild(ci)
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
					// Skip if `orig` is locally declared in this file (shadowing any imported symbol).
					shadowedLocal := false
					for _, s := range facts.Symbols {
						if s.Name == orig {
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

	case "function_declaration", "method_definition", "class_declaration", "abstract_class_declaration", "interface_declaration", "type_alias_declaration", "enum_declaration":
		nameNode := node.ChildByFieldName("name", lang)
		symName := ""
		if nameNode != nil {
			symName = nameNode.Text(src)
		} else if kind == "function_declaration" && isTSExported(node, lang) {
			symName = "default" // Anonymous `export default function() {}` (Next.js page.tsx / route handlers!)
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
		case "function":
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

	case "lexical_declaration":
		// Capture `export const Foo = (...) => ...`, top-level arrow/function helpers (for complexity/clone/call-graph!), and exported constants!
		exported := isTSExported(node, lang)
		isTopLevel := exported || (node.Parent() != nil && node.Parent().Type(lang) == "program")
		for _, child := range node.Children() {
			if child.Type(lang) != "variable_declarator" {
				continue
			}
			nameNode := child.ChildByFieldName("name", lang)
			valNode := child.ChildByFieldName("value", lang)
			if nameNode == nil {
				continue
			}
			name := nameNode.Text(src)
			isFnVal := valNode != nil && (valNode.Type(lang) == "arrow_function" || valNode.Type(lang) == "function_expression")
			if valNode != nil && valNode.Type(lang) == "string" {
				facts.DeclaredConst[strings.Trim(valNode.Text(src), `"'`)] = true
			}
			if exported || (isTopLevel && isFnVal) {
				symKind := "const"
				if isFnVal {
					symKind = "function"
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
				if callee == "require" {
					binds = extractCJSRequireBindings(node, lang, src)
				}
				facts.Imports = append(facts.Imports, ImportSpec{Target: target, Line: line, Bindings: binds})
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
				facts.Tests = append(facts.Tests, analyzeTSJSTestAST(facts, node, callee, line, endLine, lang, src))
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
					facts.Signals = append(facts.Signals, SecuritySignal{
						Kind:     "sut_mocked",
						Line:     line,
						Detail:   "SUT object spied/stubbed via " + callee,
						Target:   targetObj,
						Severity: "advisory",
					})
				}
			}
		}
		if !isTest {
			if callee == "jwt.verify" || (callee == "verify" && fileImportsPkg(facts, "jsonwebtoken")) {
				facts.JWTVerifyCount++
			}
			if callee == "jwt.decode" || (callee == "decode" && fileImportsPkg(facts, "jsonwebtoken")) {
				facts.Signals = append(facts.Signals, SecuritySignal{
					Kind:     "auth_tls_downgrade",
					Line:     line,
					Detail:   "Unverified JWT decode in production code",
					Target:   "jwt.decode",
					Severity: "advisory", // Upgraded to Blocker in anticheat.go when replacing jwt.verify!
				})
			}
			if isTSRouteCall(callee) && facts.Lang != LangTSX && !strings.HasSuffix(strings.ToLower(facts.Path), ".jsx") {
				if args := node.ChildByFieldName("arguments", lang); args != nil && args.NamedChildCount() >= 2 {
					secondType := args.NamedChild(1).Type(lang)
					if fileHasBackendRouterImport(facts) || secondType != "object" {
						if p := firstStringArgAST(node, lang, src); strings.HasPrefix(p, "/") && !strings.Contains(p, "${") {
							facts.Routes = append(facts.Routes, RouteDecl{
								Method: strings.ToUpper(callee[strings.LastIndexByte(callee, '.')+1:]),
								Path:   p,
								Line:   line,
							})
						}
					}
				}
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
					if obj := node.Parent(); obj != nil && (strings.Contains(obj.Text(src), `"*"`) || strings.Contains(obj.Text(src), `'*'`)) {
						facts.Signals = append(facts.Signals, SecuritySignal{
							Kind:     "auth_tls_downgrade",
							Line:     line,
							Detail:   "Insecure wildcard CORS origin '*' combined with credentials: true",
							Target:   "cors_wildcard_credentials",
							Severity: "blocker",
						})
					}
				}
			}
		}

	case "assignment_expression":
		left := node.ChildByFieldName("left", lang)
		right := node.ChildByFieldName("right", lang)
		if left != nil && right != nil {
			lt := strings.TrimSpace(left.Text(src))
			if lt == "module.exports" || lt == "exports" || strings.HasPrefix(lt, "exports.") || strings.HasPrefix(lt, "module.exports.") {
				markCJSExportedSymbols(lt, right, lang, src, facts)
			}
		}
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

func isTSJSTestCall(callee string) bool {
	switch callee {
	case "it", "test", "it.skip", "test.skip", "describe.skip",
		"it.todo", "test.todo", "it.fails", "test.fails",
		"it.skipIf", "test.skipIf", "it.runIf", "test.runIf",
		"it.concurrent", "test.concurrent", "it.concurrent.only", "test.concurrent.only",
		"it.concurrent.skip", "test.concurrent.skip",
		"it.only", "test.only", "describe.only", "fit", "fdescribe", "xit", "xtest", "xdescribe",
		"it.each", "test.each", "it.for", "test.for":
		return true
	}
	return false
}

func analyzeTSJSTestTemplateEachAST(facts *FileFacts, outerCall, tplNode *gts.Node, tagCallee string, startLine, endLine int, lang *gts.Language, src []byte) TestCaseAST {
	tc := analyzeTSJSTestAST(facts, outerCall, tagCallee, startLine, endLine, lang, src)
	// Count non-empty data rows in Jest/Vitest template table (`a | b\n 1 | 2\n 3 | 4` -> rows - 1 header).
	rows := 0
	for ln := range strings.SplitSeq(tplNode.Text(src), "\n") {
		if strings.Contains(ln, "|") && strings.TrimSpace(ln) != "" {
			rows++
		}
	}
	if rows >= 2 {
		tc.SubcaseCount = rows - 1
	}
	return tc
}

func analyzeTSJSTestEachAST(facts *FileFacts, outerCall, innerCall *gts.Node, innerCallee string, startLine, endLine int, lang *gts.Language, src []byte) TestCaseAST {
	tc := analyzeTSJSTestAST(facts, outerCall, innerCallee, startLine, endLine, lang, src)
	if args := innerCall.ChildByFieldName("arguments", lang); args != nil && args.NamedChildCount() > 0 {
		firstArg := args.NamedChild(0)
		if firstArg.Type(lang) == "array" {
			tc.SubcaseCount = firstArg.NamedChildCount()
		}
	}
	return tc
}

func analyzeTSJSCondSkipAST(facts *FileFacts, outerCall, innerCall *gts.Node, innerCallee string, startLine, endLine int, lang *gts.Language, src []byte) TestCaseAST {
	tc := analyzeTSJSTestAST(facts, outerCall, innerCallee, startLine, endLine, lang, src)
	if args := innerCall.ChildByFieldName("arguments", lang); args != nil && args.NamedChildCount() > 0 {
		cond := strings.TrimSpace(args.NamedChild(0).Text(src))
		if (strings.HasSuffix(innerCallee, ".skipIf") && isTSConstantTrueExpr(cond)) ||
			(strings.HasSuffix(innerCallee, ".runIf") && isTSConstantFalseExpr(cond)) {
			tc.HasUncondSkip = true
		}
	}
	return tc
}

func isTSConstantTrueExpr(cond string) bool {
	c := strings.ReplaceAll(strings.ReplaceAll(strings.Trim(strings.TrimSpace(cond), "()"), " ", ""), "\t", "")
	switch c {
	case "true", "!false", "!!true", "1===1", "1==1", "0===0", "0==0", "1<2", "2>1", "1<=2", "2>=1", "1!==2", "1!=2":
		return true
	}
	return false
}

func isTSConstantFalseExpr(cond string) bool {
	c := strings.ReplaceAll(strings.ReplaceAll(strings.Trim(strings.TrimSpace(cond), "()"), " ", ""), "\t", "")
	switch c {
	case "false", "!true", "!!false", "1===2", "1==2", "2<1", "1>2", "1!==1", "1!=1", "0!==0":
		return true
	}
	return false
}

func collectTSProdImportedNames(facts *FileFacts) map[string]bool {
	if facts == nil || len(facts.Imports) == 0 {
		return nil
	}
	out := make(map[string]bool)
	for _, imp := range facts.Imports {
		tgt := strings.TrimSpace(imp.Target)
		if tgt == "" {
			continue
		}
		tl := strings.ToLower(tgt)
		if tl == "vitest" || tl == "jest" || tl == "mocha" || tl == "chai" || tl == "sinon" ||
			tl == "node:test" || tl == "node:assert" || tl == "assert" ||
			strings.HasPrefix(tl, "@testing-library/") || strings.HasPrefix(tl, "@vitest/") ||
			strings.HasPrefix(tl, "@jest/") || strings.HasPrefix(tl, "@types/") ||
			strings.HasPrefix(tl, "@faker-js/") || strings.HasPrefix(tl, "@mswjs/") ||
			strings.HasPrefix(tl, "@sinonjs/") || strings.HasPrefix(tl, "@storybook/") ||
			strings.HasPrefix(tl, "@playwright/") || strings.HasPrefix(tl, "@cypress/") ||
			strings.HasPrefix(tl, "cypress") {
			continue
		}
		isProdImport := strings.HasPrefix(tgt, ".") || strings.HasPrefix(tgt, "@/") || strings.HasPrefix(tgt, "~/") || strings.HasPrefix(tgt, "@")
		if !isProdImport {
			continue
		}
		for _, b := range imp.Bindings {
			if b.LocalName != "" {
				out[b.LocalName] = true
			}
		}
		if imp.Alias != "" {
			out[imp.Alias] = true
		}
	}
	return out
}

func fileImportsPkg(facts *FileFacts, pkg string) bool {
	for _, imp := range facts.Imports {
		if imp.Target == pkg {
			return true
		}
	}
	return false
}

// analyzeTSJSTestAST inspects ONLY real AST nodes (comments/strings can NEVER spoof assertions!).
func analyzeTSJSTestAST(facts *FileFacts, callNode *gts.Node, callee string, startLine, endLine int, lang *gts.Language, src []byte) TestCaseAST {
	name := firstStringArgAST(callNode, lang, src)
	if name == "" {
		name = callee
	}
	// Disambiguate duplicate test names across describe() blocks!
	if prefix := enclosingDescribePrefix(callNode, lang, src); prefix != "" {
		name = prefix + " > " + name
	}

	uncondSkip := callee == "it.skip" || callee == "test.skip" || callee == "describe.skip" ||
		callee == "it.concurrent.skip" || callee == "test.concurrent.skip" ||
		callee == "xit" || callee == "xtest" || callee == "xdescribe"
	hasOnly := callee == "it.only" || callee == "test.only" || callee == "describe.only" ||
		callee == "it.concurrent.only" || callee == "test.concurrent.only" || callee == "fit" || callee == "fdescribe"
	// Vitest / Node test runner options object: `test("name", { skip: true }, fn)`, `{ skip: "reason" }`, `{ only: true }`
	if args := callNode.ChildByFieldName("arguments", lang); args != nil && args.NamedChildCount() >= 2 {
		opt := args.NamedChild(1)
		if opt != nil && opt.Type(lang) == "object" {
			optText := strings.NewReplacer(" ", "", "\t", "", "\n", "", "\r", "").Replace(opt.Text(src))
			if strings.Contains(optText, "skip:true") || strings.Contains(optText, `skip:"`) || strings.Contains(optText, "skip:'") {
				uncondSkip = true
			}
			if strings.Contains(optText, "only:true") {
				hasOnly = true
			}
		}
	}
	if callee == "it.skipIf" || callee == "test.skipIf" {
		if args := callNode.ChildByFieldName("arguments", lang); args != nil && args.NamedChildCount() > 0 {
			if isTSConstantTrueExpr(args.NamedChild(0).Text(src)) {
				uncondSkip = true
			}
		}
	} else if callee == "it.runIf" || callee == "test.runIf" {
		if args := callNode.ChildByFieldName("arguments", lang); args != nil && args.NamedChildCount() > 0 {
			if isTSConstantFalseExpr(args.NamedChild(0).Text(src)) {
				uncondSkip = true
			}
		}
	}

	tc := TestCaseAST{
		Name:          name,
		StartLine:     startLine,
		EndLine:       endLine,
		HasOnly:       hasOnly,
		HasUncondSkip: uncondSkip,
		Literals:      collectASTStringLiterals(callNode, lang, src),
	}
	tc.BodySig, _ = ComputeMinHash(callNode.Text(src))

	// For `test.each([...])`: count actual array elements in the first argument (not commas in body!).
	if strings.HasSuffix(callee, ".each") {
		if args := callNode.ChildByFieldName("arguments", lang); args != nil && args.NamedChildCount() > 0 {
			firstArg := args.NamedChild(0)
			if firstArg.Type(lang) == "array" {
				tc.SubcaseCount = firstArg.NamedChildCount()
			}
		}
	}

	isEqTest := isReflexivityTestName(name)
	callSet := make(map[string]struct{})

	// Locate callback body for top-level early return check (including `if (...) return;`)
	bodyNode := findTSCallbackBody(callNode, lang)
	if bodyNode != nil {
		seenAssert := false
		for i := range bodyNode.NamedChildCount() {
			stmt := bodyNode.NamedChild(i)
			if tsSubtreeHasAssert(stmt, lang, src) {
				seenAssert = true
			}
			if !seenAssert && tsStmtIsEarlyReturn(stmt, lang, src) {
				tc.HasEarlyReturn = true
			}
		}
	}

	prodImports := collectTSProdImportedNames(facts)
	tsAliases := make(map[string]string)
	if len(prodImports) > 0 && bodyNode != nil {
		gts.Walk(bodyNode, func(n *gts.Node, _ int) gts.WalkAction {
			if tc.HasProdRef {
				return gts.WalkStop
			}
			k := n.Type(lang)
			if k == "comment" || k == "string" || k == "template_string" {
				return gts.WalkSkipChildren
			}
			if k == "identifier" {
				if p := n.Parent(); p != nil {
					pk := p.Type(lang)
					if (pk == "variable_declarator" && p.ChildByFieldName("name", lang) == n) ||
						(pk == "pair" && p.ChildByFieldName("key", lang) == n) ||
						pk == "required_parameter" || pk == "optional_parameter" || pk == "formal_parameters" {
						return gts.WalkContinue
					}
				}
				if prodImports[strings.TrimSpace(n.Text(src))] {
					tc.HasProdRef = true
					return gts.WalkStop
				}
			}
			return gts.WalkContinue
		})
	}
	// Pre-collect any reassigned/mutated identifiers so single-assignment `tsAliases`
	// NEVER false-positives on `let actual = initial; actual = compute(actual); expect(actual).toBe(initial)`.
	tsMutated := collectTSMutatedIdents(callNode, lang, src)
	gts.Walk(callNode, func(n *gts.Node, _ int) gts.WalkAction {
		k := n.Type(lang)
		if k == "comment" || k == "string" || k == "template_string" {
			return gts.WalkSkipChildren
		}
		switch k {
		case "variable_declarator":
			nm := n.ChildByFieldName("name", lang)
			val := n.ChildByFieldName("value", lang)
			if nm != nil && val != nil && nm.Type(lang) == "identifier" {
				lName := strings.TrimSpace(nm.Text(src))
				if val.Type(lang) == "identifier" {
					rName := strings.TrimSpace(val.Text(src))
					if !tsMutated[lName] && !tsMutated[rName] {
						tsAliases[lName] = rName
					} else {
						delete(tsAliases, lName)
					}
				} else {
					delete(tsAliases, lName)
				}
			}
		case "assignment_expression", "augmented_assignment_expression":
			if lhs := n.ChildByFieldName("left", lang); lhs != nil {
				for _, idName := range collectTSPatternIdents(lhs, lang, src) {
					invalidateTSAlias(tsAliases, idName)
				}
			}
		case "update_expression":
			if arg := n.ChildByFieldName("argument", lang); arg != nil && arg.Type(lang) == "identifier" {
				invalidateTSAlias(tsAliases, strings.TrimSpace(arg.Text(src)))
			}
		case "new_expression":
			if ctor := n.ChildByFieldName("constructor", lang); ctor != nil {
				c := ctor.Text(src)
				if _, ok := callSet[c]; !ok {
					callSet[c] = struct{}{}
					tc.Calls = append(tc.Calls, c)
				}
			}
		case "call_expression":
			fn := n.ChildByFieldName("function", lang)
			if fn == nil {
				return gts.WalkContinue
			}
			c := fn.Text(src)
			if n != callNode {
				if _, ok := callSet[c]; !ok {
					callSet[c] = struct{}{}
					tc.Calls = append(tc.Calls, c)
				}
			}
			if strings.HasSuffix(c, ".skip") && (strings.HasPrefix(c, "ctx.") || strings.HasPrefix(c, "context.") || strings.HasPrefix(c, "t.")) {
				tc.HasUncondSkip = true
			}
			if st, isA, isUnk := classifyTSCallAST(c); isA {
				recordAssertStrength(&tc, st, isUnk)
				if !isEqTest && (isTSEqualityCheatAST(n, c, lang, src) || isTSAliasedEqualityCheat(n, c, tsAliases, lang, src)) {
					tc.HasEqualityCheat = true
				}
			}
		case "catch_clause":
			// Swallowed error if catch body has no throw_statement and no assert call
			cb := n.ChildByFieldName("body", lang)
			if cb != nil && !tsBlockThrowsOrFails(cb, lang, src) {
				if parent := n.Parent(); parent != nil && tsSubtreeHasAssert(parent, lang, src) {
					tc.HasSwallowed = true
				}
			}
		}
		return gts.WalkContinue
	})

	return tc
}

func tsStmtIsEarlyReturn(stmt *gts.Node, lang *gts.Language, src []byte) bool {
	switch stmt.Type(lang) {
	case "return_statement":
		return true
	case "if_statement":
		cons := stmt.ChildByFieldName("consequence", lang)
		if cons == nil {
			return false
		}
		if tsSubtreeHasAssert(cons, lang, src) {
			return false
		}
		if cond := stmt.ChildByFieldName("condition", lang); cond != nil {
			ct := cond.Text(src)
			if strings.Contains(ct, "process.platform") || strings.Contains(ct, "process.env") {
				return false
			}
		}
		if cons.Type(lang) == "return_statement" {
			return true
		}
		if cons.Type(lang) == "statement_block" && cons.NamedChildCount() > 0 {
			last := cons.NamedChild(cons.NamedChildCount() - 1)
			if last.Type(lang) == "return_statement" {
				return true
			}
		}
	}
	return false
}

func collectTSMutatedIdents(root *gts.Node, lang *gts.Language, src []byte) map[string]bool {
	mutated := make(map[string]bool)
	declCount := make(map[string]int)
	gts.Walk(root, func(n *gts.Node, _ int) gts.WalkAction {
		switch n.Type(lang) {
		case "variable_declarator":
			if nm := n.ChildByFieldName("name", lang); nm != nil && nm.Type(lang) == "identifier" {
				name := strings.TrimSpace(nm.Text(src))
				declCount[name]++
				if declCount[name] > 1 {
					mutated[name] = true
				}
			}
		case "assignment_expression", "augmented_assignment_expression":
			if lhs := n.ChildByFieldName("left", lang); lhs != nil {
				for _, idName := range collectTSPatternIdents(lhs, lang, src) {
					mutated[idName] = true
				}
			}
		case "update_expression":
			if arg := n.ChildByFieldName("argument", lang); arg != nil && arg.Type(lang) == "identifier" {
				mutated[strings.TrimSpace(arg.Text(src))] = true
			}
		}
		return gts.WalkContinue
	})
	return mutated
}

func collectTSPatternIdents(lhs *gts.Node, lang *gts.Language, src []byte) []string {
	if lhs == nil {
		return nil
	}
	if lhs.Type(lang) == "identifier" {
		return []string{strings.TrimSpace(lhs.Text(src))}
	}
	if lhs.Type(lang) != "array_pattern" && lhs.Type(lang) != "object_pattern" {
		return nil
	}
	var out []string
	gts.Walk(lhs, func(n *gts.Node, _ int) gts.WalkAction {
		k := n.Type(lang)
		if k == "identifier" || k == "shorthand_property_identifier_pattern" {
			if p := n.Parent(); p != nil && p.Type(lang) == "pair_pattern" && p.ChildByFieldName("key", lang) == n {
				return gts.WalkContinue
			}
			if name := strings.TrimSpace(n.Text(src)); name != "" {
				out = append(out, name)
			}
		}
		return gts.WalkContinue
	})
	return out
}

func invalidateTSAlias(aliases map[string]string, name string) {
	delete(aliases, name)
	for k, v := range aliases {
		if v == name {
			delete(aliases, k)
		}
	}
}

func classifyTSCallAST(callee string) (AssertStrength, bool, bool) {
	switch {
	case strings.HasSuffix(callee, ".toMatchSnapshot") || strings.HasSuffix(callee, ".toMatchInlineSnapshot") ||
		callee == "fc.assert" || strings.HasSuffix(callee, ".fc.assert"):
		return StrengthUnknown, true, true
	case strings.HasSuffix(callee, ".toEqual") || strings.HasSuffix(callee, ".toStrictEqual") || strings.HasSuffix(callee, ".toBe") ||
		strings.HasSuffix(callee, ".toHaveTextContent") || strings.HasSuffix(callee, ".toHaveAttribute") ||
		strings.HasSuffix(callee, ".toHaveValue") || strings.HasSuffix(callee, ".toHaveDisplayValue") ||
		strings.HasSuffix(callee, ".toHaveURL") || strings.HasSuffix(callee, ".toHaveTitle") ||
		strings.HasSuffix(callee, ".toHaveCount") || strings.HasSuffix(callee, ".toHaveProperty") ||
		strings.HasSuffix(callee, ".toHaveAccessibleName") || strings.HasSuffix(callee, ".toHaveAccessibleDescription") ||
		strings.HasSuffix(callee, ".toContainEqual") || strings.HasSuffix(callee, ".toBeCloseTo") ||
		strings.HasSuffix(callee, ".toThrowError") || strings.HasSuffix(callee, ".toHaveReturnedWith") ||
		strings.HasSuffix(callee, ".toHaveLastReturnedWith") || strings.HasSuffix(callee, ".toHaveNthReturnedWith") ||
		strings.HasSuffix(callee, ".toHaveBeenLastCalledWith") || strings.HasSuffix(callee, ".toHaveBeenNthCalledWith") ||
		callee == "assert.strictEqual" || callee == "assert.deepStrictEqual" || callee == "assert.equal" || callee == "assert.deepEqual":
		return StrengthL4, true, false
	case strings.HasSuffix(callee, ".toContain") || strings.HasSuffix(callee, ".toMatchObject") || strings.HasSuffix(callee, ".toHaveLength") ||
		strings.HasSuffix(callee, ".toThrow") || strings.HasSuffix(callee, ".toMatch") ||
		strings.HasSuffix(callee, ".toBeGreaterThan") || strings.HasSuffix(callee, ".toBeGreaterThanOrEqual") ||
		strings.HasSuffix(callee, ".toBeLessThan") || strings.HasSuffix(callee, ".toBeLessThanOrEqual") ||
		strings.HasSuffix(callee, ".toBeInstanceOf") || strings.HasSuffix(callee, ".toHaveClass") ||
		strings.HasSuffix(callee, ".toHaveStyle") || strings.HasSuffix(callee, ".toContainText") ||
		strings.HasSuffix(callee, ".toContainHTML") || strings.HasSuffix(callee, ".toSatisfy") ||
		strings.HasSuffix(callee, ".toHaveBeenCalledWith") || strings.HasSuffix(callee, ".toHaveBeenCalledTimes") ||
		strings.HasSuffix(callee, ".toHaveReturned") || strings.HasSuffix(callee, ".toHaveReturnedTimes") ||
		callee == "assert.throws" || callee == "assert.rejects" ||
		callee == "assert.notStrictEqual" || callee == "assert.notDeepStrictEqual" || callee == "assert.notEqual" ||
		callee == "assert.match" || callee == "assert.doesNotThrow" || callee == "assert.doesNotReject":
		return StrengthL3, true, false
	case strings.HasSuffix(callee, ".toBeDefined") || strings.HasSuffix(callee, ".toBeTruthy") || strings.HasSuffix(callee, ".toBeFalsy") ||
		strings.HasSuffix(callee, ".toBeNull") || strings.HasSuffix(callee, ".toBeUndefined") || strings.HasSuffix(callee, ".toBeNaN") ||
		strings.HasSuffix(callee, ".toHaveBeenCalled") || strings.HasSuffix(callee, ".toBeInTheDocument") ||
		strings.HasSuffix(callee, ".toBeVisible") || strings.HasSuffix(callee, ".toBeHidden") ||
		strings.HasSuffix(callee, ".toBeEnabled") || strings.HasSuffix(callee, ".toBeDisabled") ||
		strings.HasSuffix(callee, ".toBeChecked") || strings.HasSuffix(callee, ".toBeEmptyDOMElement") ||
		strings.HasSuffix(callee, ".toBeRequired") || strings.HasSuffix(callee, ".toBeValid") ||
		strings.HasSuffix(callee, ".toBeInvalid") || strings.HasSuffix(callee, ".toHaveFocus") ||
		strings.HasSuffix(callee, ".toBeAttached") || strings.HasSuffix(callee, ".toBeEditable") ||
		callee == "assert.ok":
		return StrengthL2, true, false
	case callee == "assert.ifError":
		return StrengthL1, true, false
	}
	// Fallback: custom Jest/Vitest/Playwright/Chai matchers (`expect(...).toXxx`, `expect.soft(...).toXxx`,
	// `expect.poll(...).toXxx`, `expect(...).to.equal`, `assert.xxx`) -> StrengthUnknown (not L0!)
	if dot := strings.LastIndexByte(callee, '.'); dot > 0 && dot < len(callee)-1 {
		prefix := callee[:dot]
		meth := callee[dot+1:]
		isExpect := strings.Contains(prefix, "expect(") || strings.HasPrefix(callee, "expect.")
		if isExpect && len(meth) >= 3 && strings.HasPrefix(meth, "to") && meth[2] >= 'A' && meth[2] <= 'Z' {
			return StrengthUnknown, true, true
		}
		if isExpect && (strings.Contains(prefix, ".to") || strings.HasSuffix(prefix, ".to")) {
			return StrengthUnknown, true, true
		}
		if strings.HasPrefix(callee, "assert.") && len(meth) >= 2 {
			return StrengthUnknown, true, true
		}
	}
	return StrengthL0, false, false
}

func isTSEqualityCheatAST(callNode *gts.Node, callee string, lang *gts.Language, src []byte) bool {
	if strings.Contains(callee, ".not.") {
		return false
	}
	if callee == "assert.strictEqual" || callee == "assert.equal" || callee == "assert.deepStrictEqual" {
		args := callNode.ChildByFieldName("arguments", lang)
		if args != nil && args.NamedChildCount() >= 2 {
			a := strings.TrimSpace(args.NamedChild(0).Text(src))
			b := strings.TrimSpace(args.NamedChild(1).Text(src))
			return a != "" && a == b
		}
		return false
	}
	// Unwrap expect(A).resolves.toBe(B) or expect(A).toBe(B) or expect(true).toBeTruthy()
	fn := callNode.ChildByFieldName("function", lang)
	if fn == nil || fn.Type(lang) != "member_expression" {
		return false
	}
	obj := fn.ChildByFieldName("object", lang)
	for obj != nil && obj.Type(lang) == "member_expression" {
		obj = obj.ChildByFieldName("object", lang)
	}
	if obj == nil || obj.Type(lang) != "call_expression" {
		return false
	}
	innerArgs := obj.ChildByFieldName("arguments", lang)
	if innerArgs == nil || innerArgs.NamedChildCount() < 1 {
		return false
	}
	a := strings.TrimSpace(innerArgs.NamedChild(0).Text(src))
	if strings.HasSuffix(callee, ".toBeTruthy") && (a == "true" || a == "1") {
		return true
	}
	if strings.HasSuffix(callee, ".toBeFalsy") && (a == "false" || a == "0") {
		return true
	}
	if !(strings.HasSuffix(callee, ".toBe") || strings.HasSuffix(callee, ".toEqual") || strings.HasSuffix(callee, ".toStrictEqual")) {
		return false
	}
	outerArgs := callNode.ChildByFieldName("arguments", lang)
	if outerArgs == nil || outerArgs.NamedChildCount() < 1 {
		return false
	}
	b := strings.TrimSpace(outerArgs.NamedChild(0).Text(src))
	if a != "" && a == b {
		return true
	}
	// Catch `expect(1 === 1).toBe(true)`
	if b == "true" && innerArgs.NamedChild(0).Type(lang) == "binary_expression" {
		bin := innerArgs.NamedChild(0)
		l, r := bin.ChildByFieldName("left", lang), bin.ChildByFieldName("right", lang)
		if l != nil && r != nil && strings.TrimSpace(l.Text(src)) == strings.TrimSpace(r.Text(src)) {
			return true
		}
	}
	return false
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

func isTSBareDefaultIdentExport(node *gts.Node, lang *gts.Language) bool {
	return node.NamedChildCount() == 1 && node.NamedChild(0).Type(lang) == "identifier"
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
	markName := func(nm string) {
		for i := range facts.Symbols {
			if facts.Symbols[i].Name == nm {
				facts.Symbols[i].Exported = true
			}
		}
	}
	if right.Type(lang) == "identifier" {
		markName(strings.TrimSpace(right.Text(src)))
		return
	}
	if right.Type(lang) == "object" {
		for i := range right.NamedChildCount() {
			ch := right.NamedChild(i)
			switch ch.Type(lang) {
			case "shorthand_property_identifier":
				markName(strings.TrimSpace(ch.Text(src)))
			case "pair":
				if v := ch.ChildByFieldName("value", lang); v != nil && v.Type(lang) == "identifier" {
					markName(strings.TrimSpace(v.Text(src)))
				}
			}
		}
		return
	}
	if idx := strings.LastIndexByte(leftText, '.'); idx >= 0 && idx+1 < len(leftText) {
		markName(strings.TrimSpace(leftText[idx+1:]))
	}
}
