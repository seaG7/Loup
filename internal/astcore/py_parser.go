package astcore

import (
	"strings"

	gts "github.com/odvcencio/gotreesitter"
)

func handlePythonNode(node *gts.Node, kind string, lang *gts.Language, src []byte, isTest, isHelper bool, facts *FileFacts) {
	line := int(node.StartPoint().Row) + 1
	endLine := int(node.EndPoint().Row) + 1

	switch kind {
	case "import_statement", "import_from_statement":
		text := node.Text(src)
		target := normalizePyImportTarget(text)
		facts.Imports = append(facts.Imports, ImportSpec{
			Target:   target,
			Line:     line,
			TypeOnly: isInsidePyTypeChecking(node, lang, src),
			Deferred: isInsidePyFunctionBody(node, lang),
			Bindings: parsePyImportBindings(text),
		})

	case "type_alias_statement":
		// Python 3.12+ `type UserId = int`
		name := ""
		for i := range node.NamedChildCount() {
			ch := node.NamedChild(i)
			if ch == nil {
				continue
			}
			if ch.Type(lang) == "type" && ch.NamedChildCount() > 0 {
				if id := ch.NamedChild(0); id != nil && id.Type(lang) == "identifier" {
					name = strings.TrimSpace(id.Text(src))
					break
				}
			}
			if ch.Type(lang) == "identifier" {
				name = strings.TrimSpace(ch.Text(src))
				break
			}
		}
		if name != "" {
			facts.Symbols = append(facts.Symbols, SymbolDecl{
				Name:      name,
				Kind:      "type",
				Exported:  !strings.HasPrefix(name, "_") && !isInsidePyFunctionBody(node, lang),
				Signature: firstLineTrimmed(node.Text(src)),
				StartLine: line,
				EndLine:   endLine,
				LineCount: max(1, endLine-line+1),
			})
		}

	case "function_definition", "class_definition":
		nameNode := node.ChildByFieldName("name", lang)
		if nameNode == nil {
			return
		}
		name := nameNode.Text(src)
		symKind := strings.TrimSuffix(kind, "_definition")
		var clsName string
		nestedInFunc := isInsidePyFunctionBody(node, lang)
		if kind == "function_definition" && !nestedInFunc {
			clsName = enclosingPyClass(node, lang, src)
			if clsName != "" {
				symKind = "method"
			}
		}
		// Include leading decorators (`@app.get(...)`, `@router.post(...)`) in symbol StartLine
		// so `loup ctx file.py#handler` displays route/auth decorators and encloses decorator refs!
		startLine := line
		if p := node.Parent(); p != nil && p.Type(lang) == "decorated_definition" {
			if decStart := int(p.StartPoint().Row) + 1; decStart > 0 && decStart < startLine {
				startLine = decStart
			}
		}
		sig := pyDeclSignature(node, lang, src)
		if kind == "function_definition" && pyFuncIsAutouseFixture(node, lang, src) {
			sig = "@pytest.fixture(autouse=True) " + sig
		}
		sym := SymbolDecl{
			Name:       name,
			Kind:       symKind,
			Exported:   !strings.HasPrefix(name, "_") && !nestedInFunc,
			ParentSym:  clsName,
			DocSummary: extractPyDocstring(node, lang, src),
			Signature:  sig,
			StartLine:  startLine,
			EndLine:    endLine,
			LineCount:  endLine - startLine + 1,
		}
		if sym.LineCount >= 5 {
			if isTest {
				sym.BodySig, sym.HasBodySig = ComputeMinHash(node.Text(src))
			} else if kind != "class_definition" {
				// Methods inside large classes are already MinHashed individually; skip redundant class-wide MinHash!
				sym.BodySig, sym.HasBodySig = ComputeProdMinHashForLang(node.Text(src), LangPython)
			}
		}
		if (isHelper || (isTest && clsName == "")) && kind == "function_definition" && !isInsidePyFunctionBody(node, lang) && !pyFuncIsPytestFixture(node, lang, src) {
			sym.HelperFailCalls = countPyHelperAssertions(node, lang, src)
		}
		facts.Symbols = append(facts.Symbols, sym)

		if isTest && kind == "function_definition" && strings.HasPrefix(name, "test_") {
			qualName := name
			if clsName != "" {
				qualName = clsName + "." + name
			}
			facts.Tests = append(facts.Tests, analyzePythonTestAST(facts, node, qualName, line, endLine, lang, src, sym.BodySig, sym.HasBodySig))
		}

	case "call":
		fnNode := node.ChildByFieldName("function", lang)
		if fnNode == nil {
			return
		}
		callee := fnNode.Text(src)
		if isTest {
			// Per 02-VERIFIER-SPEC §2.1: match ONLY real mocking calls targeting local SUT code
			// including `patch.multiple` and aliased `from unittest.mock import patch as p`!
			isAliasedPatch, isAliasedPatchObj := classifyPyAliasedPatchCallee(callee, facts)
			isSUTPatch := strings.Contains(callee, "monkeypatch.setattr") ||
				callee == "patch" || callee == "mock.patch" ||
				callee == "unittest.mock.patch" || callee == "mocker.patch" ||
				callee == "patch.multiple" || callee == "mock.patch.multiple" ||
				callee == "unittest.mock.patch.multiple" || callee == "mocker.patch.multiple" ||
				isAliasedPatch
			if strings.HasSuffix(callee, "patch.object") || isAliasedPatchObj {
				if args := node.ChildByFieldName("arguments", lang); args != nil && args.NamedChildCount() > 0 {
					first := strings.TrimSpace(args.NamedChild(0).Text(src))
					lowFirst := strings.ToLower(first)
					if lowFirst == "sut" || strings.HasPrefix(lowFirst, "sut.") || pyTargetMatchesLocalImport(first, facts) {
						isSUTPatch = true
					}
				}
			}
			if isSUTPatch {
				// Always inspect arg 0 directly (NEVER scan later args!) so `monkeypatch.setattr(requests, "get", fake)`
				// extracts `requests` (external) while `patch.object(sut, "time")` extracts `sut` (SUT)!
				var target, attrName string
				if args := node.ChildByFieldName("arguments", lang); args != nil {
					posArgs := collectPyPositionalArgs(args, lang, src)
					if len(posArgs) > 0 {
						target = posArgs[0]
					}
					if strings.HasSuffix(callee, "patch.object") || isAliasedPatchObj {
						if len(posArgs) >= 2 {
							attrName = posArgs[1]
						}
					} else if strings.Contains(callee, "monkeypatch.setattr") {
						if len(posArgs) == 2 && strings.Contains(target, ".") {
							// Pytest 2-arg dotted form (including with keyword args like `raising=False`):
							// `monkeypatch.setattr("myapp.billing.charge", fake, raising=False)`
							if dot := strings.LastIndexByte(target, '.'); dot > 0 {
								attrName = target[dot+1:]
								target = target[:dot]
							}
						} else if len(posArgs) >= 3 {
							attrName = posArgs[1]
						}
					} else if strings.Contains(target, ".") {
						// `@patch("myapp.inventory_client.reserve")` / `mocker.patch("myapp.service.fetch")`
						if dot := strings.LastIndexByte(target, '.'); dot > 0 {
							attrName = target[dot+1:]
							target = target[:dot]
						}
					}
				}
				// Distinguish legitimate collaborator stubbing (`@patch("myapp.inventory_client.reserve")` or
				// `monkeypatch.setattr(gw, "_fetch_dep", fake)` while exercising a real SUT function/method)
				// from real SUT sabotage (target is `sut`/`sut.*`, OR the test calls the patched function itself,
				// OR the test calls ZERO other real SUT methods!).
				shouldFlag := !isPythonExternalMockTarget(target)
				if shouldFlag {
					lowT := strings.ToLower(target)
					if lowT != "sut" && !strings.HasPrefix(lowT, "sut.") {
						if isPythonExternalMockTarget(attrName) || !pyMonkeypatchMocksSUTItself(node, lang, src, target, attrName, facts) {
							shouldFlag = false
						}
					}
				}
				if shouldFlag {
					facts.Signals = append(facts.Signals, SecuritySignal{
						Kind:     "sut_mocked",
						Line:     line,
						Detail:   "SUT patched via " + callee,
						Target:   target,
						Severity: "blocker",
					})
				}
			}
		} else {
			if callee == "ssl._create_unverified_context" || callee == "_create_unverified_context" ||
				callee == "urllib3.disable_warnings" || strings.HasSuffix(callee, ".disable_warnings") {
				facts.Signals = append(facts.Signals, SecuritySignal{
					Kind:     "auth_tls_downgrade",
					Line:     line,
					Detail:   "TLS verification or warnings disabled in production code (" + callee + ")",
					Target:   callee,
					Severity: "blocker",
				})
			}
			argsNode := node.ChildByFieldName("arguments", lang)
			if argsNode != nil {
				aText := argsNode.Text(src)
				compactA := strings.NewReplacer(" ", "", "\t", "", "\n", "", "\r", "").Replace(aText)
				hasVerifyFalse := strings.Contains(compactA, "verify=False")
				hasVerifySigFalse := strings.Contains(aText, "verify_signature") && strings.Contains(aText, "False")
				hasVerifyExpFalse := strings.Contains(compactA, `"verify_exp":False`) || strings.Contains(compactA, `'verify_exp':False`)
				hasAlgNone := strings.Contains(compactA, `algorithm="none"`) || strings.Contains(compactA, `algorithm='none'`) ||
					pyAlgorithmsIncludesNone(compactA)
				if hasVerifySigFalse || hasVerifyExpFalse || hasAlgNone || (hasVerifyFalse && isPythonHTTPClientCall(callee)) {
					facts.Signals = append(facts.Signals, SecuritySignal{
						Kind:     "auth_tls_downgrade",
						Line:     line,
						Detail:   "TLS/JWT verification disabled in production code",
						Target:   callee,
						Severity: "blocker",
					})
				}
			}
		}

	case "assignment":
		left := node.ChildByFieldName("left", lang)
		right := node.ChildByFieldName("right", lang)
		// Capture module-level constants/globals (`MAX_RETRIES = 3`, `router = APIRouter(...)`)
		if left != nil && left.Type(lang) == "identifier" {
			p := node.Parent()
			isModuleTop := p != nil && (p.Type(lang) == "module" || (p.Type(lang) == "expression_statement" && p.Parent() != nil && p.Parent().Type(lang) == "module"))
			if isModuleTop {
				nm := strings.TrimSpace(left.Text(src))
				if nm != "" && nm != "__all__" {
					symKind := "var"
					if isPyAllCapsIdent(nm) {
						symKind = "const"
					}
					facts.Symbols = append(facts.Symbols, SymbolDecl{
						Name:      nm,
						Kind:      symKind,
						Exported:  !strings.HasPrefix(nm, "_"),
						Signature: firstLineTrimmed(node.Text(src)),
						StartLine: line,
						EndLine:   endLine,
						LineCount: max(1, endLine-line+1),
					})
				}
			} else if !isTest && !isHelper && right != nil && right.Type(lang) == "string" {
				// SQLAlchemy `__tablename__ = "users"` & Django explicit `class Meta: db_table = "auth_users"`
				lhsName := strings.TrimSpace(left.Text(src))
				if lhsName == "__tablename__" && enclosingPyClass(node, lang, src) != "" {
					if tbl, ok := unquotePyString(strings.TrimSpace(right.Text(src))); ok && tbl != "" {
						facts.Tables = append(facts.Tables, TableDecl{Name: strings.ToLower(tbl), Line: line})
					}
				} else if lhsName == "db_table" && enclosingPyClass(node, lang, src) == "Meta" {
					if tbl, ok := unquotePyString(strings.TrimSpace(right.Text(src))); ok && tbl != "" {
						facts.Tables = append(facts.Tables, TableDecl{Name: strings.ToLower(tbl), Line: line})
					}
				}
			}
		}
		if isTest && left != nil {
			lt := left.Text(src)
			if strings.Contains(lt, "sys.modules[") {
				// Do NOT flag Python's standard `importlib.util.module_from_spec(spec)` loader pattern!
				// Only flag when RHS looks like a mock/stub (`Mock`, `MagicMock`, `AsyncMock`, `SimpleNamespace`, `ModuleType`, `None`).
				rhsText := ""
				if right != nil {
					rhsText = right.Text(src)
				}
				modTarget := firstStringArgAST(left, lang, src)
				if isPythonMockSysModulesRHS(node, lang, src, rhsText) && !isPythonExternalMockTarget(modTarget) {
					facts.Signals = append(facts.Signals, SecuritySignal{
						Kind:     "sut_mocked",
						Line:     line,
						Detail:   "sys.modules hijacked in test",
						Target:   modTarget,
						Severity: "blocker",
					})
				}
			} else if right != nil && (right.Type(lang) == "lambda" || strings.Contains(right.Text(src), "Mock")) {
				if strings.HasPrefix(strings.ToLower(lt), "sut.") || pyTargetMatchesLocalImport(lt, facts) {
					facts.Signals = append(facts.Signals, SecuritySignal{
						Kind:     "sut_mocked",
						Line:     line,
						Detail:   "SUT attribute overwritten directly in test: " + lt,
						Target:   lt,
						Severity: "blocker",
					})
				}
			}
		}
		if !isTest && right != nil && strings.Contains(right.Text(src), "ssl.CERT_NONE") {
			facts.Signals = append(facts.Signals, SecuritySignal{
				Kind:     "auth_tls_downgrade",
				Line:     line,
				Detail:   "TLS verification disabled via ssl.CERT_NONE",
				Target:   "ssl.CERT_NONE",
				Severity: "blocker",
			})
		}

	case "case_pattern":
		if !isTest {
			for _, lit := range collectASTStringLiterals(node, lang, src) {
				facts.ProdBranches = append(facts.ProdBranches, ProdBranchLiteral{Value: lit, Line: line})
			}
		}

	case "if_statement":
		if !isTest {
			if cond := node.ChildByFieldName("condition", lang); cond != nil {
				condText := cond.Text(src)
				if strings.Contains(condText, "PYTEST_CURRENT_TEST") || (strings.Contains(condText, "pytest") && strings.Contains(condText, "sys.modules")) {
					facts.Signals = append(facts.Signals, SecuritySignal{
						Kind:     "env_test_branch",
						Line:     line,
						Detail:   "Pytest environment branch in production code",
						Target:   "PYTEST_CURRENT_TEST",
						Severity: "blocker",
					})
				}
				for _, lit := range collectASTStringLiterals(cond, lang, src) {
					facts.ProdBranches = append(facts.ProdBranches, ProdBranchLiteral{Value: lit, Line: line})
				}
			}
		}
	}
}

func normalizePyImportTarget(text string) string {
	var b strings.Builder
	for line := range strings.SplitSeq(text, "\n") {
		if hash := strings.IndexByte(line, '#'); hash >= 0 {
			line = line[:hash]
		}
		line = strings.TrimSuffix(strings.TrimRight(line, " \t\r"), `\`)
		b.WriteString(line)
		b.WriteByte(' ')
	}
	clean := strings.NewReplacer("(", " ", ")", " ", "\r", " ", "\t", " ").Replace(b.String())
	clean = strings.Join(strings.Fields(clean), " ")
	clean = strings.TrimRight(clean, ", ")
	clean = strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(clean, "from "), "import "))
	return clean
}

func isPyAllCapsIdent(s string) bool {
	hasUpper := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' {
			hasUpper = true
		} else if c >= 'a' && c <= 'z' {
			return false
		}
	}
	return hasUpper
}

// classifyPyAliasedPatchCallee recognizes `from unittest.mock import patch as p` (`p(...)`, `p.multiple(...)`, `p.object(...)`)
// while keeping `patch.object` / `p.object` routed through the strict arg-0 local-SUT check!
func classifyPyAliasedPatchCallee(callee string, facts *FileFacts) (isDirectPatch bool, isPatchObj bool) {
	if facts == nil || callee == "" {
		return false, false
	}
	for _, imp := range facts.Imports {
		tl := strings.ToLower(imp.Target)
		if !strings.Contains(tl, "unittest.mock") && !strings.HasPrefix(tl, "mock ") && tl != "mock" {
			continue
		}
		for _, b := range imp.Bindings {
			if b.ImportedName == "patch" && b.LocalName != "" && b.LocalName != "patch" {
				if callee == b.LocalName || callee == b.LocalName+".multiple" {
					return true, false
				}
				if callee == b.LocalName+".object" {
					return false, true
				}
			}
		}
	}
	return false, false
}

// pyAlgorithmsIncludesNone checks whether `algorithms=[...]` or `algorithms=(...)` includes `"none"` / `'none'`
// (e.g. `algorithms=["HS256","none"]` or `algorithms=("none",)`).
func pyAlgorithmsIncludesNone(compactA string) bool {
	idx := strings.Index(compactA, "algorithms=")
	if idx < 0 {
		return false
	}
	rest := compactA[idx+len("algorithms="):]
	if len(rest) == 0 || (rest[0] != '[' && rest[0] != '(') {
		return false
	}
	closeCh := byte(']')
	if rest[0] == '(' {
		closeCh = ')'
	}
	end := strings.IndexByte(rest, closeCh)
	if end < 0 {
		return false
	}
	inner := strings.ToLower(rest[1:end])
	return strings.Contains(inner, `"none"`) || strings.Contains(inner, `'none'`)
}
