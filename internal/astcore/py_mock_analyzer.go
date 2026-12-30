package astcore

import (
	"strings"

	gts "github.com/odvcencio/gotreesitter"
)


func collectPyProdImportedNames(facts *FileFacts) map[string]bool {
	if facts == nil || len(facts.Imports) == 0 {
		return nil
	}
	pySkip := map[string]bool{
		"pytest": true, "unittest": true, "mock": true, "os": true, "sys": true,
		"re": true, "json": true, "math": true, "time": true, "datetime": true,
		"pathlib": true, "typing": true, "collections": true, "itertools": true,
		"functools": true, "dataclasses": true, "enum": true, "abc": true,
		"io": true, "copy": true, "random": true, "hashlib": true, "base64": true,
		"urllib": true, "http": true, "logging": true, "inspect": true,
		"tempfile": true, "shutil": true, "subprocess": true, "asyncio": true,
		"uuid": true, "decimal": true, "string": true, "contextlib": true,
		"faker": true, "freezegun": true, "responses": true, "hypothesis": true,
		"requests": true, "httpx": true, "aiohttp": true, "pytest_mock": true,
		"factory": true, "polyfactory": true, "struct": true, "csv": true,
		"sqlite3": true, "threading": true, "multiprocessing": true, "concurrent": true,
		"socket": true, "ssl": true, "warnings": true, "traceback": true,
		"pprint": true, "textwrap": true, "difflib": true, "operator": true,
		"heapq": true, "bisect": true, "array": true, "weakref": true,
		"platform": true, "glob": true, "fnmatch": true, "stat": true,
		"errno": true, "signal": true, "argparse": true, "configparser": true,
		"secrets": true, "hmac": true, "zlib": true, "gzip": true, "zipfile": true, "pickle": true,
	}
	out := make(map[string]bool)
	for _, imp := range facts.Imports {
		rootMod := strings.TrimLeft(strings.TrimSpace(imp.Target), ".")
		if dot := strings.IndexByte(rootMod, '.'); dot > 0 {
			rootMod = rootMod[:dot]
		}
		if pySkip[rootMod] {
			continue
		}
		for _, b := range imp.Bindings {
			if b.LocalName != "" {
				out[b.LocalName] = true
			}
		}
		if imp.Alias != "" {
			out[imp.Alias] = true
		} else if rootMod != "" && !strings.HasPrefix(imp.Target, ".") {
			out[rootMod] = true
		}
	}
	return out
}

func isPythonExternalMockTarget(target string) bool {
	t := strings.ToLower(strings.Trim(strings.TrimSpace(target), `"'`))
	if t == "" {
		return false
	}
	// Strip ` import ...` / ` as ...` tail so `pathlib import Path` or `unittest.mock import MagicMock`
	// inspects ONLY the module path before checking dotted segments!
	if fields := strings.Fields(t); len(fields) > 0 {
		t = fields[0]
	}
	// Check EVERY dotted segment so idiomatic `@patch("myapp.service.requests.get")` is recognized as external!
	for seg := range strings.SplitSeq(t, ".") {
		switch seg {
		case "os", "sys", "time", "datetime", "builtins", "io", "json", "random", "uuid",
			"logging", "pathlib", "shutil", "tempfile", "subprocess", "socket", "ssl", "urllib",
			"http", "smtplib", "email", "mailer", "asyncio", "threading", "multiprocessing",
			"unittest", "mock", "pytest", "types", "typing", "dataclasses", "contextlib",
			"functools", "itertools", "collections", "re", "math", "decimal", "copy",
			"inspect", "importlib", "enum", "abc", "pydantic", "attrs", "freezegun", "responses", "respx",
			"requests", "httpx", "aiohttp", "urllib3", "boto3", "botocore", "stripe",
			"redis", "psycopg", "psycopg2", "asyncpg", "pymongo", "sqlalchemy", "django",
			"flask", "fastapi", "starlette", "celery", "kafka", "pika", "grpc", "db", "cache",
			"openai", "anthropic", "google", "firebase", "twilio", "sendgrid", "sentry_sdk", "open":
			return true
		}
	}
	return false
}

// pyMonkeypatchMocksSUTItself distinguishes legitimate pytest dependency stubbing & transparent spy wrappers
// (`monkeypatch.setattr(gw, "_fetch_broker", fake)` followed by calling real `gw.run_decision_cycle()`,
// direct SUT imports, or CLI/HTTP test harnesses like `runner.invoke` / `client.get`)
// from real SUT sabotage (calling the exact patched method `target.attr(...)` directly OR calling
// ZERO non-patched SUT methods inside the enclosing test function).
func pyMonkeypatchMocksSUTItself(callNode *gts.Node, lang *gts.Language, src []byte, target, attrName string, facts *FileFacts) bool {
	if target == "" {
		return true
	}
	rootObj, _, _ := strings.Cut(target, ".")
	fullTarget := target
	if attrName != "" {
		fullTarget = target + "." + attrName
	}
	var fnNode *gts.Node
	for p := callNode.Parent(); p != nil; p = p.Parent() {
		pt := p.Type(lang)
		if pt == "function_definition" {
			fnNode = p
			break
		}
		if pt == "decorated_definition" {
			if def := p.ChildByFieldName("definition", lang); def != nil && (def.Type(lang) == "function_definition" || def.Type(lang) == "class_definition") {
				fnNode = def
				break
			}
		}
	}
	if fnNode == nil {
		return true // Module-level monkeypatch/patch outside a test function or class: fail closed!
	}

	// Identify the exact replacement argument passed to THIS `monkeypatch.setattr(...)` call
	// so transparent spy verification ONLY trusts delegation inside the actual replacement wrapper!
	var replNode *gts.Node
	replName := ""
	if args := callNode.ChildByFieldName("arguments", lang); args != nil {
		posNodes := collectPyPositionalArgNodes(args, lang)
		if len(posNodes) >= 3 {
			replNode = posNodes[2]
		} else if len(posNodes) == 2 {
			replNode = posNodes[1]
		}
		if replNode != nil && replNode.Type(lang) == "identifier" {
			replName = strings.TrimSpace(replNode.Text(src))
		}
	}

	// Collect locally imported non-external symbols in the test file so calling an imported SUT
	// function or module (`from myapp import checkout; checkout.process()`) while patching a collaborator is recognized.
	localImportSyms := make(map[string]bool)
	if facts != nil {
		for _, imp := range facts.Imports {
			if isPythonExternalMockTarget(imp.Target) {
				continue
			}
			for _, b := range imp.Bindings {
				if b.LocalName != "" && !isPythonExternalMockTarget(b.LocalName) {
					localImportSyms[b.LocalName] = true
				}
			}
			if imp.Alias != "" && !isPythonExternalMockTarget(imp.Alias) {
				localImportSyms[imp.Alias] = true
			}
		}
	}

	// Collect non-mock pytest fixture parameter names (excluding mock_*, mocker, monkeypatch, caplog, tmp_path, etc.)
	// so calling `order_service.checkout(...)` on an injected fixture counts as exercising a real SUT!
	fixtureParams := collectPyTestFixtureParams(fnNode, lang, src)
	targetLeaf := target
	if dot := strings.LastIndexByte(target, '.'); dot >= 0 {
		targetLeaf = target[dot+1:]
	}

	patchedAttrs := make(map[string]bool)
	if attrName != "" {
		patchedAttrs[attrName] = true
	}
	savedOrigVars := make(map[string]bool) // exact `orig = target.attr` for transparent spy detection
	var wrapperNodes []*gts.Node
	if replNode != nil && replNode.Type(lang) == "lambda" {
		wrapperNodes = append(wrapperNodes, replNode)
	}
	calledPatched := false
	calledOther := false

	var walk func(n *gts.Node)
	walk = func(n *gts.Node) {
		if n == nil {
			return
		}
		switch n.Type(lang) {
		case "function_definition":
			if n != fnNode && replName != "" {
				if nm := n.ChildByFieldName("name", lang); nm != nil && strings.TrimSpace(nm.Text(src)) == replName {
					wrapperNodes = append(wrapperNodes, n)
				}
			}
		case "assignment":
			lhs := n.ChildByFieldName("left", lang)
			rhs := n.ChildByFieldName("right", lang)
			if lhs != nil && rhs != nil && lhs.Type(lang) == "identifier" {
				rt := strings.TrimSpace(rhs.Text(src))
				if rt == fullTarget || (attrName != "" && rt == rootObj+"."+attrName) {
					savedOrigVars[strings.TrimSpace(lhs.Text(src))] = true
				}
			}
		case "call":
			if fn := n.ChildByFieldName("function", lang); fn != nil {
				ct := strings.TrimSpace(fn.Text(src))
				// Never treat reflection builtins (`getattr(sut, "fn")(...)`) as calling another real SUT method!
				if ct == "getattr" || ct == "hasattr" || ct == "setattr" || ct == "delattr" {
					if ct == "getattr" && attrName != "" {
						if args := n.ChildByFieldName("arguments", lang); args != nil {
							posArgs := collectPyPositionalArgs(args, lang, src)
							if len(posArgs) >= 2 && (posArgs[0] == target || posArgs[0] == rootObj) && posArgs[1] == attrName {
								calledPatched = true
							}
						}
					}
					return
				}
				if strings.HasPrefix(ct, "getattr(") {
					if attrName != "" && strings.Contains(ct, attrName) {
						calledPatched = true
					}
					return
				}
				if strings.Contains(ct, "monkeypatch.setattr") {
					if args := n.ChildByFieldName("arguments", lang); args != nil {
						posArgs := collectPyPositionalArgs(args, lang, src)
						if len(posArgs) >= 3 {
							t0, a1 := posArgs[0], posArgs[1]
							if t0 == target || t0 == rootObj {
								patchedAttrs[a1] = true
							}
						} else if len(posArgs) == 2 {
							t0 := posArgs[0]
							if dot := strings.LastIndexByte(t0, '.'); dot > 0 {
								objPart, a1 := t0[:dot], t0[dot+1:]
								if objPart == target || strings.HasPrefix(objPart, rootObj+".") || objPart == rootObj {
									patchedAttrs[a1] = true
								}
							}
						}
					}
					return
				}
				ctRoot, ctRest, hasDot := strings.Cut(ct, ".")
				// Match patched target strictly (exact fullTarget, bare attrName, or target/targetLeaf.attrName —
				// NEVER arbitrary `<unrelated_obj>.<attrName>` like `client.get` when patching `store.get`!).
				isDirectPatched := ct == fullTarget ||
					(attrName != "" && (ct == attrName || ct == target+"."+attrName || (targetLeaf != "" && ct == targetLeaf+"."+attrName)))
				if isDirectPatched {
					calledPatched = true
				} else if after, ok := strings.CutPrefix(ct, target+"."); ok {
					meth, _, _ := strings.Cut(after, ".")
					if meth == attrName {
						calledPatched = true
					} else if !patchedAttrs[meth] {
						calledOther = true
					}
				} else if rootObj != target && strings.HasPrefix(ct, rootObj+".") {
					after := strings.TrimPrefix(ct, rootObj+".")
					meth, _, _ := strings.Cut(after, ".")
					if !patchedAttrs[meth] {
						calledOther = true
					}
				} else if ct != target && ct != attrName && localImportSyms[ct] && !patchedAttrs[ct] {
					// Direct call to another locally imported SUT function (e.g. `run_sync()`).
					calledOther = true
				} else if hasDot && localImportSyms[ctRoot] && ctRoot != targetLeaf && ctRoot != target {
					// Module-qualified call to a locally imported SUT (`from myapp import checkout; checkout.process()`).
					calledOther = true
				} else if hasDot && fixtureParams[ctRoot] {
					// Method call on a non-mock pytest fixture parameter (`order_service.checkout(...)`).
					calledOther = true
				} else if hasDot && ctRoot == "self" && !strings.HasPrefix(ctRest, "assert") && ctRest != "skipTest" && strings.Contains(ctRest, ".") {
					// unittest.TestCase SUT call (`self.service.checkout(...)`).
					calledOther = true
				} else if isPythonTestHarnessCall(ct) {
					// CLI / HTTP integration harness (`runner.invoke(...)`, `client.get/post(...)`).
					calledOther = true
				}
			}
		}
		for _, ch := range n.Children() {
			walk(ch)
		}
	}
	walk(fnNode)
	if len(savedOrigVars) > 0 && len(wrapperNodes) > 0 {
		for _, wn := range wrapperNodes {
			if pySubtreeCallsAnyVarLive(wn, lang, src, savedOrigVars) {
				return false // Transparent spy wrapper that genuinely delegates to saved original!
			}
		}
	}
	if calledPatched {
		return true
	}
	return !calledOther
}

func collectPyTestFixtureParams(fnNode *gts.Node, lang *gts.Language, src []byte) map[string]bool {
	out := make(map[string]bool)
	if fnNode == nil || fnNode.Type(lang) != "function_definition" {
		return out
	}
	params := fnNode.ChildByFieldName("parameters", lang)
	if params == nil {
		return out
	}
	for i := range params.NamedChildCount() {
		ch := params.NamedChild(i)
		if ch == nil {
			continue
		}
		var name string
		switch ch.Type(lang) {
		case "identifier":
			name = strings.TrimSpace(ch.Text(src))
		case "typed_parameter", "default_parameter", "typed_default_parameter":
			if id := ch.NamedChild(0); id != nil && id.Type(lang) == "identifier" {
				name = strings.TrimSpace(id.Text(src))
			}
		}
		if name == "" || name == "self" || name == "cls" {
			continue
		}
		low := strings.ToLower(name)
		if strings.HasPrefix(low, "mock") || strings.HasSuffix(low, "_mock") ||
			strings.HasPrefix(low, "fake") || strings.HasPrefix(low, "stub") ||
			strings.HasPrefix(low, "patch") || low == "mocker" || low == "monkeypatch" ||
			low == "caplog" || low == "capsys" || low == "capfd" ||
			low == "tmp_path" || low == "tmpdir" || low == "request" || low == "pytestconfig" {
			continue
		}
		out[name] = true
	}
	return out
}

func collectPyPositionalArgNodes(args *gts.Node, lang *gts.Language) []*gts.Node {
	if args == nil {
		return nil
	}
	n := int(args.NamedChildCount())
	out := make([]*gts.Node, 0, n)
	for i := 0; i < n; i++ {
		ch := args.NamedChild(i)
		if ch == nil || ch.Type(lang) == "keyword_argument" {
			continue
		}
		out = append(out, ch)
	}
	return out
}

// pySubtreeCallsAnyVarLive reports whether root contains a reachable call to any identifier in vars
// (skipping dead `if False:` / `if 0:` branches so trivial spy-bypass stubs cannot hide).
func pySubtreeCallsAnyVarLive(root *gts.Node, lang *gts.Language, src []byte, vars map[string]bool) bool {
	found := false
	var walk func(n *gts.Node)
	walk = func(n *gts.Node) {
		if n == nil || found {
			return
		}
		k := n.Type(lang)
		if k == "if_statement" {
			if cond := n.ChildByFieldName("condition", lang); cond != nil {
				ct := strings.TrimSpace(strings.Trim(cond.Text(src), "()"))
				if ct == "False" || ct == "0" || ct == "None" {
					// Skip dead consequence, still allow else/elif clauses.
					for _, ch := range n.Children() {
						if ch != n.ChildByFieldName("consequence", lang) {
							walk(ch)
						}
					}
					return
				}
			}
		}
		if k == "call" {
			if fn := n.ChildByFieldName("function", lang); fn != nil {
				if vars[strings.TrimSpace(fn.Text(src))] {
					found = true
					return
				}
			}
		}
		for _, ch := range n.Children() {
			walk(ch)
		}
	}
	walk(root)
	return found
}

func isPythonTestHarnessCall(callee string) bool {
	dot := strings.LastIndexByte(callee, '.')
	if dot <= 0 || dot >= len(callee)-1 {
		return false
	}
	recv := callee[:dot]
	if prevDot := strings.LastIndexByte(recv, '.'); prevDot >= 0 {
		recv = recv[prevDot+1:]
	}
	recv = strings.ToLower(strings.TrimSpace(recv))
	meth := strings.ToLower(strings.TrimSpace(callee[dot+1:]))
	if meth == "invoke" {
		switch recv {
		case "runner", "cli_runner", "cli", "app_runner":
			return true
		}
		return false
	}
	switch meth {
	case "get", "post", "put", "delete", "patch", "request":
		switch recv {
		case "client", "test_client", "api_client", "http_client", "async_client", "session", "app", "http":
			return true
		}
	}
	return false
}

// collectPyPositionalArgs extracts trimmed positional arguments from a Python argument_list,
// skipping keyword_argument children (like `raising=False`) so 2-arg dotted setattr stays accurate.
func collectPyPositionalArgs(args *gts.Node, lang *gts.Language, src []byte) []string {
	if args == nil {
		return nil
	}
	n := int(args.NamedChildCount())
	out := make([]string, 0, n)
	for i := 0; i < n; i++ {
		ch := args.NamedChild(i)
		if ch == nil || ch.Type(lang) == "keyword_argument" {
			continue
		}
		out = append(out, strings.Trim(strings.TrimSpace(ch.Text(src)), `"'`))
	}
	return out
}

// isPythonMockSysModulesRHS defaults to true (fail closed against `m = MagicMock(); sys.modules[...] = m`)
// and returns false ONLY when RHS is provably produced by Python's standard `importlib.util.module_from_spec(...)`.
func isPythonMockSysModulesRHS(assignNode *gts.Node, lang *gts.Language, src []byte, rhs string) bool {
	trimmed := strings.TrimSpace(rhs)
	if trimmed == "" {
		return true
	}
	if strings.Contains(trimmed, "module_from_spec") {
		return false
	}
	// Walk enclosing function or module scope to check if `<trimmed> = ...module_from_spec(...)` created a real module.
	for p := assignNode.Parent(); p != nil; p = p.Parent() {
		kind := p.Type(lang)
		if kind == "function_definition" || kind == "module" {
			body := p.Text(src)
			for ln := range strings.SplitSeq(body, "\n") {
				t := strings.TrimSpace(ln)
				if lhs, rhsPart, ok := strings.Cut(t, "="); ok && strings.TrimSpace(lhs) == trimmed && strings.Contains(rhsPart, "module_from_spec") {
					return false
				}
			}
			if kind == "function_definition" {
				break
			}
		}
	}
	return true
}
