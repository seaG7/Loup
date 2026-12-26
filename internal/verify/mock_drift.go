package verify

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	gts "github.com/odvcencio/gotreesitter"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/model"
)

type driftedProdSig struct {
	name       string
	parentSym  string
	file       string
	moduleStem string
	oldMin     int
	oldMax     int
	newMin     int
	newMax     int
}

type localPyArity struct {
	minArgs   int
	maxArgs   int
	ambiguous bool
}

// CheckSignatureDriftVsTestMocks detects monkeypatch / mock.patch / vi.spyOn / jest.spyOn callbacks
// in test files whose fixed parameter arity no longer matches a diff-modified production function signature.
// Triggered strictly when a prod symbol's MinArgs/MaxArgs changed in the current diff and the test file
// imports or pairs with that production module/qualifier (near-0% FP!).
func CheckSignatureDriftVsTestMocks(repoRoot string, pairs []FilePair, repoFiles []*astcore.FileFacts, headRawByPath map[string][]byte) []model.Finding {
	driftedByName := make(map[string][]driftedProdSig)
	for _, p := range pairs {
		if astcore.IsTestFile(p.Path) || p.Base == nil || p.Head == nil {
			continue
		}
		normProd := filepath.ToSlash(p.Path)
		stem := prodModuleStem(normProd)
		baseByKey := make(map[string]astcore.SymbolDecl, len(p.Base.Symbols))
		for _, s := range p.Base.Symbols {
			if astcore.IsFuncOrMethodKind(s.Kind) && s.HasArity {
				baseByKey[s.ParentSym+"::"+s.Name] = s
			}
		}
		for _, hs := range p.Head.Symbols {
			if !astcore.IsFuncOrMethodKind(hs.Kind) || !hs.HasArity {
				continue
			}
			bs, ok := baseByKey[hs.ParentSym+"::"+hs.Name]
			if !ok {
				continue
			}
			if bs.MinArgs == hs.MinArgs && bs.MaxArgs == hs.MaxArgs {
				continue
			}
			// Only flag when new signature requires MORE arguments or accepts MORE positional args than before
			// so existing fixed-arity mock lambdas would raise TypeError!
			if hs.MinArgs > bs.MinArgs || (hs.MaxArgs > bs.MaxArgs && hs.MaxArgs > 0) {
				driftedByName[hs.Name] = append(driftedByName[hs.Name], driftedProdSig{
					name:       hs.Name,
					parentSym:  hs.ParentSym,
					file:       normProd,
					moduleStem: stem,
					oldMin:     bs.MinArgs,
					oldMax:     bs.MaxArgs,
					newMin:     hs.MinArgs,
					newMax:     hs.MaxArgs,
				})
			}
		}
	}
	if len(driftedByName) == 0 {
		return nil
	}

	driftedNames := make([]string, 0, len(driftedByName))
	for name := range driftedByName {
		driftedNames = append(driftedNames, name)
	}
	slices.Sort(driftedNames)

	// Collect candidate test files strictly limited to changed test files OR repo test files that
	// reference a drifted symbol/module (never a blanket scan over all repo test files!).
	testFilesSet := make(map[string]bool)
	for _, p := range pairs {
		if astcore.IsTestFile(p.Path) && p.Head != nil {
			testFilesSet[filepath.ToSlash(p.Path)] = true
		}
	}
	for _, rf := range repoFiles {
		if rf == nil || !astcore.IsTestFile(rf.Path) {
			continue
		}
		if fileRelevantToDrifted(rf, driftedByName) {
			testFilesSet[filepath.ToSlash(rf.Path)] = true
		}
	}
	if len(testFilesSet) == 0 {
		return nil
	}
	testFiles := make([]string, 0, len(testFilesSet))
	for tf := range testFilesSet {
		testFiles = append(testFiles, tf)
	}
	slices.Sort(testFiles)

	var root *os.Root
	if repoRoot != "" {
		root, _ = os.OpenRoot(repoRoot)
		if root != nil {
			defer root.Close()
		}
	}

	var findings []model.Finding
	for _, tf := range testFiles {
		ext := strings.ToLower(filepath.Ext(tf))
		if ext != ".py" && ext != ".ts" && ext != ".tsx" && ext != ".js" && ext != ".jsx" {
			continue
		}
		raw, ok := headRawByPath[tf]
		if !ok && root != nil {
			if info, err := root.Stat(filepath.FromSlash(tf)); err == nil && !info.IsDir() && info.Size() <= 512*1024 {
				raw, _ = root.ReadFile(filepath.FromSlash(tf))
			}
		}
		if len(raw) == 0 {
			continue
		}
		// Fast text pre-check before CST parse
		rawStr := string(raw)
		if !strings.Contains(rawStr, "setattr") && !strings.Contains(rawStr, "patch") && !strings.Contains(rawStr, "mockImplementation") {
			continue
		}
		hasName := false
		for _, name := range driftedNames {
			if strings.Contains(rawStr, name) {
				hasName = true
				break
			}
		}
		if !hasName {
			continue
		}
		if ext == ".py" {
			findings = append(findings, scanPyMockArityDrift(tf, raw, rawStr, driftedByName)...)
		} else {
			findings = append(findings, scanTSMockArityDrift(tf, raw, rawStr, driftedNames, driftedByName)...)
		}
	}
	return findings
}

func prodModuleStem(relPath string) string {
	base := filepath.Base(relPath)
	stem := strings.TrimSuffix(base, filepath.Ext(base))
	if stem == "__init__" || stem == "index" {
		dir := filepath.Base(filepath.Dir(relPath))
		if dir != "." && dir != "/" {
			return strings.ToLower(dir)
		}
	}
	return strings.ToLower(stem)
}

func fileRelevantToDrifted(rf *astcore.FileFacts, driftedByName map[string][]driftedProdSig) bool {
	if rf == nil {
		return false
	}
	testBaseLow := strings.ToLower(filepath.Base(rf.Path))
	mentionsName := false
	matchedStems := make(map[string]bool)
	recordMatch := func(name string) {
		if sigs, ok := driftedByName[name]; ok {
			mentionsName = true
			for _, s := range sigs {
				if s.moduleStem != "" {
					matchedStems[s.moduleStem] = true
				}
			}
		}
	}
	for _, r := range rf.Refs {
		recordMatch(r.Name)
	}
	for _, tc := range rf.Tests {
		for _, lit := range tc.Literals {
			leaf := lit
			if dot := strings.LastIndexByte(lit, '.'); dot >= 0 && dot+1 < len(lit) {
				leaf = lit[dot+1:]
			}
			recordMatch(leaf)
		}
		for _, c := range tc.Calls {
			leaf := c
			if dot := strings.LastIndexByte(c, '.'); dot >= 0 && dot+1 < len(c) {
				leaf = c[dot+1:]
			}
			recordMatch(leaf)
		}
	}
	if !mentionsName {
		return false
	}
	// Require either filename pairing (`test_<stem>.py`, `<stem>.test.ts`) or an import mentioning the prod module stem.
	for stem := range matchedStems {
		if strings.Contains(testBaseLow, stem) {
			return true
		}
		for _, imp := range rf.Imports {
			if strings.Contains(strings.ToLower(imp.Target), stem) {
				return true
			}
		}
	}
	return false
}

// resolveDriftedCandidate matches a mock target symbol + qualifier against drifted production candidates,
// preventing cross-class false positives (e.g., `OrderService.send` flagging `mailer.send`).
func resolveDriftedCandidate(relPath, rawStr, targetSym, qualifier string, candidates []driftedProdSig) (driftedProdSig, bool) {
	if len(candidates) == 0 {
		return driftedProdSig{}, false
	}
	testBaseLow := strings.ToLower(filepath.Base(relPath))
	rawLow := strings.ToLower(rawStr)
	qualLow := strings.ToLower(strings.TrimSpace(qualifier))

	var matched []driftedProdSig
	for _, sig := range candidates {
		if !mockQualifierMatchesSig(testBaseLow, rawLow, qualLow, sig) {
			continue
		}
		matched = append(matched, sig)
	}
	if len(matched) == 1 {
		return matched[0], true
	}
	return driftedProdSig{}, false
}

func mockQualifierMatchesSig(testBaseLow, rawLow, qualLow string, sig driftedProdSig) bool {
	if sig.parentSym != "" {
		// Method on a class: require qualifier to explicitly reference the class (PascalCase or snake_case)
		// or be a generic receiver inside a test file paired directly with that class!
		parentLow := strings.ToLower(sig.parentSym)
		parentSnake := camelToSnakeLower(sig.parentSym)
		if qualLow != "" {
			if strings.Contains(qualLow, parentLow) || (parentSnake != "" && strings.Contains(qualLow, parentSnake)) {
				return true
			}
			// Explicit unrelated receiver (e.g., `mailer.send` when prod is `OrderService.send`) -> reject!
			if qualLow != "self" && qualLow != "svc" && qualLow != "obj" && qualLow != "instance" && qualLow != "target" && qualLow != "mod" && qualLow != "module" {
				return false
			}
		}
		return strings.Contains(rawLow, parentLow) || (sig.moduleStem != "" && strings.Contains(testBaseLow, sig.moduleStem))
	}

	// Top-level module function:
	// 1. If dotted patch path (`app.orders.fetch_news`), qualifier MUST mention the prod module stem!
	if strings.Contains(qualLow, ".") {
		return sig.moduleStem != "" && strings.Contains(qualLow, sig.moduleStem)
	}
	// 2. If qualifier is a non-generic module/object identifier (`other_mod` vs `news`), require it to match
	//    the module stem unless it's a generic fixture/alias (`mod`, `module`, `target`, `sut`) paired with the test file.
	if qualLow != "" && qualLow != "mod" && qualLow != "module" && qualLow != "target" && qualLow != "sut" {
		if sig.moduleStem != "" && strings.Contains(qualLow, sig.moduleStem) {
			return true
		}
		// Allow short alias (e.g. `monkeypatch.setattr(news_mod, "fetch_news", ...)` or `setattr(n, ...)`)
		// ONLY when the test file itself pairs with or imports the prod module stem!
		if sig.moduleStem != "" && (strings.Contains(testBaseLow, sig.moduleStem) || strings.Contains(rawLow, sig.moduleStem)) {
			// Still reject if qualifier clearly names a DIFFERENT known module/service (`mailer` != `orders`).
			return len(qualLow) <= 2 || strings.Contains(sig.moduleStem, qualLow)
		}
		return false
	}
	// Generic qualifier (`mod`, `module`, etc.) or empty: require test file to pair with or mention moduleStem.
	return sig.moduleStem == "" || strings.Contains(testBaseLow, sig.moduleStem) || strings.Contains(rawLow, sig.moduleStem)
}

func camelToSnakeLower(s string) string {
	var b strings.Builder
	for i, r := range s {
		if r >= 'A' && r <= 'Z' {
			if i > 0 {
				b.WriteByte('_')
			}
			b.WriteByte(byte(r + ('a' - 'A')))
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func scanPyMockArityDrift(relPath string, src []byte, rawStr string, driftedByName map[string][]driftedProdSig) []model.Finding {
	pc := astcore.ParseCST(relPath, src)
	if pc == nil || pc.Tree == nil {
		return nil
	}
	defer pc.Release()
	lang := pc.Lang

	// Index module-level def functions cleanly (marking duplicates as ambiguous).
	moduleFns := make(map[string]localPyArity)
	root := pc.Tree.RootNode()
	for i := 0; i < int(root.NamedChildCount()); i++ {
		ch := root.NamedChild(i)
		if ch != nil && ch.Type(lang) == "function_definition" {
			recordLocalPyFn(moduleFns, ch, lang, src)
		}
	}

	var out []model.Finding
	seen := make(map[int]bool)

	var walkScope func(n *gts.Node, scopeFns map[string]localPyArity)
	walkScope = func(n *gts.Node, scopeFns map[string]localPyArity) {
		if n == nil {
			return
		}
		if n.Type(lang) == "function_definition" {
			// Build a fresh lexical scope for this test/helper function so duplicate `def fake`
			// helpers in different tests never clobber one another!
			childScope := make(map[string]localPyArity, len(scopeFns)+4)
			for k, v := range scopeFns {
				childScope[k] = v
			}
			if body := n.ChildByFieldName("body", lang); body != nil {
				for i := 0; i < int(body.NamedChildCount()); i++ {
					st := body.NamedChild(i)
					if st != nil && st.Type(lang) == "function_definition" {
						recordLocalPyFn(childScope, st, lang, src)
					}
				}
			}
			for i := 0; i < int(n.NamedChildCount()); i++ {
				walkScope(n.NamedChild(i), childScope)
			}
			return
		}

		if n.Type(lang) == "call" {
			fn := n.ChildByFieldName("function", lang)
			args := n.ChildByFieldName("arguments", lang)
			if fn != nil && args != nil {
				callee := strings.TrimSpace(fn.Text(src))
				var targetSym, qualifier string
				var replNode *gts.Node

				if strings.HasSuffix(callee, "monkeypatch.setattr") && args.NamedChildCount() >= 3 {
					// Require literal string attr name in `monkeypatch.setattr(obj, "func_name", repl)`
					attrNode := args.NamedChild(1)
					if attrNode != nil && attrNode.Type(lang) == "string" {
						qualifier = strings.TrimSpace(args.NamedChild(0).Text(src))
						targetSym = strings.Trim(strings.TrimSpace(attrNode.Text(src)), `"'`)
						replNode = args.NamedChild(2)
					}
				} else if callee == "patch" || strings.HasSuffix(callee, ".patch") {
					if args.NamedChildCount() >= 1 {
						targetNode := args.NamedChild(0)
						if targetNode != nil && targetNode.Type(lang) == "string" {
							rawTarget := strings.Trim(strings.TrimSpace(targetNode.Text(src)), `"'`)
							if dot := strings.LastIndexByte(rawTarget, '.'); dot > 0 && dot+1 < len(rawTarget) {
								qualifier = rawTarget[:dot]
								targetSym = rawTarget[dot+1:]
							}
						}
					}
					for i := 0; i < int(args.NamedChildCount()); i++ {
						ch := args.NamedChild(i)
						if ch != nil && ch.Type(lang) == "keyword_argument" {
							if k := ch.ChildByFieldName("name", lang); k != nil && k.Text(src) == "side_effect" {
								replNode = ch.ChildByFieldName("value", lang)
							}
						}
					}
				}
				if targetSym != "" && replNode != nil {
					if sig, ok := resolveDriftedCandidate(relPath, rawStr, targetSym, qualifier, driftedByName[targetSym]); ok {
						mockMin, mockMax, hasArity := extractPyMockArity(replNode, lang, src, scopeFns)
						if hasArity && mockMax >= 0 && (sig.newMin > mockMax || (sig.newMax > mockMax && sig.newMax > 0)) {
							ln := int(n.StartPoint().Row) + 1
							if !seen[ln] {
								seen[ln] = true
								out = append(out, model.Finding{
									RuleID:       "SIGNATURE_DRIFT_VS_TEST_MOCK",
									Category:     "test-integrity",
									Severity:     model.SevAdvisory,
									AdvisoryOnly: true,
									File:         relPath,
									Line:         ln,
									Message:      fmt.Sprintf("Test mock for `%s` accepts %d..%d arg(s), but modified prod signature in %s now takes %d..%d", sig.name, mockMin, mockMax, sig.file, sig.newMin, sig.newMax),
									FixHint:      fmt.Sprintf("Update the mock callback in %s:%d to accept the new parameter(s) (or `*args, **kwargs`).", relPath, ln),
								})
							}
						}
					}
				}
			}
		}

		for i := 0; i < int(n.NamedChildCount()); i++ {
			walkScope(n.NamedChild(i), scopeFns)
		}
	}

	walkScope(root, moduleFns)
	return out
}

func recordLocalPyFn(m map[string]localPyArity, fnNode *gts.Node, lang *gts.Language, src []byte) {
	nameNode := fnNode.ChildByFieldName("name", lang)
	params := fnNode.ChildByFieldName("parameters", lang)
	if nameNode == nil || params == nil {
		return
	}
	name := strings.TrimSpace(nameNode.Text(src))
	if name == "" {
		return
	}
	mn, mx := countPyParamArity(params, lang, src)
	if _, exists := m[name]; exists {
		m[name] = localPyArity{ambiguous: true}
		return
	}
	m[name] = localPyArity{minArgs: mn, maxArgs: mx}
}

func extractPyMockArity(repl *gts.Node, lang *gts.Language, src []byte, localFns map[string]localPyArity) (int, int, bool) {
	if repl == nil {
		return 0, 0, false
	}
	switch repl.Type(lang) {
	case "lambda":
		params := repl.ChildByFieldName("parameters", lang)
		if params == nil {
			return 0, 0, true
		}
		mn, mx := countPyParamArity(params, lang, src)
		return mn, mx, true
	case "identifier":
		if ar, ok := localFns[repl.Text(src)]; ok && !ar.ambiguous {
			return ar.minArgs, ar.maxArgs, true
		}
	}
	return 0, 0, false
}

func countPyParamArity(params *gts.Node, lang *gts.Language, src []byte) (int, int) {
	minA, maxA := 0, 0
	for i := 0; i < int(params.NamedChildCount()); i++ {
		ch := params.NamedChild(i)
		if ch == nil {
			continue
		}
		k := ch.Type(lang)
		txt := strings.TrimSpace(ch.Text(src))
		// Skip positional-only `/` and keyword-only bare `*` separators (NOT variadic!)
		if k == "positional_separator" || k == "keyword_separator" || txt == "/" || txt == "*" {
			continue
		}
		if k == "list_splat_pattern" || k == "dictionary_splat_pattern" ||
			(strings.HasPrefix(txt, "*") && len(txt) > 1) {
			return minA, -1 // Variadic (*args / **kwargs)
		}
		pName := pyParamIdentName(ch, lang, src)
		if pName == "self" || pName == "cls" {
			continue
		}
		if k == "default_parameter" || k == "typed_default_parameter" {
			maxA++
		} else {
			minA++
			maxA++
		}
	}
	return minA, maxA
}

func pyParamIdentName(param *gts.Node, lang *gts.Language, src []byte) string {
	if param == nil {
		return ""
	}
	switch param.Type(lang) {
	case "identifier":
		return strings.TrimSpace(param.Text(src))
	case "typed_parameter", "default_parameter", "typed_default_parameter":
		if nm := param.ChildByFieldName("name", lang); nm != nil {
			return strings.TrimSpace(nm.Text(src))
		}
		if param.NamedChildCount() > 0 && param.NamedChild(0).Type(lang) == "identifier" {
			return strings.TrimSpace(param.NamedChild(0).Text(src))
		}
	}
	return ""
}

func scanTSMockArityDrift(relPath string, src []byte, rawStr string, driftedNames []string, driftedByName map[string][]driftedProdSig) []model.Finding {
	pc := astcore.ParseCST(relPath, src)
	if pc == nil || pc.Tree == nil {
		return nil
	}
	defer pc.Release()
	lang := pc.Lang

	var out []model.Finding
	seen := make(map[int]bool)
	gts.Walk(pc.Tree.RootNode(), func(n *gts.Node, _ int) gts.WalkAction {
		if n.Type(lang) != "call_expression" {
			return gts.WalkContinue
		}
		fn := n.ChildByFieldName("function", lang)
		args := n.ChildByFieldName("arguments", lang)
		if fn == nil || args == nil || args.NamedChildCount() < 1 {
			return gts.WalkContinue
		}
		if !strings.HasSuffix(fn.Text(src), ".mockImplementation") {
			return gts.WalkContinue
		}
		// Match `vi.spyOn(obj, "method").mockImplementation((a, b) => ...)`
		fullTxt := fn.Text(src)
		if !strings.Contains(fullTxt, "spyOn(") {
			return gts.WalkContinue
		}
		var targetSym string
		for _, name := range driftedNames {
			if strings.Contains(fullTxt, `"`+name+`"`) || strings.Contains(fullTxt, `'`+name+`'`) {
				targetSym = name
				break
			}
		}
		if targetSym == "" {
			return gts.WalkContinue
		}
		qualifier := extractTSSpyOnQualifier(fn, lang, src)
		sig, ok := resolveDriftedCandidate(relPath, rawStr, targetSym, qualifier, driftedByName[targetSym])
		if !ok {
			return gts.WalkContinue
		}
		cb := args.NamedChild(0)
		if cb == nil || (cb.Type(lang) != "arrow_function" && cb.Type(lang) != "function_expression") {
			return gts.WalkContinue
		}
		params := cb.ChildByFieldName("parameters", lang)
		if params == nil {
			return gts.WalkContinue
		}
		if strings.Contains(params.Text(src), "...") {
			return gts.WalkContinue // Variadic `...args`
		}
		paramCount := int(params.NamedChildCount())
		if paramCount > 0 && sig.newMin > paramCount {
			ln := int(n.StartPoint().Row) + 1
			if !seen[ln] {
				seen[ln] = true
				out = append(out, model.Finding{
					RuleID:       "SIGNATURE_DRIFT_VS_TEST_MOCK",
					Category:     "test-integrity",
					Severity:     model.SevAdvisory,
					AdvisoryOnly: true,
					File:         relPath,
					Line:         ln,
					Message:      fmt.Sprintf("Test mockImplementation for `%s` declares %d param(s), but modified prod signature in %s now requires %d+", sig.name, paramCount, sig.file, sig.newMin),
					FixHint:      fmt.Sprintf("Update the mockImplementation callback in %s:%d to accept the new required parameter(s).", relPath, ln),
				})
			}
		}
		return gts.WalkContinue
	})
	return out
}

func extractTSSpyOnQualifier(memberFn *gts.Node, lang *gts.Language, src []byte) string {
	// Walk receiver of `.mockImplementation` to locate `spyOn(obj, "method")` and return `obj` text.
	if memberFn == nil || memberFn.Type(lang) != "member_expression" {
		return ""
	}
	obj := memberFn.ChildByFieldName("object", lang)
	if obj == nil || obj.Type(lang) != "call_expression" {
		return ""
	}
	args := obj.ChildByFieldName("arguments", lang)
	if args == nil || args.NamedChildCount() < 2 {
		return ""
	}
	return strings.TrimSpace(args.NamedChild(0).Text(src))
}
