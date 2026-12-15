package verify

import (
	"fmt"
	"regexp"
	"strings"

	gts "github.com/odvcencio/gotreesitter"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/model"
)

var (
	cstDirectHTTPSourceRe = regexp.MustCompile(`\b(?:req\.(?:query|body|params|headers)|request\.(?:args|form|values|json|get_json|GET|POST|data|getParameter|getHeader|Query|Form)|ctx\.query|c\.query|searchParams\.get|HttpContext\.Request)\b`)
	cstCLISourceRe        = regexp.MustCompile(`\b(?:process\.argv|sys\.argv|os\.environ|os\.getenv|env::var|env::args|System\.getenv|Environment\.GetEnvironmentVariable)\b`)
	// Only TRUE type-conversion/escaping/sanitizing primitives clear taint (NO `"validate"` substring bypass!)
	cstTrueSanitizerRe = regexp.MustCompile(`\b(?:parseInt|Number|Boolean|encodeURIComponent|escapeHtml|shlex\.quote|html\.escape|filepath\.Base|path\.basename|os\.path\.basename|Path\.GetFileName|UUID\.fromString|int|float)\s*\(`)
)

// checkCSTIntrafileTaint performs intraprocedural reaching-definitions taint analysis on the shared
// gotreesitter CST across TS/JS, Python, Rust, Java, and C#.
// Handles destructuring (`const { id } = req.query`), multi-line sink calls, Node `child_process.exec`,
// Python `subprocess`/`os.system`, Rust `Command::new("sh")`, Java `executeQuery`, and C# `SqlCommand`.
func checkCSTIntrafileTaint(relPath, ext string, src []byte, added map[int]string, sharedCST *astcore.ParsedCST) []model.Finding {
	cst := sharedCST
	owned := false
	if cst == nil || cst.Tree == nil || cst.Tree.RootNode() == nil || cst.Lang == nil {
		cst = astcore.ParseCST(relPath, src)
		if cst == nil {
			return nil
		}
		owned = true
	}
	if owned {
		defer cst.Release()
	}

	lang := cst.Lang
	raw := cst.Src
	root := cst.Tree.RootNode()

	var findings []model.Finding
	seen := make(map[string]bool)
	emit := func(ln int, ruleID string, sev model.Severity, advOnly bool, msg, hint string) {
		key := fmt.Sprintf("%s:%d", ruleID, ln)
		if seen[key] {
			return
		}
		seen[key] = true
		findings = append(findings, model.Finding{
			RuleID:       ruleID,
			Category:     "agent-sec",
			Severity:     sev,
			AdvisoryOnly: advOnly,
			File:         relPath,
			Line:         ln,
			Message:      msg,
			FixHint:      hint,
		})
	}

	// Collect top-level / nested function-like scopes; analyze each scope with its own fresh taint map!
	var scopes []*gts.Node
	gts.Walk(root, func(node *gts.Node, _ int) gts.WalkAction {
		if node.IsError() || node.IsMissing() {
			return gts.WalkSkipChildren
		}
		if isCSTFuncScope(node.Type(lang)) {
			startLn := int(node.StartPoint().Row) + 1
			endLn := int(node.EndPoint().Row) + 1
			if goLinesOverlapAdded(startLn, endLn, added) {
				scopes = append(scopes, node)
			}
			// Continue so nested arrow route handlers (`app.get("/x", (req, res) => {...})`) are also scanned!
		}
		return gts.WalkContinue
	})
	if len(scopes) == 0 {
		scopes = []*gts.Node{root}
	}

	for _, sc := range scopes {
		tainted := make(map[string]taintInfo)
		analyzeCSTScopeTaint(sc, lang, raw, ext, tainted, added, emit)
	}
	return findings
}

func isCSTFuncScope(kind string) bool {
	switch kind {
	case "function_declaration", "function_definition", "function_expression", "arrow_function",
		"method_definition", "method_declaration", "function_item", "constructor_declaration":
		return true
	}
	return false
}

func analyzeCSTScopeTaint(
	scope *gts.Node,
	lang *gts.Language,
	src []byte,
	ext string,
	tainted map[string]taintInfo,
	added map[int]string,
	emit func(int, string, model.Severity, bool, string, string),
) {
	gts.Walk(scope, func(node *gts.Node, _ int) gts.WalkAction {
		if node != scope && isCSTFuncScope(node.Type(lang)) {
			// Propagate cloned parent taint into nested closures/callbacks (e.g. `db.transaction(async (tx) => tx.query("SELECT " + id))`)!
			childTainted := make(map[string]taintInfo, len(tainted))
			for k, v := range tainted {
				childTainted[k] = v
			}
			analyzeCSTScopeTaint(node, lang, src, ext, childTainted, added, emit)
			return gts.WalkSkipChildren
		}
		k := node.Type(lang)
		switch k {
		case "variable_declarator", "assignment_expression", "assignment", "let_declaration", "local_declaration_statement":
			trackCSTAssignmentTaint(node, lang, src, tainted)
		case "call_expression", "call", "method_invocation", "invocation_expression", "object_creation_expression":
			checkCSTCallSink(node, lang, src, ext, tainted, added, emit)
		}
		return gts.WalkContinue
	})
}

func trackCSTAssignmentTaint(node *gts.Node, lang *gts.Language, src []byte, tainted map[string]taintInfo) {
	lhs := node.ChildByFieldName("name", lang)
	if lhs == nil {
		lhs = node.ChildByFieldName("left", lang)
	}
	if lhs == nil {
		lhs = node.ChildByFieldName("pattern", lang)
	}
	rhs := node.ChildByFieldName("value", lang)
	if rhs == nil {
		rhs = node.ChildByFieldName("right", lang)
	}
	if lhs == nil || rhs == nil {
		return
	}
	names := extractCSTBoundIdents(lhs, lang, src)
	if len(names) == 0 {
		return
	}
	if isCSTOuterSanitizer(rhs, lang, src) {
		for _, nm := range names {
			delete(tainted, nm)
		}
		return
	}
	ti, ok := evalCSTExprTaint(rhs, lang, src, tainted)
	if ok {
		for _, nm := range names {
			tainted[nm] = ti
		}
	} else {
		for _, nm := range names {
			delete(tainted, nm)
		}
	}
}

// extractCSTBoundIdents extracts bound variable names from simple identifiers AND JS/TS/Py destructuring patterns
// (`const { id, cmd: userCmd } = req.query`, `const [a, b] = req.body.items`, `a, b = request.args`).
func extractCSTBoundIdents(lhs *gts.Node, lang *gts.Language, src []byte) []string {
	k := lhs.Type(lang)
	if k == "identifier" || k == "shorthand_property_identifier_pattern" {
		if nm := strings.TrimSpace(lhs.Text(src)); nm != "" && nm != "_" {
			return []string{nm}
		}
		return nil
	}
	var names []string
	gts.Walk(lhs, func(n *gts.Node, _ int) gts.WalkAction {
		nk := n.Type(lang)
		switch nk {
		case "pair_pattern":
			// `{ propKey: localVar }` -> bind `localVar`, NOT `propKey`!
			if val := n.ChildByFieldName("value", lang); val != nil {
				names = append(names, extractCSTBoundIdents(val, lang, src)...)
			}
			return gts.WalkSkipChildren
		case "shorthand_property_identifier_pattern":
			if nm := strings.TrimSpace(n.Text(src)); nm != "" && nm != "_" {
				names = append(names, nm)
			}
			return gts.WalkSkipChildren
		case "identifier":
			// Skip property keys inside member/subscript expressions
			if p := n.Parent(); p != nil && (p.Type(lang) == "member_expression" || p.Type(lang) == "attribute") {
				return gts.WalkSkipChildren
			}
			if nm := strings.TrimSpace(n.Text(src)); nm != "" && nm != "_" {
				names = append(names, nm)
			}
		}
		return gts.WalkContinue
	})
	return names
}

func evalCSTExprTaint(expr *gts.Node, lang *gts.Language, src []byte, tainted map[string]taintInfo) (taintInfo, bool) {
	if expr == nil || isCSTOuterSanitizer(expr, lang, src) {
		return taintInfo{}, false
	}
	dyn := cstExprIsDynamicString(expr, lang, src)

	// Walk CST structurally: skip sanitized sub-expressions (`int(limit)`, `parseInt(n)`) without
	// clearing taint from sibling unsanitized operands (`"SELECT ... " + req.query.id + int(limit)`!).
	var found taintInfo
	ok := false
	gts.Walk(expr, func(n *gts.Node, _ int) gts.WalkAction {
		if isCSTOuterSanitizer(n, lang, src) {
			return gts.WalkSkipChildren
		}
		nk := n.Type(lang)
		// Plain quoted strings do NOT contain variable references (template_string / interpolated strings DO!).
		if nk == "string_literal" || nk == "raw_string_literal" || nk == "string_fragment" || nk == "string_content" || nk == "comment" {
			return gts.WalkSkipChildren
		}
		// Check direct HTTP / CLI source expressions on leaf/member/call/subscript nodes only (not whole outer concat!)
		if nk == "member_expression" || nk == "attribute" || nk == "subscript_expression" || nk == "subscript" || nk == "call_expression" || nk == "call" || nk == "field_expression" {
			nt := n.Text(src)
			if cstDirectHTTPSourceRe.MatchString(nt) && !strings.ContainsAny(nt, "+") {
				found = taintInfo{source: "http", direct: true, builtStr: dyn}
				ok = true
				return gts.WalkStop
			}
			if !ok && cstCLISourceRe.MatchString(nt) && !strings.ContainsAny(nt, "+") {
				found = taintInfo{source: "cli", direct: false, builtStr: dyn}
				ok = true
			}
		}
		if nk == "identifier" {
			// Skip property field names (e.g. `obj.id` shouldn't match tainted var `id` unless `obj` is tainted)
			if p := n.Parent(); p != nil {
				pk := p.Type(lang)
				if (pk == "member_expression" || pk == "attribute" || pk == "field_expression") &&
					(p.ChildByFieldName("property", lang) == n || p.ChildByFieldName("attribute", lang) == n || p.ChildByFieldName("field", lang) == n) {
					return gts.WalkContinue
				}
			}
			if ti, hit := tainted[strings.TrimSpace(n.Text(src))]; hit {
				found = ti
				if dyn {
					found.builtStr = true
				}
				ok = true
				return gts.WalkStop
			}
		}
		return gts.WalkContinue
	})
	return found, ok
}

// isCSTOuterSanitizer reports whether the outermost expression node itself is a true sanitizer call
// or numeric/type cast — NEVER matching a sanitizer buried inside a concatenated sibling operand!
func isCSTOuterSanitizer(n *gts.Node, lang *gts.Language, src []byte) bool {
	if n == nil {
		return false
	}
	for n.Type(lang) == "parenthesized_expression" && n.NamedChildCount() == 1 {
		n = n.NamedChild(0)
	}
	k := n.Type(lang)
	switch k {
	case "call_expression", "call", "method_invocation", "invocation_expression":
		fn := n.ChildByFieldName("function", lang)
		if fn == nil {
			fn = n.ChildByFieldName("name", lang)
		}
		if fn == nil && n.NamedChildCount() > 0 {
			fn = n.NamedChild(0)
		}
		if fn != nil {
			callee := strings.TrimSpace(fn.Text(src)) + "("
			return cstTrueSanitizerRe.MatchString(callee)
		}
	case "type_cast_expression", "cast_expression":
		return cstTrueSanitizerRe.MatchString(n.Text(src))
	}
	return false
}

func cstExprIsDynamicString(expr *gts.Node, lang *gts.Language, src []byte) bool {
	dynamic := false
	gts.Walk(expr, func(n *gts.Node, _ int) gts.WalkAction {
		nk := n.Type(lang)
		switch nk {
		case "template_substitution", "interpolation", "interpolated_string_expression":
			dynamic = true
			return gts.WalkStop
		case "binary_expression", "binary_operator":
			if op := n.ChildByFieldName("operator", lang); op != nil {
				ot := strings.TrimSpace(op.Text(src))
				if ot == "+" || ot == "%" {
					dynamic = true
					return gts.WalkStop
				}
			} else if strings.Contains(n.Text(src), "+") {
				dynamic = true
				return gts.WalkStop
			}
		case "call_expression", "call":
			fn := n.ChildByFieldName("function", lang)
			if fn != nil {
				ft := strings.TrimSpace(fn.Text(src))
				if strings.HasSuffix(ft, ".format") || strings.HasSuffix(ft, ".concat") || ft == "format!" || ft == "String.format" {
					dynamic = true
					return gts.WalkStop
				}
			}
		case "macro_invocation":
			if mac := n.ChildByFieldName("macro", lang); mac != nil && strings.HasSuffix(strings.TrimSpace(mac.Text(src)), "format") {
				dynamic = true
				return gts.WalkStop
			}
		}
		return gts.WalkContinue
	})
	return dynamic
}

func checkCSTCallSink(
	node *gts.Node,
	lang *gts.Language,
	src []byte,
	ext string,
	tainted map[string]taintInfo,
	added map[int]string,
	emit func(int, string, model.Severity, bool, string, string),
) {
	startLn := int(node.StartPoint().Row) + 1
	endLn := int(node.EndPoint().Row) + 1
	if !goLinesOverlapAdded(startLn, endLn, added) {
		return
	}

	callee := extractCSTCalleeName(node, lang, src)
	if callee == "" {
		return
	}
	args := extractCSTCallArgs(node, lang)
	if len(args) == 0 {
		return
	}
	firstArg := args[0]
	fullCallText := node.Text(src)

	// 1. Shell / Command Execution Sinks (checked FIRST so Node `child_process.exec(cmd)` / `exec(cmd)` is NOT misclassified as SQL!)
	isShellSink := false
	isNodeExec := false
	switch {
	case callee == "execSync" || strings.HasSuffix(callee, ".execSync") ||
		callee == "os.system" || callee == "libc.system" || callee == "system" ||
		callee == "Runtime.getRuntime().exec" || strings.HasSuffix(callee, ".getRuntime().exec") ||
		callee == "Process.Start":
		isShellSink = true
	case callee == "exec" || strings.HasSuffix(callee, "child_process.exec") || strings.HasSuffix(callee, "cp.exec"):
		// Distinguish Node `child_process.exec(cmd)` / standalone `exec(cmd)` from SQL `db.exec(sql)`!
		if callee == "exec" || strings.Contains(strings.ToLower(callee), "child_process") || strings.Contains(strings.ToLower(callee), "cp.") {
			isShellSink = true
			isNodeExec = true
		}
	case strings.HasPrefix(callee, "subprocess.") || callee == "spawnSync" || strings.HasSuffix(callee, ".spawnSync") || callee == "spawn" || strings.HasSuffix(callee, ".spawn"):
		if strings.Contains(fullCallText, "shell=True") || strings.Contains(fullCallText, "shell: true") || strings.Contains(fullCallText, "shell:true") {
			isShellSink = true
		}
	case ext == ".rs" && (strings.HasSuffix(callee, ".arg") && strings.Contains(fullCallText, `"-c"`)):
		isShellSink = true
	}
	if isShellSink {
		targetArg := firstArg
		if isNodeExec && len(args) == 0 {
			return
		}
		if ti, ok := evalCSTExprTaint(targetArg, lang, src, tainted); ok {
			if ti.source == "http" && ti.direct {
				emit(startLn, "TAINT_SQL_OR_CMD_INJECTION", model.SevBlocker, false,
					fmt.Sprintf("Direct HTTP input flows into shell execution `%s(...)`", callee),
					"Avoid shell execution; use execFile/spawn/subprocess with shell=False and an explicit argument array.")
			} else {
				emit(startLn, "TAINT_FLOW_ADVISORY", model.SevAdvisory, true,
					fmt.Sprintf("Tainted %s input flows into shell command `%s(...)`", ti.source, callee),
					"Prefer argument-array process invocation without shell interpolation.")
			}
		}
		return
	}

	// 2. SQL Sinks (1st arg MUST be a dynamic string — parameterized queries like `db.query("SELECT ... $1", [id])` have 0% FP!)
	isSQLSink := false
	leaf := callee
	if idx := strings.LastIndexAny(leaf, ".:"); idx >= 0 {
		leaf = leaf[idx+1:]
	}
	switch leaf {
	case "queryRaw", "executeQuery", "executeUpdate", "SqlCommand":
		isSQLSink = true
	case "query", "execute", "exec", "raw":
		// Avoid FPs on `RegExp.exec(...)`, `searchIndex.query(...)`, `router.query(...)`:
		// require a DB/SQL receiver hint OR an explicit SQL verb inside the 1st argument!
		lowCallee := strings.ToLower(callee)
		if leaf == "exec" && (strings.HasPrefix(callee, "/") || strings.Contains(lowCallee, "regex") || strings.Contains(lowCallee, "re.") || strings.Contains(lowCallee, "pattern")) {
			isSQLSink = false
		} else if isLikelySQLReceiver(lowCallee) || argLooksLikeSQL(firstArg.Text(src)) {
			isSQLSink = true
		}
	}
	if isSQLSink {
		if ti, ok := evalCSTExprTaint(firstArg, lang, src, tainted); ok && ti.builtStr {
			if ti.source == "http" && ti.direct {
				emit(startLn, "TAINT_SQL_OR_CMD_INJECTION", model.SevBlocker, false,
					fmt.Sprintf("Direct HTTP input flows into dynamic SQL query via `%s` without parameterization", callee),
					"Use parameterized placeholders ($1 / ?) instead of string interpolation or concatenation.")
			} else {
				emit(startLn, "TAINT_FLOW_ADVISORY", model.SevAdvisory, true,
					fmt.Sprintf("Dynamic SQL query in `%s` uses tainted %s input", callee, ti.source),
					"Prefer parameterized SQL queries.")
			}
			return
		}
	}

	// 3. Advisory-only Path Traversal & SSRF Sinks
	switch leaf {
	case "readFile", "readFileSync", "writeFile", "writeFileSync", "open", "sendFile", "ReadAllText":
		if ti, ok := evalCSTExprTaint(firstArg, lang, src, tainted); ok && ti.source == "http" {
			emit(startLn, "TAINT_FLOW_ADVISORY", model.SevAdvisory, true,
				fmt.Sprintf("HTTP input flows into filesystem call `%s` (potential path traversal)", callee),
				"Resolve against a fixed root directory and reject `..` traversal or use basename.")
		}
	case "fetch", "get", "post", "request", "urlopen":
		if callee == "fetch" || strings.HasPrefix(callee, "axios.") || strings.HasPrefix(callee, "requests.") || strings.Contains(callee, "urlopen") {
			if ti, ok := evalCSTExprTaint(firstArg, lang, src, tainted); ok {
				emit(startLn, "TAINT_FLOW_ADVISORY", model.SevAdvisory, true,
					fmt.Sprintf("Tainted %s input flows into outbound HTTP request `%s` (potential SSRF)", ti.source, callee),
					"Validate destination host against an explicit allowlist and block private IPs.")
			}
		}
	}
}

func extractCSTCalleeName(node *gts.Node, lang *gts.Language, src []byte) string {
	if node.Type(lang) == "object_creation_expression" {
		if ty := node.ChildByFieldName("type", lang); ty != nil {
			return strings.TrimSpace(ty.Text(src))
		}
	}
	if obj := node.ChildByFieldName("object", lang); obj != nil {
		if nm := node.ChildByFieldName("name", lang); nm != nil {
			return strings.TrimSpace(obj.Text(src)) + "." + strings.TrimSpace(nm.Text(src))
		}
	}
	if fn := node.ChildByFieldName("function", lang); fn != nil {
		return strings.TrimSpace(fn.Text(src))
	}
	if node.NamedChildCount() > 0 {
		return strings.TrimSpace(node.NamedChild(0).Text(src))
	}
	return ""
}

func extractCSTCallArgs(node *gts.Node, lang *gts.Language) []*gts.Node {
	argsNode := node.ChildByFieldName("arguments", lang)
	if argsNode == nil {
		for i := range node.NamedChildCount() {
			ch := node.NamedChild(i)
			k := ch.Type(lang)
			if k == "arguments" || k == "argument_list" {
				argsNode = ch
				break
			}
		}
	}
	if argsNode == nil {
		return nil
	}
	var out []*gts.Node
	for i := range argsNode.NamedChildCount() {
		ch := argsNode.NamedChild(i)
		if ch.Type(lang) == "comment" {
			continue
		}
		if ch.Type(lang) == "argument" && ch.NamedChildCount() > 0 {
			out = append(out, ch.NamedChild(0))
		} else {
			out = append(out, ch)
		}
	}
	return out
}

func isLikelySQLReceiver(lowCallee string) bool {
	recv, _, hasDot := strings.Cut(lowCallee, ".")
	if !hasDot {
		return false
	}
	for _, hint := range []string{
		"db", "sql", "conn", "tx", "pool", "cursor", "cur", "prisma", "knex",
		"sequelize", "typeorm", "drizzle", "mysql", "pg", "postgres", "sqlite",
		"session", "stmt", "statement", "datasource", "queryrunner", "database",
	} {
		if recv == hint || strings.HasSuffix(recv, "."+hint) || strings.HasSuffix(recv, "_"+hint) || strings.HasPrefix(recv, hint+"_") || strings.Contains(recv, hint) {
			return true
		}
	}
	return false
}

func argLooksLikeSQL(argText string) bool {
	up := strings.ToUpper(argText)
	for _, kw := range []string{"SELECT ", "INSERT ", "UPDATE ", "DELETE ", "DROP ", "ALTER ", "CREATE ", "WITH "} {
		if strings.Contains(up, kw) {
			return true
		}
	}
	return false
}
