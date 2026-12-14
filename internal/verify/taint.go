package verify

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/model"
)

var (
	// Direct HTTP request sources across TS/JS & Python (Go uses go/ast directly!).
	tsPyDirectHTTPSourceRe = regexp.MustCompile(`\b(?:req\.(?:query|body|params|headers)|request\.(?:args|form|values|json|get_json|GET|POST|data)|ctx\.query|c\.query|searchParams\.get)\b`)
	tsPyCLISourceRe        = regexp.MustCompile(`\b(?:process\.argv|sys\.argv|os\.environ|os\.getenv)\b`)
	tsPyAssignRe           = regexp.MustCompile(`^\s*(?:const|let|var)?\s*([A-Za-z_$][\w$]*)\s*=\s*(.+)$`)
	tsPySanitizerRe        = regexp.MustCompile(`\b(?:parseInt|Number|Boolean|encodeURIComponent|escape|sanitize|validate|whitelist|allowlist|int|float|shlex\.quote|filepath\.Base|path\.basename|os\.path\.basename|uuid)\s*\(`)
	tsPySQLSinkRe          = regexp.MustCompile(`\b(?:query|queryRaw|execute|exec|raw|Query|Exec|QueryRow)\s*\(([^)]+)\)`)
	tsPyShellSinkRe        = regexp.MustCompile(`\b(?:execSync|exec|spawnSync|os\.system|subprocess\.(?:run|Popen|call|check_output))\s*\(([^)]+)\)`)
	tsPyPathSinkRe         = regexp.MustCompile(`\b(?:readFile|readFileSync|writeFile|writeFileSync|open|sendFile)\s*\(([^)]+)\)`)
	tsPySSRFSinkRe         = regexp.MustCompile(`\b(?:fetch|axios\.(?:get|post|request)|requests\.(?:get|post|request)|urllib\.request\.urlopen|http\.Get)\s*\(([^)]+)\)`)
)

// CheckIntrafileTaint runs precision-gated intraprocedural reaching-definitions taint analysis
// strictly on newly added/modified production code (<15ms, 0 external deps):
//   - `TAINT_SQL_OR_CMD_INJECTION` (SevBlocker): ONLY direct HTTP request input flowing via
//     string concat / fmt.Sprintf / template literal into SQL 1st arg or shell command with
//     ZERO intervening branch/allowlist/sanitizer!
//   - `TAINT_FLOW_ADVISORY` (SevAdvisory, AdvisoryOnly: true): indirect/CLI/SSRF/path-traversal flows.
func CheckIntrafileTaint(relPath string, baseBytes, headBytes []byte) []model.Finding {
	relPath = strings.ReplaceAll(filepath.ToSlash(relPath), `\`, "/")
	if len(headBytes) == 0 || astcore.IsTestFile(relPath) || astcore.IsTestHelperFile(relPath) || isDocOrConfigPath(relPath) {
		return nil
	}
	headNorm := strings.ReplaceAll(string(headBytes), "\r\n", "\n")
	baseNorm := strings.ReplaceAll(string(baseBytes), "\r\n", "\n")
	added := diffAddedLines(baseNorm, headNorm)
	if len(added) == 0 {
		return nil
	}

	ext := strings.ToLower(filepath.Ext(relPath))
	switch ext {
	case ".go":
		return checkGoIntrafileTaint(relPath, []byte(headNorm), added)
	case ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".py":
		return checkScriptIntrafileTaint(relPath, headNorm, added)
	}
	return nil
}

type taintInfo struct {
	source   string // "http" | "cli"
	direct   bool   // true = direct HTTP input without sanitizer/allowlist branch
	builtStr bool   // true = passed through string concat / fmt.Sprintf / template
}

func checkGoIntrafileTaint(relPath string, src []byte, added map[int]string) []model.Finding {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, relPath, src, 0)
	if err != nil || file == nil {
		return nil
	}
	var findings []model.Finding
	seen := make(map[string]bool)

	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			continue
		}
		startLine := fset.Position(fn.Pos()).Line
		endLine := fset.Position(fn.End()).Line
		// Fast path: skip untouched functions!
		hasAdded := false
		for ln := range added {
			if ln >= startLine && ln <= endLine {
				hasAdded = true
				break
			}
		}
		if !hasAdded {
			continue
		}

		tainted := make(map[string]taintInfo)
		validatedVars := make(map[string]bool)

		walkGoStmtsTaint(fset, fn.Body.List, tainted, validatedVars, added, func(ln int, ruleID string, sev model.Severity, advOnly bool, msg, hint string) {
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
		})
	}
	return findings
}

func walkGoStmtsTaint(fset *token.FileSet, stmts []ast.Stmt, tainted map[string]taintInfo, validated map[string]bool, added map[int]string, emit func(int, string, model.Severity, bool, string, string)) {
	for _, stmt := range stmts {
		switch s := stmt.(type) {
		case *ast.DeclStmt:
			if gd, ok := s.Decl.(*ast.GenDecl); ok && gd.Tok == token.VAR {
				for _, spec := range gd.Specs {
					vs, ok := spec.(*ast.ValueSpec)
					if !ok {
						continue
					}
					for i, id := range vs.Names {
						if id.Name == "_" || i >= len(vs.Values) {
							continue
						}
						if ti, ok := evalGoExprTaint(vs.Values[i], tainted, validated); ok {
							tainted[id.Name] = ti
						} else {
							delete(tainted, id.Name)
						}
						checkGoExprSinksDeep(fset, vs.Values[i], tainted, validated, added, emit)
					}
				}
			}
		case *ast.AssignStmt:
			for i, lhs := range s.Lhs {
				id, ok := lhs.(*ast.Ident)
				if !ok || id.Name == "_" || i >= len(s.Rhs) {
					continue
				}
				if ti, ok := evalGoExprTaint(s.Rhs[i], tainted, validated); ok {
					tainted[id.Name] = ti
				} else {
					delete(tainted, id.Name)
				}
			}
			for _, rhs := range s.Rhs {
				checkGoExprSinksDeep(fset, rhs, tainted, validated, added, emit)
			}
		case *ast.IfStmt:
			if s.Init != nil {
				walkGoStmtsTaint(fset, []ast.Stmt{s.Init}, tainted, validated, added, emit)
			}
			// An intervening branch checking/validating a tainted variable downgrades direct taint!
			ast.Inspect(s.Cond, func(n ast.Node) bool {
				if id, ok := n.(*ast.Ident); ok {
					if _, isT := tainted[id.Name]; isT {
						validated[id.Name] = true
					}
				}
				return true
			})
			if s.Body != nil {
				walkGoStmtsTaint(fset, s.Body.List, tainted, validated, added, emit)
			}
			if s.Else != nil {
				switch els := s.Else.(type) {
				case *ast.BlockStmt:
					walkGoStmtsTaint(fset, els.List, tainted, validated, added, emit)
				case *ast.IfStmt:
					walkGoStmtsTaint(fset, []ast.Stmt{els}, tainted, validated, added, emit)
				}
			}
		case *ast.SwitchStmt:
			if s.Init != nil {
				walkGoStmtsTaint(fset, []ast.Stmt{s.Init}, tainted, validated, added, emit)
			}
			if s.Tag != nil {
				if id, ok := s.Tag.(*ast.Ident); ok {
					validated[id.Name] = true
				}
			}
			if s.Body != nil {
				for _, cl := range s.Body.List {
					if cc, ok := cl.(*ast.CaseClause); ok {
						walkGoStmtsTaint(fset, cc.Body, tainted, validated, added, emit)
					}
				}
			}
		case *ast.ForStmt:
			if s.Body != nil {
				walkGoStmtsTaint(fset, s.Body.List, tainted, validated, added, emit)
			}
		case *ast.RangeStmt:
			if s.Body != nil {
				walkGoStmtsTaint(fset, s.Body.List, tainted, validated, added, emit)
			}
		case *ast.BlockStmt:
			walkGoStmtsTaint(fset, s.List, tainted, validated, added, emit)
		case *ast.GoStmt:
			if s.Call != nil {
				checkGoExprSinksDeep(fset, s.Call, tainted, validated, added, emit)
			}
		case *ast.DeferStmt:
			if s.Call != nil {
				checkGoExprSinksDeep(fset, s.Call, tainted, validated, added, emit)
			}
		case *ast.ExprStmt:
			checkGoExprSinksDeep(fset, s.X, tainted, validated, added, emit)
		case *ast.ReturnStmt:
			for _, r := range s.Results {
				checkGoExprSinksDeep(fset, r, tainted, validated, added, emit)
			}
		}
	}
}

// checkGoExprSinksDeep descends into chained receiver calls (`exec.Command(...).CombinedOutput()`,
// `db.QueryRow(...).Scan(&x)`) AND inline `FuncLit` handlers (`http.HandleFunc(..., func(w, r) { ... })`)!
func checkGoExprSinksDeep(fset *token.FileSet, expr ast.Expr, tainted map[string]taintInfo, validated map[string]bool, added map[int]string, emit func(int, string, model.Severity, bool, string, string)) {
	if expr == nil {
		return
	}
	ast.Inspect(expr, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.FuncLit:
			if x.Body != nil {
				subT := make(map[string]taintInfo, len(tainted))
				for k, v := range tainted {
					subT[k] = v
				}
				subV := make(map[string]bool, len(validated))
				for k, v := range validated {
					subV[k] = v
				}
				walkGoStmtsTaint(fset, x.Body.List, subT, subV, added, emit)
			}
			return false
		case *ast.CallExpr:
			checkGoCallSink(fset, x, tainted, validated, added, emit)
		}
		return true
	})
}

func evalGoExprTaint(expr ast.Expr, tainted map[string]taintInfo, validated map[string]bool) (taintInfo, bool) {
	if expr == nil {
		return taintInfo{}, false
	}
	switch e := expr.(type) {
	case *ast.ParenExpr:
		return evalGoExprTaint(e.X, tainted, validated)
	case *ast.Ident:
		if ti, ok := tainted[e.Name]; ok {
			if validated[e.Name] {
				ti.direct = false
			}
			return ti, true
		}
	case *ast.BinaryExpr:
		if e.Op == token.ADD {
			if ti, ok := evalGoExprTaint(e.X, tainted, validated); ok {
				ti.builtStr = true
				return ti, true
			}
			if ti, ok := evalGoExprTaint(e.Y, tainted, validated); ok {
				ti.builtStr = true
				return ti, true
			}
		}
	case *ast.CallExpr:
		callee := goTaintCallee(e.Fun)
		low := strings.ToLower(callee)
		// Known sanitizers clear taint!
		if strings.Contains(low, "strconv.atoi") || strings.Contains(low, "strconv.parse") ||
			strings.Contains(low, "filepath.base") || strings.Contains(low, "path.base") ||
			strings.Contains(low, "url.queryescape") || strings.Contains(low, "html.escapestring") ||
			strings.Contains(low, "sanitize") || strings.Contains(low, "validate") {
			return taintInfo{}, false
		}
		// Direct HTTP input sources
		if strings.HasSuffix(callee, ".FormValue") || strings.HasSuffix(callee, ".PostFormValue") ||
			strings.HasSuffix(callee, ".PathValue") || strings.HasSuffix(callee, ".Header.Get") ||
			strings.HasSuffix(callee, ".URL.Query") || strings.Contains(callee, ".URL.Query().Get") ||
			strings.HasSuffix(callee, ".QueryParam") || strings.HasSuffix(callee, ".Param") {
			return taintInfo{source: "http", direct: true}, true
		}
		// Chained `q := r.URL.Query(); v := q.Get("id")`
		if sel, ok := e.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "Get" {
			if ti, ok := evalGoExprTaint(sel.X, tainted, validated); ok {
				return ti, true
			}
		}
		// CLI / env sources -> advisory only
		if callee == "os.Getenv" || callee == "flag.Arg" {
			return taintInfo{source: "cli", direct: false}, true
		}
		// String formatting propagates & marks builtStr=true
		if callee == "fmt.Sprintf" || callee == "strings.Join" || callee == "strings.ReplaceAll" {
			for _, arg := range e.Args {
				if ti, ok := evalGoExprTaint(arg, tainted, validated); ok {
					ti.builtStr = true
					return ti, true
				}
			}
		}
	case *ast.IndexExpr:
		if sel, ok := e.X.(*ast.SelectorExpr); ok && goTaintCallee(sel) == "os.Args" {
			return taintInfo{source: "cli", direct: false}, true
		}
	}
	return taintInfo{}, false
}

func checkGoCallSink(fset *token.FileSet, expr ast.Expr, tainted map[string]taintInfo, validated map[string]bool, added map[int]string, emit func(int, string, model.Severity, bool, string, string)) {
	call, ok := expr.(*ast.CallExpr)
	if !ok {
		return
	}
	ln := fset.Position(call.Pos()).Line
	if _, isAdded := added[ln]; !isAdded {
		return
	}
	callee := goTaintCallee(call.Fun)
	// 1. SQL sink: db.Query(q, ...), db.QueryContext(ctx, q, ...), db.Exec(q, ...), db.QueryRow(q, ...)
	sqlArgIdx := -1
	switch {
	case strings.HasSuffix(callee, ".Query") || strings.HasSuffix(callee, ".Exec") || strings.HasSuffix(callee, ".QueryRow"):
		sqlArgIdx = 0
	case strings.HasSuffix(callee, ".QueryContext") || strings.HasSuffix(callee, ".ExecContext") || strings.HasSuffix(callee, ".QueryRowContext"):
		sqlArgIdx = 1
	}
	if sqlArgIdx >= 0 && len(call.Args) > sqlArgIdx {
		if ti, ok := evalGoExprTaint(call.Args[sqlArgIdx], tainted, validated); ok && ti.builtStr {
			if ti.source == "http" && ti.direct {
				emit(ln, "TAINT_SQL_OR_CMD_INJECTION", model.SevBlocker, false,
					fmt.Sprintf("Direct HTTP input flows into dynamic SQL query via `%s` without parameterization", callee),
					"Use parameterized placeholders ($1 / ?) instead of string concatenation or fmt.Sprintf.")
			} else {
				emit(ln, "TAINT_FLOW_ADVISORY", model.SevAdvisory, true,
					fmt.Sprintf("Dynamic SQL query in `%s` uses tainted input (%s)", callee, ti.source),
					"Prefer parameterized SQL placeholders.")
			}
			return
		}
	}

	// 2. Shell command sink: exec.Command("sh", "-c", taintedCmd) / exec.CommandContext(ctx, "sh", "-c", taintedCmd)
	if callee == "exec.Command" || callee == "exec.CommandContext" {
		baseIdx := 0
		if callee == "exec.CommandContext" {
			baseIdx = 1
		}
		if len(call.Args) >= baseIdx+3 {
			binLit := strings.Trim(goBasicStr(call.Args[baseIdx]), `"`)
			flagLit := strings.Trim(goBasicStr(call.Args[baseIdx+1]), `"`)
			if (binLit == "sh" || binLit == "bash" || binLit == "/bin/sh" || binLit == "cmd" || binLit == "powershell") &&
				(flagLit == "-c" || flagLit == "/c" || flagLit == "-Command") {
				if ti, ok := evalGoExprTaint(call.Args[baseIdx+2], tainted, validated); ok {
					if ti.source == "http" && ti.direct {
						emit(ln, "TAINT_SQL_OR_CMD_INJECTION", model.SevBlocker, false,
							fmt.Sprintf("Direct HTTP input flows into shell execution `%s(%q, %q, ...)`", callee, binLit, flagLit),
							"Pass arguments directly to exec.Command without invoking a shell (`sh -c`).")
					} else {
						emit(ln, "TAINT_FLOW_ADVISORY", model.SevAdvisory, true,
							fmt.Sprintf("Tainted input flows into shell execution `%s(%q, %q, ...)`", callee, binLit, flagLit),
							"Avoid shell interpolation; pass fixed binary and arg slice directly.")
					}
					return
				}
			}
		}
	}

	// 3. Advisory-only SSRF & Path Traversal sinks (`http.Get`, `os.ReadFile`, `os.Open`)
	if callee == "http.Get" || callee == "http.Post" {
		if len(call.Args) > 0 {
			if ti, ok := evalGoExprTaint(call.Args[0], tainted, validated); ok {
				emit(ln, "TAINT_FLOW_ADVISORY", model.SevAdvisory, true,
					fmt.Sprintf("Tainted %s input flows into outbound HTTP request `%s` (potential SSRF)", ti.source, callee),
					"Validate destination host against an allowlist and block private/link-local IPs.")
			}
		}
	}
	if callee == "os.ReadFile" || callee == "os.Open" || callee == "os.WriteFile" {
		if len(call.Args) > 0 {
			if ti, ok := evalGoExprTaint(call.Args[0], tainted, validated); ok && ti.source == "http" {
				emit(ln, "TAINT_FLOW_ADVISORY", model.SevAdvisory, true,
					fmt.Sprintf("HTTP input flows into filesystem call `%s` (potential path traversal)", callee),
					"Confine filesystem access with `os.OpenRoot` or validate with `filepath.IsLocal`.")
			}
		}
	}
}

func goTaintCallee(expr ast.Expr) string {
	switch e := expr.(type) {
	case *ast.Ident:
		return e.Name
	case *ast.SelectorExpr:
		left := goTaintCallee(e.X)
		if left == "" {
			return e.Sel.Name
		}
		return left + "." + e.Sel.Name
	case *ast.CallExpr:
		return goTaintCallee(e.Fun) + "()"
	}
	return ""
}

func goBasicStr(expr ast.Expr) string {
	if bl, ok := expr.(*ast.BasicLit); ok && bl.Kind == token.STRING {
		return bl.Value
	}
	return ""
}

// checkScriptIntrafileTaint runs precision-gated intraprocedural taint for TS/JS & Python.
func checkScriptIntrafileTaint(relPath, headNorm string, added map[int]string) []model.Finding {
	lines := strings.Split(headNorm, "\n")
	tainted := make(map[string]taintInfo)
	validated := make(map[string]bool)
	var findings []model.Finding
	seen := make(map[string]bool)

	// Inspect ONLY code outside plain string literals OR inside `${...}` / Python `f"...{...}"` interpolations,
	// so safe parameterized SQL like `db.query("SELECT a + b FROM t WHERE id = $1", [id])` has 0% FP!
	hasTaintedIdentInExpr := func(arg string) (taintInfo, bool) {
		evalTarget := extractDynamicCodeRegions(arg)
		if evalTarget == "" {
			return taintInfo{}, false
		}
		for name, ti := range tainted {
			if containsWholeWord(evalTarget, name) {
				if validated[name] {
					ti.direct = false
				}
				return ti, true
			}
		}
		return taintInfo{}, false
	}
	isDynamicString := func(s string) bool {
		if strings.Contains(s, "${") || strings.Contains(s, "f\"") || strings.Contains(s, "f'") || strings.Contains(s, ".format(") {
			return true
		}
		codeOnly := maskPlainQuotes(s)
		return strings.Contains(codeOnly, "+") || strings.Contains(codeOnly, "%")
	}

	for i, line := range lines {
		ln := i + 1
		trim := strings.TrimSpace(line)
		if trim == "" || strings.HasPrefix(trim, "//") || strings.HasPrefix(trim, "#") {
			continue
		}
		// Reset per-function taint map on new function or route-handler boundaries so taint stays strictly intraprocedural!
		if strings.HasPrefix(trim, "def ") || strings.HasPrefix(trim, "async def ") ||
			strings.HasPrefix(trim, "function ") || strings.HasPrefix(trim, "export function ") ||
			strings.HasPrefix(trim, "export async function ") ||
			(strings.Contains(trim, "=> {") && (strings.Contains(trim, "(req") || strings.Contains(trim, "(ctx") || strings.Contains(trim, "(c,") || strings.Contains(trim, "(c)"))) {
			clear(tainted)
			clear(validated)
			continue
		}
		// Branch/guard check marks variable as validated (downgrading Blocker -> Advisory)
		if strings.HasPrefix(trim, "if ") || strings.HasPrefix(trim, "if(") {
			for name := range tainted {
				if containsWholeWord(trim, name) {
					validated[name] = true
				}
			}
		}
		// Assignment tracking
		if m := tsPyAssignRe.FindStringSubmatch(line); len(m) == 3 {
			lhs, rhs := m[1], m[2]
			if tsPySanitizerRe.MatchString(rhs) {
				delete(tainted, lhs)
			} else if tsPyDirectHTTPSourceRe.MatchString(rhs) {
				tainted[lhs] = taintInfo{source: "http", direct: true, builtStr: isDynamicString(rhs)}
			} else if tsPyCLISourceRe.MatchString(rhs) {
				tainted[lhs] = taintInfo{source: "cli", direct: false, builtStr: isDynamicString(rhs)}
			} else if ti, ok := hasTaintedIdentInExpr(rhs); ok {
				if isDynamicString(rhs) {
					ti.builtStr = true
				}
				tainted[lhs] = ti
			}
		}

		if _, isAdded := added[ln]; !isAdded {
			continue
		}

		emit := func(ruleID string, sev model.Severity, advOnly bool, msg, hint string) {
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

		// SQL sink (balanced-paren arg extraction handles nested calls like `request.args.get('id')`!)
		if argsText, ok := extractBalancedCallArgs(line, []string{"query", "queryRaw", "execute", "exec", "raw", "Query", "Exec", "QueryRow"}); ok {
			firstArg := splitFirstTopLevelArg(argsText)
			if !tsPySanitizerRe.MatchString(firstArg) {
				evalFirst := extractDynamicCodeRegions(firstArg)
				directInline := tsPyDirectHTTPSourceRe.MatchString(evalFirst) && isDynamicString(firstArg)
				ti, hasVar := hasTaintedIdentInExpr(firstArg)
				if directInline || (hasVar && (ti.builtStr || isDynamicString(firstArg))) {
					if directInline || (ti.source == "http" && ti.direct) {
						emit("TAINT_SQL_OR_CMD_INJECTION", model.SevBlocker, false,
							"Direct HTTP input flows into dynamic SQL query without parameterization",
							"Use bound SQL parameters ($1 / ? / %s params tuple) instead of string interpolation.")
					} else {
						emit("TAINT_FLOW_ADVISORY", model.SevAdvisory, true,
							"Tainted input flows into dynamic SQL query",
							"Prefer bound SQL parameters.")
					}
					continue
				}
			}
		}

		// Shell command sink (balanced-paren extraction so inner `request.args.get('d')` doesn't truncate `shell=True`!)
		if argsText, ok := extractBalancedCallArgs(line, []string{"execSync", "exec", "spawnSync", "os.system", "subprocess.run", "subprocess.Popen", "subprocess.call", "subprocess.check_output"}); ok {
			isShell := strings.Contains(line, "execSync") || strings.Contains(line, "os.system") ||
				strings.Contains(argsText, "shell=True") || strings.Contains(argsText, "sh -c")
			if isShell && !tsPySanitizerRe.MatchString(argsText) {
				evalArgs := extractDynamicCodeRegions(argsText)
				directInline := tsPyDirectHTTPSourceRe.MatchString(evalArgs)
				ti, hasVar := hasTaintedIdentInExpr(argsText)
				if directInline || hasVar {
					if directInline || (ti.source == "http" && ti.direct) {
						emit("TAINT_SQL_OR_CMD_INJECTION", model.SevBlocker, false,
							"Direct HTTP input flows into shell command execution",
							"Use execFile/subprocess with an argument array and shell=False.")
					} else {
						emit("TAINT_FLOW_ADVISORY", model.SevAdvisory, true,
							"Tainted input flows into shell command execution",
							"Avoid shell=True / shell interpolation; pass an argument list.")
					}
					continue
				}
			}
		}

		// Advisory-only SSRF & path traversal
		if m := tsPySSRFSinkRe.FindStringSubmatch(line); len(m) >= 2 {
			if tsPyDirectHTTPSourceRe.MatchString(extractDynamicCodeRegions(m[1])) {
				emit("TAINT_FLOW_ADVISORY", model.SevAdvisory, true,
					"HTTP input flows into outbound request URL (potential SSRF)",
					"Validate URL host against an explicit allowlist.")
			} else if ti, ok := hasTaintedIdentInExpr(m[1]); ok && ti.source == "http" {
				emit("TAINT_FLOW_ADVISORY", model.SevAdvisory, true,
					"HTTP input flows into outbound request URL (potential SSRF)",
					"Validate URL host against an explicit allowlist.")
			}
		}
		if m := tsPyPathSinkRe.FindStringSubmatch(line); len(m) >= 2 {
			firstArg := splitFirstTopLevelArg(m[1])
			if !tsPySanitizerRe.MatchString(firstArg) {
				if ti, ok := hasTaintedIdentInExpr(firstArg); ok && ti.source == "http" {
					emit("TAINT_FLOW_ADVISORY", model.SevAdvisory, true,
						"HTTP input flows into filesystem path operation (potential path traversal)",
						"Resolve and confine path to an allowed base directory.")
				}
			}
		}
	}
	return findings
}

// extractDynamicCodeRegions returns code outside plain quotes PLUS `${...}` (JS/TS template) and `f"...{...}"` (Python f-string) expressions.
func extractDynamicCodeRegions(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		// Python f-string: f"..." or f'...'
		if (c == 'f' || c == 'F') && i+1 < len(s) && (s[i+1] == '"' || s[i+1] == '\'') {
			q := s[i+1]
			i += 2
			inInterp := 0
			for i < len(s) {
				if s[i] == '\\' && i+1 < len(s) {
					i += 2
					continue
				}
				if s[i] == q && inInterp == 0 {
					break
				}
				if s[i] == '{' {
					inInterp++
					b.WriteByte(' ')
				} else if s[i] == '}' && inInterp > 0 {
					inInterp--
					b.WriteByte(' ')
				} else if inInterp > 0 {
					b.WriteByte(s[i])
				}
				i++
			}
			continue
		}
		// JS/TS template literal: `...${expr}...`
		if c == '`' {
			i++
			inInterp := 0
			for i < len(s) {
				if s[i] == '\\' && i+1 < len(s) {
					i += 2
					continue
				}
				if s[i] == '`' && inInterp == 0 {
					break
				}
				if s[i] == '$' && i+1 < len(s) && s[i+1] == '{' {
					inInterp++
					b.WriteByte(' ')
					i += 2
					continue
				}
				if s[i] == '}' && inInterp > 0 {
					inInterp--
					b.WriteByte(' ')
					i++
					continue
				}
				if inInterp > 0 {
					b.WriteByte(s[i])
				}
				i++
			}
			continue
		}
		// Plain quoted string literal: skip verbatim contents so SQL column names (`"id"`) never match variables!
		if c == '"' || c == '\'' {
			q := c
			i++
			for i < len(s) {
				if s[i] == '\\' && i+1 < len(s) {
					i += 2
					continue
				}
				if s[i] == q {
					break
				}
				i++
			}
			b.WriteByte(' ')
			continue
		}
		b.WriteByte(c)
	}
	return b.String()
}

func maskPlainQuotes(s string) string {
	return extractDynamicCodeRegions(s)
}

func extractBalancedCallArgs(line string, callees []string) (string, bool) {
	for _, name := range callees {
		needle := name + "("
		idx := strings.Index(line, needle)
		for idx >= 0 {
			// Check word boundary before callee
			if idx > 0 {
				prev := line[idx-1]
				if (prev >= 'a' && prev <= 'z') || (prev >= 'A' && prev <= 'Z') || (prev >= '0' && prev <= '9') || prev == '_' {
					next := strings.Index(line[idx+1:], needle)
					if next < 0 {
						break
					}
					idx = idx + 1 + next
					continue
				}
			}
			start := idx + len(needle)
			depth := 1
			inQ := byte(0)
			for j := start; j < len(line); j++ {
				ch := line[j]
				if inQ != 0 {
					if ch == '\\' && j+1 < len(line) {
						j++
						continue
					}
					if ch == inQ {
						inQ = 0
					}
					continue
				}
				if ch == '"' || ch == '\'' || ch == '`' {
					inQ = ch
					continue
				}
				if ch == '(' {
					depth++
				} else if ch == ')' {
					depth--
					if depth == 0 {
						return line[start:j], true
					}
				}
			}
			return line[start:], true
		}
	}
	return "", false
}

func splitFirstTopLevelArg(args string) string {
	depth := 0
	inQ := byte(0)
	for i := 0; i < len(args); i++ {
		ch := args[i]
		if inQ != 0 {
			if ch == '\\' && i+1 < len(args) {
				i++
				continue
			}
			if ch == inQ {
				inQ = 0
			}
			continue
		}
		if ch == '"' || ch == '\'' || ch == '`' {
			inQ = ch
			continue
		}
		switch ch {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			if depth > 0 {
				depth--
			}
		case ',':
			if depth == 0 {
				return args[:i]
			}
		}
	}
	return args
}
