package astcore

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"go/ast"
	"go/token"

	"github.com/seaG7/Loup/internal/model"
	"slices"
	"strings"
	"unicode/utf8"
)

var (
	envKeyNameRe = model.NewLazyRegexp(`^[A-Z][A-Z0-9_]{1,63}$`)

	// Language-agnostic production env var patterns (never run on test files or comments!).
	envAccessPatterns = []*model.LazyRegexp{model.NewLazyRegexp(`\b(?:os\.Getenv|os\.LookupEnv|viper\.Get\w*|env::var|env::var_os|option_env!|os\.getenv|os\.environ\.get|System\.getenv|Environment\.GetEnvironmentVariable|ENV\.fetch|getenv|Deno\.env\.get)\s*\(\s*["']([A-Z][A-Z0-9_]{1,63})["']`), model.NewLazyRegexp(`\b(?:process\.env|import\.meta\.env)\.([A-Z][A-Z0-9_]{1,63})\b`), model.NewLazyRegexp(`\b(?:process\.env|os\.environ|ENV)\[\s*["']([A-Z][A-Z0-9_]{1,63})["']\s*\]`)}
	envDestructureRe  = model.NewLazyRegexp(`\{([^}]+)\}\s*=\s*(?:process\.env|import\.meta\.env)\b`)

	// Python FastAPI/Flask/Blueprint decorators: @app.get("/users"), @router.get(path="/users"), @app.route(...)
	pyDecStartRe     = model.NewLazyRegexp(`(?m)^[ \t]*@(\w+(?:\.\w+)*)\.(get|post|put|patch|delete|options|head|route|api_route)\s*\(`)
	pyRouterPrefixRe = model.NewLazyRegexp(`(?m)^[ \t]*(\w+)\s*=\s*(?:[A-Za-z_][A-Za-z0-9_.]*\.)?(?:APIRouter|Blueprint)\s*\(`)
	pyDefAfterDecRe  = model.NewLazyRegexp(`(?m)^[ \t]*(?:async[ \t]+)?def[ \t]+([A-Za-z_][A-Za-z0-9_]*)\s*\(`)
	pyDjangoPathRe   = model.NewLazyRegexp(`\b(?:re_path|path)\s*\(\s*[rRbB]?["']([^"']*)["'](?:\s*,\s*([A-Za-z_][A-Za-z0-9_.]*))?`)

	// SQL CREATE/ALTER TABLE patterns (pure Go, zero SQL grammar needed)
	sqlCreateTableRe = model.NewLazyRegexp(`(?i)\bCREATE\s+(?:(?:TEMP(?:ORARY)?|UNLOGGED)\s+)?TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?["` + "`" + `\[]?([a-zA-Z0-9_.]+)["` + "`" + `\]]?`)
	sqlAlterTableRe  = model.NewLazyRegexp(`(?i)\bALTER\s+TABLE\s+(?:IF\s+EXISTS\s+)?["` + "`" + `\[]?([a-zA-Z0-9_.]+)["` + "`" + `\]]?`)
	sqlAddColRe      = model.NewLazyRegexp(`(?i)\bALTER\s+TABLE\s+(?:IF\s+EXISTS\s+)?["` + "`" + `\[]?([a-zA-Z0-9_.]+)["` + "`" + `\]]?\s+ADD\s+(?:COLUMN\s+)?(?:IF\s+NOT\s+EXISTS\s+)?["` + "`" + `\[]?([a-zA-Z_][a-zA-Z0-9_]*)["` + "`" + `\]]?\s+([A-Za-z_][A-Za-z0-9_]*(?:\s*\([^)]*\))?)`)
)

func truncateUTF8Bytes(s string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	if len(s) <= maxBytes {
		return s
	}
	i := maxBytes
	for i > 0 && !utf8.RuneStart(s[i]) {
		i--
	}
	return s[:i]
}

// extractEnvKeys scans production source (skipping line & block comments) for referenced environment variable keys.
func extractEnvKeys(src []byte) []string {
	return extractEnvKeysForLang("", src)
}

func extractEnvKeysForLang(lang Language, src []byte) []string {
	// Fast byte pre-check skips full line-by-line regex scanning on ~90% of source files!
	if !bytes.Contains(src, []byte("env")) && !bytes.Contains(src, []byte("Env")) &&
		!bytes.Contains(src, []byte("ENV")) && !bytes.Contains(src, []byte("viper")) {
		return nil
	}
	seen := make(map[string]struct{})
	var out []string
	addKey := func(k string) {
		if envKeyNameRe.MatchString(k) {
			if _, ok := seen[k]; !ok {
				seen[k] = struct{}{}
				out = append(out, k)
			}
		}
	}

	inBlockComment := false
	for line := range strings.SplitSeq(string(src), "\n") {
		if inBlockComment {
			if end := strings.Index(line, "*/"); end >= 0 {
				line = line[end+2:]
				inBlockComment = false
			} else {
				continue
			}
		}
		if start := strings.Index(line, "/*"); start >= 0 {
			if end := strings.Index(line[start+2:], "*/"); end >= 0 {
				line = line[:start] + line[start+2+end+2:]
			} else {
				line = line[:start]
				inBlockComment = true
			}
		}
		// Strip trailing inline comments string-safely with language-aware comment syntax (`#`, `--`, `//`)!
		if tail := findLineCommentTail(lang, line); tail != "" {
			line = line[:len(line)-len(tail)]
		}
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		for _, re := range envAccessPatterns {
			for _, m := range re.FindAllStringSubmatch(trimmed, -1) {
				if len(m) >= 2 {
					addKey(m[1])
				}
			}
		}
		for _, m := range envDestructureRe.FindAllStringSubmatch(trimmed, -1) {
			if len(m) >= 2 {
				for part := range strings.SplitSeq(m[1], ",") {
					tok := strings.TrimSpace(part)
					if k, _, ok := strings.Cut(tok, ":"); ok {
						tok = strings.TrimSpace(k)
					}
					if k, _, ok := strings.Cut(tok, "="); ok {
						tok = strings.TrimSpace(k)
					}
					addKey(tok)
				}
			}
		}
	}
	slices.Sort(out)
	return out
}

// goTypeSpecKindAndSig returns refined kind ("struct" | "interface" | "type") and a compact 1-line signature
// preserving Go generics TypeParams (`[K comparable, V any]`).
func goTypeSpecKindAndSig(src []byte, fset *token.FileSet, s *ast.TypeSpec) (string, string) {
	typeName := s.Name.Name
	if s.TypeParams != nil && len(s.TypeParams.List) > 0 {
		if tp := compactGoExpr(src, fset, s.TypeParams); tp != "" {
			typeName += tp
		}
	}

	switch t := s.Type.(type) {
	case *ast.StructType:
		var fields []string
		hasUnexported := false
		if t.Fields != nil {
			for _, f := range t.Fields.List {
				tStr := compactGoExpr(src, fset, f.Type)
				if len(f.Names) == 0 {
					fields = append(fields, tStr)
					continue
				}
				var exportedNames, allNames []string
				for _, n := range f.Names {
					allNames = append(allNames, n.Name)
					if ast.IsExported(n.Name) {
						exportedNames = append(exportedNames, n.Name)
					} else {
						hasUnexported = true
					}
				}
				names := exportedNames
				if len(names) == 0 && !ast.IsExported(s.Name.Name) {
					names = allNames
				}
				if len(names) > 0 {
					fields = append(fields, strings.Join(names, ", ")+" "+tStr)
				}
			}
		}
		if len(fields) == 0 {
			if hasUnexported {
				return "struct", "type " + typeName + " struct { /* unexported */ }"
			}
			return "struct", "type " + typeName + " struct{}"
		}
		if len(fields) > 8 {
			tailSum := sha256.Sum256([]byte(strings.Join(fields[8:], "\x00")))
			fields = append(fields[:8:8], "+more[h:"+hex.EncodeToString(tailSum[:4])+"]")
		}
		return "struct", "type " + typeName + " struct { " + strings.Join(fields, "; ") + " }"

	case *ast.InterfaceType:
		var methods []string
		if t.Methods != nil {
			for _, m := range t.Methods.List {
				tStr := compactGoExpr(src, fset, m.Type)
				if len(m.Names) == 0 {
					methods = append(methods, tStr)
					continue
				}
				tStr = strings.TrimPrefix(tStr, "func")
				for _, n := range m.Names {
					methods = append(methods, n.Name+tStr)
				}
			}
		}
		if len(methods) == 0 {
			return "interface", "type " + typeName + " interface{}"
		}
		if len(methods) > 8 {
			tailSum := sha256.Sum256([]byte(strings.Join(methods[8:], "\x00")))
			methods = append(methods[:8:8], "+more[h:"+hex.EncodeToString(tailSum[:4])+"]")
		}
		return "interface", "type " + typeName + " interface { " + strings.Join(methods, "; ") + " }"

	default:
		tStr := compactGoExpr(src, fset, s.Type)
		if tStr == "" {
			return "type", "type " + typeName
		}
		if s.Assign.IsValid() {
			return "type", "type " + typeName + " = " + tStr
		}
		return "type", "type " + typeName + " " + tStr
	}
}

func goValueSpecSig(src []byte, fset *token.FileSet, tok token.Token, s *ast.ValueSpec, idx int, name string) string {
	prefix := "var "
	if tok == token.CONST {
		prefix = "const "
	}
	var b strings.Builder
	b.WriteString(prefix)
	b.WriteString(name)
	if s.Type != nil {
		if ts := compactGoExpr(src, fset, s.Type); ts != "" {
			b.WriteByte(' ')
			b.WriteString(ts)
		}
	}
	if idx < len(s.Values) {
		if vs := compactGoExpr(src, fset, s.Values[idx]); vs != "" && len(vs) <= 48 {
			b.WriteString(" = ")
			b.WriteString(vs)
		}
	}
	return b.String()
}

func compactGoExpr(src []byte, fset *token.FileSet, node ast.Node) string {
	if node == nil {
		return ""
	}
	start := fset.Position(node.Pos()).Offset
	end := fset.Position(node.End()).Offset
	if start < 0 || end > len(src) || start >= end {
		return ""
	}
	raw := strings.Join(strings.Fields(string(src[start:end])), " ")
	if len(raw) > 80 {
		return truncateUTF8Bytes(raw, 77) + "..."
	}
	return raw
}

// extractPythonRoutes extracts FastAPI (including APIRouter(prefix=...)), Flask, Blueprint, and Django HTTP routes
// with handler names from production Python code.
func extractPythonRoutes(src []byte, facts *FileFacts) {
	text := string(src)
	seen := make(map[string]bool)
	for _, r := range facts.Routes {
		seen[r.Method+" "+r.Path] = true
	}
	// Collect `router = [fastapi.]APIRouter(..., prefix="/v1/users")` and `bp = [flask.]Blueprint("x", __name__, url_prefix="/v1")` prefixes
	// using balanced-paren extraction so nested `dependencies=[Depends(auth)]` never truncates arguments!
	routerPrefixes := make(map[string]string)
	for _, pm := range pyRouterPrefixRe.FindAllStringSubmatchIndex(text, -1) {
		varName := strings.TrimSpace(text[pm[2]:pm[3]])
		openOff := pm[1] - 1
		inner, ok := extractBalancedParens(text[openOff:])
		if !ok {
			continue
		}
		for _, arg := range splitTopLevelArgs(inner) {
			at := strings.TrimSpace(arg)
			if strings.HasPrefix(at, "prefix") || strings.HasPrefix(at, "url_prefix") {
				if _, rhs, ok := strings.Cut(at, "="); ok {
					if q, ok := unquotePyString(strings.TrimSpace(rhs)); ok && q != "" {
						routerPrefixes[varName] = q
					}
				}
			}
		}
	}

	addRoute := func(method, routePath, handler string, offset int) {
		if !strings.HasPrefix(routePath, "/") {
			routePath = "/" + routePath
		}
		routePath = normalizeFrameworkRoutePath(routePath)
		key := method + " " + routePath
		if seen[key] {
			return
		}
		seen[key] = true
		line := strings.Count(text[:offset], "\n") + 1
		facts.Routes = append(facts.Routes, RouteDecl{Method: method, Path: routePath, Handler: strings.TrimSpace(handler), Line: line})
	}

	for _, m := range pyDecStartRe.FindAllStringSubmatchIndex(text, -1) {
		routerVar := strings.TrimSpace(text[m[2]:m[3]])
		verb := strings.ToUpper(text[m[4]:m[5]])
		openOff := m[1] - 1
		inner, ok := extractBalancedParens(text[openOff:])
		if !ok {
			continue
		}
		args := splitTopLevelArgs(inner)
		if len(args) == 0 {
			continue
		}
		// Extract positional path OR `path="/users"` keyword arg!
		routePath := ""
		for i, a := range args {
			aTrim := strings.TrimSpace(a)
			if i == 0 && !strings.Contains(aTrim, "=") {
				if q, ok := unquotePyString(aTrim); ok {
					routePath = q
					break
				}
			}
			if strings.HasPrefix(aTrim, "path") {
				if _, rhs, ok := strings.Cut(aTrim, "="); ok {
					if q, ok := unquotePyString(strings.TrimSpace(rhs)); ok {
						routePath = q
						break
					}
				}
			}
		}
		if routePath == "" {
			continue
		}
		if pref := routerPrefixes[routerVar]; pref != "" {
			routePath = joinRoutePaths(pref, routePath)
		}
		// Locate the decorated `def <handler>` immediately following the decorator (within 512 bytes).
		handler := ""
		afterClose := openOff + len(inner) + 2
		if afterClose < len(text) {
			windowEnd := min(len(text), afterClose+512)
			if dm := pyDefAfterDecRe.FindStringSubmatch(text[afterClose:windowEnd]); len(dm) >= 2 {
				handler = dm[1]
			}
		}
		if verb == "ROUTE" || verb == "API_ROUTE" {
			found := false
			upperInner := strings.ToUpper(inner)
			for _, candidate := range []string{"GET", "POST", "PUT", "PATCH", "DELETE"} {
				if strings.Contains(upperInner, `"`+candidate+`"`) || strings.Contains(upperInner, `'`+candidate+`'`) {
					addRoute(candidate, routePath, handler, m[0])
					found = true
				}
			}
			if !found {
				addRoute("ANY", routePath, handler, m[0])
			}
			continue
		}
		addRoute(verb, routePath, handler, m[0])
	}

	// Django urls.py `path("", views.home)` / `path("users/<int:id>/", ...)` (skipping # comments!)
	if strings.Contains(text, "urlpatterns") {
		lineStart := 0
		for line := range strings.SplitSeq(text, "\n") {
			code := line
			if tail := findLineCommentTail(LangPython, code); tail != "" {
				code = code[:len(code)-len(tail)]
			}
			for _, m := range pyDjangoPathRe.FindAllStringSubmatchIndex(code, -1) {
				handler := ""
				if len(m) >= 6 && m[4] >= 0 && m[5] >= 0 {
					handler = code[m[4]:m[5]]
				}
				addRoute("ANY", code[m[2]:m[3]], handler, lineStart+m[0])
			}
			lineStart += len(line) + 1
		}
	}
}

func unquotePyString(s string) (string, bool) {
	s = strings.TrimLeft(s, "rRbBuUfF")
	if len(s) >= 2 && ((s[0] == '"' && s[len(s)-1] == '"') || (s[0] == '\'' && s[len(s)-1] == '\'')) {
		return s[1 : len(s)-1], true
	}
	return "", false
}

// extractSQLTablesAndColumns parses CREATE TABLE (...) column definitions and ALTER TABLE ADD COLUMN statements.
func extractSQLTablesAndColumns(src []byte) []TableDecl {
	text := string(src)
	byName := make(map[string]*TableDecl)
	var order []string
	ensureTable := func(name string, line int) *TableDecl {
		low := strings.ToLower(strings.TrimSpace(name))
		if tbl, ok := byName[low]; ok {
			return tbl
		}
		tbl := &TableDecl{Name: low, Line: line}
		byName[low] = tbl
		order = append(order, low)
		return tbl
	}

	// 1. Scan CREATE [TEMP|TEMPORARY|UNLOGGED] TABLE blocks with comment-aware balanced paren matching!
	for _, m := range sqlCreateTableRe.FindAllStringSubmatchIndex(text, -1) {
		name := text[m[2]:m[3]]
		line := strings.Count(text[:m[0]], "\n") + 1
		if isSQLCommentedOffset(text, m[0]) {
			continue
		}
		tbl := ensureTable(name, line)
		rest := text[m[1]:]
		openIdx := strings.IndexByte(rest, '(')
		if openIdx < 0 || openIdx > 64 {
			continue
		}
		if body, ok := extractBalancedParens(rest[openIdx:]); ok {
			for _, col := range parseSQLColumnList(body) {
				if !slices.Contains(tbl.Columns, col) {
					tbl.Columns = append(tbl.Columns, col)
				}
			}
		}
	}

	// 2. Scan ALTER TABLE ... ADD [COLUMN] ... (strictly skipping CONSTRAINT/PRIMARY/FOREIGN/UNIQUE/CHECK/INDEX!)
	for _, m := range sqlAddColRe.FindAllStringSubmatchIndex(text, -1) {
		if isSQLCommentedOffset(text, m[0]) {
			continue
		}
		name := text[m[2]:m[3]]
		colName := text[m[4]:m[5]]
		if isSQLConstraintKeyword(colName) {
			continue
		}
		colType := strings.Join(strings.Fields(strings.ToUpper(text[m[6]:m[7]])), " ")
		line := strings.Count(text[:m[0]], "\n") + 1
		tbl := ensureTable(name, line)
		entry := colName + " " + colType
		if !slices.Contains(tbl.Columns, entry) {
			tbl.Columns = append(tbl.Columns, entry)
		}
	}

	// 3. Preserve plain ALTER TABLE without ADD COLUMN
	for _, m := range sqlAlterTableRe.FindAllStringSubmatchIndex(text, -1) {
		if isSQLCommentedOffset(text, m[0]) {
			continue
		}
		line := strings.Count(text[:m[0]], "\n") + 1
		ensureTable(text[m[2]:m[3]], line)
	}

	out := make([]TableDecl, 0, len(order))
	for _, k := range order {
		out = append(out, *byName[k])
	}
	return out
}

func isSQLConstraintKeyword(word string) bool {
	switch strings.ToUpper(strings.Trim(word, `"`+"`[]")) {
	case "PRIMARY", "FOREIGN", "UNIQUE", "CHECK", "CONSTRAINT", "INDEX", "KEY", "EXCLUDE", "LIKE", "PERIOD":
		return true
	}
	return false
}

func isSQLCommentedOffset(text string, off int) bool {
	lineStart := strings.LastIndexByte(text[:off], '\n') + 1
	prefix := strings.TrimSpace(text[lineStart:off])
	return strings.HasPrefix(prefix, "--") || strings.HasPrefix(prefix, "/*")
}

// extractBalancedParens matches `(...)` while skipping quoted strings, `--` line comments, and `/* */` block comments!
func extractBalancedParens(s string) (string, bool) {
	if len(s) == 0 || s[0] != '(' {
		return "", false
	}
	depth := 0
	inQuote := byte(0)
	for i := 0; i < len(s); i++ {
		c := s[i]
		if inQuote != 0 {
			if c == '\\' && i+1 < len(s) {
				i++
				continue
			}
			if c == inQuote {
				inQuote = 0
			}
			continue
		}
		if c == '-' && i+1 < len(s) && s[i+1] == '-' {
			if nl := strings.IndexByte(s[i:], '\n'); nl >= 0 {
				i += nl
				continue
			}
			break
		}
		if c == '/' && i+1 < len(s) && s[i+1] == '*' {
			if end := strings.Index(s[i+2:], "*/"); end >= 0 {
				i += 2 + end + 1
				continue
			}
			break
		}
		switch c {
		case '\'', '"':
			inQuote = c
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				return s[1:i], true
			}
		}
	}
	return "", false
}

func parseSQLColumnList(body string) []string {
	// Strip line comments string-safely (preserves `'a--b'`)!
	var clean strings.Builder
	for line := range strings.SplitSeq(body, "\n") {
		if tail := findLineCommentTail(LangSQL, line); tail != "" && strings.HasPrefix(tail, "--") {
			line = line[:len(line)-len(tail)]
		}
		clean.WriteString(line)
		clean.WriteByte('\n')
	}
	parts := splitTopLevelArgs(clean.String())
	var cols []string
	for _, p := range parts {
		trimmed := strings.TrimSpace(p)
		if trimmed == "" {
			continue
		}
		// Extract colName + full type (preserving `NUMERIC(10, 2)` with balanced parens!)
		spIdx := strings.IndexAny(trimmed, " \t\n\r")
		if spIdx <= 0 {
			continue
		}
		colName := strings.Trim(trimmed[:spIdx], `"`+"`[]")
		if isSQLConstraintKeyword(colName) {
			continue
		}
		rest := strings.TrimSpace(trimmed[spIdx:])
		if rest == "" {
			continue
		}
		colType := extractSQLColType(rest)
		if colType != "" {
			cols = append(cols, colName+" "+strings.ToUpper(colType))
		}
	}
	return cols
}

func extractSQLColType(rest string) string {
	// Read type identifier, plus optional balanced `(...)` like `NUMERIC(10, 2)` or `VARCHAR(64)`.
	i := 0
	for i < len(rest) && (rest[i] == '_' || (rest[i] >= 'a' && rest[i] <= 'z') || (rest[i] >= 'A' && rest[i] <= 'Z') || (rest[i] >= '0' && rest[i] <= '9') || rest[i] == '[' || rest[i] == ']') {
		i++
	}
	if i == 0 {
		return ""
	}
	base := rest[:i]
	after := strings.TrimSpace(rest[i:])
	if strings.HasPrefix(after, "(") {
		if inner, ok := extractBalancedParens(after); ok {
			return base + "(" + strings.Join(strings.Fields(inner), " ") + ")"
		}
	}
	return base
}
