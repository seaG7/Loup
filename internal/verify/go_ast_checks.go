package verify

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"strings"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/model"
)

// checkGoASTPrecisionChecks runs diff-scoped, near-0% FP Go `go/ast` checks on non-test `.go` files:
//  1. GO_DEFER_IN_LOOP: `defer` statement inside a `for`/`range` loop (stops at nested `func(...)` IIFE).
//  2. GO_UNCLOSED_RESOURCE: `http.{Get,Post,PostForm,Head}` / HTTP-client-like `*.Do(...)` missing
//     `<ident>.Body.Close()`, OR DB-like `*.Query` / `*.QueryContext` missing `<ident>.Close()`,
//     exempting variables that escape (returned, passed to calls/closures, or stored into struct/slice/map/chan).
func checkGoASTPrecisionChecks(relPath, headNorm string, added map[int]string) []model.Finding {
	if len(added) == 0 || headNorm == "" || astcore.IsTestFile(relPath) {
		return nil
	}
	if strings.ToLower(filepath.Ext(relPath)) != ".go" {
		return nil
	}
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, relPath, headNorm, 0)
	if err != nil || file == nil {
		return nil
	}
	var findings []model.Finding
	seenDefer := make(map[int]bool)
	seenRes := make(map[int]bool)

	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			continue
		}
		// 1. GO_DEFER_IN_LOOP (stopping at nested FuncLit so IIFE closure pattern has 0% FP!)
		var walkDefer func(n ast.Node, loopDepth int)
		walkDefer = func(n ast.Node, loopDepth int) {
			if n == nil {
				return
			}
			ast.Inspect(n, func(cur ast.Node) bool {
				if cur == nil {
					return false
				}
				switch x := cur.(type) {
				case *ast.FuncLit:
					if x.Body != nil {
						walkDefer(x.Body, 0)
					}
					return false
				case *ast.ForStmt:
					if x.Body != nil {
						walkDefer(x.Body, loopDepth+1)
					}
					return false
				case *ast.RangeStmt:
					if x.Body != nil {
						walkDefer(x.Body, loopDepth+1)
					}
					return false
				case *ast.DeferStmt:
					if loopDepth > 0 {
						ln := fset.Position(x.Defer).Line
						if _, isAdded := added[ln]; isAdded && !seenDefer[ln] {
							seenDefer[ln] = true
							findings = append(findings, model.Finding{
								RuleID:       "GO_DEFER_IN_LOOP",
								Category:     "prod-integrity",
								Severity:     model.SevAdvisory,
								AdvisoryOnly: true,
								File:         relPath,
								Line:         ln,
								Message:      "`defer` inside `for`/`range` loop does not execute until the enclosing function returns (risk of FD/lock/row leak)",
								FixHint:      "Close the resource explicitly at the end of each iteration or wrap the loop body in a helper function / closure.",
							})
						}
					}
					return false
				}
				return true
			})
		}
		walkDefer(fn.Body, 0)

		// 2. GO_UNCLOSED_RESOURCE (intra-procedural, strict HTTP response & DB rows allowlist + escape checks!)
		type resVar struct {
			name    string
			kind    string // "http" (needs .Body.Close) or "rows" (needs .Close)
			callee  string
			line    int
			declPos token.Pos
		}
		var resVars []resVar
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			as, ok := n.(*ast.AssignStmt)
			if !ok || len(as.Lhs) < 1 || len(as.Rhs) != 1 {
				return true
			}
			call, ok := as.Rhs[0].(*ast.CallExpr)
			if !ok {
				return true
			}
			id, ok := as.Lhs[0].(*ast.Ident)
			if !ok || id.Name == "_" || id.Name == "" {
				return true
			}
			ln := fset.Position(as.Pos()).Line
			if _, isAdded := added[ln]; !isAdded {
				return true
			}
			callee := goExprCalleeText(call.Fun)
			if kind := classifyGoCloseableResourceCall(callee, len(call.Args), len(as.Lhs)); kind != "" {
				resVars = append(resVars, resVar{
					name:    id.Name,
					kind:    kind,
					callee:  callee,
					line:    ln,
					declPos: as.Pos(),
				})
			}
			return true
		})

		for _, rv := range resVars {
			if seenRes[rv.line] {
				continue
			}
			if goResourceClosedOrEscapes(fn.Body, rv.name, rv.kind, rv.declPos) {
				continue
			}
			seenRes[rv.line] = true
			closeHint := rv.name + ".Close()"
			if rv.kind == "http" {
				closeHint = rv.name + ".Body.Close()"
			}
			findings = append(findings, model.Finding{
				RuleID:       "GO_UNCLOSED_RESOURCE",
				Category:     "prod-integrity",
				Severity:     model.SevAdvisory,
				AdvisoryOnly: true,
				File:         relPath,
				Line:         rv.line,
				Message:      fmt.Sprintf("Resource `%s` from `%s(...)` is never closed via `%s` in this function", rv.name, rv.callee, closeHint),
				FixHint:      fmt.Sprintf("Add `defer %s` right after the error check (or return/delegate ownership cleanly).", closeHint),
			})
		}
	}
	return findings
}

func classifyGoCloseableResourceCall(callee string, argCount, lhsCount int) string {
	switch callee {
	case "http.Get", "http.Post", "http.PostForm", "http.Head":
		return "http"
	}
	dot := strings.LastIndexByte(callee, '.')
	if dot <= 0 || dot+1 >= len(callee) {
		return ""
	}
	recv := strings.ToLower(callee[:dot])
	if rdot := strings.LastIndexByte(recv, '.'); rdot >= 0 && rdot+1 < len(recv) {
		recv = recv[rdot+1:]
	}
	meth := callee[dot+1:]
	if meth == "Do" {
		// Strictly standard `(*http.Client).Do(req) (*http.Response, error)`: 1 arg + 2 LHS results
		// (never singleflight.Group.Do, retry.Do, go-redis `client.Do(ctx, "SET", k, v)`!).
		if argCount != 1 || lhsCount != 2 {
			return ""
		}
		if recv == "client" || recv == "httpclient" || recv == "http_client" || recv == "defaultclient" ||
			strings.HasSuffix(recv, "httpclient") || strings.HasSuffix(recv, "_client") {
			return "http"
		}
		return ""
	}
	if meth == "Query" || meth == "QueryContext" {
		// Strictly SQL/pgx DB-like receivers (never DynamoDB `ddb.Query` or `repo.QueryUsers`!)
		if recv == "ddb" || recv == "dynamodb" || strings.HasSuffix(recv, "ddb") || strings.HasSuffix(recv, "dynamodb") {
			return ""
		}
		switch recv {
		case "db", "tx", "txn", "conn", "pool", "stmt", "sql", "sqldb", "pgx", "pg":
			return "rows"
		default:
			if strings.HasSuffix(recv, "_db") || strings.HasSuffix(recv, "_tx") || strings.HasSuffix(recv, "db") {
				return "rows"
			}
		}
	}
	return ""
}

func goResourceClosedOrEscapes(body *ast.BlockStmt, varName, kind string, declPos token.Pos) bool {
	closedOrEscaped := false
	ast.Inspect(body, func(n ast.Node) bool {
		if closedOrEscaped || n == nil {
			return false
		}
		switch x := n.(type) {
		case *ast.CallExpr:
			if x.Pos() <= declPos {
				return true
			}
			callee := goExprCalleeText(x.Fun)
			if kind == "http" {
				if callee == varName+".Body.Close" || callee == varName+".Close" {
					closedOrEscaped = true
					return false
				}
			} else if callee == varName+".Close" {
				closedOrEscaped = true
				return false
			}
			// Passed as an argument to another function/helper/closer (`closeBody(resp)`, `drain(resp.Body)`),
			// NOT non-closing stdlib readers (`io.ReadAll(resp.Body)`, `json.NewDecoder(resp.Body)`, `io.Copy(...)`)
			// and NOT scalar field logging (`log.Printf("%d", resp.StatusCode)`).
			if !isGoNonClosingReaderCall(callee) {
				for _, arg := range x.Args {
					if goExprTransfersResource(arg, varName, kind) {
						closedOrEscaped = true
						return false
					}
				}
			}
		case *ast.ReturnStmt:
			for _, res := range x.Results {
				if goExprTransfersResource(res, varName, kind) {
					closedOrEscaped = true
					return false
				}
			}
		case *ast.SendStmt:
			if goExprTransfersResource(x.Value, varName, kind) {
				closedOrEscaped = true
				return false
			}
		case *ast.CompositeLit:
			// Stored into struct / slice / map literal (e.g. `&Holder{Resp: resp}`)
			for _, elt := range x.Elts {
				if kv, ok := elt.(*ast.KeyValueExpr); ok {
					if goExprTransfersResource(kv.Value, varName, kind) {
						closedOrEscaped = true
						return false
					}
				} else if goExprTransfersResource(elt, varName, kind) {
					closedOrEscaped = true
					return false
				}
			}
		case *ast.AssignStmt:
			if x.Pos() <= declPos {
				return true
			}
			// Assigned into a non-blank variable/field/index (`h.resp = resp`, `body := resp.Body`),
			// NEVER blank discards (`_ = rows`, `_ = resp.StatusCode`) or scalar field reads (`code := resp.StatusCode`)!
			for i, rhs := range x.Rhs {
				if i < len(x.Lhs) {
					if id, ok := x.Lhs[i].(*ast.Ident); ok && id.Name == "_" {
						continue
					}
				}
				if goExprTransfersResource(rhs, varName, kind) {
					closedOrEscaped = true
					return false
				}
			}
		case *ast.FuncLit:
			// Captured inside a closure (`defer func() { _ = resp.Body.Close() }()`)
			if x.Pos() > declPos && x.Body != nil {
				ast.Inspect(x.Body, func(sub ast.Node) bool {
					if id, ok := sub.(*ast.Ident); ok && id.Name == varName {
						closedOrEscaped = true
						return false
					}
					return true
				})
				if closedOrEscaped {
					return false
				}
			}
		}
		return true
	})
	return closedOrEscaped
}

func isGoNonClosingReaderCall(callee string) bool {
	switch callee {
	case "io.ReadAll", "ioutil.ReadAll", "io.Copy", "io.CopyN", "io.CopyBuffer", "io.ReadFull", "io.ReadAtLeast", "io.LimitReader",
		"json.NewDecoder", "xml.NewDecoder", "yaml.NewDecoder", "gob.NewDecoder",
		"bufio.NewReader", "bufio.NewReaderSize", "bufio.NewScanner",
		"gzip.NewReader", "zlib.NewReader", "flate.NewReader", "csv.NewReader", "tar.NewReader", "multipart.NewReader",
		"fmt.Fprint", "fmt.Fprintf", "fmt.Fprintln", "fmt.Fscan", "fmt.Fscanf", "fmt.Fscanln":
		return true
	}
	return false
}

func goExprTransfersResource(expr ast.Expr, varName, kind string) bool {
	switch x := expr.(type) {
	case *ast.Ident:
		return x.Name == varName
	case *ast.SelectorExpr:
		if kind == "http" {
			// Only transferring `resp.Body` transfers close ownership; reading `resp.StatusCode` / `resp.Header` does NOT!
			if id, ok := x.X.(*ast.Ident); ok && id.Name == varName && x.Sel.Name == "Body" {
				return true
			}
		}
		return false
	case *ast.UnaryExpr:
		return goExprTransfersResource(x.X, varName, kind)
	case *ast.ParenExpr:
		return goExprTransfersResource(x.X, varName, kind)
	}
	return false
}
