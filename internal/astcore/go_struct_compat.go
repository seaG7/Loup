package astcore

import (
	"bytes"
	"go/ast"
	"go/format"
	"go/parser"
	"go/token"
	"slices"
	"strings"
)

// IsAdditiveGoStructChange reports whether `beforeSig` -> `afterSig` is a purely additive
// Go top-level struct change (`type Foo struct { ... }`) where every previously exported field
// (and embedded exported type) is preserved with an identical type and generic type constraints.
// Lives in Layer 2 (`internal/astcore`) so Layer 5 `internal/review` and `internal/verify` share it cleanly!
func IsAdditiveGoStructChange(beforeSig, afterSig string) bool {
	bFields, aFields, ok := parseGoStructExportedFieldMaps(beforeSig, afterSig)
	if !ok {
		return false
	}
	for k, bt := range bFields {
		if at, exists := aFields[k]; !exists || at != bt {
			return false
		}
	}
	return true
}

// DiffRemovedOrChangedGoStructFields returns sorted exported field names (excluding embedded types)
// that were removed or had their Go type changed between `beforeSig` and `afterSig`.
// Returns nil if either signature is truncated (`+more`) or unparseable (fail-safe: zero false positives!).
func DiffRemovedOrChangedGoStructFields(beforeSig, afterSig string) []string {
	if strings.Contains(beforeSig, "+more") || strings.Contains(afterSig, "+more") {
		return nil
	}
	bFields, aFields, ok := parseGoStructExportedFieldMaps(beforeSig, afterSig)
	if !ok {
		return nil
	}
	var broken []string
	for k, bt := range bFields {
		if strings.HasPrefix(k, "embedded:") {
			continue
		}
		if at, exists := aFields[k]; !exists || at != bt {
			broken = append(broken, k)
		}
	}
	slices.Sort(broken)
	return broken
}

func parseGoStructExportedFieldMaps(beforeSig, afterSig string) (map[string]string, map[string]string, bool) {
	lbB := strings.IndexByte(beforeSig, '{')
	lbA := strings.IndexByte(afterSig, '{')
	if lbB < 0 || lbA < 0 {
		return nil, nil, false
	}
	// Require identical pre-`{` header (name + generic type parameters & constraints!).
	if strings.TrimSpace(beforeSig[:lbB]) != strings.TrimSpace(afterSig[:lbA]) {
		return nil, nil, false
	}
	bHasMore := strings.Contains(beforeSig, "+more")
	aHasMore := strings.Contains(afterSig, "+more")
	if bHasMore {
		bIdx := strings.Index(beforeSig, "+more")
		aIdx := strings.Index(afterSig, "+more")
		if !aHasMore || strings.TrimSpace(beforeSig[bIdx:]) != strings.TrimSpace(afterSig[aIdx:]) {
			return nil, nil, false
		}
	}
	cleanStructBody := func(sig string, lb int) (string, bool) {
		rb := strings.LastIndexByte(sig, '}')
		if rb <= lb {
			return "", false
		}
		body := strings.TrimSpace(sig[lb+1 : rb])
		if idx := strings.Index(body, "+more"); idx >= 0 {
			body = strings.TrimSpace(body[:idx])
		}
		body = strings.TrimSpace(strings.TrimSuffix(body, ";"))
		return "struct { " + body + " }", true
	}
	bExprSrc, okB := cleanStructBody(beforeSig, lbB)
	aExprSrc, okA := cleanStructBody(afterSig, lbA)
	if !okB || !okA {
		return nil, nil, false
	}
	extractExportedFields := func(exprSrc string) (map[string]string, bool) {
		fset := token.NewFileSet()
		expr, err := parser.ParseExprFrom(fset, "", exprSrc, 0)
		if err != nil {
			return nil, false
		}
		st, ok := expr.(*ast.StructType)
		if !ok || st.Fields == nil {
			return nil, false
		}
		typeStr := func(e ast.Expr) string {
			var buf bytes.Buffer
			if format.Node(&buf, fset, e) == nil {
				return buf.String()
			}
			return ""
		}
		embeddedBaseIdent := func(e ast.Expr) string {
			for {
				switch t := e.(type) {
				case *ast.StarExpr:
					e = t.X
				case *ast.IndexExpr:
					e = t.X
				case *ast.IndexListExpr:
					e = t.X
				case *ast.SelectorExpr:
					return t.Sel.Name
				case *ast.Ident:
					return t.Name
				default:
					return ""
				}
			}
		}
		out := make(map[string]string)
		for _, fld := range st.Fields.List {
			ts := typeStr(fld.Type)
			if len(fld.Names) == 0 {
				if base := embeddedBaseIdent(fld.Type); ast.IsExported(base) {
					out["embedded:"+base] = ts
				}
				continue
			}
			for _, id := range fld.Names {
				if ast.IsExported(id.Name) {
					out[id.Name] = ts
				}
			}
		}
		return out, true
	}
	bFields, okBF := extractExportedFields(bExprSrc)
	aFields, okAF := extractExportedFields(aExprSrc)
	if !okBF || !okAF {
		return nil, nil, false
	}
	return bFields, aFields, true
}
