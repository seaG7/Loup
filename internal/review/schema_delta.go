package review

import (
	"cmp"
	"fmt"
	"path/filepath"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/seaG7/Loup/internal/gitrepo"
	"github.com/seaG7/Loup/internal/model"
)

var (
	sqlSchemaCreateTableRe = model.NewLazyRegexp(`(?i)\bCREATE\s+(?:(?:TEMP(?:ORARY)?|UNLOGGED)\s+)?TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?["` + "`" + `\[]?([a-zA-Z0-9_.]+)["` + "`" + `\]]?`)
	sqlSchemaDropTableRe   = model.NewLazyRegexp(`(?i)\bDROP\s+TABLE\s+(?:IF\s+EXISTS\s+)?["` + "`" + `\[]?([a-zA-Z0-9_.]+)["` + "`" + `\]]?`)
	sqlSchemaAlterColRe    = model.NewLazyRegexp(`(?i)\bALTER\s+TABLE\s+(?:IF\s+EXISTS\s+)?["` + "`" + `\[]?([a-zA-Z0-9_.]+)["` + "`" + `\]]?\s+(ADD|DROP|ALTER|MODIFY)\s+(?:COLUMN\s+)?(?:IF\s+(?:NOT\s+)?EXISTS\s+)?["` + "`" + `\[]?([a-zA-Z_][a-zA-Z0-9_]*)["` + "`" + `\]]?`)
	sqlSchemaCreateIdxRe   = model.NewLazyRegexp(`(?i)\bCREATE\s+(?:UNIQUE\s+)?INDEX\s+(?:CONCURRENTLY\s+)?(?:IF\s+NOT\s+EXISTS\s+)?["` + "`" + `\[]?([a-zA-Z0-9_.]+)["` + "`" + `\]]?\s+ON\s+["` + "`" + `\[]?([a-zA-Z0-9_.]+)["` + "`" + `\]]?`)
	sqlSchemaDropIdxRe     = model.NewLazyRegexp(`(?i)\bDROP\s+INDEX\s+(?:CONCURRENTLY\s+)?(?:IF\s+EXISTS\s+)?["` + "`" + `\[]?([a-zA-Z0-9_.]+)["` + "`" + `\]]?`)
)

// computeSchemaSurfaceDeltas extracts real structural SQL (`TABLE`/`COLUMN`/`INDEX`) and shallow OpenAPI
// (`paths:` + `components.schemas:`) deltas in pure Go so comment/whitespace/description-only edits
// produce 0 false schema deltas and never inflate HumanReviewTier.
func computeSchemaSurfaceDeltas(ch gitrepo.FileChange, baseRaw, headRaw []byte) []SurfaceDeltaItem {
	lower := strings.ToLower(filepath.ToSlash(ch.Path))
	if !isSchemaFile(lower) {
		return nil
	}
	// If raw bytes were not provided (e.g. unit tests calling review.Build without BuildOptions raw maps),
	// fall back cleanly to file-level schema delta!
	if len(baseRaw) == 0 && len(headRaw) == 0 {
		action := "changed"
		if ch.Kind == gitrepo.ChangeAdded {
			action = "added"
		} else if ch.Kind == gitrepo.ChangeDeleted {
			action = "removed"
		}
		return []SurfaceDeltaItem{{Kind: "schema", Action: action, Name: ch.Path, File: ch.Path}}
	}

	switch {
	case strings.HasSuffix(lower, ".sql"):
		return diffSQLSchema(ch.Path, baseRaw, headRaw)
	case isOpenAPIPath(lower):
		return diffOpenAPISchema(ch.Path, baseRaw, headRaw)
	default:
		// `.proto`, `.graphql`, `.prisma`: ignore pure comment/whitespace edits!
		bClean := stripCStyleAndHashComments(string(baseRaw))
		hClean := stripCStyleAndHashComments(string(headRaw))
		if bClean == hClean {
			return nil
		}
		action := "changed"
		if len(baseRaw) == 0 || ch.Kind == gitrepo.ChangeAdded {
			action = "added"
		} else if len(headRaw) == 0 || ch.Kind == gitrepo.ChangeDeleted {
			action = "removed"
		}
		return []SurfaceDeltaItem{{Kind: "schema", Action: action, Name: ch.Path, File: ch.Path}}
	}
}

func isOpenAPIPath(lower string) bool {
	if !strings.Contains(lower, "openapi") && !strings.Contains(lower, "swagger") {
		return false
	}
	return strings.HasSuffix(lower, ".yaml") || strings.HasSuffix(lower, ".yml") || strings.HasSuffix(lower, ".json")
}

func stripSQLComments(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	inStr := byte(0)
	for i := 0; i < len(s); i++ {
		c := s[i]
		if inStr != 0 {
			b.WriteByte(c)
			if c == inStr {
				if i+1 < len(s) && s[i+1] == inStr {
					i++
					b.WriteByte(s[i])
				} else {
					inStr = 0
				}
			}
			continue
		}
		if c == '\'' || c == '"' {
			inStr = c
			b.WriteByte(c)
			continue
		}
		if c == '-' && i+1 < len(s) && s[i+1] == '-' {
			for i < len(s) && s[i] != '\n' {
				i++
			}
			if i < len(s) {
				b.WriteByte('\n')
			}
			continue
		}
		if c == '/' && i+1 < len(s) && s[i+1] == '*' {
			b.WriteByte(' ')
			i += 2
			for i+1 < len(s) && !(s[i] == '*' && s[i+1] == '/') {
				i++
			}
			i++
			continue
		}
		b.WriteByte(c)
	}
	return b.String()
}

func stripCStyleAndHashComments(s string) string {
	var out []string
	inBlock := false
	for line := range strings.SplitSeq(strings.ReplaceAll(s, "\r\n", "\n"), "\n") {
		if inBlock {
			if end := strings.Index(line, "*/"); end >= 0 {
				line = line[end+2:]
				inBlock = false
			} else {
				continue
			}
		}
		if start := strings.Index(line, "/*"); start >= 0 {
			if end := strings.Index(line[start+2:], "*/"); end >= 0 {
				line = line[:start] + line[start+2+end+2:]
			} else {
				line = line[:start]
				inBlock = true
			}
		}
		line = stripLineCommentSimple(line)
		if t := strings.Join(strings.Fields(line), " "); t != "" {
			out = append(out, t)
		}
	}
	return strings.Join(out, "\n")
}

func extractSQLSchemaObjects(raw []byte) map[string]string {
	objs := make(map[string]string)
	if len(raw) == 0 {
		return objs
	}
	clean := stripSQLComments(strings.ReplaceAll(string(raw), "\r\n", "\n"))
	for _, m := range sqlSchemaCreateTableRe.FindAllStringSubmatchIndex(clean, -1) {
		tbl := strings.ToLower(clean[m[2]:m[3]])
		rest := clean[m[1]:]
		sig := "CREATE TABLE " + tbl
		if open := strings.IndexByte(rest, '('); open >= 0 && open < 64 {
			if body, ok := extractBalancedSQLParens(rest[open:]); ok {
				normCols := normalizeSQLTableCols(body)
				sig = "CREATE TABLE " + tbl + " (" + strings.Join(normCols, ", ") + ")"
				for _, col := range normCols {
					if flds := strings.Fields(col); len(flds) >= 2 {
						objs["COLUMN "+tbl+"."+strings.ToLower(flds[0])] = col
					}
				}
			}
		}
		objs["TABLE "+tbl] = sig
	}
	for _, m := range sqlSchemaDropTableRe.FindAllStringSubmatch(clean, -1) {
		tbl := strings.ToLower(m[1])
		objs["DROP TABLE "+tbl] = "DROP TABLE " + tbl
	}
	for _, m := range sqlSchemaAlterColRe.FindAllStringSubmatchIndex(clean, -1) {
		tbl := strings.ToLower(clean[m[2]:m[3]])
		verb := strings.ToUpper(clean[m[4]:m[5]])
		col := strings.ToLower(clean[m[6]:m[7]])
		if isSQLConstraintWord(col) {
			continue
		}
		tail := clean[m[1]:]
		if semi := strings.IndexByte(tail, ';'); semi >= 0 {
			tail = tail[:semi]
		}
		tailNorm := strings.Join(strings.Fields(tail), " ")
		sig := verb + " COLUMN " + tbl + "." + col
		if tailNorm != "" {
			sig += " " + strings.ToUpper(tailNorm)
		}
		objs["COLUMN "+tbl+"."+col] = sig
	}
	for _, m := range sqlSchemaCreateIdxRe.FindAllStringSubmatch(clean, -1) {
		idx := strings.ToLower(m[1])
		tbl := strings.ToLower(m[2])
		objs["INDEX "+idx] = "INDEX " + idx + " ON " + tbl
	}
	for _, m := range sqlSchemaDropIdxRe.FindAllStringSubmatch(clean, -1) {
		idx := strings.ToLower(m[1])
		objs["DROP INDEX "+idx] = "DROP INDEX " + idx
	}
	return objs
}

func isSQLConstraintWord(w string) bool {
	switch strings.ToUpper(w) {
	case "CONSTRAINT", "PRIMARY", "FOREIGN", "UNIQUE", "CHECK", "INDEX", "KEY", "EXCLUDE":
		return true
	}
	return false
}

func extractBalancedSQLParens(s string) (string, bool) {
	if len(s) == 0 || s[0] != '(' {
		return "", false
	}
	depth := 0
	inStr := byte(0)
	for i := 0; i < len(s); i++ {
		c := s[i]
		if inStr != 0 {
			if c == inStr {
				inStr = 0
			}
			continue
		}
		if c == '\'' || c == '"' {
			inStr = c
			continue
		}
		if c == '(' {
			depth++
		} else if c == ')' {
			depth--
			if depth == 0 {
				return s[1:i], true
			}
		}
	}
	return "", false
}

func normalizeSQLTableCols(body string) []string {
	var cols []string
	depth := 0
	inStr := byte(0)
	start := 0
	flush := func(seg string) {
		t := strings.Join(strings.Fields(seg), " ")
		if t == "" {
			return
		}
		flds := strings.Fields(t)
		if len(flds) < 2 || isSQLConstraintWord(strings.Trim(flds[0], `"`+"`[]")) {
			return
		}
		colName := strings.Trim(flds[0], `"`+"`[]")
		rest := strings.TrimSpace(t[len(flds[0]):])
		// Normalize full type + structural modifiers (e.g. DECIMAL(10, 2) NOT NULL) without truncating!
		cols = append(cols, colName+" "+strings.ToUpper(rest))
	}
	for i := 0; i < len(body); i++ {
		c := body[i]
		if inStr != 0 {
			if c == inStr {
				if i+1 < len(body) && body[i+1] == inStr {
					i++ // SQL escaped quote '' or ""
					continue
				}
				inStr = 0
			}
			continue
		}
		switch c {
		case '\'', '"':
			inStr = c
		case '(':
			depth++
		case ')':
			if depth > 0 {
				depth--
			}
		case ',':
			if depth == 0 {
				flush(body[start:i])
				start = i + 1
			}
		}
	}
	if start < len(body) {
		flush(body[start:])
	}
	slices.Sort(cols)
	return cols
}

func diffSQLSchema(relPath string, baseRaw, headRaw []byte) []SurfaceDeltaItem {
	bNorm := strings.Join(strings.Fields(stripSQLComments(string(baseRaw))), " ")
	hNorm := strings.Join(strings.Fields(stripSQLComments(string(headRaw))), " ")
	if bNorm == hNorm {
		return nil // Pure comment or whitespace edit -> 0 schema deltas!
	}
	bObjs := extractSQLSchemaObjects(baseRaw)
	hObjs := extractSQLSchemaObjects(headRaw)
	return diffNamedSchemaMaps(relPath, bObjs, hObjs, true)
}

type openAPISchemaShallow struct {
	Type       string         `yaml:"type"`
	Required   []string       `yaml:"required"`
	Properties map[string]any `yaml:"properties"`
	Enum       []any          `yaml:"enum"`
}

type openAPIDocShallow struct {
	Paths      map[string]map[string]any `yaml:"paths"`
	Components struct {
		Schemas map[string]openAPISchemaShallow `yaml:"schemas"`
	} `yaml:"components"`
	Definitions map[string]openAPISchemaShallow `yaml:"definitions"` // Swagger 2.0 support
}

func extractOpenAPIShallowKeys(raw []byte) (map[string]string, bool) {
	if len(raw) == 0 {
		return map[string]string{}, true
	}
	var doc openAPIDocShallow
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return nil, false
	}
	out := make(map[string]string)
	validMethods := map[string]bool{"get": true, "post": true, "put": true, "patch": true, "delete": true, "head": true, "options": true}
	for p, ops := range doc.Paths {
		for m := range ops {
			ml := strings.ToLower(strings.TrimSpace(m))
			if validMethods[ml] {
				k := strings.ToUpper(ml) + " " + p
				out["PATH "+k] = k
			}
		}
	}
	addSchemas := func(schemas map[string]openAPISchemaShallow) {
		for name, sch := range schemas {
			req := slices.Clone(sch.Required)
			slices.Sort(req)
			props := make([]string, 0, len(sch.Properties))
			for pn, pv := range sch.Properties {
				ptype := ""
				if pm, ok := pv.(map[string]any); ok {
					if t, ok := pm["type"].(string); ok {
						ptype = t
					} else if r, ok := pm["$ref"].(string); ok {
						ptype = r
					}
				}
				if ptype != "" {
					props = append(props, pn+":"+ptype)
				} else {
					props = append(props, pn)
				}
			}
			slices.Sort(props)
			var enums []string
			for _, ev := range sch.Enum {
				enums = append(enums, fmt.Sprint(ev))
			}
			slices.Sort(enums)
			sig := "schema " + name
			if sch.Type != "" {
				sig += " (" + sch.Type + ")"
			}
			if len(props) > 0 {
				sig += " {" + strings.Join(props, ", ") + "}"
			}
			if len(enums) > 0 {
				sig += " enum=[" + strings.Join(enums, ",") + "]"
			}
			if len(req) > 0 {
				sig += " required=[" + strings.Join(req, ",") + "]"
			}
			out["SCHEMA "+name] = sig
		}
	}
	addSchemas(doc.Components.Schemas)
	addSchemas(doc.Definitions)
	return out, true
}

func diffOpenAPISchema(relPath string, baseRaw, headRaw []byte) []SurfaceDeltaItem {
	bMap, okB := extractOpenAPIShallowKeys(baseRaw)
	hMap, okH := extractOpenAPIShallowKeys(headRaw)
	if !okB || !okH {
		// Unparseable YAML fallback: only emit delta if non-comment text changed
		if stripCStyleAndHashComments(string(baseRaw)) == stripCStyleAndHashComments(string(headRaw)) {
			return nil
		}
		return []SurfaceDeltaItem{{Kind: "schema", Action: "changed", Name: relPath, File: relPath}}
	}
	return diffNamedSchemaMaps(relPath, bMap, hMap, false)
}

func diffNamedSchemaMaps(relPath string, bObjs, hObjs map[string]string, fallbackOnNonEmptyDiff bool) []SurfaceDeltaItem {
	var out []SurfaceDeltaItem
	for k, hv := range hObjs {
		bv, existed := bObjs[k]
		if !existed {
			out = append(out, SurfaceDeltaItem{Kind: "schema", Action: "added", Name: k, File: relPath, AfterSig: hv})
		} else if bv != hv {
			out = append(out, SurfaceDeltaItem{Kind: "schema", Action: "changed", Name: k, File: relPath, BeforeSig: bv, AfterSig: hv})
		}
	}
	for k, bv := range bObjs {
		if _, exists := hObjs[k]; !exists {
			out = append(out, SurfaceDeltaItem{Kind: "schema", Action: "removed", Name: k, File: relPath, BeforeSig: bv})
		}
	}
	if len(out) == 0 && fallbackOnNonEmptyDiff {
		// Non-comment SQL DDL changed outside CREATE/ALTER/DROP TABLE/INDEX (e.g. VIEW/TRIGGER/POLICY)
		out = append(out, SurfaceDeltaItem{Kind: "schema", Action: "changed", Name: relPath, File: relPath})
	}
	slices.SortFunc(out, func(a, b SurfaceDeltaItem) int {
		if c := cmp.Compare(a.Name, b.Name); c != 0 {
			return c
		}
		return cmp.Compare(a.Action, b.Action)
	})
	return out
}
