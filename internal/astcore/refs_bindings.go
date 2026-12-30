package astcore

import (
	"strings"

	gts "github.com/odvcencio/gotreesitter"
	"github.com/seaG7/Loup/internal/model"
)

var (
	pyFromImportRe = model.NewLazyRegexp(`^from\s+(?:\.+\s*|\S+\s+)import\s+(.+)$`)
	pyDirectImpRe  = model.NewLazyRegexp(`^import\s+(.+)$`)
)

// parseTSImportBindingsAST extracts named, default, namespace, and re-export bindings directly from
// gotreesitter CST nodes (`import_clause`, `named_imports`, `namespace_import`, `export_clause`,
// `namespace_export`, and `export [type] * from '...'`) without regex fragility on comments or aliases.
func parseTSImportBindingsAST(stmtNode *gts.Node, lang *gts.Language, src []byte) []ImportBinding {
	if stmtNode == nil || lang == nil {
		return nil
	}
	isReExport := stmtNode.Type(lang) == "export_statement"
	var out []ImportBinding

	if !isReExport {
		for i := range stmtNode.NamedChildCount() {
			clause := stmtNode.NamedChild(i)
			if clause == nil || clause.Type(lang) != "import_clause" {
				continue
			}
			for j := range clause.NamedChildCount() {
				part := clause.NamedChild(j)
				if part == nil {
					continue
				}
				switch part.Type(lang) {
				case "identifier":
					if nm := strings.TrimSpace(part.Text(src)); nm != "" {
						out = append(out, ImportBinding{LocalName: nm, ImportedName: "default", IsDefault: true})
					}
				case "namespace_import":
					for k := range part.NamedChildCount() {
						id := part.NamedChild(k)
						if id != nil && id.Type(lang) == "identifier" {
							out = append(out, ImportBinding{LocalName: strings.TrimSpace(id.Text(src)), ImportedName: "*", IsNamespace: true})
							break
						}
					}
				case "named_imports":
					for k := range part.NamedChildCount() {
						spec := part.NamedChild(k)
						if spec == nil || spec.Type(lang) != "import_specifier" {
							continue
						}
						origNode := spec.ChildByFieldName("name", lang)
						if origNode == nil {
							continue
						}
						orig := strings.TrimSpace(origNode.Text(src))
						local := orig
						if al := spec.ChildByFieldName("alias", lang); al != nil {
							local = strings.TrimSpace(al.Text(src))
						}
						if orig != "" && local != "" {
							out = append(out, ImportBinding{
								LocalName:    local,
								ImportedName: orig,
								IsDefault:    orig == "default",
							})
						}
					}
				}
			}
		}
		return out
	}

	// Re-export statement (`export ... from '...'`)
	hasNamespaceExport := false
	for i := range stmtNode.NamedChildCount() {
		ch := stmtNode.NamedChild(i)
		if ch == nil {
			continue
		}
		switch ch.Type(lang) {
		case "namespace_export":
			hasNamespaceExport = true
			for j := range ch.NamedChildCount() {
				id := ch.NamedChild(j)
				if id != nil && id.Type(lang) == "identifier" {
					out = append(out, ImportBinding{
						LocalName:    strings.TrimSpace(id.Text(src)),
						ImportedName: "*",
						IsNamespace:  true,
						IsReExport:   true,
					})
					break
				}
			}
		case "export_clause":
			for j := range ch.NamedChildCount() {
				spec := ch.NamedChild(j)
				if spec == nil || spec.Type(lang) != "export_specifier" {
					continue
				}
				origNode := spec.ChildByFieldName("name", lang)
				if origNode == nil {
					continue
				}
				orig := strings.TrimSpace(origNode.Text(src))
				pub := orig
				if al := spec.ChildByFieldName("alias", lang); al != nil {
					pub = strings.TrimSpace(al.Text(src))
				}
				if orig != "" && pub != "" {
					out = append(out, ImportBinding{
						LocalName:    pub,
						ImportedName: orig,
						IsDefault:    orig == "default",
						IsReExport:   true,
					})
				}
			}
		}
	}
	if !hasNamespaceExport && len(out) == 0 {
		// Handle `export * from './x'` and `export type * from './x'` (check direct `*` token child!).
		for i := range stmtNode.ChildCount() {
			ch := stmtNode.Child(i)
			if ch != nil && strings.TrimSpace(ch.Text(src)) == "*" {
				out = append(out, ImportBinding{ImportedName: "*", IsNamespace: true, IsReExport: true})
				break
			}
		}
	}
	return out
}

// parsePyImportBindings parses `from mod import a as b, c` and `import mod as m`,
// stripping inline `#` comments and backslash line continuations before collapsing newlines!
func parsePyImportBindings(stmt string) []ImportBinding {
	var cleanLines strings.Builder
	for line := range strings.SplitSeq(stmt, "\n") {
		if hash := strings.IndexByte(line, '#'); hash >= 0 {
			line = line[:hash]
		}
		line = strings.TrimSuffix(strings.TrimRight(line, " \t\r"), `\`)
		cleanLines.WriteString(line)
		cleanLines.WriteByte(' ')
	}
	t := strings.TrimSpace(cleanLines.String())
	var out []ImportBinding
	if m := pyFromImportRe.FindStringSubmatch(t); m != nil {
		rhs := strings.Trim(strings.TrimSpace(m[1]), "()")
		for part := range strings.SplitSeq(rhs, ",") {
			p := strings.TrimSpace(part)
			if p == "" {
				continue
			}
			if p == "*" {
				out = append(out, ImportBinding{ImportedName: "*", IsNamespace: true})
				continue
			}
			if orig, alias, ok := strings.Cut(p, " as "); ok {
				o := strings.TrimSpace(orig)
				a := strings.TrimSpace(alias)
				// PEP-484 explicit re-export: `from .a import Foo as Foo`
				out = append(out, ImportBinding{LocalName: a, ImportedName: o, IsReExport: o != "" && o == a})
			} else {
				out = append(out, ImportBinding{LocalName: p, ImportedName: p})
			}
		}
		return out
	}
	if m := pyDirectImpRe.FindStringSubmatch(t); m != nil {
		for part := range strings.SplitSeq(m[1], ",") {
			p := strings.TrimSpace(part)
			if p == "" {
				continue
			}
			if orig, alias, ok := strings.Cut(p, " as "); ok {
				out = append(out, ImportBinding{LocalName: strings.TrimSpace(alias), ImportedName: strings.TrimSpace(orig), IsNamespace: true})
			} else {
				// For `import core.crypto`, Python code invokes `core.crypto.sign_payload(...)`!
				out = append(out, ImportBinding{LocalName: p, ImportedName: p, IsNamespace: true})
				if dot := strings.LastIndexByte(p, '.'); dot >= 0 && dot+1 < len(p) {
					out = append(out, ImportBinding{LocalName: p[dot+1:], ImportedName: p, IsNamespace: true})
				}
			}
		}
	}
	return out
}
