package astcore

import (
	"strings"

	gts "github.com/odvcencio/gotreesitter"
	"github.com/odvcencio/gotreesitter/grammars"
)

// csharpExactTagsQuery replaces gotreesitter's inferred C# tags query, which uses
// `(method_declaration (identifier) @name)` without `name:` and emits duplicate ghost
// symbols for every method returning a custom type (`float3`, `int2`, `ActorBounds`).
// Also adds `struct_declaration` and `record_declaration` (critical for Unity ECS/Burst).
const csharpExactTagsQuery = `
(class_declaration name: (identifier) @name) @definition.class
(struct_declaration name: (identifier) @name) @definition.struct
(record_declaration name: (identifier) @name) @definition.class
(interface_declaration name: (identifier) @name) @definition.interface
(enum_declaration name: (identifier) @name) @definition.enum
(delegate_declaration name: (identifier) @name) @definition.type
(method_declaration name: (identifier) @name) @definition.method
(constructor_declaration name: (identifier) @name) @definition.method
(property_declaration name: (identifier) @name) @definition.var
(event_declaration name: (identifier) @name) @definition.var
(invocation_expression function: (identifier) @name) @reference.call
(invocation_expression function: (generic_name (identifier) @name)) @reference.call
(invocation_expression function: (member_access_expression name: (identifier) @name)) @reference.call
(invocation_expression function: (member_access_expression name: (generic_name (identifier) @name))) @reference.call
(object_creation_expression type: (identifier) @name) @reference.class
`

// resolveUniversalTagsQuery returns the exact tags query for a gotreesitter grammar,
// overriding C# to eliminate return-type ghost symbols while preserving all other 201 languages.
func resolveUniversalTagsQuery(entry grammars.LangEntry) string {
	if strings.EqualFold(entry.Name, "c_sharp") {
		return csharpExactTagsQuery
	}
	return grammars.ResolveTagsQuery(entry)
}

// extractCSharpMethodOrMemberName safely extracts the true identifier of a C# method/member
// declaration (the identifier immediately preceding parameter_list/type_parameter_list/accessor_list)
// so a leading return type (`float3`, `ActorBounds`) is NEVER mistaken for the symbol name.
func extractCSharpMethodOrMemberName(node *gts.Node, lang *gts.Language, src []byte) string {
	if n := node.ChildByFieldName("name", lang); n != nil {
		return strings.TrimSpace(n.Text(src))
	}
	var lastIdent string
	for i := range node.NamedChildCount() {
		ch := node.NamedChild(i)
		k := ch.Type(lang)
		switch k {
		case "identifier", "type_identifier":
			lastIdent = strings.TrimSpace(ch.Text(src))
		case "parameter_list", "type_parameter_list", "accessor_list", "arrow_expression_clause", "block":
			if lastIdent != "" {
				return lastIdent
			}
		}
	}
	return lastIdent
}

// extractCSharpNamespace returns the declared namespace from a `namespace_declaration`
// or `file_scoped_namespace_declaration` node (e.g. `SampleGame.Core`, `SampleGame.Match`).
func extractCSharpNamespace(node *gts.Node, lang *gts.Language, src []byte) string {
	if n := node.ChildByFieldName("name", lang); n != nil {
		return strings.TrimSpace(n.Text(src))
	}
	for i := range node.NamedChildCount() {
		ch := node.NamedChild(i)
		k := ch.Type(lang)
		if k == "qualified_name" || k == "identifier" {
			return strings.TrimSpace(ch.Text(src))
		}
	}
	return ""
}

// collectCSharpRefs extracts high-signal C# type, attribute, typeof, is/as pattern, static member/enum,
// generic-argument, object-creation, and base-list references during the single universal AST walk.
func collectCSharpRefs(node *gts.Node, kind string, line int, lang *gts.Language, src []byte, out *[]SymbolRef, facts *FileFacts) {
	switch kind {
	case "base_list":
		for i := range node.NamedChildCount() {
			ch := node.NamedChild(i)
			emitCSharpTypeNodeRefs(ch, "implements", line, lang, src, out)
		}
	case "object_creation_expression":
		if t := node.ChildByFieldName("type", lang); t != nil {
			emitCSharpTypeNodeRefs(t, "type", line, lang, src, out)
		}
	case "generic_name":
		emitCSharpTypeNodeRefs(node, "type", line, lang, src, out)
	case "attribute":
		if nm := node.ChildByFieldName("name", lang); nm != nil {
			raw := strings.TrimSpace(nm.Text(src))
			if idx := strings.LastIndexByte(raw, '.'); idx >= 0 {
				raw = raw[idx+1:]
			}
			if isCSharpCustomTypeIdent(raw) {
				*out = append(*out, SymbolRef{Name: raw, Kind: "type", Line: line, EnclosingSymIdx: -1})
				if !strings.HasSuffix(raw, "Attribute") {
					*out = append(*out, SymbolRef{Name: raw + "Attribute", Kind: "type", Line: line, EnclosingSymIdx: -1})
				}
			}
		}
	case "typeof_expression":
		if t := node.ChildByFieldName("type", lang); t != nil {
			emitCSharpTypeNodeRefs(t, "type", line, lang, src, out)
		} else {
			for i := range node.NamedChildCount() {
				emitCSharpTypeNodeRefs(node.NamedChild(i), "type", line, lang, src, out)
			}
		}
	case "is_expression", "as_expression":
		if t := node.ChildByFieldName("right", lang); t != nil {
			emitCSharpTypeNodeRefs(t, "type", line, lang, src, out)
		} else if t := node.ChildByFieldName("type", lang); t != nil {
			emitCSharpTypeNodeRefs(t, "type", line, lang, src, out)
		}
	case "declaration_pattern", "type_pattern":
		if t := node.ChildByFieldName("type", lang); t != nil {
			emitCSharpTypeNodeRefs(t, "type", line, lang, src, out)
		} else if node.NamedChildCount() > 0 {
			emitCSharpTypeNodeRefs(node.NamedChild(0), "type", line, lang, src, out)
		}
	case "member_access_expression":
		// Capture static member/enum accesses (`DamageKind.Fire`, `HealthConfig.MaxHP`) when NOT already a call target!
		if p := node.Parent(); p == nil || p.Type(lang) != "invocation_expression" {
			obj := node.ChildByFieldName("expression", lang)
			mem := node.ChildByFieldName("name", lang)
			if obj != nil && mem != nil && obj.Type(lang) == "identifier" {
				q := strings.TrimSpace(obj.Text(src))
				m := strings.TrimSpace(mem.Text(src))
				if isCSharpCustomTypeIdent(q) && len(m) >= 2 {
					*out = append(*out, SymbolRef{Name: q, Kind: "type", Line: line, EnclosingSymIdx: -1})
					*out = append(*out, SymbolRef{Name: m, Qualifier: q, Kind: "value", Line: line, EnclosingSymIdx: -1})
				}
			}
		}
	case "field_declaration":
		if t := node.ChildByFieldName("type", lang); t != nil {
			emitCSharpTypeNodeRefs(t, "type", line, lang, src, out)
		}
		if facts != nil && (hasCSharpModifier(node, lang, src, "const") ||
			(hasCSharpModifier(node, lang, src, "static") && hasCSharpModifier(node, lang, src, "readonly"))) {
			emitDirectCSharpFieldSymbols(node, "const", line, lang, src, facts)
		}
	case "event_field_declaration":
		if facts != nil {
			emitDirectCSharpFieldSymbols(node, "var", line, lang, src, facts)
		}
	case "parameter", "variable_declaration", "property_declaration":
		if t := node.ChildByFieldName("type", lang); t != nil {
			emitCSharpTypeNodeRefs(t, "type", line, lang, src, out)
		}
	}
}

// extractCSharpUsingSpec preserves `global using`, `using static`, and `using Alias = Target`.
func extractCSharpUsingSpec(node *gts.Node, line int, src []byte) (ImportSpec, bool) {
	txt := strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(node.Text(src)), ";"))
	if txt == "" {
		return ImportSpec{}, false
	}
	isGlobal := false
	if after, ok := strings.CutPrefix(txt, "global "); ok {
		isGlobal = true
		txt = strings.TrimSpace(after)
	}
	after, ok := strings.CutPrefix(txt, "using ")
	if !ok {
		return ImportSpec{}, false
	}
	txt = strings.TrimSpace(after)
	isStatic := false
	if afterStatic, ok := strings.CutPrefix(txt, "static "); ok {
		isStatic = true
		txt = strings.TrimSpace(afterStatic)
	}
	alias := ""
	var binds []ImportBinding
	if lhs, rhs, hasEq := strings.Cut(txt, "="); hasEq {
		alias = strings.TrimSpace(lhs)
		txt = strings.TrimSpace(rhs)
		leaf := txt
		if dot := strings.LastIndexByte(leaf, '.'); dot >= 0 && dot+1 < len(leaf) {
			leaf = leaf[dot+1:]
		}
		if alias != "" {
			binds = append(binds, ImportBinding{LocalName: alias, ImportedName: leaf})
		}
	} else if isStatic {
		alias = "static"
		leaf := txt
		if dot := strings.LastIndexByte(leaf, '.'); dot >= 0 && dot+1 < len(leaf) {
			leaf = leaf[dot+1:]
		}
		if leaf != "" {
			binds = append(binds, ImportBinding{LocalName: leaf, ImportedName: leaf, IsNamespace: true})
		}
	} else if isGlobal {
		alias = "global"
	}
	if txt == "" {
		return ImportSpec{}, false
	}
	return ImportSpec{Target: txt, Alias: alias, Line: line, Bindings: binds}, true
}

// hasCSharpModifier checks direct `modifier` children (never string literals or initializer lambdas).
func hasCSharpModifier(node *gts.Node, lang *gts.Language, src []byte, want string) bool {
	for i := range node.NamedChildCount() {
		ch := node.NamedChild(i)
		if ch != nil && ch.Type(lang) == "modifier" && strings.TrimSpace(ch.Text(src)) == want {
			return true
		}
	}
	return false
}

// emitDirectCSharpFieldSymbols indexes only direct variable_declarator children (never nested lambdas).
func emitDirectCSharpFieldSymbols(node *gts.Node, kind string, line int, lang *gts.Language, src []byte, facts *FileFacts) {
	txt := strings.TrimSpace(node.Text(src))
	endLine := int(node.EndPoint().Row) + 1
	for i := range node.NamedChildCount() {
		vd := node.NamedChild(i)
		if vd == nil || vd.Type(lang) != "variable_declaration" {
			continue
		}
		for j := range vd.NamedChildCount() {
			decl := vd.NamedChild(j)
			if decl == nil || decl.Type(lang) != "variable_declarator" {
				continue
			}
			nm := decl.ChildByFieldName("name", lang)
			if nm == nil && decl.NamedChildCount() > 0 && decl.NamedChild(0).Type(lang) == "identifier" {
				nm = decl.NamedChild(0)
			}
			if nm != nil {
				if name := strings.TrimSpace(nm.Text(src)); name != "" {
					facts.Symbols = append(facts.Symbols, SymbolDecl{
						Name:      name,
						Kind:      kind,
						Exported:  inferUniversalExported("c_sharp", name, txt),
						Signature: firstLineTrimmed(txt),
						StartLine: line,
						EndLine:   endLine,
						LineCount: max(1, endLine-line+1),
					})
				}
			}
		}
	}
}

type csVarTypeDecl struct {
	line    int
	varName string
	tyName  string
}

// collectCSharpLocalVarDecl captures one `var p = new PlayerController()`,
// `target is PlayerController pc`, or typed param/local/field during the single universal AST pass.
func collectCSharpLocalVarDecl(n *gts.Node, kind string, line int, lang *gts.Language, src []byte, out *[]csVarTypeDecl) {
	if len(*out) >= 128 {
		return
	}
	switch kind {
	case "declaration_pattern", "parameter", "property_declaration":
		ty, nm := n.ChildByFieldName("type", lang), n.ChildByFieldName("name", lang)
		if ty == nil && kind == "declaration_pattern" && n.NamedChildCount() >= 2 {
			ty, nm = n.NamedChild(0), n.NamedChild(1)
		}
		if ty != nil && nm != nil {
			if tName := lastIdentSegment(strings.TrimSpace(ty.Text(src))); isCSharpCustomTypeIdent(tName) {
				if vName := strings.TrimSpace(nm.Text(src)); vName != "" && vName != "_" {
					*out = append(*out, csVarTypeDecl{line: line, varName: vName, tyName: tName})
				}
			}
		}
	case "variable_declarator":
		nm := n.ChildByFieldName("name", lang)
		if nm == nil && n.NamedChildCount() > 0 && n.NamedChild(0).Type(lang) == "identifier" {
			nm = n.NamedChild(0)
		}
		if nm == nil {
			return
		}
		vName := strings.TrimSpace(nm.Text(src))
		if vName == "" || vName == "_" {
			return
		}
		var tName string
		// Check ONLY direct initializer expression (never call arguments like `GetCount(new Filter())`!)
		for i := range n.NamedChildCount() {
			ch := n.NamedChild(i)
			if ch == nm {
				continue
			}
			if ch.Type(lang) == "equals_value_clause" && ch.NamedChildCount() > 0 {
				ch = ch.NamedChild(0)
			}
			if ch.Type(lang) == "object_creation_expression" {
				if ty := ch.ChildByFieldName("type", lang); ty != nil {
					tName = lastIdentSegment(strings.TrimSpace(ty.Text(src)))
				}
			}
			break
		}
		if tName == "" {
			if p := n.Parent(); p != nil && p.Type(lang) == "variable_declaration" {
				if ty := p.ChildByFieldName("type", lang); ty != nil {
					tName = lastIdentSegment(strings.TrimSpace(ty.Text(src)))
				}
			}
		}
		if isCSharpCustomTypeIdent(tName) {
			*out = append(*out, csVarTypeDecl{line: line, varName: vName, tyName: tName})
		}
	}
}

// csharpDeclHeader returns the declaration line (skipping leading `[Attr]` lines) so `partial class` is preserved.
func csharpDeclHeader(spanText string) string {
	for line := range strings.SplitSeq(spanText, "\n") {
		t := strings.TrimSpace(line)
		if t == "" || strings.HasPrefix(t, "[") || strings.HasPrefix(t, "//") || strings.HasPrefix(t, "/*") || strings.HasPrefix(t, "*") {
			continue
		}
		if len(t) > 120 {
			return t[:120]
		}
		return t
	}
	return firstLineTrimmed(spanText)
}

func emitCSharpTypeNodeRefs(node *gts.Node, refKind string, line int, lang *gts.Language, src []byte, out *[]SymbolRef) {
	if node == nil {
		return
	}
	k := node.Type(lang)
	switch k {
	case "identifier", "type_identifier":
		name := strings.TrimSpace(node.Text(src))
		if isCSharpCustomTypeIdent(name) {
			*out = append(*out, SymbolRef{Name: name, Kind: refKind, Line: line, EnclosingSymIdx: -1})
		}
	case "qualified_name":
		txt := strings.TrimSpace(node.Text(src))
		if idx := strings.LastIndexByte(txt, '.'); idx > 0 && idx+1 < len(txt) {
			leaf := strings.TrimSpace(txt[idx+1:])
			qual := lastIdentSegment(txt[:idx])
			if isCSharpCustomTypeIdent(leaf) {
				*out = append(*out, SymbolRef{Name: leaf, Qualifier: qual, Kind: refKind, Line: line, EnclosingSymIdx: -1})
			}
		}
	case "generic_name":
		for i := range node.NamedChildCount() {
			ch := node.NamedChild(i)
			ck := ch.Type(lang)
			if ck == "identifier" || ck == "type_identifier" {
				name := strings.TrimSpace(ch.Text(src))
				if isCSharpCustomTypeIdent(name) {
					*out = append(*out, SymbolRef{Name: name, Kind: refKind, Line: line, EnclosingSymIdx: -1})
				}
			} else if ck == "type_argument_list" {
				for j := range ch.NamedChildCount() {
					emitCSharpTypeNodeRefs(ch.NamedChild(j), "type", line, lang, src, out)
				}
			}
		}
	case "array_type", "nullable_type", "pointer_type", "simple_base_type", "primary_constructor_base_type":
		for i := range node.NamedChildCount() {
			emitCSharpTypeNodeRefs(node.NamedChild(i), refKind, line, lang, src, out)
		}
	}
}

func isCSharpCustomTypeIdent(name string) bool {
	if len(name) < 2 || name[0] < 'A' || name[0] > 'Z' {
		return false
	}
	switch name {
	case "String", "Object", "Boolean", "Byte", "SByte", "Int16", "Int32", "Int64",
		"UInt16", "UInt32", "UInt64", "Single", "Double", "Decimal", "Char", "Void",
		"Task", "List", "Dictionary", "HashSet", "Queue", "Stack", "Array", "Span",
		"ReadOnlySpan", "Memory", "Action", "Func", "Predicate", "EventHandler",
		"Exception", "ArgumentException", "InvalidOperationException", "IDisposable",
		"IEnumerable", "IList", "ICollection", "IEquatable", "IComparable",
		"NativeArray", "NativeList", "NativeHashMap", "NativeParallelHashMap",
		"NativeQueue", "NativeReference", "FixedString32Bytes", "FixedString64Bytes",
		"FixedString128Bytes", "BlobAssetReference", "Entity", "EntityQuery",
		"EntityManager", "EntityCommandBuffer", "SystemState", "SystemAPI",
		"ComponentLookup", "BufferLookup", "DynamicBuffer", "RefRO", "RefRW",
		"ComponentType", "World", "ISystem", "SystemBase", "IComponentData",
		"IBufferElementData", "ISharedComponentData", "IJobEntity", "IJob",
		"MonoBehaviour", "ScriptableObject", "GameObject", "Transform", "Vector2",
		"Vector3", "Vector4", "Quaternion", "Color", "Color32", "Rect", "Bounds",
		"Debug", "Mathf", "Time", "Input", "UniTask", "CancellationToken":
		return false
	}
	return isIdentifierToken(name)
}
