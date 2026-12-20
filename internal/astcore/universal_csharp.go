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
(method_declaration name: (identifier) @name) @definition.method
(constructor_declaration name: (identifier) @name) @definition.method
(invocation_expression function: (identifier) @name) @reference.call
(invocation_expression function: (member_access_expression name: (identifier) @name)) @reference.call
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

// collectCSharpRefs extracts high-signal C# type, generic-argument, object-creation, and base-list
// references during the single universal AST walk so namespace-imported C# files resolve to exact
// symbol callers instead of 64-file directory fan-out.
func collectCSharpRefs(node *gts.Node, kind string, line int, lang *gts.Language, src []byte, out *[]SymbolRef) {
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
	case "parameter", "field_declaration", "variable_declaration", "property_declaration":
		if t := node.ChildByFieldName("type", lang); t != nil {
			emitCSharpTypeNodeRefs(t, "type", line, lang, src, out)
		}
	}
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
