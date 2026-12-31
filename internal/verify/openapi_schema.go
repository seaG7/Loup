package verify

import (
	"fmt"
	"slices"
	"strings"

	"github.com/seaG7/Loup/internal/model"
)

// checkOpenAPIRequestBodyAndSchemas checks breaking contract changes in:
//  1. Existing operation `requestBody` schemas (newly required property, incompatible property type change, removed enum value).
//  2. `components.schemas` (deleted schema, removed property on non-request-only schemas, incompatible property type change),
//     handling `allOf` composition, OpenAPI 3.1 `type: ["string", "null"]` arrays, `$ref` cycle guards, and exact YAML lines!
func checkOpenAPIRequestBodyAndSchemas(
	relPath string,
	baseDoc, headDoc map[string]any,
	lineFor func(pathKey, meth string) int,
	schemaLineFor func(schemaName string) int,
) []model.Finding {
	var findings []model.Finding
	seen := make(map[string]bool)
	addFinding := func(f model.Finding) {
		k := fmt.Sprintf("%s:%d:%s", f.RuleID, f.Line, f.Message)
		if !seen[k] {
			seen[k] = true
			findings = append(findings, f)
		}
	}

	// Track which `components.schemas.<Name>` are referenced ONLY by requestBody vs responses
	// so request-only DTOs never false-positive on optional-field removals or duplicate findings!
	reqRefSchemas := make(map[string]bool)
	respRefSchemas := make(map[string]bool)

	basePaths, _ := baseDoc["paths"].(map[string]any)
	headPaths, _ := headDoc["paths"].(map[string]any)
	headByNorm := make(map[string]map[string]any, len(headPaths))
	for hp, hv := range headPaths {
		if hm, ok := resolveOpenAPILocalRef(headDoc, hv).(map[string]any); ok {
			headByNorm[normalizeRoutePath(hp)] = hm
		}
	}
	var pathKeys []string
	for p := range basePaths {
		pathKeys = append(pathKeys, p)
	}
	slices.Sort(pathKeys)
	for _, p := range pathKeys {
		bItem, _ := resolveOpenAPILocalRef(baseDoc, basePaths[p]).(map[string]any)
		hItem, exists := resolveOpenAPILocalRef(headDoc, headPaths[p]).(map[string]any)
		if !exists {
			hItem, exists = headByNorm[normalizeRoutePath(p)]
		}
		for _, meth := range []string{"get", "post", "put", "patch", "delete", "head", "options"} {
			bOp, bOK := resolveOpenAPILocalRef(baseDoc, bItem[meth]).(map[string]any)
			if !bOK {
				continue
			}
			collectSchemaRefNames(baseDoc, bOp["requestBody"], reqRefSchemas, 0)
			collectSchemaRefNames(baseDoc, bOp["responses"], respRefSchemas, 0)
			if !exists {
				continue
			}
			hOp, hOK := resolveOpenAPILocalRef(headDoc, hItem[meth]).(map[string]any)
			if !hOK {
				continue
			}
			bSchema := extractOpenAPIRequestBodySchema(baseDoc, bOp)
			hSchema := extractOpenAPIRequestBodySchema(headDoc, hOp)
			if bSchema == nil || hSchema == nil {
				continue
			}
			ln := lineFor(p, meth)
			opLabel := strings.ToUpper(meth) + " " + p
			_, bReq := flattenOpenAPISchema(baseDoc, bSchema, nil)
			_, hReq := flattenOpenAPISchema(headDoc, hSchema, nil)
			var hReqList []string
			for r := range hReq {
				hReqList = append(hReqList, r)
			}
			slices.Sort(hReqList)
			for _, r := range hReqList {
				if !bReq[r] {
					addFinding(model.Finding{
						RuleID:   "OPENAPI_BREAKING_CHANGE",
						Category: "prod-integrity",
						Severity: model.SevBlocker,
						File:     relPath,
						Line:     ln,
						Message:  fmt.Sprintf("Breaking OpenAPI change: new required requestBody field %q added to %s", r, opLabel),
						FixHint:  "Make the new requestBody field optional with a server default to keep existing clients compatible.",
					})
				}
			}
			for _, f := range diffOpenAPISchemaProps(relPath, ln, "requestBody of "+opLabel, baseDoc, headDoc, bSchema, hSchema, true) {
				addFinding(f)
			}
		}
	}

	// 2. components.schemas breaking changes (supports schema-only OpenAPI files too!)
	bComp, _ := baseDoc["components"].(map[string]any)
	hComp, _ := headDoc["components"].(map[string]any)
	bSchemas, _ := bComp["schemas"].(map[string]any)
	hSchemas, _ := hComp["schemas"].(map[string]any)
	if len(bSchemas) == 0 {
		return findings
	}
	var schemaNames []string
	for sn := range bSchemas {
		schemaNames = append(schemaNames, sn)
	}
	slices.Sort(schemaNames)
	for _, sn := range schemaNames {
		bS, okB := resolveOpenAPILocalRef(baseDoc, bSchemas[sn]).(map[string]any)
		if !okB {
			continue
		}
		ln := 1
		if schemaLineFor != nil {
			if sl := schemaLineFor(sn); sl > 0 {
				ln = sl
			}
		}
		hRaw, exists := hSchemas[sn]
		if !exists {
			addFinding(model.Finding{
				RuleID:   "OPENAPI_BREAKING_CHANGE",
				Category: "prod-integrity",
				Severity: model.SevBlocker,
				File:     relPath,
				Line:     ln,
				Message:  fmt.Sprintf("Breaking OpenAPI change: components.schemas.%s removed from %s", sn, relPath),
				FixHint:  "Deprecate the schema instead of deleting it in-place.",
			})
			continue
		}
		hS, okH := resolveOpenAPILocalRef(headDoc, hRaw).(map[string]any)
		if !okH {
			continue
		}
		// Skip request-only schemas already checked directly on their operation requestBody (no duplicate/FP!).
		isReqOnly := reqRefSchemas[sn] && !respRefSchemas[sn]
		if isReqOnly {
			continue
		}
		for _, f := range diffOpenAPISchemaProps(relPath, ln, "components.schemas."+sn, baseDoc, headDoc, bS, hS, false) {
			addFinding(f)
		}
	}
	return findings
}

func collectSchemaRefNames(doc map[string]any, node any, out map[string]bool, depth int) {
	collectSchemaRefNamesVisited(doc, node, out, make(map[string]bool), depth)
}

func collectSchemaRefNamesVisited(doc map[string]any, node any, out, visited map[string]bool, depth int) {
	if depth > 6 || node == nil {
		return
	}
	switch v := node.(type) {
	case map[string]any:
		if ref, ok := v["$ref"].(string); ok {
			if name, ok := strings.CutPrefix(ref, "#/components/schemas/"); ok && name != "" && !strings.Contains(name, "/") {
				out[name] = true
			}
			if visited[ref] {
				return
			}
			visited[ref] = true
			if resolved := resolveOpenAPILocalRef(doc, v); resolved != nil {
				collectSchemaRefNamesVisited(doc, resolved, out, visited, depth+1)
			}
			return
		}
		for _, val := range v {
			collectSchemaRefNamesVisited(doc, val, out, visited, depth+1)
		}
	case []any:
		for _, it := range v {
			collectSchemaRefNamesVisited(doc, it, out, visited, depth+1)
		}
	}
}

func extractOpenAPIRequestBodySchema(doc, op map[string]any) map[string]any {
	rb, ok := resolveOpenAPILocalRef(doc, op["requestBody"]).(map[string]any)
	if !ok {
		return nil
	}
	content, ok := rb["content"].(map[string]any)
	if !ok {
		return nil
	}
	for _, mt := range []string{"application/json", "application/merge-patch+json", "multipart/form-data"} {
		if media, ok := content[mt].(map[string]any); ok {
			if sc, ok := resolveOpenAPILocalRef(doc, media["schema"]).(map[string]any); ok {
				return sc
			}
		}
	}
	return nil
}

// flattenOpenAPISchema merges inline `properties`/`required` with `allOf` sub-schemas (with cycle guard).
func flattenOpenAPISchema(doc, schema map[string]any, visited map[string]bool) (map[string]map[string]any, map[string]bool) {
	props := make(map[string]map[string]any)
	reqs := make(map[string]bool)
	if schema == nil {
		return props, reqs
	}
	if visited == nil {
		visited = make(map[string]bool)
	}
	if allOf, ok := schema["allOf"].([]any); ok {
		for _, item := range allOf {
			if m, ok := item.(map[string]any); ok {
				if ref, hasRef := m["$ref"].(string); hasRef {
					if visited[ref] {
						continue
					}
					visited[ref] = true
				}
			}
			sub, ok := resolveOpenAPILocalRef(doc, item).(map[string]any)
			if !ok {
				continue
			}
			sp, sr := flattenOpenAPISchema(doc, sub, visited)
			for k, v := range sp {
				props[k] = v
			}
			for k := range sr {
				reqs[k] = true
			}
		}
	}
	if rawProps, ok := schema["properties"].(map[string]any); ok {
		for k, v := range rawProps {
			if pm, ok := resolveOpenAPILocalRef(doc, v).(map[string]any); ok {
				props[k] = pm
			}
		}
	}
	if rawReq, ok := schema["required"].([]any); ok {
		for _, it := range rawReq {
			if s, ok := it.(string); ok && s != "" {
				reqs[s] = true
			}
		}
	}
	return props, reqs
}

// canonicalOpenAPISchemaType handles both OpenAPI 3.0 `type: "string"` and OpenAPI 3.1 `type: ["string", "null"]`.
func canonicalOpenAPISchemaType(prop map[string]any) string {
	switch t := prop["type"].(type) {
	case string:
		return strings.TrimSpace(t)
	case []any:
		var parts []string
		for _, it := range t {
			if s, ok := it.(string); ok && s != "" {
				parts = append(parts, strings.TrimSpace(s))
			}
		}
		slices.Sort(parts)
		return strings.Join(parts, "|")
	}
	return ""
}

func diffOpenAPISchemaProps(relPath string, line int, label string, baseDoc, headDoc, bSchema, hSchema map[string]any, isRequest bool) []model.Finding {
	bProps, _ := flattenOpenAPISchema(baseDoc, bSchema, nil)
	hProps, _ := flattenOpenAPISchema(headDoc, hSchema, nil)
	if len(bProps) == 0 {
		return nil
	}
	var propNames []string
	for k := range bProps {
		propNames = append(propNames, k)
	}
	slices.Sort(propNames)
	var findings []model.Finding
	for _, prop := range propNames {
		bp := bProps[prop]
		hp, exists := hProps[prop]
		if !exists {
			if !isRequest {
				findings = append(findings, model.Finding{
					RuleID:   "OPENAPI_BREAKING_CHANGE",
					Category: "prod-integrity",
					Severity: model.SevBlocker,
					File:     relPath,
					Line:     line,
					Message:  fmt.Sprintf("Breaking OpenAPI change: property %q removed from %s", prop, label),
					FixHint:  "Keep the property deprecated or bump the API version.",
				})
			}
			continue
		}
		bt := canonicalOpenAPISchemaType(bp)
		ht := canonicalOpenAPISchemaType(hp)
		// Request schemas allow widening `integer -> number`; response schemas treat any type change as breaking!
		allowedWiden := isRequest && bt == "integer" && ht == "number"
		if bt != "" && ht != "" && bt != ht && !allowedWiden {
			findings = append(findings, model.Finding{
				RuleID:   "OPENAPI_BREAKING_CHANGE",
				Category: "prod-integrity",
				Severity: model.SevBlocker,
				File:     relPath,
				Line:     line,
				Message:  fmt.Sprintf("Breaking OpenAPI change: property %q in %s changed type %q -> %q", prop, label, bt, ht),
				FixHint:  "Add a new versioned field instead of changing an existing field's type.",
			})
		}
		if bEnum, ok := bp["enum"].([]any); ok && len(bEnum) > 0 {
			if hEnum, ok := hp["enum"].([]any); ok {
				hSet := make(map[string]bool, len(hEnum))
				for _, v := range hEnum {
					hSet[fmt.Sprint(v)] = true
				}
				for _, v := range bEnum {
					sv := fmt.Sprint(v)
					if !hSet[sv] {
						findings = append(findings, model.Finding{
							RuleID:   "OPENAPI_BREAKING_CHANGE",
							Category: "prod-integrity",
							Severity: model.SevBlocker,
							File:     relPath,
							Line:     line,
							Message:  fmt.Sprintf("Breaking OpenAPI change: enum value %q removed from %s.%s", sv, label, prop),
							FixHint:  "Keep previously accepted enum values supported or version the endpoint.",
						})
						break
					}
				}
			}
		}
	}
	return findings
}
