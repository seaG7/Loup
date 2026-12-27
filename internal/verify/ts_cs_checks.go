package verify

import (
	"fmt"
	"path/filepath"
	"strings"

	gts "github.com/odvcencio/gotreesitter"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/model"
)

// checkTSAndUnityPrecisionChecks runs diff-scoped, near-0% FP CST checks on non-test TS/JS and C#/Unity files:
//  1. TS_FLOATING_WRITE_PROMISE: bare `expression_statement` inside an `async` function calling a
//     strict DB/ORM/repo/fs.promises async write sink without `await`, `return`, assignment, `.then`/`.catch`, or `void`.
//  2. UNITY_HOT_PATH_LOOKUP: inside a `MonoBehaviour` subclass's `Update`/`FixedUpdate`/`LateUpdate`,
//     uncached `FindObjectOfType*`/`FindFirstObjectByType`/`FindAnyObjectByType`/`GameObject.Find*`/`Resources.Load`
//     or self-receiver `GetComponent*` (bare/`this`/`gameObject`/`transform`) not guarded by `== null`/`??=`/raycast/input.
func checkTSAndUnityPrecisionChecks(relPath, headNorm string, added map[int]string, sharedCST *astcore.ParsedCST) []model.Finding {
	if len(added) == 0 || headNorm == "" || astcore.IsTestFile(relPath) {
		return nil
	}
	ext := strings.ToLower(filepath.Ext(relPath))
	switch ext {
	case ".ts", ".tsx", ".js", ".jsx", ".mts", ".mjs", ".cts", ".cjs":
		return checkTSFloatingWritePromises(relPath, headNorm, added, sharedCST)
	case ".cs":
		return checkUnityHotPathLookup(relPath, headNorm, added, sharedCST)
	}
	return nil
}

func checkTSFloatingWritePromises(relPath, headNorm string, added map[int]string, sharedCST *astcore.ParsedCST) []model.Finding {
	var (
		tree   *gts.Tree
		tsLang *gts.Language
		src    []byte
	)
	if sharedCST != nil && sharedCST.Tree != nil && sharedCST.Tree.RootNode() != nil && sharedCST.Lang != nil {
		tree = sharedCST.Tree
		tsLang = sharedCST.Lang
		src = sharedCST.Src
	} else {
		p := astcore.ParseCST(relPath, []byte(headNorm))
		if p == nil || p.Tree == nil || p.Tree.RootNode() == nil || p.Lang == nil {
			if p != nil {
				p.Release()
			}
			return nil
		}
		defer p.Release()
		tree = p.Tree
		tsLang = p.Lang
		src = p.Src
	}

	var findings []model.Finding
	seen := make(map[int]bool)

	var walk func(n *gts.Node, inAsync bool)
	walk = func(n *gts.Node, inAsync bool) {
		if n == nil || n.IsError() || n.IsMissing() {
			return
		}
		k := n.Type(tsLang)
		if k == "function_declaration" || k == "function_expression" || k == "method_definition" || k == "arrow_function" {
			childAsync := tsNodeIsAsyncFunc(n, tsLang, src)
			for i := 0; i < int(n.ChildCount()); i++ {
				walk(n.Child(i), childAsync)
			}
			return
		}
		if inAsync && k == "expression_statement" && n.NamedChildCount() == 1 {
			ch := n.NamedChild(0)
			if ch != nil && ch.Type(tsLang) == "call_expression" {
				ln := int(n.StartPoint().Row) + 1
				if _, isAdded := added[ln]; isAdded && !seen[ln] {
					if fn := ch.ChildByFieldName("function", tsLang); fn != nil {
						callee := strings.TrimSpace(fn.Text(src))
						if isTSAsyncWriteSinkCallee(callee) {
							seen[ln] = true
							findings = append(findings, model.Finding{
								RuleID:       "TS_FLOATING_WRITE_PROMISE",
								Category:     "prod-integrity",
								Severity:     model.SevAdvisory,
								AdvisoryOnly: true,
								File:         relPath,
								Line:         ln,
								Message:      fmt.Sprintf("Unawaited async write sink `%s(...)` inside `async` function drops rejection and races completion", callee),
								FixHint:      "Add `await` (or `return` / attach `.catch(...)` / mark intentional fire-and-forget with `void`).",
							})
						}
					}
				}
			}
		}
		for i := 0; i < int(n.ChildCount()); i++ {
			walk(n.Child(i), inAsync)
		}
	}
	walk(tree.RootNode(), false)
	return findings
}

func tsNodeIsAsyncFunc(n *gts.Node, lang *gts.Language, src []byte) bool {
	for i := 0; i < int(n.ChildCount()); i++ {
		ch := n.Child(i)
		if ch == nil {
			continue
		}
		ck := ch.Type(lang)
		if ck == "async" {
			return true
		}
		if ck == "formal_parameters" || ck == "statement_block" || ck == "=>" {
			break
		}
	}
	return strings.HasPrefix(strings.TrimSpace(n.Text(src)), "async ")
}

// isTSAsyncWriteSinkCallee strictly matches known async DB/ORM/repo/fs.promises write sinks
// (NEVER bare `ctx.save()`, sync frontend `*Store.update()`, or synchronous `db.exec()`!).
func isTSAsyncWriteSinkCallee(callee string) bool {
	s := strings.TrimSpace(callee)
	if s == "" || len(s) > 100 || strings.ContainsAny(s, "(\n,;") {
		return false
	}
	low := strings.ToLower(s)
	if strings.HasPrefix(low, "fs.promises.") || strings.HasPrefix(low, "fspromises.") {
		dot := strings.LastIndexByte(low, '.')
		switch low[dot+1:] {
		case "writefile", "appendfile", "rm", "unlink", "rename", "mkdir":
			return true
		}
		return false
	}
	// Prisma pattern: `[this.]prisma.<model>.create|update|delete|upsert|createMany|updateMany|deleteMany|$executeRaw`
	if strings.Contains(low, "prisma.") {
		dot := strings.LastIndexByte(low, '.')
		if dot > 0 && dot+1 < len(low) {
			switch low[dot+1:] {
			case "create", "createmany", "update", "updatemany", "upsert", "delete", "deletemany", "$executeraw", "$transaction":
				return true
			}
		}
	}
	dot := strings.LastIndexByte(low, '.')
	if dot <= 0 || dot+1 >= len(low) {
		return false
	}
	meth := low[dot+1:]
	if meth == "savechangesasync" || meth == "commitasync" || meth == "flushasync" {
		return true
	}
	// Strictly async DB/ORM/repository receiver segments (excludes generic UI `*Store`!)
	recvPart := low[:dot]
	segs := strings.Split(recvPart, ".")
	hasAsyncDBRecv := false
	for _, seg := range segs {
		seg = strings.TrimLeft(seg, "_")
		if seg == "" || seg == "this" {
			continue
		}
		if isNonCriticalSinkSegment(seg) {
			return false
		}
		switch seg {
		case "db", "tx", "txn", "trx", "conn", "pool", "knex", "sequelize", "typeorm", "drizzle",
			"mongoose", "mongo", "collection", "entitymanager", "queryrunner", "em", "repo", "repository", "dao":
			hasAsyncDBRecv = true
		default:
			if strings.HasSuffix(seg, "repo") || strings.HasSuffix(seg, "repository") ||
				strings.HasSuffix(seg, "dao") || strings.HasSuffix(seg, "collection") ||
				strings.HasSuffix(seg, "db") || strings.HasSuffix(seg, "prisma") {
				hasAsyncDBRecv = true
			}
		}
	}
	if !hasAsyncDBRecv {
		return false
	}
	switch meth {
	case "save", "insert", "insertone", "insertmany", "update", "updateone", "updatemany", "upsert",
		"delete", "deleteone", "deletemany", "remove", "create", "createmany", "persist", "commit",
		"execute", "bulkwrite", "findoneandupdate", "findoneanddelete", "findbyidandupdate", "findbyidanddelete":
		return true
	}
	return false
}

func checkUnityHotPathLookup(relPath, headNorm string, added map[int]string, sharedCST *astcore.ParsedCST) []model.Finding {
	if !strings.Contains(headNorm, "MonoBehaviour") {
		return nil
	}
	var (
		tree   *gts.Tree
		tsLang *gts.Language
		src    []byte
	)
	if sharedCST != nil && sharedCST.Tree != nil && sharedCST.Tree.RootNode() != nil && sharedCST.Lang != nil {
		tree = sharedCST.Tree
		tsLang = sharedCST.Lang
		src = sharedCST.Src
	} else {
		p := astcore.ParseCST(relPath, []byte(headNorm))
		if p == nil || p.Tree == nil || p.Tree.RootNode() == nil || p.Lang == nil {
			if p != nil {
				p.Release()
			}
			return nil
		}
		defer p.Release()
		tree = p.Tree
		tsLang = p.Lang
		src = p.Src
	}

	var findings []model.Finding
	seen := make(map[int]bool)

	gts.Walk(tree.RootNode(), func(cls *gts.Node, _ int) gts.WalkAction {
		if cls == nil || cls.IsError() || cls.IsMissing() {
			return gts.WalkSkipChildren
		}
		if cls.Type(tsLang) != "class_declaration" {
			return gts.WalkContinue
		}
		// Require explicit `: MonoBehaviour` base list on the class header
		clsTxt := cls.Text(src)
		if idx := strings.IndexByte(clsTxt, '{'); idx > 0 {
			if !strings.Contains(clsTxt[:idx], "MonoBehaviour") {
				return gts.WalkContinue
			}
		}
		body := cls.ChildByFieldName("body", tsLang)
		if body == nil {
			return gts.WalkContinue
		}
		for i := range body.NamedChildCount() {
			mem := body.NamedChild(i)
			if mem == nil || mem.Type(tsLang) != "method_declaration" {
				continue
			}
			nm := mem.ChildByFieldName("name", tsLang)
			if nm == nil {
				continue
			}
			mName := strings.TrimSpace(nm.Text(src))
			if mName != "Update" && mName != "FixedUpdate" && mName != "LateUpdate" {
				continue
			}
			// Unity lifecycle callbacks take 0 parameters (avoids custom `void Update(ItemData data)` FP).
			if params := mem.ChildByFieldName("parameters", tsLang); params != nil && params.NamedChildCount() > 0 {
				continue
			}
			mBody := mem.ChildByFieldName("body", tsLang)
			if mBody == nil {
				continue
			}
			gts.Walk(mBody, func(n *gts.Node, _ int) gts.WalkAction {
				if n == nil || n.IsError() || n.IsMissing() {
					return gts.WalkSkipChildren
				}
				k := n.Type(tsLang)
				if k == "lambda_expression" || k == "anonymous_method_expression" || k == "local_function_statement" {
					return gts.WalkSkipChildren
				}
				if k == "invocation_expression" {
					ln := int(n.StartPoint().Row) + 1
					if _, isAdded := added[ln]; !isAdded || seen[ln] {
						return gts.WalkContinue
					}
					fn := n.ChildByFieldName("function", tsLang)
					if fn == nil {
						return gts.WalkContinue
					}
					callee := strings.TrimSpace(fn.Text(src))
					if isUnityHotPathLookupCallee(callee) && !isUnityLookupGuarded(n, mBody, tsLang, src) {
						seen[ln] = true
						findings = append(findings, model.Finding{
							RuleID:       "UNITY_HOT_PATH_LOOKUP",
							Category:     "prod-integrity",
							Severity:     model.SevAdvisory,
							AdvisoryOnly: true,
							File:         relPath,
							Line:         ln,
							Message:      fmt.Sprintf("Uncached Unity lookup `%s(...)` inside `%s()` runs every frame", callee, mName),
							FixHint:      "Cache the reference in `Awake()`/`Start()` or guard with a lazy null check (`if (_cached == null)` / `??=`).",
						})
					}
				}
				return gts.WalkContinue
			})
		}
		return gts.WalkContinue
	})
	return findings
}

func stripCSharpGenerics(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	depth := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '<':
			depth++
		case '>':
			if depth > 0 {
				depth--
			}
		default:
			if depth == 0 {
				b.WriteByte(s[i])
			}
		}
	}
	return strings.TrimSpace(b.String())
}

func isUnityHotPathLookupCallee(callee string) bool {
	// Strip balanced generic type arguments across every segment (`Singleton<Mgr>.Instance.FindObjectOfType<T>` -> `Singleton.Instance.FindObjectOfType`)
	clean := stripCSharpGenerics(callee)
	if clean == "" {
		return false
	}
	// Scene-wide / asset lookups are expensive regardless of receiver
	leaf := clean
	recv := ""
	if dot := strings.LastIndexByte(clean, '.'); dot >= 0 && dot+1 < len(clean) {
		recv = strings.TrimSpace(clean[:dot])
		leaf = clean[dot+1:]
	}
	switch leaf {
	case "FindObjectOfType", "FindObjectsOfType", "FindFirstObjectByType", "FindAnyObjectByType", "FindObjectsByType":
		return true
	case "Find", "FindWithTag", "FindGameObjectWithTag", "FindGameObjectsWithTag":
		return recv == "GameObject" || recv == "UnityEngine.GameObject"
	case "Load", "LoadAll":
		return recv == "Resources" || recv == "UnityEngine.Resources"
	case "GetComponent", "GetComponents", "GetComponentInChildren", "GetComponentsInChildren", "GetComponentInParent", "GetComponentsInParent":
		// Strictly bare/`this`/`gameObject`/`transform` receivers (never `hit.collider.GetComponent<T>()`)!
		return recv == "" || recv == "this" || recv == "gameObject" || recv == "transform" ||
			recv == "this.gameObject" || recv == "this.transform"
	}
	return false
}

// isUnityLookupGuarded returns true if the lookup is inside a null-coalescing `??`/`??=`, ternary null guard,
// null-check `if (x == null)` / `if (null == x)` / `if (!x)` (targeting the assigned field),
// raycast branch (`Physics.Raycast`), or one-shot input guard (`Input.GetKeyDown` / `GetMouseButtonDown`).
func isUnityLookupGuarded(node, stopNode *gts.Node, lang *gts.Language, src []byte) bool {
	assignedTarget := ""
	if par := node.Parent(); par != nil && par.Type(lang) == "assignment_expression" {
		if lhs := par.ChildByFieldName("left", lang); lhs != nil {
			assignedTarget = strings.TrimSpace(lhs.Text(src))
		}
	}
	for p := node.Parent(); p != nil && p != stopNode; p = p.Parent() {
		k := p.Type(lang)
		if k == "assignment_expression" && strings.Contains(p.Text(src), "??=") {
			return true
		}
		if k == "binary_expression" && strings.Contains(p.Text(src), "??") {
			return true
		}
		if k == "conditional_expression" {
			if cond := p.ChildByFieldName("condition", lang); cond != nil {
				ct := cond.Text(src)
				if strings.Contains(ct, "null") || (assignedTarget != "" && csCondNegatesTarget(ct, assignedTarget)) {
					return true
				}
			}
		}
		if k == "if_statement" {
			cond := p.ChildByFieldName("condition", lang)
			if cond != nil {
				ct := cond.Text(src)
				if strings.Contains(ct, "== null") || strings.Contains(ct, "null ==") ||
					strings.Contains(ct, "is null") || strings.Contains(ct, "ReferenceEquals") ||
					(assignedTarget != "" && csCondNegatesTarget(ct, assignedTarget)) ||
					strings.Contains(ct, "Raycast") || strings.Contains(ct, "Overlap") ||
					strings.Contains(ct, "GetKeyDown") || strings.Contains(ct, "GetMouseButtonDown") ||
					strings.Contains(ct, "GetButtonDown") || strings.Contains(ct, "WasPressedThisFrame") {
					return true
				}
			}
		}
	}
	return false
}

func csCondNegatesTarget(condText, target string) bool {
	if target == "" {
		return false
	}
	needle := "!" + target
	idx := 0
	for {
		pos := strings.Index(condText[idx:], needle)
		if pos < 0 {
			return false
		}
		end := idx + pos + len(needle)
		if end == len(condText) || !isWordIdentByte(condText[end]) {
			return true
		}
		idx = end
	}
}

func isWordIdentByte(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_'
}
