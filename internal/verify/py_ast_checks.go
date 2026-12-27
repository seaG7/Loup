package verify

import (
	"fmt"
	"path/filepath"
	"strings"

	gts "github.com/odvcencio/gotreesitter"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/model"
)

// checkPyASTPrecisionChecks runs diff-scoped, near-0% FP Python CST checks on non-test `.py` files:
//  1. PY_MUTABLE_DEFAULT_ARG: `def f(x=[]):` / `def f(x={}):` / `def f(x=set()):` (Ruff B006 equivalent).
//  2. PY_SUBPROCESS_SHELL_DYNAMIC: `subprocess.{run,Popen,call,check_call,check_output}(..., shell=True)`
//     or `create_subprocess_shell(...)` with a non-literal command argument (f-string/variable/concat).
func checkPyASTPrecisionChecks(relPath, headNorm string, added map[int]string, sharedCST *astcore.ParsedCST) []model.Finding {
	if len(added) == 0 || headNorm == "" || astcore.IsTestFile(relPath) {
		return nil
	}
	if strings.ToLower(filepath.Ext(relPath)) != ".py" {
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
	seenMut := make(map[int]bool)
	seenShell := make(map[int]bool)

	gts.Walk(tree.RootNode(), func(n *gts.Node, _ int) gts.WalkAction {
		if n == nil || n.IsError() || n.IsMissing() {
			return gts.WalkSkipChildren
		}
		k := n.Type(tsLang)
		switch k {
		case "default_parameter", "typed_default_parameter":
			val := n.ChildByFieldName("value", tsLang)
			if val == nil {
				return gts.WalkContinue
			}
			ln := int(n.StartPoint().Row) + 1
			if _, isAdded := added[ln]; !isAdded || seenMut[ln] {
				return gts.WalkContinue
			}
			if isPyMutableDefaultNode(val, tsLang, src) {
				seenMut[ln] = true
				pName := ""
				if nm := n.ChildByFieldName("name", tsLang); nm != nil {
					pName = strings.TrimSpace(nm.Text(src))
				}
				findings = append(findings, model.Finding{
					RuleID:       "PY_MUTABLE_DEFAULT_ARG",
					Category:     "prod-integrity",
					Severity:     model.SevAdvisory,
					AdvisoryOnly: true,
					File:         relPath,
					Line:         ln,
					Message:      fmt.Sprintf("Mutable default argument `%s=%s` is shared across all calls", pName, strings.TrimSpace(val.Text(src))),
					FixHint:      "Default to `None` and initialize a fresh list/dict/set inside the function body.",
				})
			}

		case "call":
			startLn := int(n.StartPoint().Row) + 1
			endLn := int(n.EndPoint().Row) + 1
			if endLn < startLn {
				endLn = startLn
			}
			if seenShell[startLn] {
				return gts.WalkContinue
			}
			spanAdded := false
			for ln := startLn; ln <= endLn; ln++ {
				if _, ok := added[ln]; ok {
					spanAdded = true
					break
				}
			}
			if !spanAdded {
				return gts.WalkContinue
			}
			fn := n.ChildByFieldName("function", tsLang)
			args := n.ChildByFieldName("arguments", tsLang)
			if fn == nil || args == nil {
				return gts.WalkContinue
			}
			callee := strings.TrimSpace(fn.Text(src))
			if isPyDynamicShellSubprocessCall(callee, args, tsLang, src) {
				seenShell[startLn] = true
				findings = append(findings, model.Finding{
					RuleID:       "PY_SUBPROCESS_SHELL_DYNAMIC",
					Category:     "agent-sec",
					Severity:     model.SevAdvisory,
					AdvisoryOnly: true,
					File:         relPath,
					Line:         startLn,
					Message:      fmt.Sprintf("Dynamic command passed to `%s` with shell execution (command injection risk)", callee),
					FixHint:      "Pass an argument list with `shell=False` (or `asyncio.create_subprocess_exec`) instead of invoking a shell with dynamic input.",
				})
			}
		}
		return gts.WalkContinue
	})
	return findings
}

func isPyMutableDefaultNode(val *gts.Node, lang *gts.Language, src []byte) bool {
	if val == nil {
		return false
	}
	switch val.Type(lang) {
	case "list", "dictionary", "set":
		return true
	case "call":
		if fn := val.ChildByFieldName("function", lang); fn != nil {
			switch strings.TrimSpace(fn.Text(src)) {
			case "list", "dict", "set":
				return true
			}
		}
	}
	return false
}

func isPyDynamicShellSubprocessCall(callee string, args *gts.Node, lang *gts.Language, src []byte) bool {
	isSubprocess := false
	needsShellKW := true
	switch callee {
	case "subprocess.run", "subprocess.Popen", "subprocess.call", "subprocess.check_call", "subprocess.check_output":
		isSubprocess = true
	case "asyncio.create_subprocess_shell", "create_subprocess_shell":
		isSubprocess = true
		needsShellKW = false
	default:
		if strings.HasSuffix(callee, ".create_subprocess_shell") {
			isSubprocess = true
			needsShellKW = false
		}
	}
	if !isSubprocess {
		return false
	}
	shellTrue := !needsShellKW
	var cmdArg *gts.Node
	for i := range args.NamedChildCount() {
		ch := args.NamedChild(i)
		if ch == nil {
			continue
		}
		if ch.Type(lang) == "keyword_argument" {
			nm := ch.ChildByFieldName("name", lang)
			val := ch.ChildByFieldName("value", lang)
			if nm != nil && val != nil {
				k := strings.TrimSpace(nm.Text(src))
				if k == "shell" && strings.TrimSpace(val.Text(src)) == "True" {
					shellTrue = true
				} else if k == "args" || k == "cmd" {
					cmdArg = val
				}
			}
			continue
		}
		if cmdArg == nil {
			cmdArg = ch
		}
	}
	if !shellTrue || cmdArg == nil {
		return false
	}
	return !isPyStaticLiteralString(cmdArg, lang, src)
}

func isPyStaticLiteralString(n *gts.Node, lang *gts.Language, src []byte) bool {
	if n == nil {
		return false
	}
	switch n.Type(lang) {
	case "string":
		// Reject f-strings (`interpolation` child node inside `string`)!
		hasInterp := false
		gts.Walk(n, func(cur *gts.Node, _ int) gts.WalkAction {
			if cur.Type(lang) == "interpolation" {
				hasInterp = true
				return gts.WalkStop
			}
			return gts.WalkContinue
		})
		return !hasInterp
	case "concatenated_string":
		for i := range n.NamedChildCount() {
			if !isPyStaticLiteralString(n.NamedChild(i), lang, src) {
				return false
			}
		}
		return n.NamedChildCount() > 0
	}
	return false
}
