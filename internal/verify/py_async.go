package verify

import (
	"fmt"
	"path/filepath"
	"strings"

	gts "github.com/odvcencio/gotreesitter"
	"github.com/odvcencio/gotreesitter/grammars"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/model"
)

// checkPyAsyncHazards detects diff-added Python event-loop hazards inside `async def` production functions:
//  1. ASYNC_BLOCKING_IO: direct synchronous blocking calls (`time.sleep`, `requests.*`,
//     `urllib.request.urlopen`, `subprocess.{run,call,check_call,check_output}`, `sqlite3.connect`)
//     inside `async def` (exempting calls wrapped in `asyncio.to_thread` / `run_in_executor`).
//  2. ASYNC_CANCELLED_SWALLOWED: bare `except:` or `except BaseException:` inside `async def`
//     without a `raise` statement (unless preceded by explicit `except (asyncio.)?CancelledError: raise`).
func checkPyAsyncHazards(relPath, headNorm string, added map[int]string, sharedCST *astcore.ParsedCST) []model.Finding {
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
	if sharedCST != nil && sharedCST.Tree != nil && sharedCST.Lang != nil {
		tree = sharedCST.Tree
		tsLang = sharedCST.Lang
		src = sharedCST.Src
	} else {
		tsLang = grammars.PythonLanguage()
		if tsLang == nil {
			return nil
		}
		src = []byte(headNorm)
		p := gts.NewParser(tsLang)
		var err error
		tree, err = p.Parse(src)
		if err != nil || tree == nil {
			return nil
		}
		defer tree.Release()
	}

	var findings []model.Finding
	seenBlocking := make(map[int]bool)
	seenCancelled := make(map[int]bool)

	var walk func(n *gts.Node, inAsync bool)
	walk = func(n *gts.Node, inAsync bool) {
		if n == nil || n.IsError() || n.IsMissing() {
			return
		}
		k := n.Type(tsLang)
		if k == "lambda" {
			// A lambda passed to an executor (e.g. `executor.submit(lambda: requests.get(url))`) is a sync callable!
			for i := 0; i < int(n.ChildCount()); i++ {
				walk(n.Child(i), false)
			}
			return
		}
		if k == "function_definition" {
			// Check whether this function_definition is `async def` (has `async` keyword token before `def`).
			childAsync := false
			for i := 0; i < int(n.ChildCount()); i++ {
				ch := n.Child(i)
				if ch == nil {
					continue
				}
				if ch.Type(tsLang) == "async" {
					childAsync = true
					break
				}
				if ch.Type(tsLang) == "def" {
					break
				}
			}
			for i := 0; i < int(n.ChildCount()); i++ {
				walk(n.Child(i), childAsync)
			}
			return
		}

		if inAsync {
			switch k {
			case "call":
				ln := int(n.StartPoint().Row) + 1
				if _, isAdded := added[ln]; isAdded && !seenBlocking[ln] {
					if fn := n.ChildByFieldName("function", tsLang); fn != nil {
						callee := strings.TrimSpace(fn.Text(src))
						if isPyBlockingAsyncCall(callee) && !isInsideAsyncOffloadCall(n, tsLang, src) {
							seenBlocking[ln] = true
							findings = append(findings, model.Finding{
								RuleID:       "ASYNC_BLOCKING_IO",
								Category:     "prod-integrity",
								Severity:     model.SevAdvisory,
								AdvisoryOnly: true,
								File:         relPath,
								Line:         ln,
								Message:      fmt.Sprintf("Synchronous blocking call `%s(...)` inside `async def` stalls the event loop", callee),
								FixHint:      "Use an async client (`asyncio.sleep`, `httpx.AsyncClient`, `aiosqlite`, `asyncio.create_subprocess_exec`) or offload via `await asyncio.to_thread(...)`.",
							})
						}
					}
				}
			case "try_statement":
				if f := checkPyAsyncTryCancelled(relPath, n, tsLang, src, added, seenCancelled); f != nil {
					findings = append(findings, *f)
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

func isPyBlockingAsyncCall(callee string) bool {
	switch callee {
	case "time.sleep",
		"requests.get", "requests.post", "requests.put", "requests.patch", "requests.delete", "requests.request",
		"urllib.request.urlopen",
		"subprocess.run", "subprocess.call", "subprocess.check_call", "subprocess.check_output",
		"sqlite3.connect":
		return true
	}
	return false
}

func isInsideAsyncOffloadCall(node *gts.Node, lang *gts.Language, src []byte) bool {
	for p := node.Parent(); p != nil; p = p.Parent() {
		k := p.Type(lang)
		if k == "function_definition" {
			return false
		}
		if k == "call" {
			if fn := p.ChildByFieldName("function", lang); fn != nil {
				t := strings.TrimSpace(fn.Text(src))
				if strings.HasSuffix(t, "to_thread") || strings.HasSuffix(t, "run_in_executor") {
					return true
				}
			}
		}
	}
	return false
}

func checkPyAsyncTryCancelled(relPath string, tryNode *gts.Node, lang *gts.Language, src []byte, added map[int]string, seen map[int]bool) *model.Finding {
	handledCancelledPrior := false
	for i := 0; i < int(tryNode.NamedChildCount()); i++ {
		ch := tryNode.NamedChild(i)
		if ch == nil || ch.Type(lang) != "except_clause" {
			continue
		}
		// Inspect exception types on this except_clause via CST tokens (exact BaseException / CancelledError match)
		catchesBare := true
		catchesBaseExc := false
		catchesCancelled := false
		for j := 0; j < int(ch.NamedChildCount()); j++ {
			sub := ch.NamedChild(j)
			if sub == nil || sub.Type(lang) == "block" || sub.Type(lang) == "comment" {
				continue
			}
			catchesBare = false
			bc, cc := inspectPyExceptTypes(sub, lang, src)
			if bc {
				catchesBaseExc = true
			}
			if cc {
				catchesCancelled = true
			}
		}
		body := findPyExceptBody(ch, lang)
		if catchesCancelled && !catchesBaseExc {
			if pyNodeContainsRaise(body, lang) {
				handledCancelledPrior = true
			}
			continue
		}
		if (catchesBare || catchesBaseExc) && !handledCancelledPrior && !pyNodeContainsRaise(body, lang) {
			ln := int(ch.StartPoint().Row) + 1
			if _, isAdded := added[ln]; isAdded && !seen[ln] {
				seen[ln] = true
				kindLbl := "bare `except:`"
				if catchesBaseExc {
					kindLbl = "`except BaseException:`"
				}
				return &model.Finding{
					RuleID:       "ASYNC_CANCELLED_SWALLOWED",
					Category:     "prod-integrity",
					Severity:     model.SevAdvisory,
					AdvisoryOnly: true,
					File:         relPath,
					Line:         ln,
					Message:      fmt.Sprintf("%s inside `async def` catches and swallows `asyncio.CancelledError` without re-raising", kindLbl),
					FixHint:      "Narrow to `except Exception:` or add an explicit `except asyncio.CancelledError: raise` before catching `BaseException`.",
				}
			}
		}
	}
	return nil
}

func inspectPyExceptTypes(expr *gts.Node, lang *gts.Language, src []byte) (baseExc bool, cancelled bool) {
	if expr == nil {
		return false, false
	}
	gts.Walk(expr, func(n *gts.Node, _ int) gts.WalkAction {
		k := n.Type(lang)
		if k == "as_pattern_target" {
			return gts.WalkSkipChildren
		}
		if k == "attribute" {
			t := strings.TrimSpace(n.Text(src))
			if t == "builtins.BaseException" {
				baseExc = true
			} else if strings.HasSuffix(t, ".CancelledError") {
				cancelled = true
			}
			return gts.WalkSkipChildren
		}
		if k == "identifier" {
			t := strings.TrimSpace(n.Text(src))
			if t == "BaseException" {
				baseExc = true
			} else if t == "CancelledError" {
				cancelled = true
			}
		}
		return gts.WalkContinue
	})
	return baseExc, cancelled
}

func pyNodeContainsRaise(root *gts.Node, lang *gts.Language) bool {
	if root == nil {
		return false
	}
	found := false
	gts.Walk(root, func(n *gts.Node, _ int) gts.WalkAction {
		if n.Type(lang) == "raise_statement" {
			found = true
			return gts.WalkStop
		}
		return gts.WalkContinue
	})
	return found
}
