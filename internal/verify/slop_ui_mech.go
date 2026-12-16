package verify

import (
	"fmt"
	"path/filepath"

	"slices"
	"strings"

	gts "github.com/odvcencio/gotreesitter"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/design"
	"github.com/seaG7/Loup/internal/model"
	"github.com/seaG7/Loup/internal/rules"
)

var (
	staticCSSVarRe            = model.NewLazyRegexp(`var\(\s*(--[a-zA-Z0-9_-]{2,64})\s*\)`)
	localCSSDefRe             = model.NewLazyRegexp(`(--[a-zA-Z0-9_-]{2,64})\s*:`)
	outlineNoneRe             = model.NewLazyRegexp(`(?i)(?:\boutline-none\b|\boutline\s*:\s*(?:none|0)\b)`)
	focusVisibleRe            = model.NewLazyRegexp(`(?i)(?:focus-visible:|focus:ring|focus:border|focus:outline|:focus-visible)`)
	staticHoverRe             = model.NewLazyRegexp(`<(?:div|section|article|span|p|h[1-6])\b[^>]*class(?:Name)?=[^>]*\bhover:[a-zA-Z0-9_-]+`)
	clickableDivRe            = model.NewLazyRegexp(`<(?:div|span)\b[^>]*\b(?:onClick|@click|on:click)\s*=`)
	iconBtnOpenRe             = model.NewLazyRegexp(`<button\b([^>]*)>([^<]*<(?:svg|[A-Z][A-Za-z0-9]*Icon|Lucide[A-Za-z0-9]*)\b[^>]*/?>\s*)</button>`)
	motionAnimRe              = model.NewLazyRegexp(`\b(?:animate-bounce|animate-pulse|animate-ping)\b|@keyframes\b`)
	reducedMotRe              = model.NewLazyRegexp(`(?i)motion-reduce:|motion-safe:|prefers-reduced-motion`)
	knownFrameworkVarPrefixes = []string{
		"--tw-", "--radix-", "--shadcn-", "--next-", "--chakra-", "--mantine-",
		"--mui-", "--bs-", "--antd-", "--recharts-", "--sonner-", "--cmdk-",
		"--vaul-", "--tiptap-", "--xterm-", "--font-",
	}
	placeholderPersonaAC = rules.NewAhoCorasick([]string{
		"sarah chen",
		"marcus vance",
		"elena rostova",
		"alex rivera",
		"jane doe",
		"acme corp",
		"techcorp",
		"example@acme.com",
		"lorem ipsum",
	})
)

// CheckUIMechanics runs Spec 12 Layer 2 zero-config universal UI, accessibility, and placeholder checks
// strictly on diff-added lines of UI files (and placeholder personas across prod files).
// Uses pooled gotreesitter CST for multi-line JSX elements so Prettier formatting yields 0% FP!
func CheckUIMechanics(
	headRawByPath map[string][]byte,
	addedLinesByPath map[string]map[int]string,
	cstByPath map[string]*astcore.ParsedCST,
	profile model.DesignProfile,
) []model.Finding {
	var paths []string
	for rel := range addedLinesByPath {
		paths = append(paths, rel)
	}
	slices.Sort(paths)

	var out []model.Finding
	for _, rel := range paths {
		added := addedLinesByPath[rel]
		if len(added) == 0 {
			continue
		}
		var lineNums []int
		for ln := range added {
			lineNums = append(lineNums, ln)
		}
		slices.Sort(lineNums)

		// 1. PLACEHOLDER_PERSONA_IN_PROD (any prod code/UI file; exempts tests, stories, fixtures, docs)
		if !isSlopTestOrFixture(rel) && !isMarkdownDocPath(rel) {
			for _, ln := range lineNums {
				if hit, ok := placeholderPersonaAC.ContainsAny(added[ln]); ok {
					out = append(out, model.Finding{
						RuleID:   "PLACEHOLDER_PERSONA_IN_PROD",
						Category: "slop-guard",
						Severity: model.SevBlocker, // downgraded to Advisory on StageLocal/StageDraftPR via isWorkflowHygieneBlocker
						File:     rel,
						Line:     ln,
						Message:  fmt.Sprintf("LLM placeholder persona/dummy copy (%q) found in production file", hit),
						FixHint:  "Replace dummy placeholder names/copy with real domain data or move fixtures under `fixtures/` or `*.test.*`.",
					})
					break
				}
			}
		}

		if !design.IsUIFile(rel) || isSlopTestOrFixture(rel) {
			continue
		}

		fullText := string(headRawByPath[rel])
		hasReducedMotion := reducedMotRe.MatchString(fullText)
		cst := cstByPath[filepath.ToSlash(rel)]
		useJSXCST := cst != nil && cst.Tree != nil && cst.Tree.RootNode() != nil &&
			(strings.HasSuffix(strings.ToLower(rel), ".tsx") || strings.HasSuffix(strings.ToLower(rel), ".jsx"))

		if useJSXCST {
			out = append(out, checkJSXElementMechanicsCST(rel, headRawByPath[rel], added, cst)...)
		}

		// Collect local `--var:` definitions inside this file (e.g. inline style={{ '--progress': pct }})
		localVars := make(map[string]bool)
		for _, m := range localCSSDefRe.FindAllStringSubmatch(fullText, -1) {
			localVars[m[1]] = true
		}

		allLines := strings.Split(strings.ReplaceAll(fullText, "\r\n", "\n"), "\n")
		var reportedMotion bool
		for _, ln := range lineNums {
			line := added[ln]
			trimmed := strings.TrimSpace(line)
			if trimmed == "" || strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "/*") || strings.HasPrefix(trimmed, "*") {
				continue
			}

			// 2. UNDEFINED_CSS_VAR (precision-tiered: Advisory default; Blocker ONLY when complete scan + near-miss typo / project prefix!)
			if len(profile.CSSVars) > 0 && !profile.CSSScanTruncated && !strings.Contains(line, "${") && !strings.Contains(line, "#{") {
				for _, m := range staticCSSVarRe.FindAllStringSubmatch(line, -1) {
					vName := m[1]
					if profile.CSSVars[vName] || localVars[vName] || hasFrameworkVarPrefix(vName) {
						continue
					}
					nearTypo, dist := nearestCSSVar(vName, profile.CSSVars)
					sev := model.SevAdvisory
					hint := "Define " + vName + " in your stylesheet or add a fallback value `var(" + vName + ", ...)`."
					if nearTypo != "" && dist <= 2 {
						sev = model.SevBlocker // downgraded on StageLocal/StageDraftPR
						hint = fmt.Sprintf("Did you mean `var(%s)`? Fix the typo or define `%s`.", nearTypo, vName)
					} else if sharesProjectSemanticPrefix(vName, profile.CSSVars) {
						sev = model.SevBlocker
					}
					out = append(out, model.Finding{
						RuleID:   "UNDEFINED_CSS_VAR",
						Category: "ui-integrity",
						Severity: sev,
						File:     rel,
						Line:     ln,
						Message:  fmt.Sprintf("Undefined CSS variable `var(%s)` with no fallback", vName),
						FixHint:  hint,
					})
				}
			}

			// 3-6. Element-level checks for non-JSX files (.css/.scss/.vue/.svelte/.html) using a 3-line window!
			if !useJSXCST {
				win := neighborWindow(allLines, ln, 2)
				if outlineNoneRe.MatchString(line) && !focusVisibleRe.MatchString(win) {
					out = append(out, model.Finding{
						RuleID:   "FOCUS_OUTLINE_REMOVED",
						Category: "ui-integrity",
						Severity: model.SevBlocker, // downgraded on StageLocal/StageDraftPR
						File:     rel,
						Line:     ln,
						Message:  "Focus outline removed (`outline-none`) without a replacement `focus-visible:` indicator",
						FixHint:  "Pair `outline-none` with `focus-visible:ring-2 focus-visible:ring-ring` for keyboard accessibility.",
					})
				}
				if staticHoverRe.MatchString(line) {
					low := strings.ToLower(win)
					if !strings.Contains(low, "onclick") && !strings.Contains(low, "@click") && !strings.Contains(low, "on:click") &&
						!strings.Contains(low, "role=") && !strings.Contains(low, "tabindex") &&
						!strings.Contains(low, "group") && !strings.Contains(low, "peer") {
						out = append(out, model.Finding{
							RuleID:       "USELESS_HOVER_NON_INTERACTIVE",
							Category:     "ui-integrity",
							Severity:     model.SevAdvisory,
							AdvisoryOnly: true,
							File:         rel,
							Line:         ln,
							Message:      "Hover styling added to a static non-interactive element",
							FixHint:      "Remove decorative `hover:*` on static containers or use an interactive `<button>`/`<a>`.",
						})
					}
				}
				if clickableDivRe.MatchString(line) {
					low := strings.ToLower(win)
					if !strings.Contains(low, "role=") && !strings.Contains(low, "onkeydown") && !strings.Contains(low, "onkeyup") &&
						!strings.Contains(low, "tabindex") && !strings.Contains(low, "stoppropagation") {
						out = append(out, model.Finding{
							RuleID:   "CLICKABLE_NON_INTERACTIVE",
							Category: "ui-integrity",
							Severity: model.SevAdvisory,
							File:     rel,
							Line:     ln,
							Message:  "Clickable `<div>`/`<span>` lacks semantic `<button>`, `role`, and keyboard handler",
							FixHint:  "Use a native `<button type=\"button\">` or add `role=\"button\"`, `tabIndex={0}`, and `onKeyDown`.",
						})
					}
				}
				if m := iconBtnOpenRe.FindStringSubmatch(line); len(m) == 3 {
					attrs := strings.ToLower(m[1])
					body := strings.ToLower(m[2])
					if !strings.Contains(attrs, "aria-label") && !strings.Contains(attrs, "aria-labelledby") &&
						!strings.Contains(attrs, "title=") && !strings.Contains(body, "sr-only") {
						out = append(out, model.Finding{
							RuleID:   "UNLABELED_ICON_BUTTON",
							Category: "ui-integrity",
							Severity: model.SevAdvisory,
							File:     rel,
							Line:     ln,
							Message:  "Icon-only `<button>` has no accessible label (`aria-label` or `.sr-only` text)",
							FixHint:  "Add `aria-label=\"<action>\"` or a `<span className=\"sr-only\">...</span>` label.",
						})
					}
				}
			}

			// 7. MISSING_REDUCED_MOTION
			if !reportedMotion && !hasReducedMotion && motionAnimRe.MatchString(line) {
				reportedMotion = true
				out = append(out, model.Finding{
					RuleID:       "MISSING_REDUCED_MOTION",
					Category:     "ui-integrity",
					Severity:     model.SevAdvisory,
					AdvisoryOnly: true,
					File:         rel,
					Line:         ln,
					Message:      "Continuous animation added without `motion-reduce:` / `prefers-reduced-motion` guard",
					FixHint:      "Add `motion-reduce:animate-none` or `@media (prefers-reduced-motion: reduce)`.",
				})
			}
		}
	}
	return out
}

func isMarkdownDocPath(rel string) bool {
	ext := strings.ToLower(filepath.Ext(rel))
	return ext == ".md" || ext == ".mdx" || ext == ".txt" || ext == ".rst"
}

func hasFrameworkVarPrefix(v string) bool {
	low := strings.ToLower(v)
	for _, pref := range knownFrameworkVarPrefixes {
		if strings.HasPrefix(low, pref) {
			return true
		}
	}
	return false
}

func sharesProjectSemanticPrefix(v string, defined map[string]bool) bool {
	low := strings.ToLower(v)
	for _, pref := range []string{"--color-", "--bg-", "--surface-", "--text-", "--fg-", "--border-"} {
		if !strings.HasPrefix(low, pref) {
			continue
		}
		for d := range defined {
			if strings.HasPrefix(strings.ToLower(d), pref) {
				return true
			}
		}
	}
	return false
}

func nearestCSSVar(target string, defined map[string]bool) (string, int) {
	best := ""
	bestDist := 99
	for cand := range defined {
		if absInt(len(cand)-len(target)) > 2 {
			continue
		}
		d := levenshteinSmall(target, cand)
		if d < bestDist {
			bestDist = d
			best = cand
		}
	}
	return best, bestDist
}

func levenshteinSmall(a, b string) int {
	if a == b {
		return 0
	}
	la, lb := len(a), len(b)
	prev := make([]int, lb+1)
	cur := make([]int, lb+1)
	for j := 0; j <= lb; j++ {
		prev[j] = j
	}
	for i := 1; i <= la; i++ {
		cur[0] = i
		for j := 1; j <= lb; j++ {
			cost := 1
			if a[i-1] == b[j-1] {
				cost = 0
			}
			cur[j] = min(prev[j]+1, min(cur[j-1]+1, prev[j-1]+cost))
		}
		prev, cur = cur, prev
	}
	return prev[lb]
}

var (
	jsxHoverClassRe = model.NewLazyRegexp(`\bhover:[a-zA-Z0-9_-]+`)
	jsxIconChildRe  = model.NewLazyRegexp(`<(?:svg|[A-Z][A-Za-z0-9]*Icon|Lucide[A-Za-z0-9]*)\b`)
)

// checkJSXElementMechanicsCST evaluates full multi-line JSX elements from the pooled CST
// so Prettier multi-line attributes yield 0% FP and multi-line icon-only buttons are caught accurately.
func checkJSXElementMechanicsCST(rel string, headRaw []byte, added map[int]string, cst *astcore.ParsedCST) []model.Finding {
	lang := cst.Lang
	var out []model.Finding
	q := []*gts.Node{cst.Tree.RootNode()}
	for len(q) > 0 {
		cur := q[len(q)-1]
		q = q[:len(q)-1]
		if cur == nil {
			continue
		}
		t := cur.Type(lang)
		if t == "jsx_opening_element" || t == "jsx_self_closing_element" {
			startLine := int(cur.StartPoint().Row) + 1
			endLine := int(cur.EndPoint().Row) + 1
			if touchesAnyAddedLine(added, startLine, endLine) {
				elemText := cur.Text(headRaw)
				low := strings.ToLower(elemText)
				tag := strings.ToLower(extractJSXTagName(elemText))

				if outlineNoneRe.MatchString(elemText) && !focusVisibleRe.MatchString(elemText) {
					out = append(out, model.Finding{
						RuleID:   "FOCUS_OUTLINE_REMOVED",
						Category: "ui-integrity",
						Severity: model.SevBlocker,
						File:     rel,
						Line:     startLine,
						EndLine:  endLine,
						Message:  "Focus outline removed (`outline-none`) without a replacement `focus-visible:` indicator",
						FixHint:  "Pair `outline-none` with `focus-visible:ring-2 focus-visible:ring-ring` for keyboard accessibility.",
					})
				}
				if (tag == "div" || tag == "section" || tag == "article" || tag == "span" || tag == "p" || (len(tag) == 2 && tag[0] == 'h' && tag[1] >= '1' && tag[1] <= '6')) &&
					jsxHoverClassRe.MatchString(elemText) &&
					!strings.Contains(low, "onclick") && !strings.Contains(low, "role=") &&
					!strings.Contains(low, "tabindex") && !strings.Contains(low, "group") && !strings.Contains(low, "peer") {
					out = append(out, model.Finding{
						RuleID:       "USELESS_HOVER_NON_INTERACTIVE",
						Category:     "ui-integrity",
						Severity:     model.SevAdvisory,
						AdvisoryOnly: true,
						File:         rel,
						Line:         startLine,
						EndLine:      endLine,
						Message:      "Hover styling added to a static non-interactive element",
						FixHint:      "Remove decorative `hover:*` on static containers or use an interactive `<button>`/`<a>`.",
					})
				}
				if (tag == "div" || tag == "span") && strings.Contains(low, "onclick=") &&
					!strings.Contains(low, "role=") && !strings.Contains(low, "onkeydown") &&
					!strings.Contains(low, "onkeyup") && !strings.Contains(low, "tabindex") && !strings.Contains(low, "stoppropagation") {
					out = append(out, model.Finding{
						RuleID:   "CLICKABLE_NON_INTERACTIVE",
						Category: "ui-integrity",
						Severity: model.SevAdvisory,
						File:     rel,
						Line:     startLine,
						EndLine:  endLine,
						Message:  "Clickable `<div>`/`<span>` lacks semantic `<button>`, `role`, and keyboard handler",
						FixHint:  "Use a native `<button type=\"button\">` or add `role=\"button\"`, `tabIndex={0}`, and `onKeyDown`.",
					})
				}
			}
		} else if t == "jsx_element" {
			startLine := int(cur.StartPoint().Row) + 1
			endLine := int(cur.EndPoint().Row) + 1
			if touchesAnyAddedLine(added, startLine, endLine) && endLine-startLine <= 10 {
				full := cur.Text(headRaw)
				if strings.HasPrefix(strings.ToLower(strings.TrimSpace(full)), "<button") {
					openEnd := strings.IndexByte(full, '>')
					closeStart := strings.LastIndex(strings.ToLower(full), "</button>")
					if openEnd > 0 && closeStart > openEnd {
						attrs := strings.ToLower(full[:openEnd])
						inner := full[openEnd+1 : closeStart]
						if !strings.Contains(attrs, "aria-label") && !strings.Contains(attrs, "aria-labelledby") &&
							!strings.Contains(attrs, "title=") && !strings.Contains(strings.ToLower(inner), "sr-only") &&
							jsxIconChildRe.MatchString(inner) && !hasVisibleJSXText(inner) {
							out = append(out, model.Finding{
								RuleID:   "UNLABELED_ICON_BUTTON",
								Category: "ui-integrity",
								Severity: model.SevAdvisory,
								File:     rel,
								Line:     startLine,
								EndLine:  endLine,
								Message:  "Icon-only `<button>` has no accessible label (`aria-label` or `.sr-only` text)",
								FixHint:  "Add `aria-label=\"<action>\"` or a `<span className=\"sr-only\">...</span>` label.",
							})
						}
					}
				}
			}
		}
		for i := cur.ChildCount() - 1; i >= 0; i-- {
			q = append(q, cur.Child(i))
		}
	}
	return out
}

func touchesAnyAddedLine(added map[int]string, startLine, endLine int) bool {
	for ln := startLine; ln <= endLine; ln++ {
		if _, ok := added[ln]; ok {
			return true
		}
	}
	return false
}

func hasVisibleJSXText(inner string) bool {
	inTag := false
	inBrace := 0
	for i := 0; i < len(inner); i++ {
		c := inner[i]
		if c == '<' {
			inTag = true
			continue
		}
		if c == '>' {
			inTag = false
			continue
		}
		if inTag {
			continue
		}
		if c == '{' {
			inBrace++
			continue
		}
		if c == '}' && inBrace > 0 {
			inBrace--
			continue
		}
		if inBrace > 0 {
			continue
		}
		if c > ' ' {
			return true
		}
	}
	return false
}

func neighborWindow(lines []string, lineNum, radius int) string {
	lo := max(0, lineNum-1-radius)
	hi := min(len(lines), lineNum+radius)
	if lo >= hi {
		return ""
	}
	return strings.Join(lines[lo:hi], "\n")
}
