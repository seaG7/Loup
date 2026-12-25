package verify

import (
	"fmt"
	"path/filepath"

	"slices"
	"strconv"
	"strings"

	gts "github.com/odvcencio/gotreesitter"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/design"
	"github.com/seaG7/Loup/internal/model"
)

var (
	rawColorInClassRe = model.NewLazyRegexp(`\b(bg|text|border|from|via|to|ring|fill|stroke)-\[(#[0-9a-fA-F]{3,8}|rgba?\([^]]+\)|hsla?\([^]]+\)|oklch\([^]]+\))\]`)
	rawColorInCSSRe   = model.NewLazyRegexp(`(?i)\b(?:color|background|background-color|border-color)\s*:\s*(#[0-9a-fA-F]{3,8}|rgba?\([^;)]+\)|hsla?\([^;)]+\)|oklch\([^;)]+\))`)
	spectralTWRe      = model.NewLazyRegexp(`\b(?:bg|text|border|from|via|to|ring|shadow)-(slate|gray|zinc|neutral|stone|red|orange|amber|yellow|lime|green|emerald|teal|cyan|sky|blue|indigo|violet|purple|fuchsia|pink|rose)-(?:50|100|200|300|400|500|600|700|800|900|950)(?:/\d+)?\b`)
	arbDesignValRe    = model.NewLazyRegexp(`\b(p|px|py|pt|pb|pl|pr|gap|space-x|space-y|text|rounded|shadow)-\[([0-9.]+)(px|rem)\]`)
	quotedClassStrRe  = model.NewLazyRegexp(`["'\x60]([^"'\x60]{1,400})["'\x60]`)
)

// CheckDesignTokenDrift runs Spec 12 Layer 3 project-anchored design-token drift checks.
// Strictly gated on `profile.HasSemanticTokens`: emits 0 findings in repos without a design system!
func CheckDesignTokenDrift(
	headRawByPath map[string][]byte,
	addedLinesByPath map[string]map[int]string,
	cstByPath map[string]*astcore.ParsedCST,
	profile model.DesignProfile,
) []model.Finding {
	if !profile.HasSemanticTokens {
		return nil
	}

	brandSet := make(map[string]bool, len(profile.BrandColors))
	for _, bc := range profile.BrandColors {
		brandSet[strings.ToLower(strings.TrimSpace(bc))] = true
	}
	primSet := make(map[string]bool, len(profile.Primitives))
	for _, pr := range profile.Primitives {
		primSet[pr] = true
	}

	var paths []string
	for rel := range addedLinesByPath {
		paths = append(paths, rel)
	}
	slices.Sort(paths)

	var out []model.Finding
	for _, rel := range paths {
		if !design.IsWebUIFile(rel) || isSlopTestOrFixture(rel) || isTokenDefinitionFile(rel) {
			continue
		}
		added := addedLinesByPath[rel]
		if len(added) == 0 {
			continue
		}
		var lineNums []int
		for ln := range added {
			lineNums = append(lineNums, ln)
		}
		slices.Sort(lineNums)

		exemptRawColor := isNonCSSVarRendererFile(rel) || isDocOrGuideHTML(rel)
		exemptSpectral := isChartOrVizFile(rel)
		headNorm := ""
		if raw := headRawByPath[rel]; len(raw) > 0 {
			headNorm = strings.ReplaceAll(string(raw), "\r\n", "\n")
		}

		for _, ln := range lineNums {
			line := added[ln]
			trimmed := strings.TrimSpace(line)
			if trimmed == "" || strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "/*") {
				continue
			}

			// 1. RAW_COLOR_BYPASS (hex / rgb / hsl / oklch outside token files & SVG/email/OG)
			if !exemptRawColor && !strings.Contains(line, "<path") && !strings.Contains(line, "<stop") {
				rawVal := ""
				srcPrefix := ""
				fullClassMatch := ""
				if m := rawColorInClassRe.FindStringSubmatch(line); len(m) == 3 {
					fullClassMatch = m[0]
					srcPrefix = m[1]
					rawVal = m[2]
				} else if m := rawColorInCSSRe.FindStringSubmatch(line); len(m) == 2 {
					rawVal = m[1]
				}
				if rawVal != "" {
					sev := model.SevAdvisory
					if profile.StrictTokens {
						sev = model.SevBlocker // downgraded on StageLocal/StageDraftPR via isWorkflowHygieneBlocker
					}
					hint := "Use a semantic design token from your project theme instead of a hardcoded color."
					var fixEdit *model.TextEdit
					if r, g, b, ok := design.ParseColorToRGB(rawVal); ok {
						if tok, dist, tokOK := design.NearestColorTokenWithDist(r, g, b, profile.Colors); tokOK {
							hint = fmt.Sprintf("Replace raw color `%s` with nearest project semantic token `%s`.", rawVal, tok)
							// Safe autofix ONLY for Tailwind arbitrary color utility when perceptual distance sqrt(d) <= 25 AND
							// the target token is a verified Tailwind utility (Tailwind v4 @theme, tailwind.config, or standard shadcn token),
							// strictly preserving the source utility prefix (e.g., bg-[#0f172a] -> bg-foreground, NEVER text-foreground!).
							if fullClassMatch != "" && srcPrefix != "" && dist <= 25.0 && headNorm != "" {
								slug := extractColorTokenSlug(tok)
								tokSrc := findColorTokenSource(tok, profile.Colors)
								if slug != "" && (profile.StrictTailwindV4 || tokSrc == "theme" || tokSrc == "tailwind" || isStandardShadcnColorSlug(slug)) {
									if start, end, okSpan := lineByteSpan(headNorm, ln); okSpan {
										if idx := strings.Index(headNorm[start:end], fullClassMatch); idx >= 0 {
											fixEdit = &model.TextEdit{
												File:        rel,
												StartByte:   start + idx,
												EndByte:     start + idx + len(fullClassMatch),
												Replacement: srcPrefix + "-" + slug,
												RuleID:      "RAW_COLOR_BYPASS",
											}
										}
									}
								}
							}
						}
					}
					out = append(out, model.Finding{
						RuleID:   "RAW_COLOR_BYPASS",
						Category: "design-drift",
						Severity: sev,
						File:     rel,
						Line:     ln,
						Message:  fmt.Sprintf("Raw hardcoded color `%s` bypasses project semantic design tokens", rawVal),
						FixHint:  hint,
						Fix:      fixEdit,
					})
				}
			}

			// 2. SPECTRAL_TAILWIND_BYPASS (raw Tailwind palette colors when semantic tokens exist)
			if !exemptSpectral {
				if m := spectralTWRe.FindStringSubmatch(line); len(m) == 2 {
					hue := strings.ToLower(m[1])
					if !brandSet[hue] && !isExemptStatusHue(hue, profile.HasStatusTokens) {
						out = append(out, model.Finding{
							RuleID:   "SPECTRAL_TAILWIND_BYPASS",
							Category: "design-drift",
							Severity: model.SevAdvisory,
							File:     rel,
							Line:     ln,
							Message:  fmt.Sprintf("Raw Tailwind palette class `%s` bypasses semantic design tokens", m[0]),
							FixHint:  "Replace with project semantic tokens (`bg-primary`, `text-muted-foreground`, `border-border`, etc.).",
						})
					}
				}
			}

			// 3. ARBITRARY_DESIGN_VALUE (with layout allowlist + exact scale FixHint!)
			if !strings.Contains(line, "calc(") && !strings.Contains(line, "var(--") {
				if m := arbDesignValRe.FindStringSubmatch(line); len(m) == 4 {
					prop, numStr, unit := m[1], m[2], m[3]
					val, pErr := strconv.ParseFloat(numStr, 64)
					if pErr == nil {
						px := val
						if unit == "rem" {
							px = val * 16.0
						}
						hint := "Use a standard design-system spacing/radius/type scale utility."
						switch prop {
						case "rounded":
							hint = fmt.Sprintf("Replace `%s` with `%s`.", m[0], design.NearestRadiusScale(px))
						case "text":
							hint = fmt.Sprintf("Replace `%s` with `%s`.", m[0], design.NearestFontSizeScale(px))
						default:
							hint = fmt.Sprintf("Replace `%s` with `%s-%s`.", m[0], prop, design.NearestSpacingScale(px))
						}
						out = append(out, model.Finding{
							RuleID:   "ARBITRARY_DESIGN_VALUE",
							Category: "design-drift",
							Severity: model.SevAdvisory,
							File:     rel,
							Line:     ln,
							Message:  fmt.Sprintf("Arbitrary design value `%s` bypasses project spacing/typography/radius scale", m[0]),
							FixHint:  hint,
						})
					}
				}
			}
		}

		// 4. UI_COMPONENT_RESTYLE (CST-verified multi-line JSX opening elements + verified primitive import!)
		if len(primSet) > 0 && (strings.HasSuffix(strings.ToLower(rel), ".tsx") || strings.HasSuffix(strings.ToLower(rel), ".jsx")) {
			out = append(out, checkUIComponentRestyleCST(rel, headRawByPath[rel], added, cstByPath[filepath.ToSlash(rel)], profile, primSet)...)
		}
	}

	return out
}

func checkUIComponentRestyleCST(
	rel string,
	headRaw []byte,
	added map[int]string,
	cst *astcore.ParsedCST,
	profile model.DesignProfile,
	primSet map[string]bool,
) []model.Finding {
	if len(headRaw) == 0 {
		return nil
	}
	src := string(headRaw)
	// Verify file actually imports from the project's UI primitives directory!
	primDirHint := strings.Trim(profile.PrimitivesDir, "/")
	if primDirHint == "" {
		primDirHint = "components/ui"
	}
	shortDir := strings.TrimPrefix(primDirHint, "src/")
	if !strings.Contains(src, primDirHint) && !strings.Contains(src, shortDir) {
		return nil
	}

	var out []model.Finding
	if cst == nil || cst.Tree == nil || cst.Tree.RootNode() == nil {
		return nil
	}
	lang := cst.Lang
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
			touchesAdded := false
			for ln := startLine; ln <= endLine; ln++ {
				if _, ok := added[ln]; ok {
					touchesAdded = true
					break
				}
			}
			if touchesAdded {
				elemText := cur.Text(headRaw)
				if compName := extractJSXTagName(elemText); primSet[compName] {
					if badCls := findDisallowedVisualClass(elemText); badCls != "" {
						out = append(out, model.Finding{
							RuleID:   "UI_COMPONENT_RESTYLE",
							Category: "design-drift",
							Severity: model.SevAdvisory,
							File:     rel,
							Line:     startLine,
							EndLine:  endLine,
							Message:  fmt.Sprintf("UI primitive `<%s>` restyled with visual class `%s` instead of component variants", compName, badCls),
							FixHint:  fmt.Sprintf("Use `<%s variant=... size=...>` and restrict `className` on primitives to layout classes only.", compName),
						})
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

func extractJSXTagName(elemText string) string {
	s := strings.TrimSpace(strings.TrimPrefix(elemText, "<"))
	end := 0
	for end < len(s) && ((s[end] >= 'A' && s[end] <= 'Z') || (s[end] >= 'a' && s[end] <= 'z') || (s[end] >= '0' && s[end] <= '9') || s[end] == '_') {
		end++
	}
	return s[:end]
}

// findDisallowedVisualClass inspects `className=...` inside a JSX opening element, strips responsive/state
// variant prefixes (`sm:`, `hover:`, `dark:`, `data-[*]:`), and flags visual restyling while allowing layout classes!
func findDisallowedVisualClass(elemText string) string {
	idx := strings.Index(elemText, "className")
	if idx < 0 {
		return ""
	}
	sub := elemText[idx:]
	for _, m := range quotedClassStrRe.FindAllStringSubmatch(sub, -1) {
		for tok := range strings.FieldsSeq(m[1]) {
			base := stripTailwindVariants(tok)
			if isAllowedLayoutClass(base) {
				continue
			}
			if isDisallowedVisualOverride(base) {
				return tok
			}
		}
	}
	return ""
}

func stripTailwindVariants(cls string) string {
	for {
		colon := strings.IndexByte(cls, ':')
		if colon < 0 {
			return strings.TrimPrefix(cls, "!")
		}
		// Avoid splitting inside arbitrary values like `bg-[url(https://...)]`
		if br := strings.IndexByte(cls, '['); br >= 0 && br < colon {
			// Check if this is a `data-[...]:` / `aria-[...]:` variant prefix
			closeBr := strings.IndexByte(cls[br:], ']')
			if closeBr >= 0 && br+closeBr+1 < len(cls) && cls[br+closeBr+1] == ':' {
				cls = cls[br+closeBr+2:]
				continue
			}
			return strings.TrimPrefix(cls, "!")
		}
		cls = cls[colon+1:]
	}
}

func isAllowedLayoutClass(base string) bool {
	if base == "" {
		return true
	}
	switch base {
	case "hidden", "block", "inline", "inline-block", "flex", "inline-flex", "grid", "inline-grid",
		"relative", "absolute", "fixed", "sticky", "static", "truncate", "shrink-0", "grow", "p-0":
		return true
	}
	for _, pref := range []string{
		"m-", "mt-", "mb-", "ml-", "mr-", "mx-", "my-", "ms-", "me-",
		"-m-", "-mt-", "-mb-", "-ml-", "-mr-", "-mx-", "-my-",
		"w-", "min-w-", "max-w-", "h-", "min-h-", "max-h-", "size-",
		"gap-", "flex-", "items-", "justify-", "content-", "self-", "place-",
		"grid-", "col-", "row-", "order-", "z-", "top-", "bottom-", "left-", "right-", "inset-",
		"overflow-", "cursor-", "pointer-events-", "select-", "sr-only",
	} {
		if strings.HasPrefix(base, pref) {
			return true
		}
	}
	return false
}

func isDisallowedVisualOverride(base string) bool {
	for _, pref := range []string{"bg-", "text-", "border-", "rounded-", "shadow-", "from-", "via-", "to-", "ring-", "px-", "py-", "p-"} {
		if strings.HasPrefix(base, pref) {
			// Allow text alignment (`text-left`/`text-center`/`text-right`) as layout!
			if base == "text-left" || base == "text-center" || base == "text-right" || base == "p-0" {
				return false
			}
			return true
		}
	}
	return false
}

func isTokenDefinitionFile(rel string) bool {
	base := strings.ToLower(filepath.Base(rel))
	return base == "globals.css" || base == "theme.css" || base == "tokens.css" ||
		strings.HasPrefix(base, "tailwind.config.") || strings.Contains(base, "tokens.")
}

func isNonCSSVarRendererFile(rel string) bool {
	p := "/" + strings.ToLower(strings.ReplaceAll(filepath.ToSlash(rel), `\`, "/"))
	return strings.Contains(p, "/emails/") || strings.Contains(p, "/email/") ||
		strings.Contains(p, "opengraph-image") || strings.Contains(p, "twitter-image") ||
		strings.Contains(p, "pdf") || strings.Contains(p, "canvas")
}

func isDocOrGuideHTML(rel string) bool {
	p := "/" + strings.ToLower(strings.ReplaceAll(filepath.ToSlash(rel), `\`, "/"))
	if !strings.HasSuffix(p, ".html") && !strings.HasSuffix(p, ".htm") {
		return false
	}
	base := filepath.Base(p)
	return strings.HasSuffix(base, "_guide.html") || strings.HasSuffix(base, "-guide.html") ||
		strings.Contains(p, "/docs/") || strings.Contains(p, "/doc/")
}

func isChartOrVizFile(rel string) bool {
	low := strings.ToLower(rel)
	return strings.Contains(low, "chart") || strings.Contains(low, "graph") || strings.Contains(low, "plot") || strings.Contains(low, "sparkline")
}

func isExemptStatusHue(hue string, hasStatusTokens bool) bool {
	if hasStatusTokens {
		return false
	}
	switch hue {
	case "emerald", "green", "amber", "yellow", "red", "rose", "sky", "blue":
		return true
	}
	return false
}

func findColorTokenSource(name string, tokens []model.DesignColorToken) string {
	for _, t := range tokens {
		if t.Name == name {
			return t.Source
		}
	}
	return ""
}

func isStandardShadcnColorSlug(slug string) bool {
	switch strings.ToLower(strings.TrimSpace(slug)) {
	case "background", "foreground",
		"card", "card-foreground",
		"popover", "popover-foreground",
		"primary", "primary-foreground",
		"secondary", "secondary-foreground",
		"muted", "muted-foreground",
		"accent", "accent-foreground",
		"destructive", "destructive-foreground",
		"border", "input", "ring":
		return true
	}
	return false
}
