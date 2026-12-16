package rules

import (
	"cmp"
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/model"
)

var (
	uiGradTextRe      = model.NewLazyRegexp(`\bbg-clip-text\b[^"'\x60\n]*\btext-transparent\b|\btext-transparent\b[^"'\x60\n]*\bbg-clip-text\b`)
	uiGradHeadingRe   = model.NewLazyRegexp(`<h[1-3]\b[^>]*\bbg-clip-text\b`)
	uiGradChromeRe    = model.NewLazyRegexp(`\b(?:from|via|to|shadow)-(indigo|purple|violet|pink|fuchsia)-(?:400|500|600|700)\b`)
	uiBlurOrbRe       = model.NewLazyRegexp(`\bblur-(?:3xl|2xl|\[\d+px\])\b`)
	uiGlassRe         = model.NewLazyRegexp(`\bbackdrop-blur(?:-[a-z0-9]+)?\b`)
	uiMicroPillRe     = model.NewLazyRegexp(`\brounded-full\b`)
	uiMicroPillSizeRe = model.NewLazyRegexp(`\b(?:text-xs|text-\[1[01]px\]|px-3|px-2\.5|py-1|py-0\.5)\b`)
	uiMicroPillTellRe = model.NewLazyRegexp(`(?i)(?:animate-pulse|animate-ping|✨|🚀|⚡|already in production|уже в проде|ai-powered|next-gen|now live|beta\s+v?\d|new:)`)
	uiBorderL4Re      = model.NewLazyRegexp(`\bborder-l-4\b`)
	uiWave2SerifRe    = model.NewLazyRegexp(`(?i)\b(?:Instrument\s+Serif|Playfair\s+Display)\b`)
	uiTransitionAllRe = model.NewLazyRegexp(`\btransition-all\b`)
	uiDelayStaggerRe  = model.NewLazyRegexp(`\bdelay-\[\d+ms\]|\bdelay-(?:100|150|200|300|500)\b`)
	uiHypeEmojiRe     = model.NewLazyRegexp(`[🚀✨⚡🔥🎯💡💎🌟]`)
	uiFakeProofAC     = NewAhoCorasick([]string{
		"99.9% uptime",
		"99.99% uptime",
		"10x faster",
		"trusted by 10,000+",
		"trusted by 100,000+",
		"built for scale",
		"100% secure",
		"уже в проде",
		"already in production",
		"ai-powered",
		"next-gen platform",
	})
)

type uiLineItem struct {
	num  int
	text string
}

func evalUISlop(r model.RuleSpec, ctx EvalContext) []model.Finding {
	if len(ctx.RawByPath) == 0 {
		return nil
	}
	var paths []string
	for p := range ctx.RawByPath {
		paths = append(paths, p)
	}
	slices.Sort(paths)

	ruleID := canonicalRuleID(r)
	advOnly := r.AdvisoryOnly || (strings.HasPrefix(r.Origin, "pack:") && r.Severity == model.SevAdvisory)

	brandSet := make(map[string]bool)
	fontSet := make(map[string]bool)
	if ctx.Design != nil {
		for _, bc := range ctx.Design.BrandColors {
			brandSet[strings.ToLower(strings.TrimSpace(bc))] = true
		}
		for _, fn := range ctx.Design.Fonts {
			fontSet[strings.ToLower(strings.TrimSpace(fn))] = true
		}
	}

	var out []model.Finding
	for _, rel := range paths {
		if r.ExcludeTests && isSlopRuleTestOrFixture(rel) {
			continue
		}
		if len(r.Scope) > 0 && !MatchAnyGlob(r.Scope, rel) {
			continue
		}
		if len(r.ExemptPaths) > 0 && MatchAnyGlob(r.ExemptPaths, rel) {
			continue
		}
		raw := ctx.RawByPath[rel]
		if len(raw) == 0 {
			continue
		}
		norm := strings.ReplaceAll(string(raw), "\r\n", "\n")
		lines := strings.Split(norm, "\n")
		addedMap := ctx.AddedLinesByPath[filepath.ToSlash(rel)]
		if addedMap == nil {
			addedMap = ctx.AddedLinesByPath[rel]
		}
		// Build ordered slice of inspected (lineNum, lineText) pairs (diff-added when available, whole-file in fixtures).
		var items []uiLineItem
		for i, text := range lines {
			ln := i + 1
			if addedMap != nil && !addedMap[ln] {
				continue
			}
			items = append(items, uiLineItem{num: ln, text: text})
		}
		if len(items) == 0 {
			continue
		}

		mode := strings.ToLower(strings.TrimSpace(r.SlopMode))
		switch mode {
		case "micro_pill_badge":
			if ln, ok := findMicroPillLine(items); ok {
				out = append(out, model.Finding{
					RuleID:       ruleID,
					Category:     "slop-guard",
					Severity:     r.Severity,
					AdvisoryOnly: advOnly,
					File:         rel,
					Line:         ln,
					Message:      cmp.Or(r.Message, "AI-slop eyebrow micro-pill badge (`rounded-full` + pulsing dot/promo label)"),
					FixHint:      cmp.Or(r.FixHint, "Remove decorative eyebrow micro-pills or use plain restrained typography/metadata."),
				})
			}
		case "ui_emoji_icon":
			for _, it := range items {
				if uiHypeEmojiRe.MatchString(it.text) && looksLikeUIElementLine(it.text) {
					out = append(out, model.Finding{
						RuleID:       ruleID,
						Category:     "slop-guard",
						Severity:     r.Severity,
						AdvisoryOnly: advOnly,
						File:         rel,
						Line:         it.num,
						Message:      cmp.Or(r.Message, "Raw hype Unicode emoji used as a UI icon"),
						FixHint:      cmp.Or(r.FixHint, "Replace decorative Unicode emojis in UI components with crisp SVG/icon primitives."),
					})
					break
				}
			}
		case "transition_all":
			for _, it := range items {
				if uiTransitionAllRe.MatchString(it.text) {
					out = append(out, model.Finding{
						RuleID:       ruleID,
						Category:     "slop-guard",
						Severity:     r.Severity,
						AdvisoryOnly: advOnly,
						File:         rel,
						Line:         it.num,
						Message:      cmp.Or(r.Message, "`transition-all` triggers unnecessary layout/paint animations"),
						FixHint:      cmp.Or(r.FixHint, "Replace `transition-all` with explicit `transition-colors`, `transition-opacity`, or `transition-transform`."),
					})
					break
				}
			}
		case "gradient_text_heading":
			for _, it := range items {
				if uiGradHeadingRe.MatchString(it.text) || (uiGradTextRe.MatchString(it.text) && strings.Contains(strings.ToLower(it.text), "<h")) {
					out = append(out, model.Finding{
						RuleID:       ruleID,
						Category:     "slop-guard",
						Severity:     r.Severity,
						AdvisoryOnly: advOnly,
						File:         rel,
						Line:         it.num,
						Message:      cmp.Or(r.Message, "Gradient-clipped headline (`bg-clip-text text-transparent`) detected"),
						FixHint:      cmp.Or(r.FixHint, "Use solid high-contrast semantic foreground color (`text-foreground`) for headings."),
					})
					break
				}
			}
		case "", "cluster":
			// Composite cluster scoring: fires ONE consolidated finding when score >= MinScore across >= MinFamilies!
			minScore := r.MinScore
			if minScore <= 0 {
				minScore = 3.0
			}
			minFam := r.MinFamilies
			if minFam <= 0 {
				minFam = 2
			}
			joined := joinLineItems(items)
			score, matchedFams, firstLine := scoreUICluster(r.Signals, items, joined, brandSet, fontSet)
			if score >= minScore && len(matchedFams) >= minFam {
				slices.Sort(matchedFams)
				out = append(out, model.Finding{
					RuleID:       ruleID,
					Category:     "slop-guard",
					Severity:     r.Severity,
					AdvisoryOnly: advOnly,
					File:         rel,
					Line:         max(1, firstLine),
					Message:      fmt.Sprintf("%s (score=%.1f, signals: %s)", cmp.Or(r.Message, "Component exhibits composite AI-slop UI signature"), score, strings.Join(matchedFams, ", ")),
					FixHint:      cmp.Or(r.FixHint, "Replace generic neon/gradient/micro-pill tropes with project semantic tokens and restrained hierarchy."),
				})
			}
		}
	}
	return out
}

func joinLineItems(items []uiLineItem) string {
	var b strings.Builder
	for _, it := range items {
		b.WriteString(it.text)
		b.WriteByte('\n')
	}
	return b.String()
}

func findMicroPillLine(items []uiLineItem) (int, bool) {
	// Check single-line or 3-line sliding window (handles multi-line JSX badge spans!)
	for i := range items {
		var win strings.Builder
		for j := i; j < min(len(items), i+3); j++ {
			win.WriteString(items[j].text)
			win.WriteByte(' ')
		}
		s := win.String()
		if uiMicroPillRe.MatchString(s) && uiMicroPillSizeRe.MatchString(s) && uiMicroPillTellRe.MatchString(s) {
			return items[i].num, true
		}
	}
	return 0, false
}

func looksLikeUIElementLine(line string) bool {
	return strings.Contains(line, "<") || strings.Contains(line, "className") || strings.Contains(line, "class=") ||
		strings.Contains(line, "label:") || strings.Contains(line, "title:") || strings.Contains(line, "badge:")
}

func scoreUICluster(
	signals []model.RuleSignal,
	items []uiLineItem,
	joined string,
	brandSet, fontSet map[string]bool,
) (float64, []string, int) {
	total := 0.0
	var fams []string
	firstLine := 0
	record := func(fam string, w float64, ln int) {
		total += w
		fams = append(fams, fam)
		if firstLine == 0 || (ln > 0 && ln < firstLine) {
			firstLine = ln
		}
	}

	if len(signals) == 0 {
		// Default built-in UI slop cluster families
		if ln, ok := detectGradientChrome(items, brandSet); ok {
			record("gradient_chrome", 1.5, ln)
		}
		if uiBlurOrbRe.MatchString(joined) && uiGlassRe.MatchString(joined) {
			record("ambient_orb_glass", 1.5, findFirstMatchLine(items, uiBlurOrbRe))
		}
		if ln, ok := findMicroPillLine(items); ok {
			record("eyebrow_micro_pill", 1.5, ln)
		}
		if uiBorderL4Re.MatchString(joined) && uiWave2SerifRe.MatchString(joined) {
			if !fontSet["instrument serif"] && !fontSet["playfair display"] {
				record("wave2_accent_cliche", 1.0, findFirstMatchLine(items, uiBorderL4Re))
			}
		}
		if ln := findFirstUIEmojiLine(items); ln > 0 {
			record("ui_emoji_icons", 1.5, ln)
		}
		if hit, ok := uiFakeProofAC.ContainsAny(joined); ok && hit != "" {
			record("fake_social_proof", 2.0, findFirstSubstrLine(items, hit))
		}
		if uiTransitionAllRe.MatchString(joined) || countMatchesInItems(items, uiDelayStaggerRe) >= 3 {
			ln := findFirstMatchLine(items, uiTransitionAllRe)
			if ln == 0 {
				ln = findFirstMatchLine(items, uiDelayStaggerRe)
			}
			record("motion_slop", 1.0, ln)
		}
		return total, fams, firstLine
	}

	// Evaluate custom declarative [[rules.signals]]
	for _, sig := range signals {
		w := sig.Weight
		if w <= 0 {
			w = 1.0
		}
		matched := false
		ln := 0
		switch strings.ToLower(strings.TrimSpace(sig.Mode)) {
		case "gradient_chrome":
			ln, matched = detectGradientChrome(items, brandSet)
		case "ambient_orb_glass":
			if uiBlurOrbRe.MatchString(joined) && uiGlassRe.MatchString(joined) {
				matched = true
				ln = findFirstMatchLine(items, uiBlurOrbRe)
			}
		case "eyebrow_micro_pill":
			ln, matched = findMicroPillLine(items)
		case "wave2_accent_cliche":
			if uiBorderL4Re.MatchString(joined) && uiWave2SerifRe.MatchString(joined) && !fontSet["instrument serif"] && !fontSet["playfair display"] {
				matched = true
				ln = findFirstMatchLine(items, uiBorderL4Re)
			}
		case "motion_slop":
			if uiTransitionAllRe.MatchString(joined) || countMatchesInItems(items, uiDelayStaggerRe) >= 3 {
				matched = true
				ln = findFirstMatchLine(items, uiTransitionAllRe)
			}
		default:
			if len(sig.MatchClassAny) > 0 {
				for _, it := range items {
					if matchAnyClassPattern(it.text, sig.MatchClassAny) {
						matched = true
						ln = it.num
						break
					}
				}
			}
			if !matched && len(sig.MatchElementClassesAll) > 0 {
				for i := range items {
					win := items[i].text
					if i+1 < len(items) {
						win += " " + items[i+1].text
					}
					allOK := true
					for _, req := range sig.MatchElementClassesAll {
						if !strings.Contains(win, req) {
							allOK = false
							break
						}
					}
					if allOK && (len(sig.MatchElementAny) == 0 || matchAnySubstrCI(win, sig.MatchElementAny)) {
						matched = true
						ln = items[i].num
						break
					}
				}
			}
			if !matched && len(sig.MatchPhrases) > 0 {
				ac := NewAhoCorasick(sig.MatchPhrases)
				if hit, ok := ac.ContainsAny(joined); ok {
					matched = true
					ln = findFirstSubstrLine(items, hit)
				}
			}
			if !matched && sig.MatchRegex != "" {
				if re, err := regexp.Compile(sig.MatchRegex); err == nil {
					if l := findFirstMatchLine(items, re); l > 0 {
						matched = true
						ln = l
					}
				}
			}
		}
		if matched {
			record(cmp.Or(sig.Family, "signal"), w, ln)
		}
	}
	return total, fams, firstLine
}

func detectGradientChrome(items []uiLineItem, brandSet map[string]bool) (int, bool) {
	for _, it := range items {
		if uiGradTextRe.MatchString(it.text) {
			return it.num, true
		}
		if m := uiGradChromeRe.FindStringSubmatch(it.text); len(m) == 2 {
			hue := strings.ToLower(m[1])
			if !brandSet[hue] {
				return it.num, true
			}
		}
	}
	return 0, false
}

type stringMatcher interface {
	MatchString(string) bool
}

func findFirstMatchLine(items []uiLineItem, re stringMatcher) int {
	for _, it := range items {
		if re.MatchString(it.text) {
			return it.num
		}
	}
	return 0
}

func findFirstUIEmojiLine(items []uiLineItem) int {
	for _, it := range items {
		if uiHypeEmojiRe.MatchString(it.text) && looksLikeUIElementLine(it.text) {
			return it.num
		}
	}
	return 0
}

func findFirstSubstrLine(items []uiLineItem, needle string) int {
	lowNeedle := strings.ToLower(needle)
	for _, it := range items {
		if strings.Contains(strings.ToLower(it.text), lowNeedle) {
			return it.num
		}
	}
	return 0
}

func countMatchesInItems(items []uiLineItem, re stringMatcher) int {
	n := 0
	for _, it := range items {
		if re.MatchString(it.text) {
			n++
		}
	}
	return n
}

func matchAnyClassPattern(line string, pats []string) bool {
	for _, p := range pats {
		if strings.HasSuffix(p, "*") {
			if strings.Contains(line, strings.TrimSuffix(p, "*")) {
				return true
			}
		} else if strings.Contains(line, p) {
			return true
		}
	}
	return false
}

func matchAnySubstrCI(text string, subs []string) bool {
	low := strings.ToLower(text)
	for _, s := range subs {
		if strings.Contains(low, strings.ToLower(s)) {
			return true
		}
	}
	return false
}

func isSlopRuleTestOrFixture(rel string) bool {
	if astcore.IsTestFile(rel) || astcore.IsTestHelperFile(rel) {
		return true
	}
	p := "/" + strings.ToLower(strings.ReplaceAll(filepath.ToSlash(rel), `\`, "/"))
	for _, seg := range []string{"/testdata/", "/fixtures/", "/__fixtures__/", "/mocks/", "/stories/"} {
		if strings.Contains(p, seg) {
			return true
		}
	}
	return strings.Contains(p, ".stories.")
}
