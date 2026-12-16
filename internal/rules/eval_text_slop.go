package rules

import (
	"cmp"
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"unicode"

	"github.com/seaG7/Loup/internal/model"
)

var (
	// Matches decorative `Word × Word` (U+00D7) across Latin & Cyrillic (including Ё/ё!) with >=2 letters on each side.
	proseTimesSignRe    = model.NewLazyRegexp(`(\p{L}{2,})\s+×\s+(\p{L}{2,})`)
	headingEmojiRe      = model.NewLazyRegexp(`^\s{0,3}#{1,6}\s+[🚀✨🔥💡🎯⚡✅📌🌟💎]`)
	bulletEmojiRe       = model.NewLazyRegexp(`^\s*[-*]\s+[🚀✨🔥💡🎯⚡✅📌🌟💎]`)
	boldLeadBulletRe    = model.NewLazyRegexp(`^\s*[-*]\s+\*\*[^*\n]{2,60}\*\*\s*[:—-]`)
	negParallelismRe    = model.NewLazyRegexp(`(?i)(?:\bnot\s+(?:just|merely|only)\s+[^.!?\n]{2,60}(?:—|--|,)\s*(?:it'?s|but)\b|(?:\bэто\s+)?не\s+просто\s+[^.!?\n]{2,60}(?:—|--|,)\s*(?:а|но)\b)`)
	inlineCodeSpanRe    = model.NewLazyRegexp("`[^`\\n]+`")
	mathSpanRe          = model.NewLazyRegexp(`\$[^$\n]+\$`)
	urlSpanRe           = model.NewLazyRegexp(`https?://\S+`)
	dimensionWordExempt = map[string]bool{
		"width": true, "height": true, "rows": true, "cols": true, "columns": true,
		"length": true, "depth": true, "batch": true, "seq": true, "channels": true,
		"ширина": true, "высота": true, "строки": true, "столбцы": true,
	}
	clicheLexiconAC = NewAhoCorasick([]string{
		"delve into", "rich tapestry", "testament to", "supercharge your",
		"game-changer", "game changer", "cutting-edge", "seamless integration",
		"seamlessly integrates", "unlock the power", "elevate your",
		"in today's fast-paced", "empower your team", "streamline your workflow",
		"бесшовн", "революционн", "раскрыть потенциал", "поднять на новый уровень",
		"в современном мире", "является ключевым", "передовой опыт",
	})
	copulaAvoidanceAC = NewAhoCorasick([]string{
		"serves as a", "stands as a", "acts as a testament", "выступает в качестве",
	})
)

func evalTextSlop(r model.RuleSpec, ctx EvalContext) []model.Finding {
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
		addedMap := ctx.AddedLinesByPath[filepath.ToSlash(rel)]
		if addedMap == nil {
			addedMap = ctx.AddedLinesByPath[rel]
		}
		proseLines := extractProseLines(rel, string(raw), addedMap)
		if len(proseLines) == 0 {
			continue
		}

		mode := strings.ToLower(strings.TrimSpace(r.SlopMode))
		switch mode {
		case "prose_times_sign":
			for _, pl := range proseLines {
				cleaned := stripInlineCodeAndMath(pl.text)
				// Skip close buttons like `<button aria-label="Close">×</button>`
				if strings.Contains(cleaned, ">×<") || strings.Contains(strings.ToLower(cleaned), "close") {
					continue
				}
				for _, m := range proseTimesSignRe.FindAllStringSubmatch(cleaned, -1) {
					left := strings.ToLower(m[1])
					right := strings.ToLower(m[2])
					if dimensionWordExempt[left] && dimensionWordExempt[right] {
						continue
					}
					out = append(out, model.Finding{
						RuleID:       ruleID,
						Category:     "slop-guard",
						Severity:     r.Severity,
						AdvisoryOnly: advOnly,
						File:         rel,
						Line:         pl.num,
						Message:      fmt.Sprintf("%s (`%s`)", cmp.Or(r.Message, "Decorative multiplication sign '×' between prose words"), m[0]),
						FixHint:      cmp.Or(r.FixHint, "Replace decorative `×` between words with plain conjunctions or natural phrasing."),
					})
					goto nextFile
				}
			}

		case "heading_emoji_spam":
			headHits, bulletHits, firstLine := 0, 0, 0
			for _, pl := range proseLines {
				if headingEmojiRe.MatchString(pl.text) {
					headHits++
					if firstLine == 0 {
						firstLine = pl.num
					}
				} else if bulletEmojiRe.MatchString(pl.text) {
					bulletHits++
					if firstLine == 0 {
						firstLine = pl.num
					}
				}
			}
			if headHits >= 2 || bulletHits >= 3 {
				out = append(out, model.Finding{
					RuleID:       ruleID,
					Category:     "slop-guard",
					Severity:     r.Severity,
					AdvisoryOnly: advOnly,
					File:         rel,
					Line:         max(1, firstLine),
					Message:      fmt.Sprintf("%s (%d heading(s), %d bullet(s))", cmp.Or(r.Message, "Decorative emoji spam in Markdown headings/bullets"), headHits, bulletHits),
					FixHint:      cmp.Or(r.FixHint, "Remove decorative emojis from headings and list items for crisp technical prose."),
				})
			}

		case "", "cluster":
			minScore := r.MinScore
			if minScore <= 0 {
				minScore = 3.0
			}
			minFam := r.MinFamilies
			if minFam <= 0 {
				minFam = 2
			}
			score, fams, firstLine := scoreTextCluster(r.Signals, proseLines)
			if score >= minScore && len(fams) >= minFam {
				slices.Sort(fams)
				out = append(out, model.Finding{
					RuleID:       ruleID,
					Category:     "slop-guard",
					Severity:     r.Severity,
					AdvisoryOnly: advOnly,
					File:         rel,
					Line:         max(1, firstLine),
					Message:      fmt.Sprintf("%s (score=%.1f, signals: %s)", cmp.Or(r.Message, "Text exhibits multi-family AI copy-slop cluster"), score, strings.Join(fams, ", ")),
					FixHint:      cmp.Or(r.FixHint, "Tighten prose: remove marketing clichés, negative parallelism, bold-lead bullet walls, and excessive em-dashes."),
				})
			}
		}
	nextFile:
	}
	return out
}

type proseLine struct {
	num  int
	text string
}

// extractProseLines strips fenced code blocks so code snippets inside Markdown NEVER trigger copy-slop!
func extractProseLines(relPath, raw string, addedMap map[int]bool) []proseLine {
	norm := strings.ReplaceAll(raw, "\r\n", "\n")
	lines := strings.Split(norm, "\n")
	inFence := false
	var out []proseLine
	for i, line := range lines {
		ln := i + 1
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "```") || strings.HasPrefix(trimmed, "~~~") {
			inFence = !inFence
			continue
		}
		if inFence {
			continue
		}
		if addedMap != nil && !addedMap[ln] {
			continue
		}
		if trimmed == "" {
			continue
		}
		out = append(out, proseLine{num: ln, text: line})
	}
	return out
}

func stripInlineCodeAndMath(s string) string {
	s = inlineCodeSpanRe.ReplaceAllString(s, " ")
	s = mathSpanRe.ReplaceAllString(s, " ")
	s = urlSpanRe.ReplaceAllString(s, " ")
	return s
}

func scoreTextCluster(signals []model.RuleSignal, lines []proseLine) (float64, []string, int) {
	var cleanedLines []proseLine
	var joined strings.Builder
	for _, pl := range lines {
		c := stripInlineCodeAndMath(pl.text)
		cleanedLines = append(cleanedLines, proseLine{num: pl.num, text: c})
		joined.WriteString(c)
		joined.WriteByte('\n')
	}
	fullText := joined.String()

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
		// 1. cliche_lexicon (1.0 per distinct hit, cap 2.0)
		if matches := clicheLexiconAC.FindAll(fullText); len(matches) > 0 {
			seen := make(map[string]bool)
			for _, m := range matches {
				seen[m.Pattern] = true
			}
			w := min(2.0, float64(len(seen)))
			ln := findFirstProseSubstr(cleanedLines, matches[0].Pattern)
			record("cliche_lexicon", w, ln)
		}
		// 2. negative_parallelism (w=1.5)
		for _, pl := range cleanedLines {
			if negParallelismRe.MatchString(pl.text) {
				record("negative_parallelism", 1.5, pl.num)
				break
			}
		}
		// 3. copula_avoidance (w=1.0)
		if hit, ok := copulaAvoidanceAC.ContainsAny(fullText); ok {
			record("copula_avoidance", 1.0, findFirstProseSubstr(cleanedLines, hit))
		}
		// 4. bold_lead_bullet_wall (>=4 consecutive `- **X:**` items, w=1.5)
		if ln, ok := detectBoldLeadBulletWall(lines, 4); ok {
			record("bold_lead_bullet_wall", 1.5, ln)
		}
		// 5. em_dash_density (>2.5 per 100 words, min 60 words — NEVER fires on a single em-dash!)
		if ln, ok := detectEmDashDensity(cleanedLines, 60, 2.5); ok {
			record("em_dash_density", 1.5, ln)
		}
		return total, fams, firstLine
	}

	// Custom declarative [[rules.signals]]
	for _, sig := range signals {
		w := sig.Weight
		if w <= 0 {
			w = 1.0
		}
		switch strings.ToLower(strings.TrimSpace(sig.Mode)) {
		case "bold_lead_bullet_wall":
			if ln, ok := detectBoldLeadBulletWall(lines, 4); ok {
				record(cmp.Or(sig.Family, "bold_lead_bullet_wall"), w, ln)
			}
		case "em_dash_density":
			minW := cmp.Or(sig.MinWords, 60)
			maxD := sig.MaxDensity
			if maxD <= 0 {
				maxD = 2.5
			}
			if ln, ok := detectEmDashDensity(cleanedLines, minW, maxD); ok {
				record(cmp.Or(sig.Family, "em_dash_density"), w, ln)
			}
		case "negative_parallelism":
			for _, pl := range cleanedLines {
				if negParallelismRe.MatchString(pl.text) {
					record(cmp.Or(sig.Family, "negative_parallelism"), w, pl.num)
					break
				}
			}
		default:
			if len(sig.MatchPhrases) > 0 {
				ac := NewAhoCorasick(sig.MatchPhrases)
				if matches := ac.FindAll(fullText); len(matches) > 0 {
					seen := make(map[string]bool)
					for _, m := range matches {
						seen[m.Pattern] = true
					}
					score := float64(len(seen)) * w
					if sig.Cap > 0 && score > sig.Cap {
						score = sig.Cap
					}
					record(cmp.Or(sig.Family, "phrases"), score, findFirstProseSubstr(cleanedLines, matches[0].Pattern))
				}
			} else if sig.MatchRegex != "" {
				if re, err := regexp.Compile(sig.MatchRegex); err == nil {
					for _, pl := range cleanedLines {
						if re.MatchString(pl.text) {
							record(cmp.Or(sig.Family, "regex"), w, pl.num)
							break
						}
					}
				}
			}
		}
	}
	return total, fams, firstLine
}

func detectBoldLeadBulletWall(lines []proseLine, minRun int) (int, bool) {
	run := 0
	startLn := 0
	prevLn := -10
	for _, pl := range lines {
		if boldLeadBulletRe.MatchString(pl.text) && (run == 0 || pl.num <= prevLn+2) {
			if run == 0 {
				startLn = pl.num
			}
			run++
			prevLn = pl.num
			if run >= minRun {
				return startLn, true
			}
		} else {
			run = 0
		}
	}
	return 0, false
}

func detectEmDashDensity(lines []proseLine, minWords int, maxPer100 float64) (int, bool) {
	words := 0
	dashes := 0
	firstDashLine := 0
	for _, pl := range lines {
		words += countProseWords(pl.text)
		c := strings.Count(pl.text, "—")
		if c > 0 {
			dashes += c
			if firstDashLine == 0 {
				firstDashLine = pl.num
			}
		}
	}
	if words < minWords || dashes < 2 {
		return 0, false
	}
	density := float64(dashes) * 100.0 / float64(words)
	if density > maxPer100 {
		return firstDashLine, true
	}
	return 0, false
}

func countProseWords(s string) int {
	inWord := false
	n := 0
	for _, r := range s {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			if !inWord {
				n++
				inWord = true
			}
		} else {
			inWord = false
		}
	}
	return n
}

func findFirstProseSubstr(lines []proseLine, needle string) int {
	low := strings.ToLower(needle)
	for _, pl := range lines {
		if strings.Contains(strings.ToLower(pl.text), low) {
			return pl.num
		}
	}
	return 0
}
