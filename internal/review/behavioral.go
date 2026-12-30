package review

import (
	"cmp"
	"fmt"
	"path/filepath"

	"slices"
	"strings"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/gitrepo"
	"github.com/seaG7/Loup/internal/model"
)

// BehavioralDeltaItem highlights a high-signal runtime behavior shift (risk parameter tweak or dropped error checks).
type BehavioralDeltaItem struct {
	File   string `json:"file"`
	Line   int    `json:"line,omitzero"`
	Kind   string `json:"kind"` // risk_param | error_checks_decreased
	Detail string `json:"detail"`
}

var (
	behavRiskTokenRe = model.NewLazyRegexp(`(?i)(?:timeout|ttl|deadline|retry|retries|limit|max|min|budget|rate|quota|threshold|backoff|pool|strict|verify|auth|tls|ssl|secure|offline|block)`)
	behavAssignRe    = model.NewLazyRegexp(`^\s*(?:(?:var|const|let|val|final|export|pub)\s+)?([A-Za-z_][A-Za-z0-9_.\-]*)\s*(?::=|=|:)\s*(.+?)\s*;?\s*$`)
	behavValTokenRe  = model.NewLazyRegexp(`\b(?:\d+(?:\.\d+)?\s*\*\s*time\.(?:Nanosecond|Microsecond|Millisecond|Second|Minute|Hour)|\d+(?:_\d+)*(?:\.\d+)?(?:ms|ns|us|s|m|h|d)?|true|false)\b`)
	behavStructTagRe = model.NewLazyRegexp("`[^`]*(?:json|toml|yaml|xml|db|env):[^`]*`")
	behavErrCheckRe  = model.NewLazyRegexp(`\bif\b[^{\n]*\b[A-Za-z_][A-Za-z0-9_]*\s*!=\s*nil\b|\bcatch\s*(?:\([^)]*\))?\s*\{|\bexcept\b|\bErr\s*\(`)
)

const maxBehavioralDeltas = 8

func computeBehavioralDeltas(changes []gitrepo.FileChange, baseFacts, headFacts map[string]*astcore.FileFacts, baseRaw, headRaw map[string][]byte) []BehavioralDeltaItem {
	if len(baseRaw) == 0 || len(headRaw) == 0 {
		return nil
	}
	var out []BehavioralDeltaItem
	seen := make(map[string]bool)

	for _, ch := range changes {
		if ch.Kind == gitrepo.ChangeDeleted || ch.Kind == gitrepo.ChangeAdded {
			continue
		}
		norm := filepath.ToSlash(ch.Path)
		if astcore.IsTestFile(norm) || astcore.IsTestHelperFile(norm) || isReviewDocPath(norm) {
			continue
		}
		bBytes := baseRaw[ch.Path]
		if len(bBytes) == 0 {
			bBytes = baseRaw[norm]
		}
		hBytes := headRaw[ch.Path]
		if len(hBytes) == 0 {
			hBytes = headRaw[norm]
		}
		if len(bBytes) == 0 || len(hBytes) == 0 {
			continue
		}

		baseLines := strings.Split(strings.ReplaceAll(string(bBytes), "\r\n", "\n"), "\n")
		headLines := strings.Split(strings.ReplaceAll(string(hBytes), "\r\n", "\n"), "\n")

		// 1. Decreased error-check count inside modified functions/methods (preserving ParentSym.Method!).
		bf := baseFacts[ch.Path]
		if bf == nil {
			bf = baseFacts[norm]
		}
		hf := headFacts[ch.Path]
		if hf == nil {
			hf = headFacts[norm]
		}
		if bf != nil && hf != nil {
			qualName := func(s astcore.SymbolDecl) string {
				if s.ParentSym != "" && !strings.Contains(s.Name, ".") {
					return s.ParentSym + "." + s.Name
				}
				return s.Name
			}
			baseBySym := make(map[string]astcore.SymbolDecl, len(bf.Symbols))
			for _, s := range bf.Symbols {
				if astcore.IsFuncOrMethodKind(s.Kind) {
					baseBySym[s.Kind+":"+qualName(s)] = s
				}
			}
			for _, hs := range hf.Symbols {
				if !astcore.IsFuncOrMethodKind(hs.Kind) {
					continue
				}
				qn := qualName(hs)
				bs, ok := baseBySym[hs.Kind+":"+qn]
				if !ok {
					continue
				}
				bCnt := countErrChecksInRange(baseLines, bs.StartLine, bs.EndLine)
				hCnt := countErrChecksInRange(headLines, hs.StartLine, hs.EndLine)
				if hCnt < bCnt {
					detail := fmt.Sprintf("`%s`: error checks decreased (%d -> %d)", qn, bCnt, hCnt)
					key := norm + "|err|" + qn
					if !seen[key] {
						seen[key] = true
						out = append(out, BehavioralDeltaItem{
							File:   norm,
							Line:   hs.StartLine,
							Kind:   "error_checks_decreased",
							Detail: detail,
						})
					}
				}
			}
		} else {
			bCnt := countErrChecksInRange(baseLines, 1, len(baseLines))
			hCnt := countErrChecksInRange(headLines, 1, len(headLines))
			if hCnt < bCnt {
				key := norm + "|err|file"
				if !seen[key] {
					seen[key] = true
					out = append(out, BehavioralDeltaItem{
						File:   norm,
						Line:   1,
						Kind:   "error_checks_decreased",
						Detail: fmt.Sprintf("error checks decreased (%d -> %d)", bCnt, hCnt),
					})
				}
			}
		}

		// 2. Numeric/duration/boolean parameter tweaks on lines mentioning high-signal risk tokens,
		// keyed by (enclosingFunc, varName) so edits in separate functions never collide!
		remLines, addLines := diffChangedLines(baseLines, headLines)
		baseParams := extractRiskParamsScoped(remLines, bf)
		headParams := extractRiskParamsScoped(addLines, hf)
		for k, hv := range headParams {
			bv, ok := baseParams[k]
			if !ok || bv.val == hv.val {
				continue
			}
			dedup := norm + "|param|" + k
			if seen[dedup] {
				continue
			}
			seen[dedup] = true
			detail := fmt.Sprintf("`%s`: `%s` -> `%s`", hv.name, bv.val, hv.val)
			if hv.fnName != "" {
				detail = fmt.Sprintf("`%s` (`%s`): `%s` -> `%s`", hv.name, hv.fnName, bv.val, hv.val)
			}
			out = append(out, BehavioralDeltaItem{
				File:   norm,
				Line:   hv.line,
				Kind:   "risk_param",
				Detail: detail,
			})
		}
	}

	slices.SortFunc(out, func(a, b BehavioralDeltaItem) int {
		if a.Kind != b.Kind {
			// Put decreased error checks first, then risk parameter changes.
			if a.Kind == "error_checks_decreased" {
				return -1
			}
			return 1
		}
		if c := cmp.Compare(a.File, b.File); c != 0 {
			return c
		}
		if c := cmp.Compare(a.Line, b.Line); c != 0 {
			return c
		}
		return cmp.Compare(a.Detail, b.Detail)
	})
	if len(out) > maxBehavioralDeltas {
		out = out[:maxBehavioralDeltas]
	}
	return out
}

type riskParamVal struct {
	name   string
	fnName string
	val    string
	line   int
}

type numberedLine struct {
	line int
	text string
}

func diffChangedLines(baseLines, headLines []string) (removed, added []numberedLine) {
	pre := 0
	for pre < len(baseLines) && pre < len(headLines) && baseLines[pre] == headLines[pre] {
		pre++
	}
	bEnd := len(baseLines)
	hEnd := len(headLines)
	for bEnd > pre && hEnd > pre && baseLines[bEnd-1] == headLines[hEnd-1] {
		bEnd--
		hEnd--
	}
	baseCounts := make(map[string]int, bEnd-pre)
	for i := pre; i < bEnd; i++ {
		baseCounts[strings.TrimSpace(baseLines[i])]++
	}
	headCounts := make(map[string]int, hEnd-pre)
	for i := pre; i < hEnd; i++ {
		headCounts[strings.TrimSpace(headLines[i])]++
	}
	for i := pre; i < bEnd; i++ {
		t := strings.TrimSpace(baseLines[i])
		if t == "" {
			continue
		}
		if headCounts[t] > 0 {
			headCounts[t]--
			continue
		}
		removed = append(removed, numberedLine{line: i + 1, text: baseLines[i]})
	}
	for i := pre; i < hEnd; i++ {
		t := strings.TrimSpace(headLines[i])
		if t == "" {
			continue
		}
		if baseCounts[t] > 0 {
			baseCounts[t]--
			continue
		}
		added = append(added, numberedLine{line: i + 1, text: headLines[i]})
	}
	return removed, added
}

func extractRiskParamsScoped(lines []numberedLine, facts *astcore.FileFacts) map[string]riskParamVal {
	out := make(map[string]riskParamVal)
	for _, nl := range lines {
		t := strings.TrimSpace(nl.text)
		if t == "" || strings.HasPrefix(t, "//") || strings.HasPrefix(t, "#") || strings.HasPrefix(t, "/*") || strings.HasPrefix(t, "*") {
			continue
		}
		if behavStructTagRe.MatchString(t) {
			continue
		}
		// Strip trailing inline comments cleanly before inspecting tokens.
		code := stripLineCommentSimple(t)
		if !behavRiskTokenRe.MatchString(code) {
			continue
		}
		m := behavAssignRe.FindStringSubmatch(code)
		if len(m) < 3 {
			continue
		}
		lhs := strings.TrimSpace(m[1])
		rhs := strings.TrimSpace(m[2])
		// Drop CSS/UI dimension layout keys (`maxWidth`, `minHeight`, `max-width`, etc.) so styling edits never pollute risk deltas!
		if isCSSLayoutDimensionKey(lhs) {
			continue
		}
		if !behavRiskTokenRe.MatchString(lhs) && !behavRiskTokenRe.MatchString(rhs) {
			continue
		}
		val := behavValTokenRe.FindString(rhs)
		if val == "" {
			continue
		}
		fnName := enclosingReviewFuncName(facts, nl.line)
		key := fnName + "\x00" + lhs
		if _, exists := out[key]; !exists {
			out[key] = riskParamVal{name: lhs, fnName: fnName, val: val, line: nl.line}
		}
	}
	return out
}

func extractRiskParams(lines []numberedLine) map[string]riskParamVal {
	return extractRiskParamsScoped(lines, nil)
}

func stripLineCommentSimple(line string) string {
	inQ := byte(0)
	for i := 0; i < len(line); i++ {
		c := line[i]
		if inQ != 0 {
			if c == '\\' && i+1 < len(line) {
				i++
				continue
			}
			if c == inQ {
				inQ = 0
			}
			continue
		}
		if c == '"' || c == '\'' || c == '`' {
			inQ = c
			continue
		}
		if c == '/' && i+1 < len(line) && line[i+1] == '/' {
			return line[:i]
		}
		if c == '#' {
			return line[:i]
		}
	}
	return line
}

func countErrChecksInRange(lines []string, startLine, endLine int) int {
	if startLine < 1 {
		startLine = 1
	}
	if endLine > len(lines) {
		endLine = len(lines)
	}
	count := 0
	for i := startLine - 1; i < endLine; i++ {
		t := strings.TrimSpace(lines[i])
		if t == "" || strings.HasPrefix(t, "//") || strings.HasPrefix(t, "#") || strings.HasPrefix(t, "/*") || strings.HasPrefix(t, "*") {
			continue
		}
		if behavErrCheckRe.MatchString(stripLineCommentSimple(t)) {
			count++
		}
	}
	return count
}

func isCSSLayoutDimensionKey(lhs string) bool {
	l := strings.ToLower(strings.TrimSpace(lhs))
	if dot := strings.LastIndexByte(l, '.'); dot >= 0 {
		l = l[dot+1:]
	}
	switch l {
	case "maxwidth", "minwidth", "maxheight", "minheight",
		"max-width", "min-width", "max-height", "min-height",
		"max_width", "min_width", "max_height", "min_height",
		"maxlines", "minlines", "max-lines", "min-lines",
		"maxw", "minw", "maxh", "minh":
		return true
	}
	return false
}

func enclosingReviewFuncName(ff *astcore.FileFacts, line int) string {
	if ff == nil || line <= 0 {
		return ""
	}
	var best *astcore.SymbolDecl
	for i := range ff.Symbols {
		s := &ff.Symbols[i]
		if !astcore.IsFuncOrMethodKind(s.Kind) {
			continue
		}
		if s.StartLine <= line && s.EndLine >= line {
			if best == nil || (s.EndLine-s.StartLine) < (best.EndLine-best.StartLine) {
				best = s
			}
		}
	}
	if best == nil {
		return ""
	}
	if best.ParentSym != "" && !strings.Contains(best.Name, ".") {
		return best.ParentSym + "." + best.Name
	}
	return best.Name
}

func isReviewDocPath(p string) bool {
	l := strings.ToLower(p)
	for _, suf := range []string{".md", ".txt", ".svg", ".html", ".css", ".lock", ".sum"} {
		if strings.HasSuffix(l, suf) {
			return true
		}
	}
	return false
}
