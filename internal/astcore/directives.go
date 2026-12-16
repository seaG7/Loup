package astcore

import (
	"path/filepath"

	"github.com/seaG7/Loup/internal/model"
	"strings"
)

var loupInvariantRe = model.NewLazyRegexp(`(?i)^(?://|#|--)\s*loup:invariant\s*:\s*(.+)`)

// ExtractInvariantsRaw performs a zero-parser fast-path scan for `// loup:invariant:` comments
// (ideal for sub-20ms PreToolUse hooks without instantiating astcore.NewParser!).
func ExtractInvariantsRaw(relPath string, src []byte) []InvariantNote {
	if len(src) == 0 || !strings.Contains(strings.ToLower(string(src)), "loup:invariant") {
		return nil
	}
	lang, _ := coreBuiltinLang(strings.ToLower(filepath.Ext(relPath)))
	ff := &FileFacts{Path: relPath, Lang: lang}
	extractCodeInvariants(src, ff)
	return ff.Invariants
}

// extractCodeInvariants extracts code-anchored `// loup:invariant: <text>` (and `#`/`--` equivalents)
// strictly from language-appropriate comments (never inside string literals!), attaching the nearest
// enclosing or immediately following symbol name so invariants never drift from the code they guard.
func extractCodeInvariants(src []byte, facts *FileFacts) {
	if facts == nil || len(src) == 0 {
		return
	}
	text := string(src)
	if !strings.Contains(strings.ToLower(text), "loup:invariant") {
		return // Fast-path 0-alloc skip when file contains no invariant comments!
	}
	lineNum := 0
	for line := range strings.SplitSeq(strings.ReplaceAll(text, "\r\n", "\n"), "\n") {
		lineNum++
		commentText := findLineCommentTail(facts.Lang, line)
		if commentText == "" {
			continue
		}
		m := loupInvariantRe.FindStringSubmatch(commentText)
		if m == nil {
			continue
		}
		note := strings.TrimSpace(strings.TrimSuffix(m[1], "*/"))
		note = strings.TrimSpace(note)
		if note == "" {
			continue
		}
		if runes := []rune(note); len(runes) > 220 {
			note = string(runes[:217]) + "..."
		}
		facts.Invariants = append(facts.Invariants, InvariantNote{
			Text:   note,
			Line:   lineNum,
			Symbol: nearestSymbolForLine(facts.Symbols, lineNum),
		})
	}
}

func nearestSymbolForLine(syms []SymbolDecl, line int) string {
	bestName := ""
	bestDist := 1 << 30
	for _, s := range syms {
		if line >= s.StartLine && line <= s.EndLine {
			return s.Name
		}
		if s.StartLine > line && s.StartLine-line <= 4 && s.StartLine-line < bestDist {
			bestDist = s.StartLine - line
			bestName = s.Name
		}
	}
	return bestName
}
