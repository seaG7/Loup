package verify

import (
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/seaG7/Loup/internal/astcore"
)

func isNativeAgentRuleFile(relPath string) bool {
	p := strings.ToLower(strings.ReplaceAll(filepath.ToSlash(relPath), `\`, "/"))
	return (strings.HasPrefix(p, ".claude/rules/") && strings.HasSuffix(p, ".md")) ||
		(strings.HasPrefix(p, ".cursor/rules/") && strings.HasSuffix(p, ".mdc"))
}

// closestKBSuggestion returns the closest candidate deterministically by bounded Levenshtein distance
// (plus best-distance basename match for moved files when pathMode is true).
func closestKBSuggestion(target string, candidates []string, pathMode bool) string {
	if target == "" || len(candidates) == 0 {
		return ""
	}
	lt := strings.ToLower(strings.TrimSpace(target))
	tBase := strings.ToLower(path.Base(lt))
	maxDist := max(2, len(lt)/3)
	best := ""
	bestScore := maxDist + 1

	var bestBaseCand string
	bestBaseDist := 1 << 30
	checkBase := pathMode && strings.ContainsRune(lt, '/') && tBase != "" && tBase != "index.ts" && tBase != "index.js" && tBase != "main.go" && tBase != "__init__.py"

	for _, c := range candidates {
		lc := strings.ToLower(strings.TrimSpace(c))
		if lc == "" || lc == lt {
			continue
		}
		if checkBase && strings.ToLower(path.Base(lc)) == tBase {
			d := boundedLevenshtein(lt, lc, bestBaseDist-1)
			if d < 0 {
				d = absInt(len(lc)-len(lt)) + len(lt)
			}
			if bestBaseCand == "" || d < bestBaseDist || (d == bestBaseDist && c < bestBaseCand) {
				bestBaseDist = d
				bestBaseCand = c
			}
		}
		if absInt(len(lc)-len(lt)) > maxDist {
			continue
		}
		d := boundedLevenshtein(lt, lc, bestScore)
		if d >= 0 && (d < bestScore || (d == bestScore && (best == "" || c < best))) {
			bestScore = d
			best = c
		}
	}
	if best != "" {
		return best
	}
	return bestBaseCand
}

func boundedLevenshtein(a, b string, limit int) int {
	if limit < 0 || absInt(len(a)-len(b)) > limit {
		return -1
	}
	prev := make([]int, len(b)+1)
	cur := make([]int, len(b)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(a); i++ {
		cur[0] = i
		rowMin := cur[0]
		for j := 1; j <= len(b); j++ {
			cost := 1
			if a[i-1] == b[j-1] {
				cost = 0
			}
			cur[j] = min(prev[j]+1, min(cur[j-1]+1, prev[j-1]+cost))
			if cur[j] < rowMin {
				rowMin = cur[j]
			}
		}
		if rowMin > limit {
			return -1
		}
		prev, cur = cur, prev
	}
	if prev[len(b)] > limit {
		return -1
	}
	return prev[len(b)]
}

func absInt(x int) int {
	if x < 0 {
		return -x
	}
	return x
}

// symbolMatchesTarget implements strict symbol matching across all languages:
// - Qualified `Type.Method`: matches exact `s.Name == "Type.Method"` OR `s.ParentSym + "." + s.Name == "Type.Method"` (TS/Py/Rust/Java/C#!).
// - Unqualified `Method`: matches exact `s.Name == "Method"` OR `strings.HasSuffix(s.Name, ".Method")` (Go receiver methods!).
func symbolMatchesTarget(s astcore.SymbolDecl, target string) bool {
	if strings.ContainsRune(target, '.') {
		if s.Name == target {
			return true
		}
		return s.ParentSym != "" && s.ParentSym+"."+s.Name == target
	}
	return s.Name == target || strings.HasSuffix(s.Name, "."+target)
}

func symbolExistsInFacts(ff *astcore.FileFacts, target string) bool {
	if ff == nil || target == "" {
		return false
	}
	for _, s := range ff.Symbols {
		if symbolMatchesTarget(s, target) {
			return true
		}
	}
	return false
}

func kbSymbolSignatureChanged(base, head *astcore.FileFacts, target string) bool {
	collect := func(ff *astcore.FileFacts) []string {
		var sigs []string
		for _, s := range ff.Symbols {
			if symbolMatchesTarget(s, target) {
				sigs = append(sigs, s.Kind+":"+s.Signature)
			}
		}
		slices.Sort(sigs)
		return sigs
	}
	bSigs := collect(base)
	hSigs := collect(head)
	if len(bSigs) == 0 || len(hSigs) == 0 {
		return false
	}
	return !slices.Equal(bSigs, hSigs)
}

func slugifyKB(s string) string {
	var b strings.Builder
	prevDash := false
	for _, r := range strings.ToLower(s) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			prevDash = false
		} else if !prevDash && b.Len() > 0 {
			b.WriteByte('-')
			prevDash = true
		}
	}
	return strings.TrimRight(b.String(), "-")
}
