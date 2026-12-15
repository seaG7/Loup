package gitrepo

import (
	"os"
	"path"
	"path/filepath"
	"strings"
)

// OwnerRule is one parsed entry from a CODEOWNERS file.
type OwnerRule struct {
	Pattern string
	Owners  []string
}

// Codeowners holds ordered ownership rules (last matching rule wins, per GitHub/GitLab spec).
type Codeowners struct {
	SourceFile string
	Rules      []OwnerRule
}

// LoadCodeowners searches standard CODEOWNERS locations (.github/, docs/, root).
func LoadCodeowners(repoRoot string) *Codeowners {
	candidates := []string{
		filepath.Join(".github", "CODEOWNERS"),
		"CODEOWNERS",
		filepath.Join("docs", "CODEOWNERS"),
	}
	for _, rel := range candidates {
		full := filepath.Join(repoRoot, rel)
		raw, err := os.ReadFile(full)
		if err != nil {
			continue
		}
		return ParseCodeowners(filepath.ToSlash(rel), string(NormalizeLF(raw)))
	}
	return nil
}

// ParseCodeowners parses standard GitHub & GitLab CODEOWNERS content
// (stripping inline `# comments` and ignoring GitLab `[Section]` headers).
func ParseCodeowners(source, content string) *Codeowners {
	co := &Codeowners{SourceFile: source}
	for line := range strings.SplitSeq(content, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "[") || strings.HasPrefix(line, "^[") {
			continue
		}
		// Strip inline `# comment` (outside escaped `\#`) before splitting owners!
		for i := 0; i < len(line); i++ {
			if line[i] == '#' && (i == 0 || line[i-1] != '\\') {
				line = strings.TrimSpace(line[:i])
				break
			}
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		co.Rules = append(co.Rules, OwnerRule{
			Pattern: fields[0],
			Owners:  fields[1:],
		})
	}
	return co
}

// OwnersFor returns the owners for a POSIX relative file path (last match wins).
func (c *Codeowners) OwnersFor(relPath string) []string {
	if c == nil {
		return nil
	}
	relPath = strings.TrimPrefix(filepath.ToSlash(relPath), "/")
	var matched []string
	for _, rule := range c.Rules {
		if matchCodeownersPattern(rule.Pattern, relPath) {
			matched = rule.Owners
		}
	}
	return matched
}

func matchCodeownersPattern(pattern, relPath string) bool {
	if pattern == "*" {
		return true
	}
	anchored := strings.HasPrefix(pattern, "/")
	pat := strings.TrimPrefix(pattern, "/")

	// Directory suffix: "docs/" matches anything inside docs/
	if dir, isDir := strings.CutSuffix(pat, "/"); isDir {
		if anchored {
			return strings.HasPrefix(relPath, dir+"/")
		}
		return strings.HasPrefix(relPath, dir+"/") || strings.Contains(relPath, "/"+dir+"/")
	}

	// Segment-aware recursive `**` matching (handles `src/**/foo/*.go`, `**/*.test.ts`, `docs/**`).
	if strings.Contains(pat, "**") {
		pSegs := strings.Split(strings.Trim(pat, "/"), "/")
		tSegs := strings.Split(strings.Trim(relPath, "/"), "/")
		return matchCodeownersSegments(pSegs, tSegs)
	}

	if ok, _ := path.Match(pat, relPath); ok {
		return true
	}
	// Directory pattern without trailing `/` (e.g., `docs @docs-team` or `/docs @docs-team` matches `docs/guide.md`)
	if !strings.ContainsAny(pat, "*?[") {
		if anchored {
			if strings.HasPrefix(relPath, pat+"/") {
				return true
			}
		} else {
			if strings.HasPrefix(relPath, pat+"/") || strings.Contains(relPath, "/"+pat+"/") {
				return true
			}
		}
	}
	if !anchored && !strings.Contains(pat, "/") {
		if ok, _ := path.Match(pat, path.Base(relPath)); ok {
			return true
		}
	}
	return false
}

func matchCodeownersSegments(pSegs, tSegs []string) bool {
	pi, ti := 0, 0
	starP, starT := -1, -1
	for ti < len(tSegs) {
		if pi < len(pSegs) && pSegs[pi] == "**" {
			starP = pi
			starT = ti
			pi++
			continue
		}
		if pi < len(pSegs) {
			if ok, _ := path.Match(pSegs[pi], tSegs[ti]); ok {
				pi++
				ti++
				continue
			}
		}
		if starP != -1 {
			pi = starP + 1
			starT++
			ti = starT
			continue
		}
		return false
	}
	for pi < len(pSegs) && pSegs[pi] == "**" {
		pi++
	}
	return pi == len(pSegs)
}
