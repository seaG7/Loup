package docindex

import (
	"os"
	"path/filepath"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/seaG7/Loup/internal/model"
)

// RedundantProseHit describes a human-authored doc section duplicating an enforced rule or linter config.
type RedundantProseHit struct {
	DocFile     string `json:"doc_file"`
	Heading     string `json:"heading"`
	StartLine   int    `json:"start_line"`
	EndLine     int    `json:"end_line"`
	TokenCount  int    `json:"token_count"`
	Kind        string `json:"kind"`   // "rule" | "linter"
	Source      string `json:"source"` // rule ID or linter config filename
	MatchedID   string `json:"matched_id"`
	RawFileText string `json:"-"`
}

// FindRedundantProse deterministically finds sections in AGENTS.md / CLAUDE.md / .cursorrules
// duplicating enforced `.loup/rules/*` IDs or configured linter rules (Layer 4: shared by docs & tune!).
func FindRedundantProse(repoRoot string, activeRules []model.RuleSpec) []RedundantProseHit {
	var hits []RedundantProseHit
	seen := make(map[string]bool)
	linterTokens := detectConfiguredLinterTokens(repoRoot)

	for _, docName := range []string{"AGENTS.md", "CLAUDE.md", ".cursorrules", ".github/copilot-instructions.md"} {
		raw, err := os.ReadFile(filepath.Join(repoRoot, filepath.FromSlash(docName)))
		if err != nil {
			continue
		}
		rawStr := string(raw)
		sections := ParseMarkdown(docName, raw)
		for _, sec := range sections {
			if sec.Kind == model.SectionAutoFact {
				continue
			}
			for _, r := range activeRules {
				if ContainsIdentifier(sec.Body, r.ID) {
					key := "rule:" + docName + ":" + r.ID
					if seen[key] {
						continue
					}
					seen[key] = true
					hits = append(hits, RedundantProseHit{
						DocFile:     docName,
						Heading:     sec.Heading,
						StartLine:   sec.StartLine,
						EndLine:     sec.EndLine,
						TokenCount:  sec.TokenCount,
						Kind:        "rule",
						Source:      ".loup/rules/",
						MatchedID:   r.ID,
						RawFileText: rawStr,
					})
				}
			}
			if sec.TokenCount > 20 {
				for _, lt := range linterTokens {
					if ContainsIdentifier(sec.Body, lt.rule) {
						key := "linter:" + docName + ":" + lt.rule
						if seen[key] {
							continue
						}
						seen[key] = true
						hits = append(hits, RedundantProseHit{
							DocFile:     docName,
							Heading:     sec.Heading,
							StartLine:   sec.StartLine,
							EndLine:     sec.EndLine,
							TokenCount:  sec.TokenCount,
							Kind:        "linter",
							Source:      lt.config,
							MatchedID:   lt.rule,
							RawFileText: rawStr,
						})
					}
				}
			}
		}
	}
	return hits
}

type linterRuleToken struct {
	config string
	rule   string
}

func detectConfiguredLinterTokens(repoRoot string) []linterRuleToken {
	type probe struct {
		file   string
		tokens []string
	}
	probes := []probe{
		{file: ".golangci.yml", tokens: []string{"errcheck", "gosec", "staticcheck", "gocritic", "govet", "ineffassign"}},
		{file: ".golangci.yaml", tokens: []string{"errcheck", "gosec", "staticcheck", "gocritic", "govet", "ineffassign"}},
		{file: "ruff.toml", tokens: []string{"E501", "F401", "B006", "S101", "I001"}},
		{file: "biome.json", tokens: []string{"noExplicitAny", "noUnusedVariables", "noConsoleLog", "useConst"}},
	}
	var out []linterRuleToken
	for _, pr := range probes {
		raw, err := os.ReadFile(filepath.Join(repoRoot, pr.file))
		if err != nil {
			continue
		}
		text := stripConfigCommentsAndDisabled(pr.file, string(raw))
		for _, tok := range pr.tokens {
			if ContainsIdentifier(text, tok) {
				out = append(out, linterRuleToken{config: pr.file, rule: tok})
			}
		}
	}
	return out
}

func stripConfigCommentsAndDisabled(fileName, raw string) string {
	var kept []string
	lowerFile := strings.ToLower(fileName)
	isYAML := strings.HasSuffix(lowerFile, ".yml") || strings.HasSuffix(lowerFile, ".yaml")
	isTOML := strings.HasSuffix(lowerFile, ".toml")
	isJSON := strings.HasSuffix(lowerFile, ".json") || strings.HasSuffix(lowerFile, ".jsonc")

	inDisableBlock := false
	disableIndent := -1
	inTOMLDisableArray := false
	for line := range strings.SplitSeq(strings.ReplaceAll(raw, "\r\n", "\n"), "\n") {
		t := strings.TrimSpace(line)
		if t == "" || strings.HasPrefix(t, "#") || strings.HasPrefix(t, "//") {
			continue
		}
		low := strings.ToLower(t)
		// Skip YAML `disable:` / `ignore:` blocks (including same-indent YAML sequences `  disable:\n  - errcheck`)!
		if isYAML {
			ind := len(line) - len(strings.TrimLeft(line, " \t"))
			if inDisableBlock && (ind < disableIndent || (ind == disableIndent && !strings.HasPrefix(t, "-"))) {
				inDisableBlock = false
			}
			if strings.HasPrefix(low, "disable:") || strings.HasPrefix(low, "ignore:") {
				inDisableBlock = true
				disableIndent = ind
				continue
			}
			if inDisableBlock {
				continue
			}
		}
		// Skip TOML `ignore = [...]` / `unfixable = [...]` (e.g. ruff.toml / pyproject.toml)!
		if isTOML {
			if inTOMLDisableArray {
				if strings.ContainsRune(t, ']') {
					inTOMLDisableArray = false
				}
				continue
			}
			if strings.HasPrefix(low, "ignore ") || strings.HasPrefix(low, "ignore=") ||
				strings.HasPrefix(low, "unfixable ") || strings.HasPrefix(low, "unfixable=") {
				if strings.ContainsRune(t, '[') && !strings.ContainsRune(t, ']') {
					inTOMLDisableArray = true
				}
				continue
			}
		}
		// Skip disabled rules (`"off"`, `0`, `false`) in biome.json / .eslintrc.json!
		if isJSON && (strings.Contains(low, `: "off"`) || strings.Contains(low, `:"off"`) || strings.Contains(low, `["off"`)) {
			continue
		}
		if idx := strings.Index(line, " #"); idx > 0 {
			line = line[:idx]
		}
		kept = append(kept, line)
	}
	return strings.Join(kept, "\n")
}

// ContainsIdentifier checks whether needle appears in text on UTF-8 rune non-identifier boundaries.
func ContainsIdentifier(text, needle string) bool {
	if needle == "" {
		return false
	}
	isIdentChar := func(r rune) bool {
		return unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_' || r == '-'
	}
	start := 0
	for {
		idx := strings.Index(text[start:], needle)
		if idx < 0 {
			return false
		}
		abs := start + idx
		leftOK := true
		if abs > 0 {
			r, _ := utf8.DecodeLastRuneInString(text[:abs])
			leftOK = !isIdentChar(r)
		}
		rightPos := abs + len(needle)
		rightOK := true
		if rightPos < len(text) {
			r, _ := utf8.DecodeRuneInString(text[rightPos:])
			rightOK = !isIdentChar(r)
		}
		if leftOK && rightOK {
			return true
		}
		start = abs + len(needle)
	}
}
