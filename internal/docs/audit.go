package docs

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/seaG7/Loup/internal/docindex"
	"github.com/seaG7/Loup/internal/graph"
	"github.com/seaG7/Loup/internal/model"
)

const (
	MaxRecommendedAgentTokens     = 800
	MaxRecommendedAgentDirectives = 60
)

// AuditFileSummary measures token & instruction pressure for one AI context file (AGENTS.md / CLAUDE.md / .cursorrules).
type AuditFileSummary struct {
	File       string `json:"file"`
	Tokens     int    `json:"tokens"`
	Directives int    `json:"directives"`
	StaleRefs  int    `json:"stale_refs"`
}

// AuditIssue reports one actionable bloat, redundancy, or staleness defect in an AI instruction file.
type AuditIssue struct {
	Kind    string `json:"kind"` // bloat_tokens | bloat_directives | redundant_prose | stale_path | stale_symbol
	File    string `json:"file"`
	Line    int    `json:"line"`
	Message string `json:"message"`
	FixHint string `json:"fix_hint"`
}

// AuditReport is the deterministic output of `loup docs audit`.
type AuditReport struct {
	Files           []AuditFileSummary `json:"files"`
	Issues          []AuditIssue       `json:"issues"`
	TotalTokens     int                `json:"total_tokens"`
	TotalDirectives int                `json:"total_directives"`
	Passed          bool               `json:"passed"`
}

// AuditContextFiles audits AGENTS.md, CLAUDE.md, .cursorrules, and .github/copilot-instructions.md
// for IFScale instruction bloat, linter/rule duplication, and live-AST path/symbol staleness.
func AuditContextFiles(repoRoot string, g *graph.Graph, activeRules []model.RuleSpec) AuditReport {
	rep := AuditReport{Passed: true}
	liveSyms := make(map[string]bool)
	liveFiles := make(map[string]bool)
	liveQualifiers := make(map[string]bool)
	if g != nil {
		for _, n := range g.Nodes {
			switch n.Kind {
			case model.NodeFile:
				liveFiles[n.File] = true
				dirBase := filepath.Base(filepath.Dir(n.File))
				if dirBase != "" && dirBase != "." && dirBase != "/" {
					liveQualifiers[dirBase] = true
				}
			case model.NodeExportedSymbol:
				liveSyms[n.Name] = true
				liveQualifiers[n.Name] = true
			}
		}
	}

	agentFiles := []string{"AGENTS.md", "CLAUDE.md", "GEMINI.md", ".cursorrules", ".github/copilot-instructions.md"}
	for _, sub := range []struct {
		dir string
		ext string
	}{
		{".claude/rules", ".md"},
		{".cursor/rules", ".mdc"},
	} {
		if entries, err := os.ReadDir(filepath.Join(repoRoot, filepath.FromSlash(sub.dir))); err == nil {
			for _, e := range entries {
				if !e.IsDir() && strings.HasSuffix(strings.ToLower(e.Name()), sub.ext) {
					agentFiles = append(agentFiles, sub.dir+"/"+e.Name())
				}
			}
		}
	}
	for _, rel := range agentFiles {
		raw, err := os.ReadFile(filepath.Join(repoRoot, filepath.FromSlash(rel)))
		if err != nil {
			continue
		}
		text := string(raw)
		toks := max(1, len(text)/4)
		dirs := countDirectiveBullets(text)
		stale := 0

		if toks > MaxRecommendedAgentTokens {
			rep.Issues = append(rep.Issues, AuditIssue{
				Kind:    "bloat_tokens",
				File:    rel,
				Line:    1,
				Message: fmt.Sprintf("%s is ~%d tokens (exceeds recommended %d-token startup ceiling)", rel, toks, MaxRecommendedAgentTokens),
				FixHint: "Move domain details into path-scoped `docs/kb/*.md` notes and keep only non-inferable commands + `loup ctx` pointer.",
			})
		}
		if dirs > MaxRecommendedAgentDirectives {
			rep.Issues = append(rep.Issues, AuditIssue{
				Kind:    "bloat_directives",
				File:    rel,
				Line:    1,
				Message: fmt.Sprintf("%s has %d directive bullets (risks IFScale instruction-following decay >%d)", rel, dirs, MaxRecommendedAgentDirectives),
				FixHint: "Convert deterministic rules into `.loup/rules/*.toml` or linter configs instead of prose instructions.",
			})
		}

		// Verify backtick path references against disk/graph (skip globs & URLs & generated/ephemeral paths).
		for _, sec := range docindex.ParseMarkdown(rel, raw) {
			for _, refPath := range sec.ReferencedPath {
				clean := strings.TrimPrefix(strings.ReplaceAll(refPath, `\`, "/"), "./")
				if clean == "" || strings.ContainsAny(clean, "*?<>") || strings.HasPrefix(clean, ".git/") || strings.HasPrefix(clean, ".loup/context/") {
					continue
				}
				if _, sErr := os.Stat(filepath.Join(repoRoot, filepath.FromSlash(clean))); sErr != nil && !liveFiles[clean] {
					stale++
					rep.Issues = append(rep.Issues, AuditIssue{
						Kind:    "stale_path",
						File:    rel,
						Line:    sec.StartLine,
						Message: fmt.Sprintf("Stale path reference `%s` in %s (section %q)", refPath, rel, sec.Heading),
						FixHint: "Update or remove the missing path so agents do not waste turns searching for deleted files.",
					})
				}
			}
			// Check qualified `pkg.Symbol` / `Type.Method` references against live AST symbols when graph is indexed.
			if len(liveSyms) > 0 {
				for _, sym := range sec.ReferencedSyms {
					clean := strings.TrimSuffix(sym, "()")
					if strings.ContainsRune(clean, '.') && !liveSyms[clean] {
						left, right, _ := strings.Cut(clean, ".")
						if right != "" && !liveSyms[right] {
							// Only flag when `left` is an actual repo package/type qualifier (never external libs like slog.Info/cobra.Command!)
							if len(right) >= 4 && right[0] >= 'A' && right[0] <= 'Z' && liveQualifiers[left] && !isStdlibQualifier(clean) {
								stale++
								rep.Issues = append(rep.Issues, AuditIssue{
									Kind:    "stale_symbol",
									File:    rel,
									Line:    sec.StartLine,
									Message: fmt.Sprintf("Unresolved symbol `%s` in %s (section %q)", sym, rel, sec.Heading),
									FixHint: "Verify whether this symbol was renamed or removed.",
								})
							}
						}
					}
				}
			}
		}

		rep.Files = append(rep.Files, AuditFileSummary{
			File:       rel,
			Tokens:     toks,
			Directives: dirs,
			StaleRefs:  stale,
		})
		rep.TotalTokens += toks
		rep.TotalDirectives += dirs
	}

	for _, hit := range docindex.FindRedundantProse(repoRoot, activeRules) {
		rep.Issues = append(rep.Issues, AuditIssue{
			Kind:    "redundant_prose",
			File:    hit.DocFile,
			Line:    hit.StartLine,
			Message: fmt.Sprintf("Section %q (~%d tok) duplicates enforced %s rule `%s`", hit.Heading, hit.TokenCount, hit.Source, hit.MatchedID),
			FixHint: fmt.Sprintf("Delete prose in %s#L%d-L%d — already enforced deterministically.", hit.DocFile, hit.StartLine, hit.EndLine),
		})
	}

	slices.SortFunc(rep.Issues, func(a, b AuditIssue) int {
		if a.File != b.File {
			return strings.Compare(a.File, b.File)
		}
		if a.Line != b.Line {
			return a.Line - b.Line
		}
		return strings.Compare(a.Kind, b.Kind)
	})
	rep.Passed = len(rep.Issues) == 0
	return rep
}

// FormatText renders a concise CLI summary for `loup docs audit`.
func (r AuditReport) FormatText() string {
	var b strings.Builder
	b.WriteString("=== LOUP AI CONTEXT AUDIT ===\n")
	if len(r.Files) == 0 {
		b.WriteString("No AGENTS.md / CLAUDE.md / .cursorrules files found (0 startup token tax).\n")
		return b.String()
	}
	for _, f := range r.Files {
		fmt.Fprintf(&b, "  %-30s ~%4d tok | %2d directives | %d stale refs\n", f.File, f.Tokens, f.Directives, f.StaleRefs)
	}
	if len(r.Issues) == 0 {
		b.WriteString("PASS: AI context files are lean, non-redundant, and aligned with the live AST.\n")
		return b.String()
	}
	fmt.Fprintf(&b, "\nFindings (%d):\n", len(r.Issues))
	for _, it := range r.Issues {
		fmt.Fprintf(&b, "  [%s] %s:%d — %s\n    fix: %s\n", it.Kind, it.File, it.Line, it.Message, it.FixHint)
	}
	return b.String()
}

func countDirectiveBullets(text string) int {
	count := 0
	inFence := false
	for line := range strings.SplitSeq(text, "\n") {
		t := strings.TrimSpace(line)
		if strings.HasPrefix(t, "```") || strings.HasPrefix(t, "~~~") {
			inFence = !inFence
			continue
		}
		if inFence || t == "" {
			continue
		}
		if strings.HasPrefix(t, "- ") || strings.HasPrefix(t, "* ") || (len(t) >= 3 && t[0] >= '0' && t[0] <= '9' && t[1] == '.' && t[2] == ' ') {
			count++
		}
	}
	return count
}

func isStdlibQualifier(s string) bool {
	left, _, _ := strings.Cut(s, ".")
	switch strings.ToLower(left) {
	case "fmt", "os", "io", "http", "json", "time", "strings", "bytes", "slices", "filepath", "path", "context", "sync", "errors", "testing", "regexp", "math",
		"exec", "flag", "net", "url", "sql", "crypto", "bufio", "strconv", "reflect", "runtime", "log", "html", "template", "toml", "yaml",
		"console", "process", "window", "document", "object", "array", "promise", "react":
		return true
	}
	return false
}
