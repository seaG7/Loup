package docs

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/seaG7/Loup/internal/config"
	"github.com/seaG7/Loup/internal/docindex"
	"github.com/seaG7/Loup/internal/graph"
	"github.com/seaG7/Loup/internal/model"
)

const (
	DefaultStartupTokenBudget     = 150
	LoupSkillTokenCeiling         = 150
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
	Grade             string             `json:"grade"` // A..F
	RecoverableTokens int                `json:"recoverable_tokens"`
	Files             []AuditFileSummary `json:"files"`
	Issues            []AuditIssue       `json:"issues"`
	TotalTokens       int                `json:"total_tokens"`
	TotalDirectives   int                `json:"total_directives"`
	Passed            bool               `json:"passed"`
	ColdASTNote       string             `json:"cold_ast_note,omitzero"`
}

// AuditContextFiles audits root AI context files (`AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `.cursorrules`,
// `.github/copilot-instructions.md`), native scoped rule directories (`.claude/rules/*.md`, `.agents/rules/*.md`,
// `.cursor/rules/*.mdc`, `.clinerules/*.md`, `.windsurf/rules/*.md`), and progressive-disclosure Agent Skills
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

	topo := config.DiscoverWorkspace(repoRoot)
	var extraRoots []string
	if topo.PrimaryRoot != "" {
		extraRoots = append(extraRoots, topo.PrimaryRoot)
	}
	for _, u := range topo.Units {
		if u.Root != "" && !slices.Contains(extraRoots, u.Root) {
			extraRoots = append(extraRoots, u.Root)
		}
	}
	pathExistsInWorkspace := func(clean string) bool {
		if liveFiles[clean] {
			return true
		}
		if _, err := os.Stat(filepath.Join(repoRoot, filepath.FromSlash(clean))); err == nil {
			return true
		}
		for _, r := range extraRoots {
			pref := r + "/" + clean
			if liveFiles[pref] {
				return true
			}
			if _, err := os.Stat(filepath.Join(repoRoot, filepath.FromSlash(pref))); err == nil {
				return true
			}
		}
		return false
	}

	agentFiles := []string{"AGENTS.md", "CLAUDE.md", "GEMINI.md", ".cursorrules", ".clinerules", ".windsurfrules", ".github/copilot-instructions.md"}
	for _, sub := range []struct {
		dir string
		ext string
	}{
		{".claude/rules", ".md"},
		{".agents/rules", ".md"},
		{".cursor/rules", ".mdc"},
		{".clinerules", ".md"},
		{".windsurf/rules", ".md"},
	} {
		if entries, err := os.ReadDir(filepath.Join(repoRoot, filepath.FromSlash(sub.dir))); err == nil {
			for _, e := range entries {
				if !e.IsDir() && strings.HasSuffix(strings.ToLower(e.Name()), sub.ext) {
					agentFiles = append(agentFiles, sub.dir+"/"+e.Name())
				}
			}
		}
	}
	seenMirrorHash := make(map[[32]byte]bool)
	// Audit installed Agent Skills (.claude/skills/*/SKILL.md and .agents/skills/*/SKILL.md):
	// Agent Skills use progressive disclosure (only YAML frontmatter loads at startup; body loads on demand).
	for _, skillRoot := range []string{".claude/skills", ".agents/skills"} {
		if entries, err := os.ReadDir(filepath.Join(repoRoot, filepath.FromSlash(skillRoot))); err == nil {
			for _, e := range entries {
				if !e.IsDir() {
					continue
				}
				skillRel := skillRoot + "/" + e.Name() + "/SKILL.md"
				if raw, rErr := os.ReadFile(filepath.Join(repoRoot, filepath.FromSlash(skillRel))); rErr == nil {
					norm := bytes.TrimSpace(bytes.ReplaceAll(raw, []byte("\r\n"), []byte("\n")))
					if len(norm) > 0 {
						h := sha256.Sum256(norm)
						if seenMirrorHash[h] {
							continue
						}
						seenMirrorHash[h] = true
					}
					bodyToks := max(1, len(raw)/4)
					startupToks := extractSkillStartupTokens(raw)
					rep.Files = append(rep.Files, AuditFileSummary{
						File:       skillRel,
						Tokens:     startupToks,
						Directives: 0, // Progressive-disclosure skill body directives load on demand, not at startup
					})
					rep.TotalTokens += startupToks
					if startupToks > 250 {
						rep.RecoverableTokens += startupToks - 100
						rep.Issues = append(rep.Issues, AuditIssue{
							Kind:    "skill_bloat",
							File:    skillRel,
							Line:    1,
							Message: fmt.Sprintf("%s frontmatter is ~%d startup tokens (exceeds 250-token startup frontmatter budget)", skillRel, startupToks),
							FixHint: fmt.Sprintf("Trim the YAML description in %s frontmatter to ~50-100 tokens.", skillRel),
						})
					}
					ceiling := 2500
					target := 1500
					if strings.EqualFold(e.Name(), "loup") {
						ceiling = LoupSkillTokenCeiling
						target = 120
					}
					if bodyToks > ceiling {
						rep.Issues = append(rep.Issues, AuditIssue{
							Kind:    "skill_bloat",
							File:    skillRel,
							Line:    1,
							Message: fmt.Sprintf("%s body is ~%d tokens (exceeds %d-token on-demand Agent Skill budget)", skillRel, bodyToks, ceiling),
							FixHint: fmt.Sprintf("Keep %s under ~%d tokens and move reference details into on-demand docs/kb/ notes.", skillRel, target),
						})
					}
				}
			}
		}
	}
	// Collect existing top-level directory/file names across repoRoot & extraRoots so bare 2-segment
	// API subpaths like `recipient/lookup` (no file extension, first segment not a real dir) don't false-flag.
	topEntries := make(map[string]bool)
	recordTopEntries := func(dir string) {
		if entries, err := os.ReadDir(dir); err == nil {
			for _, e := range entries {
				topEntries[e.Name()] = true
			}
		}
	}
	recordTopEntries(repoRoot)
	for _, r := range extraRoots {
		recordTopEntries(filepath.Join(repoRoot, filepath.FromSlash(r)))
	}

	// Verify backtick path references against disk/graph (skip globs & URLs & generated/ephemeral paths).
	for _, rel := range agentFiles {
		fullPath := filepath.Join(repoRoot, filepath.FromSlash(rel))
		if info, sErr := os.Stat(fullPath); sErr != nil || info.IsDir() {
			continue
		}
		raw, err := os.ReadFile(fullPath)
		if err != nil {
			continue
		}
		norm := bytes.TrimSpace(bytes.ReplaceAll(raw, []byte("\r\n"), []byte("\n")))
		if len(norm) > 0 {
			h := sha256.Sum256(norm)
			if seenMirrorHash[h] {
				continue // Skip mirrored rule files (e.g. `.agents/rules` synced 1:1 with `.claude/rules`)
			}
			seenMirrorHash[h] = true
		}
		text := string(raw)
		toks := max(1, len(text)/4)
		dirs := countDirectiveBullets(text)
		stale := 0

		if toks > MaxRecommendedAgentTokens {
			rep.RecoverableTokens += toks - DefaultStartupTokenBudget
			rep.Issues = append(rep.Issues, AuditIssue{
				Kind:    "bloat_tokens",
				File:    rel,
				Line:    1,
				Message: fmt.Sprintf("%s is ~%d tokens (exceeds recommended %d-token startup ceiling)", rel, toks, MaxRecommendedAgentTokens),
				FixHint: "Move domain details into path-scoped `docs/kb/*.md` notes and keep only non-inferable commands + `loup ctx` pointer.",
			})
		}
		if hasAutoGeneratedOverviewProse(text) {
			rep.Issues = append(rep.Issues, AuditIssue{
				Kind:    "auto_overview_prose",
				File:    rel,
				Line:    1,
				Message: fmt.Sprintf("%s contains auto-generated repo overview / directory-tree prose (ETH Zurich 2026: +20%% token cost, -3%% solve rate)", rel),
				FixHint: "Remove directory trees & auto-generated summaries; agents locate files faster on demand via `loup ctx` or grep.",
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
				for _, candidate := range expandSingleBracePath(clean) {
					if candidate == "" || isLikelyNonFileRouteToken(candidate, topEntries) {
						continue
					}
					if !pathExistsInWorkspace(candidate) {
						stale++
						rep.Issues = append(rep.Issues, AuditIssue{
							Kind:    "stale_path",
							File:    rel,
							Line:    sec.StartLine,
							Message: fmt.Sprintf("Stale path reference `%s` in %s (section %q)", candidate, rel, sec.Heading),
							FixHint: "Update or remove the missing path so agents do not waste turns searching for deleted files.",
						})
					}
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
		rep.RecoverableTokens += hit.TokenCount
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
	rep.Grade = computeAuditGrade(rep)
	return rep
}

func computeAuditGrade(rep AuditReport) string {
	score := 100
	for _, it := range rep.Issues {
		switch it.Kind {
		case "bloat_tokens", "auto_overview_prose":
			score -= 25
		case "bloat_directives", "redundant_prose":
			score -= 15
		default:
			score -= 10
		}
	}
	switch {
	case score >= 95:
		return "A"
	case score >= 80:
		return "B"
	case score >= 65:
		return "C"
	case score >= 45:
		return "D"
	default:
		return "F"
	}
}

// expandSingleBracePath expands single-level brace expressions such as
// `packages/{domain,config}` or `apps/admin/src/{nav-config,api}.ts` into concrete paths.
func expandSingleBracePath(p string) []string {
	openIdx := strings.IndexByte(p, '{')
	closeIdx := strings.IndexByte(p, '}')
	if openIdx < 0 || closeIdx <= openIdx+1 {
		return []string{p}
	}
	inner := p[openIdx+1 : closeIdx]
	if strings.ContainsAny(inner, "{}") || !strings.ContainsRune(inner, ',') {
		return []string{p}
	}
	prefix := p[:openIdx]
	suffix := p[closeIdx+1:]
	parts := strings.Split(inner, ",")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		out = append(out, prefix+part+suffix)
	}
	if len(out) == 0 {
		return []string{p}
	}
	return out
}

var (
	numericSlashTokenRe = model.NewLazyRegexp(`^\d+(?:\.\d+)?(?:/\d+(?:\.\d+)?)+$`)
	externalHostPrefixRe = model.NewLazyRegexp(`^[a-z0-9-]+(?:\.[a-z0-9-]+)*\.(?:com|org|io|dev|net|in|ru|ai|co|gg|app|cloud|edu|gov)$`)
)

var knownSourceRootSegs = map[string]bool{
	"src": true, "cmd": true, "internal": true, "pkg": true, "apps": true, "packages": true,
	"docs": true, "scripts": true, "tests": true, "eval": true, "lib": true, "services": true,
	"migrations": true, "prisma": true, "supabase": true,
}

func hasAlphabeticExt(seg string) bool {
	ext := filepath.Ext(seg)
	if ext == "" || len(ext) > 8 {
		return false
	}
	for i := 1; i < len(ext); i++ {
		c := ext[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') {
			return true
		}
	}
	return false
}

// isLikelyNonFileRouteToken filters non-file slash tokens like `recipient/lookup`, `GET/POST`,
// TCP port lists (`3100/5433/6380`), version ratios (`3.0/3.5`), variant shorthands (`H5a/c/d`),
// and external Go/module URLs (`github.com/org/repo`) while preserving real stale file paths.
func isLikelyNonFileRouteToken(p string, topEntries map[string]bool) bool {
	if strings.ContainsAny(p, ":{}") || strings.HasPrefix(p, "@") || strings.Contains(p, "..") {
		return true
	}
	trimmed := strings.Trim(p, "/")
	if numericSlashTokenRe.MatchString(trimmed) {
		return true
	}
	segs := strings.Split(trimmed, "/")
	if len(segs) < 2 {
		return false
	}
	firstLow := strings.ToLower(segs[0])
	if !topEntries[segs[0]] && externalHostPrefixRe.MatchString(firstLow) {
		return true
	}
	last := segs[len(segs)-1]
	if hasAlphabeticExt(last) {
		return false
	}
	if topEntries[segs[0]] {
		return false
	}
	// Only treat extensionless 3+ segment paths under unambiguous code roots (`src/`, `internal/`, `apps/`, etc.)
	// as real repo paths; 2-segment extensionless prose/routes (`api/users`, `frontend/backend`) require topEntries match!
	if len(segs) >= 3 && knownSourceRootSegs[firstLow] {
		return false
	}
	return true
}

func hasAutoGeneratedOverviewProse(text string) bool {
	low := strings.ToLower(text)
	if strings.Contains(low, "auto-generated") || strings.Contains(low, "generated by") || strings.Contains(low, "do not edit manually") {
		if strings.Contains(low, "directory structure") || strings.Contains(low, "project structure") || strings.Contains(low, "repository overview") || strings.Contains(low, "codebase overview") {
			return true
		}
	}
	// Detect giant ASCII directory tree walls (`├──` / `└──` >= 10 lines) dumped into root prompt files!
	treeLines := 0
	for line := range strings.SplitSeq(text, "\n") {
		if strings.Contains(line, "├──") || strings.Contains(line, "└──") {
			treeLines++
		}
	}
	return treeLines >= 10
}

// FormatText renders a concise Day-0 scorecard for `loup docs audit`.
func (r AuditReport) FormatText() string {
	var b strings.Builder
	grade := r.Grade
	if grade == "" {
		grade = computeAuditGrade(r)
	}
	fmt.Fprintf(&b, "=== LOUP AI CONTEXT AUDIT (Grade: %s | ~%d startup tok | ~%d recoverable tok) ===\n", grade, r.TotalTokens, r.RecoverableTokens)
	if len(r.Files) == 0 {
		b.WriteString("No AGENTS.md / CLAUDE.md / .cursorrules files found (Grade A — 0 startup token tax).\n")
		return b.String()
	}
	for _, f := range r.Files {
		fmt.Fprintf(&b, "  %-30s ~%4d tok | %2d directives | %d stale refs\n", f.File, f.Tokens, f.Directives, f.StaleRefs)
	}
	if len(r.Issues) == 0 {
		b.WriteString("PASS: AI context files are lean, non-redundant, and aligned with the live AST.\n")
		if r.ColdASTNote != "" {
			fmt.Fprintf(&b, "Note: %s\n", r.ColdASTNote)
		}
		return b.String()
	}
	fmt.Fprintf(&b, "\nFindings (%d):\n", len(r.Issues))
	for _, it := range r.Issues {
		fmt.Fprintf(&b, "  [%s] %s:%d — %s\n    fix: %s\n", it.Kind, it.File, it.Line, it.Message, it.FixHint)
	}
	if r.ColdASTNote != "" {
		fmt.Fprintf(&b, "\nNote: %s\n", r.ColdASTNote)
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

func extractSkillStartupTokens(raw []byte) int {
	clean := bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF})
	text := strings.ReplaceAll(string(clean), "\r\n", "\n")
	lines := strings.Split(text, "\n")
	if len(lines) >= 2 && strings.TrimSpace(lines[0]) == "---" {
		for i := 1; i < len(lines); i++ {
			if strings.TrimSpace(lines[i]) == "---" {
				fm := strings.Join(lines[1:i], "\n")
				return max(1, (len(fm)+3)/4)
			}
		}
	}
	return max(1, len(clean)/4)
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
