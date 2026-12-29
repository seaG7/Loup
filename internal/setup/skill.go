package setup

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"

	"github.com/seaG7/Loup/internal/config"
)

const (
	claudeSkillRelPath    = ".claude/skills/loup/SKILL.md"
	agentsSkillRelPath    = ".agents/skills/loup/SKILL.md"
	cursorRuleRelPath     = ".cursor/rules/loup.mdc"
	clineRuleRelPath      = ".clinerules/loup.md"
	windsurfRuleRelPath   = ".windsurf/rules/loup.md"
	mcpConfigRelPath      = ".mcp.json"
	cursorMCPRelPath      = ".cursor/mcp.json"
	opencodeConfigRelPath = "opencode.json"
	codexConfigRelPath    = ".codex/config.toml"
)

// InstallSkill writes concise (<250 tok), trigger-scoped Agent Skill files so AI coding agents
// know exact Loup commands / MCP tools without upfront system-prompt token bloat.
func InstallSkill(repoRoot string, dryRun bool) ([]string, error) {
	return installSkillWithMode(repoRoot, true, dryRun)
}

// InstallSkillAuto writes ONLY the skill/rule files matching agent directories already present
// in repoRoot (never pollutes a Cursor-only repo with `.claude/`!).
func InstallSkillAuto(repoRoot string, dryRun bool) ([]string, error) {
	return installSkillWithMode(repoRoot, false, dryRun)
}

// InstallLocalAgentSkill writes ONLY the open-standard `.agents/skills/loup/SKILL.md`
// (intended for zero-footprint local init alongside `.git/info/exclude`).
func InstallLocalAgentSkill(repoRoot string, dryRun bool) ([]string, error) {
	hasCLITests := config.DetectArchetype(repoRoot).HasCLITestRunner
	files := []string{agentsSkillRelPath}
	if dryRun {
		return files, nil
	}
	full := filepath.Join(repoRoot, filepath.FromSlash(agentsSkillRelPath))
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		return nil, err
	}
	if err := os.WriteFile(full, []byte(claudeSkillMD(hasCLITests)), 0o644); err != nil {
		return nil, err
	}
	return files, nil
}

func installSkillWithMode(repoRoot string, forceClaude bool, dryRun bool) ([]string, error) {
	hasCLITests := config.DetectArchetype(repoRoot).HasCLITestRunner
	hasClineDir := dirExists(filepath.Join(repoRoot, ".clinerules"))
	hasWindsurfDir := dirExists(filepath.Join(repoRoot, ".windsurf"))
	hasUniversalDir := dirExists(filepath.Join(repoRoot, ".agents")) ||
		dirExists(filepath.Join(repoRoot, ".codex")) ||
		dirExists(filepath.Join(repoRoot, ".opencode")) ||
		dirExists(filepath.Join(repoRoot, ".gemini")) ||
		hasWindsurfDir || fileExists(filepath.Join(repoRoot, ".windsurfrules")) ||
		dirExists(filepath.Join(repoRoot, ".cline")) || hasClineDir || fileExists(filepath.Join(repoRoot, ".clinerules")) ||
		dirExists(filepath.Join(repoRoot, ".grok"))
	var files []string
	hasClaudeDir := dirExists(filepath.Join(repoRoot, ".claude"))
	targets := []struct {
		rel     string
		content string
		when    bool
	}{
		// Avoid duplicate skill frontmatter: install `.claude/skills/loup/SKILL.md` only when `.claude/` exists,
		// and `.agents/skills/loup/SKILL.md` as the universal standard (when forced or universal dir present, avoiding double-install when only `.claude/` exists!).
		{claudeSkillRelPath, claudeSkillMD(hasCLITests), hasClaudeDir},
		{agentsSkillRelPath, claudeSkillMD(hasCLITests), hasUniversalDir || (forceClaude && !hasClaudeDir)},
		{cursorRuleRelPath, cursorRuleMDC(hasCLITests), dirExists(filepath.Join(repoRoot, ".cursor"))},
		{clineRuleRelPath, clineRuleMD(hasCLITests), hasClineDir},
		{windsurfRuleRelPath, windsurfRuleMD(hasCLITests), hasWindsurfDir},
	}
	for _, t := range targets {
		if !t.when {
			continue
		}
		files = append(files, t.rel)
		if dryRun {
			continue
		}
		full := filepath.Join(repoRoot, filepath.FromSlash(t.rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			return files, err
		}
		if err := os.WriteFile(full, []byte(t.content), 0o644); err != nil {
			return files, err
		}
	}
	return files, nil
}

func removeJSONMCPServer(fullPath, relPath, parentKey string) string {
	raw, err := os.ReadFile(fullPath)
	if err != nil || len(raw) == 0 {
		return ""
	}
	var root map[string]any
	if json.Unmarshal([]byte(stripJSONCComments(string(raw))), &root) != nil {
		return ""
	}
	servers, ok := root[parentKey].(map[string]any)
	if !ok {
		return ""
	}
	if _, hasLoup := servers["loup"]; !hasLoup {
		return ""
	}
	delete(servers, "loup")
	if len(servers) == 0 && len(root) == 1 {
		_ = os.Remove(fullPath)
	} else {
		if len(servers) == 0 {
			delete(root, parentKey)
		} else {
			root[parentKey] = servers
		}
		if encoded, mErr := json.MarshalIndent(root, "", "  "); mErr == nil {
			_ = os.WriteFile(fullPath, append(encoded, '\n'), 0o644)
		}
	}
	return relPath + " (loup server)"
}

func stripCodexMCPSection(text string) (string, bool) {
	if text == "" {
		return "", false
	}
	lines := strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
	var out []string
	skipping := false
	removed := false
	for _, ln := range lines {
		trimmed := strings.TrimSpace(ln)
		// Strip inline `# comment` outside quotes before checking TOML `[section]` headers!
		headerCheck := stripTOMLInlineComment(trimmed)
		if strings.HasPrefix(headerCheck, "[") && strings.HasSuffix(headerCheck, "]") {
			if strings.EqualFold(headerCheck, "[mcp_servers.loup]") || strings.HasPrefix(strings.ToLower(headerCheck), "[mcp_servers.loup.") {
				skipping = true
				removed = true
				continue
			}
			skipping = false
		}
		if !skipping {
			out = append(out, ln)
		}
	}
	res := strings.TrimRight(strings.Join(out, "\n"), "\n")
	if res != "" {
		res += "\n"
	}
	return res, removed
}

// UninstallSkillAndMCP cleanly removes Loup skill files and surgically deletes ONLY Loup's MCP server
// entries from `.mcp.json`, `.cursor/mcp.json`, `opencode.json`, and `.codex/config.toml`.
func UninstallSkillAndMCP(repoRoot string) []string {
	var removed []string
	for _, rel := range []string{claudeSkillRelPath, agentsSkillRelPath, cursorRuleRelPath, clineRuleRelPath, windsurfRuleRelPath} {
		if err := os.Remove(filepath.Join(repoRoot, filepath.FromSlash(rel))); err == nil {
			removed = append(removed, rel)
		}
	}
	for _, spec := range []struct {
		rel       string
		parentKey string
	}{
		{mcpConfigRelPath, "mcpServers"},
		{cursorMCPRelPath, "mcpServers"},
		{opencodeConfigRelPath, "mcp"},
		{".gemini/settings.json", "mcpServers"},
	} {
		if msg := removeJSONMCPServer(filepath.Join(repoRoot, filepath.FromSlash(spec.rel)), spec.rel, spec.parentKey); msg != "" {
			removed = append(removed, msg)
		}
	}
	codexPath := filepath.Join(repoRoot, filepath.FromSlash(codexConfigRelPath))
	if raw, err := os.ReadFile(codexPath); err == nil && len(raw) > 0 {
		if cleaned, had := stripCodexMCPSection(string(raw)); had {
			if strings.TrimSpace(cleaned) == "" {
				_ = os.Remove(codexPath)
			} else {
				_ = os.WriteFile(codexPath, []byte(cleaned), 0o644)
			}
			removed = append(removed, codexConfigRelPath+" (loup server)")
		}
	}
	// Prune strictly empty Loup skill/agent directories AFTER removing files & MCP entries (never touches foreign files).
	for _, chain := range [][]string{
		{".agents/skills/loup", ".agents/skills", ".agents"},
		{".claude/skills/loup", ".claude/skills", ".claude"},
		{".cursor/rules", ".cursor"},
		{".windsurf/rules", ".windsurf"},
		{".clinerules"},
		{".codex"},
		{".gemini"},
	} {
		for _, relDir := range chain {
			fullDir := filepath.Join(repoRoot, filepath.FromSlash(relDir))
			info, sErr := os.Lstat(fullDir)
			if sErr != nil || !info.IsDir() {
				break // Never remove regular files (e.g. a user's single `.clinerules` file) or symlinks!
			}
			if os.Remove(fullDir) != nil {
				break
			}
		}
	}
	return removed
}

func stripTOMLInlineComment(s string) string {
	inQuote := byte(0)
	for i := 0; i < len(s); i++ {
		c := s[i]
		if inQuote == 0 {
			if c == '"' || c == '\'' {
				inQuote = c
			} else if c == '#' {
				return strings.TrimSpace(s[:i])
			}
		} else if c == inQuote && (i == 0 || s[i-1] != '\\') {
			inQuote = 0
		}
	}
	return strings.TrimSpace(s)
}

func claudeSkillMD(hasCLITests bool) string {
	testTrigger := ""
	if hasCLITests {
		testTrigger = "- **Noisy tests/builds:** `loup test` or `loup wrap -- <cmd>`\n"
	}
	return `---
name: loup
description: On-demand blast radius, diff context, scoped invariants, and commit checks.
---
Use native file read/grep for routine lookups. Use Loup only when needed:
- **Before API refactors:** ` + "`loup ctx --impact <file#Sym>`" + ` (branch resume: ` + "`loup ctx --diff`" + `)
` + testTrigger + `- **Scoped invariants / PR check:** ` + "`loup kb add \"<rule>\" --for <path> --anchor <file#Sym>`" + ` | ` + "`loup check --format agent`" + `
`
}

func cursorRuleMDC(hasCLITests bool) string {
	testTrigger := ""
	if hasCLITests {
		testTrigger = "- Noisy tests/builds: `loup test` or `loup wrap -- <cmd>`\n"
	}
	return `---
description: On-demand Loup impact, test compression, scoped invariants, and integrity checks.
alwaysApply: false
---
Use native file read/grep for routine lookups. Use Loup only when needed:
- Before API refactors: ` + "`loup ctx --impact <file#Sym>`" + ` (branch resume: ` + "`loup ctx --diff`" + `)
` + testTrigger + `- Scoped invariants / PR check: ` + "`loup kb add \"<rule>\" --for <path> --anchor <file#Sym>`" + ` | ` + "`loup check --format agent`" + `
`
}

func windsurfRuleMD(hasCLITests bool) string {
	testTrigger := ""
	if hasCLITests {
		testTrigger = "- Noisy tests/builds: `loup test` or `loup wrap -- <cmd>`\n"
	}
	return `---
trigger: model_decision
description: On-demand Loup impact, test compression, scoped invariants, and integrity checks.
---
Use native file read/grep for routine lookups. Use Loup only when needed:
- Before API refactors: ` + "`loup ctx --impact <file#Sym>`" + ` (branch resume: ` + "`loup ctx --diff`" + `)
` + testTrigger + `- Scoped invariants / PR check: ` + "`loup kb add \"<rule>\" --for <path> --anchor <file#Sym>`" + ` | ` + "`loup check --format agent`" + `
`
}

func clineRuleMD(hasCLITests bool) string {
	testTrigger := ""
	if hasCLITests {
		testTrigger = "- Noisy tests/builds: `loup test` or `loup wrap -- <cmd>`\n"
	}
	return `Use native file read/grep for routine lookups. Use Loup only when needed:
- Before API refactors: ` + "`loup ctx --impact <file#Sym>`" + ` (branch resume: ` + "`loup ctx --diff`" + `)
` + testTrigger + `- Scoped invariants / PR check: ` + "`loup kb add \"<rule>\" --for <path> --anchor <file#Sym>`" + ` | ` + "`loup check --format agent`" + `
`
}
