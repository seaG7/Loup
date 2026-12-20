package setup

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"

	"github.com/seaG7/Loup/internal/config"
)

const (
	claudeSkillRelPath    = ".claude/skills/loup/SKILL.md"
	agentsSkillRelPath    = ".agents/skills/loup/SKILL.md"
	cursorRuleRelPath     = ".cursor/rules/loup.mdc"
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
	hasMCP := hasLoupMCPConfig(repoRoot)
	hasCLITests := config.DetectArchetype(repoRoot).HasCLITestRunner
	files := []string{agentsSkillRelPath}
	if dryRun {
		return files, nil
	}
	full := filepath.Join(repoRoot, filepath.FromSlash(agentsSkillRelPath))
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		return nil, err
	}
	if err := os.WriteFile(full, []byte(claudeSkillMD(hasMCP, hasCLITests)), 0o644); err != nil {
		return nil, err
	}
	return files, nil
}

func installSkillWithMode(repoRoot string, forceClaude bool, dryRun bool) ([]string, error) {
	hasMCP := hasLoupMCPConfig(repoRoot)
	hasCLITests := config.DetectArchetype(repoRoot).HasCLITestRunner
	hasUniversalDir := dirExists(filepath.Join(repoRoot, ".agents")) ||
		dirExists(filepath.Join(repoRoot, ".codex")) ||
		dirExists(filepath.Join(repoRoot, ".opencode")) ||
		dirExists(filepath.Join(repoRoot, ".gemini")) ||
		dirExists(filepath.Join(repoRoot, ".windsurf")) ||
		dirExists(filepath.Join(repoRoot, ".grok"))
	var files []string
	targets := []struct {
		rel     string
		content string
		when    bool
	}{
		{claudeSkillRelPath, claudeSkillMD(hasMCP, hasCLITests), forceClaude || dirExists(filepath.Join(repoRoot, ".claude"))},
		{agentsSkillRelPath, claudeSkillMD(hasMCP, hasCLITests), forceClaude || hasUniversalDir},
		{cursorRuleRelPath, cursorRuleMDC(hasMCP, hasCLITests), dirExists(filepath.Join(repoRoot, ".cursor"))},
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

// InstallMCPConfig non-destructively merges the read-only `loup mcp` server into `.mcp.json`.
// NEVER clobbers existing user MCP servers; UninstallSkillAndMCP surgically removes ONLY Loup's entries!
func InstallMCPConfig(repoRoot string, dryRun bool) (string, error) {
	if err := mergeJSONMCPServer(filepath.Join(repoRoot, mcpConfigRelPath), "mcpServers", map[string]any{
		"command": "loup",
		"args":    []string{"mcp"},
	}, dryRun); err != nil {
		return "", err
	}
	return mcpConfigRelPath, nil
}

// InstallMCPConfigs merges Loup's read-only 6-tool MCP server across ALL detected agent configs:
// Claude Code (`.mcp.json`), Cursor (`.cursor/mcp.json`), OpenCode (`opencode.json`),
// and Codex CLI (`.codex/config.toml`, edited surgically without touching user comments!).
// Never pollutes Cursor/OpenCode/Codex-only repos with an unneeded `.mcp.json`!
func InstallMCPConfigs(repoRoot string, dryRun bool) ([]string, error) {
	var written []string
	hasClaude := dirExists(filepath.Join(repoRoot, ".claude")) || fileExists(filepath.Join(repoRoot, mcpConfigRelPath))
	hasCursor := dirExists(filepath.Join(repoRoot, ".cursor"))
	hasOpenCode := dirExists(filepath.Join(repoRoot, ".opencode")) || fileExists(filepath.Join(repoRoot, opencodeConfigRelPath))
	hasCodex := dirExists(filepath.Join(repoRoot, ".codex"))

	// 1. Claude Code (.mcp.json) — written when .claude/.mcp.json exists OR no other agent dir was detected!
	if hasClaude || (!hasCursor && !hasOpenCode && !hasCodex) {
		if p, err := InstallMCPConfig(repoRoot, dryRun); err != nil {
			return written, err
		} else if p != "" {
			written = append(written, p)
		}
	}
	// 2. Cursor (.cursor/mcp.json) when .cursor/ exists
	if hasCursor {
		if err := mergeJSONMCPServer(filepath.Join(repoRoot, filepath.FromSlash(cursorMCPRelPath)), "mcpServers", map[string]any{
			"command": "loup",
			"args":    []string{"mcp"},
		}, dryRun); err != nil {
			return written, err
		}
		written = append(written, cursorMCPRelPath)
	}
	// 3. OpenCode (opencode.json) when .opencode/ or opencode.json exists
	if hasOpenCode {
		if err := mergeJSONMCPServer(filepath.Join(repoRoot, opencodeConfigRelPath), "mcp", map[string]any{
			"type":    "local",
			"command": []string{"loup", "mcp"},
			"enabled": true,
		}, dryRun); err != nil {
			return written, err
		}
		written = append(written, opencodeConfigRelPath)
	}
	// 4. Codex CLI (.codex/config.toml) via surgical text-section edit when .codex/ exists
	if hasCodex {
		if err := upsertCodexMCPSection(filepath.Join(repoRoot, filepath.FromSlash(codexConfigRelPath)), dryRun); err != nil {
			return written, err
		}
		written = append(written, codexConfigRelPath)
	}
	// 5. Gemini CLI (.gemini/settings.json) when .gemini/ exists
	if dirExists(filepath.Join(repoRoot, ".gemini")) {
		geminiSettings := ".gemini/settings.json"
		if err := mergeJSONMCPServer(filepath.Join(repoRoot, filepath.FromSlash(geminiSettings)), "mcpServers", map[string]any{
			"command": "loup",
			"args":    []string{"mcp"},
		}, dryRun); err != nil {
			return written, err
		}
		written = append(written, geminiSettings)
	}
	return written, nil
}

func mergeJSONMCPServer(fullPath, parentKey string, serverDef map[string]any, dryRun bool) error {
	if dryRun {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(fullPath), 0o755); err != nil {
		return err
	}
	root := make(map[string]any)
	if raw, err := os.ReadFile(fullPath); err == nil && len(raw) > 0 {
		cleaned := stripJSONCComments(string(raw))
		if uErr := json.Unmarshal([]byte(cleaned), &root); uErr != nil {
			return uErr
		}
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	servers, _ := root[parentKey].(map[string]any)
	if servers == nil {
		servers = make(map[string]any)
	}
	servers["loup"] = serverDef
	root[parentKey] = servers
	encoded, err := json.MarshalIndent(root, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(fullPath, append(encoded, '\n'), 0o644)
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

// upsertCodexMCPSection surgically appends or replaces ONLY `[mcp_servers.loup]` in `.codex/config.toml`
// without ever round-tripping the user's TOML (preserving all comments and formatting!).
func upsertCodexMCPSection(fullPath string, dryRun bool) error {
	if dryRun {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(fullPath), 0o755); err != nil {
		return err
	}
	raw, err := os.ReadFile(fullPath)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	cleaned, _ := stripCodexMCPSection(string(raw))
	section := "[mcp_servers.loup]\ncommand = \"loup\"\nargs = [\"mcp\"]\n"
	out := strings.TrimRight(cleaned, "\r\n")
	if out != "" {
		out += "\n\n" + section
	} else {
		out = section
	}
	return os.WriteFile(fullPath, []byte(out), 0o644)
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
	for _, rel := range []string{claudeSkillRelPath, agentsSkillRelPath, cursorRuleRelPath} {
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

func hasLoupMCPConfig(repoRoot string) bool {
	for _, spec := range []struct {
		rel       string
		parentKey string
	}{
		{mcpConfigRelPath, "mcpServers"},
		{cursorMCPRelPath, "mcpServers"},
		{opencodeConfigRelPath, "mcp"},
	} {
		raw, err := os.ReadFile(filepath.Join(repoRoot, filepath.FromSlash(spec.rel)))
		if err != nil || len(raw) == 0 {
			continue
		}
		var root map[string]any
		if json.Unmarshal([]byte(stripJSONCComments(string(raw))), &root) != nil {
			continue
		}
		if servers, ok := root[spec.parentKey].(map[string]any); ok {
			if _, exists := servers["loup"]; exists {
				return true
			}
		}
	}
	if raw, err := os.ReadFile(filepath.Join(repoRoot, filepath.FromSlash(codexConfigRelPath))); err == nil {
		if strings.Contains(strings.ToLower(string(raw)), "[mcp_servers.loup]") {
			return true
		}
	}
	return false
}

func claudeSkillMD(hasMCP, hasCLITests bool) string {
	testLine := ""
	if hasCLITests {
		testLine = "- **Noisy tests/builds:** run `loup test` or `loup wrap -- <cmd>` for a 1-line PASS or clustered Repair Brief.\n"
	}
	if hasMCP {
		return `---
name: loup
description: On-demand blast radius, session diff context, domain glossary/invariants, and commit integrity checks.
---
# Loup Engineering Workflow

Keep using native file read and grep for routine lookups. Reach for Loup when you need deterministic graph/verification facts:

- **Before breaking or refactoring exported APIs:** call ` + "`loup_impact`" + ` (or ` + "`loup ctx --impact <file[#Symbol]>`" + `) to list all callers; use ` + "`loup_context`" + ` (` + "`diff: true`" + `) when resuming a branch.
` + testLine + `- **Commit integrity:** runs automatically on stop when hooks are active; call ` + "`loup_verify`" + ` (or ` + "`loup check --format agent`" + `) manually only for mid-task PR checks or ` + "`--fix`" + `.
- **Domain terms & invariants:** search via ` + "`loup_memory`" + ` or record scoped terms/invariants with ` + "`loup remember \"<rule>\" --kind term|invariant --for <path> --anchor <path#Symbol>`" + `.
`
	}
	return `---
name: loup
description: On-demand blast radius, session diff context, domain glossary/invariants, and commit integrity checks.
---
# Loup Engineering Workflow

Keep using native file read and grep for routine lookups. Reach for Loup when you need deterministic graph/verification facts:

- **Before breaking or refactoring exported APIs:** run ` + "`loup ctx --impact <file[#Symbol]>`" + ` to inspect callers, or ` + "`loup ctx --diff`" + ` when resuming a branch.
` + testLine + `- **Commit integrity:** runs automatically on stop when hooks are active; run ` + "`loup check --format agent`" + ` manually only for mid-task PR checks or ` + "`--fix`" + `.
- **Domain terms & invariants:** record scoped definitions/rules via ` + "`loup remember \"<rule>\" --kind term|invariant --for <path> --anchor <path#Symbol>`" + ` or ` + "`// loup:invariant: <text>`" + `.
`
}

func cursorRuleMDC(hasMCP, hasCLITests bool) string {
	testLine := ""
	if hasCLITests {
		testLine = "- Noisy tests/builds: `loup test` or `loup wrap -- <cmd>`.\n"
	}
	if hasMCP {
		return `---
description: Use Loup MCP/CLI on demand for blast radius before refactors, branch diff context, domain terms, and commit integrity.
alwaysApply: false
---
- Keep native file read/grep for routine lookups. Before breaking exported APIs call ` + "`loup_impact`" + ` (or ` + "`loup ctx --impact <file[#Symbol]>`" + `); use ` + "`loup_context`" + ` (` + "`diff: true`" + `) to resume a branch.
` + testLine + `- Integrity checks run automatically on stop; call ` + "`loup_verify`" + ` / ` + "`loup check --format agent`" + ` manually only for mid-task PR checks or ` + "`--fix`" + `. Record terms/invariants via ` + "`loup remember --kind term|invariant`" + `.
`
	}
	return `---
description: Use Loup CLI on demand for blast radius before refactors, branch diff context, domain terms, and commit integrity.
alwaysApply: false
---
- Keep native file read/grep for routine lookups. Before breaking exported APIs run ` + "`loup ctx --impact <file[#Symbol]>`" + `; use ` + "`loup ctx --diff`" + ` to resume a branch.
` + testLine + `- Integrity checks run automatically on stop; run ` + "`loup check --format agent`" + ` manually only for mid-task PR checks or ` + "`--fix`" + `. Record terms/invariants via ` + "`loup remember --kind term|invariant`" + `.
`
}
