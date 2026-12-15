package setup

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSpec13C_MultiAgentMCPConfigsInstallAndSurgicalUninstall(t *testing.T) {
	dir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(dir, ".cursor"), 0o755)
	_ = os.MkdirAll(filepath.Join(dir, ".opencode"), 0o755)
	_ = os.MkdirAll(filepath.Join(dir, ".codex"), 0o755)
	// Existing Codex config with comments, inline-commented section header, & user settings MUST survive!
	codexOrig := "# My custom codex settings\nmodel = \"o3\"\n\n[mcp_servers.other] # sibling server\ncommand = \"other-mcp\"\n"
	_ = os.WriteFile(filepath.Join(dir, ".codex", "config.toml"), []byte(codexOrig), 0o644)

	// Without .claude/ or CLAUDE.md, InstallMCPConfigs must NOT pollute repo with root .mcp.json!
	written, err := InstallMCPConfigs(dir, false)
	if err != nil {
		t.Fatalf("InstallMCPConfigs: %v", err)
	}
	if len(written) != 3 {
		t.Fatalf("expected 3 MCP config files written (no .mcp.json without .claude/), got %v", written)
	}
	if _, err := os.Stat(filepath.Join(dir, ".mcp.json")); !os.IsNotExist(err) {
		t.Fatalf("expected .mcp.json NOT to be created in non-Claude repo")
	}

	// Once .claude/ exists, all 4 MCP configs are written!
	_ = os.MkdirAll(filepath.Join(dir, ".claude"), 0o755)
	written4, err := InstallMCPConfigs(dir, false)
	if err != nil {
		t.Fatalf("InstallMCPConfigs with .claude: %v", err)
	}
	if len(written4) != 4 {
		t.Fatalf("expected 4 MCP config files written with .claude/, got %v", written4)
	}

	// Verify OpenCode uses `mcp.loup` and Codex preserves comments + `[mcp_servers.other] # sibling server`!
	ocRaw, _ := os.ReadFile(filepath.Join(dir, "opencode.json"))
	if !strings.Contains(string(ocRaw), `"mcp"`) || !strings.Contains(string(ocRaw), `"local"`) {
		t.Fatalf("unexpected opencode.json:\n%s", string(ocRaw))
	}
	codexAfter, _ := os.ReadFile(filepath.Join(dir, ".codex", "config.toml"))
	if !strings.Contains(string(codexAfter), "# My custom codex settings") ||
		!strings.Contains(string(codexAfter), "[mcp_servers.other] # sibling server") ||
		!strings.Contains(string(codexAfter), "[mcp_servers.loup]") {
		t.Fatalf("codex config.toml missing preserved comments or loup section:\n%s", string(codexAfter))
	}

	// Uninstall surgically removes ONLY Loup's section, preserving user comments and sibling MCP server!
	// Put a section with inline comment right after [mcp_servers.loup] to prove stripCodexMCPSection preserves it.
	_ = os.WriteFile(filepath.Join(dir, ".codex", "config.toml"),
		append(codexAfter, []byte("\n[model] # keep me\nprovider = \"openai\"\n")...), 0o644)
	removed := UninstallSkillAndMCP(dir)
	if len(removed) < 4 {
		t.Fatalf("expected all 4 MCP server entries removed, got %v", removed)
	}
	codexCleaned, _ := os.ReadFile(filepath.Join(dir, ".codex", "config.toml"))
	if strings.Contains(string(codexCleaned), "[mcp_servers.loup]") {
		t.Fatalf("UninstallSkillAndMCP left [mcp_servers.loup] in codex config:\n%s", string(codexCleaned))
	}
	if !strings.Contains(string(codexCleaned), "# My custom codex settings") ||
		!strings.Contains(string(codexCleaned), "[mcp_servers.other] # sibling server") ||
		!strings.Contains(string(codexCleaned), "[model] # keep me") {
		t.Fatalf("UninstallSkillAndMCP clobbered user codex config:\n%s", string(codexCleaned))
	}
}
