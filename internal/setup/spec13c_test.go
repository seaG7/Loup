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
	// Existing Codex config with comments & user settings MUST survive!
	codexOrig := "# My custom codex settings\nmodel = \"o3\"\n\n[mcp_servers.other]\ncommand = \"other-mcp\"\n"
	_ = os.WriteFile(filepath.Join(dir, ".codex", "config.toml"), []byte(codexOrig), 0o644)

	written, err := InstallMCPConfigs(dir, false)
	if err != nil {
		t.Fatalf("InstallMCPConfigs: %v", err)
	}
	if len(written) != 4 {
		t.Fatalf("expected 4 MCP config files written, got %v", written)
	}

	// Verify OpenCode uses `mcp.loup` and Codex preserves comments + `[mcp_servers.other]`!
	ocRaw, _ := os.ReadFile(filepath.Join(dir, "opencode.json"))
	if !strings.Contains(string(ocRaw), `"mcp"`) || !strings.Contains(string(ocRaw), `"local"`) {
		t.Fatalf("unexpected opencode.json:\n%s", string(ocRaw))
	}
	codexAfter, _ := os.ReadFile(filepath.Join(dir, ".codex", "config.toml"))
	if !strings.Contains(string(codexAfter), "# My custom codex settings") ||
		!strings.Contains(string(codexAfter), "[mcp_servers.other]") ||
		!strings.Contains(string(codexAfter), "[mcp_servers.loup]") {
		t.Fatalf("codex config.toml missing preserved comments or loup section:\n%s", string(codexAfter))
	}

	// Uninstall surgically removes ONLY Loup's section, preserving user comments and sibling MCP server!
	removed := UninstallSkillAndMCP(dir)
	if len(removed) < 4 {
		t.Fatalf("expected all 4 MCP server entries removed, got %v", removed)
	}
	codexCleaned, _ := os.ReadFile(filepath.Join(dir, ".codex", "config.toml"))
	if strings.Contains(string(codexCleaned), "[mcp_servers.loup]") {
		t.Fatalf("UninstallSkillAndMCP left [mcp_servers.loup] in codex config:\n%s", string(codexCleaned))
	}
	if !strings.Contains(string(codexCleaned), "# My custom codex settings") || !strings.Contains(string(codexCleaned), "[mcp_servers.other]") {
		t.Fatalf("UninstallSkillAndMCP clobbered user codex config:\n%s", string(codexCleaned))
	}
}
