package setup

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSpec13C_LegacyMCPConfigsSurgicalUninstall(t *testing.T) {
	dir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(dir, ".cursor"), 0o755)
	_ = os.MkdirAll(filepath.Join(dir, ".codex"), 0o755)
	_ = os.MkdirAll(filepath.Join(dir, ".claude"), 0o755)

	// Pre-existing legacy Loup MCP entries alongside user servers & comments MUST be cleanly stripped on uninstall!
	_ = os.WriteFile(filepath.Join(dir, ".mcp.json"), []byte(`{"mcpServers":{"loup":{"command":"loup","args":["mcp"]},"other":{"command":"other"}}}`), 0o644)
	_ = os.WriteFile(filepath.Join(dir, ".cursor", "mcp.json"), []byte(`{"mcpServers":{"loup":{"command":"loup","args":["mcp"]}}}`), 0o644)
	codexOrig := "# My custom codex settings\nmodel = \"o3\"\n\n[mcp_servers.other] # sibling server\ncommand = \"other-mcp\"\n\n[mcp_servers.loup]\ncommand = \"loup\"\nargs = [\"mcp\"]\n\n[model] # keep me\nprovider = \"openai\"\n"
	_ = os.WriteFile(filepath.Join(dir, ".codex", "config.toml"), []byte(codexOrig), 0o644)

	removed := UninstallSkillAndMCP(dir)
	if len(removed) < 3 {
		t.Fatalf("expected all 3 legacy MCP server entries removed, got %v", removed)
	}
	mcpAfter, _ := os.ReadFile(filepath.Join(dir, ".mcp.json"))
	if strings.Contains(string(mcpAfter), "loup") || !strings.Contains(string(mcpAfter), "other") {
		t.Fatalf(".mcp.json uninstall broke sibling server:\n%s", string(mcpAfter))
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
