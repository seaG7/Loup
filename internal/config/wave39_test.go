package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestWave39WorkspaceGoServiceJSONWorkspacesAndConfigHardening(t *testing.T) {
	// 1. Standard Go backend service (`cmd/server/` + `internal/` + `go.mod`) must NOT be classified as cli-bot!
	dir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(dir, "cmd", "server"), 0o755)
	_ = os.MkdirAll(filepath.Join(dir, "internal", "api"), 0o755)
	_ = os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/svc\n\ngo 1.24\n"), 0o644)
	topo := DiscoverWorkspace(dir)
	if topo.Kind != ArchetypeBackend {
		t.Fatalf("expected Go cmd/server repo to be ArchetypeBackend, got %q", topo.Kind)
	}

	// 2. JSON-parsed package.json workspaces (comment/string mentioning workspaces in description must NOT trigger monorepo!)
	dir2 := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir2, "package.json"), []byte(`{"name":"app","description":"manages \"workspaces\" cleanly"}`), 0o644)
	if hasWorkspaceRootMarker(dir2) {
		t.Errorf("description mentioning workspaces must NOT trigger hasWorkspaceRootMarker")
	}
	_ = os.WriteFile(filepath.Join(dir2, "package.json"), []byte(`{"name":"mono","workspaces":["packages/*"]}`), 0o644)
	if !hasWorkspaceRootMarker(dir2) {
		t.Errorf("real package.json workspaces array must trigger hasWorkspaceRootMarker")
	}

	// 3. Config Validate catches negative StartupTokenBudget and traversal in Scopes[*].Paths / ProtectedConfigs
	cfg := Default()
	cfg.Docs.StartupTokenBudget = -10
	if err := cfg.Validate(); err == nil {
		t.Errorf("expected Validate error for negative startup_token_budget")
	}
	cfg = Default()
	cfg.Verify.ProtectedConfigs = []string{"../evil.toml"}
	if err := cfg.Validate(); err == nil {
		t.Errorf("expected Validate error for traversal in verify.protected_configs")
	}

	// 4. ApplyLocalOverrides: case-insensitive profile + cannot disable committed analytics.enabled / jit_context!
	cacheDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(cacheDir, "local.toml"), []byte("[analytics]\nenabled = false\n[hooks]\nprofile = \"FULL\"\njit_context = false\n"), 0o644)
	cfg = Default()
	cfg.Analytics.Enabled = true
	cfg.Hooks.Profile = "standard"
	cfg.Hooks.JITContext = true
	ApplyLocalOverrides(&cfg, cacheDir)
	if !cfg.Analytics.Enabled {
		t.Errorf("local.toml must NOT disable committed analytics.enabled=true")
	}
	if !cfg.Hooks.JITContext {
		t.Errorf("local.toml must NOT disable committed hooks.jit_context=true")
	}
	if cfg.Hooks.Profile != "full" {
		t.Errorf("expected case-insensitive hooks.profile=\"FULL\" to upgrade to \"full\", got %q", cfg.Hooks.Profile)
	}
}
