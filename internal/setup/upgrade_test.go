package setup

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestUpgradeRepo_FullMigrationAndIdempotency(t *testing.T) {
	repoDir := t.TempDir()
	cacheDir := filepath.Join(repoDir, ".git", "loup")
	_ = os.MkdirAll(cacheDir, 0o755)

	// 1. Legacy loup.toml + local.toml
	_ = os.WriteFile(filepath.Join(repoDir, "loup.toml"), []byte("version = 1\n[docs]\noutput_mode = \"ephemeral\"\n[verify]\nbuiltin_taint = true\npacks = [\"ui-slop\", \"code-slop-strict\"]\n"), 0o644)
	_ = os.WriteFile(filepath.Join(cacheDir, "local.toml"), []byte("[docs]\noutput_mode = \"ephemeral\"\n\n[hooks]\nprofile = \"minimal\"\nauto_wrap = true\n"), 0o644)

	// 2. Legacy MCP configs (with sibling server preserved!)
	_ = os.WriteFile(filepath.Join(repoDir, ".mcp.json"), []byte(`{"mcpServers":{"loup":{"command":"loup","args":["mcp"]},"postgres":{"command":"pg-mcp"}}}`), 0o644)
	_ = os.MkdirAll(filepath.Join(repoDir, ".codex"), 0o755)
	_ = os.WriteFile(filepath.Join(repoDir, ".codex", "config.toml"), []byte("[mcp_servers.loup]\ncommand = \"loup\"\n\n[mcp_servers.other]\ncommand = \"other\"\n"), 0o644)

	// 3. Stale Loup skill (referencing deleted `loup remember`) + custom skill (must NOT be touched)
	oldSkill := "---\nname: loup\ndescription: On-demand blast radius, session diff context.\n---\n# Loup Engineering Workflow\n\nKeep using native file read and grep for routine lookups.\n- `loup remember \"rule\"`\n"
	_ = os.MkdirAll(filepath.Join(repoDir, ".claude", "skills", "loup"), 0o755)
	_ = os.WriteFile(filepath.Join(repoDir, ".claude", "skills", "loup", "SKILL.md"), []byte(oldSkill), 0o644)
	customRule := "# Loup\n## Custom\nMy custom team workflow\n"
	_ = os.MkdirAll(filepath.Join(repoDir, ".clinerules"), 0o755)
	_ = os.WriteFile(filepath.Join(repoDir, ".clinerules", "loup.md"), []byte(customRule), 0o644)

	// 4. Stale AGENTS.md pointer block
	_ = os.WriteFile(filepath.Join(repoDir, "AGENTS.md"), []byte("# My Repo\n\n<!-- loup:context-pointer -->\nRead docs/loup/OVERVIEW.md and run loup remember.\n<!-- /loup:context-pointer -->\n\nUser footer.\n"), 0o644)

	// 5. Outdated Loup-managed GitHub workflow (preserves branch & version!)
	oldWF := `name: Loup Commit Integrity
on:
  push:
    branches: [develop]
  pull_request:
    types: [opened, synchronize]
jobs:
  loup-gate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/cache@v4
        with:
          path: .git/loup
          key: old
      - uses: seaG7/Loup/action@main
        with:
          version: "v0.3.0"
          args: "ci"
`
	_ = os.MkdirAll(filepath.Join(repoDir, ".github", "workflows"), 0o755)
	_ = os.WriteFile(filepath.Join(repoDir, ".github", "workflows", "loup-check.yml"), []byte(oldWF), 0o644)

	// 6. Legacy .loup/.manifest.json + orphaned .gitattributes line
	_ = os.MkdirAll(filepath.Join(repoDir, ".loup"), 0o755)
	_ = os.WriteFile(filepath.Join(repoDir, ".loup", ".manifest.json"), []byte(`{"created_files":["loup.toml"]}`), 0o644)
	_ = os.WriteFile(filepath.Join(repoDir, ".gitattributes"), []byte("*.sh text eol=lf\ndocs/loup/** linguist-generated=true\n"), 0o644)

	// 7. Obsolete cache files + precious telemetry (runs.jsonl MUST survive!)
	_ = os.WriteFile(filepath.Join(cacheDir, "design-profile.json"), []byte("{}"), 0o644)
	_ = os.WriteFile(filepath.Join(cacheDir, "search.cbor.zst"), []byte("old"), 0o644)
	_ = os.WriteFile(filepath.Join(cacheDir, "read-symmap.json"), []byte("{}"), 0o644)
	_ = os.WriteFile(filepath.Join(cacheDir, "runs.jsonl"), []byte(`{"passed":true}`+"\n"), 0o644)

	// Dry-run: strictly zero writes!
	dryRep, err := UpgradeRepo(UpgradeOptions{
		RepoRoot:                  repoDir,
		CacheDir:                  cacheDir,
		IncludeTracked:            true,
		IncludeStaleSessionCaches: true,
		DryRun:                    true,
	})
	if err != nil {
		t.Fatalf("dry-run UpgradeRepo failed: %v", err)
	}
	if !dryRep.HasChanges() || len(dryRep.Migrated) < 3 || len(dryRep.Removed) < 2 || len(dryRep.Updated) < 3 || len(dryRep.Cleaned) < 4 {
		t.Fatalf("unexpected dry-run report: %+v", dryRep)
	}
	if _, err := os.Stat(filepath.Join(cacheDir, "design-profile.json")); err != nil {
		t.Fatalf("dry-run modified cache dir!")
	}

	// Real apply
	rep, err := UpgradeRepo(UpgradeOptions{
		RepoRoot:                  repoDir,
		CacheDir:                  cacheDir,
		IncludeTracked:            true,
		IncludeStaleSessionCaches: true,
		DryRun:                    false,
	})
	if err != nil {
		t.Fatalf("UpgradeRepo failed: %v", err)
	}
	if !rep.HasChanges() {
		t.Fatalf("expected changes, got %+v", rep)
	}

	// Verify MCP cleanup preserved sibling servers
	mcpRaw, _ := os.ReadFile(filepath.Join(repoDir, ".mcp.json"))
	if strings.Contains(string(mcpRaw), `"loup"`) || !strings.Contains(string(mcpRaw), `"postgres"`) {
		t.Errorf("unexpected .mcp.json: %s", string(mcpRaw))
	}
	codexRaw, _ := os.ReadFile(filepath.Join(repoDir, ".codex", "config.toml"))
	if strings.Contains(string(codexRaw), "mcp_servers.loup") || !strings.Contains(string(codexRaw), "mcp_servers.other") {
		t.Errorf("unexpected .codex/config.toml: %s", string(codexRaw))
	}
	// Verify skill refreshed without `loup remember`, custom rule untouched!
	skRaw, _ := os.ReadFile(filepath.Join(repoDir, ".claude", "skills", "loup", "SKILL.md"))
	if strings.Contains(string(skRaw), "loup remember") || !strings.Contains(string(skRaw), "loup kb add") {
		t.Errorf("skill was not upgraded: %s", string(skRaw))
	}
	clRaw, _ := os.ReadFile(filepath.Join(repoDir, ".clinerules", "loup.md"))
	if string(clRaw) != customRule {
		t.Errorf("custom rule was clobbered: %s", string(clRaw))
	}
	// Verify AGENTS.md pointer upgraded while preserving prose
	agRaw, _ := os.ReadFile(filepath.Join(repoDir, "AGENTS.md"))
	if strings.Contains(string(agRaw), "docs/loup/OVERVIEW.md") || !strings.Contains(string(agRaw), "User footer.") {
		t.Errorf("unexpected AGENTS.md: %s", string(agRaw))
	}
	// Verify workflow upgraded while preserving branch `develop` and version `v0.3.0`!
	wfRaw, _ := os.ReadFile(filepath.Join(repoDir, ".github", "workflows", "loup-check.yml"))
	if strings.Contains(string(wfRaw), "path: .git/loup") || !strings.Contains(string(wfRaw), "actions/cache/restore@v4") ||
		!strings.Contains(string(wfRaw), "branches: [develop]") || !strings.Contains(string(wfRaw), `version: "v0.3.0"`) {
		t.Errorf("unexpected upgraded workflow:\n%s", string(wfRaw))
	}
	// Verify legacy manifest migrated & removed
	if _, err := os.Stat(filepath.Join(repoDir, ".loup", ".manifest.json")); !os.IsNotExist(err) {
		t.Errorf("expected .loup/.manifest.json removed")
	}
	if _, err := os.Stat(filepath.Join(cacheDir, "team-manifest.json")); err != nil {
		t.Errorf("expected team-manifest.json migrated: %v", err)
	}
	// Verify orphaned .gitattributes line removed, user line kept
	gaRaw, _ := os.ReadFile(filepath.Join(repoDir, ".gitattributes"))
	if strings.Contains(string(gaRaw), "docs/loup/**") || !strings.Contains(string(gaRaw), "*.sh text eol=lf") {
		t.Errorf("unexpected .gitattributes: %s", string(gaRaw))
	}
	// Verify obsolete caches removed & runs.jsonl preserved!
	for _, ob := range []string{"design-profile.json", "search.cbor.zst", "read-symmap.json"} {
		if _, err := os.Stat(filepath.Join(cacheDir, ob)); !os.IsNotExist(err) {
			t.Errorf("expected obsolete cache %s removed", ob)
		}
	}
	if _, err := os.Stat(filepath.Join(cacheDir, "runs.jsonl")); err != nil {
		t.Errorf("runs.jsonl must NEVER be removed!")
	}

	// Idempotency: second run must report 0 changes!
	rep2, err := UpgradeRepo(UpgradeOptions{
		RepoRoot:                  repoDir,
		CacheDir:                  cacheDir,
		IncludeTracked:            true,
		IncludeStaleSessionCaches: true,
		DryRun:                    false,
	})
	if err != nil {
		t.Fatalf("second UpgradeRepo failed: %v", err)
	}
	if rep2.HasChanges() {
		t.Fatalf("expected second UpgradeRepo to be strictly idempotent, got %+v", rep2)
	}
}

func TestUpgradeRepo_PreservesCustomWorkflowAndMultiBranch(t *testing.T) {
	// 1. Custom workflow with uncommented codeql-action / LOUP_ALLOW_ADAPTERS must NEVER be overwritten!
	repoDir := t.TempDir()
	customWF := `name: Loup Commit Integrity
on:
  push:
    branches: [main]
jobs:
  loup-gate:
    runs-on: ubuntu-latest
    env:
      LOUP_ALLOW_ADAPTERS: "1"
    steps:
      - uses: actions/cache@v4
        with:
          path: .git/loup
      - uses: seaG7/Loup/action@main
        with:
          args: "ci --adapters"
`
	wfPath := filepath.Join(repoDir, ".github", "workflows", "loup-check.yml")
	_ = os.MkdirAll(filepath.Dir(wfPath), 0o755)
	_ = os.WriteFile(wfPath, []byte(customWF), 0o644)

	rep, err := UpgradeRepo(UpgradeOptions{RepoRoot: repoDir, IncludeTracked: true})
	if err != nil {
		t.Fatalf("UpgradeRepo: %v", err)
	}
	if len(rep.Updated) != 0 || len(rep.Skipped) != 1 {
		t.Fatalf("expected customized workflow skipped without overwrite, got updated=%v skipped=%v", rep.Updated, rep.Skipped)
	}
	after, _ := os.ReadFile(wfPath)
	if string(after) != customWF {
		t.Fatalf("customized workflow was modified!")
	}

	// 2. Standard workflow with multi-branch list `[main, release]` preserves exact branch list!
	repoDir2 := t.TempDir()
	multiWF := `name: Loup Commit Integrity
on:
  push:
    branches: [main, release]
  pull_request:
    types: [opened, synchronize]
jobs:
  loup-gate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/cache@v4
        with:
          path: .git/loup
      - uses: seaG7/Loup/action@main
        with:
          version: "v0.3.0"
          args: "ci"
`
	wfPath2 := filepath.Join(repoDir2, ".github", "workflows", "loup-check.yml")
	_ = os.MkdirAll(filepath.Dir(wfPath2), 0o755)
	_ = os.WriteFile(wfPath2, []byte(multiWF), 0o644)
	if _, err := UpgradeRepo(UpgradeOptions{RepoRoot: repoDir2, IncludeTracked: true}); err != nil {
		t.Fatalf("UpgradeRepo multi-branch: %v", err)
	}
	upgraded2, _ := os.ReadFile(wfPath2)
	if !strings.Contains(string(upgraded2), "branches: [main, release]") {
		t.Errorf("multi-branch list was corrupted:\n%s", string(upgraded2))
	}

	// 3. JSONC MCP config with trailing comma is cleaned cleanly!
	_ = os.WriteFile(filepath.Join(repoDir2, ".mcp.json"), []byte("{\n  \"mcpServers\": {\n    \"loup\": {\"command\": \"loup\"},\n    \"pg\": {\"command\": \"pg-mcp\"},\n  },\n}\n"), 0o644)
	rep3, err := UpgradeRepo(UpgradeOptions{RepoRoot: repoDir2, IncludeTracked: true})
	if err != nil {
		t.Fatalf("UpgradeRepo JSONC MCP: %v", err)
	}
	if len(rep3.Removed) != 1 {
		t.Fatalf("expected JSONC trailing-comma MCP entry removed, got %+v", rep3)
	}
}
