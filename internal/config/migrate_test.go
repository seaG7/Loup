package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestMigrateConfigBytes_StripsAllDeprecatedPreservesCommentsAndValidKeys(t *testing.T) {
	legacy := `# Project Loup config
version = 1
offline = false
docs.sync_agent_rules = "auto"

[git]
default_branch = "main"

[docs]
sources = ["README.md"]
kb_dirs = ["docs/kb"]
output_mode = "ephemeral"
tier2_docs_mode = "auto"
startup_token_budget = 150

[verify]
mode = "auto"
profile = "product"
blockers = "strict"
mutate_on_release = true
auto_mutate_high_risk = true
builtin_taint = true
mutate_cmd = "go test ./..."
design_system_path = "DESIGN.md"
packs = [
  "ui-slop",
  "code-slop-strict",
  "copy-slop",
]

[view]
output_dir = "docs/loup"
max_nodes = 15
max_edges = 28

[hooks]
profile = "minimal"
auto_wrap = true
auto_wrap_git = true
jit_context = true
jit_design_capsule = true

[search]
embed_url = "http://localhost:11434"
embed_model = "nomic-embed-text"

[design]
strict = true

[domains."internal/core"]
summary = """
Handles core logic.
[design]
Not a real section header!
"""
`
	res, err := MigrateConfigBytes([]byte(legacy))
	if err != nil {
		t.Fatalf("MigrateConfigBytes failed: %v", err)
	}
	if !res.Changed {
		t.Fatalf("expected Changed=true")
	}
	out := string(res.Output)
	for _, forbidden := range []string{
		"output_mode", "sync_agent_rules", "tier2_docs_mode",
		"blockers =", "mutate_on_release", "auto_mutate_high_risk",
		"builtin_taint", "mutate_cmd", "design_system_path",
		"ui-slop", "copy-slop", "output_dir", "jit_design_capsule", "auto_wrap_git",
		"[search]", "embed_url",
	} {
		if strings.Contains(out, forbidden) {
			t.Errorf("deprecated token %q survived migration:\n%s", forbidden, out)
		}
	}
	for _, kept := range []string{
		"# Project Loup config",
		`default_branch = "main"`,
		`packs = ["code-slop-strict"]`,
		`auto_wrap = true`,
		`Not a real section header!`,
	} {
		if !strings.Contains(out, kept) {
			t.Errorf("expected valid content %q to be preserved:\n%s", kept, out)
		}
	}

	// Verify migrated loup.toml loads cleanly via strict config.Load
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, DefaultFileName), res.Output, 0o644); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(dir)
	if err != nil {
		t.Fatalf("strict Load after migration failed: %v\n%s", err, out)
	}
	if len(loaded.Verify.Packs) != 1 || loaded.Verify.Packs[0] != "code-slop-strict" {
		t.Fatalf("expected packs=[code-slop-strict], got %v", loaded.Verify.Packs)
	}

	// Idempotency: second run must be a strict no-op
	res2, err := MigrateConfigBytes(res.Output)
	if err != nil {
		t.Fatalf("second MigrateConfigBytes failed: %v", err)
	}
	if res2.Changed {
		t.Fatalf("expected second migration to be no-op, got removed=%v", res2.Removed)
	}
}

func TestMigrateLocalOverridesBytes_DropsEmptyDocsSectionAndDeprecatedKeys(t *testing.T) {
	legacyLocal := `# Loup local-only UX overrides.
[docs]
output_mode = "ephemeral"

[hooks]
profile = "minimal"
auto_wrap = true
auto_wrap_git = false
jit_context = true
jit_design_capsule = false

[search]
embed_model = "foo"
`
	res, err := MigrateLocalOverridesBytes([]byte(legacyLocal))
	if err != nil {
		t.Fatalf("MigrateLocalOverridesBytes failed: %v", err)
	}
	if !res.Changed {
		t.Fatalf("expected Changed=true")
	}
	out := string(res.Output)
	if strings.Contains(out, "[docs]") || strings.Contains(out, "output_mode") || strings.Contains(out, "[search]") || strings.Contains(out, "auto_wrap_git") || strings.Contains(out, "jit_design_capsule") {
		t.Fatalf("deprecated sections/keys survived local.toml migration:\n%s", out)
	}
	if !strings.Contains(out, `auto_wrap = true`) || !strings.Contains(out, `# Loup local-only UX overrides.`) {
		t.Fatalf("expected valid keys & comments preserved:\n%s", out)
	}

	// Idempotent second pass
	res2, err := MigrateLocalOverridesBytes(res.Output)
	if err != nil || res2.Changed {
		t.Fatalf("expected idempotent second pass, err=%v changed=%v removed=%v", err, res2.Changed, res2.Removed)
	}
}

func TestMigrateLocalOverridesBytes_RejectsDisallowedSecurityKeys(t *testing.T) {
	badLocal := `[docs]
output_mode = "ephemeral"

[verify]
mode = "fast"
`
	if _, err := MigrateLocalOverridesBytes([]byte(badLocal)); err == nil {
		t.Fatalf("expected validation error when disallowed [verify] section is present")
	}
}

func TestMigrateConfigBytes_DottedPacksOrphanStorageAndLoadForUpgrade(t *testing.T) {
	legacy := `version = 1
verify.packs = ["ui-slop", "code-slop-strict"]
analytics.storage = "orphan-branch"
docs.output_mode = "ephemeral"

[hooks]
profile = "full"

[domains."internal/a"]
summary = """
Line 1


Line 4 after double blank inside multiline string
"""
`
	res, err := MigrateConfigBytes([]byte(legacy))
	if err != nil {
		t.Fatalf("MigrateConfigBytes failed: %v", err)
	}
	out := string(res.Output)
	if !strings.Contains(out, `verify.packs = ["code-slop-strict"]`) {
		t.Errorf("expected dotted verify.packs preserved & cleaned:\n%s", out)
	}
	if !strings.Contains(out, `analytics.storage = "local"`) {
		t.Errorf("expected orphan-branch migrated to local:\n%s", out)
	}
	if !strings.Contains(out, "Line 1\n\n\nLine 4") {
		t.Errorf("double blank lines inside multiline string were collapsed:\n%s", out)
	}

	dir := t.TempDir()
	tomlPath := filepath.Join(dir, DefaultFileName)
	if err := os.WriteFile(tomlPath, []byte(legacy), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, migratedInMem, err := LoadForUpgrade(dir)
	if err != nil {
		t.Fatalf("LoadForUpgrade failed on legacy loup.toml: %v", err)
	}
	if !migratedInMem || cfg.Hooks.Profile != "full" {
		t.Fatalf("expected migratedInMemory=true & profile=full, got migrated=%v profile=%q", migratedInMem, cfg.Hooks.Profile)
	}
	// Verify LoadForUpgrade made 0 disk writes!
	afterRaw, _ := os.ReadFile(tomlPath)
	if string(afterRaw) != legacy {
		t.Fatalf("LoadForUpgrade mutated loup.toml on disk!")
	}
}
