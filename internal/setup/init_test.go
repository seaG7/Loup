package setup

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/seaG7/Loup/internal/config"
)

func TestInitDryRunApplyAndCleanUninstall(t *testing.T) {
	dir := t.TempDir()
	cacheDir := filepath.Join(dir, ".git", "loup")
	if err := os.MkdirAll(cacheDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/app\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cacheDir, "runs.jsonl"), []byte(`{"v":1}`+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Dry run writes nothing
	plan, err := PlanAndApplyInit(dir, InitOptions{CI: "github", DryRun: true})
	if err != nil {
		t.Fatalf("dry-run init failed: %v", err)
	}
	if len(plan.DetectedStack) == 0 || plan.DetectedStack[0] != "go" {
		t.Errorf("expected go detected, got %v", plan.DetectedStack)
	}
	if _, err := os.Stat(filepath.Join(dir, "loup.toml")); !os.IsNotExist(err) {
		t.Fatalf("dry-run must not write loup.toml")
	}

	// Apply init (default must NOT create AGENTS.md from scratch!)
	if _, err := PlanAndApplyInit(dir, InitOptions{CI: "github"}); err != nil {
		t.Fatalf("apply init failed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "AGENTS.md")); !os.IsNotExist(err) {
		t.Fatalf("default init must not auto-create AGENTS.md when absent")
	}

	// Opt-in WriteAgents creates compact <=4-line marked pointer
	if _, err := PlanAndApplyInit(dir, InitOptions{CI: "github", WriteAgents: true}); err != nil {
		t.Fatalf("apply init --write-agents failed: %v", err)
	}
	agentsRaw, err := os.ReadFile(filepath.Join(dir, "AGENTS.md"))
	if err != nil {
		t.Fatalf("expected AGENTS.md pointer created with WriteAgents: %v", err)
	}
	// Verify zero procedural rules added: compact 3-line marked pointer only!
	if strings.Count(string(agentsRaw), "\n") > 4 {
		t.Errorf("AGENTS.md pointer too verbose:\n%s", string(agentsRaw))
	}

	// Uninstall WITHOUT --purge must preserve runs.jsonl and loup.toml
	if _, err := Uninstall(dir, cacheDir, false); err != nil {
		t.Fatalf("uninstall failed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(cacheDir, "runs.jsonl")); err != nil {
		t.Fatalf("uninstall without --purge must preserve runs.jsonl!")
	}
	if _, err := os.Stat(filepath.Join(dir, ".github", "workflows", "loup-check.yml")); !os.IsNotExist(err) {
		t.Fatalf("expected workflow removed on uninstall")
	}

	// Uninstall WITH --purge cleans everything
	if _, err := Uninstall(dir, cacheDir, true); err != nil {
		t.Fatalf("purge uninstall failed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "loup.toml")); !os.IsNotExist(err) {
		t.Fatalf("expected loup.toml removed on --purge")
	}
	if _, err := os.Stat(filepath.Join(dir, ".gitattributes")); !os.IsNotExist(err) {
		t.Fatalf("expected .gitattributes removed when only loup line existed")
	}
}

func TestDoctorTSConfigStrictNoFPOnCommentOrFalse(t *testing.T) {
	dir := t.TempDir()
	tsCfg := `{
  "compilerOptions": {
    // "strict": true,
    "strict": false,
    "esModuleInterop": true
  }
}`
	if err := os.WriteFile(filepath.Join(dir, "tsconfig.json"), []byte(tsCfg), 0o644); err != nil {
		t.Fatal(err)
	}
	items := RunDoctor(dir, defaultCfgForTest(), nil)
	for _, it := range items {
		if it.Check == "ts_strict" && it.Status != "GAP" {
			t.Fatalf("expected ts_strict GAP on commented/false strict, got %+v", it)
		}
	}

	// Next.js/Vite tsconfig with `"@/*"` and `"src/**/*"` MUST NOT eat `"strict": true`!
	nextCfg := `{
  "compilerOptions": {
    "paths": { "@/*": ["./src/*"] },
    "strict": true
  },
  "include": ["src/**/*"]
}`
	if err := os.WriteFile(filepath.Join(dir, "tsconfig.json"), []byte(nextCfg), 0o644); err != nil {
		t.Fatal(err)
	}
	items2 := RunDoctor(dir, defaultCfgForTest(), nil)
	for _, it := range items2 {
		if it.Check == "ts_strict" && it.Status != "PASS" {
			t.Fatalf("expected ts_strict PASS on tsconfig with @/* and src/**/*, got %+v", it)
		}
	}

	// Turborepo/Nx monorepo pattern: root tsconfig.json extends ./tsconfig.base.json where strict: true lives!
	monoDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(monoDir, "tsconfig.json"), []byte(`{"extends": "./tsconfig.base.json", "files": []}`), 0o644)
	_ = os.WriteFile(filepath.Join(monoDir, "tsconfig.base.json"), []byte(`{"compilerOptions": {"strict": true}}`), 0o644)
	items3 := RunDoctor(monoDir, defaultCfgForTest(), nil)
	for _, it := range items3 {
		if it.Check == "ts_strict" && it.Status != "PASS" {
			t.Fatalf("expected ts_strict PASS via extends ./tsconfig.base.json, got %+v", it)
		}
	}
}

func defaultCfgForTest() config.Config {
	return config.Default()
}

func TestWave9InitClaudeMDTemplateAndDoctorHooks(t *testing.T) {
	dir := t.TempDir()
	cacheDir := filepath.Join(dir, ".git", "loup")
	_ = os.MkdirAll(cacheDir, 0o755)
	_ = os.MkdirAll(filepath.Join(dir, ".claude"), 0o755)
	_ = os.WriteFile(filepath.Join(dir, "CLAUDE.md"), []byte("# Existing Claude Notes\n"), 0o644)

	agents := DetectAgentDirs(dir)
	if len(agents) != 1 || agents[0] != "claude" {
		t.Fatalf("expected DetectAgentDirs to find [claude], got %v", agents)
	}

	// Doctor flags missing Loup hooks when .claude/ exists without hooks
	docBefore := RunDoctor(dir, defaultCfgForTest(), nil)
	foundGap := false
	for _, it := range docBefore {
		if it.Check == "agent_hooks" && it.Status == "GAP" {
			foundGap = true
		}
	}
	if !foundGap {
		t.Fatalf("expected agent_hooks GAP when .claude/ exists without Loup hooks, got %+v", docBefore)
	}

	// Init patches CLAUDE.md with CLI pointer, writes Wave 12 ephemeral defaults in loup.toml, and wires single-step `loup ci`!
	if _, err := PlanAndApplyInit(dir, InitOptions{CI: "github"}); err != nil {
		t.Fatal(err)
	}
	claudeRaw, _ := os.ReadFile(filepath.Join(dir, "CLAUDE.md"))
	if !strings.Contains(string(claudeRaw), "loup ctx") || !strings.Contains(string(claudeRaw), "# Existing Claude Notes") {
		t.Fatalf("CLAUDE.md was not patched non-destructively:\n%s", string(claudeRaw))
	}
	tomlRaw, _ := os.ReadFile(filepath.Join(dir, "loup.toml"))
	if !strings.Contains(string(tomlRaw), `startup_token_budget = 150`) || !strings.Contains(string(tomlRaw), "auto_wrap = false") || !strings.Contains(string(tomlRaw), "kb_dirs") {
		t.Fatalf("loup.toml template out of date:\n%s", string(tomlRaw))
	}
	ciRaw, _ := os.ReadFile(filepath.Join(dir, ".github", "workflows", "loup-check.yml"))
	if !strings.Contains(string(ciRaw), `args: "ci"`) {
		t.Fatalf("GitHub workflow template should use single-step `args: \"ci\"`:\n%s", string(ciRaw))
	}

	// Uninstall strips marked block from CLAUDE.md while preserving user text!
	if _, err := Uninstall(dir, cacheDir, false); err != nil {
		t.Fatal(err)
	}
	claudeAfter, _ := os.ReadFile(filepath.Join(dir, "CLAUDE.md"))
	if strings.Contains(string(claudeAfter), "loup ctx") || !strings.Contains(string(claudeAfter), "# Existing Claude Notes") {
		t.Fatalf("Uninstall failed to cleanly strip Loup block from CLAUDE.md:\n%s", string(claudeAfter))
	}
}
