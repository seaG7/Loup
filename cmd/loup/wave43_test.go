package main

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/seaG7/Loup/internal/model"
	"github.com/seaG7/Loup/internal/setup"
)

func TestWave43_AllCanonicalCommandsHelpExitsZero(t *testing.T) {
	cmds := []string{
		"init", "doctor", "check", "ci", "ctx", "test",
		"wrap", "map", "review", "stats", "kb", "hook",
	}
	ctx := context.Background()
	for _, cmd := range cmds {
		if code := run(ctx, []string{cmd, "--help"}); code != model.ExitOK {
			t.Errorf("`loup %s --help` exited %d, want %d", cmd, code, model.ExitOK)
		}
		if code := run(ctx, []string{"help", cmd}); code != model.ExitOK {
			t.Errorf("`loup help %s` exited %d, want %d", cmd, code, model.ExitOK)
		}
	}
	// Nested subcommand dispatchers must also exit 0 on --help!
	for _, args := range [][]string{
		{"check", "rule", "--help"},
		{"check", "rule", "test", "--help"},
		{"check", "rule", "pack", "--help"},
		{"check", "rule", "pack", "show", "--help"},
		{"check", "rule", "pack", "eject", "--help"},
		{"check", "baseline", "--help"},
		{"kb", "handoff", "--help"},
		{"kb", "forget", "--help"},
		{"kb", "reverify", "--help"},
		{"stats", "merge", "--help"},
		{"hook", "install", "--help"},
		{"hook", "pre", "--help"},
		{"hook", "stop", "--help"},
	} {
		if code := run(ctx, args); code != model.ExitOK {
			t.Errorf("`loup %s` exited %d, want %d", strings.Join(args, " "), code, model.ExitOK)
		}
	}
}

func TestWave43_InitUninstallDryRunWritesZeroAndPurgeGuard(t *testing.T) {
	dir := t.TempDir()
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	runGit("init", "-q")
	runGit("config", "user.email", "test@example.com")
	runGit("config", "user.name", "Test")
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte("package main\nfunc main() {}\n"), 0o644); err != nil {
		t.Fatalf("write main.go: %v", err)
	}
	runGit("add", "main.go")
	runGit("commit", "-q", "-m", "init")

	// Seed a local skill file + local hook file to verify --uninstall --dry-run does NOT delete them!
	skillPath := filepath.Join(dir, ".agents", "skills", "loup", "SKILL.md")
	if err := os.MkdirAll(filepath.Dir(skillPath), 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(skillPath, []byte("---\nname: loup\ndescription: On-demand blast radius\n---\nold legacy loup-mcp content\n"), 0o644); err != nil {
		t.Fatalf("write skill: %v", err)
	}

	origWD, _ := os.Getwd()
	if err := os.Chdir(dir); err != nil {
		t.Fatalf("chdir: %v", err)
	}
	t.Cleanup(func() { _ = os.Chdir(origWD) })

	// 1. --purge without --uninstall MUST fail with ExitRuntimeError!
	if code := run(context.Background(), []string{"init", "--purge"}); code != model.ExitRuntimeError {
		t.Fatalf("expected `loup init --purge` without --uninstall to exit %d, got %d", model.ExitRuntimeError, code)
	}

	// 2. --uninstall --dry-run MUST exit 0 and leave files untouched!
	if code := run(context.Background(), []string{"init", "--uninstall", "--dry-run"}); code != model.ExitOK {
		t.Fatalf("expected `loup init --uninstall --dry-run` to exit 0, got %d", code)
	}
	if _, err := os.Stat(skillPath); err != nil {
		t.Fatalf("--uninstall --dry-run must NOT delete %s: %v", skillPath, err)
	}

	// 3. RefreshManagedSkills updates stale Loup-managed skill but preserves user-customized skills mentioning `loup check`!
	refreshed, err := setup.RefreshManagedSkills(dir, false)
	if err != nil {
		t.Fatalf("RefreshManagedSkills: %v", err)
	}
	if len(refreshed) != 1 || refreshed[0] != ".agents/skills/loup/SKILL.md" {
		t.Fatalf("expected stale skill refreshed, got %+v", refreshed)
	}
	updatedRaw, _ := os.ReadFile(skillPath)
	if strings.Contains(string(updatedRaw), "old legacy") {
		t.Fatalf("expected stale skill content to be overwritten with compact template")
	}

	// User-authored custom rule file mentioning `loup check` MUST NOT be clobbered!
	customPath := filepath.Join(dir, ".cursor", "rules", "loup.mdc")
	if err := os.MkdirAll(filepath.Dir(customPath), 0o755); err != nil {
		t.Fatalf("mkdir cursor: %v", err)
	}
	customBody := "---\ndescription: team workflow\n---\nRun `loup check` before pushing custom builds.\n"
	if err := os.WriteFile(customPath, []byte(customBody), 0o644); err != nil {
		t.Fatalf("write custom: %v", err)
	}
	refreshed2, err := setup.RefreshManagedSkills(dir, false)
	if err != nil {
		t.Fatalf("RefreshManagedSkills 2: %v", err)
	}
	if len(refreshed2) != 0 {
		t.Fatalf("expected 0 refreshed on fresh skill + user-customized file, got %+v", refreshed2)
	}
	stillCustom, _ := os.ReadFile(customPath)
	if string(stillCustom) != customBody {
		t.Fatalf("RefreshManagedSkills clobbered user-customized file!")
	}

	// 4. `init --local --full-hooks` followed by bare `init --local` MUST preserve `profile = "full"`!
	if code := run(context.Background(), []string{"init", "--local", "--hooks", "none", "--full-hooks"}); code != model.ExitOK {
		t.Fatalf("init --local --full-hooks failed: %d", code)
	}
	if code := run(context.Background(), []string{"init", "--local", "--hooks", "none"}); code != model.ExitOK {
		t.Fatalf("re-run init --local failed: %d", code)
	}
	localTOML, err := os.ReadFile(filepath.Join(dir, ".git", "loup", "local.toml"))
	if err != nil || !strings.Contains(string(localTOML), `profile = "full"`) {
		t.Fatalf("expected re-run init --local to preserve profile = \"full\" in local.toml, got err=%v:\n%s", err, localTOML)
	}
}
