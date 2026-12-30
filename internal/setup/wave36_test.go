package setup

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/seaG7/Loup/internal/config"
)

func TestWave36_DoctorHookJSONSpacePathDupAndHooksPathConflict(t *testing.T) {
	dir := t.TempDir()
	// Initialize a real git repo to test core.hooksPath conflict + pre-commit
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.CommandContext(context.Background(), "git", append([]string{"-C", dir}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
	}
	runGit("init")
	runGit("config", "core.hooksPath", ".husky")
	preCommit := filepath.Join(dir, ".git", "hooks", "pre-commit")
	_ = os.MkdirAll(filepath.Dir(preCommit), 0o755)
	_ = os.WriteFile(preCommit, []byte("#!/bin/sh\n# --- LOUP-PRE-COMMIT-START ---\nloup check\n# --- LOUP-PRE-COMMIT-END ---\n"), 0o755)

	// Fake executable inside a directory WITH SPACES to verify JSON-parsed command unescaping!
	binDir := filepath.Join(dir, "Program Files", "Loup Bin")
	_ = os.MkdirAll(binDir, 0o755)
	fakeBin := filepath.Join(binDir, "loup.exe")
	_ = os.WriteFile(fakeBin, []byte("stub"), 0o755)
	cmdStr := `"` + filepath.ToSlash(fakeBin) + `" hook pre --agent claude`

	// Write BOTH .claude/settings.json AND .claude/settings.local.json -> must detect duplicate AND valid abs bin!
	claudeDir := filepath.Join(dir, ".claude")
	_ = os.MkdirAll(claudeDir, 0o755)
	doc := map[string]any{
		"hooks": map[string]any{
			"PreToolUse": []any{
				map[string]any{
					"matcher": "Bash",
					"hooks":   []any{map[string]any{"type": "command", "command": cmdStr}},
				},
			},
		},
	}
	raw, _ := json.MarshalIndent(doc, "", "  ")
	_ = os.WriteFile(filepath.Join(claudeDir, "settings.json"), raw, 0o644)
	_ = os.WriteFile(filepath.Join(claudeDir, "settings.local.json"), raw, 0o644)

	installed, _, dupHooks, noAbsBin := inspectAgentHooks(dir)
	if len(installed) == 0 || installed[0] != "claude" {
		t.Fatalf("expected claude detected, got %v", installed)
	}
	if len(noAbsBin) != 0 {
		t.Fatalf("expected space-containing absolute loup path validated cleanly (no false RISK), got noAbsBin=%v", noAbsBin)
	}
	if len(dupHooks) == 0 || dupHooks[0] != "claude" {
		t.Fatalf("expected duplicate between settings.json and settings.local.json caught, got dupHooks=%v", dupHooks)
	}

	items := RunDoctor(dir, config.Default(), nil)
	foundConflict := false
	for _, it := range items {
		if it.Check == "git_hooks_conflict" && it.Status == "RISK" {
			foundConflict = true
		}
	}
	if !foundConflict {
		t.Fatalf("expected git_hooks_conflict RISK when core.hooksPath=.husky and .git/hooks/pre-commit has Loup, got %+v", items)
	}
}

func TestWave36_TeamManifestInCacheDirAndWorkflowVersionPin(t *testing.T) {
	dir := t.TempDir()
	cacheDir := filepath.Join(dir, ".git", "loup")
	_ = os.MkdirAll(cacheDir, 0o755)

	if _, err := PlanAndApplyInit(dir, InitOptions{
		CI:            "github",
		CacheDir:      cacheDir,
		ActionVersion: "v0.3.0",
	}); err != nil {
		t.Fatalf("PlanAndApplyInit failed: %v", err)
	}
	// Must NOT leave untracked `.loup/.manifest.json` in repo tree!
	if _, err := os.Stat(filepath.Join(dir, ".loup", ".manifest.json")); !os.IsNotExist(err) {
		t.Fatalf("expected zero untracked .loup/.manifest.json when CacheDir is provided")
	}
	if _, err := os.Stat(filepath.Join(cacheDir, "team-manifest.json")); err != nil {
		t.Fatalf("expected team-manifest.json stored in cacheDir: %v", err)
	}
	wfRaw, err := os.ReadFile(filepath.Join(dir, ".github", "workflows", "loup-check.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(wfRaw), "seaG7/Loup/action@v0.3.0") || !strings.Contains(string(wfRaw), `version: "v0.3.0"`) {
		t.Fatalf("expected pinned release version v0.3.0 in workflow YAML, got:\n%s", string(wfRaw))
	}
}
