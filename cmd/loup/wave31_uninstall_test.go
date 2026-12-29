package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/seaG7/Loup/internal/model"
)

func TestWave31_P0C6_UninstallPreservesTrackedTeamHooksAndSkills(t *testing.T) {
	dir := initTempGitRepoSpec15(t, map[string]string{
		"main.go":                      "package main\nfunc main() {}\n",
		".claude/settings.json":        `{"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"loup hook pre --agent claude"}]}]}}` + "\n",
		".agents/skills/loup/SKILL.md": "---\nname: loup\n---\n",
		".loup/.manifest.json":         `{"version":1,"created_files":[".github/workflows/loup-check.yml"]}` + "\n",
		".github/workflows/loup-check.yml": "name: Loup Check\n",
		"AGENTS.md":                    "# Repo\n<!-- LOUP:START -->\nLoup\n<!-- LOUP:END -->\n",
	})
	// Create untracked local settings with sibling user permissions + Loup hook
	localSettings := filepath.Join(dir, ".claude", "settings.local.json")
	if err := os.WriteFile(localSettings, []byte(`{"permissions":{"allow":["Bash(ls)"]},"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"loup hook pre --agent claude"}]}]}}`+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	code, _, errOut := captureRunSpec15(t, dir, []string{"init", "--uninstall"})
	if code != model.ExitOK {
		t.Fatalf("loup init --uninstall failed (%d): %s", code, errOut)
	}
	// Tracked team hooks, skills, workflow, AGENTS.md MUST survive bare `--uninstall`!
	for _, rel := range []string{".claude/settings.json", ".agents/skills/loup/SKILL.md", ".github/workflows/loup-check.yml", "AGENTS.md"} {
		if _, err := os.Stat(filepath.Join(dir, filepath.FromSlash(rel))); err != nil {
			t.Fatalf("bare --uninstall deleted git-tracked team file %s: %v", rel, err)
		}
	}
	// Sibling user settings in `.claude/settings.local.json` MUST survive while Loup hook is stripped!
	rawLocal, err := os.ReadFile(localSettings)
	if err != nil {
		t.Fatalf("bare --uninstall wiped user's .claude/settings.local.json: %v", err)
	}
	if !strings.Contains(string(rawLocal), "Bash(ls)") || strings.Contains(string(rawLocal), "loup hook") {
		t.Fatalf("expected sibling permissions preserved and loup hook stripped, got: %s", string(rawLocal))
	}
	_ = os.Remove(localSettings)
	cmd := exec.CommandContext(t.Context(), "git", "status", "--porcelain")
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(out)) != "" {
		t.Fatalf("bare --uninstall dirtied git status on team repo:\n%s", string(out))
	}
}
