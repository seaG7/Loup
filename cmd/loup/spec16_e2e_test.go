package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/seaG7/Loup/internal/model"
)

func TestSpec16_ZeroWriteDoctorDryRunAndNestedUnityInit(t *testing.T) {
	dir := initTempGitRepoSpec15(t, map[string]string{
		"MyGame/MyGame/ProjectSettings/ProjectVersion.txt": "m_EditorVersion: 6000.0.1f1\n",
		"MyGame/MyGame/Packages/manifest.json":             `{"dependencies":{}}`,
		"MyGame/MyGame/Packages/packages-lock.json":        `{"dependencies":{}}`,
		"MyGame/MyGame/Assets/Scripts/Combat/Combat.asmdef": `{"name":"Combat"}`,
		"MyGame/MyGame/Assets/Scripts/Combat/Weapon.cs": `
namespace Combat {
    public struct WeaponStats {
        public static WeaponStats Default(float dmg) {
            float d = dmg * 2f;
            float e = d + 1f;
            float f = e + 1f;
            float g = f + 1f;
            float h = g + 1f;
            float i = h + 1f;
            float j = i + 1f;
            float k = j + 1f;
            float l = k + 1f;
            return new WeaponStats();
        }
    }
}
`,
		"MyGame/MyGame/Assets/Plugins/ThirdParty/Huge.cs": strings.Repeat("// line\n", 900) + "namespace TP { public class Huge {} }\n",
		"MyGame/MyGame/Assets/UI/theme.css":               ":root { --primary: #111; --surface: #fff; --accent: #f00; }\n",
		".codex/config.toml":                              "# codex\n",
		"AGENTS.md":                                       "# Game\nSee `Assets/Scripts/Combat/Weapon.cs`.\n",
	})

	// 1. `loup doctor` MUST write 0 bytes (never creates `.git/loup/`), find nested lockfile,
	//    skip vendored Assets/Plugins/Huge.cs from oversized_files, and resolve `Assets/Scripts/Combat/Weapon.cs`!
	code, out, errOut := captureRunSpec15(t, dir, []string{"doctor"})
	if code != model.ExitOK {
		t.Fatalf("loup doctor failed (%d): %s\n%s", code, errOut, out)
	}
	if _, statErr := os.Stat(filepath.Join(dir, ".git", "loup")); !os.IsNotExist(statErr) {
		t.Fatalf("loup doctor violated zero-write guarantee: created .git/loup!")
	}
	if strings.Contains(out, "Huge.cs") {
		t.Fatalf("vendored Assets/Plugins/Huge.cs should not appear in doctor oversized_files:\n%s", out)
	}
	if strings.Contains(out, "stale_path") || strings.Contains(out, "Stale path") {
		t.Fatalf("nested Unity relative path in AGENTS.md should resolve cleanly:\n%s", out)
	}
	if !strings.Contains(out, "Deterministic dependency lockfile detected") {
		t.Fatalf("expected nested Packages/packages-lock.json detected by doctor:\n%s", out)
	}

	// 2. `loup init --dry-run` MUST detect archetype=unity, write 0 bytes (no `.git/loup` even with theme.css!),
	//    and select ONLY repo-present `.codex` hook instead of spamming global agents!
	code, out, errOut = captureRunSpec15(t, dir, []string{"init", "--dry-run"})
	if code != model.ExitOK {
		t.Fatalf("loup init --dry-run failed (%d): %s\n%s", code, errOut, out)
	}
	if _, statErr := os.Stat(filepath.Join(dir, ".git", "loup")); !os.IsNotExist(statErr) {
		t.Fatalf("loup init --dry-run violated zero-write guarantee: created .git/loup!")
	}
	if !strings.Contains(out, "archetype=unity") {
		t.Fatalf("expected archetype=unity in init --dry-run, got:\n%s", out)
	}
	if strings.Contains(out, "loup test") {
		t.Fatalf("Unity init --dry-run must not advertise `loup test`:\n%s", out)
	}
	if !strings.Contains(out, ".codex/hooks.json") {
		t.Fatalf("expected repo-present .codex/hooks.json selected in local dry-run, got:\n%s", out)
	}

	// 3. `loup init --team --dry-run` MUST report unity/csharp, use repo-first hook selection (.codex only), and skip GitHub CI YAML (NeedsCI=false)!
	code, out, errOut = captureRunSpec15(t, dir, []string{"init", "--team", "--dry-run"})
	if code != model.ExitOK {
		t.Fatalf("loup init --team --dry-run failed (%d): %s\n%s", code, errOut, out)
	}
	if !strings.Contains(out, "unity/csharp") {
		t.Fatalf("expected detected stack unity/csharp, got:\n%s", out)
	}
	if !strings.Contains(out, ".codex/hooks.json") || strings.Contains(out, ".claude/settings") {
		t.Fatalf("expected repo-first hook selection (.codex only) in --team dry-run, got:\n%s", out)
	}
	if strings.Contains(out, "loup-check.yml") {
		t.Fatalf("Unity init --team with --ci auto must not auto-create GitHub CI workflow:\n%s", out)
	}
}
